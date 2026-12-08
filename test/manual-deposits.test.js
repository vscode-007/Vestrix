const test = require('node:test');
const assert = require('node:assert/strict');
const request = require('supertest');
const fs = require('node:fs');
const vm = require('node:vm');
const { createDatabase } = require('../server/db');
const { createApp } = require('../server/app');
const { hashPassword } = require('../server/lib/crypto');
const { createSubscription } = require('../server/services/memberships');
const { getBalance } = require('../server/lib/ledger');
const { nowIso } = require('../server/lib/helpers');

const env = {
  NODE_ENV: 'test',
  SESSION_SECRET: 'manual-deposit-test-session-secret-2026',
  PUBLIC_BASE_URL: 'http://localhost:3000',
};

async function addUser(db, username, roleSlug = null) {
  const password = 'Manual-deposit-test-password-2026!';
  const passwordHash = await hashPassword(password);
  const country = db.prepare("SELECT id FROM countries WHERE code='NG'").get();
  const state = db.prepare("SELECT id FROM states WHERE country_id=:country AND name='Rivers'").get({ country: country.id });
  const city = db.prepare("SELECT id FROM cities WHERE state_id=:state AND name='Port Harcourt'").get({ state: state.id });
  const role = roleSlug ? db.prepare('SELECT id FROM admin_roles WHERE slug=:slug').get({ slug: roleSlug }) : null;
  const now = nowIso();
  const insert = db.prepare(`INSERT INTO users
    (full_name,username,email,phone,password_hash,country_id,state_id,city_id,referral_code,admin_role_id,status,email_verified_at,created_at,updated_at)
    VALUES (:name,:username,:email,:phone,:password,:country,:state,:city,:referral,:role,'active',:now,:now,:now)`)
    .run({
      name: username,
      username,
      email: `${username}@example.test`,
      phone: `+234801234${String(username.length).padStart(4, '0')}`,
      password: passwordHash,
      country: country.id,
      state: state.id,
      city: city.id,
      referral: `D${Math.random().toString(36).slice(2, 12).toUpperCase()}`,
      role: role?.id || null,
      now,
    });
  const freePlan = db.prepare('SELECT * FROM membership_plans WHERE level=0').get();
  createSubscription(db, { userId: insert.lastInsertRowid, plan: freePlan, startsAt: now });
  return { id: insert.lastInsertRowid, email: `${username}@example.test`, password };
}

async function login(app, user) {
  const agent = request.agent(app);
  const session = await agent.get('/api/auth/session').expect(200);
  const result = await agent.post('/api/auth/login')
    .set('X-CSRF-Token', session.body.csrfToken)
    .send({ email: user.email, password: user.password })
    .expect(200);
  return { agent, csrf: result.body.csrfToken };
}

test('read-only bootstrap requests do not create competing CSRF sessions before login', async (t) => {
  const db = await createDatabase(':memory:');
  t.after(() => db.close());
  const member = await addUser(db, 'csrf-bootstrap-member');
  const app = createApp({ db, env, encryptionKey: Buffer.alloc(32, 6) });
  const publicConfig = await request(app).get('/api/public-config').expect(200);
  const countries = await request(app).get('/api/locations/countries').expect(200);
  assert.equal(publicConfig.headers['set-cookie'], undefined);
  assert.equal(countries.headers['set-cookie'], undefined);

  const agent = request.agent(app);
  const [session] = await Promise.all([
    agent.get('/api/auth/session').expect(200),
    agent.get('/api/public-config').expect(200),
    agent.get('/api/locations/countries').expect(200),
  ]);
  const loggedIn = await agent.post('/api/auth/login')
    .set('X-CSRF-Token', session.body.csrfToken)
    .send({ email: member.email, password: member.password })
    .expect(200);
  assert.equal(loggedIn.body.user.email, member.email);
  await agent.post('/api/auth/logout').set('X-CSRF-Token', loggedIn.body.csrfToken).send({}).expect(200);
});

test('wallet form minimum follows manual USD, manual NGN and the selected OPay gateway', () => {
  const source = fs.readFileSync(require.resolve('../public/app.js'), 'utf8');
  const start = source.indexOf('function updateDepositAmountMinimum(form){');
  const end = source.indexOf('\nasync function handleLocationChange(event)', start);
  assert.ok(start >= 0 && end > start, 'deposit minimum helper exists');
  const context = {};
  vm.runInNewContext(`${source.slice(start, end)}\nthis.updateDepositAmountMinimum = updateDepositAmountMinimum;`, context);
  const amount = { dataset: { manualMinimumUsdMinor: '500' }, min: '' };
  const currency = { value: 'USD' };
  const method = { value: 'bank_transfer' };
  const opayOption = { dataset: { minimumMinor: '250' } };
  const form = {
    querySelector(selector) {
      if (selector === '[data-deposit-amount]') return amount;
      if (selector === '[data-deposit-currency]') return currency;
      if (selector === '[data-deposit-method]') return method;
      if (selector === '[data-deposit-method] option[value="opay"]') return opayOption;
      return null;
    },
  };
  context.updateDepositAmountMinimum(form);
  assert.equal(amount.min, '5.00');
  currency.value = 'NGN';
  context.updateDepositAmountMinimum(form);
  assert.equal(amount.min, '0.01');
  method.value = 'opay';
  context.updateDepositAmountMinimum(form);
  assert.equal(amount.min, '2.50');
  const wallet = fs.readFileSync(require.resolve('../public/base.js'), 'utf8');
  assert.match(wallet, /Manual USD deposits must be at least/);
});

test('manual USD deposits enforce the configurable $5 default minimum without crediting unverified requests', async (t) => {
  const db = await createDatabase(':memory:');
  t.after(() => db.close());
  const admin = await addUser(db, 'manual-admin', 'super_admin');
  const member = await addUser(db, 'manual-member');
  assert.equal(Number(JSON.parse(db.prepare("SELECT value_json FROM settings WHERE key='minimum_manual_deposit_usd_minor'").get().value_json)), 500);
  const app = createApp({ db, env, encryptionKey: Buffer.alloc(32, 5) });
  const adminSession = await login(app, admin);
  const memberSession = await login(app, member);

  const options = await memberSession.agent.get('/api/payment-options').expect(200);
  assert.equal(options.body.minimumManualDepositUsdMinor, 500);
  const belowMinimum = await memberSession.agent.post('/api/deposits')
    .set('X-CSRF-Token', memberSession.csrf)
    .send({ method: 'bank_transfer', currency: 'USD', amount: '4.99' })
    .expect(400);
  assert.equal(belowMinimum.body.error.code, 'BELOW_DEPOSIT_MINIMUM');
  assert.equal(Number(db.prepare('SELECT COUNT(*) AS count FROM deposits WHERE user_id=:id').get({ id: member.id }).count), 0);

  const accepted = await memberSession.agent.post('/api/deposits')
    .set('X-CSRF-Token', memberSession.csrf)
    .send({ method: 'bank_transfer', currency: 'USD', amount: '5.00' })
    .expect(201);
  assert.equal(db.prepare('SELECT status FROM deposits WHERE reference=:reference').get({ reference: accepted.body.reference }).status, 'pending');
  assert.equal(getBalance(db, member.id, 'available_earnings', 'USD'), 0);

  await adminSession.agent.patch('/api/admin/settings')
    .set('X-CSRF-Token', adminSession.csrf)
    .send({ settings: { minimum_manual_deposit_usd_minor: 1000 } })
    .expect(200);
  const updatedOptions = await memberSession.agent.get('/api/payment-options').expect(200);
  assert.equal(updatedOptions.body.minimumManualDepositUsdMinor, 1000);
  const belowUpdatedMinimum = await memberSession.agent.post('/api/deposits')
    .set('X-CSRF-Token', memberSession.csrf)
    .send({ method: 'bank_transfer', currency: 'USD', amount: '5.00' })
    .expect(400);
  assert.equal(belowUpdatedMinimum.body.error.code, 'BELOW_DEPOSIT_MINIMUM');

  const ngnRequest = await memberSession.agent.post('/api/deposits')
    .set('X-CSRF-Token', memberSession.csrf)
    .send({ method: 'bank_transfer', currency: 'NGN', amount: '0.01' })
    .expect(201);
  assert.equal(db.prepare('SELECT status FROM deposits WHERE reference=:reference').get({ reference: ngnRequest.body.reference }).status, 'pending');
  assert.equal(getBalance(db, member.id, 'available_earnings', 'USD'), 0);
  assert.equal(getBalance(db, member.id, 'available_earnings', 'NGN'), 0);
});
