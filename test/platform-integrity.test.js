const test = require('node:test');
const assert = require('node:assert/strict');
const request = require('supertest');
const { createDatabase } = require('../server/db');
const { createApp } = require('../server/app');
const { hashPassword } = require('../server/lib/crypto');
const { createSubscription, subscribeUser } = require('../server/services/memberships');
const { getBalance, postTransaction } = require('../server/lib/ledger');
const { nowIso } = require('../server/lib/helpers');

const env = {
  NODE_ENV: 'test',
  SESSION_SECRET: 'platform-integrity-test-session-secret-2026',
  PUBLIC_BASE_URL: 'http://localhost:3000',
};

async function addUser(db, { username, roleSlug = null, referredBy = null }) {
  const suffix = `${username}-${Math.random().toString(36).slice(2, 8)}`;
  const password = 'Integration-test-password-2026!';
  const passwordHash = await hashPassword(password);
  const country = db.prepare("SELECT id FROM countries WHERE code='NG'").get();
  const state = db.prepare("SELECT id FROM states WHERE country_id=:country AND name='Rivers'").get({ country: country.id });
  const city = db.prepare("SELECT id FROM cities WHERE state_id=:state AND name='Port Harcourt'").get({ state: state.id });
  const role = roleSlug ? db.prepare('SELECT id FROM admin_roles WHERE slug=:slug').get({ slug: roleSlug }) : null;
  const now = nowIso();
  const insert = db.prepare(`INSERT INTO users
    (full_name,username,email,phone,password_hash,country_id,state_id,city_id,referral_code,referred_by_user_id,admin_role_id,status,email_verified_at,created_at,updated_at)
    VALUES (:name,:username,:email,:phone,:password,:country,:state,:city,:referral,:referrer,:role,'active',:verified,:now,:now)`)
    .run({ name: `Test ${username}`, username: suffix, email: `${suffix}@example.test`, phone: `+234800${Math.floor(Math.random() * 1e7).toString().padStart(7, '0')}`, password: passwordHash, country: country.id, state: state.id, city: city.id, referral: `T${Math.random().toString(36).slice(2, 10).toUpperCase()}`, referrer: referredBy, role: role?.id || null, verified: now, now });
  const userId = insert.lastInsertRowid;
  const free = db.prepare('SELECT * FROM membership_plans WHERE level=0').get();
  const subscription = createSubscription(db, { userId, plan: free, startsAt: now });
  return { id: userId, username: suffix, email: `${suffix}@example.test`, password, subscription };
}

async function login(app, credentials) {
  const agent = request.agent(app);
  const session = await agent.get('/api/auth/session').expect(200);
  const result = await agent.post('/api/auth/login')
    .set('X-CSRF-Token', session.body.csrfToken)
    .send({ email: credentials.email, password: credentials.password })
    .expect(200);
  return { agent, csrf: result.body.csrfToken };
}

function creditBalance(db, userId, currency, amountMinor, key) {
  return postTransaction(db, {
    type: 'test_fixture_funding', description: 'Test-only fixture funding', currency,
    idempotencyKey: key,
    entries: [
      { account: { bucket: 'test_fixture_funding' }, debit: amountMinor },
      { account: { userId, bucket: 'available_earnings' }, credit: amountMinor },
    ],
  });
}

async function createPaidReferral(db, referrer) {
  const referred = await addUser(db, { username: 'referred', referredBy: referrer.id });
  db.prepare('INSERT INTO referral_relationships (referrer_user_id,referred_user_id,created_at) VALUES (:referrer,:referred,:now)')
    .run({ referrer: referrer.id, referred: referred.id, now: nowIso() });
  creditBalance(db, referred.id, 'USD', 1000, `test-funding:${referred.id}`);
  const plan = db.prepare('SELECT * FROM membership_plans WHERE level=1').get();
  const result = subscribeUser(db, { userId: referred.id, planId: plan.id });
  return { referred, subscription: result.subscription, commission: db.prepare('SELECT * FROM referral_commissions WHERE referred_user_id=:id').get({ id: referred.id }) };
}

test('referral commission list and release are audited, one-time and role-gated', async (t) => {
  const db = await createDatabase(':memory:');
  t.after(() => db.close());
  const financeAdmin = await addUser(db, { username: 'finance', roleSlug: 'finance_admin' });
  const referrer = await addUser(db, { username: 'referrer' });
  db.prepare("UPDATE subscriptions SET status='cancelled' WHERE user_id=:id AND status='active'").run({ id: referrer.id });
  const paidPlan = db.prepare('SELECT * FROM membership_plans WHERE level=1').get();
  createSubscription(db, { userId: referrer.id, plan: paidPlan, startsAt: nowIso(), expiresAt: new Date(Date.now() + 30 * 86400000).toISOString() });
  const first = await createPaidReferral(db, referrer);
  const second = await createPaidReferral(db, referrer);
  assert.equal(Number(first.commission.amount_minor), Number(paidPlan.referral_commission_minor));
  db.prepare("UPDATE subscriptions SET status='cancelled' WHERE id=:id").run({ id: first.subscription.id });
  subscribeUser(db, { userId: first.referred.id, planId: paidPlan.id });
  assert.equal(Number(db.prepare('SELECT COUNT(*) AS count FROM referral_commissions WHERE referred_user_id=:id').get({ id: first.referred.id }).count), 1);

  const readOnlyRole = db.prepare("INSERT INTO admin_roles (slug,name,permissions_json,is_system) VALUES ('finance_read_only','Finance read only','[\"finance:read\"]',0)").run();
  const readOnlyAdmin = await addUser(db, { username: 'finance-reader', roleSlug: 'finance_read_only' });
  const app = createApp({ db, env, encryptionKey: Buffer.alloc(32, 9) });
  const financeSession = await login(app, financeAdmin);
  const listed = await financeSession.agent.get('/api/admin/referral-commissions').expect(200);
  assert.equal(listed.body.items.length, 2);
  assert.ok(listed.body.items.some((item) => item.id === first.commission.id));

  await financeSession.agent.post(`/api/admin/ledger/release-referral-commission/${first.commission.id}`)
    .set('X-CSRF-Token', financeSession.csrf).send({}).expect(200);
  assert.equal(db.prepare('SELECT status FROM referral_commissions WHERE id=:id').get({ id: first.commission.id }).status, 'available');
  assert.equal(getBalance(db, referrer.id, 'available_earnings', 'USD'), Number(first.commission.amount_minor));
  await financeSession.agent.post(`/api/admin/ledger/release-referral-commission/${first.commission.id}`)
    .set('X-CSRF-Token', financeSession.csrf).send({}).expect(409);
  assert.equal(getBalance(db, referrer.id, 'available_earnings', 'USD'), Number(first.commission.amount_minor));

  const readOnlySession = await login(app, readOnlyAdmin);
  await readOnlySession.agent.get('/api/admin/referral-commissions').expect(200);
  await readOnlySession.agent.post(`/api/admin/ledger/release-referral-commission/${second.commission.id}`)
    .set('X-CSRF-Token', readOnlySession.csrf).send({}).expect(403);
  assert.equal(db.prepare('SELECT status FROM referral_commissions WHERE id=:id').get({ id: second.commission.id }).status, 'pending');
  assert.ok(readOnlyRole.lastInsertRowid > 0);
});

test('task and survey rewards use submission-time snapshots; project purchase requires risk acceptance', async (t) => {
  const db = await createDatabase(':memory:');
  t.after(() => db.close());
  const admin = await addUser(db, { username: 'admin', roleSlug: 'super_admin' });
  const member = await addUser(db, { username: 'member' });
  const app = createApp({ db, env, encryptionKey: Buffer.alloc(32, 3) });
  const adminSession = await login(app, admin);
  const memberSession = await login(app, member);

  const taskId = db.prepare(`INSERT INTO tasks
    (title,description,category,platform,instructions,reward_minor,currency,status,created_by)
    VALUES ('Original task','Original task description','social','example','Complete the original task',125,'USD','active',:admin)`)
    .run({ admin: admin.id }).lastInsertRowid;
  const taskSubmit = await memberSession.agent.post(`/api/tasks/${taskId}/submit`)
    .set('X-CSRF-Token', memberSession.csrf).send({ evidenceText: 'I completed the task and attached the requested evidence.' }).expect(201);
  db.prepare("UPDATE tasks SET title='Edited task',reward_minor=999 WHERE id=:id").run({ id: taskId });
  const memberTasks = await memberSession.agent.get('/api/task-submissions').expect(200);
  assert.equal(memberTasks.body.items[0].title, 'Original task');
  assert.equal(memberTasks.body.items[0].rewardMinor, 125);
  assert.equal(memberTasks.body.items[0].rewardSnapshotVerified, true);
  const adminTasks = await adminSession.agent.get('/api/admin/task-submissions').expect(200);
  assert.equal(adminTasks.body.items[0].taskTitle, 'Original task');
  assert.equal(adminTasks.body.items[0].rewardMinor, 125);
  await adminSession.agent.post(`/api/admin/task-submissions/${taskSubmit.body.submissionId}/review`)
    .set('X-CSRF-Token', adminSession.csrf).send({ decision: 'approve', reason: 'Evidence reviewed and accepted.' }).expect(200);
  assert.equal(getBalance(db, member.id, 'pending_earnings', 'USD'), 125);

  const surveyId = db.prepare(`INSERT INTO surveys
    (title,description,questions_json,reward_minor,currency,estimated_minutes,status,created_by)
    VALUES ('Original survey','Original survey description','[]',150,'USD',5,'active',:admin)`)
    .run({ admin: admin.id }).lastInsertRowid;
  const surveySubmit = await memberSession.agent.post(`/api/surveys/${surveyId}/submit`)
    .set('X-CSRF-Token', memberSession.csrf).send({ evidenceText: 'I finished the survey and entered the completion code.' }).expect(201);
  db.prepare("UPDATE surveys SET title='Edited survey',reward_minor=888 WHERE id=:id").run({ id: surveyId });
  const adminSurveys = await adminSession.agent.get('/api/admin/survey-submissions').expect(200);
  assert.equal(adminSurveys.body.items[0].surveyTitle, 'Original survey');
  assert.equal(adminSurveys.body.items[0].rewardMinor, 150);
  await adminSession.agent.post(`/api/admin/survey-submissions/${surveySubmit.body.submissionId}/review`)
    .set('X-CSRF-Token', adminSession.csrf).send({ decision: 'approve', reason: 'Completion details reviewed.' }).expect(200);
  assert.equal(getBalance(db, member.id, 'pending_earnings', 'USD'), 275);

  const projectId = db.prepare(`INSERT INTO investment_projects
    (reference,name,category,location,description,currency,unit_price_minor,total_units,minimum_units,funding_target_minor,duration_months,risk_disclosure,status,created_by)
    VALUES ('TEST-PROJECT','Test farm','Crop · Maize','Port Harcourt','Agricultural project for integration testing','NGN',1000,10,1,10000,3,'Weather, disease, price, operational and liquidity risks may result in partial or total capital loss.','published',:admin)`)
    .run({ admin: admin.id }).lastInsertRowid;
  creditBalance(db, member.id, 'NGN', 5000, `test-funding-ngn:${member.id}`);
  const purchasePath = `/api/investments/projects/${projectId}/purchase`;
  await memberSession.agent.post(purchasePath).set('X-CSRF-Token', memberSession.csrf).send({ units: 1 }).expect(400)
    .expect((response) => assert.equal(response.body.error.code, 'RISK_ACK_REQUIRED'));
  await memberSession.agent.post(purchasePath).set('X-CSRF-Token', memberSession.csrf).send({ units: 1, riskAccepted: true }).expect(201);
  const purchase = db.prepare('SELECT * FROM investment_purchases WHERE project_id=:id').get({ id: projectId });
  const terms = JSON.parse(purchase.terms_snapshot_json);
  assert.ok(purchase.risk_accepted_at);
  assert.equal(terms.termsVerified, true);
  assert.equal(terms.riskAcceptedAt, purchase.risk_accepted_at);
});
