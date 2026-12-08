const crypto = require('node:crypto');
const { hashPassword } = require('../lib/crypto');
const { createSubscription, getFreePlan } = require('./memberships');
const { nowIso, audit } = require('../lib/helpers');

async function ensureUser(db, { email, password, fullName, username, phone }) {
  let user = db.prepare('SELECT * FROM users WHERE email=:email COLLATE NOCASE').get({ email });
  if (user) {
    const passwordHash = await hashPassword(password);
    db.prepare("UPDATE users SET password_hash=:password,status='active',email_verified_at=COALESCE(email_verified_at,:now),updated_at=:now WHERE id=:id")
      .run({ password: passwordHash, now: nowIso(), id: user.id });
    return user.id;
  }

  const country = db.prepare("SELECT id FROM countries WHERE code='NG' AND is_enabled=1").get();
  const state = country && db.prepare("SELECT id FROM states WHERE country_id=:country AND name='Rivers' AND is_enabled=1").get({ country: country.id });
  const city = state && db.prepare("SELECT id FROM cities WHERE state_id=:state AND name='Port Harcourt' AND is_enabled=1").get({ state: state.id });
  if (!country || !state || !city) throw new Error('Demo account location catalog is unavailable.');

  const passwordHash = await hashPassword(password);
  const createdAt = nowIso();
  const result = db.transaction(() => db.prepare(`INSERT INTO users
    (full_name,username,email,phone,password_hash,country_id,state_id,city_id,referral_code,status,email_verified_at,created_at,updated_at)
    VALUES (:fullName,:username,:email,:phone,:password,:country,:state,:city,:referral,'active',:now,:now,:now)`)
    .run({
      fullName, username, email, phone,
      password: passwordHash, country: country.id, state: state.id, city: city.id,
      referral: `VX${crypto.randomBytes(4).toString('hex').toUpperCase()}`, now: createdAt,
    }));
  const userId = result.lastInsertRowid;
  createSubscription(db, { userId, plan: getFreePlan(db), startsAt: createdAt });
  audit(db, { actorUserId: userId, action: 'account.provisioned', entityType: 'user', entityId: userId, after: { email } });
  return userId;
}

async function provisionDemoAccount(db) {
  return ensureUser(db, {
    email: 'demo@vestrix.com',
    password: 'Demopass@1',
    fullName: 'Vestrix Demo Member',
    username: 'vestrix_demo',
    phone: '08000000001',
  });
}

async function provisionAdminAccount(db) {
  const role = db.prepare("SELECT id FROM admin_roles WHERE slug='super_admin'").get();
  const userId = await ensureUser(db, {
    email: 'admin@vestrix.com',
    password: 'Adminpass@1',
    fullName: 'Vestrix Administrator',
    username: 'vestrix_admin',
    phone: '08000000000',
  });
  db.prepare("UPDATE users SET admin_role_id=:role,status='active',email_verified_at=COALESCE(email_verified_at,:now),updated_at=:now WHERE id=:id")
    .run({ role: role.id, now: nowIso(), id: userId });
  audit(db, { actorUserId: userId, action: 'account.admin_provisioned', entityType: 'user', entityId: userId, after: { role: 'super_admin', email: 'admin@vestrix.com' } });
  return userId;
}

module.exports = { provisionDemoAccount, provisionAdminAccount };
