require('dotenv').config();
const express = require('express');
const { createDatabase } = require('./db');
const { createApp } = require('./app');
const { encryptionKey, hashPassword } = require('./lib/crypto');
const { createSubscription, getFreePlan } = require('./services/memberships');
const { nowIso, audit } = require('./lib/helpers');
const { startJobs } = require('./jobs');
const { provisionDemoAccount, provisionAdminAccount } = require('./services/accounts');

async function bootstrapAdmin(db, env) {
  const email = String(env.BOOTSTRAP_ADMIN_EMAIL || '').trim().toLowerCase();
  const password = String(env.BOOTSTRAP_ADMIN_PASSWORD || '');
  if (!email && !password) return false;
  if (!email || !password || !env.BOOTSTRAP_ADMIN_PHONE) {
    throw new Error('Set BOOTSTRAP_ADMIN_EMAIL, BOOTSTRAP_ADMIN_PASSWORD and BOOTSTRAP_ADMIN_PHONE together.');
  }
  if (password.length < 14 || password.length > 128) throw new Error('BOOTSTRAP_ADMIN_PASSWORD must be at least 14 characters.');
  const role = db.prepare("SELECT id FROM admin_roles WHERE slug='super_admin'").get();
  let user = db.prepare('SELECT * FROM users WHERE email=:email COLLATE NOCASE').get({ email });
  const roleId = role.id;
  if (user) {
    const existingSuperAdmin = db.prepare("SELECT id FROM users WHERE admin_role_id=:role AND status='active' LIMIT 1").get({ role: roleId });
    if (!existingSuperAdmin || existingSuperAdmin.id === user.id) {
      db.prepare('UPDATE users SET admin_role_id=:role,email_verified_at=COALESCE(email_verified_at,:now),status=\'active\',updated_at=:now WHERE id=:id')
        .run({ role: roleId, now: nowIso(), id: user.id });
      audit(db, { actorUserId: user.id, action: 'bootstrap.super_admin_confirmed', entityType: 'user', entityId: user.id, after: { role: 'super_admin' } });
    }
    return true;
  }

  const countryCode = String(env.BOOTSTRAP_ADMIN_COUNTRY || 'NG').toUpperCase();
  const country = db.prepare('SELECT id FROM countries WHERE code=:code AND is_enabled=1').get({ code: countryCode });
  const stateName = String(env.BOOTSTRAP_ADMIN_STATE || 'Rivers');
  const cityName = String(env.BOOTSTRAP_ADMIN_CITY || 'Port Harcourt');
  const state = country && db.prepare('SELECT id FROM states WHERE country_id=:country AND name=:name AND is_enabled=1').get({ country: country.id, name: stateName });
  const city = state && db.prepare('SELECT id FROM cities WHERE state_id=:state AND name=:name AND is_enabled=1').get({ state: state.id, name: cityName });
  if (!country || !state || !city) throw new Error('Bootstrap administrator location is not enabled in the location catalog.');
  const fullName = String(env.BOOTSTRAP_ADMIN_NAME || 'Vestrix Platform Administrator').trim();
  const username = String(env.BOOTSTRAP_ADMIN_USERNAME || `owner_${email.split('@')[0].replace(/[^a-z0-9_]/gi, '').slice(0, 16) || 'vestrix'}`).toLowerCase();
  const passwordHash = await hashPassword(password);
  const createdAt = nowIso();
  db.transaction(() => {
    const insert = db.prepare(`INSERT INTO users (full_name,username,email,phone,password_hash,country_id,state_id,city_id,referral_code,admin_role_id,status,email_verified_at,created_at,updated_at)
      VALUES (:name,:username,:email,:phone,:password,:country,:state,:city,:referral,:role,'active',:now,:now,:now)`)
      .run({ name: fullName, username, email, phone: String(env.BOOTSTRAP_ADMIN_PHONE).replace(/[\s().-]/g, ''), password: passwordHash, country: country.id, state: state.id, city: city.id, referral: `VX${require('node:crypto').randomBytes(4).toString('hex').toUpperCase()}`, role: roleId, now: createdAt });
    createSubscription(db, { userId: insert.lastInsertRowid, plan: getFreePlan(db), startsAt: createdAt });
    audit(db, { actorUserId: insert.lastInsertRowid, action: 'bootstrap.super_admin_created', entityType: 'user', entityId: insert.lastInsertRowid, after: { role: 'super_admin', email } });
  });
  console.info(`[bootstrap] Super Administrator account provisioned for ${email}.`);
  return true;
}

async function main() {
  const env = process.env;
  if (env.NODE_ENV === 'production') {
    if (!env.SESSION_SECRET || env.SESSION_SECRET.length < 32) throw new Error('Production requires SESSION_SECRET with at least 32 characters.');
    if (!env.APP_ENCRYPTION_KEY) throw new Error('Production requires APP_ENCRYPTION_KEY.');
  }
  const key = encryptionKey(env);
  const db = await createDatabase();
  await bootstrapAdmin(db, env);
  await provisionDemoAccount(db);
  await provisionAdminAccount(db);
  const app = createApp({ db, env, encryptionKey: key });
  const port = Number(env.PORT || 3000);
  const server = app.listen(port, '0.0.0.0', () => {
    console.info(`Vestrix listening on http://0.0.0.0:${port} (${env.NODE_ENV || 'development'})`);
  });
  const stopJobs = env.ENABLE_BACKGROUND_JOBS === 'false' ? () => {} : startJobs(db, env);
  const shutdown = () => {
    stopJobs();
    server.close(() => {
      db.close();
      process.exit(0);
    });
    setTimeout(() => process.exit(1), 10000).unref();
  };
  process.once('SIGINT', shutdown);
  process.once('SIGTERM', shutdown);
}

if (require.main === module) {
  main().catch((error) => {
    console.error('[startup] failed:', error.message);
    process.exit(1);
  });
}

module.exports = { main, bootstrapAdmin };
