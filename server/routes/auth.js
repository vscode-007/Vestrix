const express = require('express');
const crypto = require('node:crypto');
const { hashPassword, verifyPassword } = require('../lib/crypto');
const { AppError, asyncRoute, newReference, newToken, hashToken, nowIso, safeText, safeIp, publicUser, sendNotification, securityEvent } = require('../lib/helpers');
const { createSubscription, getFreePlan, ensureCurrentMembership, membershipSnapshot } = require('../services/memberships');
const { sendEmail, hasSmtp, verificationMessage, passwordResetMessage } = require('../services/email');
const { requireAuth, requireSameOriginLogin } = require('../middleware');

function makeAuthRouter({ db, env }) {
  const router = express.Router();

  router.get('/session', asyncRoute(async (req, res) => {
    res.set('Cache-Control', 'no-store, private');
    if (!req.session.csrfToken) req.session.csrfToken = newToken();
    const user = req.session.userId ? db.prepare('SELECT * FROM users WHERE id=:id').get({ id: req.session.userId }) : null;
    const membership = user ? membershipSnapshot(ensureCurrentMembership(db, user.id)) : null;
    res.json({ csrfToken: req.session.csrfToken, user: publicUser(db, user), membership, app: { name: 'Vestrix' } });
  }));

  router.post('/register', asyncRoute(async (req, res) => {
    requireMailConfigured(env);
    const fullName = safeText(req.body.fullName, { max: 100, min: 2, field: 'Full name' });
    const username = String(req.body.username || '').trim();
    if (!/^[a-zA-Z0-9_]{3,24}$/.test(username)) throw new AppError(400, 'INVALID_USERNAME', 'Username must be 3–24 letters, numbers or underscores.');
    const email = String(req.body.email || '').trim().toLowerCase();
    if (email.length > 254 || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) throw new AppError(400, 'INVALID_EMAIL', 'Enter a valid email address.');
    const phone = String(req.body.phone || '').trim();
    if (!/^\+?[0-9\s().-]{7,24}$/.test(phone)) throw new AppError(400, 'INVALID_PHONE', 'Enter a valid phone number.');
    const password = String(req.body.password || '');
    if (password.length < 10 || password.length > 128) throw new AppError(400, 'WEAK_PASSWORD', 'Password must be at least 10 characters.');
    if (password !== String(req.body.confirmPassword || '')) throw new AppError(400, 'PASSWORD_MISMATCH', 'The passwords do not match.');

    const countryId = Number(req.body.countryId);
    const stateId = Number(req.body.stateId);
    const cityId = Number(req.body.cityId);
    const country = db.prepare('SELECT id FROM countries WHERE id=:id AND is_enabled=1').get({ id: countryId });
    const state = db.prepare('SELECT id FROM states WHERE id=:id AND country_id=:countryId AND is_enabled=1').get({ id: stateId, countryId });
    const city = db.prepare('SELECT id FROM cities WHERE id=:id AND state_id=:stateId AND is_enabled=1').get({ id: cityId, stateId });
    if (!country || !state || !city) throw new AppError(400, 'INVALID_LOCATION', 'Select a supported country, state and city.');

    const refCode = String(req.body.referralCode || '').trim().toUpperCase();
    let referrer = null;
    if (refCode) {
      referrer = db.prepare('SELECT id FROM users WHERE referral_code=:code AND status=\'active\'').get({ code: refCode });
      if (!referrer) throw new AppError(400, 'INVALID_REFERRAL', 'That referral code is not valid.');
    }
    const existing = db.prepare(`SELECT email, username FROM users WHERE email=:email COLLATE NOCASE OR username=:username COLLATE NOCASE`).get({ email, username });
    if (existing) throw new AppError(409, 'ACCOUNT_EXISTS', 'An account with this email or username already exists.');

    const duplicatePhone = db.prepare('SELECT id FROM users WHERE phone=:phone LIMIT 1').get({ phone: normalizePhone(phone) });
    const passwordHash = await hashPassword(password);
    const verificationToken = newToken();
    const tokenHash = hashToken(verificationToken);
    const referralCode = makeReferralCode(db);
    const createdAt = nowIso();
    let userId;
    db.transaction(() => {
      const insert = db.prepare(`INSERT INTO users
        (full_name, username, email, phone, password_hash, country_id, state_id, city_id, referral_code, referred_by_user_id, status, risk_status, created_at, updated_at)
        VALUES (:fullName, :username, :email, :phone, :passwordHash, :countryId, :stateId, :cityId, :referralCode, :referrerId, 'active', :riskStatus, :createdAt, :createdAt)`)
        .run({ fullName, username, email, phone: normalizePhone(phone), passwordHash, countryId, stateId, cityId, referralCode, referrerId: referrer?.id || null, riskStatus: duplicatePhone ? 'review' : 'clear', createdAt });
      userId = insert.lastInsertRowid;
      if (referrer) db.prepare(`INSERT INTO referral_relationships (referrer_user_id, referred_user_id, created_at) VALUES (:referrerId, :userId, :createdAt)`)
        .run({ referrerId: referrer.id, userId, createdAt });
      createSubscription(db, { userId, plan: getFreePlan(db), startsAt: createdAt });
      db.prepare(`INSERT INTO email_verifications (user_id, token_hash, expires_at, created_at) VALUES (:userId, :tokenHash, :expiresAt, :createdAt)`)
        .run({ userId, tokenHash, expiresAt: new Date(Date.now() + 24 * 60 * 60 * 1000).toISOString(), createdAt });
      if (duplicatePhone) {
        securityEvent(db, { userId, eventType: 'possible_duplicate_phone', severity: 'warning', ipAddress: safeIp(req), details: { reviewRequired: true } });
      }
    });

    const base = String(env.PUBLIC_BASE_URL || `http://localhost:${env.PORT || 3000}`).replace(/\/$/, '');
    const verificationUrl = `${base}/?verify=${encodeURIComponent(verificationToken)}`;
    try {
      await sendEmail({ to: email, ...verificationMessage(verificationUrl, fullName) }, env);
    } catch (error) {
      securityEvent(db, { userId, eventType: 'verification_email_failed', severity: 'high', ipAddress: safeIp(req), details: { reason: 'mail_delivery_failed' } });
      throw new AppError(503, 'EMAIL_DELIVERY_FAILED', 'Your account was created, but the verification message could not be delivered. Contact support or try resending verification later.');
    }
    res.status(201).json({ message: env.NODE_ENV === 'production' ? 'Account created. Check your email to verify your address.' : 'Account created. In local development, the verification link is printed in the server console.' });
  }));

  router.post('/verify-email', asyncRoute(async (req, res) => {
    const token = String(req.body.token || '');
    if (token.length < 20) throw new AppError(400, 'INVALID_TOKEN', 'Verification link is invalid or expired.');
    const record = db.prepare(`SELECT ev.*, u.email_verified_at FROM email_verifications ev JOIN users u ON u.id=ev.user_id
      WHERE ev.token_hash=:hash AND ev.used_at IS NULL AND ev.expires_at > :now`).get({ hash: hashToken(token), now: nowIso() });
    if (!record) throw new AppError(400, 'INVALID_TOKEN', 'Verification link is invalid or expired.');
    db.transaction(() => {
      db.prepare('UPDATE email_verifications SET used_at=:now WHERE id=:id').run({ now: nowIso(), id: record.id });
      db.prepare('UPDATE users SET email_verified_at=COALESCE(email_verified_at,:now), updated_at=:now WHERE id=:id').run({ now: nowIso(), id: record.user_id });
      sendNotification(db, { userId: record.user_id, category: 'account', title: 'Email verified', body: 'Your email address is verified. You can now use eligible platform features.' });
    });
    res.json({ message: 'Email verified. You can sign in now.' });
  }));

  router.post('/resend-verification', asyncRoute(async (req, res) => {
    requireMailConfigured(env);
    const email = String(req.body.email || '').trim().toLowerCase();
    if (email && email.length <= 254) {
      const user = db.prepare('SELECT id, full_name, email, email_verified_at FROM users WHERE email=:email COLLATE NOCASE').get({ email });
      if (user && !user.email_verified_at) {
        const token = newToken();
        db.prepare(`INSERT INTO email_verifications (user_id, token_hash, expires_at, created_at) VALUES (:userId,:hash,:expires,:createdAt)`)
          .run({ userId: user.id, hash: hashToken(token), expires: new Date(Date.now() + 86400000).toISOString(), createdAt: nowIso() });
        const base = String(env.PUBLIC_BASE_URL || `http://localhost:${env.PORT || 3000}`).replace(/\/$/, '');
        await sendEmail({ to: user.email, ...verificationMessage(`${base}/?verify=${encodeURIComponent(token)}`, user.full_name) }, env);
      }
    }
    res.json({ message: 'If the account needs verification, a new email has been sent.' });
  }));

  router.post('/login', requireSameOriginLogin, asyncRoute(async (req, res) => {
    res.set('Cache-Control', 'no-store');
    const email = String(req.body.email || '').trim().toLowerCase();
    const password = String(req.body.password || '');
    const user = email ? db.prepare('SELECT * FROM users WHERE email=:email COLLATE NOCASE').get({ email }) : null;
    const valid = user && await verifyPassword(password, user.password_hash);
    const ipAddress = safeIp(req);
    db.prepare(`INSERT INTO login_history (user_id, attempted_email_hash, success, ip_address, user_agent, created_at)
      VALUES (:userId, :emailHash, :success, :ip, :agent, :createdAt)`)
      .run({ userId: user?.id || null, emailHash: crypto.createHash('sha256').update(email).digest('hex'), success: valid ? 1 : 0, ip: ipAddress, agent: String(req.get('user-agent') || '').slice(0, 300), createdAt: nowIso() });
    if (!valid) {
      securityEvent(db, { userId: user?.id || null, eventType: 'login_failed', severity: 'warning', ipAddress, details: { accountKnown: Boolean(user) } });
      throw new AppError(401, 'LOGIN_FAILED', 'Email or password is incorrect.');
    }
    if (user.status !== 'active') {
      securityEvent(db, { userId: user.id, eventType: 'suspended_login_attempt', severity: 'high', ipAddress, details: {} });
      throw new AppError(403, 'ACCOUNT_INACTIVE', 'This account is not active. Contact support for assistance.');
    }
    if (!user.email_verified_at) throw new AppError(403, 'EMAIL_NOT_VERIFIED', 'Verify your email before signing in. Use “Resend verification” if needed.');
    await regenerateSession(req);
    req.session.userId = user.id;
    req.session.csrfToken = newToken();
    const lastLoginAt = nowIso();
    db.prepare('UPDATE users SET last_login_at=:now, updated_at=:now WHERE id=:id').run({ now: lastLoginAt, id: user.id });
    const membership = membershipSnapshot(ensureCurrentMembership(db, user.id));
    res.json({ user: publicUser(db, { ...user, last_login_at: lastLoginAt }), membership, csrfToken: req.session.csrfToken });
  }));

  router.post('/logout', requireAuth(db), asyncRoute(async (req, res) => {
    await destroySession(req);
    res.clearCookie('vestrix.sid');
    res.json({ message: 'Signed out.' });
  }));

  router.post('/request-password-reset', asyncRoute(async (req, res) => {
    requireMailConfigured(env);
    const email = String(req.body.email || '').trim().toLowerCase();
    const user = email ? db.prepare('SELECT id, email, full_name FROM users WHERE email=:email COLLATE NOCASE').get({ email }) : null;
    if (user) {
      const token = newToken();
      db.prepare(`INSERT INTO password_resets (user_id, token_hash, expires_at, created_at) VALUES (:id,:hash,:expires,:now)`)
        .run({ id: user.id, hash: hashToken(token), expires: new Date(Date.now() + 60 * 60 * 1000).toISOString(), now: nowIso() });
      const base = String(env.PUBLIC_BASE_URL || `http://localhost:${env.PORT || 3000}`).replace(/\/$/, '');
      try {
        await sendEmail({ to: user.email, ...passwordResetMessage(`${base}/?reset=${encodeURIComponent(token)}`, user.full_name) }, env);
      } catch {
        securityEvent(db, { userId: user.id, eventType: 'password_reset_email_failed', severity: 'high', ipAddress: safeIp(req), details: {} });
      }
    }
    res.json({ message: 'If the address belongs to an account, password reset instructions have been sent.' });
  }));

  router.post('/reset-password', asyncRoute(async (req, res) => {
    const token = String(req.body.token || '');
    const password = String(req.body.password || '');
    const confirm = String(req.body.confirmPassword || '');
    if (password.length < 10 || password.length > 128) throw new AppError(400, 'WEAK_PASSWORD', 'Password must be at least 10 characters.');
    if (password !== confirm) throw new AppError(400, 'PASSWORD_MISMATCH', 'The passwords do not match.');
    const reset = db.prepare(`SELECT * FROM password_resets WHERE token_hash=:hash AND used_at IS NULL AND expires_at > :now`).get({ hash: hashToken(token), now: nowIso() });
    if (!reset) throw new AppError(400, 'INVALID_TOKEN', 'Password reset link is invalid or expired.');
    const passwordHash = await hashPassword(password);
    db.transaction(() => {
      db.prepare('UPDATE users SET password_hash=:hash, updated_at=:now WHERE id=:id').run({ hash: passwordHash, now: nowIso(), id: reset.user_id });
      db.prepare('UPDATE password_resets SET used_at=:now WHERE id=:id').run({ now: nowIso(), id: reset.id });
      const sessions = db.prepare('SELECT sid, session_json FROM sessions').all();
      for (const session of sessions) {
        let data;
        try { data = JSON.parse(session.session_json); } catch { continue; }
        if (Number(data.userId) === Number(reset.user_id)) db.prepare('DELETE FROM sessions WHERE sid=:sid').run({ sid: session.sid });
      }
      sendNotification(db, { userId: reset.user_id, category: 'security', title: 'Password changed', body: 'Your password was changed. If this was not you, contact support immediately.' });
    });
    res.json({ message: 'Password updated. Sign in with your new password.' });
  }));

  router.get('/login-history', requireAuth(db), (req, res) => {
    const rows = db.prepare(`SELECT success, ip_address, user_agent, created_at FROM login_history WHERE user_id=:id ORDER BY created_at DESC LIMIT 20`).all({ id: req.user.id });
    res.json({ items: rows.map((row) => ({ success: Boolean(row.success), ipAddress: row.ip_address, userAgent: row.user_agent, createdAt: row.created_at })) });
  });

  return router;
}

function normalizePhone(phone) {
  return phone.replace(/[\s().-]/g, '');
}

function makeReferralCode(db) {
  for (let attempt = 0; attempt < 5; attempt += 1) {
    const code = `VX${crypto.randomBytes(4).toString('hex').toUpperCase()}`;
    if (!db.prepare('SELECT id FROM users WHERE referral_code=:code').get({ code })) return code;
  }
  return newReference('VX').replace(/-/g, '').slice(0, 14);
}

function requireMailConfigured(env) {
  if (env.NODE_ENV === 'production' && !hasSmtp(env)) throw new AppError(503, 'EMAIL_NOT_CONFIGURED', 'Registration and account recovery are unavailable until a verified SMTP provider is configured.');
}

function regenerateSession(req) {
  return new Promise((resolve, reject) => req.session.regenerate((error) => error ? reject(error) : resolve()));
}
function destroySession(req) {
  return new Promise((resolve, reject) => req.session.destroy((error) => error ? reject(error) : resolve()));
}

module.exports = { makeAuthRouter };
