const crypto = require('node:crypto');

class AppError extends Error {
  constructor(status, code, message, details) {
    super(message);
    this.status = status;
    this.code = code;
    this.details = details;
  }
}

function asyncRoute(handler) {
  return (req, res, next) => Promise.resolve(handler(req, res, next)).catch(next);
}

function nowIso() {
  return new Date().toISOString();
}

function newReference(prefix = 'VX') {
  const entropy = crypto.randomBytes(6).toString('hex').toUpperCase();
  return `${prefix}-${Date.now().toString(36).toUpperCase()}-${entropy}`;
}

function newToken() {
  return crypto.randomBytes(32).toString('base64url');
}

function hashToken(token) {
  return crypto.createHash('sha256').update(String(token)).digest('hex');
}

function parseJson(value, fallback) {
  try {
    return value == null ? fallback : JSON.parse(value);
  } catch {
    return fallback;
  }
}

function getSetting(db, key, fallback = null) {
  const row = db.prepare('SELECT value_json FROM settings WHERE key = :key').get({ key });
  return row ? parseJson(row.value_json, fallback) : fallback;
}

function setSetting(db, key, value, actorUserId = null) {
  db.prepare(`INSERT INTO settings (key, value_json, updated_by, updated_at)
    VALUES (:key, :value, :actor, :updatedAt)
    ON CONFLICT(key) DO UPDATE SET value_json=excluded.value_json, updated_by=excluded.updated_by, updated_at=excluded.updated_at`)
    .run({ key, value: JSON.stringify(value), actor: actorUserId, updatedAt: nowIso() });
}

function toMinor(value, decimals = 2) {
  const text = String(value ?? '').trim();
  if (!/^\d+(?:\.\d+)?$/.test(text)) throw new AppError(400, 'INVALID_AMOUNT', 'Enter a valid positive amount.');
  const [whole, fraction = ''] = text.split('.');
  if (fraction.length > decimals) throw new AppError(400, 'INVALID_PRECISION', `This currency supports up to ${decimals} decimal places.`);
  const scale = 10 ** decimals;
  const minor = Number(whole) * scale + Number((fraction + '0'.repeat(decimals)).slice(0, decimals) || 0);
  if (!Number.isSafeInteger(minor) || minor <= 0) throw new AppError(400, 'INVALID_AMOUNT', 'The amount must be greater than zero and within the supported range.');
  return minor;
}

function asInteger(value, { min = 0, max = Number.MAX_SAFE_INTEGER, field = 'value' } = {}) {
  const number = Number(value);
  if (!Number.isSafeInteger(number) || number < min || number > max) {
    throw new AppError(400, 'INVALID_INPUT', `${field} must be a whole number between ${min} and ${max}.`);
  }
  return number;
}

function safeText(value, { max = 2000, min = 1, field = 'value', allowEmpty = false } = {}) {
  if (typeof value !== 'string') throw new AppError(400, 'INVALID_INPUT', `${field} is required.`);
  const clean = value.trim();
  if ((!allowEmpty && clean.length < min) || clean.length > max) {
    const requirement = allowEmpty ? `at most ${max}` : `between ${min} and ${max}`;
    throw new AppError(400, 'INVALID_INPUT', `${field} must contain ${requirement} characters.`);
  }
  return clean;
}

function validHttpUrl(value, field = 'URL', { optional = false } = {}) {
  if (value == null || value === '') {
    if (optional) return null;
    throw new AppError(400, 'INVALID_URL', `${field} is required.`);
  }
  let url;
  try { url = new URL(String(value)); } catch { throw new AppError(400, 'INVALID_URL', `${field} must be a valid web URL.`); }
  if (!['http:', 'https:'].includes(url.protocol) || url.username || url.password) {
    throw new AppError(400, 'INVALID_URL', `${field} must use http or https and cannot contain credentials.`);
  }
  return url.toString();
}

function formatMinor(amount, currency = 'USD', decimals = 2) {
  const number = Number(amount || 0) / (10 ** decimals);
  return new Intl.NumberFormat('en-US', { style: 'currency', currency, minimumFractionDigits: decimals, maximumFractionDigits: decimals }).format(number);
}

function audit(db, { actorUserId = null, action, entityType, entityId = null, before = null, after = null, ipAddress = null }) {
  db.prepare(`INSERT INTO audit_logs (actor_user_id, action, entity_type, entity_id, before_json, after_json, ip_address, created_at)
    VALUES (:actor, :action, :entityType, :entityId, :before, :after, :ip, :createdAt)`)
    .run({ actor: actorUserId, action, entityType, entityId: entityId == null ? null : String(entityId), before: before == null ? null : JSON.stringify(before), after: after == null ? null : JSON.stringify(after), ip: ipAddress, createdAt: nowIso() });
}

function securityEvent(db, { userId = null, eventType, severity = 'warning', ipAddress = null, details = {} }) {
  db.prepare(`INSERT INTO security_events (user_id, event_type, severity, ip_address, details_json, created_at)
    VALUES (:userId, :eventType, :severity, :ip, :details, :createdAt)`)
    .run({ userId, eventType, severity, ip: ipAddress, details: JSON.stringify(details), createdAt: nowIso() });
}

function sendNotification(db, { userId = null, category, title, body, link = null }) {
  db.prepare(`INSERT INTO notifications (user_id, category, title, body, link, created_at)
    VALUES (:userId, :category, :title, :body, :link, :createdAt)`)
    .run({ userId, category, title, body, link, createdAt: nowIso() });
}

function publicUser(db, user) {
  if (!user) return null;
  const location = db.prepare(`SELECT c.name AS country, s.name AS state, ci.name AS city
    FROM users u LEFT JOIN countries c ON c.id=u.country_id
    LEFT JOIN states s ON s.id=u.state_id LEFT JOIN cities ci ON ci.id=u.city_id WHERE u.id=:id`).get({ id: user.id });
  const role = user.admin_role_id ? db.prepare('SELECT slug, name, permissions_json FROM admin_roles WHERE id=:id').get({ id: user.admin_role_id }) : null;
  return {
    id: user.id,
    fullName: user.full_name,
    username: user.username,
    email: user.email,
    phone: user.phone,
    referralCode: user.referral_code,
    status: user.status,
    emailVerified: Boolean(user.email_verified_at),
    kycStatus: user.kyc_status,
    role: role?.slug || 'user',
    roleName: role?.name || 'Member',
    permissions: role ? parseJson(role.permissions_json, []) : [],
    location: location ? { country: location.country, state: location.state, city: location.city } : null,
    createdAt: user.created_at,
    lastLoginAt: user.last_login_at,
  };
}

function safeIp(req) {
  const value = req.ip || req.socket?.remoteAddress || '';
  return String(value).replace(/[^a-f0-9:.]/gi, '').slice(0, 64) || null;
}

module.exports = { AppError, asyncRoute, nowIso, newReference, newToken, hashToken, parseJson, getSetting, setSetting, toMinor, asInteger, safeText, validHttpUrl, formatMinor, audit, securityEvent, sendNotification, publicUser, safeIp };
