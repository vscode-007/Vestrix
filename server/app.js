const path = require('node:path');
const crypto = require('node:crypto');
const express = require('express');
const session = require('express-session');
const helmet = require('helmet');
const { rateLimit } = require('express-rate-limit');
const { SqliteSessionStore } = require('./lib/session-store');
const { getSetting, AppError, asyncRoute, safeText, safeIp } = require('./lib/helpers');
const { makeAuthRouter } = require('./routes/auth');
const { makeUserRouter } = require('./routes/user');
const { makeAdminRouter } = require('./routes/admin');
const { makePaymentRouter } = require('./routes/payments');
const { requireAuth } = require('./middleware');
const { ensureCurrentMembership } = require('./services/memberships');
const { decryptJson } = require('./lib/crypto');

function createApp({ db, env = process.env, encryptionKey }) {
  if (!db) throw new Error('createApp requires a database adapter.');
  const app = express();
  const isProduction = env.NODE_ENV === 'production';
  // Arena and similar preview hosts embed the app cross-site over HTTPS. Their
  // browser requests need a secure, partitioned session cookie; plain local
  // development without the HTTPS-proxy configuration remains HTTP-compatible.
  const secureSessionCookies = isProduction || env.TRUST_PROXY === '1';
  let publicBaseUrl = null;
  try { publicBaseUrl = new URL(String(env.PUBLIC_BASE_URL || '')); } catch { /* optional outside hosted checkout setups */ }
  const canonicalHttpsProxy = env.TRUST_PROXY === '1' && publicBaseUrl?.protocol === 'https:';
  app.disable('x-powered-by');
  app.set('trust proxy', env.TRUST_PROXY === '1' ? 1 : false);
  if (canonicalHttpsProxy) {
    // TLS may terminate before the app and some preview proxies omit forwarding
    // headers. The configured canonical HTTPS origin is authoritative here.
    app.use((req, res, next) => {
      req.headers['x-forwarded-proto'] = 'https';
      req.headers['x-forwarded-host'] ||= publicBaseUrl.host;
      next();
    });
  }

  app.use(helmet({
    contentSecurityPolicy: {
      directives: {
        defaultSrc: ["'self'"],
        baseUri: ["'self'"],
        formAction: ["'self'"],
        frameAncestors: ["'self'"],
        objectSrc: ["'none'"],
        scriptSrc: ["'self'"],
        styleSrc: ["'self'", "'unsafe-inline'"],
        imgSrc: ["'self'", 'data:', 'blob:'],
        fontSrc: ["'self'", 'data:'],
        connectSrc: ["'self'"],
        upgradeInsecureRequests: isProduction ? [] : null,
      },
    },
    crossOriginEmbedderPolicy: false,
    referrerPolicy: { policy: 'strict-origin-when-cross-origin' },
  }));
  app.use(express.json({ limit: '1mb', strict: true }));
  app.use(express.urlencoded({ extended: false, limit: '16kb' }));
  app.use(session({
    name: 'vestrix.sid',
    secret: env.SESSION_SECRET || 'development-session-secret-change-me',
    store: new SqliteSessionStore(db),
    resave: false,
    saveUninitialized: false,
    // Avoid stale in-flight anonymous responses overwriting the regenerated
    // authentication cookie after login. Session cookies have a 24-hour lifetime.
    rolling: false,
    cookie: {
      httpOnly: true,
      sameSite: secureSessionCookies ? 'none' : 'lax',
      secure: secureSessionCookies,
      partitioned: secureSessionCookies,
      maxAge: 24 * 60 * 60 * 1000,
      path: '/',
    },
  }));
  const apiLimiter = rateLimit({ windowMs: 15 * 60 * 1000, limit: 300, standardHeaders: 'draft-7', legacyHeaders: false, message: { error: { code: 'RATE_LIMITED', message: 'Too many requests. Please try again shortly.' } } });
  const authLimiter = rateLimit({ windowMs: 15 * 60 * 1000, limit: 12, standardHeaders: 'draft-7', legacyHeaders: false, message: { error: { code: 'AUTH_RATE_LIMITED', message: 'Too many account requests. Please wait before trying again.' } } });
  app.use('/api', apiLimiter);

  app.use('/api', (req, res, next) => {
    // Provider payment notifications must settle or fail closed even while member writes are paused.
    if (req.method === 'POST' && req.path === '/webhooks/opay') return next();
    const maintenance = getSetting(db, 'maintenance_mode', false);
    if (!maintenance || !['POST', 'PUT', 'PATCH', 'DELETE'].includes(req.method)) return next();
    if (req.path.startsWith('/auth/')) return next();
    const userId = req.session?.userId;
    const user = userId ? db.prepare('SELECT admin_role_id FROM users WHERE id=:id AND status=\'active\'').get({ id: userId }) : null;
    const role = user?.admin_role_id ? db.prepare('SELECT permissions_json FROM admin_roles WHERE id=:id').get({ id: user.admin_role_id }) : null;
    const permissions = role ? JSON.parse(role.permissions_json || '[]') : [];
    if (permissions.includes('*')) return next();
    return next(new AppError(503, 'MAINTENANCE', 'This action is temporarily unavailable while maintenance mode is enabled.'));
  });

  const csrf = require('./middleware').csrfProtection;
  app.use('/api', csrf);
  app.get('/api/health', (req, res) => res.json({ status: 'ok', timestamp: new Date().toISOString(), database: 'sqlite' }));
  app.get('/api/locations/countries', (req, res) => {
    const items = db.prepare('SELECT id,code,name FROM countries WHERE is_enabled=1 ORDER BY name').all();
    res.json({ items });
  });
  app.get('/api/locations/states', (req, res) => {
    const countryId = Number(req.query.countryId);
    if (!countryId) return res.json({ items: [] });
    const items = db.prepare('SELECT id,country_id,name FROM states WHERE country_id=:id AND is_enabled=1 ORDER BY name').all({ id: countryId });
    res.json({ items });
  });
  app.get('/api/locations/cities', (req, res) => {
    const stateId = Number(req.query.stateId);
    if (!stateId) return res.json({ items: [] });
    const items = db.prepare('SELECT id,state_id,name FROM cities WHERE state_id=:id AND is_enabled=1 ORDER BY name').all({ id: stateId });
    res.json({ items });
  });
  app.get('/api/public-config', (req, res) => {
    res.json({
      name: getSetting(db, 'platform_name', 'Vestrix'),
      supportEmail: getSetting(db, 'support_email', ''),
      currencies: db.prepare('SELECT code,name,minor_unit,is_crypto FROM currencies WHERE is_active=1 ORDER BY is_crypto,code').all(),
      features: { taskSubmissions: getSetting(db, 'task_submissions_enabled', true), investments: getSetting(db, 'investments_enabled', true), miningPurchases: getSetting(db, 'mining_purchases_enabled', false) },
    });
  });

  app.post('/api/analytics/event', asyncRoute(async (req, res) => {
    const page = String(req.body.path || '/').slice(0, 180);
    if (!page.startsWith('/') || page.startsWith('//')) throw new AppError(400, 'INVALID_PATH', 'Page path is invalid.');
    const userAgent = String(req.get('user-agent') || '').slice(0, 300);
    const isBot = /bot|crawler|spider|curl|wget|headless/i.test(userAgent);
    let referrerDomain = null;
    if (req.body.referrer) { try { referrerDomain = new URL(String(req.body.referrer)).hostname.slice(0, 160); } catch { referrerDomain = null; } }
    const sessionHash = crypto.createHash('sha256').update(`${req.sessionID}:${env.SESSION_SECRET || 'dev'}`).digest('hex');
    db.prepare(`INSERT INTO traffic_events (user_id,session_hash,path,referrer_domain,device_type,is_bot,created_at) VALUES (:userId,:sessionHash,:path,:referrer,:device,:bot,:now)`)
      .run({ userId: req.session?.userId || null, sessionHash, path: page, referrer: referrerDomain, device: /mobile|android|iphone/i.test(userAgent) ? 'mobile' : /tablet|ipad/i.test(userAgent) ? 'tablet' : 'desktop', bot: isBot ? 1 : 0, now: new Date().toISOString() });
    res.status(202).json({ recorded: true });
  }));

  app.use('/api', makePaymentRouter({ db, encryptionKey }));
  app.use('/api/auth', authLimiter, makeAuthRouter({ db, env }));
  app.use('/api/admin', makeAdminRouter({ db, encryptionKey, env }));
  app.use('/api', makeUserRouter({ db, env, encryptionKey }));

  app.get('/api/payment-options', requireAuth(db), (req, res) => {
    const networks = db.prepare(`SELECT n.id,n.currency_code,n.name,n.network_code,n.minimum_deposit_minor,n.minimum_withdrawal_minor,n.fee_minor,a.id AS address_id,a.address,a.label
      FROM crypto_networks n LEFT JOIN crypto_wallet_addresses a ON a.network_id=n.id AND a.is_active=1 AND a.archived_at IS NULL
      WHERE n.is_active=1 ORDER BY n.currency_code,n.name`).all();
    const gateways = db.prepare("SELECT id,slug,name,provider_type,configuration_enc,minimum_minor,maximum_minor FROM payment_gateways WHERE archived_at IS NULL AND is_active=1 AND adapter_status='tested' ORDER BY name")
      .all().map((gateway) => {
        let currency=null;
        if(gateway.slug==='opay'&&gateway.configuration_enc){try{currency=decryptJson(gateway.configuration_enc,encryptionKey)?.currency||'NGN';}catch{currency=null;}}
        return {id:gateway.id,slug:gateway.slug,name:gateway.name,providerType:gateway.provider_type,currency,minimumMinor:Number(gateway.minimum_minor),maximumMinor:gateway.maximum_minor==null?null:Number(gateway.maximum_minor)};
      });
    res.json({ gateways, networks, minimumManualDepositUsdMinor: Number(getSetting(db, 'minimum_manual_deposit_usd_minor', 500)), note: 'On-chain deposit monitoring and withdrawal signing are not connected; crypto addresses are informational until a tested custody or provider adapter is configured.' });
  });

  app.use(express.static(path.join(__dirname, '..', 'public'), { index: false, maxAge: isProduction ? '1h' : 0, etag: true }));
  app.get('*', (req, res, next) => {
    if (req.path.startsWith('/api/')) return next(new AppError(404, 'NOT_FOUND', 'API endpoint not found.'));
    return res.sendFile(path.join(__dirname, '..', 'public', 'index.html'));
  });

  app.use((err, req, res, next) => {
    if (res.headersSent) return next(err);
    const status = Number(err.status || err.statusCode) || 500;
    if (status >= 500) console.error(`[error] ${req.method} ${req.path}`, err.message);
    const code = err.code || (status === 404 ? 'NOT_FOUND' : 'INTERNAL_ERROR');
    const message = status >= 500 && !err.code ? 'An unexpected server error occurred.' : String(err.message || 'Request failed.');
    const body = { error: { code, message } };
    if (err.details !== undefined) body.error.details = err.details;
    if (status === 400 && err.type === 'entity.too.large') body.error.message = 'Request body exceeds the allowed size.';
    return res.status(status).json(body);
  });

  return app;
}

module.exports = { createApp };
