const crypto = require('node:crypto');
const { AppError, parseJson } = require('./lib/helpers');

function csrfProtection(req, res, next) {
  if (['GET', 'HEAD', 'OPTIONS'].includes(req.method)) return next();
  // OPay cannot provide this app's browser CSRF token; the endpoint verifies OPay's signed payload.
  if (req.method === 'POST' && req.path === '/webhooks/opay') return next();
  // Sign-in has its own Fetch Metadata / Origin check and must work before a
  // session-bound CSRF token is available. All other writes stay token-protected.
  if (req.method === 'POST' && req.path === '/auth/login') return next();
  const expected = req.session?.csrfToken;
  const supplied = req.get('x-csrf-token');
  if (!expected || !supplied) return next(new AppError(403, 'CSRF_INVALID', 'Your security token expired. Refresh the page and try again.'));
  const left = Buffer.from(String(expected));
  const right = Buffer.from(String(supplied));
  if (left.length !== right.length || !crypto.timingSafeEqual(left, right)) {
    return next(new AppError(403, 'CSRF_INVALID', 'Your security token expired. Refresh the page and try again.'));
  }
  return next();
}

function isSameOriginLoginRequest(req) {
  const fetchSite = String(req.get('sec-fetch-site') || '').toLowerCase();
  if (fetchSite) return fetchSite === 'same-origin' || fetchSite === 'none';

  const origin = req.get('origin');
  if (!origin) return true; // Non-browser clients do not send Fetch Metadata or Origin.
  try {
    const originUrl = new URL(origin);
    const forwardedHost = String(req.get('x-forwarded-host') || '').split(',')[0].trim();
    const requestHost = forwardedHost || req.get('host');
    if (!requestHost) return false;
    return originUrl.origin === new URL(`${req.protocol}://${requestHost}`).origin;
  } catch {
    return false;
  }
}

function requireSameOriginLogin(req, res, next) {
  if (!isSameOriginLoginRequest(req)) {
    return next(new AppError(403, 'CROSS_SITE_LOGIN', 'Sign-in requests must come from this site. Reload the page and try again.'));
  }
  return next();
}

function requireAuth(db) {
  return (req, res, next) => {
    const userId = req.session?.userId;
    if (!userId) return next(new AppError(401, 'AUTH_REQUIRED', 'Sign in to continue.'));
    const user = db.prepare('SELECT * FROM users WHERE id=:id').get({ id: userId });
    if (!user || user.status !== 'active') {
      req.session.destroy(() => {});
      return next(new AppError(401, 'ACCOUNT_INACTIVE', 'This account is not active. Contact support for assistance.'));
    }
    req.user = user;
    req.userPermissions = [];
    if (user.admin_role_id) {
      const role = db.prepare('SELECT permissions_json FROM admin_roles WHERE id=:id').get({ id: user.admin_role_id });
      req.userPermissions = parseJson(role?.permissions_json, []);
    }
    return next();
  };
}

function requireVerified(req, res, next) {
  if (!req.user?.email_verified_at) return next(new AppError(403, 'EMAIL_NOT_VERIFIED', 'Verify your email address to use this feature.'));
  return next();
}

function requirePermission(permission) {
  return (req, res, next) => {
    const permissions = req.userPermissions || [];
    if (!permissions.includes('*') && !permissions.includes(permission)) {
      return next(new AppError(403, 'PERMISSION_DENIED', 'Your administrator role does not permit this action.'));
    }
    return next();
  };
}

function requireAnyPermission(...permissions) {
  return (req, res, next) => {
    const granted = req.userPermissions || [];
    if (granted.includes('*') || permissions.some((permission) => granted.includes(permission))) return next();
    return next(new AppError(403, 'PERMISSION_DENIED', 'Your administrator role does not permit this action.'));
  };
}

function maintenanceGuard(db) {
  return (req, res, next) => {
    if (!['POST', 'PUT', 'PATCH', 'DELETE'].includes(req.method)) return next();
    const enabled = db.prepare('SELECT value_json FROM settings WHERE key=\'maintenance_mode\'').get();
    if (!enabled || enabled.value_json !== 'true') return next();
    const permissions = req.userPermissions || [];
    if (permissions.includes('*')) return next();
    return next(new AppError(503, 'MAINTENANCE', 'This action is temporarily unavailable while maintenance mode is enabled.'));
  };
}

module.exports = { csrfProtection, requireAuth, requireSameOriginLogin, requireVerified, requirePermission, requireAnyPermission, maintenanceGuard };
