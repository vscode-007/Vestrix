const { AppError } = require('../lib/helpers');

function publicBaseUrl(env = {}) {
  const value = String(env.PUBLIC_BASE_URL || '').trim();
  if (!value) throw new AppError(503, 'PUBLIC_BASE_URL_REQUIRED', 'Set PUBLIC_BASE_URL to the canonical public site URL before using OPay checkout.');
  let url;
  try { url = new URL(value); } catch { throw new AppError(503, 'PUBLIC_BASE_URL_INVALID', 'Set PUBLIC_BASE_URL to the canonical public site URL before using OPay checkout.'); }
  if (!['http:', 'https:'].includes(url.protocol) || url.username || url.password || url.search || url.hash || !['', '/'].includes(url.pathname)) {
    throw new AppError(503, 'PUBLIC_BASE_URL_INVALID', 'PUBLIC_BASE_URL must be a public HTTP(S) origin with no path, query or credentials.');
  }
  if (env.NODE_ENV === 'production' && url.protocol !== 'https:') {
    throw new AppError(503, 'PUBLIC_BASE_URL_HTTPS_REQUIRED', 'Production OPay callbacks and customer returns require an HTTPS PUBLIC_BASE_URL.');
  }
  return url.origin;
}

function opayUrls(env, reference) {
  const base = publicBaseUrl(env);
  const url = new URL(base);
  const local = ['localhost', '127.0.0.1', '::1', '[::1]'].includes(url.hostname.toLowerCase());
  if (url.protocol !== 'https:' || local) {
    throw new AppError(503, 'OPAY_PUBLIC_URL_REQUIRED', 'Set PUBLIC_BASE_URL to a public HTTPS origin before creating OPay checkout.');
  }
  const encodedReference = encodeURIComponent(String(reference));
  const returnUrl = `${base}/api/payments/opay/return?reference=${encodedReference}`;
  const cancelUrl = `${base}/api/payments/opay/return?reference=${encodedReference}&outcome=cancelled`;
  return { callbackUrl: `${base}/api/webhooks/opay`, returnUrl, cancelUrl, publicBaseUrl: base };
}

function publicUrlHealth(env = {}) {
  try {
    const base = publicBaseUrl(env);
    const url = new URL(base);
    const local = url.hostname === 'localhost' || url.hostname === '127.0.0.1' || url.hostname === '::1';
    return { baseUrl: base, https: url.protocol === 'https:', externallyReachableConfigured: url.protocol === 'https:' && !local };
  } catch {
    return { baseUrl: null, https: false, externallyReachableConfigured: false };
  }
}

module.exports = { opayUrls, publicBaseUrl, publicUrlHealth };
