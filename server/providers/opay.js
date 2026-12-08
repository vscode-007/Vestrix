const crypto = require('node:crypto');
const { AppError } = require('../lib/helpers');

const ENDPOINTS = Object.freeze({
  sandbox: 'https://testapi.opaycheckout.com/api/v1/international',
  production: 'https://liveapi.opaycheckout.com/api/v1/international',
});
const PAY_METHODS_BY_CURRENCY = Object.freeze({
  NGN: Object.freeze([
    'BankAccount', 'BankTransfer', 'BankUssd', 'OpayWalletNg',
    'BankCard', 'OpayWalletNgQR', 'ReferenceCode',
  ]),
  USD: Object.freeze(['BankCard']),
});
const PAY_METHODS = Object.freeze([...new Set(Object.values(PAY_METHODS_BY_CURRENCY).flat())]);
const CASHIER_CREATE_SUCCESS_CODE = '00000';
const PAYMENT_STATUS_SUCCESS_CODE = '00';
const CREATE_REJECTION_CODES = new Set(['02000', '02001', '02002', '02003', '02007']);
const NOT_FOUND_CODES = new Set(['00012', '02812', '00012/02812']);
const REQUEST_TIMEOUT_MS = 12000;

function normalizeOpayCredentials(input) {
  if (!input || typeof input !== 'object' || Array.isArray(input)) {
    throw new AppError(400, 'OPAY_CONFIG_INVALID', 'OPay credentials are required.');
  }
  const environment = String(input.environment || 'sandbox').trim().toLowerCase();
  if (!['sandbox', 'production'].includes(environment)) {
    throw new AppError(400, 'OPAY_ENVIRONMENT_INVALID', 'Choose OPay Sandbox or Production.');
  }
  const merchantId = String(input.merchantId || '').trim();
  const publicKey = String(input.publicKey || '').trim();
  const secretKey = String(input.secretKey || '').trim();
  const displayName = String(input.displayName ?? input.merchantName ?? 'Vestrix').trim();
  if (!/^[A-Za-z0-9_-]{6,64}$/.test(merchantId)) {
    throw new AppError(400, 'OPAY_MERCHANT_ID_INVALID', 'Enter the OPay merchant ID from your merchant dashboard.');
  }
  if (publicKey.length < 4 || publicKey.length > 512 || /\s/.test(publicKey)) {
    throw new AppError(400, 'OPAY_PUBLIC_KEY_INVALID', 'Enter a valid OPay public key.');
  }
  if (secretKey.length < 8 || secretKey.length > 1024) {
    throw new AppError(400, 'OPAY_SECRET_KEY_INVALID', 'Enter a valid OPay private/secret key.');
  }
  if (displayName.length > 100 || (displayName && displayName.length < 2)) {
    throw new AppError(400, 'OPAY_DISPLAY_NAME_INVALID', 'Merchant display name must be blank or between 2 and 100 characters.');
  }
  const country = String(input.country || 'NG').trim().toUpperCase();
  if (country !== 'NG') {
    throw new AppError(400, 'OPAY_COUNTRY_UNSUPPORTED', 'This OPay integration is configured for Nigeria (NG).');
  }
  const currency = String(input.currency || 'NGN').trim().toUpperCase();
  if (!Object.hasOwn(PAY_METHODS_BY_CURRENCY, currency)) {
    throw new AppError(400, 'OPAY_CURRENCY_UNSUPPORTED', 'Choose NGN or USD for Nigeria OPay checkout.');
  }
  const requestedPayMethod = String(input.payMethod || '').trim();
  if (requestedPayMethod && requestedPayMethod !== 'all' && !PAY_METHODS_BY_CURRENCY[currency].includes(requestedPayMethod)) {
    throw new AppError(400, 'OPAY_PAY_METHOD_INVALID', `Choose a payment method supported for OPay Nigeria ${currency}, or leave it set to all methods.`);
  }
  const expireAt = Number(input.expireAt ?? 30);
  if (!Number.isSafeInteger(expireAt) || expireAt < 1 || expireAt > 1440) {
    throw new AppError(400, 'OPAY_EXPIRY_INVALID', 'Payment expiry must be a whole number from 1 to 1440 minutes.');
  }
  return {
    environment,
    merchantId,
    publicKey,
    secretKey,
    displayName,
    country,
    currency,
    payMethod: requestedPayMethod && requestedPayMethod !== 'all' ? requestedPayMethod : null,
    expireAt,
  };
}

function endpointFor(credentials, path) {
  const base = ENDPOINTS[credentials.environment];
  if (!base) throw new AppError(400, 'OPAY_ENVIRONMENT_INVALID', 'OPay environment is not supported.');
  return `${base}${path}`;
}

function sortJsonKeys(value) {
  if (Array.isArray(value)) return value.map(sortJsonKeys);
  if (!value || typeof value !== 'object') return value;
  return Object.fromEntries(Object.keys(value).sort().map((key) => [key, sortJsonKeys(value[key])]));
}

function apiSignature(payload, secretKey) {
  const canonicalJson = JSON.stringify(sortJsonKeys(payload));
  return crypto.createHmac('sha512', secretKey).update(canonicalJson, 'utf8').digest('hex');
}

function normalizeRefunded(value) {
  if (value === true || (typeof value === 'string' && ['true', 't'].includes(value.toLowerCase()))) return true;
  if (value === false || (typeof value === 'string' && ['false', 'f'].includes(value.toLowerCase()))) return false;
  return null;
}

function normalizeBoolean(value) {
  if (value === true || (typeof value === 'string' && value.toLowerCase() === 'true')) return true;
  if (value === false || (typeof value === 'string' && value.toLowerCase() === 'false')) return false;
  return null;
}

function callbackSignatureInput(payload) {
  const refunded = normalizeRefunded(payload.refunded) ? 't' : 'f';
  const timestamp = String(payload.timestamp ?? '');
  const transactionId = String(payload.transactionId ?? payload.transactionID ?? '');
  return `{Amount:"${payload.amount}",Currency:"${payload.currency}",Reference:"${payload.reference}",Refunded:${refunded},Status:"${payload.status}",Timestamp:"${timestamp}",Token:"${payload.token ?? ''}",TransactionID:"${transactionId}"}`;
}

function callbackSignature(payload, secretKey) {
  return crypto.createHmac('sha3-512', secretKey)
    .update(callbackSignatureInput(payload), 'utf8')
    .digest('hex');
}

function validCallbackPayload(event) {
  const payload = event?.payload;
  if (!payload || typeof payload !== 'object' || Array.isArray(payload) || event.type !== 'transaction-status') return false;
  if (typeof event.sha512 !== 'string' || !/^[a-f0-9]{128}$/i.test(event.sha512)) return false;
  if (typeof payload.reference !== 'string' || !/^[A-Za-z0-9_-]{6,100}$/.test(payload.reference)) return false;
  if (!/^\d{1,15}$/.test(String(payload.amount ?? ''))) return false;
  if (typeof payload.currency !== 'string' || !/^[A-Z]{3}$/i.test(payload.currency)) return false;
  if (typeof payload.status !== 'string' || !/^[A-Z_]{2,32}$/i.test(payload.status)) return false;
  const timestamp = String(payload.timestamp ?? '');
  if (timestamp.length < 1 || timestamp.length > 64 || /[\r\n"\\]/.test(timestamp)) return false;
  if (normalizeRefunded(payload.refunded) == null) return false;
  if (payload.token != null && (typeof payload.token !== 'string' || payload.token.length > 128 || /[\r\n"\\]/.test(payload.token))) return false;
  const transactionId = payload.transactionId ?? payload.transactionID;
  if (transactionId != null && (typeof transactionId !== 'string' || !/^[A-Za-z0-9_-]{1,128}$/.test(transactionId))) return false;
  if (/[\r\n"\\]/.test(payload.reference) || /[\r\n"\\]/.test(payload.currency) || /[\r\n"\\]/.test(payload.status)) return false;
  if (payload.country != null && (typeof payload.country !== 'string' || !/^[A-Z]{2}$/i.test(payload.country))) return false;
  return true;
}

function verifyCallback(event, secretKey) {
  if (!validCallbackPayload(event)) return false;
  const expected = Buffer.from(callbackSignature(event.payload, secretKey), 'hex');
  const supplied = Buffer.from(event.sha512, 'hex');
  return expected.length === supplied.length && crypto.timingSafeEqual(expected, supplied);
}

function responseCode(body) {
  const code = body?.code ?? body?.statusCode ?? body?.data?.code ?? body?.data?.statusCode;
  return code == null ? '' : String(code);
}

async function parseResponse(response, action) {
  let body;
  try {
    body = await response.json();
  } catch {
    throw new AppError(502, 'OPAY_BAD_RESPONSE', `OPay returned an unreadable response while ${action}.`);
  }
  if (!body || typeof body !== 'object' || Array.isArray(body)) {
    throw new AppError(502, 'OPAY_BAD_RESPONSE', `OPay returned an invalid response while ${action}.`);
  }
  return body;
}

async function postJson(fetchImpl, url, body, headers, action) {
  let response;
  try {
    response = await fetchImpl(url, {
      method: 'POST',
      headers: { Accept: 'application/json', 'Content-Type': 'application/json', ...headers },
      body: JSON.stringify(body),
      signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
    });
  } catch {
    throw new AppError(502, 'OPAY_UNAVAILABLE', `Could not reach OPay while ${action}. Try again shortly.`);
  }
  const parsed = await parseResponse(response, action);
  return { response, body: parsed, code: responseCode(parsed) };
}

function apiError(code, action) {
  if (NOT_FOUND_CODES.has(code)) {
    return new AppError(404, 'OPAY_ORDER_NOT_FOUND', 'OPay could not find this payment reference.');
  }
  const suffix = code ? ` (provider code ${code})` : '';
  return new AppError(502, 'OPAY_API_REJECTED', `OPay rejected the ${action} request${suffix}.`);
}

function isCashierCreateSuccess(code) {
  return String(code || '') === CASHIER_CREATE_SUCCESS_CODE;
}

function isPaymentStatusSuccess(code) {
  return String(code || '') === PAYMENT_STATUS_SUCCESS_CODE;
}

function paymentData(body) {
  return body?.data && typeof body.data === 'object' ? body.data : body;
}

function safeCashierUrl(value) {
  let url;
  try { url = new URL(String(value || '')); } catch { return null; }
  const host = url.hostname.toLowerCase();
  if (url.protocol !== 'https:' || url.username || url.password || url.port || !['cashier.opaycheckout.com', 'sandboxcashier.opaycheckout.com'].includes(host)) return null;
  return url.toString();
}

function normalizeStatusResponse(body) {
  const data = paymentData(body);
  const amount = data?.amount;
  const total = amount && typeof amount === 'object' ? amount.total : data?.amountTotal;
  const currency = amount && typeof amount === 'object' ? amount.currency : data?.currency;
  const totalNumber = total == null || total === '' ? null : Number(total);
  return {
    reference: data?.reference == null ? '' : String(data.reference),
    orderNo: data?.orderNo == null ? null : String(data.orderNo),
    status: String(data?.status || data?.orderStatus || '').toUpperCase(),
    amountMinor: Number.isSafeInteger(totalNumber) ? totalNumber : null,
    currency: currency == null ? null : String(currency).toUpperCase(),
    transactionId: data?.transactionId == null && data?.transactionID == null ? null : String(data.transactionId ?? data.transactionID),
    isVoided: normalizeBoolean(data?.isVoided),
    code: responseCode(body),
  };
}

function createOpayAdapter({ fetchImpl = globalThis.fetch } = {}) {
  if (typeof fetchImpl !== 'function') throw new TypeError('OPay adapter requires fetch.');

  const adapter = {
    async createPayment({ credentials: input, reference, amountMinor, currency = null, callbackUrl, returnUrl, cancelUrl, user, userClientIP }) {
      const credentials = normalizeOpayCredentials(input);
      const paymentCurrency = String(currency || credentials.currency).trim().toUpperCase();
      if (paymentCurrency !== credentials.currency) throw new AppError(400, 'OPAY_CURRENCY_UNSUPPORTED', `OPay is configured for ${credentials.currency} deposits.`);
      if (!Number.isSafeInteger(Number(amountMinor)) || Number(amountMinor) <= 0) throw new AppError(400, 'INVALID_AMOUNT', `Payment amount must be a positive whole number of ${paymentCurrency === 'NGN' ? 'kobo' : 'cents'}.`);
      const payload = {
        amount: { total: Number(amountMinor), currency: paymentCurrency },
        callbackUrl,
        cancelUrl,
        country: credentials.country,
        expireAt: credentials.expireAt,
        product: { name: 'Vestrix wallet deposit', description: `Wallet deposit ${reference}` },
        reference,
        returnUrl,
      };
      const userInfo = {
        userId: user?.id == null ? '' : String(user.id),
        userName: String(user?.full_name || '').slice(0, 100),
        userMobile: String(user?.phone || '').slice(0, 32),
        userEmail: String(user?.email || '').slice(0, 160),
      };
      for (const [key, value] of Object.entries(userInfo)) if (!value) delete userInfo[key];
      if (Object.keys(userInfo).length) payload.userInfo = userInfo;
      if (credentials.displayName) payload.displayName = credentials.displayName;
      if (credentials.payMethod) payload.payMethod = credentials.payMethod;
      if (userClientIP) payload.userClientIP = String(userClientIP).slice(0, 64);

      const { response, body, code } = await postJson(fetchImpl, endpointFor(credentials, '/cashier/create'), payload, {
        Authorization: `Bearer ${credentials.publicKey}`,
        MerchantId: credentials.merchantId,
      }, 'creating checkout');
      const data = paymentData(body);
      const cashierUrl = safeCashierUrl(data?.cashierUrl || data?.cashierURL);
      const returnedAmount = data?.amount && typeof data.amount === 'object' ? data.amount : null;
      const returnedTotal = returnedAmount?.total == null ? null : Number(returnedAmount.total);
      const returnedCurrency = String(returnedAmount?.currency || '').toUpperCase();
      const responseMatchesOrder = String(data?.reference || '') === String(reference) &&
        Number.isSafeInteger(returnedTotal) && returnedTotal === Number(amountMinor) && returnedCurrency === paymentCurrency;
      if (!response.ok || !isCashierCreateSuccess(code) || !cashierUrl || !responseMatchesOrder) {
        if (CREATE_REJECTION_CODES.has(code)) throw apiError(code, 'checkout creation');
        throw new AppError(502, 'OPAY_CREATE_UNKNOWN', 'OPay did not return an unambiguous matching checkout response. The payment remains pending for reconciliation; do not retry with this reference.');
      }
      return {
        cashierUrl,
        orderNo: data?.orderNo == null ? null : String(data.orderNo),
        providerStatus: String(data?.status || 'INITIAL').toUpperCase(),
      };
    },

    async queryPaymentStatus({ credentials: input, reference, orderNo = null }) {
      const credentials = normalizeOpayCredentials(input);
      const payload = { country: 'NG' };
      if (orderNo) payload.orderNo = String(orderNo);
      else payload.reference = String(reference || '');
      if (!payload.reference && !payload.orderNo) throw new AppError(400, 'OPAY_REFERENCE_REQUIRED', 'A payment reference is required.');
      const signature = apiSignature(payload, credentials.secretKey);
      const { response, body, code } = await postJson(fetchImpl, endpointFor(credentials, '/cashier/status'), payload, {
        Authorization: `Bearer ${signature}`,
        MerchantId: credentials.merchantId,
      }, 'checking payment status');
      if (NOT_FOUND_CODES.has(code)) throw apiError(code, 'payment status');
      if (!response.ok || !isPaymentStatusSuccess(code)) throw apiError(code, 'payment status');
      return normalizeStatusResponse(body);
    },

    verifyWebhook({ credentials: input, event }) {
      const credentials = normalizeOpayCredentials(input);
      return verifyCallback(event, credentials.secretKey);
    },

    async testConnection({ credentials: input }) {
      const credentials = normalizeOpayCredentials(input);
      const reference = `VESTRIX-CONNECTION-${crypto.randomBytes(8).toString('hex')}`;
      try {
        await adapter.queryPaymentStatus({ credentials, reference });
      } catch (error) {
        if (error?.code !== 'OPAY_ORDER_NOT_FOUND') throw error;
      }
      return { environment: credentials.environment, authenticated: true };
    },
  };
  return adapter;
}

module.exports = {
  ENDPOINTS,
  PAY_METHODS,
  PAY_METHODS_BY_CURRENCY,
  apiSignature,
  callbackSignature,
  callbackSignatureInput,
  createOpayAdapter,
  normalizeOpayCredentials,
  normalizeRefunded,
  safeCashierUrl,
  sortJsonKeys,
  validCallbackPayload,
  verifyCallback,
};
