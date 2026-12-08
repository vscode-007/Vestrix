const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const request = require('supertest');
const { createDatabase } = require('../server/db');
const { createApp } = require('../server/app');
const { hashPassword, decryptJson } = require('../server/lib/crypto');
const { createSubscription } = require('../server/services/memberships');
const { getBalance } = require('../server/lib/ledger');
const { nowIso } = require('../server/lib/helpers');
const { getPaymentAdapter, registerPaymentAdapter } = require('../server/providers');
const {
  apiSignature,
  callbackSignature,
  callbackSignatureInput,
  createOpayAdapter,
  normalizeOpayCredentials,
  normalizeRefunded,
  safeCashierUrl,
  verifyCallback,
} = require('../server/providers/opay');

const credentials = {
  environment: 'sandbox',
  merchantId: '256612345678901',
  publicKey: 'public-test-key',
  secretKey: 'private-test-secret-123',
  displayName: 'Vestrix Test',
  country: 'NG',
  currency: 'NGN',
  payMethod: 'BankTransfer',
  expireAt: 20,
};

function jsonResponse(status, body) {
  return { ok: status >= 200 && status < 300, status, json: async () => body };
}

async function addUser(db, { username, roleSlug = null }) {
  const suffix = `${username}-${crypto.randomBytes(4).toString('hex')}`;
  const password = 'OPay-integration-test-password-2026!';
  const passwordHash = await hashPassword(password);
  const country = db.prepare("SELECT id FROM countries WHERE code='NG'").get();
  const state = db.prepare("SELECT id FROM states WHERE country_id=:country AND name='Rivers'").get({ country: country.id });
  const city = db.prepare("SELECT id FROM cities WHERE state_id=:state AND name='Port Harcourt'").get({ state: state.id });
  const role = roleSlug ? db.prepare('SELECT id FROM admin_roles WHERE slug=:slug').get({ slug: roleSlug }) : null;
  const now = nowIso();
  const insert = db.prepare(`INSERT INTO users
    (full_name,username,email,phone,password_hash,country_id,state_id,city_id,referral_code,admin_role_id,status,email_verified_at,created_at,updated_at)
    VALUES (:name,:username,:email,:phone,:password,:country,:state,:city,:referral,:role,'active',:verified,:now,:now)`)
    .run({
      name: `Test ${username}`,
      username: suffix,
      email: `${suffix}@example.test`,
      phone: '+2348012345678',
      password: passwordHash,
      country: country.id,
      state: state.id,
      city: city.id,
      referral: `T${crypto.randomBytes(5).toString('hex').toUpperCase()}`,
      role: role?.id || null,
      verified: now,
      now,
    });
  const freePlan = db.prepare('SELECT * FROM membership_plans WHERE level=0').get();
  createSubscription(db, { userId: insert.lastInsertRowid, plan: freePlan, startsAt: now });
  return { id: insert.lastInsertRowid, email: `${suffix}@example.test`, password };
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

test('OPay Cashier payload, sandbox/live hosts, API signing, callback signature and currency rules follow the docs', async () => {
  let call;
  const adapter = createOpayAdapter({ fetchImpl: async (url, options) => {
    call = { url, options, payload: JSON.parse(options.body) };
    return jsonResponse(200, {
      code: '00000',
      data: {
        reference: 'DEP-ORDER-123456',
        orderNo: '211009140896593010',
        status: 'INITIAL',
        amount: { total: 12345, currency: 'NGN' },
        cashierUrl: 'https://sandboxcashier.opaycheckout.com/apiCashier/redirect/payment/checkout?orderToken=opaque',
      },
    });
  } });
  const checkout = await adapter.createPayment({
    credentials,
    reference: 'DEP-ORDER-123456',
    amountMinor: 12345,
    currency: 'NGN',
    callbackUrl: 'https://merchant.example/api/webhooks/opay',
    returnUrl: 'https://merchant.example/api/payments/opay/return?reference=DEP-ORDER-123456',
    cancelUrl: 'https://merchant.example/api/payments/opay/return?reference=DEP-ORDER-123456&outcome=cancelled',
    user: { id: 12, full_name: 'Test Member', phone: '+2348012345678', email: 'member@example.test' },
  });

  assert.equal(call.url, 'https://testapi.opaycheckout.com/api/v1/international/cashier/create');
  assert.equal(call.options.headers.Authorization, `Bearer ${credentials.publicKey}`);
  assert.equal(call.options.headers.MerchantId, credentials.merchantId);
  assert.deepEqual(call.payload.amount, { total: 12345, currency: 'NGN' });
  assert.equal(call.payload.country, 'NG');
  assert.equal(call.payload.displayName, 'Vestrix Test');
  assert.equal(call.payload.expireAt, 20);
  assert.equal(call.payload.payMethod, 'BankTransfer');
  assert.equal(call.payload.product.name, 'Vestrix wallet deposit');
  assert.equal(call.payload.userInfo.userEmail, 'member@example.test');
  assert.equal(Object.hasOwn(call.payload, 'merchantName'), false);
  assert.equal(checkout.orderNo, '211009140896593010');
  assert.match(checkout.cashierUrl, /^https:\/\/sandboxcashier\.opaycheckout\.com\//);
  assert.equal(safeCashierUrl('https://opaycheckout.com.evil.example/pay'), null);
  assert.equal(safeCashierUrl('https://evil.opaycheckout.com/pay'), null);
  assert.equal(safeCashierUrl('https://cashier.opaycheckout.com:444/pay'), null);
  assert.equal(safeCashierUrl('http://sandboxcashier.opaycheckout.com/pay'), null);

  const usdCredentials = normalizeOpayCredentials({ ...credentials, currency: 'USD', payMethod: 'BankCard' });
  assert.equal(usdCredentials.currency, 'USD');
  assert.throws(() => normalizeOpayCredentials({ ...credentials, currency: 'USD', payMethod: 'BankTransfer' }), { code: 'OPAY_PAY_METHOD_INVALID' });
  assert.throws(() => normalizeOpayCredentials({ ...credentials, currency: 'EUR' }), { code: 'OPAY_CURRENCY_UNSUPPORTED' });
  assert.equal(normalizeRefunded('t'), true);
  assert.equal(normalizeRefunded('f'), false);
  assert.equal(normalizeRefunded('true'), true);
  assert.equal(normalizeRefunded('false'), false);
  for (const [code, expectedError] of [['02003', 'OPAY_API_REJECTED'], ['02004', 'OPAY_CREATE_UNKNOWN'], ['50003', 'OPAY_CREATE_UNKNOWN']]) {
    const rejectedAdapter = createOpayAdapter({ fetchImpl: async () => jsonResponse(code === '50003' ? 503 : 200, { code, message: 'provider test response' }) });
    await assert.rejects(rejectedAdapter.createPayment({ credentials, reference: 'DEP-ORDER-123456', amountMinor: 12345, currency: 'NGN', returnUrl: 'https://merchant.example/return' }), { code: expectedError });
  }
  const mismatchedAdapter = createOpayAdapter({ fetchImpl: async () => jsonResponse(200, {
    code: '00000', data: { reference: 'DEP-ORDER-123456', amount: { total: 12344, currency: 'NGN' }, cashierUrl: 'https://sandboxcashier.opaycheckout.com/pay' },
  }) });
  await assert.rejects(mismatchedAdapter.createPayment({ credentials, reference: 'DEP-ORDER-123456', amountMinor: 12345, currency: 'NGN', returnUrl: 'https://merchant.example/return' }), { code: 'OPAY_CREATE_UNKNOWN' });
  let productionUrl;
  const productionAdapter = createOpayAdapter({ fetchImpl: async (url) => {
    productionUrl = url;
    return jsonResponse(200, { code: '00000', data: { reference: 'DEP-USD-123456', amount: { total: 999, currency: 'USD' }, cashierUrl: 'https://cashier.opaycheckout.com/pay' } });
  } });
  await productionAdapter.createPayment({ credentials: { ...credentials, environment: 'production', currency: 'USD', payMethod: 'BankCard' }, reference: 'DEP-USD-123456', amountMinor: 999, currency: 'USD', returnUrl: 'https://merchant.example/return' });
  assert.equal(productionUrl, 'https://liveapi.opaycheckout.com/api/v1/international/cashier/create');

  let statusCall;
  const statusAdapter = createOpayAdapter({ fetchImpl: async (url, options) => {
    statusCall = { url, options, payload: JSON.parse(options.body) };
    return jsonResponse(200, {
      code: '00',
      data: { reference: 'DEP-USD-123456', orderNo: 'ORDER-USD-1', status: 'SUCCESS', amount: { total: 999, currency: 'USD' }, isVoided: 'false' },
    });
  } });
  const status = await statusAdapter.queryPaymentStatus({ credentials: { ...credentials, environment: 'production', currency: 'USD', payMethod: 'BankCard' }, reference: 'DEP-USD-123456' });
  assert.equal(statusCall.url, 'https://liveapi.opaycheckout.com/api/v1/international/cashier/status');
  assert.deepEqual(statusCall.payload, { country: 'NG', reference: 'DEP-USD-123456' });
  assert.equal(statusCall.options.headers.Authorization, `Bearer ${apiSignature(statusCall.payload, credentials.secretKey)}`);
  assert.equal(statusCall.options.headers.Authorization, `Bearer ${crypto.createHmac('sha512', credentials.secretKey).update('{"country":"NG","reference":"DEP-USD-123456"}').digest('hex')}`);
  assert.deepEqual([status.reference, status.amountMinor, status.currency, status.status, status.isVoided], ['DEP-USD-123456', 999, 'USD', 'SUCCESS', false]);

  const eventPayload = {
    country: 'NG',
    amount: '12345',
    currency: 'NGN',
    reference: 'DEP-ORDER-123456',
    refunded: 'false',
    status: 'successful',
    timestamp: '2026-12-07T12:34:56Z',
    token: 'opaque-token',
    transactionId: 'TX-12345',
  };
  const expectedCanonical = '{Amount:"12345",Currency:"NGN",Reference:"DEP-ORDER-123456",Refunded:f,Status:"successful",Timestamp:"2026-12-07T12:34:56Z",Token:"opaque-token",TransactionID:"TX-12345"}';
  assert.equal(callbackSignatureInput(eventPayload), expectedCanonical);
  const signature = crypto.createHmac('sha3-512', credentials.secretKey).update(expectedCanonical, 'utf8').digest('hex');
  assert.equal(callbackSignature(eventPayload, credentials.secretKey), signature);
  assert.equal(verifyCallback({ type: 'transaction-status', payload: eventPayload, sha512: signature }, credentials.secretKey), true);
  assert.equal(verifyCallback({ type: 'transaction-status', payload: { ...eventPayload, amount: '12346' }, sha512: signature }, credentials.secretKey), false);
  assert.equal(callbackSignature({ ...eventPayload, refunded: true }, credentials.secretKey), callbackSignature({ ...eventPayload, refunded: 'true' }, credentials.secretKey));
});

test('OPay checkout is gated by an authenticated test, callback settlement is cross-checked and idempotent, and browser returns do not settle by themselves', async (t) => {
  const db = await createDatabase(':memory:');
  const key = Buffer.alloc(32, 7);
  const env = {
    NODE_ENV: 'test',
    SESSION_SECRET: 'opay-integration-test-session-secret-2026',
    PUBLIC_BASE_URL: 'https://payments.example.test',
  };
  const admin = await addUser(db, { username: 'opay-admin', roleSlug: 'super_admin' });
  const member = await addUser(db, { username: 'opay-member' });
  const providerOrders = new Map();
  const createCalls = [];
  const statusCalls = [];
  const fetchImpl = async (url, options) => {
    const payload = JSON.parse(options.body);
    if (url.endsWith('/cashier/create')) {
      createCalls.push({ url, options, payload });
      const orderNo = `ORDER-${providerOrders.size + 1}`;
      const order = {
        reference: payload.reference,
        orderNo,
        amountMinor: payload.amount.total,
        currency: payload.amount.currency,
        status: 'PENDING',
        transactionId: `TX-${providerOrders.size + 1}`,
      };
      providerOrders.set(order.reference, order);
      providerOrders.set(order.orderNo, order);
      if (payload.amount.total === 1235) return jsonResponse(503, { code: '50003', message: 'temporary provider outage after order creation' });
      return jsonResponse(200, {
        code: '00000',
        data: {
          reference: order.reference,
          orderNo: order.orderNo,
          status: 'INITIAL',
          amount: payload.amount,
          cashierUrl: 'https://sandboxcashier.opaycheckout.com/apiCashier/redirect/payment/checkout?orderToken=opaque',
        },
      });
    }
    if (url.endsWith('/cashier/status')) {
      statusCalls.push({ url, options, payload });
      const order = providerOrders.get(payload.reference || payload.orderNo);
      if (!order) return jsonResponse(200, { code: '00012/02812', message: 'not found' });
      return jsonResponse(200, {
        code: '00',
        data: {
          reference: order.reference,
          orderNo: order.orderNo,
          status: order.status,
          amount: { total: order.amountMinor, currency: order.currency },
          transactionId: order.transactionId,
        },
      });
    }
    throw new Error(`Unexpected OPay URL: ${url}`);
  };
  const previousAdapter = getPaymentAdapter('opay');
  registerPaymentAdapter('opay', createOpayAdapter({ fetchImpl }));
  t.after(() => {
    registerPaymentAdapter('opay', previousAdapter);
    db.close();
  });

  const app = createApp({ db, env, encryptionKey: key });
  const adminSession = await login(app, admin);
  const memberSession = await login(app, member);
  const saved = await adminSession.agent.post('/api/admin/payment-gateways')
    .set('X-CSRF-Token', adminSession.csrf)
    .send({
      slug: 'opay',
      name: 'OPay Checkout',
      providerType: 'mobile_money',
      minimumMinor: 100,
      maximumMinor: 2500000,
      instructions: '',
      credentials,
    })
    .expect(201);
  const gatewayId = saved.body.id;
  const gatewayRow = db.prepare('SELECT * FROM payment_gateways WHERE id=:id').get({ id: gatewayId });
  assert.equal(gatewayRow.adapter_status, 'configured');
  assert.equal(Number(gatewayRow.is_active), 0);
  assert.equal(gatewayRow.configuration_enc.includes(credentials.secretKey), false);
  assert.deepEqual(decryptJson(gatewayRow.configuration_enc, key).secretKey, credentials.secretKey);

  const listed = await adminSession.agent.get('/api/admin/payment-gateways').expect(200);
  assert.doesNotMatch(JSON.stringify(listed.body), /private-test-secret-123|public-test-key/);
  const info = await adminSession.agent.get('/api/admin/payment-gateways/opay-info').expect(200);
  assert.equal(info.body.callbackUrl, 'https://payments.example.test/api/webhooks/opay');
  assert.equal(info.body.returnUrlTemplate, 'https://payments.example.test/api/payments/opay/return?reference={REFERENCE}');
  assert.equal(info.body.cancelUrlTemplate, 'https://payments.example.test/api/payments/opay/return?reference={REFERENCE}&outcome=cancelled');
  assert.deepEqual(info.body.currencies, ['NGN', 'USD']);

  await adminSession.agent.patch(`/api/admin/payment-gateways/${gatewayId}/status`)
    .set('X-CSRF-Token', adminSession.csrf).send({ isActive: true }).expect(409);
  const tested = await adminSession.agent.post(`/api/admin/payment-gateways/${gatewayId}/test`)
    .set('X-CSRF-Token', adminSession.csrf).send({}).expect(200);
  assert.equal(tested.body.adapterStatus, 'tested');
  assert.equal(tested.body.isActive, false);
  assert.match(tested.body.message, /authenticated status-API test passed/);
  assert.equal(Number(db.prepare('SELECT is_active FROM payment_gateways WHERE id=:id').get({ id: gatewayId }).is_active), 0);
  await adminSession.agent.patch(`/api/admin/payment-gateways/${gatewayId}/status`)
    .set('X-CSRF-Token', adminSession.csrf).send({ isActive: true }).expect(200);

  const localApp = createApp({ db, env: { ...env, PUBLIC_BASE_URL: undefined }, encryptionKey: key });
  const localMemberSession = await login(localApp, member);
  await localMemberSession.agent.post('/api/deposits')
    .set('X-CSRF-Token', localMemberSession.csrf)
    .send({ method: 'opay', currency: 'NGN', amount: '12.34' })
    .expect(503);
  const localhostApp = createApp({ db, env: { ...env, PUBLIC_BASE_URL: 'http://localhost:3000' }, encryptionKey: key });
  const localhostMemberSession = await login(localhostApp, member);
  await localhostMemberSession.agent.post('/api/deposits')
    .set('X-CSRF-Token', localhostMemberSession.csrf)
    .send({ method: 'opay', currency: 'NGN', amount: '12.34' })
    .expect(503);

  const checkout = await memberSession.agent.post('/api/deposits')
    .set('X-CSRF-Token', memberSession.csrf)
    .send({ method: 'opay', currency: 'NGN', amount: '12.34' })
    .expect(201);
  const reference = checkout.body.reference;
  const createCall = createCalls[0];
  assert.equal(createCall.url, 'https://testapi.opaycheckout.com/api/v1/international/cashier/create');
  assert.equal(createCall.payload.reference, reference);
  assert.deepEqual(createCall.payload.amount, { total: 1234, currency: 'NGN' });
  assert.equal(createCall.payload.callbackUrl, info.body.callbackUrl);
  assert.equal(checkout.body.checkoutUrl, 'https://sandboxcashier.opaycheckout.com/apiCashier/redirect/payment/checkout?orderToken=opaque');
  assert.equal(getBalance(db, member.id, 'available_earnings', 'NGN'), 0);

  // A browser return only refreshes authenticated provider status; PENDING cannot credit the ledger.
  await request(app).get(`/api/payments/opay/return?reference=${encodeURIComponent(reference)}&outcome=success`).expect(303);
  assert.equal(getBalance(db, member.id, 'available_earnings', 'NGN'), 0);
  assert.equal(db.prepare('SELECT status FROM deposits WHERE reference=:reference').get({ reference }).status, 'pending');
  assert.ok(statusCalls.length >= 2, 'connection check and return both queried OPay status');

  const order = providerOrders.get(reference);
  order.status = 'SUCCESS';
  const callbackPayload = {
    country: 'NG', amount: '1234', currency: 'NGN', reference,
    refunded: 'false', status: 'successful', timestamp: '2026-12-07T12:34:56Z',
    token: 'opaque-token', transactionId: order.transactionId,
  };
  const event = {
    type: 'transaction-status',
    payload: callbackPayload,
    sha512: callbackSignature(callbackPayload, credentials.secretKey),
  };
  await request(app).post('/api/webhooks/opay').send(event).expect(200);
  assert.equal(getBalance(db, member.id, 'available_earnings', 'NGN'), 1234);
  assert.equal(db.prepare('SELECT status FROM deposits WHERE reference=:reference').get({ reference }).status, 'approved');
  assert.equal(Number(db.prepare('SELECT COUNT(*) AS count FROM ledger_transactions WHERE idempotency_key=:key').get({ key: `deposit:${db.prepare('SELECT id FROM deposits WHERE reference=:reference').get({ reference }).id}` }).count), 1);

  await request(app).post('/api/webhooks/opay').send(event).expect(200);
  assert.equal(getBalance(db, member.id, 'available_earnings', 'NGN'), 1234);

  const badAmountPayload = { ...callbackPayload, amount: '1235' };
  await request(app).post('/api/webhooks/opay').send({
    type: 'transaction-status',
    payload: badAmountPayload,
    sha512: callbackSignature(badAmountPayload, credentials.secretKey),
  }).expect(409);
  assert.equal(getBalance(db, member.id, 'available_earnings', 'NGN'), 1234);

  // A signed refund is cross-checked with OPay and flagged; it does not silently rewrite the ledger.
  const refundPayload = { ...callbackPayload, refunded: 't' };
  await request(app).post('/api/webhooks/opay').send({
    type: 'transaction-status',
    payload: refundPayload,
    sha512: callbackSignature(refundPayload, credentials.secretKey),
  }).expect(200);
  assert.equal(db.prepare('SELECT status FROM payment_intents WHERE reference=:reference').get({ reference }).status, 'refunded');
  assert.equal(db.prepare('SELECT status FROM deposits WHERE reference=:reference').get({ reference }).status, 'approved');
  assert.equal(getBalance(db, member.id, 'available_earnings', 'NGN'), 1234);
  assert.equal(Number(db.prepare("SELECT COUNT(*) AS count FROM security_events WHERE event_type='opay_refund_received' AND user_id=:id").get({ id: member.id }).count), 1);

  // A provider timeout after order creation stays pending and can be reconciled by authenticated status API.
  await memberSession.agent.post('/api/deposits')
    .set('X-CSRF-Token', memberSession.csrf)
    .send({ method: 'opay', currency: 'NGN', amount: '12.35' })
    .expect(502);
  const ambiguousDeposit = db.prepare("SELECT id,reference FROM deposits WHERE user_id=:user AND method='opay' AND amount_minor=1235 ORDER BY id DESC LIMIT 1").get({ user: member.id });
  assert.equal(db.prepare('SELECT status FROM payment_intents WHERE reference=:reference').get({ reference: ambiguousDeposit.reference }).status, 'pending');
  assert.equal(db.prepare('SELECT provider_status FROM payment_intents WHERE reference=:reference').get({ reference: ambiguousDeposit.reference }).provider_status, 'CREATE_UNKNOWN');
  providerOrders.get(ambiguousDeposit.reference).status = 'SUCCESS';
  const reconciled = await memberSession.agent.get(`/api/payments/opay/${encodeURIComponent(ambiguousDeposit.reference)}/status`).expect(200);
  assert.equal(reconciled.body.status, 'success');
  assert.equal(getBalance(db, member.id, 'available_earnings', 'NGN'), 2469);
  assert.equal(db.prepare('SELECT status FROM deposits WHERE reference=:reference').get({ reference: ambiguousDeposit.reference }).status, 'approved');
  assert.equal(Number(db.prepare('SELECT COUNT(*) AS count FROM ledger_transactions WHERE idempotency_key=:key').get({ key: `deposit:${ambiguousDeposit.id}` }).count), 1);

  // Switching the configured checkout currency resets the connection test; USD is cents and card-only.
  await adminSession.agent.patch(`/api/admin/payment-gateways/${gatewayId}`)
    .set('X-CSRF-Token', adminSession.csrf)
    .send({ name: 'OPay Checkout', credentials: { environment: 'production', currency: 'USD', payMethod: 'BankCard' } })
    .expect(400);
  assert.equal(decryptJson(db.prepare('SELECT configuration_enc FROM payment_gateways WHERE id=:id').get({ id: gatewayId }).configuration_enc, key).environment, 'sandbox');
  await adminSession.agent.patch(`/api/admin/payment-gateways/${gatewayId}`)
    .set('X-CSRF-Token', adminSession.csrf)
    .send({ name: 'OPay Checkout', instructions: '', minimumMinor: 100, maximumMinor: 2500000, credentials: { environment: 'sandbox', country: 'NG', currency: 'USD', payMethod: 'BankCard', displayName: 'Vestrix Test', expireAt: 20 } })
    .expect(200);
  assert.equal(db.prepare('SELECT adapter_status FROM payment_gateways WHERE id=:id').get({ id: gatewayId }).adapter_status, 'configured');
  await adminSession.agent.post(`/api/admin/payment-gateways/${gatewayId}/test`)
    .set('X-CSRF-Token', adminSession.csrf).send({}).expect(200);
  await adminSession.agent.patch(`/api/admin/payment-gateways/${gatewayId}/status`)
    .set('X-CSRF-Token', adminSession.csrf).send({ isActive: true }).expect(200);
  const options = await memberSession.agent.get('/api/payment-options').expect(200);
  assert.equal(options.body.gateways.find((gateway) => gateway.slug === 'opay').currency, 'USD');
  const usdCheckout = await memberSession.agent.post('/api/deposits')
    .set('X-CSRF-Token', memberSession.csrf)
    .send({ method: 'opay', currency: 'USD', amount: '5.67' })
    .expect(201);
  const usdOrder = providerOrders.get(usdCheckout.body.reference);
  assert.deepEqual(createCalls[2].payload.amount, { total: 567, currency: 'USD' });
  assert.equal(createCalls[2].payload.payMethod, 'BankCard');
  assert.equal(usdOrder.currency, 'USD');
  usdOrder.status = 'SUCCESS';
  const usdPayload = {
    country: 'NG', amount: '567', currency: 'USD', reference: usdCheckout.body.reference,
    refunded: 'false', status: 'successful', timestamp: '2026-12-07T13:34:56Z',
    token: 'opaque-token-usd', transactionId: usdOrder.transactionId,
  };
  await request(app).post('/api/webhooks/opay').send({
    type: 'transaction-status', payload: usdPayload,
    sha512: callbackSignature(usdPayload, credentials.secretKey),
  }).expect(200);
  assert.equal(getBalance(db, member.id, 'available_earnings', 'USD'), 567);

  const preCreditRefundCheckout = await memberSession.agent.post('/api/deposits')
    .set('X-CSRF-Token', memberSession.csrf)
    .send({ method: 'opay', currency: 'USD', amount: '23.45' })
    .expect(201);
  const preCreditRefundOrder = providerOrders.get(preCreditRefundCheckout.body.reference);
  preCreditRefundOrder.status = 'SUCCESS';
  const preCreditRefundPayload = {
    country: 'NG', amount: '2345', currency: 'USD', reference: preCreditRefundCheckout.body.reference,
    refunded: 'true', status: 'successful', timestamp: '2026-12-07T14:34:56Z',
    token: 'opaque-token-refund-before-credit', transactionId: preCreditRefundOrder.transactionId,
  };
  await request(app).post('/api/webhooks/opay').send({
    type: 'transaction-status', payload: preCreditRefundPayload,
    sha512: callbackSignature(preCreditRefundPayload, credentials.secretKey),
  }).expect(200);
  assert.equal(db.prepare('SELECT status FROM deposits WHERE reference=:reference').get({ reference: preCreditRefundCheckout.body.reference }).status, 'cancelled');
  assert.equal(db.prepare('SELECT status FROM payment_intents WHERE reference=:reference').get({ reference: preCreditRefundCheckout.body.reference }).status, 'refunded');
  assert.equal(getBalance(db, member.id, 'available_earnings', 'NGN'), 2469);
  assert.equal(getBalance(db, member.id, 'available_earnings', 'USD'), 567);
});
