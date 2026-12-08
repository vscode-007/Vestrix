const { AppError, nowIso, audit, securityEvent, sendNotification } = require('../lib/helpers');
const { postTransaction } = require('../lib/ledger');
const { decryptJson } = require('../lib/crypto');
const { normalizeRefunded } = require('../providers/opay');

function loadOpayIntent(db, reference) {
  return db.prepare(`SELECT pi.*,d.user_id,d.amount_minor,d.currency,d.status AS deposit_status,d.ledger_transaction_id,
      g.slug AS gateway_slug
    FROM payment_intents pi JOIN deposits d ON d.id=pi.deposit_id
    JOIN payment_gateways g ON g.id=pi.gateway_id
    WHERE pi.provider='opay' AND pi.reference=:reference`).get({ reference: String(reference || '') });
}

function mapProviderStatus(status) {
  const value = String(status || '').toUpperCase();
  if (value === 'SUCCESS' || value === 'SUCCESSFUL') return 'success';
  if (value === 'FAIL' || value === 'FAILED') return 'failed';
  if (value === 'CLOSE' || value === 'CLOSED' || value === 'CANCELLED' || value === 'CANCELED') return 'cancelled';
  if (value === 'INITIAL' || value === 'PENDING') return 'pending';
  return null;
}

function mismatch(db, intent, ipAddress, reason) {
  securityEvent(db, {
    userId: intent.user_id,
    eventType: 'opay_payment_mismatch',
    severity: 'critical',
    ipAddress,
    details: { reference: intent.reference, reason },
  });
  throw new AppError(409, 'OPAY_PAYMENT_MISMATCH', 'The OPay transaction does not match this deposit. It was not credited; contact support for review.');
}

function crossCheckOpayStatus(db, intent, providerResult, ipAddress = null, callbackTransactionId = null) {
  if (String(providerResult?.reference || '') !== String(intent.reference)) mismatch(db, intent, ipAddress, 'provider_reference_mismatch');
  if (Number(providerResult?.amountMinor) !== Number(intent.amount_minor) || String(providerResult?.currency || '').toUpperCase() !== String(intent.currency).toUpperCase()) {
    mismatch(db, intent, ipAddress, 'provider_amount_or_currency_mismatch');
  }
  if (callbackTransactionId && providerResult?.transactionId && String(callbackTransactionId) !== String(providerResult.transactionId)) {
    mismatch(db, intent, ipAddress, 'provider_transaction_id_mismatch');
  }
}

function markOpayFinalState(db, intent, nextStatus, providerStatus, { transactionId = null, callback = false, ipAddress = null } = {}) {
  const now = nowIso();
  return db.transaction(() => {
    const current = db.prepare('SELECT * FROM payment_intents WHERE id=:id').get({ id: intent.id });
    const deposit = db.prepare('SELECT * FROM deposits WHERE id=:id').get({ id: intent.deposit_id });
    if (!current || !deposit) throw new AppError(404, 'PAYMENT_NOT_FOUND', 'Payment was not found.');
    if (current.status === 'success' || current.status === 'refunded') return { status: current.status, duplicate: true };
    if (current.status !== 'pending') return { status: current.status, duplicate: true };

    const depositStatus = nextStatus === 'failed' ? 'rejected' : 'cancelled';
    db.prepare(`UPDATE payment_intents SET status=:status,provider_status=:providerStatus,transaction_id=COALESCE(:transactionId,transaction_id),
      callback_received_at=CASE WHEN :callback=1 THEN :now ELSE callback_received_at END,last_verified_at=:now,updated_at=:now WHERE id=:id`)
      .run({ status: nextStatus, providerStatus, transactionId, callback: callback ? 1 : 0, now, id: current.id });
    if (deposit.status === 'pending') {
      db.prepare(`UPDATE deposits SET status=:status,admin_note=:note,reviewed_at=:now WHERE id=:id`)
        .run({ status: depositStatus, note: `OPay reported payment status ${providerStatus}.`, now, id: deposit.id });
      sendNotification(db, {
        userId: deposit.user_id,
        category: 'wallet',
        title: nextStatus === 'failed' ? 'OPay payment failed' : 'OPay payment closed',
        body: 'The OPay checkout was not completed. No wallet funds were credited; you can start a new deposit if needed.',
        link: '/wallet',
      });
    }
    audit(db, {
      action: `payment.opay.${nextStatus}`,
      entityType: 'payment_intent',
      entityId: current.id,
      before: { status: current.status, providerStatus: current.provider_status },
      after: { status: nextStatus, providerStatus, transactionId },
      ipAddress,
    });
    return { status: nextStatus, duplicate: false };
  });
}

function creditVerifiedOpayDeposit(db, intent, providerResult, { transactionId = null, callback = false, ipAddress = null } = {}) {
  const now = nowIso();
  return db.transaction(() => {
    const current = db.prepare('SELECT * FROM payment_intents WHERE id=:id').get({ id: intent.id });
    const deposit = db.prepare('SELECT * FROM deposits WHERE id=:id').get({ id: intent.deposit_id });
    if (!current || !deposit) throw new AppError(404, 'PAYMENT_NOT_FOUND', 'Payment was not found.');
    if (current.status === 'success' || deposit.status === 'approved') return { status: 'success', duplicate: true };
    if (current.status !== 'pending' || deposit.status !== 'pending') {
      throw new AppError(409, 'PAYMENT_NOT_PENDING', 'This deposit is no longer awaiting payment.');
    }
    const tx = postTransaction(db, {
      type: 'deposit_credit',
      description: `Verified ${deposit.currency} deposit through OPay`,
      currency: deposit.currency,
      idempotencyKey: `deposit:${deposit.id}`,
      metadata: { depositId: deposit.id, method: 'opay', provider: 'opay', providerReference: intent.reference, providerOrderNo: intent.provider_order_no, transactionId },
      entries: [
        { account: { bucket: 'payment_clearing' }, debit: Number(deposit.amount_minor) },
        { account: { userId: deposit.user_id, bucket: 'available_earnings' }, credit: Number(deposit.amount_minor) },
      ],
    });
    db.prepare(`UPDATE deposits SET status='approved',payment_reference=:paymentReference,admin_note='Verified by signed OPay notification and OPay payment-status API.',reviewed_at=:now,ledger_transaction_id=:transaction WHERE id=:id`)
      .run({ paymentReference: transactionId, now, transaction: tx.id, id: deposit.id });
    db.prepare(`UPDATE payment_intents SET status='success',provider_status=:providerStatus,transaction_id=COALESCE(:transactionId,transaction_id),
      callback_received_at=CASE WHEN :callback=1 THEN :now ELSE callback_received_at END,last_verified_at=:now,completed_at=:now,updated_at=:now WHERE id=:id`)
      .run({ providerStatus: providerResult.status || 'SUCCESS', transactionId, callback: callback ? 1 : 0, now, id: current.id });
    audit(db, {
      action: 'payment.opay.credited',
      entityType: 'deposit',
      entityId: deposit.id,
      before: { status: deposit.status },
      after: { status: 'approved', currency: deposit.currency, amountMinor: Number(deposit.amount_minor), provider: 'opay', transactionId, ledgerReference: tx.reference },
      ipAddress,
    });
    sendNotification(db, {
      userId: deposit.user_id,
      category: 'wallet',
      title: 'OPay deposit verified',
      body: `Your ${deposit.currency} payment was confirmed by OPay and credited to your available wallet balance.`,
      link: '/wallet',
    });
    return { status: 'success', duplicate: false, transactionReference: tx.reference };
  });
}

function recordOpayRefund(db, intent, event, ipAddress) {
  const now = nowIso();
  return db.transaction(() => {
    const current = db.prepare('SELECT * FROM payment_intents WHERE id=:id').get({ id: intent.id });
    const deposit = db.prepare('SELECT * FROM deposits WHERE id=:id').get({ id: intent.deposit_id });
    if (!current || !deposit) throw new AppError(404, 'PAYMENT_NOT_FOUND', 'Payment was not found.');
    if (current.status === 'refunded') return { status: 'refunded', duplicate: true };
    db.prepare(`UPDATE payment_intents SET status='refunded',provider_status=:providerStatus,transaction_id=COALESCE(:transactionId,transaction_id),
      callback_received_at=:now,last_verified_at=:now,updated_at=:now WHERE id=:id`)
      .run({ providerStatus: String(event.payload.status || 'REFUNDED').toUpperCase(), transactionId: event.payload.transactionId || null, now, id: current.id });
    if (deposit.status === 'pending') {
      db.prepare(`UPDATE deposits SET status='cancelled',admin_note='OPay sent a signed refund notification before wallet credit.',reviewed_at=:now WHERE id=:id`)
        .run({ now, id: deposit.id });
    } else if (deposit.status === 'approved') {
      db.prepare(`UPDATE deposits SET admin_note=CASE WHEN COALESCE(admin_note,'')='' THEN 'OPay reported a refund after wallet credit; manual ledger review required.' ELSE admin_note||' OPay reported a refund after wallet credit; manual ledger review required.' END WHERE id=:id`)
        .run({ id: deposit.id });
    }
    securityEvent(db, {
      userId: deposit.user_id,
      eventType: 'opay_refund_received',
      severity: 'critical',
      ipAddress,
      details: { reference: intent.reference, transactionId: event.payload.transactionId || null, depositWasCredited: deposit.status === 'approved' },
    });
    audit(db, {
      action: 'payment.opay.refund_received',
      entityType: 'payment_intent',
      entityId: current.id,
      before: { status: current.status, depositStatus: deposit.status },
      after: { status: 'refunded', providerStatus: event.payload.status },
      ipAddress,
    });
    if (deposit.status === 'pending') {
      sendNotification(db, { userId: deposit.user_id, category: 'wallet', title: 'OPay payment refunded', body: 'OPay reported a refund before this deposit was credited. No wallet funds were added.', link: '/wallet' });
    } else if (deposit.status === 'approved') {
      sendNotification(db, { userId: deposit.user_id, category: 'wallet', title: 'OPay refund needs review', body: 'OPay reported a refund for a payment already credited to your wallet. The ledger credit was not automatically reversed; contact support while the payment is reviewed.', link: '/wallet' });
    }
    return { status: 'refunded', duplicate: current.status === 'refunded' };
  });
}

async function verifyAndApplyOpayStatus({ db, intent, providerResult, callback = false, ipAddress = null }) {
  const mapped = mapProviderStatus(providerResult?.status);
  if (!mapped) throw new AppError(503, 'OPAY_STATUS_UNKNOWN', 'OPay returned an unknown payment status. No wallet credit was made.');
  crossCheckOpayStatus(db, intent, providerResult, ipAddress);
  if (providerResult.transactionId && intent.transaction_id && String(providerResult.transactionId) !== String(intent.transaction_id)) {
    return mismatch(db, intent, ipAddress, 'provider_transaction_id_mismatch');
  }
  if (mapped === 'success') {
    return creditVerifiedOpayDeposit(db, intent, providerResult, { transactionId: providerResult.transactionId || null, callback, ipAddress });
  }
  if (mapped === 'failed' || mapped === 'cancelled') {
    return markOpayFinalState(db, intent, mapped, String(providerResult.status).toUpperCase(), { transactionId: providerResult.transactionId || null, callback, ipAddress });
  }

  const now = nowIso();
  db.prepare(`UPDATE payment_intents SET provider_status=:providerStatus,callback_received_at=CASE WHEN :callback=1 THEN :now ELSE callback_received_at END,
    last_verified_at=:now,updated_at=:now WHERE id=:id AND status='pending'`)
    .run({ providerStatus: String(providerResult.status).toUpperCase(), callback: callback ? 1 : 0, now, id: intent.id });
  return { status: 'pending', duplicate: false };
}

async function refreshOpayPayment({ db, encryptionKey, adapter, reference, ipAddress = null }) {
  const intent = loadOpayIntent(db, reference);
  if (!intent) throw new AppError(404, 'PAYMENT_NOT_FOUND', 'OPay deposit was not found.');
  if (intent.status !== 'pending') return { status: intent.status, providerStatus: intent.provider_status, duplicate: true };
  const credentials = decryptJson(intent.configuration_enc, encryptionKey);
  const providerResult = await adapter.queryPaymentStatus({ credentials, reference: intent.reference, orderNo: intent.provider_order_no });
  const result = await verifyAndApplyOpayStatus({ db, encryptionKey, adapter, intent, providerResult, ipAddress });
  return { ...result, providerStatus: providerResult.status };
}

async function handleOpayWebhook({ db, encryptionKey, adapter, event, ipAddress = null }) {
  const reference = event?.payload?.reference;
  const intent = loadOpayIntent(db, reference);
  if (!intent) throw new AppError(404, 'PAYMENT_NOT_FOUND', 'OPay payment reference was not found.');
  const credentials = decryptJson(intent.configuration_enc, encryptionKey);
  if (!adapter.verifyWebhook({ credentials, event })) {
    securityEvent(db, { userId: intent.user_id, eventType: 'opay_webhook_invalid_signature', severity: 'high', ipAddress, details: { reference: intent.reference } });
    throw new AppError(401, 'OPAY_SIGNATURE_INVALID', 'OPay notification signature is invalid.');
  }

  const payload = event.payload;
  const refunded = normalizeRefunded(payload.refunded) === true;
  if ((payload.country != null && String(payload.country).toUpperCase() !== 'NG') ||
      String(payload.currency || '').toUpperCase() !== String(intent.currency).toUpperCase() ||
      Number(payload.amount) !== Number(intent.amount_minor)) {
    return mismatch(db, intent, ipAddress, 'callback_amount_currency_or_country_mismatch');
  }
  if (intent.status === 'refunded') return { status: 'refunded', duplicate: true };
  if (!refunded && ['success', 'failed', 'cancelled'].includes(intent.status)) return { status: intent.status, duplicate: true };

  const callbackStatus = mapProviderStatus(payload.status);
  if (!refunded && !callbackStatus) throw new AppError(400, 'OPAY_STATUS_INVALID', 'OPay notification contains an unsupported payment status.');
  if (!refunded && callbackStatus === 'pending') {
    const now = nowIso();
    db.prepare(`UPDATE payment_intents SET provider_status=:providerStatus,callback_received_at=:now,updated_at=:now WHERE id=:id AND status='pending'`)
      .run({ providerStatus: String(payload.status).toUpperCase(), now, id: intent.id });
    return { status: 'pending', duplicate: false };
  }

  const providerResult = await adapter.queryPaymentStatus({ credentials, reference: intent.reference, orderNo: intent.provider_order_no });
  const callbackTransactionId = payload.transactionId ?? payload.transactionID ?? null;
  crossCheckOpayStatus(db, intent, providerResult, ipAddress, callbackTransactionId);
  const providerStatus = mapProviderStatus(providerResult.status);
  if (!providerStatus) throw new AppError(503, 'OPAY_STATUS_UNKNOWN', 'OPay status API returned an unsupported status. The notification will be retried.');

  if (refunded) {
    if (providerStatus !== 'success' && providerResult.isVoided !== true) {
      throw new AppError(503, 'OPAY_REFUND_NOT_CROSS_CHECKED', 'OPay refund notification could not be matched to a completed or voided payment. It will be retried.');
    }
    return recordOpayRefund(db, intent, event, ipAddress);
  }
  if (callbackStatus !== providerStatus) {
    const now = nowIso();
    db.prepare(`UPDATE payment_intents SET provider_status=:providerStatus,callback_received_at=:now,last_verified_at=:now,updated_at=:now WHERE id=:id AND status='pending'`)
      .run({ providerStatus: String(providerResult.status).toUpperCase(), now, id: intent.id });
    throw new AppError(503, 'OPAY_STATUS_NOT_FINAL', 'OPay payment status does not yet match its notification. The callback will be retried.');
  }
  const verifiedResult={...providerResult,transactionId:providerResult.transactionId||callbackTransactionId||null};
  const result = await verifyAndApplyOpayStatus({ db, intent, providerResult:verifiedResult, callback:true, ipAddress });
  return { ...result, providerStatus: providerResult.status };
}

async function handleOpayReturn({ db, encryptionKey, adapter, reference, ipAddress = null }) {
  const intent = loadOpayIntent(db, reference);
  if (!intent || intent.status !== 'pending') return intent ? { status: intent.status } : { status: 'not_found' };
  const credentials = decryptJson(intent.configuration_enc, encryptionKey);
  const providerResult = await adapter.queryPaymentStatus({ credentials, reference: intent.reference, orderNo: intent.provider_order_no });
  return verifyAndApplyOpayStatus({ db, encryptionKey, adapter, intent, providerResult, ipAddress });
}

module.exports = {
  handleOpayReturn,
  handleOpayWebhook,
  loadOpayIntent,
  mapProviderStatus,
  refreshOpayPayment,
  verifyAndApplyOpayStatus,
};
