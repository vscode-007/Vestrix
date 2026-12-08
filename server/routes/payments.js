const express = require('express');
const { asyncRoute, safeIp } = require('../lib/helpers');
const { getPaymentAdapter } = require('../providers');
const { handleOpayReturn, handleOpayWebhook } = require('../services/payments');

function makePaymentRouter({ db, encryptionKey }) {
  const router = express.Router();

  router.post('/webhooks/opay', asyncRoute(async (req, res) => {
    const adapter = getPaymentAdapter('opay');
    if (!adapter) return res.status(503).json({ error: { code: 'OPAY_ADAPTER_UNAVAILABLE', message: 'OPay notifications are not available.' } });
    await handleOpayWebhook({ db, encryptionKey, adapter, event: req.body, ipAddress: safeIp(req) });
    return res.status(200).json({ received: true });
  }));

  router.get('/payments/opay/return', asyncRoute(async (req, res) => {
    const reference = String(req.query.reference || '').slice(0, 120);
    const adapter = getPaymentAdapter('opay');
    if (adapter && reference) {
      try {
        await handleOpayReturn({ db, encryptionKey, adapter, reference, ipAddress: safeIp(req) });
      } catch (error) {
        // The customer redirect must never be treated as proof of payment. Signed callbacks and
        // authenticated status queries are responsible for settlement; send the browser back
        // to the wallet even when OPay is temporarily unavailable.
        if (error?.code !== 'PAYMENT_NOT_FOUND' && error?.code !== 'OPAY_ORDER_NOT_FOUND') {
          console.warn('[opay] return status refresh deferred:', error?.code || 'provider_error');
        }
      }
    }
    return res.redirect(303, '/#/wallet');
  }));

  return router;
}

module.exports = { makePaymentRouter };
