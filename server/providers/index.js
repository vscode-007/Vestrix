// Provider integrations are explicit adapters, not configuration-only placeholders.
// Register an adapter here only after implementing and testing its server-side contract.
const miningAdapters = new Map();
const paymentAdapters = new Map();
const { createOpayAdapter } = require('./opay');

registerPaymentAdapter('opay', createOpayAdapter());

function getMiningAdapter(key) { return miningAdapters.get(key) || null; }
function getPaymentAdapter(key) { return paymentAdapters.get(key) || null; }
function registerMiningAdapter(key, adapter) {
  if (!key || typeof adapter?.verifyEarnings !== 'function') throw new TypeError('A mining adapter must implement verifyEarnings.');
  miningAdapters.set(key, adapter);
}
function registerPaymentAdapter(key, adapter) {
  if (!key || typeof adapter?.createPayment !== 'function' || typeof adapter?.verifyWebhook !== 'function') throw new TypeError('A payment adapter must implement createPayment and verifyWebhook.');
  paymentAdapters.set(key, adapter);
}

module.exports = { getMiningAdapter, getPaymentAdapter, registerMiningAdapter, registerPaymentAdapter };
