const { AppError, newReference, nowIso, parseJson } = require('./helpers');

function accountId(db, { userId = null, bucket, currency }) {
  const code = userId == null ? `platform:${bucket}:${currency}` : `user:${userId}:${bucket}:${currency}`;
  db.prepare(`INSERT OR IGNORE INTO ledger_accounts (account_code, user_id, bucket, currency)
    VALUES (:code, :userId, :bucket, :currency)`)
    .run({ code, userId, bucket, currency });
  const account = db.prepare('SELECT id FROM ledger_accounts WHERE account_code = :code').get({ code });
  if (!account) throw new Error(`Unable to create ledger account ${code}`);
  return account.id;
}

function postTransaction(db, {
  type,
  description,
  currency,
  idempotencyKey,
  actorUserId = null,
  metadata = {},
  entries,
  referencePrefix = 'VX',
}) {
  if (!Array.isArray(entries) || entries.length < 2) throw new Error('A ledger transaction requires at least two entries.');
  if (idempotencyKey) {
    const existing = db.prepare('SELECT * FROM ledger_transactions WHERE idempotency_key = :key').get({ key: idempotencyKey });
    if (existing) return { ...existing, created: false };
  }
  const normalized = entries.map((entry) => {
    const debit = Number(entry.debit || 0);
    const credit = Number(entry.credit || 0);
    if (!Number.isSafeInteger(debit) || !Number.isSafeInteger(credit) || debit < 0 || credit < 0 || (debit > 0) === (credit > 0)) {
      throw new Error('Ledger entries must contain one positive integer debit or credit.');
    }
    if (entry.currency && entry.currency !== currency) throw new Error('A single ledger transaction cannot mix currencies.');
    const id = accountId(db, { ...entry.account, currency });
    return { accountId: id, debit, credit };
  });
  const debitTotal = normalized.reduce((sum, row) => sum + row.debit, 0);
  const creditTotal = normalized.reduce((sum, row) => sum + row.credit, 0);
  if (!Number.isSafeInteger(debitTotal) || debitTotal !== creditTotal || debitTotal <= 0) {
    throw new AppError(400, 'UNBALANCED_LEDGER', 'The financial operation could not be balanced; no funds were changed.');
  }

  return db.transaction(() => {
    if (idempotencyKey) {
      const existing = db.prepare('SELECT * FROM ledger_transactions WHERE idempotency_key = :key').get({ key: idempotencyKey });
      if (existing) return { ...existing, created: false };
    }
    const reference = newReference(referencePrefix);
    const tx = db.prepare(`INSERT INTO ledger_transactions
      (reference, type, status, idempotency_key, description, metadata_json, actor_user_id, created_at)
      VALUES (:reference, :type, 'posted', :key, :description, :metadata, :actor, :createdAt)`)
      .run({ reference, type, key: idempotencyKey || null, description, metadata: JSON.stringify(metadata), actor: actorUserId, createdAt: nowIso() });
    const insertEntry = db.prepare(`INSERT INTO ledger_entries (transaction_id, account_id, debit_minor, credit_minor)
      VALUES (:transactionId, :accountId, :debit, :credit)`);
    for (const row of normalized) insertEntry.run({ transactionId: tx.lastInsertRowid, accountId: row.accountId, debit: row.debit, credit: row.credit });
    return { id: tx.lastInsertRowid, reference, type, status: 'posted', idempotency_key: idempotencyKey, created: true };
  });
}

function getBalance(db, userId, bucket, currency = 'USD') {
  const row = db.prepare(`SELECT COALESCE(SUM(e.credit_minor - e.debit_minor), 0) AS balance
    FROM ledger_accounts a LEFT JOIN ledger_entries e ON e.account_id=a.id
    LEFT JOIN ledger_transactions t ON t.id=e.transaction_id AND t.status='posted'
    WHERE a.user_id=:userId AND a.bucket=:bucket AND a.currency=:currency AND (e.id IS NULL OR t.id IS NOT NULL)`)
    .get({ userId, bucket, currency });
  return Number(row?.balance || 0);
}

function getWalletBalances(db, userId) {
  const rows = db.prepare(`SELECT a.bucket, a.currency,
      COALESCE(SUM(CASE WHEN t.status='posted' THEN e.credit_minor-e.debit_minor ELSE 0 END), 0) AS balance_minor
    FROM ledger_accounts a LEFT JOIN ledger_entries e ON e.account_id=a.id
    LEFT JOIN ledger_transactions t ON t.id=e.transaction_id
    WHERE a.user_id=:userId
    GROUP BY a.bucket, a.currency ORDER BY a.currency, a.bucket`).all({ userId });
  const buckets = ['available_earnings', 'pending_earnings', 'investment_capital', 'investment_returns', 'mining_earnings', 'referral_commissions', 'task_survey_rewards', 'withdrawal_hold'];
  const balances = {};
  for (const row of rows) {
    if (!balances[row.currency]) balances[row.currency] = {};
    balances[row.currency][row.bucket] = Number(row.balance_minor || 0);
  }
  for (const currency of Object.keys(balances)) {
    for (const bucket of buckets) balances[currency][bucket] ||= 0;
    balances[currency].withdrawable = balances[currency].available_earnings;
    balances[currency].total_ledger = buckets.reduce((sum, bucket) => sum + balances[currency][bucket], 0);
  }
  return balances;
}

function listTransactions(db, userId, limit = 50) {
  return db.prepare(`SELECT t.id, t.reference, t.type, t.description, t.metadata_json, t.created_at,
      a.bucket, a.currency, e.debit_minor, e.credit_minor
    FROM ledger_entries e JOIN ledger_accounts a ON a.id=e.account_id
    JOIN ledger_transactions t ON t.id=e.transaction_id
    WHERE a.user_id=:userId AND t.status='posted'
    ORDER BY t.created_at DESC, t.id DESC LIMIT :limit`).all({ userId, limit }).map((row) => ({
      id: row.id,
      reference: row.reference,
      type: row.type,
      description: row.description,
      bucket: row.bucket,
      currency: row.currency,
      debitMinor: Number(row.debit_minor),
      creditMinor: Number(row.credit_minor),
      createdAt: row.created_at,
      metadata: parseJson(row.metadata_json, {}),
    }));
}

function listAllTransactions(db, { limit = 100, offset = 0, search = '' } = {}) {
  const q = `%${String(search).trim()}%`;
  return db.prepare(`SELECT t.id, t.reference, t.type, t.description, t.status, t.metadata_json, t.created_at,
      u.username AS user_name, a.bucket, a.currency, e.debit_minor, e.credit_minor
    FROM ledger_transactions t JOIN ledger_entries e ON e.transaction_id=t.id
    JOIN ledger_accounts a ON a.id=e.account_id LEFT JOIN users u ON u.id=a.user_id
    WHERE (:search='' OR t.reference LIKE :q OR t.type LIKE :q OR u.username LIKE :q)
    ORDER BY t.created_at DESC, t.id DESC LIMIT :limit OFFSET :offset`)
    .all({ search: String(search).trim(), q, limit, offset });
}

module.exports = { accountId, postTransaction, getBalance, getWalletBalances, listTransactions, listAllTransactions };
