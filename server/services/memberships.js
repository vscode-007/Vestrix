const { AppError, nowIso, newReference, parseJson, sendNotification } = require('../lib/helpers');
const { getBalance, postTransaction } = require('../lib/ledger');

function getFreePlan(db) {
  const plan = db.prepare('SELECT * FROM membership_plans WHERE level=0 AND is_active=1').get();
  if (!plan) throw new AppError(503, 'NO_DEFAULT_MEMBERSHIP', 'The default free membership is not configured.');
  return plan;
}

function createSubscription(db, { userId, plan, startsAt = nowIso(), expiresAt = null, status = 'active' }) {
  const snapshot = {
    id: plan.id,
    level: plan.level,
    name: plan.name,
    priceMinor: plan.price_minor,
    currency: plan.currency,
    referralCommissionMinor: plan.referral_commission_minor,
    taskRewardMinor: plan.task_reward_minor,
    dailyTaskLimit: plan.daily_task_limit,
    durationDays: plan.duration_days,
    benefits: parseJson(plan.benefits_json, []),
  };
  const result = db.prepare(`INSERT INTO subscriptions
    (user_id, plan_id, plan_snapshot_json, reference, starts_at, expires_at, status, created_at)
    VALUES (:userId, :planId, :snapshot, :reference, :startsAt, :expiresAt, :status, :createdAt)`)
    .run({ userId, planId: plan.id, snapshot: JSON.stringify(snapshot), reference: newReference('SUB'), startsAt, expiresAt, status, createdAt: nowIso() });
  return db.prepare('SELECT * FROM subscriptions WHERE id=:id').get({ id: result.lastInsertRowid });
}

function ensureCurrentMembership(db, userId) {
  const now = nowIso();
  let current = db.prepare(`SELECT s.*, p.level, p.name, p.price_minor, p.currency, p.referral_commission_minor,
      p.task_reward_minor, p.daily_task_limit, p.duration_days, p.benefits_json, p.is_active AS plan_active
    FROM subscriptions s JOIN membership_plans p ON p.id=s.plan_id
    WHERE s.user_id=:userId AND s.status='active' ORDER BY s.starts_at DESC, s.id DESC LIMIT 1`).get({ userId });
  if (current?.expires_at && current.expires_at <= now) {
    db.transaction(() => {
      db.prepare(`UPDATE subscriptions SET status='expired' WHERE id=:id AND status='active'`).run({ id: current.id });
      current = db.prepare(`SELECT s.*, p.level, p.name, p.price_minor, p.currency, p.referral_commission_minor,
          p.task_reward_minor, p.daily_task_limit, p.duration_days, p.benefits_json, p.is_active AS plan_active
        FROM subscriptions s JOIN membership_plans p ON p.id=s.plan_id
        WHERE s.user_id=:userId AND s.status='active' ORDER BY s.starts_at DESC, s.id DESC LIMIT 1`).get({ userId });
      if (!current) {
        const free = getFreePlan(db);
        createSubscription(db, { userId, plan: free });
        current = db.prepare(`SELECT s.*, p.level, p.name, p.price_minor, p.currency, p.referral_commission_minor,
            p.task_reward_minor, p.daily_task_limit, p.duration_days, p.benefits_json, p.is_active AS plan_active
          FROM subscriptions s JOIN membership_plans p ON p.id=s.plan_id
          WHERE s.user_id=:userId AND s.status='active' ORDER BY s.starts_at DESC, s.id DESC LIMIT 1`).get({ userId });
        sendNotification(db, { userId, category: 'membership', title: 'Membership renewed to free access', body: 'Your paid membership expired. Your account now has the default free access level.', link: '/membership' });
      }
    });
  }
  if (!current) {
    db.transaction(() => createSubscription(db, { userId, plan: getFreePlan(db) }));
    return ensureCurrentMembership(db, userId);
  }
  return current;
}

function membershipSnapshot(current) {
  return {
    id: current.plan_id,
    level: current.level,
    name: current.name,
    priceMinor: current.price_minor,
    currency: current.currency,
    referralCommissionMinor: current.referral_commission_minor,
    taskRewardMinor: current.task_reward_minor,
    dailyTaskLimit: current.daily_task_limit,
    durationDays: current.duration_days,
    benefits: parseJson(current.benefits_json, []),
    status: current.status,
    startsAt: current.starts_at,
    expiresAt: current.expires_at,
    subscriptionReference: current.reference,
  };
}

function subscribeUser(db, { userId, planId, actorUserId = userId }) {
  return db.transaction(() => {
    const user = db.prepare('SELECT id, referred_by_user_id FROM users WHERE id=:id').get({ id: userId });
    if (!user) throw new AppError(404, 'USER_NOT_FOUND', 'User account was not found.');
    const plan = db.prepare('SELECT * FROM membership_plans WHERE id=:id AND is_active=1').get({ id: planId });
    if (!plan) throw new AppError(404, 'PLAN_UNAVAILABLE', 'That membership plan is not available.');
    const current = ensureCurrentMembership(db, userId);
    const currentLevel = Number(current.level);
    if (plan.level === currentLevel && plan.level !== 0) throw new AppError(409, 'ALREADY_ON_PLAN', 'You already have this membership. You can renew when it expires.');
    if (plan.level < currentLevel && plan.level !== 0) throw new AppError(400, 'DOWNGRADE_NOT_ALLOWED', 'Choose a plan at your current level or higher.');
    if (plan.level === 0 && currentLevel === 0) throw new AppError(409, 'ALREADY_ON_FREE', 'Your account already has free access.');

    let purchaseTransaction = null;
    if (plan.price_minor > 0) {
      const available = getBalance(db, userId, 'available_earnings', plan.currency);
      if (available < plan.price_minor) throw new AppError(402, 'INSUFFICIENT_BALANCE', `You need ${plan.currency} ${(plan.price_minor / 100).toFixed(2)} in available funds to purchase this membership.`);
      purchaseTransaction = postTransaction(db, {
        type: 'membership_payment',
        description: `Membership purchase: ${plan.name}`,
        currency: plan.currency,
        idempotencyKey: `membership:${userId}:${plan.id}:${Date.now()}`,
        actorUserId,
        metadata: { userId, planId: plan.id, planLevel: plan.level },
        entries: [
          { account: { userId, bucket: 'available_earnings' }, debit: plan.price_minor },
          { account: { bucket: 'membership_revenue' }, credit: plan.price_minor },
        ],
      });
    }

    const now = nowIso();
    db.prepare(`UPDATE subscriptions SET status='cancelled' WHERE user_id=:userId AND status='active'`).run({ userId });
    const expiresAt = plan.duration_days ? new Date(Date.now() + plan.duration_days * 86400000).toISOString() : null;
    const subscription = createSubscription(db, { userId, plan, startsAt: now, expiresAt });

    if (plan.level > 0 && user.referred_by_user_id) createReferralCommission(db, { referrerId: user.referred_by_user_id, referredUserId: userId, subscription, actorUserId });
    sendNotification(db, { userId, category: 'membership', title: 'Membership updated', body: `${plan.name} is now active${expiresAt ? ` until ${new Date(expiresAt).toLocaleDateString('en-US')}` : ''}.`, link: '/membership' });
    return { subscription, purchaseTransaction };
  });
}

function createReferralCommission(db, { referrerId, referredUserId, subscription, actorUserId }) {
  const prior = db.prepare('SELECT id FROM referral_commissions WHERE referred_user_id=:userId').get({ userId: referredUserId });
  if (prior) return null;
  const referrerPlan = ensureCurrentMembership(db, referrerId);
  const amount = Number(referrerPlan.referral_commission_minor || 0);
  if (amount <= 0) return null;
  const commission = db.prepare(`INSERT INTO referral_commissions
    (referrer_user_id, referred_user_id, subscription_id, amount_minor, currency, status, created_at)
    VALUES (:referrerId, :referredId, :subscriptionId, :amount, 'USD', 'pending', :createdAt)`)
    .run({ referrerId, referredId: referredUserId, subscriptionId: subscription.id, amount, createdAt: nowIso() });
  const tx = postTransaction(db, {
    type: 'referral_commission',
    description: 'Subscribed referral commission (pending settlement)',
    currency: 'USD',
    idempotencyKey: `referral-commission:${referredUserId}`,
    actorUserId,
    metadata: { referralCommissionId: commission.lastInsertRowid, referredUserId, subscriptionId: subscription.id, planLevelAtEvent: referrerPlan.level },
    entries: [
      { account: { bucket: 'referral_commission_expense' }, debit: amount },
      { account: { userId: referrerId, bucket: 'referral_commissions' }, credit: amount },
    ],
  });
  db.prepare('UPDATE referral_commissions SET ledger_transaction_id=:txId WHERE id=:id').run({ txId: tx.id, id: commission.lastInsertRowid });
  sendNotification(db, { userId: referrerId, category: 'referral', title: 'A referral subscribed', body: `A subscribed referral qualified. ${formatMoney(amount)} has been recorded as a pending commission.`, link: '/referrals' });
  return commission.lastInsertRowid;
}

function formatMoney(minor) {
  return `USD ${(minor / 100).toFixed(2)}`;
}

function countSubscribedReferrals(db, userId) {
  const row = db.prepare(`SELECT COUNT(DISTINCT rr.referred_user_id) AS count
    FROM referral_relationships rr JOIN subscriptions s ON s.user_id=rr.referred_user_id
    JOIN membership_plans p ON p.id=s.plan_id
    WHERE rr.referrer_user_id=:userId AND p.level > 0`)
    .get({ userId });
  return Number(row?.count || 0);
}

function referralStats(db, userId) {
  const total = Number(db.prepare('SELECT COUNT(*) AS count FROM referral_relationships WHERE referrer_user_id=:userId').get({ userId }).count || 0);
  const subscribed = countSubscribedReferrals(db, userId);
  const pending = Math.max(0, total - subscribed);
  const earnings = db.prepare(`SELECT COALESCE(SUM(amount_minor),0) AS total FROM referral_commissions WHERE referrer_user_id=:userId AND status <> 'reversed'`).get({ userId });
  return { total, subscribed, pending, conversionRate: total ? Math.round((subscribed / total) * 1000) / 10 : 0, earningsMinor: Number(earnings.total || 0) };
}

function listPlans(db) {
  return db.prepare('SELECT * FROM membership_plans WHERE is_active=1 ORDER BY display_order, level').all().map((plan) => ({
    id: plan.id,
    level: plan.level,
    name: plan.name,
    priceMinor: plan.price_minor,
    currency: plan.currency,
    referralCommissionMinor: plan.referral_commission_minor,
    taskRewardMinor: plan.task_reward_minor,
    dailyTaskLimit: plan.daily_task_limit,
    durationDays: plan.duration_days,
    benefits: parseJson(plan.benefits_json, []),
  }));
}

module.exports = { getFreePlan, createSubscription, ensureCurrentMembership, membershipSnapshot, subscribeUser, countSubscribedReferrals, referralStats, listPlans };
