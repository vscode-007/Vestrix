const express = require('express');
const { AppError, asyncRoute, nowIso, newReference, safeText, asInteger, parseJson, getSetting, toMinor, validHttpUrl, sendNotification, safeIp, audit } = require('../lib/helpers');
const { getBalance, getWalletBalances, listTransactions, postTransaction } = require('../lib/ledger');
const { ensureCurrentMembership, membershipSnapshot, listPlans, referralStats, countSubscribedReferrals, subscribeUser } = require('../services/memberships');
const { taskEligibility, surveyEligibility, projectEligibility, miningEligibility } = require('../services/eligibility');
const { requireAuth, requireVerified } = require('../middleware');
const { verifyPassword, hashPassword, encryptJson, decryptJson } = require('../lib/crypto');
const { getPaymentAdapter } = require('../providers');
const { opayUrls } = require('../services/payment-urls');
const { loadOpayIntent, refreshOpayPayment } = require('../services/payments');

function makeUserRouter({ db, env, encryptionKey }) {
  const router = express.Router();
  router.use(requireAuth(db));

  router.get('/dashboard', asyncRoute(async (req, res) => {
    const membership = membershipSnapshot(ensureCurrentMembership(db, req.user.id));
    const balances = getWalletBalances(db, req.user.id);
    const referrals = referralStats(db, req.user.id);
    const tasksCompleted = Number(db.prepare(`SELECT COUNT(*) AS count FROM task_submissions WHERE user_id=:id AND status IN ('approved','overridden')`).get({ id: req.user.id }).count || 0);
    const tasksPending = Number(db.prepare(`SELECT COUNT(*) AS count FROM task_submissions WHERE user_id=:id AND status IN ('under_review','on_hold')`).get({ id: req.user.id }).count || 0);
    const surveysCompleted = Number(db.prepare(`SELECT COUNT(*) AS count FROM survey_submissions WHERE user_id=:id AND status IN ('approved','overridden')`).get({ id: req.user.id }).count || 0);
    const surveysPending = Number(db.prepare(`SELECT COUNT(*) AS count FROM survey_submissions WHERE user_id=:id AND status IN ('under_review','on_hold')`).get({ id: req.user.id }).count || 0);
    const dayStart = new Date(); dayStart.setUTCHours(0, 0, 0, 0);
    const tasksToday = Number(db.prepare(`SELECT COUNT(*) AS count FROM task_submissions WHERE user_id=:id AND status <> 'rejected' AND created_at >= :start`).get({ id: req.user.id, start: dayStart.toISOString() }).count || 0);
    const availableTasks = db.prepare(`SELECT * FROM tasks WHERE status='active' ORDER BY created_at DESC LIMIT 25`).all()
      .filter((task) => taskEligibility(db, req.user, task).eligible).length;
    const availableSurveys = db.prepare(`SELECT * FROM surveys WHERE status='active' ORDER BY created_at DESC LIMIT 25`).all()
      .filter((survey) => surveyEligibility(db, req.user, survey).eligible).length;
    const activeInvestments = Number(db.prepare(`SELECT COUNT(DISTINCT project_id) AS count FROM investment_purchases ip
      JOIN investment_projects p ON p.id=ip.project_id WHERE ip.user_id=:id AND p.status NOT IN ('completed','cancelled','archived')`).get({ id: req.user.id }).count || 0);
    const recentTransactions = listTransactions(db, req.user.id, 6);
    const notifications = db.prepare(`SELECT id, category, title, body, link, created_at FROM notifications
      WHERE user_id=:id AND read_at IS NULL ORDER BY created_at DESC LIMIT 4`).all({ id: req.user.id });
    res.json({
      membership,
      balances,
      referrals,
      activity: { tasksCompleted, tasksPending, tasksToday, surveysCompleted, surveysPending, availableTasks, availableSurveys, activeInvestments },
      recentTransactions,
      notifications,
      withdrawalRequirement: getSetting(db, 'required_subscribed_referrals', 3),
    });
  }));

  router.get('/me', (req, res) => {
    const user = db.prepare('SELECT * FROM users WHERE id=:id').get({ id: req.user.id });
    const payment = user.payment_details_enc ? decryptJson(user.payment_details_enc, encryptionKey) : null;
    res.json({ user: { ...require('../lib/helpers').publicUser(db, user), locationIds: { countryId: user.country_id, stateId: user.state_id, cityId: user.city_id } }, paymentDetails: payment ? { bankName: payment.bankName, accountName: payment.accountName, accountLast4: payment.accountNumber.slice(-4) } : null });
  });

  router.patch('/me/profile', asyncRoute(async (req, res) => {
    const currentPassword = String(req.body.currentPassword || '');
    if (!currentPassword || !await verifyPassword(currentPassword, req.user.password_hash)) throw new AppError(403, 'PASSWORD_REQUIRED', 'Enter your current password to update profile details.');
    const fullName = safeText(req.body.fullName, { max: 100, min: 2, field: 'Full name' });
    const phone = String(req.body.phone || '').trim();
    if (!/^\+?[0-9\s().-]{7,24}$/.test(phone)) throw new AppError(400, 'INVALID_PHONE', 'Enter a valid phone number.');
    const countryId = Number(req.body.countryId);
    const stateId = Number(req.body.stateId);
    const cityId = Number(req.body.cityId);
    const validLocation = db.prepare(`SELECT 1 FROM cities ci JOIN states s ON s.id=ci.state_id JOIN countries c ON c.id=s.country_id
      WHERE ci.id=:city AND s.id=:state AND c.id=:country AND ci.is_enabled=1 AND s.is_enabled=1 AND c.is_enabled=1`)
      .get({ city: cityId, state: stateId, country: countryId });
    if (!validLocation) throw new AppError(400, 'INVALID_LOCATION', 'Select a supported country, state and city.');
    db.prepare(`UPDATE users SET full_name=:name, phone=:phone, country_id=:country, state_id=:state, city_id=:city, updated_at=:now WHERE id=:id`)
      .run({ name: fullName, phone: normalizePhone(phone), country: countryId, state: stateId, city: cityId, now: nowIso(), id: req.user.id });
    res.json({ message: 'Profile updated.' });
  }));

  router.patch('/me/payment-details', requireVerified, asyncRoute(async (req, res) => {
    if (!await verifyPassword(String(req.body.currentPassword || ''), req.user.password_hash)) throw new AppError(403, 'PASSWORD_REQUIRED', 'Enter your current password to update payout details.');
    const bankName = safeText(req.body.bankName, { max: 100, min: 2, field: 'Bank name' });
    const accountName = safeText(req.body.accountName, { max: 100, min: 2, field: 'Account name' });
    const accountNumber = String(req.body.accountNumber || '').replace(/\s/g, '');
    if (!/^\d{8,20}$/.test(accountNumber)) throw new AppError(400, 'INVALID_ACCOUNT', 'Enter a valid bank account number.');
    const phone = String(req.body.phone || '').trim();
    if (phone && !/^\+?[0-9\s().-]{7,24}$/.test(phone)) throw new AppError(400, 'INVALID_PHONE', 'Enter a valid phone number.');
    const encrypted = encryptJson({ bankName, accountName, accountNumber, phone: normalizePhone(phone || req.user.phone), updatedAt: nowIso() }, encryptionKey);
    db.prepare('UPDATE users SET payment_details_enc=:details, updated_at=:now WHERE id=:id').run({ details: encrypted, now: nowIso(), id: req.user.id });
    res.json({ message: 'Payout details saved securely.', paymentDetails: { bankName, accountName, accountLast4: accountNumber.slice(-4) } });
  }));

  router.post('/me/change-password', asyncRoute(async (req, res) => {
    const oldPassword = String(req.body.currentPassword || '');
    const password = String(req.body.newPassword || '');
    if (!await verifyPassword(oldPassword, req.user.password_hash)) throw new AppError(403, 'PASSWORD_INVALID', 'Current password is incorrect.');
    if (password.length < 10 || password.length > 128) throw new AppError(400, 'WEAK_PASSWORD', 'New password must be at least 10 characters.');
    if (password !== String(req.body.confirmPassword || '')) throw new AppError(400, 'PASSWORD_MISMATCH', 'The passwords do not match.');
    const passwordHash = await hashPassword(password);
    db.prepare('UPDATE users SET password_hash=:hash, updated_at=:now WHERE id=:id').run({ hash: passwordHash, now: nowIso(), id: req.user.id });
    res.json({ message: 'Password changed. Other active sessions will be signed out after their next request.' });
  }));

  router.get('/memberships', (req, res) => {
    const current = membershipSnapshot(ensureCurrentMembership(db, req.user.id));
    const history = db.prepare(`SELECT s.id, s.plan_snapshot_json, s.status, s.starts_at, s.expires_at, s.reference
      FROM subscriptions s WHERE s.user_id=:id ORDER BY s.created_at DESC LIMIT 20`).all({ id: req.user.id }).map((row) => ({ ...row, plan: safeJson(row.plan_snapshot_json) }));
    res.json({ plans: listPlans(db), current, history });
  });

  router.post('/memberships/subscribe', requireVerified, asyncRoute(async (req, res) => {
    const planId = asInteger(req.body.planId, { min: 1, field: 'Plan' });
    const result = subscribeUser(db, { userId: req.user.id, planId });
    res.status(201).json({ message: 'Membership updated.', subscription: result.subscription, purchase: result.purchaseTransaction?.reference || null });
  }));

  router.get('/referrals', (req, res) => {
    const stats = referralStats(db, req.user.id);
    const referrals = db.prepare(`SELECT u.username, u.created_at, u.status,
      MAX(CASE WHEN p.level > 0 THEN 1 ELSE 0 END) AS subscribed,
      (SELECT MAX(s2.created_at) FROM subscriptions s2 JOIN membership_plans p2 ON p2.id=s2.plan_id WHERE s2.user_id=u.id AND p2.level>0) AS first_paid_at
      FROM referral_relationships r JOIN users u ON u.id=r.referred_user_id
      LEFT JOIN subscriptions s ON s.user_id=u.id LEFT JOIN membership_plans p ON p.id=s.plan_id
      WHERE r.referrer_user_id=:id GROUP BY u.id ORDER BY u.created_at DESC LIMIT 100`).all({ id: req.user.id })
      .map((row) => ({ username: row.username, registeredAt: row.created_at, status: row.status, subscribed: Boolean(row.subscribed), subscribedAt: row.first_paid_at }));
    const commissions = db.prepare(`SELECT rc.amount_minor, rc.currency, rc.status, rc.created_at, u.username AS referred_username
      FROM referral_commissions rc JOIN users u ON u.id=rc.referred_user_id
      WHERE rc.referrer_user_id=:id ORDER BY rc.created_at DESC LIMIT 50`).all({ id: req.user.id });
    const base = String(env.PUBLIC_BASE_URL || '').replace(/\/$/, '');
    res.json({ stats, link: `${base || ''}/?ref=${encodeURIComponent(req.user.referral_code)}`, code: req.user.referral_code, referrals, commissions });
  });

  router.get('/tasks', (req, res) => {
    const rows = db.prepare(`SELECT t.*, c.name AS country_name, s.name AS state_name, ci.name AS city_name
      FROM tasks t LEFT JOIN countries c ON c.id=t.target_country_id LEFT JOIN states s ON s.id=t.target_state_id
      LEFT JOIN cities ci ON ci.id=t.target_city_id WHERE t.status IN ('active','scheduled') ORDER BY t.created_at DESC LIMIT 100`).all();
    res.json({ items: rows.map((task) => ({
      id: task.id, title: task.title, description: task.description, category: task.category, platform: task.platform,
      targetAccount: task.target_account, targetUrl: task.target_url, instructions: task.instructions,
      requiredDurationSeconds: task.required_duration_seconds, rewardMinor: task.reward_minor, currency: task.currency,
      startsAt: task.starts_at, expiresAt: task.expires_at, status: task.status,
      location: { country: task.country_name, state: task.state_name, city: task.city_name },
      ...taskEligibility(db, req.user, task),
    })) });
  });

  router.post('/tasks/:id/submit', requireVerified, asyncRoute(async (req, res) => {
    ensureSubmissionsEnabled(db, 'task_submissions_enabled');
    const taskId = asInteger(req.params.id, { min: 1, field: 'Task' });
    const task = db.prepare('SELECT * FROM tasks WHERE id=:id').get({ id: taskId });
    if (!task) throw new AppError(404, 'TASK_NOT_FOUND', 'Task was not found.');
    const eligibility = taskEligibility(db, req.user, task);
    if (!eligibility.eligible) throw new AppError(403, 'TASK_INELIGIBLE', eligibility.reason);
    const proofUrl = req.body.proofUrl ? validHttpUrl(req.body.proofUrl, 'Proof URL', { optional: true }) : null;
    const evidenceText = req.body.evidenceText ? safeText(req.body.evidenceText, { max: 1500, min: 5, field: 'Evidence' }) : null;
    if (!proofUrl && !evidenceText) throw new AppError(400, 'EVIDENCE_REQUIRED', 'Provide a proof link or a short description of your evidence.');
    const duplicateProof = proofUrl && db.prepare(`SELECT id FROM task_submissions WHERE proof_url=:url AND user_id<>:userId AND status <> 'rejected' LIMIT 1`).get({ url: proofUrl, userId: req.user.id });
    const result = db.transaction(() => {
      const taskSnapshot = { title: task.title, description: task.description, category: task.category, platform: task.platform, targetAccount: task.target_account, targetUrl: task.target_url, instructions: task.instructions, rewardMinor: Number(task.reward_minor), currency: task.currency, rewardVerified: true, capturedAt: nowIso() };
      const insert = db.prepare(`INSERT INTO task_submissions
        (task_id,user_id,proof_url,evidence_text,reward_minor,currency,task_snapshot_json,snapshot_version,status,automated_decision,automated_reason,created_at,updated_at)
        VALUES (:taskId,:userId,:proof,:evidence,:reward,:currency,:snapshot,1,'under_review','manual_review',:reason,:now,:now)`)
        .run({ taskId, userId: req.user.id, proof: proofUrl, evidence: evidenceText, reward: Number(task.reward_minor), currency: task.currency, snapshot: JSON.stringify(taskSnapshot), reason: duplicateProof ? 'Potential duplicate proof link detected; manual review required.' : 'No verified social-platform API adapter is configured; manual evidence review is required.', now: nowIso() });
      db.prepare(`INSERT INTO task_verification_records (submission_id, actor_type, method, decision, reason, created_at)
        VALUES (:submissionId,'system','evidence_screening','manual_review',:reason,:now)`)
        .run({ submissionId: insert.lastInsertRowid, reason: duplicateProof ? 'Potential duplicate proof link; held for human review.' : 'A verified platform API is unavailable, so no automated approval was asserted.', now: nowIso() });
      if (duplicateProof) require('../lib/helpers').securityEvent(db, { userId: req.user.id, eventType: 'duplicate_task_proof', severity: 'warning', ipAddress: safeIp(req), details: { taskId } });
      sendNotification(db, { userId: req.user.id, category: 'task', title: 'Task sent for review', body: 'Your evidence is queued for manual review. No reward is credited until it is approved.', link: '/tasks' });
      return insert.lastInsertRowid;
    });
    res.status(201).json({ message: 'Submission received and queued for manual review.', submissionId: result, status: 'under_review' });
  }));

  router.get('/task-submissions', (req, res) => {
    const items = db.prepare(`SELECT ts.*,t.title AS current_title,t.platform AS current_platform FROM task_submissions ts
      JOIN tasks t ON t.id=ts.task_id WHERE ts.user_id=:id ORDER BY ts.created_at DESC LIMIT 100`).all({ id: req.user.id })
      .map((row) => { const snapshot=safeJson(row.task_snapshot_json); return { id:row.id,taskId:row.task_id,title:snapshot.title||row.current_title,platform:snapshot.platform||row.current_platform,rewardMinor:Number(row.reward_minor),currency:row.currency,proofUrl:row.proof_url,evidenceText:row.evidence_text,status:row.status,reason:row.decision_reason||row.automated_reason,createdAt:row.created_at,decidedAt:row.decided_at,snapshotVersion:Number(row.snapshot_version),rewardSnapshotVerified:snapshot.rewardVerified===true }; });
    res.json({ items });
  });

  router.get('/surveys', (req, res) => {
    const rows = db.prepare(`SELECT sv.*, c.name AS country_name, s.name AS state_name, ci.name AS city_name
      FROM surveys sv LEFT JOIN countries c ON c.id=sv.target_country_id LEFT JOIN states s ON s.id=sv.target_state_id
      LEFT JOIN cities ci ON ci.id=sv.target_city_id WHERE sv.status IN ('active','scheduled') ORDER BY sv.created_at DESC LIMIT 100`).all();
    res.json({ items: rows.map((survey) => ({
      id: survey.id, title: survey.title, description: survey.description, questions: safeJson(survey.questions_json), surveyUrl: survey.survey_url,
      rewardMinor: survey.reward_minor, currency: survey.currency, estimatedMinutes: survey.estimated_minutes,
      startsAt: survey.starts_at, expiresAt: survey.expires_at, status: survey.status,
      location: { country: survey.country_name, state: survey.state_name, city: survey.city_name }, ...surveyEligibility(db, req.user, survey),
    })) });
  });

  router.post('/surveys/:id/submit', requireVerified, asyncRoute(async (req, res) => {
    ensureSubmissionsEnabled(db, 'task_submissions_enabled');
    const surveyId = asInteger(req.params.id, { min: 1, field: 'Survey' });
    const survey = db.prepare('SELECT * FROM surveys WHERE id=:id').get({ id: surveyId });
    if (!survey) throw new AppError(404, 'SURVEY_NOT_FOUND', 'Survey was not found.');
    const eligibility = surveyEligibility(db, req.user, survey);
    if (!eligibility.eligible) throw new AppError(403, 'SURVEY_INELIGIBLE', eligibility.reason);
    const proofUrl = req.body.proofUrl ? validHttpUrl(req.body.proofUrl, 'Proof URL', { optional: true }) : null;
    const evidenceText = req.body.evidenceText ? safeText(req.body.evidenceText, { max: 1500, min: 5, field: 'Evidence' }) : null;
    if (!proofUrl && !evidenceText) throw new AppError(400, 'EVIDENCE_REQUIRED', 'Provide a completion reference or brief evidence note.');
    const surveySnapshot = { title: survey.title, description: survey.description, surveyUrl: survey.survey_url, rewardMinor: Number(survey.reward_minor), currency: survey.currency, estimatedMinutes: Number(survey.estimated_minutes), rewardVerified: true, capturedAt: nowIso() };
    const insert = db.prepare(`INSERT INTO survey_submissions (survey_id,user_id,evidence_text,proof_url,reward_minor,currency,survey_snapshot_json,snapshot_version,status,created_at)
      VALUES (:survey,:user,:evidence,:url,:reward,:currency,:snapshot,1,'under_review',:now)`)
      .run({ survey: surveyId, user: req.user.id, evidence: evidenceText, url: proofUrl, reward: Number(survey.reward_minor), currency: survey.currency, snapshot: JSON.stringify(surveySnapshot), now: nowIso() });
    sendNotification(db, { userId: req.user.id, category: 'survey', title: 'Survey completion submitted', body: 'Your survey evidence is pending manual review. No reward is credited before approval.', link: '/surveys' });
    res.status(201).json({ message: 'Survey completion queued for review.', submissionId: insert.lastInsertRowid, status: 'under_review' });
  }));

  router.get('/survey-submissions', (req, res) => {
    const items = db.prepare(`SELECT ss.*,sv.title AS current_title FROM survey_submissions ss JOIN surveys sv ON sv.id=ss.survey_id
      WHERE ss.user_id=:id ORDER BY ss.created_at DESC LIMIT 100`).all({ id: req.user.id })
      .map((row) => { const snapshot=safeJson(row.survey_snapshot_json); return { id:row.id,surveyId:row.survey_id,title:snapshot.title||row.current_title,rewardMinor:Number(row.reward_minor),currency:row.currency,status:row.status,reason:row.decision_reason,createdAt:row.created_at,decidedAt:row.decided_at,snapshotVersion:Number(row.snapshot_version),rewardSnapshotVerified:snapshot.rewardVerified===true }; });
    res.json({ items });
  });

  router.get('/investments', (req, res) => {
    const projects = db.prepare(`SELECT p.*, t.name AS type_name,
      COALESCE((SELECT SUM(units) FROM investment_purchases ip WHERE ip.project_id=p.id),0) AS units_sold,
      COALESCE((SELECT SUM(amount_minor) FROM investment_purchases ip WHERE ip.project_id=p.id),0) AS raised_minor
      FROM investment_projects p LEFT JOIN investment_products pr ON pr.id=p.product_id LEFT JOIN investment_types t ON t.id=pr.type_id
      WHERE p.status IN ('published','funding','fully_funded','active','production','harvesting','completed') ORDER BY p.created_at DESC`).all();
    const products = db.prepare(`SELECT pr.*, it.name AS type_name FROM investment_products pr JOIN investment_types it ON it.id=pr.type_id
      WHERE pr.status='published' AND it.is_active=1 ORDER BY pr.created_at DESC`).all().map((product) => ({ ...product, eligible: membershipLevelAllowed(product.eligible_membership_levels_json, ensureCurrentMembership(db, req.user.id).level) }));
    res.json({ projects: projects.map((project) => serializeProject(db, req.user, project)), products: products.map(serializeProduct) });
  });

  router.get('/investments/projects/:id', (req, res) => {
    const project = db.prepare(`SELECT p.*,
      COALESCE((SELECT SUM(units) FROM investment_purchases ip WHERE ip.project_id=p.id),0) AS units_sold,
      COALESCE((SELECT SUM(amount_minor) FROM investment_purchases ip WHERE ip.project_id=p.id),0) AS raised_minor
      FROM investment_projects p WHERE p.id=:id`).get({ id: Number(req.params.id) });
    if (!project || !['published','funding','fully_funded','active','production','harvesting','completed'].includes(project.status)) throw new AppError(404, 'PROJECT_NOT_FOUND', 'Project was not found.');
    res.json({ project: serializeProject(db, req.user, project), financials: projectFinancials(db, req.user.id, project.id) });
  });

  router.post('/investments/projects/:id/purchase', requireVerified, asyncRoute(async (req, res) => {
    if (!getSetting(db, 'investments_enabled', true)) throw new AppError(503, 'INVESTMENTS_PAUSED', 'New investments are temporarily paused.');
    if (req.body.riskAccepted !== true) throw new AppError(400, 'RISK_ACK_REQUIRED', 'Read and explicitly accept the project risk disclosure before investing.');
    const projectId = asInteger(req.params.id, { min: 1, field: 'Project' });
    const units = asInteger(req.body.units, { min: 1, max: 1000000, field: 'Units' });
    const result = db.transaction(() => {
      const project = db.prepare(`SELECT p.*, COALESCE((SELECT SUM(units) FROM investment_purchases ip WHERE ip.project_id=p.id),0) AS units_sold
        FROM investment_projects p WHERE p.id=:id`).get({ id: projectId });
      if (!project) throw new AppError(404, 'PROJECT_NOT_FOUND', 'Project was not found.');
      const eligibility = projectEligibility(db, req.user, project);
      if (!eligibility.eligible) throw new AppError(403, 'PROJECT_INELIGIBLE', eligibility.reason);
      if (units < Number(project.minimum_units)) throw new AppError(400, 'BELOW_MINIMUM', `Minimum purchase is ${project.minimum_units} units.`);
      if (Number(project.units_sold) + units > Number(project.total_units)) throw new AppError(409, 'UNITS_UNAVAILABLE', 'There are not enough units remaining.');
      const amount = units * Number(project.unit_price_minor);
      if (!Number.isSafeInteger(amount)) throw new AppError(400, 'AMOUNT_TOO_LARGE', 'The purchase amount exceeds supported limits.');
      const available = getBalance(db, req.user.id, 'available_earnings', project.currency);
      if (available < amount) throw new AppError(402, 'INSUFFICIENT_BALANCE', `Available ${project.currency} balance is too low for this purchase.`);
      const riskAcceptedAt=nowIso();
      const termsSnapshot={reference:project.reference,name:project.name,category:project.category,location:project.location,description:project.description,currency:project.currency,unitPriceMinor:Number(project.unit_price_minor),riskDisclosure:project.risk_disclosure,expectedOutput:project.expected_output,durationMonths:Number(project.duration_months),riskAcceptedAt,termsVerified:true,snapshotSource:'purchase_time'};
      const tx = postTransaction(db, {
        type: 'investment_purchase', description: `Investment units purchased: ${project.name}`, currency: project.currency,
        idempotencyKey: `investment-purchase:${req.user.id}:${project.id}:${Date.now()}`, actorUserId: req.user.id,
        metadata: { projectId: project.id, units, unitPriceMinor: project.unit_price_minor, riskAcceptedAt, termsSnapshotVersion: 1 },
        entries: [
          { account: { userId: req.user.id, bucket: 'available_earnings' }, debit: amount },
          { account: { userId: req.user.id, bucket: 'investment_capital' }, credit: amount },
        ],
      });
      db.prepare(`INSERT INTO investment_purchases (project_id,user_id,units,amount_minor,currency,risk_accepted_at,terms_snapshot_json,terms_snapshot_version,ledger_transaction_id,created_at)
        VALUES (:project,:user,:units,:amount,:currency,:accepted,:snapshot,1,:tx,:now)`)
        .run({ project: project.id, user: req.user.id, units, amount, currency: project.currency, accepted: riskAcceptedAt, snapshot: JSON.stringify(termsSnapshot), tx: tx.id, now: riskAcceptedAt });
      const newSold = Number(project.units_sold) + units;
      const newStatus = newSold >= Number(project.total_units) ? 'fully_funded' : 'funding';
      db.prepare('UPDATE investment_projects SET status=:status, updated_at=:now WHERE id=:id AND status IN (\'published\',\'funding\')')
        .run({ status: newStatus, now: nowIso(), id: project.id });
      sendNotification(db, { userId: req.user.id, category: 'investment', title: 'Investment recorded', body: `${units} unit${units === 1 ? '' : 's'} recorded for ${project.name}. Returns are not guaranteed and depend on actual project results.`, link: '/investments' });
      return { tx, units, amount, currency: project.currency, project: project.name };
    });
    res.status(201).json({ message: 'Investment purchase recorded.', reference: result.tx.reference, units: result.units, amountMinor: result.amount, currency: result.currency || 'NGN', project: result.project });
  }));

  router.get('/my-investments', (req, res) => {
    const items = db.prepare(`SELECT p.id AS project_id, p.name, p.reference, p.category, p.location, p.currency, p.unit_price_minor, p.status,
      SUM(ip.units) AS units, SUM(ip.amount_minor) AS invested_minor, s.payout_minor, s.gain_loss_minor, st.settled_at
      FROM investment_purchases ip JOIN investment_projects p ON p.id=ip.project_id
      LEFT JOIN settlement_allocations s ON s.user_id=ip.user_id AND s.settlement_id=(SELECT id FROM investment_settlements WHERE project_id=p.id)
      LEFT JOIN investment_settlements st ON st.project_id=p.id
      WHERE ip.user_id=:id GROUP BY p.id ORDER BY p.created_at DESC`).all({ id: req.user.id });
    res.json({ items: items.map((row) => ({ projectId: row.project_id, name: row.name, reference: row.reference, category: row.category, location: row.location, currency: row.currency, unitPriceMinor: row.unit_price_minor, status: row.status, units: Number(row.units), investedMinor: Number(row.invested_minor), payoutMinor: row.payout_minor == null ? null : Number(row.payout_minor), gainLossMinor: row.gain_loss_minor == null ? null : Number(row.gain_loss_minor), settledAt: row.settled_at })) });
  });

  router.get('/mining', (req, res) => {
    const packages = db.prepare(`SELECT * FROM mining_packages WHERE status IN ('active','paused') ORDER BY created_at DESC`).all();
    res.json({ packages: packages.map((pack) => ({ id: pack.id, name: pack.name, description: pack.description, category: pack.category, cryptocurrency: pack.cryptocurrency, currency: pack.currency, priceMinor: pack.price_minor, minimumAmountMinor: pack.minimum_amount_minor, maximumAmountMinor: pack.maximum_amount_minor, durationDays: pack.duration_days, performanceMethod: pack.performance_method, riskDisclosure: pack.risk_disclosure, status: pack.status, ...miningEligibility(db, req.user, pack) })) });
  });

  router.post('/mining/:id/purchase', requireVerified, asyncRoute(async () => {
    throw new AppError(503, 'MINING_ADAPTER_REQUIRED', 'Mining purchases are disabled until a verified provider adapter and actual operational data are configured. Projected figures are not earnings.');
  }));

  router.post('/wallet/move-funds', requireVerified, (req, res) => {
    const amount = asInteger(req.body.amountMinor, { min: 1, field: 'Amount' });
    const currency = String(req.body.currency || 'USD').toUpperCase();
    if (!['USD','NGN'].includes(currency)) throw new AppError(400, 'INVALID_CURRENCY', 'Choose USD or NGN.');
    const result = db.transaction(() => {
      const available = getBalance(db, req.user.id, 'investment_returns', currency);
      if (available < amount) throw new AppError(409, 'RETURN_BALANCE_LOW', 'Settled investment returns are lower than the requested transfer.');
      const tx = postTransaction(db, {
        type: 'investment_return_transfer', description: 'Settled investment proceeds moved to available wallet', currency,
        idempotencyKey: `investment-return-transfer:${req.user.id}:${newReference('MOVE')}`, actorUserId: req.user.id,
        metadata: { currency, amountMinor: amount },
        entries: [
          { account: { userId: req.user.id, bucket: 'investment_returns' }, debit: amount },
          { account: { userId: req.user.id, bucket: 'available_earnings' }, credit: amount },
        ],
      });
      sendNotification(db, { userId: req.user.id, category: 'wallet', title: 'Investment proceeds moved', body: `${currency} ${(amount / 100).toFixed(2)} in settled proceeds is now available in your wallet.`, link: '/wallet' });
      return tx.reference;
    });
    res.json({ message: 'Settled proceeds moved to available balance.', reference: result });
  });

  router.get('/wallet', (req, res) => {
    const balances = getWalletBalances(db, req.user.id);
    const deposits = db.prepare(`SELECT d.reference,d.amount_minor,d.currency,d.method,d.payment_reference,d.status,d.created_at,
      pi.status AS payment_status,pi.provider_status,pi.cashier_url
      FROM deposits d LEFT JOIN payment_intents pi ON pi.deposit_id=d.id WHERE d.user_id=:id ORDER BY d.created_at DESC LIMIT 30`).all({ id: req.user.id });
    const withdrawals = db.prepare(`SELECT reference, amount_minor, fee_minor, net_minor, payout_currency, payout_amount_minor, status, created_at FROM withdrawal_requests WHERE user_id=:id ORDER BY created_at DESC LIMIT 30`).all({ id: req.user.id });
    res.json({ balances, transactions: listTransactions(db, req.user.id, 100), deposits, withdrawals, currencies: db.prepare('SELECT code,name,minor_unit,is_crypto FROM currencies WHERE is_active=1 ORDER BY is_crypto, code').all() });
  });

  router.get('/transactions/export.csv', (req, res) => {
    const rows = listTransactions(db, req.user.id, 1000);
    const output = ['Reference,Type,Description,Bucket,Currency,Debit,Credit,Created at'];
    for (const row of rows) output.push([row.reference, row.type, row.description, row.bucket, row.currency, row.debitMinor, row.creditMinor, row.createdAt].map(csvCell).join(','));
    res.setHeader('Content-Type', 'text/csv; charset=utf-8');
    res.setHeader('Content-Disposition', 'attachment; filename="vestrix-statement.csv"');
    res.send(output.join('\r\n'));
  });

  router.post('/deposits', requireVerified, asyncRoute(async (req, res) => {
    if (!getSetting(db, 'deposits_enabled', true)) throw new AppError(503, 'DEPOSITS_PAUSED', 'Deposits are temporarily paused.');
    const method = String(req.body.method || 'bank_transfer');
    if (!['bank_transfer', 'opay'].includes(method)) throw new AppError(400, 'METHOD_UNAVAILABLE', 'Choose a supported deposit method.');
    const currency = String(req.body.currency || (method === 'opay' ? 'NGN' : 'USD')).toUpperCase();
    const currencyInfo = db.prepare('SELECT * FROM currencies WHERE code=:code AND is_active=1 AND is_crypto=0').get({ code: currency });
    if (!currencyInfo) throw new AppError(400, 'CURRENCY_UNAVAILABLE', 'Choose an enabled fiat currency.');
    const amount = toMinor(req.body.amount, Number(currencyInfo.minor_unit));
    if (method === 'bank_transfer' && currency === 'USD') {
      const minimum = Number(getSetting(db, 'minimum_manual_deposit_usd_minor', 500));
      if (amount < minimum) throw new AppError(400, 'BELOW_DEPOSIT_MINIMUM', `Minimum manual USD deposit is $${(minimum / 100).toFixed(2)}.`);
    }

    if (method === 'opay') {
      const gateway = db.prepare("SELECT * FROM payment_gateways WHERE slug='opay' AND archived_at IS NULL").get();
      if (!gateway || !gateway.is_active || gateway.adapter_status !== 'tested' || !gateway.configuration_enc) {
        throw new AppError(503, 'OPAY_NOT_READY', 'OPay is not enabled. An administrator must configure, test and activate OPay first.');
      }
      const credentials = decryptJson(gateway.configuration_enc, encryptionKey);
      if (String(credentials?.currency || 'NGN').toUpperCase() !== currency) {
        throw new AppError(400, 'OPAY_CURRENCY_UNSUPPORTED', `OPay is currently configured for ${credentials?.currency || 'NGN'} deposits. Select that currency or use bank transfer.`);
      }
      if (amount < Number(gateway.minimum_minor || 0)) throw new AppError(400, 'BELOW_GATEWAY_MINIMUM', `The deposit is below OPay’s configured minimum for ${currency}.`);
      if (gateway.maximum_minor != null && amount > Number(gateway.maximum_minor)) throw new AppError(400, 'ABOVE_GATEWAY_MAXIMUM', `The deposit exceeds OPay’s configured maximum for ${currency}.`);
      const adapter = getPaymentAdapter('opay');
      if (!adapter) throw new AppError(503, 'OPAY_ADAPTER_UNAVAILABLE', 'OPay payment adapter is not available.');
      const reference = newReference('DEP');
      const urls = opayUrls(env, reference);
      const createdAt = nowIso();
      const snapshotEnc = encryptJson(credentials, encryptionKey);
      let depositId;
      let intentId;
      db.transaction(() => {
        const insertDeposit = db.prepare(`INSERT INTO deposits (reference,user_id,amount_minor,currency,method,status,created_at)
          VALUES (:reference,:user,:amount,:currency,'opay','pending',:now)`)
          .run({ reference, user: req.user.id, amount, currency, now: createdAt });
        depositId = insertDeposit.lastInsertRowid;
        const insertIntent = db.prepare(`INSERT INTO payment_intents (deposit_id,gateway_id,provider,reference,status,configuration_enc,created_at,updated_at)
          VALUES (:deposit,:gateway,'opay',:reference,'pending',:configuration,:now,:now)`)
          .run({ deposit: depositId, gateway: gateway.id, reference, configuration: snapshotEnc, now: createdAt });
        intentId = insertIntent.lastInsertRowid;
        audit(db, { actorUserId: req.user.id, action: 'payment.opay.checkout_started', entityType: 'deposit', entityId: depositId, after: { reference, amountMinor: amount, currency },  ipAddress: safeIp(req) });
      });

      let checkout;
      try {
        checkout = await adapter.createPayment({
          credentials,
          reference,
          amountMinor: amount,
          currency,
          callbackUrl: urls.callbackUrl,
          returnUrl: urls.returnUrl,
          cancelUrl: urls.cancelUrl,
          user: req.user,
          userClientIP: safeIp(req),
        });
      } catch (error) {
        const now = nowIso();
        const definitiveRejection = error?.code === 'OPAY_API_REJECTED';
        db.transaction(() => {
          if (definitiveRejection) {
            db.prepare(`UPDATE payment_intents SET status='failed',provider_status='CREATE_REJECTED',updated_at=:now WHERE id=:id AND status='pending'`).run({ now, id: intentId });
            db.prepare(`UPDATE deposits SET status='rejected',admin_note='OPay explicitly rejected checkout creation.',reviewed_at=:now WHERE id=:id AND status='pending'`).run({ now, id: depositId });
          } else {
            // A timeout or unreadable response can happen after OPay created the order. Keep the
            // intent pending so signed callbacks and status queries can still reconcile it.
            db.prepare(`UPDATE payment_intents SET provider_status='CREATE_UNKNOWN',updated_at=:now WHERE id=:id AND status='pending'`).run({ now, id: intentId });
          }
          audit(db, { actorUserId: req.user.id, action: definitiveRejection?'payment.opay.checkout_rejected':'payment.opay.checkout_creation_unknown', entityType: 'deposit', entityId: depositId, after: { reference, code: error?.code||'PROVIDER_ERROR' }, ipAddress: safeIp(req) });
        });
        throw error;
      }
      const now = nowIso();
      db.prepare(`UPDATE payment_intents SET provider_order_no=:orderNo,cashier_url=:cashierUrl,
        provider_status=CASE WHEN status='pending' THEN :providerStatus ELSE provider_status END,updated_at=:now WHERE id=:id`)
        .run({ orderNo: checkout.orderNo, cashierUrl: checkout.cashierUrl, providerStatus: checkout.providerStatus || 'INITIAL', now, id: intentId });
      res.status(201).json({ message: 'OPay checkout created. Your wallet will be credited only after OPay confirms payment.', reference, status: 'pending', checkoutUrl: checkout.cashierUrl });
      return;
    }

    const paymentReference = req.body.paymentReference ? safeText(req.body.paymentReference, { max: 120, min: 3, field: 'Payment reference' }) : null;
    const reference = newReference('DEP');
    db.prepare(`INSERT INTO deposits (reference,user_id,amount_minor,currency,method,payment_reference,status,created_at)
      VALUES (:reference,:user,:amount,:currency,:method,:paymentReference,'pending',:now)`)
      .run({ reference, user: req.user.id, amount, currency, method, paymentReference, now: nowIso() });
    sendNotification(db, { userId: req.user.id, category: 'wallet', title: 'Deposit request submitted', body: 'Your bank-transfer deposit is pending administrator reconciliation. Funds are not available until verified.', link: '/wallet' });
    res.status(201).json({ message: 'Deposit request recorded for manual reconciliation. It will not credit your balance until an administrator verifies receipt.', reference, status: 'pending' });
  }));

  router.get('/payments/opay/:reference/status', asyncRoute(async (req, res) => {
    const reference = String(req.params.reference || '').slice(0, 120);
    const intent = loadOpayIntent(db, reference);
    if (!intent || Number(intent.user_id) !== Number(req.user.id)) throw new AppError(404, 'PAYMENT_NOT_FOUND', 'OPay deposit was not found.');
    const adapter = getPaymentAdapter('opay');
    if (!adapter) throw new AppError(503, 'OPAY_ADAPTER_UNAVAILABLE', 'OPay payment adapter is not available.');
    const result = await refreshOpayPayment({ db, encryptionKey, adapter, reference, ipAddress: safeIp(req) });
    res.json(result);
  }));

  router.get('/withdrawals/eligibility', (req, res) => {
    res.json(withdrawalEligibility(db, req.user));
  });

  router.post('/withdrawals', requireVerified, asyncRoute(async (req, res) => {
    if (!getSetting(db, 'withdrawals_enabled', true)) throw new AppError(503, 'WITHDRAWALS_PAUSED', 'Withdrawals are temporarily paused.');
    const quote = withdrawalEligibility(db, req.user);
    if (!quote.canRequest) throw new AppError(403, 'WITHDRAWAL_BLOCKED', 'Withdrawal is not available yet.', { reasons: quote.reasons });
    const amount = toMinor(req.body.amount, 2);
    const minimum = Number(getSetting(db, 'minimum_withdrawal_usd_minor', 500));
    if (amount < minimum) throw new AppError(400, 'BELOW_MINIMUM', `Minimum withdrawal is USD ${(minimum / 100).toFixed(2)}.`);
    const available = getBalance(db, req.user.id, 'available_earnings', 'USD');
    if (available < amount) throw new AppError(402, 'INSUFFICIENT_BALANCE', 'Available USD balance is lower than the requested amount.');
    const feeBps = Number(getSetting(db, 'withdrawal_fee_bps', 1000));
    const fee = Math.round((amount * feeBps) / 10000);
    const net = amount - fee;
    const rate = Number(getSetting(db, 'withdrawal_rate_ngn_per_usd', 1250));
    const payout = net * rate;
    if (!Number.isSafeInteger(payout) || payout <= 0) throw new AppError(400, 'PAYOUT_INVALID', 'Calculated payout is outside the supported range.');
    const reference = newReference('WDR');
    const result = db.transaction(() => {
      const insert = db.prepare(`INSERT INTO withdrawal_requests
        (reference,user_id,amount_minor,fee_minor,net_minor,payout_currency,exchange_rate_ngn_per_usd,payout_amount_minor,status,created_at)
        VALUES (:reference,:user,:amount,:fee,:net,'NGN',:rate,:payout,'pending',:now)`)
        .run({ reference, user: req.user.id, amount, fee, net, rate, payout, now: nowIso() });
      const tx = postTransaction(db, {
        type: 'withdrawal_reservation', description: 'Funds reserved for withdrawal review', currency: 'USD',
        idempotencyKey: `withdrawal-reserve:${insert.lastInsertRowid}`, actorUserId: req.user.id,
        metadata: { withdrawalId: insert.lastInsertRowid, feeMinor: fee, netMinor: net },
        entries: [
          { account: { userId: req.user.id, bucket: 'available_earnings' }, debit: amount },
          { account: { userId: req.user.id, bucket: 'withdrawal_hold' }, credit: amount },
        ],
      });
      db.prepare('UPDATE withdrawal_requests SET ledger_transaction_id=:tx WHERE id=:id').run({ tx: tx.id, id: insert.lastInsertRowid });
      sendNotification(db, { userId: req.user.id, category: 'withdrawal', title: 'Withdrawal request received', body: `Your request for USD ${(amount / 100).toFixed(2)} is reserved and awaiting review.`, link: '/wallet' });
      return insert.lastInsertRowid;
    });
    res.status(201).json({ message: 'Withdrawal request submitted.', id: result, reference, amountMinor: amount, feeMinor: fee, netMinor: net, payoutCurrency: 'NGN', payoutAmountMinor: payout, exchangeRate: rate, status: 'pending' });
  }));

  router.get('/notifications', (req, res) => {
    const items = db.prepare(`SELECT id, category, title, body, link, read_at, created_at FROM notifications WHERE user_id=:id ORDER BY created_at DESC LIMIT 100`).all({ id: req.user.id });
    res.json({ items: items.map((row) => ({ id: row.id, category: row.category, title: row.title, body: row.body, link: row.link, readAt: row.read_at, createdAt: row.created_at })) });
  });
  router.patch('/notifications/:id/read', (req, res) => {
    const result = db.prepare('UPDATE notifications SET read_at=:now WHERE id=:id AND user_id=:userId').run({ now: nowIso(), id: Number(req.params.id), userId: req.user.id });
    if (!result.changes) throw new AppError(404, 'NOTIFICATION_NOT_FOUND', 'Notification was not found.');
    res.json({ message: 'Notification marked as read.' });
  });
  router.post('/notifications/read-all', (req, res) => {
    db.prepare('UPDATE notifications SET read_at=:now WHERE user_id=:id AND read_at IS NULL').run({ now: nowIso(), id: req.user.id });
    res.json({ message: 'Notifications marked as read.' });
  });

  router.get('/support/tickets', (req, res) => {
    const items = db.prepare(`SELECT id, reference, subject, category, status, created_at, updated_at FROM support_tickets WHERE user_id=:id ORDER BY updated_at DESC LIMIT 100`).all({ id: req.user.id });
    res.json({ items });
  });
  router.post('/support/tickets', (req, res) => {
    const subject = safeText(req.body.subject, { max: 160, min: 4, field: 'Subject' });
    const category = safeText(req.body.category, { max: 40, min: 2, field: 'Category' });
    const body = safeText(req.body.message, { max: 4000, min: 10, field: 'Message' });
    const reference = newReference('SUP');
    const result = db.transaction(() => {
      const ticket = db.prepare(`INSERT INTO support_tickets (reference,user_id,subject,category,status,created_at,updated_at)
        VALUES (:reference,:user,:subject,:category,'open',:now,:now)`)
        .run({ reference, user: req.user.id, subject, category, now: nowIso() });
      db.prepare(`INSERT INTO support_messages (ticket_id,sender_user_id,body,is_internal,created_at) VALUES (:ticket,:user,:body,0,:now)`)
        .run({ ticket: ticket.lastInsertRowid, user: req.user.id, body, now: nowIso() });
      return ticket.lastInsertRowid;
    });
    res.status(201).json({ message: 'Support ticket created.', id: result, reference });
  });
  router.get('/support/tickets/:id', (req, res) => {
    const ticket = db.prepare('SELECT * FROM support_tickets WHERE id=:id AND user_id=:user').get({ id: Number(req.params.id), user: req.user.id });
    if (!ticket) throw new AppError(404, 'TICKET_NOT_FOUND', 'Support ticket was not found.');
    const messages = db.prepare(`SELECT id, sender_user_id, body, created_at FROM support_messages WHERE ticket_id=:id AND is_internal=0 ORDER BY created_at`).all({ id: ticket.id });
    res.json({ ticket: { id: ticket.id, reference: ticket.reference, subject: ticket.subject, category: ticket.category, status: ticket.status, createdAt: ticket.created_at, updatedAt: ticket.updated_at }, messages });
  });
  router.post('/support/tickets/:id/messages', (req, res) => {
    const ticket = db.prepare('SELECT * FROM support_tickets WHERE id=:id AND user_id=:user').get({ id: Number(req.params.id), user: req.user.id });
    if (!ticket || ['resolved','closed'].includes(ticket.status)) throw new AppError(404, 'TICKET_UNAVAILABLE', 'This ticket is unavailable or closed.');
    const body = safeText(req.body.message, { max: 4000, min: 2, field: 'Message' });
    db.transaction(() => {
      db.prepare(`INSERT INTO support_messages (ticket_id,sender_user_id,body,is_internal,created_at) VALUES (:ticket,:user,:body,0,:now)`)
        .run({ ticket: ticket.id, user: req.user.id, body, now: nowIso() });
      db.prepare(`UPDATE support_tickets SET status='open', updated_at=:now WHERE id=:id AND status='awaiting_user'`).run({ now: nowIso(), id: ticket.id });
    });
    res.status(201).json({ message: 'Reply sent.' });
  });

  return router;
}

function withdrawalEligibility(db, user) {
  const membership = membershipSnapshot(ensureCurrentMembership(db, user.id));
  const required = Number(getSetting(db, 'required_subscribed_referrals', 3));
  const subscribed = countSubscribedReferrals(db, user.id);
  const paymentDetails = user.payment_details_enc ? true : false;
  const min = Number(getSetting(db, 'minimum_withdrawal_usd_minor', 500));
  const balance = getBalance(db, user.id, 'available_earnings', 'USD');
  const schedule = getSetting(db, 'withdrawal_schedule', { '0': 'everyday' });
  const scheduledDay = schedule[String(membership.level)];
  const today = new Date();
  const day = today.getUTCDay();
  const scheduleEligible = scheduledDay === 'everyday' || Number(scheduledDay) === day;
  const nextDate = nextWithdrawalDate(scheduledDay, today);
  const reasons = [];
  if (!user.email_verified_at) reasons.push('Verify your email address.');
  if (subscribed < required) reasons.push(`You need ${required} subscribed referrals; your progress is ${subscribed}/${required}.`);
  if (!paymentDetails) reasons.push('Add verified bank payout details in your profile.');
  if (user.risk_status !== 'clear') reasons.push('Your account is under a security review. Contact support.');
  if (!scheduleEligible) reasons.push(`Your membership withdrawal day is ${dayName(scheduledDay)}.`);
  if (balance < min) reasons.push(`Available USD balance must be at least $${(min / 100).toFixed(2)}.`);
  if (!getSetting(db, 'withdrawals_enabled', true)) reasons.push('Withdrawals are temporarily paused.');
  return {
    canRequest: reasons.length === 0,
    reasons,
    membershipLevel: membership.level,
    membershipName: membership.name,
    subscribedReferrals: subscribed,
    requiredSubscribedReferrals: required,
    progress: `${Math.min(subscribed, required)}/${required}`,
    minimumAmountMinor: min,
    availableUsdMinor: balance,
    withdrawalFeeBps: Number(getSetting(db, 'withdrawal_fee_bps', 1000)),
    withdrawalRateNgnPerUsd: Number(getSetting(db, 'withdrawal_rate_ngn_per_usd', 1250)),
    nextEligibleDate: nextDate,
    paymentDetailsSaved: paymentDetails,
    scheduleEligibleToday: scheduleEligible,
  };
}

function nextWithdrawalDate(scheduledDay, referenceDate = new Date()) {
  if (scheduledDay === 'everyday' || scheduledDay == null) return dateOnly(referenceDate);
  const expected = Number(scheduledDay);
  for (let offset = 0; offset <= 7; offset += 1) {
    const candidate = new Date(referenceDate);
    candidate.setUTCDate(referenceDate.getUTCDate() + offset);
    if (candidate.getUTCDay() === expected) return dateOnly(candidate);
  }
  return null;
}

function dateOnly(date) {
  return `${date.getUTCFullYear()}-${String(date.getUTCMonth() + 1).padStart(2, '0')}-${String(date.getUTCDate()).padStart(2, '0')}`;
}
function dayName(day) {
  if (day === 'everyday') return 'every day';
  return ['Sunday','Monday','Tuesday','Wednesday','Thursday','Friday','Saturday'][Number(day)] || 'configured day';
}
function serializeProject(db, user, project) {
  const eligibility = projectEligibility(db, user, project);
  return {
    id: project.id, reference: project.reference, name: project.name, category: project.category, location: project.location,
    description: project.description, currency: project.currency, unitPriceMinor: Number(project.unit_price_minor), totalUnits: Number(project.total_units),
    minimumUnits: Number(project.minimum_units), unitsSold: Number(project.units_sold || 0), unitsRemaining: Math.max(0, Number(project.total_units) - Number(project.units_sold || 0)),
    fundingTargetMinor: Number(project.funding_target_minor), raisedMinor: Number(project.raised_minor || 0),
    fundingProgress: Number(project.funding_target_minor) ? Math.min(100, Math.round(Number(project.raised_minor || 0) / Number(project.funding_target_minor) * 1000) / 10) : 0,
    durationMonths: Number(project.duration_months), expectedOutput: project.expected_output, commencementDate: project.commencement_date,
    expectedHarvestDate: project.expected_harvest_date, status: project.status, riskDisclosure: project.risk_disclosure,
    ...eligibility,
  };
}
function serializeProduct(product) {
  return { id: product.id, typeName: product.type_name, name: product.name, description: product.description, imageUrl: product.image_url, pricingModel: product.pricing_model, currency: product.currency, minimumAmountMinor: product.minimum_amount_minor, maximumAmountMinor: product.maximum_amount_minor, durationDays: product.duration_days, settlementPeriodDays: product.settlement_period_days, expectedPerformance: safeJson(product.expected_performance_json), terms: product.terms, riskDisclosure: product.risk_disclosure, eligible: Boolean(product.eligible) };
}
function projectFinancials(db, userId, projectId) {
  const investor = db.prepare(`SELECT COALESCE(SUM(units),0) AS units, COALESCE(SUM(amount_minor),0) AS invested
    FROM investment_purchases WHERE project_id=:project AND user_id=:user`).get({ project: projectId, user: userId });
  if (!Number(investor.units)) return null;
  const expenses = db.prepare(`SELECT category, description, amount_minor, currency, status, created_at FROM project_expenses WHERE project_id=:project ORDER BY created_at DESC`).all({ project: projectId });
  const sales = db.prepare(`SELECT description, amount_minor, currency, created_at FROM project_sales WHERE project_id=:project ORDER BY created_at DESC`).all({ project: projectId });
  const settlement = db.prepare(`SELECT sa.*, st.gross_revenue_minor, st.approved_expenses_minor, st.distributable_minor, st.currency, st.settled_at
    FROM settlement_allocations sa JOIN investment_settlements st ON st.id=sa.settlement_id WHERE st.project_id=:project AND sa.user_id=:user`).get({ project: projectId, user: userId });
  return { investorUnits: Number(investor.units), investedMinor: Number(investor.invested), expenses, sales, settlement: settlement || null };
}
function membershipLevelAllowed(json, level) {
  const levels = safeJson(json);
  return !levels.length || levels.map(Number).includes(Number(level));
}
function safeJson(value) {
  try { return JSON.parse(value || '[]'); } catch { return []; }
}
function ensureSubmissionsEnabled(db, key) {
  if (!getSetting(db, key, true)) throw new AppError(503, 'SUBMISSIONS_PAUSED', 'New submissions are temporarily paused.');
}
function normalizePhone(phone) { return phone.replace(/[\s().-]/g, ''); }
function csvCell(value) {
  let text = String(value ?? '');
  if (/^[=+@\-\t\r]/.test(text)) text = `'${text}`;
  return `"${text.replace(/"/g, '""')}"`;
}

module.exports = { makeUserRouter, withdrawalEligibility, nextWithdrawalDate };
