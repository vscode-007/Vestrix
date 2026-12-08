const express = require('express');
const { AppError, asyncRoute, nowIso, newReference, safeText, asInteger, parseJson, getSetting, setSetting, audit, sendNotification, securityEvent, validHttpUrl, toMinor } = require('../lib/helpers');
const { requireAuth, requirePermission } = require('../middleware');
const { getWalletBalances, getBalance, postTransaction, listAllTransactions } = require('../lib/ledger');
const { ensureCurrentMembership, referralStats } = require('../services/memberships');
const { encryptJson, decryptJson } = require('../lib/crypto');
const { getPaymentAdapter } = require('../providers');
const { normalizeOpayCredentials, PAY_METHODS_BY_CURRENCY } = require('../providers/opay');
const { opayUrls, publicUrlHealth } = require('../services/payment-urls');

function makeAdminRouter({ db, encryptionKey, env = {} }) {
  const router = express.Router();
  router.use(requireAuth(db));

  router.get('/overview', requirePermission('dashboard:view'), (req, res) => {
    const count = (sql, params = {}) => Number(db.prepare(sql).get(params)?.count || 0);
    const userCounts = {
      total: count('SELECT COUNT(*) AS count FROM users'),
      active: count("SELECT COUNT(*) AS count FROM users WHERE status='active'"),
      suspended: count("SELECT COUNT(*) AS count FROM users WHERE status='suspended'"),
      unverified: count('SELECT COUNT(*) AS count FROM users WHERE email_verified_at IS NULL'),
      newToday: count("SELECT COUNT(*) AS count FROM users WHERE created_at >= date('now')"),
    };
    const subscriptionCount = count("SELECT COUNT(*) AS count FROM subscriptions WHERE status='active' AND (expires_at IS NULL OR expires_at > :now)", { now: nowIso() });
    const taskCounts = {
      active: count("SELECT COUNT(*) AS count FROM tasks WHERE status='active'"),
      pending: count("SELECT COUNT(*) AS count FROM task_submissions WHERE status IN ('under_review','on_hold')"),
      submittedToday: count("SELECT COUNT(*) AS count FROM task_submissions WHERE created_at >= date('now')"),
    };
    const surveyCounts = {
      active: count("SELECT COUNT(*) AS count FROM surveys WHERE status='active'"),
      pending: count("SELECT COUNT(*) AS count FROM survey_submissions WHERE status IN ('under_review','on_hold')"),
      completed: count("SELECT COUNT(*) AS count FROM survey_submissions WHERE status IN ('approved','overridden')"),
    };
    const finance = {
      pendingDeposits: count("SELECT COUNT(*) AS count FROM deposits WHERE status='pending'"),
      pendingWithdrawals: count("SELECT COUNT(*) AS count FROM withdrawal_requests WHERE status IN ('pending','suspended')"),
      totalDepositsMinor: Number(db.prepare("SELECT COALESCE(SUM(amount_minor),0) AS total FROM deposits WHERE status='approved'").get().total || 0),
      totalWithdrawalsMinor: Number(db.prepare("SELECT COALESCE(SUM(amount_minor),0) AS total FROM withdrawal_requests WHERE status='completed'").get().total || 0),
      ledgerTransactions: count("SELECT COUNT(*) AS count FROM ledger_transactions WHERE status='posted'"),
    };
    const investment = {
      publishedProjects: count("SELECT COUNT(*) AS count FROM investment_projects WHERE status IN ('published','funding','fully_funded','active','production','harvesting')"),
      investedProjects: count('SELECT COUNT(DISTINCT project_id) AS count FROM investment_purchases'),
      unitsSold: Number(db.prepare('SELECT COALESCE(SUM(units),0) AS count FROM investment_purchases').get().count || 0),
    };
    const referrals = {
      total: count('SELECT COUNT(*) AS count FROM referral_relationships'),
      subscribed: count('SELECT COUNT(DISTINCT rr.referred_user_id) AS count FROM referral_relationships rr JOIN subscriptions s ON s.user_id=rr.referred_user_id JOIN membership_plans p ON p.id=s.plan_id WHERE p.level>0'),
    };
    const alerts = db.prepare(`SELECT event_type, severity, created_at FROM security_events WHERE severity IN ('high','critical') ORDER BY created_at DESC LIMIT 5`).all();
    const recent = db.prepare(`SELECT al.action, al.entity_type, al.entity_id, al.created_at, u.username AS actor
      FROM audit_logs al LEFT JOIN users u ON u.id=al.actor_user_id ORDER BY al.created_at DESC LIMIT 8`).all();
    res.json({ users: userCounts, subscriptions: subscriptionCount, tasks: taskCounts, surveys: surveyCounts, finance, investment, referrals, securityAlerts: alerts, recentActivity: recent, system: { maintenanceMode: getSetting(db, 'maintenance_mode', false), paymentGatewaysTested: count("SELECT COUNT(*) AS count FROM payment_gateways WHERE adapter_status='tested' AND is_active=1"), miningProviderPackages: count("SELECT COUNT(*) AS count FROM mining_packages WHERE status='active' AND provider_adapter IS NOT NULL") } });
  });

  router.get('/users', requirePermission('users:read'), (req, res) => {
    const search = String(req.query.search || '').trim().slice(0, 100);
    const status = String(req.query.status || '');
    const limit = Math.min(100, Math.max(1, Number(req.query.limit) || 50));
    const offset = Math.max(0, Number(req.query.offset) || 0);
    const users = db.prepare(`SELECT u.id,u.full_name,u.username,u.email,u.phone,u.status,u.email_verified_at,u.risk_status,u.kyc_status,u.created_at,u.last_login_at,
      ar.name AS role_name, c.name AS country, s.name AS state, ci.name AS city,
      (SELECT p.name FROM subscriptions sub JOIN membership_plans p ON p.id=sub.plan_id WHERE sub.user_id=u.id AND sub.status='active' ORDER BY sub.starts_at DESC LIMIT 1) AS membership
      FROM users u LEFT JOIN admin_roles ar ON ar.id=u.admin_role_id LEFT JOIN countries c ON c.id=u.country_id LEFT JOIN states s ON s.id=u.state_id LEFT JOIN cities ci ON ci.id=u.city_id
      WHERE (:search='' OR u.username LIKE :q OR u.email LIKE :q OR u.full_name LIKE :q)
      AND (:status='' OR u.status=:status)
      ORDER BY u.created_at DESC LIMIT :limit OFFSET :offset`)
      .all({ search, q: `%${search}%`, status, limit, offset });
    res.json({ items: users.map((u) => ({ id: u.id, fullName: u.full_name, username: u.username, email: u.email, phone: u.phone, status: u.status, emailVerified: Boolean(u.email_verified_at), riskStatus: u.risk_status, kycStatus: u.kyc_status, createdAt: u.created_at, lastLoginAt: u.last_login_at, adminRole: u.role_name, membership: u.membership, location: [u.city,u.state,u.country].filter(Boolean).join(', ') })), limit, offset });
  });

  router.get('/users/:id', requirePermission('users:read'), (req, res) => {
    const id = asInteger(req.params.id, { min: 1, field: 'User' });
    const user = db.prepare(`SELECT u.*,c.name AS country,s.name AS state,ci.name AS city, ar.slug AS role_slug, ar.name AS role_name
      FROM users u LEFT JOIN countries c ON c.id=u.country_id LEFT JOIN states s ON s.id=u.state_id LEFT JOIN cities ci ON ci.id=u.city_id LEFT JOIN admin_roles ar ON ar.id=u.admin_role_id WHERE u.id=:id`).get({ id });
    if (!user) throw new AppError(404, 'USER_NOT_FOUND', 'User was not found.');
    const history = db.prepare('SELECT success,ip_address,user_agent,created_at FROM login_history WHERE user_id=:id ORDER BY created_at DESC LIMIT 20').all({ id });
    const referrals = referralStats(db, id);
    const balances = getWalletBalances(db, id);
    const subscriptions = db.prepare('SELECT id,plan_snapshot_json,status,starts_at,expires_at,reference FROM subscriptions WHERE user_id=:id ORDER BY created_at DESC LIMIT 20').all({ id });
    res.json({ user: { id:user.id,fullName:user.full_name,username:user.username,email:user.email,phone:user.phone,status:user.status,riskStatus:user.risk_status,kycStatus:user.kyc_status,emailVerified:Boolean(user.email_verified_at),location:{country:user.country,state:user.state,city:user.city},adminRole:user.role_slug,createdAt:user.created_at,lastLoginAt:user.last_login_at }, balances, referrals, history, subscriptions: subscriptions.map((s) => ({...s,plan:parseJson(s.plan_snapshot_json, {})})) });
  });

  router.patch('/users/:id/status', requirePermission('users:write'), (req, res) => {
    const id = asInteger(req.params.id, { min: 1, field: 'User' });
    const status = String(req.body.status || '');
    if (!['active','suspended','closed'].includes(status)) throw new AppError(400, 'INVALID_STATUS', 'Choose active, suspended or closed.');
    if (id === req.user.id && status !== 'active') throw new AppError(400, 'SELF_SUSPEND', 'You cannot suspend or close your own administrator account.');
    const before = db.prepare('SELECT id,status,risk_status FROM users WHERE id=:id').get({ id });
    if (!before) throw new AppError(404, 'USER_NOT_FOUND', 'User was not found.');
    db.transaction(() => {
      db.prepare('UPDATE users SET status=:status,updated_at=:now WHERE id=:id').run({ status, now: nowIso(), id });
      audit(db, { actorUserId:req.user.id, action:'user.status_changed', entityType:'user', entityId:id, before, after:{...before,status}, ipAddress:req.ip });
      if (status !== 'active') securityEvent(db, { userId:id,eventType:'account_status_change',severity:'high',ipAddress:req.ip,details:{status,changedBy:req.user.id} });
      sendNotification(db, { userId:id,category:'account',title:status==='active'?'Account reactivated':'Account status updated',body:status==='active'?'Your account has been reactivated.':`Your account is ${status}. Contact support if you need help.` });
    });
    res.json({ message:'User status updated.' });
  });

  router.patch('/users/:id/risk', requirePermission('users:write'), (req, res) => {
    const id = asInteger(req.params.id, { min:1, field:'User' });
    const riskStatus = String(req.body.riskStatus || '');
    const reason = safeText(req.body.reason, { max:500,min:5,field:'Reason' });
    if (!['clear','review','blocked'].includes(riskStatus)) throw new AppError(400,'INVALID_STATUS','Choose clear, review or blocked.');
    const before = db.prepare('SELECT id,risk_status FROM users WHERE id=:id').get({id});
    if (!before) throw new AppError(404,'USER_NOT_FOUND','User was not found.');
    db.transaction(()=>{
      db.prepare('UPDATE users SET risk_status=:status,updated_at=:now WHERE id=:id').run({status:riskStatus,now:nowIso(),id});
      audit(db,{actorUserId:req.user.id,action:'user.risk_status_changed',entityType:'user',entityId:id,before,after:{riskStatus,reason},ipAddress:req.ip});
      securityEvent(db,{userId:id,eventType:'risk_status_changed',severity:riskStatus==='clear'?'info':'high',ipAddress:req.ip,details:{riskStatus,reason,changedBy:req.user.id}});
    });
    res.json({message:'Risk status updated.'});
  });

  router.patch('/users/:id/role', requirePermission('roles:manage'), (req, res) => {
    const id = asInteger(req.params.id,{min:1,field:'User'});
    const role = String(req.body.role || '');
    const roleRow = role === 'user' ? null : db.prepare('SELECT id,slug,name FROM admin_roles WHERE slug=:slug').get({slug:role});
    if (role !== 'user' && !roleRow) throw new AppError(400,'INVALID_ROLE','Choose a configured administrator role.');
    const before = db.prepare('SELECT id,admin_role_id FROM users WHERE id=:id').get({id});
    if (!before) throw new AppError(404,'USER_NOT_FOUND','User was not found.');
    if (id === req.user.id && role !== 'super_admin') throw new AppError(400,'SELF_ROLE_CHANGE','You cannot remove your own Super Administrator role.');
    db.prepare('UPDATE users SET admin_role_id=:role,updated_at=:now WHERE id=:id').run({role:roleRow?.id || null,now:nowIso(),id});
    audit(db,{actorUserId:req.user.id,action:'user.role_changed',entityType:'user',entityId:id,before,after:{role},ipAddress:req.ip});
    res.json({message:'Role updated.'});
  });

  router.get('/membership-plans', requirePermission('membership:read'), (req, res) => {
    const plans = db.prepare(`SELECT p.*,
      (SELECT COUNT(*) FROM subscriptions s WHERE s.plan_id=p.id AND s.status='active' AND (s.expires_at IS NULL OR s.expires_at>:now)) AS subscribers
      FROM membership_plans p ORDER BY display_order,p.level`).all({now:nowIso()});
    res.json({items:plans.map((p)=>({...serializePlan(p),isActive:Boolean(p.is_active),subscribers:Number(p.subscribers)}))});
  });
  router.post('/membership-plans', requirePermission('membership:write'), (req, res) => {
    const data = validatePlan(req.body);
    if (db.prepare('SELECT id FROM membership_plans WHERE level=:level').get({level:data.level})) throw new AppError(409,'LEVEL_EXISTS','That membership level already exists.');
    const result = db.prepare(`INSERT INTO membership_plans (level,name,price_minor,currency,referral_commission_minor,task_reward_minor,daily_task_limit,duration_days,benefits_json,is_active,display_order,created_at,updated_at)
      VALUES (:level,:name,:price,:currency,:commission,:reward,:limit,:duration,:benefits,1,:order,:now,:now)`)
      .run({...data,now:nowIso()});
    const plan = db.prepare('SELECT * FROM membership_plans WHERE id=:id').get({id:result.lastInsertRowid});
    audit(db,{actorUserId:req.user.id,action:'membership.created',entityType:'membership_plan',entityId:plan.id,after:serializePlan(plan),ipAddress:req.ip});
    res.status(201).json({plan:serializePlan(plan)});
  });
  router.patch('/membership-plans/:id', requirePermission('membership:write'), (req, res) => {
    const id = asInteger(req.params.id,{min:1,field:'Plan'});
    const beforeRow = db.prepare('SELECT * FROM membership_plans WHERE id=:id').get({id});
    if (!beforeRow) throw new AppError(404,'PLAN_NOT_FOUND','Membership plan was not found.');
    const merged = {...serializePlan(beforeRow),...req.body,level:beforeRow.level};
    const data = validatePlan(merged);
    const isActive = req.body.isActive === undefined ? Boolean(beforeRow.is_active) : Boolean(req.body.isActive);
    if (beforeRow.level === 0 && !isActive) throw new AppError(400,'DEFAULT_PLAN_REQUIRED','The default free plan cannot be deactivated.');
    db.prepare(`UPDATE membership_plans SET name=:name,price_minor=:price,currency=:currency,referral_commission_minor=:commission,
      task_reward_minor=:reward,daily_task_limit=:limit,duration_days=:duration,benefits_json=:benefits,is_active=:active,display_order=:order,updated_at=:now WHERE id=:id`)
      .run({...data,active:isActive?1:0,now:nowIso(),id});
    const after = db.prepare('SELECT * FROM membership_plans WHERE id=:id').get({id});
    audit(db,{actorUserId:req.user.id,action:'membership.updated',entityType:'membership_plan',entityId:id,before:serializePlan(beforeRow),after:serializePlan(after),ipAddress:req.ip});
    res.json({plan:serializePlan(after),isActive:Boolean(after.is_active)});
  });

  router.get('/referrals', requirePermission('referrals:read'), (req, res) => {
    const search=String(req.query.search||'').trim().slice(0,100);
    const items=db.prepare(`SELECT r.created_at,u.id AS referred_id,u.username AS referred_username,u.email AS referred_email,
      p.name AS current_plan,MAX(CASE WHEN p.level>0 THEN 1 ELSE 0 END) AS subscribed,ref.username AS referrer_username,ref.id AS referrer_id
      FROM referral_relationships r JOIN users u ON u.id=r.referred_user_id JOIN users ref ON ref.id=r.referrer_user_id
      LEFT JOIN subscriptions s ON s.user_id=u.id AND s.status='active' LEFT JOIN membership_plans p ON p.id=s.plan_id
      WHERE (:search='' OR u.username LIKE :q OR ref.username LIKE :q OR u.email LIKE :q)
      GROUP BY r.id ORDER BY r.created_at DESC LIMIT 200`).all({search,q:`%${search}%`});
    res.json({items:items.map((r)=>({...r,subscribed:Boolean(r.subscribed)}))});
  });
  router.get('/referral-commissions', requirePermission('finance:read'), (req,res)=>{
    const items=db.prepare(`SELECT rc.id,rc.amount_minor,rc.currency,rc.status,rc.created_at,
      ref.username AS referrer_username,referred.username AS referred_username
      FROM referral_commissions rc JOIN users ref ON ref.id=rc.referrer_user_id
      JOIN users referred ON referred.id=rc.referred_user_id ORDER BY rc.created_at DESC LIMIT 300`).all();
    res.json({items});
  });

  router.get('/tasks', requirePermission('tasks:read'), (req,res)=>{
    const items=db.prepare(`SELECT t.*, (SELECT COUNT(*) FROM task_submissions ts WHERE ts.task_id=t.id) AS submissions,
      (SELECT COUNT(*) FROM task_submissions ts WHERE ts.task_id=t.id AND ts.status IN ('under_review','on_hold')) AS pending
      FROM tasks t ORDER BY t.created_at DESC LIMIT 300`).all();
    res.json({items:items.map((t)=>serializeTask(t))});
  });
  router.post('/tasks', requirePermission('tasks:write'), (req,res)=>{
    const data=validateTask(db,req.body);
    const result=db.prepare(`INSERT INTO tasks (title,description,category,platform,target_account,target_url,instructions,required_duration_seconds,reward_minor,currency,
      eligible_membership_levels_json,eligible_countries_json,target_country_id,target_state_id,target_city_id,available_slots,daily_slots,starts_at,expires_at,verification_method,status,created_by,created_at,updated_at)
      VALUES (:title,:description,:category,:platform,:targetAccount,:targetUrl,:instructions,:duration,:reward,:currency,:levels,:countries,:country,:state,:city,:slots,:dailySlots,:startsAt,:expiresAt,:verification,:status,:createdBy,:now,:now)`)
      .run({...data,createdBy:req.user.id,now:nowIso()});
    const task=db.prepare('SELECT * FROM tasks WHERE id=:id').get({id:result.lastInsertRowid});
    audit(db,{actorUserId:req.user.id,action:'task.created',entityType:'task',entityId:task.id,after:serializeTask(task),ipAddress:req.ip});
    res.status(201).json({task:serializeTask(task)});
  });
  router.patch('/tasks/:id', requirePermission('tasks:write'), (req,res)=>{
    const id=asInteger(req.params.id,{min:1,field:'Task'});
    const before=db.prepare('SELECT * FROM tasks WHERE id=:id').get({id});
    if(!before) throw new AppError(404,'TASK_NOT_FOUND','Task was not found.');
    const data=validateTask(db,{...serializeTask(before),...req.body});
    db.prepare(`UPDATE tasks SET title=:title,description=:description,category=:category,platform=:platform,target_account=:targetAccount,target_url=:targetUrl,instructions=:instructions,
      required_duration_seconds=:duration,reward_minor=:reward,currency=:currency,eligible_membership_levels_json=:levels,eligible_countries_json=:countries,target_country_id=:country,target_state_id=:state,target_city_id=:city,
      available_slots=:slots,daily_slots=:dailySlots,starts_at=:startsAt,expires_at=:expiresAt,verification_method=:verification,status=:status,updated_at=:now WHERE id=:id`)
      .run({...data,now:nowIso(),id});
    const after=db.prepare('SELECT * FROM tasks WHERE id=:id').get({id});
    audit(db,{actorUserId:req.user.id,action:'task.updated',entityType:'task',entityId:id,before:serializeTask(before),after:serializeTask(after),ipAddress:req.ip});
    res.json({task:serializeTask(after)});
  });
  router.get('/task-submissions', requirePermission('tasks:review'), (req,res)=>{
    const status=String(req.query.status||'');
    const items=db.prepare(`SELECT ts.*,t.title AS current_title,t.platform AS current_platform,u.username,u.email
      FROM task_submissions ts JOIN tasks t ON t.id=ts.task_id JOIN users u ON u.id=ts.user_id
      WHERE (:status='' OR ts.status=:status) ORDER BY ts.created_at DESC LIMIT 300`).all({status});
    res.json({items:items.map((s)=>{const snapshot=parseJson(s.task_snapshot_json,{});return{id:s.id,taskId:s.task_id,taskTitle:snapshot.title||s.current_title,platform:snapshot.platform||s.current_platform,rewardMinor:Number(s.reward_minor),currency:s.currency,snapshotVersion:Number(s.snapshot_version),rewardSnapshotVerified:snapshot.rewardVerified===true,userId:s.user_id,username:s.username,email:s.email,proofUrl:s.proof_url,evidenceText:s.evidence_text,status:s.status,automatedDecision:s.automated_decision,automatedReason:s.automated_reason,reason:s.decision_reason,createdAt:s.created_at,decidedAt:s.decided_at};})});
  });
  router.post('/task-submissions/:id/review', requirePermission('tasks:review'), (req,res)=>{
    const id=asInteger(req.params.id,{min:1,field:'Submission'});
    const decision=String(req.body.decision||'');
    const reason=safeText(req.body.reason,{max:1000,min:4,field:'Decision reason'});
    const row=db.prepare(`SELECT ts.*,t.title AS current_title FROM task_submissions ts JOIN tasks t ON t.id=ts.task_id WHERE ts.id=:id`).get({id});
    if(!row) throw new AppError(404,'SUBMISSION_NOT_FOUND','Task submission was not found.');
    const snapshot=parseJson(row.task_snapshot_json,{});
    const before={...row,title:snapshot.title||row.current_title};
    if(decision==='approve'&&snapshot.rewardVerified!==true) throw new AppError(409,'REWARD_SNAPSHOT_UNVERIFIED','This legacy submission has no verified saved reward amount. Reconcile its original reward through an audited finance adjustment before approval.');
    const result=reviewTaskSubmission(db,{submission:before,decision,reason,actor:req.user,ip:req.ip});
    res.json({message:'Task review saved.',status:result.status,rewardReference:result.rewardReference||null});
  });

  router.get('/surveys', requirePermission('surveys:read'), (req,res)=>{
    const items=db.prepare(`SELECT s.*,(SELECT COUNT(*) FROM survey_submissions ss WHERE ss.survey_id=s.id) AS participants,
      (SELECT COUNT(*) FROM survey_submissions ss WHERE ss.survey_id=s.id AND ss.status IN ('under_review','on_hold')) AS pending
      FROM surveys s ORDER BY s.created_at DESC LIMIT 300`).all();
    res.json({items:items.map(serializeSurvey)});
  });
  router.post('/surveys', requirePermission('surveys:write'), (req,res)=>{
    const data=validateSurvey(db,req.body);
    const result=db.prepare(`INSERT INTO surveys (title,description,questions_json,survey_url,reward_minor,currency,estimated_minutes,target_country_id,target_state_id,target_city_id,
      eligible_membership_levels_json,maximum_participants,starts_at,expires_at,verification_method,status,created_by,created_at,updated_at)
      VALUES (:title,:description,:questions,:url,:reward,:currency,:minutes,:country,:state,:city,:levels,:maxParticipants,:startsAt,:expiresAt,:verification,:status,:actor,:now,:now)`)
      .run({...data,actor:req.user.id,now:nowIso()});
    const survey=db.prepare('SELECT * FROM surveys WHERE id=:id').get({id:result.lastInsertRowid});
    audit(db,{actorUserId:req.user.id,action:'survey.created',entityType:'survey',entityId:survey.id,after:serializeSurvey(survey),ipAddress:req.ip});
    res.status(201).json({survey:serializeSurvey(survey)});
  });
  router.patch('/surveys/:id', requirePermission('surveys:write'), (req,res)=>{
    const id=asInteger(req.params.id,{min:1,field:'Survey'});
    const before=db.prepare('SELECT * FROM surveys WHERE id=:id').get({id});
    if(!before) throw new AppError(404,'SURVEY_NOT_FOUND','Survey was not found.');
    const data=validateSurvey(db,{...serializeSurvey(before),...req.body});
    db.prepare(`UPDATE surveys SET title=:title,description=:description,questions_json=:questions,survey_url=:url,reward_minor=:reward,currency=:currency,estimated_minutes=:minutes,
      target_country_id=:country,target_state_id=:state,target_city_id=:city,eligible_membership_levels_json=:levels,maximum_participants=:maxParticipants,starts_at=:startsAt,expires_at=:expiresAt,
      verification_method=:verification,status=:status,updated_at=:now WHERE id=:id`).run({...data,now:nowIso(),id});
    const after=db.prepare('SELECT * FROM surveys WHERE id=:id').get({id});
    audit(db,{actorUserId:req.user.id,action:'survey.updated',entityType:'survey',entityId:id,before:serializeSurvey(before),after:serializeSurvey(after),ipAddress:req.ip});
    res.json({survey:serializeSurvey(after)});
  });
  router.get('/survey-submissions', requirePermission('surveys:review'), (req,res)=>{
    const status=String(req.query.status||'');
    const items=db.prepare(`SELECT ss.*,s.title AS current_title,u.username,u.email FROM survey_submissions ss JOIN surveys s ON s.id=ss.survey_id JOIN users u ON u.id=ss.user_id
      WHERE (:status='' OR ss.status=:status) ORDER BY ss.created_at DESC LIMIT 300`).all({status});
    res.json({items:items.map((s)=>{const snapshot=parseJson(s.survey_snapshot_json,{});return{id:s.id,surveyId:s.survey_id,surveyTitle:snapshot.title||s.current_title,rewardMinor:Number(s.reward_minor),currency:s.currency,snapshotVersion:Number(s.snapshot_version),rewardSnapshotVerified:snapshot.rewardVerified===true,userId:s.user_id,username:s.username,email:s.email,proofUrl:s.proof_url,evidenceText:s.evidence_text,status:s.status,reason:s.decision_reason,createdAt:s.created_at,decidedAt:s.decided_at};})});
  });
  router.post('/survey-submissions/:id/review', requirePermission('surveys:review'), (req,res)=>{
    const id=asInteger(req.params.id,{min:1,field:'Submission'});
    const decision=String(req.body.decision||'');
    const reason=safeText(req.body.reason,{max:1000,min:4,field:'Decision reason'});
    const row=db.prepare(`SELECT ss.*,s.title AS current_title FROM survey_submissions ss JOIN surveys s ON s.id=ss.survey_id WHERE ss.id=:id`).get({id});
    if(!row) throw new AppError(404,'SUBMISSION_NOT_FOUND','Survey submission was not found.');
    const snapshot=parseJson(row.survey_snapshot_json,{});
    const before={...row,title:snapshot.title||row.current_title};
    if(decision==='approve'&&snapshot.rewardVerified!==true) throw new AppError(409,'REWARD_SNAPSHOT_UNVERIFIED','This legacy submission has no verified saved reward amount. Reconcile its original reward through an audited finance adjustment before approval.');
    const result=reviewSurveySubmission(db,{submission:before,decision,reason,actor:req.user,ip:req.ip});
    res.json({message:'Survey review saved.',status:result.status,rewardReference:result.rewardReference||null});
  });

  // Dynamic investment types and products. Products are catalogued dynamically; transactions still require a product-specific settlement model.
  router.get('/investment-types', requirePermission('investments:read'), (req,res)=>{
    const types=db.prepare('SELECT * FROM investment_types ORDER BY name').all();
    const products=db.prepare(`SELECT pr.*,it.name AS type_name FROM investment_products pr JOIN investment_types it ON it.id=pr.type_id ORDER BY pr.created_at DESC`).all();
    res.json({types:types.map((t)=>({...t,configuration:parseJson(t.configuration_json,{}),isActive:Boolean(t.is_active)})),products:products.map(serializeProduct)});
  });
  router.post('/investment-types', requirePermission('investments:write'), (req,res)=>{
    const slug=String(req.body.slug||'').trim().toLowerCase();
    if(!/^[a-z0-9-]{2,60}$/.test(slug)) throw new AppError(400,'INVALID_SLUG','Use a short lowercase slug with letters, numbers and hyphens.');
    const name=safeText(req.body.name,{max:100,min:2,field:'Type name'});
    const description=safeText(req.body.description||'',{max:2000,min:0,field:'Description',allowEmpty:true});
    const image=req.body.imageUrl?validHttpUrl(req.body.imageUrl,'Image URL',{optional:true}):null;
    const result=db.prepare('INSERT INTO investment_types (slug,name,description,image_url,configuration_json,is_active,created_at,updated_at) VALUES (:slug,:name,:description,:image,:config,1,:now,:now)')
      .run({slug,name,description,image,config:JSON.stringify(req.body.configuration||{}),now:nowIso()});
    audit(db,{actorUserId:req.user.id,action:'investment_type.created',entityType:'investment_type',entityId:result.lastInsertRowid,after:{slug,name,description},ipAddress:req.ip});
    res.status(201).json({id:result.lastInsertRowid,slug,name});
  });
  router.patch('/investment-types/:id', requirePermission('investments:write'), (req,res)=>{
    const id=asInteger(req.params.id,{min:1,field:'Investment type'});
    const before=db.prepare('SELECT * FROM investment_types WHERE id=:id').get({id});
    if(!before) throw new AppError(404,'TYPE_NOT_FOUND','Investment type was not found.');
    const name=safeText(req.body.name??before.name,{max:100,min:2,field:'Type name'});
    const description=safeText(req.body.description??before.description,{max:2000,min:0,field:'Description',allowEmpty:true});
    const image=req.body.imageUrl===undefined?before.image_url:(req.body.imageUrl?validHttpUrl(req.body.imageUrl,'Image URL',{optional:true}):null);
    const isActive=req.body.isActive===undefined?Boolean(before.is_active):Boolean(req.body.isActive);
    db.prepare('UPDATE investment_types SET name=:name,description=:description,image_url=:image,configuration_json=:config,is_active=:active,updated_at=:now WHERE id=:id')
      .run({name,description,image,config:JSON.stringify(req.body.configuration??parseJson(before.configuration_json,{})),active:isActive?1:0,now:nowIso(),id});
    audit(db,{actorUserId:req.user.id,action:'investment_type.updated',entityType:'investment_type',entityId:id,before:{name:before.name,isActive:Boolean(before.is_active)},after:{name,isActive},ipAddress:req.ip});
    res.json({message:'Investment type updated.'});
  });
  router.post('/investment-products', requirePermission('investments:write'), (req,res)=>{
    const data=validateInvestmentProduct(db,req.body);
    const result=db.prepare(`INSERT INTO investment_products (type_id,name,description,image_url,pricing_model,currency,minimum_amount_minor,maximum_amount_minor,duration_days,settlement_period_days,
      expected_performance_json,eligible_membership_levels_json,terms,risk_disclosure,status,created_by,created_at,updated_at)
      VALUES (:typeId,:name,:description,:image,:pricingModel,:currency,:minimum,:maximum,:duration,:settlement,:performance,:levels,:terms,:risk,:status,:actor,:now,:now)`)
      .run({...data,actor:req.user.id,now:nowIso()});
    audit(db,{actorUserId:req.user.id,action:'investment_product.created',entityType:'investment_product',entityId:result.lastInsertRowid,after:data,ipAddress:req.ip});
    res.status(201).json({id:result.lastInsertRowid,name:data.name});
  });
  router.patch('/investment-products/:id', requirePermission('investments:write'), (req,res)=>{
    const id=asInteger(req.params.id,{min:1,field:'Product'});
    const before=db.prepare('SELECT * FROM investment_products WHERE id=:id').get({id});
    if(!before) throw new AppError(404,'PRODUCT_NOT_FOUND','Investment product was not found.');
    const merged={typeId:before.type_id,name:before.name,description:before.description,imageUrl:before.image_url,pricingModel:before.pricing_model,currency:before.currency,minimumAmountMinor:before.minimum_amount_minor,maximumAmountMinor:before.maximum_amount_minor,durationDays:before.duration_days,settlementPeriodDays:before.settlement_period_days,expectedPerformance:parseJson(before.expected_performance_json,{}),eligibleMembershipLevels:parseJson(before.eligible_membership_levels_json,[]),terms:before.terms,riskDisclosure:before.risk_disclosure,status:before.status,...req.body};
    const data=validateInvestmentProduct(db,merged);
    db.prepare(`UPDATE investment_products SET type_id=:typeId,name=:name,description=:description,image_url=:image,pricing_model=:pricingModel,currency=:currency,minimum_amount_minor=:minimum,
      maximum_amount_minor=:maximum,duration_days=:duration,settlement_period_days=:settlement,expected_performance_json=:performance,eligible_membership_levels_json=:levels,terms=:terms,risk_disclosure=:risk,status=:status,updated_at=:now WHERE id=:id`)
      .run({...data,now:nowIso(),id});
    audit(db,{actorUserId:req.user.id,action:'investment_product.updated',entityType:'investment_product',entityId:id,before:{name:before.name,status:before.status},after:{name:data.name,status:data.status},ipAddress:req.ip});
    res.json({message:'Investment product updated.'});
  });
  router.get('/projects', requirePermission('investments:read'), (req,res)=>{
    const items=db.prepare(`SELECT p.*,(SELECT COALESCE(SUM(units),0) FROM investment_purchases ip WHERE ip.project_id=p.id) AS units_sold,
      (SELECT COALESCE(SUM(amount_minor),0) FROM investment_purchases ip WHERE ip.project_id=p.id) AS raised_minor FROM investment_projects p ORDER BY p.created_at DESC`).all();
    res.json({items:items.map((p)=>({...serializeProject(p),unitsSold:Number(p.units_sold),raisedMinor:Number(p.raised_minor)}))});
  });
  router.post('/projects', requirePermission('investments:write'), (req,res)=>{
    const data=validateProject(db,req.body);
    const reference=newReference('PRJ');
    const result=db.prepare(`INSERT INTO investment_projects (reference,product_id,project_type,name,category,location,description,currency,unit_price_minor,total_units,minimum_units,funding_target_minor,duration_months,
      expected_output,commencement_date,expected_harvest_date,eligible_membership_levels_json,risk_disclosure,status,created_by,created_at,updated_at)
      VALUES (:reference,:product,:type,:name,:category,:location,:description,:currency,:unitPrice,:totalUnits,:minimumUnits,:fundingTarget,:duration,:output,:commencement,:harvest,:levels,:risk,:status,:actor,:now,:now)`)
      .run({...data,reference,actor:req.user.id,now:nowIso()});
    const project=db.prepare('SELECT * FROM investment_projects WHERE id=:id').get({id:result.lastInsertRowid});
    audit(db,{actorUserId:req.user.id,action:'investment_project.created',entityType:'investment_project',entityId:project.id,after:serializeProject(project),ipAddress:req.ip});
    res.status(201).json({project:serializeProject(project)});
  });
  router.patch('/projects/:id', requirePermission('investments:write'), (req,res)=>{
    const id=asInteger(req.params.id,{min:1,field:'Project'});
    const before=db.prepare('SELECT * FROM investment_projects WHERE id=:id').get({id});
    if(!before) throw new AppError(404,'PROJECT_NOT_FOUND','Project was not found.');
    const sold=Number(db.prepare('SELECT COALESCE(SUM(units),0) AS total FROM investment_purchases WHERE project_id=:id').get({id}).total||0);
    const data=validateProject(db,{...serializeProject(before),...req.body,unitPriceMinor:req.body.unitPriceMinor??before.unit_price_minor,totalUnits:req.body.totalUnits??before.total_units,minimumUnits:req.body.minimumUnits??before.minimum_units,fundingTargetMinor:req.body.fundingTargetMinor??before.funding_target_minor,durationMonths:req.body.durationMonths??before.duration_months,productId:req.body.productId??before.product_id,currency:req.body.currency??before.currency});
    if(sold>0 && (data.totalUnits<sold || data.unitPrice!==Number(before.unit_price_minor) || data.currency!==before.currency)) throw new AppError(409,'PROJECT_HAS_INVESTORS','Unit price, currency and capacity cannot be changed after investments exist.');
    if(sold>0 && data.totalUnits!==Number(before.total_units)) throw new AppError(409,'PROJECT_HAS_INVESTORS','Project capacity cannot be changed after investments exist.');
    db.prepare(`UPDATE investment_projects SET product_id=:product,project_type=:type,name=:name,category=:category,location=:location,description=:description,currency=:currency,unit_price_minor=:unitPrice,total_units=:totalUnits,
      minimum_units=:minimumUnits,funding_target_minor=:fundingTarget,duration_months=:duration,expected_output=:output,commencement_date=:commencement,expected_harvest_date=:harvest,eligible_membership_levels_json=:levels,risk_disclosure=:risk,status=:status,updated_at=:now WHERE id=:id`)
      .run({...data,now:nowIso(),id});
    const after=db.prepare('SELECT * FROM investment_projects WHERE id=:id').get({id});
    audit(db,{actorUserId:req.user.id,action:'investment_project.updated',entityType:'investment_project',entityId:id,before:serializeProject(before),after:serializeProject(after),ipAddress:req.ip});
    res.json({project:serializeProject(after)});
  });
  router.get('/projects/:id/operations', requirePermission('investments:read'), (req,res)=>{
    const project=mustProject(db,req.params.id);
    const expenses=db.prepare('SELECT * FROM project_expenses WHERE project_id=:id ORDER BY created_at DESC').all({id:project.id});
    const sales=db.prepare('SELECT * FROM project_sales WHERE project_id=:id ORDER BY created_at DESC').all({id:project.id});
    const holdings=db.prepare(`SELECT u.id AS user_id,u.username,SUM(ip.units) AS units,SUM(ip.amount_minor) AS capital FROM investment_purchases ip JOIN users u ON u.id=ip.user_id WHERE ip.project_id=:id GROUP BY u.id`).all({id:project.id});
    const settlement=db.prepare('SELECT * FROM investment_settlements WHERE project_id=:id').get({id:project.id});
    res.json({project:serializeProject(project),expenses,sales,holdings,settlement:settlement?{...settlement,calculation:parseJson(settlement.calculation_json,{})}:null});
  });
  router.post('/projects/:id/expenses', requirePermission('investments:write'), (req,res)=>{
    const project=mustProject(db,req.params.id);
    const category=safeText(req.body.category,{max:80,min:2,field:'Expense category'});
    const description=safeText(req.body.description,{max:500,min:3,field:'Description'});
    const amount=asInteger(req.body.amountMinor,{min:1,field:'Amount'});
    const receipt=req.body.receiptUrl?validHttpUrl(req.body.receiptUrl,'Receipt URL',{optional:true}):null;
    const result=db.prepare(`INSERT INTO project_expenses (project_id,category,description,amount_minor,currency,receipt_url,status,created_by,created_at)
      VALUES (:project,:category,:description,:amount,:currency,:receipt,'pending',:actor,:now)`)
      .run({project:project.id,category,description,amount,currency:project.currency,receipt,actor:req.user.id,now:nowIso()});
    audit(db,{actorUserId:req.user.id,action:'project_expense.created',entityType:'project_expense',entityId:result.lastInsertRowid,after:{projectId:project.id,category,amountMinor:amount,currency:project.currency},ipAddress:req.ip});
    res.status(201).json({id:result.lastInsertRowid,status:'pending'});
  });
  router.patch('/project-expenses/:id', requirePermission('investments:write'), (req,res)=>{
    const id=asInteger(req.params.id,{min:1,field:'Expense'});
    const before=db.prepare('SELECT * FROM project_expenses WHERE id=:id').get({id});
    if(!before) throw new AppError(404,'EXPENSE_NOT_FOUND','Expense was not found.');
    const status=String(req.body.status||'');
    if(!['approved','rejected'].includes(status)) throw new AppError(400,'INVALID_STATUS','Expense can be approved or rejected.');
    db.prepare('UPDATE project_expenses SET status=:status,approved_by=:actor,approved_at=:now WHERE id=:id').run({status,actor:req.user.id,now:nowIso(),id});
    audit(db,{actorUserId:req.user.id,action:'project_expense.reviewed',entityType:'project_expense',entityId:id,before:{status:before.status},after:{status},ipAddress:req.ip});
    res.json({message:`Expense ${status}.`});
  });
  router.post('/projects/:id/sales', requirePermission('investments:write'), (req,res)=>{
    const project=mustProject(db,req.params.id);
    const description=safeText(req.body.description,{max:400,min:3,field:'Sale description'});
    const amount=asInteger(req.body.amountMinor,{min:1,field:'Revenue amount'});
    const receipt=req.body.receiptUrl?validHttpUrl(req.body.receiptUrl,'Receipt URL',{optional:true}):null;
    const result=db.prepare(`INSERT INTO project_sales (project_id,description,amount_minor,currency,receipt_url,recorded_by,created_at) VALUES (:project,:description,:amount,:currency,:receipt,:actor,:now)`)
      .run({project:project.id,description,amount,currency:project.currency,receipt,actor:req.user.id,now:nowIso()});
    audit(db,{actorUserId:req.user.id,action:'project_sale.recorded',entityType:'project_sale',entityId:result.lastInsertRowid,after:{projectId:project.id,amountMinor:amount,currency:project.currency},ipAddress:req.ip});
    res.status(201).json({id:result.lastInsertRowid,message:'Actual sales revenue recorded.'});
  });
  router.post('/projects/:id/settle', requirePermission('investments:settle'), (req,res)=>{
    const project=mustProject(db,req.params.id);
    if(!['harvesting','completed'].includes(project.status)) throw new AppError(409,'PROJECT_NOT_READY','Settle only after the project is in Harvesting or Completed status.');
    if(req.body.confirm !== true) throw new AppError(400,'CONFIRM_REQUIRED','Explicit confirmation is required to calculate a settlement from recorded sales and approved expenses.');
    if(db.prepare('SELECT id FROM investment_settlements WHERE project_id=:id').get({id:project.id})) throw new AppError(409,'ALREADY_SETTLED','This project already has a settlement record.');
    const pendingExpense=db.prepare("SELECT COUNT(*) AS count FROM project_expenses WHERE project_id=:id AND status='pending'").get({id:project.id});
    if(Number(pendingExpense.count)) throw new AppError(409,'EXPENSES_PENDING','Review all project expenses before settlement.');
    const gross=Number(db.prepare('SELECT COALESCE(SUM(amount_minor),0) AS total FROM project_sales WHERE project_id=:id').get({id:project.id}).total||0);
    const expenses=Number(db.prepare("SELECT COALESCE(SUM(amount_minor),0) AS total FROM project_expenses WHERE project_id=:id AND status='approved'").get({id:project.id}).total||0);
    const net=gross-expenses;
    const distributable=Math.max(0,net);
    const holdings=db.prepare('SELECT user_id,SUM(units) AS units,SUM(amount_minor) AS capital FROM investment_purchases WHERE project_id=:id GROUP BY user_id').all({id:project.id});
    if(!holdings.length) throw new AppError(409,'NO_INVESTORS','There are no investor holdings to settle.');
    const calculation={method:'units_over_total_project_units',totalUnits:Number(project.total_units),grossRevenueMinor:gross,approvedExpensesMinor:expenses,netOutcomeMinor:net,distributableMinor:distributable,unsoldUnits:Number(project.total_units)-Number(db.prepare('SELECT COALESCE(SUM(units),0) AS total FROM investment_purchases WHERE project_id=:id').get({id:project.id}).total||0),currency:project.currency,rounding:'per-investor payout rounded down to minor currency unit; unallocated remainder stays undistributed'};
    const settlementId=db.transaction(()=>{
      const settlement=db.prepare(`INSERT INTO investment_settlements (project_id,gross_revenue_minor,approved_expenses_minor,distributable_minor,currency,calculation_json,settled_by,settled_at)
        VALUES (:project,:gross,:expenses,:distributable,:currency,:calculation,:actor,:now)`)
        .run({project:project.id,gross,expenses,distributable,currency:project.currency,calculation:JSON.stringify(calculation),actor:req.user.id,now:nowIso()});
      for(const holding of holdings){
        const capital=Number(holding.capital);
        const payout=Math.floor(distributable*Number(holding.units)/Number(project.total_units));
        const gainLoss=payout-capital;
        let tx=null;
        if(capital>0){
          const entries=[{account:{userId:holding.user_id,bucket:'investment_capital'},debit:capital}];
          if(payout>0) entries.push({account:{userId:holding.user_id,bucket:'investment_returns'},credit:payout});
          if(capital>payout) entries.push({account:{bucket:'investment_loss_reserve'},credit:capital-payout});
          if(payout>capital) entries.push({account:{bucket:'project_profit_distribution'},debit:payout-capital});
          tx=postTransaction(db,{type:'investment_settlement',description:`Actual project settlement: ${project.name}`,currency:project.currency,idempotencyKey:`investment-settlement:${project.id}:${holding.user_id}`,actorUserId:req.user.id,metadata:{projectId:project.id,units:Number(holding.units),capitalMinor:capital,payoutMinor:payout,netOutcomeMinor:net},entries});
        }
        db.prepare(`INSERT INTO settlement_allocations (settlement_id,user_id,units,capital_minor,payout_minor,gain_loss_minor,ledger_transaction_id)
          VALUES (:settlement,:user,:units,:capital,:payout,:gainLoss,:tx)`)
          .run({settlement:settlement.lastInsertRowid,user:holding.user_id,units:Number(holding.units),capital,payout,gainLoss,tx:tx?.id||null});
        sendNotification(db,{userId:holding.user_id,category:'investment',title:'Project settlement recorded',body:`${project.name} settlement: actual distributable amount ${project.currency} ${(distributable/100).toFixed(2)}; your allocated proceeds ${project.currency} ${(payout/100).toFixed(2)}. This reflects actual project performance, not a guaranteed return.`,link:'/investments'});
      }
      db.prepare("UPDATE investment_projects SET status='completed',updated_at=:now WHERE id=:id").run({now:nowIso(),id:project.id});
      audit(db,{actorUserId:req.user.id,action:'investment_project.settled',entityType:'investment_project',entityId:project.id,before:{status:project.status},after:{status:'completed',grossRevenueMinor:gross,approvedExpensesMinor:expenses,netOutcomeMinor:net,distributableMinor:distributable},ipAddress:req.ip});
      return settlement.lastInsertRowid;
    });
    res.json({message:'Settlement calculated and recorded.',settlementId,calculation});
  });

  router.get('/mining-packages', requirePermission('mining:read'), (req,res)=>{
    const items=db.prepare('SELECT * FROM mining_packages ORDER BY created_at DESC').all();
    res.json({items:items.map(serializeMining)});
  });
  router.post('/mining-packages', requirePermission('mining:write'), (req,res)=>{
    const data=validateMining(req.body);
    const result=db.prepare(`INSERT INTO mining_packages (name,description,category,cryptocurrency,currency,price_minor,minimum_amount_minor,maximum_amount_minor,duration_days,performance_method,mining_fees_json,settlement_rules,risk_disclosure,image_url,eligible_membership_levels_json,eligibility_enabled,provider_adapter,status,created_by,created_at,updated_at)
      VALUES (:name,:description,:category,:crypto,:currency,:price,:minimum,:maximum,:duration,:performance,:fees,:settlement,:risk,:image,:levels,:eligibility,:provider,:status,:actor,:now,:now)`)
      .run({...data,actor:req.user.id,now:nowIso()});
    audit(db,{actorUserId:req.user.id,action:'mining_package.created',entityType:'mining_package',entityId:result.lastInsertRowid,after:{name:data.name,status:data.status,providerAdapter:data.provider},ipAddress:req.ip});
    res.status(201).json({id:result.lastInsertRowid,name:data.name,status:data.status,providerConnected:Boolean(data.provider)});
  });
  router.patch('/mining-packages/:id', requirePermission('mining:write'), (req,res)=>{
    const id=asInteger(req.params.id,{min:1,field:'Mining package'});
    const before=db.prepare('SELECT * FROM mining_packages WHERE id=:id').get({id});
    if(!before) throw new AppError(404,'PACKAGE_NOT_FOUND','Mining package was not found.');
    const data=validateMining({...serializeMining(before),...req.body});
    if(data.status==='active'&&!data.provider) throw new AppError(400,'PROVIDER_REQUIRED','Keep this package paused until a verified provider adapter is connected.');
    db.prepare(`UPDATE mining_packages SET name=:name,description=:description,category=:category,cryptocurrency=:crypto,currency=:currency,price_minor=:price,minimum_amount_minor=:minimum,maximum_amount_minor=:maximum,duration_days=:duration,
      performance_method=:performance,mining_fees_json=:fees,settlement_rules=:settlement,risk_disclosure=:risk,image_url=:image,eligible_membership_levels_json=:levels,eligibility_enabled=:eligibility,provider_adapter=:provider,status=:status,updated_at=:now WHERE id=:id`)
      .run({...data,now:nowIso(),id});
    audit(db,{actorUserId:req.user.id,action:'mining_package.updated',entityType:'mining_package',entityId:id,before:{name:before.name,status:before.status},after:{name:data.name,status:data.status,providerAdapter:data.provider},ipAddress:req.ip});
    res.json({message:'Mining package updated. Actual earnings remain unavailable until provider data is verified.'});
  });

  router.get('/deposits', requirePermission('finance:read'), (req,res)=>{
    const status=String(req.query.status||'');
    const items=db.prepare(`SELECT d.*,u.username,u.email,pi.status AS payment_intent_status,pi.provider_status,pi.provider_order_no,pi.transaction_id AS provider_transaction_id
      FROM deposits d JOIN users u ON u.id=d.user_id LEFT JOIN payment_intents pi ON pi.deposit_id=d.id
      WHERE (:status='' OR d.status=:status) ORDER BY d.created_at DESC LIMIT 300`).all({status});
    res.json({items:items.map((d)=>({id:d.id,reference:d.reference,userId:d.user_id,username:d.username,email:d.email,amountMinor:Number(d.amount_minor),currency:d.currency,method:d.method,paymentReference:d.payment_reference,providerStatus:d.provider_status||null,paymentIntentStatus:d.payment_intent_status||null,providerOrderNo:d.provider_order_no||null,providerTransactionId:d.provider_transaction_id||null,status:d.status,adminNote:d.admin_note,createdAt:d.created_at}))});
  });
  router.post('/deposits/:id/review', requirePermission('deposits:write'), (req,res)=>{
    const id=asInteger(req.params.id,{min:1,field:'Deposit'});
    const decision=String(req.body.decision||'');
    const note=req.body.note?safeText(req.body.note,{max:1000,min:3,field:'Note'}):'';
    const result=db.transaction(()=>{
      const deposit=db.prepare('SELECT * FROM deposits WHERE id=:id').get({id});
      if(!deposit) throw new AppError(404,'DEPOSIT_NOT_FOUND','Deposit request was not found.');
      if(deposit.method==='opay') throw new AppError(409,'AUTOMATED_DEPOSIT','OPay deposits are settled only through a signed callback plus server-side status verification; do not approve them manually.');
      if(deposit.status!=='pending') throw new AppError(409,'DEPOSIT_REVIEWED','This deposit has already been reviewed.');
      if(!['approve','reject'].includes(decision)) throw new AppError(400,'INVALID_DECISION','Choose approve or reject.');
      let tx=null;
      if(decision==='approve'){
        tx=postTransaction(db,{type:'deposit_credit',description:`Verified ${deposit.currency} deposit`,currency:deposit.currency,idempotencyKey:`deposit:${deposit.id}`,actorUserId:req.user.id,metadata:{depositId:deposit.id,method:deposit.method,paymentReference:deposit.payment_reference},entries:[
          {account:{bucket:'payment_clearing'},debit:deposit.amount_minor},
          {account:{userId:deposit.user_id,bucket:'available_earnings'},credit:deposit.amount_minor},
        ]});
      }
      db.prepare('UPDATE deposits SET status=:status,admin_note=:note,reviewed_by=:actor,reviewed_at=:now,ledger_transaction_id=:tx WHERE id=:id')
        .run({status:decision==='approve'?'approved':'rejected',note,actor:req.user.id,now:nowIso(),tx:tx?.id||null,id});
      audit(db,{actorUserId:req.user.id,action:`deposit.${decision}`,entityType:'deposit',entityId:id,before:{status:deposit.status},after:{status:decision==='approve'?'approved':'rejected',note,transactionReference:tx?.reference||null},ipAddress:req.ip});
      sendNotification(db,{userId:deposit.user_id,category:'wallet',title:decision==='approve'?'Deposit verified':'Deposit not approved',body:decision==='approve'?`Your ${deposit.currency} deposit was verified and credited.`:`Your deposit request was not approved. ${note}`,link:'/wallet'});
      return tx?.reference||null;
    });
    res.json({message:`Deposit ${decision}d.`,transactionReference:result});
  });

  router.get('/withdrawals', requirePermission('finance:read'), (req,res)=>{
    const status=String(req.query.status||'');
    const items=db.prepare(`SELECT w.*,u.username,u.email FROM withdrawal_requests w JOIN users u ON u.id=w.user_id WHERE (:status='' OR w.status=:status) ORDER BY w.created_at DESC LIMIT 300`).all({status});
    res.json({items:items.map((w)=>({id:w.id,reference:w.reference,userId:w.user_id,username:w.username,email:w.email,amountMinor:w.amount_minor,feeMinor:w.fee_minor,netMinor:w.net_minor,payoutCurrency:w.payout_currency,exchangeRate:w.exchange_rate_ngn_per_usd,payoutAmountMinor:w.payout_amount_minor,status:w.status,adminNote:w.admin_note,paymentReference:w.payment_reference,createdAt:w.created_at}))});
  });
  router.get('/withdrawals/:id/payment-details', requirePermission('withdrawals:write'), (req,res)=>{
    const id=asInteger(req.params.id,{min:1,field:'Withdrawal'});
    const row=db.prepare('SELECT w.id,w.reference,w.user_id,u.username,u.payment_details_enc FROM withdrawal_requests w JOIN users u ON u.id=w.user_id WHERE w.id=:id').get({id});
    if(!row) throw new AppError(404,'WITHDRAWAL_NOT_FOUND','Withdrawal request was not found.');
    const details=row.payment_details_enc?decryptJson(row.payment_details_enc,encryptionKey):null;
    audit(db,{actorUserId:req.user.id,action:'withdrawal.payout_details_viewed',entityType:'withdrawal',entityId:id,after:{username:row.username},ipAddress:req.ip});
    res.json({username:row.username,reference:row.reference,paymentDetails:details?{bankName:details.bankName,accountName:details.accountName,accountNumber:details.accountNumber,phone:details.phone}:null});
  });
  router.post('/withdrawals/:id/review', requirePermission('withdrawals:write'), (req,res)=>{
    const id=asInteger(req.params.id,{min:1,field:'Withdrawal'});
    const decision=String(req.body.decision||'');
    const note=req.body.note?safeText(req.body.note,{max:1000,min:3,field:'Note'}):'';
    if(!['approve','reject','suspend'].includes(decision)) throw new AppError(400,'INVALID_DECISION','Choose approve, reject or suspend.');
    const result=db.transaction(()=>{
      const w=db.prepare('SELECT * FROM withdrawal_requests WHERE id=:id').get({id});
      if(!w) throw new AppError(404,'WITHDRAWAL_NOT_FOUND','Withdrawal request was not found.');
      if(!['pending','suspended'].includes(w.status)) throw new AppError(409,'WITHDRAWAL_REVIEWED','This withdrawal can no longer be reviewed.');
      let tx=null;
      let status=decision==='approve'?'approved':decision==='reject'?'rejected':'suspended';
      if(decision==='reject'){
        const held=getBalance(db,w.user_id,'withdrawal_hold','USD');
        if(held<w.amount_minor) throw new AppError(409,'HOLD_MISMATCH','Reserved funds are not available for an automatic refund. Contact Finance.');
        tx=postTransaction(db,{type:'withdrawal_release',description:'Rejected withdrawal funds returned to available balance',currency:'USD',idempotencyKey:`withdrawal-refund:${w.id}`,actorUserId:req.user.id,metadata:{withdrawalId:w.id},entries:[
          {account:{userId:w.user_id,bucket:'withdrawal_hold'},debit:w.amount_minor},
          {account:{userId:w.user_id,bucket:'available_earnings'},credit:w.amount_minor},
        ]});
      }
      db.prepare('UPDATE withdrawal_requests SET status=:status,admin_note=:note,reviewed_by=:actor,reviewed_at=:now WHERE id=:id')
        .run({status,note,actor:req.user.id,now:nowIso(),id});
      audit(db,{actorUserId:req.user.id,action:`withdrawal.${decision}`,entityType:'withdrawal',entityId:id,before:{status:w.status},after:{status,note,transactionReference:tx?.reference||null},ipAddress:req.ip});
      sendNotification(db,{userId:w.user_id,category:'withdrawal',title:`Withdrawal ${status}`,body:decision==='reject'?`Your request was rejected and reserved funds returned. ${note}`:decision==='suspend'?`Your request is on hold for additional review. ${note}`:'Your request was approved and is awaiting payment confirmation.',link:'/wallet'});
      return status;
    });
    res.json({message:`Withdrawal ${result}.`});
  });
  router.post('/withdrawals/:id/complete', requirePermission('withdrawals:write'), (req,res)=>{
    const id=asInteger(req.params.id,{min:1,field:'Withdrawal'});
    const paymentReference=safeText(req.body.paymentReference,{max:160,min:3,field:'Payment reference'});
    const note=req.body.note?safeText(req.body.note,{max:500,min:3,field:'Note'}):'';
    const result=db.transaction(()=>{
      const w=db.prepare('SELECT * FROM withdrawal_requests WHERE id=:id').get({id});
      if(!w) throw new AppError(404,'WITHDRAWAL_NOT_FOUND','Withdrawal request was not found.');
      if(w.status!=='approved') throw new AppError(409,'WITHDRAWAL_NOT_APPROVED','Only an approved request can be marked paid.');
      const held=getBalance(db,w.user_id,'withdrawal_hold','USD');
      if(held<w.amount_minor) throw new AppError(409,'HOLD_MISMATCH','Reserved funds are not available for settlement.');
      const tx=postTransaction(db,{type:'withdrawal_paid',description:`Withdrawal paid: ${w.reference}`,currency:'USD',idempotencyKey:`withdrawal-paid:${w.id}`,actorUserId:req.user.id,metadata:{withdrawalId:w.id,paymentReference,netMinor:w.net_minor,payoutCurrency:w.payout_currency,payoutMinor:w.payout_amount_minor,feeMinor:w.fee_minor},entries:[
        {account:{userId:w.user_id,bucket:'withdrawal_hold'},debit:w.amount_minor},
        {account:{bucket:'withdrawal_payouts'},credit:w.amount_minor},
      ]});
      db.prepare("UPDATE withdrawal_requests SET status='completed',payment_reference=:reference,admin_note=:note,completed_at=:now WHERE id=:id")
        .run({reference:paymentReference,note,now:nowIso(),id});
      audit(db,{actorUserId:req.user.id,action:'withdrawal.completed',entityType:'withdrawal',entityId:id,after:{status:'completed',paymentReference,transactionReference:tx.reference},ipAddress:req.ip});
      sendNotification(db,{userId:w.user_id,category:'withdrawal',title:'Withdrawal marked paid',body:`Your withdrawal payout of NGN ${(w.payout_amount_minor/100).toLocaleString('en-NG',{minimumFractionDigits:2})} has been marked paid. Reference: ${paymentReference}.`,link:'/wallet'});
      return tx.reference;
    });
    res.json({message:'Withdrawal marked paid.',transactionReference:result});
  });

  router.get('/ledger', requirePermission('ledger:read'), (req,res)=>{
    const search=String(req.query.search||'').slice(0,100);
    const items=listAllTransactions(db,{limit:Math.min(200,Number(req.query.limit)||100),offset:Math.max(0,Number(req.query.offset)||0),search});
    res.json({items:items.map((r)=>({...r,debitMinor:Number(r.debit_minor),creditMinor:Number(r.credit_minor),metadata:parseJson(r.metadata_json,{})}))});
  });
  router.post('/ledger/release-referral-commission/:id', requirePermission('finance:release'), (req,res)=>{
    const id=asInteger(req.params.id,{min:1,field:'Commission'});
    const result=db.transaction(()=>{
      const commission=db.prepare('SELECT * FROM referral_commissions WHERE id=:id').get({id});
      if(!commission) throw new AppError(404,'COMMISSION_NOT_FOUND','Commission was not found.');
      if(commission.status!=='pending') throw new AppError(409,'COMMISSION_NOT_PENDING','This commission has already been released or reversed.');
      const tx=postTransaction(db,{type:'referral_commission_release',description:'Referral commission released after settlement review',currency:commission.currency,idempotencyKey:`referral-release:${commission.id}`,actorUserId:req.user.id,metadata:{commissionId:id},entries:[
        {account:{userId:commission.referrer_user_id,bucket:'referral_commissions'},debit:commission.amount_minor},
        {account:{userId:commission.referrer_user_id,bucket:'available_earnings'},credit:commission.amount_minor},
      ]});
      db.prepare("UPDATE referral_commissions SET status='available',paid_at=:now WHERE id=:id").run({now:nowIso(),id});
      audit(db,{actorUserId:req.user.id,action:'referral_commission.released',entityType:'referral_commission',entityId:id,after:{transactionReference:tx.reference},ipAddress:req.ip});
      return tx.reference;
    });
    res.json({message:'Referral commission released to available balance.',reference:result});
  });

  router.get('/settings', requirePermission('settings:read'), (req,res)=>{
    const items=db.prepare('SELECT key,value_json,updated_at FROM settings ORDER BY key').all().map((row)=>({key:row.key,value:parseJson(row.value_json,null),updatedAt:row.updated_at}));
    res.json({items});
  });
  router.patch('/settings', requirePermission('settings:write'), (req,res)=>{
    const allowed={
      platform_name:(v)=>typeof v==='string'&&v.trim().length>=2&&v.trim().length<=80,
      deposit_rate_ngn_per_usd:(v)=>Number.isInteger(Number(v))&&Number(v)>0&&Number(v)<=10000000,
      withdrawal_rate_ngn_per_usd:(v)=>Number.isInteger(Number(v))&&Number(v)>0&&Number(v)<=10000000,
      withdrawal_fee_bps:(v)=>Number.isInteger(Number(v))&&Number(v)>=0&&Number(v)<=5000,
      minimum_manual_deposit_usd_minor:(v)=>Number.isSafeInteger(Number(v))&&Number(v)>=0&&Number(v)<=1000000000,
      minimum_withdrawal_usd_minor:(v)=>Number.isSafeInteger(Number(v))&&Number(v)>0,
      required_subscribed_referrals:(v)=>Number.isInteger(Number(v))&&Number(v)>=0&&Number(v)<=100,
      maintenance_mode:(v)=>typeof v==='boolean',deposits_enabled:(v)=>typeof v==='boolean',withdrawals_enabled:(v)=>typeof v==='boolean',task_submissions_enabled:(v)=>typeof v==='boolean',investments_enabled:(v)=>typeof v==='boolean',mining_purchases_enabled:(v)=>typeof v==='boolean',support_email:(v)=>typeof v==='string'&&v.length<=254,
      withdrawal_schedule:(v)=>v&&typeof v==='object'&&!Array.isArray(v)&&Object.keys(v).length<=20,
    };
    const changes=req.body.settings;
    if(!changes||typeof changes!=='object'||Array.isArray(changes)) throw new AppError(400,'INVALID_SETTINGS','Provide a settings object.');
    const before={}; const after={};
    for(const [key,value] of Object.entries(changes)){
      if(!allowed[key]) throw new AppError(400,'SETTING_NOT_EDITABLE',`Setting ${key} cannot be changed from this interface.`);
      if(!allowed[key](value)) throw new AppError(400,'INVALID_SETTING',`Invalid value for ${key}.`);
      before[key]=getSetting(db,key,null);
      after[key]=key==='platform_name'||key==='support_email'?String(value).trim():value;
      if(key==='withdrawal_schedule') validateWithdrawalSchedule(value);
    }
    db.transaction(()=>{
      for(const [key,value] of Object.entries(after)) setSetting(db,key,value,req.user.id);
      audit(db,{actorUserId:req.user.id,action:'settings.updated',entityType:'platform_settings',entityId:'global',before,after,ipAddress:req.ip});
      if(after.maintenance_mode===true) securityEvent(db,{userId:req.user.id,eventType:'maintenance_mode_enabled',severity:'high',ipAddress:req.ip,details:{changedBy:req.user.id}});
    });
    res.json({message:'Settings saved.',settings:after});
  });

  router.get('/audit-logs', requirePermission('audit:read'), (req,res)=>{
    const items=db.prepare(`SELECT a.*,u.username FROM audit_logs a LEFT JOIN users u ON u.id=a.actor_user_id ORDER BY a.created_at DESC LIMIT 300`).all();
    res.json({items:items.map((a)=>({id:a.id,actor:a.username||'System',actorId:a.actor_user_id,action:a.action,entityType:a.entity_type,entityId:a.entity_id,before:parseJson(a.before_json,null),after:parseJson(a.after_json,null),ipAddress:a.ip_address,createdAt:a.created_at}))});
  });
  router.get('/security-events', requirePermission('security:read'), (req,res)=>{
    const items=db.prepare(`SELECT se.*,u.username FROM security_events se LEFT JOIN users u ON u.id=se.user_id ORDER BY se.created_at DESC LIMIT 300`).all();
    res.json({items:items.map((e)=>({id:e.id,userId:e.user_id,username:e.username,eventType:e.event_type,severity:e.severity,ipAddress:e.ip_address,details:parseJson(e.details_json,{}),createdAt:e.created_at}))});
  });
  router.get('/login-history', requirePermission('security:read'), (req,res)=>{
    const rows=db.prepare(`SELECT lh.*,u.username FROM login_history lh LEFT JOIN users u ON u.id=lh.user_id ORDER BY lh.created_at DESC LIMIT 300`).all();
    res.json({items:rows.map((r)=>({username:r.username||'Unknown',success:Boolean(r.success),ipAddress:r.ip_address,userAgent:r.user_agent,createdAt:r.created_at}))});
  });

  router.get('/payment-gateways', requirePermission('settings:read'), (req,res)=>{
    const items=db.prepare('SELECT * FROM payment_gateways WHERE archived_at IS NULL ORDER BY name').all();
    const publicUrls=publicUrlHealth(env);
    res.json({items:items.map((g)=>{
      let providerSettings=null;
      if(g.slug==='opay'&&g.configuration_enc){
        try{const c=decryptJson(g.configuration_enc,encryptionKey);providerSettings={environment:c.environment,merchantIdMasked:c.merchantId?`••••${String(c.merchantId).slice(-4)}`:null,displayName:c.displayName||c.merchantName||'Vestrix',payMethod:c.payMethod||'all',expireAt:Number(c.expireAt||30),currency:c.currency||'NGN',country:c.country||'NG'};}catch{}
      }
      return{id:g.id,slug:g.slug,name:g.name,providerType:g.provider_type,instructions:g.instructions,minimumMinor:Number(g.minimum_minor),maximumMinor:g.maximum_minor==null?null:Number(g.maximum_minor),feeBps:Number(g.fee_bps),adapterStatus:g.adapter_status,isActive:Boolean(g.is_active),credentialsConfigured:Boolean(g.configuration_enc),providerSettings,callbackUrl:g.slug==='opay'&&publicUrls.baseUrl?`${publicUrls.baseUrl}/api/webhooks/opay`:null,createdAt:g.created_at};
    })});
  });
  router.get('/payment-gateways/opay-info', requirePermission('settings:read'), (req,res)=>{
    const urls=publicUrlHealth(env);
    res.json({callbackUrl:urls.baseUrl?`${urls.baseUrl}/api/webhooks/opay`:null,returnUrlTemplate:urls.baseUrl?`${urls.baseUrl}/api/payments/opay/return?reference={REFERENCE}`:null,cancelUrlTemplate:urls.baseUrl?`${urls.baseUrl}/api/payments/opay/return?reference={REFERENCE}&outcome=cancelled`:null,publicBaseUrl:urls.baseUrl,https:urls.https,externallyReachableConfigured:urls.externallyReachableConfigured,
      sandboxEndpoint:'https://testapi.opaycheckout.com/api/v1/international/cashier/create',productionEndpoint:'https://liveapi.opaycheckout.com/api/v1/international/cashier/create',
      supportedPayMethodsByCurrency:PAY_METHODS_BY_CURRENCY,country:'NG',currencies:['NGN','USD'],minorUnits:{NGN:'kobo',USD:'cents'},
      documentation:{cashier:'https://documentation.opaycheckout.com/cashier-create.html',status:'https://documentation.opaycheckout.com/query-payment-status.html',callbacks:'https://documentation.opaycheckout.com/payment-notifications-callbacks.html',signature:'https://documentation.opaycheckout.com/callback-signature.html'}});
  });
  router.post('/payment-gateways', requirePermission('settings:write'), (req,res)=>{
    const slug=String(req.body.slug||'').trim().toLowerCase();
    if(!/^[a-z0-9-]{2,60}$/.test(slug)) throw new AppError(400,'INVALID_SLUG','Use a lowercase gateway slug.');
    if(db.prepare('SELECT id FROM payment_gateways WHERE slug=:slug').get({slug})) throw new AppError(409,'GATEWAY_EXISTS','A gateway with this slug already exists. Edit the existing gateway instead.');
    const name=safeText(req.body.name,{max:100,min:2,field:'Gateway name'});
    let providerType=String(req.body.providerType||'');
    if(slug==='opay') providerType='mobile_money';
    if(!['bank_transfer','crypto','card','mobile_money','other'].includes(providerType)) throw new AppError(400,'INVALID_PROVIDER','Choose a supported provider category.');
    const instructions=safeText(req.body.instructions||'',{max:2000,min:0,field:'Instructions',allowEmpty:true});
    const minimum=asInteger(req.body.minimumMinor??0,{min:0,field:'Minimum'});
    const maximum=req.body.maximumMinor==null||req.body.maximumMinor===''?null:asInteger(req.body.maximumMinor,{min:1,field:'Maximum'});
    if(maximum!=null&&maximum<minimum) throw new AppError(400,'INVALID_LIMITS','Maximum transaction amount must be at least the minimum.');
    const fee=asInteger(req.body.feeBps||0,{min:0,max:10000,field:'Fee'});
    let config=null,adapterStatus='not_integrated';
    if(slug==='opay'){
      const credentials=normalizeOpayCredentials(req.body.credentials);
      config=encryptJson(credentials,encryptionKey);
      adapterStatus='configured';
    }else if(req.body.credentials&&typeof req.body.credentials==='object'){
      config=encryptJson(req.body.credentials,encryptionKey);
    }
    const result=db.prepare(`INSERT INTO payment_gateways (slug,name,provider_type,configuration_enc,instructions,minimum_minor,maximum_minor,fee_bps,adapter_status,is_active,created_at,updated_at)
      VALUES (:slug,:name,:type,:config,:instructions,:minimum,:maximum,:fee,:adapterStatus,0,:now,:now)`)
      .run({slug,name,type:providerType,config,instructions,minimum,maximum,fee,adapterStatus,now:nowIso()});
    audit(db,{actorUserId:req.user.id,action:'payment_gateway.created',entityType:'payment_gateway',entityId:result.lastInsertRowid,after:{slug,name,providerType,adapterStatus,isActive:false},ipAddress:req.ip});
    res.status(201).json({id:result.lastInsertRowid,adapterStatus,message:slug==='opay'?'OPay credentials saved encrypted. Run the connection test, then activate the gateway.':'Gateway saved as an inactive configuration placeholder; an implemented adapter and connectivity test are required.'});
  });
  router.patch('/payment-gateways/:id', requirePermission('settings:write'), (req,res)=>{
    const id=asInteger(req.params.id,{min:1,field:'Gateway'});
    const before=db.prepare('SELECT * FROM payment_gateways WHERE id=:id AND archived_at IS NULL').get({id});
    if(!before) throw new AppError(404,'GATEWAY_NOT_FOUND','Gateway was not found.');
    const name=safeText(req.body.name??before.name,{max:100,min:2,field:'Gateway name'});
    const instructions=safeText(req.body.instructions??before.instructions,{max:2000,min:0,field:'Instructions',allowEmpty:true});
    const minimum=req.body.minimumMinor===undefined?Number(before.minimum_minor):asInteger(req.body.minimumMinor,{min:0,field:'Minimum'});
    const maximum=req.body.maximumMinor===undefined?(before.maximum_minor==null?null:Number(before.maximum_minor)):(req.body.maximumMinor===''||req.body.maximumMinor==null?null:asInteger(req.body.maximumMinor,{min:1,field:'Maximum'}));
    const fee=req.body.feeBps===undefined?Number(before.fee_bps):asInteger(req.body.feeBps,{min:0,max:10000,field:'Fee'});
    if(maximum!=null&&maximum<minimum) throw new AppError(400,'INVALID_LIMITS','Maximum transaction amount must be at least the minimum.');
    let config=before.configuration_enc,adapterStatus='not_integrated';
    if(before.slug==='opay'){
      const existing=config?decryptJson(config,encryptionKey):{};
      const incoming=req.body.credentials&&typeof req.body.credentials==='object'&&!Array.isArray(req.body.credentials)?req.body.credentials:{};
      const supplied=Object.fromEntries(Object.entries(incoming).filter(([,value])=>value!=null&&String(value).trim()!==''));
      const targetEnvironment=String(supplied.environment||existing.environment||'sandbox').toLowerCase();
      if(existing.environment&&targetEnvironment!==existing.environment&&['merchantId','publicKey','secretKey'].some((key)=>!supplied[key])){
        throw new AppError(400,'OPAY_ENVIRONMENT_CREDENTIALS_REQUIRED','Enter a full set of OPay credentials when switching between Sandbox and Production.');
      }
      const merged={...existing,...supplied};
      config=encryptJson(normalizeOpayCredentials(merged),encryptionKey);
      adapterStatus='configured';
    }else if(req.body.credentials&&typeof req.body.credentials==='object'){
      config=encryptJson(req.body.credentials,encryptionKey);
    }
    db.prepare(`UPDATE payment_gateways SET name=:name,instructions=:instructions,minimum_minor=:minimum,maximum_minor=:maximum,fee_bps=:fee,configuration_enc=:config,adapter_status=:adapterStatus,is_active=0,updated_at=:now WHERE id=:id`)
      .run({name,instructions,minimum,maximum,fee,config,adapterStatus,now:nowIso(),id});
    audit(db,{actorUserId:req.user.id,action:'payment_gateway.updated',entityType:'payment_gateway',entityId:id,before:{name:before.name,isActive:Boolean(before.is_active),adapterStatus:before.adapter_status},after:{name,isActive:false,adapterStatus},ipAddress:req.ip});
    res.json({message:before.slug==='opay'?'OPay settings saved encrypted. The gateway is inactive until credentials are retested and activated.':'Gateway saved as an inactive configuration placeholder.'});
  });
  router.post('/payment-gateways/:id/test', requirePermission('settings:write'), asyncRoute(async (req,res)=>{
    const id=asInteger(req.params.id,{min:1,field:'Gateway'});
    const gateway=db.prepare('SELECT * FROM payment_gateways WHERE id=:id AND archived_at IS NULL').get({id});
    if(!gateway) throw new AppError(404,'GATEWAY_NOT_FOUND','Gateway was not found.');
    const adapter=getPaymentAdapter(gateway.slug);
    if(!adapter||typeof adapter.testConnection!=='function'){
      audit(db,{actorUserId:req.user.id,action:'payment_gateway.test_requested',entityType:'payment_gateway',entityId:id,after:{result:'not_integrated'},ipAddress:req.ip});
      throw new AppError(501,'ADAPTER_NOT_IMPLEMENTED',`${gateway.name} has no provider connectivity-test adapter and cannot be marked tested.`);
    }
    if(!gateway.configuration_enc) throw new AppError(400,'GATEWAY_CREDENTIALS_REQUIRED','Save provider credentials before testing.');
    const testedConfiguration=gateway.configuration_enc;
    const credentials=decryptJson(testedConfiguration,encryptionKey);
    try{
      const result=await adapter.testConnection({credentials});
      const update=db.prepare(`UPDATE payment_gateways SET adapter_status='tested',updated_at=:now WHERE id=:id AND configuration_enc=:configuration AND archived_at IS NULL`)
        .run({now:nowIso(),id,configuration:testedConfiguration});
      if(!update.changes) throw new AppError(409,'GATEWAY_CONFIG_CHANGED','Gateway credentials changed while the provider test was running. Run the test again.');
      const latest=db.prepare('SELECT is_active FROM payment_gateways WHERE id=:id').get({id});
      const active=Boolean(latest?.is_active);
      audit(db,{actorUserId:req.user.id,action:'payment_gateway.test_passed',entityType:'payment_gateway',entityId:id,after:{result:'authenticated_api_check',environment:result?.environment||null,active},ipAddress:req.ip});
      res.json({message:`${gateway.name} authenticated status-API test passed${result?.environment?` in ${result.environment} mode`:''}. ${active?'Gateway remains active.':'It is still inactive; activate it only after reviewing the generated URLs and completing a sandbox payment test.'}`,adapterStatus:'tested',isActive:active,environment:result?.environment||null});
    }catch(error){
      const update=db.prepare(`UPDATE payment_gateways SET adapter_status='failed',is_active=0,updated_at=:now WHERE id=:id AND configuration_enc=:configuration AND archived_at IS NULL`)
        .run({now:nowIso(),id,configuration:testedConfiguration});
      if(update.changes){
        audit(db,{actorUserId:req.user.id,action:'payment_gateway.test_failed',entityType:'payment_gateway',entityId:id,after:{result:'failed',code:error?.code||'PROVIDER_ERROR'},ipAddress:req.ip});
      } else if(error?.code!=='GATEWAY_CONFIG_CHANGED') {
        audit(db,{actorUserId:req.user.id,action:'payment_gateway.test_obsolete',entityType:'payment_gateway',entityId:id,after:{result:'discarded_after_configuration_change'},ipAddress:req.ip});
      }
      if(error instanceof AppError) throw error;
      throw new AppError(502,'GATEWAY_TEST_FAILED','Provider connectivity test failed. Check the environment and credentials.');
    }
  }));
  router.patch('/payment-gateways/:id/status', requirePermission('settings:write'), (req,res)=>{
    const id=asInteger(req.params.id,{min:1,field:'Gateway'});
    const gateway=db.prepare('SELECT * FROM payment_gateways WHERE id=:id AND archived_at IS NULL').get({id});
    if(!gateway) throw new AppError(404,'GATEWAY_NOT_FOUND','Gateway was not found.');
    if(typeof req.body.isActive!=='boolean') throw new AppError(400,'INVALID_STATUS','Specify whether the gateway should be active.');
    const isActive=req.body.isActive;
    if(isActive&&gateway.adapter_status!=='tested') throw new AppError(409,'GATEWAY_NOT_TESTED','Run a successful provider connectivity test before activation.');
    if(isActive&&(!gateway.configuration_enc||!getPaymentAdapter(gateway.slug))) throw new AppError(409,'GATEWAY_NOT_OPERATIONAL','A configured server-side payment adapter is required before activation.');
    if(isActive&&gateway.slug==='opay'&&env.NODE_ENV==='production'&&!publicUrlHealth(env).externallyReachableConfigured) throw new AppError(503,'OPAY_PUBLIC_URL_REQUIRED','Set a publicly reachable HTTPS PUBLIC_BASE_URL before activating production OPay.');
    db.prepare('UPDATE payment_gateways SET is_active=:active,updated_at=:now WHERE id=:id').run({active:isActive?1:0,now:nowIso(),id});
    audit(db,{actorUserId:req.user.id,action:isActive?'payment_gateway.activated':'payment_gateway.paused',entityType:'payment_gateway',entityId:id,before:{isActive:Boolean(gateway.is_active)},after:{isActive},ipAddress:req.ip});
    res.json({message:isActive?'Gateway activated after its successful test.':'Gateway paused; new checkouts are disabled.',isActive});
  });
  router.delete('/payment-gateways/:id', requirePermission('settings:write'), (req,res)=>{
    const id=asInteger(req.params.id,{min:1,field:'Gateway'});
    const before=db.prepare('SELECT id,name FROM payment_gateways WHERE id=:id AND archived_at IS NULL').get({id});
    if(!before) throw new AppError(404,'GATEWAY_NOT_FOUND','Gateway was not found.');
    db.prepare('UPDATE payment_gateways SET is_active=0,archived_at=:now,updated_at=:now WHERE id=:id').run({now:nowIso(),id});
    audit(db,{actorUserId:req.user.id,action:'payment_gateway.archived',entityType:'payment_gateway',entityId:id,before,after:{archived:true},ipAddress:req.ip});
    res.json({message:'Gateway archived; transaction history is unchanged.'});
  });

  router.get('/crypto-networks', requirePermission('settings:read'), (req,res)=>{
    const networks=db.prepare(`SELECT n.*,c.name AS currency_name FROM crypto_networks n JOIN currencies c ON c.code=n.currency_code ORDER BY n.currency_code,n.name`).all();
    const addresses=db.prepare(`SELECT a.*,n.currency_code,n.network_code FROM crypto_wallet_addresses a JOIN crypto_networks n ON n.id=a.network_id WHERE a.archived_at IS NULL ORDER BY a.created_at DESC`).all();
    res.json({networks,addresses});
  });
  router.post('/crypto-networks', requirePermission('settings:write'), (req,res)=>{
    const currency=String(req.body.currencyCode||'').toUpperCase();
    const exists=db.prepare('SELECT code FROM currencies WHERE code=:code AND is_crypto=1').get({code:currency});
    if(!exists) throw new AppError(400,'INVALID_CURRENCY','Choose a supported cryptocurrency code.');
    const name=safeText(req.body.name,{max:80,min:2,field:'Network name'});
    const code=String(req.body.networkCode||'').trim().toLowerCase();
    if(!/^[a-z0-9_-]{2,32}$/.test(code)) throw new AppError(400,'INVALID_NETWORK','Network code is invalid.');
    const regex=req.body.addressRegex?String(req.body.addressRegex).slice(0,300):null;
    const result=db.prepare(`INSERT INTO crypto_networks (currency_code,name,network_code,address_regex,minimum_deposit_minor,minimum_withdrawal_minor,fee_minor,is_active)
      VALUES (:currency,:name,:code,:regex,:minDeposit,:minWithdrawal,:fee,1)`)
      .run({currency,name,code,regex,minDeposit:asInteger(req.body.minimumDepositMinor||0,{min:0,field:'Minimum deposit'}),minWithdrawal:asInteger(req.body.minimumWithdrawalMinor||0,{min:0,field:'Minimum withdrawal'}),fee:asInteger(req.body.feeMinor||0,{min:0,field:'Fee'})});
    audit(db,{actorUserId:req.user.id,action:'crypto_network.created',entityType:'crypto_network',entityId:result.lastInsertRowid,after:{currency,name,code},ipAddress:req.ip});
    res.status(201).json({id:result.lastInsertRowid});
  });
  router.post('/crypto-wallet-addresses', requirePermission('settings:write'), (req,res)=>{
    const networkId=asInteger(req.body.networkId,{min:1,field:'Network'});
    const network=db.prepare('SELECT * FROM crypto_networks WHERE id=:id AND is_active=1').get({id:networkId});
    if(!network) throw new AppError(404,'NETWORK_NOT_FOUND','Enabled network was not found.');
    const address=safeText(req.body.address,{max:180,min:12,field:'Wallet address'});
    if(network.address_regex){
      let pattern; try{pattern=new RegExp(network.address_regex);}catch{throw new AppError(400,'INVALID_NETWORK_PATTERN','Network address validation is misconfigured.');}
      if(!pattern.test(address)) throw new AppError(400,'INVALID_ADDRESS','Address does not match the configured network format.');
    } else if(!genericAddressValid(network.currency_code,address)) throw new AppError(400,'INVALID_ADDRESS','Address format did not pass basic validation.');
    const result=db.prepare('INSERT INTO crypto_wallet_addresses (network_id,address,label,is_active,created_by,created_at) VALUES (:network,:address,:label,1,:actor,:now)')
      .run({network:networkId,address,label:safeText(req.body.label||'',{max:80,min:0,field:'Label',allowEmpty:true}),actor:req.user.id,now:nowIso()});
    audit(db,{actorUserId:req.user.id,action:'crypto_wallet_address.created',entityType:'crypto_wallet_address',entityId:result.lastInsertRowid,after:{networkId,currency:network.currency_code,addressSuffix:address.slice(-6)},ipAddress:req.ip});
    res.status(201).json({id:result.lastInsertRowid,message:'Public wallet address added. Private keys must never be stored here.'});
  });
  router.patch('/crypto-wallet-addresses/:id', requirePermission('settings:write'), (req,res)=>{
    const id=asInteger(req.params.id,{min:1,field:'Address'});
    const before=db.prepare('SELECT * FROM crypto_wallet_addresses WHERE id=:id AND archived_at IS NULL').get({id});
    if(!before) throw new AppError(404,'ADDRESS_NOT_FOUND','Wallet address was not found.');
    const isActive=req.body.isActive===undefined?Boolean(before.is_active):Boolean(req.body.isActive);
    const label=req.body.label===undefined?before.label:safeText(req.body.label,{max:80,min:0,field:'Label',allowEmpty:true});
    db.prepare('UPDATE crypto_wallet_addresses SET is_active=:active,label=:label WHERE id=:id').run({active:isActive?1:0,label,id});
    audit(db,{actorUserId:req.user.id,action:'crypto_wallet_address.updated',entityType:'crypto_wallet_address',entityId:id,before:{active:Boolean(before.is_active)},after:{active:isActive},ipAddress:req.ip});
    res.json({message:'Wallet address updated. Existing transaction history is preserved.'});
  });

  router.get('/payment-monitoring', requirePermission('finance:read'), (req,res)=>{
    const gateways=db.prepare('SELECT id,name,provider_type,adapter_status,is_active,updated_at FROM payment_gateways WHERE archived_at IS NULL ORDER BY name').all();
    const webhookFailures=Number(db.prepare("SELECT COUNT(*) AS count FROM security_events WHERE event_type='webhook_failure' AND created_at>=date('now','-7 day')").get().count||0);
    const depositStatus=db.prepare('SELECT status,COUNT(*) AS count FROM deposits GROUP BY status').all();
    const withdrawalStatus=db.prepare('SELECT status,COUNT(*) AS count FROM withdrawal_requests GROUP BY status').all();
    res.json({gateways:gateways.map((g)=>({...g,isActive:Boolean(g.is_active),connected:g.adapter_status==='tested'&&Boolean(g.is_active)})),depositStatus,withdrawalStatus,webhookFailures,note:'No payment provider is reported online until its adapter passes an authenticated provider API connectivity check. This check does not replace a sandbox checkout test or production readiness review.'});
  });

  router.get('/support/tickets', requirePermission('support:read'), (req,res)=>{
    const status=String(req.query.status||'');
    const items=db.prepare(`SELECT t.*,u.username,u.email FROM support_tickets t JOIN users u ON u.id=t.user_id WHERE (:status='' OR t.status=:status) ORDER BY t.updated_at DESC LIMIT 300`).all({status});
    res.json({items});
  });
  router.get('/support/tickets/:id', requirePermission('support:read'), (req,res)=>{
    const ticket=db.prepare('SELECT t.*,u.username FROM support_tickets t JOIN users u ON u.id=t.user_id WHERE t.id=:id').get({id:Number(req.params.id)});
    if(!ticket) throw new AppError(404,'TICKET_NOT_FOUND','Ticket was not found.');
    const messages=db.prepare('SELECT * FROM support_messages WHERE ticket_id=:id ORDER BY created_at').all({id:ticket.id});
    res.json({ticket,messages});
  });
  router.post('/support/tickets/:id/reply', requirePermission('support:write'), (req,res)=>{
    const id=asInteger(req.params.id,{min:1,field:'Ticket'});
    const body=safeText(req.body.message,{max:4000,min:2,field:'Message'});
    const status=String(req.body.status||'in_progress');
    if(!['open','in_progress','awaiting_user','resolved','closed'].includes(status)) throw new AppError(400,'INVALID_STATUS','Invalid support ticket status.');
    const ticket=db.prepare('SELECT * FROM support_tickets WHERE id=:id').get({id});
    if(!ticket) throw new AppError(404,'TICKET_NOT_FOUND','Ticket was not found.');
    db.transaction(()=>{
      db.prepare(`INSERT INTO support_messages (ticket_id,sender_user_id,body,is_internal,created_at) VALUES (:ticket,:user,:body,0,:now)`)
        .run({ticket:id,user:req.user.id,body,now:nowIso()});
      db.prepare('UPDATE support_tickets SET status=:status,assigned_to=:actor,updated_at=:now WHERE id=:id').run({status,actor:req.user.id,now:nowIso(),id});
      sendNotification(db,{userId:ticket.user_id,category:'support',title:'Support replied to your ticket',body:`A support administrator replied to ticket ${ticket.reference}.`,link:'/support'});
    });
    res.json({message:'Support reply sent.'});
  });

  router.get('/locations', requirePermission('settings:read'), (req,res)=>{
    const countries=db.prepare('SELECT * FROM countries ORDER BY name').all();
    const states=db.prepare(`SELECT s.*,c.code AS country_code,c.name AS country_name FROM states s JOIN countries c ON c.id=s.country_id ORDER BY c.name,s.name`).all();
    const cities=db.prepare(`SELECT ci.*,s.name AS state_name FROM cities ci JOIN states s ON s.id=ci.state_id ORDER BY s.name,ci.name`).all();
    res.json({countries,states,cities});
  });
  router.post('/locations/countries', requirePermission('settings:write'), (req,res)=>{
    const code=String(req.body.code||'').trim().toUpperCase();
    if(!/^[A-Z]{2,3}$/.test(code)) throw new AppError(400,'INVALID_COUNTRY_CODE','Use a two or three letter country code.');
    const name=safeText(req.body.name,{max:100,min:2,field:'Country name'});
    const result=db.prepare('INSERT INTO countries (code,name,is_enabled) VALUES (:code,:name,1)').run({code,name});
    audit(db,{actorUserId:req.user.id,action:'location.country_created',entityType:'country',entityId:result.lastInsertRowid,after:{code,name},ipAddress:req.ip});
    res.status(201).json({id:result.lastInsertRowid,code,name});
  });
  router.post('/locations/states', requirePermission('settings:write'), (req,res)=>{
    const countryId=asInteger(req.body.countryId,{min:1,field:'Country'});
    const name=safeText(req.body.name,{max:100,min:2,field:'State name'});
    if(!db.prepare('SELECT id FROM countries WHERE id=:id AND is_enabled=1').get({id:countryId})) throw new AppError(404,'COUNTRY_NOT_FOUND','Enabled country was not found.');
    const result=db.prepare('INSERT INTO states (country_id,name,is_enabled) VALUES (:country,:name,1)').run({country:countryId,name});
    audit(db,{actorUserId:req.user.id,action:'location.state_created',entityType:'state',entityId:result.lastInsertRowid,after:{countryId,name},ipAddress:req.ip});
    res.status(201).json({id:result.lastInsertRowid,name});
  });
  router.post('/locations/cities', requirePermission('settings:write'), (req,res)=>{
    const stateId=asInteger(req.body.stateId,{min:1,field:'State'});
    const name=safeText(req.body.name,{max:100,min:2,field:'City name'});
    if(!db.prepare('SELECT id FROM states WHERE id=:id AND is_enabled=1').get({id:stateId})) throw new AppError(404,'STATE_NOT_FOUND','Enabled state was not found.');
    const result=db.prepare('INSERT INTO cities (state_id,name,is_enabled) VALUES (:state,:name,1)').run({state:stateId,name});
    audit(db,{actorUserId:req.user.id,action:'location.city_created',entityType:'city',entityId:result.lastInsertRowid,after:{stateId,name},ipAddress:req.ip});
    res.status(201).json({id:result.lastInsertRowid,name});
  });
  router.patch('/locations/:kind/:id', requirePermission('settings:write'), (req,res)=>{
    const kind=String(req.params.kind||'');
    const id=asInteger(req.params.id,{min:1,field:'Location'});
    const table={country:'countries',state:'states',city:'cities'}[kind];
    if(!table) throw new AppError(400,'INVALID_LOCATION_TYPE','Location type must be country, state or city.');
    const before=db.prepare(`SELECT id,name,is_enabled FROM ${table} WHERE id=:id`).get({id});
    if(!before) throw new AppError(404,'LOCATION_NOT_FOUND','Location was not found.');
    const enabled=Boolean(req.body.isEnabled);
    db.prepare(`UPDATE ${table} SET is_enabled=:enabled WHERE id=:id`).run({enabled:enabled?1:0,id});
    audit(db,{actorUserId:req.user.id,action:`location.${kind}_status_changed`,entityType:kind,entityId:id,before,after:{...before,is_enabled:enabled?1:0},ipAddress:req.ip});
    res.json({message:'Location availability updated. Existing user and transaction records are retained.'});
  });

  router.get('/traffic-analytics', requirePermission('dashboard:view'), (req,res)=>{
    const current=Number(db.prepare("SELECT COUNT(DISTINCT session_hash) AS count FROM traffic_events WHERE created_at>=datetime('now','-15 minutes') AND is_bot=0").get().count||0);
    const daily=Number(db.prepare("SELECT COUNT(DISTINCT session_hash) AS count FROM traffic_events WHERE created_at>=datetime('now','-1 day') AND is_bot=0").get().count||0);
    const weekly=Number(db.prepare("SELECT COUNT(DISTINCT session_hash) AS count FROM traffic_events WHERE created_at>=datetime('now','-7 days') AND is_bot=0").get().count||0);
    const monthly=Number(db.prepare("SELECT COUNT(DISTINCT session_hash) AS count FROM traffic_events WHERE created_at>=datetime('now','-30 days') AND is_bot=0").get().count||0);
    const registrations=db.prepare(`SELECT substr(created_at,1,10) AS date,COUNT(*) AS count FROM users WHERE created_at>=datetime('now','-30 days') GROUP BY date ORDER BY date`).all();
    const devices=db.prepare('SELECT device_type,COUNT(*) AS count FROM traffic_events WHERE created_at>=datetime(\'now\',\'-30 days\') GROUP BY device_type').all();
    const sources=db.prepare(`SELECT COALESCE(referrer_domain,'Direct') AS source,COUNT(*) AS visits FROM traffic_events WHERE created_at>=datetime('now','-30 days') AND is_bot=0 GROUP BY source ORDER BY visits DESC LIMIT 10`).all();
    const paths=db.prepare(`SELECT path,COUNT(*) AS views FROM traffic_events WHERE created_at>=datetime('now','-30 days') AND is_bot=0 GROUP BY path ORDER BY views DESC LIMIT 10`).all();
    const bots=Number(db.prepare("SELECT COUNT(*) AS count FROM traffic_events WHERE created_at>=datetime('now','-1 day') AND is_bot=1").get().count||0);
    res.json({visitors:{current,daily,weekly,monthly},registrations,devices,sources,paths,suspectedBots24h:bots,note:'Traffic figures include first-party page events only. Geographic inference, CDN telemetry and infrastructure-level DDoS protection are not connected.'});
  });

  router.post('/announcements', requirePermission('settings:write'), (req,res)=>{
    const title=safeText(req.body.title,{max:140,min:3,field:'Announcement title'});
    const body=safeText(req.body.body,{max:3000,min:10,field:'Announcement'});
    const levels=Array.isArray(req.body.membershipLevels)?req.body.membershipLevels.map((v)=>asInteger(v,{min:0,max:1000,field:'Membership level'})):[];
    const location=validateLocationTarget(db,req.body.countryId,req.body.stateId,req.body.cityId);
    const recipients=db.prepare(`SELECT DISTINCT u.id FROM users u LEFT JOIN subscriptions s ON s.user_id=u.id AND s.status='active'
      LEFT JOIN membership_plans p ON p.id=s.plan_id WHERE u.status='active'
      AND (:hasLevels=0 OR p.level IN (${levels.length?levels.join(','):'-1'}))
      AND (:country IS NULL OR u.country_id=:country) AND (:state IS NULL OR u.state_id=:state) AND (:city IS NULL OR u.city_id=:city)
      LIMIT 10000`).all({hasLevels:levels.length?1:0,country:location.country,state:location.state,city:location.city});
    db.transaction(()=>{
      for(const user of recipients) sendNotification(db,{userId:user.id,category:'announcement',title,body,link:req.body.link?String(req.body.link).slice(0,200):null});
      audit(db,{actorUserId:req.user.id,action:'announcement.sent',entityType:'announcement',entityId:newReference('ANN'),after:{title,recipientCount:recipients.length,levels,location},ipAddress:req.ip});
    });
    res.status(201).json({message:'In-app announcement sent.',recipients:recipients.length});
  });

  router.post('/ledger/release-pending', requirePermission('finance:release'), (req,res)=>{
    const userId=asInteger(req.body.userId,{min:1,field:'User'});
    const amount=asInteger(req.body.amountMinor,{min:1,field:'Amount'});
    const currency=String(req.body.currency||'USD').toUpperCase();
    const reason=safeText(req.body.reason,{max:500,min:5,field:'Release reason'});
    const result=db.transaction(()=>{
      if(!db.prepare('SELECT id FROM users WHERE id=:id').get({id:userId})) throw new AppError(404,'USER_NOT_FOUND','User was not found.');
      const pending=getBalance(db,userId,'pending_earnings',currency);
      if(pending<amount) throw new AppError(409,'PENDING_BALANCE_LOW','Pending balance is lower than the release amount.');
      const tx=postTransaction(db,{type:'earnings_release',description:'Pending rewards released to available balance',currency,idempotencyKey:`earnings-release:${userId}:${newReference('REL')}`,actorUserId:req.user.id,metadata:{userId,reason},entries:[
        {account:{userId,bucket:'pending_earnings'},debit:amount},
        {account:{userId,bucket:'available_earnings'},credit:amount},
      ]});
      audit(db,{actorUserId:req.user.id,action:'ledger.pending_released',entityType:'user',entityId:userId,after:{amountMinor:amount,currency,reason,reference:tx.reference},ipAddress:req.ip});
      sendNotification(db,{userId,category:'wallet',title:'Earnings available',body:`${currency} ${(amount/100).toFixed(2)} in pending rewards has been released to your available balance.`,link:'/wallet'});
      return tx.reference;
    });
    res.json({message:'Pending earnings released.',reference:result});
  });

  return router;
}

function validatePlan(body){
  const level=asInteger(body.level,{min:0,max:1000,field:'Level'});
  const name=safeText(body.name,{max:80,min:2,field:'Plan name'});
  const price=asInteger(body.priceMinor??body.price_minor,{min:0,field:'Price'});
  const commission=asInteger(body.referralCommissionMinor??body.referral_commission_minor,{min:0,field:'Referral commission'});
  const reward=asInteger(body.taskRewardMinor??body.task_reward_minor,{min:0,field:'Task reward'});
  const dailyLimit=asInteger(body.dailyTaskLimit??body.daily_task_limit,{min:0,max:10000,field:'Daily task limit'});
  const durationRaw=body.durationDays??body.duration_days;
  const duration=level===0?null:asInteger(durationRaw,{min:1,max:3650,field:'Duration'});
  const benefits=Array.isArray(body.benefits)?body.benefits.map((x)=>safeText(String(x),{max:200,min:2,field:'Benefit'})).slice(0,20):parseJson(body.benefits_json,[]);
  const currency=String(body.currency||'USD').toUpperCase();
  if(!dbCurrencySupported(currency)) throw new AppError(400,'INVALID_CURRENCY','Currency must be configured.');
  return {level,name,price,currency,commission,reward,limit:dailyLimit,duration,benefits:JSON.stringify(benefits),order:asInteger(body.displayOrder??body.display_order??level,{min:0,max:10000,field:'Display order'})};
}
function dbCurrencySupported(code){return ['USD','NGN'].includes(code);}
function serializePlan(p){return{id:p.id,level:Number(p.level),name:p.name,priceMinor:Number(p.price_minor),currency:p.currency,referralCommissionMinor:Number(p.referral_commission_minor),taskRewardMinor:Number(p.task_reward_minor),dailyTaskLimit:Number(p.daily_task_limit),durationDays:p.duration_days==null?null:Number(p.duration_days),benefits:parseJson(p.benefits_json,[]),displayOrder:Number(p.display_order)};}
function serializeProduct(p){return{id:p.id,type_id:p.type_id,type_name:p.type_name,name:p.name,description:p.description,image_url:p.image_url,pricing_model:p.pricing_model,currency:p.currency,minimum_amount_minor:Number(p.minimum_amount_minor),maximum_amount_minor:p.maximum_amount_minor==null?null:Number(p.maximum_amount_minor),duration_days:p.duration_days==null?null:Number(p.duration_days),settlement_period_days:p.settlement_period_days==null?null:Number(p.settlement_period_days),expected_performance_json:p.expected_performance_json,eligible_membership_levels_json:p.eligible_membership_levels_json,terms:p.terms,risk_disclosure:p.risk_disclosure,status:p.status,created_at:p.created_at,updated_at:p.updated_at};}
function validateTask(db,b){
  const title=safeText(b.title,{max:160,min:3,field:'Task title'});
  const description=safeText(b.description,{max:3000,min:5,field:'Description'});
  const instructions=safeText(b.instructions,{max:3000,min:5,field:'Instructions'});
  const category=String(b.category||'custom').trim().toLowerCase();
  const categoryRow=db.prepare('SELECT slug FROM task_categories WHERE slug=:slug AND is_active=1').get({slug:category});
  if(!categoryRow) throw new AppError(400,'INVALID_CATEGORY','Choose an enabled task category.');
  const platform=String(b.platform||'other').trim();
  const platformRow=db.prepare('SELECT name FROM social_platforms WHERE lower(name)=lower(:name) AND is_active=1').get({name:platform});
  if(!platformRow) throw new AppError(400,'INVALID_PLATFORM','Choose a configured social platform.');
  const targetUrl=b.targetUrl||b.target_url?validHttpUrl(b.targetUrl||b.target_url,'Target URL',{optional:true}):null;
  const reward=asInteger(b.rewardMinor??b.reward_minor,{min:0,field:'Reward'});
  const currency=String(b.currency||'USD').toUpperCase();
  if(!dbCurrencySupported(currency)) throw new AppError(400,'INVALID_CURRENCY','Task reward currency must be USD or NGN.');
  const levels=normalizeLevels(db,b.eligibleMembershipLevels??b.eligible_membership_levels_json);
  const location=validateLocationTarget(db,b.targetCountryId??b.target_country_id,b.targetStateId??b.target_state_id,b.targetCityId??b.target_city_id);
  const startsAt=normalizeDate(b.startsAt??b.starts_at,'Start date',true);
  const expiresAt=normalizeDate(b.expiresAt??b.expires_at,'Expiration date',true);
  if(startsAt&&expiresAt&&expiresAt<=startsAt) throw new AppError(400,'INVALID_DATE_RANGE','Expiration must be after the start date.');
  const status=String(b.status||'draft');
  if(!['draft','scheduled','active','paused','completed','expired'].includes(status)) throw new AppError(400,'INVALID_STATUS','Invalid task status.');
  const verification=String(b.verificationMethod??b.verification_method??'manual');
  if(!['manual','evidence','official_api'].includes(verification)) throw new AppError(400,'INVALID_VERIFICATION','Choose manual, evidence or official_api. An API adapter is not assumed to be available.');
  const accountValue=b.targetAccount??b.target_account;
  const dailyValue=b.dailySlots??b.daily_slots;
  const targetAccount=accountValue?safeText(String(accountValue),{max:200,min:1,field:'Target account'}):null;
  const dailySlots=dailyValue==null||dailyValue===''?null:asInteger(dailyValue,{min:1,max:1000000,field:'Daily slots'});
  return {title,description,category,platform:platformRow.name,targetAccount,targetUrl,instructions,duration:asInteger(b.requiredDurationSeconds??b.required_duration_seconds??0,{min:0,max:86400,field:'Required duration'}),reward,currency,levels:JSON.stringify(levels),countries:JSON.stringify([]),country:location.country,state:location.state,city:location.city,slots:asInteger(b.availableSlots??b.available_slots??0,{min:0,max:10000000,field:'Available slots'}),dailySlots,startsAt,expiresAt,verification,status};
}
function serializeTask(t){return{id:t.id,title:t.title,description:t.description,category:t.category,platform:t.platform,targetAccount:t.target_account,targetUrl:t.target_url,instructions:t.instructions,requiredDurationSeconds:Number(t.required_duration_seconds),rewardMinor:Number(t.reward_minor),currency:t.currency,eligibleMembershipLevels:parseJson(t.eligible_membership_levels_json,[]),targetCountryId:t.target_country_id,targetStateId:t.target_state_id,targetCityId:t.target_city_id,availableSlots:Number(t.available_slots),dailySlots:t.daily_slots,startsAt:t.starts_at,expiresAt:t.expires_at,verificationMethod:t.verification_method,status:t.status,submissions:Number(t.submissions||0),pending:Number(t.pending||0)};}
function validateSurvey(db,b){
  const title=safeText(b.title,{max:160,min:3,field:'Survey title'});
  const description=safeText(b.description,{max:3000,min:5,field:'Description'});
  const questions=Array.isArray(b.questions)?b.questions.map((q)=>safeText(String(q),{max:500,min:3,field:'Question'})).slice(0,100):parseJson(b.questions_json,[]);
  const url=b.surveyUrl??b.survey_url?validHttpUrl(b.surveyUrl??b.survey_url,'Survey URL',{optional:true}):null;
  if(!url&&!questions.length) throw new AppError(400,'SURVEY_CONTENT_REQUIRED','Add survey questions or a secure external survey URL.');
  const reward=asInteger(b.rewardMinor??b.reward_minor,{min:0,field:'Reward'});
  const currency=String(b.currency||'USD').toUpperCase(); if(!dbCurrencySupported(currency)) throw new AppError(400,'INVALID_CURRENCY','Survey reward currency must be USD or NGN.');
  const loc=validateLocationTarget(db,b.targetCountryId??b.target_country_id,b.targetStateId??b.target_state_id,b.targetCityId??b.target_city_id);
  const startsAt=normalizeDate(b.startsAt??b.starts_at,'Start date',true), expiresAt=normalizeDate(b.expiresAt??b.expires_at,'Expiration date',true);
  if(startsAt&&expiresAt&&expiresAt<=startsAt) throw new AppError(400,'INVALID_DATE_RANGE','Expiration must be after the start date.');
  const status=String(b.status||'draft'); if(!['draft','scheduled','active','paused','completed','expired'].includes(status)) throw new AppError(400,'INVALID_STATUS','Invalid survey status.');
  const verification=String(b.verificationMethod??b.verification_method??'manual'); if(!['manual','evidence','official_api'].includes(verification)) throw new AppError(400,'INVALID_VERIFICATION','Invalid verification method.');
  return {title,description,questions:JSON.stringify(questions),url,reward,currency,minutes:asInteger(b.estimatedMinutes??b.estimated_minutes??5,{min:1,max:1440,field:'Estimated minutes'}),country:loc.country,state:loc.state,city:loc.city,levels:JSON.stringify(normalizeLevels(db,b.eligibleMembershipLevels??b.eligible_membership_levels_json)),maxParticipants:asInteger(b.maximumParticipants??b.maximum_participants??0,{min:0,max:10000000,field:'Maximum participants'}),startsAt,expiresAt,verification,status};
}
function serializeSurvey(s){return{id:s.id,title:s.title,description:s.description,questions:parseJson(s.questions_json,[]),surveyUrl:s.survey_url,rewardMinor:Number(s.reward_minor),currency:s.currency,estimatedMinutes:Number(s.estimated_minutes),targetCountryId:s.target_country_id,targetStateId:s.target_state_id,targetCityId:s.target_city_id,eligibleMembershipLevels:parseJson(s.eligible_membership_levels_json,[]),maximumParticipants:Number(s.maximum_participants),startsAt:s.starts_at,expiresAt:s.expires_at,verificationMethod:s.verification_method,status:s.status,participants:Number(s.participants||0),pending:Number(s.pending||0)};}
function normalizeLevels(db,value){
  let levels=value;
  if(typeof value==='string') levels=parseJson(value,[]);
  if(!Array.isArray(levels)) throw new AppError(400,'INVALID_ELIGIBILITY','Membership levels must be a list.');
  levels=[...new Set(levels.map((level)=>asInteger(level,{min:0,max:1000,field:'Membership level'})))];
  for(const level of levels) if(!db.prepare('SELECT id FROM membership_plans WHERE level=:level').get({level})) throw new AppError(400,'UNKNOWN_LEVEL',`Membership level ${level} does not exist.`);
  return levels;
}
function validateLocationTarget(db,countryValue,stateValue,cityValue){
  const country=countryValue?asInteger(countryValue,{min:1,field:'Country'}):null;
  const state=stateValue?asInteger(stateValue,{min:1,field:'State'}):null;
  const city=cityValue?asInteger(cityValue,{min:1,field:'City'}):null;
  if(city&&!state) throw new AppError(400,'INVALID_LOCATION','Choose the state when targeting a city.');
  if(state&&!country){const row=db.prepare('SELECT country_id FROM states WHERE id=:id').get({id:state}); if(!row) throw new AppError(400,'INVALID_LOCATION','State was not found.'); return validateLocationTarget(db,row.country_id,state,city);}
  if(state&&!db.prepare('SELECT id FROM states WHERE id=:state AND country_id=:country AND is_enabled=1').get({state,country})) throw new AppError(400,'INVALID_LOCATION','State does not belong to the selected country.');
  if(city&&!db.prepare('SELECT id FROM cities WHERE id=:city AND state_id=:state AND is_enabled=1').get({city,state})) throw new AppError(400,'INVALID_LOCATION','City does not belong to the selected state.');
  if(country&&!db.prepare('SELECT id FROM countries WHERE id=:id AND is_enabled=1').get({id:country})) throw new AppError(400,'INVALID_LOCATION','Country is not enabled.');
  return {country,state,city};
}
function normalizeDate(value,field,optional){
  if(value==null||value==='') return null;
  const date=new Date(value);
  if(Number.isNaN(date.getTime())) throw new AppError(400,'INVALID_DATE',`${field} is invalid.`);
  return date.toISOString();
}
function reviewTaskSubmission(db,{submission,decision,reason,actor,ip}){
  if(!['approve','reject','hold','reopen'].includes(decision)) throw new AppError(400,'INVALID_DECISION','Choose approve, reject, hold or reopen.');
  return db.transaction(()=>{
    let status; let rewardReference=null;
    if(decision==='reopen'){
      if(submission.reward_transaction_id){
        const pending=getBalance(db,submission.user_id,'pending_earnings',submission.currency);
        if(pending<Number(submission.reward_minor)) throw new AppError(409,'REWARD_ALREADY_SETTLED','This reward has left pending earnings. Reverse it through an audited finance adjustment before reopening.');
        postTransaction(db,{type:'task_reward_reversal',description:`Pending task reward reversed for review: ${submission.title}`,currency:submission.currency,idempotencyKey:`task-reward-reversal:${submission.id}`,actorUserId:actor.id,metadata:{submissionId:submission.id},entries:[
          {account:{userId:submission.user_id,bucket:'pending_earnings'},debit:Number(submission.reward_minor)},
          {account:{bucket:'task_reward_expense'},credit:Number(submission.reward_minor)},
        ]});
        db.prepare('UPDATE task_submissions SET reward_transaction_id=NULL WHERE id=:id').run({id:submission.id});
      }
      status='under_review';
    }else if(decision==='hold') status='on_hold';
    else{
      const priorFinal=['approved','rejected','overridden'].includes(submission.status);
      status=priorFinal?'overridden':decision==='approve'?'approved':'rejected';
      if(decision==='approve'&&Number(submission.reward_minor)>0&&!submission.reward_transaction_id){
        const tx=postTransaction(db,{type:'task_reward',description:`Approved task reward: ${submission.title}`,currency:submission.currency,idempotencyKey:`task-reward:${submission.id}`,actorUserId:actor.id,metadata:{submissionId:submission.id,taskId:submission.task_id},entries:[
          {account:{bucket:'task_reward_expense'},debit:Number(submission.reward_minor)},
          {account:{userId:submission.user_id,bucket:'pending_earnings'},credit:Number(submission.reward_minor)},
        ]});
        db.prepare('UPDATE task_submissions SET reward_transaction_id=:tx WHERE id=:id').run({tx:tx.id,id:submission.id});
        rewardReference=tx.reference;
      }
    }
    db.prepare(`UPDATE task_submissions SET status=:status,decision_reason=:reason,decided_by=:actor,decided_at=:now,updated_at=:now WHERE id=:id`)
      .run({status,reason,actor:actor.id,now:nowIso(),id:submission.id});
    db.prepare(`INSERT INTO task_verification_records (submission_id,actor_user_id,actor_type,method,decision,reason,created_at)
      VALUES (:id,:actor,'admin','manual_review',:decision,:reason,:now)`)
      .run({id:submission.id,actor:actor.id,decision,status,reason,now:nowIso()});
    audit(db,{actorUserId:actor.id,action:`task_submission.${decision}`,entityType:'task_submission',entityId:submission.id,before:{status:submission.status},after:{status,reason,rewardReference},ipAddress:ip});
    sendNotification(db,{userId:submission.user_id,category:'task',title:decision==='approve'?'Task approved':decision==='reject'?'Task rejected':decision==='hold'?'Task on hold':'Task review reopened',body:decision==='approve'?`Your task was approved. Reward ${submission.currency} ${(Number(submission.reward_minor)/100).toFixed(2)} is pending settlement.`:`${reason}`,link:'/tasks'});
    return {status,rewardReference};
  });
}
function reviewSurveySubmission(db,{submission,decision,reason,actor,ip}){
  if(!['approve','reject','hold','reopen'].includes(decision)) throw new AppError(400,'INVALID_DECISION','Choose approve, reject, hold or reopen.');
  return db.transaction(()=>{
    let status; let rewardReference=null;
    if(decision==='reopen'){
      if(submission.reward_transaction_id){
        const pending=getBalance(db,submission.user_id,'pending_earnings',submission.currency);
        if(pending<Number(submission.reward_minor)) throw new AppError(409,'REWARD_ALREADY_SETTLED','This reward has left pending earnings. Reverse it through an audited finance adjustment before reopening.');
        postTransaction(db,{type:'survey_reward_reversal',description:`Pending survey reward reversed: ${submission.title}`,currency:submission.currency,idempotencyKey:`survey-reward-reversal:${submission.id}`,actorUserId:actor.id,metadata:{submissionId:submission.id},entries:[
          {account:{userId:submission.user_id,bucket:'pending_earnings'},debit:Number(submission.reward_minor)},
          {account:{bucket:'survey_reward_expense'},credit:Number(submission.reward_minor)},
        ]});
        db.prepare('UPDATE survey_submissions SET reward_transaction_id=NULL WHERE id=:id').run({id:submission.id});
      }
      status='under_review';
    }else if(decision==='hold') status='on_hold';
    else{
      const priorFinal=['approved','rejected','overridden'].includes(submission.status);
      status=priorFinal?'overridden':decision==='approve'?'approved':'rejected';
      if(decision==='approve'&&Number(submission.reward_minor)>0&&!submission.reward_transaction_id){
        const tx=postTransaction(db,{type:'survey_reward',description:`Approved survey reward: ${submission.title}`,currency:submission.currency,idempotencyKey:`survey-reward:${submission.id}`,actorUserId:actor.id,metadata:{submissionId:submission.id,surveyId:submission.survey_id},entries:[
          {account:{bucket:'survey_reward_expense'},debit:Number(submission.reward_minor)},
          {account:{userId:submission.user_id,bucket:'pending_earnings'},credit:Number(submission.reward_minor)},
        ]});
        db.prepare('UPDATE survey_submissions SET reward_transaction_id=:tx WHERE id=:id').run({tx:tx.id,id:submission.id});
        rewardReference=tx.reference;
      }
    }
    db.prepare('UPDATE survey_submissions SET status=:status,decision_reason=:reason,decided_by=:actor,decided_at=:now WHERE id=:id').run({status,reason,actor:actor.id,now:nowIso(),id:submission.id});
    audit(db,{actorUserId:actor.id,action:`survey_submission.${decision}`,entityType:'survey_submission',entityId:submission.id,before:{status:submission.status},after:{status,reason,rewardReference},ipAddress:ip});
    sendNotification(db,{userId:submission.user_id,category:'survey',title:decision==='approve'?'Survey approved':decision==='reject'?'Survey rejected':'Survey updated',body:decision==='approve'?`Your survey was approved. Reward ${submission.currency} ${(Number(submission.reward_minor)/100).toFixed(2)} is pending settlement.`:reason,link:'/surveys'});
    return {status,rewardReference};
  });
}
function validateInvestmentProduct(db,b){
  const typeId=asInteger(b.typeId??b.type_id,{min:1,field:'Investment type'});
  if(!db.prepare('SELECT id FROM investment_types WHERE id=:id').get({id:typeId})) throw new AppError(400,'TYPE_NOT_FOUND','Investment type was not found.');
  const name=safeText(b.name,{max:120,min:3,field:'Product name'}),description=safeText(b.description,{max:3000,min:5,field:'Description'});
  const image=b.imageUrl??b.image_url?validHttpUrl(b.imageUrl??b.image_url,'Image URL',{optional:true}):null;
  const pricing=String(b.pricingModel??b.pricing_model??'fixed'); if(!['fixed','units','custom'].includes(pricing)) throw new AppError(400,'INVALID_PRICING','Invalid pricing model.');
  const currency=String(b.currency||'USD').toUpperCase(); if(!dbCurrencySupported(currency)) throw new AppError(400,'INVALID_CURRENCY','Use USD or NGN for catalogued products.');
  const minimum=asInteger(b.minimumAmountMinor??b.minimum_amount_minor??0,{min:0,field:'Minimum amount'});
  const maximum=(b.maximumAmountMinor??b.maximum_amount_minor)==null?null:asInteger(b.maximumAmountMinor??b.maximum_amount_minor,{min:minimum,field:'Maximum amount'});
  const duration=(b.durationDays??b.duration_days)==null?null:asInteger(b.durationDays??b.duration_days,{min:1,max:3650,field:'Duration'});
  const settlement=(b.settlementPeriodDays??b.settlement_period_days)==null?null:asInteger(b.settlementPeriodDays??b.settlement_period_days,{min:0,max:3650,field:'Settlement period'});
  const status=String(b.status||'draft'); if(!['draft','published','paused','archived'].includes(status)) throw new AppError(400,'INVALID_STATUS','Invalid product status.');
  return {typeId,name,description,image,pricingModel:pricing,currency,minimum,maximum,duration,settlement,performance:JSON.stringify(b.expectedPerformance??b.expected_performance??{}),levels:JSON.stringify(normalizeLevels(db,b.eligibleMembershipLevels??b.eligible_membership_levels_json)),terms:safeText(b.terms||'',{max:3000,min:0,field:'Terms',allowEmpty:true}),risk:safeText(b.riskDisclosure??b.risk_disclosure,{max:3000,min:10,field:'Risk disclosure'}),status};
}
function validateProject(db,b){
  const name=safeText(b.name,{max:140,min:3,field:'Project name'}),category=safeText(b.category,{max:80,min:2,field:'Category'}),location=safeText(b.location,{max:160,min:2,field:'Location'}),description=safeText(b.description,{max:4000,min:10,field:'Description'});
  const currency=String(b.currency||'NGN').toUpperCase(); if(!dbCurrencySupported(currency)) throw new AppError(400,'INVALID_CURRENCY','Project currency must be USD or NGN.');
  const unitPrice=asInteger(b.unitPriceMinor??b.unit_price_minor,{min:1,field:'Unit price'}),totalUnits=asInteger(b.totalUnits??b.total_units,{min:1,max:100000000,field:'Total units'}),minimumUnits=asInteger(b.minimumUnits??b.minimum_units??1,{min:1,max:totalUnits,field:'Minimum units'});
  const target=asInteger(b.fundingTargetMinor??b.funding_target_minor??(unitPrice*totalUnits),{min:1,field:'Funding target'});
  const duration=asInteger(b.durationMonths??b.duration_months,{min:1,max:120,field:'Duration in months'});
  const productRaw=b.productId??b.product_id; const product=productRaw?asInteger(productRaw,{min:1,field:'Product'}):null;
  if(product&&!db.prepare("SELECT id FROM investment_products WHERE id=:id AND status='published'").get({id:product})) throw new AppError(400,'PRODUCT_UNAVAILABLE','Select a published investment product or leave blank.');
  const status=String(b.status||'draft'); if(!['draft','published','funding','active','production','harvesting','completed','cancelled','archived'].includes(status)) throw new AppError(400,'INVALID_STATUS','Invalid project status.');
  const commencement=normalizeDate(b.commencementDate??b.commencement_date,'Commencement date',true),harvest=normalizeDate(b.expectedHarvestDate??b.expected_harvest_date,'Expected harvest date',true);
  if(commencement&&harvest&&harvest<commencement) throw new AppError(400,'INVALID_DATE_RANGE','Expected harvest date cannot precede commencement.');
  return {product,type:safeText(b.projectType??b.project_type??'agriculture',{max:60,min:2,field:'Project type'}),name,category,location,description,currency,unitPrice,totalUnits,minimumUnits,fundingTarget:target,duration,output:b.expectedOutput??b.expected_output?safeText(String(b.expectedOutput??b.expected_output),{max:1000,min:1,field:'Expected output'}):null,commencement,harvest,levels:JSON.stringify(normalizeLevels(db,b.eligibleMembershipLevels??b.eligible_membership_levels_json)),risk:safeText(b.riskDisclosure??b.risk_disclosure,{max:3000,min:20,field:'Risk disclosure'}),status};
}
function serializeProject(p){return{id:p.id,reference:p.reference,productId:p.product_id,projectType:p.project_type,name:p.name,category:p.category,location:p.location,description:p.description,currency:p.currency,unitPriceMinor:Number(p.unit_price_minor),totalUnits:Number(p.total_units),minimumUnits:Number(p.minimum_units),fundingTargetMinor:Number(p.funding_target_minor),durationMonths:Number(p.duration_months),expectedOutput:p.expected_output,commencementDate:p.commencement_date,expectedHarvestDate:p.expected_harvest_date,eligibleMembershipLevels:parseJson(p.eligible_membership_levels_json,[]),riskDisclosure:p.risk_disclosure,status:p.status};}
function validateMining(b){
  const name=safeText(b.name,{max:120,min:3,field:'Package name'}),description=safeText(b.description,{max:2500,min:5,field:'Description'}),category=safeText(b.category,{max:80,min:2,field:'Category'}),crypto=safeText(b.cryptocurrency??b.crypto,{max:20,min:2,field:'Cryptocurrency'}).toUpperCase();
  const currency=String(b.currency||'USD').toUpperCase(); if(!dbCurrencySupported(currency)) throw new AppError(400,'INVALID_CURRENCY','Mining package currency must be USD or NGN.');
  const price=asInteger(b.priceMinor??b.price_minor??0,{min:0,field:'Price'}),minimum=asInteger(b.minimumAmountMinor??b.minimum_amount_minor??0,{min:0,field:'Minimum amount'});
  const maximum=(b.maximumAmountMinor??b.maximum_amount_minor)==null?null:asInteger(b.maximumAmountMinor??b.maximum_amount_minor,{min:minimum,field:'Maximum amount'});
  const duration=asInteger(b.durationDays??b.duration_days,{min:1,max:3650,field:'Duration'});
  const providerInput=b.providerAdapter??b.provider_adapter;
  const provider=providerInput?String(providerInput).trim():null;
  const status=String(b.status||'draft'); if(!['draft','active','paused','archived'].includes(status)) throw new AppError(400,'INVALID_STATUS','Invalid mining package status.');
  const {getMiningAdapter}=require('../providers');
  if(provider&&!getMiningAdapter(provider)) throw new AppError(400,'PROVIDER_NOT_REGISTERED','No tested mining provider adapter is registered under that name.');
  if(status==='active'&&(!provider||!getMiningAdapter(provider))) throw new AppError(400,'PROVIDER_REQUIRED','A package cannot be active without a registered, tested provider adapter.');
  const imageValue=b.imageUrl??b.image_url;
  const image=imageValue?validHttpUrl(imageValue,'Image URL',{optional:true}):null;
  const eligibilityValue=b.eligibilityEnabled??b.eligibility_enabled;
  const eligibility=eligibilityValue===undefined?1:(eligibilityValue===false||eligibilityValue===0||eligibilityValue==='false'?0:1);
  return {name,description,category,crypto,currency,price,minimum,maximum,duration,performance:safeText(b.performanceMethod??b.performance_method??'provider_feed_required',{max:100,min:2,field:'Performance method'}),fees:JSON.stringify(b.miningFees??b.mining_fees_json??{}),settlement:safeText(b.settlementRules??b.settlement_rules??'',{max:2000,min:0,field:'Settlement rules',allowEmpty:true}),risk:safeText(b.riskDisclosure??b.risk_disclosure,{max:2000,min:10,field:'Risk disclosure'}),image,levels:JSON.stringify(normalizeLevels(db,b.eligibleMembershipLevels??b.eligible_membership_levels_json)),eligibility,provider,status};
}
function serializeMining(p){return{id:p.id,name:p.name,description:p.description,category:p.category,cryptocurrency:p.cryptocurrency,currency:p.currency,priceMinor:Number(p.price_minor),minimumAmountMinor:Number(p.minimum_amount_minor),maximumAmountMinor:p.maximum_amount_minor==null?null:Number(p.maximum_amount_minor),durationDays:Number(p.duration_days),performanceMethod:p.performance_method,miningFees:parseJson(p.mining_fees_json,{}),settlementRules:p.settlement_rules,riskDisclosure:p.risk_disclosure,imageUrl:p.image_url,eligibleMembershipLevels:parseJson(p.eligible_membership_levels_json,[]),eligibilityEnabled:Boolean(p.eligibility_enabled),providerAdapter:p.provider_adapter,status:p.status,providerConnected:Boolean(p.provider_adapter)};}
function mustProject(db,idValue){const id=asInteger(idValue,{min:1,field:'Project'});const p=db.prepare('SELECT * FROM investment_projects WHERE id=:id').get({id});if(!p)throw new AppError(404,'PROJECT_NOT_FOUND','Project was not found.');return p;}
function validateWithdrawalSchedule(schedule){
  for(let level=0;level<=6;level++){
    const day=schedule[String(level)];
    if(level===0){if(day!=='everyday'&&day!==null)throw new AppError(400,'INVALID_SCHEDULE','Level 0 must be set to everyday.');}
    else if(!Number.isInteger(Number(day))||Number(day)<0||Number(day)>6)throw new AppError(400,'INVALID_SCHEDULE',`Set a weekday from 0 to 6 for membership level ${level}.`);
  }
}
function genericAddressValid(currency,address){
  if(currency==='BTC') return /^(bc1[ac-hj-np-z02-9]{11,87}|[13][a-km-zA-HJ-NP-Z1-9]{25,34})$/.test(address);
  if(['ETH','USDT'].includes(currency)) return /^0x[a-fA-F0-9]{40}$/.test(address);
  return /^[a-zA-Z0-9]{20,180}$/.test(address);
}
function normalizeDate(value,field,optional){if(value==null||value==='')return null;const d=new Date(value);if(Number.isNaN(d.getTime()))throw new AppError(400,'INVALID_DATE',`${field} is invalid.`);return d.toISOString();}

module.exports={makeAdminRouter,validateTask,validateSurvey,reviewTaskSubmission,reviewSurveySubmission};
