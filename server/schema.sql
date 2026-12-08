PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS admin_roles (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  slug TEXT NOT NULL UNIQUE,
  name TEXT NOT NULL,
  permissions_json TEXT NOT NULL DEFAULT '[]',
  is_system INTEGER NOT NULL DEFAULT 1 CHECK (is_system IN (0,1)),
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS countries (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  code TEXT NOT NULL UNIQUE,
  name TEXT NOT NULL,
  is_enabled INTEGER NOT NULL DEFAULT 1 CHECK (is_enabled IN (0,1))
);
CREATE TABLE IF NOT EXISTS states (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  country_id INTEGER NOT NULL REFERENCES countries(id),
  name TEXT NOT NULL,
  is_enabled INTEGER NOT NULL DEFAULT 1 CHECK (is_enabled IN (0,1)),
  UNIQUE(country_id, name)
);
CREATE TABLE IF NOT EXISTS cities (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  state_id INTEGER NOT NULL REFERENCES states(id),
  name TEXT NOT NULL,
  is_enabled INTEGER NOT NULL DEFAULT 1 CHECK (is_enabled IN (0,1)),
  UNIQUE(state_id, name)
);

CREATE TABLE IF NOT EXISTS users (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  full_name TEXT NOT NULL,
  username TEXT NOT NULL COLLATE NOCASE UNIQUE,
  email TEXT NOT NULL COLLATE NOCASE UNIQUE,
  phone TEXT NOT NULL,
  password_hash TEXT NOT NULL,
  country_id INTEGER REFERENCES countries(id),
  state_id INTEGER REFERENCES states(id),
  city_id INTEGER REFERENCES cities(id),
  referral_code TEXT NOT NULL UNIQUE,
  referred_by_user_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
  admin_role_id INTEGER REFERENCES admin_roles(id),
  status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active','suspended','closed')),
  email_verified_at TEXT,
  kyc_status TEXT NOT NULL DEFAULT 'unverified' CHECK (kyc_status IN ('unverified','pending','verified','rejected')),
  risk_status TEXT NOT NULL DEFAULT 'clear' CHECK (risk_status IN ('clear','review','blocked')),
  payment_details_enc TEXT,
  profile_image_url TEXT,
  notification_preferences_json TEXT NOT NULL DEFAULT '{"email":true,"inApp":true}',
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  last_login_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_users_referrer ON users(referred_by_user_id);
CREATE INDEX IF NOT EXISTS idx_users_status_created ON users(status, created_at);

CREATE TABLE IF NOT EXISTS email_verifications (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  token_hash TEXT NOT NULL UNIQUE,
  expires_at TEXT NOT NULL,
  used_at TEXT,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_email_verifications_user ON email_verifications(user_id, expires_at);
CREATE TABLE IF NOT EXISTS password_resets (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  token_hash TEXT NOT NULL UNIQUE,
  expires_at TEXT NOT NULL,
  used_at TEXT,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS membership_plans (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  level INTEGER NOT NULL UNIQUE,
  name TEXT NOT NULL,
  price_minor INTEGER NOT NULL DEFAULT 0 CHECK (price_minor >= 0),
  currency TEXT NOT NULL DEFAULT 'USD',
  referral_commission_minor INTEGER NOT NULL DEFAULT 0 CHECK (referral_commission_minor >= 0),
  task_reward_minor INTEGER NOT NULL DEFAULT 0 CHECK (task_reward_minor >= 0),
  daily_task_limit INTEGER NOT NULL DEFAULT 1 CHECK (daily_task_limit >= 0),
  duration_days INTEGER,
  benefits_json TEXT NOT NULL DEFAULT '[]',
  is_active INTEGER NOT NULL DEFAULT 1 CHECK (is_active IN (0,1)),
  display_order INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS subscriptions (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL REFERENCES users(id),
  plan_id INTEGER NOT NULL REFERENCES membership_plans(id),
  plan_snapshot_json TEXT NOT NULL,
  reference TEXT NOT NULL UNIQUE,
  starts_at TEXT NOT NULL,
  expires_at TEXT,
  status TEXT NOT NULL CHECK (status IN ('active','expired','cancelled')),
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_subscriptions_user_status ON subscriptions(user_id, status, starts_at DESC);
CREATE INDEX IF NOT EXISTS idx_subscriptions_expiry ON subscriptions(status, expires_at);

CREATE TABLE IF NOT EXISTS referral_relationships (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  referrer_user_id INTEGER NOT NULL REFERENCES users(id),
  referred_user_id INTEGER NOT NULL UNIQUE REFERENCES users(id),
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  CHECK (referrer_user_id <> referred_user_id)
);
CREATE TABLE IF NOT EXISTS referral_commissions (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  referrer_user_id INTEGER NOT NULL REFERENCES users(id),
  referred_user_id INTEGER NOT NULL REFERENCES users(id),
  subscription_id INTEGER NOT NULL UNIQUE REFERENCES subscriptions(id),
  amount_minor INTEGER NOT NULL CHECK (amount_minor >= 0),
  currency TEXT NOT NULL DEFAULT 'USD',
  status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','available','reversed')),
  ledger_transaction_id INTEGER,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  paid_at TEXT,
  UNIQUE(referrer_user_id, referred_user_id)
);

CREATE TABLE IF NOT EXISTS ledger_accounts (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  account_code TEXT NOT NULL UNIQUE,
  user_id INTEGER REFERENCES users(id),
  bucket TEXT NOT NULL,
  currency TEXT NOT NULL,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_ledger_accounts_user_bucket_currency
  ON ledger_accounts(user_id, bucket, currency) WHERE user_id IS NOT NULL;
CREATE TABLE IF NOT EXISTS ledger_transactions (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  reference TEXT NOT NULL UNIQUE,
  type TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'posted' CHECK (status IN ('posted','reversed')),
  idempotency_key TEXT UNIQUE,
  description TEXT NOT NULL,
  metadata_json TEXT NOT NULL DEFAULT '{}',
  actor_user_id INTEGER REFERENCES users(id),
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_ledger_transactions_created ON ledger_transactions(created_at DESC);
CREATE TABLE IF NOT EXISTS ledger_entries (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  transaction_id INTEGER NOT NULL REFERENCES ledger_transactions(id),
  account_id INTEGER NOT NULL REFERENCES ledger_accounts(id),
  debit_minor INTEGER NOT NULL DEFAULT 0 CHECK (debit_minor >= 0),
  credit_minor INTEGER NOT NULL DEFAULT 0 CHECK (credit_minor >= 0),
  CHECK ((debit_minor > 0 AND credit_minor = 0) OR (credit_minor > 0 AND debit_minor = 0))
);
CREATE INDEX IF NOT EXISTS idx_ledger_entries_account ON ledger_entries(account_id, transaction_id);

CREATE TABLE IF NOT EXISTS task_categories (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  slug TEXT NOT NULL UNIQUE,
  name TEXT NOT NULL,
  is_active INTEGER NOT NULL DEFAULT 1 CHECK (is_active IN (0,1))
);
CREATE TABLE IF NOT EXISTS social_platforms (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  slug TEXT NOT NULL UNIQUE,
  name TEXT NOT NULL,
  is_active INTEGER NOT NULL DEFAULT 1 CHECK (is_active IN (0,1))
);
CREATE TABLE IF NOT EXISTS tasks (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  title TEXT NOT NULL,
  description TEXT NOT NULL,
  category TEXT NOT NULL,
  platform TEXT NOT NULL,
  target_account TEXT,
  target_url TEXT,
  instructions TEXT NOT NULL,
  required_duration_seconds INTEGER NOT NULL DEFAULT 0 CHECK (required_duration_seconds >= 0),
  reward_minor INTEGER NOT NULL CHECK (reward_minor >= 0),
  currency TEXT NOT NULL DEFAULT 'USD',
  eligible_membership_levels_json TEXT NOT NULL DEFAULT '[]',
  eligible_countries_json TEXT NOT NULL DEFAULT '[]',
  target_country_id INTEGER REFERENCES countries(id),
  target_state_id INTEGER REFERENCES states(id),
  target_city_id INTEGER REFERENCES cities(id),
  available_slots INTEGER NOT NULL DEFAULT 0 CHECK (available_slots >= 0),
  daily_slots INTEGER,
  starts_at TEXT,
  expires_at TEXT,
  verification_method TEXT NOT NULL DEFAULT 'manual',
  status TEXT NOT NULL DEFAULT 'draft' CHECK (status IN ('draft','scheduled','active','paused','completed','expired')),
  created_by INTEGER REFERENCES users(id),
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_tasks_status_dates ON tasks(status, starts_at, expires_at);
CREATE TABLE IF NOT EXISTS task_submissions (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  task_id INTEGER NOT NULL REFERENCES tasks(id),
  user_id INTEGER NOT NULL REFERENCES users(id),
  proof_url TEXT,
  evidence_text TEXT,
  reward_minor INTEGER NOT NULL DEFAULT 0 CHECK (reward_minor >= 0),
  currency TEXT NOT NULL DEFAULT 'USD',
  task_snapshot_json TEXT NOT NULL DEFAULT '{}',
  snapshot_version INTEGER NOT NULL DEFAULT 0,
  status TEXT NOT NULL DEFAULT 'under_review' CHECK (status IN ('in_progress','under_review','approved','rejected','on_hold','overridden')),
  automated_decision TEXT NOT NULL DEFAULT 'manual_review',
  automated_reason TEXT NOT NULL DEFAULT 'No verified platform API adapter is configured; administrator review is required.',
  decision_reason TEXT,
  decided_by INTEGER REFERENCES users(id),
  decided_at TEXT,
  reward_transaction_id INTEGER REFERENCES ledger_transactions(id),
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  UNIQUE(task_id, user_id)
);
CREATE INDEX IF NOT EXISTS idx_task_submissions_review ON task_submissions(status, created_at);
CREATE TABLE IF NOT EXISTS task_verification_records (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  submission_id INTEGER NOT NULL REFERENCES task_submissions(id),
  actor_user_id INTEGER REFERENCES users(id),
  actor_type TEXT NOT NULL CHECK (actor_type IN ('system','admin')),
  method TEXT NOT NULL,
  decision TEXT NOT NULL,
  reason TEXT NOT NULL,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS surveys (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  title TEXT NOT NULL,
  description TEXT NOT NULL,
  questions_json TEXT NOT NULL DEFAULT '[]',
  survey_url TEXT,
  reward_minor INTEGER NOT NULL CHECK (reward_minor >= 0),
  currency TEXT NOT NULL DEFAULT 'USD',
  estimated_minutes INTEGER NOT NULL DEFAULT 5 CHECK (estimated_minutes > 0),
  target_country_id INTEGER REFERENCES countries(id),
  target_state_id INTEGER REFERENCES states(id),
  target_city_id INTEGER REFERENCES cities(id),
  eligible_membership_levels_json TEXT NOT NULL DEFAULT '[]',
  maximum_participants INTEGER NOT NULL DEFAULT 0 CHECK (maximum_participants >= 0),
  starts_at TEXT,
  expires_at TEXT,
  verification_method TEXT NOT NULL DEFAULT 'manual',
  status TEXT NOT NULL DEFAULT 'draft' CHECK (status IN ('draft','scheduled','active','paused','completed','expired')),
  created_by INTEGER REFERENCES users(id),
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS survey_submissions (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  survey_id INTEGER NOT NULL REFERENCES surveys(id),
  user_id INTEGER NOT NULL REFERENCES users(id),
  evidence_text TEXT,
  proof_url TEXT,
  reward_minor INTEGER NOT NULL DEFAULT 0 CHECK (reward_minor >= 0),
  currency TEXT NOT NULL DEFAULT 'USD',
  survey_snapshot_json TEXT NOT NULL DEFAULT '{}',
  snapshot_version INTEGER NOT NULL DEFAULT 0,
  status TEXT NOT NULL DEFAULT 'under_review' CHECK (status IN ('under_review','approved','rejected','on_hold','overridden')),
  decision_reason TEXT,
  decided_by INTEGER REFERENCES users(id),
  decided_at TEXT,
  reward_transaction_id INTEGER REFERENCES ledger_transactions(id),
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  UNIQUE(survey_id, user_id)
);

CREATE TABLE IF NOT EXISTS investment_types (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  slug TEXT NOT NULL UNIQUE,
  name TEXT NOT NULL,
  description TEXT NOT NULL DEFAULT '',
  image_url TEXT,
  configuration_json TEXT NOT NULL DEFAULT '{}',
  is_active INTEGER NOT NULL DEFAULT 1 CHECK (is_active IN (0,1)),
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS investment_products (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  type_id INTEGER NOT NULL REFERENCES investment_types(id),
  name TEXT NOT NULL,
  description TEXT NOT NULL,
  image_url TEXT,
  pricing_model TEXT NOT NULL DEFAULT 'fixed',
  currency TEXT NOT NULL DEFAULT 'USD',
  minimum_amount_minor INTEGER NOT NULL DEFAULT 0 CHECK (minimum_amount_minor >= 0),
  maximum_amount_minor INTEGER,
  duration_days INTEGER,
  settlement_period_days INTEGER,
  expected_performance_json TEXT NOT NULL DEFAULT '{}',
  eligible_membership_levels_json TEXT NOT NULL DEFAULT '[]',
  terms TEXT NOT NULL DEFAULT '',
  risk_disclosure TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'draft' CHECK (status IN ('draft','published','paused','archived')),
  created_by INTEGER REFERENCES users(id),
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS investment_projects (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  reference TEXT NOT NULL UNIQUE,
  product_id INTEGER REFERENCES investment_products(id),
  project_type TEXT NOT NULL DEFAULT 'agriculture',
  name TEXT NOT NULL,
  category TEXT NOT NULL,
  location TEXT NOT NULL,
  description TEXT NOT NULL,
  currency TEXT NOT NULL DEFAULT 'NGN',
  unit_price_minor INTEGER NOT NULL CHECK (unit_price_minor > 0),
  total_units INTEGER NOT NULL CHECK (total_units > 0),
  minimum_units INTEGER NOT NULL DEFAULT 1 CHECK (minimum_units > 0),
  funding_target_minor INTEGER NOT NULL CHECK (funding_target_minor >= 0),
  duration_months INTEGER NOT NULL CHECK (duration_months BETWEEN 1 AND 120),
  expected_output TEXT,
  commencement_date TEXT,
  expected_harvest_date TEXT,
  eligible_membership_levels_json TEXT NOT NULL DEFAULT '[]',
  risk_disclosure TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'draft' CHECK (status IN ('draft','published','funding','fully_funded','active','production','harvesting','completed','cancelled','archived')),
  created_by INTEGER REFERENCES users(id),
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_projects_status ON investment_projects(status, created_at DESC);
CREATE TABLE IF NOT EXISTS investment_purchases (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  project_id INTEGER NOT NULL REFERENCES investment_projects(id),
  user_id INTEGER NOT NULL REFERENCES users(id),
  units INTEGER NOT NULL CHECK (units > 0),
  amount_minor INTEGER NOT NULL CHECK (amount_minor > 0),
  currency TEXT NOT NULL,
  risk_accepted_at TEXT,
  terms_snapshot_json TEXT NOT NULL DEFAULT '{}',
  terms_snapshot_version INTEGER NOT NULL DEFAULT 0,
  ledger_transaction_id INTEGER NOT NULL UNIQUE REFERENCES ledger_transactions(id),
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_investment_purchases_user ON investment_purchases(user_id, project_id);
CREATE TABLE IF NOT EXISTS project_expenses (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  project_id INTEGER NOT NULL REFERENCES investment_projects(id),
  category TEXT NOT NULL,
  description TEXT NOT NULL,
  amount_minor INTEGER NOT NULL CHECK (amount_minor > 0),
  currency TEXT NOT NULL,
  receipt_url TEXT,
  status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','approved','rejected')),
  created_by INTEGER NOT NULL REFERENCES users(id),
  approved_by INTEGER REFERENCES users(id),
  approved_at TEXT,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS project_sales (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  project_id INTEGER NOT NULL REFERENCES investment_projects(id),
  description TEXT NOT NULL,
  amount_minor INTEGER NOT NULL CHECK (amount_minor >= 0),
  currency TEXT NOT NULL,
  receipt_url TEXT,
  recorded_by INTEGER NOT NULL REFERENCES users(id),
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS investment_settlements (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  project_id INTEGER NOT NULL UNIQUE REFERENCES investment_projects(id),
  gross_revenue_minor INTEGER NOT NULL,
  approved_expenses_minor INTEGER NOT NULL,
  distributable_minor INTEGER NOT NULL,
  currency TEXT NOT NULL,
  calculation_json TEXT NOT NULL,
  settled_by INTEGER NOT NULL REFERENCES users(id),
  settled_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS settlement_allocations (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  settlement_id INTEGER NOT NULL REFERENCES investment_settlements(id),
  user_id INTEGER NOT NULL REFERENCES users(id),
  units INTEGER NOT NULL,
  capital_minor INTEGER NOT NULL,
  payout_minor INTEGER NOT NULL,
  gain_loss_minor INTEGER NOT NULL,
  ledger_transaction_id INTEGER REFERENCES ledger_transactions(id),
  UNIQUE(settlement_id, user_id)
);

CREATE TABLE IF NOT EXISTS mining_categories (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  slug TEXT NOT NULL UNIQUE,
  name TEXT NOT NULL,
  is_active INTEGER NOT NULL DEFAULT 1 CHECK (is_active IN (0,1))
);
CREATE TABLE IF NOT EXISTS mining_packages (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT NOT NULL,
  description TEXT NOT NULL,
  category TEXT NOT NULL,
  cryptocurrency TEXT NOT NULL,
  currency TEXT NOT NULL DEFAULT 'USD',
  price_minor INTEGER NOT NULL DEFAULT 0 CHECK (price_minor >= 0),
  minimum_amount_minor INTEGER NOT NULL DEFAULT 0 CHECK (minimum_amount_minor >= 0),
  maximum_amount_minor INTEGER,
  duration_days INTEGER NOT NULL CHECK (duration_days > 0),
  performance_method TEXT NOT NULL DEFAULT 'provider_feed_required',
  mining_fees_json TEXT NOT NULL DEFAULT '{}',
  settlement_rules TEXT NOT NULL DEFAULT '',
  risk_disclosure TEXT NOT NULL,
  image_url TEXT,
  eligible_membership_levels_json TEXT NOT NULL DEFAULT '[]',
  eligibility_enabled INTEGER NOT NULL DEFAULT 1 CHECK (eligibility_enabled IN (0,1)),
  provider_adapter TEXT,
  status TEXT NOT NULL DEFAULT 'draft' CHECK (status IN ('draft','active','paused','archived')),
  created_by INTEGER REFERENCES users(id),
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS mining_contracts (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL REFERENCES users(id),
  package_id INTEGER NOT NULL REFERENCES mining_packages(id),
  amount_minor INTEGER NOT NULL,
  currency TEXT NOT NULL,
  started_at TEXT NOT NULL,
  ends_at TEXT NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('pending','active','completed','cancelled')),
  provider_reference TEXT,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS mining_transactions (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  contract_id INTEGER NOT NULL REFERENCES mining_contracts(id),
  amount_minor INTEGER NOT NULL,
  currency TEXT NOT NULL,
  provider_reference TEXT,
  verified_at TEXT,
  status TEXT NOT NULL CHECK (status IN ('pending','verified','rejected')),
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS deposits (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  reference TEXT NOT NULL UNIQUE,
  user_id INTEGER NOT NULL REFERENCES users(id),
  amount_minor INTEGER NOT NULL CHECK (amount_minor > 0),
  currency TEXT NOT NULL,
  method TEXT NOT NULL,
  payment_reference TEXT,
  status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','approved','rejected','cancelled')),
  admin_note TEXT,
  reviewed_by INTEGER REFERENCES users(id),
  reviewed_at TEXT,
  ledger_transaction_id INTEGER REFERENCES ledger_transactions(id),
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_deposits_status_created ON deposits(status, created_at DESC);
CREATE TABLE IF NOT EXISTS withdrawal_requests (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  reference TEXT NOT NULL UNIQUE,
  user_id INTEGER NOT NULL REFERENCES users(id),
  amount_minor INTEGER NOT NULL CHECK (amount_minor > 0),
  fee_minor INTEGER NOT NULL CHECK (fee_minor >= 0),
  net_minor INTEGER NOT NULL CHECK (net_minor >= 0),
  payout_currency TEXT NOT NULL,
  exchange_rate_ngn_per_usd INTEGER,
  payout_amount_minor INTEGER NOT NULL CHECK (payout_amount_minor >= 0),
  status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','approved','rejected','suspended','completed')),
  admin_note TEXT,
  payment_reference TEXT,
  reviewed_by INTEGER REFERENCES users(id),
  reviewed_at TEXT,
  completed_at TEXT,
  ledger_transaction_id INTEGER REFERENCES ledger_transactions(id),
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_withdrawals_status_created ON withdrawal_requests(status, created_at DESC);

CREATE TABLE IF NOT EXISTS payment_gateways (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  slug TEXT NOT NULL UNIQUE,
  name TEXT NOT NULL,
  provider_type TEXT NOT NULL,
  configuration_enc TEXT,
  instructions TEXT NOT NULL DEFAULT '',
  minimum_minor INTEGER NOT NULL DEFAULT 0,
  maximum_minor INTEGER,
  fee_bps INTEGER NOT NULL DEFAULT 0,
  adapter_status TEXT NOT NULL DEFAULT 'not_integrated' CHECK (adapter_status IN ('not_integrated','configured','tested','failed')),
  is_active INTEGER NOT NULL DEFAULT 0 CHECK (is_active IN (0,1)),
  archived_at TEXT,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS payment_intents (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  deposit_id INTEGER NOT NULL UNIQUE REFERENCES deposits(id),
  gateway_id INTEGER NOT NULL REFERENCES payment_gateways(id),
  provider TEXT NOT NULL,
  reference TEXT NOT NULL UNIQUE,
  provider_order_no TEXT,
  cashier_url TEXT,
  provider_status TEXT NOT NULL DEFAULT 'INITIAL',
  status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','success','failed','cancelled','refunded')),
  configuration_enc TEXT NOT NULL,
  transaction_id TEXT,
  callback_received_at TEXT,
  last_verified_at TEXT,
  completed_at TEXT,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_payment_intents_provider_order ON payment_intents(provider,provider_order_no);
CREATE INDEX IF NOT EXISTS idx_payment_intents_status_created ON payment_intents(status,created_at DESC);
CREATE TABLE IF NOT EXISTS currencies (
  code TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  minor_unit INTEGER NOT NULL,
  is_active INTEGER NOT NULL DEFAULT 1 CHECK (is_active IN (0,1)),
  is_crypto INTEGER NOT NULL DEFAULT 0 CHECK (is_crypto IN (0,1))
);
CREATE TABLE IF NOT EXISTS crypto_networks (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  currency_code TEXT NOT NULL REFERENCES currencies(code),
  name TEXT NOT NULL,
  network_code TEXT NOT NULL,
  address_regex TEXT,
  minimum_deposit_minor INTEGER NOT NULL DEFAULT 0,
  minimum_withdrawal_minor INTEGER NOT NULL DEFAULT 0,
  fee_minor INTEGER NOT NULL DEFAULT 0,
  is_active INTEGER NOT NULL DEFAULT 1 CHECK (is_active IN (0,1)),
  UNIQUE(currency_code, network_code)
);
CREATE TABLE IF NOT EXISTS crypto_wallet_addresses (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  network_id INTEGER NOT NULL REFERENCES crypto_networks(id),
  address TEXT NOT NULL,
  label TEXT NOT NULL DEFAULT '',
  is_active INTEGER NOT NULL DEFAULT 1 CHECK (is_active IN (0,1)),
  created_by INTEGER REFERENCES users(id),
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  archived_at TEXT
);
CREATE TABLE IF NOT EXISTS exchange_rates (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  base_currency TEXT NOT NULL,
  quote_currency TEXT NOT NULL,
  rate_text TEXT NOT NULL,
  rate_source TEXT NOT NULL DEFAULT 'admin_configured',
  effective_at TEXT NOT NULL,
  created_by INTEGER REFERENCES users(id)
);

CREATE TABLE IF NOT EXISTS notifications (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
  category TEXT NOT NULL,
  title TEXT NOT NULL,
  body TEXT NOT NULL,
  link TEXT,
  read_at TEXT,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_notifications_user ON notifications(user_id, read_at, created_at DESC);
CREATE TABLE IF NOT EXISTS support_tickets (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  reference TEXT NOT NULL UNIQUE,
  user_id INTEGER NOT NULL REFERENCES users(id),
  subject TEXT NOT NULL,
  category TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'open' CHECK (status IN ('open','in_progress','awaiting_user','resolved','closed')),
  assigned_to INTEGER REFERENCES users(id),
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS support_messages (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ticket_id INTEGER NOT NULL REFERENCES support_tickets(id),
  sender_user_id INTEGER NOT NULL REFERENCES users(id),
  body TEXT NOT NULL,
  attachment_url TEXT,
  is_internal INTEGER NOT NULL DEFAULT 0 CHECK (is_internal IN (0,1)),
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS settings (
  key TEXT PRIMARY KEY,
  value_json TEXT NOT NULL,
  updated_by INTEGER REFERENCES users(id),
  updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS audit_logs (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  actor_user_id INTEGER REFERENCES users(id),
  action TEXT NOT NULL,
  entity_type TEXT NOT NULL,
  entity_id TEXT,
  before_json TEXT,
  after_json TEXT,
  ip_address TEXT,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_audit_logs_created ON audit_logs(created_at DESC);
CREATE TABLE IF NOT EXISTS security_events (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER REFERENCES users(id),
  event_type TEXT NOT NULL,
  severity TEXT NOT NULL CHECK (severity IN ('info','warning','high','critical')),
  ip_address TEXT,
  details_json TEXT NOT NULL DEFAULT '{}',
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_security_events_created ON security_events(created_at DESC);
CREATE TABLE IF NOT EXISTS sessions (
  sid TEXT PRIMARY KEY,
  session_json TEXT NOT NULL,
  expires_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_sessions_expires ON sessions(expires_at);
CREATE TABLE IF NOT EXISTS login_history (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
  attempted_email_hash TEXT,
  success INTEGER NOT NULL CHECK (success IN (0,1)),
  ip_address TEXT,
  user_agent TEXT,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_login_history_user ON login_history(user_id, created_at DESC);
CREATE TABLE IF NOT EXISTS traffic_events (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
  session_hash TEXT NOT NULL,
  path TEXT NOT NULL,
  referrer_domain TEXT,
  device_type TEXT NOT NULL,
  is_bot INTEGER NOT NULL DEFAULT 0 CHECK (is_bot IN (0,1)),
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_traffic_events_created ON traffic_events(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_traffic_events_path ON traffic_events(path,created_at DESC);
CREATE TABLE IF NOT EXISTS subscription_reminders (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  subscription_id INTEGER NOT NULL REFERENCES subscriptions(id),
  days_before INTEGER NOT NULL,
  sent_at TEXT NOT NULL,
  UNIQUE(subscription_id,days_before)
);
