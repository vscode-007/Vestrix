const fs = require('node:fs');
const path = require('node:path');
const initSqlJs = require('sql.js');

class SqliteAdapter {
  constructor(rawDb, filePath) {
    this.raw = rawDb;
    this.filePath = filePath;
    this.transactionDepth = 0;
    this.dirty = false;
  }

  prepare(sql) {
    const db = this;
    return {
      get(...args) {
        const statement = db.raw.prepare(sql);
        try {
          const params = normalizeParams(args, sql);
          if (params !== undefined) statement.bind(params);
          return statement.step() ? statement.getAsObject() : undefined;
        } finally {
          statement.free();
        }
      },
      all(...args) {
        const statement = db.raw.prepare(sql);
        const rows = [];
        try {
          const params = normalizeParams(args, sql);
          if (params !== undefined) statement.bind(params);
          while (statement.step()) rows.push(statement.getAsObject());
          return rows;
        } finally {
          statement.free();
        }
      },
      run(...args) {
        const params = normalizeParams(args, sql);
        if (params === undefined) db.raw.run(sql);
        else db.raw.run(sql, params);
        db.dirty = true;
        const result = db.raw.exec('SELECT last_insert_rowid() AS id');
        const lastInsertRowid = result?.[0]?.values?.[0]?.[0] ?? 0;
        const changes = db.raw.getRowsModified();
        if (db.transactionDepth === 0) db.persist();
        return { changes, lastInsertRowid };
      },
    };
  }

  exec(sql) {
    this.raw.exec(sql);
    this.dirty = true;
    if (this.transactionDepth === 0) this.persist();
  }

  transaction(callback) {
    const topLevel = this.transactionDepth === 0;
    if (topLevel) this.raw.run('BEGIN IMMEDIATE');
    this.transactionDepth += 1;
    try {
      const result = callback();
      if (result && typeof result.then === 'function') {
        throw new Error('Database transactions must be synchronous.');
      }
      this.transactionDepth -= 1;
      if (topLevel) {
        this.raw.run('COMMIT');
        if (this.dirty) this.persist();
      }
      return result;
    } catch (error) {
      this.transactionDepth -= 1;
      if (topLevel) this.raw.run('ROLLBACK');
      this.dirty = false;
      throw error;
    }
  }

  persist() {
    if (!this.filePath || this.filePath === ':memory:') {
      this.dirty = false;
      return;
    }
    const folder = path.dirname(this.filePath);
    fs.mkdirSync(folder, { recursive: true });
    const tempPath = `${this.filePath}.tmp`;
    fs.writeFileSync(tempPath, Buffer.from(this.raw.export()), { mode: 0o600 });
    fs.renameSync(tempPath, this.filePath);
    this.dirty = false;
  }

  close() {
    if (this.dirty) this.persist();
    this.raw.close();
  }
}

function normalizeParams(args, sql) {
  if (!args.length) return undefined;
  const value = args.length === 1 ? args[0] : args;
  if (value && typeof value === 'object' && !Array.isArray(value)) {
    const normalized = {};
    for (const [key, item] of Object.entries(value)) {
      const name = /^[?:@$]/.test(key) ? key : `:${key}`;
      normalized[name] = item === undefined ? null : item;
    }
    return normalized;
  }
  return value;
}

const nigeriaStates = [
  ['Abia', 'Umuahia', ['Aba', 'Umuahia']], ['Adamawa', 'Yola', ['Yola', 'Mubi']],
  ['Akwa Ibom', 'Uyo', ['Uyo', 'Eket']], ['Anambra', 'Awka', ['Awka', 'Onitsha', 'Nnewi']],
  ['Bauchi', 'Bauchi', ['Bauchi', 'Azare']], ['Bayelsa', 'Yenagoa', ['Yenagoa', 'Brass']],
  ['Benue', 'Makurdi', ['Makurdi', 'Gboko']], ['Borno', 'Maiduguri', ['Maiduguri', 'Biu']],
  ['Cross River', 'Calabar', ['Calabar', 'Ikom']], ['Delta', 'Asaba', ['Asaba', 'Warri', 'Sapele']],
  ['Ebonyi', 'Abakaliki', ['Abakaliki']], ['Edo', 'Benin City', ['Benin City', 'Auchi']],
  ['Ekiti', 'Ado-Ekiti', ['Ado-Ekiti']], ['Enugu', 'Enugu', ['Enugu', 'Nsukka']],
  ['Gombe', 'Gombe', ['Gombe']], ['Imo', 'Owerri', ['Owerri', 'Orlu']],
  ['Jigawa', 'Dutse', ['Dutse', 'Hadejia']], ['Kaduna', 'Kaduna', ['Kaduna', 'Zaria']],
  ['Kano', 'Kano', ['Kano']], ['Katsina', 'Katsina', ['Katsina', 'Daura']],
  ['Kebbi', 'Birnin Kebbi', ['Birnin Kebbi', 'Argungu']], ['Kogi', 'Lokoja', ['Lokoja', 'Okene']],
  ['Kwara', 'Ilorin', ['Ilorin', 'Offa']], ['Lagos', 'Ikeja', ['Ikeja', 'Lagos', 'Badagry', 'Epe']],
  ['Nasarawa', 'Lafia', ['Lafia', 'Keffi']], ['Niger', 'Minna', ['Minna', 'Bida']],
  ['Ogun', 'Abeokuta', ['Abeokuta', 'Ijebu-Ode']], ['Ondo', 'Akure', ['Akure', 'Ondo']],
  ['Osun', 'Osogbo', ['Osogbo', 'Ile-Ife']], ['Oyo', 'Ibadan', ['Ibadan', 'Ogbomosho']],
  ['Plateau', 'Jos', ['Jos', 'Bukuru']], ['Rivers', 'Port Harcourt', ['Port Harcourt', 'Bonny', 'Eleme', 'Omoku', 'Ahoada', 'Oyigbo']],
  ['Sokoto', 'Sokoto', ['Sokoto', 'Tambuwal']], ['Taraba', 'Jalingo', ['Jalingo', 'Wukari']],
  ['Yobe', 'Damaturu', ['Damaturu', 'Potiskum']], ['Zamfara', 'Gusau', ['Gusau', 'Kaura Namoda']],
  ['Federal Capital Territory', 'Abuja', ['Abuja', 'Gwagwalada', 'Kuje']],
];

const permissions = {
  super_admin: ['*'],
  administrator: ['dashboard:view', 'users:read', 'users:write', 'membership:read', 'membership:write', 'referrals:read', 'tasks:read', 'tasks:write', 'tasks:review', 'surveys:read', 'surveys:write', 'surveys:review', 'investments:read', 'investments:write', 'mining:read', 'mining:write', 'finance:read', 'finance:release', 'deposits:write', 'withdrawals:write', 'ledger:read', 'settings:read', 'settings:write', 'audit:read', 'security:read'],
  finance_admin: ['dashboard:view', 'finance:read', 'finance:release', 'deposits:write', 'withdrawals:write', 'ledger:read', 'investments:read', 'investments:settle', 'settings:finance', 'audit:read'],
  task_survey_manager: ['dashboard:view', 'tasks:read', 'tasks:write', 'tasks:review', 'surveys:read', 'surveys:write', 'surveys:review', 'users:read', 'audit:read'],
  support_admin: ['dashboard:view', 'users:read', 'support:read', 'support:write'],
};

async function createDatabase(filePath = process.env.DB_PATH || path.join(__dirname, '..', 'data', 'vestrix.sqlite')) {
  const wasmDirectory = path.dirname(require.resolve('sql.js'));
  const SQL = await initSqlJs({ locateFile: (file) => path.join(wasmDirectory, file) });
  let raw;
  if (filePath !== ':memory:' && fs.existsSync(filePath)) {
    raw = new SQL.Database(new Uint8Array(fs.readFileSync(filePath)));
  } else {
    raw = new SQL.Database();
  }
  raw.run('PRAGMA foreign_keys = ON');
  raw.run('PRAGMA journal_mode = MEMORY');
  raw.run('PRAGMA synchronous = FULL');
  const db = new SqliteAdapter(raw, filePath);
  const schema = fs.readFileSync(path.join(__dirname, 'schema.sql'), 'utf8');
  raw.exec(schema);
  migrateSchema(db);
  seedDatabase(db);
  db.persist();
  return db;
}

function migrateSchema(db) {
  const columns = (table) => new Set(db.prepare(`PRAGMA table_info(${table})`).all().map((column) => column.name));
  const ensureColumn = (table, name, definition) => {
    if (!columns(table).has(name)) db.exec(`ALTER TABLE ${table} ADD COLUMN ${name} ${definition}`);
  };
  for (const [name, definition] of [
    ['reward_minor', 'INTEGER NOT NULL DEFAULT 0'], ['currency', "TEXT NOT NULL DEFAULT 'USD'"],
    ['task_snapshot_json', "TEXT NOT NULL DEFAULT '{}'"], ['snapshot_version', 'INTEGER NOT NULL DEFAULT 0'],
  ]) ensureColumn('task_submissions', name, definition);
  for (const [name, definition] of [
    ['reward_minor', 'INTEGER NOT NULL DEFAULT 0'], ['currency', "TEXT NOT NULL DEFAULT 'USD'"],
    ['survey_snapshot_json', "TEXT NOT NULL DEFAULT '{}'"], ['snapshot_version', 'INTEGER NOT NULL DEFAULT 0'],
  ]) ensureColumn('survey_submissions', name, definition);
  for (const [name, definition] of [
    ['risk_accepted_at', 'TEXT'], ['terms_snapshot_json', "TEXT NOT NULL DEFAULT '{}'"],
    ['terms_snapshot_version', 'INTEGER NOT NULL DEFAULT 0'],
  ]) ensureColumn('investment_purchases', name, definition);

  db.transaction(() => {
    const oldTasks = db.prepare(`SELECT ts.id,ts.user_id,ts.reward_transaction_id,t.title,t.description,t.category,t.platform,t.target_account,t.target_url,t.instructions,t.currency
      FROM task_submissions ts JOIN tasks t ON t.id=ts.task_id WHERE ts.snapshot_version=0 AND ts.task_snapshot_json='{}'`).all();
    for (const row of oldTasks) {
      const recovered=row.reward_transaction_id?db.prepare(`SELECT a.currency,SUM(e.credit_minor-e.debit_minor) AS amount FROM ledger_entries e
        JOIN ledger_accounts a ON a.id=e.account_id WHERE e.transaction_id=:tx AND a.user_id=:user AND a.bucket='pending_earnings' GROUP BY a.currency LIMIT 1`).get({tx:row.reward_transaction_id,user:row.user_id}):null;
      const verified=Boolean(recovered&&Number(recovered.amount)>0);
      const reward=verified?Number(recovered.amount):0,currency=verified?recovered.currency:row.currency;
      db.prepare(`UPDATE task_submissions SET reward_minor=:reward,currency=:currency,task_snapshot_json=:snapshot WHERE id=:id`)
        .run({id:row.id,reward,currency,snapshot:JSON.stringify({title:row.title,description:row.description,category:row.category,platform:row.platform,targetAccount:row.target_account,targetUrl:row.target_url,instructions:row.instructions,rewardMinor:verified?reward:null,currency:verified?currency:null,rewardVerified:verified,snapshotSource:verified?'legacy_ledger_recovered':'legacy_reward_unverified'})});
    }
    const oldSurveys = db.prepare(`SELECT ss.id,ss.user_id,ss.reward_transaction_id,s.title,s.description,s.survey_url,s.currency,s.estimated_minutes
      FROM survey_submissions ss JOIN surveys s ON s.id=ss.survey_id WHERE ss.snapshot_version=0 AND ss.survey_snapshot_json='{}'`).all();
    for (const row of oldSurveys) {
      const recovered=row.reward_transaction_id?db.prepare(`SELECT a.currency,SUM(e.credit_minor-e.debit_minor) AS amount FROM ledger_entries e
        JOIN ledger_accounts a ON a.id=e.account_id WHERE e.transaction_id=:tx AND a.user_id=:user AND a.bucket='pending_earnings' GROUP BY a.currency LIMIT 1`).get({tx:row.reward_transaction_id,user:row.user_id}):null;
      const verified=Boolean(recovered&&Number(recovered.amount)>0);
      const reward=verified?Number(recovered.amount):0,currency=verified?recovered.currency:row.currency;
      db.prepare(`UPDATE survey_submissions SET reward_minor=:reward,currency=:currency,survey_snapshot_json=:snapshot WHERE id=:id`)
        .run({id:row.id,reward,currency,snapshot:JSON.stringify({title:row.title,description:row.description,surveyUrl:row.survey_url,rewardMinor:verified?reward:null,currency:verified?currency:null,estimatedMinutes:Number(row.estimated_minutes),rewardVerified:verified,snapshotSource:verified?'legacy_ledger_recovered':'legacy_reward_unverified'})});
    }
    const oldPurchases = db.prepare(`SELECT ip.id,ip.units,ip.amount_minor,ip.currency,p.reference,p.name,p.category,p.location,p.description,p.risk_disclosure,p.expected_output,p.duration_months
      FROM investment_purchases ip JOIN investment_projects p ON p.id=ip.project_id WHERE ip.terms_snapshot_version=0 AND ip.terms_snapshot_json='{}'`).all();
    for (const row of oldPurchases) db.prepare(`UPDATE investment_purchases SET terms_snapshot_json=:snapshot WHERE id=:id`)
      .run({id:row.id,snapshot:JSON.stringify({reference:row.reference,name:row.name,category:row.category,location:row.location,description:row.description,currency:row.currency,units:Number(row.units),amountMinor:Number(row.amount_minor),unitPriceMinor:Number(row.amount_minor)/Number(row.units),riskDisclosure:null,expectedOutput:row.expected_output,durationMonths:Number(row.duration_months),riskAcceptedAt:null,termsVerified:false,snapshotSource:'legacy_purchase_record_project_terms_unverified'})});
  });
}

function seedDatabase(db) {
  db.transaction(() => {
    for (const [slug, permissionList] of Object.entries(permissions)) {
      db.prepare(`INSERT OR IGNORE INTO admin_roles (slug, name, permissions_json) VALUES (:slug, :name, :permissions)`)
        .run({ slug, name: nameFromSlug(slug), permissions: JSON.stringify(permissionList) });
      db.prepare('UPDATE admin_roles SET permissions_json=:permissions WHERE slug=:slug AND is_system=1')
        .run({ slug, permissions: JSON.stringify(permissionList) });
    }

    const plans = [
      [0, 'Level 0 · Free', 0, 60, 15, 1, null, ['Access to eligible starter tasks', 'Referral dashboard']],
      [1, 'Level 1', 500, 50, 45, 1, 30, ['One daily task', '30-day membership']],
      [2, 'Level 2', 1000, 100, 37, 2, 30, ['Two daily tasks', '30-day membership']],
      [3, 'Level 3', 1500, 150, 34, 3, 30, ['Three daily tasks', '30-day membership']],
      [4, 'Level 4', 2500, 250, 35, 5, 30, ['Five daily tasks', '30-day membership']],
      [5, 'Level 5', 3500, 350, 43, 5, 30, ['Five daily tasks', '30-day membership']],
      [6, 'Level 6', 5000, 500, 47, 36, 30, ['Up to 36 daily tasks', '30-day membership']],
    ];
    const insertPlan = db.prepare(`INSERT OR IGNORE INTO membership_plans
      (level, name, price_minor, currency, referral_commission_minor, task_reward_minor, daily_task_limit, duration_days, benefits_json, display_order)
      VALUES (:level, :name, :price, 'USD', :commission, :reward, :dailyLimit, :duration, :benefits, :level)`);
    for (const [level, name, price, commission, reward, dailyLimit, duration, benefits] of plans) {
      insertPlan.run({ level, name, price, commission, reward, dailyLimit, duration, benefits: JSON.stringify(benefits) });
    }

    const country = db.prepare(`INSERT OR IGNORE INTO countries (code, name) VALUES ('NG', 'Nigeria')`).run();
    const nigeria = db.prepare(`SELECT id FROM countries WHERE code = 'NG'`).get();
    for (const [stateName, capital, additionalCities] of nigeriaStates) {
      db.prepare(`INSERT OR IGNORE INTO states (country_id, name) VALUES (:countryId, :name)`).run({ countryId: nigeria.id, name: stateName });
      const state = db.prepare(`SELECT id FROM states WHERE country_id = :countryId AND name = :name`).get({ countryId: nigeria.id, name: stateName });
      for (const cityName of new Set([capital, ...additionalCities])) {
        db.prepare(`INSERT OR IGNORE INTO cities (state_id, name) VALUES (:stateId, :name)`).run({ stateId: state.id, name: cityName });
      }
    }

    const taskCategories = ['follow', 'like', 'share', 'comment', 'watch-video', 'subscribe', 'view-content', 'custom'];
    for (const slug of taskCategories) {
      db.prepare(`INSERT OR IGNORE INTO task_categories (slug, name) VALUES (:slug, :name)`).run({ slug, name: labelFromSlug(slug) });
    }
    for (const name of ['Facebook', 'Instagram', 'TikTok', 'YouTube', 'X', 'Other']) {
      db.prepare(`INSERT OR IGNORE INTO social_platforms (slug, name) VALUES (:slug, :name)`).run({ slug: name.toLowerCase().replace(/[^a-z0-9]+/g, '-'), name });
    }
    db.prepare(`INSERT OR IGNORE INTO investment_types (slug, name, description, configuration_json)
      VALUES ('agriculture', 'Agricultural projects', 'Unit-based participation in crop and livestock projects. Actual outcomes depend on verified project performance.', '{"model":"units"}')`).run();
    for (const [slug, name] of [['bitcoin-mining', 'Bitcoin mining'], ['proof-of-stake', 'Proof-of-stake']]) {
      db.prepare(`INSERT OR IGNORE INTO mining_categories (slug, name) VALUES (:slug, :name)`).run({ slug, name });
    }
    for (const [code, name, minorUnit, isCrypto] of [
      ['USD', 'US Dollar', 2, 0], ['NGN', 'Nigerian Naira', 2, 0], ['BTC', 'Bitcoin', 8, 1], ['ETH', 'Ethereum', 18, 1], ['USDT', 'Tether USD', 6, 1],
    ]) {
      db.prepare(`INSERT OR IGNORE INTO currencies (code, name, minor_unit, is_crypto) VALUES (:code, :name, :minorUnit, :isCrypto)`)
        .run({ code, name, minorUnit, isCrypto });
    }

    const initialSettings = {
      platform_name: 'Vestrix',
      accounting_currency: 'USD',
      deposit_rate_ngn_per_usd: 1400,
      withdrawal_rate_ngn_per_usd: 1250,
      withdrawal_fee_bps: 1000,
      minimum_manual_deposit_usd_minor: 500,
      minimum_withdrawal_usd_minor: 500,
      required_subscribed_referrals: 3,
      withdrawal_schedule: { '0': 'everyday', '1': 1, '2': 2, '3': 3, '4': 4, '5': 5, '6': 6 },
      maintenance_mode: false,
      task_submissions_enabled: true,
      deposits_enabled: true,
      withdrawals_enabled: true,
      investments_enabled: true,
      mining_purchases_enabled: false,
      support_email: '',
    };
    for (const [key, value] of Object.entries(initialSettings)) {
      db.prepare(`INSERT OR IGNORE INTO settings (key, value_json) VALUES (:key, :value)`)
        .run({ key, value: JSON.stringify(value) });
    }
  });
}

function nameFromSlug(slug) {
  return slug.split('_').map((part) => part.charAt(0).toUpperCase() + part.slice(1)).join(' ');
}
function labelFromSlug(slug) {
  return slug.split('-').map((part) => part.charAt(0).toUpperCase() + part.slice(1)).join(' ');
}

module.exports = { createDatabase, nameFromSlug, labelFromSlug };
