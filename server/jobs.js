const { ensureCurrentMembership } = require('./services/memberships');
const { nowIso, sendNotification, securityEvent } = require('./lib/helpers');
const { sendEmail, subscriptionReminderMessage } = require('./services/email');

function runMaintenanceJobs(db, env = process.env) {
  const now = nowIso();
  const due = db.prepare(`SELECT DISTINCT user_id FROM subscriptions WHERE status='active' AND expires_at IS NOT NULL AND expires_at<=:now`).all({ now });
  for (const row of due) {
    try { ensureCurrentMembership(db, row.user_id); }
    catch (error) {
      console.error('[jobs] membership expiry failed', error.message);
      securityEvent(db, { userId: row.user_id, eventType: 'subscription_expiry_job_failed', severity: 'high', details: { reason: 'job_error' } });
    }
  }

  const reminders = [];
  for (const daysBefore of [3, 1]) {
    const lower = new Date(Date.now() + Math.max(0, daysBefore - 1) * 86400000).toISOString();
    const upper = new Date(Date.now() + daysBefore * 86400000).toISOString();
    const rows = db.prepare(`SELECT s.id AS subscription_id,s.expires_at,u.id AS user_id,u.email,u.full_name,p.name AS plan_name
      FROM subscriptions s JOIN users u ON u.id=s.user_id JOIN membership_plans p ON p.id=s.plan_id
      WHERE s.status='active' AND s.expires_at>:lower AND s.expires_at<=:upper
      AND NOT EXISTS(SELECT 1 FROM subscription_reminders r WHERE r.subscription_id=s.id AND r.days_before=:days)`)
      .all({ lower, upper, days: daysBefore });
    for (const row of rows) {
      try {
        db.transaction(() => {
          db.prepare('INSERT OR IGNORE INTO subscription_reminders (subscription_id,days_before,sent_at) VALUES (:id,:days,:now)')
            .run({ id: row.subscription_id, days: daysBefore, now: nowIso() });
          sendNotification(db, { userId: row.user_id, category: 'membership', title: `Membership expires in ${daysBefore} day${daysBefore === 1 ? '' : 's'}`, body: `${row.plan_name} is scheduled to expire on ${new Date(row.expires_at).toLocaleDateString('en-US')}. Renew if you want to keep its benefits.`, link: '/membership' });
        });
        reminders.push(row);
      } catch (error) {
        console.error('[jobs] subscription reminder failed', error.message);
      }
    }
  }

  db.transaction(() => {
    db.prepare(`UPDATE tasks SET status='active',updated_at=:now WHERE status='scheduled' AND starts_at IS NOT NULL AND starts_at<=:now AND (expires_at IS NULL OR expires_at>:now)`)
      .run({ now });
    db.prepare(`UPDATE tasks SET status='expired',updated_at=:now WHERE status IN ('scheduled','active') AND expires_at IS NOT NULL AND expires_at<=:now`)
      .run({ now });
    db.prepare(`UPDATE surveys SET status='active',updated_at=:now WHERE status='scheduled' AND starts_at IS NOT NULL AND starts_at<=:now AND (expires_at IS NULL OR expires_at>:now)`)
      .run({ now });
    db.prepare(`UPDATE surveys SET status='expired',updated_at=:now WHERE status IN ('scheduled','active') AND expires_at IS NOT NULL AND expires_at<=:now`)
      .run({ now });
    db.prepare('DELETE FROM sessions WHERE expires_at<=:time').run({ time: Date.now() });
  });

  for (const reminder of reminders) {
    if (env.SMTP_HOST && env.SMTP_USER && env.SMTP_PASS) {
      const url = `${String(env.PUBLIC_BASE_URL || '').replace(/\/$/, '')}/membership`;
      const daysBefore = Number(db.prepare('SELECT days_before FROM subscription_reminders WHERE subscription_id=:id ORDER BY sent_at DESC LIMIT 1').get({ id: reminder.subscription_id })?.days_before || 0);
      sendEmail({ to: reminder.email, ...subscriptionReminderMessage(url, reminder.full_name, reminder.plan_name, reminder.expires_at, daysBefore) }, env)
        .catch((error) => console.error('[jobs] reminder mail failed', error.message));
    }
  }
  return { expiredSubscriptions: due.length, remindersQueued: reminders.length };
}

function startJobs(db, env = process.env) {
  const run = () => {
    try {
      const result = runMaintenanceJobs(db, env);
      if (result.expiredSubscriptions || result.remindersQueued) console.info('[jobs]', result);
    } catch (error) {
      console.error('[jobs] maintenance cycle failed', error.message);
    }
  };
  run();
  const timer = setInterval(run, 15 * 60 * 1000);
  return () => clearInterval(timer);
}

module.exports = { runMaintenanceJobs, startJobs };
