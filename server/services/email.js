const nodemailer = require('nodemailer');

let transporter;

function hasSmtp(env = process.env) {
  return Boolean(env.SMTP_HOST && env.SMTP_PORT && env.SMTP_USER && env.SMTP_PASS && env.EMAIL_FROM);
}

function getTransporter(env = process.env) {
  if (!hasSmtp(env)) return null;
  if (!transporter) {
    transporter = nodemailer.createTransport({
      host: env.SMTP_HOST,
      port: Number(env.SMTP_PORT),
      secure: String(env.SMTP_SECURE || '').toLowerCase() === 'true' || Number(env.SMTP_PORT) === 465,
      auth: { user: env.SMTP_USER, pass: env.SMTP_PASS },
    });
  }
  return transporter;
}

async function sendEmail({ to, subject, text, html }, env = process.env) {
  const mailer = getTransporter(env);
  if (mailer) {
    await mailer.sendMail({ from: env.EMAIL_FROM, to, subject, text, html });
    return 'smtp';
  }
  if (env.NODE_ENV === 'production') throw new Error('Email delivery is not configured. Set SMTP settings before enabling verification emails.');
  console.info(`[email:console] To: ${to}\nSubject: ${subject}\n${text}`);
  return 'console';
}

function verificationMessage(url, name) {
  return {
    subject: 'Verify your Vestrix email',
    text: `Hello ${name},\n\nVerify your email address to activate your Vestrix account:\n${url}\n\nThis link expires in 24 hours. If you did not create this account, you can ignore this message.`,
    html: `<p>Hello ${escapeHtml(name)},</p><p>Verify your email address to activate your Vestrix account.</p><p><a href="${escapeHtml(url)}">Verify email</a></p><p>This link expires in 24 hours. If you did not create this account, you can ignore this message.</p>`,
  };
}

function passwordResetMessage(url, name) {
  return {
    subject: 'Reset your Vestrix password',
    text: `Hello ${name},\n\nUse this link to choose a new password:\n${url}\n\nThe link expires in one hour. If you did not request this, ignore this message.`,
    html: `<p>Hello ${escapeHtml(name)},</p><p>Use this link to choose a new password.</p><p><a href="${escapeHtml(url)}">Reset password</a></p><p>The link expires in one hour. If you did not request this, ignore this message.</p>`,
  };
}

function subscriptionReminderMessage(url, name, planName, expiresAt, daysBefore) {
  const date = new Date(expiresAt).toISOString().slice(0, 10);
  return {
    subject: `Your ${planName} membership expires soon`,
    text: `Hello ${name},\n\nYour ${planName} membership expires on ${date}, in about ${daysBefore} day${daysBefore === 1 ? '' : 's'}. Renew if you want to continue receiving its benefits.\n\n${url}\n\nMembership benefits and rewards are subject to platform rules.`,
    html: `<p>Hello ${escapeHtml(name)},</p><p>Your <strong>${escapeHtml(planName)}</strong> membership expires on ${escapeHtml(date)}, in about ${daysBefore} day${daysBefore === 1 ? '' : 's'}.</p><p><a href="${escapeHtml(url)}">Review membership</a></p><p>Membership benefits and rewards are subject to platform rules.</p>`,
  };
}

function escapeHtml(value) {
  return String(value).replace(/[&<>"']/g, (char) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[char]);
}

module.exports = { hasSmtp, sendEmail, verificationMessage, passwordResetMessage, subscriptionReminderMessage };
