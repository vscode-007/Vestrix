const session = require('express-session');

class SqliteSessionStore extends session.Store {
  constructor(db) {
    super();
    this.db = db;
  }

  get(sid, callback) {
    try {
      const row = this.db.prepare('SELECT session_json, expires_at FROM sessions WHERE sid=:sid').get({ sid });
      if (!row) return callback(null, null);
      if (Number(row.expires_at) <= Date.now()) {
        this.destroy(sid, () => callback(null, null));
        return;
      }
      callback(null, JSON.parse(row.session_json));
    } catch (error) {
      callback(error);
    }
  }

  set(sid, sessionData, callback = () => {}) {
    try {
      const maxAge = Number(sessionData?.cookie?.maxAge || 86400000);
      const expiresAt = sessionData?.cookie?.expires ? new Date(sessionData.cookie.expires).getTime() : Date.now() + maxAge;
      this.db.prepare(`INSERT INTO sessions (sid, session_json, expires_at) VALUES (:sid, :session, :expiresAt)
        ON CONFLICT(sid) DO UPDATE SET session_json=excluded.session_json, expires_at=excluded.expires_at`)
        .run({ sid, session: JSON.stringify(sessionData), expiresAt });
      callback(null);
    } catch (error) {
      callback(error);
    }
  }

  touch(sid, sessionData, callback = () => {}) {
    try {
      const maxAge = Number(sessionData?.cookie?.maxAge || 86400000);
      const expiresAt = sessionData?.cookie?.expires ? new Date(sessionData.cookie.expires).getTime() : Date.now() + maxAge;
      this.db.prepare('UPDATE sessions SET expires_at=:expiresAt WHERE sid=:sid').run({ sid, expiresAt });
      callback(null);
    } catch (error) {
      callback(error);
    }
  }

  destroy(sid, callback = () => {}) {
    try {
      this.db.prepare('DELETE FROM sessions WHERE sid=:sid').run({ sid });
      callback(null);
    } catch (error) {
      callback(error);
    }
  }
}

module.exports = { SqliteSessionStore };
