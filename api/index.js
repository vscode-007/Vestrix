const { createDatabase } = require('../server/db');
const { createApp } = require('../server/app');
const { encryptionKey } = require('../server/lib/crypto');
const { provisionDemoAccount, provisionAdminAccount } = require('../server/services/accounts');

let appPromise;

async function getApp() {
  if (!appPromise) {
    appPromise = (async () => {
      if (!process.env.DB_PATH) process.env.DB_PATH = '/tmp/vestrix.sqlite';
      process.env.NODE_ENV = 'production';
      process.env.ENABLE_BACKGROUND_JOBS = 'false';
      if (!process.env.SESSION_SECRET) throw new Error('SESSION_SECRET is required.');
      if (!process.env.APP_ENCRYPTION_KEY) throw new Error('APP_ENCRYPTION_KEY is required.');
      const db = await createDatabase(process.env.DB_PATH);
      await provisionDemoAccount(db);
      await provisionAdminAccount(db);
      return createApp({ db, env: process.env, encryptionKey: encryptionKey(process.env) });
    })().catch((error) => {
      appPromise = null;
      throw error;
    });
  }
  return appPromise;
}

module.exports = async (req, res) => {
  const app = await getApp();
  return app(req, res);
};
