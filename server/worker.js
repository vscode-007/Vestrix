require('dotenv').config();
const { createDatabase } = require('./db');
const { runMaintenanceJobs } = require('./jobs');

async function main() {
  const db = await createDatabase();
  const run = () => {
    try { console.info('[worker]', runMaintenanceJobs(db, process.env)); }
    catch (error) { console.error('[worker] failed:', error.message); }
  };
  run();
  const timer = setInterval(run, 15 * 60 * 1000);
  const shutdown = () => {
    clearInterval(timer);
    db.close();
    process.exit(0);
  };
  process.once('SIGINT', shutdown);
  process.once('SIGTERM', shutdown);
}
main().catch((error) => { console.error('[worker] startup failed:', error.message); process.exit(1); });
