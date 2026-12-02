const path = require('node:path');
const { Worker } = require('node:worker_threads');
const { createHash } = require('node:crypto');
const { openStore, commitChanges } = require('./store.cjs');

async function main() {
  if (!process.env.DATABASE_URL) throw new Error('Set DATABASE_URL');
  const password = process.env.ADMIN_PASSWORD;
  if (!password || password.length < 16) throw new Error('Set ADMIN_PASSWORD to at least 16 characters');
  const origin = new URL(process.env.PUBLIC_ORIGIN || 'http://localhost:8080');
  if (!['http:', 'https:'].includes(origin.protocol) || origin.href !== origin.origin + '/') {
    throw new Error('PUBLIC_ORIGIN must contain only an HTTP(S) origin');
  }
  const authorization = 'Basic ' + Buffer.from('admin:' + password).toString('base64');
  const { db, state } = await openStore();
  const env = { ...process.env,
    SUB_STORE_BACKEND_API_PORT: process.env.PORT || '8080',
    SUB_STORE_BACKEND_API_HOST: process.env.BIND_HOST || '0.0.0.0',
    SUB_STORE_FRONTEND_BACKEND_PATH: '/backend',
    SUB_STORE_BACKEND_MERGE: '1',
    SUB_STORE_FRONTEND_PATH: path.resolve(__dirname, '../build/frontend'),
    SUB_STORE_CORS_ALLOWED_ORIGINS: origin.origin,
  };
  delete env.ADMIN_PASSWORD;
  delete env.DATABASE_URL;
  delete env.PGPASSWORD;
  const worker = new Worker(path.join(__dirname, 'engine.cjs'), { env, workerData: {
    state,
    origin: origin.origin,
    credentialHash: createHash('sha256').update(authorization).digest('hex'),
    publicShares: process.env.PUBLIC_SHARES === 'true',
  } });
  // Never serve state after losing the writer lock. On restart, PostgreSQL
  // supplies the last committed state, including commits interrupted before ACK.
  db.on('error', () => {
    console.error('Lost PostgreSQL connection');
    process.exit(1);
  });
  worker.on('message', async ({ changes, signal }) => {
    try {
      await commitChanges(db, changes);
      Atomics.store(signal, 0, 1);
      Atomics.notify(signal, 0);
    } catch {
      console.error('Could not commit state to PostgreSQL');
      process.exit(1);
    }
  });
  worker.on('error', (error) => console.error('Subscription engine stopped:', error.message));
  worker.on('exit', (code) => { process.exit(code || 1); });
}
main().catch((error) => { console.error(error.message); process.exit(1); });
