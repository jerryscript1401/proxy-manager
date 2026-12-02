const { Client } = require('pg');

// The engine performs synchronous read/modify/write operations on its in-memory
// index. The connection holding this lock is also the only connection doing writes.
async function openStore() {
  const db = new Client({
    connectionString: process.env.DATABASE_URL,
    application_name: 'proxy-manager',
    connectionTimeoutMillis: 10000,
    statement_timeout: 15000,
    keepAlive: true,
  });
  await db.connect();
  try {
    const lock = await db.query('SELECT pg_try_advisory_lock(70359142384001) AS acquired');
    if (!lock.rows[0].acquired) throw new Error('Another proxy-manager already owns this database');
    await db.query(`
      CREATE TABLE IF NOT EXISTS proxy_manager_state (
        scope text NOT NULL CHECK (scope IN ('cache', 'root')),
        key text NOT NULL,
        value json NOT NULL,
        PRIMARY KEY (scope, key)
      )
    `);
    // json preserves ordering within imported configs and subscription lists.
    const state = { cache: {}, root: {} };
    const { rows } = await db.query('SELECT scope, key, value FROM proxy_manager_state');
    for (const { scope, key, value } of rows) {
      Object.defineProperty(state[scope], key, { value, writable: true, configurable: true, enumerable: true });
    }
    return { db, state };
  } catch (error) {
    await db.end();
    throw error;
  }
}

async function commitChanges(db, changes) {
  await db.query('BEGIN');
  try {
    for (const { scope, key, json } of changes) {
      if (json === undefined) {
        await db.query('DELETE FROM proxy_manager_state WHERE scope = $1 AND key = $2', [scope, key]);
      } else {
        await db.query(`
          INSERT INTO proxy_manager_state (scope, key, value) VALUES ($1, $2, $3::json)
          ON CONFLICT (scope, key) DO UPDATE SET value = EXCLUDED.value
        `, [scope, key, json]);
      }
    }
    await db.query('COMMIT');
  } catch (error) {
    await db.query('ROLLBACK');
    throw error;
  }
}
module.exports = { openStore, commitChanges };
