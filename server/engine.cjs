const { parentPort, workerData } = require('node:worker_threads');
const { makeAccessControl } = require('./http.cjs');

// Some upstream operations (backup restore, migration) replace a whole document.
// Diff serialized values so in-place edits and removed keys are both captured.
function serialize(document) {
  return new Map(Object.entries(document).map(([key, value]) => [key, JSON.stringify(value)]));
}
const initialState = workerData.state;
const previous = { cache: serialize(initialState.cache), root: serialize(initialState.root) };
function persist(cache, root) {
  const next = { cache: serialize(cache), root: serialize(root) };
  const changes = [];
  for (const scope of ['cache', 'root']) {
    for (const [key, json] of next[scope]) {
      if (previous[scope].get(key) !== json) changes.push({ scope, key, json });
    }
    for (const key of previous[scope].keys()) {
      if (!next[scope].has(key)) changes.push({ scope, key });
    }
  }
  if (!changes.length) return;
  const signal = new Int32Array(new SharedArrayBuffer(4));
  parentPort.postMessage({ changes, signal });
  // The HTTP handler resumes only after COMMIT. A failed/ambiguous write
  // requires a fresh load before this process may serve another request.
  Atomics.wait(signal, 0, 0, 30000);
  if (Atomics.load(signal, 0) !== 1) process.exit(1);
  Object.assign(previous, next);
}
globalThis.proxyManager = {
  state: workerData.state,
  publicShares: workerData.publicShares,
  authorize: makeAccessControl(workerData),
  registerProfiles: (app, store, produce) =>
    require('./profiles.cjs').registerProfiles(app, store, produce, workerData),
  persist,
};
require('../build/engine.cjs');
