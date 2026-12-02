const test = require('node:test');
const assert = require('node:assert/strict');
const { spawn } = require('node:child_process');
const { once } = require('node:events');
const { createServer } = require('node:http');
const { randomUUID } = require('node:crypto');
const path = require('node:path');
const { setTimeout: delay } = require('node:timers/promises');
const { Client } = require('pg');

test('remote source → collection → client output survives restart', { timeout: 60000 }, async (t) => {
  assert.ok(process.env.DATABASE_URL, 'Set DATABASE_URL to a dedicated PostgreSQL test database');
  const db = new Client({ connectionString: process.env.DATABASE_URL });
  await db.connect();
  const schema = 'test_' + randomUUID().replaceAll('-', '');
  await db.query('CREATE SCHEMA ' + schema);
  t.after(async () => { await db.query('DROP SCHEMA ' + schema + ' CASCADE'); await db.end(); });

  let fetches = 0;
  let upstreamAvailable = true;
  const remote = createServer((req, res) => {
    if (!upstreamAvailable) { res.writeHead(503).end(); return; }
    fetches++;
    res.setHeader('subscription-userinfo', 'upload=10; download=20; total=10000');
    res.end('proxies:\n  - {name: Tokyo, type: ss, server: jp.example.test, port: 443, cipher: aes-128-gcm, password: fixture}');
  });
  remote.listen(0, '127.0.0.1');
  await once(remote, 'listening');
  t.after(() => remote.close());
  const subscription = { name: 'upstream', source: 'remote', url: 'http://127.0.0.1:' + remote.address().port, noFlow: true };
  const port = process.env.TEST_PORT || '18083';
  const origin = 'http://127.0.0.1:' + port;
  const password = randomUUID();
  const auth = { authorization: 'Basic ' + Buffer.from('admin:' + password).toString('base64') };
  const env = { ...process.env, PORT: port, PUBLIC_ORIGIN: origin, ADMIN_PASSWORD: password,
    BIND_HOST: '127.0.0.1', PGOPTIONS: '-c search_path=' + schema, PUBLIC_SHARES: 'true',
    NO_PROXY: '127.0.0.1,localhost', no_proxy: '127.0.0.1,localhost' };
  const start = () => spawn(process.execPath, [path.resolve(__dirname, '../server/main.cjs')], {
    env, stdio: ['ignore', 'ignore', 'pipe'],
  });
  let app;
  async function stop() {
    if (app && app.exitCode === null && app.signalCode === null) {
      const exited = once(app, 'exit');
      app.kill('SIGTERM');
      await exited;
    }
  }
  async function boot() {
    app = start();
    let errors = '';
    app.stderr.on('data', (data) => { errors += data; });
    for (let n = 0; n < 100; n++) {
      if (app.exitCode !== null) assert.fail('Engine exited: ' + errors);
      if (await fetch(origin + '/healthz').then(r => r.ok).catch(() => false)) return;
      await delay(100);
    }
    assert.fail('Engine startup timed out: ' + errors);
  }
  // Register process cleanup within the test body so PostgreSQL releases the
  // advisory lock before dropping its isolated schema.
  const admin = (url, init = {}) => fetch(origin + '/backend' + url, {
    ...init, headers: { ...auth, 'content-type': 'application/json', ...init.headers },
  });
  async function post(url, payload) {
    const response = await admin(url, { method: 'POST', body: JSON.stringify(payload) });
    const body = await response.json();
    assert.equal(body.status, 'success', JSON.stringify(body));
    return body.data;
  }
  try {
    await boot();
    assert.equal((await fetch(origin + '/')).status, 401);
    assert.equal((await fetch(origin + '/backend/api/subs')).status, 401);
    assert.equal((await admin('/api/subs', { headers: { origin: 'https://another.example' } })).status, 403);
    const index = await fetch(origin + '/', { headers: auth });
    assert.match(await index.text(), /Proxy Manager/);

    const contender = start();
    const [exitCode] = await once(contender, 'exit');
    assert.equal(exitCode, 1);
    await post('/api/subs', subscription);
    const preview = await post('/api/preview/sub', subscription);
    assert.match(JSON.stringify(preview.processed), /Tokyo/);
    await post('/api/collections', { name: 'all', subscriptions: ['upstream'] });
    const target = '/download/collection/all?target=ClashMeta&noFlow=true';
    assert.match(await (await admin(target)).text(), /jp.example.test/);
    assert.ok(fetches > 0);
    assert.match(await (await admin('/download/upstream?target=Surge&noFlow=true')).text(), /Tokyo/);
    const group = { id: randomUUID(), name: '日本', sourceType: 'collection', source: 'all', include: 'tokyo', exclude: '到期' };
    const rule = { id: randomUUID(), name: '网站', scope: 'common', source: 'local', target: group.id, kind: 'DOMAIN-SUFFIX', values: 'example.com' };
    const surgeRule = { ...rule, id: randomUUID(), scope: 'surge', kind: 'USER-AGENT', values: 'MyApp*' };
    const metaRule = { ...rule, id: randomUUID(), scope: 'mihomo', kind: 'NETWORK', values: 'udp' };
    const doc = { name: '日常', groups: [group], rules: [rule, surgeRule, metaRule], fallback: group.id, published: true };
    const profileApi = (suffix, method, data) => fetch(origin + '/profile-api' + suffix, {method, headers: {...auth, 'content-type':'application/json'}, body:JSON.stringify(data)});
    const created = await profileApi('/files','POST',doc);
    assert.equal(created.status, 201);
    const file = await created.json();
    const surge = await (await fetch(file.links.surge)).text();
    assert.ok(surge.includes('日本 = select, Tokyo') && surge.includes(file.links.rules[surgeRule.id]) && !surge.includes(metaRule.id));
    const mihomo = require('yaml').parse(await (await fetch(file.links.mihomo)).text());
    assert.deepEqual(mihomo['proxy-groups'][0].proxies,['Tokyo']);
    assert.deepEqual(mihomo.rules,['RULE-SET,'+rule.id+',日本','RULE-SET,'+metaRule.id+',日本','MATCH,日本']);
    assert.equal(await (await fetch(mihomo['rule-providers'][rule.id].url)).text(),'DOMAIN-SUFFIX,example.com\n');
    const filtered = await profileApi('/preview/surge','POST',{...doc, groups:[{...group,exclude:'Tokyo'}]});
    assert.equal((await filtered.json())[0].count,0);
    const persisted = await db.query('SELECT count(*)::int AS n FROM ' + schema + '.proxy_manager_state');
    assert.ok(persisted.rows[0].n > 0);
    const { token } = await post('/api/token', { payload: { type: 'sub', name: 'upstream' }, options: { mode: 'count', count: 2 } });
    const shared = origin + '/share/sub/upstream?target=ClashMeta&token=' + encodeURIComponent(token);
    assert.equal((await fetch(shared.replace(token, 'invalid'))).status, 404);
    assert.equal((await fetch(shared.replace('/sub/upstream', '/col/all'))).status, 404);
    assert.equal((await fetch(shared + '&url=https://other.example')).status, 404);
    assert.match(await (await fetch(shared)).text(), /jp.example.test/);

    await stop();
    upstreamAvailable = false;
    await boot();
    assert.equal((await (await admin('/api/subs')).json()).data[0].name, 'upstream');
    assert.match(await (await admin(target)).text(), /Tokyo/);
    assert.match(await (await fetch(shared)).text(), /Tokyo/);
    assert.equal((await fetch(shared)).status, 404);
    const { token: revocable } = await post('/api/token', { payload: { type: 'sub', name: 'upstream' } });
    await admin('/api/token/' + revocable + '?type=sub&name=upstream', { method: 'DELETE' });
    assert.equal((await fetch(shared.replace(token, revocable))).status, 404);

    assert.equal((await fetch(file.links.surge)).status,200);
    assert.equal((await profileApi('/files/'+file.id,'PUT',{...file,published:false})).status,200);
    assert.equal((await fetch(file.links.rules[rule.id])).status,404);
    assert.equal((await fetch(file.links.surge)).status,404);
    await stop();
    env.PUBLIC_SHARES = 'false';
    await boot();
    assert.equal((await (await admin('/api/utils/env')).json()).data.feature.share, false);
    assert.equal((await fetch(shared)).status, 404);
  } finally {
    await stop();
  }
});
