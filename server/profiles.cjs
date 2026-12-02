const { createHmac, randomBytes, randomUUID, timingSafeEqual } = require('node:crypto');
const { ProfileError, conditionTypes, remoteFormats, validateProfile, groupNodes, renderProfile, ruleBody, uuid } = require('./profile-format.cjs');

const storageKey = 'proxyManagerProfiles';
const configFiles = { 'surge.conf': 'surge', 'mihomo.yaml': 'mihomo' };
function signature(record, resource) {
  return createHmac('sha256', Buffer.from(record.secret, 'hex')).update(record.id + '/' + resource).digest('base64url');
}
function deliveryLinks(record, origin) {
  const link = resource => origin + '/feeds/' + record.id + '/' + signature(record, resource) + '/' + resource;
  return { surge: link('surge.conf'), mihomo: link('mihomo.yaml'),
    rules: Object.fromEntries(record.rules.filter(r => r.source === 'local').map(r => [r.id, link(r.id + '.list')])) };
}
function registerProfiles(app, store, produce, { origin, publicShares }) {
  const records = () => store.read(storageKey) || [];
  const sources = () => [
    ...(store.read('subs') || []).map(x => ({ name: x.name, label: x.displayName || x.name, type: 'subscription' })),
    ...(store.read('collections') || []).map(x => ({ name: x.name, label: x.displayName || x.name, type: 'collection' })),
  ];
  function view(record) {
    const { secret, ...doc } = record;
    return { ...doc, links: publicShares && secret ? deliveryLinks(record, origin) : null };
  }
  function run(handler, publicDownload = false) {
    return async (req, res) => {
      try { await handler(req, res); }
      catch (error) {
        const status = error instanceof ProfileError ? error.status : 500;
        res.status(status).json({ error: publicDownload ? '订阅暂不可用' : error instanceof ProfileError ? error.message : '配置处理失败' });
      }
    };
  }
  app.get('/profile-api', run((req, res) => res.json({
    files: records().map(view), sources: sources(), publicShares, conditionTypes, remoteFormats,
  })));
  app.post('/profile-api/preview/:client', run(async (req, res) => {
    if (!['surge', 'mihomo'].includes(req.params.client)) throw new ProfileError('未知客户端');
    const groups = validateProfile({ ...req.body, rules: [], fallback: 'DIRECT' }, sources()).groups;
    const results = await groupNodes({ groups }, req.params.client, produce);
    res.json(results.map(g => ({ id: g.id, count: g.nodes.length, names: g.nodes.slice(0, 25).map(n => n.name) })));
  }));
  function update(req, res) {
    const all = records();
    const existing = req.params.id && all.find(p => p.id === req.params.id);
    if (req.params.id && !existing) throw new ProfileError('文件不存在', 404);
    if (existing && req.body.revision !== existing.revision) throw new ProfileError('另一窗口已修改这份文件，请重新载入后再编辑', 409);
    const data = validateProfile(req.body, sources());
    const published = req.body.published === true;
    if (published && !existing?.published && !publicShares) throw new ProfileError('请先在服务器开启 PUBLIC_SHARES');
    const next = { ...data, id: existing?.id ?? randomUUID(), revision: (existing?.revision ?? 0) + 1,
      published, secret: published ? existing?.secret || randomBytes(32).toString('hex') : null };
    store.write(existing ? all.map(p => p.id === next.id ? next : p) : [...all, next], storageKey);
    res.status(existing ? 200 : 201).json(view(next));
  }
  app.post('/profile-api/files', run(update));
  app.put('/profile-api/files/:id', run(update));
  app.delete('/profile-api/files/:id', run((req, res) => {
    const all = records();
    const current = all.find(p => p.id === req.params.id);
    if (!current) throw new ProfileError('文件不存在', 404);
    if (current.revision !== req.body.revision) throw new ProfileError('文件版本已变化，请重新载入', 409);
    store.write(all.filter(p => p.id !== current.id), storageKey);
    res.sendStatus(204);
  }));
  app.use('/profile-api', (req, res) => res.sendStatus(404));
  app.get('/feeds/:id/:key/:resource', run(async (req, res) => {
    const { id, key, resource } = req.params;
    const record = uuid.test(id) && records().find(p => p.id === id);
    if (!publicShares || !record?.published || !record.secret || !/^[\w-]{43}$/.test(key) ||
        !timingSafeEqual(Buffer.from(key), Buffer.from(signature(record, resource)))) return res.sendStatus(404);
    const client = Object.hasOwn(configFiles, resource) && configFiles[resource];
    if (client) {
      const groups = await groupNodes(record, client, produce);
      const fresh = records().find(p => p.id === id);
      if (fresh?.secret !== record.secret || !fresh?.published) return res.sendStatus(404);
      if (fresh.revision !== record.revision) throw new ProfileError('配置更新中，请重试', 503);
      const text = renderProfile(record, client, groups, deliveryLinks(record, origin));
      res.set('Content-Type', client === 'surge' ? 'text/plain; charset=utf-8' : 'application/yaml; charset=utf-8');
      return res.send(text);
    }
    const rule = record.rules.find(r => r.source === 'local' && r.id + '.list' === resource);
    if (!rule) return res.sendStatus(404);
    res.type('text/plain').send(ruleBody(rule));
  }, true));
  app.use('/feeds', (req, res) => res.sendStatus(404));
}
module.exports = { registerProfiles };
