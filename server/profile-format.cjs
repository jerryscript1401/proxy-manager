const { isIP } = require('node:net');
const { domainToASCII } = require('node:url');
const YAML = require('yaml');

const conditionTypes = {
  'DOMAIN-SUFFIX': ['域名及子域名', 'example.com', 'common'],
  DOMAIN: ['完整域名', 'api.example.com', 'common'],
  'DOMAIN-KEYWORD': ['域名关键词', 'video', 'common'],
  'IP-CIDR': ['IPv4 网段', '192.0.2.0/24', 'common'],
  'IP-CIDR6': ['IPv6 网段', '2001:db8::/32', 'common'],
  'USER-AGENT': ['User-Agent', 'ExampleApp*', 'surge'],
  'URL-REGEX': ['URL 正则', '^https://example[.]com/', 'surge'],
  NETWORK: ['传输协议', 'udp', 'mihomo'],
  'DST-PORT': ['目标端口', '443', 'mihomo'],
  'IN-NAME': ['入站名称', 'my-listener', 'mihomo'],
};
const remoteFormats = {
  'classical-text': ['通用规则文本', 'common'],
  'surge-domain': ['Surge 域名集', 'surge'],
  'classical-yaml': ['Mihomo 规则 YAML', 'mihomo'],
  'domain-yaml': ['Mihomo 域名 YAML', 'mihomo'],
  'ipcidr-yaml': ['Mihomo 网段 YAML', 'mihomo'],
  'domain-mrs': ['Mihomo 域名 MRS', 'mihomo'],
  'ipcidr-mrs': ['Mihomo 网段 MRS', 'mihomo'],
};
const uuid = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
const reserved = new Set(['DIRECT', 'REJECT', 'REJECT-DROP', 'REJECT-TINYGIF', 'GLOBAL', 'PASS', 'COMPATIBLE', 'PROXY', 'FINAL', 'MATCH']);
class ProfileError extends Error {
  constructor(message, status = 422) { super(message); this.status = status; }
}
function requireValue(valid, message) {
  if (!valid) throw new ProfileError(message);
}
function field(value, label, max = 120, empty = false) {
  requireValue(typeof value === 'string' && value.length <= max && (empty || value.trim()), '请检查' + label);
  return value.trim();
}
function rows(items, max, label) {
  requireValue(Array.isArray(items) && items.length <= max, label + '数量无效');
  const ids = new Set();
  for (const item of items) {
    requireValue(item && uuid.test(item.id) && !ids.has(item.id), label + '标识无效或重复');
    ids.add(item.id);
  }
  return items;
}
function normalizeValue(kind, input) {
  let value = input.trim();
  requireValue(value && value.length <= 512 && !/[,\u0000-\u001f\u007f]/.test(value), '规则值含有不支持的字符');
  if (kind === 'DOMAIN' || kind === 'DOMAIN-SUFFIX') {
    value = domainToASCII(value);
    requireValue(value && value.length <= 253 && value.split('.').every(s => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i.test(s)), '请输入域名，例如 example.com');
  }
  if (kind === 'IP-CIDR' || kind === 'IP-CIDR6') {
    const [address, bits, extra] = value.split('/');
    const ipv4 = kind === 'IP-CIDR';
    requireValue(extra === undefined && isIP(address) === (ipv4 ? 4 : 6) && /^\d{1,3}$/.test(bits) && Number(bits) <= (ipv4 ? 32 : 128), '网段格式不正确');
  }
  if (kind === 'NETWORK') {
    value = value.toUpperCase();
    requireValue(['TCP', 'UDP'].includes(value), '传输协议请选择 TCP 或 UDP');
  }
  if (kind === 'DST-PORT') requireValue(/^\d{1,5}$/.test(value) && +value > 0 && +value <= 65535, '请输入 1 到 65535 之间的端口');
  if (kind === 'URL-REGEX') {
    try { new RegExp(value); } catch { throw new ProfileError('URL 正则表达式无效'); }
  }
  return value;
}
function validateProfile(data, sources) {
  requireValue(data && typeof data === 'object', '缺少配置文件');
  const name = field(data.name, '文件名称');
  const usedNames = new Set();
  const groups = rows(data.groups, 60, '策略组').map(g => {
    const groupName = field(g.name, '策略组名称', 64);
    requireValue(!reserved.has(groupName.toUpperCase()) && !/[\u0000-\u001f\u007f,=#;"'\[\]\\]/.test(groupName) &&
      !groupName.startsWith('//') && !usedNames.has(groupName.toUpperCase()), '策略组名称重复、保留或含有分隔符');
    usedNames.add(groupName.toUpperCase());
    requireValue(sources.some(s => s.type === g.sourceType && s.name === g.source), '请为「' + groupName + '」选择现有订阅源');
    return { id: g.id, name: groupName, sourceType: g.sourceType, source: g.source,
      include: field(g.include ?? '', '包含关键词', 1024, true), exclude: field(g.exclude ?? '', '排除关键词', 1024, true) };
  });
  requireValue(groups.length, '请至少添加一个策略组');
  const targets = new Set(['DIRECT', 'REJECT', ...groups.map(g => g.id)]);
  requireValue(targets.has(data.fallback), '请选择有效的默认策略');
  const rules = rows(data.rules, 150, '规则集').map(r => {
    const name = field(r.name, '规则集名称');
    requireValue(['common', 'surge', 'mihomo'].includes(r.scope) && targets.has(r.target), '请检查「' + name + '」的适用范围和策略');
    const base = { id: r.id, name, scope: r.scope, target: r.target, source: r.source };
    if (r.source === 'remote') {
      const format = Object.hasOwn(remoteFormats, r.format) && remoteFormats[r.format][1];
      requireValue(format && (format === 'common' || format === r.scope), '规则订阅格式与客户端不匹配');
      const url = field(r.url, '规则订阅地址', 4096);
      let parsed;
      try { parsed = new URL(url); } catch {}
      requireValue(parsed && ['https:', 'http:'].includes(parsed.protocol) && !parsed.username && !parsed.password && !/[,\s#]/.test(url), '请输入完整的 HTTP(S) 规则订阅地址');
      return { ...base, format: r.format, url: parsed.href };
    }
    const kind = Object.hasOwn(conditionTypes, r.kind) && conditionTypes[r.kind][2];
    requireValue(r.source === 'local' && kind && (kind === 'common' || kind === r.scope), '规则类型与客户端不匹配');
    const values = field(r.values, '匹配内容', 65536).split(/\r?\n/).map(s => s.trim()).filter(Boolean);
    requireValue(values.length > 0 && values.length <= 2000, '每个规则集可填写 1 到 2000 个值');
    return { ...base, kind: r.kind, values: [...new Set(values.map(v => normalizeValue(r.kind, v)))].join('\n') };
  });
  return { name, groups, rules, fallback: data.fallback };
}

const tokens = text => text.toLocaleLowerCase().split(/[,，\n]/).map(x => x.trim()).filter(Boolean);
function filterNodes(group, names) {
  const include = tokens(group.include);
  const exclude = tokens(group.exclude);
  return names.filter(node => {
    const name = node.name.toLocaleLowerCase();
    return (!include.length || include.some(w => name.includes(w))) && !exclude.some(w => name.includes(w));
  });
}
async function sourceNodes(produce, group, client) {
  let rendered;
  try {
    rendered = await produce({ type: group.sourceType, name: group.source,
      platform: client === 'surge' ? 'Surge' : 'ClashMeta', produceType: 'internal', noFlow: true });
  } catch {
    throw new ProfileError('无法读取订阅源「' + group.source + '」，请检查上游同步状态', 502);
  }
  if (!Array.isArray(rendered)) return [];
  if (client === 'mihomo') return rendered.filter(p => typeof p?.name === 'string').map(p => ({ name: p.name, value: p }));
  // Embedded profiles accept single policy definitions. Module sections such
  // as external WireGuard interfaces need their own configuration context.
  const nodes = [];
  for (const line of rendered) {
    if (typeof line !== 'string' || /[\r\n]/.test(line)) continue;
    const match = /^([^=]+)=(.+)$/.exec(line);
    if (match && !/^\s*wireguard,/i.test(match[2])) nodes.push({ name: match[1].trim(), value: match[2] });
  }
  return nodes;
}
async function groupNodes(profile, client, produce) {
  const cache = new Map();
  const groups = [];
  for (const group of profile.groups) {
    const key = JSON.stringify([group.sourceType, group.source]);
    if (!cache.has(key)) cache.set(key, await sourceNodes(produce, group, client));
    groups.push({ ...group, nodes: filterNodes(group, cache.get(key)) });
  }
  return groups;
}
function ruleBody(rule) {
  return rule.values.split('\n').map(value => rule.kind + ',' + value).join('\n') + '\n';
}
function renderProfile(profile, client, groups, links) {
  const used = new Set([...reserved, ...groups.map(g => g.name.toUpperCase())]);
  const names = new Map();
  const proxies = [];
  const policies = groups.map(group => {
    if (!group.nodes.length) throw new ProfileError('「' + group.name + '」没有匹配的 ' + client + ' 节点');
    const members = group.nodes.map(node => {
      if (names.has(node)) return names.get(node);
      const base = node.name.replace(/[,=#;"'\[\]\\\u0000-\u001f\u007f]/g, ' ').replace(/^\s*\/\//, '').trim() || 'Node';
      let alias = base;
      for (let suffix = 2; used.has(alias.toUpperCase()); suffix++) alias = base + ' (' + suffix + ')';
      names.set(node, alias);
      used.add(alias.toUpperCase());
      proxies.push(client === 'surge' ? alias + ' = ' + node.value : { ...node.value, name: alias });
      return alias;
    });
    return { name: group.name, type: 'select', proxies: members };
  });
  const policy = id => groups.find(g => g.id === id)?.name ?? id;
  const rules = profile.rules.filter(r => r.scope === 'common' || r.scope === client);
  const url = r => r.source === 'remote' ? r.url : links.rules[r.id];
  if (client === 'surge') {
    const lines = rules.map(r => [r.format === 'surge-domain' ? 'DOMAIN-SET' : 'RULE-SET', url(r), policy(r.target)].join(','));
    return ['#!MANAGED-CONFIG ' + links.surge + ' interval=3600', '[General]', 'loglevel = notify', '', '[Proxy]', ...proxies, '',
      '[Proxy Group]', ...policies.map(p => p.name + ' = select, ' + p.proxies.join(', ')), '',
      '[Rule]', ...lines, 'FINAL,' + policy(profile.fallback), ''].join('\n');
  }
  const providers = {};
  for (const rule of rules) {
    const [behavior, format] = (rule.format || 'classical-text').split('-');
    providers[rule.id] = { type: 'http', behavior, format, interval: 3600, url: url(rule) };
  }
  return YAML.stringify({ 'mixed-port': 7890, mode: 'rule', proxies, 'proxy-groups': policies,
    'rule-providers': providers, rules: [...rules.map(r => 'RULE-SET,' + r.id + ',' + policy(r.target)), 'MATCH,' + policy(profile.fallback)] },
    { lineWidth: 0, aliasDuplicateObjects: false });
}
module.exports = { ProfileError, conditionTypes, remoteFormats, validateProfile, groupNodes, renderProfile, ruleBody, uuid };
