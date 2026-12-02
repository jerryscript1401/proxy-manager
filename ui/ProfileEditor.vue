<template>
  <div class="studio">
    <header class="heading">
      <div><router-link to="/files">← 文件</router-link><h1>订阅文件编辑器</h1></div>
      <button type="button" @click="newFile" :disabled="busy">新建文件</button>
    </header>
    <p v-if="message" role="status" :class="{error: failed}">{{ message }}</p>
    <template v-if="loaded">
      <label v-if="files.length" class="file-picker">当前文件
        <select :value="draft.id || ''" @change="switchFile" :disabled="busy">
          <option value="" v-if="!draft.id">新文件</option>
          <option v-for="f in files" :key="f.id" :value="f.id">{{ f.name }}</option>
        </select>
      </label>
      <form @submit.prevent="save">
        <fieldset :disabled="busy">
          <label>文件名称<input v-model="draft.name" maxlength="120" required placeholder="例如：我的日常配置"></label>
          <section>
            <div class="rowhead"><h2>策略组</h2><button type="button" @click="addGroup">添加策略组</button></div>
            <p class="hint" v-if="!sources.length">还没有上游节点。<router-link to="/subs">添加订阅</router-link></p>
            <article v-for="g in draft.groups" :key="g.id">
              <div class="grid">
                <label>组名称<input v-model="g.name" required placeholder="例如：香港节点"></label>
                <label>节点来源<select :value="sourceValue(g)" @change="chooseSource(g, $event)">
                  <option value="" disabled>选择订阅或组合</option>
                  <option v-for="s in sources" :key="sourceValue(s)" :value="sourceValue(s)">{{ s.type === 'collection' ? '组合' : '订阅' }} · {{ s.label }}</option>
                </select></label>
                <label>名称包含任一关键词<input v-model="g.include" placeholder="香港, HK（留空包含全部）"></label>
                <label>名称排除任一关键词<input v-model="g.exclude" placeholder="例如：到期, 剩余流量"></label>
              </div>
              <div class="rowfoot"><span v-if="matches[g.id]" :class="{error: !matches[g.id].count}">
                {{ previewClient }} 匹配 {{ matches[g.id].count }} 个节点<span v-if="matches[g.id].names.length"> · {{ matches[g.id].names.join('、') }}{{ matches[g.id].count > matches[g.id].names.length ? '…' : '' }}</span></span>
                <button type="button" class="quiet" @click="removeGroup(g)" :disabled="draft.groups.length === 1">移除组</button></div>
            </article>
            <div class="preview"><select v-model="previewClient" aria-label="预览客户端" @change="matches = {}">
              <option>Surge</option><option>Mihomo</option>
            </select><button type="button" @click="preview" :disabled="!sources.length">预览匹配节点</button></div>
          </section>
          <section>
            <div class="rowhead"><h2>分流规则</h2><button type="button" @click="addRule">添加规则集</button></div>
            <p class="hint">从上到下匹配。通用规则用于两个客户端，专属规则仅写入选定的客户端配置。</p>
            <article v-for="(r,i) in draft.rules" :key="r.id">
              <div class="grid">
                <label>规则集名称<input v-model="r.name" required placeholder="例如：流媒体"></label>
                <label>适用范围<select v-model="r.scope" @change="resetKind(r)">
                  <option value="common">通用</option><option value="surge">Surge 专属</option><option value="mihomo">Mihomo 专属</option>
                </select></label>
                <label>匹配后使用<select v-model="r.target"><option v-for="p in targets" :key="p.id" :value="p.id">{{ p.name }}</option></select></label>
                <label>规则来源<select v-model="r.source" @change="resetKind(r)"><option value="local">在此编辑</option><option value="remote">外部规则订阅 URL</option></select></label>
                <template v-if="r.source === 'remote'">
                  <label>上游格式<select v-model="r.format"><option v-for="item in allowed(formats, r.scope)" :key="item[0]" :value="item[0]">{{ item[1][0] }}</option></select></label>
                  <label>订阅地址<input v-model="r.url" type="url" required placeholder="https://…"></label>
                </template>
                <template v-else>
                  <label>匹配条件<select v-model="r.kind"><option v-for="item in allowed(kinds, r.scope)" :key="item[0]" :value="item[0]">{{ item[1][0] }}</option></select></label>
                  <label>匹配内容（每行一个）<textarea v-model="r.values" rows="3" required :placeholder="kinds[r.kind]?.[1]"></textarea></label>
                </template>
              </div>
              <div class="actions"><button type="button" @click="move(i,-1)" :disabled="!i">上移</button>
                <button type="button" @click="move(i,1)" :disabled="i === draft.rules.length-1">下移</button>
                <button type="button" class="quiet" @click="draft.rules.splice(i,1)">移除规则集</button></div>
            </article>
            <label>都未匹配时使用<select v-model="draft.fallback"><option v-for="p in targets" :key="p.id" :value="p.id">{{ p.name }}</option></select></label>
          </section>
          <section>
            <h2>客户端订阅链接</h2>
            <p v-if="!publicShares" class="hint">服务器启用 PUBLIC_SHARES=true 后，可在这里为文件签发订阅链接。</p>
            <label class="check"><input type="checkbox" v-model="draft.published" :disabled="!publicShares && !draft.published">启用此文件的订阅链接</label>
            <p class="hint">保存后生效。关闭并保存会撤销此文件及其规则集的链接。</p>
            <div v-if="saved?.links" class="links">
              <div v-for="l in links" :key="l.url"><span>{{ l.name }}</span><button type="button" @click="copy(l.url)">复制链接</button></div>
            </div>
          </section>
          <footer><button type="submit" class="primary">保存文件</button><button v-if="draft.id" type="button" class="quiet" @click="removeFile">删除文件</button>
            <span v-if="dirty" class="hint">有未保存的更改</span></footer>
        </fieldset>
      </form>
    </template>
    <button type="button" v-if="failed" @click="reload" :disabled="busy">重新载入</button>
  </div>
</template>
<script setup>
import { computed, onMounted, onBeforeUnmount, ref, watch } from 'vue';
import { onBeforeRouteLeave } from 'vue-router';

const files = ref([]), sources = ref([]), draft = ref(null), saved = ref(null);
const kinds = ref({}), formats = ref({}), publicShares = ref(false);
const matches = ref({}), previewClient = ref('Surge');
const message = ref(''), failed = ref(false), busy = ref(false), loaded = ref(false);
const baseline = ref('');
const dirty = computed(() => loaded.value && JSON.stringify(draft.value) !== baseline.value);
const targets = computed(() => [...draft.value.groups, {id:'DIRECT',name:'直连 DIRECT'}, {id:'REJECT',name:'拦截 REJECT'}]);
const links = computed(() => {
  const f = saved.value;
  if (!f?.links) return [];
  return [{ name: 'Surge 完整配置', url: f.links.surge }, { name:'Mihomo 完整配置', url: f.links.mihomo },
    ...f.rules.filter(r => f.links.rules[r.id]).map(r => ({name: '规则集 · ' + r.name, url: f.links.rules[r.id]}))];
});
function id() {
  const bytes = crypto.getRandomValues(new Uint8Array(16));
  bytes[6] = (bytes[6] & 15) | 64;
  bytes[8] = (bytes[8] & 63) | 128;
  const hex = [...bytes].map(b => b.toString(16).padStart(2,'0')).join('');
  return [hex.slice(0,8),hex.slice(8,12),hex.slice(12,16),hex.slice(16,20),hex.slice(20)].join('-');
}
function group(name) {
  const s = sources.value[0];
  return {id:id(), name, source:s?.name || '', sourceType:s?.type || 'subscription', include:'', exclude:''};
}
function selectFile(file) {
  saved.value = file || null;
  if (file) {
    const { links, ...data } = file;
    draft.value = JSON.parse(JSON.stringify(data));
  } else {
    const first = group('默认节点');
    draft.value = {name:'', groups:[first], rules:[], fallback:first.id, published:false};
  }
  baseline.value = JSON.stringify(draft.value);
  matches.value = {};
}
function canLeave() { return !dirty.value || window.confirm('放弃未保存的更改？'); }
onBeforeRouteLeave(() => canLeave());
function unloading(e) { if (dirty.value) { e.preventDefault(); e.returnValue = ''; } }
onMounted(() => { window.addEventListener('beforeunload', unloading); load(); });
onBeforeUnmount(() => window.removeEventListener('beforeunload', unloading));
function newFile() { if (canLeave()) { selectFile(null); message.value = ''; } }
function switchFile(e) {
  if (!canLeave()) { e.target.value = draft.value.id || ''; return; }
  selectFile(files.value.find(f => f.id === e.target.value)); message.value = '';
}
async function api(path, method='GET', data) {
  const response = await fetch('/profile-api' + path, {method, headers: {'Content-Type':'application/json'},
    body:data === undefined ? undefined : JSON.stringify(data)});
  if (response.status === 204) return;
  const body = await response.json();
  if (!response.ok) throw Error(body.error || '请求失败');
  return body;
}
async function action(work) {
  if (busy.value) return;
  busy.value=true; message.value=''; failed.value=false;
  try { await work(); } catch (e) { failed.value=true; message.value=e.message || '请求失败'; }
  finally { busy.value=false; }
}
function load() {
  return action(async () => {
    const data=await api('');
    sources.value=data.sources; files.value=data.files; kinds.value=data.conditionTypes;
    formats.value=data.remoteFormats; publicShares.value=data.publicShares;
    selectFile(files.value.find(f=>f.id===draft.value?.id) || files.value[0]); loaded.value=true;
  });
}
function reload() { if(canLeave()) load(); }
function addGroup() { draft.value.groups.push(group('策略组 ' + (draft.value.groups.length + 1))); }
function removeGroup(g) {
  if (draft.value.fallback === g.id || draft.value.rules.some(r => r.target === g.id)) {
    failed.value=true; message.value='请先修改引用这个组的规则或默认策略。'; return;
  }
  draft.value.groups = draft.value.groups.filter(item => item.id !== g.id);
}
function sourceValue(s) { return (s.source || s.type) ? JSON.stringify([s.sourceType || s.type, s.source || s.name]) : ''; }
function chooseSource(g,e) { [g.sourceType,g.source] = JSON.parse(e.target.value); }
function allowed(catalog,scope) { return Object.entries(catalog).filter(([,info]) => ['common',scope].includes(info[info.length-1])); }
function resetKind(r) {
  if (!allowed(kinds.value,r.scope).some(([k]) => k===r.kind)) r.kind='DOMAIN-SUFFIX';
  if (!allowed(formats.value,r.scope).some(([k]) => k===r.format)) r.format='classical-text';
}
function addRule() {
  draft.value.rules.push({id:id(), name:'', scope:'common', target:draft.value.fallback, source:'local',
    kind:'DOMAIN-SUFFIX', values:'', format:'classical-text', url:''});
}
function move(i,n) { const a=draft.value.rules; a.splice(i+n,0,a.splice(i,1)[0]); }
watch(() => draft.value?.groups, () => { matches.value={}; }, {deep:true});
function preview() { return action(async () => {
  const data=await api('/preview/' + previewClient.value.toLowerCase(),'POST',{ ...draft.value,name:draft.value.name || '预览' });
  matches.value=Object.fromEntries(data.map(g=>[g.id,g])); message.value='节点预览已更新';
}); }
function save() { return action(async () => {
  const d=draft.value;
  const f=await api('/files' + (d.id ? '/' + d.id : ''), d.id ? 'PUT' : 'POST',d);
  files.value=[...files.value.filter(item=>item.id!==f.id),f]; selectFile(f); message.value='文件已保存';
}); }
function removeFile() {
  if (!window.confirm('删除此文件并撤销它的所有订阅链接？')) return;
  return action(async () => {
    await api('/files/'+draft.value.id,'DELETE',{revision:draft.value.revision});
    files.value=files.value.filter(f=>f.id!==draft.value.id); selectFile(files.value[0]); message.value='文件已删除';
  });
}
async function copy(url) {
  try { await navigator.clipboard.writeText(url); message.value='链接已复制'; failed.value=false; }
  catch { window.prompt('复制此订阅链接', url); }
}
</script>
<style scoped>
.studio{max-width:880px;margin:0 auto;padding:24px 20px 72px;color:var(--primary-text-color,#233632);font-family:Inter,"PingFang SC",system-ui,sans-serif;font-size:15px}
.heading,.rowhead,footer,.links>div,.preview,.rowfoot,.actions{display:flex;align-items:center;gap:12px}
.heading,.rowhead,.links>div{justify-content:space-between}.heading{margin-bottom:22px}
h1{font-size:clamp(24px,4vw,34px);font-weight:680;margin:8px 0 0}h2{font-size:20px;margin:0}.file-picker{margin-bottom:14px}
section{border-top:1px solid #83968d55;margin-top:22px;padding-top:20px}
article,.links{border:1px solid #83968d55;border-radius:12px;margin:12px 0;padding:16px;background:var(--card-color,transparent)}
.grid{display:grid;gap:12px 18px;grid-template-columns:repeat(2,minmax(0,1fr))}
label{display:grid;gap:6px;font-size:14px;font-weight:550;min-width:0}
fieldset{padding:0;border:0;margin:0;min-width:0}
input:not([type=checkbox]),select,textarea{box-sizing:border-box;width:100%;font:inherit;color:inherit;background:var(--popup-color,#fff);border:1px solid #899c9580;border-radius:6px;padding:9px 10px;min-height:40px}
textarea{resize:vertical}.check{display:flex;align-items:center;gap:8px;margin-top:12px}.check input{width:18px;height:18px}
button{font:inherit;font-weight:550;color:inherit;background:var(--card-color,transparent);border:1px solid #80998f80;border-radius:7px;padding:8px 13px;cursor:pointer}
button:disabled{opacity:.45;cursor:default}button:focus-visible,a:focus-visible{outline:2px solid #438770;outline-offset:2px}
button.primary{background:#246952;color:white;border-color:#246952}.quiet{border:0;background:transparent;color:var(--second-text-color,#536c62)}
.hint,.rowfoot{font-size:13px;color:var(--second-text-color,#536c62);line-height:1.6;margin:8px 0}.error{color:#bb4942}
a{color:var(--primary-color,#246952)}.preview select{width:auto}.rowfoot,.actions{justify-content:flex-end;flex-wrap:wrap;margin-top:10px}.rowfoot span{margin-right:auto;overflow-wrap:anywhere}
.links>div+div{border-top:1px solid #83968d40;margin-top:8px;padding-top:8px}footer{margin-top:16px;flex-wrap:wrap}
@media(max-width:580px){.studio{padding:16px 14px 60px}.grid{grid-template-columns:1fr}article{padding:12px}}
</style>
