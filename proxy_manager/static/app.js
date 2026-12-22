import {language, setLanguage, t, translateError} from "./i18n.js";

const labels = {
  source: {add: "新增訂閱", edit: "編輯訂閱", title: "上游訂閱", description: "加入訂閱網址或貼上節點，管理更新、篩選和命名。"},
  profile: {add: "新增配置", edit: "編輯配置", title: "配置文件", description: "選擇上游訂閱，編排策略組與路由規則，同時生成 Surge 和 Mihomo 配置。"},
  ruleset: {add: "新增規則集", edit: "編輯規則集", title: "規則集", description: "維護可重複使用的規則。規則集可加入配置，也能單獨提供訂閱連結。"},
};
const scopes = [["common", "通用"], ["surge", "Surge 專屬"], ["mihomo", "Mihomo 專屬"]];
const commonTypes = ["DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-KEYWORD", "IP-CIDR", "IP-CIDR6", "GEOIP", "PROCESS-NAME"];
const blankFilters = () => ({include: [], exclude: [], prefix: "", suffix: ""});
const blankRule = () => ({scope: "common", match: "DOMAIN,"});
const targets = [["surge", "Surge"], ["mihomo", "Mihomo"]];
const uaPresets = [
  ["", "預設"],
  ["Clash/1.18.0", "Clash"],
  ["clash-verge/v2.5.2", "Clash Verge Rev"],
  ["FlClash/v0.8.96", "FlClash"],
  ["custom", "自訂"],
];
const main = document.querySelector("#main");
const workspace = document.querySelector("#workspace");
const loginPage = document.querySelector("#login");
const loginForm = document.querySelector("#login-form");
const notice = document.querySelector("#notice");
let section = "source";
let documents = [];
let noticeTimer;
let currentView = showList;

function translatePage() {
  document.documentElement.lang = language;
  document.querySelector("#login-error").textContent = "";
  for (const node of document.querySelectorAll("[data-i18n]")) node.textContent = t(node.dataset.i18n);
  const nav = document.querySelector("nav");
  nav.setAttribute("aria-label", t("工作區"));
  for (const select of document.querySelectorAll(".language-select")) {
    select.setAttribute("aria-label", t("介面語言"));
    select.value = language;
  }
}

for (const control of document.querySelectorAll(".language-select")) {
  control.addEventListener("change", () => {
    setLanguage(control.value);
    translatePage();
    report("");
    if (!workspace.hidden) currentView();
  });
}
translatePage();
void api("/version").then(({version}) => {
  for (const label of document.querySelectorAll("[data-version]")) {
    label.textContent = version;
    label.hidden = false;
  }
}).catch(() => {});

function element(tag, attributes = {}, ...children) {
  const node = document.createElement(tag);
  for (const [key, value] of Object.entries(attributes)) {
    if (key === "class") node.className = value;
    else if (key in node && key !== "role") node[key] = value;
    else node.setAttribute(key, value);
  }
  node.append(...children.flat().filter(child => child !== null && child !== undefined));
  return node;
}

const div = (name, ...children) => element("div", {class: name}, ...children);
const p = (text, name) => element("p", {class: name || ""}, text);
let nextField = 0;
function field(label, control, hint) {
  const id = "field-" + ++nextField;
  control.setAttribute("aria-labelledby", id);
  if (hint) control.setAttribute("aria-describedby", id + "-hint");
  return element("label", {}, element("span", {id}, label), control,
    hint ? element("small", {id: id + "-hint"}, hint) : null);
}
const button = (text, action, style = "") => {
  const node = element("button", {type: "button", class: style}, text);
  node.addEventListener("click", action);
  return node;
};
const input = (value, options = {}) => element("input", {value, ...options});
const textBox = (value, options = {}) => element("textarea", {value, ...options});
const strings = values => values.map(value => [value, value]);
const splitLines = value => value.split("\n").map(line => line.trim()).filter(Boolean);

function select(options, value) {
  const node = element("select", {}, options.map(([key, text]) => element("option", {value: key}, text)));
  node.value = value;
  return node;
}

function checkbox(label, value) {
  const control = input("", {type: "checkbox", checked: value});
  return [element("label", {}, control, label), control];
}

function checklist(title, options, values) {
  const entries = options.map(doc => [doc.id, ...checkbox(doc.spec.name, values.includes(doc.id))]);
  if (!entries.length) return {node: p(t("沒有可選項目。")), values: () => []};
  return {
    node: element("fieldset", {}, element("legend", {}, title), div("checklist", entries.map(([, label]) => label))),
    values: () => entries.filter(([, , control]) => control.checked).map(([id]) => id),
  };
}

function report(message) {
  notice.textContent = message;
  notice.hidden = !message;
  clearTimeout(noticeTimer);
  if (message) noticeTimer = setTimeout(() => { notice.hidden = true; }, 6000);
}

async function api(path, method = "GET", payload) {
  const response = await fetch("/api" + path, {
    method, headers: { "X-Proxy-Manager": "1", ...(payload === undefined ? {} : {"Content-Type": "application/json"}) },
    body: payload === undefined || payload instanceof Blob ? payload : JSON.stringify(payload),
  });
  if (!response.ok) {
    if (response.status === 401 && path !== "/login") showLogin();
    const data = await response.json().catch(() => ({}));
    const error = new Error(typeof data.detail === "string" ? translateError(data.detail) : t("操作失敗，請稍後再試。"));
    error.status = response.status;
    throw error;
  }
  return response.status === 204 ? null : response.json();
}

async function busy(control, action, onError = error => report(error.message)) {
  control.disabled = true;
  try {
    await action();
  } catch (error) {
    onError(error);
  } finally {
    control.disabled = false;
  }
}

function showLogin() {
  workspace.hidden = true;
  loginPage.hidden = false;
  loginForm.elements.password.value = "";
  main.replaceChildren();
  documents = [];
}

async function load() {
  documents = await api("/documents");
  loginPage.hidden = true;
  workspace.hidden = false;
}

loginForm.addEventListener("submit", event => {
  event.preventDefault();
  const errorLabel = document.querySelector("#login-error");
  errorLabel.textContent = "";
  void busy(loginForm.querySelector("button"), async () => {
    await api("/login", "POST", Object.fromEntries(new FormData(loginForm)));
    loginForm.elements.password.value = "";
    await load();
    showList();
  }, error => { errorLabel.textContent = error.message; });
});

document.querySelector("#logout").addEventListener("click", event => {
  void busy(event.currentTarget, async () => { await api("/logout", "POST"); showLogin(); });
});

for (const tab of document.querySelectorAll("nav button")) {
  tab.addEventListener("click", () => { section = tab.dataset.kind; showList(); });
}

function showList() {
  currentView = showList;
  for (const tab of document.querySelectorAll("nav button")) {
    if (tab.dataset.kind === section) tab.setAttribute("aria-current", "page");
    else tab.removeAttribute("aria-current");
  }
  const {title, description, add} = labels[section];
  const rows = documents.filter(doc => doc.kind === section);
  const empty = {source: "加入第一個上游訂閱，便可在配置中使用它的節點。",
    profile: "建立第一份配置並加入策略組和路由規則。", ruleset: "新增規則集，集中管理會重複使用的規則。"};
  main.replaceChildren(
    div("heading", div("", element("h1", {}, t(title)), p(t(description))), button(t(add), () => edit(), "primary")),
    ...(section === "profile" ? [backupPanel()] : []),
    div("stack", rows.length ? rows.map(documentCard) : div("panel empty", p(t(empty[section])))),
  );
}

function backupPanel() {
  const file = input("", {type: "file", accept: ".json,application/json"});
  const restore = button(t("恢復備份"), async event => {
    await busy(event.currentTarget, async () => {
      const result = await api("/backup", "POST", file.files[0]);
      await load();
      showList();
      report(t("已恢復 {restored} 項，跳過 {skipped} 項相同的項目。", result));
    });
  });
  restore.disabled = true;
  file.addEventListener("change", () => { restore.disabled = !file.files.length; });
  return div("panel backup", element("h2", {}, t("備份與恢復")),
    p(t("備份含有訂閱網址和節點憑證，請妥善保存。")),
    div("toolbar", element("a", {href: "/api/backup", download: "proxy-manager-backup.json"}, t("匯出備份"))),
    div("toolbar", field(t("選擇備份檔案"), file), restore));
}

function subtitle(doc) {
  if (doc.kind === "ruleset") {
    if (doc.spec.reference) return t("從 URL 引用 · 由客戶端更新");
    if (doc.spec.auto_merge && !doc.refreshed_at) return t("盡量合併本地規則") + " · " + t("從 URL 引用 · 由客戶端更新");
    const count = t("{count} 條規則", {count: doc.rule_count});
    const updated = doc.refreshed_at ? t("更新於 {date}", {date: new Date(doc.refreshed_at).toLocaleString(language)}) : t("等待首次更新");
    return doc.spec.url || doc.spec.paired_import ? `${count} · ${updated}` : count;
  }
  if (doc.kind === "profile") {
    const sources = new Set(doc.spec.sources);
    for (const group of doc.spec.groups) {
      if (group.include_nodes === false) continue;
      for (const id of group.sources ?? []) sources.add(id);
    }
    return t("{sources} 個上游 · {groups} 個策略組 · {routes} 條路由", {
      sources: sources.size, groups: doc.spec.groups.length, routes: doc.spec.routes.length,
    });
  }
  const updated = doc.refreshed_at ? t("更新於 {date}", {date: new Date(doc.refreshed_at).toLocaleString(language)}) : t("等待首次更新");
  return t("{count} 個節點 · {updated}", {count: doc.node_count, updated});
}

async function duplicateProfile(doc, control) {
  await busy(control, async () => {
    const names = new Set(documents.filter(item => item.kind === "profile").map(item => item.spec.name));
    let name, number = 1;
    do {
      const suffix = ` (${t("副本")}${number > 1 ? ` ${number}` : ""})`;
      // The edit field has a 100 UTF-16 code unit limit. Keep characters intact.
      const prefix = doc.spec.name.slice(0, 100 - suffix.length).replace(/[\uD800-\uDBFF]$/, "").trimEnd();
      name = prefix + suffix;
      number++;
    } while (names.has(name));
    const {id} = await api("/documents/profile", "POST", {...doc.spec, name});
    await load();
    const copy = documents.find(item => item.id === id);
    if (control.isConnected && copy) edit(copy);
    report(t("已複製配置"));
  });
}

function documentCard(doc) {
  const actions = div("toolbar", button(t("編輯"), () => edit(doc)),
    doc.kind === "profile" ? button(t("複製配置"), event => duplicateProfile(doc, event.currentTarget)) : null,
    doc.spec.reference ? null : button(t("預覽與連結"), () => exportsPanel(doc)));
  if (doc.kind === "source" || (doc.kind === "ruleset" && (doc.spec.url || doc.spec.paired_import))) actions.append(button(t("刷新"), async event => {
    await busy(event.currentTarget, async () => {
      const {problem} = await api(`/documents/${doc.id}/refresh`, "POST");
      await load();
      showList();
      report(problem ? translateError(problem) : t(doc.kind === "ruleset" ? "規則集已刷新" : "訂閱已刷新"));
    });
  }));
  return element("article", {class: "panel item"},
    div("row", div("", element("h2", {}, doc.spec.name), p(subtitle(doc))), actions),
    doc.problem ? p(translateError(doc.problem), "error") : null);
}

function filtersPart(spec, allowRename) {
  const include = textBox(spec.include.join("\n"), {placeholder: t("*香港*")});
  const exclude = textBox(spec.exclude.join("\n"), {placeholder: t("*到期*")});
  const prefix = input(spec.prefix, {maxLength: 100});
  const suffix = input(spec.suffix, {maxLength: 100});
  const node = element("details", {}, element("summary", {}, allowRename ? t("節點篩選與命名") : t("按節點名稱篩選")),
    div("stack", p(t("每行一個萬用字元樣式。* 匹配任意文字，? 匹配單一字元。留空會保留全部節點。")),
      div("fields", field(t("保留名稱"), include), field(t("排除名稱"), exclude)),
      allowRename ? div("fields", field(t("加上前綴"), prefix), field(t("加上後綴"), suffix)) : null));
  node.open = Boolean(spec.include.length || spec.exclude.length || spec.prefix || spec.suffix);
  return {node, value: () => ({include: splitLines(include.value), exclude: splitLines(exclude.value), prefix: prefix.value, suffix: suffix.value})};
}

function sourceEditor(spec = {name: "", url: "", text: "", refresh_minutes: 60, user_agent: "", filters: blankFilters()}) {
  const mode = select([["url", t("訂閱網址")], ["text", t("貼上節點")]], spec.text ? "text" : "url");
  const url = input(spec.url, {type: "url", maxLength: 4096, placeholder: "https://…"});
  const text = textBox(spec.text, {class: "code", rows: 8, placeholder: t("Mihomo YAML、Surge 節點、URI 或 Base64")});
  const interval = input(spec.refresh_minutes, {type: "number", min: 0, max: 10080, required: true});
  const initialAgent = spec.user_agent === "proxy-manager/1.0" ? "" : spec.user_agent;
  const preset = uaPresets.find(([value]) => value !== "custom" && value === initialAgent);
  const agentMode = select(uaPresets.map(([value, label]) => [value, t(label)]), preset ? preset[0] : "custom");
  const agent = input(preset ? "" : initialAgent, {maxLength: 300, required: true, placeholder: "ExampleClient/1.0"});
  const custom = field(t("自訂 User-Agent"), agent);
  const updateAgent = () => { custom.hidden = agent.disabled = agentMode.value !== "custom" || mode.value !== "url"; };
  agentMode.addEventListener("change", updateAgent);
  const remote = div("stack", field(t("訂閱網址"), url),
    div("fields", field(t("刷新間隔（分鐘）"), interval, t("至少 5 分鐘，填 0 關閉自動刷新。")), field("User-Agent", agentMode)), custom);
  const pasted = field(t("節點內容"), text);
  const filters = filtersPart(spec.filters, true);
  const [flagLabel, removeFlags] = checkbox(t("移除國家或地區旗幟"), spec.remove_flags ?? false);
  const [addFlagLabel, addFlags] = checkbox(t("自動加入國家或地區旗幟"), spec.add_flags ?? false);
  const flagOverrides = repeat(spec.flag_overrides ?? [], rule => {
    const pattern = input(rule.pattern, {required: true, maxLength: 300, placeholder: "*香港*", spellcheck: false});
    const region = input(rule.region, {required: true, maxLength: 2, placeholder: "HK", spellcheck: false});
    return {
      node: div("fields", field(t("名稱萬用字元"), pattern), field(t("兩位國家或地區代碼"), region)),
      value: () => ({pattern: pattern.value, region: region.value.trim().toUpperCase()}),
    };
  }, t("新增旗幟對應"), () => ({pattern: "", region: ""}));
  const customFlags = element("details", {open: Boolean(spec.flag_overrides?.length)},
    element("summary", {}, t("自訂旗幟對應")),
    div("stack", p(t("可用 * 和 ? 匹配去除旗幟後的原名。自訂對應由上至下比對，優先於自動辨識。")), flagOverrides.node));
  const replacements = repeat(spec.name_replacements ?? [], rule => {
    const pattern = input(rule.pattern, {required: true, maxLength: 300, placeholder: "^(香港.*)$", spellcheck: false});
    const replacement = input(rule.replacement, {maxLength: 300, placeholder: "🇭🇰 $1", spellcheck: false});
    return {
      node: div("fields", field(t("正規表達式"), pattern), field(t("替換文字"), replacement)),
      value: () => ({pattern: pattern.value, replacement: replacement.value}),
    };
  }, t("新增替換規則"), () => ({pattern: "", replacement: ""}));
  const rename = element("details", {open: removeFlags.checked || addFlags.checked || Boolean(spec.name_replacements?.length)},
    element("summary", {}, t("批次重新命名")),
    div("stack", div("checklist", flagLabel, addFlagLabel), p(t("本操作仅将Emoji旗帜进行替换以便于显示,不包含任何政治意味")),
      customFlags,
      p(t("先移除旗幟，再由上至下套用替換。替換文字可填入 Emoji，並用 $1 引用第一個捕獲組。")),
      replacements.node));
  const update = () => {
    remote.hidden = url.disabled = mode.value !== "url";
    pasted.hidden = text.disabled = mode.value !== "text";
    url.required = !url.disabled;
    text.required = !text.disabled;
    updateAgent();
  };
  mode.addEventListener("change", update);
  update();
  return {
    node: div("panel", field(t("來源"), mode), remote, pasted, filters.node, rename),
    value: () => ({url: url.disabled ? "" : url.value.trim(), text: text.disabled ? "" : text.value,
      refresh_minutes: Number(interval.value), user_agent: agentMode.value === "custom" ? agent.value : agentMode.value,
      filters: filters.value(), remove_flags: removeFlags.checked, add_flags: addFlags.checked,
      flag_overrides: flagOverrides.values(), name_replacements: replacements.values()}),
  };
}

function rulePart(spec) {
  const scope = select(scopes.map(([value, label]) => [value, t(label)]), spec.scope);
  const split = spec.match.indexOf(",");
  const type = select(strings(commonTypes), spec.match.slice(0, split));
  if (!type.value) type.value = commonTypes[0];
  const operand = input(spec.match.slice(split + 1), {placeholder: "example.com"});
  const native = input(spec.scope === "common" ? "" : spec.match, {maxLength: 1000, placeholder: t("類型,匹配條件")});
  const basic = div("fields", field(t("類型"), type), field(t("匹配條件"), operand));
  const advanced = field(t("專屬規則"), native, t("填寫匹配部分，策略在配置中選擇。"));
  const display = () => {
    basic.hidden = scope.value !== "common";
    advanced.hidden = !basic.hidden;
  };
  scope.addEventListener("change", display);
  display();
  return {
    node: div("stack", field(t("適用客戶端"), scope), basic, advanced),
    value: () => ({scope: scope.value, match: scope.value === "common" ? `${type.value},${operand.value.trim()}` : native.value.trim()}),
  };
}

function repeat(list, factory, addedText, fallback, onChange = () => {}) {
  const content = div("stack");
  const rows = [];
  function refresh() {
    content.replaceChildren(...(rows.length ? rows.map(row => row.node) : [p(t("尚未新增。"))]));
    rows.forEach((row, index) => {
      row.up.disabled = index === 0;
      row.down.disabled = index === rows.length - 1;
    });
    onChange();
  }
  function add(value) {
    const part = factory(value);
    const row = {part};
    const move = delta => {
      const index = rows.indexOf(row);
      const other = index + delta;
      if (other < 0 || other >= rows.length) return;
      [rows[index], rows[other]] = [rows[other], rows[index]];
      refresh();
    };
    row.up = button(t("上移"), () => move(-1));
    row.down = button(t("下移"), () => move(1));
    row.node = element("article", {class: "editor-row"}, part.node,
      div("row", row.up, row.down, button(t("移除"), () => { rows.splice(rows.indexOf(row), 1); refresh(); }, "danger")));
    rows.push(row);
  }
  for (const value of list) add(value);
  refresh();
  return {
    node: div("stack", content, div("toolbar", button(addedText, () => { add(fallback()); refresh(); }))),
    add: values => { values.forEach(add); refresh(); },
    parts: () => rows.map(row => row.part),
    values: () => rows.map(row => row.part.value()),
  };
}

function rulesetEditor(spec = {rules: []}) {
  const initialMode = spec.auto_merge ? "auto" : spec.reference ? "reference" : spec.url || spec.paired_import ? "remote" : "manual";
  const mode = select([["manual", t("手動維護")], ["remote", t("從 URL 匯入")], ["reference", t("從 URL 引用")],
    ["auto", t("盡量合併本地規則")]], initialMode);
  const url = input(spec.url || "", {type: "url", placeholder: "https://raw.githubusercontent.com/…", maxLength: 4096});
  const legacyMihomo = spec.url && !spec.import_format;
  const format = select([["auto", t("自動辨識")], ["mihomo", "Mihomo"], ["surge", "Surge"]],
    spec.import_format ?? (legacyMihomo ? "mihomo" : "auto"));
  const interval = input(spec.refresh_minutes ?? 60, {type: "number", min: 0, max: 10080, required: true});
  const rules = repeat(spec.rules ?? [], rulePart, t("新增規則"), blankRule);
  const scope = select(scopes.map(([value, label]) => [value, t(label)]), "common");
  const pasted = textBox("", {class: "code", placeholder: "DOMAIN-SUFFIX,example.com\nIP-CIDR,203.0.113.0/24"});
  const batch = element("details", {}, element("summary", {}, t("批次貼上")),
    div("stack", field(t("適用客戶端"), scope), field(t("每行一條匹配規則"), pasted),
      div("toolbar", button(t("加入列表"), () => {
        const lines = splitLines(pasted.value).filter(line => !line.startsWith("#") && !line.startsWith("//"));
        const bad = lines.find(line => {
          const [type, operand, ...extra] = line.split(",");
          return !operand?.trim() || (scope.value === "common" && (!commonTypes.includes(type) || extra.length > 0));
        });
        if (bad) { report(t("請檢查規則類型與匹配條件")); return; }
        rules.add(lines.map(match => ({scope: scope.value, match})));
        pasted.value = "";
      }))));
  const manual = element("fieldset", {class: "stack rule-source"}, rules.node, batch);
  const remote = element("fieldset", {class: "stack rule-source"},
    field(t("規則集網址"), url, t("伺服器定時拉取並將規則寫入配置，客戶端只更新配置訂閱。")),
    div("fields", field(t("匯入格式"), format),
      field(t("刷新間隔（分鐘）"), interval, t("填 0 只手動刷新，或輸入至少 5 分鐘。"))));
  const [pairLabel, paired] = checkbox(t("同時匯入 Mihomo 和 Surge"), Boolean(spec.paired_import));
  const ref = spec.reference || spec.paired_import || {};
  const addressOptions = {type: "url", required: true, maxLength: 4096};
  const mihomo = input(ref.mihomo_url || "", addressOptions);
  const surge = input(ref.surge_url || "", addressOptions);
  const behavior = select(strings(["classical", "domain", "ipcidr"]), ref.behavior ?? "classical");
  const providerFormat = select(strings(["yaml", "text", "mrs"]), ref.format ?? "yaml");
  const pairInterval = input(ref.refresh_minutes ?? 1440, {type: "number", min: 5, max: 10080, required: true});
  const intervalLabel = element("span");
  const pairDescription = p("");
  const pairFields = element("fieldset", {class: "stack rule-source"}, pairDescription,
    field(t("Clash / Mihomo 規則集網址"), mihomo), field(t("Surge 規則集網址"), surge),
    div("fields", field(t("Mihomo 規則類型"), behavior), field(t("Mihomo 檔案格式"), providerFormat),
      field(intervalLabel, pairInterval)));
  function display() {
    const references = mode.value === "reference";
    const automatic = mode.value === "auto";
    const importing = mode.value === "remote";
    manual.hidden = manual.disabled = mode.value !== "manual";
    pairLabel.hidden = !importing;
    remote.hidden = remote.disabled = !importing || paired.checked;
    pairFields.hidden = pairFields.disabled = !references && !automatic && !(importing && paired.checked);
    pairDescription.textContent = t(automatic ? "伺服器分別嘗試匯入，無法合併的客戶端會使用原網址。"
      : references ? "網址會寫入生成的配置，規則集由客戶端下載和更新。"
      : "伺服器分別下載兩份規則，依客戶端寫入配置。");
    intervalLabel.textContent = t(references ? "客戶端更新間隔（分鐘）" : "刷新間隔（分鐘）");
    const mrs = providerFormat.querySelector('option[value="mrs"]');
    mrs.disabled = !(references || automatic) || behavior.value === "classical";
    if (mrs.disabled && providerFormat.value === "mrs") providerFormat.value = "yaml";
  }
  url.required = true;
  display();
  mode.addEventListener("change", display);
  paired.addEventListener("change", display);
  behavior.addEventListener("change", display);
  return {
    node: div("panel stack", element("h2", {}, t("規則")), field(t("規則集來源"), mode), pairLabel, remote, manual, pairFields),
    value: () => {
      if (mode.value === "manual") return {rules: rules.values()};
      if (mode.value === "reference" || mode.value === "auto" || paired.checked) return {
        ...(mode.value === "auto" ? {auto_merge: true} : {}),
        [mode.value === "reference" ? "reference" : "paired_import"]: {
        mihomo_url: mihomo.value.trim(), surge_url: surge.value.trim(), behavior: behavior.value,
        format: providerFormat.value, refresh_minutes: Number(pairInterval.value),
      }};
      const address = url.value.trim();
      const parser = legacyMihomo && address === spec.url && format.value === "mihomo"
        ? {behavior: spec.behavior ?? "classical"}
        : {import_format: format.value};
      return {url: address, ...parser, refresh_minutes: Number(interval.value), rules: []};
    },
  };
}

function nodeOrderEditor(spec) {
  const sortPatterns = textBox((spec.sort_patterns || []).join("\n"),
    {class: "code", rows: 4, maxLength: 9029, placeholder: "(?i)香港|Hong Kong|HK\n(?i)新加坡|Singapore|SG"});
  const [sortLabel, sort] = checkbox(t("按節點名稱排序"), spec.sort);
  const options = spec.duplicate_nodes || {};
  const [enabledLabel, enabled] = checkbox(t("自訂重名處理"), Boolean(spec.duplicate_nodes));
  const action = select([["rename", t("重新命名")], ["delete", t("刪除重複項")]], options.action || "rename");
  const fields = input((options.fields || ["name"]).join(", "), {maxLength: 1010});
  const position = select([["prefix", t("放在名稱前面")], ["suffix", t("放在名稱後面")]], options.position || "suffix");
  const digits = input((options.digits || [..."0123456789"]).join(" "), {maxLength: 89, required: true});
  const separator = input(options.separator ?? "-", {maxLength: 20});
  const number = p("");
  const numbering = element("fieldset", {class: "stack rule-source"},
    div("fields", field(t("編號位置"), position), field(t("數字符號（以空格分隔）"), digits),
      field(t("編號分隔符"), separator)), number);
  const settings = element("fieldset", {class: "stack rule-source"},
    div("fields", field(t("處理方式"), action), field(t("去重欄位"), fields, t("用逗號分隔，例如 name 或 server, port。可用巢狀路徑。"))), numbering);
  function display() {
    settings.hidden = settings.disabled = !enabled.checked;
    numbering.hidden = numbering.disabled = action.value !== "rename";
    const digit = digits.value.trim().split(/\s+/)[2] || "2";
    const sample = position.value === "prefix" ? digit + separator.value + "Node" : "Node" + separator.value + digit;
    number.textContent = t("命名預覽：{name}", {name: sample});
  }
  for (const control of [enabled, action, position, digits, separator]) control.addEventListener("input", display);
  display();
  return {
    node: div("panel stack", element("h2", {}, t("節點排序與重名處理")),
      field(t("正則排序"), sortPatterns, t("每行一條，按首次命中的順序排列，未命中的排在最後。")),
      sortLabel, enabledLabel, settings),
    value: () => ({sort: sort.checked, sort_patterns: splitLines(sortPatterns.value),
      duplicate_nodes: enabled.checked ? {
        action: action.value, fields: fields.value.split(",").map(value => value.trim()).filter(Boolean),
        ...(action.value === "rename" ? {
          position: position.value, digits: digits.value.trim().split(/\s+/), separator: separator.value,
        } : {}),
      } : null}),
  };
}

function profileEditor(spec = {sources: [], groups: [], routes: [], fallback: "DIRECT", sort: false}) {
  const sourceDocs = documents.filter(doc => doc.kind === "source");
  const ruleDocs = documents.filter(doc => doc.kind === "ruleset");
  const sources = checklist(t("預設上游訂閱"), sourceDocs, spec.sources);
  const ordering = nodeOrderEditor(spec);
  const fallback = select([], "");
  let nextGroupKey = spec.groups.length;
  const groupNames = new Map(spec.groups.map((group, index) => [String(index), group.name]));
  const initialKeys = new Map([...groupNames].map(([key, name]) => [name, key]));
  const policyOptions = () => strings(["DIRECT", "REJECT", ...groups.parts().map(group => group.name.value.trim()).filter(Boolean)]);
  let routes;
  function updatePolicies() {
    const groupParts = groups.parts();
    const groupChoices = groupParts.flatMap(({key, name, mode}) => {
      const label = name.value.trim();
      if (!label) return [];
      groupNames.set(key, label);
      return [{id: key, spec: {name: label}, mode: mode.value}];
    });
    for (const group of groupParts) group.updateMemberChoices(groupChoices);
    const options = policyOptions();
    for (const control of [fallback, ...(routes ? routes.parts().map(route => route.policy) : [])]) {
      const old = control.value;
      const choices = [...options];
      if (old && !options.some(([key]) => key === old)) choices.push([old, old + t("（已移除）")]);
      control.replaceChildren(...choices.map(([value, text]) => element("option", {value}, text)));
      control.value = old || "DIRECT";
    }
  }
  const groups = repeat(spec.groups.map((group, index) => ({...group, key: String(index)})), group => {
    const name = input(group.name, {maxLength: 100, required: true});
    const modes = [["select", t("手動選擇")], ["url-test", t("自動測速")],
      ["smart", t("智慧")], ["load-balance", t("負載平衡")], ["relay", t("中繼跳板")]];
    if (group.mode === "fallback") modes.push(["fallback", t("故障轉移")]);
    const mode = select(modes, group.mode);
    // Keep existing providers until the user explicitly removes them. New groups
    // get nodes from upstream subscriptions; routing rules are configured separately.
    const [clearMihomoLabel, clearMihomo] = checkbox(t("儲存時移除 Mihomo 舊引用"), false);
    const [clearSurgeLabel, clearSurge] = checkbox(t("儲存時移除 Surge 舊引用"), false);
    const externals = group.mihomo_provider || group.surge_policy_path
      ? element("fieldset", {}, element("legend", {}, t("舊版外部代理引用")),
        div("stack",
          p(t("舊引用僅提供代理節點，不是分流規則。請改用上游訂閱與路由規則。未勾選的引用會保留；移除前請確認策略組有其他成員，否則空組將使用 DIRECT。")),
          group.mihomo_provider ? clearMihomoLabel : null,
          group.surge_policy_path ? clearSurgeLabel : null))
      : null;
    const interval = input(group.interval, {type: "number", min: 30, max: 86400, required: true});
    const [directLabel, direct] = checkbox(t("加入 DIRECT"), group.direct);
    const [rejectLabel, reject] = checkbox(t("加入 REJECT"), group.reject ?? false);
    const builtinOptions = div("checklist", directLabel, rejectLabel);
    const [includeNodesLabel, includeNodes] = checkbox(t("直接加入上游節點"), group.include_nodes ?? true);
    const subset = checklist(t("指定上游（留空使用配置預設）"), sourceDocs, group.sources);
    const filters = filtersPart(group.filters, false);
    const relay = select([], "");
    const relayField = field(t("經由中繼跳板"), relay, t("第一跳只套用於此組直接加入的節點。"));
    let relayKey = initialKeys.get(group.relay_group) ?? "";
    relay.addEventListener("change", () => { relayKey = relay.value; });
    const nodeOptions = div("stack", subset.node, filters.node, relayField);
    const memberPicker = div("stack");
    const initialMembers = (group.member_groups ?? []).map(name => initialKeys.get(name));
    let memberGroups;
    function updateMemberChoices(allChoices) {
      const selected = memberGroups?.values() ?? initialMembers;
      const choices = allChoices.filter(choice => choice.id !== group.key);
      for (const key of selected) {
        if (!choices.some(choice => choice.id === key)) {
          choices.push({id: key, spec: {name: groupNames.get(key) + t("（已移除）")}});
        }
      }
      memberGroups = checklist(t("加入子策略組"), choices, selected);
      memberPicker.replaceChildren(memberGroups.node);

      const relays = [["", t("不使用跳板")],
        ...choices.filter(choice => choice.mode === "relay").map(choice => [choice.id, choice.spec.name])];
      if (relayKey && !relays.some(([id]) => id === relayKey)) {
        relays.push([relayKey, groupNames.get(relayKey) + t("（已移除）")]);
      }
      relay.replaceChildren(...relays.map(([value, text]) => element("option", {value}, text)));
      relay.value = relayKey;
    }
    const healthLabel = element("span");
    const healthCheck = field(healthLabel, interval);
    const smartHint = p(t("Surge 使用 Smart，Clash / Mihomo 使用自動測速。智慧組使用代理節點，請清除已選的子策略組。"));
    const relayHint = p(t("此組可作為其他策略組的第一跳。"));
    const display = () => {
      const smart = mode.value === "smart";
      const isRelay = mode.value === "relay";
      healthCheck.hidden = mode.value === "select" || isRelay;
      healthLabel.textContent = t(smart ? "Clash / Mihomo 測速間隔（秒）" : "測速間隔（秒）");
      builtinOptions.hidden = mode.value !== "select";
      memberPicker.hidden = smart && !(memberGroups?.values() ?? initialMembers).length;
      nodeOptions.hidden = !includeNodes.checked;
      relayField.hidden = isRelay || nodeOptions.hidden;
      relayHint.hidden = !isRelay;
      smartHint.hidden = !smart;
    };
    display();
    mode.addEventListener("change", () => {
      display();
      updatePolicies();
    });
    includeNodes.addEventListener("change", display);
    memberPicker.addEventListener("change", display);
    name.addEventListener("input", updatePolicies);
    return {
      key: group.key, name, mode, updateMemberChoices,
      node: div("stack", div("fields", field(t("策略組名稱"), name), field(t("選擇方式"), mode), healthCheck),
        relayHint, smartHint, memberPicker, includeNodesLabel, nodeOptions, builtinOptions, externals),
      value: () => ({name: name.value.trim(), mode: mode.value, sources: subset.values(),
        include_nodes: includeNodes.checked, member_groups: memberGroups.values().map(key => groupNames.get(key)),
        relay_group: relayField.hidden ? null : groupNames.get(relayKey) ?? null,
        direct: direct.checked, reject: reject.checked, interval: Number(interval.value), filters: filters.value(),
        mihomo_provider: clearMihomo.checked ? "" : group.mihomo_provider || "",
         surge_policy_path: clearSurge.checked ? "" : group.surge_policy_path || "",
         provider_interval: group.provider_interval ?? 3600}),
    };
  }, t("新增策略組"), () => ({key: String(nextGroupKey++), name: "", mode: "select", sources: [],
    direct: true, interval: 300, filters: blankFilters()}), () => {
    if (routes) updatePolicies();
  });
  routes = repeat(spec.routes, route => {
    const mode = select([["rule", t("單條規則")], ["ruleset", t("引用規則集")]], route.rule === null ? "ruleset" : "rule");
    const rule = rulePart(route.rule || blankRule());
    const ruleset = select([["", t("選擇規則集")], ...ruleDocs.map(doc => [doc.id, doc.spec.name])], route.ruleset || "");
    const rawPolicy = policyOptions();
    if (!rawPolicy.some(([key]) => key === route.policy)) rawPolicy.push([route.policy, route.policy + t("（已移除）")]);
    const policy = select(rawPolicy, route.policy);
    const [noResolveLabel, noResolve] = checkbox(t("IP 類規則不觸發 DNS 解析"), route.no_resolve);
    const reference = field(t("規則集"), ruleset);
    const display = () => {
      rule.node.hidden = mode.value !== "rule";
      reference.hidden = !rule.node.hidden;
      ruleset.required = !reference.hidden;
      ruleset.disabled = reference.hidden;
    };
    display();
    mode.addEventListener("change", display);
    return {
      node: div("stack", div("fields", field(t("路由來源"), mode), field(t("套用策略"), policy)), rule.node, reference, noResolveLabel),
      value: () => ({
        rule: mode.value === "rule" ? rule.value() : null,
        ruleset: mode.value === "ruleset" ? ruleset.value : null,
        policy: policy.value, no_resolve: noResolve.checked,
      }),
      policy,
    };
  }, t("新增路由"), () => ({rule: blankRule(), ruleset: null, policy: "DIRECT", no_resolve: false}));
  updatePolicies();
  fallback.value = spec.fallback;
  const rawSurge = textBox(spec.raw_surge || "", {class: "code", rows: 10, maxLength: 131072, spellcheck: false, placeholder: "[General]\nloglevel = warning\n\n[Host]\nexample.com = 127.0.0.1"});
  const rawMihomo = textBox(spec.raw_mihomo || "", {class: "code", rows: 10, maxLength: 131072, spellcheck: false, placeholder: "dns:\n  enable: true\n  nameserver:\n    - https://dns.google/dns-query"});
  const raw = element("details", {open: Boolean(rawSurge.value || rawMihomo.value)}, element("summary", {}, t("原始設定")),
    div("stack", p(t("原始區塊只會合併到指定客戶端的配置。儲存後可先預覽完整輸出。")),
      field(t("Surge 原始設定（INI）"), rawSurge, t("可加入 [General]、[Host]、[Proxy] 或其他 Surge 區塊。")),
      field(t("Clash / Mihomo 原始設定（YAML）"), rawMihomo, t("貼上頂層 YAML 鍵值，例如 dns、tun 或 rule-providers。"))));
  return {
    node: div("stack", div("panel", element("h2", {}, t("節點來源")),
      p(t("未指定上游的策略組會使用這裡勾選的訂閱。")), sources.node), ordering.node,
      div("panel", element("h2", {}, t("策略組")), groups.node),
      div("panel", element("h2", {}, t("路由規則")), p(t("由上至下比對，命中後使用指定策略。")), routes.node, field(t("兜底策略"), fallback)), div("panel", raw)),
    value: () => ({sources: sources.values(), groups: groups.values(), routes: routes.values(), fallback: fallback.value, ...ordering.value(), raw_surge: rawSurge.value, raw_mihomo: rawMihomo.value}),
  };
}

function edit(doc, draft = doc?.spec) {
  const kind = doc?.kind || section;
  const name = input(draft?.name || "", {maxLength: 100, required: true});
  const editor = {source: sourceEditor, profile: profileEditor, ruleset: rulesetEditor}[kind](draft);
  const collect = () => ({name: name.value, ...editor.value()});
  currentView = () => edit(doc, collect());
  const submit = element("button", {class: "primary"}, t("儲存"));
  const status = p("", "error");
  status.setAttribute("role", "alert");
  const commands = div("toolbar", submit, button(t("取消"), showList));
  const revision = doc ? `?revision=${doc.revision}` : "";
  if (doc) commands.append(button(t("刪除"), event => {
    if (!confirm(t("刪除「{name}」？", {name: doc.spec.name}))) return;
    void busy(event.currentTarget, async () => {
      await api(`/documents/${doc.id}${revision}`, "DELETE");
      await load();
      showList();
      report(t("已刪除"));
    });
  }, "danger"));
  const form = element("form", {class: "stack"}, div("panel", field(t("名稱"), name)), editor.node, commands, status);
  form.addEventListener("submit", event => {
    event.preventDefault();
    status.textContent = "";
    void busy(submit, async () => {
      const path = "/documents/" + kind + (doc ? `/${doc.id}${revision}` : "");
      const payload = collect();
      if (payload.auto_merge) status.textContent = t("正在檢查兩份規則能否匯入…");
      await api(path, doc ? "PUT" : "POST", payload);
      await load();
      showList();
      report(t("已儲存"));
    }, error => { status.textContent = error.message; });
  });
  main.replaceChildren(div("heading", element("h1", {}, t(labels[kind][doc ? "edit" : "add"]))), form);
  name.focus();
}

function filename(kind, target) {
  return target === "mihomo" ? "mihomo.yaml" : kind === "profile" ? "surge.conf" : "surge.list";
}

const surgeSkipLabels = {
  protocol: "Surge 匯出器沒有對應的協定",
  external: "上游訂閱包含外部程式策略",
  plugin: "使用了 Surge 匯出器無法轉換的 plugin",
  dialer_proxy: "使用了上游代理鏈 dialer-proxy",
  smux: "啟用了 smux.enabled",
  transport: "network 傳輸方式無法轉換",
  websocket: "WebSocket 選項無法轉換",
  grpc: "gRPC 選項無法轉換",
  xhttp: "XHTTP 選項無法轉換",
  headers: "標頭的格式無法轉換",
  uuid: "缺少 VMess UUID",
  alter_id: "VMess alterId 格式有誤",
  cipher: "VMess cipher 無法轉換",
  password: "缺少密碼",
  client_certificate: "使用了客戶端憑證或私鑰",
  ech_config: "ECH 設定資料格式有誤",
  ech_name: "ECH 缺少可查詢 HTTPS 記錄的網域",
  ech_dns: "查詢 ECH 的 DNS HTTPS 記錄失敗",
  ech_dns_alias: "ECH 的 DNS HTTPS 別名迴圈或鏈過長",
  ech_dns_missing: "DNS HTTPS 記錄沒有提供 ECH 設定",
  ech_reality: "Surge 無法同時使用 ECH 和 REALITY",
  ech_tls: "ECH 需要啟用 TLS",
  reality: "REALITY 選項無法轉換",
  reality_verification: "REALITY 與憑證驗證選項衝突",
  fingerprint: "伺服器憑證指紋格式有誤",
  alpn: "ALPN 格式有誤",
  hysteria2_options: "使用了無法轉換的 Hysteria 2 選項",
  hysteria2_obfs: "Hysteria 2 混淆設定無法轉換",
  hysteria2_bandwidth: "Hysteria 2 頻寬格式有誤",
  server: "伺服器位址格式有誤",
  fields: "節點欄位格式無法轉換",
};

function ruleConflictPanel(conflicts) {
  if (!conflicts) return null;
  if (!conflicts.count) return p(t("未發現可判定的規則覆蓋。"));
  const relations = {
    duplicate: "重複匹配，策略相同",
    shadowed: "前面的規則覆蓋後面的規則",
    partial: "前面的規則覆蓋部分較廣的匹配",
  };
  const rule = row => element("code", {},
    `#${row.position} · ${row.source || t(row.source === null ? "原始設定" : "單條規則")} · ${row.rule}`);
  return element("details", {class: "rule-conflicts"},
    element("summary", {}, t("規則覆蓋與重複（{count}）", {count: conflicts.count})),
    conflicts.count > conflicts.entries.length
      ? p(t("顯示前 {count} 項。", {count: conflicts.entries.length})) : null,
    element("ol", {}, conflicts.entries.map(entry =>
      element("li", {}, element("strong", {}, t(relations[entry.relation])), rule(entry.earlier), rule(entry.later)))));
}

function downloadText(text, name) {
  const url = URL.createObjectURL(new Blob([text], {type: "text/plain;charset=utf-8"}));
  element("a", {href: url, download: name}).click();
  setTimeout(() => URL.revokeObjectURL(url), 500);
}

function chooseDebugRules(doc, target, label) {
  const dialog = element("dialog", {class: "debug-dialog", "aria-labelledby": "debug-download-title"});
  const [urlLabel, urls] = checkbox(t("包含規則集網址"), true);
  const [groupLabel, groups] = checkbox(t("包含策略組"), true);
  const ids = [...new Set((doc.spec.routes || []).map(route => route.ruleset).filter(Boolean))];
  const namedRulesets = new Map(documents.filter(item => item.kind === "ruleset").map(item => [item.id, item]));
  const options = ids.map(id => namedRulesets.get(id) ?? {id, spec: {name: id}});
  const rulesets = checklist(t("配置引用的規則集"), options, ids);
  const selectRulesets = checked => {
    for (const control of rulesets.node.querySelectorAll("input[type=checkbox]")) control.checked = checked;
  };
  function download(rules) {
    const params = new URLSearchParams({download: "1", rules,
      include_rule_urls: String(urls.checked), include_groups: String(groups.checked)});
    const selected = new Set(rulesets.values());
    if (selected.size !== ids.length) {
      const mask = ids.map(id => selected.has(id) ? "1" : "0").join("");
      params.set("ruleset_selection", `${doc.revision}:${mask}`);
    }
    element("a", {href: `/api/documents/${doc.id}/debug/${target}?${params}`, download: ""}).click();
    dialog.close();
  }
  dialog.append(div("stack",
    element("h2", {id: "debug-download-title"}, t("下載 {client} 排錯資訊", {client: label})),
    p(t("內聯規則盡量展開規則內容。URL 引用保留規則集在配置中的位置。")),
    div("stack", urlLabel, groupLabel),
    ids.length ? div("stack debug-rule-selection",
      rulesets.node,
      div("toolbar", button(t("全選規則集"), () => selectRulesets(true)),
        button(t("清除規則集勾選"), () => selectRulesets(false)))) : null,
    div("toolbar",
      button(t("內聯規則"), () => download("inline"), "primary"),
      button(t("URL 引用"), () => download("reference")),
      button(t("取消"), () => dialog.close()))));
  dialog.addEventListener("close", () => dialog.remove(), {once: true});
  main.append(dialog);
  dialog.showModal();
}

function exportsPanel(doc) {
  currentView = () => exportsPanel(doc);
  const path = "/documents/" + doc.id;
  const sharing = div("panel", element("h2", {}, t("訂閱連結")), p(doc.share
    ? t("持有連結的人即可讀取輸出。若換發連結，請更新客戶端中的網址。")
    : t("啟用後會產生一個可用於客戶端的私密連結。")));
  function shareAction(action) {
    return async event => {
      if (doc.share && !confirm(action === "disable" ? t("撤銷目前的連結？") : t("換發後，舊連結會立即失效。繼續？"))) return;
      await busy(event.currentTarget, async () => {
        await api(path + "/share/" + action, "PUT");
        await load();
        exportsPanel(documents.find(item => item.id === doc.id));
      });
    };
  }
  sharing.append(div("toolbar", button(doc.share ? t("換發連結") : t("產生連結"), shareAction("rotate"), "primary"),
    doc.share ? button(t("撤銷連結"), shareAction("disable"), "danger") : null,
    ...(doc.kind === "profile" ? targets.map(([target, label]) =>
      button(t("下載 {client} 排錯資訊", {client: label}), () => chooseDebugRules(doc, target, label))) : [])));
  if (doc.share) {
    for (const [target, label] of targets) {
      const addressUrl = new URL(`/s/${doc.share}/${filename(doc.kind, target)}`, location.origin);
      if (doc.kind === "profile" && target === "surge") {
        addressUrl.searchParams.set("managed", location.origin);
      }
      const link = addressUrl.href;
      const address = input(link, {readOnly: true});
      sharing.append(div("stack", field(label, address), div("toolbar", button(t("複製 {client}", {client: label}), async () => {
        try { await navigator.clipboard.writeText(link); report(t("已複製連結")); }
        catch { address.focus(); address.select(); report(t("已選取連結，可手動複製")); }
      }))));
    }
  }
  const preview = div("panel", element("h2", {}, t("輸出預覽")));
  const body = div("stack", p(t("選擇客戶端以產生預覽。")));
  let requestNumber = 0;
  preview.append(div("toolbar", targets.map(([target, label]) => button(label, async event => {
    const request = ++requestNumber;
    await busy(event.currentTarget, async () => {
      const data = await api(path + "/preview/" + target);
      if (request !== requestNumber) return;
      const skipped = Object.entries(data.unsupported_protocols || {})
        .map(([protocol, count]) => `${protocol} (${count})`).join(" · ");
      const reasons = Object.entries(data.unsupported_reasons || {}).flatMap(([protocol, entries]) =>
        Object.entries(entries).map(([key, count]) =>
          element("li", {}, `${protocol} (${count}) · ${t(surgeSkipLabels[key] || surgeSkipLabels.fields)}`)));
      body.replaceChildren(
        data.nodes === null ? "" : p(t("輸出 {count} 個節點 · 略過 {skipped} 個節點", {count: data.nodes, skipped: data.unsupported})),
        skipped ? p(t("略過的協定：{protocols}", {protocols: skipped})) : "",
        reasons.length ? element("ul", {class: "preview-reasons"}, reasons) : "",
        data.skipped_rules?.length ? div("stack", p(t("Surge 略過了無法可靠轉換的遠程規則。")),
          element("ul", {class: "preview-reasons"}, data.skipped_rules.map(row =>
            element("li", {}, `${row.ruleset} · ${row.type} (${row.count})`)))) : null,
        data.reference_fallbacks?.length ? p(t("以下規則集暫時以 URL 引用：{names}", {names: data.reference_fallbacks.join(" · ")})) : "",
        data.empty_smart_groups?.length ? p(t("這些智慧組缺少可用的 Surge 節點，暫時改為直連：{names}",
          {names: data.empty_smart_groups.join(" · ")}), "error") : null,
        ruleConflictPanel(data.rule_conflicts),
        element("pre", {}, data.text),
        div("toolbar", button(t("下載檔案"), () => downloadText(data.text, filename(doc.kind, target)))),
      );
    });
  }))), body);
  main.replaceChildren(div("heading", element("h1", {}, doc.spec.name), button(t("返回"), showList)), div("stack", sharing, preview));
  main.focus();
}

load().then(showList).catch(error => {
  if (error.status !== 401) document.querySelector("#login-error").textContent = error.message;
});
