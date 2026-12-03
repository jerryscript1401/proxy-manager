const labels = {
  source: {title: "上游訂閱", singular: "訂閱", description: "加入訂閱網址或貼上節點，管理更新、篩選和命名。"},
  profile: {title: "配置文件", singular: "配置", description: "選擇上游訂閱，編排策略組與路由規則，同時生成 Surge 和 Mihomo 配置。"},
  ruleset: {title: "規則集", singular: "規則集", description: "維護可重複使用的規則。規則集可加入配置，也能單獨提供訂閱連結。"},
};
const scopes = [["common", "通用"], ["surge", "Surge 專屬"], ["mihomo", "Mihomo 專屬"]];
const commonTypes = ["DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-KEYWORD", "IP-CIDR", "IP-CIDR6", "GEOIP", "PROCESS-NAME"];
const blankFilters = () => ({include: [], exclude: [], prefix: "", suffix: ""});
const blankRule = () => ({scope: "common", match: "DOMAIN,"});
const targets = [["surge", "Surge"], ["mihomo", "Mihomo"]];
const main = document.querySelector("#main");
const workspace = document.querySelector("#workspace");
const loginPage = document.querySelector("#login");
const loginForm = document.querySelector("#login-form");
const notice = document.querySelector("#notice");
let section = "source";
let documents = [];
let noticeTimer;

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
  if (!entries.length) return {node: p("沒有可選項目。"), values: () => []};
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
    body: payload === undefined ? undefined : JSON.stringify(payload),
  });
  if (!response.ok) {
    if (response.status === 401 && path !== "/login") showLogin();
    const data = await response.json().catch(() => ({}));
    throw new Error(typeof data.detail === "string" ? data.detail : "操作失敗，請稍後再試。");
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
  for (const tab of document.querySelectorAll("nav button")) {
    if (tab.dataset.kind === section) tab.setAttribute("aria-current", "page");
    else tab.removeAttribute("aria-current");
  }
  const {title, singular, description} = labels[section];
  const rows = documents.filter(doc => doc.kind === section);
  const empty = {source: "加入第一個上游訂閱，便可在配置中使用它的節點。",
    profile: "建立第一份配置並加入策略組和路由規則。", ruleset: "新增規則集，集中管理會重複使用的規則。"};
  main.replaceChildren(
    div("heading", div("", element("h1", {}, title), p(description)), button("新增" + singular, () => edit(), "primary")),
    div("stack", rows.length ? rows.map(documentCard) : div("panel empty", p(empty[section]))),
  );
}

function subtitle(doc) {
  if (doc.kind === "ruleset") return `${doc.spec.rules.length} 條規則`;
  if (doc.kind === "profile") return `${doc.spec.sources.length} 個上游 · ${doc.spec.groups.length} 個策略組 · ${doc.spec.routes.length} 條路由`;
  const updated = doc.refreshed_at ? "更新於 " + new Date(doc.refreshed_at).toLocaleString() : "等待首次更新";
  return `${doc.node_count} 個節點 · ${updated}`;
}

function documentCard(doc) {
  const actions = div("toolbar", button("編輯", () => edit(doc)), button("預覽與連結", () => exportsPanel(doc)));
  if (doc.kind === "source") actions.append(button("刷新", async event => {
    await busy(event.currentTarget, async () => {
      const {problem} = await api(`/documents/${doc.id}/refresh`, "POST");
      await load();
      showList();
      report(problem || "訂閱已刷新");
    });
  }));
  return element("article", {class: "panel item"},
    div("row", div("", element("h2", {}, doc.spec.name), p(subtitle(doc))), actions),
    doc.problem ? p(doc.problem, "error") : null);
}

function filtersPart(spec, allowRename) {
  const include = textBox(spec.include.join("\n"), {placeholder: "*香港*"});
  const exclude = textBox(spec.exclude.join("\n"), {placeholder: "*到期*"});
  const prefix = input(spec.prefix, {maxLength: 100});
  const suffix = input(spec.suffix, {maxLength: 100});
  const node = element("details", {}, element("summary", {}, allowRename ? "節點篩選與命名" : "按節點名稱篩選"),
    div("stack", p("每行一個萬用字元樣式。* 匹配任意文字，? 匹配單一字元。留空會保留全部節點。"),
      div("fields", field("保留名稱", include), field("排除名稱", exclude)),
      allowRename ? div("fields", field("加上前綴", prefix), field("加上後綴", suffix)) : null));
  node.open = Boolean(spec.include.length || spec.exclude.length || spec.prefix || spec.suffix);
  return {node, value: () => ({include: splitLines(include.value), exclude: splitLines(exclude.value), prefix: prefix.value, suffix: suffix.value})};
}

function sourceEditor(spec = {name: "", url: "", text: "", refresh_minutes: 60, user_agent: "", filters: blankFilters()}) {
  const mode = select([["url", "訂閱網址"], ["text", "貼上節點"]], spec.text ? "text" : "url");
  const url = input(spec.url, {type: "url", maxLength: 4096, placeholder: "https://…"});
  const text = textBox(spec.text, {class: "code", rows: 8, placeholder: "Mihomo YAML、Surge 節點、URI 或 Base64"});
  const interval = input(spec.refresh_minutes, {type: "number", min: 0, max: 10080, required: true});
  const agent = input(spec.user_agent, {maxLength: 300, placeholder: "proxy-manager/1.0"});
  const remote = div("stack", field("訂閱網址", url), div("fields", field("刷新間隔（分鐘）", interval, "至少 5 分鐘，填 0 關閉自動刷新。"), field("User-Agent", agent)));
  const pasted = field("節點內容", text);
  const filters = filtersPart(spec.filters, true);
  const update = () => {
    remote.hidden = url.disabled = mode.value !== "url";
    pasted.hidden = text.disabled = mode.value !== "text";
    url.required = !url.disabled;
    text.required = !text.disabled;
  };
  mode.addEventListener("change", update);
  update();
  return {
    node: div("panel", field("來源", mode), remote, pasted, filters.node),
    value: () => ({url: url.disabled ? "" : url.value.trim(), text: text.disabled ? "" : text.value,
      refresh_minutes: Number(interval.value), user_agent: agent.value, filters: filters.value()}),
  };
}

function rulePart(spec) {
  const scope = select(scopes, spec.scope);
  const split = spec.match.indexOf(",");
  const type = select(strings(commonTypes), spec.match.slice(0, split));
  if (!type.value) type.value = commonTypes[0];
  const operand = input(spec.match.slice(split + 1), {placeholder: "example.com"});
  const native = input(spec.scope === "common" ? "" : spec.match, {maxLength: 1000, placeholder: "類型,匹配條件"});
  const basic = div("fields", field("類型", type), field("匹配條件", operand));
  const advanced = field("專屬規則", native, "填寫匹配部分，策略在配置中選擇。");
  const display = () => {
    basic.hidden = scope.value !== "common";
    advanced.hidden = !basic.hidden;
  };
  scope.addEventListener("change", display);
  display();
  return {
    node: div("stack", field("適用客戶端", scope), basic, advanced),
    value: () => ({scope: scope.value, match: scope.value === "common" ? `${type.value},${operand.value.trim()}` : native.value.trim()}),
  };
}

function repeat(list, factory, addedText, fallback, onChange = () => {}) {
  const content = div("stack");
  const rows = [];
  function refresh() {
    content.replaceChildren(...(rows.length ? rows.map(row => row.node) : [p("尚未新增。")]));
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
    row.up = button("上移", () => move(-1));
    row.down = button("下移", () => move(1));
    row.node = element("article", {class: "editor-row"}, part.node,
      div("row", row.up, row.down, button("移除", () => { rows.splice(rows.indexOf(row), 1); refresh(); }, "danger")));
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
  const rules = repeat(spec.rules, rulePart, "新增規則", blankRule);
  const scope = select(scopes, "common");
  const pasted = textBox("", {class: "code", placeholder: "DOMAIN-SUFFIX,example.com\nIP-CIDR,203.0.113.0/24"});
  const batch = element("details", {}, element("summary", {}, "批次貼上"),
    div("stack", field("適用客戶端", scope), field("每行一條匹配規則", pasted),
      div("toolbar", button("加入列表", () => {
        const lines = splitLines(pasted.value).filter(line => !line.startsWith("#") && !line.startsWith("//"));
        const bad = lines.find(line => {
          const [type, operand, ...extra] = line.split(",");
          return !operand?.trim() || (scope.value === "common" && (!commonTypes.includes(type) || extra.length > 0));
        });
        if (bad) { report("請檢查規則類型與匹配條件"); return; }
        rules.add(lines.map(match => ({scope: scope.value, match})));
        pasted.value = "";
      }))));
  return {
    node: div("panel", element("h2", {}, "規則"), rules.node, batch),
    value: () => ({rules: rules.values()}),
  };
}

function profileEditor(spec = {sources: [], groups: [], routes: [], fallback: "DIRECT", sort: false}) {
  const sourceDocs = documents.filter(doc => doc.kind === "source");
  const ruleDocs = documents.filter(doc => doc.kind === "ruleset");
  const sources = checklist("上游訂閱", sourceDocs, spec.sources);
  const [sortLabel, sort] = checkbox("按節點名稱排序", spec.sort);
  const fallback = select([], "");
  const policyOptions = () => strings(["DIRECT", "REJECT", ...groups.values().map(group => group.name).filter(Boolean)]);
  let routes;
  function updatePolicies() {
    const options = policyOptions();
    for (const control of [fallback, ...(routes ? routes.parts().map(route => route.policy) : [])]) {
      const old = control.value;
      const choices = [...options];
      if (old && !options.some(([key]) => key === old)) choices.push([old, old + "（已移除）"]);
      control.replaceChildren(...choices.map(([value, text]) => element("option", {value}, text)));
      control.value = old || "DIRECT";
    }
  }
  const groups = repeat(spec.groups, group => {
    const name = input(group.name, {maxLength: 100, required: true});
    const mode = select([["select", "手動選擇"], ["url-test", "自動測速"], ["fallback", "故障轉移"]], group.mode);
    const interval = input(group.interval, {type: "number", min: 30, max: 86400, required: true});
    const [directLabel, direct] = checkbox("加入 DIRECT", group.direct);
    const subset = checklist("限定上游（不選即使用全部已選訂閱）", sourceDocs, group.sources);
    const filters = filtersPart(group.filters, false);
    const healthCheck = field("測速間隔（秒）", interval);
    const display = () => { healthCheck.hidden = mode.value === "select"; directLabel.hidden = !healthCheck.hidden; };
    display();
    mode.addEventListener("change", display);
    name.addEventListener("input", updatePolicies);
    return {
      node: div("stack", div("fields", field("策略組名稱", name), field("選擇方式", mode), healthCheck), directLabel, subset.node, filters.node),
      value: () => ({name: name.value.trim(), mode: mode.value, sources: subset.values(),
        direct: direct.checked, interval: Number(interval.value), filters: filters.value()}),
    };
  }, "新增策略組", () => ({name: "", mode: "select", sources: [], direct: true, interval: 300, filters: blankFilters()}), () => {
    if (routes) updatePolicies();
  });
  routes = repeat(spec.routes, route => {
    const mode = select([["rule", "單條規則"], ["ruleset", "引用規則集"]], route.ruleset ? "ruleset" : "rule");
    const rule = rulePart(route.rule || blankRule());
    const ruleset = select([["", "選擇規則集"], ...ruleDocs.map(doc => [doc.id, doc.spec.name])], route.ruleset || "");
    const rawPolicy = policyOptions();
    if (!rawPolicy.some(([key]) => key === route.policy)) rawPolicy.push([route.policy, route.policy + "（已移除）"]);
    const policy = select(rawPolicy, route.policy);
    const [noResolveLabel, noResolve] = checkbox("IP 類規則不觸發 DNS 解析", route.no_resolve);
    const reference = field("規則集", ruleset);
    const display = () => {
      rule.node.hidden = mode.value !== "rule";
      reference.hidden = !rule.node.hidden;
      ruleset.required = !reference.hidden;
      ruleset.disabled = reference.hidden;
    };
    display();
    mode.addEventListener("change", display);
    return {
      node: div("stack", div("fields", field("路由來源", mode), field("套用策略", policy)), rule.node, reference, noResolveLabel),
      value: () => ({
        rule: mode.value === "rule" ? rule.value() : null,
        ruleset: mode.value === "ruleset" ? ruleset.value : null,
        policy: policy.value, no_resolve: noResolve.checked,
      }),
      policy,
    };
  }, "新增路由", () => ({rule: blankRule(), ruleset: null, policy: "DIRECT", no_resolve: false}));
  updatePolicies();
  fallback.value = spec.fallback;
  return {
    node: div("stack", div("panel", element("h2", {}, "節點來源"), sources.node, sortLabel),
      div("panel", element("h2", {}, "策略組"), groups.node),
      div("panel", element("h2", {}, "路由規則"), p("由上至下比對，命中後使用指定策略。"), routes.node, field("兜底策略", fallback))),
    value: () => ({sources: sources.values(), groups: groups.values(), routes: routes.values(), fallback: fallback.value, sort: sort.checked}),
  };
}

function edit(doc) {
  const kind = doc?.kind || section;
  const name = input(doc?.spec.name || "", {maxLength: 100, required: true});
  const editor = {source: sourceEditor, profile: profileEditor, ruleset: rulesetEditor}[kind](doc?.spec);
  const submit = element("button", {class: "primary"}, "儲存");
  const status = p("", "error");
  status.setAttribute("role", "alert");
  const commands = div("toolbar", submit, button("取消", showList));
  const revision = doc ? `?revision=${doc.revision}` : "";
  if (doc) commands.append(button("刪除", event => {
    if (!confirm(`刪除「${doc.spec.name}」？`)) return;
    void busy(event.currentTarget, async () => {
      await api(`/documents/${doc.id}${revision}`, "DELETE");
      await load();
      showList();
      report("已刪除");
    });
  }, "danger"));
  const form = element("form", {class: "stack"}, div("panel", field("名稱", name)), editor.node, commands, status);
  form.addEventListener("submit", event => {
    event.preventDefault();
    status.textContent = "";
    void busy(submit, async () => {
      const path = "/documents/" + kind + (doc ? `/${doc.id}${revision}` : "");
      const {problem} = await api(path, doc ? "PUT" : "POST", {name: name.value, ...editor.value()});
      await load();
      showList();
      report(problem ? "已儲存 · " + problem : "已儲存");
    }, error => { status.textContent = error.message; });
  });
  main.replaceChildren(div("heading", element("h1", {}, (doc ? "編輯" : "新增") + labels[kind].singular)), form);
  name.focus();
}

function filename(kind, target) {
  return target === "mihomo" ? "mihomo.yaml" : kind === "profile" ? "surge.conf" : "surge.list";
}

function exportsPanel(doc) {
  const path = "/documents/" + doc.id;
  const sharing = div("panel", element("h2", {}, "訂閱連結"), p(doc.share
    ? "持有連結的人即可讀取輸出。若換發連結，請更新客戶端中的網址。"
    : "啟用後會產生一個可用於客戶端的私密連結。"));
  function shareAction(action) {
    return async event => {
      if (doc.share && !confirm(action === "disable" ? "撤銷目前的連結？" : "換發後，舊連結會立即失效。繼續？")) return;
      await busy(event.currentTarget, async () => {
        await api(path + "/share/" + action, "PUT");
        await load();
        exportsPanel(documents.find(item => item.id === doc.id));
      });
    };
  }
  sharing.append(div("toolbar", button(doc.share ? "換發連結" : "產生連結", shareAction("rotate"), "primary"),
    doc.share ? button("撤銷連結", shareAction("disable"), "danger") : null));
  if (doc.share) {
    for (const [target, label] of targets) {
      const link = location.origin + `/s/${doc.share}/${filename(doc.kind, target)}`;
      const address = input(link, {readOnly: true});
      sharing.append(div("stack", field(label, address), div("toolbar", button("複製 " + label, async () => {
        try { await navigator.clipboard.writeText(link); report("已複製連結"); }
        catch { address.focus(); address.select(); report("已選取連結，可手動複製"); }
      }))));
    }
  }
  const preview = div("panel", element("h2", {}, "輸出預覽"));
  const body = div("stack", p("選擇客戶端以產生預覽。"));
  let requestNumber = 0;
  preview.append(div("toolbar", targets.map(([target, label]) => button(label, async event => {
    const request = ++requestNumber;
    await busy(event.currentTarget, async () => {
      const data = await api(path + "/preview/" + target);
      if (request !== requestNumber) return;
      body.replaceChildren(
        data.nodes === null ? "" : p(`輸出 ${data.nodes} 個節點 · 略過 ${data.unsupported} 個不支援的節點`),
        element("pre", {}, data.text),
        div("toolbar", button("下載檔案", () => {
          const url = URL.createObjectURL(new Blob([data.text], {type: "text/plain;charset=utf-8"}));
          element("a", {href: url, download: filename(doc.kind, target)}).click();
          setTimeout(() => URL.revokeObjectURL(url), 500);
        })),
      );
    });
  }))), body);
  main.replaceChildren(div("heading", element("h1", {}, doc.spec.name), button("返回", showList)), div("stack", sharing, preview));
  main.focus();
}

load().then(showList).catch(error => {
  if (error.message !== "请先登录") document.querySelector("#login-error").textContent = error.message;
});
