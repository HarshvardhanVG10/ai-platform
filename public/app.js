// Core helpers, login, shell and chat. Admin screens live in admin.js.
// Every element is built with textContent (see h()) - data from the server or model is never parsed as HTML,
// except chat replies, which go through md() that escapes first.

const $ = (sel, el = document) => el.querySelector(sel);

function h(tag, props, ...kids) {
  const el = document.createElement(tag);
  for (const [k, val] of Object.entries(props ?? {})) {
    if (val == null || val === false) continue;
    if (k.startsWith("on")) el.addEventListener(k.slice(2), val);
    else if (k === "class") el.className = val;
    else if (k in el) el[k] = val;
    else el.setAttribute(k, val);
  }
  for (const kid of kids.flat(Infinity)) if (kid != null && kid !== false) el.append(kid instanceof Node ? kid : String(kid));
  return el;
}

/** Native append()/replaceChildren() turn false/null/arrays into text, so screens go through these: they flatten arrays and skip false/null. */
const clean = (kids) => kids.flat(Infinity).filter((k) => k != null && k !== false);
const put = (parent, ...kids) => parent.append(...clean(kids));
const fill = (parent, ...kids) => parent.replaceChildren(...clean(kids));

/** <select> whose value is applied after options exist. options: [[value,label],...] */
function select(options, value, onchange) {
  const el = h("select", { onchange }, options.map(([v, l]) => h("option", { value: String(v) }, l)));
  if (value != null) el.value = String(value);
  return el;
}

const cube = (big) => h("div", { class: "cube-wrap" + (big ? " big" : "") }, h("div", { class: "cube" }, [1, 2, 3, 4, 5, 6].map(() => h("i"))));
const ICONS = {
  chat: "M21 12a8 8 0 0 1-11.6 7.1L4 20l1-4.6A8 8 0 1 1 21 12z",
  agents: "M12 3v3M8 21h8M5 9h14a2 2 0 0 1 2 2v5a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-5a2 2 0 0 1 2-2zM9 13.5v.01M15 13.5v.01",
  servers: "M4 5h16v6H4zM4 13h16v6H4zM8 8v.01M8 16v.01",
  dashboard: "M4 13h6V4H4zM14 20h6V4h-6zM4 20h6v-3H4z",
  approvals: "M20 6 9 17l-5-5",
  teams: "M17 20v-2a4 4 0 0 0-4-4H7a4 4 0 0 0-4 4v2M10 10a4 4 0 1 0 0-8 4 4 0 0 0 0 8zM21 20v-2a4 4 0 0 0-3-3.9M16 2.1a4 4 0 0 1 0 7.8",
  users: "M12 12a4 4 0 1 0 0-8 4 4 0 0 0 0 8zM4 21a8 8 0 0 1 16 0",
  models: "M12 2 3 7v10l9 5 9-5V7zM3 7l9 5 9-5M12 12v10",
  audit: "M9 11l3 3 8-8M20 12v7a2 2 0 0 1-2 2H6a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h9",
  logout: "M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4M16 17l5-5-5-5M21 12H9",
  departments: "M3 21h18M5 21V7l7-4 7 4v14M9 21v-6h6v6M9 10v.01M15 10v.01",
  systems: "M9 3v2M15 3v2M9 19v2M15 19v2M3 9h2M3 15h2M19 9h2M19 15h2M7 5h10a2 2 0 0 1 2 2v10a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V7a2 2 0 0 1 2-2zM10 10h4v4h-4z",
  security: "M12 2 4 5v6c0 5 3.4 9.3 8 11 4.6-1.7 8-6 8-11V5zM9 12l2 2 4-4",
  password: "M7 11V8a5 5 0 0 1 10 0v3M5 11h14v10H5zM12 15v2",
  savings: "M12 2v20M17 6H9.5a3.5 3.5 0 0 0 0 7h5a3.5 3.5 0 0 1 0 7H6",
};
function icon(name) { const s = document.createElement("span"); s.innerHTML = `<svg viewBox="0 0 24 24"><path d="${ICONS[name] ?? ""}"/></svg>`; return s.firstChild; }
const usd = (n) => (n == null ? "—" : n !== 0 && n < 0.01 ? "$" + n.toFixed(4) : "$" + n.toFixed(2));
const num = (n) => (n ?? 0).toLocaleString();
const plural = (n, word) => `${n} ${word}${n === 1 ? "" : "s"}`;
const when = (iso) => (iso ? new Date(iso).toLocaleString() : "");
const badge = (s) => h("span", { class: "badge " + s }, s);

let toastTimer;
function toast(msg, isErr = false) {
  const t = $("#toast");
  t.textContent = msg; t.className = isErr ? "err" : ""; t.hidden = false;
  clearTimeout(toastTimer); toastTimer = setTimeout(() => (t.hidden = true), isErr ? 6000 : 2500);
}

class ApiError extends Error { constructor(msg, status, code) { super(msg); this.status = status; this.code = code; } }
async function api(method, url, body) {
  const res = await fetch(url, {
    method, headers: body !== undefined ? { "Content-Type": "application/json" } : {},
    body: body !== undefined ? JSON.stringify(body) : undefined,
  });
  const data = await res.json().catch(() => ({}));
  // A wrong current password also answers 401 on the password endpoint; only "not signed in" means the session is gone.
  const wrongPw = url === "/api/auth/password" && data.error !== "Not signed in";
  if (res.status === 401 && url !== "/api/auth/login" && !wrongPw) { showLogin(); throw new ApiError("Session expired", 401); }
  if (res.status === 403 && data.code === "PASSWORD_CHANGE_REQUIRED") { showPasswordChange(); throw new ApiError(data.error, 403, data.code); }
  if (!res.ok) throw new ApiError(data.error || res.statusText, res.status, data.code);
  return data;
}
/** Run an action; show success or error toast. */
async function act(fn, okMsg) {
  try { const r = await fn(); if (okMsg) toast(okMsg); return r; }
  catch (e) { if (e.status !== 401) toast(e.message, true); return undefined; }
}

// ---------------------------------------------------------------- login
let me = null;

function showLogin(message) {
  me = null;
  const user = h("input", { placeholder: "Username", autocomplete: "username", autofocus: true });
  const pass = h("input", { type: "password", placeholder: "Password", autocomplete: "current-password" });
  const err = h("div", { class: "bad" }, message ?? "");
  const go = async (e) => {
    e.preventDefault();
    try {
      await api("POST", "/api/auth/login", { username: user.value, password: pass.value });
      boot();
    } catch (ex) { err.textContent = ex.message; pass.value = ""; }
  };
  $("#app").replaceChildren(h("div", { class: "stage" },
    h("form", { class: "login tilt", onsubmit: go },
      cube(true), h("h2", { class: "gradtext" }, "AI Platform"), h("div", { class: "muted" }, "Governed access to models, agents and tools"),
      user, pass, err, h("button", { class: "primary", type: "submit" }, "Sign in"),
      h("div", { class: "hint" }, "Every request is checked, budgeted and logged."))));
}

// ---------------------------------------------------------------- password
/** Fields shared by the forced "set a new password" screen and the Change password view. */
function passwordForm(onDone) {
  const cur = h("input", { type: "password", placeholder: "Current password", autocomplete: "current-password" });
  const next = h("input", { type: "password", placeholder: "New password (12+ characters)", autocomplete: "new-password" });
  const again = h("input", { type: "password", placeholder: "Repeat new password", autocomplete: "new-password" });
  const err = h("div", { class: "bad" });
  const submit = async (e) => {
    e.preventDefault(); err.textContent = "";
    if (next.value !== again.value) { err.textContent = "The two new passwords do not match."; return; }
    try {
      await api("POST", "/api/auth/password", { currentPassword: cur.value, newPassword: next.value });
      cur.value = next.value = again.value = "";
      await onDone();
    } catch (ex) { err.textContent = ex.message; cur.value = ""; }
  };
  return { cur, next, again, err, submit };
}

/** Full-screen gate: nothing else works until the password is changed. */
function showPasswordChange() {
  const f = passwordForm(() => boot());
  $("#app").replaceChildren(h("div", { class: "stage" },
    h("form", { class: "login tilt", onsubmit: f.submit },
      cube(true), h("h2", { class: "gradtext" }, "Set a new password"),
      h("div", { class: "muted" }, "You must choose a new password before you can continue."),
      f.cur, f.next, f.again, f.err,
      h("div", { class: "hint" }, "At least 12 characters, not containing your username, and not a common password."),
      h("button", { class: "primary", type: "submit" }, "Change password"),
      h("button", { type: "button", onclick: signOut }, "Sign out"))));
}

async function signOut() {
  const { username, production } = me ?? {};
  try { await api("POST", "/api/auth/logout", {}); } catch { /* the session may already be gone */ }
  if (production && username) localStorage.removeItem(`aip:v2:${username}`); // a shared browser would otherwise keep the chat history
  showLogin();
}

// ---------------------------------------------------------------- shell
const views = {}; // name -> async (container) => void ; filled by admin.js, enterprise.js and chat below
let current = null;

// Who may do what. Mirrors the server (src/authz.js); the server enforces it, this only decides what to show.
const R = {
  chat: ["user", "builder", "dept_admin", "admin"],
  build: ["builder", "dept_admin", "admin"],
  manage: ["dept_admin", "admin"],
  observe: ["auditor", "dept_admin", "admin"],
  platform: ["admin"],
  auditors: ["admin", "auditor"],
};
const has = (roles) => !!me && roles.includes(me.role);
const ROLE_LABEL = { admin: "platform admin", dept_admin: "department admin", auditor: "auditor", builder: "builder", user: "user" };

const NAV = [
  ["chat", "Chat", R.chat],
  ["--", "Build", R.build],
  ["agents", "Agents", R.build],
  ["servers", "MCP servers", R.build],
  ["systems", "Systems", R.build],
  ["--", "Govern", R.observe],
  ["dashboard", "Dashboard", R.observe],
  ["savings", "Savings", R.observe],
  ["approvals", "Approvals", R.manage],
  ["departments", "Departments", R.manage],
  ["teams", "Teams & policy", R.manage],
  ["users", "Users & roles", R.manage],
  ["models", "Models & pricing", R.manage],
  ["security", "Security", R.observe],
  ["audit", "Audit log", R.observe],
];

/** One budget line + bar in the sidebar. set(null) hides it. */
function meterRow() {
  const line = h("div", { class: "meter-line" }), bar = h("div", { class: "meter" }, h("i"));
  return {
    line, bar,
    set(label, spent, limit) {
      line.hidden = label == null; bar.hidden = label == null || limit == null;
      if (label == null) return;
      line.replaceChildren(h("span", null, label), h("b", null, `${usd(spent)}${limit != null ? " / " + usd(limit) : ""}`));
      if (limit != null) { const pct = Math.min(100, (spent / (limit || 1)) * 100); bar.firstChild.style.width = pct + "%"; bar.classList.toggle("hot", pct > 80); }
    },
  };
}

async function boot() {
  try { me = await api("GET", "/api/me"); } catch { return showLogin(); }
  if (me.mustChangePassword) return showPasswordChange();
  const primary = meterRow(), deptMeter = meterRow();
  const nav = h("nav", null, h("div", { class: "brand" }, cube(), h("b", { class: "gradtext" }, "AI Platform")));
  const view = h("div", { id: "view" });
  $("#app").replaceChildren(h("div", { class: "shell" }, nav, view));

  window.refreshMeter = async () => {
    me = await api("GET", "/api/me").catch(() => me);
    if (!me?.budget) return;
    const b = me.budget;
    if (b.userLimitUsd != null) primary.set("Your budget", b.userSpentUsd, b.userLimitUsd);
    else if (b.teamLimitUsd != null) primary.set("Team budget", b.teamSpentUsd, b.teamLimitUsd);
    else primary.set("Spent this month", b.userSpentUsd, null);
    if (b.deptLimitUsd != null) deptMeter.set("Department budget", b.deptSpentUsd, b.deptLimitUsd); else deptMeter.set(null);
  };
  refreshMeter();

  const go = async (name) => {
    current = name; document.body.classList.toggle("calm", name !== "chat");
    for (const b of nav.querySelectorAll("button.nav")) b.classList.toggle("active", b.dataset.name === name);
    view.replaceChildren(h("div", { class: "muted" }, "Loading…"));
    try { const box = h("div"); await views[name](box); view.replaceChildren(box); }
    catch (e) { if (e.status !== 401 && e.code !== "PASSWORD_CHANGE_REQUIRED") view.replaceChildren(h("div", { class: "bad" }, e.message)); }
  };
  window.reload = () => go(current);
  window.navigate = go; // lets one screen link to another
  for (const [name, label, roles] of NAV) {
    if (!roles.includes(me.role)) continue;
    const text = name === "departments" && me.role !== "admin" ? "My department" : label;
    nav.append(name === "--" ? h("div", { class: "sec" }, label) : h("button", { class: "nav", title: text, "data-name": name, onclick: () => go(name) }, icon(name), h("span", null, text)));
  }
  const where = [me.department?.name, me.team?.name].filter(Boolean).join(" / ");
  nav.append(h("div", { class: "spacer" }), h("div", { class: "me" },
    h("div", { class: "who" }, h("div", { class: "avatar" }, me.username[0].toUpperCase()),
      h("div", null, h("b", null, me.username), h("span", null, ROLE_LABEL[me.role] ?? me.role), where && h("span", { title: where }, where))),
    primary.line, primary.bar, deptMeter.line, deptMeter.bar,
    h("div", { class: "btns" },
      h("button", { class: "small", title: "Toggle light/dark", onclick: toggleTheme }, "◐", h("span", { class: "lbl" }, " Theme")),
      h("button", { class: "small", title: "Sign out", onclick: signOut }, h("span", { class: "ic-m" }, icon("logout")), h("span", { class: "lbl" }, "Sign out"))),
    h("div", { class: "btns" },
      h("button", { class: "small", title: "Change password", onclick: () => go("password") }, h("span", { class: "ic-m" }, icon("password")), h("span", { class: "lbl" }, "Change password")))));
  go(has(R.chat) ? "chat" : "dashboard");
}

views.password = async (root) => {
  const f = passwordForm(async () => toast("Password changed. Your other sessions were signed out."));
  root.append(h("h2", null, "Change password"),
    h("div", { class: "muted", style: "margin-bottom:10px" }, "Use 12 or more characters, not containing your username and not a common password. Changing it signs you out on every other device."),
    h("form", { class: "card formcol", onsubmit: f.submit }, f.cur, f.next, f.again, f.err, h("div", { class: "row" }, h("button", { class: "primary", type: "submit" }, "Change password"))));
};

// ---------------------------------------------------------------- chat
function esc(s) { return s.replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c])); }
function md(text) {
  return esc(text).split(/```(?:[\w+-]*\n)?/).map((p, i) => i % 2
    ? `<pre><code>${p.replace(/\n$/, "")}</code></pre>`
    : p.replace(/`([^`\n]+)`/g, "<code>$1</code>").replace(/\*\*([^*\n]+)\*\*/g, "<b>$1</b>")).join("");
}

/** The line under the composer once a reply is complete: tokens and cost, then what was saved, cache use, steps and any platform notices. Plain text only. */
function doneSummary(d, notice) {
  const u = d.usage ?? {};
  const parts = [`${num(u.input)} in / ${num(u.output)} out tokens · ${usd(u.costUsd)}`];
  if (d.cached) parts.push("answered from cache");
  if (u.savedUsd > 0) parts.push(`saved ${usd(u.savedUsd)}${u.cacheReadTokens > 0 ? ` (${num(u.cacheReadTokens)} tokens read from cache)` : ""}`);
  if (u.steps > 1) parts.push(`${u.steps} steps`);
  if (notice) parts.push(notice);
  return parts.join(" · ");
}

views.chat = async (root) => {
  const [models, agents] = await Promise.all([api("GET", "/api/models"), api("GET", "/api/agents")]);
  const usableAgents = agents.filter((a) => a.status === "approved" || a.canEdit);
  const targets = [
    ...models.map((m) => [`m:${m.id}`, `Model · ${m.label}`]),
    ...usableAgents.map((a) => [`a:${a.id}`, `Agent · ${a.name}${a.status !== "approved" ? " (" + a.status + ")" : ""}`]),
  ];
  const KEY = `aip:v2:${me.username}`;
  const state = JSON.parse(localStorage.getItem(KEY) || '{"convs":[],"current":null}');
  const save = () => localStorage.setItem(KEY, JSON.stringify(state));
  const cur = () => state.convs.find((c) => c.id === state.current);
  let controller = null;

  const target = select(targets, targets[0]?.[0], () => { const c = cur(); if (c) { c.target = target.value; save(); } });
  const list = h("div", { class: "convs" });
  const wrap = h("div", { class: "wrap" });
  const log = h("div", { class: "log" }, wrap);
  const PLACEHOLDER = "Message… (Enter to send, Shift+Enter for newline)";
  const input = h("textarea", { rows: 1, placeholder: PLACEHOLDER });
  const narrow = matchMedia("(max-width:820px)"); // the long hint does not fit on a phone
  const fitPlaceholder = () => { input.placeholder = narrow.matches ? "Message…" : PLACEHOLDER; };
  fitPlaceholder(); narrow.addEventListener("change", fitPlaceholder);
  const sendBtn = h("button", { class: "primary", type: "submit" }, "Send");
  const stopBtn = h("button", { type: "button", hidden: true, onclick: () => controller?.abort() }, "Stop");
  const meta = h("div", { class: "meta" });

  function bubble(role, text) {
    const d = h("div", { class: "msg " + role });
    if (role === "user") d.textContent = text; else d.innerHTML = md(text);
    wrap.append(h("div", { class: "msgrow " + (role === "user" ? "user" : "bot") },
      h("div", { class: "avatar" }, role === "user" ? me.username[0].toUpperCase() : "✦"), d));
    return d;
  }
  const SUGGESTIONS = [
    ["Explain a concept", "Explain how vector databases work, with a simple analogy"],
    ["Review my code", "What makes a good code review? Give me a checklist"],
    ["Draft something", "Draft a short, friendly status update for my team"],
    ["Plan my day", "Help me prioritise a to-do list with an Eisenhower matrix"],
  ];
  function renderList() {
    list.replaceChildren(...state.convs.map((c) => h("div", { class: "conv" + (c.id === state.current ? " active" : ""), onclick: () => { state.current = c.id; save(); render(); } },
      h("span", null, c.title),
      h("button", { title: "Delete", onclick: (e) => { e.stopPropagation(); state.convs = state.convs.filter((x) => x.id !== c.id); if (state.current === c.id) state.current = state.convs[0]?.id ?? null; save(); render(); } }, "✕"))));
  }
  function render() {
    renderList(); wrap.replaceChildren();
    const c = cur();
    if (c?.target && targets.some(([v]) => v === c.target)) target.value = c.target;
    if (!c || !c.messages.length) wrap.append(h("div", { class: "empty" }, cube(true), h("h2", { class: "gradtext" }, `Hi ${me.username}, how can I help?`),
      h("p", null, targets.length ? "Pick a model or agent on the left, or start with one of these." : "No models are available to your team yet. Ask an admin."),
      targets.length ? h("div", { class: "chips" }, SUGGESTIONS.map(([t, q]) => h("button", { class: "chip", onclick: () => { input.value = q; autosize(); form.requestSubmit(); } }, h("b", null, t), h("small", null, q)))) : null));
    for (const m of c?.messages ?? []) bubble(m.role, m.content);
    log.scrollTop = log.scrollHeight;
  }
  function newConv() {
    const c = { id: crypto.randomUUID(), title: "New chat", messages: [], target: target.value };
    state.convs.unshift(c); state.current = c.id; save(); render();
  }
  const busy = (b) => { sendBtn.hidden = b; stopBtn.hidden = !b; input.disabled = b; if (!b) input.focus(); };

  async function send(text) {
    if (!targets.length) return toast("No models available to your team.", true);
    let c = cur(); if (!c) { newConv(); c = cur(); }
    c.target = target.value;
    c.messages.push({ role: "user", content: text });
    if (c.messages.length === 1) c.title = text.slice(0, 40);
    save(); render();

    const out = bubble("assistant", "…");
    out.replaceChildren();
    const toolsBox = h("div", { class: "tools" }), content = h("div", null, h("span", { class: "typing" }, h("i"), h("i"), h("i")));
    out.append(toolsBox, content);
    let acc = "", notice = "", failed = false;
    controller = new AbortController(); busy(true); meta.textContent = "";
    const [kind, id] = c.target.split(":");
    try {
      const res = await fetch("/api/chat", {
        method: "POST", headers: { "Content-Type": "application/json" }, signal: controller.signal,
        body: JSON.stringify({ messages: c.messages, ...(kind === "a" ? { agentId: Number(id) } : { modelId: Number(id) }) }),
      });
      if (res.status === 401) { showLogin("Session expired"); return; }
      if (!res.ok) throw new Error((await res.json().catch(() => ({}))).error || res.statusText);
      const reader = res.body.getReader(), dec = new TextDecoder(); let buf = "";
      for (;;) {
        const { value, done } = await reader.read(); if (done) break;
        buf += dec.decode(value, { stream: true });
        let i; while ((i = buf.indexOf("\n\n")) >= 0) {
          const raw = buf.slice(0, i); buf = buf.slice(i + 2);
          const ev = /event: (\w+)/.exec(raw)?.[1], data = JSON.parse(/data: (.*)/.exec(raw)?.[1] ?? "{}");
          if (ev === "delta") { acc += data.text; content.innerHTML = md(acc); log.scrollTop = log.scrollHeight; }
          else if (ev === "tool") toolsBox.append(h("span", { class: "pill " + (data.ok ? "ok" : "bad") }, `🔧 ${data.name} ${data.ok ? "✓" : "✗"}`));
          else if (ev === "notice") notice += (notice ? " · " : "") + data.text;
          else if (ev === "error") throw new Error(data.error);
          else if (ev === "done") meta.textContent = doneSummary(data, notice);
        }
      }
    } catch (e) {
      if (e.name !== "AbortError") { failed = true; out.classList.add("err"); content.textContent = (acc ? acc + "\n\n" : "") + "Error: " + e.message; }
    } finally {
      if (acc) c.messages.push({ role: "assistant", content: acc });
      else { c.messages.pop(); input.value = text; }
      controller = null; save(); busy(false);
      if (!acc && !failed) render();
      if (notice && !meta.textContent) meta.textContent = notice; // the run ended without a "done" event: still say why
      window.refreshMeter?.();
    }
  }

  const autosize = () => { input.style.height = "auto"; input.style.height = Math.min(input.scrollHeight, 180) + "px"; };
  input.addEventListener("input", autosize);
  input.addEventListener("keydown", (e) => { if (e.key === "Enter" && !e.shiftKey) { e.preventDefault(); form.requestSubmit(); } });
  const form = h("form", { class: "composer", onsubmit: (e) => { e.preventDefault(); const t = input.value.trim(); if (!t) return; input.value = ""; autosize(); send(t); } },
    h("div", { class: "row" }, input, sendBtn, stopBtn), meta);

  root.append(h("div", { class: "chat" },
    h("aside", null, h("header", null, h("button", { class: "primary", onclick: newConv }, "+ New chat"), target), list),
    h("main", null, log, form)));
  render();
  input.focus();
};

window.addEventListener("load", boot);
