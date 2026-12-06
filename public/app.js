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
};
function icon(name) { const s = document.createElement("span"); s.innerHTML = `<svg viewBox="0 0 24 24"><path d="${ICONS[name] ?? ""}"/></svg>`; return s.firstChild; }
const usd = (n) => (n == null ? "—" : n !== 0 && n < 0.01 ? "$" + n.toFixed(4) : "$" + n.toFixed(2));
const num = (n) => (n ?? 0).toLocaleString();
const when = (iso) => (iso ? new Date(iso).toLocaleString() : "");
const badge = (s) => h("span", { class: "badge " + s }, s);

let toastTimer;
function toast(msg, isErr = false) {
  const t = $("#toast");
  t.textContent = msg; t.className = isErr ? "err" : ""; t.hidden = false;
  clearTimeout(toastTimer); toastTimer = setTimeout(() => (t.hidden = true), isErr ? 6000 : 2500);
}

class ApiError extends Error { constructor(msg, status) { super(msg); this.status = status; } }
async function api(method, url, body) {
  const res = await fetch(url, {
    method, headers: body !== undefined ? { "Content-Type": "application/json" } : {},
    body: body !== undefined ? JSON.stringify(body) : undefined,
  });
  const data = await res.json().catch(() => ({}));
  if (res.status === 401 && url !== "/api/auth/login") { showLogin(); throw new ApiError("Session expired", 401); }
  if (!res.ok) throw new ApiError(data.error || res.statusText, res.status);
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

// ---------------------------------------------------------------- shell
const views = {}; // name -> async (container) => void ; filled by admin.js and chat below
let current = null;

const NAV = [
  ["chat", "Chat", ["user", "builder", "admin"]],
  ["--", "Build", ["builder", "admin"]],
  ["agents", "Agents", ["builder", "admin"]],
  ["servers", "MCP servers", ["builder", "admin"]],
  ["--", "Govern", ["admin"]],
  ["dashboard", "Dashboard", ["admin"]],
  ["approvals", "Approvals", ["admin"]],
  ["teams", "Teams & policy", ["admin"]],
  ["users", "Users & roles", ["admin"]],
  ["models", "Models & pricing", ["admin"]],
  ["audit", "Audit log", ["admin"]],
];

async function boot() {
  try { me = await api("GET", "/api/me"); } catch { return showLogin(); }
  const meterBox = h("div", { class: "meter-line" }), meterBar = h("div", { class: "meter" }, h("i"));
  const nav = h("nav", null, h("div", { class: "brand" }, cube(), h("b", { class: "gradtext" }, "AI Platform")));
  const view = h("div", { id: "view" });
  $("#app").replaceChildren(h("div", { class: "shell" }, nav, view));

  window.refreshMeter = async () => {
    me = await api("GET", "/api/me").catch(() => me);
    const b = me.budget;
    const [spent, limit, label] = b.userLimitUsd != null ? [b.userSpentUsd, b.userLimitUsd, "Your budget"] : b.teamLimitUsd != null ? [b.teamSpentUsd, b.teamLimitUsd, "Team budget"] : [b.userSpentUsd, null, "Spent this month"];
    meterBox.replaceChildren(h("span", null, label), h("b", null, `${usd(spent)}${limit != null ? " / " + usd(limit) : ""}`));
    meterBar.hidden = limit == null;
    if (limit != null) { const pct = Math.min(100, (spent / (limit || 1)) * 100); meterBar.firstChild.style.width = pct + "%"; meterBar.classList.toggle("hot", pct > 80); }
  };
  refreshMeter();

  const go = async (name) => {
    current = name; document.body.classList.toggle("calm", name !== "chat");
    for (const b of nav.querySelectorAll("button.nav")) b.classList.toggle("active", b.dataset.name === name);
    view.replaceChildren(h("div", { class: "muted" }, "Loading…"));
    try { const box = h("div"); await views[name](box); view.replaceChildren(box); }
    catch (e) { if (e.status !== 401) view.replaceChildren(h("div", { class: "bad" }, e.message)); }
  };
  window.reload = () => go(current);
  for (const [name, label, roles] of NAV) {
    if (!roles.includes(me.role)) continue;
    nav.append(name === "--" ? h("div", { class: "sec" }, label) : h("button", { class: "nav", title: label, "data-name": name, onclick: () => go(name) }, icon(name), h("span", null, label)));
  }
  nav.append(h("div", { class: "spacer" }), h("div", { class: "me" },
    h("div", { class: "who" }, h("div", { class: "avatar" }, me.username[0].toUpperCase()),
      h("div", null, h("b", null, me.username), h("span", null, `${me.role}${me.team ? " · " + me.team.name : ""}`))),
    meterBox, meterBar,
    h("div", { class: "btns" },
      h("button", { class: "small", title: "Toggle light/dark", onclick: toggleTheme }, "◐", h("span", { class: "lbl" }, " Theme")),
      h("button", { class: "small", title: "Sign out", onclick: async () => { await api("POST", "/api/auth/logout", {}); showLogin(); } }, h("span", { class: "ic-m" }, icon("logout")), h("span", { class: "lbl" }, "Sign out")))));
  go("chat");
}

// ---------------------------------------------------------------- chat
function esc(s) { return s.replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c])); }
function md(text) {
  return esc(text).split(/```(?:[\w+-]*\n)?/).map((p, i) => i % 2
    ? `<pre><code>${p.replace(/\n$/, "")}</code></pre>`
    : p.replace(/`([^`\n]+)`/g, "<code>$1</code>").replace(/\*\*([^*\n]+)\*\*/g, "<b>$1</b>")).join("");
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
          else if (ev === "done") meta.textContent = `${num(data.usage.input)} in / ${num(data.usage.output)} out tokens · ${usd(data.usage.costUsd)}${notice ? " · " + notice : ""}`;
        }
      }
    } catch (e) {
      if (e.name !== "AbortError") { failed = true; out.classList.add("err"); content.textContent = (acc ? acc + "\n\n" : "") + "Error: " + e.message; }
    } finally {
      if (acc) c.messages.push({ role: "assistant", content: acc });
      else { c.messages.pop(); input.value = text; }
      controller = null; save(); busy(false);
      if (!acc && !failed) render();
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
