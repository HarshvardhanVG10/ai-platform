// Build + govern screens. Relies on helpers from app.js (h, select, api, act, usd, has, R, me, ...).
// Departments, Systems and Security live in enterprise.js. Who may see what is decided by the server; the role checks
// here only decide what to show (see R in app.js).

const table = (headers, rows) =>
  h("div", { class: "tablewrap" }, h("table", null, h("thead", null, h("tr", null, headers.map((x) => h("th", null, x)))),
    h("tbody", null, rows.length ? rows.map((r) => h("tr", null, r.map((c) => h("td", null, c)))) : h("tr", null, h("td", { colSpan: headers.length, class: "muted" }, "Nothing here yet.")))));

/** Checkbox group. items: [{id,label}] ; returns { node, get() -> checked ids } */
function checks(items, selected = [], disabled = false) {
  const boxes = items.map((it) => ({ id: it.id, el: h("input", { type: "checkbox", checked: selected.includes(it.id), disabled }) }));
  return {
    node: h("div", { class: "checks" }, items.length ? items.map((it, i) => h("label", null, boxes[i].el, it.label)) : h("span", { class: "muted" }, "none available")),
    get: () => boxes.filter((b) => b.el.checked).map((b) => b.id),
  };
}
const hbar = (value, max, over) => { const i = h("i"); i.style.width = Math.min(100, max ? (value / max) * 100 : 0) + "%"; return h("div", { class: "hbar" + (over ? " over" : "") }, i); };
const textInput = (value, ph, extra = {}) => h("input", { value: value ?? "", placeholder: ph ?? "", ...extra });
const numInput = (value, ph, extra = {}) => h("input", { type: "number", min: 0, step: "any", value: value ?? "", placeholder: ph ?? "", ...extra });
const toNum = (el) => (el.value === "" ? null : Number(el.value));
const safeJson = (s) => { try { return s ? JSON.parse(s) : null; } catch { return null; } };
/** A control with a visible label and optional helper text under it. Helper items may be strings or nodes. */
const field = (label, control, ...help) => h("label", { class: "field" }, h("span", { class: "lbl" }, label), control, help.flat().filter(Boolean).map((x) => (x instanceof Node ? x : h("small", null, x))));
/** Same for a checkbox: the box and its label on one line, helper text indented below. */
const checkField = (box, label, ...help) => h("label", { class: "field check" }, box, h("span", { class: "lbl" }, label), help.flat().filter(Boolean).map((x) => (x instanceof Node ? x : h("small", null, x))));
/** Money that can be slightly negative (the call that writes a cache costs a little extra). */
const signedUsd = (n) => (n < 0 ? "−" + usd(-n) : usd(n));
const pctOf = (x) => `${((x ?? 0) * 100).toFixed(x > 0 && x < 0.1 ? 1 : 0)}%`;
/** "up to 25 steps · $1.00 · 300s" from an agent's effective limits; `full` adds the output-token limit. */
const limitsLine = (L, full) => `up to ${plural(L.maxSteps, "step")} · ${usd(L.maxRunUsd)} · ${L.maxSeconds}s${full ? ` · ${num(L.maxOutputTokens)} output tokens per answer` : ""}`;
/** Only the limits somebody set on purpose (null = platform default). */
const limitsSet = (l) => {
  const p = [];
  if (l?.maxSteps != null) p.push(plural(l.maxSteps, "step"));
  if (l?.maxRunUsd != null) p.push(usd(l.maxRunUsd));
  if (l?.maxSeconds != null) p.push(`${l.maxSeconds}s`);
  if (l?.maxOutputTokens != null) p.push(`${num(l.maxOutputTokens)} output tokens`);
  return p.length ? p.join(" · ") : "platform default";
};

const LEVELS = ["public", "internal", "confidential", "restricted"];
const levelSelect = (value, extra) => select(LEVELS.map((l) => [l, l]), value ?? "internal", extra);
const classBadge = (name) => h("span", { class: "badge c-" + name, title: "Data classification" }, name);
const policySummary = (p) => (p && Object.keys(p).length ? Object.entries(p).map(([k, x]) => `${k}: ${x}`).join(" · ") : "none set");

/** Approve/reject-style button. Negative decisions ask first. `extra` may be a function returning more body fields. */
const decide = (url, decision, msg, label, extra) => {
  const negative = decision === "reject" || decision === "suspend";
  return h("button", { class: "small " + (negative ? "danger" : "primary"), onclick: async () => {
    if (negative && !confirm(`${label ?? "Reject"}? This takes effect immediately.`)) return;
    if (await act(() => api("POST", url, { decision, ...(typeof extra === "function" ? extra() : {}) }), msg)) reload();
  } }, label ?? (decision === "approve" ? "Approve" : "Reject"));
};
/** Like act(), and also writes the server's message next to the form so it is not missed. */
const actIn = async (box, fn, okMsg) => {
  box.textContent = "";
  return act(async () => { try { return await fn(); } catch (e) { if (e.status !== 401) box.textContent = e.message; throw e; } }, okMsg);
};

const DLP_CATS = [["secret", "Secrets: keys, tokens, passwords"], ["pii", "Personal and financial ids"], ["contact", "Emails and phone numbers"], ["injection", "Prompt injection in tool output"]];
/**
 * Editor for a DLP policy. inherit=true (teams, departments): each field may be left at "inherit" and get() returns only what was set (or null).
 * inherit=false (platform): get() returns every field.
 */
function dlpEditor(policy, inherit = true, disabled = false) {
  const sel = {};
  const rows = DLP_CATS.map(([k, label]) => {
    const levels = (k === "injection" ? ["off", "flag", "block"] : ["off", "flag", "redact", "block"]).map((l) => [l, l]);
    sel[k] = select(inherit ? [["", "inherit"], ...levels] : levels, policy?.[k] ?? (inherit ? "" : "off"));
    sel[k].disabled = disabled;
    return h("label", { class: "dlp" }, h("span", null, label), sel[k]);
  });
  const buf = h("input", { type: "checkbox", checked: !!policy?.bufferOutput, disabled });
  return {
    node: h("div", { class: "dlp-grid" }, rows, h("label", { class: "dlp" }, h("span", null, "Hold replies until scanned"), buf)),
    get() {
      const out = {};
      for (const k of Object.keys(sel)) if (sel[k].value) out[k] = sel[k].value;
      if (inherit) { if (buf.checked) out.bufferOutput = true; return Object.keys(out).length ? out : null; }
      out.bufferOutput = buf.checked; return out;
    },
  };
}

/** Table of a server version's tools with an "expose to models" checkbox. tools: [{name, description, destructive? | annotations}] */
function toolPicker(tools, exposed) {
  const destructive = (t) => t.destructive ?? t.annotations?.destructiveHint === true;
  const boxes = tools.map((t) => h("input", { type: "checkbox", checked: exposed.includes(t.name) }));
  return {
    node: table(["Expose", "Tool", "Description", "Flags"], tools.map((t, i) => [boxes[i], h("b", null, t.name), t.description ?? "",
      destructive(t) ? h("span", { class: "badge high", title: "The server marks this tool as destructive, so it is off unless you switch it on" }, "destructive") : t.annotations?.readOnlyHint ? h("span", { class: "badge ok" }, "read-only") : ""])),
    get: () => tools.filter((_, i) => boxes[i].checked).map((t) => t.name),
  };
}

// ---------------------------------------------------------------- dashboard
views.dashboard = async (root) => {
  const days = Number(sessionStorage.getItem("dashDays")) || 30;
  const s = await api("GET", `/api/admin/stats?days=${days}`);
  const t = s.totals;
  const errRate = t.requests ? ((t.errors + t.denied) / t.requests) * 100 : 0;
  const maxDay = Math.max(0, ...s.byDay.map((d) => d.costUsd));
  const bars = h("div", { class: "bars" }, s.byDay.map((d) => { const i = h("i", { title: `${d.day}: ${usd(d.costUsd)} · ${d.requests} requests` }); i.style.height = Math.max(3, (d.costUsd / (maxDay || 1)) * 100) + "%"; return i; }));
  const grp = (title, rows) => h("div", null, h("h3", null, title), table(["Name", "Requests", "Errors", "Denied", "Tokens in / out", "Cost"],
    rows.map((r) => [r.name, num(r.requests), num(r.errors), num(r.denied), `${num(r.inputTokens)} / ${num(r.outputTokens)}`, usd(r.costUsd)])));
  const budgetRows = [...s.budgets.departments.map((b) => ["Department", b.name, b]), ...s.budgets.teams.map((b) => ["Team", b.name, b]), ...s.budgets.users.map((b) => ["User", b.name, b])];
  const scoped = me.role !== "admin" && me.department;
  const findings = s.security.reduce((n, x) => n + x.n, 0), severe = s.security.filter((x) => x.severity === "high" || x.severity === "critical").reduce((n, x) => n + x.n, 0);

  put(root, 
    h("div", { class: "row" }, h("h2", { style: "margin:0" }, "Dashboard"), h("span", { class: "grow" }),
      select([[7, "Last 7 days"], [30, "Last 30 days"], [90, "Last 90 days"]], days, (e) => { sessionStorage.setItem("dashDays", e.target.value); reload(); })),
    h("div", { class: "muted", style: "margin-bottom:12px" }, `Usage, spend, reliability and security findings for the period. ${scoped ? `Scoped to your department (${me.department.name}).` : "Covers every department."}`),
    h("div", { class: "grid" },
      ...[["Requests", num(t.requests)], ["Spend", usd(t.costUsd)], ...(t.savedUsd > 0 ? [["Saved by optimisations", usd(t.savedUsd)]] : []), ["Tokens in / out", `${num(t.inputTokens)} / ${num(t.outputTokens)}`],
        ["Avg latency", `${num(t.avgLatencyMs)} ms`], ["p95 latency", `${num(t.p95LatencyMs)} ms`], ["Errors + denied", `${t.errors + t.denied} (${errRate.toFixed(1)}%)`],
        ["Security findings", `${num(findings)}${severe ? ` (${severe} high)` : ""}`]]
        .map(([l, v]) => h("div", { class: "stat" }, h("b", null, v), h("span", null, l)))),
    h("h3", null, "Daily spend"), bars,
    h("div", { class: "row" }, h("h3", { style: "margin:22px 0 10px" }, "Security findings"), h("span", { class: "grow" }), h("button", { class: "small", onclick: () => navigate("security") }, "Open Security")),
    h("div", { class: "muted", style: "margin-bottom:8px" }, "Detections by the data-loss, prompt-injection, access and rate-limit gates. They record what was seen, never the data itself."),
    table(["Kind", "Severity", "Findings"], s.security.map((x) => [x.kind, h("span", { class: "badge " + x.severity }, x.severity), num(x.n)])),
    h("h3", null, `Budgets · ${s.budgets.month}`),
    table(["Scope", "Name", "Spent", "Limit", "Used"], budgetRows.map(([scope, name, b]) => [scope, name, usd(b.spentUsd), usd(b.limitUsd), h("div", null, hbar(b.spentUsd, b.limitUsd, b.spentUsd >= b.limitUsd), `${b.limitUsd ? Math.round((b.spentUsd / b.limitUsd) * 100) : 0}%`)])),
    has(R.auditors) && grp("By department", s.byDepartment),
    grp("By source", s.bySource), grp("By user", s.byUser), grp("By team", s.byTeam), grp("By model", s.byModel), grp("By agent", s.byAgent),
    h("h3", null, "Tool usage"),
    table(["Server", "Tool", "Calls", "Failures", "Avg latency"], s.tools.map((x) => [x.server, x.tool, num(x.calls), num(x.failures), `${num(x.avgLatencyMs)} ms`])));
};

// ---------------------------------------------------------------- savings
views.savings = async (root) => {
  const days = Number(sessionStorage.getItem("savDays")) || 30;
  const s = await api("GET", `/api/admin/savings?days=${days}`);
  const t = s.totals;
  const scoped = me.role !== "admin" && me.department;
  const mechanisms = [
    ["Prompt caching", t.promptCacheUsd, `The provider re-reads the stable start of a request (tools, system prompt, earlier turns) at about 10% of the normal price. ${num(t.cacheReadTokens)} of ${num(t.inputTokens)} input tokens (${pctOf(t.cacheHitRate)}) came from the cache.`],
    ["Cheaper fallback model", t.fallbackUsd, `Near a budget limit the request used the model's cheaper fallback model instead of being stopped. ${plural(t.fallbackRequests, "request")} in this period.`],
    ["Trimmed context", t.contextTrimUsd, `Old tool results were dropped in long agent runs. This is an estimate: tokens removed, priced at the normal input rate. Longest request: ${plural(t.longestRunSteps, "model call")}.`],
    ["Response cache", t.responseCacheUsd, `${plural(t.responseCacheHits, "answer")} served from the stored-answer cache. It is off unless a platform admin turns it on.`],
  ];
  const total = Math.max(0, t.savedUsd);
  const maxDay = Math.max(0, ...s.byDay.map((d) => d.savedUsd));
  const bars = h("div", { class: "bars", role: "img", "aria-label": "Savings per day" }, s.byDay.map((d) => {
    const i = h("i", { title: `${d.day}: saved ${signedUsd(d.savedUsd)} · spent ${usd(d.costUsd)}` });
    i.style.height = Math.max(3, (Math.max(0, d.savedUsd) / (maxDay || 1)) * 100) + "%"; return i;
  }));
  const top = (title, rows, none) => h("div", null, h("h3", null, title), table(["Name", "Requests", "Spent", "Saved"], rows.map((r) => [r.name === "(none)" && none ? none : r.name, num(r.requests), usd(r.costUsd), signedUsd(r.savedUsd)])));
  const settingsBox = has(R.platform) ? h("div") : null;

  put(root,
    h("div", { class: "row" }, h("h2", { style: "margin:0" }, "Savings"), h("span", { class: "grow" }),
      h("label", { class: "inline" }, h("span", { class: "muted" }, "Period"),
        select([[7, "Last 7 days"], [30, "Last 30 days"], [90, "Last 90 days"]], days, (e) => { sessionStorage.setItem("savDays", e.target.value); reload(); }))),
    h("div", { class: "muted", style: "margin-bottom:12px" }, `What the platform saved automatically by caching, trimming and choosing cheaper models, from ${plural(t.requests, "successful request")}. ${scoped ? `Scoped to your department (${me.department.name}).` : "Covers every department."}`),
    h("div", { class: "grid" },
      ...[["Spent", usd(t.costUsd)], ["Saved", signedUsd(t.savedUsd)], ["Would have cost", usd(t.withoutOptimisationsUsd)], ["Cache hit rate", pctOf(t.cacheHitRate)]]
        .map(([l, v]) => h("div", { class: "stat" }, h("b", null, v), h("span", null, l)))),
    t.savedUsd > 0 ? null : h("div", { class: "card muted" }, "Nothing saved yet: savings appear as agents and chats repeat large prompts."),
    h("h3", null, "Where the savings came from"),
    table(["Mechanism", "Saved", "Share"], mechanisms.map(([name, usdSaved, text]) => [
      h("div", null, h("b", null, name), h("div", { class: "muted" }, text)), signedUsd(usdSaved), h("div", null, hbar(Math.max(0, usdSaved), total), total ? pctOf(Math.max(0, usdSaved) / total) : "0%")])),
    s.note && h("div", { class: "muted", style: "margin-top:8px" }, s.note),
    t.savedUsd > 0 && [h("h3", null, "Saved per day"), bars,
      top("Top agents by savings", s.byAgent, "(no agent: direct model or system calls)"), has(R.auditors) && top("Top departments by savings", s.byDepartment), top("Top models by savings", s.byModel)],
    settingsBox);
  if (settingsBox) await savingsSettings(settingsBox);
};

/** Platform admins only: the switches behind the savings, bound to /api/admin/optimizer. */
async function savingsSettings(box) {
  let o;
  try { o = await api("GET", "/api/admin/optimizer"); } catch (e) { if (e.status !== 401) box.replaceChildren(h("div", { class: "bad" }, e.message)); return; }
  const st = o.settings, d = o.defaults, err = h("div", { class: "bad" });
  const flag = (k) => h("input", { type: "checkbox", checked: !!st[k] });
  const whole = (k, min, max) => numInput(st[k], String(d[k]), { step: 1, min, max });
  const f = {
    promptCaching: flag("promptCaching"), contextTrim: flag("contextTrim"), responseCache: flag("responseCache"),
    toolResultMaxChars: whole("toolResultMaxChars", 1000, 500000), contextSoftTokens: whole("contextSoftTokens", 5000, 1000000), keepRecentToolTurns: whole("keepRecentToolTurns", 1, 50),
    budgetFallbackPct: whole("budgetFallbackPct", 0, 99), responseCacheTtlMinutes: whole("responseCacheTtlMinutes", 1, 10080),
  };
  const read = () => Object.fromEntries(Object.entries(f).map(([k, el]) => [k, el.type === "checkbox" ? el.checked : el.value === "" ? null : Number(el.value)]));
  const save = async () => {
    const r = await actIn(err, () => api("PUT", "/api/admin/optimizer", { settings: read() }));
    if (!r) return;
    toast(r.purgedCachedAnswers ? `Savings settings saved. ${plural(r.purgedCachedAnswers, "stored answer")} deleted.` : "Savings settings saved");
    await savingsSettings(box);
  };
  const purge = async () => {
    if (!confirm("Delete every stored answer now? Nothing else changes; new answers are stored again if the response cache is on.")) return;
    const r = await actIn(err, () => api("POST", "/api/admin/optimizer/cache/purge", {}));
    if (!r) return;
    toast(`Deleted ${plural(r.purged, "stored answer")}`);
    await savingsSettings(box);
  };
  box.replaceChildren(h("h3", null, "Savings settings"),
    h("div", { class: "card" },
      h("div", { class: "muted", style: "margin-bottom:8px" }, "Platform-wide switches. They change what happens on the next request and are written to the audit log. None of them widens access: security checks run first."),
      !o.promptCachingAvailable && h("div", { class: "warn" }, "The model provider rejected caching; it is off until the server restarts."),
      h("div", { class: "fields" },
        checkField(f.promptCaching, "Prompt caching", "The provider re-reads the stable start of a request at about 10% of the normal price. Recommended."),
        checkField(f.contextTrim, "Trim old tool results in long agent runs", "Applies to platform agents. External systems also need their owner to opt in on the system's page."),
        checkField(f.responseCache, "Response cache (off by default)", "Answers an identical, tool-free request from a stored answer instead of calling the model.",
          h("small", { class: "warn" }, "Stores model answers (encrypted, expiring). Turning it off deletes them.")),
        field("Longest tool result kept (characters)", f.toolResultMaxChars, `Longer results are cut, keeping the start and the end, so one huge result is not paid for again on every step. 1,000 to 500,000. Default ${num(d.toolResultMaxChars)}.`),
        field("Start trimming at about (tokens)", f.contextSoftTokens, `Old tool results are only dropped once the conversation is this large. 5,000 to 1,000,000. Default ${num(d.contextSoftTokens)}.`),
        field("Recent tool turns always kept", f.keepRecentToolTurns, `The newest tool exchanges are never trimmed. 1 to 50. Default ${num(d.keepRecentToolTurns)}.`),
        field("Use the fallback model at (% of budget used)", f.budgetFallbackPct, `Near a budget limit a request uses the model's cheaper fallback (set under Models & pricing) if the caller may use it. 0 means never. Default ${d.budgetFallbackPct}.`),
        field("Keep stored answers for (minutes)", f.responseCacheTtlMinutes, `Only used while the response cache is on. 1 to 10,080 (one week). Default ${num(d.responseCacheTtlMinutes)}.`)),
      h("div", { class: "row" }, h("button", { class: "primary", onclick: save }, "Save savings settings"),
        h("span", { class: "grow" }),
        h("span", { class: "muted", id: "cache-status" }, `Response cache: ${plural(o.cache.entries, "stored answer")}, ${plural(o.cache.hits, "hit")} so far${o.cache.maxEntries ? ` (holds up to ${num(o.cache.maxEntries)})` : ""}`),
        h("button", { class: "small danger", onclick: purge }, "Delete stored answers")),
      err, o.note && h("div", { class: "muted" }, o.note)));
}

// ---------------------------------------------------------------- approvals
views.approvals = async (root) => {
  const a = await api("GET", "/api/admin/approvals");
  const platform = has(R.platform);

  const mcpCard = (v) => {
    const picker = toolPicker(v.tools, v.defaultExposed);
    return h("div", { class: "card" },
      h("div", { class: "row" }, h("b", null, `${v.server} @ ${v.version}`), classBadge(v.classification), h("span", { class: "muted" }, `requested by ${v.requester ?? "?"}`), h("span", { class: "grow" }),
        h("button", { class: "small primary", onclick: async () => {
          const allowed = picker.get();
          if (!allowed.length && !confirm("No tools are checked, so models will not be able to call anything on this server. Approve anyway?")) return;
          if (await act(() => api("POST", `/api/admin/mcp/versions/${v.id}/decision`, { decision: "approve", allowedTools: allowed }), "Approved and activated")) reload();
        } }, "Approve checked tools"),
        decide(`/api/admin/mcp/versions/${v.id}/decision`, "reject", "Rejected")),
      h("div", { class: "muted" }, v.url),
      h("div", null, "Least privilege: models can call only the tools you leave checked. Tools the server flags as destructive start unchecked."),
      picker.node);
  };
  const agentCard = (g) => h("div", { class: "card" },
    h("div", { class: "row" }, h("b", null, `${g.name} (v${g.version})`), h("span", { class: "muted" }, `by ${g.owner ?? "?"} · model ${g.model} · tools: ${g.servers.join(", ") || "none"}`), h("span", { class: "grow" }),
      decide(`/api/admin/agents/${g.id}/decision`, "approve", "Agent approved", undefined, () => ({ version: g.version })), decide(`/api/admin/agents/${g.id}/decision`, "reject", "Agent rejected")),
    g.description && h("div", { class: "muted" }, g.description),
    g.effectiveLimits && h("div", { class: "muted" }, `Run limits: ${limitsLine(g.effectiveLimits, true)}`),
    h("pre", { class: "prompt" }, g.systemPrompt));
  const systemCard = (x) => h("div", { class: "card" },
    h("div", { class: "row" }, h("b", null, x.name), h("span", { class: "badge" }, x.framework), classBadge(x.classification), h("span", { class: "muted" }, `by ${x.owner ?? "?"}`), h("span", { class: "grow" }),
      decide(`/api/systems/${x.id}/decision`, "approve", "System approved"), decide(`/api/systems/${x.id}/decision`, "reject", "System rejected")),
    x.description && h("div", null, x.description), x.repoUrl && h("div", { class: "muted" }, `Repository: ${x.repoUrl}`),
    h("div", { class: "muted" }, "Approving lets the owner issue API keys. The system then calls the governed gateway with its team's models, budget and DLP policy."));
  const none = h("div", { class: "muted" }, "None pending.");

  put(root, h("h2", null, "Pending approvals"),
    h("div", { class: "muted", style: "margin-bottom:10px" }, "Nothing new is usable until it is approved. Approving a tool server version also fixes exactly which tools models may call."),
    platform ? [h("h3", null, "MCP server versions"), ...(a.mcpVersions.length ? a.mcpVersions.map(mcpCard) : [none])]
      : h("div", { class: "muted" }, "New MCP server versions are reviewed by the platform administrators."),
    h("h3", null, "Agents"), ...(a.agents.length ? a.agents.map(agentCard) : [none]),
    h("h3", null, "Systems"), ...(a.systems.length ? a.systems.map(systemCard) : [none]));
};

// ---------------------------------------------------------------- agents
views.agents = async (root) => {
  const manager = has(R.manage), isAdmin = me.role === "admin";
  // builders cannot list /admin/models; they see the models their team was granted
  const [agents, models, servers, depts, cap] = await Promise.all([api("GET", "/api/agents"), manager ? api("GET", "/api/admin/models") : api("GET", "/api/models"), api("GET", "/api/mcp/servers"), manager ? api("GET", "/api/admin/departments") : null, api("GET", "/api/capacity")]);
  const raise = cap.canRaiseAbove === "ceiling";
  // [key, label, step, how to print a value]
  const LIMITS = [["maxSteps", "Tool steps per run", 1, num], ["maxRunUsd", "Dollars per run", "any", usd], ["maxSeconds", "Seconds per run", 1, num], ["maxOutputTokens", "Output tokens per answer", 1, num]];
  const modelList = models.filter((m) => m.enabled !== false).map((m) => ({ id: m.id, label: m.label, max: m.maxClassification }));
  const modelName = (id) => modelList.find((m) => m.id === id)?.label ?? `#${id}`;
  const serverName = (id) => servers.find((s) => s.id === id)?.name ?? `#${id}`;
  const deptName = (id) => depts?.find((d) => d.id === id)?.name ?? "—";

  const formBox = h("div"), histBox = h("div");
  function form(a) {
    const name = textInput(a?.name, "Name"), desc = textInput(a?.description, "Short description");
    const prompt = h("textarea", { rows: 6, placeholder: "System prompt: what this agent is for and how it should behave", value: a?.systemPrompt ?? "" });
    const model = select(modelList.map((m) => [m.id, m.max ? `${m.label} (up to ${m.max} data)` : m.label]), a?.modelId ?? modelList[0]?.id);
    const tools = checks(servers.filter((s) => s.versions.some((v) => v.isActive)).map((s) => ({ id: s.id, label: `${s.name} (${s.classification})` })), a?.serverIds ?? []);
    const err = h("div", { class: "bad" });
    const lim = Object.fromEntries(LIMITS.map(([k, , step]) => {
      const b = cap.agents[k], mine = a?.limits?.[k] ?? 0;
      return [k, numInput(a?.limits?.[k], String(b.default), { step, min: step === "any" ? 0.01 : 1, max: Math.max(raise ? b.max : b.default, mine) })];
    }));
    const save = async () => {
      const body = { name: name.value, description: desc.value, systemPrompt: prompt.value, modelId: Number(model.value), serverIds: tools.get(),
        limits: Object.fromEntries(LIMITS.map(([k]) => [k, toNum(lim[k])])) }; // empty box = null = the platform default
      const r = await actIn(err, () => (a ? api("PATCH", `/api/agents/${a.id}`, body) : api("POST", "/api/agents", body)), a ? "Agent updated" : "Agent created");
      if (r) { if (r.status === "pending") toast("Saved. It needs approval before others can use it."); reload(); }
    };
    formBox.replaceChildren(h("div", { class: "card" }, h("h3", { style: "margin-top:0" }, a ? `Edit ${a.name}` : "New agent"),
      h("div", { class: "row" }, name, desc, model), prompt,
      h("div", null, "Tools (only servers with an approved, active version). A model can only use tool servers whose data classification it is approved for:"), tools.node,
      h("fieldset", { class: "group" }, h("legend", null, "Run limits"),
        h("div", { class: "muted" }, `How far one run of this agent may go. Leave a box empty to use the platform default (shown greyed out). ${raise
          ? "As a department or platform admin you can set values up to the ceiling."
          : "Builders can set values up to the default; only a department or platform admin can go higher, up to the ceiling."} Budgets and security checks still apply at every step.`),
        h("div", { class: "fields" }, LIMITS.map(([k, label, , fmt]) => field(label, lim[k], `Default ${fmt(cap.agents[k].default)} · ceiling ${fmt(cap.agents[k].max)}`))),
        h("div", { class: "muted" }, `Built in for every agent: up to ${plural(cap.parallelTools, "tool call")} run in parallel, an answer cut off by the output limit continues automatically, and an agent repeating the same tool call is stopped.`)),
      err,
      h("div", { class: "row" }, h("button", { class: "primary", onclick: save }, a ? "Save changes" : "Create agent"), a && h("button", { onclick: () => form() }, "Cancel"),
        !isAdmin && h("span", { class: "muted" }, "New agents and edits may need approval from another administrator before others can use them."))));
  }
  form();

  async function history(a) {
    const vs = await act(() => api("GET", `/api/agents/${a.id}/versions`));
    if (!vs) return;
    histBox.replaceChildren(h("div", { class: "row" }, h("h3", { style: "margin:14px 0 6px" }, `Version history · ${a.name}`), h("span", { class: "grow" }), h("button", { class: "small", onclick: () => histBox.replaceChildren() }, "Close")),
      h("div", { class: "muted", style: "margin-bottom:8px" }, "Every change is kept. Restoring an old version creates a new version (history is never rewritten) and goes through the normal approval rule. It brings back the prompt, model and tools; the run limits stay as they are now."),
      table(["Version", "Changed by", "When", "Model", "Tools", "Run limits", "Prompt", ""], vs.map((v) => [
        h("span", null, `v${v.version} `, v.version === a.version && h("span", { class: "badge active" }, "current")), v.changedBy ?? "?", when(v.createdAt), modelName(v.modelId),
        v.serverIds.map(serverName).join(", ") || "—", limitsSet(v.limits), h("details", null, h("summary", null, "view"), h("pre", { class: "prompt" }, v.systemPrompt)),
        v.version !== a.version && h("button", { class: "small", onclick: async () => {
          if (!confirm(`Restore v${v.version} of ${a.name} as a new version?`)) return;
          const r = await act(() => api("POST", `/api/agents/${a.id}/rollback`, { version: v.version }));
          if (r) { toast(`Restored as v${r.version}.${r.status === "pending" ? " It needs approval before others can use it." : ""}`); reload(); }
        } }, "Restore")])));
    histBox.scrollIntoView({ block: "nearest" });
  }

  put(root, h("h2", null, "Agents"),
    h("div", { class: "muted", style: "margin-bottom:10px" }, "An agent is a saved prompt, a model and a set of tools. Changes are versioned, can be rolled back, and are approved before others can use them."),
    table(["Name", "Status", "Model", "Tools", manager && "Department", "Owner", ""].filter((x) => x !== false), agents.map((a) => [
      h("div", null, h("b", null, a.name), h("div", { class: "muted" }, [`v${a.version}`, a.description].filter(Boolean).join(" · ")),
        a.effectiveLimits && h("div", { class: "muted nowrap", title: `What one run of this agent may use, including up to ${num(a.effectiveLimits.maxOutputTokens)} output tokens per answer. Set in the agent's Run limits.` }, limitsLine(a.effectiveLimits), Object.values(a.limits ?? {}).some((x) => x != null) && " (custom)")), badge(a.status), modelName(a.modelId),
      a.serverIds.map(serverName).join(", ") || "—", ...(manager ? [deptName(a.departmentId)] : []), a.owner,
      h("div", { class: "row" },
        a.canEdit && h("button", { class: "small", onclick: () => { form(a); formBox.scrollIntoView(); } }, "Edit"),
        a.canEdit && h("button", { class: "small", onclick: () => history(a) }, "History"),
        manager && a.status !== "approved" && decide(`/api/admin/agents/${a.id}/decision`, "approve", "Approved", undefined, () => ({ version: a.version })),
        manager && a.status === "approved" && decide(`/api/admin/agents/${a.id}/decision`, "reject", "Revoked", "Revoke"),
        a.canEdit && h("button", { class: "small danger", onclick: async () => { if (confirm(`Delete agent ${a.name}?`) && await act(() => api("DELETE", `/api/agents/${a.id}`), "Deleted")) reload(); } }, "Delete")),
    ])),
    manager && h("div", { class: "muted", style: "margin-top:8px" }, "Which teams can use an agent is set under Teams & policy."),
    histBox, formBox);
};

// ---------------------------------------------------------------- MCP servers
views.servers = async (root) => {
  const servers = await api("GET", "/api/mcp/servers");
  const isAdmin = has(R.platform);
  const mine = (s) => isAdmin || s.owner === me.username || (me.role === "dept_admin" && s.departmentId === me.department?.id);
  const name = textInput("", "Name"), url = textInput("", "http://host:port/mcp", { size: 30 }), desc = textInput("", "Description"), ver = textInput("1.0.0", "Version", { size: 8 });
  const cls = levelSelect("internal"), hdr = textInput("Authorization", "Auth header", { size: 14 }), secret = textInput("", "Credential (optional)", { type: "password", size: 20, autocomplete: "off" });
  const regErr = h("div", { class: "bad" });
  const register = async () => {
    const body = { name: name.value, url: url.value, description: desc.value, version: ver.value, classification: cls.value };
    if (secret.value) { body.authHeader = hdr.value; body.authSecret = secret.value; }
    const r = await actIn(regErr, () => api("POST", "/api/mcp/servers", body), "Registered");
    if (r) { if (!isAdmin) toast("Registered. A platform admin must approve this version before it can be used."); reload(); }
  };

  const toolPills = (v) => h("div", { class: "pills" }, v.tools.length ? v.tools.map((t) => {
    const hidden = v.status === "approved" && !t.exposed;
    return h("span", { class: "pill" + (v.status === "approved" && t.exposed ? " ok" : ""), title: t.description ?? "" }, t.name, t.annotations?.destructiveHint ? " (destructive)" : "", hidden ? " · hidden" : "");
  }) : "—");

  put(root, h("h2", null, "MCP servers"),
    h("div", { class: "muted", style: "margin-bottom:10px" }, "Tool servers are registered once, classified by the sensitivity of the data they return, and approved per version. Models see only the tools an administrator exposed."),
    h("div", { class: "card" }, h("h3", { style: "margin-top:0" }, "Register a server"),
      h("div", { class: "row" }, name, url, ver, desc, cls),
      h("div", { class: "row" }, hdr, secret, h("span", { class: "muted" }, "Credential is encrypted at rest, sent to the server only, and can never be read back."), h("span", { class: "grow" }), h("button", { class: "primary", onclick: register }, "Register")),
      regErr,
      h("div", { class: "muted" }, "The platform connects to the URL to read its tools. Data classification decides which models may be combined with this server. Demo: node demo-mcp-server.js → http://127.0.0.1:3100/mcp")),
    ...servers.map((s) => {
      const nv = textInput("", "New version", { size: 10 }), nu = textInput(s.versions[0]?.url ?? "", "URL", { size: 32 });
      const editor = h("div"), credErr = h("div", { class: "bad" });
      const chg = levelSelect(s.classification);
      const ch = textInput(s.authHeader ?? "Authorization", "Header", { size: 14 }), cs = textInput("", s.hasCredential ? "New credential" : "Credential", { type: "password", size: 22, autocomplete: "off" });
      const openEditor = (v) => {
        const p = toolPicker(v.tools, v.tools.filter((t) => t.exposed).map((t) => t.name));
        editor.replaceChildren(h("div", { class: "card" }, h("b", null, `Exposed tools · ${s.name} @ ${v.version}`),
          h("div", { class: "muted" }, "Only checked tools are visible to models. This takes effect at once and needs no new version."), p.node,
          h("div", { class: "row" }, h("button", { class: "small primary", onclick: async () => { if (await act(() => api("POST", `/api/admin/mcp/versions/${v.id}/pin`, { allowedTools: p.get() }), "Exposed tools updated")) reload(); } }, "Save"),
            h("button", { class: "small", onclick: () => editor.replaceChildren() }, "Cancel"))));
      };
      return h("div", { class: "card" },
        h("div", { class: "row" }, h("b", null, s.name), classBadge(s.classification), s.hasCredential && h("span", { class: "badge ok", title: `Sent as the ${s.authHeader} header` }, "credential set"),
          h("span", { class: "muted" }, `tool prefix: ${s.slug}__ · owner: ${s.owner ?? "?"} · ${s.description ?? ""}`), h("span", { class: "grow" }),
          isAdmin && [chg, h("button", { class: "small", onclick: async () => { if (await act(() => api("PATCH", `/api/admin/mcp/servers/${s.id}`, { classification: chg.value }), "Classification updated")) reload(); } }, "Set classification")],
          isAdmin && h("button", { class: "small danger", onclick: async () => { if (confirm(`Delete ${s.name} and all its versions?`) && await act(() => api("DELETE", `/api/mcp/servers/${s.id}`), "Deleted")) reload(); } }, "Delete")),
        table(["Version", "Status", "URL", "Tools (green = exposed to models)", ""], s.versions.map((v) => [
          h("span", null, v.version, " ", v.isActive && badge("active")), badge(v.status), v.url, toolPills(v),
          isAdmin && h("div", { class: "row" },
            v.status === "pending" && h("button", { class: "small primary", onclick: () => navigate("approvals") }, "Review"),
            v.status === "pending" && decide(`/api/admin/mcp/versions/${v.id}/decision`, "reject", "Rejected"),
            v.status === "approved" && h("button", { class: "small", onclick: () => openEditor(v) }, "Exposed tools"),
            v.status === "approved" && !v.isActive && h("button", { class: "small", onclick: async () => { if (await act(() => api("POST", `/api/admin/mcp/versions/${v.id}/activate`, {}), "Activated")) reload(); } }, "Activate (roll back/forward)"),
            v.status === "approved" && v.isActive && decide(`/api/admin/mcp/versions/${v.id}/decision`, "reject", "Revoked", "Revoke")),
        ])),
        editor,
        h("div", { class: "muted", style: "margin-top:8px" }, s.hasCredential ? `Credential set (sent as ${s.authHeader}). Enter a new one to rotate it; the old value is replaced and never shown.` : "No credential set: calls to this server carry no authentication."),
        mine(s) && h("div", { class: "row" }, ch, cs,
          h("button", { class: "small", onclick: async () => { if (await actIn(credErr, () => api("PUT", `/api/mcp/servers/${s.id}/secret`, { authHeader: ch.value, authSecret: cs.value }), "Credential saved")) reload(); } }, s.hasCredential ? "Rotate credential" : "Set credential"),
          s.hasCredential && h("button", { class: "small danger", onclick: async () => { if (confirm(`Remove the credential for ${s.name}? Calls will be sent without authentication.`) && await act(() => api("DELETE", `/api/mcp/servers/${s.id}/secret`), "Credential removed")) reload(); } }, "Remove credential")),
        credErr,
        mine(s) && h("div", { class: "row" }, nv, nu, h("button", { class: "small", onclick: async () => { if (await act(() => api("POST", `/api/mcp/servers/${s.id}/versions`, { version: nv.value, url: nu.value }), "Version added")) reload(); } }, "Add version")));
    }));
};

// ---------------------------------------------------------------- teams & policy
views.teams = async (root) => {
  const isAdmin = has(R.platform);
  const [teams, models, servers, agents, depts] = await Promise.all([api("GET", "/api/admin/teams"), api("GET", "/api/admin/models"), api("GET", "/api/mcp/servers"), api("GET", "/api/agents"), api("GET", "/api/admin/departments")]);
  const nName = textInput("", "New team name"), nBudget = numInput("", "Monthly budget $");
  const nDept = isAdmin ? select(depts.map((d) => [d.id, d.name]), depts[0]?.id) : null;
  const createErr = h("div", { class: "bad" });
  put(root, h("h2", null, "Teams & policy"),
    h("div", { class: "muted", style: "margin-bottom:10px" }, `A team belongs to one department and can only be granted what that department has (models, tool servers, agents). A team may also tighten data-loss rules, never loosen them. Budget empty = unlimited.${isAdmin ? " Platform admins bypass allowlists." : ""}`),
    h("div", { class: "card" }, h("div", { class: "row" }, nName, nBudget, nDept, h("button", { class: "primary", onclick: async () => { if (await actIn(createErr, () => api("POST", "/api/admin/teams", { name: nName.value, monthlyBudgetUsd: toNum(nBudget), ...(isAdmin ? { departmentId: Number(nDept.value) } : {}) }), "Team created")) reload(); } }, "Create team")), createErr),
    ...teams.map((t) => {
      const d = depts.find((x) => x.id === t.departmentId);
      const name = textInput(t.name), budget = numInput(t.monthlyBudgetUsd, "unlimited"), err = h("div", { class: "bad" });
      const m = checks(models.filter((x) => x.enabled && d?.modelIds.includes(x.id)).map((x) => ({ id: x.id, label: `${x.label} (${x.maxClassification})` })), t.modelIds);
      const s = checks(servers.filter((x) => x.versions.some((v) => v.isActive) && d?.serverIds.includes(x.id)).map((x) => ({ id: x.id, label: `${x.name} (${x.classification})` })), t.serverIds);
      const a = checks(agents.filter((x) => x.status === "approved" && (isAdmin || x.departmentId === t.departmentId)).map((x) => ({ id: x.id, label: x.name })), t.agentIds);
      const dlp = dlpEditor(t.dlpPolicy, true);
      return h("div", { class: "card" },
        h("div", { class: "row" }, name, h("span", { class: "muted" }, "budget $/month"), budget, h("span", { class: "muted" }, `${d?.name ?? "?"} · ${plural(t.members, "member")} · spent ${usd(t.spentUsd)} this month`), h("span", { class: "grow" }),
          h("button", { class: "small danger", onclick: async () => { if (confirm(`Delete team ${t.name}?`) && await act(() => api("DELETE", `/api/admin/teams/${t.id}`), "Deleted")) reload(); } }, "Delete")),
        h("div", null, h("b", null, "Allowed models"), h("span", { class: "muted" }, " · only models granted to the department are listed")), m.node,
        h("div", { style: "margin-top:8px" }, h("b", null, "Allowed tool servers")), s.node,
        h("div", { style: "margin-top:8px" }, h("b", null, "Allowed agents")), a.node,
        h("div", { style: "margin-top:8px" }, h("b", null, "Data-loss rules for this team"), h("span", { class: "muted" }, ` · department: ${policySummary(d?.dlpPolicy)}. The strictest of platform, department and team applies.`)), dlp.node, err,
        h("div", { class: "row" }, h("button", { class: "primary", onclick: async () => { if (await actIn(err, () => api("PATCH", `/api/admin/teams/${t.id}`, { name: name.value, monthlyBudgetUsd: toNum(budget), modelIds: m.get(), serverIds: s.get(), agentIds: a.get(), dlpPolicy: dlp.get() }), "Saved")) reload(); } }, "Save policy")));
    }));
};

// ---------------------------------------------------------------- users & roles
views.users = async (root) => {
  const isAdmin = has(R.platform);
  const [users, teams, depts] = await Promise.all([api("GET", "/api/admin/users"), api("GET", "/api/admin/teams"), api("GET", "/api/admin/departments")]);
  const roles = (isAdmin ? ["user", "builder", "auditor", "dept_admin", "admin"] : ["user", "builder"]).map((r) => [r, r]);
  const deptName = (id) => depts.find((d) => d.id === id)?.name ?? "—";
  const teamOpts = [...(isAdmin ? [["", "(no team)"]] : []), ...teams.map((t) => [t.id, isAdmin ? `${t.name} · ${deptName(t.departmentId)}` : t.name])];
  const teamVal = (el) => (el.value === "" ? null : Number(el.value));
  const nu = textInput("", "Username"), np = textInput("", "Password (12+ chars)", { type: "password", autocomplete: "new-password" }), nr = select(roles, "user", () => { // platform-wide roles need no team; everyone else does
      if (["admin", "auditor"].includes(nr.value)) nt.value = ""; else if (nt.value === "" && teams[0]) nt.value = String(teams[0].id);
    }),
    nt = select(teamOpts, teams[0]?.id ?? ""), nb = numInput("", "Budget $/mo"), createErr = h("div", { class: "bad" });
  put(root, h("h2", null, "Users & roles"),
    h("div", { class: "muted", style: "margin-bottom:10px" }, isAdmin
      ? "user = chat · builder = also registers MCP servers, agents and systems (needs approval) · auditor = read-only audit and security views (sees every department, or only the team's department if given a team) · dept_admin = runs one department · admin = whole platform."
      : "user = chat · builder = also registers MCP servers, agents and systems (needs approval). You manage only your own department's people. Platform roles are set by a platform admin."),
    h("div", { class: "card" }, h("div", { class: "row" }, nu, np, nr, nt, nb, h("button", { class: "primary", onclick: async () => { if (await actIn(createErr, () => api("POST", "/api/admin/users", { username: nu.value, password: np.value, role: nr.value, teamId: teamVal(nt), monthlyBudgetUsd: toNum(nb) }), "User created")) reload(); } }, "Create user")), createErr,
      h("div", { class: "muted" }, "Passwords need 12+ characters, must not contain the username and must not be common. In production the person must change it at first sign-in.")),
    table(["User", "Role", "Department / team", "Budget $/mo", "Spent", "Active", "Status", "New password", ""], users.map((u) => {
      const self = u.username === me.username, readOnly = !isAdmin && !["user", "builder"].includes(u.role);
      const status = h("div", null, u.locked && h("span", { class: "badge locked" }, "locked"), " ", u.mustChangePassword && h("span", { class: "badge pending" }, "must change password"), h("div", { class: "muted" }, u.lastLoginAt ? `last sign-in ${when(u.lastLoginAt)}` : "never signed in"));
      if (readOnly) return [h("b", null, u.username), u.role, `${deptName(u.departmentId)} / ${teams.find((t) => t.id === u.teamId)?.name ?? "—"}`, usd(u.monthlyBudgetUsd), usd(u.spentUsd), u.active ? "yes" : "no", status, "", ""];
      const role = select(roles, u.role), team = select(teamOpts, u.teamId ?? ""), budget = numInput(u.monthlyBudgetUsd, "unlimited"),
        active = h("input", { type: "checkbox", checked: u.active, disabled: self }), pw = textInput("", "leave blank", { type: "password", size: 12, autocomplete: "new-password" });
      role.disabled = self;
      return [h("b", null, u.username), role, h("div", null, team, h("div", { class: "muted" }, deptName(u.departmentId))), budget, usd(u.spentUsd), active, status, pw,
        h("div", { class: "row" },
          h("button", { class: "small primary", onclick: async () => {
            const body = { teamId: teamVal(team), monthlyBudgetUsd: toNum(budget) };
            if (!self) { body.role = role.value; body.active = active.checked; }
            if (pw.value) body.password = pw.value;
            if (await act(() => api("PATCH", `/api/admin/users/${u.id}`, body), "Saved")) reload();
          } }, "Save"),
          u.locked && h("button", { class: "small", onclick: async () => { if (await act(() => api("PATCH", `/api/admin/users/${u.id}`, { unlock: true }), "Account unlocked")) reload(); } }, "Unlock"))];
    })));
};

// ---------------------------------------------------------------- models & pricing
views.models = async (root) => {
  const editable = has(R.platform);
  const models = await api("GET", "/api/admin/models");
  const nd = textInput("", "Deployment name (exact)"), nl = textInput("", "Label"), ni = numInput("", "$/M in"), no = numInput("", "$/M out"), nc = levelSelect("internal"), addErr = h("div", { class: "bad" });
  put(root, h("h2", null, "Models & pricing"),
    h("div", { class: "muted", style: "margin-bottom:10px" }, editable
      ? "Deployment names must match your provider exactly. Prices (USD per million tokens) drive cost tracking and budgets. Max classification is the most sensitive data a model is approved to process; it cannot be combined with tool servers above that level. Disabling a model blocks it for everyone."
      : "The models your department may use, with the most sensitive data each is approved to process. Platform administrators manage this list."),
    editable && h("div", { class: "card" }, h("div", { class: "row" }, nd, nl, ni, no, nc, h("button", { class: "primary", onclick: async () => { if (await actIn(addErr, () => api("POST", "/api/admin/models", { deployment: nd.value, label: nl.value || nd.value, inputPrice: toNum(ni) ?? 0, outputPrice: toNum(no) ?? 0, maxClassification: nc.value }), "Model added")) reload(); } }, "Add model")), addErr),
    table(["Deployment", "Label", "$/M input", "$/M output", "Max classification", "Fallback model (used near a budget limit)", "Enabled", editable && ""].filter((x) => x !== false), models.map((m) => {
      const fallbackName = models.find((o) => o.id === m.fallbackModelId)?.label;
      if (!editable) return [m.deployment, m.label, m.inputPrice, m.outputPrice, classBadge(m.maxClassification), m.fallbackModelId == null ? "none" : fallbackName ?? `#${m.fallbackModelId}`, m.enabled ? "yes" : "no"];
      const label = textInput(m.label), pi = numInput(m.inputPrice), po = numInput(m.outputPrice), en = h("input", { type: "checkbox", checked: m.enabled }), mc = levelSelect(m.maxClassification);
      // any other model; the server refuses one that is not cheaper than this model
      const fb = select([["", "none"], ...models.filter((o) => o.id !== m.id).map((o) => [o.id, `${o.label} ($${o.inputPrice} / $${o.outputPrice} per M)`])], m.fallbackModelId ?? "");
      fb.setAttribute("aria-label", `Fallback model for ${m.label}`);
      return [m.deployment, label, pi, po, mc, fb, en, h("button", { class: "small primary", onclick: async () => {
        if (await act(() => api("PATCH", `/api/admin/models/${m.id}`, { label: label.value, inputPrice: toNum(pi) ?? 0, outputPrice: toNum(po) ?? 0, enabled: en.checked, maxClassification: mc.value, fallbackModelId: fb.value === "" ? null : Number(fb.value) }), "Saved")) reload();
      } }, "Save")];
    })),
    h("div", { class: "muted", style: "margin-top:8px" }, "Fallback model: when a caller is near a budget limit, a request for this model is answered by its fallback instead, if the caller may use that model. The fallback must be cheaper. Savings from this appear under Savings."));
};

// ---------------------------------------------------------------- audit
/** Compact "what optimisation did this request get" cell for the request log: saved $, cache hit, fallback model, steps. */
function requestSavings(r) {
  const pills = [];
  if (r.saved_usd > 0) pills.push(h("span", { class: "pill ok", title: `${num(r.cache_read_tokens)} tokens read from the provider cache, ${num(r.cache_write_tokens)} written` }, `saved ${usd(r.saved_usd)}`));
  if (r.cache_hit) pills.push(h("span", { class: "pill ok", title: "Answered from the stored-answer cache; the model was not called" }, "from cache"));
  if (r.routed_from) pills.push(h("span", { class: "pill warn", title: "Near a budget limit, so the cheaper fallback model answered" }, `fallback from ${r.routed_from}`));
  if (r.steps > 1) pills.push(h("span", { class: "pill", title: "Model calls made for this request" }, `${r.steps} steps`));
  return pills.length ? h("div", { class: "pills" }, pills) : "—";
}

views.audit = async (root) => {
  const tab = sessionStorage.getItem("auditTab") || "requests";
  const status = sessionStorage.getItem("auditStatus") || "";
  const tabs = h("div", { class: "tabs" }, ["requests", "tool-calls", "events"].map((t) => h("button", { class: t === tab ? "active" : "", onclick: () => { sessionStorage.setItem("auditTab", t); reload(); } }, { requests: "Model calls", "tool-calls": "Tool calls", events: "Admin actions" }[t])));
  let body;
  if (tab === "requests") {
    const rows = await api("GET", `/api/admin/requests?limit=200${status ? "&status=" + status : ""}`);
    const filter = select([["", "All statuses"], ["ok", "ok"], ["error", "error"], ["denied", "denied"]], status, (e) => { sessionStorage.setItem("auditStatus", e.target.value); reload(); });
    body = h("div", null, h("div", { class: "row" }, filter),
      table(["Time", "User", "Department", "Team", "Agent", "Model", "Source", "Run / step", "Status", "Tokens in/out", "Cost", "Savings", "Latency", "Tools", "Error"], rows.map((r) => [when(r.ts), r.username, r.department_name ?? "—", r.team_name ?? "—", r.agent_name ?? "—", r.model ?? "—",
        r.source ?? "chat", r.run_id ? h("span", { title: r.run_id }, `${r.run_id.slice(0, 8)}…${r.step ? " · " + r.step : ""}`) : "—",
        badge(r.status), `${num(r.input_tokens)} / ${num(r.output_tokens)}`, usd(r.cost_usd), requestSavings(r), `${num(r.latency_ms)} ms`, r.tool_calls, r.error ?? ""])));
  } else if (tab === "tool-calls") {
    const rows = await api("GET", "/api/admin/tool-calls?limit=200");
    body = table(["Time", "Request", "Server", "Tool", "Result", "Latency"], rows.map((r) => [when(r.ts), `#${r.request_id}`, r.server_slug, r.tool, badge(r.ok ? "ok" : "error"), `${num(r.latency_ms)} ms`]));
  } else {
    const rows = await api("GET", "/api/admin/events?limit=200");
    body = table(["Time", "Actor", "Action", "Target", "Detail"], rows.map((r) => [when(r.ts), r.actor, r.action, r.target ?? "", r.detail ?? ""]));
  }
  put(root, h("h2", null, "Audit log"),
    h("div", { class: "row", style: "margin-bottom:10px" }, h("span", { class: "muted" }, "Every model call, tool call and administrative change, attributed and timestamped. Data-loss, injection and access findings are under"), h("button", { class: "small", onclick: () => navigate("security") }, "Security findings")),
    tabs, body);
};
