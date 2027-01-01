// Enterprise screens: Departments, Systems (externally built agentic systems) and Security.
// Relies on helpers from app.js and admin.js (h, select, api, act, table, checks, dlpEditor, decide, actIn, ...).
// Same rule as everywhere: server data goes in with textContent only.

/** Copies text with the Clipboard API; falls back to selecting `node` so the person can press Ctrl+C. */
async function copyText(text, node) {
  try { await navigator.clipboard.writeText(text); toast("Copied"); }
  catch {
    if (node) { const r = document.createRange(); r.selectNodeContents(node); const s = getSelection(); s.removeAllRanges(); s.addRange(r); }
    toast("Could not copy automatically. The text is selected: press Ctrl+C.", true);
  }
}
const shortHash = (x) => (x ? `${String(x).slice(0, 12)}…` : "—");

// ---------------------------------------------------------------- departments
views.departments = async (root) => {
  const editable = has(R.platform);
  const [depts, models, servers] = await Promise.all([api("GET", "/api/admin/departments"), api("GET", "/api/admin/models"), api("GET", "/api/mcp/servers")]);
  const nName = textInput("", "Department name"), nBudget = numInput("", "Monthly budget $"), nClr = levelSelect("internal"), createErr = h("div", { class: "bad" });

  put(root, h("h2", null, editable ? "Departments" : "My department"),
    h("div", { class: "muted", style: "margin-bottom:10px" }, editable
      ? "A department is a tenant: its own budget, data clearance, data-loss rules and the models and tool servers it may use. Teams inside it can be granted only what the department has, so lowering a grant here also removes it from the teams."
      : "Your department's budget, data clearance and what it may use. Platform administrators change these. You hand out the models and tool servers below to your teams under Teams & policy."),
    editable && h("div", { class: "card" }, h("div", { class: "row" }, nName, nBudget, h("span", { class: "muted" }, "clearance"), nClr,
      h("button", { class: "primary", onclick: async () => { if (await actIn(createErr, () => api("POST", "/api/admin/departments", { name: nName.value, monthlyBudgetUsd: toNum(nBudget), maxClassification: nClr.value }), "Department created")) reload(); } }, "Create department")),
      createErr, h("div", { class: "muted" }, "Clearance is the most sensitive data the department may handle: tool servers and systems above it are refused. Grant models and servers after creating it.")),
    ...depts.map((d) => {
      const ro = !editable, err = h("div", { class: "bad" });
      const name = textInput(d.name, "", { disabled: ro }), budget = numInput(d.monthlyBudgetUsd, "unlimited", { disabled: ro }), clr = levelSelect(d.maxClassification);
      clr.disabled = ro;
      const m = checks(models.map((x) => ({ id: x.id, label: `${x.label} (${x.maxClassification})${x.enabled ? "" : " · disabled"}` })), d.modelIds, ro);
      const sv = checks(servers.map((x) => ({ id: x.id, label: `${x.name} (${x.classification})` })), d.serverIds, ro);
      const dlp = dlpEditor(d.dlpPolicy, true, ro);
      const save = async () => {
        const r = await actIn(err, () => api("PATCH", `/api/admin/departments/${d.id}`, { name: name.value, monthlyBudgetUsd: toNum(budget), maxClassification: clr.value, dlpPolicy: dlp.get(), modelIds: m.get(), serverIds: sv.get() }));
        if (!r) return;
        const p = r.prunedTeamGrants ?? {};
        toast(p.models || p.servers ? `Saved. Removed ${p.models} model and ${p.servers} tool-server grant(s) from teams that no longer qualify.` : "Saved");
        reload();
      };
      return h("div", { class: "card" },
        h("div", { class: "row" }, name, h("span", { class: "muted" }, "budget $/month"), budget, h("span", { class: "muted" }, "clearance"), clr, h("span", { class: "grow" }),
          editable && h("button", { class: "small danger", onclick: async () => { if (confirm(`Delete department ${d.name}? It must have no teams or users.`) && await act(() => api("DELETE", `/api/admin/departments/${d.id}`), "Deleted")) reload(); } }, "Delete")),
        h("div", { class: "row" }, h("span", { class: "muted" }, `${plural(d.teams, "team")} · ${plural(d.users, "user")} · spent ${usd(d.spentUsd)} this month`), d.monthlyBudgetUsd != null && hbar(d.spentUsd, d.monthlyBudgetUsd, d.spentUsd >= d.monthlyBudgetUsd)),
        h("div", null, h("b", null, "Models this department may use")), m.node,
        h("div", { style: "margin-top:8px" }, h("b", null, "Tool servers this department may use"), h("span", { class: "muted" }, " · must be at or below the clearance")), sv.node,
        h("div", { style: "margin-top:8px" }, h("b", null, "Data-loss rules for this department"), h("span", { class: "muted" }, " · teams can tighten these, never loosen")), dlp.node,
        err, editable && h("div", { class: "row" }, h("button", { class: "primary", onclick: save }, "Save department")));
    }));
};

// ---------------------------------------------------------------- systems
const FRAMEWORKS = ["langgraph", "langchain", "crewai", "autogen", "claude-agent-sdk", "openai-agents", "custom"];

views.systems = async (root) => {
  const canBuild = has(R.build), canManage = has(R.manage);
  const [systems, teams] = await Promise.all([api("GET", "/api/systems"), canManage ? api("GET", "/api/admin/teams") : Promise.resolve(me.team ? [{ id: me.team.id, name: me.team.name }] : [])]);
  const teamName = (id) => teams.find((t) => t.id === id)?.name ?? `#${id}`;
  const detailBox = h("div"), keyBox = h("div"), body = h("div");
  detailBox.append(keyBox, body);
  let shown = null;

  // ---- register
  const nName = textInput("", "System name"), nFw = select(FRAMEWORKS.map((f) => [f, f]), "langgraph"), nTeam = select(teams.map((t) => [t.id, t.name]), teams[0]?.id),
    nDesc = textInput("", "What it does"), nRepo = textInput("", "Repository URL"), nCls = levelSelect("internal"), nBudget = numInput("", "Monthly budget $"), regErr = h("div", { class: "bad" });
  const register = async () => {
    const r = await actIn(regErr, () => api("POST", "/api/systems", { name: nName.value, framework: nFw.value, teamId: Number(nTeam.value), description: nDesc.value, repoUrl: nRepo.value || undefined, classification: nCls.value, monthlyBudgetUsd: toNum(nBudget) }));
    if (!r) return;
    sessionStorage.setItem("sysSel", r.id);
    toast(r.status === "pending" ? "Registered. It needs approval before keys can be issued." : "Registered and approved.");
    reload();
  };

  // ---- run tracing
  const runsBox = h("div");
  let runDays = Number(sessionStorage.getItem("runDays")) || 7;
  async function loadRuns(x) {
    const rows = await act(() => api("GET", `/api/systems/${x.id}/runs?days=${runDays}`));
    if (!rows) return;
    const saved = rows.some((r) => r.savedUsd); // only add the column once something was saved
    runsBox.replaceChildren(
      h("div", { class: "row" }, h("h3", { style: "margin:14px 0 6px" }, "Runs"), h("span", { class: "grow" }),
        select([[1, "Last day"], [7, "Last 7 days"], [30, "Last 30 days"], [90, "Last 90 days"]], runDays, (e) => { runDays = Number(e.target.value); sessionStorage.setItem("runDays", runDays); loadRuns(x); })),
      h("div", { class: "muted", style: "margin-bottom:8px" }, "A run groups the model calls of one agent execution (send the x-platform-run-id header). Open a run to see each step, its cost and any security findings."),
      table(["Run", "Calls", "Errors", "Denied", "Tool calls", "Tokens in / out", "Cost", ...(saved ? ["Saved"] : []), "Started", "Last call"], rows.map((r) => [
        h("button", { class: "small", title: "Open this run", onclick: () => loadRun(x, r.runId) }, r.runId), num(r.calls), num(r.errors), num(r.denied), num(r.toolCalls),
        `${num(r.inputTokens)} / ${num(r.outputTokens)}`, usd(r.costUsd), ...(saved ? [r.savedUsd ? h("span", { title: `${num(r.cacheReadTokens)} tokens read from the provider cache` }, signedUsd(r.savedUsd)) : "—"] : []), when(r.startedAt), when(r.lastAt)])));
  }
  async function loadRun(x, runId) {
    const r = await act(() => api("GET", `/api/systems/${x.id}/runs/${encodeURIComponent(runId)}`));
    if (!r) return;
    runsBox.replaceChildren(
      h("div", { class: "row" }, h("button", { class: "small", onclick: () => loadRuns(x) }, "Back to runs"), h("b", null, `Run ${r.runId}`)),
      h("h3", null, "Model calls in order"),
      table(["#", "Time", "Step", "Model", "Status", "Tokens in / out", "Cost", "Latency", "Error"], r.calls.map((c, i) => [i + 1, when(c.ts), c.step ?? "—", c.model ?? "—", badge(c.status), `${num(c.inputTokens)} / ${num(c.outputTokens)}`, usd(c.costUsd), `${num(c.latencyMs)} ms`, c.error ?? ""])),
      h("h3", null, "Security findings in this run"),
      table(["Time", "Kind", "Severity", "Gate", "Action", "Request"], r.findings.map((f) => [when(f.ts), f.kind, h("span", { class: "badge " + f.severity }, f.severity), f.gate ?? "—", f.action ?? "—", f.requestId ? `#${f.requestId}` : "—"])));
  }

  // ---- one system
  function showKey(k) {
    const code = h("code", { class: "secret" }, k.key);
    keyBox.replaceChildren(h("div", { class: "card keycard" },
      h("h3", { style: "margin-top:0" }, "New API key: shown once"),
      h("div", null, k.note ?? "Copy the key now. It is shown only once and cannot be retrieved later."),
      h("div", { class: "row" }, code, h("button", { class: "small primary", onclick: () => copyText(k.key, code) }, "Copy")),
      h("div", { class: "muted" }, `Expires in ${k.expiresInDays} days. Put it in your secret manager, not in code or chat. If it is lost or leaked, revoke it and issue a new one.`),
      h("div", { class: "row" }, h("button", { class: "small", onclick: () => keyBox.replaceChildren() }, "I have stored it: hide"))));
  }

  async function showDetail(id) {
    const x = await act(() => api("GET", `/api/systems/${id}`));
    if (!x) return;
    if (shown !== id) keyBox.replaceChildren();
    shown = id; sessionStorage.setItem("sysSel", id);
    const canChange = canBuild && (canManage || x.owner === me.username);
    const budget = numInput(x.monthlyBudgetUsd, "unlimited"), cls = levelSelect(x.classification), err = h("div", { class: "bad" });
    const kName = textInput("default", "Key name", { size: 14 }), kDays = numInput(90, "days", { min: 1, max: 365, step: 1, style: "width:90px" }), kErr = h("div", { class: "bad" });
    const origin = location.origin;
    const snippet = [
      "# Point any Anthropic-compatible client at the platform",
      `Base URL : ${origin}`,
      "Endpoint : POST /v1/messages",
      "Auth     : x-api-key: <the key issued above>",
      "Optional : x-platform-run-id  groups the calls of one agent run (letters, digits . _ : -, up to 64 chars; generated and returned if omitted)",
      "           x-platform-step    names the step or graph node",
      "",
      "# LangGraph / LangChain (Python)",
      "from langchain_anthropic import ChatAnthropic",
      "llm = ChatAnthropic(",
      '    model="<a model your team is granted>",',
      `    base_url="${origin}",`,
      '    api_key="<the key issued above>",',
      '    default_headers={"x-platform-run-id": run_id, "x-platform-step": "plan"},',
      ")",
      "",
      "# curl",
      `curl ${origin}/v1/messages \\`,
      '  -H "x-api-key: $PLATFORM_KEY" -H "content-type: application/json" \\',
      `  -d '{"model":"<model>","max_tokens":256,"messages":[{"role":"user","content":"hello"}]}'`,
    ].join("\n");
    const pre = h("pre", { class: "prompt" }, snippet);
    const expired = (k) => Date.parse(k.expiresAt) < Date.now();

    // capacity: limits are for department and platform admins; the two cost-saving opt-ins belong to the owner
    const cp = x.capacity, cl = cp.ceilings, eff = cp.effective, capErr = h("div", { class: "bad" });
    const rate = numInput(cp.ratePerMin, `default (${eff.ratePerMin})`, { step: 1, min: 1, max: cl.ratePerMin, disabled: !canManage });
    const conc = numInput(cp.maxConcurrent, `default (${eff.maxConcurrent})`, { step: 1, min: 1, max: cl.maxConcurrent, disabled: !canManage });
    const runUsd = numInput(cp.maxRunUsd, `default (${usd(eff.maxRunUsd)})`, { step: "any", min: 0.01, max: cl.maxRunUsd, disabled: !canManage });
    const trim = h("input", { type: "checkbox", checked: cp.contextTrim, disabled: !canChange });
    const fallback = h("input", { type: "checkbox", checked: cp.modelFallback, disabled: !canChange });
    const who = canManage ? "Empty = platform default." : "Set by a department or platform admin.";
    const saveCapacity = async () => {
      const c = { contextTrim: trim.checked, modelFallback: fallback.checked };
      if (canManage) Object.assign(c, { ratePerMin: toNum(rate), maxConcurrent: toNum(conc), maxRunUsd: toNum(runUsd) }); // a builder must not send the limit keys at all: the server refuses them
      if (await actIn(capErr, () => api("PATCH", `/api/systems/${x.id}`, { capacity: c }), "Capacity saved")) showDetail(x.id);
    };

    fill(body, 
      h("div", { class: "card" },
        h("div", { class: "row" }, h("h3", { style: "margin:0" }, x.name), badge(x.status), h("span", { class: "badge" }, x.framework), classBadge(x.classification),
          h("span", { class: "muted" }, `${teamName(x.teamId)} · owner ${x.owner ?? "?"} · service account ${x.serviceAccount ?? "?"}`)),
        x.description && h("div", null, x.description), x.repoUrl && h("div", { class: "muted" }, `Repository: ${x.repoUrl}`),
        h("div", { class: "row" }, h("span", { class: "muted" }, `Spent ${usd(x.spentUsd)} this month`), canChange
          ? [h("span", { class: "muted" }, "budget $/month"), budget, h("span", { class: "muted" }, "data classification"), cls,
            h("button", { class: "small primary", onclick: async () => {
              const r = await actIn(err, () => api("PATCH", `/api/systems/${x.id}`, { monthlyBudgetUsd: toNum(budget), classification: cls.value }), "Saved");
              if (r) { if (r.status === "pending") toast("Saved. Raising the classification sends the system back for approval."); showDetail(x.id); }
            } }, "Save")]
          : h("span", { class: "muted" }, `budget ${x.monthlyBudgetUsd != null ? usd(x.monthlyBudgetUsd) : "unlimited"}`)), err,
        x.status !== "approved" && h("div", { class: "muted" }, x.status === "pending" ? "Waiting for approval. Keys can be issued once it is approved." : `This system is ${x.status}: its keys do not work.`)),

      h("div", { class: "card" }, h("h3", { style: "margin-top:0" }, "Capacity"),
        h("div", { class: "muted", style: "margin-bottom:8px" }, "How hard this system may use the platform, and which cost-saving features it opts in to. Limits stay inside the platform ceilings; budgets, data-loss rules and audit apply to every call."),
        h("div", { class: "fields" },
          field("Requests per minute", rate, `In effect now: ${num(eff.ratePerMin)} per minute. Ceiling ${num(cl.ratePerMin)}. ${who}`),
          field("Parallel calls", conc, `At most this many calls in flight at once. In effect now: ${num(eff.maxConcurrent)}. Ceiling ${num(cl.maxConcurrent)}. ${who}`),
          field("Max dollars per run", runUsd, `A run stops when it has cost this much. In effect now: ${usd(eff.maxRunUsd)}. Ceiling ${usd(cl.maxRunUsd)}. ${who}`)),
        h("div", { class: "fields" },
          checkField(trim, "Trim old tool results in long runs", "Old tool results are dropped once a run's conversation is large, so later steps cost less. Takes effect while the platform-wide trimming switch (Savings page) is on."),
          checkField(fallback, "Use the cheaper fallback model near a budget limit", "Near a budget limit, calls use the model's cheaper fallback (set under Models & pricing, if this team may use it) instead of being stopped.")),
        canChange && h("div", { class: "row" }, h("button", { class: "primary small", onclick: saveCapacity }, "Save capacity")), capErr),

      h("div", { class: "card" }, h("h3", { style: "margin-top:0" }, "API keys"),
        h("div", { class: "muted", style: "margin-bottom:8px" }, "A key lets the system call the governed gateway as its own service account. Only a hash is stored, so a key can never be shown again. Keys expire; revoke one the moment it may have leaked."),
        x.status === "approved" && canChange && h("div", { class: "row" }, kName, kDays, h("span", { class: "muted" }, "days valid"),
          h("button", { class: "primary small", onclick: async () => {
            const k = await actIn(kErr, () => api("POST", `/api/systems/${x.id}/keys`, { name: kName.value, expiresInDays: Number(kDays.value) }));
            if (k) { showKey(k); showDetail(x.id); }
          } }, "Issue key")), kErr,
        table(["Name", "Key", "Created", "Expires", "Last used", "State", canChange && ""].filter((c) => c !== false), x.keys.map((k) => [k.name, h("code", null, k.prefix), when(k.createdAt), when(k.expiresAt), k.lastUsedAt ? when(k.lastUsedAt) : "never",
          k.revokedAt ? h("span", { class: "badge revoked" }, "revoked") : expired(k) ? h("span", { class: "badge expired" }, "expired") : badge("active"),
          ...(canChange ? [!k.revokedAt && h("button", { class: "small danger", onclick: async () => { if (confirm(`Revoke key ${k.prefix}? Anything using it stops working immediately.`) && await act(() => api("DELETE", `/api/systems/${x.id}/keys/${k.id}`), "Key revoked")) showDetail(x.id); } }, "Revoke")] : [])]))),

      x.status === "approved" && h("div", { class: "card" },
        h("div", { class: "row" }, h("h3", { style: "margin:0" }, "Connect your code"), h("span", { class: "grow" }), h("button", { class: "small", onclick: () => copyText(snippet, pre) }, "Copy")),
        h("div", { class: "muted" }, "The platform exposes an Anthropic-compatible API, so LangGraph, CrewAI and custom agents keep their own orchestration and only change the base URL and key."), pre),
      runsBox);
    loadRuns(x);
  }

  put(root, h("h2", null, "Systems"),
    h("div", { class: "muted", style: "margin-bottom:10px" }, "A system is an agent built outside the platform (LangGraph, CrewAI, your own code). Once approved it gets an API key and calls the same governed gateway as chat, so model grants, data classification, budgets, data-loss rules, rate limits and audit all apply, and each run can be traced."),
    canBuild && h("div", { class: "card" }, h("h3", { style: "margin-top:0" }, "Register a system"),
      teams.length ? [h("div", { class: "row" }, nName, nFw, nTeam, nCls, nBudget), h("div", { class: "row" }, nDesc, nRepo, h("button", { class: "primary", onclick: register }, "Register system")), regErr,
        h("div", { class: "muted" }, "Its traffic is charged to the chosen team and follows that team's models, budget and data-loss rules. Classification is the most sensitive data it will send; it cannot exceed the department's clearance.")]
        : h("div", { class: "muted" }, "You need to belong to a team before you can register a system.")),
    table(["Name", "Framework", "Status", "Classification", "Team", "Owner", "Spend / budget", ""], systems.map((x) => [
      h("b", null, x.name), x.framework, badge(x.status), classBadge(x.classification), teamName(x.teamId), x.owner ?? "—", `${usd(x.spentUsd)} / ${x.monthlyBudgetUsd != null ? usd(x.monthlyBudgetUsd) : "unlimited"}`,
      h("div", { class: "row" }, h("button", { class: "small", onclick: () => { showDetail(x.id); detailBox.scrollIntoView({ block: "nearest" }); } }, "Open"),
        canManage && (x.status === "pending" || x.status === "rejected") && decide(`/api/systems/${x.id}/decision`, "approve", "System approved"),
        canManage && x.status === "pending" && decide(`/api/systems/${x.id}/decision`, "reject", "System rejected"),
        canManage && x.status === "approved" && decide(`/api/systems/${x.id}/decision`, "suspend", "System suspended", "Suspend"),
        canManage && x.status === "suspended" && decide(`/api/systems/${x.id}/decision`, "reinstate", "System reinstated", "Reinstate"),
        canManage && h("button", { class: "small danger", onclick: async () => { if (confirm(`Delete system ${x.name}? Its keys stop working and its service account is disabled.`) && await act(() => api("DELETE", `/api/systems/${x.id}`), "Deleted")) { sessionStorage.removeItem("sysSel"); reload(); } } }, "Delete")),
    ])),
    detailBox);
  const sel = Number(sessionStorage.getItem("sysSel"));
  if (sel && systems.some((x) => x.id === sel)) await showDetail(sel);
};

// ---------------------------------------------------------------- security
const SEC_KINDS = ["dlp", "injection", "auth", "egress", "classification", "rate_limit", "policy"];
const SEC_SEVERITIES = ["info", "warning", "high"];

/** Renders a security event's detail JSON safely: findings as "type ×count", other simple values as key: value. */
function findingDetail(raw) {
  const d = safeJson(raw);
  if (d == null || typeof d !== "object") return raw ? String(raw).slice(0, 160) : "";
  const parts = [];
  if (Array.isArray(d.findings)) for (const f of d.findings) parts.push(h("span", { class: "pill" + (f?.action === "block" ? " bad" : f?.action === "redact" ? " warn" : ""), title: `${f?.category ?? ""} · ${f?.action ?? ""}` }, `${f?.type ?? "?"} ×${f?.count ?? 1}`));
  const rest = Object.entries(d).filter(([k, v]) => k !== "findings" && ["string", "number", "boolean"].includes(typeof v));
  if (rest.length) parts.push(h("span", { class: "muted" }, rest.map(([k, v]) => `${k}: ${String(v).slice(0, 120)}`).join(" · ")));
  return h("div", { class: "pills" }, parts);
}

views.security = async (root) => {
  const tabs = [["findings", "Findings"], ...(has(R.platform) ? [["policy", "Policy"]] : []), ...(has(R.auditors) ? [["integrity", "Integrity"]] : [])];
  let tab = sessionStorage.getItem("secTab");
  if (!tabs.some(([t]) => t === tab)) tab = "findings";
  const bar = h("div", { class: "tabs" }, tabs.map(([t, l]) => h("button", { class: t === tab ? "active" : "", onclick: () => { sessionStorage.setItem("secTab", t); reload(); } }, l)));
  const content = await ({ findings: findingsTab, policy: policyTab, integrity: integrityTab }[tab])();
  put(root, h("h2", null, "Security"),
    h("div", { class: "muted", style: "margin-bottom:10px" }, "What the gates detected, the data-loss rules in force, and proof that the audit trail has not been altered. Findings record what was seen, never the data itself."),
    bar, content);
};

async function findingsTab() {
  const kind = sessionStorage.getItem("secKind") || "", severity = sessionStorage.getItem("secSev") || "";
  const qs = new URLSearchParams({ limit: "200" });
  if (kind) qs.set("kind", kind);
  if (severity) qs.set("severity", severity);
  const rows = await api("GET", `/api/admin/security-events?${qs}`);
  const filter = (key, options, label) => select([["", label], ...options.map((o) => [o, o])], sessionStorage.getItem(key) || "", (e) => { sessionStorage.setItem(key, e.target.value); reload(); });
  return h("div", null,
    h("div", { class: "row" }, filter("secKind", SEC_KINDS, "All kinds"), filter("secSev", SEC_SEVERITIES, "All severities"), h("span", { class: "muted" }, `${rows.length} shown, newest first`)),
    h("div", { class: "muted", style: "margin-bottom:8px" }, "block = the request was stopped · redact = the value was removed before it reached the model · flag = allowed but recorded. \"secret ×2\" means two secrets of that type were seen."),
    table(["Time", "Kind", "Severity", "User", "Gate", "Action", "Detail", "Request", "Run"], rows.map((r) => [when(r.ts), r.kind, h("span", { class: "badge " + r.severity }, r.severity), r.username ?? "—", r.gate ?? "—", r.action ?? "—",
      findingDetail(r.detail), r.request_id ? `#${r.request_id}` : "—", r.run_id ? h("span", { title: r.run_id }, `${r.run_id.slice(0, 10)}…`) : "—"])));
}

async function policyTab() {
  const p = await api("GET", "/api/admin/policy");
  const ed = dlpEditor(p.configured, false), err = h("div", { class: "bad" }), summary = h("div");
  const draw = (configured, effective) => summary.replaceChildren(table(["Rule", "Floor (environment)", "Set here", "Effective now"], [
    ...DLP_CATS.map(([k, label]) => [label, p.floor[k], configured?.[k] ?? "—", h("b", null, effective[k])]),
    ["Hold replies until scanned", String(!!p.floor.bufferOutput), configured ? String(!!configured.bufferOutput) : "—", h("b", null, String(!!effective.bufferOutput))]]));
  draw(p.configured, p.effective);
  return h("div", null,
    h("div", { class: "muted", style: "margin-bottom:8px" }, "off = not checked · flag = allowed and recorded · redact = value removed before it reaches the model · block = request stopped. Injection screening supports off, flag and block. These are the minimum for the whole platform: a department or team can add stricter rules but can never loosen them, and the strictest of platform, department and team applies to each person."),
    h("div", { class: "card" }, h("h3", { style: "margin-top:0" }, "Platform data-loss rules"), ed.node, err,
      h("div", { class: "row" }, h("button", { class: "primary", onclick: async () => {
        const dlp = ed.get();
        const r = await actIn(err, () => api("PUT", "/api/admin/policy", { dlp }), "Policy saved");
        if (r) draw(dlp, r.effective);
      } }, "Save policy"), h("span", { class: "muted" }, "Takes effect on the next request. Each change is written to the audit log."))),
    h("h3", null, "Floor and effective values"), summary, p.note && h("div", { class: "muted", style: "margin-top:8px" }, p.note));
}

async function integrityTab() {
  const head = await api("GET", "/api/admin/audit/head");
  const result = h("div");
  const verify = async (btn) => {
    btn.disabled = true; result.replaceChildren(h("div", { class: "muted" }, "Verifying the whole chain…"));
    try {
      const r = await api("GET", "/api/admin/audit/verify");
      result.replaceChildren(r.ok
        ? h("div", { class: "card verdict ok" }, h("b", null, "OK: the audit trail is intact"), h("div", null, `${num(r.checked)} entries checked · head #${r.head.seq} · ${shortHash(r.head.hash)} · ${when(r.head.ts)}`))
        : h("div", { class: "card verdict bad" }, h("b", null, "FAILED: the audit trail does not verify"), h("div", null, r.reason ?? "Unknown reason"),
          h("div", null, `${r.firstBadSeq != null ? `First bad entry: #${r.firstBadSeq}. ` : ""}${num(r.checked)} entries verified before the failure. Treat this as a security incident.`)));
    } catch (e) { if (e.status !== 401) result.replaceChildren(h("div", { class: "bad" }, e.message)); } finally { btn.disabled = false; }
  };
  const btn = h("button", { class: "primary", onclick: () => verify(btn) }, "Verify now");
  return h("div", null,
    h("div", { class: "muted", style: "margin-bottom:8px" }, "Every audit entry is chained to the one before it with a hash, and checked against the records it describes, so editing or deleting history is detectable. Keep an independent copy (SIEM or write-once storage): a chain is only strong evidence if it can be compared with a copy held elsewhere."),
    h("div", { class: "card" }, h("div", { class: "row" }, h("span", { class: "muted" }, "Latest entry"), h("b", null, head.seq ? `#${head.seq}` : "none yet"), h("span", { title: head.hash }, shortHash(head.hash)), h("span", { class: "muted" }, when(head.ts)),
      h("span", { class: "grow" }), btn, h("a", { class: "btn", href: "/api/admin/audit/export", download: "audit-chain.ndjson" }, "Download export (NDJSON)")),
      h("div", { class: "muted" }, "The export is one JSON entry per line; add ?after=<seq> to the address to continue from where an earlier export ended.")),
    result);
}
