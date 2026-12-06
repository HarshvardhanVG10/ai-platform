// Build + govern screens. Relies on helpers from app.js (h, select, api, act, usd, ...).

const table = (headers, rows) =>
  h("div", { class: "tablewrap" }, h("table", null, h("thead", null, h("tr", null, headers.map((x) => h("th", null, x)))),
    h("tbody", null, rows.length ? rows.map((r) => h("tr", null, r.map((c) => h("td", null, c)))) : h("tr", null, h("td", { colSpan: headers.length, class: "muted" }, "Nothing here yet.")))));

/** Checkbox group. items: [{id,label}] ; returns { node, get() -> checked ids } */
function checks(items, selected = []) {
  const boxes = items.map((it) => ({ id: it.id, el: h("input", { type: "checkbox", checked: selected.includes(it.id) }) }));
  return {
    node: h("div", { class: "checks" }, items.length ? items.map((it, i) => h("label", null, boxes[i].el, it.label)) : h("span", { class: "muted" }, "none available")),
    get: () => boxes.filter((b) => b.el.checked).map((b) => b.id),
  };
}
const hbar = (value, max, over) => { const i = h("i"); i.style.width = Math.min(100, max ? (value / max) * 100 : 0) + "%"; return h("div", { class: "hbar" + (over ? " over" : "") }, i); };
const textInput = (value, ph, extra = {}) => h("input", { value: value ?? "", placeholder: ph ?? "", ...extra });
const numInput = (value, ph) => h("input", { type: "number", min: 0, step: "any", value: value ?? "", placeholder: ph ?? "" });
const toNum = (el) => (el.value === "" ? null : Number(el.value));
const decide = (url, decision, msg, label) => h("button", { class: "small " + (decision === "reject" ? "danger" : "primary"), onclick: async () => { if (await act(() => api("POST", url, { decision }), msg)) reload(); } }, label ?? (decision === "approve" ? "Approve" : "Reject"));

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
  const budgetRows = [...s.budgets.teams.map((b) => ["Team", b.name, b]), ...s.budgets.users.map((b) => ["User", b.name, b])];

  root.append(
    h("div", { class: "row" }, h("h2", { style: "margin:0" }, "Dashboard"), h("span", { class: "grow" }),
      select([[7, "Last 7 days"], [30, "Last 30 days"], [90, "Last 90 days"]], days, (e) => { sessionStorage.setItem("dashDays", e.target.value); reload(); })),
    h("div", { class: "grid" },
      ...[["Requests", num(t.requests)], ["Spend", usd(t.costUsd)], ["Tokens in / out", `${num(t.inputTokens)} / ${num(t.outputTokens)}`],
        ["Avg latency", `${num(t.avgLatencyMs)} ms`], ["p95 latency", `${num(t.p95LatencyMs)} ms`], ["Errors + denied", `${t.errors + t.denied} (${errRate.toFixed(1)}%)`]]
        .map(([l, v]) => h("div", { class: "stat" }, h("b", null, v), h("span", null, l)))),
    h("h3", null, "Daily spend"), bars,
    h("h3", null, `Budgets · ${s.budgets.month}`),
    table(["Scope", "Name", "Spent", "Limit", "Used"], budgetRows.map(([scope, name, b]) => [scope, name, usd(b.spentUsd), usd(b.limitUsd), h("div", null, hbar(b.spentUsd, b.limitUsd, b.spentUsd >= b.limitUsd), `${b.limitUsd ? Math.round((b.spentUsd / b.limitUsd) * 100) : 0}%`)])),
    grp("By user", s.byUser), grp("By team", s.byTeam), grp("By model", s.byModel), grp("By agent", s.byAgent),
    h("h3", null, "Tool usage"),
    table(["Server", "Tool", "Calls", "Failures", "Avg latency"], s.tools.map((x) => [x.server, x.tool, num(x.calls), num(x.failures), `${num(x.avgLatencyMs)} ms`])));
};

// ---------------------------------------------------------------- approvals
views.approvals = async (root) => {
  const a = await api("GET", "/api/admin/approvals");
  root.append(h("h2", null, "Pending approvals"),
    h("h3", null, "MCP server versions"),
    ...(a.mcpVersions.length ? a.mcpVersions.map((v) => h("div", { class: "card" },
      h("div", { class: "row" }, h("b", null, `${v.server} @ ${v.version}`), h("span", { class: "muted" }, `requested by ${v.requester ?? "?"}`), h("span", { class: "grow" }),
        decide(`/api/admin/mcp/versions/${v.id}/decision`, "approve", "Approved and activated"), decide(`/api/admin/mcp/versions/${v.id}/decision`, "reject", "Rejected")),
      h("div", { class: "muted" }, v.url),
      h("div", null, "Tools that will be exposed (pinned at approval):"),
      table(["Tool", "Description"], v.tools.map((t) => [t.name, t.description])))) : [h("div", { class: "muted" }, "None pending.")]),
    h("h3", null, "Agents"),
    ...(a.agents.length ? a.agents.map((g) => h("div", { class: "card" },
      h("div", { class: "row" }, h("b", null, `${g.name} (v${g.version})`), h("span", { class: "muted" }, `by ${g.owner ?? "?"} · model ${g.model} · tools: ${g.servers.join(", ") || "none"}`), h("span", { class: "grow" }),
        decide(`/api/admin/agents/${g.id}/decision`, "approve", "Agent approved"), decide(`/api/admin/agents/${g.id}/decision`, "reject", "Agent rejected")),
      g.description && h("div", { class: "muted" }, g.description),
      h("pre", { class: "prompt" }, g.systemPrompt))) : [h("div", { class: "muted" }, "None pending.")]));
};

// ---------------------------------------------------------------- agents
views.agents = async (root) => {
  const [agents, models, servers] = await Promise.all([api("GET", "/api/agents"), api("GET", "/api/admin/models").catch(() => null), api("GET", "/api/mcp/servers")]);
  // builders can't list /admin/models; fall back to the chat-visible list
  const modelList = models ? models.filter((m) => m.enabled).map((m) => ({ id: m.id, label: m.label })) : await api("GET", "/api/models");
  const modelName = (id) => modelList.find((m) => m.id === id)?.label ?? `#${id}`;
  const serverName = (id) => servers.find((s) => s.id === id)?.name ?? `#${id}`;
  const isAdmin = me.role === "admin";

  const formBox = h("div");
  function form(a) {
    const name = textInput(a?.name, "Name"), desc = textInput(a?.description, "Short description");
    const prompt = h("textarea", { rows: 6, placeholder: "System prompt: what this agent is for and how it should behave", value: a?.systemPrompt ?? "" });
    const model = select(modelList.map((m) => [m.id, m.label]), a?.modelId ?? modelList[0]?.id);
    const tools = checks(servers.filter((s) => s.versions.some((v) => v.isActive)).map((s) => ({ id: s.id, label: s.name })), a?.serverIds ?? []);
    const save = async () => {
      const body = { name: name.value, description: desc.value, systemPrompt: prompt.value, modelId: Number(model.value), serverIds: tools.get() };
      const r = await act(() => (a ? api("PATCH", `/api/agents/${a.id}`, body) : api("POST", "/api/agents", body)), a ? "Agent updated" : "Agent created");
      if (r) { if (r.status === "pending") toast("Saved. It needs admin approval before others can use it."); reload(); }
    };
    formBox.replaceChildren(h("div", { class: "card" }, h("h3", { style: "margin-top:0" }, a ? `Edit ${a.name}` : "New agent"),
      h("div", { class: "row" }, name, desc, model), prompt,
      h("div", null, "Tools (only servers with an approved, active version):"), tools.node,
      h("div", { class: "row" }, h("button", { class: "primary", onclick: save }, a ? "Save changes" : "Create agent"), a && h("button", { onclick: () => form() }, "Cancel"),
        !isAdmin && h("span", { class: "muted" }, "New agents and edits go to an admin for approval."))));
  }
  form();

  root.append(h("h2", null, "Agents"),
    table(["Name", "Status", "Model", "Tools", "Owner", ""], agents.map((a) => [
      h("div", null, h("b", null, a.name), h("div", { class: "muted" }, `v${a.version} · ${a.description ?? ""}`)), badge(a.status), modelName(a.modelId),
      a.serverIds.map(serverName).join(", ") || "—", a.owner,
      h("div", { class: "row" },
        a.canEdit && h("button", { class: "small", onclick: () => { form(a); formBox.scrollIntoView(); } }, "Edit"),
        isAdmin && a.status !== "approved" && decide(`/api/admin/agents/${a.id}/decision`, "approve", "Approved"),
        isAdmin && a.status === "approved" && decide(`/api/admin/agents/${a.id}/decision`, "reject", "Rejected"),
        a.canEdit && h("button", { class: "small danger", onclick: async () => { if (confirm(`Delete agent ${a.name}?`) && await act(() => api("DELETE", `/api/agents/${a.id}`), "Deleted")) reload(); } }, "Delete")),
    ])),
    isAdmin && h("div", { class: "muted", style: "margin-top:8px" }, "Which teams can use an agent is set under Teams & policy."),
    formBox);
};

// ---------------------------------------------------------------- MCP servers
views.servers = async (root) => {
  const servers = await api("GET", "/api/mcp/servers");
  const isAdmin = me.role === "admin";
  const name = textInput("", "Name"), url = textInput("", "http://host:port/mcp", { size: 36 }), desc = textInput("", "Description"), ver = textInput("1.0.0", "Version", { size: 8 });
  const register = async () => {
    const r = await act(() => api("POST", "/api/mcp/servers", { name: name.value, url: url.value, description: desc.value, version: ver.value }), "Registered");
    if (r) { if (!isAdmin) toast("Registered. An admin must approve this version before it can be used."); reload(); }
  };

  root.append(h("h2", null, "MCP servers"),
    h("div", { class: "card" }, h("h3", { style: "margin-top:0" }, "Register a server"),
      h("div", { class: "row" }, name, url, ver, desc, h("button", { class: "primary", onclick: register }, "Register")),
      h("div", { class: "muted" }, "The platform connects to the URL to read its tools; that tool list is pinned when a version is approved. Start the demo with: node demo-mcp-server.js → http://127.0.0.1:3100/mcp")),
    ...servers.map((s) => {
      const nv = textInput("", "New version", { size: 10 }), nu = textInput(s.versions[0]?.url ?? "", "URL", { size: 32 });
      const canAdd = isAdmin || s.owner === me.username;
      return h("div", { class: "card" },
        h("div", { class: "row" }, h("b", null, s.name), h("span", { class: "muted" }, `tool prefix: ${s.slug}__ · owner: ${s.owner ?? "?"} · ${s.description ?? ""}`), h("span", { class: "grow" }),
          isAdmin && h("button", { class: "small danger", onclick: async () => { if (confirm(`Delete ${s.name} and all its versions?`) && await act(() => api("DELETE", `/api/mcp/servers/${s.id}`), "Deleted")) reload(); } }, "Delete")),
        table(["Version", "Status", "URL", "Pinned tools", ""], s.versions.map((v) => [
          h("span", null, v.version, " ", v.isActive && badge("active")), badge(v.status), v.url, v.tools.map((t) => t.name).join(", ") || "—",
          isAdmin && h("div", { class: "row" },
            v.status === "pending" && decide(`/api/admin/mcp/versions/${v.id}/decision`, "approve", "Approved and activated"),
            v.status === "pending" && decide(`/api/admin/mcp/versions/${v.id}/decision`, "reject", "Rejected"),
            v.status === "approved" && !v.isActive && h("button", { class: "small", onclick: async () => { if (await act(() => api("POST", `/api/admin/mcp/versions/${v.id}/activate`, {}), "Activated")) reload(); } }, "Activate (roll back/forward)"),
            v.status === "approved" && v.isActive && decide(`/api/admin/mcp/versions/${v.id}/decision`, "reject", "Revoked", "Revoke")),
        ])),
        canAdd && h("div", { class: "row" }, nv, nu, h("button", { class: "small", onclick: async () => { if (await act(() => api("POST", `/api/mcp/servers/${s.id}/versions`, { version: nv.value, url: nu.value }), "Version added")) reload(); } }, "Add version")));
    }));
};

// ---------------------------------------------------------------- teams & policy
views.teams = async (root) => {
  const [teams, models, servers, agents] = await Promise.all([api("GET", "/api/admin/teams"), api("GET", "/api/admin/models"), api("GET", "/api/mcp/servers"), api("GET", "/api/agents")]);
  const nName = textInput("", "New team name"), nBudget = numInput("", "Monthly budget $");
  root.append(h("h2", null, "Teams & policy"),
    h("div", { class: "muted", style: "margin-bottom:10px" }, "Each team has an allowlist of models, tool servers and agents, plus an optional monthly budget (empty = unlimited). Admins bypass allowlists."),
    h("div", { class: "card" }, h("div", { class: "row" }, nName, nBudget, h("button", { class: "primary", onclick: async () => { if (await act(() => api("POST", "/api/admin/teams", { name: nName.value, monthlyBudgetUsd: toNum(nBudget) }), "Team created")) reload(); } }, "Create team"))),
    ...teams.map((t) => {
      const name = textInput(t.name), budget = numInput(t.monthlyBudgetUsd, "unlimited");
      const m = checks(models.filter((x) => x.enabled).map((x) => ({ id: x.id, label: x.label })), t.modelIds);
      const s = checks(servers.filter((x) => x.versions.some((v) => v.isActive)).map((x) => ({ id: x.id, label: x.name })), t.serverIds);
      const a = checks(agents.filter((x) => x.status === "approved").map((x) => ({ id: x.id, label: x.name })), t.agentIds);
      return h("div", { class: "card" },
        h("div", { class: "row" }, name, h("span", { class: "muted" }, "budget $/month"), budget, h("span", { class: "muted" }, `${t.members} members · spent ${usd(t.spentUsd)} this month`), h("span", { class: "grow" }),
          h("button", { class: "small danger", onclick: async () => { if (confirm(`Delete team ${t.name}?`) && await act(() => api("DELETE", `/api/admin/teams/${t.id}`), "Deleted")) reload(); } }, "Delete")),
        h("div", null, h("b", null, "Allowed models")), m.node, h("div", { style: "margin-top:8px" }, h("b", null, "Allowed tool servers")), s.node, h("div", { style: "margin-top:8px" }, h("b", null, "Allowed agents")), a.node,
        h("div", { class: "row" }, h("button", { class: "primary", onclick: async () => { if (await act(() => api("PATCH", `/api/admin/teams/${t.id}`, { name: name.value, monthlyBudgetUsd: toNum(budget), modelIds: m.get(), serverIds: s.get(), agentIds: a.get() }), "Saved")) reload(); } }, "Save policy")));
    }));
};

// ---------------------------------------------------------------- users & roles
views.users = async (root) => {
  const [users, teams] = await Promise.all([api("GET", "/api/admin/users"), api("GET", "/api/admin/teams")]);
  const teamOpts = [["", "(no team)"], ...teams.map((t) => [t.id, t.name])];
  const teamVal = (el) => (el.value === "" ? null : Number(el.value));
  const nu = textInput("", "Username"), np = textInput("", "Password (10+ chars)", { type: "password" }), nr = select([["user", "user"], ["builder", "builder"], ["admin", "admin"]], "user"),
    nt = select(teamOpts, teams[0]?.id), nb = numInput("", "Budget $/mo");
  root.append(h("h2", null, "Users & roles"),
    h("div", { class: "muted", style: "margin-bottom:10px" }, "user = chat only · builder = can also register MCP servers and propose agents (need approval) · admin = governs everything."),
    h("div", { class: "card" }, h("div", { class: "row" }, nu, np, nr, nt, nb, h("button", { class: "primary", onclick: async () => { if (await act(() => api("POST", "/api/admin/users", { username: nu.value, password: np.value, role: nr.value, teamId: teamVal(nt), monthlyBudgetUsd: toNum(nb) }), "User created")) reload(); } }, "Create user"))),
    table(["User", "Role", "Team", "Budget $/mo", "Spent", "Active", "New password", ""], users.map((u) => {
      const role = select([["user", "user"], ["builder", "builder"], ["admin", "admin"]], u.role), team = select(teamOpts, u.teamId ?? ""), budget = numInput(u.monthlyBudgetUsd, "unlimited"),
        active = h("input", { type: "checkbox", checked: u.active }), pw = textInput("", "leave blank", { type: "password", size: 12 });
      return [h("b", null, u.username), role, team, budget, usd(u.spentUsd), active, pw,
        h("button", { class: "small primary", onclick: async () => {
          const body = { role: role.value, teamId: teamVal(team), monthlyBudgetUsd: toNum(budget), active: active.checked };
          if (pw.value) body.password = pw.value;
          if (await act(() => api("PATCH", `/api/admin/users/${u.id}`, body), "Saved")) reload();
        } }, "Save")];
    })));
};

// ---------------------------------------------------------------- models & pricing
views.models = async (root) => {
  const models = await api("GET", "/api/admin/models");
  const nd = textInput("", "Deployment name (exact)"), nl = textInput("", "Label"), ni = numInput("", "$/M in"), no = numInput("", "$/M out");
  root.append(h("h2", null, "Models & pricing"),
    h("div", { class: "muted", style: "margin-bottom:10px" }, "Deployment names must match your provider exactly. Prices (USD per million tokens) drive cost tracking and budgets: set them to match your invoice. Disabling a model blocks it for everyone."),
    h("div", { class: "card" }, h("div", { class: "row" }, nd, nl, ni, no, h("button", { class: "primary", onclick: async () => { if (await act(() => api("POST", "/api/admin/models", { deployment: nd.value, label: nl.value || nd.value, inputPrice: toNum(ni) ?? 0, outputPrice: toNum(no) ?? 0 }), "Model added")) reload(); } }, "Add model"))),
    table(["Deployment", "Label", "$/M input", "$/M output", "Enabled", ""], models.map((m) => {
      const label = textInput(m.label), pi = numInput(m.inputPrice), po = numInput(m.outputPrice), en = h("input", { type: "checkbox", checked: m.enabled });
      return [m.deployment, label, pi, po, en, h("button", { class: "small primary", onclick: async () => { if (await act(() => api("PATCH", `/api/admin/models/${m.id}`, { label: label.value, inputPrice: toNum(pi) ?? 0, outputPrice: toNum(po) ?? 0, enabled: en.checked }), "Saved")) reload(); } }, "Save")];
    })));
};

// ---------------------------------------------------------------- audit
views.audit = async (root) => {
  const tab = sessionStorage.getItem("auditTab") || "requests";
  const status = sessionStorage.getItem("auditStatus") || "";
  const tabs = h("div", { class: "tabs" }, ["requests", "tool-calls", "events"].map((t) => h("button", { class: t === tab ? "active" : "", onclick: () => { sessionStorage.setItem("auditTab", t); reload(); } }, { requests: "Model calls", "tool-calls": "Tool calls", events: "Admin actions" }[t])));
  let body;
  if (tab === "requests") {
    const rows = await api("GET", `/api/admin/requests?limit=200${status ? "&status=" + status : ""}`);
    const filter = select([["", "All statuses"], ["ok", "ok"], ["error", "error"], ["denied", "denied"]], status, (e) => { sessionStorage.setItem("auditStatus", e.target.value); reload(); });
    body = h("div", null, h("div", { class: "row" }, filter),
      table(["Time", "User", "Team", "Agent", "Model", "Status", "Tokens in/out", "Cost", "Latency", "Tools", "Error"], rows.map((r) => [when(r.ts), r.username, r.team_name ?? "—", r.agent_name ?? "—", r.model ?? "—", badge(r.status), `${num(r.input_tokens)} / ${num(r.output_tokens)}`, usd(r.cost_usd), `${num(r.latency_ms)} ms`, r.tool_calls, r.error ?? ""])));
  } else if (tab === "tool-calls") {
    const rows = await api("GET", "/api/admin/tool-calls?limit=200");
    body = table(["Time", "Request", "Server", "Tool", "Result", "Latency"], rows.map((r) => [when(r.ts), `#${r.request_id}`, r.server_slug, r.tool, badge(r.ok ? "ok" : "error"), `${num(r.latency_ms)} ms`]));
  } else {
    const rows = await api("GET", "/api/admin/events?limit=200");
    body = table(["Time", "Actor", "Action", "Target", "Detail"], rows.map((r) => [when(r.ts), r.actor, r.action, r.target ?? "", r.detail ?? ""]));
  }
  root.append(h("h2", null, "Audit log"), tabs, body);
};
