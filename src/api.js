import express from "express";
import { db, now, monthStart, tx, v, logEvent, setLinks, links } from "./db.js";
import { login, logout, requireRole, hashPassword } from "./auth.js";
import { handleChat, spentByUser, spentByTeam } from "./gateway.js";
import { discoverTools } from "./mcp.js";

class HttpError extends Error {
  constructor(status, message) { super(message); this.status = status; }
}
const bad = (m) => new HttpError(400, m);

const wrap = (fn) => async (req, res, next) => {
  try { await fn(req, res); } catch (e) { next(e); }
};

// ---- input helpers
const str = (x, name, { min = 1, max = 200, optional = false } = {}) => {
  if (x == null && optional) return null;
  if (typeof x !== "string" || x.trim().length < min || x.length > max) throw bad(`${name} must be ${min}-${max} characters`);
  return x.trim();
};
const money = (x, name) => {
  if (x === null || x === "" || x === undefined) return null;
  const n = Number(x);
  if (!Number.isFinite(n) || n < 0) throw bad(`${name} must be a number >= 0 (or empty for unlimited)`);
  return n;
};
const price = (x, name) => {
  const n = Number(x);
  if (!Number.isFinite(n) || n < 0) throw bad(`${name} must be a number >= 0`);
  return n;
};
const ids = (x, name) => {
  if (!Array.isArray(x) || !x.every((i) => Number.isInteger(i))) throw bad(`${name} must be an array of ids`);
  return x;
};
const ROLES = ["admin", "builder", "user"];
const slugify = (s) => s.toLowerCase().replace(/[^a-z0-9]+/g, "_").replace(/^_+|_+$/g, "").slice(0, 24);
const checkPassword = (p) => { if (typeof p !== "string" || p.length < 10 || p.length > 200) throw bad("password must be 10-200 characters"); return p; };
const must = (row, what) => { if (!row) throw new HttpError(404, `${what} not found`); return row; };

export const api = express.Router();

// ---------- auth & identity
api.post("/auth/login", login);
api.post("/auth/logout", logout);

api.get("/me", requireRole(), (req, res) => {
  const u = req.user;
  const team = u.team_id ? db.prepare("SELECT id, name, monthly_budget_usd FROM teams WHERE id = ?").get(u.team_id) : null;
  res.json({
    id: u.id, username: u.username, role: u.role,
    team: team && { id: team.id, name: team.name },
    budget: { userLimitUsd: u.monthly_budget_usd, userSpentUsd: spentByUser(u.id),
              teamLimitUsd: team?.monthly_budget_usd ?? null, teamSpentUsd: team ? spentByTeam(team.id) : null },
  });
});

// ---------- chat gateway
api.post("/chat", requireRole(), wrap(handleChat));

// ---------- what the signed-in user may pick in the chat UI
api.get("/models", requireRole(), (req, res) => {
  const u = req.user;
  const rows = u.role === "admin"
    ? db.prepare("SELECT * FROM models WHERE enabled = 1 ORDER BY id").all()
    : db.prepare("SELECT m.* FROM models m JOIN team_models tm ON tm.model_id = m.id WHERE m.enabled = 1 AND tm.team_id = ? ORDER BY m.id").all(u.team_id ?? -1);
  res.json(rows.map((m) => ({ id: m.id, label: m.label })));
});

function agentView(a, user) {
  const owner = a.owner_id ? db.prepare("SELECT username FROM users WHERE id = ?").get(a.owner_id) : null;
  return {
    id: a.id, name: a.name, description: a.description, systemPrompt: a.system_prompt, modelId: a.model_id,
    status: a.status, version: a.version, owner: owner?.username ?? null,
    serverIds: links("agent_servers", "agent_id", a.id, "server_id"),
    canEdit: user.role === "admin" || a.owner_id === user.id,
  };
}

api.get("/agents", requireRole(), (req, res) => {
  const u = req.user;
  let rows;
  if (u.role === "admin") rows = db.prepare("SELECT * FROM agents ORDER BY name").all();
  else rows = db.prepare(
    `SELECT * FROM agents WHERE owner_id = ? OR (status = 'approved' AND id IN (SELECT agent_id FROM team_agents WHERE team_id = ?)) ORDER BY name`,
  ).all(u.id, u.team_id ?? -1);
  res.json(rows.map((a) => agentView(a, u)));
});

// ---------- agents (builders propose, admins approve)
function readAgentBody(b) {
  const modelId = Number(b.modelId);
  must(db.prepare("SELECT 1 AS x FROM models WHERE id = ?").get(modelId), "model");
  const serverIds = ids(b.serverIds ?? [], "serverIds");
  for (const id of serverIds) must(db.prepare("SELECT 1 AS x FROM mcp_servers WHERE id = ?").get(id), "MCP server");
  return {
    name: str(b.name, "name", { max: 60 }), description: str(b.description, "description", { min: 0, max: 400, optional: true }) ?? "",
    systemPrompt: str(b.systemPrompt, "systemPrompt", { max: 8000 }), modelId, serverIds,
  };
}

api.post("/agents", requireRole("builder", "admin"), (req, res) => {
  const a = readAgentBody(req.body ?? {});
  if (db.prepare("SELECT 1 AS x FROM agents WHERE name = ?").get(a.name)) throw new HttpError(409, "An agent with that name exists");
  const status = req.user.role === "admin" ? "approved" : "pending";
  const id = tx(() => {
    const r = db.prepare(
      "INSERT INTO agents (name, description, system_prompt, model_id, owner_id, status, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?)",
    ).run(a.name, a.description, a.systemPrompt, a.modelId, req.user.id, status, now(), now());
    setLinks("agent_servers", "agent_id", Number(r.lastInsertRowid), "server_id", a.serverIds);
    return Number(r.lastInsertRowid);
  });
  logEvent(req.user.username, "agent.create", a.name, { status });
  res.status(201).json({ id, status });
});

api.patch("/agents/:id", requireRole("builder", "admin"), (req, res) => {
  const cur = must(db.prepare("SELECT * FROM agents WHERE id = ?").get(req.params.id), "agent");
  if (req.user.role !== "admin" && cur.owner_id !== req.user.id) throw new HttpError(403, "Not your agent");
  const a = readAgentBody({ ...agentView(cur, req.user), ...req.body });
  // Any change by a non-admin sends the agent back through approval.
  const status = req.user.role === "admin" ? cur.status : "pending";
  tx(() => {
    db.prepare("UPDATE agents SET name=?, description=?, system_prompt=?, model_id=?, status=?, version=version+1, updated_at=? WHERE id=?")
      .run(a.name, a.description, a.systemPrompt, a.modelId, status, now(), cur.id);
    setLinks("agent_servers", "agent_id", cur.id, "server_id", a.serverIds);
  });
  logEvent(req.user.username, "agent.update", a.name, { status });
  res.json({ ok: true, status });
});

api.delete("/agents/:id", requireRole("builder", "admin"), (req, res) => {
  const cur = must(db.prepare("SELECT * FROM agents WHERE id = ?").get(req.params.id), "agent");
  if (req.user.role !== "admin" && cur.owner_id !== req.user.id) throw new HttpError(403, "Not your agent");
  db.prepare("DELETE FROM agents WHERE id = ?").run(cur.id);
  logEvent(req.user.username, "agent.delete", cur.name);
  res.json({ ok: true });
});

// ---------- MCP registry
function serverView(s) {
  const versions = db.prepare("SELECT v.*, u.username AS creator FROM mcp_versions v LEFT JOIN users u ON u.id = v.created_by WHERE server_id = ? ORDER BY v.id DESC").all(s.id);
  const owner = s.owner_id ? db.prepare("SELECT username FROM users WHERE id = ?").get(s.owner_id) : null;
  return {
    id: s.id, slug: s.slug, name: s.name, description: s.description, owner: owner?.username ?? null,
    versions: versions.map((x) => ({
      id: x.id, version: x.version, url: x.url, status: x.status, isActive: !!x.is_active, createdBy: x.creator,
      tools: JSON.parse(x.tools_json),
    })),
  };
}

api.get("/mcp/servers", requireRole("builder", "admin"), (_req, res) => {
  res.json(db.prepare("SELECT * FROM mcp_servers ORDER BY name").all().map(serverView));
});

async function snapshot(url) {
  try { return JSON.stringify(await discoverTools(url)); }
  catch (e) { throw bad(`Could not read tools from that MCP server: ${e.message}`); }
}

function addVersion(user, serverId, version, url, tools) {
  const admin = user.role === "admin";
  const id = tx(() => {
    const r = db.prepare(
      `INSERT INTO mcp_versions (server_id, version, url, tools_json, status, is_active, created_by, decided_by, decided_at, created_at)
       VALUES (?,?,?,?,?,?,?,?,?,?)`,
    ).run(serverId, version, url, tools, admin ? "approved" : "pending", 0, user.id, v(admin ? user.id : null), v(admin ? now() : null), now());
    const vid = Number(r.lastInsertRowid);
    if (admin) activate(vid);
    return vid;
  });
  return id;
}

function activate(versionId) {
  const ver = must(db.prepare("SELECT * FROM mcp_versions WHERE id = ?").get(versionId), "version");
  if (ver.status !== "approved") throw bad("Only approved versions can be activated");
  tx(() => {
    db.prepare("UPDATE mcp_versions SET is_active = 0 WHERE server_id = ?").run(ver.server_id);
    db.prepare("UPDATE mcp_versions SET is_active = 1 WHERE id = ?").run(ver.id);
  });
}

api.post("/mcp/servers", requireRole("builder", "admin"), wrap(async (req, res) => {
  const b = req.body ?? {};
  const name = str(b.name, "name", { max: 60 });
  const slug = slugify(name);
  if (!slug) throw bad("name must contain letters or digits");
  const version = str(b.version ?? "1.0.0", "version", { max: 30 });
  const url = str(b.url, "url", { max: 500 });
  if (db.prepare("SELECT 1 AS x FROM mcp_servers WHERE slug = ? OR name = ?").get(slug, name)) throw new HttpError(409, "A server with that name exists");
  const tools = await snapshot(url);
  const result = tx(() => {
    const r = db.prepare("INSERT INTO mcp_servers (slug, name, description, owner_id, created_at) VALUES (?,?,?,?,?)")
      .run(slug, name, str(b.description, "description", { min: 0, max: 400, optional: true }) ?? "", req.user.id, now());
    return { serverId: Number(r.lastInsertRowid), versionId: addVersion(req.user, Number(r.lastInsertRowid), version, url, tools) };
  });
  logEvent(req.user.username, "mcp.register", name, { version, url });
  res.status(201).json(result);
}));

api.post("/mcp/servers/:id/versions", requireRole("builder", "admin"), wrap(async (req, res) => {
  const s = must(db.prepare("SELECT * FROM mcp_servers WHERE id = ?").get(req.params.id), "server");
  if (req.user.role !== "admin" && s.owner_id !== req.user.id) throw new HttpError(403, "Not your server");
  const version = str(req.body?.version, "version", { max: 30 });
  const url = str(req.body?.url, "url", { max: 500 });
  if (db.prepare("SELECT 1 AS x FROM mcp_versions WHERE server_id = ? AND version = ?").get(s.id, version)) throw new HttpError(409, "That version exists");
  const vid = addVersion(req.user, s.id, version, url, await snapshot(url));
  logEvent(req.user.username, "mcp.version.add", `${s.name}@${version}`, { url });
  res.status(201).json({ versionId: vid });
}));

api.delete("/mcp/servers/:id", requireRole("admin"), (req, res) => {
  const s = must(db.prepare("SELECT * FROM mcp_servers WHERE id = ?").get(req.params.id), "server");
  db.prepare("DELETE FROM mcp_servers WHERE id = ?").run(s.id);
  logEvent(req.user.username, "mcp.delete", s.name);
  res.json({ ok: true });
});

// ---------- admin-only
const admin = express.Router();
admin.use(requireRole("admin"));
api.use("/admin", admin);

// decisions (approval workflow)
admin.post("/mcp/versions/:id/decision", (req, res) => {
  const ver = must(db.prepare("SELECT v.*, s.name FROM mcp_versions v JOIN mcp_servers s ON s.id = v.server_id WHERE v.id = ?").get(req.params.id), "version");
  const d = req.body?.decision;
  if (d !== "approve" && d !== "reject") throw bad("decision must be approve or reject");
  tx(() => {
    db.prepare("UPDATE mcp_versions SET status = ?, decided_by = ?, decided_at = ?, is_active = 0 WHERE id = ?")
      .run(d === "approve" ? "approved" : "rejected", req.user.id, now(), ver.id);
    if (d === "approve") activate(ver.id);
  });
  logEvent(req.user.username, `mcp.version.${d}`, `${ver.name}@${ver.version}`);
  res.json({ ok: true });
});

admin.post("/mcp/versions/:id/activate", (req, res) => {
  const ver = must(db.prepare("SELECT v.*, s.name FROM mcp_versions v JOIN mcp_servers s ON s.id = v.server_id WHERE v.id = ?").get(req.params.id), "version");
  activate(ver.id);
  logEvent(req.user.username, "mcp.version.activate", `${ver.name}@${ver.version}`);
  res.json({ ok: true });
});

admin.post("/agents/:id/decision", (req, res) => {
  const a = must(db.prepare("SELECT * FROM agents WHERE id = ?").get(req.params.id), "agent");
  const d = req.body?.decision;
  if (d !== "approve" && d !== "reject") throw bad("decision must be approve or reject");
  db.prepare("UPDATE agents SET status = ?, updated_at = ? WHERE id = ?").run(d === "approve" ? "approved" : "rejected", now(), a.id);
  logEvent(req.user.username, `agent.${d}`, a.name, { version: a.version });
  res.json({ ok: true });
});

admin.get("/approvals", (_req, res) => {
  const mcp = db.prepare(
    `SELECT v.id, v.version, v.url, v.tools_json, s.name AS server, u.username AS requester
     FROM mcp_versions v JOIN mcp_servers s ON s.id = v.server_id LEFT JOIN users u ON u.id = v.created_by
     WHERE v.status = 'pending' ORDER BY v.id`,
  ).all().map((r) => ({ id: r.id, server: r.server, version: r.version, url: r.url, requester: r.requester, tools: JSON.parse(r.tools_json) }));
  const agents = db.prepare("SELECT * FROM agents WHERE status = 'pending' ORDER BY id").all().map((a) => ({
    ...agentView(a, { role: "admin" }),
    model: db.prepare("SELECT label FROM models WHERE id = ?").get(a.model_id)?.label,
    servers: links("agent_servers", "agent_id", a.id, "server_id").map((id) => db.prepare("SELECT name FROM mcp_servers WHERE id = ?").get(id)?.name),
  }));
  res.json({ mcpVersions: mcp, agents });
});

// teams & policy
const teamView = (t) => ({
  id: t.id, name: t.name, monthlyBudgetUsd: t.monthly_budget_usd, spentUsd: spentByTeam(t.id),
  members: db.prepare("SELECT COUNT(*) AS n FROM users WHERE team_id = ?").get(t.id).n,
  modelIds: links("team_models", "team_id", t.id, "model_id"),
  serverIds: links("team_servers", "team_id", t.id, "server_id"),
  agentIds: links("team_agents", "team_id", t.id, "agent_id"),
});
admin.get("/teams", (_req, res) => res.json(db.prepare("SELECT * FROM teams ORDER BY name").all().map(teamView)));
admin.post("/teams", (req, res) => {
  const name = str(req.body?.name, "name", { max: 60 });
  if (db.prepare("SELECT 1 AS x FROM teams WHERE name = ?").get(name)) throw new HttpError(409, "Team exists");
  const r = db.prepare("INSERT INTO teams (name, monthly_budget_usd) VALUES (?,?)").run(name, money(req.body?.monthlyBudgetUsd, "monthlyBudgetUsd"));
  logEvent(req.user.username, "team.create", name);
  res.status(201).json({ id: Number(r.lastInsertRowid) });
});
admin.patch("/teams/:id", (req, res) => {
  const t = must(db.prepare("SELECT * FROM teams WHERE id = ?").get(req.params.id), "team");
  const b = req.body ?? {};
  tx(() => {
    if (b.name !== undefined) db.prepare("UPDATE teams SET name = ? WHERE id = ?").run(str(b.name, "name", { max: 60 }), t.id);
    if ("monthlyBudgetUsd" in b) db.prepare("UPDATE teams SET monthly_budget_usd = ? WHERE id = ?").run(money(b.monthlyBudgetUsd, "monthlyBudgetUsd"), t.id);
    if (b.modelIds) setLinks("team_models", "team_id", t.id, "model_id", ids(b.modelIds, "modelIds"));
    if (b.serverIds) setLinks("team_servers", "team_id", t.id, "server_id", ids(b.serverIds, "serverIds"));
    if (b.agentIds) setLinks("team_agents", "team_id", t.id, "agent_id", ids(b.agentIds, "agentIds"));
  });
  logEvent(req.user.username, "team.update", t.name, b);
  res.json({ ok: true });
});
admin.delete("/teams/:id", (req, res) => {
  const t = must(db.prepare("SELECT * FROM teams WHERE id = ?").get(req.params.id), "team");
  if (db.prepare("SELECT COUNT(*) AS n FROM users WHERE team_id = ?").get(t.id).n) throw bad("Move the team's users elsewhere first");
  db.prepare("DELETE FROM teams WHERE id = ?").run(t.id);
  logEvent(req.user.username, "team.delete", t.name);
  res.json({ ok: true });
});

// users & roles
const userView = (u) => ({
  id: u.id, username: u.username, role: u.role, teamId: u.team_id, active: !!u.active,
  monthlyBudgetUsd: u.monthly_budget_usd, spentUsd: spentByUser(u.id),
});
admin.get("/users", (_req, res) => res.json(db.prepare("SELECT * FROM users ORDER BY username").all().map(userView)));
admin.post("/users", (req, res) => {
  const b = req.body ?? {};
  const username = str(b.username, "username", { min: 3, max: 60 });
  if (!ROLES.includes(b.role)) throw bad("invalid role");
  if (b.teamId != null) must(db.prepare("SELECT 1 AS x FROM teams WHERE id = ?").get(b.teamId), "team");
  if (db.prepare("SELECT 1 AS x FROM users WHERE username = ? COLLATE NOCASE").get(username)) throw new HttpError(409, "Username taken");
  const r = db.prepare("INSERT INTO users (username, password_hash, role, team_id, monthly_budget_usd, created_at) VALUES (?,?,?,?,?,?)")
    .run(username, hashPassword(checkPassword(b.password)), b.role, v(b.teamId), money(b.monthlyBudgetUsd, "monthlyBudgetUsd"), now());
  logEvent(req.user.username, "user.create", username, { role: b.role, teamId: b.teamId ?? null });
  res.status(201).json({ id: Number(r.lastInsertRowid) });
});
admin.patch("/users/:id", (req, res) => {
  const u = must(db.prepare("SELECT * FROM users WHERE id = ?").get(req.params.id), "user");
  const b = req.body ?? {};
  const self = u.id === req.user.id;
  if (self && ((b.role && b.role !== "admin") || b.active === false)) throw bad("You cannot demote or deactivate yourself");
  tx(() => {
    if (b.role !== undefined) { if (!ROLES.includes(b.role)) throw bad("invalid role"); db.prepare("UPDATE users SET role = ? WHERE id = ?").run(b.role, u.id); }
    if ("teamId" in b) {
      if (b.teamId != null) must(db.prepare("SELECT 1 AS x FROM teams WHERE id = ?").get(b.teamId), "team");
      db.prepare("UPDATE users SET team_id = ? WHERE id = ?").run(v(b.teamId), u.id);
    }
    if ("monthlyBudgetUsd" in b) db.prepare("UPDATE users SET monthly_budget_usd = ? WHERE id = ?").run(money(b.monthlyBudgetUsd, "monthlyBudgetUsd"), u.id);
    if (b.active !== undefined) {
      db.prepare("UPDATE users SET active = ? WHERE id = ?").run(b.active ? 1 : 0, u.id);
      if (!b.active) db.prepare("DELETE FROM sessions WHERE user_id = ?").run(u.id);
    }
    if (b.password !== undefined) {
      db.prepare("UPDATE users SET password_hash = ? WHERE id = ?").run(hashPassword(checkPassword(b.password)), u.id);
      db.prepare("DELETE FROM sessions WHERE user_id = ?").run(u.id);
    }
  });
  logEvent(req.user.username, "user.update", u.username, { ...b, password: b.password ? "[changed]" : undefined });
  res.json({ ok: true });
});

// models & pricing
const modelView = (m) => ({ id: m.id, deployment: m.deployment, label: m.label, inputPrice: m.input_price_per_mtok, outputPrice: m.output_price_per_mtok, enabled: !!m.enabled });
admin.get("/models", (_req, res) => res.json(db.prepare("SELECT * FROM models ORDER BY id").all().map(modelView)));
admin.post("/models", (req, res) => {
  const b = req.body ?? {};
  const deployment = str(b.deployment, "deployment", { max: 100 });
  if (db.prepare("SELECT 1 AS x FROM models WHERE deployment = ?").get(deployment)) throw new HttpError(409, "Model exists");
  const r = db.prepare("INSERT INTO models (deployment, label, input_price_per_mtok, output_price_per_mtok) VALUES (?,?,?,?)")
    .run(deployment, str(b.label ?? deployment, "label", { max: 100 }), price(b.inputPrice ?? 0, "inputPrice"), price(b.outputPrice ?? 0, "outputPrice"));
  logEvent(req.user.username, "model.create", deployment);
  res.status(201).json({ id: Number(r.lastInsertRowid) });
});
admin.patch("/models/:id", (req, res) => {
  const m = must(db.prepare("SELECT * FROM models WHERE id = ?").get(req.params.id), "model");
  const b = req.body ?? {};
  db.prepare("UPDATE models SET label = ?, input_price_per_mtok = ?, output_price_per_mtok = ?, enabled = ? WHERE id = ?").run(
    b.label !== undefined ? str(b.label, "label", { max: 100 }) : m.label,
    b.inputPrice !== undefined ? price(b.inputPrice, "inputPrice") : m.input_price_per_mtok,
    b.outputPrice !== undefined ? price(b.outputPrice, "outputPrice") : m.output_price_per_mtok,
    b.enabled !== undefined ? (b.enabled ? 1 : 0) : m.enabled, m.id,
  );
  logEvent(req.user.username, "model.update", m.deployment, b);
  res.json({ ok: true });
});

// audit & monitoring
const limit = (q) => Math.min(Math.max(parseInt(q) || 100, 1), 500);
admin.get("/requests", (req, res) => {
  const where = [], args = [];
  if (req.query.status) { where.push("status = ?"); args.push(String(req.query.status)); }
  if (req.query.username) { where.push("username = ?"); args.push(String(req.query.username)); }
  const sql = `SELECT * FROM requests ${where.length ? "WHERE " + where.join(" AND ") : ""} ORDER BY id DESC LIMIT ?`;
  res.json(db.prepare(sql).all(...args, limit(req.query.limit)));
});
admin.get("/tool-calls", (req, res) =>
  res.json(db.prepare("SELECT * FROM tool_calls ORDER BY id DESC LIMIT ?").all(limit(req.query.limit))));
admin.get("/events", (req, res) =>
  res.json(db.prepare("SELECT * FROM events ORDER BY id DESC LIMIT ?").all(limit(req.query.limit))));

admin.get("/stats", (req, res) => {
  const days = Math.min(Math.max(parseInt(req.query.days) || 30, 1), 365);
  const since = new Date(Date.now() - days * 86400_000).toISOString();
  const grp = (col) => db.prepare(
    `SELECT COALESCE(${col}, '(none)') AS name, COUNT(*) AS requests, SUM(status='error') AS errors, SUM(status='denied') AS denied,
            SUM(input_tokens) AS inputTokens, SUM(output_tokens) AS outputTokens, ROUND(SUM(cost_usd), 6) AS costUsd
     FROM requests WHERE ts >= ? GROUP BY ${col} ORDER BY costUsd DESC LIMIT 15`,
  ).all(since);
  const totals = db.prepare(
    `SELECT COUNT(*) AS requests, COALESCE(SUM(status='ok'),0) AS ok, COALESCE(SUM(status='error'),0) AS errors, COALESCE(SUM(status='denied'),0) AS denied,
            COALESCE(SUM(input_tokens),0) AS inputTokens, COALESCE(SUM(output_tokens),0) AS outputTokens,
            COALESCE(ROUND(SUM(cost_usd),6),0) AS costUsd, COALESCE(ROUND(AVG(CASE WHEN status='ok' THEN latency_ms END)),0) AS avgLatencyMs
     FROM requests WHERE ts >= ?`,
  ).get(since);
  const lat = db.prepare("SELECT latency_ms AS l FROM requests WHERE ts >= ? AND status = 'ok' ORDER BY latency_ms").all(since).map((r) => r.l);
  const p95 = lat.length ? lat[Math.min(lat.length - 1, Math.floor(lat.length * 0.95))] : 0;
  res.json({
    days, totals: { ...totals, p95LatencyMs: p95 },
    byDay: db.prepare("SELECT substr(ts,1,10) AS day, COUNT(*) AS requests, ROUND(SUM(cost_usd),6) AS costUsd FROM requests WHERE ts >= ? GROUP BY day ORDER BY day").all(since),
    byUser: grp("username"), byTeam: grp("team_name"), byModel: grp("model"), byAgent: grp("agent_name"),
    tools: db.prepare(
      `SELECT server_slug AS server, tool, COUNT(*) AS calls, SUM(ok=0) AS failures, ROUND(AVG(latency_ms)) AS avgLatencyMs
       FROM tool_calls WHERE ts >= ? GROUP BY server_slug, tool ORDER BY calls DESC LIMIT 20`,
    ).all(since),
    budgets: {
      teams: db.prepare("SELECT id, name, monthly_budget_usd AS limitUsd FROM teams WHERE monthly_budget_usd IS NOT NULL").all()
        .map((t) => ({ name: t.name, limitUsd: t.limitUsd, spentUsd: spentByTeam(t.id) })),
      users: db.prepare("SELECT id, username, monthly_budget_usd AS limitUsd FROM users WHERE monthly_budget_usd IS NOT NULL").all()
        .map((u) => ({ name: u.username, limitUsd: u.limitUsd, spentUsd: spentByUser(u.id) })),
      month: monthStart().slice(0, 7),
    },
  });
});
