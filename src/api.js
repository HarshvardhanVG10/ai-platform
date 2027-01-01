import express from "express";
import { db, now, monthStart, tx, v, setLinks, links, defaultDepartmentId, getSetting, setSetting } from "./db.js";
import { login, logout, changePassword, requireRole, hashPasswordAsync, passwordProblem } from "./auth.js";
import { handleChat, spentByUser, spentByTeam, spentByDept } from "./gateway.js";
import { discoverTools, describeMcpError } from "./mcp.js";
import { logEvent, verifyChain, exportChain, auditHead } from "./audit.js";
import { seal, open as unseal, needsReseal } from "./vault.js";
import { LEVELS, levelName, parseLevel, globalPolicy } from "./policy.js";
import { parsePolicy, scan } from "./gates.js";
import { ROLES, CHAT_ROLES, BUILD_ROLES, MANAGE_ROLES, OBSERVE_ROLES, DEPT_GRANTABLE, deptScope, inScope, scopeSql, autoApprove, canDecide } from "./authz.js";
import { HttpError, bad, must, forbidden, notFound, str, money, price, ids, slugify, limit, guarded, wrap } from "./http.js";
import { systemsRouter } from "./systems.js";
import { allow } from "./ratelimit.js";
import { config } from "./config.js";
import { effectiveLimits, parseLimits, limitsJson, limitBounds } from "./capacity.js";
import { optimizerSettings, parseOptimizerSettings, OPTIMIZER_KEYS, responseCachePurge, responseCacheStats, promptCachingAvailable } from "./optimizer.js";

export const api = express.Router();
const admin = express.Router();        // every route on this router goes through guarded(...)
const platform = guarded(admin, requireRole("admin"));
const manage = guarded(admin, requireRole(...MANAGE_ROLES));
const observe = guarded(admin, requireRole(...OBSERVE_ROLES));
const auditors = guarded(admin, requireRole("admin", "auditor"));

const safeUrl = (u) => { try { const x = new URL(u); return x.origin + x.pathname; } catch { return "(invalid)"; } }; // never log query strings: they can carry tokens
const level = (x, name) => { try { return parseLevel(x, name); } catch (e) { throw bad(e.message); } };
const policyIn = (x) => { try { return parsePolicy(x); } catch (e) { throw bad(e.message); } };
const parseJson = (s) => { try { return s ? JSON.parse(s) : null; } catch { return null; } };

// ================================================================================================= auth & identity
api.post("/auth/login", wrap(login));
api.post("/auth/logout", logout);
api.post("/auth/password", requireRole(), wrap(changePassword));

api.get("/me", requireRole(), (req, res) => {
  const u = req.user;
  const team = u.team_id ? db.prepare("SELECT id, name, monthly_budget_usd FROM teams WHERE id = ?").get(u.team_id) : null;
  const dept = u.department_id ? db.prepare("SELECT id, name, monthly_budget_usd FROM departments WHERE id = ?").get(u.department_id) : null;
  res.json({
    id: u.id, username: u.username, role: u.role, mustChangePassword: !!u.must_change_password, production: config.isProd,
    team: team && { id: team.id, name: team.name }, department: dept && { id: dept.id, name: dept.name },
    budget: { userLimitUsd: u.monthly_budget_usd, userSpentUsd: spentByUser(u.id),
              teamLimitUsd: team?.monthly_budget_usd ?? null, teamSpentUsd: team ? spentByTeam(team.id) : null,
              deptLimitUsd: dept?.monthly_budget_usd ?? null, deptSpentUsd: dept ? spentByDept(dept.id) : null },
  });
});

// ================================================================================================= chat gateway
api.post("/chat", requireRole(...CHAT_ROLES), wrap(handleChat));

api.get("/models", requireRole(...CHAT_ROLES), (req, res) => {
  const u = req.user;
  const rows = u.role === "admin"
    ? db.prepare("SELECT * FROM models WHERE enabled = 1 ORDER BY id").all()
    : db.prepare(
      `SELECT m.* FROM models m JOIN team_models tm ON tm.model_id = m.id JOIN dept_models dm ON dm.model_id = m.id
       WHERE m.enabled = 1 AND tm.team_id = ? AND dm.department_id = ? ORDER BY m.id`,
    ).all(u.team_id ?? -1, u.department_id ?? -1);
  res.json(rows.map((m) => ({ id: m.id, label: m.label })));
});

// ================================================================================================= agents
const canEditAgent = (u, a) => u.role === "admin" || a.owner_id === u.id || (u.role === "dept_admin" && a.department_id === u.department_id);
const agentVisible = (u, a) => canEditAgent(u, a) ||
  (a.status === "approved" && !!db.prepare("SELECT 1 FROM team_agents WHERE team_id = ? AND agent_id = ?").get(u.team_id ?? -1, a.id));
/** An agent the caller may change. Agents they cannot see look like they do not exist (no existence oracle across departments). */
function editableAgent(user, id) {
  const a = must(db.prepare("SELECT * FROM agents WHERE id = ?").get(id), "agent");
  if (!agentVisible(user, a)) throw notFound("agent");
  if (!canEditAgent(user, a)) throw forbidden("Not your agent");
  return a;
}

function agentView(a, user) {
  const owner = a.owner_id ? db.prepare("SELECT username FROM users WHERE id = ?").get(a.owner_id) : null;
  return {
    id: a.id, name: a.name, description: a.description, systemPrompt: canEditAgent(user, a) ? a.system_prompt : null, modelId: a.model_id, // prompts are for owners and admins, not for everyone who may chat with the agent
    status: a.status, version: a.version, owner: owner?.username ?? null, departmentId: a.department_id,
    serverIds: links("agent_servers", "agent_id", a.id, "server_id"),
    canEdit: canEditAgent(user, a),
    // null = the platform default. "effective" is what a run actually gets after the platform ceilings.
    limits: { maxSteps: a.max_steps, maxRunUsd: a.max_run_usd, maxSeconds: a.max_seconds, maxOutputTokens: a.max_output_tokens },
    effectiveLimits: (({ maxSteps, maxRunUsd, maxSeconds, maxOutputTokens }) => ({ maxSteps, maxRunUsd, maxSeconds, maxOutputTokens }))(effectiveLimits(a)),
  };
}

api.get("/agents", requireRole(...CHAT_ROLES), (req, res) => {
  const u = req.user;
  let rows;
  if (u.role === "admin") rows = db.prepare("SELECT * FROM agents ORDER BY name").all();
  else if (u.role === "dept_admin") rows = db.prepare(
    `SELECT * FROM agents WHERE department_id = ? OR owner_id = ? OR (status = 'approved' AND id IN (SELECT agent_id FROM team_agents WHERE team_id = ?)) ORDER BY name`,
  ).all(u.department_id ?? -1, u.id, u.team_id ?? -1);
  else rows = db.prepare(
    `SELECT * FROM agents WHERE owner_id = ? OR (status = 'approved' AND id IN (SELECT agent_id FROM team_agents WHERE team_id = ?)) ORDER BY name`,
  ).all(u.id, u.team_id ?? -1);
  res.json(rows.map((a) => agentView(a, u)));
});

/** May this caller attach this MCP server to an agent? Platform admins: any. Others: their department's servers only. */
const serverVisible = (user, serverId) => user.role === "admin" || !!db.prepare(
  "SELECT 1 FROM mcp_servers WHERE id = ? AND (department_id = ? OR id IN (SELECT server_id FROM dept_servers WHERE department_id = ?))",
).get(serverId, user.department_id ?? -1, user.department_id ?? -1);

function readAgentBody(user, b, current = null) {
  const modelId = Number(b.modelId);
  const model = must(db.prepare("SELECT * FROM models WHERE id = ?").get(modelId), "model");
  if (user.role !== "admin" && !db.prepare("SELECT 1 FROM dept_models WHERE department_id = ? AND model_id = ?").get(user.department_id ?? -1, modelId)) {
    throw bad("Your department is not allowed to use that model");
  }
  const serverIds = ids(b.serverIds ?? [], "serverIds");
  for (const id of serverIds) {
    const s = must(db.prepare("SELECT * FROM mcp_servers WHERE id = ?").get(id), "MCP server");
    if (!serverVisible(user, id)) throw bad(`MCP server #${id} is not available to your department`);
    if (s.classification > model.max_classification) {
      throw bad(`"${s.name}" returns ${levelName(s.classification)} data but model "${model.label}" is approved only for ${levelName(model.max_classification)} data. Choose another model.`);
    }
  }
  const systemPrompt = str(b.systemPrompt, "systemPrompt", { max: 8000 });
  // A system prompt is readable by every builder and sent to the model on every call: never a place for credentials.
  if (scan(systemPrompt, { secret: "block", pii: "off", contact: "off", injection: "off" }).blocked) {
    throw bad("The system prompt appears to contain a credential or secret. Remove it; give tools their credentials through the MCP server settings instead.");
  }
  let limits;
  try { limits = parseLimits(b.limits, user, current); } catch (e) { throw bad(e.message); }
  return {
    name: str(b.name, "name", { max: 60 }), description: str(b.description, "description", { min: 0, max: 400, optional: true }) ?? "",
    systemPrompt, modelId, serverIds, limits,
  };
}

/** Run limits for builders and admins filling in the agent form: the defaults, and the ceilings only an admin may go up to. */
api.get("/capacity", requireRole(...BUILD_ROLES), (req, res) => res.json({
  agents: limitBounds(), canRaiseAbove: req.user.role === "admin" || req.user.role === "dept_admin" ? "ceiling" : "default",
  parallelTools: config.agents.parallelTools, systems: { maxRatePerMin: config.systemLimits.maxRatePerMin, maxConcurrent: config.systemLimits.maxConcurrent, maxRunUsd: config.agents.maxRunUsd },
}));
const limitCols = (a) => [a.limits.max_steps, a.limits.max_run_usd, a.limits.max_seconds, a.limits.max_output_tokens];

function snapshotAgent(agentId, by) {
  const a = db.prepare("SELECT * FROM agents WHERE id = ?").get(agentId);
  db.prepare(
    `INSERT INTO agent_versions (agent_id, version, name, description, system_prompt, model_id, server_ids_json, changed_by, created_at, limits_json) VALUES (?,?,?,?,?,?,?,?,?,?)`,
  ).run(a.id, a.version, a.name, a.description, a.system_prompt, a.model_id, JSON.stringify(links("agent_servers", "agent_id", a.id, "server_id")), by, now(), limitsJson(a));
}

api.post("/agents", requireRole(...BUILD_ROLES), (req, res) => {
  const a = readAgentBody(req.user, req.body ?? {});
  if (db.prepare("SELECT 1 AS x FROM agents WHERE name = ?").get(a.name)) throw new HttpError(409, "An agent with that name exists");
  const status = autoApprove(req.user) ? "approved" : "pending";
  const id = tx(() => {
    const r = db.prepare(
      "INSERT INTO agents (name, description, system_prompt, model_id, owner_id, department_id, status, created_at, updated_at, max_steps, max_run_usd, max_seconds, max_output_tokens) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
    ).run(a.name, a.description, a.systemPrompt, a.modelId, req.user.id, req.user.department_id ?? defaultDepartmentId(), status, now(), now(), ...limitCols(a));
    const id = Number(r.lastInsertRowid);
    setLinks("agent_servers", "agent_id", id, "server_id", a.serverIds);
    snapshotAgent(id, req.user.username);
    return id;
  });
  logEvent(req.user.username, "agent.create", a.name, { status, limits: a.limits }, req.user.department_id ?? defaultDepartmentId());
  res.status(201).json({ id, status });
});

api.patch("/agents/:id", requireRole(...BUILD_ROLES), (req, res) => {
  const cur = editableAgent(req.user, req.params.id);
  const a = readAgentBody(req.user, { ...agentView(cur, req.user), ...req.body }, cur);
  // Any change by someone who cannot self-approve sends the agent back through approval.
  const status = autoApprove(req.user) ? cur.status : "pending";
  tx(() => {
    db.prepare("UPDATE agents SET name=?, description=?, system_prompt=?, model_id=?, status=?, version=version+1, updated_at=?, max_steps=?, max_run_usd=?, max_seconds=?, max_output_tokens=? WHERE id=?")
      .run(a.name, a.description, a.systemPrompt, a.modelId, status, now(), ...limitCols(a), cur.id);
    setLinks("agent_servers", "agent_id", cur.id, "server_id", a.serverIds);
    snapshotAgent(cur.id, req.user.username);
  });
  logEvent(req.user.username, "agent.update", a.name, { status, version: cur.version + 1, limits: a.limits }, cur.department_id);
  res.json({ ok: true, status });
});

api.delete("/agents/:id", requireRole(...BUILD_ROLES), (req, res) => {
  const cur = editableAgent(req.user, req.params.id);
  db.prepare("DELETE FROM agents WHERE id = ?").run(cur.id);
  logEvent(req.user.username, "agent.delete", cur.name, undefined, cur.department_id);
  res.json({ ok: true });
});

api.get("/agents/:id/versions", requireRole(...BUILD_ROLES), (req, res) => {
  const cur = editableAgent(req.user, req.params.id);
  res.json(db.prepare("SELECT version, name, description, system_prompt AS systemPrompt, model_id AS modelId, server_ids_json, limits_json, changed_by AS changedBy, created_at AS createdAt FROM agent_versions WHERE agent_id = ? ORDER BY version DESC").all(cur.id)
    .map(({ server_ids_json, limits_json, ...r }) => ({ ...r, serverIds: JSON.parse(server_ids_json), limits: parseJson(limits_json) })));
});

/** Restores an earlier version as a NEW version (history is never rewritten) and sends it through the normal approval rule. */
api.post("/agents/:id/rollback", requireRole(...BUILD_ROLES), (req, res) => {
  const cur = editableAgent(req.user, req.params.id);
  const old = must(db.prepare("SELECT * FROM agent_versions WHERE agent_id = ? AND version = ?").get(cur.id, Number(req.body?.version)), "version");
  const a = readAgentBody(req.user, { name: old.name, description: old.description, systemPrompt: old.system_prompt, modelId: old.model_id, serverIds: JSON.parse(old.server_ids_json).filter((id) => db.prepare("SELECT 1 AS x FROM mcp_servers WHERE id = ?").get(id)), limits: agentView(cur, req.user).limits }, cur);
  const status = autoApprove(req.user) ? cur.status : "pending";
  tx(() => {
    db.prepare("UPDATE agents SET name=?, description=?, system_prompt=?, model_id=?, status=?, version=version+1, updated_at=? WHERE id=?")
      .run(a.name, a.description, a.systemPrompt, a.modelId, status, now(), cur.id);
    setLinks("agent_servers", "agent_id", cur.id, "server_id", a.serverIds);
    snapshotAgent(cur.id, `${req.user.username} (rollback to v${old.version})`);
  });
  logEvent(req.user.username, "agent.rollback", cur.name, { toVersion: old.version, newVersion: cur.version + 1, status }, cur.department_id);
  res.json({ ok: true, status, version: cur.version + 1 });
});

// ================================================================================================= MCP registry
const FORBIDDEN_HEADERS = new Set(["host", "content-length", "content-type", "transfer-encoding", "connection", "accept", "cookie", "set-cookie", "mcp-session-id", "mcp-protocol-version", "upgrade", "te", "trailer", "origin", "expect"]);
function readAuth(b) {
  if (b.authSecret == null && b.authHeader == null) return null;
  const header = str(b.authHeader ?? "Authorization", "authHeader", { max: 64 });
  if (!/^[A-Za-z][A-Za-z0-9-]*$/.test(header) || FORBIDDEN_HEADERS.has(header.toLowerCase())) throw bad("authHeader is not an allowed header name");
  const value = str(b.authSecret, "authSecret", { max: 4000 });
  if (/[\r\n\0]/.test(value)) throw bad("authSecret contains invalid characters");
  return { header, value };
}
const authOf = (s) => (s.auth_secret ? { header: s.auth_header, value: unseal(s.auth_secret, `mcp_server:${s.id}`) } : undefined);

/** Tools exposed by default when a version is approved: everything except tools the server itself flags as destructive. */
const defaultPinned = (tools) => tools.filter((t) => t.annotations?.destructiveHint !== true);

const serverVisibleRow = (user, s) => user.role === "admin" || s.department_id === user.department_id ||
  !!db.prepare("SELECT 1 FROM dept_servers WHERE department_id = ? AND server_id = ?").get(user.department_id ?? -1, s.id);
const canModifyServer = (u, s) => u.role === "admin" || s.owner_id === u.id || (u.role === "dept_admin" && s.department_id === u.department_id);
function editableServer(user, id) {
  const s = must(db.prepare("SELECT * FROM mcp_servers WHERE id = ?").get(id), "server");
  if (!serverVisibleRow(user, s)) throw notFound("server");
  if (!canModifyServer(user, s)) throw forbidden("Not your server");
  return s;
}
const originOf = (u) => { try { return new URL(u).origin; } catch { return null; } };
/**
 * Where a stored credential may be sent. It is only ever presented to an origin that a platform admin has approved for this
 * server (or when a platform admin is the one adding the URL). Otherwise a builder could add a version pointing at a host
 * they control and receive the credential in the first request.
 */
function discoveryAuth(user, s, url) {
  const a = authOf(s);
  if (!a) return undefined;
  if (user.role === "admin") return a;
  const approved = new Set(db.prepare("SELECT url FROM mcp_versions WHERE server_id = ? AND status = 'approved'").all(s.id).map((r) => originOf(r.url)));
  return approved.has(originOf(url)) ? a : undefined;
}

function serverView(s) {
  const versions = db.prepare("SELECT v.*, u.username AS creator FROM mcp_versions v LEFT JOIN users u ON u.id = v.created_by WHERE server_id = ? ORDER BY v.id DESC").all(s.id);
  const owner = s.owner_id ? db.prepare("SELECT username FROM users WHERE id = ?").get(s.owner_id) : null;
  return {
    id: s.id, slug: s.slug, name: s.name, description: s.description, owner: owner?.username ?? null,
    departmentId: s.department_id, classification: levelName(s.classification),
    hasCredential: !!s.auth_secret, authHeader: s.auth_secret ? s.auth_header : null, // the secret itself is never returned
    versions: versions.map((x) => {
      const tools = JSON.parse(x.tools_json);
      const pinned = x.pinned_tools_json ? JSON.parse(x.pinned_tools_json) : null;
      return {
        id: x.id, version: x.version, url: x.url, status: x.status, isActive: !!x.is_active, createdBy: x.creator,
        tools: tools.map((t) => ({ ...t, exposed: pinned ? pinned.some((p) => p.name === t.name) : x.status === "approved" && x.pinned_tools_json === null })),
        pinned: pinned?.map((t) => t.name) ?? null,
      };
    }),
  };
}

api.get("/mcp/servers", requireRole(...BUILD_ROLES), (req, res) => {
  const u = req.user;
  const rows = u.role === "admin"
    ? db.prepare("SELECT * FROM mcp_servers ORDER BY name").all()
    : db.prepare("SELECT * FROM mcp_servers WHERE department_id = ? OR id IN (SELECT server_id FROM dept_servers WHERE department_id = ?) ORDER BY name").all(u.department_id ?? -1, u.department_id ?? -1);
  res.json(rows.map(serverView));
});

async function snapshot(url, auth) {
  try { return JSON.stringify(await discoverTools(url, auth)); }
  catch (e) { throw bad(`Could not read tools from that MCP server: ${describeMcpError(e)}`); }
}

function addVersion(user, serverId, version, url, tools) {
  const isAdmin = user.role === "admin";
  return tx(() => {
    const r = db.prepare(
      `INSERT INTO mcp_versions (server_id, version, url, tools_json, pinned_tools_json, status, is_active, created_by, decided_by, decided_at, created_at)
       VALUES (?,?,?,?,?,?,?,?,?,?,?)`,
    ).run(serverId, version, url, tools, isAdmin ? JSON.stringify(defaultPinned(JSON.parse(tools))) : null, isAdmin ? "approved" : "pending", 0, user.id, v(isAdmin ? user.id : null), v(isAdmin ? now() : null), now());
    const vid = Number(r.lastInsertRowid);
    if (isAdmin) activate(vid);
    return vid;
  });
}

function activate(versionId) {
  const ver = must(db.prepare("SELECT * FROM mcp_versions WHERE id = ?").get(versionId), "version");
  if (ver.status !== "approved") throw bad("Only approved versions can be activated");
  tx(() => {
    db.prepare("UPDATE mcp_versions SET is_active = 0 WHERE server_id = ?").run(ver.server_id);
    db.prepare("UPDATE mcp_versions SET is_active = 1 WHERE id = ?").run(ver.id);
  });
}

api.post("/mcp/servers", requireRole(...BUILD_ROLES), wrap(async (req, res) => {
  const b = req.body ?? {};
  const name = str(b.name, "name", { max: 60 });
  const slug = slugify(name);
  if (!slug) throw bad("name must contain letters or digits");
  const version = str(b.version ?? "1.0.0", "version", { max: 30 });
  const url = str(b.url, "url", { max: 500 });
  const classification = level(b.classification ?? 1, "classification");
  const auth = readAuth(b);
  if (db.prepare("SELECT 1 AS x FROM mcp_servers WHERE slug = ? OR name = ?").get(slug, name)) throw new HttpError(409, "A server with that name exists");
  const tools = await snapshot(url, auth);
  const deptId = req.user.department_id ?? defaultDepartmentId();
  const result = tx(() => {
    const r = db.prepare("INSERT INTO mcp_servers (slug, name, description, owner_id, department_id, classification, created_at) VALUES (?,?,?,?,?,?,?)")
      .run(slug, name, str(b.description, "description", { min: 0, max: 400, optional: true }) ?? "", req.user.id, deptId, classification, now());
    const serverId = Number(r.lastInsertRowid);
    if (auth) db.prepare("UPDATE mcp_servers SET auth_header = ?, auth_secret = ? WHERE id = ?").run(auth.header, seal(auth.value, `mcp_server:${serverId}`), serverId);
    db.prepare("INSERT OR IGNORE INTO dept_servers (department_id, server_id) VALUES (?,?)").run(deptId, serverId);
    return { serverId, versionId: addVersion(req.user, serverId, version, url, tools) };
  });
  logEvent(req.user.username, "mcp.register", name, { version, url: safeUrl(url), classification: levelName(classification), credential: !!auth }, deptId);
  res.status(201).json(result);
}));

api.post("/mcp/servers/:id/versions", requireRole(...BUILD_ROLES), wrap(async (req, res) => {
  const s = editableServer(req.user, req.params.id);
  const version = str(req.body?.version, "version", { max: 30 });
  const url = str(req.body?.url, "url", { max: 500 });
  if (db.prepare("SELECT 1 AS x FROM mcp_versions WHERE server_id = ? AND version = ?").get(s.id, version)) throw new HttpError(409, "That version exists");
  const vid = addVersion(req.user, s.id, version, url, await snapshot(url, discoveryAuth(req.user, s, url)));
  logEvent(req.user.username, "mcp.version.add", `${s.name}@${version}`, { url: safeUrl(url) }, s.department_id);
  res.status(201).json({ versionId: vid });
}));

/** Set or rotate the credential the gateway presents to this server. Write-only: it can never be read back. */
api.put("/mcp/servers/:id/secret", requireRole(...BUILD_ROLES), wrap(async (req, res) => {
  const s = editableServer(req.user, req.params.id);
  const auth = readAuth(req.body ?? {});
  if (!auth) throw bad("authSecret is required");
  // test the credential only against an origin an admin has approved (never a pending, builder-chosen URL)
  const ver = db.prepare("SELECT url FROM mcp_versions WHERE server_id = ? AND status = 'approved' ORDER BY is_active DESC, id DESC LIMIT 1").get(s.id);
  if (ver) await snapshot(ver.url, auth); // refuse a credential that does not work
  db.prepare("UPDATE mcp_servers SET auth_header = ?, auth_secret = ? WHERE id = ?").run(auth.header, seal(auth.value, `mcp_server:${s.id}`), s.id);
  logEvent(req.user.username, "mcp.secret.set", s.name, { header: auth.header }, s.department_id);
  res.json({ ok: true });
}));

api.delete("/mcp/servers/:id/secret", requireRole(...BUILD_ROLES), (req, res) => {
  const s = editableServer(req.user, req.params.id);
  db.prepare("UPDATE mcp_servers SET auth_header = NULL, auth_secret = NULL WHERE id = ?").run(s.id);
  logEvent(req.user.username, "mcp.secret.remove", s.name, undefined, s.department_id);
  res.json({ ok: true });
});

api.delete("/mcp/servers/:id", requireRole("admin"), (req, res) => {
  const s = must(db.prepare("SELECT * FROM mcp_servers WHERE id = ?").get(req.params.id), "server");
  db.prepare("DELETE FROM mcp_servers WHERE id = ?").run(s.id);
  logEvent(req.user.username, "mcp.delete", s.name, undefined, s.department_id);
  res.json({ ok: true });
});

api.use("/systems", systemsRouter);
api.use("/admin", admin);

// ================================================================================================= approvals
function pinnedFrom(tools, allowed) {
  if (allowed === undefined) return defaultPinned(tools);
  if (!Array.isArray(allowed) || !allowed.every((n) => typeof n === "string")) throw bad("allowedTools must be an array of tool names");
  const unknown = allowed.filter((n) => !tools.some((t) => t.name === n));
  if (unknown.length) throw bad(`Unknown tool(s): ${unknown.join(", ")}`);
  return tools.filter((t) => allowed.includes(t.name));
}

platform.post("/mcp/versions/:id/decision", (req, res) => {
  const ver = must(db.prepare("SELECT v.*, s.name, s.department_id AS sdept FROM mcp_versions v JOIN mcp_servers s ON s.id = v.server_id WHERE v.id = ?").get(req.params.id), "version");
  const d = req.body?.decision;
  if (d !== "approve" && d !== "reject") throw bad("decision must be approve or reject");
  const pinned = d === "approve" ? pinnedFrom(JSON.parse(ver.tools_json), req.body?.allowedTools) : null;
  tx(() => {
    db.prepare("UPDATE mcp_versions SET status = ?, decided_by = ?, decided_at = ?, is_active = 0, pinned_tools_json = ? WHERE id = ?")
      .run(d === "approve" ? "approved" : "rejected", req.user.id, now(), pinned ? JSON.stringify(pinned) : null, ver.id);
    if (d === "approve") activate(ver.id);
  });
  logEvent(req.user.username, `mcp.version.${d}`, `${ver.name}@${ver.version}`, pinned ? { exposedTools: pinned.map((t) => t.name) } : undefined, ver.sdept);
  res.json({ ok: true });
});

/** Change which tools an approved version exposes to models (least privilege), without a new version. */
platform.post("/mcp/versions/:id/pin", (req, res) => {
  const ver = must(db.prepare("SELECT v.*, s.name, s.department_id AS sdept FROM mcp_versions v JOIN mcp_servers s ON s.id = v.server_id WHERE v.id = ?").get(req.params.id), "version");
  const pinned = pinnedFrom(JSON.parse(ver.tools_json), req.body?.allowedTools ?? []);
  db.prepare("UPDATE mcp_versions SET pinned_tools_json = ? WHERE id = ?").run(JSON.stringify(pinned), ver.id);
  logEvent(req.user.username, "mcp.version.pin", `${ver.name}@${ver.version}`, { exposedTools: pinned.map((t) => t.name) }, ver.sdept);
  res.json({ ok: true, exposed: pinned.map((t) => t.name) });
});

platform.post("/mcp/versions/:id/activate", (req, res) => {
  const ver = must(db.prepare("SELECT v.*, s.name, s.department_id AS sdept FROM mcp_versions v JOIN mcp_servers s ON s.id = v.server_id WHERE v.id = ?").get(req.params.id), "version");
  activate(ver.id);
  logEvent(req.user.username, "mcp.version.activate", `${ver.name}@${ver.version}`, undefined, ver.sdept);
  res.json({ ok: true });
});

platform.patch("/mcp/servers/:id", (req, res) => {
  const s = must(db.prepare("SELECT * FROM mcp_servers WHERE id = ?").get(req.params.id), "server");
  if (req.body?.classification !== undefined) {
    const c = level(req.body.classification, "classification");
    db.prepare("UPDATE mcp_servers SET classification = ? WHERE id = ?").run(c, s.id);
    logEvent(req.user.username, "mcp.classification", s.name, { from: levelName(s.classification), to: levelName(c) }, s.department_id);
  }
  res.json({ ok: true });
});

manage.post("/agents/:id/decision", (req, res) => {
  const a = must(db.prepare("SELECT * FROM agents WHERE id = ?").get(req.params.id), "agent");
  if (!inScope(deptScope(req.user), a.department_id)) throw notFound("agent");
  const d = req.body?.decision;
  if (d !== "approve" && d !== "reject") throw bad("decision must be approve or reject");
  if (!canDecide(req.user, a)) throw forbidden("You cannot approve your own submission, or that of an account you created. Ask another administrator.");
  if (d === "approve" && req.body?.version !== undefined && req.body.version !== a.version) {
    throw new HttpError(409, `This agent changed since you opened it (it is now version ${a.version}). Review it again before approving.`);
  }
  if (d === "approve" && config.requireFourEyes && req.body?.version === undefined) throw bad("version is required: it ties your approval to the exact prompt and tools you reviewed");
  db.prepare("UPDATE agents SET status = ?, updated_at = ? WHERE id = ?").run(d === "approve" ? "approved" : "rejected", now(), a.id);
  logEvent(req.user.username, `agent.${d}`, a.name, { version: a.version }, a.department_id);
  res.json({ ok: true });
});

manage.get("/approvals", (req, res) => {
  const scope = deptScope(req.user);
  const mcp = req.user.role !== "admin" ? [] : db.prepare(
    `SELECT v.id, v.version, v.url, v.tools_json, s.name AS server, s.classification, u.username AS requester
     FROM mcp_versions v JOIN mcp_servers s ON s.id = v.server_id LEFT JOIN users u ON u.id = v.created_by
     WHERE v.status = 'pending' ORDER BY v.id`,
  ).all().map((r) => {
    const tools = JSON.parse(r.tools_json);
    return { id: r.id, server: r.server, version: r.version, url: r.url, requester: r.requester, classification: levelName(r.classification),
      tools: tools.map((t) => ({ ...t, destructive: t.annotations?.destructiveHint === true })), defaultExposed: defaultPinned(tools).map((t) => t.name) };
  });
  const s = scopeSql(scope);
  const agents = db.prepare(`SELECT * FROM agents WHERE status = 'pending'${s.sql} ORDER BY id`).all(...s.args).map((a) => ({
    ...agentView(a, { role: "admin" }),
    model: db.prepare("SELECT label FROM models WHERE id = ?").get(a.model_id)?.label,
    servers: links("agent_servers", "agent_id", a.id, "server_id").map((id) => db.prepare("SELECT name FROM mcp_servers WHERE id = ?").get(id)?.name),
  }));
  const systems = db.prepare(`SELECT * FROM systems WHERE status = 'pending'${s.sql} ORDER BY id`).all(...s.args).map((x) => ({
    id: x.id, name: x.name, description: x.description, framework: x.framework, repoUrl: x.repo_url, classification: levelName(x.classification),
    owner: db.prepare("SELECT username FROM users WHERE id = ?").get(x.owner_id)?.username ?? null,
  }));
  res.json({ mcpVersions: mcp, agents, systems });
});

// ================================================================================================= departments
const deptView = (d) => ({
  id: d.id, name: d.name, monthlyBudgetUsd: d.monthly_budget_usd, spentUsd: spentByDept(d.id),
  maxClassification: levelName(d.max_classification), dlpPolicy: parseJson(d.dlp_policy),
  teams: db.prepare("SELECT COUNT(*) AS n FROM teams WHERE department_id = ?").get(d.id).n,
  users: db.prepare("SELECT COUNT(*) AS n FROM users WHERE department_id = ? AND kind = 'human'").get(d.id).n,
  modelIds: links("dept_models", "department_id", d.id, "model_id"),
  serverIds: links("dept_servers", "department_id", d.id, "server_id"),
});
manage.get("/departments", (req, res) => {
  const scope = deptScope(req.user);
  const rows = scope === null ? db.prepare("SELECT * FROM departments ORDER BY name").all() : db.prepare("SELECT * FROM departments WHERE id = ?").all(scope);
  res.json(rows.map(deptView));
});
platform.post("/departments", (req, res) => {
  const name = str(req.body?.name, "name", { max: 60 });
  if (db.prepare("SELECT 1 AS x FROM departments WHERE name = ?").get(name)) throw new HttpError(409, "Department exists");
  const r = db.prepare("INSERT INTO departments (name, monthly_budget_usd, max_classification, dlp_policy, created_at) VALUES (?,?,?,?,?)").run(
    name, money(req.body?.monthlyBudgetUsd, "monthlyBudgetUsd"), level(req.body?.maxClassification ?? 1, "maxClassification"),
    (() => { const p = policyIn(req.body?.dlpPolicy); return p ? JSON.stringify(p) : null; })(), now());
  logEvent(req.user.username, "department.create", name, undefined, Number(r.lastInsertRowid));
  res.status(201).json({ id: Number(r.lastInsertRowid) });
});
platform.patch("/departments/:id", (req, res) => {
  const d = must(db.prepare("SELECT * FROM departments WHERE id = ?").get(req.params.id), "department");
  const b = req.body ?? {};
  const pruned = { models: 0, servers: 0 };
  tx(() => {
    if (b.name !== undefined) db.prepare("UPDATE departments SET name = ? WHERE id = ?").run(str(b.name, "name", { max: 60 }), d.id);
    if ("monthlyBudgetUsd" in b) db.prepare("UPDATE departments SET monthly_budget_usd = ? WHERE id = ?").run(money(b.monthlyBudgetUsd, "monthlyBudgetUsd"), d.id);
    if ("dlpPolicy" in b) { const p = policyIn(b.dlpPolicy); db.prepare("UPDATE departments SET dlp_policy = ? WHERE id = ?").run(p ? JSON.stringify(p) : null, d.id); }
    let max = d.max_classification;
    if (b.maxClassification !== undefined) {
      max = level(b.maxClassification, "maxClassification");
      const over = db.prepare("SELECT s.name FROM dept_servers ds JOIN mcp_servers s ON s.id = ds.server_id WHERE ds.department_id = ? AND s.classification > ?").all(d.id, max);
      if (over.length && !b.serverIds) throw bad(`Remove these servers from the department first (they exceed ${levelName(max)}): ${over.map((o) => o.name).join(", ")}`);
      db.prepare("UPDATE departments SET max_classification = ? WHERE id = ?").run(max, d.id);
    }
    if (b.modelIds) {
      for (const id of ids(b.modelIds, "modelIds")) must(db.prepare("SELECT 1 AS x FROM models WHERE id = ?").get(id), "model");
      setLinks("dept_models", "department_id", d.id, "model_id", b.modelIds);
      // grants cascade downward: a team cannot keep something its department no longer has
      pruned.models = db.prepare("DELETE FROM team_models WHERE team_id IN (SELECT id FROM teams WHERE department_id = ?) AND model_id NOT IN (SELECT model_id FROM dept_models WHERE department_id = ?)").run(d.id, d.id).changes;
    }
    if (b.serverIds) {
      for (const id of ids(b.serverIds, "serverIds")) {
        const s = must(db.prepare("SELECT * FROM mcp_servers WHERE id = ?").get(id), "MCP server");
        if (s.classification > max) throw bad(`"${s.name}" returns ${levelName(s.classification)} data, above this department's clearance (${levelName(max)})`);
      }
      setLinks("dept_servers", "department_id", d.id, "server_id", b.serverIds);
      pruned.servers = db.prepare("DELETE FROM team_servers WHERE team_id IN (SELECT id FROM teams WHERE department_id = ?) AND server_id NOT IN (SELECT server_id FROM dept_servers WHERE department_id = ?)").run(d.id, d.id).changes;
    }
  });
  logEvent(req.user.username, "department.update", d.name, { ...b, prunedTeamGrants: pruned }, d.id);
  res.json({ ok: true, prunedTeamGrants: pruned });
});
platform.delete("/departments/:id", (req, res) => {
  const d = must(db.prepare("SELECT * FROM departments WHERE id = ?").get(req.params.id), "department");
  if (db.prepare("SELECT COUNT(*) AS n FROM departments").get().n <= 1) throw bad("The last department cannot be deleted");
  if (db.prepare("SELECT COUNT(*) AS n FROM teams WHERE department_id = ?").get(d.id).n || db.prepare("SELECT COUNT(*) AS n FROM users WHERE department_id = ?").get(d.id).n) {
    throw bad("Move the department's teams and users elsewhere first");
  }
  db.prepare("DELETE FROM departments WHERE id = ?").run(d.id);
  logEvent(req.user.username, "department.delete", d.name, undefined, null);
  res.json({ ok: true });
});

// ================================================================================================= teams
const teamView = (t) => ({
  id: t.id, name: t.name, departmentId: t.department_id, monthlyBudgetUsd: t.monthly_budget_usd, spentUsd: spentByTeam(t.id),
  members: db.prepare("SELECT COUNT(*) AS n FROM users WHERE team_id = ? AND kind = 'human'").get(t.id).n,
  dlpPolicy: parseJson(t.dlp_policy),
  modelIds: links("team_models", "team_id", t.id, "model_id"),
  serverIds: links("team_servers", "team_id", t.id, "server_id"),
  agentIds: links("team_agents", "team_id", t.id, "agent_id"),
});
function teamInScope(user, id) {
  const t = must(db.prepare("SELECT * FROM teams WHERE id = ?").get(id), "team");
  if (!inScope(deptScope(user), t.department_id)) throw notFound("team"); // do not reveal other departments' teams
  return t;
}
manage.get("/teams", (req, res) => {
  const s = scopeSql(deptScope(req.user));
  res.json(db.prepare(`SELECT * FROM teams WHERE 1=1${s.sql} ORDER BY name`).all(...s.args).map(teamView));
});
manage.post("/teams", (req, res) => {
  const scope = deptScope(req.user);
  let deptId = scope ?? Number(req.body?.departmentId ?? defaultDepartmentId());
  if (scope !== null && req.body?.departmentId != null && Number(req.body.departmentId) !== scope) throw forbidden("You can only create teams in your own department");
  must(db.prepare("SELECT 1 AS x FROM departments WHERE id = ?").get(deptId), "department");
  const name = str(req.body?.name, "name", { max: 60 });
  if (db.prepare("SELECT 1 AS x FROM teams WHERE name = ?").get(name)) throw new HttpError(409, "Team exists");
  const r = db.prepare("INSERT INTO teams (name, monthly_budget_usd, department_id) VALUES (?,?,?)").run(name, money(req.body?.monthlyBudgetUsd, "monthlyBudgetUsd"), deptId);
  logEvent(req.user.username, "team.create", name, { departmentId: deptId }, deptId);
  res.status(201).json({ id: Number(r.lastInsertRowid) });
});
manage.patch("/teams/:id", (req, res) => {
  const t = teamInScope(req.user, req.params.id);
  const b = req.body ?? {};
  const inDept = (table, col, ids_) => {
    const granted = new Set(links(table, "department_id", t.department_id, col));
    const missing = ids_.filter((id) => !granted.has(id));
    if (missing.length) throw bad(`Not granted to this department yet (ids: ${missing.join(", ")}). Ask a platform admin to grant it to the department first.`);
  };
  tx(() => {
    if (b.name !== undefined) db.prepare("UPDATE teams SET name = ? WHERE id = ?").run(str(b.name, "name", { max: 60 }), t.id);
    if ("monthlyBudgetUsd" in b) db.prepare("UPDATE teams SET monthly_budget_usd = ? WHERE id = ?").run(money(b.monthlyBudgetUsd, "monthlyBudgetUsd"), t.id);
    if ("dlpPolicy" in b) { const p = policyIn(b.dlpPolicy); db.prepare("UPDATE teams SET dlp_policy = ? WHERE id = ?").run(p ? JSON.stringify(p) : null, t.id); }
    if (b.modelIds) { inDept("dept_models", "model_id", ids(b.modelIds, "modelIds")); setLinks("team_models", "team_id", t.id, "model_id", b.modelIds); }
    if (b.serverIds) { inDept("dept_servers", "server_id", ids(b.serverIds, "serverIds")); setLinks("team_servers", "team_id", t.id, "server_id", b.serverIds); }
    if (b.agentIds) {
      for (const id of ids(b.agentIds, "agentIds")) {
        const a = must(db.prepare("SELECT * FROM agents WHERE id = ?").get(id), "agent");
        if (req.user.role !== "admin" && a.department_id !== t.department_id) throw bad(`Agent #${id} belongs to another department. A platform admin can share it.`);
      }
      setLinks("team_agents", "team_id", t.id, "agent_id", b.agentIds);
    }
  });
  logEvent(req.user.username, "team.update", t.name, b, t.department_id);
  res.json({ ok: true });
});
manage.delete("/teams/:id", (req, res) => {
  const t = teamInScope(req.user, req.params.id);
  if (db.prepare("SELECT COUNT(*) AS n FROM users WHERE team_id = ?").get(t.id).n) throw bad("Move the team's users elsewhere first");
  if (db.prepare("SELECT COUNT(*) AS n FROM systems WHERE team_id = ?").get(t.id).n) throw bad("Remove or move the team's systems first");
  db.prepare("DELETE FROM teams WHERE id = ?").run(t.id);
  logEvent(req.user.username, "team.delete", t.name, undefined, t.department_id);
  res.json({ ok: true });
});

// ================================================================================================= users
const userView = (u) => ({
  id: u.id, username: u.username, role: u.role, teamId: u.team_id, departmentId: u.department_id, active: !!u.active,
  monthlyBudgetUsd: u.monthly_budget_usd, spentUsd: spentByUser(u.id), mustChangePassword: !!u.must_change_password,
  locked: !!(u.locked_until && u.locked_until > now()), lastLoginAt: u.last_login_at,
});
function userInScope(actor, id) {
  const u = must(db.prepare("SELECT * FROM users WHERE id = ? AND kind = 'human'").get(id), "user");
  if (!inScope(deptScope(actor), u.department_id)) throw notFound("user");
  return u;
}
manage.get("/users", (req, res) => {
  const s = scopeSql(deptScope(req.user));
  res.json(db.prepare(`SELECT * FROM users WHERE kind = 'human'${s.sql} ORDER BY username`).all(...s.args).map(userView));
});
manage.post("/users", async (req, res) => {
  const b = req.body ?? {};
  const actor = req.user;
  const username = str(b.username, "username", { min: 3, max: 60 });
  if (!ROLES.includes(b.role)) throw bad("invalid role");
  if (actor.role !== "admin" && !DEPT_GRANTABLE.includes(b.role)) throw forbidden(`You can create these roles: ${DEPT_GRANTABLE.join(", ")}`);
  if (actor.role !== "admin" && b.teamId == null) throw bad("teamId is required");
  const team = b.teamId != null ? teamInScope(actor, b.teamId) : null;
  const deptId = team?.department_id ?? (b.departmentId != null ? must(db.prepare("SELECT * FROM departments WHERE id = ?").get(b.departmentId), "department").id : null);
  if (b.role === "dept_admin" && deptId == null) throw bad("A department admin needs a team or departmentId");
  if (db.prepare("SELECT 1 AS x FROM users WHERE username = ? COLLATE NOCASE").get(username)) throw new HttpError(409, "Username taken");
  const problem = passwordProblem(b.password, username);
  if (problem) throw bad(problem);
  const hash = await hashPasswordAsync(b.password);
  const r = db.prepare("INSERT INTO users (username, password_hash, role, team_id, department_id, monthly_budget_usd, must_change_password, created_at, created_by) VALUES (?,?,?,?,?,?,?,?,?)")
    .run(username, hash, b.role, v(team?.id), v(deptId), money(b.monthlyBudgetUsd, "monthlyBudgetUsd"), config.isProd ? 1 : 0, now(), actor.id);
  logEvent(actor.username, "user.create", username, { role: b.role, teamId: b.teamId ?? null, departmentId: deptId }, deptId);
  res.status(201).json({ id: Number(r.lastInsertRowid) });
});
manage.patch("/users/:id", async (req, res) => {
  const actor = req.user;
  const u = userInScope(actor, req.params.id);
  const b = req.body ?? {};
  if (u.id === actor.id && ((b.role && b.role !== u.role) || b.active === false)) throw bad("You cannot change your own role or deactivate yourself");
  if (actor.role !== "admin") {
    if (!DEPT_GRANTABLE.includes(u.role)) throw forbidden("You cannot modify this account");
    if (b.role !== undefined && !DEPT_GRANTABLE.includes(b.role)) throw forbidden(`You can set these roles: ${DEPT_GRANTABLE.join(", ")}`);
  }
  let newHash = null;
  if (b.password !== undefined) {
    const problem = passwordProblem(b.password, u.username);
    if (problem) throw bad(problem);
    newHash = await hashPasswordAsync(b.password);
  }
  tx(() => {
    if (b.role !== undefined) { if (!ROLES.includes(b.role)) throw bad("invalid role"); db.prepare("UPDATE users SET role = ? WHERE id = ?").run(b.role, u.id); }
    if ("teamId" in b) {
      const team = b.teamId != null ? teamInScope(actor, b.teamId) : null;
      db.prepare("UPDATE users SET team_id = ?, department_id = COALESCE(?, department_id) WHERE id = ?").run(v(team?.id), v(team?.department_id), u.id);
    }
    if ("monthlyBudgetUsd" in b) db.prepare("UPDATE users SET monthly_budget_usd = ? WHERE id = ?").run(money(b.monthlyBudgetUsd, "monthlyBudgetUsd"), u.id);
    if (b.active !== undefined) {
      db.prepare("UPDATE users SET active = ? WHERE id = ?").run(b.active ? 1 : 0, u.id);
      if (!b.active) db.prepare("DELETE FROM sessions WHERE user_id = ?").run(u.id);
    }
    if (b.unlock) db.prepare("UPDATE users SET failed_logins = 0, locked_until = NULL WHERE id = ?").run(u.id);
    if (newHash) {
      db.prepare("UPDATE users SET password_hash = ?, must_change_password = ?, password_changed_at = ? WHERE id = ?").run(newHash, config.isProd ? 1 : 0, now(), u.id);
      db.prepare("DELETE FROM sessions WHERE user_id = ?").run(u.id);
    }
  });
  logEvent(actor.username, "user.update", u.username, { ...b, password: b.password ? "[changed]" : undefined }, u.department_id);
  res.json({ ok: true });
});

// ================================================================================================= models & pricing
const modelView = (m) => ({ id: m.id, deployment: m.deployment, label: m.label, inputPrice: m.input_price_per_mtok, outputPrice: m.output_price_per_mtok, enabled: !!m.enabled, maxClassification: levelName(m.max_classification), fallbackModelId: m.fallback_model_id });
manage.get("/models", (req, res) => {
  const scope = deptScope(req.user);
  const rows = scope === null
    ? db.prepare("SELECT * FROM models ORDER BY id").all()
    : db.prepare("SELECT m.* FROM models m JOIN dept_models dm ON dm.model_id = m.id WHERE dm.department_id = ? ORDER BY m.id").all(scope);
  res.json(rows.map(modelView));
});
platform.post("/models", (req, res) => {
  const b = req.body ?? {};
  const deployment = str(b.deployment, "deployment", { max: 100 });
  if (db.prepare("SELECT 1 AS x FROM models WHERE deployment = ?").get(deployment)) throw new HttpError(409, "Model exists");
  const r = db.prepare("INSERT INTO models (deployment, label, input_price_per_mtok, output_price_per_mtok, max_classification) VALUES (?,?,?,?,?)")
    .run(deployment, str(b.label ?? deployment, "label", { max: 100 }), price(b.inputPrice ?? 0, "inputPrice"), price(b.outputPrice ?? 0, "outputPrice"), level(b.maxClassification ?? 1, "maxClassification"));
  logEvent(req.user.username, "model.create", deployment);
  res.status(201).json({ id: Number(r.lastInsertRowid) });
});
platform.patch("/models/:id", (req, res) => {
  const m = must(db.prepare("SELECT * FROM models WHERE id = ?").get(req.params.id), "model");
  const b = req.body ?? {};
  const newMax = b.maxClassification !== undefined ? level(b.maxClassification, "maxClassification") : m.max_classification;
  if (newMax < m.max_classification) {
    const clash = db.prepare(
      `SELECT DISTINCT a.name FROM agents a JOIN agent_servers x ON x.agent_id = a.id JOIN mcp_servers s ON s.id = x.server_id WHERE a.model_id = ? AND s.classification > ?`,
    ).all(m.id, newMax);
    if (clash.length) throw bad(`Agents would break: ${clash.map((c) => c.name).join(", ")} use tool servers above ${levelName(newMax)}. Change those agents first.`);
  }
  const inPrice = b.inputPrice !== undefined ? price(b.inputPrice, "inputPrice") : m.input_price_per_mtok;
  const outPrice = b.outputPrice !== undefined ? price(b.outputPrice, "outputPrice") : m.output_price_per_mtok;
  let fallbackId = m.fallback_model_id;
  if ("fallbackModelId" in b) {
    fallbackId = b.fallbackModelId == null ? null : Number(b.fallbackModelId);
    if (fallbackId !== null) {
      const fb = must(db.prepare("SELECT * FROM models WHERE id = ?").get(fallbackId), "fallback model");
      if (fb.id === m.id) throw bad("A model cannot be its own fallback");
      if (fb.input_price_per_mtok + fb.output_price_per_mtok >= inPrice + outPrice) throw bad("The fallback must be cheaper than the model it stands in for");
    }
  }
  db.prepare("UPDATE models SET label = ?, input_price_per_mtok = ?, output_price_per_mtok = ?, enabled = ?, max_classification = ?, fallback_model_id = ? WHERE id = ?").run(
    b.label !== undefined ? str(b.label, "label", { max: 100 }) : m.label, inPrice, outPrice,
    b.enabled !== undefined ? (b.enabled ? 1 : 0) : m.enabled, newMax, v(fallbackId), m.id,
  );
  logEvent(req.user.username, "model.update", m.deployment, b);
  res.json({ ok: true });
});

// ================================================================================================= platform security policy
platform.get("/policy", (_req, res) => res.json({
  floor: config.dlpDefaults, configured: getSetting("dlp_policy"), effective: globalPolicy(), levels: LEVELS,
  note: "The floor comes from the environment and can only be tightened here. Departments and teams can tighten further, never loosen.",
}));
platform.put("/policy", (req, res) => {
  const p = policyIn(req.body?.dlp ?? {});
  setSetting("dlp_policy", p, req.user.username);
  logEvent(req.user.username, "policy.update", "dlp", p);
  res.json({ ok: true, effective: globalPolicy() });
});

// ================================================================================================= token savings & capacity
platform.get("/optimizer", (_req, res) => res.json({
  settings: optimizerSettings(), defaults: config.optimizer, cache: responseCacheStats(), promptCachingAvailable: promptCachingAvailable(),
  agentLimits: limitBounds(), systemLimits: { maxRatePerMin: config.systemLimits.maxRatePerMin, maxConcurrent: config.systemLimits.maxConcurrent, maxRunUsd: config.agents.maxRunUsd },
  note: "The response cache is off by default because it keeps model output at rest (encrypted, expiring). Turning it off deletes what it holds.",
}));
platform.put("/optimizer", (req, res) => {
  let next;
  try { next = parseOptimizerSettings(req.body?.settings); } catch (e) { throw bad(e.message); }
  if (!Object.keys(next).length) throw bad("Nothing to change");
  const before = optimizerSettings();
  const saved = { ...(getSetting("optimizer") ?? {}), ...next };
  setSetting("optimizer", Object.fromEntries(Object.entries(saved).filter(([k]) => OPTIMIZER_KEYS.includes(k))), req.user.username);
  const purged = before.responseCache && next.responseCache === false ? responseCachePurge() : 0;
  logEvent(req.user.username, "optimizer.update", null, { ...next, purgedCachedAnswers: purged }, null);
  res.json({ ok: true, settings: optimizerSettings(), purgedCachedAnswers: purged });
});
platform.post("/optimizer/cache/purge", (req, res) => {
  const purged = responseCachePurge();
  logEvent(req.user.username, "optimizer.cache.purge", null, { purged }, null);
  res.json({ ok: true, purged });
});

observe.get("/savings", (req, res) => {
  const sc = scopeSql(deptScope(req.user));
  const days = Math.min(Math.max(parseInt(req.query.days) || 30, 1), 365);
  const since = new Date(Date.now() - days * 86400_000).toISOString();
  const part = (k) => `ROUND(COALESCE(SUM(json_extract(savings, '$.${k}')), 0), 6)`;
  const totals = db.prepare(
    `SELECT COUNT(*) AS requests, COALESCE(SUM(cost_usd),0) AS costUsd, COALESCE(SUM(saved_usd),0) AS savedUsd,
            COALESCE(SUM(input_tokens),0) AS inputTokens, COALESCE(SUM(cache_read_tokens),0) AS cacheReadTokens, COALESCE(SUM(cache_write_tokens),0) AS cacheWriteTokens,
            COALESCE(SUM(cache_hit),0) AS responseCacheHits, COALESCE(SUM(routed_from IS NOT NULL),0) AS fallbackRequests,
            COALESCE(SUM(steps),0) AS modelCalls, COALESCE(MAX(steps),0) AS longestRunSteps,
            ${part("promptCache")} AS promptCacheUsd, ${part("fallback")} AS fallbackUsd, ${part("contextTrim")} AS contextTrimUsd, ${part("responseCache")} AS responseCacheUsd
     FROM requests WHERE ts >= ? AND status = 'ok'${sc.sql}`,
  ).get(since, ...sc.args);
  const grp = (col) => db.prepare(
    `SELECT COALESCE(${col}, '(none)') AS name, COUNT(*) AS requests, ROUND(SUM(cost_usd),6) AS costUsd, ROUND(SUM(saved_usd),6) AS savedUsd
     FROM requests WHERE ts >= ? AND status = 'ok'${sc.sql} GROUP BY ${col} HAVING SUM(saved_usd) <> 0 ORDER BY savedUsd DESC LIMIT 10`,
  ).all(since, ...sc.args);
  res.json({
    days, totals: { ...totals, cacheHitRate: totals.inputTokens ? totals.cacheReadTokens / totals.inputTokens : 0, withoutOptimisationsUsd: totals.costUsd + totals.savedUsd },
    byDay: db.prepare(`SELECT substr(ts,1,10) AS day, ROUND(SUM(cost_usd),6) AS costUsd, ROUND(SUM(saved_usd),6) AS savedUsd FROM requests WHERE ts >= ? AND status = 'ok'${sc.sql} GROUP BY day ORDER BY day`).all(since, ...sc.args),
    byAgent: grp("agent_name"), byDepartment: grp("department_name"), byModel: grp("model"),
    settings: optimizerSettings(),
    note: "Savings are computed per request from the provider's reported token counts and your configured prices. Context trimming is an estimate (tokens removed, priced at the uncached input rate).",
  });
});

/** Re-encrypts stored credentials under the current master key after a key rotation. */
platform.post("/vault/rotate", (req, res) => {
  let rotated = 0;
  tx(() => {
    for (const s of db.prepare("SELECT id, auth_secret FROM mcp_servers WHERE auth_secret IS NOT NULL").all()) {
      if (!needsReseal(s.auth_secret)) continue;
      db.prepare("UPDATE mcp_servers SET auth_secret = ? WHERE id = ?").run(seal(unseal(s.auth_secret, `mcp_server:${s.id}`), `mcp_server:${s.id}`), s.id);
      rotated++;
    }
  });
  logEvent(req.user.username, "vault.rotate", null, { rotated });
  res.json({ ok: true, rotated });
});

// ================================================================================================= audit & monitoring
observe.get("/requests", (req, res) => {
  const s = scopeSql(deptScope(req.user));
  const where = [], args = [];
  if (req.query.status) { where.push("status = ?"); args.push(String(req.query.status)); }
  if (req.query.username) { where.push("username = ?"); args.push(String(req.query.username)); }
  if (req.query.systemId) { where.push("system_id = ?"); args.push(Number(req.query.systemId)); }
  const sql = `SELECT * FROM requests WHERE 1=1${s.sql}${where.length ? " AND " + where.join(" AND ") : ""} ORDER BY id DESC LIMIT ?`;
  res.json(db.prepare(sql).all(...s.args, ...args, limit(req.query.limit)));
});
observe.get("/tool-calls", (req, res) => {
  const s = scopeSql(deptScope(req.user), "r.department_id");
  res.json(db.prepare(`SELECT t.* FROM tool_calls t JOIN requests r ON r.id = t.request_id WHERE 1=1${s.sql} ORDER BY t.id DESC LIMIT ?`).all(...s.args, limit(req.query.limit)));
});
observe.get("/events", (req, res) => {
  const s = scopeSql(deptScope(req.user));
  res.json(db.prepare(`SELECT * FROM events WHERE 1=1${s.sql} ORDER BY id DESC LIMIT ?`).all(...s.args, limit(req.query.limit)));
});
observe.get("/security-events", (req, res) => {
  const s = scopeSql(deptScope(req.user));
  const where = [], args = [];
  for (const k of ["kind", "severity", "action"]) if (req.query[k]) { where.push(`${k} = ?`); args.push(String(req.query[k])); }
  res.json(db.prepare(`SELECT * FROM security_events WHERE 1=1${s.sql}${where.length ? " AND " + where.join(" AND ") : ""} ORDER BY id DESC LIMIT ?`).all(...s.args, ...args, limit(req.query.limit)));
});

/** The hash chain interleaves every department's records, so only platform admins and platform-wide auditors may touch it. */
const wholePlatformOnly = (req) => { if (deptScope(req.user) !== null) throw forbidden("The audit chain covers the whole platform. Ask a platform admin or a platform-wide auditor."); };

/** Recomputes the audit hash chain and checks it against the live tables. */
auditors.get("/audit/verify", (req, res) => {
  wholePlatformOnly(req);
  if (!allow(`verify:${req.user.id}`, 6).ok) throw new HttpError(429, "Verification is a full scan; try again in a minute.");
  const r = verifyChain();
  logEvent(req.user.username, "audit.verify", null, { ok: r.ok, checked: r.checked });
  res.json(r);
});
auditors.get("/audit/head", (req, res) => { wholePlatformOnly(req); res.json(auditHead()); });
/** NDJSON stream of chain entries, for a SIEM or WORM archive. ?after=<seq> resumes where the last export ended. */
auditors.get("/audit/export", (req, res) => {
  wholePlatformOnly(req);
  res.setHeader("Content-Type", "application/x-ndjson");
  res.setHeader("Content-Disposition", 'attachment; filename="audit-chain.ndjson"');
  let after = Math.max(0, parseInt(req.query.after) || 0);
  for (;;) {
    const rows = exportChain(after, 1000);
    if (!rows.length) break;
    for (const r of rows) res.write(JSON.stringify(r) + "\n");
    after = rows.at(-1).seq;
  }
  res.end();
});

observe.get("/stats", (req, res) => {
  const scope = deptScope(req.user);
  const sc = scopeSql(scope);
  const days = Math.min(Math.max(parseInt(req.query.days) || 30, 1), 365);
  const since = new Date(Date.now() - days * 86400_000).toISOString();
  const grp = (col) => db.prepare(
    `SELECT COALESCE(${col}, '(none)') AS name, COUNT(*) AS requests, SUM(status='error') AS errors, SUM(status='denied') AS denied,
            SUM(input_tokens) AS inputTokens, SUM(output_tokens) AS outputTokens, ROUND(SUM(cost_usd), 6) AS costUsd
     FROM requests WHERE ts >= ?${sc.sql} GROUP BY ${col} ORDER BY costUsd DESC LIMIT 15`,
  ).all(since, ...sc.args);
  const totals = db.prepare(
    `SELECT COUNT(*) AS requests, COALESCE(SUM(status='ok'),0) AS ok, COALESCE(SUM(status='error'),0) AS errors, COALESCE(SUM(status='denied'),0) AS denied,
            COALESCE(SUM(input_tokens),0) AS inputTokens, COALESCE(SUM(output_tokens),0) AS outputTokens,
            COALESCE(ROUND(SUM(cost_usd),6),0) AS costUsd, COALESCE(ROUND(SUM(saved_usd),6),0) AS savedUsd, COALESCE(ROUND(AVG(CASE WHEN status='ok' THEN latency_ms END)),0) AS avgLatencyMs
     FROM requests WHERE ts >= ?${sc.sql}`,
  ).get(since, ...sc.args);
  const lat = db.prepare(`SELECT latency_ms AS l FROM requests WHERE ts >= ? AND status = 'ok'${sc.sql} ORDER BY latency_ms`).all(since, ...sc.args).map((r) => r.l);
  const p95 = lat.length ? lat[Math.min(lat.length - 1, Math.floor(lat.length * 0.95))] : 0;
  const tc = scopeSql(scope, "r.department_id");
  const budgetScope = scopeSql(scope);
  res.json({
    days, totals: { ...totals, p95LatencyMs: p95 },
    byDay: db.prepare(`SELECT substr(ts,1,10) AS day, COUNT(*) AS requests, ROUND(SUM(cost_usd),6) AS costUsd FROM requests WHERE ts >= ?${sc.sql} GROUP BY day ORDER BY day`).all(since, ...sc.args),
    byUser: grp("username"), byTeam: grp("team_name"), byModel: grp("model"), byAgent: grp("agent_name"), byDepartment: grp("department_name"), bySource: grp("source"),
    tools: db.prepare(
      `SELECT t.server_slug AS server, t.tool, COUNT(*) AS calls, SUM(t.ok=0) AS failures, ROUND(AVG(t.latency_ms)) AS avgLatencyMs
       FROM tool_calls t JOIN requests r ON r.id = t.request_id WHERE t.ts >= ?${tc.sql} GROUP BY t.server_slug, t.tool ORDER BY calls DESC LIMIT 20`,
    ).all(since, ...tc.args),
    security: db.prepare(`SELECT kind, severity, COUNT(*) AS n FROM security_events WHERE ts >= ?${sc.sql} GROUP BY kind, severity ORDER BY n DESC`).all(since, ...sc.args),
    budgets: {
      departments: scope === null ? db.prepare("SELECT id, name, monthly_budget_usd AS limitUsd FROM departments WHERE monthly_budget_usd IS NOT NULL").all().map((d) => ({ name: d.name, limitUsd: d.limitUsd, spentUsd: spentByDept(d.id) })) : [],
      teams: db.prepare(`SELECT id, name, monthly_budget_usd AS limitUsd FROM teams WHERE monthly_budget_usd IS NOT NULL${budgetScope.sql}`).all(...budgetScope.args)
        .map((t) => ({ name: t.name, limitUsd: t.limitUsd, spentUsd: spentByTeam(t.id) })),
      users: db.prepare(`SELECT id, username, monthly_budget_usd AS limitUsd FROM users WHERE monthly_budget_usd IS NOT NULL${budgetScope.sql}`).all(...budgetScope.args)
        .map((u) => ({ name: u.username, limitUsd: u.limitUsd, spentUsd: spentByUser(u.id) })),
      month: monthStart().slice(0, 7),
    },
  });
});
