// Registry of agentic systems built outside the platform (LangGraph, CrewAI, Claude Agent SDK, custom code).
//
// A system is registered by a builder, approved by an admin (or the department admin, with four-eyes), and then
// receives API keys. Its traffic arrives through the compatible API (src/proxy.js) as a service account that
// belongs to one team, so it inherits that team's model grants, budgets, DLP policy, rate limits and audit trail.
// Each call carries a run id, so a multi-step agent run can be traced end to end.
import crypto from "node:crypto";
import { db, now, v, tx } from "./db.js";
import { logEvent } from "./audit.js";
import { requireRole } from "./auth.js";
import { BUILD_ROLES, MANAGE_ROLES, deptScope, inScope, autoApprove, canDecide } from "./authz.js";
import { parseLevel, levelName } from "./policy.js";
import { spentByUser } from "./gateway.js";
import { systemCapacity } from "./capacity.js";
import { config } from "./config.js";
import { HttpError, bad, must, str, money, slugify, guarded, newRouter } from "./http.js";

export const systemsRouter = newRouter();
const read = guarded(systemsRouter, requireRole(...BUILD_ROLES, "auditor"));
const build = guarded(systemsRouter, requireRole(...BUILD_ROLES));
const manage = guarded(systemsRouter, requireRole(...MANAGE_ROLES));

const FRAMEWORKS = ["langgraph", "langchain", "crewai", "autogen", "claude-agent-sdk", "openai-agents", "custom"];
const sha = (s) => crypto.createHash("sha256").update(s).digest("hex");

const keyView = (k) => ({ id: k.id, name: k.name, prefix: `apk_${k.prefix}_…`, createdAt: k.created_at, expiresAt: k.expires_at, lastUsedAt: k.last_used_at, revokedAt: k.revoked_at });
function systemView(s) {
  const owner = s.owner_id ? db.prepare("SELECT username FROM users WHERE id = ?").get(s.owner_id) : null;
  const svc = s.service_user_id ? db.prepare("SELECT username, monthly_budget_usd FROM users WHERE id = ?").get(s.service_user_id) : null;
  return {
    id: s.id, name: s.name, description: s.description, framework: s.framework, repoUrl: s.repo_url, owner: owner?.username ?? null,
    departmentId: s.department_id, teamId: s.team_id, classification: levelName(s.classification), status: s.status,
    serviceAccount: svc?.username ?? null, monthlyBudgetUsd: svc?.monthly_budget_usd ?? null, spentUsd: s.service_user_id ? spentByUser(s.service_user_id) : 0,
    capacity: {
      ratePerMin: s.rate_limit_per_min, maxConcurrent: s.max_concurrent, maxRunUsd: s.max_run_usd,
      contextTrim: !!s.context_trim, modelFallback: !!s.model_fallback,
      effective: systemCapacity(s),
      ceilings: { ratePerMin: config.systemLimits.maxRatePerMin, maxConcurrent: config.systemLimits.maxConcurrent, maxRunUsd: config.agents.maxRunUsd },
    },
    keys: db.prepare("SELECT * FROM api_keys WHERE system_id = ? ORDER BY id DESC").all(s.id).map(keyView),
  };
}

/** A system the caller may see; out-of-scope systems look like they do not exist. */
function visible(user, id) {
  const s = must(db.prepare("SELECT * FROM systems WHERE id = ?").get(id), "system");
  if (!inScope(deptScope(user), s.department_id)) throw new HttpError(404, "system not found");
  return s;
}
const canModify = (user, s) => user.role === "admin" || (user.role === "dept_admin" && s.department_id === user.department_id) || s.owner_id === user.id;
function modifiable(user, id) {
  const s = visible(user, id);
  if (!canModify(user, s)) throw new HttpError(403, "Not your system");
  return s;
}

read.get("/", (req, res) => {
  const scope = deptScope(req.user);
  const rows = scope === null ? db.prepare("SELECT * FROM systems ORDER BY name").all() : db.prepare("SELECT * FROM systems WHERE department_id = ? ORDER BY name").all(scope);
  res.json(rows.map(systemView));
});

read.get("/:id", (req, res) => res.json(systemView(visible(req.user, req.params.id))));

build.post("/", (req, res) => {
  const b = req.body ?? {};
  const user = req.user;
  const name = str(b.name, "name", { min: 3, max: 60 });
  const framework = b.framework ?? "custom";
  if (!FRAMEWORKS.includes(framework)) throw bad(`framework must be one of ${FRAMEWORKS.join(", ")}`);
  const team = must(db.prepare("SELECT * FROM teams WHERE id = ?").get(b.teamId), "team");
  if (user.role !== "admin" && team.department_id !== user.department_id) throw new HttpError(404, "team not found");
  const classification = b.classification == null ? 1 : (() => { try { return parseLevel(b.classification); } catch (e) { throw bad(e.message); } })();
  const dept = db.prepare("SELECT max_classification FROM departments WHERE id = ?").get(team.department_id);
  if (classification > dept.max_classification) throw bad(`Your department is cleared up to ${levelName(dept.max_classification)} data`);
  if (db.prepare("SELECT 1 AS x FROM systems WHERE name = ?").get(name)) throw new HttpError(409, "A system with that name exists");

  const status = autoApprove(user) ? "approved" : "pending";
  const id = tx(() => {
    let username = `svc.${slugify(name)}`;
    if (db.prepare("SELECT 1 AS x FROM users WHERE username = ?").get(username)) username += `_${crypto.randomBytes(2).toString("hex")}`;
    const svc = db.prepare(
      "INSERT INTO users (username, password_hash, role, team_id, department_id, kind, monthly_budget_usd, created_at, created_by) VALUES (?,?,?,?,?,?,?,?,?)",
    ).run(username, "!service-account-no-password", "user", team.id, team.department_id, "service", money(b.monthlyBudgetUsd, "monthlyBudgetUsd"), now(), user.id);
    const r = db.prepare(
      `INSERT INTO systems (name, description, framework, repo_url, owner_id, department_id, team_id, service_user_id, classification, status, decided_by, decided_at, created_at, updated_at)
       VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
    ).run(name, str(b.description, "description", { min: 0, max: 400, optional: true }) ?? "", framework, str(b.repoUrl, "repoUrl", { min: 0, max: 300, optional: true }),
      user.id, team.department_id, team.id, Number(svc.lastInsertRowid), classification, status, v(status === "approved" ? user.id : null), v(status === "approved" ? now() : null), now(), now());
    return Number(r.lastInsertRowid);
  });
  logEvent(user.username, "system.create", name, { framework, status, classification: levelName(classification) }, team.department_id);
  res.status(201).json({ id, status });
});

/**
 * Capacity of a system. How hard it may hit the platform (requests per minute, parallel calls, spend per run) is a department or
 * platform admin decision, always inside the platform ceilings. Whether it opts in to context trimming or the cheaper fallback
 * model is the owner's choice: both only ever reduce cost and neither widens access.
 */
function applyCapacity(user, s, c) {
  if (!c || typeof c !== "object" || Array.isArray(c)) throw bad("capacity must be an object");
  const limitKeys = ["ratePerMin", "maxConcurrent", "maxRunUsd"].filter((k) => k in c);
  if (limitKeys.length && user.role !== "admin" && user.role !== "dept_admin") throw new HttpError(403, "Request limits are set by a department or platform admin");
  const whole = (k, max) => {
    if (c[k] === null) return null;
    if (!Number.isInteger(c[k]) || c[k] < 1 || c[k] > max) throw bad(`${k} must be a whole number from 1 to ${max}`);
    return c[k];
  };
  if ("ratePerMin" in c) db.prepare("UPDATE systems SET rate_limit_per_min = ? WHERE id = ?").run(whole("ratePerMin", config.systemLimits.maxRatePerMin), s.id);
  if ("maxConcurrent" in c) db.prepare("UPDATE systems SET max_concurrent = ? WHERE id = ?").run(whole("maxConcurrent", config.systemLimits.maxConcurrent), s.id);
  if ("maxRunUsd" in c) {
    const n = c.maxRunUsd;
    if (n !== null && (typeof n !== "number" || !(n > 0) || n > config.agents.maxRunUsd)) throw bad(`maxRunUsd must be more than 0 and at most ${config.agents.maxRunUsd}`);
    db.prepare("UPDATE systems SET max_run_usd = ? WHERE id = ?").run(n, s.id);
  }
  for (const [k, col] of [["contextTrim", "context_trim"], ["modelFallback", "model_fallback"]]) {
    if (!(k in c)) continue;
    if (typeof c[k] !== "boolean") throw bad(`${k} must be true or false`);
    db.prepare(`UPDATE systems SET ${col} = ? WHERE id = ?`).run(c[k] ? 1 : 0, s.id);
  }
}

build.patch("/:id", (req, res) => {
  const s = modifiable(req.user, req.params.id);
  const b = req.body ?? {};
  let reapprove = false;
  if ("monthlyBudgetUsd" in b && req.user.role === "builder") throw new HttpError(403, "Spending limits are set by a department or platform admin");
  tx(() => {
    if (b.description !== undefined) db.prepare("UPDATE systems SET description = ? WHERE id = ?").run(str(b.description, "description", { min: 0, max: 400 }), s.id);
    if (b.repoUrl !== undefined) db.prepare("UPDATE systems SET repo_url = ? WHERE id = ?").run(str(b.repoUrl, "repoUrl", { min: 0, max: 300 }), s.id);
    if (b.classification !== undefined) {
      let c; try { c = parseLevel(b.classification); } catch (e) { throw bad(e.message); }
      const dept = db.prepare("SELECT max_classification FROM departments WHERE id = ?").get(s.department_id);
      if (c > dept.max_classification) throw bad(`Your department is cleared up to ${levelName(dept.max_classification)} data`);
      if (c !== s.classification) reapprove = true; // any change to the declared sensitivity needs a fresh approval (a lower level unlocks weaker models)
      db.prepare("UPDATE systems SET classification = ? WHERE id = ?").run(c, s.id);
    }
    if ("monthlyBudgetUsd" in b) db.prepare("UPDATE users SET monthly_budget_usd = ? WHERE id = ?").run(money(b.monthlyBudgetUsd, "monthlyBudgetUsd"), s.service_user_id);
    if (b.capacity !== undefined) applyCapacity(req.user, s, b.capacity);
    if (reapprove && !autoApprove(req.user)) db.prepare("UPDATE systems SET status = 'pending', decided_by = NULL, decided_at = NULL WHERE id = ?").run(s.id);
    db.prepare("UPDATE systems SET updated_at = ? WHERE id = ?").run(now(), s.id);
  });
  logEvent(req.user.username, "system.update", s.name, { ...b }, s.department_id);
  res.json({ ok: true, status: db.prepare("SELECT status FROM systems WHERE id = ?").get(s.id).status });
});

manage.post("/:id/decision", (req, res) => {
  const s = visible(req.user, req.params.id);
  const d = req.body?.decision;
  const next = { approve: "approved", reject: "rejected", suspend: "suspended", reinstate: "approved" }[d];
  if (!next) throw bad("decision must be approve, reject, suspend or reinstate");
  const allowedFrom = { approve: ["pending", "rejected"], reject: ["pending"], suspend: ["approved"], reinstate: ["suspended"] }[d];
  if (!allowedFrom.includes(s.status)) throw bad(`A ${s.status} system cannot be ${d}d`);
  if ((d === "approve" || d === "reinstate") && !canDecide(req.user, s)) {
    throw new HttpError(403, "You cannot approve your own submission, or that of an account you created. Ask another administrator.");
  }
  db.prepare("UPDATE systems SET status = ?, decided_by = ?, decided_at = ?, updated_at = ? WHERE id = ?").run(next, req.user.id, now(), now(), s.id);
  logEvent(req.user.username, `system.${d}`, s.name, undefined, s.department_id);
  res.json({ ok: true, status: next });
});

build.post("/:id/keys", (req, res) => {
  const s = modifiable(req.user, req.params.id);
  if (s.status !== "approved") throw bad("Keys can only be issued for an approved system");
  const active = db.prepare("SELECT COUNT(*) AS n FROM api_keys WHERE system_id = ? AND revoked_at IS NULL AND expires_at > ?").get(s.id, now()).n;
  if (active >= 5) throw bad("A system can have at most 5 active keys. Revoke one first.");
  const days = Math.min(Math.max(parseInt(req.body?.expiresInDays) || 90, 1), 365);
  const prefix = crypto.randomBytes(4).toString("hex");
  const key = `apk_${prefix}_${crypto.randomBytes(32).toString("base64url")}`;
  const r = db.prepare("INSERT INTO api_keys (system_id, name, prefix, key_hash, created_by, created_at, expires_at) VALUES (?,?,?,?,?,?,?)")
    .run(s.id, str(req.body?.name ?? "default", "name", { max: 60 }), prefix, sha(key), req.user.id, now(), new Date(Date.now() + days * 86400_000).toISOString());
  logEvent(req.user.username, "system.key.create", s.name, { keyId: Number(r.lastInsertRowid), prefix, days }, s.department_id);
  res.status(201).json({ id: Number(r.lastInsertRowid), key, expiresInDays: days, note: "Copy the key now. It is shown only once and cannot be retrieved later." });
});

build.delete("/:id/keys/:keyId", (req, res) => {
  const s = modifiable(req.user, req.params.id);
  const k = must(db.prepare("SELECT * FROM api_keys WHERE id = ? AND system_id = ?").get(req.params.keyId, s.id), "key");
  db.prepare("UPDATE api_keys SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL").run(now(), k.id);
  logEvent(req.user.username, "system.key.revoke", s.name, { keyId: k.id, prefix: k.prefix }, s.department_id);
  res.json({ ok: true });
});

manage.delete("/:id", (req, res) => {
  const s = visible(req.user, req.params.id);
  tx(() => {
    db.prepare("DELETE FROM systems WHERE id = ?").run(s.id);   // keys go with it
    if (s.service_user_id) {
      db.prepare("UPDATE users SET active = 0 WHERE id = ?").run(s.service_user_id);
      db.prepare("DELETE FROM sessions WHERE user_id = ?").run(s.service_user_id);
    }
  });
  logEvent(req.user.username, "system.delete", s.name, undefined, s.department_id);
  res.json({ ok: true });
});

// ---- tracking: one row per run, and the calls inside a run
read.get("/:id/runs", (req, res) => {
  const s = visible(req.user, req.params.id);
  const since = new Date(Date.now() - Math.min(Math.max(parseInt(req.query.days) || 7, 1), 90) * 86400_000).toISOString();
  res.json(db.prepare(
    `SELECT run_id AS runId, COUNT(*) AS calls, SUM(status='error') AS errors, SUM(status='denied') AS denied, SUM(tool_calls) AS toolCalls,
            SUM(input_tokens) AS inputTokens, SUM(output_tokens) AS outputTokens, ROUND(SUM(cost_usd), 6) AS costUsd, ROUND(SUM(saved_usd), 6) AS savedUsd, SUM(cache_read_tokens) AS cacheReadTokens,
            MIN(ts) AS startedAt, MAX(ts) AS lastAt
     FROM requests WHERE system_id = ? AND run_id IS NOT NULL AND ts >= ? GROUP BY run_id ORDER BY MAX(ts) DESC LIMIT 100`,
  ).all(s.id, since));
});

read.get("/:id/runs/:runId", (req, res) => {
  const s = visible(req.user, req.params.id);
  const calls = db.prepare(
    `SELECT id, ts, step, model, status, error, input_tokens AS inputTokens, output_tokens AS outputTokens, cost_usd AS costUsd, latency_ms AS latencyMs
     FROM requests WHERE system_id = ? AND run_id = ? ORDER BY id`,
  ).all(s.id, req.params.runId);
  const findings = db.prepare(
    "SELECT ts, kind, severity, gate, action, request_id AS requestId FROM security_events WHERE run_id = ? AND request_id IN (SELECT id FROM requests WHERE system_id = ?) ORDER BY id",
  ).all(req.params.runId, s.id);
  res.json({ runId: req.params.runId, calls, findings });
});

// ---- key authentication (used by the compatible API)
/** Returns { user, system, keyId } or { reason } (reason is for the security log; callers answer 401 either way). */
export function authenticateKey(raw) {
  const m = /^apk_([0-9a-f]{8})_([A-Za-z0-9_-]{43})$/.exec(String(raw ?? ""));
  if (!m) return { reason: "malformed_key" };
  const row = db.prepare(
    `SELECT k.id AS key_id, k.key_hash, k.expires_at, k.revoked_at, k.last_used_at, s.id AS system_id, s.name AS system_name, s.status, s.classification,
            s.rate_limit_per_min, s.max_concurrent, s.max_run_usd, s.context_trim, s.model_fallback,
            u.id, u.username, u.role, u.team_id, u.department_id, u.monthly_budget_usd, u.active, t.name AS team_name, d.name AS department_name
     FROM api_keys k JOIN systems s ON s.id = k.system_id JOIN users u ON u.id = s.service_user_id
     LEFT JOIN teams t ON t.id = u.team_id LEFT JOIN departments d ON d.id = u.department_id
     WHERE k.prefix = ?`,
  ).get(m[1]);
  if (!row) return { reason: "unknown_key" };
  const a = Buffer.from(sha(raw)), b = Buffer.from(row.key_hash);
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return { reason: "unknown_key" };
  if (row.revoked_at) return { reason: "revoked_key" };
  if (row.expires_at <= now()) return { reason: "expired_key" };
  if (row.status !== "approved") return { reason: `system_${row.status}` };
  if (!row.active) return { reason: "inactive_account" };
  if (!row.last_used_at || Date.now() - Date.parse(row.last_used_at) > 60_000) db.prepare("UPDATE api_keys SET last_used_at = ? WHERE id = ?").run(now(), row.key_id);
  const { key_id, key_hash, expires_at, revoked_at, last_used_at, status, active, rate_limit_per_min, max_concurrent, max_run_usd, context_trim, model_fallback, ...user } = row;
  return {
    user, keyId: key_id,
    system: { id: row.system_id, name: row.system_name, classification: row.classification, rate_limit_per_min, max_concurrent, max_run_usd, context_trim, model_fallback },
  };
}
