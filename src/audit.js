// Audit trail: admin actions, model requests (with tool calls) and security findings.
//
// Two layers of protection:
//   1. SQL triggers (see db.js) make the audit tables append-only: UPDATE/DELETE abort.
//   2. Every record is also appended to a hash chain:  hash = HMAC(key, prev_hash | seq | ts | kind | payload).
//      Editing, deleting or re-ordering any record breaks every hash after it. verifyChain() recomputes the chain
//      and cross-checks it against the live tables, so a row edited behind the app's back (triggers dropped) is caught too.
//      Anchor head() somewhere the database admin cannot write (ticket, WORM bucket, SIEM) to also detect truncation.
//
// Payloads hold what happened, never content: no prompts, no replies, no secrets, no matched DLP values.
import { db, now, tx, v, getSetting } from "./db.js";
import { hmac, currentKeyId } from "./vault.js";

const GENESIS = "0".repeat(64);

/** Deterministic JSON (sorted keys) so the same row always hashes the same. */
export function canonical(x) {
  if (x === null || typeof x !== "object") return JSON.stringify(x);
  if (Array.isArray(x)) return `[${x.map(canonical).join(",")}]`;
  return `{${Object.keys(x).sort().map((k) => `${JSON.stringify(k)}:${canonical(x[k])}`).join(",")}}`;
}

const entryHash = (kid, prev, seq, ts, kind, payload) => hmac(kid, `${prev}|${seq}|${ts}|${kind}|${payload}`);

function append(kind, obj) {
  return tx(() => {
    const last = db.prepare("SELECT seq, hash FROM audit_chain ORDER BY seq DESC LIMIT 1").get();
    const seq = (last?.seq ?? 0) + 1, prev = last?.hash ?? GENESIS, ts = now(), payload = canonical(obj);
    const kid = currentKeyId;
    db.prepare("INSERT INTO audit_chain (seq, ts, kind, payload, kid, prev_hash, hash) VALUES (?,?,?,?,?,?,?)")
      .run(seq, ts, kind, payload, kid, prev, entryHash(kid, prev, seq, ts, kind, payload));
    return seq;
  });
}

// ---------------------------------------------------------------------------------------------- writers
/** Bounded JSON for audit detail: nobody can bloat the append-only trail (which cannot be pruned) with a large request body. */
export function boundedDetail(d) {
  if (d === undefined || d === null) return null;
  let s = JSON.stringify(d, (_k, x) => (typeof x === "string" && x.length > 200 ? x.slice(0, 200) + "…" : x));
  if (s.length > 2000) s = JSON.stringify({ truncated: true, preview: s.slice(0, 500) });
  return s;
}

/**
 * Admin / lifecycle action. `actor` is a username (or "system").
 * `deptId` is the department the action CONCERNS, so department admins and auditors see what happened to their department
 * (including what a platform admin did there) and nothing about other departments. Platform admins' own actions are not
 * tagged with their home department unless they name one.
 */
export function logEvent(actor, action, target, detail, deptId) {
  return tx(() => {
    let dept = deptId;
    if (dept === undefined) {
      const u = actor ? db.prepare("SELECT role, department_id FROM users WHERE username = ?").get(actor) : null;
      dept = u && u.role !== "admin" ? u.department_id : null;
    }
    const r = db.prepare("INSERT INTO events (ts, actor, action, target, detail, department_id) VALUES (?,?,?,?,?,?)")
      .run(now(), v(actor), action, v(target), boundedDetail(detail), v(dept ?? null));
    const id = Number(r.lastInsertRowid);
    append("event", db.prepare("SELECT * FROM events WHERE id = ?").get(id));
    return id;
  });
}

/**
 * A security finding: DLP hit, injection pattern, blocked egress, denied classification, rate limit, auth failure...
 * `user` may be null (unauthenticated). `detail` must never contain matched content.
 */
export function securityEvent({ kind, severity = "info", user = null, username, requestId = null, runId = null, gate = null, action = null, detail = null }) {
  return tx(() => {
    const r = db.prepare(
      `INSERT INTO security_events (ts, kind, severity, user_id, username, department_id, team_id, request_id, run_id, gate, action, detail)
       VALUES (?,?,?,?,?,?,?,?,?,?,?,?)`,
    ).run(now(), kind, severity, v(user?.id ?? null), v(user?.username ?? username ?? null), v(user?.department_id ?? null), v(user?.team_id ?? null),
      v(requestId), v(runId), v(gate), v(action), boundedDetail(detail));
    const id = Number(r.lastInsertRowid);
    append("security", db.prepare("SELECT * FROM security_events WHERE id = ?").get(id));
    return id;
  });
}

/** One model request and its tool calls, written atomically. `tools` = [{ server, tool, ok, ms }]. */
export function recordRequest(user, r, tools = []) {
  return tx(() => {
    const agent = r.agentId != null ? db.prepare("SELECT name FROM agents WHERE id = ?").get(r.agentId) : null;
    const res = db.prepare(
      `INSERT INTO requests (ts, user_id, username, team_id, team_name, agent_id, agent_name, model, status, error,
         input_tokens, output_tokens, cost_usd, latency_ms, tool_calls, department_id, department_name, system_id, run_id, step, source,
         cache_read_tokens, cache_write_tokens, saved_usd, savings, routed_from, steps, cache_hit)
       VALUES (${Array(28).fill("?").join(",")})`,
    ).run(
      now(), user.id, user.username, v(user.team_id), v(user.team_name), v(r.agentId), v(agent?.name), v(r.model),
      r.status, v(r.error == null ? null : String(r.error).slice(0, 500)), r.inTok ?? 0, r.outTok ?? 0, r.cost ?? 0, r.latency ?? 0, tools.length,
      v(user.department_id), v(user.department_name), v(r.systemId), v(r.runId), v(r.step), r.source ?? "chat",
      r.cacheRead ?? 0, r.cacheWrite ?? 0, r.saved ?? 0, r.savings && Object.keys(r.savings).length ? JSON.stringify(r.savings) : null, v(r.routedFrom), r.steps ?? 0, r.cacheHit ? 1 : 0,
    );
    const id = Number(res.lastInsertRowid);
    const ins = db.prepare("INSERT INTO tool_calls (request_id, ts, server_slug, tool, ok, latency_ms) VALUES (?,?,?,?,?,?)");
    for (const t of tools) ins.run(id, now(), t.server, t.tool, t.ok ? 1 : 0, t.ms);
    append("request", {
      request: db.prepare("SELECT * FROM requests WHERE id = ?").get(id),
      tools: db.prepare("SELECT * FROM tool_calls WHERE request_id = ? ORDER BY id").all(id),
    });
    return id;
  });
}

// ---------------------------------------------------------------------------------------------- readers
export const auditHead = () => db.prepare("SELECT seq, hash, ts FROM audit_chain ORDER BY seq DESC LIMIT 1").get() ?? { seq: 0, hash: GENESIS, ts: null };

export function exportChain(afterSeq = 0, limit = 1000) {
  return db.prepare("SELECT seq, ts, kind, payload, kid, prev_hash, hash FROM audit_chain WHERE seq > ? ORDER BY seq LIMIT ?").all(afterSeq, limit);
}

/**
 * A record is compared only on the fields it was logged with. A later upgrade may add columns to these tables; without this,
 * every record written before the upgrade would look "modified" because the live row now has extra (default) columns.
 * Changing any logged field, or adding a value behind the chain's back to a record that carries that field, still fails.
 */
const project = (row, logged) => {
  if (!row || !logged || typeof logged !== "object") return row;
  return Object.fromEntries(Object.keys(row).filter((k) => k in logged).map((k) => [k, row[k]]));
};

const liveRow = (kind, p) => {
  if (kind === "event") return project(db.prepare("SELECT * FROM events WHERE id = ?").get(p.id), p);
  if (kind === "security") return project(db.prepare("SELECT * FROM security_events WHERE id = ?").get(p.id), p);
  if (kind === "request") return {
    request: project(db.prepare("SELECT * FROM requests WHERE id = ?").get(p.request?.id), p.request),
    tools: db.prepare("SELECT * FROM tool_calls WHERE request_id = ? ORDER BY id").all(p.request?.id),
  };
  return undefined;
};

/** Recomputes the whole chain and cross-checks it against the live tables. */
export function verifyChain() {
  let prev = GENESIS, expectSeq = 1, checked = 0;
  const fail = (reason, seq) => ({ ok: false, checked, firstBadSeq: seq, reason, head: auditHead() });
  for (;;) {
    const batch = db.prepare("SELECT * FROM audit_chain WHERE seq >= ? ORDER BY seq LIMIT 1000").all(expectSeq);
    if (!batch.length) break;
    for (const e of batch) {
      if (e.seq !== expectSeq) return fail(`Entry ${expectSeq} is missing (a record was deleted)`, expectSeq);
      if (e.prev_hash !== prev) return fail("Chain link broken (a record was altered or removed)", e.seq);
      let expected;
      try { expected = entryHash(e.kid, e.prev_hash, e.seq, e.ts, e.kind, e.payload); }
      catch (err) { return fail(`Cannot verify: ${err.message}`, e.seq); }
      if (expected !== e.hash) return fail("Record hash mismatch (content was altered)", e.seq);
      if (e.kind !== "system") {
        const payload = JSON.parse(e.payload);
        const live = liveRow(e.kind, payload);
        if (live === undefined || live === null || (e.kind === "request" && !live.request)) return fail(`The ${e.kind} row referenced by entry ${e.seq} no longer exists`, e.seq);
        if (canonical(live) !== e.payload) return fail(`The ${e.kind} row referenced by entry ${e.seq} was modified after it was logged`, e.seq);
      }
      prev = e.hash; expectSeq++; checked++;
    }
  }
  // rows that exist in the domain tables but were never chained (inserted behind the application's back)
  const orphan = (sql) => db.prepare(sql).get().n;
  const unchained =
    orphan("SELECT COUNT(*) AS n FROM tool_calls WHERE request_id NOT IN (SELECT json_extract(payload,'$.request.id') FROM audit_chain WHERE kind='request')") +
    orphan("SELECT COUNT(*) AS n FROM events WHERE id NOT IN (SELECT json_extract(payload,'$.id') FROM audit_chain WHERE kind='event')") +
    orphan("SELECT COUNT(*) AS n FROM security_events WHERE id NOT IN (SELECT json_extract(payload,'$.id') FROM audit_chain WHERE kind='security')") +
    orphan("SELECT COUNT(*) AS n FROM requests WHERE id NOT IN (SELECT json_extract(payload,'$.request.id') FROM audit_chain WHERE kind='request')");
  if (unchained) return fail(`${unchained} record(s) exist that were never written to the audit chain`, null);
  return { ok: true, checked, head: auditHead() };
}

/**
 * After an upgrade from a version without the audit chain: chain the rows that already existed, once. Only rows up to the
 * ids recorded by the migration are included, so anything inserted behind the application's back later still shows up as
 * unchained in verifyChain().
 */
export function backfillLegacy() {
  const mark = getSetting("audit_backfill");
  if (!mark) return { events: 0, requests: 0 };
  const done = { events: 0, requests: 0 };
  tx(() => {
    const items = [
      ...db.prepare("SELECT * FROM events WHERE id <= ? ORDER BY id").all(mark.events ?? 0).map((row) => ({ ts: row.ts, kind: "event", row })),
      ...db.prepare("SELECT * FROM requests WHERE id <= ? ORDER BY id").all(mark.requests ?? 0).map((row) => ({ ts: row.ts, kind: "request", row })),
    ].sort((x, y) => (x.ts < y.ts ? -1 : x.ts > y.ts ? 1 : 0));
    for (const it of items) {
      if (it.kind === "event") { append("event", it.row); done.events++; }
      else { append("request", { request: it.row, tools: db.prepare("SELECT * FROM tool_calls WHERE request_id = ? ORDER BY id").all(it.row.id) }); done.requests++; }
    }
    db.prepare("DELETE FROM settings WHERE key = ?").run("audit_backfill");
  });
  logEvent("system", "audit.backfill", null, done);
  return done;
}
