// SQLite storage (built into Node 22 as node:sqlite - no native dependencies).
import { DatabaseSync } from "node:sqlite";
import fs from "node:fs";
import path from "node:path";

const file = process.env.DB_FILE || "data/platform.db";
if (file !== ":memory:") fs.mkdirSync(path.dirname(file), { recursive: true });

export const db = new DatabaseSync(file);
db.exec("PRAGMA journal_mode = WAL; PRAGMA foreign_keys = ON;");

db.exec(`
CREATE TABLE IF NOT EXISTS teams (
  id INTEGER PRIMARY KEY, name TEXT UNIQUE NOT NULL, monthly_budget_usd REAL
);
CREATE TABLE IF NOT EXISTS users (
  id INTEGER PRIMARY KEY, username TEXT UNIQUE NOT NULL, password_hash TEXT NOT NULL,
  role TEXT NOT NULL CHECK (role IN ('admin','builder','user')),
  team_id INTEGER REFERENCES teams(id), active INTEGER NOT NULL DEFAULT 1,
  monthly_budget_usd REAL, created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS sessions (
  token_hash TEXT PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  expires_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS models (
  id INTEGER PRIMARY KEY, deployment TEXT UNIQUE NOT NULL, label TEXT NOT NULL,
  input_price_per_mtok REAL NOT NULL DEFAULT 0, output_price_per_mtok REAL NOT NULL DEFAULT 0,
  enabled INTEGER NOT NULL DEFAULT 1
);
CREATE TABLE IF NOT EXISTS team_models  (team_id INTEGER NOT NULL REFERENCES teams(id) ON DELETE CASCADE, model_id INTEGER NOT NULL REFERENCES models(id) ON DELETE CASCADE, PRIMARY KEY (team_id, model_id));

CREATE TABLE IF NOT EXISTS mcp_servers (
  id INTEGER PRIMARY KEY, slug TEXT UNIQUE NOT NULL, name TEXT NOT NULL, description TEXT,
  owner_id INTEGER REFERENCES users(id), created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS mcp_versions (
  id INTEGER PRIMARY KEY, server_id INTEGER NOT NULL REFERENCES mcp_servers(id) ON DELETE CASCADE,
  version TEXT NOT NULL, url TEXT NOT NULL, tools_json TEXT NOT NULL DEFAULT '[]',
  status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','approved','rejected')),
  is_active INTEGER NOT NULL DEFAULT 0,
  created_by INTEGER REFERENCES users(id), decided_by INTEGER REFERENCES users(id),
  decided_at TEXT, created_at TEXT NOT NULL, UNIQUE (server_id, version)
);
CREATE TABLE IF NOT EXISTS team_servers (team_id INTEGER NOT NULL REFERENCES teams(id) ON DELETE CASCADE, server_id INTEGER NOT NULL REFERENCES mcp_servers(id) ON DELETE CASCADE, PRIMARY KEY (team_id, server_id));

CREATE TABLE IF NOT EXISTS agents (
  id INTEGER PRIMARY KEY, name TEXT UNIQUE NOT NULL, description TEXT, system_prompt TEXT NOT NULL,
  model_id INTEGER NOT NULL REFERENCES models(id), owner_id INTEGER REFERENCES users(id),
  status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','approved','rejected')),
  version INTEGER NOT NULL DEFAULT 1, created_at TEXT NOT NULL, updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS agent_servers (agent_id INTEGER NOT NULL REFERENCES agents(id) ON DELETE CASCADE, server_id INTEGER NOT NULL REFERENCES mcp_servers(id) ON DELETE CASCADE, PRIMARY KEY (agent_id, server_id));
CREATE TABLE IF NOT EXISTS team_agents  (team_id INTEGER NOT NULL REFERENCES teams(id) ON DELETE CASCADE, agent_id INTEGER NOT NULL REFERENCES agents(id) ON DELETE CASCADE, PRIMARY KEY (team_id, agent_id));

-- Audit: names are copied in so history survives renames/deletes.
CREATE TABLE IF NOT EXISTS requests (
  id INTEGER PRIMARY KEY, ts TEXT NOT NULL,
  user_id INTEGER, username TEXT, team_id INTEGER, team_name TEXT,
  agent_id INTEGER, agent_name TEXT, model TEXT,
  status TEXT NOT NULL CHECK (status IN ('ok','error','denied')), error TEXT,
  input_tokens INTEGER NOT NULL DEFAULT 0, output_tokens INTEGER NOT NULL DEFAULT 0,
  cost_usd REAL NOT NULL DEFAULT 0, latency_ms INTEGER NOT NULL DEFAULT 0, tool_calls INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_requests_ts ON requests(ts);
CREATE INDEX IF NOT EXISTS idx_requests_user ON requests(user_id, ts);
CREATE INDEX IF NOT EXISTS idx_requests_team ON requests(team_id, ts);
CREATE TABLE IF NOT EXISTS tool_calls (
  id INTEGER PRIMARY KEY, request_id INTEGER NOT NULL, ts TEXT NOT NULL,
  server_slug TEXT, tool TEXT, ok INTEGER NOT NULL, latency_ms INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS events (
  id INTEGER PRIMARY KEY, ts TEXT NOT NULL, actor TEXT, action TEXT NOT NULL, target TEXT, detail TEXT
);
`);

export const now = () => new Date().toISOString();
export const monthStart = () => new Date().toISOString().slice(0, 7) + "-01T00:00:00.000Z";

/** node:sqlite rejects `undefined` and booleans; normalise. */
export const v = (x) => (x === undefined ? null : typeof x === "boolean" ? Number(x) : x);

let txDepth = 0;
/** Run fn atomically. Re-entrant: an inner tx() joins the outer transaction. */
export function tx(fn) {
  if (txDepth > 0) return fn();
  db.exec("BEGIN");
  txDepth++;
  try {
    const r = fn();
    db.exec("COMMIT");
    return r;
  } catch (e) {
    db.exec("ROLLBACK");
    throw e;
  } finally {
    txDepth--;
  }
}

export function logEvent(actor, action, target, detail) {
  db.prepare("INSERT INTO events (ts, actor, action, target, detail) VALUES (?,?,?,?,?)").run(
    now(), v(actor), action, v(target), detail === undefined ? null : JSON.stringify(detail),
  );
}

/** Replace a join table's rows for one owner id: setLinks('team_models','team_id',1,'model_id',[2,3]) */
export function setLinks(table, ownerCol, ownerId, otherCol, otherIds) {
  tx(() => {
    db.prepare(`DELETE FROM ${table} WHERE ${ownerCol} = ?`).run(ownerId);
    const ins = db.prepare(`INSERT OR IGNORE INTO ${table} (${ownerCol}, ${otherCol}) VALUES (?, ?)`);
    for (const id of otherIds) ins.run(ownerId, id);
  });
}
export const links = (table, ownerCol, ownerId, otherCol) =>
  db.prepare(`SELECT ${otherCol} AS id FROM ${table} WHERE ${ownerCol} = ?`).all(ownerId).map((r) => r.id);
