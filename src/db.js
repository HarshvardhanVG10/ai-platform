// SQLite storage (built into Node 22 as node:sqlite - no native dependencies).
// Schema = a frozen base (v0) plus numbered migrations, tracked with PRAGMA user_version.
import { DatabaseSync } from "node:sqlite";
import fs from "node:fs";
import path from "node:path";
import { config } from "./config.js";

const file = config.dbFile;
if (file !== ":memory:") fs.mkdirSync(path.dirname(file), { recursive: true, mode: 0o700 });

export const db = new DatabaseSync(file);
db.exec("PRAGMA journal_mode = WAL; PRAGMA foreign_keys = ON; PRAGMA busy_timeout = 5000;");
if (file !== ":memory:") { try { fs.chmodSync(file, 0o600); } catch { /* best effort (no-op on Windows) */ } }

// ---------------------------------------------------------------------------------------------- base schema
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

// ---------------------------------------------------------------------------------------------- migrations
const APPEND_ONLY = ["audit_chain", "events", "requests", "tool_calls", "security_events"];

const MIGRATIONS = [
  // 1: departments (tenancy), roles, data classification, encrypted MCP credentials, agent history,
  //    systems + service keys, security events, tamper-evident audit chain, sessions metadata.
  () => {
    const t = now();
    db.exec(`
      CREATE TABLE departments (
        id INTEGER PRIMARY KEY, name TEXT UNIQUE NOT NULL, monthly_budget_usd REAL,
        max_classification INTEGER NOT NULL DEFAULT 1, dlp_policy TEXT, created_at TEXT NOT NULL
      );
      INSERT INTO departments (name, created_at) VALUES ('Default', '${t}');
      CREATE TABLE dept_models  (department_id INTEGER NOT NULL REFERENCES departments(id) ON DELETE CASCADE, model_id  INTEGER NOT NULL REFERENCES models(id)      ON DELETE CASCADE, PRIMARY KEY (department_id, model_id));
      CREATE TABLE dept_servers (department_id INTEGER NOT NULL REFERENCES departments(id) ON DELETE CASCADE, server_id INTEGER NOT NULL REFERENCES mcp_servers(id) ON DELETE CASCADE, PRIMARY KEY (department_id, server_id));

      ALTER TABLE teams ADD COLUMN department_id INTEGER REFERENCES departments(id);
      ALTER TABLE teams ADD COLUMN dlp_policy TEXT;
      UPDATE teams SET department_id = (SELECT id FROM departments WHERE name = 'Default');

      -- existing installs keep working: the Default department may use everything that exists today
      INSERT INTO dept_models  SELECT d.id, m.id FROM departments d, models m WHERE d.name = 'Default';
      INSERT INTO dept_servers SELECT d.id, s.id FROM departments d, mcp_servers s WHERE d.name = 'Default';

      ALTER TABLE models ADD COLUMN max_classification INTEGER NOT NULL DEFAULT 1;
      ALTER TABLE mcp_servers ADD COLUMN classification INTEGER NOT NULL DEFAULT 1;
      ALTER TABLE mcp_servers ADD COLUMN department_id INTEGER REFERENCES departments(id);
      ALTER TABLE mcp_servers ADD COLUMN auth_header TEXT;
      ALTER TABLE mcp_servers ADD COLUMN auth_secret TEXT;
      UPDATE mcp_servers SET department_id = (SELECT id FROM departments WHERE name = 'Default');
      ALTER TABLE mcp_versions ADD COLUMN pinned_tools_json TEXT;

      ALTER TABLE agents ADD COLUMN department_id INTEGER REFERENCES departments(id);
      UPDATE agents SET department_id = (SELECT id FROM departments WHERE name = 'Default');
      CREATE TABLE agent_versions (
        id INTEGER PRIMARY KEY, agent_id INTEGER NOT NULL REFERENCES agents(id) ON DELETE CASCADE, version INTEGER NOT NULL,
        name TEXT NOT NULL, description TEXT, system_prompt TEXT NOT NULL, model_id INTEGER NOT NULL, server_ids_json TEXT NOT NULL DEFAULT '[]',
        changed_by TEXT, created_at TEXT NOT NULL, UNIQUE (agent_id, version)
      );
      INSERT INTO agent_versions (agent_id, version, name, description, system_prompt, model_id, server_ids_json, changed_by, created_at)
        SELECT a.id, a.version, a.name, a.description, a.system_prompt, a.model_id,
               COALESCE((SELECT json_group_array(server_id) FROM agent_servers s WHERE s.agent_id = a.id), '[]'), 'migration', a.updated_at FROM agents a;

      -- users: more roles, service accounts, lockout, forced password change. SQLite cannot alter a CHECK, so rebuild.
      CREATE TABLE users_new (
        id INTEGER PRIMARY KEY, username TEXT UNIQUE NOT NULL, password_hash TEXT NOT NULL,
        role TEXT NOT NULL CHECK (role IN ('admin','dept_admin','auditor','builder','user')),
        team_id INTEGER REFERENCES teams(id), department_id INTEGER REFERENCES departments(id),
        kind TEXT NOT NULL DEFAULT 'human' CHECK (kind IN ('human','service')),
        active INTEGER NOT NULL DEFAULT 1, monthly_budget_usd REAL, created_at TEXT NOT NULL,
        must_change_password INTEGER NOT NULL DEFAULT 0, password_changed_at TEXT,
        failed_logins INTEGER NOT NULL DEFAULT 0, locked_until TEXT, last_login_at TEXT,
        created_by INTEGER                       -- who created the account (four-eyes: you cannot approve the work of accounts you created)
      );
      INSERT INTO users_new (id, username, password_hash, role, team_id, department_id, active, monthly_budget_usd, created_at)
        SELECT u.id, u.username, u.password_hash, u.role, u.team_id, t.department_id, u.active, u.monthly_budget_usd, u.created_at
        FROM users u LEFT JOIN teams t ON t.id = u.team_id;
      DROP TABLE users;
      ALTER TABLE users_new RENAME TO users;

      DELETE FROM sessions;   -- sessions gain metadata; everyone signs in again once after the upgrade
      ALTER TABLE sessions ADD COLUMN created_at TEXT;
      ALTER TABLE sessions ADD COLUMN last_seen_at TEXT;
      ALTER TABLE sessions ADD COLUMN ip TEXT;
      ALTER TABLE sessions ADD COLUMN user_agent TEXT;

      ALTER TABLE requests ADD COLUMN department_id INTEGER;
      ALTER TABLE requests ADD COLUMN department_name TEXT;
      ALTER TABLE requests ADD COLUMN system_id INTEGER;
      ALTER TABLE requests ADD COLUMN run_id TEXT;
      ALTER TABLE requests ADD COLUMN step TEXT;
      ALTER TABLE requests ADD COLUMN source TEXT NOT NULL DEFAULT 'chat';
      ALTER TABLE events ADD COLUMN department_id INTEGER;
      CREATE INDEX idx_requests_dept ON requests(department_id, ts);
      CREATE INDEX idx_requests_run ON requests(system_id, run_id);

      CREATE TABLE systems (
        id INTEGER PRIMARY KEY, name TEXT UNIQUE NOT NULL, description TEXT,
        framework TEXT NOT NULL DEFAULT 'custom', repo_url TEXT,
        owner_id INTEGER REFERENCES users(id),
        department_id INTEGER NOT NULL REFERENCES departments(id),
        team_id INTEGER NOT NULL REFERENCES teams(id),
        service_user_id INTEGER REFERENCES users(id),
        classification INTEGER NOT NULL DEFAULT 1,
        status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','approved','rejected','suspended')),
        decided_by INTEGER REFERENCES users(id), decided_at TEXT,
        created_at TEXT NOT NULL, updated_at TEXT NOT NULL
      );
      CREATE TABLE api_keys (
        id INTEGER PRIMARY KEY, system_id INTEGER NOT NULL REFERENCES systems(id) ON DELETE CASCADE,
        name TEXT NOT NULL, prefix TEXT UNIQUE NOT NULL, key_hash TEXT NOT NULL,
        created_by INTEGER REFERENCES users(id), created_at TEXT NOT NULL, expires_at TEXT NOT NULL,
        last_used_at TEXT, revoked_at TEXT
      );
      CREATE TABLE settings (key TEXT PRIMARY KEY, value TEXT NOT NULL, updated_at TEXT NOT NULL, updated_by TEXT);

      CREATE TABLE security_events (
        id INTEGER PRIMARY KEY, ts TEXT NOT NULL, kind TEXT NOT NULL, severity TEXT NOT NULL,
        user_id INTEGER, username TEXT, department_id INTEGER, team_id INTEGER, request_id INTEGER, run_id TEXT,
        gate TEXT, action TEXT, detail TEXT
      );
      CREATE INDEX idx_security_ts ON security_events(ts);
      CREATE INDEX idx_security_dept ON security_events(department_id, ts);

      CREATE TABLE audit_chain (
        seq INTEGER PRIMARY KEY, ts TEXT NOT NULL, kind TEXT NOT NULL, payload TEXT NOT NULL,
        kid TEXT NOT NULL, prev_hash TEXT NOT NULL, hash TEXT NOT NULL
      );
    `);
    // Rows written before this migration were never chained. Remember how far they go so audit.backfillLegacy() can chain
    // exactly those rows once at startup (and nothing inserted later), keeping verification green after an upgrade.
    const legacy = { events: db.prepare("SELECT COALESCE(MAX(id),0) AS n FROM events").get().n, requests: db.prepare("SELECT COALESCE(MAX(id),0) AS n FROM requests").get().n };
    if (legacy.events || legacy.requests) {
      db.prepare("INSERT INTO settings (key, value, updated_at, updated_by) VALUES (?,?,?,?)").run("audit_backfill", JSON.stringify(legacy), t, "migration");
    }
    // Audit tables are append-only: the application can never edit or delete history, even through a bug or injection.
    for (const tbl of APPEND_ONLY) {
      db.exec(`CREATE TRIGGER ${tbl}_no_update BEFORE UPDATE ON ${tbl} BEGIN SELECT RAISE(ABORT, 'audit records are append-only'); END;`);
      db.exec(`CREATE TRIGGER ${tbl}_no_delete BEFORE DELETE ON ${tbl} BEGIN SELECT RAISE(ABORT, 'audit records are append-only'); END;`);
    }
  },

  // 2: token savings and agent capacity.
  //    requests: cache token counts, what was saved and how, which model the request was rerouted from, model round trips.
  //    models: a cheaper fallback. agents / systems: run limits. response_cache: sealed, expiring, purgeable (not audit data).
  //    Old audit records stay verifiable: verifyChain() compares a record only on the fields it was logged with.
  () => {
    db.exec(`
      ALTER TABLE requests ADD COLUMN cache_read_tokens INTEGER NOT NULL DEFAULT 0;
      ALTER TABLE requests ADD COLUMN cache_write_tokens INTEGER NOT NULL DEFAULT 0;
      ALTER TABLE requests ADD COLUMN saved_usd REAL NOT NULL DEFAULT 0;
      ALTER TABLE requests ADD COLUMN savings TEXT;
      ALTER TABLE requests ADD COLUMN routed_from TEXT;
      ALTER TABLE requests ADD COLUMN steps INTEGER NOT NULL DEFAULT 0;
      ALTER TABLE requests ADD COLUMN cache_hit INTEGER NOT NULL DEFAULT 0;

      ALTER TABLE models ADD COLUMN fallback_model_id INTEGER REFERENCES models(id);

      ALTER TABLE agents ADD COLUMN max_steps INTEGER;
      ALTER TABLE agents ADD COLUMN max_run_usd REAL;
      ALTER TABLE agents ADD COLUMN max_seconds INTEGER;
      ALTER TABLE agents ADD COLUMN max_output_tokens INTEGER;
      ALTER TABLE agent_versions ADD COLUMN limits_json TEXT;

      ALTER TABLE systems ADD COLUMN rate_limit_per_min INTEGER;
      ALTER TABLE systems ADD COLUMN max_concurrent INTEGER;
      ALTER TABLE systems ADD COLUMN max_run_usd REAL;
      ALTER TABLE systems ADD COLUMN context_trim INTEGER NOT NULL DEFAULT 0;
      ALTER TABLE systems ADD COLUMN model_fallback INTEGER NOT NULL DEFAULT 0;

      CREATE TABLE response_cache (
        key TEXT PRIMARY KEY, department_id INTEGER, model TEXT NOT NULL,
        blob TEXT NOT NULL,                                   -- sealed (AES-256-GCM): model output is never stored in the clear
        input_tokens INTEGER NOT NULL DEFAULT 0, output_tokens INTEGER NOT NULL DEFAULT 0,
        created_at TEXT NOT NULL, expires_at TEXT NOT NULL, hits INTEGER NOT NULL DEFAULT 0, last_hit_at TEXT
      );
      CREATE INDEX idx_response_cache_exp ON response_cache(expires_at);
    `);
  },
];

function migrate() {
  const current = db.prepare("PRAGMA user_version").get().user_version;
  for (let i = current; i < MIGRATIONS.length; i++) {
    db.exec("PRAGMA foreign_keys = OFF"); // required to rebuild tables; cannot be changed inside a transaction
    db.exec("BEGIN");
    try {
      MIGRATIONS[i]();
      db.exec(`PRAGMA user_version = ${i + 1}`);
      db.exec("COMMIT");
    } catch (e) {
      db.exec("ROLLBACK");
      throw new Error(`Database migration ${i + 1} failed: ${e.message}`);
    } finally {
      db.exec("PRAGMA foreign_keys = ON");
    }
  }
}
migrate();

// ---------------------------------------------------------------------------------------------- helpers
export const defaultDepartmentId = () => db.prepare("SELECT id FROM departments ORDER BY id LIMIT 1").get().id;

export function getSetting(key) {
  const r = db.prepare("SELECT value FROM settings WHERE key = ?").get(key);
  return r ? JSON.parse(r.value) : null;
}
export function setSetting(key, value, actor) {
  db.prepare(
    "INSERT INTO settings (key, value, updated_at, updated_by) VALUES (?,?,?,?) ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at, updated_by = excluded.updated_by",
  ).run(key, JSON.stringify(value), now(), v(actor));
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
