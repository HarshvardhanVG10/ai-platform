// Local username/password auth with server-side sessions and role checks.
// Local accounts are intended as break-glass and bootstrap access; put SSO (Microsoft Entra ID / OIDC) in front for
// everyday use. The rest of the platform only needs req.user, so swapping the login is contained to this file.
import crypto from "node:crypto";
import { promisify } from "node:util";
import { db, now } from "./db.js";
import { config } from "./config.js";
import { logEvent, securityEvent } from "./audit.js";
import { allow, shouldLog } from "./ratelimit.js";

const scrypt = promisify(crypto.scrypt);
// __Host- cookies must be Secure, Path=/ and carry no Domain, which stops sibling subdomains from planting or overwriting them.
const COOKIE = config.cookieSecure ? "__Host-sid" : "sid";
const cookieAttrs = (maxAge) => `HttpOnly; SameSite=Strict; Path=/; Max-Age=${maxAge}${config.cookieSecure ? "; Secure" : ""}`;

// scrypt work factor. New hashes are "scrypt2$N$salt$hash"; the original "scrypt$salt$hash" (N=16384) still verifies and is
// upgraded to the current cost the next time its owner signs in.
const N = 65536, R = 8, P = 2, MAXMEM = 256 * 1024 * 1024;
const legacy = (stored) => String(stored).startsWith("scrypt$");

export function hashPassword(password) {
  const salt = crypto.randomBytes(16);
  const hash = crypto.scryptSync(password, salt, 64, { N, r: R, p: P, maxmem: MAXMEM });
  return `scrypt2$${N}$${salt.toString("hex")}$${hash.toString("hex")}`;
}
/** Same result without blocking the event loop (use in request handlers). */
export async function hashPasswordAsync(password) {
  const salt = crypto.randomBytes(16);
  const hash = await scrypt(password, salt, 64, { N, r: R, p: P, maxmem: MAXMEM });
  return `scrypt2$${N}$${salt.toString("hex")}$${hash.toString("hex")}`;
}
export const needsRehash = (stored) => !String(stored).startsWith(`scrypt2$${N}$`);

export async function verifyPassword(password, stored) {
  const parts = String(stored).split("$");
  try {
    if (parts[0] === "scrypt" && parts.length === 3) {
      const expected = Buffer.from(parts[2], "hex");
      const actual = await scrypt(password, Buffer.from(parts[1], "hex"), expected.length);
      return expected.length > 0 && crypto.timingSafeEqual(actual, expected);
    }
    if (parts[0] === "scrypt2" && parts.length === 4) {
      const n = Number(parts[1]);
      if (!Number.isInteger(n) || n < 16384 || n > 1 << 20 || (n & (n - 1)) !== 0) return false;
      const expected = Buffer.from(parts[3], "hex");
      const actual = await scrypt(password, Buffer.from(parts[2], "hex"), expected.length, { N: n, r: R, p: P, maxmem: MAXMEM });
      return expected.length > 0 && crypto.timingSafeEqual(actual, expected);
    }
  } catch { /* malformed hash */ }
  return false;
}

// A real hash to compare against when the username does not exist, so timing does not reveal which usernames are valid.
let dummyHash;
const timingDummy = () => (dummyHash ??= hashPassword("timing-equaliser-not-a-real-password"));

const COMMON = ["password", "passw0rd", "qwerty", "letmein", "welcome", "changeme", "admin1234", "iloveyou", "123456789"];
/** Returns a reason the password is unacceptable, or null. */
export function passwordProblem(p, username = "") {
  if (typeof p !== "string" || p.length < config.passwordMinLength || p.length > 200) return `Password must be ${config.passwordMinLength}-200 characters`;
  if (/^(.)\1+$/.test(p)) return "Password is too repetitive";
  const low = p.toLowerCase();
  if (username.length >= 3 && low.includes(username.toLowerCase())) return "Password must not contain your username";
  if (COMMON.some((c) => low.includes(c))) return "Password is too common";
  return null;
}

const sha = (s) => crypto.createHash("sha256").update(s).digest("hex");

function parseCookies(header = "") {
  const out = {};
  for (const part of header.split(";")) {
    const i = part.indexOf("=");
    if (i > 0) { try { out[part.slice(0, i).trim()] = decodeURIComponent(part.slice(i + 1).trim()); } catch { /* ignore malformed cookie */ } }
  }
  return out;
}

// --- brute-force protection. Two layers: per username+ip in memory (fast path), and per account in the database
// (survives restarts and cannot be bypassed by rotating IP addresses).
// Attempts are counted BEFORE the slow password hash runs, so a burst of parallel guesses cannot all slip past the check.
const attempts = new Map();
const WINDOW = 15 * 60_000;
const tooManyAttempts = (key) => { const f = attempts.get(key); return !!f && f.count >= 5 && Date.now() - f.first < WINDOW; };
function noteAttempt(key) {
  const f = attempts.get(key);
  if (!f || Date.now() - f.first >= WINDOW) attempts.set(key, { count: 1, first: Date.now() });
  else f.count++;
}

setInterval(() => { const cutoff = Date.now() - WINDOW; for (const [k, v] of attempts) if (v.first < cutoff) attempts.delete(k); }, 10 * 60_000).unref();

export async function login(req, res) {
  const { username, password } = req.body ?? {};
  if (typeof username !== "string" || typeof password !== "string" || username.length > 100 || password.length > 200) {
    return res.status(400).json({ error: "username and password required" });
  }
  const ip = req.ip;
  const tooMany = (why) => {
    if (shouldLog(`login429:${ip}:${why}`)) securityEvent({ kind: "auth", severity: "warning", username: username.slice(0, 60), action: why, detail: { ip } });
    return res.status(429).json({ error: "Too many attempts. Try again later." });
  };
  if (!allow(`login-ip:${ip}`, config.loginPerMinPerIp).ok) return tooMany("ip_rate_limited");
  const key = `${username.toLowerCase()}|${ip}`;
  if (tooManyAttempts(key)) return tooMany("too_many_failures");
  noteAttempt(key);

  const found = db.prepare("SELECT * FROM users WHERE username = ? COLLATE NOCASE").get(username);
  const user = found?.kind === "human" ? found : null;
  if (user?.locked_until && user.locked_until > now()) return tooMany("account_locked");

  // Always run a hash comparison so timing does not reveal whether the user exists.
  const okPassword = await verifyPassword(password, user?.password_hash ?? timingDummy());
  if (!(okPassword && user && user.active)) {
    if (user) {
      // one atomic statement: concurrent guesses cannot overwrite each other's count, and the lock is set in the same step
      const until = new Date(Date.now() + config.lockoutMinutes * 60_000).toISOString();
      const max = config.maxFailedLogins;
      db.prepare(
        `UPDATE users SET failed_logins = CASE WHEN failed_logins + 1 >= ? THEN 0 ELSE failed_logins + 1 END,
                          locked_until = CASE WHEN failed_logins + 1 >= ? THEN ? ELSE locked_until END WHERE id = ?`,
      ).run(max, max, until, user.id);
      const after = db.prepare("SELECT locked_until FROM users WHERE id = ?").get(user.id);
      if (after.locked_until > now() && !(user.locked_until > now()) && shouldLog(`lock:${user.id}`)) {
        securityEvent({ kind: "auth", severity: "high", username: user.username, action: "account_locked", detail: { ip, minutes: config.lockoutMinutes } });
      }
    }
    // unknown usernames are logged once per address (not once per name), so nobody can flood the audit trail by varying them
    if (shouldLog(`loginfail:${ip}:${user ? user.id : "unknown"}`)) securityEvent({ kind: "auth", severity: "warning", username: username.slice(0, 60), action: "login_failed", detail: { ip } });
    return res.status(401).json({ error: "Invalid credentials" });
  }
  attempts.delete(key);
  db.prepare("UPDATE users SET failed_logins = 0, locked_until = NULL, last_login_at = ? WHERE id = ?").run(now(), user.id);
  if (needsRehash(user.password_hash)) {
    db.prepare("UPDATE users SET password_hash = ? WHERE id = ?").run(await hashPasswordAsync(password), user.id); // move old hashes to the current cost
  }

  const token = crypto.randomBytes(32).toString("hex");
  const expires = new Date(Date.now() + config.sessionHours * 3600_000).toISOString();
  db.prepare("INSERT INTO sessions (token_hash, user_id, expires_at, created_at, last_seen_at, ip, user_agent) VALUES (?,?,?,?,?,?,?)")
    .run(sha(token), user.id, expires, now(), now(), ip ?? null, String(req.headers["user-agent"] ?? "").slice(0, 200));
  db.prepare("DELETE FROM sessions WHERE expires_at < ?").run(now());
  logEvent(user.username, "auth.login", null, { ip });

  res.setHeader("Set-Cookie", `${COOKIE}=${token}; ${cookieAttrs(config.sessionHours * 3600)}`);
  res.json({ ok: true, mustChangePassword: !!user.must_change_password });
}

export function logout(req, res) {
  const token = parseCookies(req.headers.cookie)[COOKIE];
  if (token) db.prepare("DELETE FROM sessions WHERE token_hash = ?").run(sha(token));
  res.setHeader("Set-Cookie", `${COOKIE}=; ${cookieAttrs(0)}`);
  res.json({ ok: true });
}

export async function changePassword(req, res) {
  const { currentPassword, newPassword } = req.body ?? {};
  const u = db.prepare("SELECT * FROM users WHERE id = ?").get(req.user.id);
  if (typeof currentPassword !== "string" || typeof newPassword !== "string") return res.status(400).json({ error: "currentPassword and newPassword required" });
  if (!allow(`pw:${u.id}`, 10).ok) return res.status(429).json({ error: "Too many attempts. Try again later." });
  if (!(await verifyPassword(currentPassword, u.password_hash))) return res.status(401).json({ error: "Current password is incorrect" });
  const problem = passwordProblem(newPassword, u.username);
  if (problem) return res.status(400).json({ error: problem });
  if (await verifyPassword(newPassword, u.password_hash)) return res.status(400).json({ error: "New password must differ from the current one" });
  db.prepare("UPDATE users SET password_hash = ?, must_change_password = 0, password_changed_at = ? WHERE id = ?").run(await hashPasswordAsync(newPassword), now(), u.id);
  db.prepare("DELETE FROM sessions WHERE user_id = ? AND token_hash <> ?").run(u.id, req.sessionHash); // sign out every other device
  logEvent(u.username, "auth.password_change", u.username);
  res.json({ ok: true });
}

// Routes reachable while a forced password change is pending.
const MUST_CHANGE_OK = new Set(["/me", "/auth/password", "/auth/logout"]);

/** Loads req.user from the session cookie (or leaves it undefined). Enforces idle timeout and forced password change. */
export function loadUser(req, res, next) {
  const token = parseCookies(req.headers.cookie)[COOKIE];
  if (token) {
    const th = sha(token);
    const row = db.prepare(
      `SELECT u.id, u.username, u.role, u.team_id, u.department_id, u.monthly_budget_usd, u.must_change_password,
              t.name AS team_name, d.name AS department_name, s.last_seen_at, s.created_at AS session_created
       FROM sessions s JOIN users u ON u.id = s.user_id
       LEFT JOIN teams t ON t.id = u.team_id LEFT JOIN departments d ON d.id = u.department_id
       WHERE s.token_hash = ? AND s.expires_at > ? AND u.active = 1 AND u.kind = 'human'`,
    ).get(th, now());
    if (row) {
      const last = Date.parse(row.last_seen_at ?? row.session_created ?? 0);
      if (config.sessionIdleMinutes && Date.now() - last > config.sessionIdleMinutes * 60_000) {
        db.prepare("DELETE FROM sessions WHERE token_hash = ?").run(th);
      } else {
        if (Date.now() - last > 60_000) db.prepare("UPDATE sessions SET last_seen_at = ? WHERE token_hash = ?").run(now(), th);
        req.user = row;
        req.sessionHash = th;
      }
    }
  }
  if (req.user?.must_change_password && !MUST_CHANGE_OK.has(req.path)) {
    return res.status(403).json({ error: "You must change your password before continuing", code: "PASSWORD_CHANGE_REQUIRED" });
  }
  next();
}

export function requireRole(...roles) {
  return (req, res, next) => {
    if (!req.user) return res.status(401).json({ error: "Not signed in" });
    if (roles.length && !roles.includes(req.user.role)) return res.status(403).json({ error: "Forbidden" });
    next();
  };
}
