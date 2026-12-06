// Local username/password auth with server-side sessions and role checks.
// (Swap `login` for Microsoft Entra ID / OIDC later; the rest of the platform only needs req.user.)
import crypto from "node:crypto";
import { db, now } from "./db.js";

const SESSION_HOURS = 8;
const COOKIE = "sid";

export function hashPassword(password) {
  const salt = crypto.randomBytes(16);
  const hash = crypto.scryptSync(password, salt, 64);
  return `scrypt$${salt.toString("hex")}$${hash.toString("hex")}`;
}

function verifyPassword(password, stored) {
  const [alg, saltHex, hashHex] = String(stored).split("$");
  if (alg !== "scrypt") return false;
  const expected = Buffer.from(hashHex, "hex");
  const actual = crypto.scryptSync(password, Buffer.from(saltHex, "hex"), expected.length);
  return crypto.timingSafeEqual(actual, expected);
}

const sha = (s) => crypto.createHash("sha256").update(s).digest("hex");

function parseCookies(header = "") {
  const out = {};
  for (const part of header.split(";")) {
    const i = part.indexOf("=");
    if (i > 0) out[part.slice(0, i).trim()] = decodeURIComponent(part.slice(i + 1).trim());
  }
  return out;
}

// --- brute-force protection: 5 failures per username+ip per 15 minutes
const failures = new Map();
function tooManyFailures(key) {
  const f = failures.get(key);
  return f && f.count >= 5 && Date.now() - f.first < 15 * 60_000;
}
function noteFailure(key) {
  const f = failures.get(key);
  if (!f || Date.now() - f.first >= 15 * 60_000) failures.set(key, { count: 1, first: Date.now() });
  else f.count++;
}

export function login(req, res) {
  const { username, password } = req.body ?? {};
  if (typeof username !== "string" || typeof password !== "string") {
    return res.status(400).json({ error: "username and password required" });
  }
  const key = `${username.toLowerCase()}|${req.ip}`;
  if (tooManyFailures(key)) return res.status(429).json({ error: "Too many attempts. Try again later." });

  const user = db.prepare("SELECT * FROM users WHERE username = ? COLLATE NOCASE").get(username);
  // Always run a hash comparison so timing doesn't reveal whether the user exists.
  const ok = verifyPassword(password, user?.password_hash ?? "scrypt$00$00") && user && user.active;
  if (!ok) {
    noteFailure(key);
    return res.status(401).json({ error: "Invalid credentials" });
  }
  failures.delete(key);

  const token = crypto.randomBytes(32).toString("hex");
  const expires = new Date(Date.now() + SESSION_HOURS * 3600_000).toISOString();
  db.prepare("INSERT INTO sessions (token_hash, user_id, expires_at) VALUES (?,?,?)").run(sha(token), user.id, expires);
  db.prepare("DELETE FROM sessions WHERE expires_at < ?").run(now());

  const secure = process.env.COOKIE_SECURE === "1" ? "; Secure" : "";
  res.setHeader("Set-Cookie", `${COOKIE}=${token}; HttpOnly; SameSite=Strict; Path=/; Max-Age=${SESSION_HOURS * 3600}${secure}`);
  res.json({ ok: true });
}

export function logout(req, res) {
  const token = parseCookies(req.headers.cookie)[COOKIE];
  if (token) db.prepare("DELETE FROM sessions WHERE token_hash = ?").run(sha(token));
  res.setHeader("Set-Cookie", `${COOKIE}=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0`);
  res.json({ ok: true });
}

/** Loads req.user from the session cookie (or leaves it undefined). */
export function loadUser(req, _res, next) {
  const token = parseCookies(req.headers.cookie)[COOKIE];
  if (token) {
    const row = db
      .prepare(
        `SELECT u.id, u.username, u.role, u.team_id, u.monthly_budget_usd, t.name AS team_name
         FROM sessions s JOIN users u ON u.id = s.user_id LEFT JOIN teams t ON t.id = u.team_id
         WHERE s.token_hash = ? AND s.expires_at > ? AND u.active = 1`,
      )
      .get(sha(token), now());
    if (row) req.user = row;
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
