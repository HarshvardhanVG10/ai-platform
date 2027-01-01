// Central configuration. Every security-relevant switch is decided here, in one reviewable place.
// Rule of thumb: the defaults are safe for production; development relaxes a few of them explicitly.
//
// Parsing is STRICT: an unrecognised value stops the server with a clear message instead of silently falling back
// to a weaker setting (a typo such as REQUIRE_HTTPS=TRUE or DLP_SECRETS=Block must never switch a protection off).
const env = process.env;

const fail = (m) => { throw new Error(`Invalid configuration: ${m}`); };
const list = (v) => (v ?? "").split(",").map((s) => s.trim().toLowerCase()).filter(Boolean);
const trimmed = (name) => (env[name] === undefined ? "" : String(env[name]).trim());

function int(name, dflt) {
  const v = trimmed(name);
  if (v === "") return dflt;
  if (!/^\d+$/.test(v)) fail(`${name} must be a non-negative whole number (got "${v}")`);
  return Number(v);
}
function flag(name, dflt) {
  const v = trimmed(name).toLowerCase();
  if (v === "") return dflt;
  if (["1", "true", "yes", "on"].includes(v)) return true;
  if (["0", "false", "no", "off"].includes(v)) return false;
  return fail(`${name} must be one of 1, true, yes, on, 0, false, no, off (got "${env[name]}")`);
}
function oneOf(name, dflt, allowed) {
  const v = trimmed(name).toLowerCase();
  if (v === "") return dflt;
  if (!allowed.includes(v)) fail(`${name} must be one of ${allowed.join(", ")} (got "${env[name]}")`);
  return v;
}

const envName = oneOf("PLATFORM_ENV", "", ["development", "production"]);
export const PLATFORM_ENV = envName || (trimmed("NODE_ENV").toLowerCase() === "production" ? "production" : "development");
// If either variable says production, it is production (fail closed on contradictory settings).
export const isProd = envName === "production" || trimmed("NODE_ENV").toLowerCase() === "production";

const proxy = trimmed("TRUST_PROXY");

export const config = {
  env: isProd ? "production" : PLATFORM_ENV,
  isProd,

  // ---- network / transport
  port: int("PORT", 3000),
  host: trimmed("HOST") || "127.0.0.1",                // loopback unless you deliberately expose it
  tls: {
    cert: trimmed("TLS_CERT_FILE"),
    key: trimmed("TLS_KEY_FILE"),
    clientCa: trimmed("TLS_CLIENT_CA_FILE"),           // set to require client certificates (mTLS)
    minVersion: oneOf("TLS_MIN_VERSION", "TLSv1.2", ["tlsv1.2", "tlsv1.3"]).replace("tlsv", "TLSv"),
  },
  // "1" = one proxy hop, or "loopback", "10.0.0.0/8", ...  "0"/"false"/"no"/"off" mean "no proxy".
  trustProxy: ["0", "false", "no", "off"].includes(proxy.toLowerCase()) ? "" : proxy,
  requireHttps: flag("REQUIRE_HTTPS", isProd),
  cookieSecure: flag("COOKIE_SECURE", isProd),

  // ---- sessions & passwords
  sessionHours: int("SESSION_HOURS", 8),
  sessionIdleMinutes: int("SESSION_IDLE_MINUTES", 30),
  passwordMinLength: Math.max(12, int("PASSWORD_MIN_LENGTH", 12)),
  maxFailedLogins: Math.max(1, int("MAX_FAILED_LOGINS", 10)), // per account, any IP
  lockoutMinutes: int("LOCKOUT_MINUTES", 15),
  loginPerMinPerIp: int("LOGIN_RATE_LIMIT_PER_MIN_PER_IP", 60), // sign-in attempts per address per minute; raise it for a large office behind one NAT address

  // ---- outbound traffic (MCP servers). See src/egress.js
  egress: {
    strict: flag("EGRESS_STRICT", false),              // true = ONLY hosts in EGRESS_ALLOW_HOSTS may be contacted
    allowHosts: list(env.EGRESS_ALLOW_HOSTS),          // exact names or *.suffix
    allowHttpHosts: list(env.EGRESS_ALLOW_HTTP_HOSTS), // hosts that may use plain http in production
    requireTls: flag("EGRESS_REQUIRE_HTTPS", isProd),
    // allow | allowlist | deny : may the gateway contact private/loopback addresses?
    privateMode: oneOf("EGRESS_PRIVATE", isProd ? "allowlist" : "allow", ["allow", "allowlist", "deny"]),
    maxResponseBytes: int("EGRESS_MAX_RESPONSE_BYTES", 10 * 1024 * 1024), // a hostile server cannot stream the gateway out of memory
  },

  // ---- data-loss prevention floor (teams and departments can only tighten these). off | flag | redact | block
  dlpDefaults: {
    secret: oneOf("DLP_SECRETS", "block", ["off", "flag", "redact", "block"]),
    pii: oneOf("DLP_PII", "flag", ["off", "flag", "redact", "block"]),
    contact: oneOf("DLP_CONTACT", "off", ["off", "flag", "redact", "block"]),
    injection: oneOf("DLP_INJECTION", "flag", ["off", "flag", "block"]),
    bufferOutput: flag("DLP_BUFFER_OUTPUT", false),
  },

  // ---- abuse limits
  rateLimitPerMin: int("RATE_LIMIT_PER_MIN", 60),      // model calls per user (or service key) per minute
  maxConcurrentStreams: int("MAX_CONCURRENT_STREAMS", 4),
  proxyAllowMedia: flag("PROXY_ALLOW_MEDIA", false),   // images through the compatible API (base64 only)

  // ---- misc
  mockLlm: flag("MOCK_LLM", false),
  dbFile: trimmed("DB_FILE") || "data/platform.db",
  requireFourEyes: flag("REQUIRE_FOUR_EYES", isProd),  // nobody approves their own submission (break-glass: platform admin)
};

/** Things that must be true before a production instance may start. Returns human-readable problems. */
export function productionProblems(c = config) {
  const p = [];
  const hasTls = !!(c.tls.cert && c.tls.key);
  if (!c.requireHttps) p.push("REQUIRE_HTTPS cannot be turned off in production.");
  if (c.requireHttps && !hasTls && !c.trustProxy) {
    p.push("HTTPS is required: set TLS_CERT_FILE + TLS_KEY_FILE, or run behind a TLS-terminating proxy and set TRUST_PROXY.");
  }
  if ((!!c.tls.cert) !== (!!c.tls.key)) p.push("TLS_CERT_FILE and TLS_KEY_FILE must be set together.");
  if (!c.cookieSecure) p.push("COOKIE_SECURE cannot be turned off in production.");
  if (!c.egress.requireTls) p.push("EGRESS_REQUIRE_HTTPS cannot be turned off in production (list individual hosts in EGRESS_ALLOW_HTTP_HOSTS instead).");
  if (!env.PLATFORM_MASTER_KEY) p.push("PLATFORM_MASTER_KEY is required (32 random bytes, base64). Inject it from your secret manager, never commit it.");
  if (c.mockLlm) p.push("MOCK_LLM must not be enabled in production.");
  if (c.dbFile === ":memory:") p.push("DB_FILE=:memory: would lose all data and audit history.");
  return p;
}

/** Legal but weaker-than-recommended production settings. Printed at start, never fatal. */
export function productionWarnings(c = config) {
  const w = [];
  if (!c.requireFourEyes) w.push("REQUIRE_FOUR_EYES is off: department admins can approve their own submissions.");
  if (c.egress.privateMode === "allow") w.push("EGRESS_PRIVATE=allow: the gateway may contact any internal address a builder registers.");
  if (c.dlpDefaults.secret !== "block") w.push(`DLP_SECRETS=${c.dlpDefaults.secret}: secrets in prompts are not blocked by default.`);
  if (c.sessionIdleMinutes === 0) w.push("SESSION_IDLE_MINUTES=0: idle sessions never expire.");
  return w;
}
