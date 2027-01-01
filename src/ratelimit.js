// In-process rate limiting and concurrency caps. (Single-instance: move the counters to Redis when you run several replicas.)
const buckets = new Map();   // key -> { tokens, t }
const active = new Map();    // key -> open streams

/** Token bucket: `perMin` calls per minute, bursting up to `perMin`. perMin = 0 disables the limit. */
export function allow(key, perMin) {
  if (!perMin) return { ok: true };
  const t = Date.now();
  let b = buckets.get(key);
  if (!b) { b = { tokens: perMin, t }; buckets.set(key, b); }
  b.tokens = Math.min(perMin, b.tokens + ((t - b.t) / 60_000) * perMin);
  b.t = t;
  if (b.tokens < 1) return { ok: false, retryAfter: Math.max(1, Math.ceil(((1 - b.tokens) / perMin) * 60)) };
  b.tokens -= 1;
  return { ok: true };
}

/** Returns a release() function, or null if `key` already has `max` operations running. max = 0 disables the cap. */
export function acquire(key, max) {
  if (!max) return () => {};
  const n = active.get(key) ?? 0;
  if (n >= max) return null;
  active.set(key, n + 1);
  let released = false;
  return () => {
    if (released) return;
    released = true;
    const left = (active.get(key) ?? 1) - 1;
    if (left <= 0) active.delete(key); else active.set(key, left);
  };
}

/** Log-flood guard: true at most once per `everyMs` per key (used for security events on repeated violations). */
const lastLogged = new Map();
export function shouldLog(key, everyMs = 60_000) {
  const t = Date.now();
  if (t - (lastLogged.get(key) ?? 0) < everyMs) return false;
  lastLogged.set(key, t);
  return true;
}

setInterval(() => {
  const cutoff = Date.now() - 10 * 60_000;
  for (const [k, b] of buckets) if (b.t < cutoff) buckets.delete(k);
  for (const [k, t] of lastLogged) if (t < cutoff) lastLogged.delete(k);
}, 5 * 60_000).unref();
