// Token savings. Everything here reduces what a request costs without changing who may do what:
//   1. prompt caching      mark the stable part of a request (tools, system prompt, earlier conversation) for the provider to cache
//   2. tool-result caps    a huge tool result is cut (head and tail kept) instead of being paid for on every later turn
//   3. context trimming    in a long agent run, old tool results are dropped once the conversation is large
//   4. budget fallback     near a budget limit, use the model's cheaper fallback instead of stopping (same access rules as the primary)
//   5. affordable output   a call never asks for more output than the remaining budget could pay for
//   6. response cache      OPTIONAL. Identical tool-less requests are answered from a sealed, expiring cache.
//
// None of these runs before the security gates: input DLP has already redacted or blocked, and every cached or trimmed
// text is scanned again on the way out. Savings are recorded per request so they can be audited, not just claimed.
import crypto from "node:crypto";
import { db, now, getSetting } from "./db.js";
import { seal, open as unseal } from "./vault.js";
import { canonical, logEvent } from "./audit.js";
import { config } from "./config.js";

// ---------------------------------------------------------------------------------------------- settings
const SPEC = {
  promptCaching: { type: "bool" },
  toolResultMaxChars: { type: "int", min: 1000, max: 500_000 },
  contextTrim: { type: "bool" },
  contextSoftTokens: { type: "int", min: 5000, max: 1_000_000 },
  keepRecentToolTurns: { type: "int", min: 1, max: 50 },
  budgetFallbackPct: { type: "int", min: 0, max: 99 },
  responseCache: { type: "bool" },
  responseCacheTtlMinutes: { type: "int", min: 1, max: 10_080 },
};
export const OPTIMIZER_KEYS = Object.keys(SPEC);

/** Validates settings submitted by an admin. Throws an Error with a message that can be shown as-is. */
export function parseOptimizerSettings(input) {
  if (!input || typeof input !== "object" || Array.isArray(input)) throw new Error("settings must be an object");
  const out = {};
  for (const [k, val] of Object.entries(input)) {
    const s = SPEC[k];
    if (!s) throw new Error(`Unknown setting: ${k}`);
    if (s.type === "bool") { if (typeof val !== "boolean") throw new Error(`${k} must be true or false`); out[k] = val; continue; }
    if (!Number.isInteger(val) || val < s.min || val > s.max) throw new Error(`${k} must be a whole number from ${s.min} to ${s.max}`);
    out[k] = val;
  }
  return out;
}

/** Effective settings: the environment's starting values, overridden by what an admin saved. */
export function optimizerSettings() {
  const saved = getSetting("optimizer") ?? {};
  const merged = { ...config.optimizer };
  for (const k of OPTIMIZER_KEYS) if (k in saved) merged[k] = saved[k];
  return merged;
}

// ---------------------------------------------------------------------------------------------- estimation and pricing
export const estTokens = (chars) => Math.ceil(chars / 3.5);
const sizeOf = (x) => (x === undefined ? 0 : typeof x === "string" ? x.length : JSON.stringify(x).length);

export const CACHE_READ = 0.1, CACHE_WRITE = 1.25; // multipliers on the input price (Anthropic's standard 5-minute cache)
const perM = (tokens, price) => (tokens * price) / 1e6;

export function usageOf(u = {}) {
  const input = u.input_tokens ?? 0, write = u.cache_creation_input_tokens ?? 0, read = u.cache_read_input_tokens ?? 0, out = u.output_tokens ?? 0;
  return { input, write, read, out, totalIn: input + write + read };
}
/** Cost of one model call, pricing cached tokens the way the provider does. */
export function usageCost(model, usage) {
  const x = usageOf(usage), p = model.input_price_per_mtok;
  return perM(x.input, p) + perM(x.write, p * CACHE_WRITE) + perM(x.read, p * CACHE_READ) + perM(x.out, model.output_price_per_mtok);
}
/** What caching saved on this call versus paying full price for every input token (can be negative on the call that writes the cache). */
export function cacheSaving(model, usage) {
  const x = usageOf(usage), p = model.input_price_per_mtok;
  return perM(x.read, p * (1 - CACHE_READ)) - perM(x.write, p * (CACHE_WRITE - 1));
}

/** Adds up the calls of one request (an agent run makes several) and what each optimisation saved. */
export class Meter {
  constructor(model, routedFrom = null) {
    Object.assign(this, { model, routedFrom, calls: 0, input: 0, cacheRead: 0, cacheWrite: 0, output: 0, cost: 0, promptCache: 0, fallback: 0, contextTrim: 0, responseCache: 0, clamped: 0 });
  }
  add(usage) {
    const u = usageOf(usage);
    this.calls++; this.input += u.totalIn; this.cacheRead += u.read; this.cacheWrite += u.write; this.output += u.out;
    this.cost += usageCost(this.model, usage);
    this.promptCache += cacheSaving(this.model, usage);
    if (this.routedFrom) this.fallback += Math.max(0, usageCost(this.routedFrom, usage) - usageCost(this.model, usage));
  }
  /** Tokens removed from the context of the call that is about to be made (an estimate, priced at the uncached input rate). */
  trimmed(tokens) { this.contextTrim += perM(tokens, this.model.input_price_per_mtok); }
  get saved() { return this.promptCache + this.fallback + this.contextTrim + this.responseCache; }
  savings() {
    const r = (x) => Math.round(x * 1e9) / 1e9;
    const s = { promptCache: r(this.promptCache), fallback: r(this.fallback), contextTrim: r(this.contextTrim), responseCache: r(this.responseCache) };
    for (const k of Object.keys(s)) if (s[k] === 0) delete s[k];
    if (this.clamped) s.outputClampedFrom = this.clamped;
    return s;
  }
}

// ---------------------------------------------------------------------------------------------- 1. prompt caching
const CC = { type: "ephemeral" };
export const MIN_CACHEABLE_TOKENS = 1200; // providers ignore shorter prefixes (the minimum is 1024-4096 tokens depending on the model)
let cacheUnsupported = false;

export function countCacheControl(params) {
  let n = 0;
  const walk = (x) => { if (Array.isArray(x)) x.forEach(walk); else if (x && typeof x === "object") { if (x.cache_control) n++; for (const v of Object.values(x)) if (v && typeof v === "object") walk(v); } };
  walk(params.tools); walk(params.system); walk(params.messages);
  return n;
}
export const hasCacheControl = (params) => countCacheControl(params) > 0;

/**
 * Adds up to four cache breakpoints: the last tool, the system prompt, and the end of the conversation so far. The provider
 * then bills the unchanged prefix at a tenth of the price on the next call. Breakpoints a client already set are kept and counted.
 * Returns a new params object; the input is not modified.
 */
export function addCacheBreakpoints(params, settings) {
  if (!settings.promptCaching || cacheUnsupported) return params;
  let room = 4 - countCacheControl(params);
  if (room <= 0) return params;
  if (estTokens(sizeOf(params.tools) + sizeOf(params.system) + sizeOf(params.messages)) < MIN_CACHEABLE_TOKENS) return params;
  const out = { ...params };

  if (params.tools?.length && room > 0 && !params.tools.at(-1).cache_control) {
    out.tools = params.tools.map((t, i) => (i === params.tools.length - 1 ? { ...t, cache_control: CC } : t));
    room--;
  }
  const sys = params.system;
  if (sys && sizeOf(sys) > 0 && room > 0) {
    const blocks = typeof sys === "string" ? [{ type: "text", text: sys }] : sys.map((b) => ({ ...b }));
    if (blocks.length && blocks.at(-1).type === "text" && blocks.at(-1).text && !blocks.at(-1).cache_control) {
      blocks[blocks.length - 1] = { ...blocks.at(-1), cache_control: CC };
      out.system = blocks;
      room--;
    }
  }
  if (room > 0 && params.messages?.length) {
    const msgs = params.messages.slice();
    const last = msgs.at(-1);
    const blocks = typeof last.content === "string" ? (last.content ? [{ type: "text", text: last.content }] : []) : last.content.map((b) => ({ ...b }));
    const tail = blocks.at(-1);
    if (tail && ["text", "tool_result", "image"].includes(tail.type) && !tail.cache_control && !(tail.type === "text" && !tail.text)) {
      blocks[blocks.length - 1] = { ...tail, cache_control: CC };
      msgs[msgs.length - 1] = { ...last, content: blocks };
      out.messages = msgs;
    }
  }
  return out;
}

const stripDeep = (x) => {
  if (Array.isArray(x)) return x.map(stripDeep);
  if (x && typeof x === "object") { const { cache_control, ...rest } = x; return Object.fromEntries(Object.entries(rest).map(([k, v]) => [k, v && typeof v === "object" ? stripDeep(v) : v])); }
  return x;
};
export const stripCacheControl = (params) => ({ ...params, ...(params.tools ? { tools: stripDeep(params.tools) } : {}), ...(params.system !== undefined ? { system: stripDeep(params.system) } : {}), messages: stripDeep(params.messages) });

/** A provider that does not support cache_control answers 400. Caching is then switched off for this process and the call is retried. */
export const isCacheRejection = (err) => err?.status === 400 && /cache[_ ]control/i.test(String(err.message ?? ""));
export function markCacheUnsupported() {
  if (cacheUnsupported) return;
  cacheUnsupported = true;
  console.warn("[optimizer] The model provider rejected cache_control; prompt caching is switched off until the server restarts.");
  try { logEvent("system", "optimizer.prompt_cache_unsupported", null, { note: "provider rejected cache_control" }, null); } catch { /* audit must never break a request */ }
}
export const promptCachingAvailable = () => !cacheUnsupported;

// ---------------------------------------------------------------------------------------------- 2+3. tool results and context
// Cut on code-point boundaries so a surrogate pair is never split (a lone surrogate makes some providers reject the request).
const lowSurrogate = (c) => c >= 0xdc00 && c <= 0xdfff, highSurrogate = (c) => c >= 0xd800 && c <= 0xdbff;

/** Keeps the start and the end of a long text. Returns { text, cut } (cut = characters removed). */
export function capText(text, max) {
  if (text.length <= max) return { text, cut: 0 };
  let head = Math.floor(max * 0.7), tail = max - head;
  if (head > 0 && highSurrogate(text.charCodeAt(head - 1))) head--;
  if (tail > 0 && lowSurrogate(text.charCodeAt(text.length - tail))) tail--;
  const cut = text.length - head - tail;
  return { text: `${text.slice(0, head)}\n[… ${cut} characters omitted by the platform to save tokens …]\n${tail ? text.slice(text.length - tail) : ""}`, cut };
}

const blockText = (c) => (typeof c === "string" ? c : Array.isArray(c) ? c.map((b) => (b?.type === "text" ? b.text : "")).join("") : "");
export const CLEARED = "[Earlier tool result removed by the platform to save tokens";

/**
 * Once the conversation is large, replaces the content of tool results older than the last few tool turns with a short note.
 * The tool_use / tool_result pairing stays valid. Mutates `messages` (the array) and returns { removedTokens }.
 */
export function trimContext(messages, settings) {
  if (!settings.contextTrim) return { removedTokens: 0 };
  if (estTokens(sizeOf(messages)) <= settings.contextSoftTokens) return { removedTokens: 0 };
  const turns = [];
  messages.forEach((m, i) => { if (m.role === "user" && Array.isArray(m.content) && m.content.some((b) => b.type === "tool_result")) turns.push(i); });
  const old = turns.slice(0, Math.max(0, turns.length - settings.keepRecentToolTurns));
  let removedChars = 0;
  for (const i of old) {
    messages[i] = {
      ...messages[i],
      content: messages[i].content.map((b) => {
        if (b.type !== "tool_result") return b;
        const text = blockText(b.content);
        if (text.length < 300 || text.startsWith(CLEARED)) return b;
        removedChars += text.length;
        return { ...b, content: `${CLEARED} (${text.length} characters).]` };
      }),
    };
  }
  return { removedTokens: estTokens(removedChars) };
}

// ---------------------------------------------------------------------------------------------- 5. affordable output
/**
 * The most output tokens a call may request without the budget being able to pay for it. `remainingUsd` null = no budget.
 * A floor keeps a nearly-empty budget from producing uselessly tiny answers; the budget check before the call already refused an empty one.
 */
export function affordableOutput(model, inputTokensEst, remainingUsd) {
  if (remainingUsd == null || !(model.output_price_per_mtok > 0)) return Infinity;
  const afterInput = remainingUsd - perM(inputTokensEst, model.input_price_per_mtok);
  return Math.max(256, Math.floor((afterInput / model.output_price_per_mtok) * 1e6));
}

// ---------------------------------------------------------------------------------------------- 6. response cache
const MAX_ENTRIES = 5000, MAX_ENTRY_CHARS = 200_000;
const sha = (s) => crypto.createHash("sha256").update(s).digest("hex");

/** Only requests whose answer depends on nothing but the text sent: no tools, no media, sampling not explicitly random. */
export function cacheEligible(params, settings) {
  if (!settings.responseCache) return false;
  if (params.tools?.length) return false;
  if (params.temperature !== undefined && params.temperature !== 0) return false;
  for (const m of params.messages) if (typeof m.content !== "string" && m.content.some((b) => b.type !== "text")) return false;
  return true;
}

/** The key covers everything that shapes the answer AND the caller's department and data-loss policy, so policy changes and departments never share entries. */
export function responseCacheKey({ departmentId, policy, params }) {
  const { model, system, messages, max_tokens, temperature, top_p, top_k, stop_sequences, tool_choice } = params;
  const strip = (x) => JSON.parse(JSON.stringify(x ?? null, (k, v) => (k === "cache_control" ? undefined : v))); // breakpoints do not change the answer
  return sha(canonical({ v: 1, departmentId: departmentId ?? null, policy, model, system: strip(system), messages: strip(messages), max_tokens, temperature, top_p, top_k, stop_sequences, tool_choice }));
}

export function responseCacheGet(key) {
  const row = db.prepare("SELECT * FROM response_cache WHERE key = ? AND expires_at > ?").get(key, now());
  if (!row) return null;
  try {
    const data = JSON.parse(unseal(row.blob, `response_cache:${key}`));
    db.prepare("UPDATE response_cache SET hits = hits + 1, last_hit_at = ? WHERE key = ?").run(now(), key);
    return { text: data.text, inputTokens: row.input_tokens, outputTokens: row.output_tokens };
  } catch {
    db.prepare("DELETE FROM response_cache WHERE key = ?").run(key); // undecryptable (key rotated away, or tampered): drop it
    return null;
  }
}

export function responseCachePut(key, { departmentId, model, text, inTok, outTok, ttlMinutes }) {
  if (!text || text.length > MAX_ENTRY_CHARS) return;
  const t = now();
  db.prepare("DELETE FROM response_cache WHERE expires_at <= ?").run(t);
  db.prepare(
    `INSERT INTO response_cache (key, department_id, model, blob, input_tokens, output_tokens, created_at, expires_at)
     VALUES (?,?,?,?,?,?,?,?) ON CONFLICT(key) DO UPDATE SET blob = excluded.blob, created_at = excluded.created_at, expires_at = excluded.expires_at`,
  ).run(key, departmentId ?? null, model, seal(JSON.stringify({ text }), `response_cache:${key}`), inTok, outTok, t, new Date(Date.now() + ttlMinutes * 60_000).toISOString());
  const over = db.prepare("SELECT COUNT(*) AS n FROM response_cache").get().n - MAX_ENTRIES;
  if (over > 0) db.prepare("DELETE FROM response_cache WHERE key IN (SELECT key FROM response_cache ORDER BY created_at LIMIT ?)").run(over);
}

export function responseCachePurge() {
  return db.prepare("DELETE FROM response_cache").run().changes;
}
export function responseCacheStats() {
  const r = db.prepare("SELECT COUNT(*) AS entries, COALESCE(SUM(hits),0) AS hits FROM response_cache WHERE expires_at > ?").get(now());
  return { entries: r.entries, hits: r.hits, maxEntries: MAX_ENTRIES };
}
