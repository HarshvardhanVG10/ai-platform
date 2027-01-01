// Governed, Anthropic-compatible API:  POST /v1/messages  (+ GET /v1/models)
//
// Agent frameworks keep their own orchestration (LangGraph, LangChain, CrewAI, Claude Agent SDK, ...) and simply point
// their Anthropic client at this gateway:
//      ChatAnthropic(model="claude-opus-5-5", base_url="https://ai.example.com", api_key="apk_...")
// Every model call then passes the same controls as the chat UI: key authentication, system approval, rate limits,
// model grants, data classification, budgets, DLP on what goes in and what comes out, and audit with run tracing.
//
// Only what an agent loop needs is accepted. Anything else (server-side tools such as web search or code execution,
// images/documents unless enabled, unknown parameters) is refused rather than silently forwarded.
import express from "express";
import { db } from "./db.js";
import { client } from "./llm.js";
import { config } from "./config.js";
import { recordRequest, securityEvent } from "./audit.js";
import { authenticateKey } from "./systems.js";
import { resolve, PolicyError, admit, describeError, flushFindings, dlpEvent, callModel, budgetStatus, fallbackFor } from "./gateway.js";
import { effectivePolicy } from "./policy.js";
import { scan, describeFindings } from "./gates.js";
import { allow, shouldLog } from "./ratelimit.js";
import {
  optimizerSettings, Meter, usageCost, addCacheBreakpoints, trimContext, affordableOutput, estTokens, cacheEligible, responseCacheKey, responseCacheGet, responseCachePut,
} from "./optimizer.js";
import { systemCapacity } from "./capacity.js";

export const v1 = express.Router();

const MAX_PROXY_CHARS = 400_000;
const ERR_TYPE = { 400: "invalid_request_error", 401: "authentication_error", 403: "permission_error", 404: "not_found_error", 413: "request_too_large", 422: "invalid_request_error", 429: "rate_limit_error" };
const apiError = (res, status, message) => res.status(status).json({ type: "error", error: { type: ERR_TYPE[status] ?? "api_error", message } });

// ---------------------------------------------------------------------------------------------- auth
v1.use((req, res, next) => {
  const raw = req.headers["x-api-key"] ?? /^Bearer\s+(\S+)$/i.exec(req.headers.authorization ?? "")?.[1];
  const a = authenticateKey(raw);
  if (!a.user) {
    // only failures count against the limiter, so a busy agent host is never throttled for using a valid key
    if (!allow(`keyfail:${req.ip}`, 20).ok) return apiError(res, 429, "Too many failed attempts");
    if (shouldLog(`keyfail:${req.ip}:${a.reason}`)) securityEvent({ kind: "auth", severity: "warning", action: a.reason, gate: "api_key", detail: { ip: req.ip } });
    return apiError(res, 401, "invalid x-api-key");
  }
  req.user = a.user; req.system = a.system;
  next();
});
v1.use(express.json({ limit: "8mb" })); // parsed only after the caller has authenticated

// ---------------------------------------------------------------------------------------------- validation
class Invalid extends Error {}
const bad = (m) => new Invalid(m);

const ID = /^[A-Za-z0-9_-]{1,64}$/;
const ALLOWED_PARAMS = new Set(["model", "max_tokens", "messages", "system", "tools", "tool_choice", "temperature", "top_p", "top_k", "stop_sequences", "stream", "metadata"]);
const cc = (b) => (b.cache_control?.type === "ephemeral" ? { cache_control: { type: "ephemeral" } } : {});

function textBlocks(content, where) {
  if (typeof content === "string") return content;
  if (!Array.isArray(content)) throw bad(`${where} must be a string or an array of text blocks`);
  return content.map((b) => {
    if (b?.type !== "text" || typeof b.text !== "string") throw bad(`${where} may only contain text blocks`);
    return { type: "text", text: b.text, ...cc(b) };
  });
}

/** Rebuilds the request from known fields only, so nothing unexpected is forwarded to the provider. */
function sanitize(body) {
  for (const k of Object.keys(body)) if (!ALLOWED_PARAMS.has(k)) throw bad(`Unsupported parameter: ${k}`);
  if (typeof body.model !== "string" || !body.model || body.model.length > 100) throw bad("model is required");
  if (!Number.isInteger(body.max_tokens) || body.max_tokens < 1) throw bad("max_tokens must be a positive integer");
  if (!Array.isArray(body.messages) || !body.messages.length || body.messages.length > 500) throw bad("messages must be a non-empty array (max 500)");

  let chars = 0;
  const messages = body.messages.map((m, i) => {
    if (!m || (m.role !== "user" && m.role !== "assistant")) throw bad(`messages[${i}].role must be user or assistant`);
    if (typeof m.content === "string") { chars += m.content.length; return { role: m.role, content: m.content }; }
    if (!Array.isArray(m.content) || !m.content.length) throw bad(`messages[${i}].content must be a string or a non-empty array`);
    const content = m.content.map((b) => {
      switch (b?.type) {
        case "text":
          if (typeof b.text !== "string") throw bad("text block needs text");
          chars += b.text.length; return { type: "text", text: b.text, ...cc(b) };
        case "tool_use":
          if (m.role !== "assistant" || !ID.test(b.id) || !ID.test(b.name)) throw bad("invalid tool_use block");
          chars += JSON.stringify(b.input ?? {}).length; return { type: "tool_use", id: b.id, name: b.name, input: b.input ?? {} };
        case "tool_result": {
          if (m.role !== "user" || !ID.test(b.tool_use_id)) throw bad("invalid tool_result block");
          const c = b.content === undefined ? "" : textBlocks(b.content, "tool_result.content");
          chars += typeof c === "string" ? c.length : c.reduce((n, x) => n + x.text.length, 0);
          return { type: "tool_result", tool_use_id: b.tool_use_id, content: c, ...(b.is_error ? { is_error: true } : {}) };
        }
        case "thinking": case "redacted_thinking":
          if (m.role !== "assistant") throw bad("thinking blocks belong to assistant messages");
          return b; // opaque, signed by the provider: must be returned unchanged
        case "image":
          if (!config.proxyAllowMedia) throw bad("image content is not enabled on this platform (PROXY_ALLOW_MEDIA)");
          // DLP cannot read pixels, and a url or file reference would make the provider fetch from somewhere we cannot police
          if (b.source?.type !== "base64" || !["image/png", "image/jpeg", "image/gif", "image/webp"].includes(b.source.media_type) || typeof b.source.data !== "string" || b.source.data.length > 7_000_000) {
            throw bad("images must be base64 (png, jpeg, gif or webp) and under about 5 MB");
          }
          return { type: "image", source: { type: "base64", media_type: b.source.media_type, data: b.source.data } };
        case "document": throw bad("document content is not supported");
        default: throw bad(`Unsupported content block type: ${b?.type}`);
      }
    });
    return { role: m.role, content };
  });

  let system;
  if (body.system !== undefined) {
    system = textBlocks(body.system, "system");
    chars += typeof system === "string" ? system.length : system.reduce((n, x) => n + x.text.length, 0);
  }
  if (chars > MAX_PROXY_CHARS) throw Object.assign(bad("request too large"), { status: 413 });

  let tools;
  if (body.tools !== undefined) {
    if (!Array.isArray(body.tools) || body.tools.length > 64) throw bad("tools must be an array (max 64)");
    const seen = new Set();
    tools = body.tools.map((t) => {
      if (!t || typeof t !== "object" || Array.isArray(t)) throw bad("each tool must be an object");
      if (t.type !== undefined && t.type !== "custom") throw bad(`Server-side tool "${t.type}" is not allowed. Define it as a client tool so calls stay inside your code and the audit trail.`);
      if (typeof t.name !== "string" || !/^[a-zA-Z0-9_-]{1,64}$/.test(t.name) || seen.has(t.name)) throw bad("each tool needs a unique name of letters, digits, _ or -");
      seen.add(t.name);
      if (!t.input_schema || typeof t.input_schema !== "object") throw bad(`tool ${t.name} needs an input_schema`);
      return { name: t.name, description: String(t.description ?? "").slice(0, 4000), input_schema: t.input_schema, ...cc(t) };
    });
  }

  const out = { model: body.model, max_tokens: Math.min(body.max_tokens, config.agents.maxOutputTokens), messages, ...(system !== undefined ? { system } : {}), ...(tools ? { tools } : {}) };
  if (body.tool_choice !== undefined) {
    const tc = body.tool_choice;
    if (!["auto", "any", "none", "tool"].includes(tc?.type) || (tc.type === "tool" && typeof tc.name !== "string")) throw bad("invalid tool_choice");
    out.tool_choice = { type: tc.type, ...(tc.type === "tool" ? { name: tc.name } : {}), ...(tc.disable_parallel_tool_use ? { disable_parallel_tool_use: true } : {}) };
  }
  const num = (name, lo, hi) => { if (body[name] === undefined) return; if (typeof body[name] !== "number" || body[name] < lo || body[name] > hi) throw bad(`${name} must be between ${lo} and ${hi}`); out[name] = body[name]; };
  num("temperature", 0, 1); num("top_p", 0, 1); num("top_k", 0, 500);
  if (body.stop_sequences !== undefined) {
    if (!Array.isArray(body.stop_sequences) || body.stop_sequences.length > 8 || !body.stop_sequences.every((s) => typeof s === "string" && s.length <= 100)) throw bad("invalid stop_sequences");
    out.stop_sequences = body.stop_sequences;
  }
  return { params: out, stream: body.stream === true };
}

// ---------------------------------------------------------------------------------------------- DLP over an agent request
/** Applies the input gate to user text and tool results. Mutates the sanitized copy; returns findings. */
function gateInput(params, policy) {
  const findings = [];
  const run = (text, injection) => { const r = scan(text, policy, { injection }); findings.push(...r.findings); return r.text; };
  // Structured places (tool arguments, tool definitions, stop sequences) cannot be rewritten safely, so "redact" becomes "block" there.
  const strict = Object.fromEntries(Object.entries(policy).map(([k, x]) => [k, x === "redact" ? "block" : x]));
  const check = (value) => { const r = scan(typeof value === "string" ? value : JSON.stringify(value), strict); findings.push(...r.findings); };
  for (const t of params.tools ?? []) { check(t.description); check(t.input_schema); }
  for (const q of params.stop_sequences ?? []) check(q);
  const handleContent = (content, injection) => typeof content === "string" ? run(content, injection) : content.map((b) => (b.type === "text" ? { ...b, text: run(b.text, injection) } : b));
  if (params.system !== undefined && typeof params.system === "string") params.system = run(params.system, false);
  else if (Array.isArray(params.system)) params.system = handleContent(params.system, false);
  for (const m of params.messages) {
    // History comes from the client, so assistant turns are untrusted too: scan every role.
    if (typeof m.content === "string") { m.content = run(m.content, false); continue; }
    m.content = m.content.map((b) => {
      if (b.type === "text") return { ...b, text: run(b.text, false) };
      if (b.type === "tool_result") return { ...b, content: handleContent(b.content, true) };
      if (b.type === "tool_use") { check(b.input); return b; }
      return b; // thinking blocks are signed by the provider and must be returned unchanged
    });
  }
  return findings;
}

function synthesizeEvents(message) {
  const ev = [{ type: "message_start", message: { ...message, content: [], stop_reason: null, usage: { input_tokens: message.usage.input_tokens, output_tokens: 0 } } }];
  message.content.forEach((b, i) => {
    if (b.type === "text") ev.push({ type: "content_block_start", index: i, content_block: { type: "text", text: "" } }, { type: "content_block_delta", index: i, delta: { type: "text_delta", text: b.text } });
    else if (b.type === "tool_use") ev.push({ type: "content_block_start", index: i, content_block: { type: "tool_use", id: b.id, name: b.name, input: {} } }, { type: "content_block_delta", index: i, delta: { type: "input_json_delta", partial_json: JSON.stringify(b.input) } });
    else return;
    ev.push({ type: "content_block_stop", index: i });
  });
  ev.push({ type: "message_delta", delta: { stop_reason: message.stop_reason, stop_sequence: message.stop_sequence ?? null }, usage: { output_tokens: message.usage.output_tokens } }, { type: "message_stop" });
  return ev;
}

// ---------------------------------------------------------------------------------------------- endpoints
const RUN_ID = /^[A-Za-z0-9._:-]{1,64}$/;

v1.get("/models", (req, res) => {
  const u = req.user;
  const rows = db.prepare(
    `SELECT m.deployment FROM models m JOIN team_models tm ON tm.model_id = m.id JOIN dept_models dm ON dm.model_id = m.id
     WHERE m.enabled = 1 AND m.max_classification >= ? AND tm.team_id = ? AND dm.department_id = ? ORDER BY m.id`,
  ).all(req.system.classification, u.team_id ?? -1, u.department_id ?? -1);
  res.json({ data: rows.map((r) => ({ type: "model", id: r.deployment, display_name: r.deployment })), has_more: false });
});

// An async handler that throws would be an unhandled rejection; contain it here and answer 500.
v1.post("/messages", async (req, res) => {
  try { await messages(req, res); }
  catch (e) {
    console.error(`[${req.id}] /v1/messages failed:`, e);
    if (!res.headersSent) apiError(res, 500, "Internal error"); else res.end();
  }
});

const STEP = /^[A-Za-z0-9._: -]{1,64}$/;
async function messages(req, res) {
  const started = Date.now();
  const user = req.user, system = req.system;
  const hdr = (n) => (typeof req.headers[n] === "string" ? req.headers[n] : undefined);
  const runId = hdr("x-platform-run-id") && RUN_ID.test(hdr("x-platform-run-id")) ? hdr("x-platform-run-id") : `run_${Math.random().toString(36).slice(2, 12)}`;
  const step = STEP.test(hdr("x-platform-step") ?? "") ? hdr("x-platform-step") : undefined; // stored and displayed, so only plain characters
  res.setHeader("x-platform-run-id", runId);
  const base = { systemId: system.id, runId, step, source: "api" };

  let parsed;
  try { parsed = sanitize(req.body ?? {}); }
  catch (e) { if (e instanceof Invalid) return apiError(res, e.status ?? 400, e.message); throw e; }
  const { params, stream: wantStream } = parsed;

  const cap = systemCapacity(system);
  const slot = admit(user, req, res, cap);
  if (slot.error) { recordRequest(user, { ...base, status: "denied", error: slot.error.message, model: params.model, latency: Date.now() - started }); return apiError(res, slot.error.status, slot.error.message); }
  try { await handle(); } finally { slot.release(); }

  async function handle() {
    const deny = (status, message, event = null) => {
      const id = recordRequest(user, { ...base, status: "denied", error: message, model: params.model, latency: Date.now() - started });
      if (event) flushFindings(user, id, [event], runId);
      res.setHeader("x-platform-request-id", id);
      return apiError(res, status, message);
    };

    let ctx;
    try { ctx = resolve(user, { deployment: params.model, dataLevel: system.classification }); }
    catch (e) {
      if (!(e instanceof PolicyError)) throw e;
      return deny(e.message === "Unknown model." ? 404 : e.status, e.message === "Unknown model." ? `model: ${params.model}` : e.message,
        e.kind === "classification" ? { kind: "classification", severity: "warning", gate: "policy", action: "block", detail: { reason: e.message } } : null);
    }
    let { model } = ctx;
    const settings = optimizerSettings();

    // A run that has spent its allowance stops here, whatever the framework's own loop decides.
    const runSpent = db.prepare("SELECT COALESCE(SUM(cost_usd),0) AS s FROM requests WHERE system_id = ? AND run_id = ?").get(system.id, runId).s;
    if (runSpent >= cap.maxRunUsd) {
      return deny(429, `This run has reached its cost limit ($${cap.maxRunUsd}). Start a new run, or ask an administrator to raise the limit for this system.`,
        { kind: "run_limit", severity: "info", gate: "run_cost", action: "block", detail: { limitUsd: cap.maxRunUsd } });
    }

    // Near a budget limit, a system that opted in is moved to the model's cheaper fallback (same grants and classification rules).
    let routedFrom = null;
    if (system.model_fallback && settings.budgetFallbackPct > 0) {
      const st = budgetStatus(user);
      if (st.ratio != null && st.ratio >= settings.budgetFallbackPct / 100) {
        const fb = fallbackFor(user, model, { dataLevel: system.classification });
        if (fb) { routedFrom = model; model = fb; }
      }
    }
    params.model = model.deployment;

    const policy = effectivePolicy(user);
    const findings = gateInput(params, policy);
    if (findings.some((f) => f.action === "block")) {
      return deny(422, `Request blocked by data-loss prevention policy: it contains ${describeFindings(findings)}.`, dlpEvent("input", findings));
    }
    const pending = findings.length ? [dlpEvent("input", findings)] : [];

    // ---- token savings that are decided before the call
    const meter = new Meter(model, routedFrom);
    const notes = routedFrom ? ["model-fallback"] : [];
    if (system.context_trim) { // the system's owner opted in: old tool results are dropped once the conversation is large
      const t = trimContext(params.messages, settings);
      if (t.removedTokens) { meter.trimmed(t.removedTokens); notes.push("context-trim"); }
    }
    let cacheKey = null, fromCache = false, final = null;
    if (cacheEligible(params, settings)) {
      cacheKey = responseCacheKey({ departmentId: user.department_id, policy, params });
      const hit = responseCacheGet(cacheKey);
      if (hit) {
        fromCache = true;
        final = { id: `msg_cache_${runId.slice(0, 12)}`, type: "message", role: "assistant", model: model.deployment, content: [{ type: "text", text: hit.text }], stop_reason: "end_turn", stop_sequence: null, usage: { input_tokens: 0, output_tokens: 0 } };
        meter.responseCache = usageCost(model, { input_tokens: hit.inputTokens, output_tokens: hit.outputTokens });
        notes.push("response-cache-hit");
      }
    }
    const allowed = affordableOutput(model, estTokens(JSON.stringify(params.messages).length + JSON.stringify(params.system ?? "").length), budgetStatus(user).remaining);
    if (allowed < params.max_tokens) { meter.clamped = params.max_tokens; params.max_tokens = allowed; notes.push("max-tokens-clamp"); }
    if (notes.length) res.setHeader("x-platform-optimizations", notes.join(","));

    let status = "ok", errMsg = null, headersSent = false, aborted = false;
    const buffered = wantStream && policy.bufferOutput;
    const heldEvents = [];
    const sse = (ev) => res.write(`event: ${ev.type}\ndata: ${JSON.stringify(ev)}\n\n`);
    const startSse = () => { if (!headersSent) { headersSent = true; res.writeHead(200, { "Content-Type": "text/event-stream", "Cache-Control": "no-cache, no-transform", Connection: "keep-alive", "X-Accel-Buffering": "no", "x-platform-run-id": runId }); } };

    if (!fromCache) {
      let s;
      try {
        res.on("close", () => { if (!res.writableEnded) { aborted = true; s?.abort(); } });
        final = await callModel(addCacheBreakpoints(params, settings), {
          register: (st) => { s = st; },
          ...(wantStream ? { onStreamEvent: (ev) => { if (buffered) heldEvents.push(ev); else { startSse(); sse(ev); } } } : {}),
        });
        meter.add(final.usage ?? {});
      } catch (e) {
        status = "error"; errMsg = aborted ? "aborted by client" : describeError(e);
      }
    }

    // ---- output gate: buffered responses (non-streaming, or streaming with bufferOutput) can be redacted or withheld
    let replacement = null, clean = true;
    if (final) {
      const texts = final.content.filter((b) => b.type === "text");
      const enforce = !wantStream || buffered || fromCache;
      const effective = enforce ? policy : Object.fromEntries(Object.entries(policy).map(([k, x]) => [k, typeof x === "string" ? (x === "off" ? "off" : "flag") : x]));
      const results = texts.map((b) => scan(b.text, effective));
      const all = results.flatMap((r) => r.findings);
      if (all.length) { pending.push(dlpEvent(enforce ? "output" : "output_streamed", all)); clean = false; }
      if (enforce && results.some((r) => r.blocked)) { status = "error"; errMsg = "Response withheld by data-loss prevention policy"; final = null; }
      else if (enforce && results.some((r) => r.changed)) {
        let i = 0;
        replacement = { ...final, content: final.content.map((b) => (b.type === "text" ? { ...b, text: results[i++].text } : b)) };
      }
    }
    if (status === "ok" && !fromCache && cacheKey && clean && final?.stop_reason === "end_turn" && final.content.every((b) => b.type === "text")) {
      responseCachePut(cacheKey, { departmentId: user.department_id, model: model.deployment, text: final.content.map((b) => b.text).join(""), inTok: meter.input, outTok: meter.output, ttlMinutes: settings.responseCacheTtlMinutes });
    }

    if (aborted && meter.calls === 0) meter.add({ input_tokens: Math.ceil(JSON.stringify(params.messages).length / 4) }); // usage only arrives with the final message
    const requestId = recordRequest(user, {
      ...base, status, error: errMsg, model: model.deployment, inTok: meter.input, outTok: meter.output, cost: meter.cost, latency: Date.now() - started,
      cacheRead: meter.cacheRead, cacheWrite: meter.cacheWrite, saved: meter.saved, savings: meter.savings(), routedFrom: routedFrom?.deployment ?? null, steps: meter.calls, cacheHit: fromCache,
    });
    flushFindings(user, requestId, pending, runId);
    if (!res.headersSent) res.setHeader("x-platform-request-id", requestId);

    if (status !== "ok") {
      if (aborted) return res.end();
      if (headersSent) { sse({ type: "error", error: { type: "api_error", message: errMsg } }); return res.end(); }
      return apiError(res, errMsg.startsWith("Response withheld") ? 403 : 502, errMsg);
    }
    if (!wantStream) return res.json(replacement ?? final);
    if (fromCache) { startSse(); for (const ev of synthesizeEvents(replacement ?? final)) sse(ev); }
    else if (buffered) { startSse(); for (const ev of replacement ? synthesizeEvents(replacement) : heldEvents) sse(ev); }
    res.end();
  }
}
