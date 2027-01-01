// End-to-end tests for token savings and agent capacity, run against the mock model:
// prompt caching, tool-result caps and context trimming, budget-aware fallback model, the optional response cache,
// and agents running at full capacity inside their guardrails (steps, cost, time, parallel tools, loops, auto-continue).
//   Run: npm run test:optimizer
import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { DatabaseSync } from "node:sqlite";
import { boot, Session, cleanup, reporter } from "./harness.mjs";

const PORT = 3981, MCP = 3982, PORT_REJECT = 3985, BASE = `http://127.0.0.1:${PORT}`;
const DIR = fs.mkdtempSync(path.join(os.tmpdir(), "aip-opt-"));
const DB = path.join(DIR, "platform.db");
const PW = (n) => `Granite-${crypto.createHash("sha1").update(n).digest("hex").slice(0, 8)}-Harbor-4729`; // must not contain the username
const ADMIN_PW = "Granite-Harbor-4729";
const rep = reporter();
const ok = rep.ok;

let opus, sonnet;
const sess = () => new Session(BASE);
const made = (r, status = 201) => { assert.equal(r.status, status, `expected ${status}, got ${r.status}: ${r.text}`); return r.json; };
const rows = (sql, ...args) => { const d = new DatabaseSync(DB); d.exec("PRAGMA busy_timeout = 5000"); try { return d.prepare(sql).all(...args); } finally { d.close(); } };
const exec = (sql) => { const d = new DatabaseSync(DB); d.exec("PRAGMA busy_timeout = 5000"); try { d.exec(sql); } finally { d.close(); } };
const ev = (r, name) => r.events.filter((e) => e.event === name).map((e) => e.data);
const doneOf = (r) => ev(r, "done")[0];
const notices = (r) => ev(r, "notice").map((n) => n.text);
const say = (content) => ({ modelId: opus.id, messages: [{ role: "user", content }] }); // modelId is ignored when an agentId is given
const nonce = () => crypto.randomBytes(6).toString("hex");
const longPrompt = () => `You are a careful analyst. ${nonce()} ` + "Always cite the figures you rely on and state your assumptions clearly. ".repeat(110); // about 8,000 characters

async function v1(key, body, { headers = {}, method = "POST", path: p = "/v1/messages" } = {}) {
  const res = await fetch(BASE + p, { method, headers: { "content-type": "application/json", "x-api-key": key, ...headers }, body: method === "GET" ? undefined : JSON.stringify(body) });
  const text = await res.text();
  let json; try { json = JSON.parse(text); } catch { json = null; }
  return { status: res.status, json, text, headers: res.headers };
}
const api = (over = {}) => ({ model: "claude-opus-5-5", max_tokens: 100, messages: [{ role: "user", content: "hi" }], ...over });

try {
  await boot("mcp", ["demo-mcp-server.js"], { DEMO_MCP_PORT: MCP, DEMO_MCP_BIG: "1", DEMO_MCP_SLOW: "1" }, "Demo MCP server");
  const env = {
    PORT, MOCK_LLM: "1", DB_FILE: DB, ADMIN_PASSWORD: ADMIN_PW, ANTHROPIC_FOUNDRY_API_KEY: "", RATE_LIMIT_PER_MIN: "600",
    LOGIN_RATE_LIMIT_PER_MIN_PER_IP: "600", PLATFORM_MASTER_KEY: `test:${crypto.randomBytes(32).toString("base64")}`,
  };
  await boot("platform", ["server.js"], env, "AI platform running");

  const admin = sess();
  assert.equal((await admin.login("admin", ADMIN_PW)).status, 200);
  const models = (await admin.get("/api/admin/models")).json;
  opus = models.find((m) => m.deployment === "claude-opus-5-5"); sonnet = models.find((m) => m.deployment === "claude-sonnet-5-5");
  assert.ok(opus && sonnet && sonnet.inputPrice + sonnet.outputPrice < opus.inputPrice + opus.outputPrice);

  const mcp = made(await admin.post("/api/mcp/servers", { name: "Calc", url: `http://127.0.0.1:${MCP}/mcp` }));
  made(await admin.post(`/api/admin/mcp/versions/${mcp.versionId}/decision`, { decision: "approve" }), 200);

  /** A department with a team, the models and the tool server, and one login per role asked for. */
  async function department(name, { budget, clearance = "internal", modelIds = [opus.id, sonnet.id], serverIds = [mcp.serverId], users = {} } = {}) {
    const dept = made(await admin.post("/api/admin/departments", { name, maxClassification: clearance, ...(budget ? { monthlyBudgetUsd: budget } : {}) })).id;
    made(await admin.patch(`/api/admin/departments/${dept}`, { modelIds, serverIds }), 200);
    const team = made(await admin.post("/api/admin/teams", { name: `${name}Team`, departmentId: dept })).id;
    made(await admin.patch(`/api/admin/teams/${team}`, { modelIds, serverIds }), 200);
    const out = { dept, team };
    for (const [key, spec] of Object.entries(users)) {
      const username = `${name.toLowerCase()}_${key}`;
      made(await admin.post("/api/admin/users", { username, password: PW(username), role: spec.role ?? "user", teamId: team, ...(spec.budget ? { monthlyBudgetUsd: spec.budget } : {}) }));
      out[key] = sess();
      assert.equal((await out[key].login(username, PW(username))).status, 200);
    }
    return out;
  }
  const eng = await department("Eng", { users: { admin: { role: "dept_admin" }, builder: { role: "builder" }, user: { role: "user" }, clamp: { budget: 0.02 } } });
  const granted = [];
  async function agent(name, { prompt = "You are a helpful assistant.", limits, by = eng.admin, team = eng } = {}) {
    const r = made(await by.post("/api/agents", { name: `${name}-${nonce()}`, description: "d", systemPrompt: prompt, modelId: opus.id, serverIds: [mcp.serverId], ...(limits ? { limits } : {}) }));
    granted.push(r.id);
    made(await team.admin.patch(`/api/admin/teams/${team.team}`, { agentIds: granted }), 200);
    return r.id;
  }
  const setOpt = async (settings) => made(await admin.put("/api/admin/optimizer", { settings }), 200);
  const requestsOf = async (q = "") => (await admin.get(`/api/admin/requests?limit=500${q}`)).json;
  const lastRequest = async () => (await requestsOf())[0];

  // ================================================================================ prompt caching
  console.log("prompt caching");
  const cacher = await agent("Cacher", { prompt: longPrompt() });
  const c1 = await eng.user.chat({ agentId: cacher, ...say("first question") });
  const c2 = await eng.user.chat({ agentId: cacher, ...say("second question") });
  // an agent's request is tools + system prompt + conversation: the mock reports cache writes on first sight of a prefix, reads afterwards
  assert.equal(c1.status, 200); assert.equal(c2.status, 200);
  const d1 = doneOf(c1).usage, d2 = doneOf(c2).usage;
  assert.ok(d1.cacheReadTokens === 0 || d1.steps === 2, "a fresh prefix is written, not read");
  assert.ok(d2.cacheReadTokens >= 900, `second request reads the cache (got ${d2.cacheReadTokens})`);
  assert.ok(d2.costUsd < d1.costUsd, `cached request is cheaper (${d2.costUsd} vs ${d1.costUsd})`);
  assert.ok(d2.savedUsd > 0, "savings are reported to the person");
  const row = await lastRequest();
  assert.ok(row.cache_read_tokens >= 900 && row.saved_usd > 0 && row.cache_write_tokens === 0);
  ok("a long agent prompt is cached automatically: later requests read it at a tenth of the price, and the saving is recorded");

  const short = await eng.user.chat({ ...say("params: x") });
  assert.equal(JSON.parse(short.text).cacheBreakpoints, 0);
  const long = await eng.user.chat({ agentId: cacher, ...say("params: x") });
  assert.ok(JSON.parse(long.text).cacheBreakpoints >= 2);
  ok("short requests are sent without cache markers; long ones get them on the tools, the prompt and the conversation");

  // ================================================================================ tool results and context
  console.log("tool results and context");
  const reporter_ = await agent("Reporter");
  const big = await eng.user.chat({ agentId: reporter_, ...say("ctx:3") });
  const max = Number(/max=(\d+)/.exec(big.text)[1]);
  assert.ok(max > 19_000 && max < 21_000, `a 100,000-character tool result reaches the model capped (${max})`);
  assert.match(big.text, /cleared=0/);
  await setOpt({ contextSoftTokens: 5000, keepRecentToolTurns: 2 });
  const trimmed = await eng.user.chat({ agentId: reporter_, ...say("ctx:5") });
  assert.match(trimmed.text, /cleared=3/, trimmed.text);
  const tr = await lastRequest();
  assert.equal(tr.steps, 6); assert.equal(tr.tool_calls, 5);
  assert.ok(JSON.parse(tr.savings).contextTrim > 0, "the estimate of what trimming saved is recorded");
  await setOpt({ contextTrim: false });
  const untrimmed = await eng.user.chat({ agentId: reporter_, ...say("ctx:5") });
  assert.match(untrimmed.text, /cleared=0/);
  await setOpt({ contextTrim: true, contextSoftTokens: 60000, keepRecentToolTurns: 3 });
  ok("oversized tool results are capped; in a long run only old tool results are dropped (the last ones stay), and it can be switched off");

  // ================================================================================ agents at full capacity
  console.log("agent capacity");
  const std = await agent("Standard");
  const t0 = Date.now();
  const marathon10 = await eng.user.chat({ agentId: std, ...say("steps:10") });
  assert.match(marathon10.text, /done after 10 steps/);
  assert.ok(!notices(marathon10).some((n) => /limit/i.test(n)));
  assert.equal((await lastRequest()).tool_calls, 10);
  ok("an ordinary agent runs ten tool steps in one request (the old ceiling was six)");

  const short3 = await agent("Short", { limits: { maxSteps: 3 }, by: eng.builder });
  // a builder's agent needs approval before anyone else can use it
  const pending = (await eng.builder.get("/api/agents")).json.find((a) => a.id === short3);
  assert.equal(pending.status, "pending");
  made(await eng.admin.post(`/api/admin/agents/${short3}/decision`, { decision: "approve" }), 200);
  const limited = await eng.user.chat({ agentId: short3, ...say("steps:10") });
  assert.ok(notices(limited).some((n) => /step limit.*\(3\)/.test(n)), JSON.stringify(notices(limited)));
  const lr = await lastRequest();
  assert.equal(lr.steps, 3); assert.equal(lr.tool_calls, 3); assert.equal(lr.error, "step limit reached"); assert.equal(lr.status, "ok");
  ok("an agent's own step limit stops the run with a clear notice, and the request records why");

  const marathon = await agent("Marathon", { limits: { maxSteps: 100 } });
  const full = await eng.user.chat({ agentId: marathon, ...say("steps:40") });
  assert.match(full.text, /done after 40 steps/);
  const fr = await lastRequest();
  assert.equal(fr.tool_calls, 40); assert.equal(fr.steps, 41); assert.equal(fr.error, null);
  ok("a department admin can give an agent 100 steps, and it uses all the ones it needs");

  // who may set what
  assert.equal((await eng.builder.post("/api/agents", { name: `B1-${nonce()}`, description: "d", systemPrompt: "p", modelId: opus.id, serverIds: [], limits: { maxSteps: 26 } })).status, 400);
  assert.match((await eng.builder.post("/api/agents", { name: `B2-${nonce()}`, description: "d", systemPrompt: "p", modelId: opus.id, serverIds: [], limits: { maxSteps: 26 } })).json.error, /department or platform admin/);
  made(await eng.builder.post("/api/agents", { name: `B3-${nonce()}`, description: "d", systemPrompt: "p", modelId: opus.id, serverIds: [], limits: { maxSteps: 25, maxRunUsd: 1, maxSeconds: 300 } }));
  assert.equal((await eng.admin.post("/api/agents", { name: `A1-${nonce()}`, description: "d", systemPrompt: "p", modelId: opus.id, serverIds: [], limits: { maxSteps: 101 } })).status, 400);
  assert.equal((await eng.admin.post("/api/agents", { name: `A2-${nonce()}`, description: "d", systemPrompt: "p", modelId: opus.id, serverIds: [], limits: { maxSteps: 2.5 } })).status, 400);
  assert.equal((await eng.admin.post("/api/agents", { name: `A3-${nonce()}`, description: "d", systemPrompt: "p", modelId: opus.id, serverIds: [], limits: { maxRunUsd: 11 } })).status, 400);
  const bAgent = made(await eng.builder.post("/api/agents", { name: `B4-${nonce()}`, description: "d", systemPrompt: "p", modelId: opus.id, serverIds: [] }));
  made(await eng.admin.patch(`/api/agents/${bAgent.id}`, { limits: { maxSteps: 60 } }), 200);
  made(await eng.builder.patch(`/api/agents/${bAgent.id}`, { description: "edited by the owner" }), 200);
  const kept = (await eng.builder.get("/api/agents")).json.find((a) => a.id === bAgent.id);
  assert.equal(kept.limits.maxSteps, 60); assert.equal(kept.effectiveLimits.maxSteps, 60);
  assert.equal((await eng.builder.patch(`/api/agents/${bAgent.id}`, { limits: { maxSteps: 70 } })).status, 400);
  made(await eng.builder.patch(`/api/agents/${bAgent.id}`, { limits: { maxSteps: 10 } }), 200);
  const cp = (await eng.builder.get("/api/capacity")).json;
  assert.equal(cp.agents.maxSteps.default, 25); assert.equal(cp.agents.maxSteps.max, 100); assert.equal(cp.canRaiseAbove, "default");
  assert.equal((await eng.admin.get("/api/capacity")).json.canRaiseAbove, "ceiling");
  assert.equal((await eng.user.get("/api/capacity")).status, 403);
  const hist = (await eng.builder.get(`/api/agents/${bAgent.id}/versions`)).json;
  assert.ok(hist.some((h) => h.limits?.maxSteps === 60), "limits are part of an agent's history");
  ok("builders can set limits up to the default, admins up to the platform ceiling, nobody beyond; an admin-raised limit survives the owner's edits");

  const cheap = await agent("Frugal", { limits: { maxRunUsd: 0.02 } });
  const frugal = await eng.user.chat({ agentId: cheap, ...say("steps:10") });
  assert.ok(notices(frugal).some((n) => /cost limit/.test(n)), JSON.stringify(notices(frugal)));
  const fg = await lastRequest();
  assert.equal(fg.steps, 2); assert.equal(fg.error, "run cost limit reached");
  ok("a run stops when it has spent its own allowance, before the monthly budget is touched");

  const looper = await eng.user.chat({ agentId: std, ...say("same:") });
  assert.ok(notices(looper).some((n) => /repeating the same tool call/.test(n)), JSON.stringify(notices(looper)));
  assert.equal((await lastRequest()).error, "repeated tool call");
  const loops = (await admin.get("/api/admin/security-events?kind=agent_loop")).json;
  assert.ok(loops.some((e) => e.action === "nudge") && loops.some((e) => e.action === "halt"));
  ok("an agent stuck repeating one call is nudged, then stopped, and both are logged");

  const started = Date.now();
  const par = await eng.user.chat({ agentId: std, ...say("parallel:3") });
  const parMs = Date.now() - started;
  assert.match(par.text, /results=3/);
  assert.ok(parMs < 1900, `three 700 ms tool calls ran side by side (${parMs} ms; one after another would take over 2100)`);
  assert.equal((await lastRequest()).tool_calls, 3);
  ok("several tool calls from one model turn run in parallel");

  const cont = await eng.user.chat({ agentId: std, ...say("long:") });
  assert.equal(cont.text, "PART1-begin PART2-end");
  assert.equal((await lastRequest()).steps, 2);
  const plain = await eng.user.chat({ ...say("long:") });
  assert.equal(plain.text, "PART1-begin "); assert.ok(notices(plain).some((n) => /cut off/.test(n)));
  ok("an agent's answer that hits the output limit is finished automatically; a plain chat is told it was cut off");

  const quick = await agent("Quick", { limits: { maxSeconds: 1 } });
  const tStart = Date.now();
  const timed = await eng.user.chat({ agentId: quick, ...say("sleep:4000") });
  const timedMs = Date.now() - tStart;
  assert.ok(timedMs < 3000, `stopped at the limit, not after the slow call (${timedMs} ms)`);
  assert.ok(notices(timed).some((n) => /time limit/.test(n)), JSON.stringify(notices(timed)));
  assert.equal((await lastRequest()).error, "time limit reached");
  ok("a run that exceeds its time limit is stopped in time");

  // ================================================================================ budget-aware fallback model
  console.log("budget fallback");
  made(await admin.patch(`/api/admin/models/${opus.id}`, { fallbackModelId: sonnet.id }), 200);
  assert.equal((await admin.patch(`/api/admin/models/${opus.id}`, { fallbackModelId: opus.id })).status, 400);
  assert.match((await admin.patch(`/api/admin/models/${sonnet.id}`, { fallbackModelId: opus.id })).json.error, /cheaper/);
  assert.equal((await admin.get("/api/admin/models")).json.find((m) => m.id === opus.id).fallbackModelId, sonnet.id);
  const thrifty = await department("Thrifty", { budget: 0.1, users: { user: {} } });
  const seq = [];
  for (let i = 0; i < 12; i++) {
    const r = await thrifty.user.chat({ modelId: opus.id, ...say(`hello ${i}`) });
    if (r.status !== 200) { seq.push({ status: r.status, error: r.error }); break; }
    seq.push({ model: doneOf(r).model, notice: notices(r).some((n) => /instead of/.test(n)) });
  }
  assert.deepEqual(seq.slice(0, 6).map((s) => s.model), Array(6).fill("claude-opus-5-5"));
  assert.ok(seq.slice(6, 9).every((s) => s.model === "claude-sonnet-5-5" && s.notice), JSON.stringify(seq));
  assert.equal(seq[9].status, 429); assert.match(seq[9].error, /budget/);
  const fbRow = (await requestsOf("&username=thrifty_user")).find((r) => r.routed_from);
  assert.equal(fbRow.routed_from, "claude-opus-5-5"); assert.equal(fbRow.model, "claude-sonnet-5-5");
  assert.ok(Math.abs(JSON.parse(fbRow.savings).fallback - 0.007) < 1e-6 && fbRow.saved_usd > 0);
  ok("at 80% of a budget the request moves to the cheaper model, with a notice and a recorded saving; at 100% it is refused as before");

  const strict = await department("Strict", { budget: 0.1, modelIds: [opus.id], users: { user: {} } });
  const strictSeq = [];
  for (let i = 0; i < 12; i++) { const r = await strict.user.chat({ modelId: opus.id, ...say(`hello ${i}`) }); if (r.status !== 200) { strictSeq.push(r.status); break; } strictSeq.push(doneOf(r).model); }
  assert.deepEqual(strictSeq, [...Array(8).fill("claude-opus-5-5"), 429]);
  ok("a fallback the caller's department has not been granted is never used");

  made(await admin.patch(`/api/admin/models/${opus.id}`, { maxClassification: "confidential" }), 200);
  const vault = made(await admin.post("/api/mcp/servers", { name: "Ledger", url: `http://127.0.0.1:${MCP}/mcp`, classification: "confidential" }));
  made(await admin.post(`/api/admin/mcp/versions/${vault.versionId}/decision`, { decision: "approve" }), 200);
  const conf = await department("Conf", { budget: 0.1, clearance: "confidential", serverIds: [vault.serverId], users: { user: {} } });
  const confAgent = made(await admin.post("/api/agents", { name: `ConfAgent-${nonce()}`, description: "d", systemPrompt: "p", modelId: opus.id, serverIds: [vault.serverId] })).id;
  made(await admin.patch(`/api/admin/teams/${conf.team}`, { agentIds: [confAgent] }), 200);
  const confModels = [];
  for (let i = 0; i < 4; i++) { const r = await conf.user.chat({ agentId: confAgent, ...say(`q${i}`) }); assert.equal(r.status, 200, r.error); confModels.push(doneOf(r).model); }
  assert.deepEqual(confModels, Array(4).fill("claude-opus-5-5"));
  assert.equal((await requestsOf("&username=conf_user")).filter((r) => r.routed_from).length, 0);
  ok("a fallback model approved for less sensitive data is never used with confidential tool data");

  // ================================================================================ output budget
  const clampA = await eng.clamp.chat({ ...say("params: x") });
  const allowed = JSON.parse(clampA.text).maxTokens;
  assert.ok(allowed >= 256 && allowed < 1000, `a $0.02 budget cannot buy 8000 output tokens (asked for ${allowed})`);
  assert.equal(JSON.parse((await eng.user.chat({ ...say("params: x") })).text).maxTokens, 8000);
  assert.equal(JSON.parse((await requestsOf("&username=eng_clamp"))[0].savings ?? "{}").outputClampedFrom, 8000);
  ok("a request never asks for more output than the remaining budget could pay for");

  // ================================================================================ response cache
  console.log("response cache");
  const a1 = await eng.user.chat({ ...say("count: a") }), a2 = await eng.user.chat({ ...say("count: a") });
  assert.notEqual(a1.text, a2.text);
  assert.equal(doneOf(a2).cached, false);
  assert.equal((await admin.get("/api/admin/optimizer")).json.settings.responseCache, false);
  ok("the response cache is off until an administrator turns it on");

  assert.equal((await eng.admin.get("/api/admin/optimizer")).status, 403);
  assert.equal((await eng.admin.put("/api/admin/optimizer", { settings: { responseCache: true } })).status, 403);
  assert.equal((await eng.admin.post("/api/admin/optimizer/cache/purge")).status, 403);
  for (const bad of [{ responseCache: "yes" }, { budgetFallbackPct: 100 }, { nonsense: 1 }, {}]) assert.equal((await admin.put("/api/admin/optimizer", { settings: bad })).status, 400, JSON.stringify(bad));
  await setOpt({ responseCache: true });
  assert.ok((await admin.get("/api/admin/events?limit=20")).json.some((e) => e.action === "optimizer.update"));

  const m1 = await eng.user.chat({ ...say("count: b") }), m2 = await eng.user.chat({ ...say("count: b") });
  assert.equal(m1.text, m2.text, "an identical request is answered from the cache");
  assert.equal(doneOf(m2).cached, true); assert.equal(doneOf(m2).usage.costUsd, 0); assert.ok(doneOf(m2).usage.savedUsd > 0);
  const hit = await lastRequest();
  assert.equal(hit.cache_hit, 1); assert.equal(hit.cost_usd, 0); assert.equal(hit.input_tokens, 0); assert.ok(hit.saved_usd > 0);
  assert.ok(!rows("SELECT blob FROM response_cache").some((r) => r.blob.includes("count=")), "answers are stored encrypted");
  const other = await department("Other", { users: { user: {} } });
  const o1 = await other.user.chat({ ...say("count: b") });
  assert.notEqual(o1.text, m1.text, "another department never receives this department's cached answer");
  const w1 = await eng.user.chat({ agentId: std, ...say("count: c") }), w2 = await eng.user.chat({ agentId: std, ...say("count: c") });
  assert.notEqual(w1.text, w2.text, "requests that can use tools are never cached");
  const before = rows("SELECT COUNT(*) AS n FROM response_cache")[0].n;
  await eng.user.chat({ ...say("leak: again") });
  assert.equal(rows("SELECT COUNT(*) AS n FROM response_cache")[0].n, before, "an answer the output gate flagged is never cached");
  exec("UPDATE response_cache SET expires_at = '2000-01-01T00:00:00.000Z'");
  const e2 = await eng.user.chat({ ...say("count: b") });
  assert.notEqual(e2.text, m1.text, "an expired answer is not served");
  ok("identical tool-less requests are served from a sealed, expiring, per-department cache that never stores flagged output");

  const s = (await admin.get("/api/admin/savings?days=30")).json;
  assert.ok(s.totals.responseCacheHits >= 1 && s.totals.responseCacheUsd > 0 && s.totals.promptCacheUsd > 0 && s.totals.fallbackUsd > 0 && s.totals.contextTrimUsd > 0);
  assert.ok(s.totals.savedUsd > 0 && s.totals.cacheHitRate > 0 && Math.abs(s.totals.withoutOptimisationsUsd - (s.totals.costUsd + s.totals.savedUsd)) < 1e-6);
  assert.ok(s.byDay.length >= 1 && s.byAgent.length >= 1);
  const engView = (await eng.admin.get("/api/admin/savings")).json;
  const ownRequests = (await eng.admin.get("/api/admin/requests?limit=500")).json.filter((r) => r.status === "ok").length;
  assert.equal(engView.totals.requests, ownRequests, "a department admin sees only their department");
  assert.ok(engView.totals.requests < s.totals.requests);
  assert.equal((await eng.user.get("/api/admin/savings")).status, 403);
  ok("the savings report adds up, and is scoped to the caller's department");

  const purged = made(await admin.put("/api/admin/optimizer", { settings: { responseCache: false } }), 200);
  assert.ok(purged.purgedCachedAnswers >= 1); assert.equal(rows("SELECT COUNT(*) AS n FROM response_cache")[0].n, 0);
  await setOpt({ responseCache: true });
  await eng.user.chat({ ...say("count: z") });
  assert.equal(made(await admin.post("/api/admin/optimizer/cache/purge"), 200).purged, 1);
  await setOpt({ responseCache: false });
  ok("turning the cache off (or purging it) deletes every stored answer");

  // ================================================================================ compatible API
  console.log("compatible API");
  async function system(name, { by = admin, team, budget, capacity } = {}) {
    const sys = made(await by.post("/api/systems", { name: `${name}-${nonce()}`, framework: "langgraph", teamId: team, description: "d", classification: "internal", ...(budget ? { monthlyBudgetUsd: budget } : {}) }));
    if (sys.status === "pending") made(await eng.admin.post(`/api/systems/${sys.id}/decision`, { decision: "approve" }), 200);
    const key = made(await by.post(`/api/systems/${sys.id}/keys`, { name: "k" })).key;
    if (capacity) made(await admin.patch(`/api/systems/${sys.id}`, { capacity }), 200);
    return { id: sys.id, key };
  }
  const sA = await system("Caching", { by: eng.builder, team: eng.team });
  // two calls with the SAME long system prompt
  const lastSystemPrompt = longPrompt();
  const p1 = await v1(sA.key, api({ system: lastSystemPrompt, messages: [{ role: "user", content: "first" }] }));
  const p2 = await v1(sA.key, api({ system: lastSystemPrompt, messages: [{ role: "user", content: "second" }] }));
  assert.equal(p1.status, 200); assert.equal(p2.status, 200);
  assert.ok(p1.json.usage.cache_creation_input_tokens > 0); assert.ok(p2.json.usage.cache_read_input_tokens >= 900);
  const pr = (await requestsOf("&username=" + encodeURIComponent((await eng.admin.get("/api/systems")).json.find((x) => x.id === sA.id).serviceAccount)))[0];
  assert.ok(pr.cache_read_tokens >= 900 && pr.saved_usd > 0 && pr.input_tokens === 1000, "the request is recorded with true token counts and price");
  const plainApi = await v1(sA.key, api());
  assert.equal(plainApi.json.usage.cache_read_input_tokens, undefined); assert.equal(plainApi.headers.get("x-platform-optimizations"), null);
  ok("agent frameworks get prompt caching too, priced and recorded accurately");

  const sB = await system("Limits", { by: eng.builder, team: eng.team });
  assert.equal((await eng.builder.patch(`/api/systems/${sB.id}`, { capacity: { ratePerMin: 2 } })).status, 403);
  assert.equal((await eng.admin.patch(`/api/systems/${sB.id}`, { capacity: { ratePerMin: 100000 } })).status, 400);
  assert.equal((await eng.admin.patch(`/api/systems/${sB.id}`, { capacity: { maxRunUsd: 11 } })).status, 400);
  assert.equal((await eng.admin.patch(`/api/systems/${sB.id}`, { capacity: { contextTrim: "yes" } })).status, 400);
  made(await eng.admin.patch(`/api/systems/${sB.id}`, { capacity: { ratePerMin: 2, maxRunUsd: 0.02 } }), 200);
  const view = (await eng.admin.get(`/api/systems/${sB.id}`)).json.capacity;
  assert.equal(view.ratePerMin, 2); assert.equal(view.effective.ratePerMin, 2); assert.equal(view.ceilings.maxRunUsd, 10);
  const run = { "x-platform-run-id": "run-A" };
  assert.equal((await v1(sB.key, api(), { headers: run })).status, 200);
  assert.equal((await v1(sB.key, api(), { headers: run })).status, 200);
  const limited429 = await v1(sB.key, api(), { headers: run });
  assert.equal(limited429.status, 429); assert.match(limited429.json.error.message, /2 requests\/minute/);
  ok("a system's request rate is its own to configure inside the platform ceiling, and only admins can change it");

  made(await eng.admin.patch(`/api/systems/${sB.id}`, { capacity: { ratePerMin: null } }), 200);
  await new Promise((r) => setTimeout(r, 1300)); // the rate bucket refills at the new, higher rate
  const third = await v1(sB.key, api(), { headers: run });
  assert.equal(third.status, 429); assert.match(third.json.error.message, /cost limit/);
  assert.equal((await v1(sB.key, api(), { headers: { "x-platform-run-id": "run-B" } })).status, 200);
  ok("a run that has spent its allowance is refused, whatever the agent framework decides; other runs are unaffected");

  made(await admin.put("/api/admin/optimizer", { settings: { responseCache: true } }), 200);
  const sC = await system("Cache", { by: eng.builder, team: eng.team });
  const r1 = await v1(sC.key, api({ messages: [{ role: "user", content: "count: api" }] })), r2 = await v1(sC.key, api({ messages: [{ role: "user", content: "count: api" }] }));
  assert.equal(r1.json.content[0].text, r2.json.content[0].text);
  assert.equal(r2.headers.get("x-platform-optimizations"), "response-cache-hit"); assert.deepEqual([r2.json.usage.input_tokens, r2.json.usage.output_tokens], [0, 0]);
  assert.equal((await requestsOf(`&username=${(await eng.admin.get("/api/systems")).json.find((x) => x.id === sC.id).serviceAccount}`))[0].cache_hit, 1);
  const streamRes = await fetch(BASE + "/v1/messages", { method: "POST", headers: { "content-type": "application/json", "x-api-key": sC.key }, body: JSON.stringify(api({ stream: true, messages: [{ role: "user", content: "count: api" }] })) });
  const streamText = await streamRes.text();
  assert.ok(streamText.includes("event: message_start") && streamText.includes(r1.json.content[0].text) && streamText.includes("event: message_stop"));
  const withTools = await v1(sC.key, api({ tools: [{ name: "lookup", description: "d", input_schema: { type: "object" } }], messages: [{ role: "user", content: "count: api" }] }));
  assert.notEqual(withTools.json.content[0].text, r1.json.content[0].text);
  made(await admin.put("/api/admin/optimizer", { settings: { responseCache: false } }), 200);
  ok("the response cache works on the compatible API too, including streaming, and never for requests with tools");

  const history = (n) => [{ role: "user", content: "ctx:0" }, ...Array.from({ length: n }, (_, i) => [
    { role: "assistant", content: [{ type: "tool_use", id: `tool_${i}`, name: "lookup", input: {} }] },
    { role: "user", content: [{ type: "tool_result", tool_use_id: `tool_${i}`, content: `result ${i} ` + "word ".repeat(6000) }] },
  ]).flat()];
  await setOpt({ contextSoftTokens: 5000, keepRecentToolTurns: 2 });
  const sD = await system("Trim", { by: eng.builder, team: eng.team });
  const off = await v1(sD.key, api({ messages: history(5) }));
  assert.match(off.json.content[0].text, /cleared=0/); assert.equal(off.headers.get("x-platform-optimizations"), null);
  made(await eng.builder.patch(`/api/systems/${sD.id}`, { capacity: { contextTrim: true } }), 200);
  const on = await v1(sD.key, api({ messages: history(5) }));
  assert.match(on.json.content[0].text, /cleared=3/); assert.equal(on.headers.get("x-platform-optimizations"), "context-trim");
  await setOpt({ contextSoftTokens: 60000, keepRecentToolTurns: 3 });
  ok("a system that opts in has old tool results trimmed from long histories; the others' requests are never rewritten");

  const t2 = await department("Thrifty2", { budget: 0.05, users: {} });
  const t3 = await department("Thrifty3", { budget: 0.05, users: {} });
  const fbSys = await system("Fallback", { team: t2.team, capacity: { modelFallback: true } });
  const noFbSys = await system("NoFallback", { team: t3.team });
  const models2 = [], models3 = [];
  for (let i = 0; i < 6; i++) {
    const a = await v1(fbSys.key, api({ messages: [{ role: "user", content: `q${i}` }] })); models2.push(a.status === 200 ? a.json.model : a.status);
    const b = await v1(noFbSys.key, api({ messages: [{ role: "user", content: `q${i}` }] })); models3.push(b.status === 200 ? b.json.model : b.status);
  }
  assert.deepEqual(models2, ["claude-opus-5-5", "claude-opus-5-5", "claude-opus-5-5", "claude-sonnet-5-5", "claude-sonnet-5-5", 429]);
  assert.deepEqual(models3, ["claude-opus-5-5", "claude-opus-5-5", "claude-opus-5-5", "claude-opus-5-5", 429, 429]);
  ok("near a budget limit only systems that opted in are moved to the cheaper model");

  const sE = await system("Clamp", { team: eng.team, budget: 0.02 });
  const cl = await v1(sE.key, api({ max_tokens: 5000, messages: [{ role: "user", content: "params: x" }] }));
  assert.ok(JSON.parse(cl.json.content[0].text).maxTokens < 1000); assert.equal(cl.headers.get("x-platform-optimizations"), "max-tokens-clamp");
  ok("the compatible API also never asks for more output than the budget can pay for");

  // ================================================================================ integrity
  const verify = (await admin.get("/api/admin/audit/verify")).json;
  assert.equal(verify.ok, true, JSON.stringify(verify));
  const all = await requestsOf();
  assert.ok(all.every((r) => r.saved_usd != null && r.steps != null));
  assert.ok(!JSON.stringify((await admin.get("/api/admin/events?limit=500")).json).includes("word word"));
  ok("the audit chain still verifies, and nothing in it holds prompt or answer text");

  // ================================================================================ a provider that refuses caching
  console.log("provider without prompt caching");
  const DB2 = path.join(DIR, "reject.db");
  await boot("platform-reject", ["server.js"], { ...env, PORT: PORT_REJECT, DB_FILE: DB2, MOCK_REJECT_CACHE: "1" }, "AI platform running");
  const rejectBase = `http://127.0.0.1:${PORT_REJECT}`;
  const ra = new Session(rejectBase);
  assert.equal((await ra.login("admin", ADMIN_PW)).status, 200);
  const rModel = (await ra.get("/api/admin/models")).json[0];
  const rAgent = made(await ra.post("/api/agents", { name: "LongPrompt", description: "d", systemPrompt: longPrompt(), modelId: rModel.id, serverIds: [] }));
  const rr1 = await ra.chat({ agentId: rAgent.id, ...say("hello") });
  assert.equal(rr1.status, 200); assert.ok(doneOf(rr1), JSON.stringify(rr1.events)); assert.equal(doneOf(rr1).usage.cacheReadTokens, 0);
  const rr2 = await ra.chat({ agentId: rAgent.id, ...say("hello again") });
  assert.ok(doneOf(rr2));
  assert.ok((await ra.get("/api/admin/events?limit=50")).json.some((e) => e.action === "optimizer.prompt_cache_unsupported"));
  ok("if the provider rejects caching, the request still succeeds, caching switches itself off, and an event is recorded");

  console.log(`\nAll ${rep.passed} optimizer checks passed.`);
  await cleanup();
  fs.rmSync(DIR, { recursive: true, force: true });
  process.exit(0);
} catch (e) {
  console.error("\nFAILED:", e.stack ?? e.message);
  await cleanup();
  process.exit(1);
}
