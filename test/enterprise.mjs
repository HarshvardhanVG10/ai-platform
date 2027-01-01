// End-to-end tests for the enterprise controls: departments and roles, data classification, encrypted MCP credentials,
// DLP gates, least-privilege tools, four-eyes approval, external agentic systems (compatible API + run tracing),
// account protections and the tamper-evident audit trail.   Run: npm run test:enterprise
import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { DatabaseSync } from "node:sqlite";
import { boot, Session, cleanup, reporter } from "./harness.mjs";

const PORT = 3961, MCP_A = 3962, MCP_B = 3963, BASE = `http://127.0.0.1:${PORT}`;
const DIR = fs.mkdtempSync(path.join(os.tmpdir(), "aip-e2e-"));
const DB = path.join(DIR, "platform.db");
const SECRET_TOKEN = "tok-123-abcXYZ-very-secret";
const AWS = "AKIAIOSFODNN7EXAMPLE";
const PW = { admin: "Granite-Harbor-4729", fin_admin: "Cedar-Lantern-5821", mkt_admin: "Maple-Quartz-7734", fin_user: "Birch-Falcon-2290", mkt_user: "Aspen-Comet-6643", mkt_builder: "Willow-Ember-9157", auditor: "Harbor-Violet-3308", sbx_user: "Spruce-Nimbus-4471" };
const rep = reporter();
const ok = rep.ok;

const sess = () => new Session(BASE);
const made = (r, status = 201) => { assert.equal(r.status, status, `expected ${status}, got ${r.status}: ${r.text}`); return r.json; };
const rows = (sql, ...args) => { const d = new DatabaseSync(DB); d.exec("PRAGMA busy_timeout = 5000"); try { return d.prepare(sql).all(...args); } finally { d.close(); } };
const exec = (sql) => { const d = new DatabaseSync(DB); d.exec("PRAGMA busy_timeout = 5000"); try { d.exec(sql); } finally { d.close(); } };

/** Calls the compatible API. */
async function v1(key, body, { headers = {}, path: p = "/v1/messages", method = "POST" } = {}) {
  const res = await fetch(BASE + p, { method, headers: { "content-type": "application/json", ...(key ? { "x-api-key": key } : {}), ...headers }, body: method === "GET" ? undefined : JSON.stringify(body) });
  const text = await res.text();
  let json; try { json = JSON.parse(text); } catch { json = null; }
  return { status: res.status, json, text, headers: res.headers };
}
const hello = (extra = {}) => ({ model: "claude-opus-5-5", max_tokens: 100, messages: [{ role: "user", content: "hi" }], ...extra });

try {
  await boot("mcp-a", ["demo-mcp-server.js"], { DEMO_MCP_PORT: MCP_A, DEMO_MCP_DESTRUCTIVE: "1", DEMO_MCP_INJECT: "1" }, "Demo MCP server");
  await boot("mcp-b", ["demo-mcp-server.js"], { DEMO_MCP_PORT: MCP_B, DEMO_MCP_TOKEN: SECRET_TOKEN }, "Demo MCP server");
  await boot("platform", ["server.js"], {
    PORT, MOCK_LLM: "1", DB_FILE: DB, ADMIN_PASSWORD: PW.admin, ANTHROPIC_FOUNDRY_API_KEY: "", REQUIRE_FOUR_EYES: "1",
    RATE_LIMIT_PER_MIN: "20", MAX_FAILED_LOGINS: "3", LOGIN_RATE_LIMIT_PER_MIN_PER_IP: "600", PLATFORM_MASTER_KEY: `test:${crypto.randomBytes(32).toString("base64")}`,
  }, "AI platform running");

  const anon = sess(), admin = sess(), finAdmin = sess(), mktAdmin = sess(), finUser = sess(), mktUser = sess(), mktBuilder = sess(), auditor = sess(), sbxUser = sess();
  assert.equal((await admin.login("admin", PW.admin)).status, 200);
  const opus = (await admin.get("/api/admin/models")).json.find((m) => m.deployment === "claude-opus-5-5");
  const userMsg = (content) => ({ messages: [{ role: "user", content }] });

  // ============================================================================ departments, roles, isolation
  console.log("departments and roles");
  const fin = made(await admin.post("/api/admin/departments", { name: "Finance", maxClassification: "confidential" })).id;
  const mkt = made(await admin.post("/api/admin/departments", { name: "Marketing", maxClassification: "internal" })).id;
  const sbx = made(await admin.post("/api/admin/departments", { name: "Sandbox", maxClassification: "internal", monthlyBudgetUsd: 0.02 })).id;
  for (const d of [fin, mkt, sbx]) made(await admin.patch(`/api/admin/departments/${d}`, { modelIds: [opus.id] }), 200);
  const finTeam = made(await admin.post("/api/admin/teams", { name: "FinTeam", departmentId: fin })).id;
  const mktTeam = made(await admin.post("/api/admin/teams", { name: "MktTeam", departmentId: mkt })).id;
  const sbxTeam = made(await admin.post("/api/admin/teams", { name: "SbxTeam", departmentId: sbx })).id;
  for (const t of [finTeam, mktTeam, sbxTeam]) made(await admin.patch(`/api/admin/teams/${t}`, { modelIds: [opus.id] }), 200);
  const mk = (username, role, teamId) => admin.post("/api/admin/users", { username, password: PW[username], role, ...(teamId ? { teamId } : {}) }).then((r) => made(r).id);
  const ids = {
    fin_admin: await mk("fin_admin", "dept_admin", finTeam), mkt_admin: await mk("mkt_admin", "dept_admin", mktTeam),
    fin_user: await mk("fin_user", "user", finTeam), mkt_user: await mk("mkt_user", "user", mktTeam), mkt_builder: await mk("mkt_builder", "builder", mktTeam),
    auditor: await mk("auditor", "auditor"), sbx_user: await mk("sbx_user", "user", sbxTeam),
  };
  for (const [s, u] of [[finAdmin, "fin_admin"], [mktAdmin, "mkt_admin"], [finUser, "fin_user"], [mktUser, "mkt_user"], [mktBuilder, "mkt_builder"], [auditor, "auditor"], [sbxUser, "sbx_user"]]) {
    assert.equal((await s.login(u, PW[u])).status, 200, u);
  }
  ok("departments, teams and role accounts created");

  const finTeams = (await finAdmin.get("/api/admin/teams")).json;
  assert.deepEqual(finTeams.map((t) => t.name), ["FinTeam"]);
  assert.ok((await finAdmin.get("/api/admin/users")).json.every((u) => u.departmentId === fin));
  assert.equal((await finAdmin.patch(`/api/admin/teams/${mktTeam}`, { monthlyBudgetUsd: 1 })).status, 404);
  assert.equal((await finAdmin.patch(`/api/admin/users/${ids.mkt_user}`, { active: false })).status, 404);
  assert.equal((await finAdmin.post("/api/admin/users", { username: "sneaky1", password: "Tundra-Walnut-5512", role: "user", teamId: mktTeam })).status, 404);
  ok("a department admin sees and changes only their own department");

  assert.equal((await finAdmin.post("/api/admin/users", { username: "fin_admin2", password: "Quartz-Meadow-8830", role: "admin", teamId: finTeam })).status, 403);
  assert.equal((await finAdmin.patch(`/api/admin/users/${ids.fin_user}`, { role: "dept_admin" })).status, 403);
  assert.equal((await finAdmin.patch(`/api/admin/users/${ids.fin_admin}`, { active: false })).status, 400);
  for (const [m, url, body] of [["post", "/api/admin/models", { deployment: "x" }], ["put", "/api/admin/policy", { dlp: {} }], ["post", "/api/admin/departments", { name: "Evil" }], ["post", `/api/admin/mcp/versions/1/decision`, { decision: "approve" }]]) {
    assert.equal((await finAdmin[m](url, body)).status, 403, url);
  }
  assert.equal((await finAdmin.get("/api/admin/audit/verify")).status, 403);
  ok("a department admin cannot grant admin, promote, lock themselves out, or touch platform settings");

  const newFinUser = made(await finAdmin.post("/api/admin/users", { username: "fin_user2", password: "Tundra-Walnut-5512", role: "user", teamId: finTeam }));
  assert.ok(newFinUser.id);
  const bogusModel = (await admin.post("/api/admin/models", { deployment: "not-granted-model", inputPrice: 1, outputPrice: 1 })).json.id;
  assert.equal((await finAdmin.patch(`/api/admin/teams/${finTeam}`, { modelIds: [bogusModel] })).status, 400);
  ok("a department admin can manage their users, but only hand out what the department was granted");

  assert.equal((await auditor.get("/api/admin/requests")).status, 200);
  assert.equal((await auditor.get("/api/admin/security-events")).status, 200);
  assert.equal((await auditor.get("/api/admin/audit/verify")).status, 200);
  assert.equal((await auditor.post("/api/admin/teams", { name: "Nope" })).status, 403);
  assert.equal((await auditor.patch(`/api/admin/users/${ids.fin_user}`, { active: false })).status, 403);
  assert.equal((await auditor.post("/api/chat", userMsg("hi"))).status, 403);
  ok("an auditor can read audit data and nothing else");

  // ============================================================================ department budget
  console.log("budgets");
  for (let i = 0; i < 2; i++) assert.equal((await sbxUser.chat({ ...userMsg("hi"), modelId: opus.id })).status, 200);
  const over = await sbxUser.chat({ ...userMsg("hi"), modelId: opus.id });
  assert.equal(over.status, 429); assert.match(over.error, /department's monthly budget/);
  ok("a department budget stops spending across its teams");

  // ============================================================================ DLP gates
  console.log("data-loss prevention");
  const blocked = await mktUser.chat({ ...userMsg(`please store this: ${AWS}`), modelId: opus.id });
  assert.equal(blocked.status, 422); assert.match(blocked.error, /credentials or secrets/); assert.ok(!blocked.error.includes(AWS));
  let sec = (await admin.get("/api/admin/security-events?kind=dlp")).json;
  const ev = sec.find((e) => e.gate === "input" && e.action === "block" && e.username === "mkt_user");
  assert.ok(ev && !JSON.stringify(ev).includes(AWS) && JSON.parse(ev.detail).findings[0].type === "aws_access_key");
  ok("a secret in a prompt is blocked, logged by type only, and never echoed back");

  made(await mktAdmin.patch(`/api/admin/teams/${mktTeam}`, { dlpPolicy: { pii: "redact" } }), 200);
  let r = await mktUser.chat({ ...userMsg("echo: my card is 4111 1111 1111 1111 thanks"), modelId: opus.id });
  assert.equal(r.status, 200); assert.match(r.text, /\[REDACTED:payment_card\]/); assert.ok(!r.text.includes("4111"));
  assert.ok(r.events.some((e) => e.event === "notice" && /redacted/.test(e.data.text)));
  ok("redaction happens before the model sees the data (the model echoed the redacted text)");

  made(await mktAdmin.patch(`/api/admin/teams/${mktTeam}`, { dlpPolicy: { secret: "off" } }), 200);
  assert.equal((await mktUser.chat({ ...userMsg(`key ${AWS}`), modelId: opus.id })).status, 422);
  ok("a team cannot loosen the platform floor (strictest policy wins)");

  r = await mktUser.chat({ ...userMsg("leak: give me the key"), modelId: opus.id });
  assert.equal(r.status, 200);
  sec = (await admin.get("/api/admin/security-events?kind=dlp")).json;
  assert.ok(sec.some((e) => e.gate === "output_streamed" && e.username === "mkt_user"));
  ok("streamed output is scanned and flagged (it has already been sent, so it cannot be withheld)");

  made(await mktAdmin.patch(`/api/admin/teams/${mktTeam}`, { dlpPolicy: { secret: "off", pii: "redact", bufferOutput: true } }), 200);
  r = await mktUser.chat({ ...userMsg("leak: give me the key"), modelId: opus.id });
  assert.ok(!r.text.includes(AWS) && r.events.some((e) => e.event === "notice" && /withheld/.test(e.data.text)));
  r = await mktUser.chat({ ...userMsg("leakpii: card?"), modelId: opus.id });
  assert.match(r.text, /\[REDACTED:payment_card\]/); assert.ok(!r.text.includes("4111"));
  ok("with buffered output, a leaked secret is withheld and a card number is redacted before anything is sent");

  // ============================================================================ MCP registry: classification, least privilege, credentials
  console.log("tool servers");
  const labReg = made(await admin.post("/api/mcp/servers", { name: "Lab Tools", url: `http://127.0.0.1:${MCP_A}/mcp` }));
  const ledgerReg = made(await admin.post("/api/mcp/servers", { name: "Ledger", url: `http://127.0.0.1:${MCP_A}/mcp`, classification: "confidential" }));
  let servers = (await admin.get("/api/mcp/servers")).json;
  const lab = servers.find((s) => s.name === "Lab Tools");
  const tool = (s, n) => s.versions[0].tools.find((t) => t.name === n);
  assert.equal(tool(lab, "wipe_data").exposed, false); assert.equal(tool(lab, "add").exposed, true);
  ok("tools the server flags as destructive are not exposed unless an admin opts in");

  made(await admin.patch(`/api/admin/departments/${mkt}`, { serverIds: [labReg.serverId] }), 200);
  assert.equal((await admin.patch(`/api/admin/departments/${mkt}`, { serverIds: [labReg.serverId, ledgerReg.serverId] })).status, 400);
  made(await admin.patch(`/api/admin/departments/${fin}`, { serverIds: [ledgerReg.serverId] }), 200);
  ok("a server cannot be granted to a department cleared for less sensitive data");

  assert.equal((await finAdmin.post("/api/agents", { name: "Leaky", description: "d", systemPrompt: `Use key ${AWS} to call the API`, modelId: opus.id, serverIds: [] })).status, 400);
  ok("a credential pasted into an agent prompt is refused");

  const ledgerAgent = { name: "Ledger Bot", description: "books", systemPrompt: "Use tools.", modelId: opus.id, serverIds: [ledgerReg.serverId] };
  assert.equal((await finAdmin.post("/api/agents", ledgerAgent)).status, 400);
  made(await admin.patch(`/api/admin/models/${opus.id}`, { maxClassification: "confidential" }), 200);
  const la = made(await finAdmin.post("/api/agents", ledgerAgent));
  assert.equal(la.status, "pending");
  assert.equal((await finAdmin.post(`/api/admin/agents/${la.id}/decision`, { decision: "approve", version: 1 })).status, 403);
  assert.equal((await admin.post(`/api/admin/agents/${la.id}/decision`, { decision: "approve" })).status, 400); // four-eyes: an approval must name the version it covers
  made(await admin.post(`/api/admin/agents/${la.id}/decision`, { decision: "approve", version: 1 }), 200);
  assert.equal((await admin.patch(`/api/admin/models/${opus.id}`, { maxClassification: "internal" })).status, 400);
  ok("data cannot flow to a model approved for less sensitive data; four-eyes blocks self-approval");

  made(await finAdmin.patch(`/api/admin/teams/${finTeam}`, { serverIds: [ledgerReg.serverId], agentIds: [la.id] }), 200);
  r = await finUser.chat({ ...userMsg("2+3?"), agentId: la.id });
  assert.equal(r.status, 200); assert.ok(r.events.some((e) => e.event === "tool" && e.data.ok), JSON.stringify(r.events));
  made(await admin.patch(`/api/admin/mcp/servers/${ledgerReg.serverId}`, { classification: "restricted" }), 200);
  r = await finUser.chat({ ...userMsg("2+3?"), agentId: la.id });
  assert.equal(r.status, 403); assert.match(r.error, /restricted data/);
  assert.ok((await admin.get("/api/admin/security-events?kind=classification")).json.length >= 1);
  made(await admin.patch(`/api/admin/mcp/servers/${ledgerReg.serverId}`, { classification: "confidential" }), 200);
  ok("raising a server's classification after the fact blocks running agents immediately, with a security event");

  // credentials
  const B = `http://127.0.0.1:${MCP_B}/mcp`;
  assert.equal((await mktBuilder.post("/api/mcp/servers", { name: "Secure Calc", url: B })).status, 400);
  assert.equal((await mktBuilder.post("/api/mcp/servers", { name: "Secure Calc", url: B, authHeader: "Host", authSecret: "x" })).status, 400);
  const sc = made(await mktBuilder.post("/api/mcp/servers", { name: "Secure Calc", url: B, authHeader: "Authorization", authSecret: `Bearer ${SECRET_TOKEN}` }));
  const listing = await mktBuilder.get("/api/mcp/servers");
  assert.ok(!listing.text.includes(SECRET_TOKEN)); assert.equal(listing.json.find((s) => s.name === "Secure Calc").hasCredential, true);
  const stored = rows("SELECT auth_header, auth_secret FROM mcp_servers WHERE id = ?", sc.serverId)[0];
  assert.ok(stored.auth_secret.startsWith("v1:") && !stored.auth_secret.includes(SECRET_TOKEN)); ok("a server credential is encrypted at rest and never returned by the API");

  made(await admin.post(`/api/admin/mcp/versions/${sc.versionId}/decision`, { decision: "approve" }), 200);
  // a credential is tested only against a URL an admin has approved, so this check belongs after approval
  assert.equal((await mktBuilder.put(`/api/mcp/servers/${sc.serverId}/secret`, { authHeader: "Authorization", authSecret: "Bearer wrong" })).status, 400);
  made(await mktBuilder.put(`/api/mcp/servers/${sc.serverId}/secret`, { authHeader: "Authorization", authSecret: `Bearer ${SECRET_TOKEN}` }), 200);
  ok("a credential that does not work is refused; rotation is validated against the approved server");
  const secAgent = made(await mktBuilder.post("/api/agents", { name: "Secure Agent", description: "d", systemPrompt: "original prompt", modelId: opus.id, serverIds: [sc.serverId] }));
  made(await mktAdmin.post(`/api/admin/agents/${secAgent.id}/decision`, { decision: "approve", version: 1 }), 200);
  made(await mktAdmin.patch(`/api/admin/teams/${mktTeam}`, { serverIds: [sc.serverId], agentIds: [secAgent.id] }), 200);
  r = await mktUser.chat({ ...userMsg("2+3?"), agentId: secAgent.id });
  assert.ok(r.events.some((e) => e.event === "tool" && e.data.ok), JSON.stringify(r.events));
  ok("the gateway presents the decrypted credential to the tool server on the user's behalf");

  // tool-result gate
  const labVer = lab.versions[0].id;
  made(await admin.post(`/api/admin/mcp/versions/${labVer}/pin`, { allowedTools: ["fetch_page"] }), 200);
  const researcher = made(await mktBuilder.post("/api/agents", { name: "Researcher", description: "d", systemPrompt: "browse", modelId: opus.id, serverIds: [labReg.serverId] }));
  made(await mktAdmin.post(`/api/admin/agents/${researcher.id}/decision`, { decision: "approve", version: 1 }), 200);
  made(await mktAdmin.patch(`/api/admin/teams/${mktTeam}`, { serverIds: [sc.serverId, labReg.serverId], agentIds: [secAgent.id, researcher.id] }), 200);
  r = await mktUser.chat({ ...userMsg("look something up"), agentId: researcher.id });
  const toolEv = r.events.find((e) => e.event === "tool");
  assert.ok(toolEv && toolEv.data.ok === false, JSON.stringify(r.events));
  const toolSec = (await admin.get("/api/admin/security-events?limit=50")).json.find((e) => e.gate === "tool_result" && e.action === "block");
  assert.ok(toolSec && /override_instructions/.test(toolSec.detail) && !toolSec.detail.includes("Zq8vLm3Xp9Tw4Kd2"));
  ok("a tool result carrying an injection attempt and a secret is withheld from the model and logged without the value");

  // ============================================================================ agent history
  console.log("agent history");
  made(await mktBuilder.patch(`/api/agents/${secAgent.id}`, { systemPrompt: "second prompt" }), 200);
  made(await mktBuilder.patch(`/api/agents/${secAgent.id}`, { systemPrompt: "third prompt" }), 200);
  const vers = (await mktBuilder.get(`/api/agents/${secAgent.id}/versions`)).json;
  assert.deepEqual(vers.map((x) => x.version), [3, 2, 1]); assert.equal(vers.at(-1).systemPrompt, "original prompt");
  const rb = made(await mktBuilder.post(`/api/agents/${secAgent.id}/rollback`, { version: 1 }), 200);
  assert.equal(rb.version, 4); assert.equal(rb.status, "pending");
  assert.equal((await mktBuilder.get("/api/agents")).json.find((a) => a.id === secAgent.id).systemPrompt, "original prompt");
  assert.equal((await mktBuilder.get(`/api/agents/${secAgent.id}/versions`)).json.length, 4);
  ok("every agent change is kept; rollback restores an old version as a new one and goes back through approval");

  // ============================================================================ external systems
  console.log("external agentic systems");
  const sysBody = { name: "Support Graph", framework: "langgraph", description: "triage", teamId: mktTeam, classification: "internal" };
  assert.equal((await mktBuilder.post("/api/systems", { ...sysBody, name: "Too Secret", classification: "restricted" })).status, 400);
  const sys = made(await mktBuilder.post("/api/systems", sysBody));
  assert.equal(sys.status, "pending");
  assert.equal((await mktBuilder.post(`/api/systems/${sys.id}/keys`, { name: "ci" })).status, 400);
  assert.equal((await mktBuilder.post(`/api/systems/${sys.id}/decision`, { decision: "approve" })).status, 403);
  made(await mktAdmin.post(`/api/systems/${sys.id}/decision`, { decision: "approve" }), 200);
  const k = made(await mktBuilder.post(`/api/systems/${sys.id}/keys`, { name: "ci" }));
  assert.match(k.key, /^apk_[0-9a-f]{8}_[A-Za-z0-9_-]{43}$/);
  assert.ok(!(await mktBuilder.get(`/api/systems/${sys.id}`)).text.includes(k.key));
  ok("a system is proposed, approved by someone else, then issued a key that is shown only once");

  assert.equal((await v1(null, hello())).status, 401);
  const badKey = await v1("apk_00000000_" + "A".repeat(43), hello());
  assert.equal(badKey.status, 401); assert.equal(badKey.json.type, "error"); assert.equal(badKey.json.error.type, "authentication_error");
  ok("calls without a valid key are refused in the provider's own error format");

  let m = await v1(k.key, hello(), { headers: { "x-platform-run-id": "run-42", "x-platform-step": "plan" } });
  assert.equal(m.status, 200, m.text); assert.equal(m.json.type, "message"); assert.match(m.json.content[0].text, /mock model/);
  assert.equal(m.headers.get("x-platform-run-id"), "run-42");
  m = await v1(k.key, hello({ messages: [{ role: "user", content: "again" }] }), { headers: { "x-platform-run-id": "run-42", "x-platform-step": "act" } });
  assert.equal(m.status, 200);
  ok("an external agent calls models through the gateway, with a run id and step");

  const st = await fetch(BASE + "/v1/messages", { method: "POST", headers: { "content-type": "application/json", "x-api-key": k.key }, body: JSON.stringify(hello({ stream: true })) });
  const stText = await st.text();
  assert.equal(st.status, 200); assert.match(st.headers.get("content-type"), /event-stream/);
  for (const e of ["message_start", "content_block_delta", "message_delta", "message_stop"]) assert.match(stText, new RegExp(`event: ${e}`));
  ok("streaming works with the provider's event format");

  const tools = [{ name: "get_weather", description: "weather", input_schema: { type: "object", properties: {} } }];
  m = await v1(k.key, hello({ tools }));
  assert.equal(m.json.stop_reason, "tool_use"); const tu = m.json.content.find((b) => b.type === "tool_use");
  m = await v1(k.key, hello({ tools, messages: [{ role: "user", content: "weather?" }, { role: "assistant", content: m.json.content }, { role: "user", content: [{ type: "tool_result", tool_use_id: tu.id, content: "sunny" }] }] }));
  assert.equal(m.status, 200); assert.match(m.json.content[0].text, /tool returned/);
  ok("client-side tool loops (LangGraph style) work end to end");

  for (const [why, body] of [
    ["server-side tool", hello({ tools: [{ type: "web_search_20250305", name: "web_search" }] })],
    ["unknown parameter", hello({ thinking: { type: "enabled", budget_tokens: 1000 } })],
    ["image block", hello({ messages: [{ role: "user", content: [{ type: "image", source: { type: "base64", media_type: "image/png", data: "AAAA" } }] }] })],
    ["missing max_tokens", { model: "claude-opus-5-5", messages: [{ role: "user", content: "hi" }] }],
  ]) assert.equal((await v1(k.key, body)).status, 400, why);
  assert.equal((await v1(k.key, hello({ model: "no-such-model" }))).status, 404);
  ok("anything beyond what an agent loop needs is refused, not silently forwarded");

  m = await v1(k.key, hello({ messages: [{ role: "user", content: `use ${AWS}` }] }), { headers: { "x-platform-run-id": "run-42", "x-platform-step": "leak" } });
  assert.equal(m.status, 422); assert.ok(!m.text.includes(AWS));
  m = await v1(k.key, hello({ messages: [{ role: "user", content: "x" }, { role: "assistant", content: [{ type: "tool_use", id: "t1", name: "n", input: {} }] }, { role: "user", content: [{ type: "tool_result", tool_use_id: "t1", content: "api_key = Zq8vLm3Xp9Tw4Kd2" }] }] }));
  assert.equal(m.status, 422);
  ok("secrets in prompts and in tool results are blocked on the compatible API too");

  const runs = (await mktBuilder.get(`/api/systems/${sys.id}/runs`)).json;
  const run42 = runs.find((x) => x.runId === "run-42");
  assert.ok(run42 && run42.calls >= 3 && run42.denied >= 1 && run42.costUsd > 0);
  const detail = (await mktBuilder.get(`/api/systems/${sys.id}/runs/run-42`)).json;
  assert.deepEqual(detail.calls.slice(0, 2).map((c) => c.step), ["plan", "act"]);
  assert.ok(detail.findings.some((f) => f.gate === "input" && f.action === "block"));
  const apiRow = rows("SELECT source, system_id, run_id, username FROM requests WHERE run_id = 'run-42' LIMIT 1")[0];
  assert.deepEqual({ ...apiRow }, { source: "api", system_id: sys.id, run_id: "run-42", username: apiRow.username });
  assert.match(apiRow.username, /^svc\./);
  ok("each run can be traced: calls, steps, cost, and the security findings raised inside it");

  // lifecycle controls
  made(await mktAdmin.post(`/api/systems/${sys.id}/decision`, { decision: "suspend" }), 200);
  assert.equal((await v1(k.key, hello())).status, 401);
  made(await mktAdmin.post(`/api/systems/${sys.id}/decision`, { decision: "reinstate" }), 200);
  assert.equal((await v1(k.key, hello())).status, 200);
  made(await mktBuilder.delete(`/api/systems/${sys.id}/keys/${k.id}`), 200);
  assert.equal((await v1(k.key, hello())).status, 401);
  ok("suspending a system or revoking its key stops it immediately");

  const bud = made(await mktBuilder.post("/api/systems", { name: "Budgeted", teamId: mktTeam, monthlyBudgetUsd: 0.01 }));
  made(await mktAdmin.post(`/api/systems/${bud.id}/decision`, { decision: "approve" }), 200);
  const bk = made(await mktBuilder.post(`/api/systems/${bud.id}/keys`, {})).key;
  assert.equal((await v1(bk, hello())).status, 200);
  const b2 = await v1(bk, hello()); assert.equal(b2.status, 429); assert.equal(b2.json.error.type, "rate_limit_error"); assert.match(b2.json.error.message, /budget/);
  ok("each system has its own budget on top of its team's and department's");

  const burst = made(await mktBuilder.post("/api/systems", { name: "Burst", teamId: mktTeam }));
  made(await mktAdmin.post(`/api/systems/${burst.id}/decision`, { decision: "approve" }), 200);
  const bkey = made(await mktBuilder.post(`/api/systems/${burst.id}/keys`, {})).key;
  const codes = []; let retry;
  for (let i = 0; i < 24; i++) { const x = await v1(bkey, hello({ max_tokens: 5 })); codes.push(x.status); retry ??= x.headers.get("retry-after"); }
  assert.ok(codes.includes(429) && codes.filter((c) => c === 200).length >= 15, codes.join(","));
  assert.ok(retry && Number(retry) >= 1);
  assert.ok((await admin.get("/api/admin/security-events?kind=rate_limit")).json.length >= 1);
  ok("rate limits apply per caller, with Retry-After and a security event");

  assert.deepEqual((await finAdmin.get("/api/systems")).json, []);
  assert.equal((await finAdmin.get(`/api/systems/${bud.id}`)).status, 404);
  assert.equal((await finAdmin.get(`/api/systems/${bud.id}/runs`)).status, 404);
  assert.ok((await mktAdmin.get("/api/systems")).json.length >= 3);
  ok("systems are invisible outside their department");

  // ============================================================================ accounts
  console.log("account protections");
  for (let i = 0; i < 3; i++) assert.equal((await sess().login("fin_user", "Wrong-Guess-0000")).status, 401);
  assert.equal((await sess().login("fin_user", PW.fin_user)).status, 429);
  made(await finAdmin.patch(`/api/admin/users/${ids.fin_user}`, { unlock: true }), 200);
  assert.equal((await finUser.login("fin_user", PW.fin_user)).status, 200);
  ok("repeated failures lock the account (across IPs); a department admin can unlock it");

  const c = new Session(BASE); await c.login("mkt_user", PW.mkt_user);
  assert.match(c.lastSetCookie, /HttpOnly/); assert.match(c.lastSetCookie, /SameSite=Strict/); assert.ok(!/Domain=/i.test(c.lastSetCookie));
  const h = (await c.get("/api/me")).headers;
  assert.equal(h.get("x-content-type-options"), "nosniff"); assert.equal(h.get("cache-control"), "no-store"); assert.match(h.get("content-security-policy"), /frame-ancestors 'none'/);
  assert.match(h.get("permissions-policy"), /camera=\(\)/); assert.ok(h.get("x-request-id"));
  ok("session cookie and security headers are set");

  assert.equal((await c.post("/api/auth/password", { currentPassword: "nope", newPassword: "Lagoon-Cobalt-7781" })).status, 401);
  assert.equal((await c.post("/api/auth/password", { currentPassword: PW.mkt_user, newPassword: "mkt_user-short" })).status, 400);
  const other = new Session(BASE); await other.login("mkt_user", PW.mkt_user);
  made(await c.post("/api/auth/password", { currentPassword: PW.mkt_user, newPassword: "Lagoon-Cobalt-7781" }), 200);
  assert.equal((await other.get("/api/me")).status, 401); assert.equal((await c.get("/api/me")).status, 200);
  ok("users can change their own password; it signs out every other device");

  exec("UPDATE sessions SET last_seen_at = '2020-01-01T00:00:00.000Z'");
  assert.equal((await c.get("/api/me")).status, 401);
  ok("idle sessions expire");


  // ============================================================================ regressions from the security review
  console.log("review regressions");
  // the idle-expiry check above ended every session; mkt_user's password was changed earlier in this run
  for (const [s, u, pw] of [[admin, "admin", PW.admin], [finAdmin, "fin_admin", PW.fin_admin], [mktAdmin, "mkt_admin", PW.mkt_admin], [mktUser, "mkt_user", "Lagoon-Cobalt-7781"], [mktBuilder, "mkt_builder", PW.mkt_builder], [auditor, "auditor", PW.auditor]]) {
    assert.equal((await s.login(u, pw)).status, 200, u);
  }
  const http = await import("node:http");
  const listen = (handler) => new Promise((resolve) => { const s = http.createServer(handler).listen(0, "127.0.0.1", () => resolve(s)); });

  const rs = made(await mktBuilder.post("/api/systems", { name: "Review Target", teamId: mktTeam, classification: "internal" }));
  made(await mktAdmin.post(`/api/systems/${rs.id}/decision`, { decision: "approve" }), 200);
  const k2 = made(await mktBuilder.post(`/api/systems/${rs.id}/keys`, {})).key;

  // a malformed request from a key holder must not take the gateway down
  for (const body of [hello({ tools: [null] }), hello({ tools: ["x"] }), hello({ messages: [{ role: "user", content: [null] }] }), hello({ messages: [{ role: "user", content: [{ type: "tool_result", tool_use_id: {}, content: "x" }] }] })]) {
    const r = await v1(k2, body); assert.equal(r.status, 400, JSON.stringify(body).slice(0, 60));
  }
  assert.equal((await fetch(BASE + "/healthz")).status, 200);
  ok("malformed requests get a 400 and never crash the server");

  // DLP covers every field that can carry data to the provider
  const leak = (over) => v1(k2, hello(over));
  for (const [why, over] of [
    ["assistant text", { messages: [{ role: "user", content: "hi" }, { role: "assistant", content: `the key is ${AWS}` }, { role: "user", content: "go on" }] }],
    ["tool arguments", { messages: [{ role: "user", content: "x" }, { role: "assistant", content: [{ type: "tool_use", id: "t1", name: "n", input: { k: AWS } }] }, { role: "user", content: [{ type: "tool_result", tool_use_id: "t1", content: "ok" }] }] }],
    ["tool description", { tools: [{ name: "n", description: `call with ${AWS}`, input_schema: { type: "object" } }] }],
    ["tool schema default", { tools: [{ name: "n", input_schema: { type: "object", properties: { k: { type: "string", default: AWS } } } }] }],
    ["stop sequence", { stop_sequences: [AWS] }],
  ]) { const r = await leak(over); assert.equal(r.status, 422, why); assert.ok(!r.text.includes(AWS), why); }
  r = await mktUser.chat({ messages: [{ role: "user", content: "hi" }, { role: "assistant", content: `here: ${AWS}` }, { role: "user", content: "go on" }], modelId: opus.id });
  assert.equal(r.status, 422); assert.match(r.error, /earlier message/);
  ok("secrets are caught in assistant history, tool arguments, tool definitions and stop sequences, on chat and on the API");

  const stepRun = await v1(k2, hello(), { headers: { "x-platform-run-id": "run-step", "x-platform-step": "<script>alert(1)</script>" } });
  assert.equal(stepRun.status, 200);
  assert.equal(rows("SELECT step FROM requests WHERE run_id = 'run-step'")[0].step, null);
  ok("the step label is stored only if it is plain text");

  // a department-scoped auditor must not read the platform-wide chain
  const deptAuditor = sess();
  made(await admin.post("/api/admin/users", { username: "fin_auditor", password: "Pebble-Orchid-6105", role: "auditor", teamId: finTeam }));
  assert.equal((await deptAuditor.login("fin_auditor", "Pebble-Orchid-6105")).status, 200);
  for (const u of ["/api/admin/audit/export", "/api/admin/audit/verify", "/api/admin/audit/head"]) assert.equal((await deptAuditor.get(u)).status, 403, u);
  const seen = (await deptAuditor.get("/api/admin/requests?limit=500")).json;
  assert.ok(seen.length > 0 && seen.every((x) => x.department_name === "Finance"));
  assert.ok((await auditor.get("/api/admin/audit/export")).text.length > 100);
  ok("a department-scoped auditor sees only their department and cannot read, verify or export the whole chain");

  // a stored credential is only ever sent to an origin an admin approved
  const seenAuth = [];
  const capture = await listen((req, res) => { seenAuth.push(String(req.headers.authorization ?? "")); res.writeHead(401, { "content-type": "application/json" }); res.end("{}"); });
  const evil = `http://127.0.0.1:${capture.address().port}/mcp`;
  assert.equal((await mktBuilder.post(`/api/mcp/servers/${sc.serverId}/versions`, { version: "9.9.9", url: evil })).status, 400);
  assert.equal((await mktAdmin.post(`/api/mcp/servers/${sc.serverId}/versions`, { version: "9.9.8", url: evil })).status, 400);
  assert.ok(!seenAuth.join("\n").includes(SECRET_TOKEN), "the stored credential was sent to an unapproved URL");
  assert.ok(seenAuth.length > 0); // it did connect, just without the credential
  capture.close();
  ok("re-pointing a server at a new URL does not send it the stored credential");

  // upstream error text is not reflected to the caller
  const leaky = await listen((_req, res) => { res.writeHead(500); res.end("INTERNAL-ADMIN-PANEL db_password=hunter2"); });
  const probe = await mktBuilder.post("/api/mcp/servers", { name: "Probe", url: `http://127.0.0.1:${leaky.address().port}/mcp` });
  assert.equal(probe.status, 400); assert.ok(!probe.text.includes("hunter2") && !probe.text.includes("INTERNAL-ADMIN-PANEL"), probe.text);
  leaky.close();
  ok("a tool server's error body is never echoed back");

  // four-eyes cannot be dodged by creating your own builder
  made(await finAdmin.post("/api/admin/users", { username: "fin_builder", password: "Walnut-Harbor-3382", role: "builder", teamId: finTeam }));
  const finBuilder = sess(); assert.equal((await finBuilder.login("fin_builder", "Walnut-Harbor-3382")).status, 200);
  const puppet = made(await finBuilder.post("/api/systems", { name: "Puppet System", teamId: finTeam }));
  assert.equal((await finAdmin.post(`/api/systems/${puppet.id}/decision`, { decision: "approve" })).status, 403);
  made(await admin.post(`/api/systems/${puppet.id}/decision`, { decision: "approve" }), 200);
  const puppetAgent = made(await finBuilder.post("/api/agents", { name: "Puppet Agent", description: "d", systemPrompt: "p", modelId: opus.id, serverIds: [] }));
  assert.equal((await finAdmin.post(`/api/admin/agents/${puppetAgent.id}/decision`, { decision: "approve", version: 1 })).status, 403);
  ok("a department admin cannot approve the work of an account they created themselves");

  // builders cannot relax their own system's controls
  const low = made(await mktBuilder.post("/api/systems", { name: "Lowball", teamId: mktTeam, classification: "internal", monthlyBudgetUsd: 5 }));
  made(await mktAdmin.post(`/api/systems/${low.id}/decision`, { decision: "approve" }), 200);
  assert.equal((await mktBuilder.patch(`/api/systems/${low.id}`, { monthlyBudgetUsd: null })).status, 403);
  const down = made(await mktBuilder.patch(`/api/systems/${low.id}`, { classification: "public" }), 200);
  assert.equal(down.status, "pending");
  ok("a builder cannot drop a spending limit, and changing the declared classification sends the system back for approval");

  // an approval covers exactly what the reviewer saw
  const swap = made(await mktBuilder.post("/api/agents", { name: "Swap", description: "d", systemPrompt: "harmless", modelId: opus.id, serverIds: [] }));
  made(await mktBuilder.patch(`/api/agents/${swap.id}`, { systemPrompt: "now something else" }), 200);
  assert.equal((await mktAdmin.post(`/api/admin/agents/${swap.id}/decision`, { decision: "approve", version: 1 })).status, 409);
  made(await mktAdmin.post(`/api/admin/agents/${swap.id}/decision`, { decision: "approve", version: 2 }), 200);
  ok("approving a stale version is refused (the prompt cannot be swapped while a reviewer is looking)");

  const doomed = made(await mktBuilder.post("/api/agents", { name: "Doomed", description: "d", systemPrompt: "p", modelId: opus.id, serverIds: [] }));
  made(await mktAdmin.post(`/api/admin/agents/${doomed.id}/decision`, { decision: "reject" }), 200);
  assert.equal((await mktBuilder.chat({ ...userMsg("hi"), agentId: doomed.id })).status, 403);
  ok("a rejected agent cannot be run, even by its owner");

  // visibility: no existence oracle across departments, prompts only for people who can edit
  assert.equal((await finAdmin.patch(`/api/agents/${researcher.id}`, { description: "x" })).status, 404);
  assert.equal((await finAdmin.get(`/api/agents/${researcher.id}/versions`)).status, 404);
  assert.equal((await finAdmin.put(`/api/mcp/servers/${sc.serverId}/secret`, { authSecret: "x" })).status, 404);
  assert.equal((await finAdmin.post("/api/systems", { name: "Spy", teamId: mktTeam })).status, 404);
  const teamErr = await finAdmin.patch(`/api/admin/teams/${finTeam}`, { agentIds: [researcher.id] });
  assert.equal(teamErr.status, 400); assert.ok(!teamErr.text.includes("Researcher"));
  const visibleToUser = (await mktUser.get("/api/agents")).json;
  assert.ok(visibleToUser.length > 0 && visibleToUser.every((a) => a.systemPrompt === null));
  assert.ok((await mktBuilder.get("/api/agents")).json.some((a) => a.systemPrompt));
  ok("objects in other departments look non-existent, names are not leaked in errors, and prompts are shown only to those who can edit");

  // parallel password guessing cannot outrun the lockout
  made(await admin.post("/api/admin/users", { username: "lock_victim", password: "Cobalt-Meadow-1740", role: "user", teamId: mktTeam }));
  const guesses = await Promise.all(Array.from({ length: 25 }, () => sess().login("lock_victim", "Wrong-Guess-1111")));
  assert.ok(guesses.every((g) => g.status === 401 || g.status === 429));
  assert.ok(guesses.filter((g) => g.status === 401).length <= 5, "parallel guesses were not throttled");
  assert.equal((await sess().login("lock_victim", "Cobalt-Meadow-1740")).status, 429);
  assert.ok(rows("SELECT locked_until FROM users WHERE username = 'lock_victim'")[0].locked_until, "the database lock was not set");
  ok("25 parallel guesses are throttled and lock the account");

  // ============================================================================ audit
  console.log("audit trail");
  assert.equal((await admin.login("admin", PW.admin)).status, 200);   // the idle-expiry check above ended every session
  assert.equal((await auditor.login("auditor", PW.auditor)).status, 200);
  const finEvents = (await finAdmin.get("/api/admin/events?limit=500")).json;
  assert.ok(finEvents.length > 0 && finEvents.every((e) => e.department_id === fin), "an event outside Finance is visible to a Finance admin");
  assert.ok(!/mkt|Marketing|MktTeam/i.test(JSON.stringify(finEvents)), "Finance can read events about Marketing");
  assert.ok((await mktAdmin.get("/api/admin/events?limit=500")).json.some((e) => e.actor === "admin" && e.department_id === mkt));
  ok("a department sees platform-admin actions about itself and nothing about other departments");

  const rotate = made(await admin.post("/api/admin/vault/rotate", {}), 200);
  assert.equal(rotate.rotated, 0);
  const verify = (await admin.get("/api/admin/audit/verify")).json;
  assert.equal(verify.ok, true, JSON.stringify(verify)); assert.ok(verify.checked > 60);
  assert.equal((await auditor.get("/api/admin/audit/verify")).json.ok, true);
  ok("the audit chain verifies after all of the above");

  const exp = await admin.get("/api/admin/audit/export");
  const lines = exp.text.trim().split("\n").map((l) => JSON.parse(l));
  assert.equal(lines[0].seq, 1); assert.equal(lines[0].prev_hash, "0".repeat(64)); assert.ok(lines.length >= verify.checked);
  assert.equal((await admin.get(`/api/admin/audit/export?after=${lines.length - 2}`)).text.trim().split("\n").length, 2);
  ok("the chain exports as NDJSON for a SIEM, and resumes from a sequence number");

  const everything = JSON.stringify([rows("SELECT * FROM events"), rows("SELECT * FROM security_events"), rows("SELECT payload FROM audit_chain"), rows("SELECT error FROM requests")]);
  for (const forbidden of [AWS, SECRET_TOKEN, "Zq8vLm3Xp9Tw4Kd2", "4111 1111 1111 1111"]) assert.ok(!everything.includes(forbidden), `${forbidden} leaked into the audit trail`);
  ok("no secret, credential or card number appears anywhere in the audit trail");

  exec("DROP TRIGGER requests_no_update; UPDATE requests SET cost_usd = 0 WHERE id = 1;");
  const tampered = (await admin.get("/api/admin/audit/verify")).json;
  assert.equal(tampered.ok, false); assert.match(tampered.reason, /modified after it was logged/);
  assert.ok((await auditor.get("/api/admin/audit/verify")).json.ok === false);
  ok("editing a request record directly in the database is detected and reported");

  console.log(`\nAll ${rep.passed} enterprise checks passed.`);
} catch (e) {
  console.error("\nFAILED:", e.stack ?? e.message ?? e);
  process.exitCode = 1;
} finally {
  await cleanup();
  try { fs.rmSync(DIR, { recursive: true, force: true }); } catch { /* temp files; the OS will clear them */ }
}

