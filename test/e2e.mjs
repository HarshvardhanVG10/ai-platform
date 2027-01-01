// End-to-end test: boots the platform (mock model, in-memory DB) and a demo MCP server, then exercises
// auth, policy, budgets, approvals, tool calls and audit. Run: npm test
import assert from "node:assert/strict";
import { boot, Session, cleanup, reporter } from "./harness.mjs";

const PORT = 3951, MCP_PORT = 3952, BASE = `http://127.0.0.1:${PORT}`;
const ADMIN_PW = "Granite-Harbor-4729";
const rep = reporter();
const ok = rep.ok;

try {
  await boot("mcp", ["demo-mcp-server.js"], { DEMO_MCP_PORT: MCP_PORT }, "Demo MCP server");
  await boot("platform", ["server.js"], { PORT, MOCK_LLM: "1", DB_FILE: ":memory:", ADMIN_PASSWORD: ADMIN_PW, ANTHROPIC_FOUNDRY_API_KEY: "" }, "AI platform running");

  const anon = new Session(BASE), admin = new Session(BASE), alice = new Session(BASE), bob = new Session(BASE), carol = new Session(BASE);

  // ---- auth
  assert.equal((await anon.get("/api/me")).status, 401); ok("unauthenticated request rejected");
  assert.equal((await anon.login("admin", "wrong")).status, 401); ok("wrong password rejected");
  assert.equal((await admin.login("admin", ADMIN_PW)).status, 200); ok("admin login");
  const me = await admin.get("/api/me");
  assert.equal(me.json.role, "admin");
  assert.ok(!me.text.includes("scrypt")); ok("password hash never exposed");

  // brute force limiter (separate username so it doesn't lock admin)
  let last; for (let i = 0; i < 6; i++) last = await anon.login("ghost", "x");
  assert.equal(last.status, 429); ok("login brute-force limiter");

  // ---- setup: models, teams, users
  const models = (await admin.get("/api/admin/models")).json;
  assert.ok(models.length >= 1);
  const opus = models.find((m) => m.deployment === "claude-opus-5-5");
  const eng = (await admin.post("/api/admin/teams", { name: "Eng", monthlyBudgetUsd: 0.02 })).json.id;
  const ops = (await admin.post("/api/admin/teams", { name: "Ops" })).json.id;
  assert.equal((await admin.post("/api/admin/users", { username: "alice", password: "Wx9!alpha-Tango", role: "user", teamId: eng })).status, 201);
  assert.equal((await admin.post("/api/admin/users", { username: "bob", password: "Qz7!bravo-Echo", role: "builder", teamId: ops })).status, 201);
  assert.equal((await admin.post("/api/admin/users", { username: "carol", password: "Lm4!charlie-Xray", role: "user", teamId: ops })).status, 201);
  assert.equal((await admin.post("/api/admin/users", { username: "weak", password: "short", role: "user" })).status, 400); ok("weak password rejected");
  for (const [s, u, p] of [[alice, "alice", "Wx9!alpha-Tango"], [bob, "bob", "Qz7!bravo-Echo"], [carol, "carol", "Lm4!charlie-Xray"]]) {
    assert.equal((await s.login(u, p)).status, 200);
  }

  // ---- role enforcement
  assert.equal((await alice.get("/api/admin/users")).status, 403);
  assert.equal((await alice.get("/api/mcp/servers")).status, 403);
  assert.equal((await alice.post("/api/agents", { name: "x" })).status, 403); ok("roles enforced (user cannot admin/build)");

  // ---- model allowlist per team
  let r = await alice.chat({ messages: [{ role: "user", content: "hi" }], modelId: opus.id });
  assert.equal(r.status, 403); ok("team without model allowlist is denied");
  await admin.patch(`/api/admin/teams/${eng}`, { modelIds: [opus.id] });
  await admin.patch(`/api/admin/teams/${ops}`, { modelIds: [opus.id] });
  r = await alice.chat({ messages: [{ role: "user", content: "hi" }], modelId: opus.id });
  assert.equal(r.status, 200); assert.match(r.text, /mock model/);
  const done = r.events.find((e) => e.event === "done").data;
  assert.equal(done.usage.input, 1000); assert.ok(Math.abs(done.usage.costUsd - 0.014) < 1e-9); ok("allowed model works; cost computed from prices");

  // ---- budgets: limit 0.02, each call costs 0.014 -> 2nd allowed (0.014<0.02), 3rd blocked
  r = await alice.chat({ messages: [{ role: "user", content: "again" }], modelId: opus.id });
  assert.equal(r.status, 200);
  r = await alice.chat({ messages: [{ role: "user", content: "third" }], modelId: opus.id });
  assert.equal(r.status, 429); assert.match(r.error, /budget/); ok("team budget blocks further calls");
  await admin.patch(`/api/admin/users/${(await admin.get("/api/admin/users")).json.find((u) => u.username === "carol").id}`, { monthlyBudgetUsd: 0 });
  r = await carol.chat({ messages: [{ role: "user", content: "hi" }], modelId: opus.id });
  assert.equal(r.status, 429); ok("per-user budget blocks");
  await admin.patch(`/api/admin/users/${(await admin.get("/api/admin/users")).json.find((u) => u.username === "carol").id}`, { monthlyBudgetUsd: null });

  // ---- MCP registry + approval workflow
  const ssrf = await bob.post("/api/mcp/servers", { name: "Evil", url: "http://169.254.169.254/latest/meta-data" });
  assert.equal(ssrf.status, 400); ok("metadata/link-local URL blocked (SSRF)");
  const reg = await bob.post("/api/mcp/servers", { name: "Demo Tools", description: "demo", url: `http://127.0.0.1:${MCP_PORT}/mcp`, version: "1.0.0" });
  assert.equal(reg.status, 201, reg.text);
  const servers = (await bob.get("/api/mcp/servers")).json;
  const demo = servers.find((s) => s.name === "Demo Tools");
  assert.equal(demo.versions[0].status, "pending");
  assert.deepEqual(demo.versions[0].tools.map((t) => t.name).sort(), ["add", "current_time"]); ok("builder registers MCP server -> pending with tool snapshot");

  const agentBody = { name: "Calculator", description: "does math", systemPrompt: "Use tools to calculate.", modelId: opus.id, serverIds: [demo.id] };
  const ag = await bob.post("/api/agents", agentBody);
  assert.equal(ag.status, 201); assert.equal(ag.json.status, "pending");
  r = await carol.chat({ messages: [{ role: "user", content: "2+3?" }], agentId: ag.json.id });
  assert.equal(r.status, 403); ok("pending agent unusable by others");

  // owner can test own agent, but un-approved server gives no tools
  r = await bob.chat({ messages: [{ role: "user", content: "2+3?" }], agentId: ag.json.id });
  assert.equal(r.status, 200); assert.equal(r.events.filter((e) => e.event === "tool").length, 0); ok("unapproved MCP server exposes no tools");

  const approvals = (await admin.get("/api/admin/approvals")).json;
  assert.equal(approvals.mcpVersions.length, 1); assert.equal(approvals.agents.length, 1);
  assert.equal((await bob.post(`/api/admin/mcp/versions/${approvals.mcpVersions[0].id}/decision`, { decision: "approve" })).status, 403); ok("builder cannot approve");
  assert.equal((await admin.post(`/api/admin/mcp/versions/${approvals.mcpVersions[0].id}/decision`, { decision: "approve" })).status, 200);
  assert.equal((await admin.post(`/api/admin/agents/${ag.json.id}/decision`, { decision: "approve" })).status, 200);

  // approved globally but team not granted -> still no access to agent / tool
  r = await carol.chat({ messages: [{ role: "user", content: "2+3?" }], agentId: ag.json.id });
  assert.equal(r.status, 403); ok("approved agent still needs a team grant");
  await admin.patch(`/api/admin/teams/${ops}`, { agentIds: [ag.json.id] });
  r = await carol.chat({ messages: [{ role: "user", content: "2+3?" }], agentId: ag.json.id });
  assert.equal(r.status, 200); assert.equal(r.events.filter((e) => e.event === "tool").length, 0); ok("agent granted but tool server not on team allowlist -> no tools");
  await admin.patch(`/api/admin/teams/${ops}`, { serverIds: [demo.id] });
  r = await carol.chat({ messages: [{ role: "user", content: "2+3?" }], agentId: ag.json.id });
  assert.equal(r.status, 200);
  const toolEv = r.events.find((e) => e.event === "tool");
  assert.ok(toolEv && toolEv.data.ok && toolEv.data.name === "demo_tools/add", JSON.stringify(r.events));
  assert.match(r.text, /tool returned/); ok("approved agent + team grant -> MCP tool executed through gateway");

  // editing an approved agent as a builder sends it back to approval
  const ed = await bob.patch(`/api/agents/${ag.json.id}`, { systemPrompt: "Changed prompt" });
  assert.equal(ed.json.status, "pending");
  r = await carol.chat({ messages: [{ role: "user", content: "hi" }], agentId: ag.json.id });
  assert.equal(r.status, 403); ok("builder edit re-triggers approval");
  assert.equal((await alice.patch(`/api/agents/${ag.json.id}`, { systemPrompt: "x" })).status, 403);

  // ---- audit / monitoring
  const stats = (await admin.get("/api/admin/stats?days=7")).json;
  assert.ok(stats.totals.requests >= 8); assert.ok(stats.totals.denied >= 3); assert.ok(stats.totals.costUsd > 0);
  assert.ok(stats.tools.find((t) => t.server === "demo_tools" && t.tool === "add" && t.calls >= 1));
  assert.ok(stats.byUser.find((u) => u.name === "alice") && stats.byTeam.find((t) => t.name === "Eng"));
  assert.ok(stats.budgets.teams.find((t) => t.name === "Eng" && t.spentUsd > 0.02)); ok("stats: totals, per-user/team, tool usage, budgets");
  const reqs = (await admin.get("/api/admin/requests?status=denied")).json;
  assert.ok(reqs.length >= 3 && reqs.every((x) => x.status === "denied" && x.error)); ok("denied requests are audited with reason");
  const events = (await admin.get("/api/admin/events")).json;
  for (const a of ["team.create", "user.create", "mcp.version.approve", "agent.approve"]) assert.ok(events.find((e) => e.action === a), a);
  ok("admin actions recorded in audit trail");

  // ---- account controls
  const users = (await admin.get("/api/admin/users")).json;
  const aliceRow = users.find((u) => u.username === "alice");
  await admin.patch(`/api/admin/users/${aliceRow.id}`, { active: false });
  assert.equal((await alice.get("/api/me")).status, 401); ok("deactivating a user kills their session");
  assert.equal((await admin.patch(`/api/admin/users/${users.find((u) => u.username === "admin").id}`, { active: false })).status, 400); ok("admin cannot lock themselves out");

  console.log(`\nAll ${rep.passed} checks passed.`);
} catch (e) {
  console.error("\nFAILED:", e.message ?? e);
  process.exitCode = 1;
} finally {
  await cleanup();
}
