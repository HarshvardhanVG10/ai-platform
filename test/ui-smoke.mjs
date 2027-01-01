// Browser smoke test for the web UI. Drives headless Edge/Chrome over the DevTools protocol (no dependencies): signs in through
// the real login form as each role, opens every screen in that role's navigation, and fails on any script exception, console
// error, failed request or error message shown in a view. Skips (exit 0) when no browser is installed.   Run: node test/ui-smoke.mjs
import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import fs from "node:fs";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { boot, Session, cleanup } from "./harness.mjs";

const PORT = 3981, MCP = 3982, PORT2 = 3984, BASE = `http://127.0.0.1:${PORT}`;
const PW = { admin: "Granite-Harbor-4729", fin_admin: "Cedar-Lantern-5821", fin_builder: "Willow-Ember-9157", fin_user: "Birch-Falcon-2290", auditor: "Harbor-Violet-3308" };
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const W = Number(process.env.UI_WIDTH) || 1280;   // UI_WIDTH=390 checks the phone layout
const ALL = "chat agents servers systems dashboard savings approvals departments teams users models security audit";

function findBrowser() {
  const fixed = process.platform === "win32"
    ? ["C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe", "C:\\Program Files\\Microsoft\\Edge\\Application\\msedge.exe", "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe", "C:\\Program Files (x86)\\Google\\Chrome\\Application\\chrome.exe"]
    : ["/Applications/Google Chrome.app/Contents/MacOS/Google Chrome", "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge"];
  const hit = fixed.find((p) => fs.existsSync(p));
  if (hit || process.platform === "win32") return hit;
  for (const n of ["google-chrome", "google-chrome-stable", "chromium", "chromium-browser", "microsoft-edge"]) { const r = spawnSync("which", [n]); if (r.status === 0) return r.stdout.toString().trim(); }
}
const browserPath = findBrowser();
if (!browserPath) { console.log("skipped: no browser (install Microsoft Edge or Google Chrome to run the UI smoke test)"); process.exit(0); }

const freePort = () => new Promise((res) => { const s = net.createServer().listen(0, "127.0.0.1", () => { const { port } = s.address(); s.close(() => res(port)); }); });
const out = path.join(os.tmpdir(), W === 1280 ? "aip-ui-screenshots" : `aip-ui-screenshots-${W}`);
fs.rmSync(out, { recursive: true, force: true }); fs.mkdirSync(out, { recursive: true });
const profile = fs.mkdtempSync(path.join(os.tmpdir(), "aip-ui-profile-"));

// ------------------------------------------------------------------ minimal DevTools client
function connect(url) {
  const ws = new WebSocket(url), pending = new Map(), listeners = []; let id = 0;
  ws.onmessage = (e) => {
    const m = JSON.parse(e.data);
    if (m.id && pending.has(m.id)) { const p = pending.get(m.id); pending.delete(m.id); m.error ? p.rej(new Error(`${p.method}: ${m.error.message}`)) : p.res(m.result); } else listeners.forEach((f) => f(m));
  };
  return new Promise((ok, fail) => {
    ws.onerror = () => fail(new Error("cannot connect to the browser"));
    ws.onopen = () => ok({ on: (f) => listeners.push(f), close: () => ws.close(),
      send: (method, params = {}) => new Promise((res, rej) => { pending.set(++id, { res, rej, method }); ws.send(JSON.stringify({ id, method, params })); }) });
  });
}

const problems = [], urls = new Map();
let cdp;
const ev = async (expression) => {
  const r = await cdp.send("Runtime.evaluate", { expression, awaitPromise: true, returnByValue: true });
  if (r.exceptionDetails) throw new Error(`page script failed: ${r.exceptionDetails.exception?.description ?? r.exceptionDetails.text}`);
  return r.result.value;
};
async function waitFor(expr, what, ms = 15000) {
  for (const t0 = Date.now(); Date.now() - t0 < ms; await sleep(100)) if (await ev(expr)) return;
  throw new Error(`timed out waiting for ${what}`);
}
const clickText = (sel, text) => ev(`(() => { const b = [...document.querySelectorAll(${JSON.stringify(sel)})].find((x) => x.textContent.trim() === ${JSON.stringify(text)}); if (!b) return false; b.click(); return true; })()`)
  .then((found) => assert.ok(found, `no "${text}" control (${sel})`));
/** Waits until the view has finished loading and returns its error text, if it shows one. */
async function settle() {
  await waitFor(`!document.querySelector('#view')?.textContent.includes('Loading…')`, "the view to finish loading");
  await sleep(120);
  return ev(`document.querySelector('#view > .bad')?.textContent ?? null`);
}
/** Clicks, then waits for the toast the action produces and fails if it is an error toast. */
async function toasted(click) {
  await ev(`document.querySelector('#toast').hidden = true`); await click();
  await waitFor(`!document.querySelector('#toast').hidden`, "a confirmation toast");
  const t = await ev(`({ text: document.querySelector('#toast').textContent, err: document.querySelector('#toast').className === 'err' })`);
  assert.ok(!t.err, `error toast: ${t.text}`); await settle(); return t.text;
}
const rowButton = (rowText, label) => ev(`[...[...document.querySelectorAll('#view tbody tr')].find((r) => r.textContent.includes(${JSON.stringify(rowText)})).querySelectorAll('button')].find((b) => b.textContent.trim() === ${JSON.stringify(label)}).click()`);
async function shot(name) {
  const height = Math.min(Math.max(await ev(`document.querySelector('#view')?.scrollHeight ?? 800`), 800), 4000);
  await cdp.send("Emulation.setDeviceMetricsOverride", { width: W, height, deviceScaleFactor: 1, mobile: false });
  await sleep(150);
  fs.writeFileSync(path.join(out, `${name}.png`), Buffer.from((await cdp.send("Page.captureScreenshot", { format: "png" })).data, "base64"));
  await cdp.send("Emulation.setDeviceMetricsOverride", { width: W, height: 800, deviceScaleFactor: 1, mobile: false });
}
/** A deliberate 4xx makes the browser log "Failed to load resource"; that is expected here, so remove it. Anything else still fails the run. */
async function expectFailure(status) {
  for (let i = 0; i < 30; i++) {
    const k = problems.findIndex((p) => p.includes(`status of ${status}`));
    if (k >= 0) { problems.splice(k, 1); return; }
    await sleep(100);
  }
  throw new Error(`the browser did not log the expected HTTP ${status}`);
}
/** Inputs of the labelled controls (label.field > .lbl) that the savings, run-limit and capacity forms use. */
const fieldEl = (label) => `[...document.querySelectorAll('#view label.field')].find((l) => l.querySelector('.lbl')?.textContent.trim() === ${JSON.stringify(label)})?.querySelector('input')`;
const setField = (label, value) => ev(`(() => { const el = ${fieldEl(label)}; if (!el) return false; if (el.type === 'checkbox') el.checked = ${JSON.stringify(value)}; else el.value = ${JSON.stringify(String(value))}; return true; })()`)
  .then((ok) => assert.ok(ok, `no "${label}" control`));
const getField = (label) => ev(`(() => { const el = ${fieldEl(label)}; return el ? (el.type === 'checkbox' ? el.checked : el.value) : undefined; })()`);
const viewText = () => ev(`document.querySelector('#view').textContent`);
async function openLogin() {
  await cdp.send("Network.clearBrowserCookies");
  await cdp.send("Page.navigate", { url: BASE + "/" });
  await waitFor(`!!document.querySelector('form.login input[type=password]')`, "the login form");
  await ev(`localStorage.clear(); sessionStorage.clear()`);
}
async function fillLogin(user, pass) {
  await ev(`(() => { const f = document.querySelector('form.login'); const [u, p] = f.querySelectorAll('input'); u.value = ${JSON.stringify(user)}; p.value = ${JSON.stringify(pass)}; f.requestSubmit(); })()`);
}

// ------------------------------------------------------------------ data the screens will show
async function seed() {
  const s = new Session(BASE), made = (r, st = 201) => { assert.equal(r.status, st, r.text); return r.json; };
  made(await s.login("admin", PW.admin), 200);
  const models = (await s.get("/api/admin/models")).json, ids = models.map((m) => m.id);
  const dept = made(await s.post("/api/admin/departments", { name: "Finance", maxClassification: "confidential", monthlyBudgetUsd: 50 })).id;
  const team = made(await s.post("/api/admin/teams", { name: "FinTeam", departmentId: dept })).id;
  const demo = made(await s.post("/api/mcp/servers", { name: "Demo tools", url: `http://127.0.0.1:${MCP}/mcp`, classification: "internal" }));
  made(await s.patch(`/api/admin/departments/${dept}`, { modelIds: ids, serverIds: [demo.serverId], dlpPolicy: { secret: "block" } }), 200);
  made(await s.patch(`/api/admin/teams/${team}`, { modelIds: ids, serverIds: [demo.serverId], dlpPolicy: { pii: "redact" } }), 200);
  for (const [u, role, t] of [["fin_admin", "dept_admin", team], ["fin_builder", "builder", team], ["fin_user", "user", team], ["auditor", "auditor"]]) {
    made(await s.post("/api/admin/users", { username: u, password: PW[u], role, ...(t ? { teamId: t } : {}) }));
  }
  const b = new Session(BASE); made(await b.login("fin_builder", PW.fin_builder), 200);      // the builder's submissions wait in the approval queue
  made(await b.post("/api/mcp/servers", { name: "Fin tools", url: `http://127.0.0.1:${MCP}/mcp`, classification: "internal" }));
  const agent = made(await b.post("/api/agents", { name: "Fin helper", systemPrompt: "You help the finance team.", modelId: ids[0], serverIds: [] })).id;
  made(await b.patch(`/api/agents/${agent}`, { systemPrompt: "You help the finance team. Be brief." }), 200);      // version 2, so the history has an older version to restore
  made(await b.post("/api/systems", { name: "fin-graph", framework: "crewai", teamId: team, classification: "internal" }));
  const sys = made(await s.post("/api/systems", { name: "ops-graph", framework: "langgraph", teamId: team })).id;   // approved straight away
  const key = made(await s.post(`/api/systems/${sys}/keys`, { name: "ci" })).key;
  for (const [content, step] of [["hello", "plan"], ["my key is AKIAIOSFODNN7EXAMPLE", "act"]]) {            // the second one trips the secret gate
    await fetch(BASE + "/v1/messages", { method: "POST", headers: { "content-type": "application/json", "x-api-key": key, "x-platform-run-id": "run-demo-1", "x-platform-step": step },
      body: JSON.stringify({ model: models[0].deployment, max_tokens: 50, messages: [{ role: "user", content }] }) });
  }
  const big = "The quick brown fox jumps over the lazy dog. ".repeat(140);      // long enough to be worth caching; the second call reads it back at a tenth of the price
  for (const step of ["first", "again"]) {
    const r = await fetch(BASE + "/v1/messages", { method: "POST", headers: { "content-type": "application/json", "x-api-key": key, "x-platform-run-id": "run-demo-2", "x-platform-step": step },
      body: JSON.stringify({ model: models[0].deployment, max_tokens: 50, system: big, messages: [{ role: "user", content: "summarise" }] }) });
    assert.equal(r.status, 200, await r.text());
  }
}

// ------------------------------------------------------------------ one role, every screen
/** Extra interactions that exercise the more complex screens. */
const extras = {
  chat: async () => { await ev(`(() => { const t = document.querySelector('.composer textarea'); t.value = 'hello'; document.querySelector('.composer').requestSubmit(); })()`); await waitFor(`!!document.querySelector('.msgrow.bot .msg')?.textContent.trim() && !document.querySelector('.msg.err')`, "a chat reply", 20000);
    await waitFor(`/tokens · \\$/.test(document.querySelector('.composer .meta')?.textContent ?? '')`, "the usage footer");
    // what the footer says when a reply was cheaper, cached or took several steps
    assert.equal(await ev(`doneSummary({ usage: { input: 1200, output: 40, costUsd: 0.0031, savedUsd: 0.0043, cacheReadTokens: 900, steps: 4 }, cached: false }, 'Stopped: the step limit for this agent (25) was reached.')`),
      "1,200 in / 40 out tokens · $0.0031 · saved $0.0043 (900 tokens read from cache) · 4 steps · Stopped: the step limit for this agent (25) was reached.");
    assert.equal(await ev(`doneSummary({ usage: { input: 0, output: 0, costUsd: 0, savedUsd: 0.5, steps: 1 }, cached: true }, '')`), "0 in / 0 out tokens · $0.00 · answered from cache · saved $0.50");
  },
  agents: async (role) => {
    if (role !== "admin") return;
    await rowButton("Fin helper", "History"); await waitFor(`document.querySelector('#view').textContent.includes('Version history')`, "the history panel");
    assert.match(await toasted(() => clickText("#view button", "Restore")), /Restored as v3/);

    // run limits: the inputs show the platform defaults, a value round-trips, and the server's refusal is shown in the form
    const cap = await ev(`fetch('/api/capacity').then((r) => r.json())`);
    await rowButton("Fin helper", "Edit"); await waitFor(`!!document.querySelector('#view fieldset.group')`, "the agent editor");
    assert.equal(await ev(`document.querySelector('#view fieldset.group legend').textContent`), "Run limits");
    for (const [label, key] of [["Tool steps per run", "maxSteps"], ["Dollars per run", "maxRunUsd"], ["Seconds per run", "maxSeconds"], ["Output tokens per answer", "maxOutputTokens"]]) {
      assert.equal(await ev(`${fieldEl(label)}?.placeholder`), String(cap.agents[key].default), `${label}: placeholder is the platform default`);
      assert.equal(await getField(label), "", `${label}: empty means default`);
    }
    assert.match(await viewText(), /ceiling/, "the helper text names the ceiling");
    await shot("admin-agent-editor");
    await setField("Tool steps per run", 40); await setField("Dollars per run", 2.5);
    assert.match(await toasted(() => clickText("#view button", "Save changes")), /^(Agent updated|Saved\. It needs approval)/);   // the agent is still waiting for approval, and that toast replaces the first
    assert.match(await viewText(), /up to 40 steps · \$2\.50/, "the agent list summarises the effective limits");
    await rowButton("Fin helper", "Edit"); await waitFor(`!!document.querySelector('#view fieldset.group')`, "the agent editor again");
    assert.equal(await getField("Tool steps per run"), "40", "the saved step limit round-trips");
    assert.equal(await getField("Dollars per run"), "2.5", "the saved dollar limit round-trips");
    await setField("Tool steps per run", cap.agents.maxSteps.max + 1);
    await clickText("#view button", "Save changes"); await expectFailure(400);
    await waitFor(`[...document.querySelectorAll('#view .bad')].some((e) => /cannot be more than/.test(e.textContent))`, "the server's ceiling message in the form");
    await clickText("#view button", "Cancel");
  },
  servers: async (role) => {
    if (role !== "admin") return;
    await clickText("#view button", "Exposed tools"); await waitFor(`!!document.querySelector('#view .card .card')`, "the tool editor");
    assert.match(await toasted(() => clickText("#view .card .card button", "Save")), /Exposed tools updated/);
  },
  models: async (role) => {
    if (role !== "admin") return;
    const row = (dep) => `[...document.querySelectorAll('#view tbody tr')].find((r) => r.cells[0].textContent.trim() === ${JSON.stringify(dep)})`;
    const choose = (dep, to) => ev(`(() => { const s = ${row(dep)}.querySelector('select[aria-label^="Fallback model"]'); const o = [...s.options].find((o) => o.textContent.startsWith(${JSON.stringify(to + " (")})); s.value = o.value; })()`);
    const save = (dep) => ev(`[...${row(dep)}.querySelectorAll('button')].find((b) => b.textContent.trim() === 'Save').click()`);
    assert.ok((await viewText()).includes("Fallback model (used near a budget limit)"), "the models table has the fallback column");
    // the cheapest model cannot fall back to a dearer one: the server says so and the screen shows it
    await choose("claude-sonnet-5-5", "claude-opus-5-5"); await ev(`document.querySelector('#toast').hidden = true`); await save("claude-sonnet-5-5"); await expectFailure(400);
    await waitFor(`!document.querySelector('#toast').hidden && document.querySelector('#toast').className === 'err' && /cheaper/.test(document.querySelector('#toast').textContent)`, "the server's 'must be cheaper' message");
    await choose("claude-opus-5", "claude-sonnet-5-5");
    assert.equal(await toasted(() => save("claude-opus-5")), "Saved");
    assert.equal(await ev(`${row("claude-opus-5")}.querySelector('select[aria-label^="Fallback model"]').selectedOptions[0].textContent.startsWith('claude-sonnet-5-5 (')`), true, "the chosen fallback model was saved");
  },
  approvals: async (role) => { if (role === "admin") assert.match(await toasted(() => clickText("#view button", "Approve checked tools")), /Approved/); },
  savings: async (role) => {
    const text = await viewText();
    for (const l of ["Spent", "Saved", "Would have cost", "Cache hit rate"]) assert.ok(text.includes(l), `savings card "${l}"`);
    assert.ok(text.includes("Prompt caching") && text.includes("Cheaper fallback model") && text.includes("Trimmed context") && text.includes("Response cache"), "savings by mechanism");
    assert.ok(!text.includes("Nothing saved yet"), "the seeded repeated prompt shows up as a saving");
    assert.ok(await ev(`document.querySelectorAll('#view .bars > i').length >= 1`), "per-day bars");
    assert.ok(await ev(`!!document.querySelector('#view select') && [...document.querySelector('#view select').options].map((o) => o.value).join() === '7,30,90'`), "the 7/30/90 day selector");
    assert.equal(text.includes("Savings settings"), role === "admin", "the settings card is for platform admins only");
    if (role !== "admin") return;
    assert.ok(text.includes("Stores model answers (encrypted, expiring). Turning it off deletes them."), "response cache warning");
    assert.ok(!text.includes("rejected caching"), "no provider warning while caching works");
    assert.equal(await getField("Prompt caching"), true);
    assert.equal(await getField("Response cache (off by default)"), false);
    await setField("Longest tool result kept (characters)", 30000);
    assert.equal(await toasted(() => clickText("#view button", "Save savings settings")), "Savings settings saved");
    await ev(`reload()`); await settle();                                                   // a fresh load from the server, not the box the value was typed into
    assert.equal(await getField("Longest tool result kept (characters)"), "30000", "the saved setting round-trips");
    await setField("Recent tool turns always kept", 0);                                     // the server's validation message is shown next to the button
    await clickText("#view button", "Save savings settings"); await expectFailure(400);
    await waitFor(`[...document.querySelectorAll('#view .bad')].some((e) => /keepRecentToolTurns must be a whole number/.test(e.textContent))`, "the server's validation message");
    await setField("Recent tool turns always kept", 3);
    assert.match(await toasted(() => clickText("#view button", "Delete stored answers")), /Deleted 0 stored answers/);
    assert.ok((await viewText()).includes("Response cache: 0 stored answers"), "the cache status line");
  },
  departments: async (role) => { if (role === "admin") assert.equal(await toasted(() => clickText("#view button", "Save department")), "Saved"); },
  teams: async () => { assert.equal(await toasted(() => clickText("#view button", "Save policy")), "Saved"); },
  users: async (role) => { if (role === "admin") assert.equal(await toasted(() => clickText("#view button", "Save")), "Saved"); },
  systems: async (role) => {
    await ev(`[...document.querySelectorAll('#view tbody tr')].find((r) => r.textContent.includes('ops-graph')).querySelector('button').click()`);
    await waitFor(`document.querySelector('#view').textContent.includes('API keys')`, "system detail");
    await clickText("#view button", "Issue key"); await waitFor(`document.querySelector('.keycard code.secret')?.textContent.startsWith('apk_')`, "the one-time key card");
    await waitFor(`!!document.querySelector('button[title="Open this run"]')`, "the runs table");
    await clickText("#view button", "run-demo-1"); await waitFor(`document.querySelector('#view').textContent.includes('Model calls in order')`, "run detail");
    assert.ok(await ev(`document.querySelector('#view').textContent.includes('plan') && document.querySelector('#view').textContent.includes('dlp')`), "run detail shows its steps and the DLP finding");

    // capacity: limits are editable by department/platform admins (both run this), the opt-ins by the owner
    assert.ok(await ev(`[...document.querySelectorAll('#view h3')].some((x) => x.textContent === 'Capacity')`), "the Capacity card");
    for (const l of ["Requests per minute", "Parallel calls", "Max dollars per run"]) assert.equal(await ev(`${fieldEl(l)}?.disabled`), false, `${l} is editable for ${role}`);
    await setField("Max dollars per run", 99999);
    await clickText("#view button", "Save capacity"); await expectFailure(400);
    await waitFor(`[...document.querySelectorAll('#view .bad')].some((e) => /at most/.test(e.textContent))`, "the server's ceiling message in the capacity card");
    await setField("Max dollars per run", ""); await setField("Requests per minute", 120); await setField("Parallel calls", 4);
    await setField("Trim old tool results in long runs", true); await setField("Use the cheaper fallback model near a budget limit", true);
    assert.equal(await toasted(() => clickText("#view button", "Save capacity")), "Capacity saved");
    await ev(`reload()`); await settle();                                                   // the open system is remembered, so this reloads its detail from the server
    await waitFor(`${fieldEl("Requests per minute")}?.value === '120'`, "the capacity card to reload");
    assert.equal(await getField("Parallel calls"), "4"); assert.equal(await getField("Max dollars per run"), "");
    assert.equal(await getField("Trim old tool results in long runs"), true); assert.equal(await getField("Use the cheaper fallback model near a budget limit"), true);
    assert.match(await viewText(), /In effect now: 120 per minute/, "the effective value is shown");
    await waitFor(`!!document.querySelector('button[title="Open this run"]')`, "the runs table");
    assert.ok(await ev(`[...document.querySelectorAll('#view th')].some((x) => x.textContent === 'Saved')`), "the runs table gets a Saved column once something was saved");
  },
  security: async (role) => {
    const tabs = await ev(`[...document.querySelectorAll('.tabs button')].map((b) => b.textContent.trim()).join(' ')`);
    assert.equal(tabs, { admin: "Findings Policy Integrity", dept_admin: "Findings", auditor: "Findings Integrity" }[role], "security tabs");
    assert.ok(await ev(`document.querySelector('#view').textContent.includes('×')`), "findings render as type ×count");
    if (tabs.includes("Integrity")) {
      await clickText(".tabs button", "Integrity"); await settle(); await clickText("#view button", "Verify now");
      await waitFor(`document.querySelector('.verdict')?.textContent.includes('OK: the audit trail is intact')`, "audit verification to pass");
    }
    if (tabs.includes("Policy")) {
      await clickText(".tabs button", "Policy"); await waitFor(`document.querySelector('#view').textContent.includes('Platform data-loss rules')`, "the policy editor");
      assert.equal(await toasted(() => clickText("#view button", "Save policy")), "Policy saved");
    }
  },
  audit: async () => {
    const text = await viewText();
    assert.ok(text.includes("Savings") && /saved \$0\.00/.test(text), "the request log shows what each call saved");
    for (const t of ["Tool calls", "Admin actions"]) { await clickText(".tabs button", t); assert.equal(await settle(), null, `audit tab ${t}`); } },
};

async function session(label, user, pass, expectNav, shots) {
  await openLogin(); await fillLogin(user, pass);
  await waitFor(`!!document.querySelector('nav button.nav')`, `the app shell for ${label}`);
  const nav = await ev(`[...document.querySelectorAll('nav button.nav')].map((b) => b.dataset.name)`);
  assert.equal(nav.join(" "), expectNav, `${label} navigation`);
  for (const name of nav) {
    const before = problems.length;
    await ev(`document.querySelector('nav button.nav[data-name="${name}"]').click()`);
    const err = await settle();
    assert.equal(err, null, `${label}/${name} shows an error: ${err}`);
    assert.ok((await ev(`document.querySelector('#view').textContent.length`)) > 30, `${label}/${name} is empty`);
    assert.equal(await ev(`/\\[object |\\bundefined\\b|\\bNaN\\b|\\bnull\\b/.exec(document.querySelector('#view').textContent)?.[0] ?? null`), null, `${label}/${name} renders a raw value`);
    if (shots && extras[name]) await extras[name](label);
    if (shots) await shot(`${label}-${name}`);
    assert.equal(problems.length, before, `${label}/${name}: ${problems.slice(before).join(" | ")}`);
  }
  if (shots) {   // the Change password screen, then sign out through the button
    await clickText("nav .btns button", "Change password"); assert.equal(await settle(), null); assert.ok(await ev(`!!document.querySelector('#view form.formcol')`));
  }
  await ev(`document.querySelector('nav button[title="Sign out"]').click()`);
  await waitFor(`!!document.querySelector('form.login')`, `${label} sign-out`);
  console.log(`  ✓ ${label}: ${nav.length} screens (${nav.join(", ")})`);
}

/** A second server with a generated first-admin password, which must be changed at first sign-in. */
async function forcedPasswordChange() {
  const p = spawn(process.execPath, ["--no-warnings", "server.js"], { env: { ...process.env, PORT: String(PORT2), MOCK_LLM: "1", DB_FILE: ":memory:", ADMIN_PASSWORD: "", ANTHROPIC_FOUNDRY_API_KEY: "" }, stdio: ["ignore", "pipe", "pipe"] });
  try {
    let log = ""; p.stdout.on("data", (d) => { log += d; });
    for (let i = 0; i < 150 && !log.includes("AI platform running"); i++) await sleep(100);
    const generated = /password: (\S+)/.exec(log)?.[1]; assert.ok(generated, "the generated admin password is printed once");
    await cdp.send("Network.clearBrowserCookies"); await cdp.send("Page.navigate", { url: `http://127.0.0.1:${PORT2}/` });
    await waitFor(`!!document.querySelector('form.login')`, "login form (2nd server)"); await fillLogin("admin", generated);
    await waitFor(`document.querySelector('.login h2')?.textContent === 'Set a new password' && !document.querySelector('nav')`, "the forced password screen");
    await ev(`(() => { const [c, n, r] = document.querySelectorAll('form.login input'); n.value = 'short'; r.value = 'different'; c.value = ${JSON.stringify(generated)}; document.querySelector('form.login').requestSubmit(); })()`);
    await waitFor(`document.querySelector('form.login .bad')?.textContent.includes('do not match')`, "a mismatch message");
    const fresh = "Gneiss-Tundra-8120";
    await ev(`(() => { const [c, n, r] = document.querySelectorAll('form.login input'); c.value = ${JSON.stringify(generated)}; n.value = r.value = ${JSON.stringify(fresh)}; document.querySelector('form.login').requestSubmit(); })()`);
    await waitFor(`!!document.querySelector('nav button.nav')`, "the app after the password change");
    console.log("  ✓ forced password change: gate shown, mismatch rejected, new password accepted");
  } finally { p.kill(); }
}

// ------------------------------------------------------------------ main
let browser, failed = false;
try {
  console.log(`browser: ${browserPath}`);
  await boot("mcp", ["demo-mcp-server.js"], { DEMO_MCP_PORT: MCP, DEMO_MCP_DESTRUCTIVE: "1" }, "Demo MCP server");
  await boot("platform", ["server.js"], { PORT, MOCK_LLM: "1", DB_FILE: ":memory:", ADMIN_PASSWORD: PW.admin, ANTHROPIC_FOUNDRY_API_KEY: "" }, "AI platform running");
  await seed();

  const dbgPort = await freePort();
  browser = spawn(browserPath, ["--headless=new", `--remote-debugging-port=${dbgPort}`, `--user-data-dir=${profile}`, "--no-first-run", "--no-default-browser-check", "--disable-gpu", `--window-size=${W},800`, ...(process.getuid?.() === 0 ? ["--no-sandbox"] : []), "about:blank"], { stdio: "ignore" });
  let target;
  for (let i = 0; i < 100 && !target; i++) { await sleep(150); target = await fetch(`http://127.0.0.1:${dbgPort}/json`).then((r) => r.json()).then((l) => l.find((t) => t.type === "page")).catch(() => null); }
  assert.ok(target, "the browser did not start");
  cdp = await connect(target.webSocketDebuggerUrl);
  cdp.on((m) => {
    const p = m.params;
    if (m.method === "Runtime.exceptionThrown") problems.push(`exception: ${p.exceptionDetails.exception?.description ?? p.exceptionDetails.text}`);
    else if (m.method === "Runtime.consoleAPICalled" && p.type === "error") problems.push(`console.error: ${p.args.map((a) => a.value ?? a.description).join(" ")}`);
    else if (m.method === "Log.entryAdded" && p.entry.level === "error" && !(/\/api\/me$/.test(p.entry.url ?? "") && /401/.test(p.entry.text))) problems.push(`log: ${p.entry.text} ${p.entry.url ?? ""}`); // the signed-out page's first /api/me answers 401
    else if (m.method === "Page.javascriptDialogOpening") cdp.send("Page.handleJavaScriptDialog", { accept: true }); // confirm() prompts on destructive actions
    else if (m.method === "Network.requestWillBeSent") urls.set(p.requestId, p.request.url);
    else if (m.method === "Network.loadingFailed" && !p.canceled && (urls.get(p.requestId) ?? "").startsWith(BASE)) problems.push(`request failed: ${urls.get(p.requestId)} ${p.errorText}`);
  });
  for (const d of ["Runtime", "Log", "Page", "Network"]) await cdp.send(`${d}.enable`);
  await cdp.send("Emulation.setDeviceMetricsOverride", { width: W, height: 800, deviceScaleFactor: 1, mobile: false });

  console.log("screens by role");
  await session("admin", "admin", PW.admin, ALL, true);
  await session("dept_admin", "fin_admin", PW.fin_admin, ALL, true);
  await session("builder", "fin_builder", PW.fin_builder, "chat agents servers systems", false);
  await session("user", "fin_user", PW.fin_user, "chat", false);
  await session("auditor", "auditor", PW.auditor, "dashboard savings security audit", true);
  await forcedPasswordChange();
  assert.deepEqual(problems, [], "page problems");
  console.log(`\nui smoke test passed. Screenshots: ${out}`);
} catch (e) {
  failed = true;
  console.error(`\nFAILED: ${e.message}`);
  if (problems.length) console.error("page problems:\n  " + problems.join("\n  "));
  if (cdp) try { await shot("failure"); console.error(`(screenshot of the failing page: ${path.join(out, "failure.png")})`); } catch { /* page may be gone */ }
} finally {
  cdp?.close();
  if (browser) { if (process.platform === "win32") spawnSync("taskkill", ["/pid", String(browser.pid), "/T", "/F"]); else browser.kill(); }
  await cleanup();
  await sleep(500); try { fs.rmSync(profile, { recursive: true, force: true, maxRetries: 5, retryDelay: 200 }); } catch { /* best effort: Windows may still hold the profile */ }
  process.exit(failed ? 1 : 0);
}
