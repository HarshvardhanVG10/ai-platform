// Production-mode behaviour: refuses to start insecurely, serves TLS with HSTS and __Host- cookies, forces the first
// admin to change their password, and applies the strict egress policy.   Run: npm run test:production
// The TLS part needs the `openssl` command to make a throw-away certificate; it is skipped (and says so) if that is missing.
import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import https from "node:https";
import os from "node:os";
import path from "node:path";
import { execFileSync } from "node:child_process";
import { boot, runToExit, cleanup, reporter } from "./harness.mjs";

const rep = reporter();
const ok = rep.ok;
const DIR = fs.mkdtempSync(path.join(os.tmpdir(), "aip-prod-"));
const KEY = `k1:${crypto.randomBytes(32).toString("base64")}`;
const ADMIN_PW = "Onyx-Meadow-8842";
const base = (name, extra = {}) => ({
  PLATFORM_ENV: "production", MOCK_LLM: "0", ANTHROPIC_API_KEY: "sk-ant-test-not-a-real-key", ANTHROPIC_FOUNDRY_API_KEY: "",
  DB_FILE: path.join(DIR, `${name}.db`), PLATFORM_MASTER_KEY: KEY, ...extra,
});

let certPem = null;
try {
  execFileSync("openssl", ["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", path.join(DIR, "key.pem"), "-out", path.join(DIR, "cert.pem"),
    "-days", "1", "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost,IP:127.0.0.1"], { stdio: "pipe" });
  certPem = fs.readFileSync(path.join(DIR, "cert.pem"));
} catch { /* openssl not available */ }

try {
  console.log("startup refusal");
  let r = await runToExit(["server.js"], base("a", { PLATFORM_MASTER_KEY: "" }));
  assert.equal(r.code, 1);
  for (const w of ["Refusing to start in production", "HTTPS is required", "PLATFORM_MASTER_KEY"]) assert.match(r.out, new RegExp(w));
  ok("production without TLS and a master key refuses to start, and says why");

  r = await runToExit(["server.js"], base("b", { TRUST_PROXY: "loopback", MOCK_LLM: "1" }));
  assert.equal(r.code, 1); assert.match(r.out, /MOCK_LLM/);
  ok("production refuses the mock model");

  r = await runToExit(["server.js"], base("c", { TRUST_PROXY: "loopback" }));
  assert.equal(r.code, 1); assert.match(r.out, /ADMIN_PASSWORD/); assert.ok(!/password:\s+\S/i.test(r.out.replace(/ADMIN_PASSWORD[^\n]*/g, "")));
  r = await runToExit(["server.js"], base("d", { TRUST_PROXY: "loopback", ADMIN_PASSWORD: "admin" }));
  assert.equal(r.code, 1); assert.match(r.out, /rejected/);
  ok("first start needs an explicit, strong ADMIN_PASSWORD; a password is never generated into production logs");

  console.log("behind a TLS-terminating proxy");
  await boot("proxy-mode", ["server.js"], base("e", { PORT: 3972, TRUST_PROXY: "loopback", ADMIN_PASSWORD: ADMIN_PW }), "AI platform running");
  let res = await fetch("http://127.0.0.1:3972/api/me");
  assert.equal(res.status, 426);
  res = await fetch("http://127.0.0.1:3972/api/me", { headers: { "x-forwarded-proto": "https" } });
  assert.equal(res.status, 401);
  assert.equal((await fetch("http://127.0.0.1:3972/healthz")).status, 200);
  ok("plain http is refused (426); the proxy's X-Forwarded-Proto is honoured; health probes still work");

  if (!certPem) {
    console.log("  - TLS checks skipped: the `openssl` command is not available on this machine");
  } else {
    console.log("native TLS");
    const PORT = 3971;
    await boot("tls", ["server.js"], base("f", { PORT, ADMIN_PASSWORD: ADMIN_PW, TLS_CERT_FILE: path.join(DIR, "cert.pem"), TLS_KEY_FILE: path.join(DIR, "key.pem") }), "AI platform running at https://");

    const call = (p, { method = "GET", body, cookie } = {}) => new Promise((resolve, reject) => {
      const data = body === undefined ? null : JSON.stringify(body);
      const req = https.request({
        host: "127.0.0.1", port: PORT, path: p, method, ca: certPem, servername: "localhost",
        headers: { ...(data ? { "content-type": "application/json", "content-length": Buffer.byteLength(data) } : {}), ...(cookie ? { cookie } : {}) },
      }, (rs) => {
        const protocol = rs.socket.getProtocol(); // read now: the socket is detached by the time the body ends
        let text = ""; rs.on("data", (d) => (text += d));
        rs.on("end", () => { let json = null; try { json = JSON.parse(text); } catch { /* not json */ } resolve({ status: rs.statusCode, headers: rs.headers, text, json, protocol }); });
      });
      req.on("error", reject); if (data) req.write(data); req.end();
    });

    res = await call("/healthz");
    assert.equal(res.status, 200); assert.match(res.protocol, /^TLSv1\.[23]$/);
    assert.match(res.headers["strict-transport-security"], /max-age=31536000/);
    await assert.rejects(() => fetch(`http://127.0.0.1:${PORT}/healthz`));
    ok("served over TLS 1.2+ with HSTS; plain http to the TLS port does not work");

    res = await call("/api/auth/login", { method: "POST", body: { username: "admin", password: ADMIN_PW } });
    assert.equal(res.status, 200); assert.equal(res.json.mustChangePassword, true);
    const sc = res.headers["set-cookie"][0];
    assert.match(sc, /^__Host-sid=/); assert.match(sc, /; Secure/); assert.match(sc, /HttpOnly/); assert.match(sc, /SameSite=Strict/); assert.match(sc, /Path=\//); assert.ok(!/Domain=/i.test(sc));
    const cookie = sc.split(";")[0];
    ok("session cookie is __Host- prefixed, Secure, HttpOnly, SameSite=Strict, with no Domain");

    res = await call("/api/admin/users", { cookie });
    assert.equal(res.status, 403); assert.equal(res.json.code, "PASSWORD_CHANGE_REQUIRED");
    res = await call("/api/me", { cookie });
    assert.equal(res.status, 200); assert.equal(res.json.mustChangePassword, true); assert.equal(res.json.production, true);
    res = await call("/api/auth/password", { method: "POST", cookie, body: { currentPassword: ADMIN_PW, newPassword: "admin-admin-admin" } });
    assert.equal(res.status, 400);
    res = await call("/api/auth/password", { method: "POST", cookie, body: { currentPassword: ADMIN_PW, newPassword: "Quiet-Lantern-3916" } });
    assert.equal(res.status, 200);
    assert.equal((await call("/api/admin/users", { cookie })).status, 200);
    assert.equal((await call("/api/auth/login", { method: "POST", body: { username: "admin", password: ADMIN_PW } })).status, 401);
    ok("the bootstrap admin is locked to the password-change screen until they set their own password");

    for (const [url, why] of [["http://mcp.example.com/mcp", /Plain http/], ["https://127.0.0.1:9/mcp", /allowlist/], ["https://169.254.169.254/latest", /not allowed/]]) {
      res = await call("/api/mcp/servers", { method: "POST", cookie, body: { name: `Probe ${Math.random()}`, url } });
      assert.equal(res.status, 400, url); assert.match(res.json.error, why, url);
    }
    ok("production egress policy: no plain http, no internal addresses unless allowlisted, never the metadata service");
  }

  console.log(`\nAll ${rep.passed} production checks passed.`);
} catch (e) {
  console.error("\nFAILED:", e.stack ?? e.message ?? e);
  process.exitCode = 1;
} finally {
  await cleanup();
  try { fs.rmSync(DIR, { recursive: true, force: true }); } catch { /* temp files */ }
}
