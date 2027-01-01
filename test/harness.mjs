// Shared helpers for the end-to-end suites: boot child processes, a cookie-aware HTTP session, SSE parsing.
import { spawn } from "node:child_process";

const children = [];

/** Starts `node <args>` and resolves when its output contains readyText. Rejects if it exits first (or `expectExit`). */
export function boot(name, args, env, readyText) {
  return new Promise((resolve, reject) => {
    const p = spawn(process.execPath, ["--no-warnings", ...args], { env: { ...process.env, ...env }, stdio: ["ignore", "pipe", "pipe"] });
    children.push(p);
    let out = "";
    const onData = (d) => { out += d; if (out.includes(readyText)) resolve(p); };
    p.stdout.on("data", onData);
    p.stderr.on("data", (d) => { out += d; });
    p.on("exit", (c) => reject(new Error(`${name} exited ${c}\n${out}`)));
    setTimeout(() => reject(new Error(`${name} did not start\n${out}`)), 20000).unref();
  });
}

/** Runs `node <args>` to completion and returns { code, out }. For startup-refusal checks. */
export function runToExit(args, env) {
  return new Promise((resolve) => {
    const p = spawn(process.execPath, ["--no-warnings", ...args], { env: { ...process.env, ...env }, stdio: ["ignore", "pipe", "pipe"] });
    let out = "";
    p.stdout.on("data", (d) => { out += d; });
    p.stderr.on("data", (d) => { out += d; });
    p.on("exit", (code) => resolve({ code, out }));
    setTimeout(() => p.kill(), 15000).unref();
  });
}

/** Stops every child process and waits until each has really exited (on Windows a killed process can still hold its files). */
export async function cleanup() {
  await Promise.all(children.map((c) => new Promise((resolve) => {
    if (c.exitCode !== null || c.signalCode) return resolve();
    c.once("exit", resolve);
    c.kill();
    setTimeout(resolve, 3000).unref();
  })));
}

export class Session {
  cookie = "";
  constructor(base, cookieName = "sid") { this.base = base; this.cookieName = cookieName; }
  async req(method, url, body, headers = {}) {
    const res = await fetch(this.base + url, {
      method, headers: { "Content-Type": "application/json", ...(this.cookie ? { Cookie: this.cookie } : {}), ...headers },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
    const set = res.headers.get("set-cookie");
    if (set) this.cookie = set.split(";")[0];
    this.lastSetCookie = set;
    const text = await res.text();
    let json; try { json = JSON.parse(text); } catch { json = null; }
    return { status: res.status, json, text, headers: res.headers };
  }
  get = (u, h) => this.req("GET", u, undefined, h);
  post = (u, b = {}, h) => this.req("POST", u, b, h);
  put = (u, b = {}, h) => this.req("PUT", u, b, h);
  patch = (u, b, h) => this.req("PATCH", u, b, h);
  delete = (u, h) => this.req("DELETE", u, undefined, h);
  async login(username, password) { return this.post("/api/auth/login", { username, password }); }
  /** Parses the SSE stream from /api/chat into {events, status}. */
  async chat(body) {
    const r = await this.post("/api/chat", body);
    if (r.status !== 200) return { status: r.status, error: r.json?.error, events: [] };
    const events = r.text.split("\n\n").filter(Boolean).map((blk) => ({
      event: /event: (\w+)/.exec(blk)[1], data: JSON.parse(/data: (.*)/.exec(blk)[1]),
    }));
    return { status: 200, events, text: events.filter((e) => e.event === "delta").map((e) => e.data.text).join("") };
  }
}

/** Counter + logger for test output. */
export function reporter() {
  let passed = 0;
  return { ok: (name) => { passed++; console.log(`  ✓ ${name}`); }, get passed() { return passed; } };
}
