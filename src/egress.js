// Outbound connection policy: where may the gateway connect on a user's behalf (MCP servers)?
//
// Threats handled: SSRF to cloud metadata / internal networks, DNS rebinding (the name resolves to a safe
// address when checked and to an internal one when connected), redirects to internal hosts, credentials
// sent over plain http, and open-ended egress in regulated environments (EGRESS_STRICT allowlist).
//
// The address check runs INSIDE the lookup that the socket uses, so the address that was validated is
// the address that is connected to. There is no gap to rebind into.
import dns from "node:dns";
import net from "node:net";
import http from "node:http";
import https from "node:https";
import { Readable } from "node:stream";
import { config } from "./config.js";

const blocked = new net.BlockList();   // never reachable, whatever the policy
const priv = new net.BlockList();      // internal networks: reachable only if policy allows
const add = (list, cidr) => { const [a, p] = cidr.split("/"); list.addSubnet(a, Number(p), net.isIPv6(a) ? "ipv6" : "ipv4"); };
[
  "0.0.0.0/8", "169.254.0.0/16", "224.0.0.0/4", "240.0.0.0/4", "100.100.100.200/32",   // unspecified, link-local + metadata, multicast, reserved, alibaba metadata
  "::/128", "fe80::/10", "fec0::/10", "ff00::/8", "fd00:ec2::254/128", "2001::/32", "2002::/16", "64:ff9b::/96", "64:ff9b:1::/48", // v6 equivalents, site-local, teredo, 6to4, nat64 (can embed v4 targets)
].forEach((c) => add(blocked, c));
[
  "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "100.64.0.0/10", "192.0.0.0/24",
  "::1/128", "fc00::/7",
].forEach((c) => add(priv, c));

/** Canonical form of an address; unwraps IPv4-mapped IPv6 so ::ffff:169.254.169.254 cannot sneak past IPv4 rules. */
function normalize(ip) {
  let a = String(ip).trim().replace(/^\[|\]$/g, "").split("%")[0].toLowerCase();
  if (net.isIPv6(a)) {
    try { a = new URL(`http://[${a}]`).hostname.slice(1, -1); } catch { return a; }
    // IPv4 carried inside IPv6: mapped (::ffff:a.b.c.d), translated (::ffff:0:a.b.c.d) and the deprecated compatible form (::a.b.c.d)
    const m = /^::(?:ffff:(?:0:)?)?([0-9a-f]{1,4}):([0-9a-f]{1,4})$/.exec(a);
    if (m) { const hi = parseInt(m[1], 16), lo = parseInt(m[2], 16); return `${hi >> 8}.${hi & 255}.${lo >> 8}.${lo & 255}`; }
  }
  return a;
}

/** "blocked" | "private" | "public" (anything unparseable is treated as blocked). */
export function classifyAddress(ip) {
  const a = normalize(ip);
  const fam = net.isIPv4(a) ? "ipv4" : net.isIPv6(a) ? "ipv6" : null;
  if (!fam) return "blocked";
  if (blocked.check(a, fam)) return "blocked";
  if (priv.check(a, fam)) return "private";
  return "public";
}

const bareHost = (h) => String(h).replace(/^\[|\]$/g, "").toLowerCase().replace(/\.$/, "");
export const matchHost = (host, patterns) =>
  patterns.some((p) => (p.startsWith("*.") ? host.endsWith(p.slice(1)) : host === p));

/** Checks that do not need DNS: scheme, credentials in the URL, https requirement, strict allowlist. */
export function schemeDecision(u, policy = config.egress) {
  if (u.protocol !== "http:" && u.protocol !== "https:") return "URL must be http(s)";
  if (u.username || u.password) return "URL must not contain credentials";
  const host = bareHost(u.hostname);
  if (u.protocol === "http:" && policy.requireTls && !matchHost(host, policy.allowHttpHosts)) {
    return "Plain http is not allowed here. Use https (or ask an admin to add the host to EGRESS_ALLOW_HTTP_HOSTS).";
  }
  if (policy.strict && !matchHost(host, policy.allowHosts)) return "Host is not on the egress allowlist";
  return null;
}

/** Checks on the resolved addresses. */
export function addressDecision(hostname, addrs, policy = config.egress) {
  const listed = matchHost(bareHost(hostname), policy.allowHosts);
  for (const a of addrs) {
    const c = classifyAddress(a);
    if (c === "blocked") return "Host address is not allowed";
    if (c === "private") {
      if (policy.privateMode === "deny") return "Internal addresses are not allowed";
      if (policy.privateMode === "allowlist" && !listed) return "Internal addresses are only allowed for hosts on the egress allowlist (EGRESS_ALLOW_HOSTS)";
    }
  }
  return null;
}

const resolveAll = (host) => new Promise((res, rej) => dns.lookup(host, { all: true, verbatim: true }, (e, a) => (e ? rej(e) : res(a))));

/** Early, friendly validation (used when a server is registered). The connection itself is checked again in safeLookup. */
export async function assertEgressUrl(raw, policy = config.egress) {
  let u;
  try { u = new URL(raw); } catch { throw new Error("Invalid URL"); }
  const s = schemeDecision(u, policy);
  if (s) throw new Error(s);
  const host = bareHost(u.hostname);
  const addrs = net.isIP(host) ? [{ address: host }] : await resolveAll(host).catch(() => []);
  if (!addrs.length) throw new Error("Host does not resolve");
  const a = addressDecision(host, addrs.map((x) => x.address), policy);
  if (a) throw new Error(a);
  return u;
}

function lookupFor(policy) {
  return function safeLookup(hostname, options, cb) {
    if (typeof options === "function") { cb = options; options = {}; }
    dns.lookup(hostname, { all: true, verbatim: true }, (err, addrs) => {
      if (err) return cb(err);
      const why = addressDecision(hostname, addrs.map((x) => x.address), policy);
      if (why) return cb(Object.assign(new Error(why), { code: "EEGRESS" }));
      if (options?.all) return cb(null, addrs);
      cb(null, addrs[0].address, addrs[0].family);
    });
  };
}

/** A fetch() that enforces the egress policy on every connection and refuses redirects. Pass it to HTTP clients. */
export function createEgressFetch(policy = config.egress) {
  const lookup = lookupFor(policy);
  return function egressFetch(input, init = {}) {
    return new Promise((resolve, reject) => {
      let u;
      try { u = new URL(typeof input === "string" || input instanceof URL ? input : input.url); } catch { return reject(new TypeError("Invalid URL")); }
      const s = schemeDecision(u, policy);
      if (s) return reject(new Error(s));
      const host = bareHost(u.hostname);
      if (net.isIP(host)) {          // literal IPs skip DNS, so check them here
        const a = addressDecision(host, [host], policy);
        if (a) return reject(new Error(a));
      }
      if (init.signal?.aborted) return reject(new DOMException("Aborted", "AbortError"));

      const headers = {};
      new Headers(init.headers ?? (typeof input === "object" && !(input instanceof URL) ? input.headers : undefined)).forEach((v, k) => { headers[k] = v; });
      const body = init.body == null ? null : typeof init.body === "string" ? Buffer.from(init.body) : init.body instanceof Uint8Array ? Buffer.from(init.body) : undefined;
      if (body === undefined) return reject(new TypeError("Unsupported request body type"));
      if (body) headers["content-length"] = String(body.length);

      const lib = u.protocol === "https:" ? https : http;
      const req = lib.request(u, { method: init.method ?? "GET", headers, lookup }, (res) => {
        if (res.statusCode >= 300 && res.statusCode < 400 && res.headers.location) {
          res.destroy();
          return reject(new TypeError("Redirects are not allowed"));
        }
        const h = new Headers();
        for (const [k, val] of Object.entries(res.headers)) for (const x of [].concat(val)) h.append(k, x);
        const noBody = (init.method ?? "GET") === "HEAD" || [204, 205, 304].includes(res.statusCode);
        if (noBody) res.resume();
        // A hostile server must not be able to stream the gateway out of memory.
        let received = 0;
        const cap = policy.maxResponseBytes ?? 10 * 1024 * 1024;
        res.on("data", (chunk) => { received += chunk.length; if (cap && received > cap) res.destroy(new Error("Response from the tool server was too large")); });
        resolve(new Response(noBody ? null : Readable.toWeb(res), { status: res.statusCode, statusText: res.statusMessage, headers: h }));
      });
      const abort = () => req.destroy(new DOMException("Aborted", "AbortError"));
      init.signal?.addEventListener("abort", abort, { once: true });
      req.on("close", () => init.signal?.removeEventListener("abort", abort));
      req.on("error", reject);
      if (body) req.write(body);
      req.end();
    });
  };
}

export const egressFetch = createEgressFetch();
