// Gateway-side MCP client. The platform (not the model vendor) connects to registered MCP servers,
// so every tool call can be checked against policy and logged.
import dns from "node:dns/promises";
import net from "node:net";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";

const CONNECT_TIMEOUT = 15_000;
export const CALL_TIMEOUT = 30_000;

function blocked(ip) {
  // Cloud metadata / link-local and unspecified addresses are never legitimate MCP servers.
  if (net.isIPv4(ip)) return ip.startsWith("169.254.") || ip === "0.0.0.0";
  const l = ip.toLowerCase();
  return l === "::" || l.startsWith("fe80:") || l.includes("169.254.");
}

/** Throws if the URL is not a plain http(s) URL pointing somewhere safe to call. */
export async function assertSafeUrl(raw) {
  let u;
  try { u = new URL(raw); } catch { throw new Error("Invalid URL"); }
  if (u.protocol !== "http:" && u.protocol !== "https:") throw new Error("URL must be http(s)");
  if (u.username || u.password) throw new Error("URL must not contain credentials");
  const addrs = net.isIP(u.hostname) ? [{ address: u.hostname }] : await dns.lookup(u.hostname, { all: true }).catch(() => []);
  if (!addrs.length) throw new Error("Host does not resolve");
  if (addrs.some((a) => blocked(a.address))) throw new Error("Host address is not allowed");
  return u;
}

const timeout = (ms, what) => new Promise((_, rej) => setTimeout(() => rej(new Error(`${what} timed out`)), ms).unref());

/** Opens a connection; caller must close(). */
export async function openMcp(url) {
  const u = await assertSafeUrl(url);
  const client = new Client({ name: "ai-platform-gateway", version: "0.2.0" });
  const transport = new StreamableHTTPClientTransport(u, { requestInit: { redirect: "error" } });
  try {
    await Promise.race([client.connect(transport), timeout(CONNECT_TIMEOUT, "MCP connect")]);
  } catch (e) {
    await client.close().catch(() => {});
    throw e;
  }
  return { client, close: () => client.close().catch(() => {}) };
}

/** Connects once and returns the server's tool list (name, description, inputSchema). */
export async function discoverTools(url) {
  const { client, close } = await openMcp(url);
  try {
    const res = await client.listTools(undefined, { timeout: CONNECT_TIMEOUT });
    return res.tools.map((t) => ({ name: t.name, description: t.description ?? "", inputSchema: t.inputSchema }));
  } finally {
    await close();
  }
}

/** Flatten an MCP tool result to text for the model. */
export function resultText(result) {
  const parts = (result.content ?? []).map((c) => (c.type === "text" ? c.text : `[${c.type} content omitted]`));
  const text = parts.join("\n") || JSON.stringify(result.structuredContent ?? "");
  return text.length > 20_000 ? text.slice(0, 20_000) + "\n…[truncated]" : text;
}
