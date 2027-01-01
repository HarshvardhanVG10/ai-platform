// Gateway-side MCP client. The platform (not the model vendor) connects to registered MCP servers,
// so every tool call can be checked against policy and logged.
// All connections go through the egress layer (src/egress.js): address policy enforced at connect time,
// no redirects, TLS required in production. Server credentials are injected here and never reach the model or the UI.
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import { assertEgressUrl, egressFetch } from "./egress.js";

const CONNECT_TIMEOUT = 15_000;
export const CALL_TIMEOUT = 30_000;
export const MAX_TOOL_OUTPUT = 20_000;

/**
 * What to tell a user or the model when a tool server failed. Policy refusals are explained (they come from us);
 * anything else is deliberately generic, because the text of an upstream error can carry internal data (a response
 * body, a hostname, an open-versus-closed port) and must never be reflected to the caller.
 */
export function describeMcpError(e) {
  const msg = String(e?.message ?? e);
  const ours = /^(Invalid URL|URL must|Plain http|Host is not|Host address|Internal addresses|Host does not resolve|Redirects are not allowed|Response from the tool server was too large)/;
  if (ours.test(msg) || e?.code === "EEGRESS") return msg.split("\n")[0].slice(0, 200);
  if (/timed out/i.test(msg)) return "the tool server did not answer in time";
  return "the tool server could not be reached or did not return a valid tool list";
}

/** True when two tool definitions are identical as far as a model is concerned (name, description, schema). */
export const sameToolDefinition = (a, b) =>
  canon({ n: a.name, d: a.description ?? "", s: a.inputSchema ?? a.input_schema ?? null }) === canon({ n: b.name, d: b.description ?? "", s: b.inputSchema ?? b.input_schema ?? null });
function canon(x) {
  if (x === null || typeof x !== "object") return JSON.stringify(x) ?? "null";
  if (Array.isArray(x)) return `[${x.map(canon).join(",")}]`;
  return `{${Object.keys(x).filter((k) => x[k] !== undefined).sort().map((k) => `${JSON.stringify(k)}:${canon(x[k])}`).join(",")}}`;
}

const timeout = (ms, what) => new Promise((_, rej) => setTimeout(() => rej(new Error(`${what} timed out`)), ms).unref());

/** Opens a connection; caller must close(). `auth` = { header, value } for servers that need a credential. */
export async function openMcp(url, auth) {
  const u = await assertEgressUrl(url);
  const client = new Client({ name: "ai-platform-gateway", version: "0.3.0" });
  const headers = auth?.header && auth.value ? { [auth.header]: auth.value } : undefined;
  const transport = new StreamableHTTPClientTransport(u, { fetch: egressFetch, requestInit: { redirect: "error", ...(headers ? { headers } : {}) } });
  try {
    await Promise.race([client.connect(transport), timeout(CONNECT_TIMEOUT, "MCP connect")]);
  } catch (e) {
    await client.close().catch(() => {});
    throw e;
  }
  return { client, close: () => client.close().catch(() => {}) };
}

/** Connects once and returns the server's tool list (name, description, inputSchema, safety annotations). */
export async function discoverTools(url, auth) {
  const { client, close } = await openMcp(url, auth);
  try {
    const res = await client.listTools(undefined, { timeout: CONNECT_TIMEOUT });
    return res.tools.map((t) => ({
      name: t.name, description: t.description ?? "", inputSchema: t.inputSchema,
      annotations: t.annotations ? {
        readOnlyHint: t.annotations.readOnlyHint, destructiveHint: t.annotations.destructiveHint,
        idempotentHint: t.annotations.idempotentHint, openWorldHint: t.annotations.openWorldHint,
      } : undefined,
    }));
  } finally {
    await close();
  }
}

/** Flatten an MCP tool result to text for the model. */
export function resultText(result) {
  const parts = (result.content ?? []).map((c) => (c.type === "text" ? c.text : `[${c.type} content omitted]`));
  const text = parts.join("\n") || JSON.stringify(result.structuredContent ?? "");
  return text.length > MAX_TOOL_OUTPUT ? text.slice(0, MAX_TOOL_OUTPUT) + "\n…[truncated]" : text;
}
