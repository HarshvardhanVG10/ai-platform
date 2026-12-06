// A tiny MCP server (Streamable HTTP) to practise registering and approving tools.
//   node demo-mcp-server.js   ->  http://127.0.0.1:3100/mcp
import express from "express";
import { z } from "zod";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";

const PORT = Number(process.env.DEMO_MCP_PORT) || 3100;

function build() {
  const s = new McpServer({ name: "demo-tools", version: "1.0.0" });
  s.registerTool("add", { description: "Add two numbers", inputSchema: { a: z.number(), b: z.number() } },
    async ({ a, b }) => ({ content: [{ type: "text", text: String(a + b) }] }));
  s.registerTool("current_time", { description: "Current UTC date and time", inputSchema: {} },
    async () => ({ content: [{ type: "text", text: new Date().toISOString() }] }));
  return s;
}

const app = express();
app.use(express.json());
app.post("/mcp", async (req, res) => {
  const server = build();
  const transport = new StreamableHTTPServerTransport({ sessionIdGenerator: undefined }); // stateless
  res.on("close", () => { transport.close(); server.close(); });
  await server.connect(transport);
  await transport.handleRequest(req, res, req.body);
});
app.all("/mcp", (_req, res) => res.status(405).json({ error: "Use POST" }));

app.listen(PORT, "127.0.0.1", () => console.log(`Demo MCP server at http://127.0.0.1:${PORT}/mcp`));
