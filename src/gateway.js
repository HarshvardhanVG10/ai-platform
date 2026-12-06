// The gateway: every model call goes through here.
//   authenticate -> policy (model/agent/tool allowlists) -> budget check -> call model (+ MCP tools) -> audit log
import { db, now, monthStart, v } from "./db.js";
import { client, Anthropic } from "./llm.js";
import { openMcp, resultText, CALL_TIMEOUT } from "./mcp.js";

export class PolicyError extends Error {
  constructor(status, message) { super(message); this.status = status; }
}

const MAX_TURNS = 6;                    // model <-> tool round trips per request
const MAX_OUT = Number(process.env.MAX_OUTPUT_TOKENS) || 8000;
const MAX_MESSAGES = 100;
const MAX_CHARS = 100_000;
const DEFAULT_SYSTEM = "You are a helpful, concise assistant. Use Markdown when it aids clarity.";

export const costOf = (model, inTok, outTok) =>
  (inTok * model.input_price_per_mtok + outTok * model.output_price_per_mtok) / 1e6;

const spent = (col, id) => // col is always a literal below, never user input
  db.prepare(`SELECT COALESCE(SUM(cost_usd),0) AS s FROM requests WHERE ${col} = ? AND ts >= ?`).get(id, monthStart()).s;

export const spentByUser = (id) => spent("user_id", id);
export const spentByTeam = (id) => spent("team_id", id);

function budgetProblem(user, extra = 0) {
  if (user.monthly_budget_usd != null && spentByUser(user.id) + extra >= user.monthly_budget_usd) {
    return "Your monthly budget has been used up.";
  }
  if (user.team_id) {
    const t = db.prepare("SELECT monthly_budget_usd FROM teams WHERE id = ?").get(user.team_id);
    if (t?.monthly_budget_usd != null && spentByTeam(user.team_id) + extra >= t.monthly_budget_usd) {
      return "Your team's monthly budget has been used up.";
    }
  }
  return null;
}

/** Decide whether this user may make this call, and with which model / agent / tool servers. */
export function resolve(user, { agentId, modelId }) {
  const isAdmin = user.role === "admin";
  if (!isAdmin && !user.team_id) throw new PolicyError(403, "Your account is not in a team. Ask an admin to assign one.");
  const teamHas = (table, col, id) =>
    isAdmin || !!db.prepare(`SELECT 1 FROM ${table} WHERE team_id = ? AND ${col} = ?`).get(user.team_id, id);

  let agent = null;
  let model;
  if (agentId != null) {
    agent = db.prepare("SELECT * FROM agents WHERE id = ?").get(agentId);
    if (!agent) throw new PolicyError(404, "Agent not found.");
    const usable = isAdmin || agent.owner_id === user.id ||
      (agent.status === "approved" && teamHas("team_agents", "agent_id", agent.id));
    if (!usable) throw new PolicyError(403, "You do not have access to this agent.");
    model = db.prepare("SELECT * FROM models WHERE id = ?").get(agent.model_id);
  } else {
    model = db.prepare("SELECT * FROM models WHERE id = ?").get(modelId);
    if (!model) throw new PolicyError(400, "Unknown model.");
  }
  if (!model.enabled) throw new PolicyError(403, `Model "${model.label}" is disabled.`);
  if (!teamHas("team_models", "model_id", model.id)) {
    throw new PolicyError(403, `Your team is not allowed to use model "${model.label}".`);
  }

  const budget = budgetProblem(user);
  if (budget) throw new PolicyError(429, budget);

  // Tools = the agent's servers, limited to ones with an approved+active version AND allowed for this team.
  let servers = [];
  if (agent) {
    servers = db.prepare(
      `SELECT s.id, s.slug, s.name, v.url, v.tools_json, v.version
       FROM agent_servers a JOIN mcp_servers s ON s.id = a.server_id
       JOIN mcp_versions v ON v.server_id = s.id AND v.is_active = 1 AND v.status = 'approved'
       WHERE a.agent_id = ?`,
    ).all(agent.id).filter((s) => teamHas("team_servers", "server_id", s.id));
  }
  return { agent, model, servers };
}

function validateMessages(messages) {
  if (!Array.isArray(messages) || messages.length === 0 || messages.length > MAX_MESSAGES) {
    return `messages must be a non-empty array (max ${MAX_MESSAGES})`;
  }
  let chars = 0;
  for (const m of messages) {
    if (!m || (m.role !== "user" && m.role !== "assistant") || typeof m.content !== "string") {
      return "each message needs role 'user'|'assistant' and string content";
    }
    chars += m.content.length;
  }
  if (messages[0].role !== "user" || messages.at(-1).role !== "user") return "conversation must start and end with a user message";
  if (chars > MAX_CHARS) return "conversation too long";
  return null;
}

function logRequest(user, r) {
  const agent = r.agentId != null ? db.prepare("SELECT name FROM agents WHERE id = ?").get(r.agentId) : null;
  const res = db.prepare(
    `INSERT INTO requests (ts, user_id, username, team_id, team_name, agent_id, agent_name, model, status, error,
       input_tokens, output_tokens, cost_usd, latency_ms, tool_calls)
     VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
  ).run(
    now(), user.id, user.username, v(user.team_id), v(user.team_name), v(r.agentId), v(agent?.name), v(r.model),
    r.status, v(r.error), r.inTok ?? 0, r.outTok ?? 0, r.cost ?? 0, r.latency ?? 0, r.toolCount ?? 0,
  );
  return Number(res.lastInsertRowid);
}

function describeError(err) {
  if (err instanceof Anthropic.CredentialsError || err instanceof Anthropic.AuthenticationError) {
    return "The platform's model credentials are invalid. Contact an administrator.";
  }
  if (err instanceof Anthropic.RateLimitError) return "The model provider is rate limiting requests. Try again shortly.";
  if (err instanceof Anthropic.APIError) return `Model provider error ${err.status}: ${err.message}`;
  console.error(err);
  return "Something went wrong.";
}

export async function handleChat(req, res) {
  const started = Date.now();
  const user = req.user;
  const { messages, agentId, modelId } = req.body ?? {};

  const bad = validateMessages(messages);
  if (bad) return res.status(400).json({ error: bad });

  let ctx;
  try {
    ctx = resolve(user, { agentId: agentId ?? null, modelId });
  } catch (e) {
    if (!(e instanceof PolicyError)) throw e;
    const m = modelId != null ? db.prepare("SELECT deployment FROM models WHERE id = ?").get(modelId) : null;
    logRequest(user, { status: "denied", error: e.message, agentId: agentId ?? null, model: m?.deployment, latency: Date.now() - started });
    return res.status(e.status).json({ error: e.message });
  }
  const { agent, model, servers } = ctx;

  res.writeHead(200, { "Content-Type": "text/event-stream", "Cache-Control": "no-cache, no-transform", Connection: "keep-alive" });
  const send = (event, data) => !res.writableEnded && res.write(`event: ${event}\ndata: ${JSON.stringify(data)}\n\n`);

  let aborted = false;
  let current;
  res.on("close", () => { if (!res.writableEnded) { aborted = true; current?.abort(); } });

  const conns = [];                 // open MCP connections, closed in `finally`
  const route = new Map();          // model-visible tool name -> { conn, server, tool }
  const tools = [];                 // tool definitions sent to the model
  const toolLog = [];               // per-call audit rows
  let inTok = 0, outTok = 0, status = "ok", errMsg = null;

  try {
    // Connect to each approved server; only tools pinned in the approved snapshot are exposed.
    for (const s of servers) {
      try {
        const pinned = new Set(JSON.parse(s.tools_json).map((t) => t.name));
        const conn = await openMcp(s.url);
        conns.push(conn);
        const live = await conn.client.listTools(undefined, { timeout: 15_000 });
        for (const t of live.tools.filter((t) => pinned.has(t.name))) {
          const name = `${s.slug}__${t.name}`.slice(0, 64);
          route.set(name, { conn, server: s.slug, tool: t.name });
          tools.push({ name, description: t.description ?? "", input_schema: t.inputSchema });
        }
      } catch (e) {
        send("notice", { text: `Tool server "${s.name}" is unavailable (${e.message}).` });
      }
    }

    const msgs = messages.map(({ role, content }) => ({ role, content }));
    const system = agent ? agent.system_prompt : DEFAULT_SYSTEM;

    for (let turn = 0; turn < MAX_TURNS && !aborted; turn++) {
      const stream = client.messages.stream({
        model: model.deployment, max_tokens: MAX_OUT, system, messages: msgs, ...(tools.length ? { tools } : {}),
      });
      current = stream;
      stream.on("text", (d) => send("delta", { text: d }));
      const final = await stream.finalMessage();
      inTok += final.usage.input_tokens;
      outTok += final.usage.output_tokens;

      if (final.stop_reason === "refusal") { send("notice", { text: "The model declined to answer this request." }); break; }
      if (final.stop_reason === "max_tokens") { send("notice", { text: "Response was cut off (length limit reached)." }); break; }
      if (final.stop_reason !== "tool_use") break;

      const over = budgetProblem(user, costOf(model, inTok, outTok));
      if (over) { send("notice", { text: `${over} Stopped before running tools.` }); break; }

      msgs.push({ role: "assistant", content: final.content });
      const results = [];
      for (const block of final.content.filter((b) => b.type === "tool_use")) {
        const r = route.get(block.name);
        const t0 = Date.now();
        let ok = false, content;
        if (!r) {
          content = "Tool not available.";
        } else {
          try {
            const out = await r.conn.client.callTool({ name: r.tool, arguments: block.input ?? {} }, undefined, { timeout: CALL_TIMEOUT });
            ok = !out.isError;
            content = resultText(out);
          } catch (e) {
            content = `Tool call failed: ${e.message}`;
          }
        }
        toolLog.push({ server: r?.server ?? "?", tool: r?.tool ?? block.name, ok, ms: Date.now() - t0 });
        send("tool", { name: r ? `${r.server}/${r.tool}` : block.name, ok });
        results.push({ type: "tool_result", tool_use_id: block.id, content, ...(ok ? {} : { is_error: true }) });
      }
      msgs.push({ role: "user", content: results });
      if (turn === MAX_TURNS - 1) send("notice", { text: "Stopped: tool-use step limit reached." });
    }
    if (aborted) { status = "error"; errMsg = "aborted by client"; }
  } catch (e) {
    status = "error";
    errMsg = aborted ? "aborted by client" : describeError(e);
  } finally {
    await Promise.all(conns.map((c) => c.close()));
  }

  const cost = costOf(model, inTok, outTok);
  const requestId = logRequest(user, {
    status, error: errMsg, agentId: agent?.id ?? null, model: model.deployment,
    inTok, outTok, cost, latency: Date.now() - started, toolCount: toolLog.length,
  });
  const ins = db.prepare("INSERT INTO tool_calls (request_id, ts, server_slug, tool, ok, latency_ms) VALUES (?,?,?,?,?,?)");
  for (const t of toolLog) ins.run(requestId, now(), t.server, t.tool, t.ok ? 1 : 0, t.ms);

  if (status === "ok") send("done", { usage: { input: inTok, output: outTok, costUsd: cost } });
  else if (!aborted) send("error", { error: errMsg });
  res.end();
}
