// Model provider: Azure AI Foundry, Anthropic's API, or a built-in mock for offline testing.
import Anthropic from "@anthropic-ai/sdk";
import { AnthropicFoundry } from "@anthropic-ai/foundry-sdk";
import { config } from "./config.js";

export const providerName = config.mockLlm ? "mock"
  : process.env.ANTHROPIC_FOUNDRY_API_KEY ? "foundry" : "anthropic";

export const client =
  providerName === "mock" ? { messages: { stream: mockStream } }
  : providerName === "foundry" ? new AnthropicFoundry()
  : new Anthropic();

export { Anthropic };

/** The text of the most recent user message that has any (tool results carry none). */
const promptText = (messages) => {
  for (const m of [...messages].reverse()) {
    if (m.role !== "user") continue;
    const t = typeof m.content === "string" ? m.content : m.content.filter((b) => b.type === "text").map((b) => b.text).join(" ");
    if (t) return t;
  }
  return "";
};
const toolResultTexts = (messages) => messages.flatMap((m) => (Array.isArray(m.content) ? m.content.filter((b) => b.type === "tool_result") : []))
  .map((b) => (typeof b.content === "string" ? b.content : (b.content ?? []).map((x) => x.text ?? "").join("")));
const countCC = (x) => (Array.isArray(x) ? x.reduce((n, y) => n + countCC(y), 0) : x && typeof x === "object" ? (x.cache_control ? 1 : 0) + Object.values(x).reduce((n, y) => n + (y && typeof y === "object" ? countCC(y) : 0), 0) : 0);

let mockCalls = 0;                 // for "count:": proves whether an answer was generated or replayed from the response cache
const mockPrefixes = new Set();    // remembers which prompt prefixes were written to the (simulated) provider cache

/**
 * Minimal stand-in for client.messages.stream(). By default it streams fixed text and calls a tool once if offered.
 * The first word of a user message can select a behaviour, so tests can see exactly what the platform did:
 *   echo:X      repeat X            leak: / leakpii:   emit a secret / a card number (output gate)
 *   params:     describe the request it received (cache breakpoints, tools, max_tokens...)
 *   steps:N     call the add tool N times, then finish        parallel:N   call a tool N times in one turn
 *   same:       keep calling the add tool with identical arguments   ctx:N   call big_report N times, then report what context it still holds
 *   long:       an answer cut off by the output limit, finished when asked to continue
 *   sleep:MS    answer after MS milliseconds (abortable)      count:       answer with a counter (a repeated answer proves a cache hit)
 * Prompt caching is simulated: with a cache breakpoint, the first call on a prefix reports cache writes and later ones cache reads.
 * MOCK_REJECT_CACHE=1 makes it refuse cache_control, like a provider that does not support it.
 * Emits the same raw events as the real SDK (streamEvent), for the compatible API.
 */
function mockStream(params) {
  const handlers = {};
  const all = params.messages;
  const results = toolResultTexts(all);
  const done = results.length > 0;
  const find = (n) => params.tools?.find((t) => t.name.endsWith(`__${n}`));
  const tool = find("add") ?? params.tools?.[0];
  const prompt = promptText(all);
  const continued = all.some((m) => m.role === "user" && typeof m.content === "string" && m.content.startsWith("Continue exactly"));
  const mode = /^(echo|leak|leakpii|params|steps|parallel|same|ctx|long|sleep|count):\s*(.*)$/is.exec(continued ? "long:" : prompt);
  const arg = mode?.[2] ?? "";
  const use = (t, input, n = 0) => ({ type: "tool_use", id: `toolu_mock_${results.length}_${n}`, name: t.name, input });
  const add = (n = 0) => use(tool, tool.name.endsWith("__add") ? { a: 2 + results.length, b: 3 } : {}, n); // arguments vary per step, like a real agent making progress

  let text, uses = [], stop = "end_turn", delayMs = 0;
  switch (mode?.[1]?.toLowerCase()) {
    case "echo": text = `[echo] ${arg.trim()}`; break;
    case "leak": text = "Sure, here it is: AKIAIOSFODNN7EXAMPLE"; break;       // model output containing a secret the input never had
    case "leakpii": text = "Card on file: 4111 1111 1111 1111"; break;          // ...and personal financial data
    case "params": text = JSON.stringify({ cacheBreakpoints: countCC([params.tools, params.system, params.messages]), tools: params.tools?.length ?? 0, maxTokens: params.max_tokens, messages: all.length, model: params.model }); break;
    case "steps": if (tool && results.length < Number(arg)) { text = `step ${results.length + 1}. `; uses = [add()]; stop = "tool_use"; } else text = `done after ${results.length} steps`; break;
    case "parallel": {
      const t = find("slow") ?? tool;
      if (t && !done) { text = "Running in parallel. "; uses = Array.from({ length: Number(arg) || 2 }, (_, i) => use(t, t.name.endsWith("__add") ? { a: i, b: 1 } : { ms: 700, n: i }, i)); stop = "tool_use"; }
      else text = `results=${results.length}`;
      break;
    }
    case "same": if (tool && results.length < 12) { text = "Trying again. "; uses = [use(tool, { a: 1, b: 1 })]; stop = "tool_use"; } else text = `gave up after ${results.length}`; break;
    case "ctx": {
      const big = find("big_report");
      if (big && results.length < Number(arg)) { text = `report ${results.length + 1}. `; uses = [use(big, { n: results.length })]; stop = "tool_use"; }
      else text = `ctx max=${Math.max(0, ...results.map((r) => r.length))} cleared=${results.filter((r) => r.startsWith("[Earlier tool result removed")).length}`;
      break;
    }
    case "long": text = continued ? "PART2-end" : "PART1-begin "; stop = continued ? "end_turn" : "max_tokens"; break;
    case "sleep": delayMs = Number(arg) || 1000; text = "slept"; break;
    case "count": text = `count=${++mockCalls}`; break;
    default: {
      const callTool = tool && !done;
      text = (callTool ? "Let me use a tool. " : done ? "The tool returned a result. " : "Hello from the mock model. ") + `[${params.model}]`;
      if (callTool) { uses = [add()]; stop = "tool_use"; }
    }
  }
  const content = [{ type: "text", text }, ...uses];

  // simulated provider-side prompt caching
  let usage = { input_tokens: 1000, output_tokens: 500 };
  const cached = countCC([params.tools, params.system, params.messages]) > 0;
  const prefix = JSON.stringify([params.model, params.tools?.map((t) => t.name), typeof params.system === "string" ? params.system : params.system?.map((b) => b.text)]);
  if (cached) {
    if (process.env.MOCK_REJECT_CACHE === "1") usage = null;
    else if (mockPrefixes.has(prefix)) usage = { input_tokens: 100, cache_read_input_tokens: 900, output_tokens: 500 };
    else { mockPrefixes.add(prefix); usage = { input_tokens: 100, cache_creation_input_tokens: 900, output_tokens: 500 }; }
  }
  const message = { id: "msg_mock", type: "message", role: "assistant", model: params.model, content, stop_reason: stop, stop_sequence: null, usage: usage ?? { input_tokens: 0, output_tokens: 0 } };
  const emit = (ev, ...a) => handlers[ev]?.(...a);
  let aborted = false, wake = null;
  return {
    on(ev, fn) { handlers[ev] = fn; return this; },
    abort() { aborted = true; wake?.(); },
    async finalMessage() {
      if (usage === null) throw Object.assign(new Error("cache_control is not supported by this deployment"), { status: 400 });
      if (delayMs) await new Promise((resolve) => { const t = setTimeout(resolve, delayMs); wake = () => { clearTimeout(t); resolve(); }; });
      if (aborted) throw new Error("aborted");
      emit("streamEvent", { type: "message_start", message: { ...message, content: [], stop_reason: null, usage: { ...message.usage, output_tokens: 0 } } });
      content.forEach((b, i) => {
        if (b.type === "text") {
          emit("streamEvent", { type: "content_block_start", index: i, content_block: { type: "text", text: "" } });
          emit("streamEvent", { type: "content_block_delta", index: i, delta: { type: "text_delta", text: b.text } });
          emit("text", b.text);
        } else {
          emit("streamEvent", { type: "content_block_start", index: i, content_block: { type: "tool_use", id: b.id, name: b.name, input: {} } });
          emit("streamEvent", { type: "content_block_delta", index: i, delta: { type: "input_json_delta", partial_json: JSON.stringify(b.input) } });
        }
        emit("streamEvent", { type: "content_block_stop", index: i });
      });
      emit("streamEvent", { type: "message_delta", delta: { stop_reason: message.stop_reason, stop_sequence: null }, usage: { output_tokens: message.usage.output_tokens } });
      emit("streamEvent", { type: "message_stop" });
      return message;
    },
  };
}
