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

const lastUserText = (messages) => {
  const m = [...messages].reverse().find((x) => x.role === "user");
  if (!m) return "";
  return typeof m.content === "string" ? m.content : m.content.filter((b) => b.type === "text").map((b) => b.text).join(" ");
};

/**
 * Minimal stand-in for client.messages.stream(): streams fixed text and calls a tool once if offered.
 * A user message starting with "echo:" is repeated back, so tests can see exactly what the model received;
 * "leak:" / "leakpii:" make it emit a secret / a card number, to exercise the output gate.
 * Emits the same raw events as the real SDK (streamEvent), for the compatible API.
 */
function mockStream(params) {
  const handlers = {};
  const done = params.messages.some((m) => Array.isArray(m.content) && m.content.some((b) => b.type === "tool_result"));
  const tool = params.tools?.find((t) => t.name.endsWith("__add")) ?? params.tools?.[0];
  const callTool = tool && !done;
  const last = lastUserText(params.messages);
  const text = /^echo:/i.test(last) ? `[echo] ${last.slice(5).trim()}`
    : /^leak:/i.test(last) ? "Sure, here it is: AKIAIOSFODNN7EXAMPLE"       // model output containing a secret the input never had
    : /^leakpii:/i.test(last) ? "Card on file: 4111 1111 1111 1111"          // ...and personal financial data
    : (callTool ? "Let me use a tool. " : done ? "The tool returned a result. " : "Hello from the mock model. ") + `[${params.model}]`;
  const content = [{ type: "text", text }];
  if (callTool) content.push({ type: "tool_use", id: "toolu_mock", name: tool.name, input: tool.name.endsWith("__add") ? { a: 2, b: 3 } : {} });
  const usage = { input_tokens: 1000, output_tokens: 500 };
  const message = { id: "msg_mock", type: "message", role: "assistant", model: params.model, content, stop_reason: callTool ? "tool_use" : "end_turn", stop_sequence: null, usage };
  const emit = (ev, ...a) => handlers[ev]?.(...a);
  let aborted = false;
  return {
    on(ev, fn) { handlers[ev] = fn; return this; },
    abort() { aborted = true; },
    async finalMessage() {
      if (aborted) throw new Error("aborted");
      emit("streamEvent", { type: "message_start", message: { ...message, content: [], stop_reason: null, usage: { input_tokens: usage.input_tokens, output_tokens: 0 } } });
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
      emit("streamEvent", { type: "message_delta", delta: { stop_reason: message.stop_reason, stop_sequence: null }, usage: { output_tokens: usage.output_tokens } });
      emit("streamEvent", { type: "message_stop" });
      return message;
    },
  };
}
