// Model provider: Azure AI Foundry, Anthropic's API, or a built-in mock for offline testing.
import Anthropic from "@anthropic-ai/sdk";
import { AnthropicFoundry } from "@anthropic-ai/foundry-sdk";

export const providerName = process.env.MOCK_LLM === "1" ? "mock"
  : process.env.ANTHROPIC_FOUNDRY_API_KEY ? "foundry" : "anthropic";

export const client =
  providerName === "mock" ? { messages: { stream: mockStream } }
  : providerName === "foundry" ? new AnthropicFoundry()
  : new Anthropic();

export { Anthropic };

/** Minimal stand-in for client.messages.stream(): streams fixed text and calls a tool once if offered. */
function mockStream(params) {
  let onText;
  const done = params.messages.some((m) => Array.isArray(m.content) && m.content.some((b) => b.type === "tool_result"));
  const tool = params.tools?.find((t) => t.name.endsWith("__add")) ?? params.tools?.[0];
  const callTool = tool && !done;
  const text = (callTool ? "Let me use a tool. " : done ? "The tool returned a result. " : "Hello from the mock model. ") + `[${params.model}]`;
  const content = [{ type: "text", text }];
  if (callTool) content.push({ type: "tool_use", id: "toolu_mock", name: tool.name, input: tool.name.endsWith("__add") ? { a: 2, b: 3 } : {} });
  return {
    on(ev, fn) { if (ev === "text") onText = fn; return this; },
    abort() {},
    async finalMessage() {
      onText?.(text);
      return { content, stop_reason: callTool ? "tool_use" : "end_turn", usage: { input_tokens: 1000, output_tokens: 500 } };
    },
  };
}
