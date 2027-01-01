# Governed agentic systems (LangGraph, CrewAI, custom)

How to run an agent you build in your own code, with your own framework, and still have the platform's controls on every model call.

## Two ways to build an agent here

| | Inside the platform | External **system** |
|---|---|---|
| What it is | A prompt, a model and approved MCP tools, run by the gateway's tool loop | Any code: LangGraph, LangChain, CrewAI, the Claude Agent SDK, your own loop |
| Where the logic runs | The gateway | Your process |
| Good for | Simple assistants, chat with tools, quick pilots | Multi-step graphs, branching, your own tools and data, long-running workflows, existing code |
| Who calls the model | The gateway | Your code, through the gateway's compatible API |
| Governed by | Everything in [ENTERPRISE-READINESS.md](ENTERPRISE-READINESS.md) | The same, applied at the model boundary |

An external system keeps full control of orchestration (state, branching, retries, checkpoints, human-in-the-loop). The platform controls **what it may send to which model, how much it may spend, and records what happened.**

## What the platform does for an external system

Every call to `POST /v1/messages` is:
1. **Authenticated** with the system's API key. Keys are hashed, expire, and stop working the instant the system is suspended.
2. **Rate limited and budgeted** per system, on top of its team's and department's budgets.
3. **Checked against policy:** the model must be granted to the system's team *and* department, and approved for the classification of data the system declared.
4. **Scanned by DLP** on system prompts, every message (including assistant turns, since history comes from your code), **tool arguments, tool definitions, stop sequences and tool results**. Secrets can be blocked, personal identifiers redacted (blocked where text cannot be rewritten safely, such as tool arguments), injection patterns flagged.
5. **Audited** with the run id and step you supply, so a whole run can be traced.

What it does **not** do: it does not see or control the tools you run in your own process. It sees the model asking for a tool (`tool_use`) and, on the next call, the result you send back (`tool_result`), which it scans. You remain responsible for what your tools do.

## Register a system

1. **Propose it** (*Build → Systems*, or `POST /api/systems`). Give it a name, framework, the team it belongs to, and the **highest classification of data it will handle**. That classification restricts which models it can use (a model approved only for `internal` data is refused for a system that handles `confidential` data), and it cannot exceed the department's clearance.
2. **Someone else approves it** (a department admin, or a platform admin). Raising the classification later sends it back for approval.
3. **Issue a key** (*Systems → New key*). It is shown once. Store it in your secret manager. Keys expire (default 90 days); have a rotation reminder.

```bash
curl -sS https://ai.example.com/api/systems -H 'Content-Type: application/json' -b cookies.txt \
  -d '{"name":"Support Graph","framework":"langgraph","teamId":3,"classification":"internal"}'
```

The system runs as a service account (`svc.support_graph`) in its team, so it appears in usage, cost and audit like any user.

## Call it

The API is Anthropic-compatible. Point any Anthropic client at the platform.

```bash
curl https://ai.example.com/v1/messages \
  -H 'x-api-key: apk_...' -H 'content-type: application/json' \
  -H 'x-platform-run-id: order-4711' -H 'x-platform-step: classify' \
  -d '{"model":"claude-opus-5-5","max_tokens":512,"messages":[{"role":"user","content":"Summarise this ticket"}]}'
```

`GET /v1/models` lists what the key may use. `model` is the deployment name.

**Run tracing.** Send `x-platform-run-id` (letters, digits and `._:-`, up to 64) on every call of one run, and optionally `x-platform-step` for the node or step name. Use one run id per graph invocation. If you omit the run id the platform makes one and returns it in the response header. *Systems → your system → Runs* then shows each run's calls, tokens, cost and any security findings raised inside it.

### Python (Anthropic SDK)

```python
import anthropic
client = anthropic.Anthropic(base_url="https://ai.example.com", api_key=PLATFORM_KEY,
                             default_headers={"x-platform-run-id": run_id})
msg = client.messages.create(model="claude-opus-5-5", max_tokens=512,
                             messages=[{"role": "user", "content": "hi"}],
                             extra_headers={"x-platform-step": "plan"})
```

### LangGraph / LangChain

`ChatAnthropic` accepts a base URL, key and default headers. Create one per run so the run id is on every call. (Parameter names are per the `langchain-anthropic` reference; confirm them against your installed version.)

```python
from langchain_anthropic import ChatAnthropic
from langgraph.prebuilt import create_react_agent     # newer releases: langchain.agents.create_agent
from langchain_core.tools import tool

@tool
def lookup_order(order_id: str) -> str:
    """Look up an order."""
    return my_orders.get(order_id, "not found")        # runs in YOUR process

def run(question: str, run_id: str):
    llm = ChatAnthropic(model="claude-opus-5-5", max_tokens=1024,
                        base_url="https://ai.example.com", api_key=PLATFORM_KEY,
                        default_headers={"x-platform-run-id": run_id})
    agent = create_react_agent(llm, [lookup_order])
    return agent.invoke({"messages": [("user", question)]})
```

Checkpointers, interrupts (human approval), branching and retries are LangGraph features and work as normal: they live in your code. The platform only sits between your graph and the model.

### Handling what the platform can say

| Status | Meaning | What to do |
|---|---|---|
| `401` | Key invalid, expired or revoked, or the system is not approved or is suspended | Check the key and the system's status. |
| `403` | Model not granted, model ceiling below your data classification, or the response was withheld by DLP | Ask your department admin; or pick a model approved for your classification. |
| `404` | Unknown model name | `GET /v1/models`. |
| `413` | Request too large (limit about 400,000 characters) | Trim the context. |
| `422` | Blocked by data-loss prevention: the request contained credentials or identifiers policy does not allow | Do not retry unchanged. Remove the data. The error says the *kind*, never the value. |
| `429` | Rate limit (see `Retry-After`), concurrency cap, or a budget is used up | Back off; for a budget, ask the owner. |
| `502` | The model provider failed | Retry with backoff. |

Errors use the provider's own error format, so SDK error handling works unchanged.

## What is refused, on purpose

- **Server-side tools** (web search, code execution, computer use). They move data and actions outside the audit trail. Define the capability as a normal client tool instead.
- **Documents, and images passed by URL or file id.** Base64 images (png, jpeg, gif, webp) can be enabled with `PROXY_ALLOW_MEDIA=1` once you have decided how to handle data DLP cannot read.
- **Extended thinking and other unlisted parameters.** Unknown fields are rejected rather than silently forwarded.
- `max_tokens` above the platform limit is clamped.

## Design guidance

- **Classification:** declare the most sensitive data the system will ever see, not the typical case.
- **One system per purpose.** A system is the unit of approval, budget, keys and tracing. Do not share one key across unrelated workloads.
- **Least privilege for your own tools.** The platform cannot see them. Prompt injection arrives through tool results and documents your agent reads; a hijacked agent can do whatever its tools allow.
- **Keep secrets out of prompts and state.** Secrets in prompts and tool results are blocked by default.
- **Idempotency and retries** are yours: a retried call is a new, separately billed and audited call.

## Coming later

A native workflow engine (graph state, checkpoints, pause for human approval, replay) inside the platform, for teams that would rather not host their own runtime, and per-call human approval for risky tools. See *Known gaps* in the readiness document.
