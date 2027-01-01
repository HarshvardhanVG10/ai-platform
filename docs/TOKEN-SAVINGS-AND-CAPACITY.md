# Token savings and agent capacity

Two goals, one rule: **spend fewer tokens, let agents do more, and never weaken a security gate to do either.**
Input DLP runs before anything is cached or trimmed; output DLP runs again on every cached answer.

## Token savings (automatic unless noted)

| Mechanism | What it does | Where to change it |
|---|---|---|
| **Prompt caching** | Marks the tools, system prompt and conversation so far for the provider to cache; re-reads cost about 10% of the input price (writes 125%). Short requests are left alone. | *Savings* screen, `OPT_PROMPT_CACHING` |
| **Tool-result cap** | A tool result over `toolResultMaxChars` (default 20,000) is cut, head and tail kept, *after* the DLP gates have read all of it. | same |
| **Context trimming** | In a long agent run, once the conversation passes `contextSoftTokens` (60,000), tool results older than the last `keepRecentToolTurns` (3) are replaced by a one-line note. Pairings stay valid. | same. Systems on the compatible API must opt in. |
| **Budget fallback** | At `budgetFallbackPct` (80%) of any budget that applies to the caller, the request uses the model's **fallback model** if the caller may use it: enabled, granted to team *and* department, approved for the data classification and for every tool server in play, and cheaper than the primary. Otherwise nothing changes. Systems on the compatible API must opt in. | Set a model's fallback under *Models*; percentage on *Savings* |
| **Affordable output** | `max_tokens` is lowered so one call cannot ask for more output than the remaining budget could pay for (floor 256). | automatic |
| **Response cache** (**off by default**) | An identical request with no tools is answered from a cache. Entries are AES-256-GCM sealed, expire (60 min), are keyed by department, data-loss policy, model and the full request, never hold flagged output, and are deleted when you turn the cache off. | *Savings* screen, admin only |

**Why the response cache is off:** it keeps model output at rest and returns the same answer to repeated questions. That is a decision for whoever owns data governance, not a default.

Every request records what it saved (`saved_usd`, `savings`, `cache_read_tokens`, `routed_from`, `cache_hit`), so the *Savings* screen (`GET /api/admin/savings`) is computed from the audit trail, not estimated separately. Context trimming is the one estimate (tokens removed, priced at the uncached input rate).

Cost now prices cache writes at 1.25x and reads at 0.1x. That assumes your provider bills like Anthropic's API; check an invoice.
If a provider answers 400 to `cache_control`, the request is retried without it, caching switches itself off until restart, and an `optimizer.prompt_cache_unsupported` event is logged.
**Not verified against a live Azure Foundry deployment**: the tests use a mock provider that simulates caching.

## Agent capacity

An agent run now gets (defaults in brackets; a builder may set anything up to the default, a department or platform admin up to the ceiling):

| Limit | Default | Ceiling | Env |
|---|---|---|---|
| Tool steps (model round trips) | 25 | 100 | `AGENT_DEFAULT_STEPS`, `AGENT_MAX_STEPS` |
| Spend per run | $1 | $10 | `AGENT_DEFAULT_RUN_USD`, `AGENT_MAX_RUN_USD` |
| Wall-clock time per run | 300 s | 900 s | `AGENT_DEFAULT_SECONDS`, `AGENT_MAX_SECONDS` |
| Output tokens per answer | 8,000 | 32,000 | `MAX_OUTPUT_TOKENS`, `AGENT_MAX_OUTPUT_TOKENS` |

Also: up to `AGENT_PARALLEL_TOOLS` (4) tool calls from one model turn run in parallel; an agent's answer cut off by the output limit is continued automatically up to `AGENT_MAX_CONTINUATIONS` (3) times (plain chat is not); an agent that repeats the same tool call with the same arguments is nudged on the third and stopped on the fourth. Budgets, rate limits, approvals and every gate still apply at every step. A run that hits a limit ends with a clear notice and the request records why.

Raising an agent's limits is recorded in the audit trail and goes through the normal change-approval path. The old fixed limit was 6 steps.

**Systems on the compatible API** run their own loops, so the platform limits what it can see: requests per minute, parallel calls and spend **per run id** (send `x-platform-run-id`), per system, inside `SYSTEM_MAX_RATE_PER_MIN` (600), `SYSTEM_MAX_CONCURRENT` (32) and `AGENT_MAX_RUN_USD`. The default per-run cap for a system is that ceiling. Responses carry `x-platform-optimizations` when something was applied before the call.

## Not built

- Automatic choice of a cheaper model by *prompt difficulty*. It needs evaluation data for your workloads; a wrong guess silently lowers answer quality. Budget fallback is the safe subset.
- Summarising old conversation turns (it costs tokens and changes meaning); trimming old tool results is the deterministic alternative.
- A native workflow engine. LangGraph and similar run in your own code and are governed at the model boundary.
