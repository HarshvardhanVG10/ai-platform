# AI Platform

A governed AI gateway for the enterprise. Every model call and every tool call goes through one backend that checks who you are, which department and team you belong to, what they may use, what data may flow where, whether budget is left, scans what goes in and out, and records the result in a tamper-evident audit trail. Departments can adopt it on their own, and agents built in other frameworks (LangGraph, CrewAI, your own code) can run through it.

> **Status:** the control set is in place and tested. It is **not yet approved for regulated or restricted data**: SSO/MFA, high availability and an external security assessment are still open. Read [docs/ENTERPRISE-READINESS.md](docs/ENTERPRISE-READINESS.md) before putting real data in.

## Screenshots

![Chat](docs/screenshots/chat.png)

| Dashboard | Agents |
|---|---|
| ![Dashboard](docs/screenshots/dashboard.png) | ![Agents](docs/screenshots/agents.png) |

## What it does

| Capability | Where |
|---|---|
| **Departments**: each business area gets its own budget, data clearance, model and tool grants and DLP floor, and delegates administration to its own department admins. Teams can never hold more than their department. | Departments, Teams & policy |
| **Roles**: `admin`, `dept_admin`, `auditor`, `builder`, `user`; every management route declares who may call it; four-eyes approval | Users & roles |
| **Security gates (DLP)**: secrets and personal identifiers are blocked, redacted or flagged in prompts, tool arguments, tool results and replies; prompt-injection patterns in tool output are withheld or labelled. Strictest policy wins, so a team can tighten but never loosen | Security |
| **Data classification**: models are approved up to a level (`public` < `internal` < `confidential` < `restricted`), tool servers declare the sensitivity of what they return, departments have a clearance. Data cannot flow to a model approved for less. | Models, MCP servers, Departments |
| **MCP registry**: versions, approval, tool list **pinned** at approval, destructive tools off by default, per-tool exposure, credentials stored encrypted and injected by the gateway | MCP servers, Approvals |
| **Agents**: builders propose (prompt + model + tools), others approve; every change is kept and reversible | Agents, Approvals |
| **Token savings and agent capacity**: prompt caching, context trimming, a cheaper fallback model near budget limits, an optional response cache; agents run up to 100 tool steps with parallel tools inside per-run cost, time and step limits. See [docs/TOKEN-SAVINGS-AND-CAPACITY.md](docs/TOKEN-SAVINGS-AND-CAPACITY.md) | Savings, Agents |
| **External agentic systems**: register a LangGraph/CrewAI/custom system, get it approved, issue API keys, and it calls a governed Anthropic-compatible API with run-level tracing. See [docs/AGENTIC-SYSTEMS.md](docs/AGENTIC-SYSTEMS.md) | Systems, `POST /v1/messages` |
| **Gateway**: rate limit → policy → classification → budget → input gate → model (+ tool loop with gates) → audit | `src/gateway.js` |
| **Budgets** per user, team, department and system, enforced before and during a request | Teams, Users, Departments |
| **Audit**: every call (including denied ones), admin action and security finding, in an append-only, hash-chained trail you can verify and export to a SIEM | Audit log, Security |
| **Transport and storage security**: TLS with HSTS and `__Host-` cookies, plain http refused in production, connect-time egress policy, AES-256-GCM for stored credentials, hashed tokens and keys | see below |

## Run

```bash
npm install
cp .env.example .env     # fill in the Foundry (or Anthropic) settings
npm start                # http://localhost:3000
```

On the **first start** an `admin` account is created and its random password is printed once in the terminal (or set `ADMIN_PASSWORD` before first start). Development serves plain http on localhost. **Production** (`PLATFORM_ENV=production`) refuses to start until TLS (or a TLS-terminating proxy), a master key and an explicit admin password are supplied, and says exactly what is missing. Deployment, configuration and runbooks: [docs/OPERATIONS.md](docs/OPERATIONS.md).

Try the MCP flow: `npm run demo-mcp` (serves `http://127.0.0.1:3100/mcp`), register it under *MCP servers*, create an agent that uses it, grant the agent and server to a team, chat with the agent.

### Tests

```bash
npm test                  # everything below (no credentials, no cost: a mock model is used)
npm run test:unit         # encryption, egress policy, DLP detectors, audit chain (incl. tampering)
npm run test:e2e          # the original end-to-end flow: auth, policy, budgets, approvals, tools, audit
npm run test:enterprise   # departments, classification, credentials, DLP gates, systems + compatible API, audit tampering
npm run test:optimizer    # token savings and agent capacity: caching, trimming, fallback model, run limits, parallel tools
npm run test:production   # refuses insecure start; TLS, HSTS, __Host- cookies, forced password change, egress (needs openssl)
npm run test:ui           # drives every screen for every role in a headless Edge/Chrome; skipped if no browser is installed
```

## How governance works

- **Roles.** `user` chats; `builder` also registers MCP servers and proposes agents and systems; `dept_admin` runs one department; `auditor` reads audit data; `admin` governs the platform. Builders' submissions wait for someone else to approve them; in production nobody approves their own (a platform admin can, and it is logged).
- **Grants flow downward.** The platform admin grants models and tool servers to a *department*; the department admin grants a subset to *teams*. Access needs both. Revoking at department level removes it from every team at once.
- **MCP versions.** Registering reads the server's tool list into a snapshot. Approving a version activates it and **pins** the tools to expose, with their approved descriptions and schemas; tools a server adds later are not exposed until a new version is approved, a tool whose definition changes is left out, and tools the server flags as destructive are off unless an admin opts in. A stored credential is only ever sent to a URL an admin approved. Admins can roll back by activating an older version.
- **Budgets** are calendar-month (UTC) USD limits (empty = unlimited), checked before each call and between tool steps. A single in-flight response can still overshoot a little.
- **Audit.** Denied requests are logged with the reason. Admin changes, approvals, key issues and logins are logged. Security findings record the *type* of thing found, never the value.

## Cost accuracy

Cost = tokens × the per-million prices you set under *Models & pricing*. Starting prices are guesses from the model name; **set them to match your invoice**. Prompt-cache reads and writes are priced the way Anthropic bills them (0.1x and 1.25x; check your invoice), and every request records what caching, context trimming and the fallback model saved. See [docs/TOKEN-SAVINGS-AND-CAPACITY.md](docs/TOKEN-SAVINGS-AND-CAPACITY.md). A response the user cancels mid-stream is not billed in the log even though the provider may charge for the tokens produced.

## Security notes

Full detail: [SECURITY.md](SECURITY.md) and [docs/ENTERPRISE-READINESS.md](docs/ENTERPRISE-READINESS.md).

- Passwords are scrypt-hashed (12+ characters, no username, no common patterns); accounts lock after repeated failures from any address; sessions are random tokens stored hashed, with idle and absolute expiry. Cross-origin writes are rejected.
- The UI never renders server or model text as HTML (chat replies are escaped first). Chat history lives in the browser, not on the server.
- Registering an MCP server makes the **gateway** connect to that URL. Connections are validated where the socket connects (no DNS-rebinding gap), never follow redirects, always refuse cloud-metadata and link-local addresses, and in production require https and an allowlist for internal hosts.
- MCP servers that need a header credential are supported (stored encrypted, never returned). OAuth-based servers are not supported yet.
- Local accounts are intended as break-glass. Before wider rollout add SSO (Microsoft Entra ID / OIDC) in `src/auth.js`; everything else only needs `req.user`.

## Layout

```
server.js            entry: production checks first, then starts the app
src/config.js        every security-relevant setting, in one place
src/app.js           express app: transport security, headers, routes, TLS server
src/api.js           REST API: chat, registry, agents, departments, teams, users, policy, audit
src/systems.js       external systems registry, API keys, run tracing
src/proxy.js         governed Anthropic-compatible API (/v1/messages)
src/gateway.js       policy, classification, budgets, model + MCP tool loop, gates, audit
src/gates.js         DLP detectors and prompt-injection screening (pure functions)
src/policy.js        effective DLP policy, data-classification scale
src/authz.js         roles and department scoping
src/auth.js          login, sessions, lockout, password rules
src/vault.js         AES-256-GCM sealing, key ring, rotation
src/egress.js        outbound address/scheme policy enforced at connect time
src/audit.js         append-only audit, hash chain, verification, export
src/ratelimit.js     rate limits and concurrency caps
src/mcp.js           MCP client (egress-checked, credential injection)
src/llm.js           Foundry / Anthropic / mock provider
src/db.js            SQLite schema + numbered migrations
src/seed.js          first-run admin, department, team, models
public/              UI
test/                unit, end-to-end, enterprise and production suites
docs/                ENTERPRISE-READINESS, OPERATIONS, AGENTIC-SYSTEMS, TOKEN-SAVINGS-AND-CAPACITY
```
