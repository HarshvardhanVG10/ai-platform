# AI Platform

A governed AI gateway. Every model call and every tool call goes through one backend that checks who you are, what your team may use, whether budget is left, and records the result.

## Screenshots

![Chat](docs/screenshots/chat.png)

| Dashboard | Agents |
|---|---|
| ![Dashboard](docs/screenshots/dashboard.png) | ![Agents](docs/screenshots/agents.png) |

| Capability | Where |
|---|---|
| **Users & roles** (user / builder / admin), sessions, brute-force limiter | Users & roles |
| **Policy**: allowed models, tool servers and agents *per team* | Teams & policy |
| **MCP registry**: register servers, versions, approve / reject / roll back; tool list is *pinned* at approval | MCP servers, Approvals |
| **Agents**: builders propose (prompt + model + tools), admins approve; edits re-trigger approval | Agents, Approvals |
| **Gateway**: policy → budget → model (+ MCP tool loop) → audit | `src/gateway.js` |
| **Cost controls**: monthly budget per user and per team, enforced before and during a request | Teams, Users |
| **Tracking & monitoring**: every call (incl. denied ones) with user, team, agent, model, tokens, cost, latency, errors; per-tool stats; admin-action trail; dashboard | Dashboard, Audit log |

## Run

```bash
npm install
cp .env.example .env     # fill in the Foundry (or Anthropic) settings
npm start                # http://localhost:3000
```

On the **first start** an `admin` account is created and its random password is printed once in the terminal (or set `ADMIN_PASSWORD` before first start). Sign in and change it under *Users & roles*. Data lives in `data/platform.db` (SQLite).

Try the MCP flow: `npm run demo-mcp` (serves `http://127.0.0.1:3100/mcp`), register it under *MCP servers*, create an agent that uses it, grant the agent and server to a team, chat with the agent.

`npm test` runs 25 end-to-end checks against a mock model (no credentials, no cost). Set `MOCK_LLM=1` to run the app itself on the mock.

## How governance works

- **Roles.** `user` chats; `builder` also registers MCP servers and proposes agents; `admin` governs. Admin-created servers/agents are auto-approved; builder-created ones wait in *Approvals*.
- **Allowlists are per team.** A user can only pick models their team is granted, and an agent only gets tools whose server is (a) approved with an active version and (b) granted to the user's team. Admins bypass allowlists, not budgets.
- **MCP versions.** Registering reads the server's tool list into a snapshot. Approving a version activates it and pins that tool list, so tools a server adds later are *not* exposed until a new version is approved. Admins can roll back by activating an older approved version, or revoke.
- **Budgets** are calendar-month (UTC) USD limits (empty = unlimited). Checked before each call and between tool steps. A single in-flight response can still overshoot a little.
- **Audit.** Denied requests are logged with the reason. Admin changes are logged under *Audit log → Admin actions*.

## Cost accuracy

Cost = tokens × the per-million prices you set under *Models & pricing*. Starting prices are guesses from the model name; **set them to match your invoice**. Prompt-cache discounts are not modelled, and a response the user cancels mid-stream is not billed in the log even though the provider may charge for the tokens produced.

## Security notes

- Passwords are scrypt-hashed. Sessions are random tokens stored hashed, in HttpOnly SameSite=Strict cookies (set `COOKIE_SECURE=1` behind HTTPS). Cross-origin writes are rejected.
- The UI never renders server or model text as HTML (chat replies are escaped first).
- Registering an MCP server makes the **gateway** connect to that URL, so only builders/admins can do it and cloud-metadata/link-local addresses are blocked. Internal addresses are allowed on purpose (internal MCP servers are the point).
- MCP servers needing auth headers/OAuth are not supported yet. This is a single-process app with local accounts; before wider rollout, put it behind HTTPS and swap local login for Microsoft Entra ID (OIDC) in `src/auth.js`.

## Layout

```
server.js            app entry (security headers, routes)
src/db.js            SQLite schema + helpers
src/auth.js          login, sessions, roles
src/gateway.js       policy, budgets, model + MCP tool loop, audit
src/api.js           REST API (chat, registry, agents, admin, stats)
src/mcp.js           MCP client + URL safety
src/llm.js           Foundry / Anthropic / mock provider
src/seed.js          first-run admin, team, models
public/              UI (app.js shell+chat, admin.js governance screens, fx.js 3D globe/tilt/theme, style.css)
demo-mcp-server.js   sample MCP server
test/e2e.mjs         end-to-end tests
```
