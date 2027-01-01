# Enterprise readiness

What this platform is, what protects your data, what is built, what is not, and what has to be true before a department can depend on it.

**Read this first:** the platform now has the control set an enterprise security review asks about (identity and roles, tenancy, data-loss prevention, classification, encryption, egress control, tamper-evident audit). It is **not yet approved for regulated or restricted data**. The gaps that stand between here and that approval are listed plainly in [Known gaps](#known-gaps) and [What will block you](#what-will-block-you). Nothing in this document is a compliance claim.

- [How it works](#how-it-works) · [Data flow](#where-your-data-goes) · [Threat model](#threat-model) · [Control matrix](#control-matrix)
- [Prerequisites](#prerequisites-by-owner) · [What will block you](#what-will-block-you) · [What you will run into](#what-you-will-run-into-in-operation)
- [Known gaps](#known-gaps) · [Rollout plan](#rollout-plan)
- Related: [OPERATIONS.md](OPERATIONS.md) (deploy, configure, run, respond) · [AGENTIC-SYSTEMS.md](AGENTIC-SYSTEMS.md) (LangGraph, CrewAI and custom agents)

---

## How it works

Every model call and every tool call passes through one gateway. Nothing reaches a model or a tool server except through it.

```mermaid
flowchart LR
  U["Browser user"] -->|"HTTPS, session cookie"| GW
  X["External agent system<br/>LangGraph, CrewAI, custom"] -->|"HTTPS, API key"| GW
  subgraph P["AI Platform gateway (one trust boundary)"]
    GW["Authenticate<br/>rate limit"] --> POL["Policy<br/>department + team grants<br/>classification, budgets"]
    POL --> G1["Input gate<br/>secrets, PII"]
    G1 --> LLM["Model call"]
    LLM --> G2["Output gate"]
    LLM <--> T["Tool loop<br/>argument gate, MCP call,<br/>result + injection gate"]
    GW -.-> AUD[("Audit chain<br/>security events")]
    POL -.-> AUD
    G1 -.-> AUD
    T -.-> AUD
  end
  LLM -->|TLS| M["Model provider<br/>Azure AI Foundry or Anthropic"]
  T -->|"TLS, sealed credential,<br/>egress policy"| MCP["MCP tool servers"]
```

**Tenancy.** A *department* is the unit a business area adopts. The platform admin gives a department a budget, a data-clearance level, a set of models and tool servers, and a DLP floor. The department's own admin then creates teams and users and hands out a *subset* of what the department was granted. A team can never hold something its department does not have, and revoking at department level removes it from every team immediately.

**Roles.** `admin` (platform), `dept_admin` (one department), `auditor` (read-only audit), `builder` (proposes agents, tool servers and systems), `user` (chats). Every management route declares who may call it (see `guarded()` in `src/http.js`); a route cannot be added without choosing a guard.

**Approval.** Builders propose; someone else approves. In production (`REQUIRE_FOUR_EYES`, on by default) nobody approves their own submission, **or the submission of an account they created themselves** (otherwise an admin could create a builder and approve its work). An agent approval names the exact version that was reviewed, so the prompt cannot be swapped while a reviewer is looking. A platform admin can approve anything as break-glass; it is in the audit trail like everything else.

**Two ways to build agents here.**
1. *Inside the platform:* a prompt, a model and approved MCP tools, run by the gateway's tool loop (the chat UI).
2. *Outside the platform:* any framework (LangGraph, CrewAI, your own code). It is registered as a **system**, approved, and issued an API key. It calls the governed Anthropic-compatible API (`/v1/messages`), so it inherits every control above while keeping its own orchestration. See [AGENTIC-SYSTEMS.md](AGENTIC-SYSTEMS.md).

---

## Where your data goes

| Hop | Protocol and protection | What the platform keeps |
|---|---|---|
| Browser to gateway | HTTPS, TLS 1.2+, HSTS. Session in a `__Host-` cookie (`Secure`, `HttpOnly`, `SameSite=Strict`). Production refuses plain http. | Session token *hash*, IP, user agent. **Not** prompts or replies: chat history lives in the user's browser (the UI clears it on sign-out when running in production; that path has no automated test). |
| External agent to gateway | HTTPS, API key (`apk_…`). Only a SHA-256 hash is stored; keys expire (max 365 days), can be revoked, and stop working the moment the system is suspended. | Key hash and prefix, last-used time, run and step ids. |
| Gateway to model provider | HTTPS to the provider endpoint. Provider credentials come from the environment or your secret manager. | Tokens, cost, latency, status. **Not** content. The provider's own retention terms apply: see prerequisites. |
| Gateway to MCP tool server | HTTPS (plain http only for hosts you list). Address policy enforced **at connect time**; redirects refused; credential injected by the gateway. | Tool name, success, latency. **Not** arguments or results. |
| Secrets at rest | MCP credentials are AES-256-GCM encrypted with a key ring, bound to their row. Never returned by any API, never written to logs. | Ciphertext only. |
| Audit | Append-only tables plus an HMAC hash chain. Exportable to a SIEM. | Who did what, when; DLP findings by *type and count*, never by value. |

The database file holds the ciphertext for secrets but is otherwise not encrypted by the application. **Put it on an encrypted volume** (see prerequisites).

> **Privacy trade-off to decide early.** Because conversation content is not stored server-side, there is nothing to leak from the database, but there is also nothing to search for eDiscovery, investigation, or regulator requests. Some regulated uses require content retention. That would be an opt-in, encrypted, time-limited feature with legal sign-off; it is not built.

---

## Threat model

Assets: confidential data in prompts and tool results, credentials (model, MCP, API keys, master key), the integrity of approvals and audit, budget, availability.
Trust boundaries: user and agent clients, the gateway, the database host, the model provider, tool servers, whoever administers the host.
Adversaries considered: a curious or careless employee, a compromised account, a malicious or compromised tool server or web page (indirect prompt injection), a builder trying to exceed their remit, someone with database access, an external attacker with a stolen API key.

### AI-specific risks (OWASP Top 10 for LLM Applications, 2025 naming)

| Risk | What the platform does | What is left |
|---|---|---|
| **Prompt injection**, including indirect (instructions hidden in tool output or web pages) | Tool results are scanned for injection patterns and withheld or labelled as untrusted data. Tools are least-privilege: only approved tools are pinned, tools the server marks *destructive* are off by default, and agents get only their own servers. The model is shown the *approved* description and schema; if a server changes a tool after approval (tool poisoning, "rug pull"), that tool is left out and a `tool_changed` security event is raised. Tool arguments are scanned so secrets the model saw cannot be passed to a tool. | Pattern matching is bypassable. The real defence is limiting what a hijacked agent *can* do. Human approval for write actions is **not built yet** (planned with the workflow engine). |
| **Sensitive information disclosure** | DLP on every message role (history comes from the client, so assistant turns can be forged), tool arguments, tool definitions, tool results and tool *errors*, and output. Data classification: data cannot flow to a model approved for a lower level, and tools above a department's clearance are refused at run time. Content is not stored. | Regex detectors find structured secrets and identifiers, not free-text sensitive content (a contract clause, a patient story). Plan for a content classifier (for example Microsoft Purview or Presidio) in front of the input gate. |
| **Supply chain** | Lockfile, pinned SDK range, `npm audit` in CI. Tool servers are versioned, approved, and their tool list is pinned at approval, so a server that adds a tool later does not expose it until re-approved. | MCP servers run other people's code. Treat approval as a code review. SBOM and image signing are not set up. |
| **Improper output handling** | The UI never inserts model or server text as HTML (escaped first). The API returns JSON. | Downstream systems that consume model output must do their own validation. |
| **Excessive agency** | Tool pinning, destructive tools excluded by default, per-team grants, a step limit per request, budgets and rate limits. | No per-call human approval yet. |
| **System prompt leakage** | Credentials in agent prompts are refused at save time. Prompts are visible only to the agent's owner, department admin and platform admin. | Treat prompts as non-secret: a user can often coax a model into repeating its prompt. |
| **Unbounded consumption** | Budgets per user, team, department and system; per-caller rate limit; concurrent-stream cap; output and request size limits. | Limits are per instance (in memory). See gaps. |
| **Data or model poisoning** | Not applicable to the gateway (it does not train). Tool-server poisoning is covered by approval, versioning and result scanning. | |

### Classic risks (STRIDE)

| | Risk | Controls |
|---|---|---|
| **S**poofing | Stolen session or API key, password guessing | `__Host-` cookies, idle and absolute session expiry, hashed tokens; per-account lockout that holds across IPs, plus per-IP limits; keys hashed, expiring, revocable; timing-safe comparisons. **Gap:** no SSO or MFA yet. |
| **T**ampering | Editing history, approvals, or stored credentials | Append-only SQL triggers; HMAC hash chain with cross-check against the live tables; credentials authenticated-encrypted and bound to their row. |
| **R**epudiation | "I never approved that" | Every admin action, approval, key issue and login is in the chain with the actor. Four-eyes on approvals. |
| **I**nformation disclosure | Secrets in logs, cross-department leakage, SSRF to internal services or cloud metadata | Findings logged by type only; secrets never returned; department scoping on every management query (404, not 403, so existence is not revealed); egress policy checked inside the connecting socket (no DNS-rebinding window), metadata ranges always blocked. |
| **D**enial of service / cost | Runaway agent, flood, token abuse | Budgets, rate limits, concurrency cap, size limits, request and connection timeouts. |
| **E**levation | Builder or dept admin exceeding their role | Guards on every route; dept admins cannot create admins, touch other departments or platform settings; grants cannot exceed the parent level; classification ceilings; all covered by the end-to-end tests. |

---

## Control matrix

Status: **Built** = implemented and exercised by the automated tests in this repository. **Partial** = some of it. **Planned** = not built. This is not a compliance attestation; it shows where the controls an auditor will ask about are, or are not.

| Area | Control | Status | Where |
|---|---|---|---|
| Identity | Local accounts, scrypt hashing, password policy (12+ chars, no username, no common patterns), forced change of the bootstrap password in production | Built | `src/auth.js`, `src/seed.js` |
| Identity | Account lockout (persistent, any IP), per-IP and per-user-and-IP limits, idle and absolute session timeouts, sign-out of other devices on password change | Built | `src/auth.js` |
| Identity | **SSO (OIDC / Microsoft Entra ID), MFA, group-to-role mapping, automatic deprovisioning (SCIM)** | **Planned** | see gaps |
| Access | Five roles, department scoping, route-level guards, delegated administration, four-eyes approval | Built | `src/authz.js`, `src/api.js`, `src/http.js` |
| Access | Service accounts and API keys for external systems (hashed, expiring, revocable, suspendable) | Built | `src/systems.js` |
| Data protection | DLP gates on input, tool arguments, tool results, output (block, redact, flag, off; strictest-wins inheritance) | Built | `src/gates.js`, `src/gateway.js`, `src/proxy.js` |
| Data protection | Data classification: model ceilings, server sensitivity, department clearance, enforced at design and run time | Built | `src/policy.js`, `src/gateway.js`, `src/api.js` |
| Data protection | Field encryption (AES-256-GCM, key ring, rotation, context binding) | Built | `src/vault.js` |
| Data protection | Encryption of the whole database, backups | Partial | rely on volume encryption; see prerequisites |
| Data protection | Key Vault / HSM-backed master key | Planned | master key is injected via environment |
| Transport | TLS 1.2+ native or behind a proxy, HSTS, refusal of plain http in production, optional mTLS for clients | Built | `src/app.js`, `src/config.js` |
| Transport | Outbound: https required in production, private networks and metadata blocked or allowlisted, strict-allowlist mode, no redirects, connect-time address validation | Built | `src/egress.js` |
| Logging | Append-only, hash-chained audit with verify and export | Built | `src/audit.js`, `src/db.js` |
| Logging | Security events (DLP, injection, auth, classification, rate limits, egress) | Built | `src/audit.js` |
| Logging | Forwarding to a SIEM (pull-based export exists; push and alert rules are yours to set up) | Partial | `/api/admin/audit/export` |
| Logging | Retention and archival policy, legal hold | Planned | audit is kept indefinitely today |
| Availability | Health and readiness probes, graceful shutdown, container image, CI | Built | `src/app.js`, `Dockerfile`, `.github/` |
| Availability | High availability, shared rate-limit state, managed database, backups with tested restore | **Planned** | single instance on SQLite today |
| Governance | Model and tool allowlists, per-tool exposure with pinned definitions, versioned tool servers, versioned and reversible agents, version-bound approvals | Built | `src/api.js`, `src/gateway.js` |
| Governance | Budgets at user, team, department and system level | Built | `src/gateway.js` |
| Governance | Human approval of individual risky tool calls, native workflow engine with checkpoints | **Planned** | see gaps |
| Assurance | Unit, end-to-end, production and TLS tests; `npm audit`; CodeQL | Built | `test/`, `.github/` |
| Assurance | External penetration test, threat-model sign-off, red-team evaluation set | **Planned** | required before sensitive data |

---

## Prerequisites by owner

Nothing here can be done by changing code. Each item is a decision or a dependency that has to be in place.

**Identity (IT / IAM)**
- An Entra ID app registration for the platform (redirect URI, client id, tenant), the security groups that will map to `admin`, `dept_admin`, `auditor`, `builder`, `user`, and a conditional-access policy requiring MFA. Needed to build SSO; until then local accounts are break-glass only.
- A joiner-mover-leaver process: when someone leaves, their access must end. Without SCIM this is manual (deactivate the user; keys belong to systems, not people, so also re-check the systems they owned).

**Network and platform (Infrastructure / SRE)**
- A DNS name and a TLS certificate (or a load balancer or gateway that terminates TLS and forwards `X-Forwarded-Proto`; then set `TRUST_PROXY`).
- Outbound access from the platform to the model endpoint, ideally over a private endpoint; a firewall allowlist for the MCP servers it must reach.
- If the corporate network inspects TLS, the inspecting CA must be trusted by Node (`NODE_EXTRA_CA_CERTS`).
- An encrypted volume for the database and backups; a backup schedule **and a restore you have actually tested**; a place to keep the audit head hash where database administrators cannot edit it.
- A secret manager to inject `PLATFORM_MASTER_KEY`, provider keys and `ADMIN_PASSWORD`. Never commit them; never bake them into the image.

**Security**
- Review of this threat model and the DLP defaults; a decision on who owns DLP tuning.
- An external penetration test and a dependency-vulnerability process before any department uses non-public data.
- SIEM onboarding: pull `/api/admin/audit/export`, alert on `security_events` of severity `high`, and on a failing `/api/admin/audit/verify`.
- An incident runbook that names who can suspend a system or disable a user (see OPERATIONS.md).

**Legal, privacy and compliance**
- A data-processing agreement with the model provider that states: retention (ideally none), that your data is not used for training, region, and the provider's abuse-monitoring access. On Azure, confirm the abuse-monitoring setting for your Foundry deployments.
- A decision on data residency and on which departments may send which classification of data to which model (this drives the model ceilings).
- Privacy review of what the platform logs: usernames, IP addresses and usage metadata, but not content. Confirm with HR or the works council where that applies.
- A decision on content retention (see the privacy trade-off above).

**Finance**
- Confirm model prices against the invoice (the seeded prices are guesses) and agree budgets and chargeback per department. Cost is computed from tokens; prompt-cache discounts are not modelled, so reported cost is slightly higher than billed.

**Each adopting department**
- A named department admin (and a second person, so four-eyes works).
- A data owner who decides the classification of the tools and data the department will connect.
- A budget owner.
- An agreed first use case on low-sensitivity data.

---

## What will block you

Ordered roughly by how often these stop a real rollout.

1. **No SSO.** Most security reviews will not approve a new internal system with its own passwords and no MFA. *Action:* build OIDC with Entra (groups to roles, deprovisioning) before broad rollout. Until then, restrict access to the internal network and a pilot group.
2. **Single instance on SQLite.** One process, one file. No failover; rate limits and lockout counters reset on restart (lockout itself is persistent). *Action:* move to a managed database and shared counters before the platform becomes something a department depends on.
3. **Model provider terms and region.** If the provider's retention or region does not meet your policy, nothing else matters. *Action:* settle this with Legal first; choose Foundry deployments in the right region.
4. **Classification agreement.** The platform enforces whatever ceilings you set. Deciding which model is approved for which level is a governance decision that takes meetings, not code. *Action:* start with `public` and `internal` only.
5. **Network egress to tool servers.** Production blocks private addresses and plain http unless allowlisted. Internal MCP servers will be refused until you add them. *Action:* list them in `EGRESS_ALLOW_HOSTS` (and `EGRESS_ALLOW_HTTP_HOSTS` if they are http).
6. **Inspecting proxies** break TLS to the model endpoint until the corporate CA is trusted.
7. **Audit and privacy review.** Reviewers will ask what is logged, for how long, and who can read it. The answer today is "metadata, indefinitely, admins and auditors". Retention limits are not built.
8. **Pen test and a first vulnerability scan.** Expect findings; budget time to fix them. `npm audit` currently reports one low-severity advisory in a transitive dependency of the MCP SDK.
9. **Ownership.** Someone must be on call, own DLP tuning, and own approvals. A platform with no owner becomes a shadow-IT risk of its own.
10. **Approval queues.** If every agent needs platform-admin approval it will stall. Delegation to department admins (built) is the answer, but only if each department actually staffs that role.

## What you will run into in operation

- **False positives from DLP.** Developers paste code containing things that look like credentials; finance teams paste numbers that look like card numbers. Start secrets at `block`, PII at `flag`, review the findings weekly, then tighten. Teams can only tighten, so loosening means changing the platform floor deliberately.
- **Detectors are not a guarantee.** They catch structured patterns. They will miss sensitive prose and can be evaded by encoding. They are one layer.
- **Streaming versus enforcement.** Text that has already been streamed cannot be recalled, so streamed output can only be *flagged*. Turn on `bufferOutput` for teams that need redact or block on output, and accept that replies appear all at once.
- **Tool servers change.** A server can add or alter a tool. The pinned list keeps the old exposure until someone re-approves; expect reviewers to ask why a new version is pending.
- **Agents drift.** Every change is now kept and reversible, but an approved agent that a builder edits goes back to pending. Plan review capacity.
- **Cost spikes** from long agent loops. Budgets stop the bleeding per caller; watch the per-run view for the system that caused it.
- **Provider outages and throttling.** There is no model failover yet. The user sees a provider error.
- **Key hygiene.** API keys expire (default 90 days). Put expiry on someone's calendar; rotate the master key by adding the new key, moving the old one to `PLATFORM_MASTER_KEY_PREVIOUS`, and calling `POST /api/admin/vault/rotate`.
- **Growth.** The audit trail grows forever; budget disk, and export to archive storage.
- **Moved or departed staff.** Deactivate the user; re-issue keys for systems they owned if they were the only owner.

---

## Independent security review

After the controls were built, a separate reviewer (an agent that had not seen the reasoning behind the design) was asked to break them: read every route, write exploit scripts, and report only what it could demonstrate. It found real problems. All the high and medium findings and the cheap low ones were fixed, each with a regression test (the suites in `test/` now include them).

**Fixed:** a malformed API request could crash the whole server; several injection detectors were quadratic (one large tool result could freeze the gateway for seconds); a department-scoped auditor could read the platform-wide audit chain; a builder could re-point a tool server at their own URL and receive its stored credential; admin actions were tagged with the admin's home department, leaking other departments' activity; DLP missed assistant history, tool arguments and definitions, stop sequences and tool error text, and card numbers followed by stray digits; a mistyped setting (`REQUIRE_HTTPS=TRUE`, `DLP_SECRETS=Block`, `PLATFORM_ENV=prod`) silently weakened protections; four-eyes could be sidestepped by creating your own builder, and a builder could lower a system's classification or remove its budget; a hostile tool server could stream the gateway out of memory and have its error body echoed back; parallel password guesses could outrun the lockout counter; databases upgraded from an earlier version never passed audit verification; audit rows could be bloated by large request bodies; a few IPv6 encodings of internal addresses slipped past the egress check; cross-department existence oracles in error messages.

**Accepted or left, with reasons:**
- *Lockout can be used against an account.* Someone who knows a username can lock it for `LOCKOUT_MINUTES` by failing on purpose, including the break-glass admin. The alternative (no lockout) is worse. Restrict the sign-in page to your network; SSO removes the problem. A locked account answers 429 where an unknown one answers 401, so account existence can be inferred.
- *Budget checks are not atomic with spend.* Up to `MAX_CONCURRENT_STREAMS` requests can start under the cap together, so a budget can be overshot by that many calls. A client that cancels early is charged an *estimate* of its input tokens rather than the provider's figure.
- *`verify` is a synchronous full scan.* It is rate limited and restricted to platform-wide roles, but on a very large trail run it off-peak.
- *Retiring an old master key makes the entries it signed unverifiable.* Keep it in `PLATFORM_MASTER_KEY_PREVIOUS`.
- Chatting with an agent id you may not use answers 403 rather than 404 (ids are sequential, so hiding it would add little).
- Provider-signed "thinking" blocks pass through unscanned on the compatible API.

One review pass is not a penetration test and does not replace one.

## Known gaps

Honest list of what this version does **not** do. The first five are the ones that matter most.

1. **SSO, MFA and SCIM.** Local accounts only.
2. **High availability.** SQLite, one process, in-memory rate limits.
3. **Master key in the environment.** No Key Vault or HSM integration; rotation is manual.
4. **Human approval of risky tool calls, and a native workflow engine.** Agents written in LangGraph or similar run in *your* code and are governed at the model boundary; the platform does not yet run graphs itself, checkpoint them, or pause them for a person.
5. **Pen test and formal assurance.** Not done. Not claimed.
6. Content retention and legal hold; audit retention and archival.
7. Push-based SIEM forwarding; anomaly detection on usage patterns.
8. Documents, server-side tools and image URLs on the compatible API (refused by design; base64 images can be enabled with `PROXY_ALLOW_MEDIA`).
9. Extended-thinking requests on the compatible API (the `thinking` parameter is refused today).
10. Model failover, multi-region, data-residency routing.
11. Per-key IP allowlists and mTLS for API clients (mTLS for all clients is available through `TLS_CLIENT_CA_FILE`).
12. Evaluated injection and DLP test sets; the detectors have unit tests but no measured precision or recall on your data.
13. Not exercised here: calls to real Foundry or Anthropic endpoints (the suites use a mock model), a real Entra tenant, and the container image build.

## Rollout plan

| Phase | Goal | Gate to move on |
|---|---|---|
| **0. Pilot** (this version) | One department, about 20 people, `public` and `internal` data only, internal network only. Learn DLP noise, approval load, real cost. | Weekly review of findings; no unexplained `high` events; owners named. |
| **1. Before broad use** | SSO and deprovisioning; managed database and HA; Key Vault; SIEM forwarding; backups restored in a drill; pen test fixed. | Security sign-off. |
| **2. Agentic depth** | Native workflow engine with checkpoints and human approval; per-tool approval policy; content-classifier integration; evaluation sets for injection and DLP. | Red-team results accepted. |
| **3. Scale** | Multi-region and residency routing; chargeback exports; policy-as-code (manage departments, agents and systems from Git or Terraform). | |

Suggested metrics to track from day one: requests and spend per department, denied and blocked rates by reason, DLP findings by type, time-to-approve, keys near expiry, audit verify status.
