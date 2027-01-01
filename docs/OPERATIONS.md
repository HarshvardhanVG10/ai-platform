# Operations guide

Deploying, configuring, running and responding. For *why* the controls exist and what is still missing, read [ENTERPRISE-READINESS.md](ENTERPRISE-READINESS.md) first.

## 1. Start it

**Development** (plain http on localhost, mock-friendly, a generated admin password is printed once):

```bash
npm install
cp .env.example .env        # add your Foundry or Anthropic settings
npm start                   # http://localhost:3000
```

**Production** refuses to start until it is safe. Supply, at minimum:

| Needed | Why |
|---|---|
| TLS: `TLS_CERT_FILE` + `TLS_KEY_FILE`, **or** a TLS-terminating proxy and `TRUST_PROXY` | Nothing is served over plain http in production. |
| `PLATFORM_MASTER_KEY` | Encrypts stored credentials and keys the audit chain. 32 random bytes, base64. |
| `ADMIN_PASSWORD` (first start only) | Creates the first admin, who must change it at first sign-in. Generated passwords are never printed in production. |
| Provider credentials | `ANTHROPIC_FOUNDRY_API_KEY` + `ANTHROPIC_FOUNDRY_RESOURCE` + `FOUNDRY_MODELS`, or `ANTHROPIC_API_KEY`. |
| A persistent, encrypted volume for `DB_FILE` | Everything lives in one SQLite file. |

```bash
# generate a master key once, store it in your secret manager
node -e "console.log('k1:' + require('crypto').randomBytes(32).toString('base64'))"

# container, behind a TLS-terminating load balancer
docker build -t ai-platform .
docker run -d --name ai-platform -p 3000:3000 \
  -v ai-platform-data:/data \
  -e TRUST_PROXY=1 \
  -e PLATFORM_MASTER_KEY='k1:...' -e ADMIN_PASSWORD='...' \
  -e ANTHROPIC_FOUNDRY_API_KEY='...' -e ANTHROPIC_FOUNDRY_RESOURCE='...' -e FOUNDRY_MODELS='...' \
  --read-only --tmpfs /tmp ai-platform
```

`TRUST_PROXY` must name *only* the proxies you control (a hop count such as `1`, or `loopback`, or a CIDR). Anything the platform trusts can claim the client's IP address and whether the connection was https. The load balancer must send `X-Forwarded-Proto`.

Probes: `GET /healthz` (process is up) and `GET /readyz` (database answers). Both work over plain http on the internal network.

## 2. Configuration reference

Security-relevant defaults are safe; development relaxes a few of them. `PLATFORM_ENV=production` (or `NODE_ENV=production`: if either says production, it is production) switches the strict defaults on.

**Settings are parsed strictly.** Booleans accept `1/true/yes/on` and `0/false/no/off` in any case; enumerations (`DLP_*`, `EGRESS_PRIVATE`, `PLATFORM_ENV`, `TLS_MIN_VERSION`) and numbers are validated. An unrecognised value stops the server with `Invalid configuration: ...` instead of silently falling back to something weaker. In production, turning off HTTPS, secure cookies or https-only egress is refused; weaker-but-legal choices (four-eyes off, `EGRESS_PRIVATE=allow`, secrets not blocked) print a warning at start.

| Variable | Default | Purpose |
|---|---|---|
| `PLATFORM_ENV` | `development` | `production` enforces the startup checks below. |
| `PORT`, `HOST` | `3000`, `127.0.0.1` | Bind address. The container image sets `HOST=0.0.0.0`. |
| `TLS_CERT_FILE`, `TLS_KEY_FILE` | none | Native TLS. Minimum version `TLS_MIN_VERSION` (default `TLSv1.2`). |
| `TLS_CLIENT_CA_FILE` | none | Require client certificates (mutual TLS) from every client. |
| `TRUST_PROXY` | none | Proxies whose `X-Forwarded-*` headers are believed. |
| `REQUIRE_HTTPS`, `COOKIE_SECURE` | on in production | Refuse plain http (426); `Secure` cookies with the `__Host-` prefix. |
| `PLATFORM_MASTER_KEY` | required in production | `id:base64(32 bytes)`. |
| `PLATFORM_MASTER_KEY_PREVIOUS` | none | Older keys, comma separated, kept so old data and audit entries still verify. |
| `ADMIN_USERNAME`, `ADMIN_PASSWORD` | `admin`, none | First start only. |
| `SESSION_HOURS`, `SESSION_IDLE_MINUTES` | `8`, `30` | Absolute and idle session limits. |
| `PASSWORD_MIN_LENGTH` | `12` | Cannot be set below 12. |
| `MAX_FAILED_LOGINS`, `LOCKOUT_MINUTES` | `10`, `15` | Per-account lockout, regardless of IP. |
| `LOGIN_RATE_LIMIT_PER_MIN_PER_IP` | `60` | Sign-in attempts per client address per minute. Raise it if a large office shares one NAT address (and set `TRUST_PROXY` so the real client address is used). |
| `REQUIRE_FOUR_EYES` | on in production | Nobody approves their own submission except a platform admin. |
| `EGRESS_REQUIRE_HTTPS` | on in production | https only for tool servers. |
| `EGRESS_PRIVATE` | `allowlist` (prod), `allow` (dev) | `allow`, `allowlist` (only hosts in `EGRESS_ALLOW_HOSTS`) or `deny` for private and loopback addresses. The metadata service and link-local ranges are **always** blocked. |
| `EGRESS_ALLOW_HOSTS` | none | Hosts (`name` or `*.suffix`) tool servers may use, including internal ones. |
| `EGRESS_ALLOW_HTTP_HOSTS` | none | Hosts allowed over plain http in production. |
| `EGRESS_STRICT` | off | `1` = contact *only* hosts in `EGRESS_ALLOW_HOSTS`, public or not. |
| `DLP_SECRETS`, `DLP_PII`, `DLP_CONTACT`, `DLP_INJECTION` | `block`, `flag`, `off`, `flag` | Platform-wide DLP floor: `off`, `flag`, `redact`, `block` (injection: `off`, `flag`, `block`). Admins can tighten further in the UI; departments and teams can only tighten. |
| `DLP_BUFFER_OUTPUT` | off | Hold replies until they are scanned (enables redact and block on output; no streaming). |
| `RATE_LIMIT_PER_MIN` | `60` | Model calls per caller per minute (`0` = unlimited). |
| `MAX_CONCURRENT_STREAMS` | `4` | In-flight requests per caller. |
| `MAX_OUTPUT_TOKENS` | `8000` | Upper bound on any response. |
| `PROXY_ALLOW_MEDIA` | off | Allow base64 images (png, jpeg, gif, webp) on the compatible API. URLs, file references and documents stay refused. |
| `EGRESS_MAX_RESPONSE_BYTES` | `10485760` | Largest response accepted from a tool server (a hostile server cannot stream the gateway out of memory). |
| `DB_FILE` | `data/platform.db` | Database path. |

## 3. Onboard a department

1. **Platform admin** creates the department: *Departments → New*. Set a monthly budget, a **clearance** (the highest data classification the department may handle; start with `internal`), and a DLP policy if the department needs stricter rules than the platform floor.
2. Grant it the **models** it may use and the **tool servers** it may connect. A model must be approved for at least the department's clearance to be useful (model ceilings are set under *Models*).
3. Create a **team** in the department, and **two department admin** accounts (role `dept_admin`; only a platform admin can create them). Four-eyes means a department admin cannot approve their own submissions *or those of accounts they created*, so the builders each admin creates are approved by the *other* admin (or by a platform admin).
4. The department admin signs in (they change their password first), creates further teams and users, grants models and tool servers *to teams* from what the department holds, and approves what the department's builders propose.
5. First use case: one agent, or one registered system, on `public` or `internal` data. Review DLP findings after a week.

The same can be done through the API: `POST /api/admin/departments`, `PATCH /api/admin/departments/:id`, `POST /api/admin/teams`, `POST /api/admin/users`.

## 4. Keys

**Master key rotation** (no downtime, no data loss):
1. Generate a new key with a new id, for example `k2`.
2. Set `PLATFORM_MASTER_KEY=k2:<new>` and `PLATFORM_MASTER_KEY_PREVIOUS=k1:<old>`; restart.
3. Sign in as a platform admin and call `POST /api/admin/vault/rotate`. It re-encrypts stored credentials under `k2`.
4. Keep `k1` in `PREVIOUS` for as long as you need to verify old audit entries (they record which key signed them). Removing it makes those entries unverifiable.

**Tool-server credentials** are only ever sent to a URL a platform admin approved for that server. A builder who adds a version at a new address gets a tool list read *without* the credential (it will usually fail, which is the point); the credential starts flowing to the new address only once an admin approves that version.

**API keys** belong to systems, expire (default 90 days, max 365), and are shown once. Rotate by creating a second key, moving the client over, then revoking the first.

**Lost or leaked master key:** treat every stored credential as exposed. Rotate each MCP server's credential at the source, set new ones, and rotate the master key as above.

## 5. Audit trail

- **Verify:** *Security → Integrity* or `GET /api/admin/audit/verify`. It recomputes the whole hash chain and cross-checks it against the live tables. Run it on a schedule and alert when `ok` is false. It is a full scan, limited to 6 calls a minute, and available to platform admins and platform-wide auditors only: the chain spans every department, so a department-scoped auditor cannot verify, read or export it (they see their own department's records through the normal audit views).
- **Upgrades:** rows written before the chain existed are chained once at the first start after upgrading, so verification stays green; anything inserted outside the application later still shows up as unchained.
- **Export:** `GET /api/admin/audit/export?after=<seq>` streams NDJSON. Pull it into your SIEM or archive storage and resume from the last `seq`.
- **Anchor:** record `GET /api/admin/audit/head` (sequence number and hash) somewhere a database administrator cannot edit, daily. The chain proves edits and deletions in the middle; only an external anchor also proves the tail was not cut off.
- **A failing verification** means a record was changed or removed outside the application. Preserve the database file and the last good export, suspend admin access, and treat it as a security incident.

## 6. Back up and restore

One SQLite file (plus its `-wal` and `-shm` files while running). Copying the file of a live database is not safe. Use one of:
- a volume snapshot taken while the service is stopped, or
- `sqlite3 platform.db ".backup backup.db"` (online backup), or
- `VACUUM INTO 'backup.db'`.

Encrypt backups. **Practise the restore**: start a scratch instance on the backup, sign in, and run *Verify* on the audit chain. Restoring an older backup rolls the audit trail back; the exported chain and the anchored head are how you would notice.

Schema upgrades run automatically at start. They are one-way: back up first.

## 7. Incident response

| Situation | Do this |
|---|---|
| An API key leaked | *Systems → the system → Revoke key*. Issue a new one. Review *Runs* for the system since the leak. |
| A system misbehaves (runaway cost, odd traffic) | *Suspend* it (all its keys stop working immediately). Investigate under *Runs*. Reinstate when safe. |
| A user account is compromised | *Users → deactivate* (this ends their sessions). Reset the password; review *Audit → Admin actions* for what they changed. |
| A spike of `block` findings | *Security → Findings*. Filter by kind and user. A person pasting secrets is a training issue; a system doing it is a bug in the agent. |
| A tool server looks compromised | Revoke the version (*MCP servers → Revoke*) or delete the server; rotate its credential at the source. Check *Findings* for injection events from it. |
| Injection findings from a specific tool | Unpin the tool or re-approve only the safe ones (*MCP servers → tool exposure*). |
| Audit verification fails | See section 5. |
| Provider credential exposed | Rotate it at the provider, update the secret, restart. |
| A department needs to be cut off | Set its model grants to none (*Departments*); team grants are pruned automatically. |

## 8. Monitoring

Alert on: `/readyz` failing; audit *Verify* returning `ok: false`; security events with severity `high`; `rate_limit` findings for one caller; model error rate; spend approaching department budgets; API keys within 14 days of expiry.

## 9. Troubleshooting

| Symptom | Cause |
|---|---|
| `Invalid configuration: ...` at start | A setting has a value the platform does not recognise (for example a typo in a boolean or in a DLP level). It names the variable and the allowed values. |
| `426 HTTPS is required` | Reached over plain http in production. Use https, or set `TRUST_PROXY` and have the load balancer send `X-Forwarded-Proto: https`. |
| Startup says *Refusing to start in production* | It lists exactly what is missing. |
| Tool server registration: *Internal addresses are only allowed for hosts on the egress allowlist* | Add the host to `EGRESS_ALLOW_HOSTS`. |
| Tool server registration: *Plain http is not allowed* | Use https, or list the host in `EGRESS_ALLOW_HTTP_HOSTS`. |
| Tool server registration: *Could not read tools … 401* | The server needs a credential: set *auth header* and *secret* when registering. |
| *Not granted to this department yet* | A platform admin must grant the model or server to the department before a team can have it. |
| *Model … is approved for X data; this system handles Y data* | The model's ceiling is below the data classification. Use another model, or change the classification deliberately. |
| `403 PASSWORD_CHANGE_REQUIRED` | The account must set a new password first (*Change password*). |
| `429` on login | Too many attempts for the address or account. Wait, or a department admin can unlock the account. |
| Users say a message was blocked | DLP found something that looks like a credential or personal identifier. *Security → Findings* shows the type (never the value). |
