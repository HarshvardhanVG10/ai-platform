# Security

## Reporting a vulnerability

Report suspected vulnerabilities privately to your organisation's security team (**replace this line with the real contact or ticket queue before rollout**). Please do not open a public issue. Include what you found, how to reproduce it, and the version (`package.json`).

## Security model in one page

- **One trust boundary.** Every model call and tool call goes through the gateway. See [docs/ENTERPRISE-READINESS.md](docs/ENTERPRISE-READINESS.md) for the architecture, threat model and control matrix.
- **Secure by default in production.** With `PLATFORM_ENV=production` the server refuses to start without TLS (or a TLS-terminating proxy), a master key, and an explicit first-admin password.
- **Data in transit:** TLS 1.2+, HSTS, `__Host-` session cookies, plain http refused. Outbound connections enforce an address policy at connect time (no DNS-rebinding gap), refuse redirects, and require https in production.
- **Data at rest:** stored credentials are AES-256-GCM encrypted with a rotating key ring; API keys and session tokens are stored only as hashes; prompts and replies are not stored server-side.
- **Data handling:** DLP gates on prompts, tool arguments, tool results and output; data classification enforced between departments, tools and models.
- **Accountability:** append-only, hash-chained audit trail with verification and export; findings are recorded by type, never by value.
- **Least privilege:** five roles, department scoping on every management route, four-eyes approval, per-tool exposure.

## Hardening checklist for a deployment

- [ ] TLS terminates with a valid certificate; `TRUST_PROXY` names only your proxies.
- [ ] `PLATFORM_MASTER_KEY` comes from a secret manager; the previous key is retained only as long as needed.
- [ ] The database sits on an encrypted volume; backups are encrypted and a restore has been tested.
- [ ] Local accounts are break-glass only (SSO is not built yet: restrict network access accordingly).
- [ ] Egress is restricted: `EGRESS_ALLOW_HOSTS` lists the tool servers; the firewall allows only the model endpoint and those hosts.
- [ ] Audit export is pulled into the SIEM; `verify` runs on a schedule; the head hash is anchored externally.
- [ ] `npm audit`, CodeQL and dependency updates are enabled (see `.github/`).
- [ ] Model-provider terms (retention, training, region, abuse monitoring) are signed off.
- [ ] A penetration test has been done before any non-public data is used.

## Known limitations

See *Known gaps* in [docs/ENTERPRISE-READINESS.md](docs/ENTERPRISE-READINESS.md). The most important: no SSO/MFA, single instance on SQLite, master key supplied by environment, no human approval of individual tool calls, and no external security assessment yet.
