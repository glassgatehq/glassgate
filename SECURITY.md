# Security Policy

Glassgate sits between AI clients and the accounts, credentials, and context they act on. Security transparency is a core requirement of the project: this policy documents how to report vulnerabilities, which versions receive fixes, what Glassgate's controls enforce, and where the trust boundary ends.

## Reporting a Vulnerability

**Do not open a public GitHub issue, pull request, or discussion for suspected security vulnerabilities.**

Use **GitHub Private Vulnerability Reporting** on this repository (`Security` -> `Report a vulnerability`) to submit reports privately to the maintainers.

> **Maintainer release note:** Enable GitHub Private Vulnerability Reporting in repository settings prior to public launch. If a dedicated security contact email or PGP key is added later, publish it here once verified.

### What to include

To help maintainers reproduce and fix an issue safely:

- Affected component, commit SHA, or release version
- Clear description of the trust boundary crossed and security impact
- Minimal reproduction steps or synthetic proof-of-concept (**do not** send real credentials, customer payloads, or live vault data)
- Any suggested remediation or workaround

### Coordinated disclosure process

1. Maintainers triage private reports on a best-effort basis and communicate through the private advisory thread. No formal SLA is guaranteed for community open-source releases.
2. Once verified, maintainers develop and test a fix privately in a temporary security advisory fork when needed.
3. A patched release and public security advisory (including CVE assignment where applicable) are published after the fix is ready.
4. Reporters are credited in the advisory unless they request anonymity.

## Supported Versions

Glassgate is currently in pre-1.0 open-source alpha (`0.1.x`). Security fixes are applied to the `main` branch and included in the next release; backports to older alpha tags are not maintained.

| Version | Security updates | Status |
| --- | --- | --- |
| `0.1.x` (`main`) | Best-effort on `main` | Active alpha; **not yet independently audited** for public multi-tenant SaaS |

## Security Architecture Summary

Glassgate enforces defense-in-depth across separate processes, database roles, and cryptographic boundaries (detailed in [`THREAT_MODEL.md`](./THREAT_MODEL.md)):

- **Separate runtime privileges:** `apps/api` never receives `GLASSGATE_ROOT_WRAPPING_KEY` (production startup rejects it if present) and connects via a non-superuser role (`glassgate_api_login` / `glassgate_app`) denied access to credential, OAuth-app, and firewall ciphertext tables at the PostgreSQL ACL layer. Only `apps/executor` (`glassgate_executor_login` / `glassgate_executor`) unwraps AES-256-GCM workspace envelopes, runs on an isolated `executor_egress` + `internal_mesh` network unreachable from `web` or reverse proxies, and authenticates every `/internal/*` request via HMAC-SHA256 (`GLASSGATE_EXECUTOR_AUTH_TOKEN`).
- **Opaque secrets (`SecretHandle`):** Resolved secrets are wrapped in non-serializable `SecretHandle` objects pinned to explicit destination hosts (`allowedHosts`) and headers, preventing accidental serialization to JSON, MCP outputs, logs, or audit receipts.
- **Deterministic default-deny policy:** Every mediated request evaluates `Global Lockdown > Workspace Suspend > Revoked Identity > Raw Credential Block > Self-Policy Block > Workspace Safety Ceiling > Explicit Deny > Semantic Tool Firewall > Require Approval (unless satisfied by active Read Lease/Rule) > Allow > Default Deny`.
- **Cryptographically bound approvals & read leases:** Pending approvals bind canonical RFC 8785 JSON digests, unique nonces, expiry TTLs, policy revisions, monotonic security epochs, and signed `grantMode`/`grantTarget` choices, verified against enrolled P-256 device keys (iOS Face ID / macOS Touch ID) or owner WebAuthn sessions. Writes and Firewall-flagged calls are locked to single-use (`once`) execution grants consumed via atomic SQL compare-and-set; reads may use scoped time-boxed leases (`agent_permission_rules`) that are immediately invalidated by Global Lockdown.
- **Native transport & secret storage:** `apps/ios` and `apps/macos` store session tokens in Apple Keychain (`kSecAttrAccessibleWhenUnlockedThisDeviceOnly`), disable arbitrary cleartext loads (`NSAllowsLocalNetworking`), and layer RFC 7469 SPKI SHA-256 TLS pinning on top of system trust evaluation.
- **Database Row-Level Security:** Tenant-owned tables use compound workspace foreign keys and PostgreSQL `FORCE ROW LEVEL SECURITY` scoped inside transactions (`SET LOCAL app.workspace_id`) under non-superuser `NOBYPASSRLS` roles.
- **Outbound SSRF & redirect protection:** Outbound adapter and remote MCP calls enforce HTTPS, block internal hostnames and private/link-local/CGNAT/metadata IPv4 and IPv6 ranges (including IPv4-mapped IPv6), and block HTTP redirects.
- **Semantic Tool Firewall:** Inspects mediated tool inputs and outputs with Unicode/HTML normalization, deterministic secret/PII redaction, metadata-only taint tracking, and an optional local ONNX prompt-injection sidecar (`apps/firewall`).

## Honest Security Boundaries & Limitations

We do not make blanket claims of complete security, zero-knowledge operation, end-to-end encryption for server-executed tools, or regulatory compliance:

- **Mediated boundary only:** Glassgate governs only requests sent through its `/mcp` gateway and Control API. It cannot monitor or stop native connectors configured directly inside third-party AI apps or unmediated direct API calls.
- **No complete prompt-injection immunity:** The Semantic Tool Firewall reduces indirect prompt-injection and data-exfiltration risk through defense-in-depth (normalization, heuristics, DLP, taint escalation to human approval, and optional ML scoring), but no classifier or heuristic can guarantee 100% detection against adaptive attacks. Never treat probabilistic firewall scores as a replacement for least-privilege profiles and human approvals.
- **Data already disclosed cannot be recalled:** Once data is returned to an external AI provider or written to an upstream service, revoking an agent or triggering lockdown blocks *new* mediated requests—it cannot erase model context or roll back completed external side effects.
- **Cloud-mode executor visibility:** In self-hosted or cloud deployments, tool arguments, tool outputs, and server-side searchable memory transit `apps/api` and `apps/executor` in plaintext during processing. Do not describe cloud-executed adapters or server-side search as end-to-end encrypted or zero-knowledge.
- **No independent audit yet:** Before deploying Glassgate in sensitive or multi-tenant production environments, review [`THREAT_MODEL.md`](./THREAT_MODEL.md), run the full security test suite (`pnpm test:security`), and perform your own threat assessment.

## Production Hardening Checklist

Before exposing a self-hosted Glassgate deployment to the internet:

1. Terminate TLS at your reverse proxy (Caddy, Nginx, Traefik, Tailscale Serve, Cloudflare Tunnel, or cloud ingress) and never expose `postgres` (`5432`), `executor` (`4002`), `firewall` (`8090`), or `/var/run/docker.sock` to internet-facing containers. If fronting with Cloudflare, lock origin ingress to Cloudflare Tunnel or Cloudflare IPs + Full (Strict) TLS + Authenticated Origin Pulls, and only then enable `GLASSGATE_TRUST_CF_CONNECTING_IP=true`.
2. Keep `GLASSGATE_DEV_AUTH=false` and `NODE_ENV=production` in production (enforced by startup validation for non-loopback `GLASSGATE_PUBLIC_URL`).
3. Generate unique high-entropy secrets (`openssl rand -hex 32`) for `GLASSGATE_ROOT_WRAPPING_KEY`, `GLASSGATE_EXECUTOR_AUTH_TOKEN`, `POSTGRES_PASSWORD`, and dedicated runtime DB passwords (`GLASSGATE_DB_APP_PASSWORD`, `GLASSGATE_DB_EXECUTOR_PASSWORD`, `GLASSGATE_DB_WORKER_PASSWORD`); pass `GLASSGATE_ROOT_WRAPPING_KEY` **only** to `executor` (never `api`, `worker`, or `web`).
4. Restrict instance signups via `GLASSGATE_ADMIN_EMAILS` or instance settings after initial owner enrollment.
5. Verify encrypted database backups and restoration (`scripts/backup-restore.sh`) regularly.
6. Vet any third-party remote MCP server before connecting it and review discovered tool schemas before approving them.

See [`docs/self-hosting/deployment.md`](./docs/self-hosting/deployment.md) and [`THREAT_MODEL.md`](./THREAT_MODEL.md) for detailed guidance.
