# Glassgate Roadmap

This roadmap separates what is shipped today from what is planned next and what remains exploratory. Items under **Next** and **Exploratory** are directional priorities, not delivery-date commitments.

## Shipped (`v0.1` Open-Source Alpha)

- **Control Plane & MCP Gateway (`apps/api`, `apps/executor`, `apps/worker`):**
  - Streamable HTTP `/mcp` gateway (router mode & direct mode) with OAuth 2.1 + PKCE and Dynamic Client Registration
  - Multi-Space workspace separation enforced by PostgreSQL `FORCE ROW LEVEL SECURITY` and least-privilege roles (`glassgate_app`, `glassgate_executor`, `glassgate_worker`)
  - Deterministic default-deny policy engine and reusable Security Profiles (`Off / View only / Ask first / Allow all`)
  - Isolated Executor holding `GLASSGATE_ROOT_WRAPPING_KEY`, AES-256-GCM AAD-bound envelopes, non-serializable host-pinned `SecretHandle`, and SSRF/redirect guards
  - Durable approval lifecycle with RFC 8785 canonical digests, cryptographic P-256 proofs, single-use SQL CAS grants, and monotonic `security_epoch` emergency lockdown
  - Semantic & Content Tool Firewall (`@glassgate/firewall` + optional local CPU ONNX sidecar `apps/firewall`) with Layer 0 obfuscation normalization, HTML hidden-text stripping, DLP/PII redaction, metadata-only ZDR taint ledger, endpoint-verified app boundaries, and optional BYOK System One scoring
  - Scoped Memory Vaults (first-class `memory_vaults`, per-profile routing to `read`/`propose`/`write`/`none`, SQL pre-filtering, proposals/confirmations, Stateless Mode, JSON/Markdown export) and inert `SKILL.md` instructions
  - Metadata-first Activity Receipts, live SSE updates, and retention sweeper
- **Web Cockpit (`apps/web`):**
  - WebAuthn passkeys, Google OIDC sign-in with account linking, recovery codes, Space management, Connected Apps hub (SaaS connectors and custom remote MCPs), Profiles, AI Apps, Memory Vaults, Skills, Approvals, Activity Log, Devices, and AGPL legal/source notices
- **Companion Apps (`apps/ios`, `apps/macos`):**
  - Experimental native SwiftUI iOS companion (Face ID P-256 approval proofs, opaque APNs push, QR pairing) and macOS menu bar companion (Touch ID P-256 approval proofs, live SSE popups) with SPKI TLS pinning
- **Self-Hosting (`compose.yaml`, `infra/`):**
  - Standalone pull-only GHCR Docker Compose (with optional built-in Caddy TLS profile), encrypted backup/restore script (`scripts/backup-restore.sh`), and GitHub Actions CI

## Next

- **Security Hardening & External Audit Preparation:**
  - Independent security review and threat-model verification prior to any public multi-tenant hosted launch
  - Expanded automated firewall benchmark harness against public indirect-injection suites (AgentDojo, InjecAgent, MCPTox)
  - Hardened App Store / TestFlight distribution readiness for the iOS companion (including finalized bundle identifier and optional opaque APNs relay design)
- **Sandbox & Server Runner Support (Linux & Containers):**
  - Ephemeral workload identity and short-lived scoped proxy leases for Docker/VM/cloud agent sandboxes so raw secrets never touch sandbox disks
- **Connector & Protocol Expansion:**
  - Additional production OAuth and REST-virtualized connectors with scoped resource selectors
  - Signed webhook/event ingestion verification and improved connector health diagnostics
  - Optional standalone permissive SDK package (`Apache-2.0`, subject to owner and legal review) for custom connector and client authors

## Exploratory

- **A2A (Agent-to-Agent) Protocol Gateway & Routing ACLs:** Discover A2A Agent Cards (`/.well-known/agent.json`) and govern `agent -> agent` delegation inside Security Profiles.
- **Scoped Virtual Filesystem Mounts:** Path-scoped folder access via S3/WebDAV or a future local relay with Profile-level read/write rules.
- **Governed Durable Workflows:** Multi-step checkpointed agent tasks with approval gates and cancellation semantics.
- **Optional BYOK Model Gateway & HSM/KMS Signers:** Opt-in model routing/budgets (never mandatory chat proxying) and external KMS/HSM key wrapping for operators who prefer hardware-backed root keys.
