# Glassgate Threat Model

This document defines Glassgate's trust boundaries, threat actors, concrete technical controls, and residual risks across the control plane, isolated executor, semantic tool firewall, database, and companion apps.

> **Audit status:** Glassgate is currently an open-source alpha. Controls listed here reflect actual implemented behavior verified by automated tests (`tests/security/`, `tests/integration/`, `packages/*/test/`). Glassgate has not yet undergone an independent third-party penetration test or compliance certification.

---

## 1. System Trust Boundaries

```mermaid
flowchart TB
  subgraph Untrusted["Zone 0 — Untrusted / External"]
    AI["External AI Clients & Models\n(Claude, Codex, OpenCode, Cursor, etc.)"]
    Upstream["Upstream SaaS & Remote MCP Servers\n(Untrusted responses & tool schemas)"]
  end

  subgraph Edge["Zone 1 — Public Ingress (TLS)"]
    Proxy["Reverse Proxy (Caddy / Traefik)\nTLS termination, host validation"]
  end

  subgraph ControlPlane["Zone 2 — Control Plane (No Root Wrapping Key)"]
    Web["Web Cockpit (apps/web)\nNext.js 16, WebAuthn Passkeys"]
    API["Control API & MCP Gateway (apps/api)\nOAuth 2.1 + PKCE, Policy Engine, Firewall"]
    Worker["Outbox Worker (apps/worker)\nOpaque APNs push, expiry, retention"]
    FW["ONNX Firewall Sidecar (apps/firewall)\nLocal CPU classifier (internal_mesh only)"]
  end

  subgraph Privileged["Zone 3 — Isolated Credential & Data Plane"]
    Exec["Isolated Executor (apps/executor)\nGLASSGATE_ROOT_WRAPPING_KEY, SecretHandle, SSRF guard"]
    DB[("PostgreSQL 17+\nFORCE RLS, Compound FKs, Outbox, CAS Grants")]
  end

  subgraph UserTrust["Zone 4 — User-Controlled Trust Anchors"]
    iOS["iOS Companion (apps/ios)\nSecure Enclave P-256 + Face ID"]
    Mac["macOS Companion (apps/macos)\nSecure Enclave P-256 + Touch ID"]
  end

  AI -->|"OAuth 2.1 + PKCE /mcp"| Proxy
  Web --> Proxy
  iOS -->|"HTTPS + P-256 Proofs"| Proxy
  Mac -->|"HTTPS + P-256 Proofs"| Proxy
  Proxy --> API
  Proxy --> Web
  API -->|"glassgate_app role"| DB
  API -->|"internal_mesh HTTP"| FW
  API -->|"internal_mesh HTTP"| Exec
  Exec -->|"glassgate_executor role"| DB
  Worker -->|"glassgate_worker role"| DB
  Exec -->|"HTTPS + SSRF/Host-Pinned SecretHandle"| Upstream
```

### Trust Assumptions by Zone

| Zone | Component | Trusted for | Explicitly NOT trusted for |
| --- | --- | --- | --- |
| **Zone 0** | AI clients, models, remote MCP servers, external web/email content | Nothing security-critical | Policy compliance, honest `reason` strings, safe tool schemas, non-malicious content |
| **Zone 1** | Reverse proxy (Caddy / Traefik) | TLS termination, routing only `web` & `api` publicly | Application authorization or secret handling |
| **Zone 2** | `apps/api`, `apps/worker`, `apps/web`, `apps/firewall` | AuthN/AuthZ, deterministic policy, approval challenge issuance, receipt logging | Decrypting stored credentials (`GLASSGATE_ROOT_WRAPPING_KEY` absent), unilaterally forging device approval proofs |
| **Zone 3** | `apps/executor` & PostgreSQL | Unwrapping workspace DEKs for authorized operations, SSRF/host-pinned outbound calls, RLS isolation, atomic single-use grant consumption | Protecting plaintext tool payloads from a root-compromised executor host OS |
| **Zone 4** | iOS & macOS Companions (`apps/ios`, `apps/macos`) | Biometric P-256 approval proofs, SPKI TLS pinning, Keychain-isolated device tokens | Resisting full OS compromise on the user's unlocked device |

---

## 2. Threat Actors

1. **Indirect Prompt-Injection Attacker:** Embeds malicious instructions inside external data (emails, issues, docs, web pages, HTML comments, hidden CSS, invisible Unicode tag characters, or poisoned third-party MCP tool descriptions) to hijack an agent into exfiltrating data or executing unauthorized writes.
2. **Compromised or Over-Eager AI Client / Stolen Agent Token:** Attempts unauthorized tool calls, cross-workspace access, privilege escalation (modifying policies/profiles), or parameter substitution against a previously approved action.
3. **Malicious Upstream Remote MCP Server:** Attempts SSRF (pointing to internal/metadata IPs or HTTP redirects), credential exfiltration, tool-description poisoning, or post-approval schema mutation ("rug pull").
4. **Cross-Tenant / Malicious Workspace Member:** Attempts to read or mutate another workspace's connections, memories, receipts, approvals, or credentials.
5. **Compromised Control API Process (`apps/api`):** Attempts to dump decrypted workspace credentials or forge human Git signing approvals without the Executor key or enrolled device private key.
6. **Compromised Local Unprivileged Process / Network Sniffer:** Attempts to intercept traffic, replay approvals, or abuse local signing infrastructure.

---

## 3. Core Security Controls & Lifecycles

### 3.1 Credential Lifecycle & Secret Isolation

- **Envelope encryption at rest (`packages/credentials/src/envelope.ts`):** Each secret is encrypted with a unique random 256-bit Data Encryption Key (DEK) using AES-256-GCM; the DEK is wrapped with `GLASSGATE_ROOT_WRAPPING_KEY` (or a versioned `RootKeyring` via `GLASSGATE_ROOT_WRAPPING_KEYS` / `*_FILE`, 32 non-degenerate bytes held exclusively by `apps/executor`). Authenticated Additional Data (AAD) binds the ciphertext to `{ workspaceId, credentialRefId, keyVersion, allowedHosts }`, preventing cross-workspace ciphertext swapping or host-pin tampering, and `/internal/credentials/rewrap` supports zero-downtime key rotation.
- **Process, network & DB role separation:** `apps/api` and `apps/worker` connect via non-superuser DB login roles (`glassgate_api_login`, `glassgate_worker_login`) denied access to `encrypted_credentials`, `workspace_oauth_app_secrets`, and `workspace_firewall_secrets`; only `apps/executor` (`glassgate_executor_login` / `glassgate_executor`) can read or write ciphertext rows. `apps/executor` sits off `public_edge` (on `executor_egress` + `internal_mesh`), verifies HMAC-SHA256 signatures (`GLASSGATE_EXECUTOR_AUTH_TOKEN`) over timestamp, method, path, and body on all `/internal/*` endpoints, and enforces a strict allowlist + `SecretHandle` host pinning for OAuth `client_secret` exchange.
- **`SecretHandle` (`packages/credentials/src/secret-handle.ts`):** Decrypted secrets are held inside an opaque wrapper whose `toJSON()`, `toString()`, and `util.inspect` always return `[SecretHandle:<provider>:<alias>]`. Accessing the raw value requires `exposeForRequest({ url, headerName })`, which validates HTTPS and checks the destination hostname against pinned `allowedHosts` (throwing `CredentialEndpointMismatchError` on mismatch).
- **Pre-call & post-call secret scrubbing:** Before outbound MCP calls, `apps/executor` blocks tool arguments containing a sealed credential value. On responses, `redactSensitiveOutput()` strips both resolved `SecretHandle` values (including base64/URL-encoded forms) and common token patterns (GitHub PATs, AWS keys, OpenAI/Anthropic keys, JWTs, PEM blocks).

### 3.2 Deterministic Policy Evaluation & Precedence

All mediated operations pass through `@glassgate/policy` with strict fail-closed precedence:

```text
1. Global Security Lockdown (security_state.locked_down)        -> DENY
2. Workspace Suspended (workspaces.suspended)                   -> DENY
3. Revoked / Expired Identity (agent/harness/token)             -> DENY
4. Raw Credential Disclosure Attempt                            -> DENY
5. Agent Self-Policy / Self-Privilege Escalation                -> DENY
6. Workspace Safety Ceiling (read_only / ask_writes)            -> ENFORCE BOUNDARY
7. Explicit Deny Rule (policy, profile, or agent_permission_rules) -> DENY
8. Semantic Tool Firewall (strictly tighten-only)               -> BLOCK / REQUIRE APPROVAL
9. Require Approval (unless satisfied by active Read Lease/Rule) -> REQUIRE APPROVAL
10. Explicit Allow Rule (within scoped resources/destinations)  -> ALLOW
11. Default Fallback (unknown tool, action, or scope)           -> DENY
```

- **Tighten-only monotonicity:** The Semantic Tool Firewall can only *tighten* a deterministic policy decision (`allow -> allow_redacted -> require_approval -> block`). It can never override an explicit `deny` or relax a `require_approval` into `allow`.
- **Untrusted data separation:** Stored memory entries, skill Markdown (`SKILL.md`), and agent-provided `reason` fields are never elevated into policy rules.

### 3.3 Approval Binding, Read Leases & Anti-Replay

- **Canonical operation digest:** Every approval binds a SHA-256 digest over RFC 8785 (JCS) canonical JSON covering `{ workspaceId, subjectId, action, resource, destination, argumentsHash, policyRevision }`.
- **Challenge, `grantMode` binding & cryptographic proof:** Approvals include a unique nonce, finite per-category expiry TTL (`24h` for async writes, access requests, and tool-trust reviews; `1h` for gated reads; tighten-only `30m` cap for Firewall-flagged requests), policy revision, monotonic `security_epoch`, and—for non-`once` approvals—the human-selected `grantMode` (`lease_calls_5`, `lease_15m`, `lease_1h`, `agent_always`, `profile_always`, `tool_always`, `trust_connection`) and `grantTarget` inside the signed RFC 8785 challenge. On iOS (`apps/ios`) and macOS (`apps/macos`), a biometric-gated P-256 Secure Enclave key (`LocalAuthentication`) signs the serialized challenge; `apps/api` verifies the signature against enrolled public keys. Device-enrolled sessions (`auth_method = 'device_enroll'`) cannot bypass P-256 proofs via `ownerSessionConfirm`.
- **First-decision-wins & single-use execution:** Concurrent decisions from multiple devices resolve atomically in PostgreSQL (`UPDATE approvals ... WHERE status = 'pending'`). Upon approval, the minted single-use execution grant is decoupled from the pending approval's TTL and given a short execution window (`120s` from approval time). Execution grants are consumed exactly once via atomic SQL compare-and-set (`WHERE status = 'approved' AND used_at IS NULL AND expires_at > now()`), failing closed on replay, expiry, digest mismatch, or epoch change. High-risk / destructive / locked-app writes, prompt-injection or DLP/secret alerts, and any writes under `safety_ceiling = 'ask_writes'` remain strictly locked to `once`. Routine low-impact federated MCP writes and soft taint-escalation alerts (`softCheck: true`, `canTrustConnection: true`) when `safety_ceiling = 'none'` may optionally grant scoped leases (`lease_calls_5`, `lease_15m`, `lease_1h`) or owner-verified persistent grants (`tool_always`, `agent_always`, `profile_always`, or `trust_connection` to mark a non-locked app `Private`).
- **Time-boxed read leases & expired read recovery:** Read approvals and `request_access(read)` unlocks may grant scoped temporary leases (`agent_permission_rules`, `duration_kind = 'lease'`, bound to `security_epoch`) without detaching `agents.profile_id`. Temporary leases are immediately revoked on Global Lockdown (`triggerGlobalLockdown()`). Expired read requests stay permanently `expired` for their original `invocation_id` and can be recovered via `POST /v1/approvals/:id/recover-lease` with a fresh cryptographic challenge/proof.
- **SPKI SHA-256 TLS Pinning & Native Transport Hardening:** `apps/ios` and `apps/macos` enforce Apple system trust (`SecTrustEvaluateWithError`) layered with RFC 7469 SPKI SHA-256 pinning (pairing-URI anchored via `GLASSGATE_TLS_SPKI_PINS` or rotation-safe Leaf + Intermediate TOFU fallback, plus optional Strict Leaf mode), `.ephemeral` `URLSession` configurations with TLS 1.2+ floor, cross-host redirect and HTTPS-downgrade rejection, Keychain-stored session tokens (`kSecAttrAccessibleWhenUnlockedThisDeviceOnly`), and `NSAllowsLocalNetworking` instead of `NSAllowsArbitraryLoads`.

### 3.4 Revocation & Emergency Lockdown Semantics

- Triggering **Lockdown** atomically increments `security_state.security_epoch` and sets `locked_down = true`.
- **Immediate effect:** New authenticated MCP/API requests fail closed, pending approvals and unused single-use grants are invalidated, and active read leases are revoked.
- **Restore safety:** Restoring from lockdown requires verified owner authorization and **never** automatically revives previously revoked agents, tokens, or devices.
- **Explicit limitations:** Revocation cannot un-send an already-dispatched HTTP request, erase context already delivered to an external AI model, or instantaneously revoke upstream third-party tokens that lack a provider revocation API (they remain valid until upstream expiry).

### 3.5 Tenant & Workspace Isolation

- All tenant-owned tables carry `workspace_id`, compound foreign keys referencing `(workspace_id, id)`, and PostgreSQL `FORCE ROW LEVEL SECURITY`.
- Every scoped query executes inside `withWorkspaceTransaction()`, which opens a transaction, switches to a non-owner `NOBYPASSRLS` role (`glassgate_app`, `glassgate_worker`, or `glassgate_executor`), and sets `SELECT set_config('app.workspace_id', $1, true)` (`SET LOCAL`) so connection pools never leak tenant state across requests.
- Cross-workspace isolation and `glassgate_app` ciphertext denial are enforced in automated CI regression tests (`tests/security/security.test.ts`).

### 3.6 Semantic Tool Firewall: Exact Scope & Guarantees

The firewall (`packages/firewall`, `apps/api/src/firewall-service.ts`, `apps/firewall`) operates across three points on mediated traffic:

| Stage | What Glassgate inspects | Possible outcomes |
| --- | --- | --- |
| **Tool discovery (`Check actions` / sync)** | Remote MCP `tool.name`, `description`, `inputSchema`, and prompt/resource metadata for hidden Unicode/HTML instructions and cross-tool shadowing heuristics | Flags suspicious tools for explicit owner review (`TOOL_POISONING_SUSPECTED`) |
| **`before_execute` (pre-call)** | Normalized tool arguments, outbound secret/PII leak patterns (including workspace secret fingerprints and base64/URL transforms), endpoint-host-verified app boundary & session taint state (spoofed/unverified hosts fail closed to `unknown`/`external_egress`; e.g., outbound write after reading untrusted external content), and optional natural-language rule checks (Cloudflare Clef / TypeSafe Jev / local System One) | `allow`, `require_approval`, `block` |
| **`after_execute` (post-call)** | Layer 0 obfuscation normalization (Unicode tag chars `U+E0020..E007E`, variation selectors, bidi/zero-width chars, ANSI escapes, NFKC), hidden HTML comments/CSS stripping, deterministic secret/PII scanning, heuristic prompt-injection scoring, optional local ONNX sidecar (`Horizon-Labs/prompt-injection-guard-small`), and metadata-only session taint ledger updates | `allow`, `allow_redacted`, `require_approval`, `block` |

**What the firewall explicitly does NOT guarantee:**

- It **does not** guarantee 100% prompt-injection immunity. Adaptive or novel paraphrased attacks can evade heuristics and classifiers.
- It **does not** inspect unmediated traffic (chats between a user and an AI provider, or native third-party connectors that bypass Glassgate).
- It **does not** inspect arbitrary binary/image/PDF payloads end-to-end unless text is extracted into the mediated tool response.
- Optional remote System One providers (Cloudflare Workers AI / TypeSafe) are **off by default**; enabling them sends the evaluated state snippet to that configured provider (with BYOK API keys sealed inside `apps/executor`). Leaving them unconfigured keeps all inspection 100% local.

### 3.7 Memory Access, Audit Redaction, OAuth, Retention & Telemetry

- **Memory (`@glassgate/memory`):** Read (`memory.search`) and write (`memory.propose` vs owner `confirm`) permissions are separated. Scope and workspace filters run in SQL *before* retrieval/ranking so unauthorized memories never enter scoring. Unconfirmed proposals are excluded from agent searches. Users can toggle **Stateless Mode** per workspace to halt persistence and export all memories as JSON or Markdown.
- **Audit receipts (metadata-first ZDR):** By default, Activity Receipts store metadata (authenticated agent, action, resource class, policy revision, firewall verdict, destination, timestamps) rather than full message bodies or raw tool payloads. Log redaction strips authorization headers, cookies, passwords, client secrets, and APNs tokens.
- **OAuth 2.1 + PKCE:** External MCP clients authenticate via OAuth 2.1 with mandatory `S256` PKCE, strict `redirect_uri` matching, RFC 8707 `resource` audience validation, opaque hashed bearer tokens, refresh token rotation, and distinct per-client identities.
- **APNs notifications & optional self-hosted Push Relay:** Push payloads contain only generic wake-up copy—never secret values, commit diffs, or email/message bodies. On self-hosted instances, push starts **off** by default; instance owners may opt into the stateless open-source Glassgate Push Relay (`https://push.glassgate.org`) or a custom HTTPS relay in Web Settings. Custom relay URLs require fresh step-up verification and pass IP-pinned SSRF/redirect guards in both `apps/api` and `apps/worker`; Ed25519 Proof-of-Possession private keys and static bearer tokens in `instance_push_settings` are write-only for `glassgate_app` (PostgreSQL column-level ACL denies `SELECT` to `apps/api`, allowing only `glassgate_worker` to read credentials and auto-renew 30-day certificates). The iOS app continues communicating exclusively with the user's TLS-pinned Glassgate instance.
- **Data retention:** Activity receipts expire automatically (default 30 days), purged by `apps/worker`.
- **Telemetry:** Anonymous PostHog usage telemetry (`@glassgate/telemetry`) enforces a strict property allowlist, scrubs sensitive patterns, hashes `GLASSGATE_INSTANCE_ID` into an opaque `distinct_id`, disables person profiles (`$process_person_profile: false`) and IP geolocation (`$geoip_disable: true`), and never transmits secrets, PII, payloads, or Space names. Operators can disable it entirely with `GLASSGATE_TELEMETRY=false` or `DO_NOT_TRACK=1`.

---

## 4. Threat Matrix & Residual Risks

| Threat | Implemented Mitigation | Residual Risk / Honest Boundary |
| --- | --- | --- |
| **Indirect prompt injection / exfiltration** | Deterministic default-deny policy, pre-retrieval scope filter, Layer 0 normalizer + HTML hidden-text stripping, DLP/secret redaction, taint escalation (`untrusted_external_read` + write -> `require_approval`), optional ONNX & System One scoring | Novel adaptive injections may bypass classifiers; data already delivered to an external model cannot be recalled |
| **Confused deputy / OAuth token theft** | OAuth 2.1 + PKCE (`S256`), strict `redirect_uri` & `resource` audience validation, hashed bearer tokens, refresh rotation, per-client revocation, CSRF/origin checks | Stolen access token usable until expiry or manual revocation; upstream provider tokens may outlive local revocation if provider lacks revocation endpoint |
| **SSRF / DNS rebinding / redirect abuse** | HTTPS-only outbound enforcement, internal hostname blocks, DNS pre-resolution rejecting RFC1918/loopback/link-local/CGNAT/IPv6-ULA/IPv4-mapped/metadata IPs, `redirect: 'manual'` rejecting 3xx responses | Compromised allowlisted upstream host; theoretical TOCTOU DNS rebinding window between lookup and socket connect unless egress proxy enforces IP pinning |
| **Credential leakage** | `SecretHandle` non-serializable wrapper, AES-256-GCM envelope encryption with AAD host/workspace binding, `apps/api` lacks `GLASSGATE_ROOT_WRAPPING_KEY`, `glassgate_app` DB role denied ciphertext tables, pre-call & post-call redaction | Root/OS compromise of `apps/executor` host memory exposes active unwrapped secrets |
| **Approval replay / tampering / race** | Unique nonce, TTL expiry, policy revision & security epoch binding, RFC 8785 digest, P-256 signature check, atomic SQL CAS (`status = 'approved' AND used_at IS NULL`), first-decision-wins | Compromised approval device OS or unlocked owner browser session |
| **Memory poisoning & malicious skills** | Separate `propose` vs `confirm` permissions, provenance metadata, SQL pre-filtering, `SKILL.md` inert Markdown enforcement rejecting path traversal and executable scripts | Human-confirmed memory content can influence subsequent agent reasoning |
| **Cross-workspace / tenant escape** | `workspace_id` + compound FKs, PostgreSQL `FORCE ROW LEVEL SECURITY`, transaction-local `SET LOCAL app.workspace_id`, non-superuser `NOBYPASSRLS` roles | Operator misconfiguration running app processes as PostgreSQL superuser outside `withWorkspaceTransaction()` |
| **Lockdown race** | Monotonic `security_epoch` verified on auth, grant creation, and dispatch; fail-closed on stale epoch | Already-dispatched upstream HTTP requests in flight cannot be cancelled retroactively |
| **Audit / push leakage** | Metadata-first receipts, Pino header/secret redaction, opaque APNs/relay wake-ups (relay omits DB UUIDs, enforces hardcoded templates, IP-pinned SSRF guard on custom relay URLs, DB column ACL blocks `glassgate_app` from reading relay secrets), automated retention sweeper | Resource titles/subjects stored within retention window remain sensitive metadata; APNs delivery metadata (and worker egress IP / opaque wake-up timing if Push Relay is enabled) is visible to Apple / relay operator |
| **Supply chain / dependency compromise** | Pinned workspace dependencies, lockfile verification, automated CI scanning, Dependabot updates | Upstream compromise of a pinned package or runtime-fetched Hugging Face ONNX weights if not pinned by commit/digest |

---

## 5. Security Verification & Regression Coverage

Automated security regression coverage runs in CI (`pnpm test`, `pnpm test:security`, `pnpm test:integration`):

- `tests/security/security.test.ts` — `FORCE RLS` cross-workspace isolation, `glassgate_app` ciphertext permission denial, two-device approval race, single-use grant CAS & replay rejection, lockdown + restore without reviving revoked agents, unconfirmed memory isolation, malicious skill traversal/executable rejection, fail-closed OAuth/invite/CSRF/dev-auth checks.
- `tests/security/release-hardening.test.ts` — `SecretHandle` non-serializability & host-pin enforcement, SSRF (IPv4/IPv6/IPv4-mapped/metadata/HTTP/DNS/redirect) blocking, policy precedence & default deny, prompt-injection/Unicode-tag/HTML-hidden-content/secret-egress detection, expired approval & digest mismatch rejection, OAuth open-redirect rejection.
- `packages/*/test/` — unit tests for canonical JSON, policy evaluator & prover, auth verification, envelope encryption & `SecretHandle`, SSRF & redaction, firewall normalization/DLP/taint, memory secret warnings & BM25, skill validation.
