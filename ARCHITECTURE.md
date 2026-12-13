# Glassgate Architecture

Glassgate is a modular monorepo with strict process, database-role, and cryptographic separation between the control plane, isolated credential executor, background worker, optional local firewall sidecar, and native companion apps.

For security guarantees, attacker models, and residual risks, see [`THREAT_MODEL.md`](./THREAT_MODEL.md).

---

## 1. System Topology

```mermaid
flowchart TB
  subgraph Clients["AI Clients & Human Interfaces"]
    AI["Any Personal AI, Coding Agent, or Bot\n(ChatGPT, Claude, OpenCode, Cursor, Grok, MCP)"]
    Web["Web Cockpit\n(apps/web · Next.js 16)"]
    iOS["iOS Companion\n(apps/ios · SwiftUI)"]
    Mac["macOS Menu Bar\n(apps/macos · SwiftUI)"]
  end

  subgraph ControlPlane["Self-Hosted Control Plane"]
    API["Control API & MCP Gateway\n(apps/api · Fastify)"]
    Worker["Outbox & Retention Worker\n(apps/worker)"]
    Firewall["ONNX Firewall Sidecar\n(apps/firewall · Python/FastAPI)"]
    Executor["Isolated Executor\n(apps/executor · Fastify)\nHolds GLASSGATE_ROOT_WRAPPING_KEY"]
    DB[("PostgreSQL 17+\nFORCE RLS · Compound FKs · Outbox")]
  end

  subgraph External["Upstream Services"]
    Upstream["SaaS APIs & Remote MCP Servers"]
    PushRelay["Optional Push Relay\n(Stateless · Ed25519 PoP · Opaque Ping)"]
    APNs["Apple APNs\n(Opaque wake-up only)"]
  end

  AI -->|"OAuth 2.1 + PKCE\nStreamable HTTP /mcp"| API
  Web -->|"WebAuthn + Cookie/Bearer + SSE"| API
  iOS -->|"HTTPS + P-256 Proofs + SSE"| API
  Mac -->|"HTTPS + P-256 Proofs + SSE"| API

  API -->|"glassgate_app role"| DB
  API -->|"internal_mesh HTTP"| Firewall
  API -->|"internal_mesh HTTP"| Executor
  Executor -->|"glassgate_executor role"| DB
  Worker -->|"glassgate_worker role"| DB

  Executor -->|"HTTPS + SSRF Guard +\nHost-Pinned SecretHandle"| Upstream
  Worker -->|"Optional Opaque Relay Push"| PushRelay
  PushRelay -->|"Signed Opaque APNs"| APNs
  Worker -->|"Direct APNs (Hosted / Self-Built)"| APNs
```

---

## 2. Monorepo Components

### Applications (`apps/`)

| Component | Runtime / Stack | Responsibility | Key Security Boundary |
| --- | --- | --- | --- |
| `apps/api` | Node 22, Fastify, `@modelcontextprotocol/sdk` | OAuth 2.1 + PKCE, Streamable HTTP `/mcp`, WebAuthn & Google OIDC auth, deterministic policy & firewall orchestration, approval challenge issuance, SSE `/v1/events` | **Never** holds `GLASSGATE_ROOT_WRAPPING_KEY`; connects via `glassgate_app` (denied secret ciphertext tables) |
| `apps/executor` | Node 22, Fastify | Envelope-encrypts and unwraps workspace secrets (`GLASSGATE_ROOT_WRAPPING_KEY`), runs OAuth code exchanges/refreshes, executes outbound GitHub/REST/remote MCP calls with SSRF & host-pinned `SecretHandle` checks | Internal network only (`internal_mesh`); connects via `glassgate_executor`; never exposed publicly |
| `apps/worker` | Node 22, `pg`, `jose` | Sweeps expired approvals and read leases, purges retention-expired `access_receipts`, processes transactional `jobs` (`FOR UPDATE SKIP LOCKED`), dispatches opaque APNs pushes | Connects via `glassgate_worker`; sends only opaque `approvalId` handles to APNs |
| `apps/web` | Next.js 16, React 19, Tailwind CSS | One-pane cockpit UI for Overview, Approvals, Activity Log, Agents, Connected Apps, Memory Vaults, Skills, Rules, Firewall, Devices, People & Settings | Resolves API URL and AGPL `sourceUrl` at runtime via `/api/runtime-config`; never handles raw credentials |
| `apps/firewall` | Python 3, FastAPI, ONNX Runtime | Optional zero-GPU CPU sidecar running `Horizon-Labs/prompt-injection-guard-small` (`onnx/model_quantized.onnx`) for tool-output prompt-injection scoring | Internal network only (`internal_mesh`); optional—core deterministic & heuristic firewall works without it |
| `apps/memory-inference` | Python 3, FastAPI, ONNX Runtime | Dedicated zero-GPU CPU sidecar for Memory Vaults v2 embeddings (`Snowflake/snowflake-arctic-embed-m-v2.0` INT8 ONNX) and cross-encoder reranking (`hindsight-ai/hs-rerank-1` INT8 ONNX) | Internal network only (`internal_mesh`); zero DB creds or internet egress; completely isolated from `apps/firewall` |
| `apps/ios` | SwiftUI, CryptoKit, `LocalAuthentication` | Native approval companion with Face ID / Touch ID gated P-256 keys, QR pairing, live approvals, and emergency lockdown | Private key remains in device Keychain / Secure Enclave |
| `apps/macos` | SwiftUI (`SwiftPM`), CryptoKit, `LocalAuthentication` | Lightweight macOS menu bar approval companion with Touch ID gated P-256 keys, live SSE popups, and emergency lockdown | Private key remains in device Keychain / Secure Enclave |

### Shared Packages (`packages/`)

| Package | Responsibility |
| --- | --- |
| `@glassgate/contracts` | Canonical Zod schemas, RFC 8785 (JCS) serializer, SHA-256 operation digest, approval challenge serialization |
| `@glassgate/database` | PostgreSQL pool, `withWorkspaceTransaction` (`SET LOCAL app.workspace_id` + `SET LOCAL ROLE`), SQL migrations, synthetic seed |
| `@glassgate/auth` | WebAuthn passkey verification (`@simplewebauthn/server`), Google OIDC token exchange, opaque token hashing, PKCE verification, ECDSA P-256 proof verification |
| `@glassgate/policy` | Deterministic default-deny policy evaluator and prover |
| `@glassgate/approvals` | Durable pending approval creation, first-decision-wins proof verification, atomic SQL CAS single-use grant consumption, monotonic `security_epoch` lockdown |
| `@glassgate/credentials` | Non-serializable `SecretHandle` with host/header pinning, AES-256-GCM envelope encryption with AAD, pluggable credential providers |
| `@glassgate/firewall` | Layer 0 Unicode/ANSI normalizer, HTML hidden-content sanitizer, deterministic DLP/PII scanner, metadata-only session taint ledger, ONNX/System One adapters |
| `@glassgate/integrations` | Connector catalog, SSRF/redirect guards (`ssrf.ts`), federated MCP client, built-in REST-to-MCP virtualizer, output redaction |
| `@glassgate/memory` | Memory Vaults v2: typed memories (`working`, `core`, `semantic`, `episodic`), PostgreSQL GIN FTS + `pgvector` (`halfvec` HNSW + `iterative_scan`) + recursive CTE Knowledge Graph, cross-encoder reranking, lossless verbatim source spans, bi-temporal supersession & Type II cascade detection, Living Briefings, Recall X-Ray, universal importers & YAML-frontmatter Markdown export |
| `@glassgate/skills` | Inert `SKILL.md` storage & validation rejecting path traversal and executable scripts |
| `@glassgate/telemetry` | Privacy-preserving, metadata-only anonymous telemetry with strict sanitization and opt-out |
| `@glassgate/sdk` | Untrusted TypeScript client library (draft; ergonomic code-first wrapper for `/mcp`) |

---

## 3. Mediated Request Lifecycles

### 3.1 MCP Tool Invocation & Firewall Pipeline

```mermaid
sequenceDiagram
  participant AI as External AI Client
  participant API as Control API (/mcp)
  participant Pol as Policy & Firewall
  participant DB as PostgreSQL (RLS)
  participant Exec as Isolated Executor
  participant Up as Upstream App / MCP

  AI->>API: POST /mcp (Bearer OAuth 2.1 token)
  API->>DB: Verify token hash, workspace, security_epoch
  API->>Pol: Evaluate deterministic policy (default deny)
  Pol->>Pol: Pre-execute firewall (DLP, taint escalation, optional NL rule)
  alt Denied
    API->>DB: Record metadata-only AccessReceipt
    API-->>AI: Denied error
  else Approval Required
    API->>DB: Insert invocation + pending approval + outbox job
    API-->>AI: { status: "approval_required", requestId, approvalId }
  else Allowed (or Approved single-use grant)
    API->>Exec: POST /internal/execute/mcp-tool (workspaceId, grantId, digest)
    Exec->>DB: Consume single-use grant (SQL CAS) + load ciphertext (glassgate_executor)
    Exec->>Exec: Unwrap DEK -> SecretHandle (pinned allowedHosts) + SSRF check
    Exec->>Up: HTTPS request (redirect: manual)
    Up-->>Exec: Upstream response
    Exec-->>API: Redacted response (zero secret leakage)
    API->>Pol: Post-execute firewall (Layer 0 normalize, HTML strip, DLP, injection check, update taint ledger)
    API->>DB: Record metadata-only AccessReceipt + emit SSE
    API-->>AI: Allowed / redacted / blocked result
  end
```

---

## 4. Storage, RLS & Database Roles

PostgreSQL 17+ is the single transactional store. Migrations live in `packages/database/migrations/` and are tracked in `_schema_migrations`.

| PostgreSQL Role | Attributes | Used By | Access Scope |
| --- | --- | --- | --- |
| Migration owner (`POSTGRES_USER`) | Schema owner | One-shot `migrate` job (`pnpm db:migrate`) | DDL migrations only; not used for runtime tenant reads |
| `glassgate_app` | `NOLOGIN NOSUPERUSER NOBYPASSRLS` | `apps/api` | Workspace-scoped tables via `FORCE RLS`; **explicitly denied** `encrypted_credentials`, `workspace_oauth_app_secrets`, and `workspace_firewall_secrets` |
| `glassgate_executor` | `NOLOGIN NOSUPERUSER NOBYPASSRLS` | `apps/executor` | Workspace-scoped credential ciphertext tables and atomic grant consumption |
| `glassgate_worker` | `NOLOGIN NOSUPERUSER NOBYPASSRLS` | `apps/worker` | Job queue, outbox, push subscriptions, approval expiry, and receipt retention sweeps |

---

## 5. Deployment Topology

`compose.yaml` isolates services across three Docker networks:

- **`public_edge`:** Houses `web` (`:3000`), `api` (`:4000`), `worker` (for outbound APNs delivery), and optional `caddy` (`--profile tls`). Reverse proxies route external traffic only to `web` and `api`.
- **`internal_mesh` (`internal: true`):** Houses `postgres` (`:5432`), `migrate`, `executor` (`:4002`), `api`, `worker`, and optional `firewall` (`:8090`). None of the internal-only services (`postgres`, `executor`, `firewall`) bind host ports by default.
- **`executor_egress`:** Dedicated outbound bridge attached only to `executor`, keeping `executor` completely off `public_edge` (unreachable from `web` or ingress proxies) while permitting outbound HTTPS calls to connected apps and remote MCP servers after SSRF and host-pinning checks.

See [`docs/self-hosting/deployment.md`](./docs/self-hosting/deployment.md) for production TLS, secret management, backups, and upgrades.

---

## 6. Extension Points

- **Connectors & Remote MCPs:** Add catalog entries in `packages/integrations/src/catalog.ts`, REST virtualizers in `packages/integrations/src/rest-virtualizer.ts`, or register any remote Streamable HTTP MCP server at runtime from the Cockpit.
- **Credential Providers:** Implement `CredentialProvider` in `packages/credentials` (AES-256-GCM envelope-encrypted storage and optional external vault adapters).
- **Firewall Evaluators:** Configure local ONNX models in `apps/firewall`, pluggable System One providers in `packages/firewall/src/providers.ts`, or per-workspace custom rules in the Cockpit.
