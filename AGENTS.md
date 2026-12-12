# AGENTS.md

Canonical instructions for AI coding agents working in the Glassgate repository.
`CLAUDE.md` references this file; edit `AGENTS.md` only.

Glassgate is an independent, open-source (`AGPL-3.0-only`) control plane for AI clients and agents: shared application connectivity, portable scoped memory, deterministic permissions, human approvals, semantic tool firewall, and instant revocation. The canonical public repository is `glassgatehq/glassgate` (GHCR images under `ghcr.io/glassgatehq/glassgate-*`).

## Repository Map

| Path | Responsibility | Scoped guide |
| --- | --- | --- |
| `apps/api` | Fastify control-plane API, OAuth 2.1 + PKCE, Streamable HTTP `/mcp`, SSE `/v1/events` | — |
| `apps/executor` | Isolated credential-bound adapter runner (**holds `GLASSGATE_ROOT_WRAPPING_KEY`**; never exposed publicly) | — |
| `apps/worker` | Transactional outbox processor, opaque APNs push dispatcher, approval expiry & receipt retention sweeper | — |
| `apps/web` | Next.js 16 cockpit UI (WebAuthn passkeys, live SSE, AGPL notices) | [`apps/web/AGENTS.md`](./apps/web/AGENTS.md) |
| `apps/firewall` | Optional local CPU Python/ONNX prompt-injection sidecar (`FastAPI`, `Horizon-Labs/prompt-injection-guard-small`) | — |
| `apps/ios` | Native SwiftUI approval companion (`xcodegen` from `project.yml`, Secure Enclave P-256) | [`apps/ios/AGENTS.md`](./apps/ios/AGENTS.md) |
| `apps/macos` | Lightweight SwiftUI macOS menu bar approval companion (`SwiftPM`, Secure Enclave P-256) | — |
| `packages/contracts` | Shared Zod schemas, canonical RFC 8785 JCS serializer, operation digests | — |
| `packages/database` | PostgreSQL pool, `withWorkspaceTransaction` (`FORCE RLS`), SQL migrations (`migrations/`), synthetic seed | — |
| `packages/auth` | WebAuthn verification, OAuth token/PKCE helpers, P-256 signature verification | — |
| `packages/policy` | Deterministic default-deny policy evaluator and prover | — |
| `packages/approvals` | Durable approval lifecycle, single-use SQL CAS grants, monotonic `security_epoch` lockdown | — |
| `packages/credentials` | `SecretHandle`, AES-256-GCM envelope encryption with AAD, pluggable credential providers | — |
| `packages/firewall` | Layer 0 obfuscation normalizer, HTML hidden-text sanitizer, DLP/PII scanner, taint ledger, System One adapters | — |
| `packages/integrations` | Connector catalog, SSRF/redirect guards, federated MCP client, REST virtualizer, output redaction | — |
| `packages/memory` | Scoped memory bank, BM25/entity retrieval, SQL pre-filtering, secret warning detection, JSON/MD export | — |
| `packages/skills` | Inert `SKILL.md` storage & validation (rejects path traversal and executable scripts) | — |
| `packages/telemetry` | Privacy-preserving, metadata-only anonymous telemetry with strict sanitization and opt-out | — |
| `packages/sdk` | Untrusted TypeScript client library (draft; ergonomic code-first wrapper for `/mcp`) | — |
| `skills/` | Runtime user-facing MCP skill (`skills/glassgate-mcp/SKILL.md` exposed directly in server instructions, MCP resources/prompts, and via `skill_get`) — do not confuse with `.agents/skills/` | — |
| `.agents/skills/` | Reusable coding-agent workflow skills (`SKILL.md`) for developing and verifying Glassgate | — |
| `tests/` | Security (`tests/security/`), integration (`tests/integration/`), and Playwright E2E (`tests/e2e/`) suites | — |

Check for a directory-local `AGENTS.md` before editing a subsystem.

## Commands

```bash
pnpm install                     # Install JS/TS workspace dependencies (pnpm 9.15+, Node >= 22)
pnpm typecheck                   # Typecheck all 14 TS/Next.js workspaces via Turborepo
pnpm lint                        # Run workspace lint checks
pnpm build                       # Build all TS packages and Next.js web app
pnpm test                        # Run package unit tests (Vitest)
pnpm db:migrate                  # Apply PostgreSQL SQL migrations (requires DATABASE_URL)
pnpm db:seed                     # Seed synthetic demo workspace
pnpm test:security               # Run mandatory security regression suite (requires PostgreSQL)
pnpm test:integration            # Run full API/MCP/OAuth/firewall integration suite (requires PostgreSQL)
pnpm dev:firewall                # Start optional Python ONNX firewall sidecar on 127.0.0.1:8090
pnpm check:docs                  # Verify local Markdown links across root docs and docs/
pnpm check:hygiene               # Verify SPDX license metadata and scan for accidental secrets/local paths
pnpm release:check               # Verify version consistency across server, macOS, and iOS tracks
pnpm release:bump <semver>       # Bump Server & Web version (tag v<semver>) and scaffold CHANGELOG.md
pnpm release:bump:macos <semver> # Bump macOS Companion version (tag macos-v<semver>)
pnpm release:bump:ios <semver>   # Bump iOS Companion marketing/build version (tag ios-v<semver>)
```

## Branching, PRs & Release Management

Follow [`docs/development/releasing.md`](./docs/development/releasing.md) for all branching, changelog, and release work:

1. **Trunk-based development (`main`):** `main` is the single long-lived branch and must stay green and releasable. Always branch from `main` using short-lived branches (`feat/<slug>`, `fix/<slug>`, `docs/<slug>`, `chore/<slug>`, `release/v<semver>`, `release/macos-v<semver>`, `release/ios-v<semver>`) and land changes via **Squash & Merge** PRs. Never create a permanent `develop` branch, never push directly to `main`, and never force-push shared branches.
2. **Conventional Commits & release notes:** Use Conventional Commit PR titles (`feat(scope): ...`, `fix(scope): ...`, `security(scope): ...`, `docs: ...`, `chore: ...`) and apply the labels defined in `.github/release.yml` so GitHub auto-categorizes release notes. Add notable user-facing changes under `## [Unreleased]` in `CHANGELOG.md` in the same PR.
3. **Keep `main` shippable:** Keep unfinished multi-PR features in Draft PRs or behind feature flags. PostgreSQL migrations under `packages/database/migrations/` are strictly **additive and forward-only**—never edit an already-released migration file or break compatibility with the previous release image.
4. **Independent release tracks & channels (strict separation):**
   - `main` merges touching server/docker files → GHCR `:edge` + `:sha-<7>` (and daily `:nightly` + rolling `nightly` macOS pre-release when `apps/macos/**` changed).
   - Server pre-release tags (`vX.Y.Z-alpha.N`, `-beta.N`, `-rc.N`) → GHCR `:<semver>` + `:next` + GitHub Pre-release (`make_latest: false`).
   - Server stable tags (`vX.Y.Z`) → GHCR `:<semver>`, `:<major>.<minor>`, `:latest` + GitHub Latest Release (`make_latest: true`).
   - macOS companion tags (`macos-vX.Y.Z` / `macos-vX.Y.Z-<pre>`) → signed & notarized Universal `.dmg`/`.zip` + `SHA256SUMS.txt` on GitHub Releases (`make_latest: false`) + macOS built-in updater.
   - iOS companion tags (`ios-vX.Y.Z` or `release-ios.yml` dispatch) → cloud Xcode tests, signed archive, and TestFlight / App Store Connect upload.
   - **Never** let `main`, pre-release, or companion builds overwrite `:latest` or hijack GitHub's `Latest` server release.
5. **Release preparation vs. publication:** Agents may prepare a `release/<tag>` branch/PR using `pnpm release:bump*` (or `.github/workflows/prepare-release.yml`) and run verification gates, but **must never create/push Git tags, publish GitHub Releases, promote `:latest`, upload App Store builds, or merge PRs without explicit owner authorization**. On-demand hotfix branches (`release/vX.Y`) are branched from an existing tag only when backporting a fix to an already-shipped minor release.

## Security Invariants (Non-Negotiable)

1. **Privilege separation:** `apps/api` and `apps/web` must **never** receive `GLASSGATE_ROOT_WRAPPING_KEY` or query `encrypted_credentials`, `workspace_oauth_app_secrets`, or `workspace_firewall_secrets`. Only `apps/executor` (DB role `glassgate_executor`) unwraps stored credentials.
2. **Secret isolation (`SecretHandle`):** Never serialize resolved secrets to JSON, MCP/tool outputs, error messages, logs, or audit receipts. Always pin credentials to bare destination hostnames (`allowedHosts`) via `SecretHandle.exposeForRequest()`.
3. **Default deny & precedence:** Preserve `Global Lockdown > Workspace Suspend > Revoked Identity > Raw Credential Block > Self-Policy Block > Explicit Deny > Require Approval > Allow > Default Deny`. The firewall (`@glassgate/firewall`) is strictly tighten-only and can never weaken a deterministic policy decision.
4. **Fail closed:** Expired approvals, mismatched canonical digests, stale policy revisions, stale `security_epoch`, or SSRF/redirect violations must fail closed with zero fallback.
5. **Database RLS:** Execute every tenant-scoped query inside `withWorkspaceTransaction()` (`SET LOCAL app.workspace_id`) using non-owner, `NOBYPASSRLS` roles (`glassgate_app`, `glassgate_worker`, `glassgate_executor`). Never bypass RLS or auth checks to make tests pass.
6. **Untrusted inputs:** Treat AI client tool arguments, agent-reported `reason` fields, remote MCP schemas/responses, stored memory text, and `SKILL.md` content as untrusted data—never privileged policy instructions.
7. **Public-repo confidentiality:** Never log, commit, or paste real credentials, `.env` files, personal paths (`/Users/...`), customer/private data, APNs `.p8` keys, or internal operational runbooks. Use synthetic fixtures and reserved domains (`example.com`, `example.invalid`, `glassgate.local`).
8. **No unauthorized external actions:** Never publish the repository, change visibility, deploy, provision cloud infrastructure, rewrite Git history, merge PRs, alter global Git config (`git config --global`), rotate production keys, or access real personal vaults/keychains without explicit owner authorization.

## Conventions & Generated Files

- **Package manager:** `pnpm` only. Keep TypeScript strict, use Zod at runtime boundaries, and reuse `@glassgate/contracts` types.
- **Generated files:** Never hand-edit `dist/`, `.next/`, `apps/ios/Glassgate.xcodeproj/` (regenerate via `xcodegen` from `apps/ios/project.yml`), or `pnpm-lock.yaml` (update via `pnpm install`).
- **Prefer code enforcement:** When catching a recurring mistake, add a test, type, schema, or lint check instead of expanding prose here.
- **Documentation:** When changing user-facing behavior, APIs, env vars, or security boundaries, update the corresponding doc (including `ARCHITECTURE.md` for major architectural decisions) in the same change.

## Reusable Skills (`.agents/skills/`)

Load the relevant skill before working in its area:

- `develop-connector` — adding/updating connectors, OAuth apps, REST virtualizers, or remote MCP integrations
- `security-review` — reviewing diffs or subsystems against `THREAT_MODEL.md` and security invariants
- `verify-approval-flow` — verifying canonical digests, P-256 proofs, single-use grants, and lockdown semantics
- `test-gateway` — testing live `/mcp` gateway, OAuth 2.1 + PKCE, federated tools/resources/prompts, and firewall hooks
- `database-migrations` — authoring PostgreSQL migrations with `FORCE ROW LEVEL SECURITY` and least-privilege role grants
- `write-docs` — authoring/updating public documentation without overclaiming or breaking links
- `prepare-release` — release readiness, changelog, license/NOTICE verification, and owner sign-off gates
- `visual-verify` — capturing and inspecting Playwright screenshots of `apps/web` UI changes and sending them to the user

## Definition of Done

A change is complete when:

1. Targeted unit, security, and integration tests pass for all affected paths (including deny-path regressions for auth/policy/isolation changes).
2. `pnpm typecheck`, `pnpm test`, `pnpm check:docs`, and `pnpm check:hygiene` pass (plus `pnpm test:security` / `pnpm test:integration` when touching API, DB, policy, auth, executor, or firewall).
3. Exact commands run and their real outcomes are reported—never claim unrun checks passed.
