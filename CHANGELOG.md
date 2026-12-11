# Changelog

All notable changes to Glassgate will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html) (pre-1.0 releases may include breaking changes documented with explicit migration notes).

## [Unreleased]

### Security
- **Resolved all 27 GitHub Dependabot vulnerability alerts:**
  - Upgraded `zod` from `3.25.76` to `4.6.7` across all workspace packages to remediate `CVE-2023-54404` (`GHSA-mrhx-c7xc-m3w5`, High — OOM via oversized constrained collections), updated two-argument `z.record(key, value)` calls and `zodToJsonSchema()` for Zod v4 internals, and preserved API backward compatibility for older macOS/iOS companion clients (`UuidSchema` via `z.guid()` matching Zod v3 / PostgreSQL UUID semantics and identical OpenAPI schema output).
  - Upgraded `vitest` (and `@vitest/mocker`) from `4.1.2` to `4.1.12` across all workspaces to remediate `CVE-2026-84373` (`GHSA-82fw-gwwq-j7x9`) and `CVE-2026-112949` (`GHSA-qxg6-89mg-rqv8`).
  - Removed unused `drizzle-kit` and `drizzle-orm` dependencies from `packages/database/package.json`, eliminating the legacy transitive `esbuild@0.18.20` (`GHSA-67mh-4wv8-2f99`).

## [0.1.1] - 2026-12-10

### Fixed
- **macOS Companion startup crash (`#17`):** Fixed an `EXC_BREAKPOINT` / `_dispatch_assert_queue_fail` startup crash in notarized universal macOS builds compiled with Xcode 16 / Swift 6.1 by switching notification permission requests to Swift's native `async` `UNUserNotificationCenter.requestAuthorization(options:)` and isolating background `URLSession` delegate callbacks (`GlassgatePinnedSessionDelegate` and `MacUpdateDownloadDelegate`) in `nonisolated static` factories.

## [0.1.0] - 2026-12-10

Initial open-source release of Glassgate under **GNU AGPL-3.0-only**.

### Added
- **Streamable HTTP `/mcp` Gateway & OAuth 2.1:** Router and direct MCP modes (`/mcp` and workspace-scoped `/w/<workspaceId>/mcp`) with OAuth 2.1 + PKCE + Dynamic Client Registration, multi-provider connector catalog, REST virtualizer, and federated remote MCP client.
- **Privilege-Separated Control Plane:** Strict process isolation across `apps/api`, `apps/executor` (exclusive holder of `GLASSGATE_ROOT_WRAPPING_KEY`, AES-256-GCM envelope encryption, non-serializable host-pinned `SecretHandle`, SSRF/redirect guards), `apps/worker` (transactional outbox, opaque APNs push, retention sweeper), and `apps/web` (Next.js 16 cockpit).
- **Spaces & PostgreSQL `FORCE ROW LEVEL SECURITY`:** Multi-workspace isolation enforced via compound workspace foreign keys, transaction-scoped `SET LOCAL app.workspace_id`, and non-superuser `NOBYPASSRLS` database roles (`glassgate_app`, `glassgate_executor`, `glassgate_worker`).
- **Deterministic Policy Engine, Profiles & Scoped Read Leases:** Default-deny evaluation precedence, connection-ID scoped per-app/per-tool rules (`Off / View only / Ask first / Allow all`), live multi-agent profile synchronization, and Workspace Safety Ceilings.
- **Cryptographic Human Approvals & Instant Lockdown:** Canonical RFC 8785 operation digests, P-256 biometric device proofs (iOS Face ID / macOS Touch ID) and WebAuthn passkeys, single-use SQL compare-and-set execution grants, and one-click monotonic `security_epoch` global lockdown.
- **Semantic & Content Tool Firewall:** Layer 0 Unicode/ANSI normalization, HTML hidden-text stripping, deterministic secret/PII redaction, metadata-only session taint tracking, endpoint-verified app boundaries, optional zero-GPU local CPU ONNX sidecar (`apps/firewall`), and opt-in sealed BYOK System One scoring.
- **Portable Memory Vaults & Inert `SKILL.md` Skills:** First-class `memory_vaults` with `FORCE RLS`, per-vault `stateless` mode, per-profile memory routing (`read`, `propose`, `write`, `none`), BM25/entity retrieval, JSON/Markdown export, and inert `SKILL.md` playbooks.
- **Identity, Zero-Data-Retention Audit Receipts & Portable Backups:** WebAuthn passkeys, optional Google OIDC sign-in with account linking, recovery codes, metadata-first activity receipts with live SSE streaming, and secret-free configuration backup/restore.
- **Native SwiftUI Apple Companions (`apps/ios`, `apps/macos`):** Biometric P-256 approvals, RFC 7469 SPKI TLS pinning, Keychain token storage, live SSE inbox, floating macOS approval popup, and built-in verified GitHub Releases macOS updater (`SHA256SUMS.txt` + `codesign` Team ID verification).
- **Platform-Agnostic Self-Hosting & Release Automation:** Single-file pull-only `compose.yaml` (`ghcr.io/glassgatehq/glassgate-*`, multi-arch `linux/amd64` + `linux/arm64`), single-variable `GLASSGATE_DOMAIN` derivation, built-in `--profile tls` Caddy HTTPS, Tailscale/BYO reverse-proxy support, one-command `scripts/install.sh`, encrypted PostgreSQL backup helper (`scripts/backup-restore.sh`), and automated CI / Nightly / Release workflows.
