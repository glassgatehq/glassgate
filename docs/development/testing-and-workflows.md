# Development, Testing & Release Workflows

## Test Suites

| Command | Scope | External Requirements |
| --- | --- | --- |
| `pnpm typecheck` | TypeScript checking across all 14 workspaces | None |
| `pnpm lint` | Workspace lint checks | None |
| `pnpm build` | Full TypeScript & Next.js production build | None |
| `pnpm test` | Package unit tests (`contracts`, `policy`, `auth`, `credentials`, `firewall`, `integrations`, `memory`, `skills`) | None |
| `pnpm test:security` | Security regression suites (`tests/security/security.test.ts`, `tests/security/release-hardening.test.ts`) | PostgreSQL 17+ |
| `pnpm test:integration` | Live API + Executor + PostgreSQL + MCP/OAuth/Firewall integration tests | PostgreSQL 17+ |
| `npx playwright test` | Headless Chromium Web Cockpit E2E (`tests/e2e/cockpit.spec.ts`) | PostgreSQL 17+, Playwright browsers |
| `python3 -m py_compile apps/firewall/server.py` | Syntax validation for Python ONNX firewall sidecar | Python 3 |
| `pnpm check:docs` | Verifies local Markdown links across root docs and `docs/` | Node.js |
| `pnpm check:hygiene` | Verifies `AGPL-3.0-only` SPDX metadata consistency and scans tracked files for accidental secrets or personal paths | Node.js, Git |

### Companion App Verification (macOS with Xcode)

```bash
# Native iOS companion (regenerate Xcode project from project.yml if modified)
cd apps/ios && xcodegen generate && xcodebuild test -scheme Glassgate -destination 'platform=iOS Simulator,name=iPhone 16'

# macOS menu bar companion (unit tests + local dev app bundle)
cd apps/macos && swift test
pnpm macos:bundle

# Universal signed & notarized macOS release artifacts (.dmg + .zip + SHA256SUMS.txt)
APPLE_NOTARY_KEY_PATH=/path/to/AuthKey_KEYID.p8 \
APPLE_NOTARY_KEY_ID=<key-id> \
APPLE_NOTARY_ISSUER_ID=<issuer-uuid> \
bash apps/macos/bundle.sh --universal --dmg --zip --notarize
```

> **Native Companion Distribution (Independent Tracks):** The macOS companion (`apps/macos`) is released independently on `macos-v*` tags as a signed, notarized universal (`arm64` + `x86_64`) `.dmg` and `.zip` via `apps/macos/bundle.sh` and `.github/workflows/release-macos.yml` (protected `macos-release` GitHub Environment). The iOS companion (`apps/ios`) is archived, tested, signed, and uploaded directly to App Store Connect / TestFlight via `.github/workflows/release-ios.yml` on `ios-v*` tags or manual `workflow_dispatch` (protected `ios-release` GitHub Environment). See [`docs/development/releasing.md`](./releasing.md) for the complete secret and environment setup.

## Database Setup for Tests

By default, tests connect to `DATABASE_URL` or fall back to `postgresql://postgres:postgres@localhost:5432/glassgate_test`:

```bash
createdb glassgate_test
export DATABASE_URL="postgresql://postgres:postgres@localhost:5432/glassgate_test"
pnpm db:migrate
pnpm db:seed
pnpm test:security
pnpm test:integration
```

## Integration Test Harness & API Contracts

- **API Contracts (`@glassgate/contracts`):** Typed request/response Zod schemas and the `API_CONTRACTS` endpoint registry live in `packages/contracts/src/schemas.ts` and `packages/contracts/src/api-contracts.ts` (browser-safe export via `@glassgate/contracts/api`). `apps/api` serves the generated OpenAPI 3.1 document at `GET /v1/openapi.json`.
- **Reusable Test Harness (`tests/harness/`):** `createGlassgateHarness()` boots PostgreSQL migrations/seeds, the isolated Executor (`apps/executor`), and Fastify (`apps/api`) on ephemeral ports, and provides a contract-validating HTTP client (`harness.api`), dev-session login, mock upstream MCP server factory (`startMockMcpServer`), `@modelcontextprotocol/sdk` client wrapper (`connectMcpClient`), and P-256/Ed25519 device enrollment & signing helpers (`enrollDevice`). See `tests/integration/api-contracts-and-harness.test.ts` for an end-to-end example.

## Release, Versioning & Migration Process

See [`docs/development/releasing.md`](./releasing.md) for the complete release strategy (GHCR multi-arch container publishing, macOS universal `.dmg`/`.zip` signing/notarization, built-in macOS updater verification, and release checklist).

1. **Versioning:** Semantic Versioning across three independent tracks (`v*` server/web, `macos-v*` macOS companion, `ios-v*` iOS companion). Bump each track cleanly via `pnpm release:bump <ver>`, `pnpm release:bump:macos <ver>`, or `pnpm release:bump:ios <ver>`, and verify all three with `pnpm release:check`.
2. **Changelog:** Move entries from `[Unreleased]` in [`CHANGELOG.md`](../../CHANGELOG.md) to a dated release heading (`## [0.x.y] - YYYY-MM-DD`). Call out any new environment variables or schema migrations under **Upgrade Notes**.
3. **Database migrations:** All migrations under `packages/database/migrations/` are strictly additive/forward-only and idempotent where possible. Never modify an already-released SQL migration file.
4. **Pre-release gate:** Run `.agents/skills/prepare-release/SKILL.md` checks before tagging.

## Recommended GitHub Repository Settings (Owner Action Required)

Before making the repository public, configure the following in GitHub Repository Settings:

- **Description:** `Independent open-source control plane for AI clients and agents — shared connectivity, portable memory, scoped permissions, approvals, tool firewall, and instant revocation.`
- **Topics:** `mcp`, `ai-agents`, `security`, `oauth2`, `privacy`, `firewall`, `self-hosted`, `agplv3`, `typescript`, `swift`, `postgresql`
- **Features:** Enable **GitHub Discussions** (`Q&A`, `Self-Hosting`, `Ideas`) and **Private Vulnerability Reporting** under `Security` -> `Code security`.
- **Branch Protection / Rulesets on `main`:**
  - Require pull requests before merging (Squash & Merge; no direct pushes to `main`)
  - Require status checks to pass (`docs-and-hygiene`, `typescript`, `firewall-python`, `macos-swift`)
  - Dismiss stale reviews on new commits; require signed commits (optional)
  - Block force pushes and branch deletion
- **Release Labels & Milestones:** Create the labels referenced in `.github/release.yml` (`breaking`, `security`, `feature`, `bug`, `connector`, `mcp`, `macos`, `ios`, `self-hosting`, `docs`, `dependencies`, `good first issue`, `help wanted`, `skip-changelog`) and create initial Milestones (e.g. `v0.1.0`, `v0.2.0`).
- **GHCR Public Visibility:** After the first push to `glassgatehq/glassgate`, set all six `ghcr.io/glassgatehq/glassgate-*` packages to **Public** under GitHub Packages settings.
- **Contributor License Agreement (Before Merging First External PR):**
  - If keeping commercial dual-licensing or future `AGPL-3.0-only` + `ee/` distribution options open, review a standard CLA template (such as an Apache-style ICLA/CCLA or Harmony CLA) with counsel and enable a lightweight PR check (for example, GitHub CLA Assistant) before merging external contributions.
- **Actions Security:** Require approval for first-time outside contributor fork workflows; keep default `GITHUB_TOKEN` permissions set to read-only.
