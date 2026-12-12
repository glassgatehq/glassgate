---
name: prepare-release
description: Run Glassgate's open-source release readiness checklist across tests, security suites, licensing/NOTICE metadata, version bump consistency, changelog, migration notes, and repo hygiene before owner sign-off.
---

# Prepare a Glassgate Release

## When to Use

- Preparing a bundled release PR (`release/vX.Y.Z` or `release/vX.Y.Z-alpha.N`) or reviewing a release candidate before owner tagging

## Prerequisites

- Clean git working tree on a `release/v<semver>` branch cut from `main` (or an on-demand `release/vX.Y` hotfix branch cut from a previous tag).
- PostgreSQL 17+, Node.js >= 22, pnpm 9.15+, Python 3, Docker Compose, and Swift (macOS) available locally where applicable.

## Steps

1. **Bump & verify track version consistency:**
   - Run the track-appropriate bump script (or trigger `.github/workflows/prepare-release.yml` with `target: server | macos | ios`):
     - Server & Web: `pnpm release:bump <semver>` (syncs `package.json`, TypeScript contracts/telemetry, Dockerfiles, `CITATION.cff`, `README.md`, Python firewall, and scaffolds `## [<semver>]` in `CHANGELOG.md`).
     - macOS Companion: `pnpm release:bump:macos <semver>` (syncs `apps/macos/VERSION`, `apps/macos/Sources/Core/Models.swift`, and scaffolds `## [macos-<semver>]`).
     - iOS Companion: `pnpm release:bump:ios <semver>` (syncs `apps/ios/project.yml`, `apps/ios/Glassgate/GlassgateClient.swift`, increments build number, and scaffolds `## [ios-<semver>]`; regenerate `Glassgate.xcodeproj` via `cd apps/ios && xcodegen generate`).
   - Verify all three tracks with `pnpm release:check`.
2. **Verify full build & automated test suites:**
   - Run TypeScript typecheck, lint, build, unit tests, security tests, and integration tests.
   - Check Python firewall syntax (`python3 -m py_compile apps/firewall/server.py`).
   - Run macOS companion Swift tests (`cd apps/macos && swift test`).
3. **Verify licensing, attribution & AGPL Section 13 compliance:**
   - Confirm `LICENSE` contains unmodified GNU AGPL-3.0 text.
   - Confirm root and all workspace `package.json` files declare `"license": "AGPL-3.0-only"`.
   - Confirm `NOTICE`, `LICENSING.md`, and `apps/web/src/components/views/SettingsView.tsx` reflect current third-party dependencies and default Corresponding Source URL (`https://github.com/glassgatehq/glassgate`).
4. **Verify changelog, docs & migration notes:**
   - Move `[Unreleased]` entries in `CHANGELOG.md` under `## [<semver>] - YYYY-MM-DD`, explicitly highlighting any breaking changes, new env vars, or forward-only SQL migrations (`packages/database/migrations/`).
   - Confirm no previously released SQL migration file was edited.
   - Run `pnpm check:docs` and `pnpm check:hygiene`.
5. **Verify container & self-hosting config:**
   - Validate `compose.yaml`, `compose.yaml --profile tls`, and `compose.yaml -f compose.build.yaml` (`docker compose ... config --quiet`), verify `scripts/install.sh` / `scripts/init-env.sh`, and confirm `.env.example` covers every required variable without live secrets.
   - Confirm GHCR channel expectations (`vX.Y.Z-alpha.N` -> `:next` pre-release; `vX.Y.Z` -> `:latest` stable).
6. **Compile handoff report for owner approval:**
   - Summarize bundled changes, exact verification commands/results, any remaining P0/P1 items, and the exact post-merge `git tag` command for the owner.

## Verification

```bash
pnpm release:check
pnpm typecheck
pnpm lint
pnpm build
pnpm test
pnpm test:security
pnpm test:integration
python3 -m py_compile apps/firewall/server.py
cd apps/macos && swift test && cd ../..
pnpm check:docs
pnpm check:hygiene
```

## Escalation

**Never perform remote publication actions autonomously.** Require explicit owner authorization before:
- Merging the `release/v<semver>` PR into `main`
- Creating or pushing Git tags (`v*`) or GitHub Releases
- Promoting `:latest` GHCR images or changing GitHub package/repository visibility
- Changing branch protection rulesets, publishing App Store builds, or deploying to production infrastructure
