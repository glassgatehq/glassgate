# Release Management, Branching & Product Strategy

This guide is the canonical reference for how Glassgate (`glassgatehq/glassgate`) manages branches, bundles changes into versioned releases, publishes multi-architecture container images and native macOS builds, and tracks work in GitHub.

---

## 1. Branching Strategy (Trunk-Based Development)

Glassgate uses **trunk-based development** on a single long-lived branch (`main`) with short-lived Pull Requests and on-demand hotfix branches. There is **no permanent `develop` branch**.

```text
PRs:          feat/gmail-filter ──┐   fix/sse-retry ──┐   release/v0.2.0 ──┐
                                  ▼                   ▼                    ▼
main:         ───●────────●───────●─────────●─────────●──────────●─────────●─── (tag: v0.2.0) ──► GHCR :0.2.0 + :latest + GitHub Release + macOS DMG
                          │
                          ├──► every merge to main ──► GHCR :edge + :sha-<7>
                          └──► daily 03:00 UTC (if main changed) ──► GHCR :nightly + rolling nightly macOS build

On-demand hotfix (only if a critical fix is needed for v0.2.0 after newer v0.3 work landed on main):
release/v0.2:                                                              └───● (cherry-pick from main) ──► (tag: v0.2.1)
```

### Branching Rules

- **`main` is always releasable:** Every PR must pass CI (`docs-and-hygiene`, `typescript`, `firewall-python`, `macos-swift`) and land via **Squash & Merge**. Direct pushes and force pushes to `main` are blocked by GitHub Rulesets.
- **Short-lived working branches:** Name branches `feat/<slug>`, `fix/<slug>`, `security/<slug>`, `docs/<slug>`, `chore/<slug>`, or `release/v<semver>`. Delete branches automatically after merge.
- **Conventional Commit PR titles:** Because Squash & Merge turns the PR title into the `main` commit message, prefix PR titles with `feat(scope):`, `fix(scope):`, `security(scope):`, `docs:`, `refactor:`, or `chore:`. Add `!` (e.g. `feat(api)!: ...`) for breaking changes.
- **Unfinished work stays off `main`:** Keep large in-progress features in **Draft PRs** or gated behind disabled-by-default feature flags so `main` can be tagged at any time.
- **Bundling changes into releases:** Merged PRs accumulate on `main` and record user-facing entries under `## [Unreleased]` in [`CHANGELOG.md`](../../CHANGELOG.md). When a bundle of changes is ready (typically every 2–4 weeks for minor releases, or immediately for patch/security fixes), cut a `release/v<semver>` PR to freeze the version and polish release notes, merge it to `main`, and tag the merge commit.
- **On-demand hotfix branches (`release/vX.Y`):** If an urgent bug or security fix must ship on an already-released minor version (`v0.2.0`) while unrelated `v0.3` features are already on `main`:
  1. Merge the fix to `main` first so future releases include it.
  2. Branch `release/v0.2` from tag `v0.2.0`, cherry-pick the fix commit, bump to `0.2.1`, open/merge the hotfix PR into `release/v0.2`, and tag `v0.2.1`.

---

## 2. Versioning & Release Channels

Glassgate adheres to [Semantic Versioning 2.0.0](https://semver.org/) (`MAJOR.MINOR.PATCH[-PRERELEASE]`):

- **Single source of truth:** Root [`package.json`](../../package.json) stores the canonical version. All 17 version targets (TypeScript packages, Dockerfiles, `CITATION.cff`, `README.md`, Python firewall, iOS, and macOS) are synchronized and verified via:
  ```bash
  pnpm release:bump <semver>   # e.g. pnpm release:bump 0.1.0
  pnpm release:check           # verifies every manifest & client matches
  ```

### Distribution Channels

| Channel | Trigger | Git Tag | GitHub Release | GHCR Image Tags (`ghcr.io/glassgatehq/glassgate-*`) | macOS Updater |
| --- | --- | --- | --- | --- | --- |
| **Edge** | Every push to `main` | *(none)* | *(none)* | `:edge`, `:sha-<7>` | Not offered |
| **Nightly** | Daily 03:00 UTC if `main` changed (`.github/workflows/nightly.yml`) | Rolling `nightly` | Rolling Pre-release (`make_latest: false`) | `:nightly`, `:nightly-YYYYMMDD` | Ignored by SemVer updater (manual download for testers) |
| **Pre-release** (`alpha` / `beta` / `rc`) | Maintainer pushes `vX.Y.Z-alpha.N`, `-beta.N`, `-rc.N` | `vX.Y.Z-<pre>` | Immutable **Pre-release** (`.dmg`, `.zip`, `SHA256SUMS.txt`) | `:<semver>`, `:next`, `:sha-<7>` | Offered when **"Include alpha & beta releases"** is enabled |
| **Stable** | Maintainer pushes `vX.Y.Z` | `vX.Y.Z` | Immutable **Latest** release (`.dmg`, `.zip`, `SHA256SUMS.txt`) | `:<semver>`, `:<major>.<minor>`, `:latest`, `:sha-<7>` | Offered automatically to all macOS users |

> **Channel isolation rule:** Pushes to `main`, nightly builds, and pre-release tags **never** overwrite `:latest`. Self-hosters tracking `:latest` receive only vetted stable releases; users opting into newer builds explicitly set `GLASSGATE_IMAGE_TAG=next`, `nightly`, or `edge`. (During initial pre-1.0 bootstrap before `v0.1.0` ships, maintainers may manually promote a vetted build to `:latest` via `workflow_dispatch` `promote_latest=true` on `.github/workflows/build-images.yml`.)

---

## 3. Product Management in GitHub

Glassgate manages its public roadmap and release bundles natively inside GitHub (`glassgatehq/glassgate`):

- **Milestones = Release Bundles:** Maintain 2–3 active Milestones (e.g. `v0.1.0`, `v0.2.0`, `Backlog`). Assign Issues and PRs to the target Milestone so contributors and users always see what is bundled in the next release and how close it is to shipping.
- **Curated Labels (drive triage + `.github/release.yml` auto-notes):**
  - **Change type:** `breaking`, `security`, `feature`, `bug`, `connector`, `docs`, `dependencies`, `skip-changelog`
  - **Area:** `mcp`, `firewall`, `web`, `macos`, `ios`, `self-hosting`
  - **Community:** `good first issue`, `help wanted`
- **GitHub Projects:** One public roadmap board (`Triage` -> `Planned (Next Release)` -> `In Progress` -> `In Review` -> `Released`), keeping [`ROADMAP.md`](../../ROADMAP.md) focused on high-level themes.
- **GitHub Discussions:** Use Discussions (`Announcements`, `Q&A`, `Ideas`, `Show & Tell`) for open-ended design threads and self-hosting help so Issues stay scoped and actionable.
- **Release Cadence:** Target a predictable 2–4 week cadence for minor feature bundles (`v0.2.0`, `v0.3.0`), with ad-hoc patch releases (`v0.2.1`) whenever a bug or security fix should ship immediately.

---

## 4. Container Image Publishing (GHCR)

[`.github/workflows/build-images.yml`](../../.github/workflows/build-images.yml) and [`.github/workflows/nightly.yml`](../../.github/workflows/nightly.yml) build and push multi-architecture (`linux/amd64`, `linux/arm64`) images to GitHub Container Registry:

- `ghcr.io/glassgatehq/glassgate-migrate`
- `ghcr.io/glassgatehq/glassgate-executor`
- `ghcr.io/glassgatehq/glassgate-api`
- `ghcr.io/glassgatehq/glassgate-worker`
- `ghcr.io/glassgatehq/glassgate-web`
- `ghcr.io/glassgatehq/glassgate-firewall`

Each image is stamped with `GLASSGATE_VERSION`, `GLASSGATE_COMMIT_SHA`, and OCI labels (`org.opencontainers.image.source`, `org.opencontainers.image.licenses=AGPL-3.0-only`).

Self-hosters deploy with zero git clone and zero local builds via [`scripts/install.sh`](../../scripts/install.sh) or single-file [`compose.yaml`](../../compose.yaml):

```bash
curl -fsSL https://raw.githubusercontent.com/glassgatehq/glassgate/main/scripts/install.sh | bash
```

> **One-time launch step:** After the first GHCR push under `glassgatehq`, set package visibility for all six `glassgate-*` packages to **Public** under **Packages -> Package settings** so anyone can pull without `docker login`.

---

## 5. macOS Companion Distribution & Built-in Updater

The macOS menu bar app (`apps/macos`) is published via GitHub Releases as universal (`arm64` + `x86_64`) archives:

- `Glassgate-<version>-macos-universal.dmg` (interactive drag-to-Applications installer)
- `Glassgate-<version>-macos-universal.zip` (consumed by the built-in updater)
- `SHA256SUMS.txt` (SHA-256 digests for all artifacts)

### Code Signing & Notarization Secrets (Protected `macos-release` Environment)

Store these secrets inside a protected GitHub Environment named **`macos-release`** (not as plain Repository Secrets) in `glassgatehq/glassgate`, with **Required reviewers** set to the repository owner and **Deployment branches and tags** restricted to tag pattern `v*`. `nightly.yml` never accesses these secrets (nightly macOS artifacts are ad-hoc signed).

| Secret | Purpose |
| --- | --- |
| `APPLE_DEVELOPER_ID_CERT_P12_BASE64` | Base64-encoded Developer ID Application `.p12` certificate |
| `APPLE_DEVELOPER_ID_CERT_PASSWORD` | Password for the `.p12` certificate |
| `APPLE_NOTARY_KEY_BASE64` | Base64-encoded App Store Connect API `.p8` key |
| `APPLE_NOTARY_KEY_ID` | App Store Connect API Key ID |
| `APPLE_NOTARY_ISSUER_ID` | App Store Connect API Issuer ID |

If signing secrets are omitted (e.g. on community forks), `apps/macos/bundle.sh` falls back to ad-hoc signing (`--sign -`) with a workflow warning.

### In-App Updater Security Model (`MacAppUpdater`)

`apps/macos/Sources/Core/MacAppUpdater.swift` implements a self-contained, fail-closed updater:

1. **Feed check:** Queries GitHub Releases (`https://api.github.com/repos/glassgatehq/glassgate/releases?per_page=10`) over TLS 1.2+ with an ephemeral `URLSession`. Non-SemVer tags (such as `nightly`) are automatically skipped.
2. **Host allowlisting:** Only allows `https://` release assets and redirects from `github.com` and `*.githubusercontent.com`.
3. **Cryptographic integrity:** Downloads `SHA256SUMS.txt` (and cross-checks GitHub API asset `digest` when present), computes streaming `CryptoKit.SHA256`, and aborts on any mismatch or missing digest.
4. **Signature verification:** Extracts the `.zip` with `ditto`, verifies `CFBundleIdentifier == com.glassgate.menubar`, runs `codesign --verify --deep --strict`, and—when the installed app has a Developer ID `TeamIdentifier`—requires the update to match the exact same `TeamIdentifier`.
5. **Safe swap & relaunch:** Atomically replaces the bundle with backup rollback, moves the previous version to Trash, and relaunches. When running from a read-only DMG volume or `swift run`, opens the `.dmg` installer or GitHub Release page instead.

---

## 6. Database Migrations & Rollback Policy

- SQL migrations in `packages/database/migrations/` are **strictly additive and forward-only**. Never modify an already-released migration file.
- In Docker Compose, the `migrate` service runs automatically before `executor`, `api`, and `worker` start.
- **Rollback:** Always take an encrypted backup (`./scripts/backup-restore.sh backup ...`) before upgrading across releases. Rolling back across a schema change requires stopping the app containers, restoring the pre-upgrade encrypted backup, and pinning `GLASSGATE_IMAGE_TAG` to the previous release tag.

---

## 7. Cutting a Release (Step-by-Step)

### Option A: One-Click Release Prep PR (Recommended)

1. In GitHub Actions, run **Prepare Release PR** (`.github/workflows/prepare-release.yml`) and enter the target version (for example, `0.1.0` or `0.1.0-rc.1`).
2. Review the generated `release/v<version>` PR, polish the highlights and upgrade notes in [`CHANGELOG.md`](../../CHANGELOG.md), and confirm all CI checks are green.
3. **Squash & Merge** the PR into `main`.
4. Tag the merged commit on `main` to trigger automated publishing:
   ```bash
   git checkout main && git pull
   git tag -s v<version> -m "Glassgate v<version>"
   git push origin v<version>
   ```

### Option B: Local Release Prep CLI

```bash
git checkout main && git pull
git checkout -b release/v<version>
pnpm release:bump <version>
# Edit CHANGELOG.md highlights & Upgrade Notes
pnpm release:check && pnpm typecheck && pnpm lint && pnpm test && pnpm check:docs && pnpm check:hygiene
cd apps/macos && swift test && cd ../..
git add -A && git commit -m "chore(release): v<version>"
git push -u origin release/v<version>
# Open PR -> CI passes -> Squash & Merge -> tag & push v<version> on main
```

### Post-Tag Verification

1. Confirm `.github/workflows/build-images.yml` pushed multi-arch images to `ghcr.io/glassgatehq/glassgate-*` under the expected channel (`:next` for pre-releases; `:<ver>`, `:<major>.<minor>`, `:latest` for stable).
2. Confirm `.github/workflows/release.yml` published the GitHub Release with `Glassgate-<version>-macos-universal.dmg`, `.zip`, and `SHA256SUMS.txt`.
3. Smoke-test `GLASSGATE_IMAGE_TAG=<version> docker compose pull` and verify **Check for Updates…** in the macOS companion.
4. Close the GitHub Milestone and post a release announcement in GitHub Discussions (`Announcements`).
