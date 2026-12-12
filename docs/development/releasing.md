# Release Management, Branching & Product Strategy

This guide is the canonical reference for how Glassgate (`glassgatehq/glassgate`) manages branches, versions the server stack and native companion apps independently inside a single monorepo, publishes multi-architecture container images, signed & notarized macOS builds, and cloud-built iOS App Store Connect / TestFlight builds, and tracks work in GitHub.

---

## 1. Branching Strategy (Trunk-Based Development)

Glassgate uses **trunk-based development** on a single long-lived branch (`main`) with short-lived Pull Requests and on-demand hotfix branches. There is **no permanent `develop` branch**.

```text
PRs:          feat/gmail-filter ──┐   fix/macos-popover ──┐   release/v0.3.1 ──┐
                                  ▼                       ▼                    ▼
main:         ───●────────●───────●─────────●─────────────●──────────●─────────●───► tag v0.3.1       ──► GHCR :0.3.1 + :latest + GitHub Latest Release
                          │                                                    ├──► tag macos-v0.3.1 ──► Notarized Universal DMG/ZIP + GitHub Release (make_latest: false)
                          │                                                    └──► tag ios-v0.4.0   ──► Cloud Xcode Archive + TestFlight / App Store Connect upload
                          ├──► pushes touching server/docker on main ──► GHCR :edge + :sha-<7>
                          └──► daily 03:00 UTC (path-filtered) ──► GHCR :nightly + rolling nightly macOS build (when apps/macos/** changed)

On-demand hotfix (only if a critical fix is needed for v0.3.0 after newer v0.4 work landed on main):
release/v0.3:                                                                  └───● (cherry-pick from main) ──► (tag: v0.3.1)
```

### Branching Rules

- **`main` is always releasable:** Every PR must pass CI (`.github/workflows/ci.yml` with subsystem path filtering so PRs only run `typescript`, `firewall-python`, `macos-swift`, and `ios-swift` when those areas change, while `docs-and-hygiene` always runs) and land via **Squash & Merge**. Direct pushes and force pushes to `main` are blocked by GitHub Rulesets.
- **Short-lived working branches:** Name branches `feat/<slug>`, `fix/<slug>`, `security/<slug>`, `docs/<slug>`, `chore/<slug>`, `release/v<semver>`, `release/macos-v<semver>`, or `release/ios-v<semver>`. Delete branches automatically after merge.
- **Conventional Commit PR titles:** Because Squash & Merge turns the PR title into the `main` commit message, prefix PR titles with `feat(scope):`, `fix(scope):`, `security(scope):`, `docs:`, `refactor:`, or `chore:`. Add `!` (e.g. `feat(api)!: ...`) for breaking changes.
- **Unfinished work stays off `main`:** Keep large in-progress features in **Draft PRs** or gated behind disabled-by-default feature flags so `main` can be tagged at any time.
- **Additive `/v1/*` API compatibility:** Because Server (`v*`), macOS (`macos-v*`), and iOS (`ios-v*`) ship independently, keep `/v1/*` JSON payloads additive with safe decoding defaults on native clients so older companions keep working seamlessly against newer servers.
- **On-demand hotfix branches (`release/vX.Y`):** If an urgent bug or security fix must ship on an already-released server minor version (`v0.3.0`) while unrelated `v0.4` features are already on `main`:
  1. Merge the fix to `main` first so future releases include it.
  2. Branch `release/v0.3` from tag `v0.3.0`, cherry-pick the fix commit, bump to `0.3.1`, open/merge the hotfix PR into `release/v0.3`, and tag `v0.3.1`.

---

## 2. Independent Release Tracks & Versioning

Glassgate keeps all apps in **one monorepo** for atomic cross-stack PRs, while shipping **three independent release tracks** adhering to [Semantic Versioning 2.0.0](https://semver.org/):

| Track | Scope | Source of Truth | Git Tag | Bump Command | Output & Distribution |
| --- | --- | --- | --- | --- | --- |
| **Server & Web** | `api`, `executor`, `worker`, `web`, `firewall`, `migrate`, `packages/*` | Root [`package.json`](../../package.json) | `vX.Y.Z` *(or `vX.Y.Z-<pre>`)* | `pnpm release:bump <ver>` | Multi-arch GHCR images + GitHub Release (`make_latest: true` for stable) |
| **macOS Companion** | `apps/macos` | [`apps/macos/VERSION`](../../apps/macos/VERSION) | `macos-vX.Y.Z` *(or `macos-vX.Y.Z-<pre>`)* | `pnpm release:bump:macos <ver>` | Signed + notarized Universal `.dmg` / `.zip` + `SHA256SUMS.txt` on GitHub Releases (`make_latest: false`) + built-in updater |
| **iOS Companion** | `apps/ios` (`com.glassgate.companion`) | [`apps/ios/project.yml`](../../apps/ios/project.yml) (`MARKETING_VERSION`, `CURRENT_PROJECT_VERSION`) | `ios-vX.Y.Z` *(or `ios-vX.Y.Z-beta.N` / manual dispatch)* | `pnpm release:bump:ios <ver>` | Cloud `xcodegen` + unit tests + signed archive → **App Store Connect / TestFlight** |

Verify all three tracks in one command:

```bash
pnpm release:check   # Checks server (package.json), macOS (apps/macos/VERSION), and iOS (apps/ios/project.yml) independently
```

### Server & Nightly Distribution Channels

| Channel | Trigger | Git Tag | GitHub Release | GHCR Image Tags (`ghcr.io/glassgatehq/glassgate-*`) | macOS Updater |
| --- | --- | --- | --- | --- | --- |
| **Edge** | Push to `main` touching server/web/docker files | *(none)* | *(none)* | `:edge`, `:sha-<7>` | Not offered |
| **Nightly** | Daily 03:00 UTC (`.github/workflows/nightly.yml`, path-filtered for server & macOS separately) | Rolling `nightly` | Rolling Pre-release (`make_latest: false`) | `:nightly`, `:nightly-YYYYMMDD` | Ignored by SemVer updater (manual download for testers) |
| **Server Pre-release** | Maintainer pushes `vX.Y.Z-alpha.N`, `-beta.N`, `-rc.N` | `vX.Y.Z-<pre>` | Immutable **Pre-release** (`make_latest: false`) | `:<semver>`, `:next`, `:sha-<7>` | Ignored (no macOS assets) |
| **Server Stable** | Maintainer pushes `vX.Y.Z` | `vX.Y.Z` | Immutable **Latest** release (`make_latest: true`) | `:<semver>`, `:<major>.<minor>`, `:latest`, `:sha-<7>` | Ignored (no macOS assets) |
| **macOS Pre-release** | Maintainer pushes `macos-vX.Y.Z-beta.N` / `-rc.N` | `macos-vX.Y.Z-<pre>` | Immutable **Pre-release** (`make_latest: false`, `.dmg`, `.zip`, `SHA256SUMS.txt`) | *(none)* | Offered when **"Include alpha & beta releases"** is enabled |
| **macOS Stable** | Maintainer pushes `macos-vX.Y.Z` | `macos-vX.Y.Z` | Immutable Release (`make_latest: false`, `.dmg`, `.zip`, `SHA256SUMS.txt`) | *(none)* | Offered automatically to all macOS users |
| **iOS TestFlight / App Store** | Maintainer pushes `ios-vX.Y.Z` (or triggers `release-ios.yml`) | `ios-vX.Y.Z` | *(none — distributed via TestFlight / App Store Connect)* | *(none)* | N/A |

> **Channel & Latest-badge isolation rules:**
> 1. Pushes to `main`, nightly builds, and pre-release tags **never** overwrite `:latest` on GHCR.
> 2. Companion releases (`macos-v*`) always publish with `make_latest: false` so GitHub's `Latest` badge always reflects the latest stable Server release (`v*`). Both `MacAppUpdater` and the Web Cockpit `/api/downloads` endpoint query the releases feed directly and select the newest stable `macos-v*` (or legacy `v*`) release containing macOS binaries.

---

## 3. Product Management in GitHub

Glassgate manages its public roadmap and release bundles natively inside GitHub (`glassgatehq/glassgate`):

- **Milestones = Release Bundles:** Maintain 2–3 active Milestones (e.g. `v0.4.0`, `Backlog`). Assign Issues and PRs to the target Milestone so contributors and users always see what is bundled in the next release.
- **Curated Labels (drive triage + `.github/release.yml` auto-notes):**
  - **Change type:** `breaking`, `security`, `feature`, `bug`, `connector`, `docs`, `dependencies`, `skip-changelog`
  - **Area:** `mcp`, `firewall`, `web`, `macos`, `ios`, `self-hosting`
  - **Community:** `good first issue`, `help wanted`
- **GitHub Projects:** One public roadmap board (`Triage` -> `Planned (Next Release)` -> `In Progress` -> `In Review` -> `Released`), keeping [`ROADMAP.md`](../../ROADMAP.md) focused on high-level themes.
- **GitHub Discussions:** Use Discussions (`Announcements`, `Q&A`, `Ideas`, `Show & Tell`) for open-ended design threads and self-hosting help so Issues stay scoped and actionable.

---

## 4. Container Image Publishing (GHCR)

[`.github/workflows/build-images.yml`](../../.github/workflows/build-images.yml) and [`.github/workflows/nightly.yml`](../../.github/workflows/nightly.yml) build and push multi-architecture (`linux/amd64`, `linux/arm64`) images natively (no QEMU) and publish atomic multi-arch manifests to GitHub Container Registry:

- `ghcr.io/glassgatehq/glassgate-migrate`
- `ghcr.io/glassgatehq/glassgate-executor`
- `ghcr.io/glassgatehq/glassgate-api`
- `ghcr.io/glassgatehq/glassgate-worker`
- `ghcr.io/glassgatehq/glassgate-web`
- `ghcr.io/glassgatehq/glassgate-firewall`

On pushes to `main`, `build-images.yml` skips building when only `apps/macos/**`, `apps/ios/**`, or documentation files changed. Tag pushes (`v*`) and manual `workflow_dispatch` runs always build all 6 images.

Self-hosters deploy with zero git clone and zero local builds via [`scripts/install.sh`](../../scripts/install.sh) or single-file [`compose.yaml`](../../compose.yaml):

```bash
curl -fsSL https://raw.githubusercontent.com/glassgatehq/glassgate/main/scripts/install.sh | bash
```

---

## 5. macOS Companion Distribution & Built-in Updater (`macos-v*`)

The macOS menu bar app (`apps/macos`) is published independently by [`.github/workflows/release-macos.yml`](../../.github/workflows/release-macos.yml) on `macos-v*` tags as universal (`arm64` + `x86_64`) archives:

- `Glassgate-<version>-macos-universal.dmg` (interactive drag-to-Applications installer)
- `Glassgate-<version>-macos-universal.zip` (consumed by the built-in updater)
- `SHA256SUMS.txt` (SHA-256 digests for all artifacts)

### Code Signing & Notarization Secrets (Protected `macos-release` Environment)

Store these secrets inside a protected GitHub Environment named **`macos-release`** in `glassgatehq/glassgate`, with **Required reviewers** set to the repository owner and **Deployment branches and tags** restricted to tag pattern `macos-v*` (keep `v*` only if backporting legacy tags). `nightly.yml` never accesses these secrets (nightly macOS artifacts are ad-hoc signed).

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

1. **Feed check:** Queries GitHub Releases (`https://api.github.com/repos/glassgatehq/glassgate/releases?per_page=30`) over TLS 1.2+ with an ephemeral `URLSession`. Parses both `macos-vX.Y.Z` and legacy `vX.Y.Z` tags while ignoring `ios-v*`, `nightly`, and server-only releases without macOS `.zip` binaries.
2. **Host allowlisting:** Only allows `https://` release assets and redirects from `github.com` and `*.githubusercontent.com`.
3. **Cryptographic integrity:** Downloads `SHA256SUMS.txt` (and cross-checks GitHub API asset `digest` when present), computes streaming `CryptoKit.SHA256`, and aborts on any mismatch or missing digest.
4. **Signature verification:** Extracts the `.zip` with `ditto`, verifies `CFBundleIdentifier == com.glassgate.menubar`, runs `codesign --verify --deep --strict`, and—when the installed app has a Developer ID `TeamIdentifier`—requires the update to match the exact same `TeamIdentifier`.
5. **Safe swap & relaunch:** Atomically replaces the bundle with backup rollback, moves the previous version to Trash, and relaunches.

---

## 6. iOS Companion Cloud Build & TestFlight / App Store Connect (`ios-v*`)

The native SwiftUI iOS companion (`apps/ios`, bundle ID `com.glassgate.companion`) is built, tested, archived, signed, and uploaded directly to **App Store Connect / TestFlight** on GitHub Actions `macos-26` runners (Xcode 26 / iOS 26 SDK) via [`.github/workflows/release-ios.yml`](../../.github/workflows/release-ios.yml).

### Triggers

- **Tag push (`ios-v*`):** Verifies the tag's `MAJOR.MINOR.PATCH` base matches `MARKETING_VERSION` in `apps/ios/project.yml` (so both `ios-v0.4.0` and TestFlight tag `ios-v0.4.0-beta.1` validate cleanly), runs `xcodegen generate` + iOS Simulator unit tests, verifies the `aps-environment` push entitlement is preserved, archives with a monotonically increasing UTC `CFBundleVersion` (`YYYYMMDDHHMM`), and uploads directly to App Store Connect / TestFlight.
- **Manual `workflow_dispatch`:** Allows triggering a TestFlight upload (or dry-run unsigned compile verification with `upload_to_testflight=false`) directly from `main` without cutting a tag.

### Protected `ios-release` Environment Secrets

Create a protected GitHub Environment named **`ios-release`** in `glassgatehq/glassgate` with **Required reviewers** set to the repository owner and **Deployment branches and tags** restricted to `main` and tag pattern `ios-v*`.

| Secret | Required | Purpose |
| --- | --- | --- |
| `APPLE_TEAM_ID` | Yes | 10-character Apple Developer Team ID |
| `APP_STORE_CONNECT_KEY_BASE64` | Yes | Base64-encoded App Store Connect API `.p8` key (**App Manager** or **Admin** role) |
| `APP_STORE_CONNECT_KEY_ID` | Yes | App Store Connect API Key ID |
| `APP_STORE_CONNECT_ISSUER_ID` | Yes | App Store Connect API Issuer UUID |
| `APPLE_IOS_DIST_CERT_P12_BASE64` | Recommended | Base64-encoded `Apple Distribution` `.p12` certificate (omit to rely on Xcode Cloud Managed Signing when the API key has Admin access) |
| `APPLE_IOS_DIST_CERT_PASSWORD` | If `.p12` set | Password for the `Apple Distribution` `.p12` certificate |
| `APPLE_IOS_PROVISIONING_PROFILE_BASE64` | Optional | Base64-encoded App Store `.mobileprovision` profile for manual signing mode (omit to let `xcodebuild -allowProvisioningUpdates` fetch/renew automatically) |

> **App Store Review submission:** Best practice is to automate everything up to TestFlight via GitHub Actions, verify the processed build on TestFlight, and submit for App Store Review in App Store Connect once screenshots/release notes are confirmed.

---

## 7. Database Migrations & Rollback Policy

- SQL migrations in `packages/database/migrations/` are **strictly additive and forward-only**. Never modify an already-released migration file.
- In Docker Compose, the `migrate` service runs automatically before `executor`, `api`, and `worker` start.
- **Rollback:** Always take an encrypted backup (`./scripts/backup-restore.sh backup ...`) before upgrading across releases. Rolling back across a schema change requires stopping the app containers, restoring the pre-upgrade encrypted backup, and pinning `GLASSGATE_IMAGE_TAG` to the previous release tag.

---

## 8. Cutting a Release (Step-by-Step)

### Option A: One-Click Release Prep PR (Recommended)

1. In GitHub Actions, run **Prepare Release PR** (`.github/workflows/prepare-release.yml`), choose `target` (`server`, `macos`, or `ios`), and enter the target version (for example `0.3.1` or `0.4.0-rc.1`; strict `X.Y.Z` for `ios`).
2. Review the generated `release/<tag>` PR, polish the highlights and upgrade notes in [`CHANGELOG.md`](../../CHANGELOG.md), and confirm all CI checks are green.
3. **Squash & Merge** the PR into `main`.
4. Tag the merged commit on `main` to trigger automated publishing for that track only:
   ```bash
   git checkout main && git pull
   # Server & Web track:
   git tag -s v<version> -m "Glassgate v<version>" && git push origin v<version>
   # OR macOS Companion track:
   git tag -s macos-v<version> -m "Glassgate for Mac v<version>" && git push origin macos-v<version>
   # OR iOS Companion track:
   git tag -s ios-v<version> -m "Glassgate for iOS v<version>" && git push origin ios-v<version>
   ```

### Option B: Local Release Prep CLI

```bash
git checkout main && git pull

# Server & Web track
git checkout -b release/v<version>
pnpm release:bump <version>

# OR macOS Companion track
git checkout -b release/macos-v<version>
pnpm release:bump:macos <version>

# OR iOS Companion track (also regenerates build number +1)
git checkout -b release/ios-v<version>
pnpm release:bump:ios <version>
cd apps/ios && xcodegen generate && cd ../..

# Verify, commit, open PR -> Squash & Merge -> tag on main
pnpm release:check && pnpm check:docs && pnpm check:hygiene
```

### Post-Tag Verification

- **Server (`v*`):** Confirm `build-images.yml` published multi-arch images (`:next` for pre-releases; `:<ver>`, `:<major>.<minor>`, `:latest` for stable) and `release.yml` published the GitHub Release.
- **macOS (`macos-v*`):** Approve the `macos-release` environment gate, confirm `release-macos.yml` attached signed & notarized `.dmg`, `.zip`, and `SHA256SUMS.txt` with `make_latest: false`, and test **Check for Updates…** in the macOS companion.
- **iOS (`ios-v*`):** Approve the `ios-release` environment gate, confirm `release-ios.yml` passed simulator tests and uploaded the build to App Store Connect, and verify the build appears in TestFlight.
