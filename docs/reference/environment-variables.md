# Environment Variables Reference

This reference matches the actual runtime configuration read by `apps/api`, `apps/executor`, `apps/worker`, `apps/web`, `apps/firewall`, and `compose.yaml`.

Start from [`.env.example`](../../.env.example). **Never commit `.env` files or real secrets to Git.**

---

## Core Control Plane & Database

| Variable | Services | Default | Required in Prod | Description |
| --- | --- | --- | --- | --- |
| `POSTGRES_DB` | `postgres`, `compose` | `glassgate` | Yes | PostgreSQL database name |
| `POSTGRES_USER` | `postgres`, `compose` | `glassgate_owner` | Yes | Migration/schema owner PostgreSQL user |
| `POSTGRES_PASSWORD` | `postgres`, `compose` | *(none)* | Yes | Strong random password (`openssl rand -hex 24`) |
| `DATABASE_URL` | `api`, `executor`, `worker`, `migrate` | `postgresql://postgres:postgres@localhost:5432/glassgate_dev` | Yes | PostgreSQL connection URI |
| `GLASSGATE_DOMAIN` | `api`, `web`, `caddy` | *(empty)* | Recommended (single-domain) | Bare production domain (e.g. `glassgate.example.com`). Automatically derives `GLASSGATE_PUBLIC_URL`, `GLASSGATE_WEB_ORIGIN`, `GLASSGATE_MCP_URL` (`https://<domain>/mcp`), and `GLASSGATE_RP_ID` |
| `GLASSGATE_PUBLIC_URL` | `api`, `web` | `https://<GLASSGATE_DOMAIN>` or `http://localhost:4000` | Optional if `GLASSGATE_DOMAIN` is set | Public HTTPS base URL of `apps/api` (used for device pairing, OAuth issuer/callbacks, and fallback `/mcp`) |
| `GLASSGATE_MCP_URL` | `api`, `web` | `<GLASSGATE_PUBLIC_URL>/mcp` | Optional | Optional dedicated MCP URL shown in AI client snippets (e.g. `https://mcp.glassgate.example.com`); `apps/api` serves MCP at `/` on dedicated `mcp.*` hosts as well as `/mcp` |
| `GLASSGATE_WEB_ORIGIN` | `api` | `http://localhost:3000` | Yes | Public HTTPS origin of `apps/web` (CORS & WebAuthn origin) |
| `GLASSGATE_OAUTH_CLIENT_METADATA_URL` | `api` | `<GLASSGATE_PUBLIC_URL>/.well-known/oauth-client.json` (public HTTPS) or static loopback metadata URL (`localhost:4000`) | Optional | Optional override URL for Glassgate's OAuth Client ID Metadata Document (CIMD, MCP `2025-11-25`) when connecting to upstream MCP servers that require CIMD. Set to `none` to disable automatic CIMD fallback. |
| `GLASSGATE_API_URL` | `web` | `NEXT_PUBLIC_API_URL` | Optional | Runtime API base URL served by `apps/web` `/api/runtime-config` |
| `NEXT_PUBLIC_API_URL` | `web` (build/runtime) | `http://localhost:4000` | Optional | Fallback public API URL for Next.js client bundle |
| `GLASSGATE_EXECUTOR_URL` | `api` | `http://127.0.0.1:4002` (`http://executor:4002` in Compose) | Yes | Internal URL of `apps/executor` (must stay on private/internal network) |
| `GLASSGATE_MCP_TOOL_TIMEOUT_MS` | `api`, `executor` | `180000` (3 min) | Optional | Upstream timeout in milliseconds for federated MCP `tools/call` executions (clamped `5000`–`600000`, i.e., 5s–10m) to accommodate long-running tools such as deep research while keeping discovery/handshakes fast (15s) |
| `GLASSGATE_RP_ID` | `api` | Hostname of `GLASSGATE_WEB_ORIGIN` | Yes | WebAuthn Relying Party ID (bare domain, e.g. `glassgate.example.com`) |
| `GLASSGATE_RP_NAME` | `api` | `Glassgate` | Optional | Display name shown in passkey prompts |
| `GLASSGATE_INSTANCE_ID` | `api` | `glassgate-local-alpha` | Recommended | Unique identifier for this Glassgate deployment |
| `API_PORT` / `API_HOST` | `api` | `4000` / `0.0.0.0` | Optional | Bind port and host for `apps/api` |
| `EXECUTOR_PORT` / `EXECUTOR_HOST` | `executor` | `4002` / `127.0.0.1` (`0.0.0.0` in Compose) | Optional | Bind port and host for `apps/executor` |
| `LOG_LEVEL` | `api`, `executor` | `info` | Optional | Pino log level (`debug`, `info`, `warn`, `error`) |

---

## Security, Auth & Legal Notices

| Variable | Services | Default | Required in Prod | Description |
| --- | --- | --- | --- | --- |
| `GLASSGATE_ROOT_WRAPPING_KEY` | **`executor` ONLY** | *(none)* | **Yes** | 32-byte hex or canonical base64 AES-256-GCM root wrapping key (`openssl rand -hex 32`); degenerate/all-zero keys are rejected. **Never pass to `apps/api` or `apps/web`.** |
| `GLASSGATE_ROOT_WRAPPING_KEYS` | **`executor` ONLY** | *(none)* | Optional | Comma-separated versioned keyring (`"2:<new>,1:<old>"`) for zero-downtime key rotation via `POST /internal/credentials/rewrap`. |
| `GLASSGATE_ROOT_WRAPPING_KEY_FILE` / `GLASSGATE_ROOT_WRAPPING_KEYS_FILE` | **`executor` ONLY** | *(none)* | Optional | Mounted secret file path (Docker secrets) containing the root wrapping key or versioned keyring (preferred over env vars when supported). |
| `GLASSGATE_EXECUTOR_AUTH_TOKEN` / `_FILE` | `api`, `executor` | *(none)* | **Yes** | 32+ char secret (`openssl rand -hex 32`) used to HMAC-SHA256 sign (`X-Glassgate-Executor-Timestamp`, `X-Glassgate-Executor-Signature`) all `api` -> `executor` `/internal/*` calls. |
| `GLASSGATE_DB_EXECUTOR_PASSWORD` / `_APP_PASSWORD` / `_WORKER_PASSWORD` | `migrate`, `executor`, `api`, `worker` | `POSTGRES_PASSWORD` | **Recommended** | Distinct passwords for non-superuser runtime DB login roles (`glassgate_executor_login`, `glassgate_api_login`, `glassgate_worker_login`) provisioned by `migrate`. Generated automatically by `scripts/install.sh` and `scripts/init-env.sh` so a compromised `api` container cannot reuse the `glassgate_owner` password. |
| `GLASSGATE_DEV_AUTH` | `api`, `web` | `false` | Must be `false` | Local-only loopback dev login shortcut. Automatically rejected when `NODE_ENV=production` or `GLASSGATE_PUBLIC_URL` is non-loopback |
| `GLASSGATE_HOSTED_MODE` | `api`, `web` | `false` | Optional (`false` default) | Enables hosted SaaS mode (disables dev auth, local MCP, instance-wide lockdown, custom firewall sidecar overrides, and self-hosted OSS footer notices) |
| `GLASSGATE_TRUST_PROXY` | `api` | `loopback,linklocal,uniquelocal` | Recommended | Reverse-proxy trust policy for `req.ip` and per-client rate limiting (`false`, `true`, hop count, or comma-separated CIDRs/keywords) |
| `GLASSGATE_TRUST_CF_CONNECTING_IP` | `api` | `false` | Optional (Cloudflare-locked origins only) | Honor validated `CF-Connecting-IP` for per-client rate limiting and Turnstile `remoteip`. **Enable only when origin ingress is strictly restricted to Cloudflare** (Cloudflare Tunnel, Cloudflare IP allowlist, or Authenticated Origin Pulls). |
| `GLASSGATE_ADMIN_EMAILS` | `api` | *(empty)* | Recommended | Comma-separated allowlist of owner/admin emails permitted to sign up during bootstrap or when instance signups are locked |
| `GLASSGATE_TURNSTILE_SITE_KEY` | `api`, `web` | *(empty)* | Optional | Optional Cloudflare Turnstile public site key enabling bot-check widget on signup, invite signup, and offline recovery login |
| `GLASSGATE_TURNSTILE_SECRET_KEY` | `api` | *(empty)* | Required if `GLASSGATE_TURNSTILE_SITE_KEY` is set | Cloudflare Turnstile secret key used by `apps/api` to verify tokens against `siteverify` (enforces matching `action` and `webOrigin` hostname; never expose to `apps/web`) |
| `GLASSGATE_GOOGLE_AUTH_CLIENT_ID` / `GOOGLE_AUTH_CLIENT_ID` | `api` | *(empty)* | Optional | Optional Google OAuth 2.0 Web Client ID for human Sign-In / Sign-Up (`openid email profile`); redirect URI `<GLASSGATE_PUBLIC_URL>/v1/auth/google/callback` (keep separate from `GOOGLE_OAUTH_CLIENT_*` connector creds) |
| `GLASSGATE_GOOGLE_AUTH_CLIENT_SECRET` / `GOOGLE_AUTH_CLIENT_SECRET` | `api` | *(empty)* | Required if `GLASSGATE_GOOGLE_AUTH_CLIENT_ID` is set | Client secret for Google Web Sign-In (held by `apps/api` only, never exposed to `apps/web`) |
| `GLASSGATE_ALLOW_LOCAL_MCP` | `api` | `true` in dev, `false` in prod | Must be `false` | Permits loopback `http://127.0.0.1` remote MCP servers during local development/testing only |
| `GLASSGATE_FEATURE_DIAGNOSTICS` | `api` | `false` | Optional (`false` default) | Feature flag (`enableDiagnostics`) exposing push/APNs status and delivery diagnostics in the iOS companion |
| `GLASSGATE_GITHUB_MODE` | `api` | `synthetic` | Optional | `synthetic` (default safe demo mode) or `live` |
| `GLASSGATE_TLS_SPKI_PINS` | `api` | *(empty)* | Optional | Comma-separated RFC 7469 SPKI SHA-256 pins (`sha256/<base64>`) embedded in `glassgate://pair?...&pins=` URIs and enforced by iOS and macOS companions |
| `GLASSGATE_SOURCE_URL` / `NEXT_PUBLIC_SOURCE_URL` | `web` | `https://github.com/glassgatehq/glassgate` | If modified (AGPL §13) | URL displayed in **Settings -> About & Open-Source Notices** for downloading Corresponding Source |
| `GLASSGATE_IOS_APP_URL` | `web` | `https://apps.apple.com/us/app/glassgate-companion/id6843949859` | Optional | Optional override for the iPhone companion link in the Cockpit Download Apps modal (set to `none` to hide or point to a custom TestFlight/enterprise URL) |
| `GLASSGATE_GITHUB_REPO` | `web` | `glassgatehq/glassgate` | Optional | Optional `owner/repo` slug used by `/api/downloads` to resolve latest macOS/Windows installers from GitHub Releases |

---

## Semantic Tool Firewall (Optional)

| Variable | Services | Default | Description |
| --- | --- | --- | --- |
| `GLASSGATE_FIREWALL_SIDECAR_URL` | `api` | `http://firewall:8090` (Compose) | Internal URL of `apps/firewall` local CPU ONNX sidecar; leave blank to run heuristics/DLP/taint only |
| `GLASSGATE_INJECTION_MODEL` | `firewall` | `Horizon-Labs/prompt-injection-guard-small` | Hugging Face ONNX model ID (Apache-2.0) |
| `GLASSGATE_ONNX_FILE` | `firewall` | `onnx/model_quantized.onnx` | ONNX artifact path (`onnx/model.onnx` for FP32 on x86 CPUs lacking AVX-512 VNNI) |
| `ORT_THREADS` | `firewall` | `2` | ONNX Runtime CPU thread count |
| `CLOUDFLARE_ACCOUNT_ID` | `api` | *(empty)* | Optional Cloudflare Account ID for hosted System One Clef rules |
| `CLOUDFLARE_AI_TOKEN` | `api` | *(empty)* | Optional Cloudflare Workers AI token (or seal per-workspace BYOK key via Cockpit into `apps/executor`) |
| `CLOUDFLARE_CLEF_MODEL` | `api` | `@cf/cloudflare/clef-flash` | Cloudflare Clef model slug |
| `TYPESAFE_API_KEY` / `TYPESAFE_BASE_URL` | `api` | *(empty)* / `https://api.typesafe.ai` | Optional TypeSafe System One provider credentials |

---

## Apple Push Notification Service — APNs & Push Relay (Optional)

Apple only delivers a push to an iOS app when the request is signed with an APNs key from the Apple Developer team that owns the app's bundle ID:

- **Self-hosted with official App Store / TestFlight companion (`com.glassgate.companion`):** Starts **off** by default (zero external calls). Enable the stateless open-source **Glassgate Push Relay** (`https://push.glassgate.org`) in 1 click under **Web Cockpit → Settings → General → iPhone Push Notifications** (or right after pairing your iPhone). No Apple Developer account, `.p8` key, or `.env` edits required. Only an opaque wake-up ping crosses the relay.
- **Self-hosted with a self-built iOS app (Direct APNs):** Build the companion under your own Apple Developer team and bundle ID (`apps/ios/project.yml`), create an APNs key for that team, and set the `APNS_*` variables below.
- **Self-hosted without push:** Nothing to configure. Approvals still arrive live in the Web Cockpit, as macOS menu bar notifications while that app runs, and in the iPhone app while it is open.

| Variable | Services | Default | Description |
| --- | --- | --- | --- |
| `GLASSGATE_PUSH_MODE` | `api`, `worker` | *(empty — managed in Web Settings)* | Optional env override/lock (`off`, `relay`, `direct_apns`) for GitOps/immutable deployments |
| `GLASSGATE_PUSH_RELAY_URL` | `api`, `worker` | `https://push.glassgate.org` | Optional custom Push Relay base URL when `GLASSGATE_PUSH_MODE=relay` |
| `GLASSGATE_PUSH_RELAY_TOKEN` | **`worker` ONLY** | *(empty)* | Optional static bearer token for private custom relays (official relay uses automatic Ed25519 Proof-of-Possession) |
| `APNS_KEY_ID` | `api`, `worker` | *(empty)* | APNs Auth Key ID (`api` uses the three identifiers only to report push readiness in diagnostics) |
| `APNS_TEAM_ID` | `api`, `worker` | *(empty)* | Apple Developer Team ID that owns the companion's bundle ID |
| `APNS_BUNDLE_ID` | `api`, `worker` | `com.glassgate.companion` | Bundle identifier of the companion build you distribute (APNs topic) |
| `APNS_PRIVATE_KEY` | **`worker` ONLY** | *(empty)* | Inline `.p8` key (PEM or base64) — mount via secrets manager, never commit, never pass to `api` |
| `APNS_PRIVATE_KEY_PATH` | **`worker` ONLY** | *(empty)* | Path to mounted `.p8` file inside the worker container |
| `APNS_SANDBOX` | `api`, `worker` | `true` | Fallback APNs environment when a device did not report one (`true` = sandbox, `false` = production); devices register their own environment on pairing |

---

## Pre-Registered Upstream OAuth Apps (Optional)

Set only for providers where you want instance-wide 1-click OAuth (providers with Dynamic Client Registration work without these, and workspace owners can also seal per-workspace OAuth apps in the Cockpit):

- `GOOGLE_OAUTH_CLIENT_ID` / `GOOGLE_OAUTH_CLIENT_SECRET`
- `SLACK_OAUTH_CLIENT_ID` / `SLACK_OAUTH_CLIENT_SECRET`
- `GITHUB_OAUTH_CLIENT_ID` / `GITHUB_OAUTH_CLIENT_SECRET`
- `FIGMA_OAUTH_CLIENT_ID` / `FIGMA_OAUTH_CLIENT_SECRET`
- `VERCEL_OAUTH_CLIENT_ID` / `VERCEL_OAUTH_CLIENT_SECRET`
- `MICROSOFT_OAUTH_CLIENT_ID` / `MICROSOFT_OAUTH_CLIENT_SECRET`
- `DROPBOX_OAUTH_CLIENT_ID` / `DROPBOX_OAUTH_CLIENT_SECRET`
- `SPOTIFY_OAUTH_CLIENT_ID` / `SPOTIFY_OAUTH_CLIENT_SECRET`

## Local Docker Compose Ports

`compose.yaml` publishes `web` and `api` on `127.0.0.1` only:

- `GLASSGATE_WEB_HOST_PORT` (default `3000`): host port for the Web Cockpit. Keep `GLASSGATE_WEB_ORIGIN` in sync.
- `GLASSGATE_API_HOST_PORT` (default `4000`): host port for the API and `/mcp`. Keep `GLASSGATE_PUBLIC_URL` in sync.

## Standalone Caddy TLS & Zero-Downtime GHCR/Traefik (Optional)

Used only when running `docker compose --profile standalone-tls up -d` or `compose.ghcr.yaml` / `compose.traefik.yaml`:

- `GLASSGATE_WEB_DOMAIN` (default `localhost`)
- `GLASSGATE_API_DOMAIN` (default `api.localhost`; e.g. `mcp.glassgate.example.com` or `api.glassgate.example.com`)
- `GLASSGATE_MCP_DOMAIN` (optional secondary API/MCP hostname routed to `api` in `compose.traefik.yaml`, default `mcp.localhost`)
- `GLASSGATE_IMAGE_REGISTRY` (default `ghcr.io/glassgatehq`; set to `ghcr.io/<your-org>` for forks)
- `GLASSGATE_IMAGE_TAG` (default `latest` for stable releases; pin an immutable tag like `0.1.0`, track `next` for pre-releases, `nightly` for daily builds, or `edge` for `main`)
- `GLASSGATE_ACME_EMAIL` (Let's Encrypt registration email for `compose.traefik.yaml`)
- `GLASSGATE_VERSION` / `GLASSGATE_COMMIT_SHA` (optional build metadata stamped into container images and surfaced in `/healthz`, `/api/runtime-config`, and the Web Cockpit)

---

## Anonymous Usage Telemetry (Opt-Out via Env)

Glassgate emits strictly metadata-only PostHog usage telemetry (`@glassgate/telemetry`) across all touchpoints (`api`, `executor`, `worker`, `web`, `firewall`, `apps/macos`, `apps/ios`) with a strict property allowlist, SHA-256 hashed instance IDs, `$process_person_profile: false`, and `$geoip_disable: true`. It **never** sends secrets, PII, emails, URLs, prompts, memory contents, tool arguments, or Space names.

| Variable | Services | Default | Description |
| --- | --- | --- | --- |
| `GLASSGATE_TELEMETRY` | All | `true` | Set `false` to opt out of all telemetry across backend, Web Cockpit, and paired companions |
| `GLASSGATE_TELEMETRY_ENABLED` | All | `true` | Alias for `GLASSGATE_TELEMETRY`; set `false` to opt out |
| `GLASSGATE_TELEMETRY_DISABLED` | All | `false` | Set `true` to opt out of all telemetry |
| `DO_NOT_TRACK` | All | `0` | Standard Do-Not-Track opt-out (`1` or `true` disables all telemetry) |
