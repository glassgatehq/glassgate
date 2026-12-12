# Self-Hosting & Production Deployment

Glassgate is built to run anywhere Docker runs—your laptop, a homelab, a private Tailscale tailnet, a Linux VPS, or your own container orchestrator—using prebuilt multi-architecture (`linux/amd64`, `linux/arm64`) images from GitHub Container Registry (`ghcr.io/glassgatehq/glassgate-*`) with zero vendor lock-in and zero mandatory cloud services.

> **Security notice:** Glassgate is currently an open-source alpha and has not yet undergone an independent third-party audit for public multi-tenant SaaS. Review [`SECURITY.md`](../../SECURITY.md) and [`THREAT_MODEL.md`](./../../THREAT_MODEL.md) before exposing an instance on the public internet.

---

## 1. Quickstart (Pull-Only, Zero Git Clone)

### Local / Evaluation (`http://localhost:3000`)

```bash
curl -fsSL https://raw.githubusercontent.com/glassgatehq/glassgate/main/scripts/install.sh | bash
```

### Public Server with Automatic HTTPS (`https://glassgate.example.com`)

Point one DNS `A`/`AAAA` record at your server and run:

```bash
curl -fsSL https://raw.githubusercontent.com/glassgatehq/glassgate/main/scripts/install.sh | bash -s -- \
  --domain glassgate.example.com --email you@example.com
```

### Manual Setup (No Installer Script)

Download the single self-contained [`compose.yaml`](../../compose.yaml) and create `.env` (`chmod 600 .env`) with 4 variables:

```bash
mkdir glassgate && cd glassgate
curl -fsSLO https://raw.githubusercontent.com/glassgatehq/glassgate/main/compose.yaml

cat > .env <<EOF
GLASSGATE_DOMAIN=glassgate.example.com
POSTGRES_PASSWORD=$(openssl rand -hex 24)
GLASSGATE_ROOT_WRAPPING_KEY=$(openssl rand -hex 32)
GLASSGATE_EXECUTOR_AUTH_TOKEN=$(openssl rand -hex 32)
GLASSGATE_ADMIN_EMAILS=you@example.com
EOF
chmod 600 .env

# With built-in automatic Let's Encrypt HTTPS:
docker compose --profile tls up -d

# Or without Caddy (if you terminate TLS with Tailscale, Nginx, Traefik, or cloud ingress):
docker compose up -d
```

Setting `GLASSGATE_DOMAIN` automatically derives `GLASSGATE_PUBLIC_URL`, `GLASSGATE_WEB_ORIGIN`, `GLASSGATE_MCP_URL` (`https://<domain>/mcp`), and WebAuthn `GLASSGATE_RP_ID`.

---

## 2. Published Container Images & Network Topology

If you run your own orchestrator (Kubernetes, Nomad, Docker Swarm, Podman, or a self-hosted PaaS), deploy these six published GHCR images alongside PostgreSQL 17+:

| Image (`ghcr.io/glassgatehq/...`) | Port | Exposure | Key Secrets / Role |
| --- | --- | --- | --- |
| `glassgate-web` | `3000` | Public (behind TLS proxy) | None — reads runtime config from env (`GLASSGATE_DOMAIN` / `GLASSGATE_API_URL`) |
| `glassgate-api` | `4000` | Public (behind TLS proxy) | `GLASSGATE_EXECUTOR_AUTH_TOKEN`, `glassgate_api_login` DB role (**never** `GLASSGATE_ROOT_WRAPPING_KEY`) |
| `glassgate-executor` | `4002` | **Internal only** (+ outbound HTTPS egress) | `GLASSGATE_ROOT_WRAPPING_KEY`, `GLASSGATE_EXECUTOR_AUTH_TOKEN`, `glassgate_executor_login` DB role |
| `glassgate-worker` | — | **Internal only** | `glassgate_worker_login` DB role (optional `APNS_PRIVATE_KEY` for self-built iOS push) |
| `glassgate-migrate` | — | **Internal only** (run-once before startup) | DB owner credentials; applies forward-only SQL migrations and provisions least-privilege DB roles |
| `glassgate-firewall` | `8090` | **Internal only** (optional) | None — local CPU ONNX prompt-injection sidecar (~200–400 MB RAM, no GPU) |

**Docker network segmentation in `compose.yaml`:**
- **`public_edge`:** `web` (`:3000`), `api` (`:4000`), `worker` (outbound APNs), and optional `caddy` (`--profile tls`). Only `web` and `api` receive inbound traffic.
- **`internal_mesh` (`internal: true`):** `postgres` (`:5432`), `migrate`, `executor` (`:4002`), `api`, `worker`, and `firewall` (`:8090`). No public exposure and no host ports bound for internal services.
- **`executor_egress`:** Attached only to `executor`, keeping it completely off `public_edge` (unreachable from `web` or reverse proxies) while allowing verified outbound HTTPS requests to connected apps and remote MCP servers.

**Non-negotiable isolation rules:**
- **Never expose publicly:** PostgreSQL (`5432`), Isolated Executor (`4002`), ONNX Firewall (`8090`), or the Docker socket.
- **Never share `GLASSGATE_ROOT_WRAPPING_KEY` across services:** Pass it **only** to `executor`. `api` fails closed at startup in production if that variable is present in its environment.
- **PostgreSQL requirement:** The migration role must have permission to create the least-privilege `NOBYPASSRLS` roles (`glassgate_app`, `glassgate_executor`, `glassgate_worker`) in `0001_initial.sql`. Standard self-hosted PostgreSQL 17 containers work out of the box.

**Recommended host sizing:** 2–4 vCPU / 4–8 GB RAM / 20+ GB SSD (CPU-only; no GPU required). To omit the optional ONNX firewall sidecar on very small hosts, start only `postgres migrate executor api worker web` and leave `GLASSGATE_FIREWALL_SIDECAR_URL` empty.

---

## 3. HTTPS & Access Patterns (Pick What Fits Your Setup)

Glassgate's web UI and API/MCP paths are completely disjoint, so everything works cleanly on a **single hostname** (`https://<your-domain>` -> Web Cockpit, `https://<your-domain>/mcp` -> MCP Gateway):

### Option A: Built-in Automatic HTTPS (`--profile tls`)

Set `GLASSGATE_DOMAIN=glassgate.example.com` in `.env`, allow inbound TCP `80`/`443`, and run:

```bash
docker compose --profile tls up -d
```

The inline Caddy proxy in `compose.yaml` automatically provisions and renews Let's Encrypt certificates and flushes SSE/MCP streams immediately.

### Option B: Private Access via Tailscale (Zero Open Internet Ports)

If you want Glassgate accessible only to your own devices (laptop, iPhone, Mac) with **no public firewall ports open**, run `docker compose up -d` (which binds `web` and `api` to `127.0.0.1` only) and expose it over your tailnet with [Tailscale Serve](https://tailscale.com/kb/1312/serve):

1. Set `GLASSGATE_DOMAIN=<machine>.<tailnet>.ts.net` in `.env` and restart `api` and `web` (`docker compose up -d`).
2. Route API/MCP paths to `:4000` and the Web Cockpit to `:3000`:
   ```bash
   tailscale serve --bg --set-path /v1 http://127.0.0.1:4000/v1
   tailscale serve --bg --set-path /mcp http://127.0.0.1:4000/mcp
   tailscale serve --bg --set-path /oauth/authorize http://127.0.0.1:4000/oauth/authorize
   tailscale serve --bg --set-path /oauth/token http://127.0.0.1:4000/oauth/token
   tailscale serve --bg --set-path /oauth/register http://127.0.0.1:4000/oauth/register
   tailscale serve --bg --set-path /.well-known http://127.0.0.1:4000/.well-known
   tailscale serve --bg --set-path /healthz http://127.0.0.1:4000/healthz
   tailscale serve --bg --set-path /readyz http://127.0.0.1:4000/readyz
   tailscale serve --bg http://127.0.0.1:3000
   ```
3. Open `https://<machine>.<tailnet>.ts.net` from any device on your tailnet (WebAuthn Passkeys, OAuth 2.1 MCP clients, and the iOS/macOS companions all work natively over Tailscale's trusted HTTPS cert).

### Option C: Bring Your Own Reverse Proxy (Nginx, Traefik, Caddy, Cloudflare Tunnel, K8s Ingress)

Point your proxy at `127.0.0.1:3000` (`web`) and `127.0.0.1:4000` (`api`) using these path rules on your single domain:

| Path Pattern | Upstream | Notes |
| --- | --- | --- |
| `/v1/*`, `/mcp`, `/mcp/*`, `/.well-known/*`, `/healthz`, `/readyz` | `api:4000` | Disable proxy buffering / gzip for `text/event-stream` (SSE & Streamable HTTP MCP) |
| `/oauth/authorize`, `/oauth/token`, `/oauth/register` | `api:4000` | OAuth 2.1 + PKCE + DCR endpoints (`/oauth/consent` stays on `web:3000`) |
| `/w/*/mcp`, `/w/*/mcp/*`, `/w/*/oauth/*`, `/w/*/.well-known/*` | `api:4000` | Workspace-scoped MCP & OAuth endpoints |
| Everything else (`/`, `/oauth/consent`, `/api/runtime-config`, `/_next/*`) | `web:3000` | Next.js Web Cockpit |

*(Prefer separate subdomains like `app.example.com` and `api.example.com`? Set `GLASSGATE_WEB_ORIGIN=https://app.example.com` and `GLASSGATE_PUBLIC_URL=https://api.example.com`, and route each hostname directly to `web:3000` and `api:4000`.)*

### Option D: Zero-Downtime Rolling Swaps, Cloudflare & Self-Hosted PaaS Wrappers

- **Zero-downtime Traefik rollouts:** Use `compose.yaml` + `compose.traefik.yaml` with [`infra/deploy/deploy-zero-downtime.sh`](../../infra/deploy/deploy-zero-downtime.sh) (`docker-rollout`) and optional pull-based systemd timer (`infra/deploy/glassgate-autoupdate.timer`). `compose.traefik.yaml` isolates `/var/run/docker.sock` behind a read-only `docker-socket-proxy` on an internal network so the internet-facing proxy never touches the raw Docker socket. Avoid generic auto-restart tools like Watchtower, which can restart `api` before forward-only migrations complete.
- **Putting Cloudflare in front of Glassgate (recommended hardening):**
  - **Prevent direct-to-origin bypass:** Prefer **Cloudflare Tunnel (`cloudflared`)** via [`compose.tunnel.yaml`](../../compose.tunnel.yaml) (set `CLOUDFLARE_TUNNEL_TOKEN` in `.env`) so you can close inbound ports `80`/`443`/`22` completely on your VPS (access SSH via Tailscale or Cloudflare Access) and avoid mounting `/var/run/docker.sock` altogether. `deploy-zero-downtime.sh` and `auto-update.sh` automatically select `compose.tunnel.yaml` whenever `CLOUDFLARE_TUNNEL_TOKEN` is set (or set `GLASSGATE_EDGE_MODE=tunnel` / `traefik` explicitly). If exposing port `443` directly, restrict your host firewall strictly to Cloudflare IP ranges, enable **SSL/TLS Full (Strict)** with a valid Let's Encrypt or Cloudflare Origin Certificate, and enable **Authenticated Origin Pulls (mTLS)**.
  - **Transport & WAF defaults:** Enable **Always Use HTTPS**, set **Minimum TLS Version = 1.2**, enable HSTS, add `CAA` DNS records, and configure edge rate limiting on `/v1/auth/*`, `/oauth/register`, and `/oauth/token`. **Do not** enable Cloudflare Free "Bot Fight Mode" zone-wide on your API/MCP hostnames—it lacks per-path skip rules on the Free plan and can block headless MCP clients (Claude, ChatGPT, OpenCode, Cursor) and iOS/macOS companion calls. Use scoped Custom WAF rules instead.
  - **Client IP forwarding:** Set `GLASSGATE_TRUST_CF_CONNECTING_IP=true` on `api` **only** once your origin is strictly locked to Cloudflare, so Fastify per-IP rate limits and Turnstile verification use the real visitor IP instead of a Cloudflare edge IP.
- **Docker Compose PaaS platforms:** When deploying via any Compose-based PaaS (such as Dokploy or Portainer), ensure the platform does **not** inject all project secrets into every container—`GLASSGATE_ROOT_WRAPPING_KEY` must go only to `executor`, and set distinct `GLASSGATE_DB_APP_PASSWORD`, `GLASSGATE_DB_EXECUTOR_PASSWORD`, and `GLASSGATE_DB_WORKER_PASSWORD` values so runtime containers never share `POSTGRES_PASSWORD`.

---

## 4. OAuth Callback Configuration

If you register your own OAuth apps for third-party providers (Google/Gmail, Slack, GitHub, Figma, Vercel, Microsoft, Dropbox, Spotify):

- Configure the redirect URI at each provider to:
  ```text
  https://<your-domain>/v1/connections/oauth/callback
  ```
- Either set the optional `*_OAUTH_CLIENT_ID` / `*_OAUTH_CLIENT_SECRET` environment variables (keeping `*_CLIENT_SECRET` on `executor` only) or seal per-workspace OAuth apps directly in **Connected Apps**.
- Providers supporting Dynamic Client Registration (OAuth MCP) work out of the box without pre-registered client secrets.

---

## 5. Persistent Volumes & Encrypted Backups

| Docker Volume | Contents | Backup Priority |
| --- | --- | --- |
| `pg_data` | PostgreSQL 17 database (users, Spaces, policies, encrypted credentials, memories, skills, receipts) | **Critical** (back up encrypted daily) |
| `firewall_hf_cache` | Cached Hugging Face ONNX weights (`Horizon-Labs/prompt-injection-guard-small`) | Re-downloadable cache |
| `caddy_data` / `caddy_config` | Automatic TLS certificates (only when using `--profile tls`) | Re-issuable |

**Critical key backup note:** `encrypted_credentials` in PostgreSQL are wrapped with `GLASSGATE_ROOT_WRAPPING_KEY`. Back up `GLASSGATE_ROOT_WRAPPING_KEY` separately in an offline password manager or KMS—losing it makes stored workspace credentials unrecoverable. Never store `GLASSGATE_ROOT_WRAPPING_KEY` or `BACKUP_PASSPHRASE` alongside database dumps.

Use [`scripts/backup-restore.sh`](../../scripts/backup-restore.sh) (AES-256-CBC + PBKDF2 with 200,000 iterations):

```bash
# Encrypted backup
DATABASE_URL="postgresql://glassgate_owner:<pw>@127.0.0.1:5432/glassgate" \
BACKUP_PASSPHRASE="<strong-offsite-passphrase>" \
./scripts/backup-restore.sh backup /path/to/glassgate-backup.sql.enc

# Verify restore regularly into an isolated database
DATABASE_URL="postgresql://glassgate_owner:<pw>@127.0.0.1:5432/glassgate_restore_test" \
BACKUP_PASSPHRASE="<strong-offsite-passphrase>" \
./scripts/backup-restore.sh restore /path/to/glassgate-backup.sql.enc
```

---

## 6. Upgrades & Rollback Policy

1. **Take an encrypted database backup first** (`scripts/backup-restore.sh backup`).
2. Check [`CHANGELOG.md`](../../CHANGELOG.md) for any new environment variables or upgrade notes.
3. Pin the target tag in `.env` (`latest` for stable releases, an immutable version like `0.1.0`, `next` for pre-releases, `nightly` for daily builds, or `edge` for `main`) and pull + recreate:
   ```bash
   docker compose pull
   docker compose up -d          # add `--profile tls` if using built-in Caddy
   ```
   The `migrate` container runs forward-only SQL migrations (`packages/database/migrations/`) automatically before `executor`, `api`, and `worker` start.
4. **Rollback limitations:** SQL migrations are **forward-only** (no automatic `down` migrations). To roll back across a schema change, stop the app containers, restore your pre-upgrade encrypted PostgreSQL backup, and pin `GLASSGATE_IMAGE_TAG` to the previous release tag.

---

## 7. Optional Components & Telemetry

- **Semantic Firewall sidecar (`firewall`):** Runs purely on local CPU with zero external API calls. On older x86 CPUs without AVX-512 VNNI, set `GLASSGATE_ONNX_FILE=onnx/model.onnx` (FP32).
- **Optional external System One providers:** Cloudflare Workers AI (`CLOUDFLARE_ACCOUNT_ID`, `CLOUDFLARE_AI_TOKEN`) and TypeSafe (`TYPESAFE_API_KEY`) are **disabled unless configured**.
- **Optional iPhone push notifications (Push Relay or Direct APNs):** Self-hosted servers start with iPhone push **off** by default. To get lock-screen Face ID alerts on the official App Store iPhone app with zero `.p8` key setup, click **Enable iPhone Push** in **Web Cockpit → Settings → General → iPhone Push Notifications** (or right after pairing your iPhone) to connect to the stateless open-source Glassgate Push Relay (`https://push.glassgate.org`) via Ed25519 Proof-of-Possession. For a self-built iPhone app under your own Apple Developer team, choose **Direct APNs** and set `APNS_KEY_ID`, `APNS_TEAM_ID`, `APNS_BUNDLE_ID` (on `api` and `worker`) and `APNS_PRIVATE_KEY` or `APNS_PRIVATE_KEY_PATH` (on `worker` only). See [Environment Variables → APNs & Push Relay](../reference/environment-variables.md#apple-push-notification-service--apns--push-relay-optional).
- **Telemetry (Opt-Out via Env):** Glassgate emits strictly metadata-only, non-sensitive aggregate usage events (feature counts, provider/client enums, latency, and policy/firewall outcomes — **never** secrets, PII, emails, URLs, prompts, memory contents, or Space names, with `$process_person_profile: false` and `$geoip_disable: true`). Set `GLASSGATE_TELEMETRY=false` (or `DO_NOT_TRACK=1`) to disable telemetry completely across all services and connected companions.

---

## 8. AGPL-3.0 Source Offer Compliance

If you deploy a **modified** network-accessible version of Glassgate, AGPL-3.0 Section 13 requires prominently offering Corresponding Source to users interacting with your instance. Set `GLASSGATE_SOURCE_URL` to the public URL of your modified source repository or release archive. The Web Cockpit renders this link in **Settings -> About & Open-Source Notices**. See [`LICENSING.md`](../../LICENSING.md).
