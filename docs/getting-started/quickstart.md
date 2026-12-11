# Quickstart

This guide takes you from a fresh checkout to a running local Glassgate control plane, first cockpit login, first AI client connection, and first mediated MCP tool call.

## Prerequisites

| Dependency | Minimum Version | Required For |
| --- | --- | --- |
| **Node.js** | `>= 22.0.0` | API, Executor, Worker, Web Cockpit |
| **pnpm** | `>= 9.15.0` | Monorepo install & scripts |
| **PostgreSQL** | `17+` (local or Docker) | Control-plane store (`FORCE RLS`) |
| **Python 3** | `>= 3.11` (optional) | Local CPU ONNX firewall sidecar (`apps/firewall`) |

Supported development platforms: **macOS** (Apple Silicon / Intel) and **Linux** (x86_64 / arm64). Windows is supported via WSL2 + Docker.

---

## Option A: One-Command Docker Compose (Prebuilt GHCR Images)

Fastest path—runs PostgreSQL, migrations, API, Isolated Executor, Outbox Worker, Web Cockpit, and the local ONNX Firewall sidecar with **zero git clone and zero compilation**:

```bash
curl -fsSL https://raw.githubusercontent.com/glassgatehq/glassgate/main/scripts/install.sh | bash
```

Or if you prefer running Docker Compose manually inside a cloned checkout:

```bash
git clone https://github.com/glassgatehq/glassgate.git
cd glassgate
bash scripts/init-env.sh
docker compose up -d
```

`install.sh` / `init-env.sh` creates `.env` (`chmod 600`) with freshly generated secrets for `POSTGRES_PASSWORD`, `GLASSGATE_ROOT_WRAPPING_KEY`, and `GLASSGATE_EXECUTOR_AUTH_TOKEN`. `compose.yaml` pulls prebuilt multi-arch (`amd64`/`arm64`) images from GHCR directly.

Wait until `migrate` completes and `api` reports healthy (`GET http://localhost:4000/readyz`), then open `http://localhost:3000` and sign up with a passkey.

> **Prefer building images locally from source?** Run `make docker-build` (or `docker compose -f compose.yaml -f compose.build.yaml up -d --build`).

Compose publishes `web` and `api` on `127.0.0.1` only. If port 3000 or 4000 is already taken, set `GLASSGATE_WEB_HOST_PORT` / `GLASSGATE_API_HOST_PORT` and point `GLASSGATE_WEB_ORIGIN` / `GLASSGATE_PUBLIC_URL` at the new ports.

The containers run with `NODE_ENV=production`, so `GLASSGATE_DEV_AUTH` has no effect here. The development sign-in is only available in Option B.

> **Note:** On first boot, the `firewall` container runs the Apache-2.0 `Horizon-Labs/prompt-injection-guard-small` ONNX model (~140 MB, pre-cached in the GHCR image) purely on CPU. To skip the optional ONNX sidecar locally, run `docker compose up -d postgres migrate api worker executor web`.

---

## Option B: Native Local Development (Fastest Code Iteration)

### 1. Clone and install

```bash
git clone https://github.com/glassgatehq/glassgate.git
cd glassgate
cp .env.example .env
pnpm install
```

### 2. Prepare PostgreSQL and run migrations

Ensure PostgreSQL 17+ is running locally (or start only Postgres via `docker compose up -d postgres`), create a database (for example, `glassgate_dev`), and export your local environment:

```bash
createdb glassgate_dev  # skip if already created

export DATABASE_URL="postgresql://postgres:postgres@localhost:5432/glassgate_dev"
export GLASSGATE_ROOT_WRAPPING_KEY="$(openssl rand -hex 32)"
export GLASSGATE_DEV_AUTH=true

pnpm db:migrate
pnpm db:seed
```

`pnpm db:seed` creates a synthetic demo account (`founder@glassgate.local`), a default plane (`Personal Alpha`), starter Memory Vaults (`General` and `Work`), starter Security Profiles (`View Only`, `Ask First`, and `Sandbox (No Memory)`), and a synthetic sample connection.

### 3. Start the services

```bash
pnpm dev
```

This starts:
- **Web Cockpit:** `http://localhost:3000`
- **Control API & MCP Gateway:** `http://localhost:4000` (`GET /readyz`)
- **Isolated Executor:** `http://127.0.0.1:4002` (`GET /healthz`)
- **Outbox Worker:** background sweeper & opaque APNs dispatcher

Optional: start the local CPU ONNX firewall sidecar in another terminal:

```bash
python3 -m pip install -r apps/firewall/requirements.txt
pnpm dev:firewall
```

---

## 4. First Login

1. Open `http://localhost:3000` in your browser.
2. Sign up with a **WebAuthn Passkey** (supported natively on `localhost`), or—when `GLASSGATE_DEV_AUTH=true` on loopback—use the local development sign-in option with `founder@glassgate.local`.
3. Confirm you land on **Overview** (`/overview`) showing your gateway topology (`Connected Apps ↔ Agents ↔ Memory Vaults`), pending approvals, and activity feed.

---

## 5. Connect Your First AI Client & Run Your First Mediated Tool Call

1. In the Web Cockpit, open **Agents** (`/agents`) and register a client (for example, **OpenCode**, **Claude**, **Cursor**, or **Codex CLI**) assigned to the **Ask First (Safe Default)** Security Profile.
2. Copy the generated MCP endpoint and client snippet (or point any OAuth 2.1 MCP client directly to `http://localhost:4000/mcp` to complete the `/oauth/consent` flow).
3. In your AI client, invoke `glassgate_context` (or `search_capabilities`):
   - **Read operations** allowed by the profile execute immediately and appear in **Activity Log** (`/activity`) as metadata-first receipts.
   - **Write operations** (such as a mutating connected-app tool or MCP write) pause and return `{ "status": "approval_required", "requestId": "...", "approvalId": "..." }`.
4. Open **Approvals** (`/approvals`) in the Web Cockpit (or your paired iOS Companion), review **Trusted Verified Facts** separately from **Agent-Reported Reason (Unverified)**, and click **Approve**.
5. Ask the AI client to call `approval_status({ requestId })`—Glassgate consumes the single-use grant inside `apps/executor` and returns the redacted execution result.

---

## Next Steps

- Understand how Profiles, the Tool Firewall (`Private` vs `Outside`), and Approvals interact: [`docs/getting-started/permissions-and-firewall.md`](./permissions-and-firewall.md)
- Deploy to production with TLS and encrypted backups: [`docs/self-hosting/deployment.md`](../self-hosting/deployment.md)
- Connect external MCP servers and OAuth apps: [`docs/integrations/mcp-clients-and-connectors.md`](../integrations/mcp-clients-and-connectors.md)
- Review every security boundary before exposing to the internet: [`SECURITY.md`](../../SECURITY.md) and [`THREAT_MODEL.md`](../../THREAT_MODEL.md)
