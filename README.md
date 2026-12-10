<p align="center">
  <img src="./apps/web/src/app/icon.svg" alt="Glassgate logo" width="72" height="72" />
</p>

<h1 align="center">Glassgate</h1>

<p align="center">
  <strong>Your apps and memory in one place. Clear rules for every AI.</strong>
</p>

<p align="center">
  Connect your apps once, give each AI its own profile and rules, share portable memory and skills across every assistant, filter hidden threats, and approve sensitive actions first — 100% open source and self-hostable.
</p>

<p align="center">
  <a href="https://github.com/glassgatehq/glassgate/actions/workflows/ci.yml">
    <img src="https://github.com/glassgatehq/glassgate/actions/workflows/ci.yml/badge.svg" alt="CI" />
  </a>
  <a href="./LICENSE">
    <img src="https://img.shields.io/badge/license-AGPL--3.0--only-blue.svg" alt="License: AGPL-3.0-only" />
  </a>
  <a href="https://modelcontextprotocol.io">
    <img src="https://img.shields.io/badge/MCP-Streamable%20HTTP-orange.svg" alt="MCP Streamable HTTP" />
  </a>
  <a href="./SECURITY.md">
    <img src="https://img.shields.io/badge/security-default--deny-green.svg" alt="Security: Default Deny" />
  </a>
</p>

<p align="center">
  <a href="https://glassgate.org">Website</a> ·
  <a href="#see-it-in-action">See It in Action</a> ·
  <a href="#quickstart">Quickstart</a> ·
  <a href="#supported-ai-clients">Supported AI Clients</a> ·
  <a href="#architecture-overview">Architecture</a> ·
  <a href="./SECURITY.md">Security</a> ·
  <a href="#documentation-index">Docs</a>
</p>

> **Status:** `v0.1.0` — Working self-hostable alpha. 100% open source under `AGPL-3.0-only`. Not yet independently security-audited for public multi-tenant SaaS. See [`SECURITY.md`](./SECURITY.md) and [`THREAT_MODEL.md`](./THREAT_MODEL.md) for verified controls and honest boundaries.

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="./docs/assets/screenshots/cockpit-overview-dark.png" />
    <source media="(prefers-color-scheme: light)" srcset="./docs/assets/screenshots/cockpit-overview-light.png" />
    <img src="./docs/assets/screenshots/cockpit-overview-light.png" alt="Glassgate Web Cockpit — Live Map connecting AI agents to apps, Memory Vaults, and Skills" width="920" />
  </picture>
  <br />
  <sub><em>One live control plane connecting any personal AI or coding agent (ChatGPT, Claude, OpenCode, Cursor, Grok, Gemini, custom bots, and more) to your apps, Memory Vaults, and Skills — with one-click Pause all AI.</em></sub>
</p>

---

## The Problem: Every New AI Starts as a Stranger

Most people no longer rely on a single AI assistant. You might chat with **ChatGPT**, **Claude**, or **Grok**, code with **Cursor**, **OpenCode**, or **Codex**, and try a brand-new personal AI or autonomous bot next week.

Today, every assistant expects you to rebuild your digital life from scratch:
- **Fragmented credentials:** You copy API keys into multiple config files or re-authenticate OAuth connectors in every tool, losing track of which assistant can read your email, push code, or mutate production data.
- **Trapped black-box memory:** Each assistant locks context inside an opaque vendor silo. You rarely know what it remembered, what it retrieved, or how to take your facts with you when you switch.
- **Silent, all-or-nothing authority:** You are stuck between keeping AI disconnected so it can barely help, or granting broad background permissions and praying that an indirect prompt injection in an email or web page never acts against your interests.

**The AI you use will change. Your digital life shouldn't have to.**

---

## What Glassgate Does

Glassgate is **not another AI app** — and it is **not just a tool gateway**.

It is one transparent place you own for your apps, memory, skills, and permissions across every AI you use: connect your apps once, give each AI its own profile and rules, share Memory Vaults and skills across assistants, keep spaces separate, filter hidden threats, and approve sensitive actions before they happen.

<p align="center">
  <img src="./docs/assets/how-it-works-sketch.jpg" alt="Glassgate Overview — Your AI tools on the left, glassgate in the middle, your apps, keys, notes, and memory on the right" width="720" />
</p>

> 🔒 **Zero Chat Proxying Guarantee:** Glassgate is **not a model proxy**. Ordinary conversation prompts stay directly between you and your AI provider (Anthropic, OpenAI, etc.). Glassgate only receives explicit MCP tool calls and memory operations routed through its boundary.

### Core Capabilities

1. **Connect once, switch AI freely:** Wire your accounts, apps, and MCP servers into Glassgate once. Connect any personal AI, chat assistant, coding agent, or custom bot (ChatGPT, Claude, Grok, Cursor, OpenCode, Codex, Gemini, and any MCP-compatible client) in seconds.
2. **Human authority on sensitive actions:** Routine, scoped reads execute immediately according to policy. Consequential writes (merging pull requests, modifying databases, sending emails) pause for explicit cryptographic approval from your iPhone (Face ID P-256), Mac menu bar (Touch ID P-256), or Web Cockpit.
3. **Isolated credential execution:** Upstream API tokens and OAuth client secrets are envelope-encrypted (`AES-256-GCM`). Only the isolated `apps/executor` process unwraps them into host-pinned `SecretHandle` wrappers. The control plane API (`apps/api`) and Web Cockpit (`apps/web`) **never hold master wrapping keys or raw credential plaintext**.
4. **Semantic & Content Tool Firewall:** Defense-in-depth protection featuring Layer 0 Unicode/ANSI normalization, HTML hidden-text stripping, deterministic DLP/PII redaction, metadata-only session taint tracking, endpoint-verified app boundaries, and an optional zero-GPU local CPU ONNX sidecar.
5. **Portable Memory Vaults & Rules:** Keep facts organized into discrete, server-enforced **Memory Vaults** (`General`, `Work`, `Personal`). Route each AI client's access (`read`, `propose`, `write`, or `stateless`) and export your memory anytime in open `JSON` and `Markdown`.
6. **Multi-Space Row-Level Security:** PostgreSQL 17+ enforces tenant isolation with `FORCE ROW LEVEL SECURITY`, compound workspace foreign keys, and non-bypassing database roles (`glassgate_app`, `glassgate_executor`, `glassgate_worker`).
7. **Instant emergency lockdown:** Bump the monotonic `security_epoch` in one click to invalidate every active lease and execution grant globally and fail closed across all workspaces.

---

## See It in Action

<table>
  <tr>
    <td width="50%" valign="top">
      <img src="./docs/assets/screenshots/oauth-consent.png" alt="Connecting OpenCode to Glassgate and choosing a Security Profile" width="100%" />
      <br />
      <strong>Connect any personal AI or coding agent</strong><br />
      <sub>Connect ChatGPT, Claude, Grok, OpenCode, Cursor, custom bots, or any MCP client in one click — pick a starter profile or your own custom profile.</sub>
    </td>
    <td width="50%" valign="top">
      <img src="./docs/assets/screenshots/profile-rules.png" alt="Custom Security Profile editor showing per-app permissions and assigned AI agents" width="100%" />
      <br />
      <strong>Create custom profiles for each AI</strong><br />
      <sub>Build as many custom profiles as you need — mix <code>Read</code>, <code>Ask writes</code>, <code>Ask all</code>, or <code>Allow</code> per app, choose which Memory Vaults each AI can see, and update rules live across assigned agents.</sub>
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <img src="./docs/assets/screenshots/approvals.png" alt="Web Cockpit Approvals queue separating verified operation facts from unverified agent notes" width="100%" />
      <br />
      <strong>Clear approvals before sensitive changes</strong><br />
      <sub>Routine reads run smoothly while sensitive actions pause for your review — showing verified details separately from the AI's own note.</sub>
    </td>
    <td width="50%" valign="top">
      <p align="center">
        <img src="./docs/assets/screenshots/macos-quick-approval.png" alt="macOS floating Quick Approval popup for a pending GitHub PR merge" width="59%" />
        &nbsp;
        <img src="./docs/assets/screenshots/ios-approvals.png" alt="iOS Companion Approvals inbox with Face ID approve button" width="35%" />
      </p>
      <strong>Approve from your Mac or iPhone (Face ID)</strong><br />
      <sub>Native Mac menu bar and iPhone companion apps (<em>Experimental</em>) pop up pending actions outside the browser so you can approve or decline in one tap.</sub>
    </td>
  </tr>
</table>

<details>
<summary><b>More screenshots: Tool Firewall &amp; Zero-Data-Retention Activity Log</b></summary>
<br />
<table>
  <tr>
    <td width="50%" valign="top">
      <img src="./docs/assets/screenshots/firewall.png" alt="Glassgate Semantic and Content Tool Firewall controls" width="100%" />
      <br />
      <strong>Tool Firewall</strong><br />
      <sub>Stop hidden prompt tricks, hide leaked passwords and API keys before your AI sees them, and catch tampered app tools.</sub>
    </td>
    <td width="50%" valign="top">
      <img src="./docs/assets/screenshots/activity-log.png" alt="Zero-Data-Retention Activity Log with technical details expanded" width="100%" />
      <br />
      <strong>Zero-Data-Retention Activity Log</strong><br />
      <sub>See every app call, profile, firewall check, and timing in one place — without storing your raw prompts or tool data.</sub>
    </td>
  </tr>
</table>
</details>

---

## Quickstart

Prerequisites: **Docker** (for Option A) or **Node.js >= 22**, **pnpm >= 9.15**, and **PostgreSQL 17+** (for Option B).

### Option A: One-Command Self-Host (Docker + Prebuilt GHCR Images)

No `git clone`, no Node.js, and no local build required—pulls multi-architecture (`amd64` / `arm64`) images directly from GitHub Container Registry:

```bash
# Local (opens on http://localhost:3000):
curl -fsSL https://raw.githubusercontent.com/glassgatehq/glassgate/main/scripts/install.sh | bash

# Production VPS with automatic Let's Encrypt HTTPS on 1 domain:
curl -fsSL https://raw.githubusercontent.com/glassgatehq/glassgate/main/scripts/install.sh | bash -s -- \
  --domain glassgate.example.com --email you@example.com
```

Or clone and run Docker Compose directly (pulls GHCR images by default):

```bash
git clone https://github.com/glassgatehq/glassgate.git && cd glassgate
bash scripts/init-env.sh
docker compose up -d
```

Open `http://localhost:3000` (or `https://glassgate.example.com`) to register your account via WebAuthn Passkey. The Control API & MCP Gateway is live at `http://localhost:4000/mcp` (or `https://glassgate.example.com/mcp` on a single domain).

> **Building containers from local source?** Run `make docker-build` (`docker compose -f compose.yaml -f compose.build.yaml up -d --build`).
>
> **Private network (Tailscale) or custom reverse proxy / orchestrator?** See [`docs/self-hosting/deployment.md`](./docs/self-hosting/deployment.md) for the container image catalog, Tailscale Serve setup, and reverse-proxy routing rules.

### Option B: Local Hot-Reload Development (Fastest Code Iteration)

```bash
git clone https://github.com/glassgatehq/glassgate.git
cd glassgate
pnpm install

# Start Docker PostgreSQL, run migrations, and launch all TypeScript services with hot reload:
make dev

# Optional (in another terminal): seed the synthetic demo workspace (founder@glassgate.local):
make db-seed
```

Default local dev endpoints (`make dev`):
- **Web Cockpit:** `http://localhost:3100`
- **Control API & MCP Gateway:** `http://localhost:4100` (`/readyz`, `/mcp`)
- **Isolated Executor:** `http://127.0.0.1:4002` (`GET /healthz`)
- **Outbox Worker:** Background job sweeper & retention processor

Verify the repository locally:

```bash
make check          # Typecheck, unit tests, docs link check, repo hygiene
make test-security  # Mandatory PostgreSQL RLS & security regression suite
```

See [`docs/getting-started/quickstart.md`](./docs/getting-started/quickstart.md) for the end-to-end first-time walkthrough.

<details>
<summary><b>All Makefile developer commands</b></summary>

```bash
make help             # View all available targets and active configuration

# Local development
make dev              # Run full hot-reload stack in foreground
make dev-up           # Run dev stack in background (.glassgate/dev/)
make dev-down         # Stop background dev stack
make dev-status       # Inspect service status, endpoints, and PIDs
make dev-logs         # Tail background logs

# Database
make db-migrate       # Apply PostgreSQL SQL migrations & role permissions
make db-seed          # Seed synthetic demo account and sample connections
make db-psql          # Open interactive psql shell on dev database

# Docker Compose
make init-env         # Generate .env from .env.example with random secrets
make docker-up        # Pull prebuilt GHCR images and start Compose stack
make prod-up          # Start production stack with automatic Caddy HTTPS (--profile tls)
make docker-build     # Build containers from local source and start stack
make docker-down      # Stop Docker Compose containers
make docker-logs      # Tail container logs

# Verification & Build
make check            # Run standard checks: typecheck, test, check-docs, check-hygiene
make test-security    # Run PostgreSQL RLS security regression suite
make test-integration # Run full API/MCP/OAuth/firewall integration suite
make clean            # Clean dev logs and temporary PID files
```

</details>

---

## Supported AI Clients

Glassgate works with **any personal AI assistant, coding agent, or custom bot** that supports standard Streamable HTTP MCP (with OAuth or bearer tokens), including:

| AI Client | Connection Mode | How It Connects |
| --- | --- | --- |
| **ChatGPT** | OAuth MCP | Standard OAuth flow via Dynamic Client Registration |
| **Claude** (Desktop / Code / Web) | Streamable HTTP MCP | OAuth or bearer token in `claude_desktop_config.json` |
| **OpenCode** | Streamable HTTP MCP | Standard MCP remote configuration with OAuth |
| **Cursor** | Streamable HTTP MCP | Cursor Features ➔ MCP Servers |
| **Codex CLI** | Streamable HTTP MCP | Configured in `codex` provider settings |
| **VS Code** | Streamable HTTP MCP | VS Code MCP extension or settings |
| **Grok / Gemini / Muse / JetBrains** | Streamable HTTP MCP | Direct or router MCP connection |
| **Any MCP Client, Bot, or Custom Script** | MCP or REST + SSE | Connect via OAuth, bearer token, or `@glassgate/sdk` |

See [`docs/integrations/mcp-clients-and-connectors.md`](./docs/integrations/mcp-clients-and-connectors.md) for step-by-step setup snippets.

---

## Capabilities & Maturity

| Capability | Status | Notes |
| --- | --- | --- |
| **Streamable HTTP `/mcp` Gateway** | **Shipped** | Router mode (`?toolMode=router`) and direct mode (`?toolMode=direct`), OAuth 2.1 + PKCE + DCR |
| **Spaces & PostgreSQL `FORCE RLS`** | **Shipped** | Compound workspace foreign keys, transaction-local `SET LOCAL app.workspace_id`, `NOBYPASSRLS` roles |
| **Deterministic Policy Engine & Profiles** | **Shipped** | Default deny, `Off / View only / Ask first / Allow all`, live multi-agent profile synchronization |
| **Isolated Executor & `SecretHandle`** | **Shipped** | `apps/api` never receives `GLASSGATE_ROOT_WRAPPING_KEY` or secret ciphertext; SSRF and host pinning |
| **Durable Approvals & Emergency Lockdown** | **Shipped** | RFC 8785 canonical digests, P-256 proofs, single-use SQL CAS grants, monotonic `security_epoch` |
| **Semantic & Content Tool Firewall** | **Shipped** | Layer 0 normalizer, HTML hidden-text stripping, DLP/PII scanner, taint ledger, verified app boundaries, optional CPU ONNX sidecar |
| **Memory Vaults & Inert `SKILL.md` Skills** | **Shipped** | First-class `memory_vaults` with per-profile routing (`read`/`propose`/`write`/`none`), Stateless Mode, JSON/Markdown export |
| **Identity & Authentication** | **Shipped** | WebAuthn passkeys, Google OIDC sign-in with account linking, backup recovery codes |
| **Metadata-First Activity Receipts** | **Shipped** | Zero-data-retention default, live SSE event feed, automatic retention sweeper in `apps/worker` |
| **Native SwiftUI iOS & macOS Companions** | **Experimental** | Biometric P-256 proofs, SPKI TLS pinning, opaque APNs push, QR pairing (`apps/ios`, `apps/macos`) |
| **Optional System One NL Firewall Scoring** | **Experimental** | Opt-in BYOK keys sealed in `apps/executor`; off by default |
| **A2A Protocol Routing & Sandbox Runners** | **Planned** | Tracked in [`ROADMAP.md`](./ROADMAP.md) |

---

## Architecture Overview

```mermaid
flowchart LR
  subgraph Clients["AI Clients & Interfaces"]
    AI["Any Personal AI, Coding Agent, or Bot\n(ChatGPT, Claude, OpenCode, Cursor, Grok, MCP)"]
    Web["Web Cockpit\n(apps/web · Next.js 16)"]
    iOS["iOS Companion\n(apps/ios · SwiftUI)"]
    Mac["macOS Menu Bar\n(apps/macos · SwiftUI)"]
  end

  subgraph ControlPlane["Glassgate Control Plane"]
    API["Control API & MCP Gateway\n(apps/api · Fastify)"]
    DB[("PostgreSQL 17+\nFORCE RLS + Outbox")]
    FW["Firewall Sidecar\n(apps/firewall · ONNX)"]
    EX["Isolated Executor\n(apps/executor)\nRoot Key + SSRF Guard"]
    WK["Outbox Worker\n(apps/worker)\nOpaque APNs + Retention"]
  end

  subgraph Upstream["Upstream Services"]
    UP["Connected Apps &\nRemote MCP Servers"]
  end

  AI -->|"OAuth 2.1 + PKCE\nStreamable HTTP /mcp"| API
  Web -->|"WebAuthn / OIDC + SSE"| API
  iOS -->|"P-256 Biometric Proofs"| API
  Mac -->|"P-256 Biometric Proofs + SSE"| API

  API -->|"glassgate_app role"| DB
  API -->|"internal_mesh HTTP"| FW
  API -->|"internal_mesh HTTP"| EX
  DB -->|"glassgate_worker role"| WK
  EX -->|"glassgate_executor role"| DB
  EX -->|"HTTPS + Host-Pinned SecretHandle"| UP
```

For complete technical specifications, component responsibilities, trust boundaries, and request lifecycles, read [`ARCHITECTURE.md`](./ARCHITECTURE.md) and [`THREAT_MODEL.md`](./THREAT_MODEL.md).

---

## Self-Hosting & Privacy

Glassgate is built from the ground up for self-hosting.
- **100% Free & Open Source:** Licensed under `AGPL-3.0-only` ([`LICENSE`](./LICENSE)). Deploy on your laptop, homelab, VPS, or cloud cluster without mandatory commercial subscriptions.
- **No Hidden Phone-Home:** Anonymous usage telemetry is strictly metadata-only, contains no user data, payloads, or secrets, and can be disabled completely by setting `GLASSGATE_TELEMETRY=false` or `DO_NOT_TRACK=1`.
- **Zero-Data-Retention Default:** Activity receipts record execution metadata (tool name, timestamp, duration, policy decision), not raw prompt inputs or tool payloads.

See [`docs/self-hosting/deployment.md`](./docs/self-hosting/deployment.md) for production deployment options (Docker Compose, automatic HTTPS, Tailscale private access, bring-your-own reverse proxy, and container orchestration).

---

## Documentation Index

- **Product & Vision:** [`VISION.md`](./VISION.md) · [`PRINCIPLES.md`](./PRINCIPLES.md) · [`ROADMAP.md`](./ROADMAP.md) · [`docs/PRODUCT-FEATURE-MAP.md`](./docs/PRODUCT-FEATURE-MAP.md)
- **Getting Started:** [`docs/getting-started/quickstart.md`](./docs/getting-started/quickstart.md)
- **Integrations & MCP Clients:** [`docs/integrations/mcp-clients-and-connectors.md`](./docs/integrations/mcp-clients-and-connectors.md)
- **Self-Hosting & Operations:** [`docs/self-hosting/deployment.md`](./docs/self-hosting/deployment.md) · [`docs/reference/environment-variables.md`](./docs/reference/environment-variables.md)
- **Architecture:** [`ARCHITECTURE.md`](./ARCHITECTURE.md) · [`docs/architecture/README.md`](./docs/architecture/README.md)
- **Security & Privacy:** [`SECURITY.md`](./SECURITY.md) · [`THREAT_MODEL.md`](./THREAT_MODEL.md) · [`PRIVACY.md`](./PRIVACY.md) · [`docs/security/README.md`](./docs/security/README.md)
- **Development & Contributing:** [`CONTRIBUTING.md`](./CONTRIBUTING.md) · [`docs/development/testing-and-workflows.md`](./docs/development/testing-and-workflows.md) · [`docs/development/releasing.md`](./docs/development/releasing.md) · [`AGENTS.md`](./AGENTS.md)

---

## Frequently Asked Questions

<details>
<summary><b>Does Glassgate proxy my ordinary AI chats?</b></summary>

No. Ordinary conversations between you and Claude, ChatGPT, Codex, OpenCode, or Cursor stay directly with those providers. Glassgate only receives explicit MCP tool calls and memory operations routed through its mediation boundary.
</details>

<details>
<summary><b>Do AI models ever see my passwords or API keys?</b></summary>

No. Credentials are envelope-encrypted in PostgreSQL and unwrapped only inside the isolated `apps/executor` process using `GLASSGATE_ROOT_WRAPPING_KEY`, which `apps/api` and `apps/web` never receive. Decrypted values are wrapped in non-serializable, host-pinned `SecretHandle` objects and redacted from outputs and logs.
</details>

<details>
<summary><b>Can I self-host Glassgate completely for free without a cloud account?</b></summary>

Yes. Everything in this repository is `AGPL-3.0-only` and runs self-hosted via Docker Compose (`compose.yaml`) and PostgreSQL with zero mandatory proprietary cloud services. Anonymous usage telemetry contains no PII, secrets, or payloads and can be disabled with `GLASSGATE_TELEMETRY=false` or `DO_NOT_TRACK=1`.
</details>

<details>
<summary><b>Can the Semantic Tool Firewall stop 100% of prompt injections?</b></summary>

No—and you should distrust any tool that claims 100% immunity. Glassgate layers deterministic default-deny policies, Unicode/HTML normalization, secret/PII redaction, metadata-only taint escalation (forcing human approval when a session tries to write after reading untrusted external content), endpoint-verified app boundaries, and an optional local CPU ONNX classifier (`apps/firewall`). Treat the firewall as defense-in-depth alongside least-privilege Profiles and human approvals, not a magic shield. See [`THREAT_MODEL.md`](./THREAT_MODEL.md).
</details>

<details>
<summary><b>Can I use Glassgate commercially? What does AGPL-3.0-only mean?</b></summary>

Yes—personal use, internal company use, and commercial self-hosting are all permitted. Under AGPL-3.0 Section 13, if you deploy a **modified** version accessible to users over a network, you must prominently offer those users the Corresponding Source of your modified version under `AGPL-3.0-only` (configurable via `GLASSGATE_SOURCE_URL`). See [`LICENSING.md`](./LICENSING.md).
</details>

<details>
<summary><b>Is Glassgate production-ready for public multi-tenant SaaS?</b></summary>

Glassgate `v0.1.x` is a working self-hostable alpha with automated security regression tests (`pnpm test:security`), including PostgreSQL `FORCE ROW LEVEL SECURITY`. However, it has **not yet undergone an independent third-party penetration test or compliance audit**. Review [`SECURITY.md`](./SECURITY.md) and [`THREAT_MODEL.md`](./THREAT_MODEL.md) before exposing an instance to untrusted public users.
</details>

---

## Community & Security

- **Questions & Discussions:** [`SUPPORT.md`](./SUPPORT.md)
- **Contributing:** [`CONTRIBUTING.md`](./CONTRIBUTING.md) · [`CODE_OF_CONDUCT.md`](./CODE_OF_CONDUCT.md) · [`GOVERNANCE.md`](./GOVERNANCE.md)
- **Security Vulnerabilities:** Report privately via [`SECURITY.md`](./SECURITY.md) — never in public issues.

---

## Citation

If you use Glassgate in your project or research, you can cite it via [`CITATION.cff`](./CITATION.cff) or BibTeX:

```bibtex
@software{haug2026glassgate,
  author  = {Haug, Markus},
  title   = {Glassgate: Independent Open-Source Control Plane for AI Clients and Agents},
  year    = {2026},
  url     = {https://github.com/glassgatehq/glassgate},
  license = {AGPL-3.0-only}
}
```

---

## License

Glassgate is licensed under the **GNU Affero General Public License v3.0 only** ([`LICENSE`](./LICENSE)). Personal use, commercial use, and self-hosting are permitted; anyone running a modified network-accessible version must offer its Corresponding Source under `AGPL-3.0-only` (Section 13). Additional licensing details and third-party attributions are in [`LICENSING.md`](./LICENSING.md) and [`NOTICE`](./NOTICE).

---

<div align="center">

**Your AI. Your digital life. Your rules.**

<p>
  <a href="https://x.com/intent/follow?screen_name=glassgatehq">
    <img src="https://img.shields.io/badge/Follow_%40glassgatehq-000000?style=for-the-badge&logo=x&logoColor=white" alt="Follow @glassgatehq on X" />
  </a>
</p>

<sub>Built by <a href="https://x.com/intent/user?screen_name=markushaug_">@markushaug_</a> · Open source under <a href="./LICENSE">AGPL-3.0-only</a></sub>

</div>
