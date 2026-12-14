<div align="center">

<img src="./apps/web/src/app/icon.svg" alt="Glassgate logo" width="84" height="84" />

# Glassgate

<h4>Your apps and memory in one place. Clear rules for every AI.</h4>

<p>
  Connect your apps once, set per-AI rules and biometric approvals, share portable Memory Vaults and skills, and filter hidden threats — 100% open source and self-hostable.
</p>

<p>
  <a href="https://github.com/glassgatehq/glassgate/releases/latest"><img src="https://img.shields.io/github/v/release/glassgatehq/glassgate?style=flat&logo=github&color=6D28D9" alt="Latest release" /></a>
  <a href="https://github.com/glassgatehq/glassgate/actions/workflows/ci.yml"><img src="https://github.com/glassgatehq/glassgate/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
  <a href="https://modelcontextprotocol.io"><img src="https://img.shields.io/badge/MCP-Streamable%20HTTP-6D28D9?style=flat" alt="MCP Streamable HTTP" /></a>
  <a href="./LICENSE"><img src="https://img.shields.io/badge/license-AGPL--3.0--only-18181B?style=flat" alt="License: AGPL-3.0-only" /></a>
  <a href="https://x.com/glassgatehq"><img src="https://img.shields.io/badge/@glassgatehq-18181B?style=flat&logo=x&logoColor=white" alt="Follow @glassgatehq on X" /></a>
</p>

<br />

[**Website**](https://glassgate.org) &nbsp;&bull;&nbsp; [Quickstart](#install) &nbsp;&bull;&nbsp; [Features](#features) &nbsp;&bull;&nbsp; [Architecture](#architecture) &nbsp;&bull;&nbsp; [Documentation](#documentation) &nbsp;&bull;&nbsp; [Security](./SECURITY.md) &nbsp;&bull;&nbsp; [Releases](https://github.com/glassgatehq/glassgate/releases)

<br />

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="./docs/assets/screenshots/cockpit-overview-dark.png" />
  <source media="(prefers-color-scheme: light)" srcset="./docs/assets/screenshots/cockpit-overview-light.png" />
  <img src="./docs/assets/screenshots/cockpit-overview-light.png" alt="Glassgate Web Cockpit — Live Map connecting AI agents to apps, Memory Vaults, and Skills" width="100%" />
</picture>

</div>

<br />

> **Status:** `v0.5.2` — Self-hostable alpha (`AGPL-3.0-only`). Not yet independently security-audited for public multi-tenant SaaS. See [`SECURITY.md`](./SECURITY.md) and [`THREAT_MODEL.md`](./THREAT_MODEL.md).

## Why Glassgate

Every new AI assistant asks you to paste API keys again, rebuild context in another vendor silo, and accept all-or-nothing permissions. **The AI you use will change. Your digital life shouldn't have to.**

Glassgate is a self-hosted control plane for AI clients and agents — **not a model proxy**. Ordinary chats stay directly with your AI provider; Glassgate only mediates explicit MCP tool calls, shared memory, and signing requests. Upstream credentials stay sealed inside an isolated executor (`SecretHandle`) and are never exposed to the web UI, API gateway, or AI models.

## Features

### Connect once, govern every AI

Connect any AI assistant via standard **OAuth 2.1 + PKCE** (including Dynamic Client Registration and RFC 8252 loopback redirects) or a revocable per-agent Bearer token. Instead of deciphering raw OAuth scopes, pick a **Security Profile** right on the consent screen — or switch profiles anytime in one click.

<p align="center">
  <img src="./docs/assets/screenshots/oauth-consent.png" alt="Connecting OpenCode to Glassgate with OAuth 2.1 + PKCE and choosing a Security Profile" width="640" />
</p>

#### Works with the AI you already use

Glassgate supports both **Router mode** (progressive tool discovery to keep context windows small) and **Direct mode** across MCP `2024-10-07` through `2026-07-28`. See the [AI clients setup guide](./docs/integrations/mcp-clients-and-connectors.md).

<table>
  <tr valign="middle">
    <td width="33%" valign="middle" nowrap><picture><source media="(prefers-color-scheme: dark)" srcset="./docs/assets/readme/icons/chatgpt-dark.svg" /><img src="./docs/assets/readme/icons/chatgpt-light.svg" alt="ChatGPT" width="22" height="22" align="middle" /></picture> &nbsp; <b>ChatGPT</b></td>
    <td width="33%" valign="middle" nowrap><img src="./docs/assets/readme/icons/claude.svg" alt="Claude" width="22" height="22" align="middle" /> &nbsp; <b>Claude</b></td>
    <td width="33%" valign="middle" nowrap><picture><source media="(prefers-color-scheme: dark)" srcset="./docs/assets/readme/icons/opencode-dark.svg" /><img src="./docs/assets/readme/icons/opencode-light.svg" alt="OpenCode" width="22" height="22" align="middle" /></picture> &nbsp; <b>OpenCode</b></td>
  </tr>
  <tr valign="middle">
    <td valign="middle" nowrap><picture><source media="(prefers-color-scheme: dark)" srcset="./docs/assets/readme/icons/cursor-dark.svg" /><img src="./docs/assets/readme/icons/cursor-light.svg" alt="Cursor" width="22" height="22" align="middle" /></picture> &nbsp; <b>Cursor</b></td>
    <td valign="middle" nowrap><picture><source media="(prefers-color-scheme: dark)" srcset="./docs/assets/readme/icons/codex-dark.svg" /><img src="./docs/assets/readme/icons/codex-light.svg" alt="Codex CLI" width="22" height="22" align="middle" /></picture> &nbsp; <b>Codex CLI</b></td>
    <td valign="middle" nowrap><picture><source media="(prefers-color-scheme: dark)" srcset="./docs/assets/readme/icons/grok-dark.svg" /><img src="./docs/assets/readme/icons/grok-light.svg" alt="Grok" width="22" height="22" align="middle" /></picture> &nbsp; <b>Grok</b></td>
  </tr>
  <tr valign="middle">
    <td valign="middle" nowrap><img src="./docs/assets/readme/icons/gemini.svg" alt="Gemini" width="22" height="22" align="middle" /> &nbsp; <b>Gemini</b></td>
    <td valign="middle" nowrap><img src="./docs/assets/readme/icons/vscode.svg" alt="VS Code" width="22" height="22" align="middle" /> &nbsp; <b>VS Code</b></td>
    <td valign="middle" nowrap><picture><source media="(prefers-color-scheme: dark)" srcset="./docs/assets/readme/icons/jetbrains-dark.svg" /><img src="./docs/assets/readme/icons/jetbrains-light.svg" alt="JetBrains" width="22" height="22" align="middle" /></picture> &nbsp; <b>JetBrains</b></td>
  </tr>
  <tr valign="middle">
    <td valign="middle" nowrap><picture><source media="(prefers-color-scheme: dark)" srcset="./docs/assets/readme/icons/windsurf-dark.svg" /><img src="./docs/assets/readme/icons/windsurf-light.svg" alt="Windsurf" width="22" height="22" align="middle" /></picture> &nbsp; <b>Windsurf</b></td>
    <td valign="middle" nowrap><picture><source media="(prefers-color-scheme: dark)" srcset="./docs/assets/readme/icons/cline-dark.svg" /><img src="./docs/assets/readme/icons/cline-light.svg" alt="Cline" width="22" height="22" align="middle" /></picture> &nbsp; <b>Cline</b></td>
    <td valign="middle" nowrap><picture><source media="(prefers-color-scheme: dark)" srcset="./docs/assets/readme/icons/mcp-dark.svg" /><img src="./docs/assets/readme/icons/mcp-light.svg" alt="Any MCP Client" width="22" height="22" align="middle" /></picture> &nbsp; <b>Any MCP Client</b></td>
  </tr>
</table>

<sub>Plus <b>OpenClaw</b>, <b>Muse</b>, custom scripts, and programmatic multi-provider agents via <a href="./packages/sdk/README.md"><code>@glassgate/sdk</code></a>.</sub>

### Per-AI profiles & multi-account rules

Set deterministic default-deny rules per app, per account, and per tool (`Read`, `Ask writes`, `Ask all`, `Allow`), route each AI to specific Memory Vaults, and hit **Pause all AI** to immediately revoke execution across every connected session via a monotonic `security_epoch`.

<img src="./docs/assets/screenshots/profile-rules.png" alt="Security Profile editor showing per-app rules and assigned AI agents" width="100%" />

#### Connect your apps once

Wire OAuth apps, REST-virtualized connectors, or **any custom HTTPS MCP server** — including multiple accounts per app (e.g. personal Gmail alongside work Outlook) with independent profile grants.

<table>
  <tr valign="middle">
    <td width="33%" valign="middle" nowrap><picture><source media="(prefers-color-scheme: dark)" srcset="./docs/assets/readme/icons/github-dark.svg" /><img src="./docs/assets/readme/icons/github-light.svg" alt="GitHub" width="22" height="22" align="middle" /></picture> &nbsp; <b>GitHub</b></td>
    <td width="33%" valign="middle" nowrap><img src="./docs/assets/readme/icons/linear.svg" alt="Linear" width="22" height="22" align="middle" /> &nbsp; <b>Linear</b></td>
    <td width="33%" valign="middle" nowrap><picture><source media="(prefers-color-scheme: dark)" srcset="./docs/assets/readme/icons/notion-dark.svg" /><img src="./docs/assets/readme/icons/notion-light.svg" alt="Notion" width="22" height="22" align="middle" /></picture> &nbsp; <b>Notion</b></td>
  </tr>
  <tr valign="middle">
    <td valign="middle" nowrap><img src="./docs/assets/readme/icons/gmail.svg" alt="Gmail" width="22" height="22" align="middle" /> &nbsp; <b>Gmail</b></td>
    <td valign="middle" nowrap><img src="./docs/assets/readme/icons/google-calendar.svg" alt="Google Calendar" width="22" height="22" align="middle" /> &nbsp; <b>Google Calendar</b></td>
    <td valign="middle" nowrap><img src="./docs/assets/readme/icons/google-drive.svg" alt="Google Drive" width="22" height="22" align="middle" /> &nbsp; <b>Google Drive</b></td>
  </tr>
  <tr valign="middle">
    <td valign="middle" nowrap><img src="./docs/assets/readme/icons/outlook.svg" alt="Outlook" width="22" height="22" align="middle" /> &nbsp; <b>Outlook</b></td>
    <td valign="middle" nowrap><img src="./docs/assets/readme/icons/slack.svg" alt="Slack" width="22" height="22" align="middle" /> &nbsp; <b>Slack</b></td>
    <td valign="middle" nowrap><img src="./docs/assets/readme/icons/jira.svg" alt="Jira" width="22" height="22" align="middle" /> &nbsp; <b>Jira</b></td>
  </tr>
  <tr valign="middle">
    <td valign="middle" nowrap><img src="./docs/assets/readme/icons/supabase.svg" alt="Supabase" width="22" height="22" align="middle" /> &nbsp; <b>Supabase</b></td>
    <td valign="middle" nowrap><img src="./docs/assets/readme/icons/stripe.svg" alt="Stripe" width="22" height="22" align="middle" /> &nbsp; <b>Stripe</b></td>
    <td valign="middle" nowrap><img src="./docs/assets/readme/icons/cloudflare.svg" alt="Cloudflare" width="22" height="22" align="middle" /> &nbsp; <b>Cloudflare</b></td>
  </tr>
  <tr valign="middle">
    <td valign="middle" nowrap><picture><source media="(prefers-color-scheme: dark)" srcset="./docs/assets/readme/icons/posthog-dark.svg" /><img src="./docs/assets/readme/icons/posthog-light.svg" alt="PostHog" width="22" height="22" align="middle" /></picture> &nbsp; <b>PostHog</b></td>
    <td valign="middle" nowrap><picture><source media="(prefers-color-scheme: dark)" srcset="./docs/assets/readme/icons/sentry-dark.svg" /><img src="./docs/assets/readme/icons/sentry-light.svg" alt="Sentry" width="22" height="22" align="middle" /></picture> &nbsp; <b>Sentry</b></td>
    <td valign="middle" nowrap><img src="./docs/assets/readme/icons/figma.svg" alt="Figma" width="22" height="22" align="middle" /> &nbsp; <b>Figma</b></td>
  </tr>
  <tr valign="middle">
    <td valign="middle" nowrap><picture><source media="(prefers-color-scheme: dark)" srcset="./docs/assets/readme/icons/vercel-dark.svg" /><img src="./docs/assets/readme/icons/vercel-light.svg" alt="Vercel" width="22" height="22" align="middle" /></picture> &nbsp; <b>Vercel</b></td>
    <td valign="middle" nowrap><img src="./docs/assets/readme/icons/gitlab.svg" alt="GitLab" width="22" height="22" align="middle" /> &nbsp; <b>GitLab</b></td>
    <td valign="middle" nowrap><img src="./docs/assets/readme/icons/todoist.svg" alt="Todoist" width="22" height="22" align="middle" /> &nbsp; <b>Todoist</b></td>
  </tr>
</table>

<sub><b>75+ built-in connectors</b> in the <a href="./packages/integrations/src/catalog.ts">catalog</a> (Confluence, Dropbox, Miro, Asana, HubSpot, Datadog, Grafana, Railway, Neon, Resend, Zapier, Spotify, and more) — plus <b>any custom HTTPS MCP server</b>.</sub>

### Verified approvals before sensitive writes

Let scoped reads flow automatically while writes, sends, deletes, and access unlocks pause for human confirmation. Every approval card separates **verified operation facts** (app, account, tool, destination host, expiry) from the AI's own **unverified note**, cryptographically bound to the exact RFC 8785 canonical request digest with single-use SQL CAS grants.

<img src="./docs/assets/screenshots/approvals.png" alt="Web Cockpit Approvals queue separating verified operation facts from unverified agent notes" width="100%" />

### Approve from your Mac or iPhone *(Experimental)*

Review pending writes and memory suggestions without switching tabs. Native SwiftUI companions sign approval proofs with **Secure Enclave P-256 keys** (Touch ID / Face ID) and enforce TLS SPKI pinning.

- **Glassgate for Mac:** Floating Quick Approval popups over any app, live SSE updates, menu bar status, and built-in self-updater. Download the signed Universal `.dmg` from [GitHub Releases](https://github.com/glassgatehq/glassgate/releases).
- **Glassgate for iPhone:** Pair via QR code from **Devices**, approve with Face ID, review memory suggestions, or trigger emergency pause from anywhere. Install from the [App Store](https://apps.apple.com/us/app/glassgate-companion/id6843949859) and optionally enable 1-click opaque push alerts in **Settings → General**.

<table>
  <tr>
    <td width="64%" align="center" valign="middle">
      <img src="./docs/assets/screenshots/macos-quick-approval.png" alt="macOS floating Quick Approval popup for a pending GitHub PR merge" width="460" />
      <br />
      <sub><b>Glassgate for Mac</b> · Floating Quick Approval with Touch ID</sub>
    </td>
    <td width="36%" align="center" valign="middle">
      <img src="./docs/assets/screenshots/ios-approvals.png" alt="iOS Companion Approvals inbox with Face ID approve button" width="190" />
      <br />
      <sub><b>Glassgate for iPhone</b> · Face ID Approvals</sub>
    </td>
  </tr>
</table>

### Tool Firewall & zero-data-retention activity log

A strictly tighten-only **Semantic & Content Tool Firewall** screens every tool call and app reply before it reaches your AI or leaves your workspace — running locally on CPU with zero GPU required (`Horizon-Labs/prompt-injection-guard-small` ONNX sidecar + deterministic normalizers, plus optional BYOK AI review).

- **Hidden instructions & tool tampering:** Strips obfuscated/HTML hidden text, scores indirect prompt injections, and holds modified or suspicious MCP tool definitions for human review.
- **Secret/PII redaction & taint tracking:** Redacts leaked credentials from app outputs, blocks outbound calls carrying stored secrets, and escalates risky sends after reading untrusted external content.

<img src="./docs/assets/screenshots/firewall.png" alt="Glassgate Semantic and Content Tool Firewall controls" width="100%" />

Inspect every tool call, policy decision, firewall check, and approval in the **Zero-Data-Retention Activity Log** — metadata-only by default so raw email bodies, code diffs, and payloads are never stored in audit logs.

<img src="./docs/assets/screenshots/activity-log.png" alt="Zero-Data-Retention Activity Log with technical details expanded" width="100%" />

### Portable Memory Vaults v2 & inert Skills

Share long-term context and reusable playbooks across every AI assistant without locking your memory inside one model vendor.

- **Hybrid local retrieval:** Combines PostgreSQL FTS, `pgvector` `halfvec` HNSW, a bounded Knowledge Graph, and a local CPU ONNX inference sidecar (`apps/memory-inference`) for embeddings and cross-encoder reranking — with **Recall X-Ray**, bi-temporal validity, and superseded-fact warnings.
- **OWASP ASI06 memory defense:** Per-profile vault access (`read`, `propose`, `write`, `ask_read`, `none`), write-time taint quarantine, 1-click session poisoning quarantine, and **Stateless Mode**.
- **Zero lock-in:** Import memories from ChatGPT, Claude, Mem0, or Obsidian (`[[wikilinks]]`), export anytime to `JSON` or `Markdown`, and expose inert `SKILL.md` playbooks across MCP instructions, resources, and prompts.

### Cross-Agent Handoffs *(Beta)* & `@glassgate/sdk`

Let your AI assistants coordinate safely across vendors under explicit owner control.

- **Zero-trust handoffs:** Default-deny per-profile routing ("Who can talk to whom") with automatic cross-profile escalation approvals, live `GET /mcp` SSE push, automatic next-turn pickup for pull-only clients, and a grouped conversation view in **Handoffs**.
- **MCP Events & TypeScript SDK:** Dual-era MCP Events (`2025-11-25` + `2026-07-28`) with Standard Webhooks delivery and the draft zero-dependency [`@glassgate/sdk`](./packages/sdk/README.md) featuring adapters for OpenAI / xAI Grok, Anthropic, Google GenAI, and Vercel AI SDK.

## Install

### Self-Host with Docker (Recommended)

Pulls prebuilt `linux/amd64` and `linux/arm64` images from GHCR — no `git clone` or local build required:

```bash
# Local quickstart (Web Cockpit at http://localhost:3000, MCP at http://localhost:4000/mcp):
curl -fsSL https://raw.githubusercontent.com/glassgatehq/glassgate/main/scripts/install.sh | bash

# Production VPS with automatic Let's Encrypt HTTPS on one domain:
curl -fsSL https://raw.githubusercontent.com/glassgatehq/glassgate/main/scripts/install.sh | bash -s -- \
  --domain glassgate.example.com --email you@example.com
```

Open `http://localhost:3000` (or `https://glassgate.example.com`) to sign up with a passkey, connect your first app, and point any MCP client at `/mcp`. See [`docs/self-hosting/deployment.md`](./docs/self-hosting/deployment.md) for manual Docker Compose, zero-open-port **Cloudflare Tunnel** (`compose.tunnel.yaml`), Tailscale, Traefik, and encrypted backups.

### Set up with your coding agent

Point Claude Code, OpenCode, Cursor, or Codex CLI at [`docs/getting-started/quickstart.md`](./docs/getting-started/quickstart.md) or [`docs/self-hosting/deployment.md`](./docs/self-hosting/deployment.md) and ask it to walk through deploying Glassgate, generating `.env` (`0600`), and verifying `/readyz`. Signing in with your passkey and authorizing upstream OAuth apps still happens in your browser.

### Companion Apps

| Platform | Download | Details |
| :-- | :-- | :-- |
| **Web Cockpit** | Included with self-host | Passkeys & Google OIDC, Live Map, Profiles, Firewall, Memory Vaults, Handoffs |
| **macOS** (Apple Silicon & Intel) | [GitHub Releases (`macos-v*`)](https://github.com/glassgatehq/glassgate/releases) | Signed & notarized Universal `.dmg`, menu bar + Touch ID proofs *(Experimental)* |
| **iOS** (iPhone) | [App Store](https://apps.apple.com/us/app/glassgate-companion/id6843949859) | Face ID proofs, QR pairing, optional self-hosted opaque push relay *(Experimental)* |

### Local Development

Requires **Docker**, **Node.js >= 22**, and **pnpm >= 9.15**:

```bash
git clone https://github.com/glassgatehq/glassgate.git
cd glassgate
pnpm install
make dev          # Postgres, migrations & hot-reload stack (web :3100, api :4100)
```

Run `make db-seed` for a synthetic demo workspace, `make check` and `make test-security` to run the verification suites, or `make help` to list all targets.

## Architecture

```mermaid
flowchart LR
  subgraph Clients["AI Clients & Interfaces"]
    AI["AI Assistants, Coding Agents & SDKs\n(ChatGPT, Claude, OpenCode, Cursor, Grok, MCP)"]
    Web["Web Cockpit\n(apps/web · Next.js 16)"]
    Mac["macOS Menu Bar\n(apps/macos · SwiftUI)"]
    iOS["iOS Companion\n(apps/ios · SwiftUI)"]
  end

  subgraph ControlPlane["Glassgate Control Plane"]
    API["Control API & MCP Gateway\n(apps/api · Fastify)"]
    DB[("PostgreSQL 17+\nFORCE RLS · pgvector · Outbox")]
    FW["Firewall Sidecar\n(apps/firewall · ONNX)"]
    MEM["Memory Inference\n(apps/memory-inference · ONNX)"]
    EX["Isolated Executor\n(apps/executor)\nRoot Key + SSRF Guard"]
    WK["Outbox Worker\n(apps/worker)\nOpaque Push + Consolidation"]
  end

  subgraph Upstream["Upstream Services"]
    UP["Connected Apps &\nRemote MCP Servers"]
  end

  AI -->|"OAuth 2.1 + PKCE\nStreamable HTTP /mcp"| API
  Web -->|"WebAuthn / OIDC + SSE"| API
  Mac -->|"P-256 Biometric Proofs + SSE"| API
  iOS -->|"P-256 Biometric Proofs"| API

  API -->|"glassgate_app role"| DB
  API -->|"internal_mesh HTTP"| FW
  API -->|"internal_mesh HTTP"| MEM
  API -->|"internal_mesh HTTP"| EX
  DB -->|"glassgate_worker role"| WK
  WK -->|"internal_mesh HTTP"| MEM
  EX -->|"glassgate_executor role"| DB
  EX -->|"HTTPS + Host-Pinned SecretHandle"| UP
```

Privilege separation is enforced at both container and PostgreSQL ACL layers: `apps/api` and `apps/web` never receive `GLASSGATE_ROOT_WRAPPING_KEY` and cannot query encrypted credential tables. Read [`ARCHITECTURE.md`](./ARCHITECTURE.md) and [`THREAT_MODEL.md`](./THREAT_MODEL.md) for trust boundaries and request lifecycles, and [`ROADMAP.md`](./ROADMAP.md) for shipped vs. experimental vs. planned work.

## Documentation

| Document | Start here when you need |
| :-- | :-- |
| [`docs/getting-started/quickstart.md`](./docs/getting-started/quickstart.md) | First local run, passkey signup, and connecting your first AI client. |
| [`docs/getting-started/permissions-and-firewall.md`](./docs/getting-started/permissions-and-firewall.md) | Security Profiles, verified app boundaries, Tool Firewall, and approval flows. |
| [`docs/integrations/mcp-clients-and-connectors.md`](./docs/integrations/mcp-clients-and-connectors.md) | Router vs. Direct MCP modes, OAuth/Bearer setup, Skills, and custom MCP servers. |
| [`docs/self-hosting/deployment.md`](./docs/self-hosting/deployment.md) | Production Docker Compose, Caddy TLS, Cloudflare Tunnel, Tailscale, and backups. |
| [`docs/reference/environment-variables.md`](./docs/reference/environment-variables.md) | Complete reference for API, Executor, Worker, Web, Firewall, and Memory env vars. |
| [`ARCHITECTURE.md`](./ARCHITECTURE.md) | Service boundaries, `FORCE RLS`, `SecretHandle` isolation, and approval digests. |
| [`SECURITY.md`](./SECURITY.md) & [`THREAT_MODEL.md`](./THREAT_MODEL.md) | Security guarantees, trust boundaries, and private vulnerability reporting. |
| [`VISION.md`](./VISION.md) & [`ROADMAP.md`](./ROADMAP.md) | Product direction and shipped vs. experimental vs. planned capabilities. |

## Contributing

Contributions are welcome. Read [`CONTRIBUTING.md`](./CONTRIBUTING.md) before opening a pull request — if you are working with a coding agent, see [`AGENTS.md`](./AGENTS.md) and the workflow skills in `.agents/skills/`.

- **Report a bug:** [Open a bug report](https://github.com/glassgatehq/glassgate/issues/new?template=bug_report.yml) with your version, OS, reproduction steps, and sanitized logs only (never tokens, cookies, or `.env` values).
- **Request a connector or feature:** Use the [Connector Request](https://github.com/glassgatehq/glassgate/issues/new?template=connector_request.yml) or [Feature Request](https://github.com/glassgatehq/glassgate/issues/new?template=feature_request.yml) templates, or start a thread in [GitHub Discussions](https://github.com/glassgatehq/glassgate/discussions).
- **Report a security vulnerability:** Never open a public issue — report privately via [`SECURITY.md`](./SECURITY.md).

## Privacy & Telemetry

Glassgate is built for data minimization and user-owned infrastructure:

- **No mandatory chat routing:** Ordinary AI conversations stay with your AI provider.
- **Metadata-only receipts:** By default, raw tool payloads and message contents are not persisted in Activity Logs.
- **Opt-out anonymous telemetry:** Strictly allowlist-filtered, metadata-only usage counters (no secrets, PII, emails, prompts, memory text, or tool arguments). Disable completely with `GLASSGATE_TELEMETRY=false` or `DO_NOT_TRACK=1`.
- **Optional opaque push relay:** Off by default on self-hosted instances; when enabled, sends only an opaque wake-up ping with zero secrets or action details.

See [`PRIVACY.md`](./PRIVACY.md) for full data-flow and subprocessor details.

## License

Glassgate is licensed under [`AGPL-3.0-only`](./LICENSE). Personal, commercial, and self-hosted use are permitted; network-accessible modified versions must offer Corresponding Source under AGPL-3.0 Section 13. See [`LICENSING.md`](./LICENSING.md), [`NOTICE`](./NOTICE), and [`CITATION.cff`](./CITATION.cff).

<br />

<div align="center">

**Your AI. Your digital life. Your rules.**

<p>
  <a href="https://x.com/intent/follow?screen_name=glassgatehq">
    <img src="https://img.shields.io/badge/Follow_%40glassgatehq-18181B?style=for-the-badge&logo=x&logoColor=white" alt="Follow @glassgatehq on X" />
  </a>
</p>

<sub>Built by <a href="https://x.com/intent/user?screen_name=markushaug_">@markushaug_</a> · Open source under <a href="./LICENSE">AGPL-3.0-only</a></sub>

</div>
