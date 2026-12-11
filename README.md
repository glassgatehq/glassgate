<p align="center">
  <img src="./apps/web/src/app/icon.svg" alt="Glassgate logo" width="72" height="72" />
</p>

<h1 align="center">Glassgate</h1>

<p align="center">
  <strong>Your apps and memory in one place. Clear rules for every AI.</strong>
</p>

<p align="center">
  Connect your apps once, set per-AI rules and approvals, share portable Memory Vaults and skills, and filter hidden threats — 100% open source and self-hostable.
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
  <a href="#quickstart">Quickstart</a> ·
  <a href="#see-it-in-action">Screenshots</a> ·
  <a href="#architecture">Architecture</a> ·
  <a href="./SECURITY.md">Security</a> ·
  <a href="#documentation">Docs</a>
</p>

> **Status:** `v0.2.1` — Self-hostable alpha (`AGPL-3.0-only`). Not yet independently security-audited for public multi-tenant SaaS. See [`SECURITY.md`](./SECURITY.md) and [`THREAT_MODEL.md`](./THREAT_MODEL.md).

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="./docs/assets/screenshots/cockpit-overview-dark.png" />
    <source media="(prefers-color-scheme: light)" srcset="./docs/assets/screenshots/cockpit-overview-light.png" />
    <img src="./docs/assets/screenshots/cockpit-overview-light.png" alt="Glassgate Web Cockpit — Live Map connecting AI agents to apps, Memory Vaults, and Skills" width="920" />
  </picture>
</p>

---

## Why Glassgate

Every new AI assistant asks you to copy API keys again, rebuild context in another vendor silo, and accept all-or-nothing permissions. **The AI you use will change. Your digital life shouldn't have to.**

Glassgate is a self-hosted control plane for AI clients and agents — **not a model proxy**. Ordinary chats stay directly with your AI provider; Glassgate only mediates explicit MCP tool calls and memory operations.

- **Connect once, switch AI freely:** Wire your apps and remote MCP servers once, then connect **ChatGPT, Claude, OpenCode, Cursor, Codex CLI, VS Code, Grok, Gemini, JetBrains**, or any Streamable HTTP MCP client ([setup guide](./docs/integrations/mcp-clients-and-connectors.md)).
- **Per-AI profiles & human approvals:** Let scoped reads run automatically while sensitive writes pause for approval in the Web Cockpit or native macOS/iOS companions (*Experimental*).
- **Isolated credentials:** Upstream API keys and OAuth secrets stay encrypted in an isolated executor and are never exposed to the web UI, API gateway, or AI models.
- **Tool Firewall & instant lockdown:** Defense-in-depth filtering for hidden prompt injections, leaked secrets/PII, and untrusted sessions — plus one-click global pause for all AI access.
- **Portable Memory Vaults & Skills:** Share scoped memory and inert `SKILL.md` playbooks across assistants, and export anytime to `JSON` or `Markdown`.

---

## Quickstart

### Self-Host with Docker (Recommended)

Pulls prebuilt `amd64`/`arm64` images from GHCR — no `git clone` or local build required:

```bash
# Local (opens at http://localhost:3000):
curl -fsSL https://raw.githubusercontent.com/glassgatehq/glassgate/main/scripts/install.sh | bash

# Production VPS with automatic Let's Encrypt HTTPS on one domain:
curl -fsSL https://raw.githubusercontent.com/glassgatehq/glassgate/main/scripts/install.sh | bash -s -- \
  --domain glassgate.example.com --email you@example.com
```

Open `http://localhost:3000` (or your domain) to register with a passkey, then connect MCP clients to `http://localhost:4000/mcp` (or `https://glassgate.example.com/mcp`). See [`docs/self-hosting/deployment.md`](./docs/self-hosting/deployment.md) for Docker Compose, local builds, Tailscale, and reverse-proxy setups.

### Local Development

Requires **Docker**, **Node.js >= 22**, and **pnpm >= 9.15**:

```bash
git clone https://github.com/glassgatehq/glassgate.git && cd glassgate
pnpm install
make dev          # Postgres, migrations & hot-reload stack (web :3100, api :4100)
```

Run `make db-seed` for a demo workspace, `make check` / `make test-security` to verify locally, or `make help` for all targets. Full walkthrough in [`docs/getting-started/quickstart.md`](./docs/getting-started/quickstart.md).

---

## See It in Action

<table>
  <tr>
    <td width="50%" valign="top">
      <img src="./docs/assets/screenshots/oauth-consent.png" alt="Connecting OpenCode to Glassgate and choosing a Security Profile" width="100%" />
      <br />
      <strong>Connect any AI client</strong><br />
      <sub>Standard OAuth 2.1 + PKCE consent with one-click Security Profile assignment.</sub>
    </td>
    <td width="50%" valign="top">
      <img src="./docs/assets/screenshots/profile-rules.png" alt="Custom Security Profile editor showing per-app permissions and assigned AI agents" width="100%" />
      <br />
      <strong>Custom profiles &amp; memory routing</strong><br />
      <sub>Set per-app rules (<code>Read</code>, <code>Ask writes</code>, <code>Ask all</code>, <code>Allow</code>) and Memory Vault access per AI.</sub>
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <img src="./docs/assets/screenshots/approvals.png" alt="Web Cockpit Approvals queue separating verified operation facts from unverified agent notes" width="100%" />
      <br />
      <strong>Verified approvals before writes</strong><br />
      <sub>Separates trusted operation details from the AI's own unverified note before execution.</sub>
    </td>
    <td width="50%" valign="top">
      <p align="center">
        <img src="./docs/assets/screenshots/macos-quick-approval.png" alt="macOS floating Quick Approval popup for a pending GitHub PR merge" width="59%" />
        &nbsp;
        <img src="./docs/assets/screenshots/ios-approvals.png" alt="iOS Companion Approvals inbox with Face ID approve button" width="35%" />
      </p>
      <strong>Mac &amp; iPhone companions <em>(Experimental)</em></strong><br />
      <sub>Approve or decline sensitive actions with Touch ID / Face ID P-256 proofs outside the browser.</sub>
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
      <sub>Strip hidden prompt injections, redact leaked secrets/PII, and enforce verified app boundaries.</sub>
    </td>
    <td width="50%" valign="top">
      <img src="./docs/assets/screenshots/activity-log.png" alt="Zero-Data-Retention Activity Log with technical details expanded" width="100%" />
      <br />
      <strong>Zero-Data-Retention Activity Log</strong><br />
      <sub>Inspect every tool call, policy decision, and firewall check without storing raw payloads.</sub>
    </td>
  </tr>
</table>
</details>

---

## Architecture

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

For trust boundaries, database isolation, and full request lifecycles, read [`ARCHITECTURE.md`](./ARCHITECTURE.md) and [`THREAT_MODEL.md`](./THREAT_MODEL.md). Native macOS/iOS companions and opt-in BYOK firewall scoring are currently **experimental**; A2A routing and sandbox runners are **planned** ([`ROADMAP.md`](./ROADMAP.md)). Activity receipts are metadata-only by default, and optional anonymous telemetry can be disabled via `GLASSGATE_TELEMETRY=false` or `DO_NOT_TRACK=1` ([`PRIVACY.md`](./PRIVACY.md)).

---

## Documentation

| Topic | Guides |
| --- | --- |
| **Getting Started** | [`Quickstart`](./docs/getting-started/quickstart.md) · [`Profiles, Firewall & Approvals`](./docs/getting-started/permissions-and-firewall.md) · [`AI Clients & Connectors`](./docs/integrations/mcp-clients-and-connectors.md) |
| **Self-Hosting** | [`Deployment Guide`](./docs/self-hosting/deployment.md) · [`Environment Variables`](./docs/reference/environment-variables.md) |
| **Architecture & Security** | [`ARCHITECTURE.md`](./ARCHITECTURE.md) · [`SECURITY.md`](./SECURITY.md) · [`THREAT_MODEL.md`](./THREAT_MODEL.md) · [`PRIVACY.md`](./PRIVACY.md) |
| **Product & Contributing** | [`VISION.md`](./VISION.md) · [`ROADMAP.md`](./ROADMAP.md) · [`CONTRIBUTING.md`](./CONTRIBUTING.md) · [`SUPPORT.md`](./SUPPORT.md) |

---

## License & Security

- **License:** [`AGPL-3.0-only`](./LICENSE) — personal, commercial, and self-hosted use permitted; network-accessible modified versions must offer Corresponding Source under AGPL-3.0 Section 13 ([`LICENSING.md`](./LICENSING.md) · [`NOTICE`](./NOTICE)).
- **Vulnerabilities:** Report privately via [`SECURITY.md`](./SECURITY.md) — never in public issues.
- **Citation:** See [`CITATION.cff`](./CITATION.cff).

<div align="center">

**Your AI. Your digital life. Your rules.**

<p>
  <a href="https://x.com/intent/follow?screen_name=glassgatehq">
    <img src="https://img.shields.io/badge/Follow_%40glassgatehq-000000?style=for-the-badge&logo=x&logoColor=white" alt="Follow @glassgatehq on X" />
  </a>
</p>

<sub>Built by <a href="https://x.com/intent/user?screen_name=markushaug_">@markushaug_</a> · Open source under <a href="./LICENSE">AGPL-3.0-only</a></sub>

</div>
