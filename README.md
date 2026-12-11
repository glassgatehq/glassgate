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
  <a href="./ARCHITECTURE.md">Architecture</a> ·
  <a href="./SECURITY.md">Security</a> ·
  <a href="#documentation">Docs</a>
</p>

> **Status:** `v0.1.1` — Self-hostable alpha (`AGPL-3.0-only`). Not yet independently security-audited for public multi-tenant SaaS. See [`SECURITY.md`](./SECURITY.md) and [`THREAT_MODEL.md`](./THREAT_MODEL.md).

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="./docs/assets/screenshots/cockpit-overview-dark.png" />
    <source media="(prefers-color-scheme: light)" srcset="./docs/assets/screenshots/cockpit-overview-light.png" />
    <img src="./docs/assets/screenshots/cockpit-overview-light.png" alt="Glassgate Web Cockpit — Live Map connecting AI agents to apps, Memory Vaults, and Skills" width="920" />
  </picture>
</p>

---

## Why Glassgate

Every new AI assistant asks you to copy API keys again, rebuild context inside another vendor silo, and accept all-or-nothing permissions. **The AI you use will change. Your digital life shouldn't have to.**

Glassgate is a self-hosted control plane for AI clients and agents — **not a model proxy**. Ordinary chats stay directly between you and your AI provider; Glassgate only mediates explicit MCP tool calls and memory operations.

<p align="center">
  <img src="./docs/assets/how-it-works-sketch.jpg" alt="Glassgate Overview — Your AI tools on the left, Glassgate in the middle, your apps, keys, notes, and memory on the right" width="680" />
</p>

- **Connect once, use with any AI:** Wire apps and remote MCP servers once, then connect **ChatGPT, Claude, OpenCode, Cursor, Codex CLI, VS Code, Grok, Gemini, JetBrains**, or any Streamable HTTP MCP client via OAuth 2.1 + PKCE or bearer token ([setup guide](./docs/integrations/mcp-clients-and-connectors.md)).
- **Per-AI profiles & human approvals:** Run scoped reads automatically while sensitive writes pause for explicit approval in the Web Cockpit or native macOS/iOS companions (*Experimental*).
- **Isolated credentials:** Upstream tokens and OAuth secrets are envelope-encrypted (`AES-256-GCM`) and unwrapped only inside the isolated `apps/executor` process into host-pinned `SecretHandle`s — never exposed to `apps/api`, `apps/web`, or AI models.
- **Defense-in-depth Tool Firewall:** Layer 0 obfuscation normalization, hidden HTML stripping, DLP/PII redaction, session taint escalation, verified app boundaries, and an optional local CPU ONNX sidecar (`apps/firewall`).
- **Portable Memory Vaults & Skills:** Organize memory into server-enforced vaults (`read`, `propose`, `write`, or `stateless`), share inert `SKILL.md` playbooks, and export anytime to `JSON` or `Markdown`.
- **Strong isolation & instant lockdown:** PostgreSQL 17+ `FORCE ROW LEVEL SECURITY`, zero-data-retention activity receipts by default, and one-click global lockdown (`security_epoch`).

---

## Quickstart

### Self-Host with Docker (Recommended)

Pulls prebuilt `amd64`/`arm64` images from GHCR — no `git clone` or local build needed:

```bash
# Local (opens at http://localhost:3000):
curl -fsSL https://raw.githubusercontent.com/glassgatehq/glassgate/main/scripts/install.sh | bash

# Production VPS with automatic Let's Encrypt HTTPS on one domain:
curl -fsSL https://raw.githubusercontent.com/glassgatehq/glassgate/main/scripts/install.sh | bash -s -- \
  --domain glassgate.example.com --email you@example.com
```

Open `http://localhost:3000` (or your domain) to register with a WebAuthn Passkey, then point your MCP clients to `http://localhost:4000/mcp` (or `https://glassgate.example.com/mcp`).

> Want Docker Compose directly, local source builds, Tailscale Serve, or a custom reverse proxy? See [`docs/self-hosting/deployment.md`](./docs/self-hosting/deployment.md).

### Local Development

Requires **Docker**, **Node.js >= 22**, and **pnpm >= 9.15**:

```bash
git clone https://github.com/glassgatehq/glassgate.git && cd glassgate
pnpm install
make dev          # Postgres, migrations & hot-reload stack (web :3100, api :4100)
```

Run `make db-seed` for a synthetic demo workspace, `make check` for typecheck/tests/hygiene, `make test-security` for the RLS security suite, or `make help` for all targets. See [`docs/getting-started/quickstart.md`](./docs/getting-started/quickstart.md) for the full walkthrough.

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

## Status & Privacy

- **Shipped:** Streamable HTTP `/mcp` gateway (OAuth 2.1 + PKCE + DCR), Spaces with PostgreSQL `FORCE RLS`, Profiles & deterministic default-deny policy engine, isolated Executor (`SecretHandle` + SSRF guard), durable approvals & lockdown, Tool Firewall (heuristics, DLP, taint tracking, optional CPU ONNX sidecar), Memory Vaults & inert `SKILL.md` skills, WebAuthn/OIDC auth, and metadata-first receipts.
- **Experimental:** Native SwiftUI macOS & iOS companions (`apps/macos`, `apps/ios`), opt-in BYOK System One NL firewall scoring.
- **Planned:** A2A protocol routing and sandbox runners ([`ROADMAP.md`](./ROADMAP.md)).
- **Privacy by default:** Zero-data-retention receipts record metadata only, never raw prompts or tool payloads. Optional metadata-only telemetry can be disabled via `GLASSGATE_TELEMETRY=false` or `DO_NOT_TRACK=1` ([`PRIVACY.md`](./PRIVACY.md)).

---

## Documentation

| Topic | Guides |
| --- | --- |
| **Getting Started** | [`Quickstart`](./docs/getting-started/quickstart.md) · [`AI Clients & Connectors`](./docs/integrations/mcp-clients-and-connectors.md) |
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
