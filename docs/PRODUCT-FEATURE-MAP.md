# Glassgate — Product Story, User Flows & Roadmap

> **Core Thesis ("Tailscale + Firewall + Central Gateway for AI"):**
> **Connect Apps & Files Once → Define Firewall Profiles → Plug in AI Apps, A2A Agents & Runners → Approve on Your Phone**
>
> Glassgate is **one central gateway** for all your **connected apps**, **shared memory**, **shared files/folders**, **people**, **devices**, and **AI runtimes**. Instead of copying API keys into 10 AI apps and remote server sandboxes, you connect your tools once in Glassgate, group AI apps into **Profiles** (like Tailscale ACL / firewall routing rules deciding *who can see and do what*), and let your **iPhone / Mac app** act as the human approval gate for sensitive actions.

---

## 1. The Simplified Mental Model (5 Building Blocks)

1. **Connected Apps (Central Hub)** (`/connections`): Connect GitHub, Linear, Gmail, Outlook, Notion, custom MCP servers, and API secrets once (including multiple accounts of the same provider).
2. **Rules & Profiles (Firewall & Routing)** (`/profiles`): Create reusable access cards (`Read only`, `Ask first`, or custom named profiles like `Finance Reviewer`, `Sandbox Runner`). Each profile specifies:
   - Which **Connected Apps** (keyed per `connection_id`) are `Off`, `Read`, `Ask`, or `Allow`
   - Which **Memory Vaults** the profile can `read`, `propose`, `write`, or none (`Stateless`) and which `defaultWriteVaultId` applies
   - Whether **Skills** (`skills:read`) are enabled and whether agents can **ask for access** (`request_access`) when blocked by the profile
   - Which **Agents** are attached to that profile (add/remove agents directly from the profile!)
3. **Agents** (`/agents`): Plug in Claude, ChatGPT, Gemini, Cursor, OpenCode, JetBrains, VS Code, Codex, or CLI tokens—and bind each to a Profile (or choose one on `/oauth/consent`).
4. **Memory Vaults & Skills** (`/memory`, `/skills`): Keep `General`, `Personal`, `Work`, or project facts in separate server-enforced **Memory Vaults** (with per-vault Stateless Mode), and share inert `SKILL.md` skills separately from memory.
5. **The Companion App & Kill Switch** (`/devices`, `apps/ios`, `apps/macos`): Your iPhone (Face ID) and Mac menu bar are the trust anchor—approving sensitive writes/commits with cryptographic proofs, or hitting **Pause all AI** to fail-close every agent and token instantly. **People** (`/people`) adds teammate access with clear `Owner` / `Approver` / `Viewer` roles on your instance, with PostgreSQL `FORCE RLS` maintained quietly under the hood.

---

## 2. Redefined User Stories

### Story 1: One Central Gateway for Non-Technical & Technical Users
> *"I don't want to paste API keys into Claude, ChatGPT, Cursor, and Gemini separately—nor explain OAuth scopes to my team."*
- **Flow**:
  1. Connect your apps once in **Connected Apps** (`/connections`).
  2. In **Rules** (`/profiles`), pick what a profile can see (`Off`, `Read`, `Ask`, `Allow`), which **Memory Vaults** it can access, and check which **Agents** belong to it.
  3. On `/oauth/consent`, connecting a new AI app takes 1 click: pick a Profile (or `Custom`).

### Story 2: Profiles as Tailscale-Like Firewall Rules ("Add Apps to Profiles")
> *"I want a 'Researcher' profile that can only read Linear & Notion, and a 'Builder' profile that can open GitHub PRs after I tap Approve."*
- **Flow**:
  1. Open **Rules** (`/profiles`) → **Create profile** (or edit an existing one).
  2. Toggle per-app access (`Off` / `Read` / `Ask` / `Allow`), Memory Vault routing, and Skills permissions.
  3. Check the **Agents** that belong to this profile right in the drawer—every linked app updates immediately with zero token re-issuance.

### Story 3: Context Isolation & Team Approvals
> *"My personal Gmail and my company's GitHub must never mix—and my co-founder needs to approve production actions too."*
- **Flow**:
  1. Keep personal and work context isolated in separate **Memory Vaults** and per-connection rules inside **Profiles** (for hard separation between unrelated companies on self-hosted OSS, deploy separate Glassgate instances).
  2. Invite teammates in **People** (`/people`) with strictly enforced roles: `Owner` (full control), `Approver` (`Can approve` — read-only config + approve/deny actions and flagged tools), or `Viewer` (read-only).

### Story 4: The Companion App as the Crucial Human Gate
> *"An AI app or remote sandbox wants to merge a PR, send an email, or sign a Git commit—it must not happen silently."*
- **Flow**:
  1. Reads run automatically inside the Profile's rules; writes and `git commit -S` pause with `pending_approval`.
  2. Push alert arrives on **iPhone (`apps/ios`)** or **macOS menu bar (`apps/macos`)** showing **Trusted Verified Facts** vs. **Agent-Reported Reason (Unverified)**.
  3. Approve with Face ID / Touch ID (`ecdsa-p256-sha256` proof) or hit **Pause all AI** to bump the **Security Epoch** globally.

### Story 5: Scoped Memory Vaults, Stateless Mode & Portable Skills
> *"I want my work agent to only use my Work vault, my personal assistant to use my Personal vault, and sensitive vaults to reject all writes."*
- **Flow**:
  1. Create separate **Memory Vaults** (`General`, `Personal`, `Work`) in **Memory** (`/memory`), or flip per-vault **Stateless mode** to make a vault read-only.
  2. Route each Profile's memory access in **Rules** (`/profiles`) to `All vaults`, `Specific vaults` (per-vault `Off / Read / Propose / Write`), or `No memory`.
  3. Store inert `SKILL.md` instructions in **Skills** (`/skills`) so every AI app follows the same workflows without executing untrusted scripts or mixing skills into memory vaults.

### Story 6: Server & Sandbox Counterparts (Zero Raw Secrets in Sandboxes) — *Planned Architecture*
> *"I run autonomous agent sandboxes (Docker, E2B, remote Linux servers). They need GitHub, DB, or API access without holding raw `.env` secrets on disk."*
- **Flow**:
  1. Authenticate the sandbox/runner with an ephemeral workload identity to the central gateway (never receiving raw OAuth tokens or master keys).
  2. When the sandbox needs an action or scoped credential handle, `apps/executor` resolves the `SecretHandle` in isolation after verifying the workspace **Security Epoch** and **Profile firewall rules**.

### Story 7: A2A Protocol Routing & Shared Filesystem Firewall — *Next Phase*
> *"I want to plug in specialized agents (via A2A / MCP) and a shared filesystem, and control centrally which agent can talk to which agent or folder."*
- **Flow**:
  1. Register external **A2A agents** (`Agent Card` discovery) and **Shared Filesystem mounts** inside **Connected Apps**.
  2. Use **Profiles** as routing ACLs: e.g., `Triage Agent` can call `Research Agent` (A2A) and read `/docs`, but cannot reach `Deploy Agent` or `/secrets`.
  3. Start, pause, inspect, and revoke sandboxes/runners centrally from the Glassgate cockpit & iOS app.

---

## 3. What We Have Today vs. Where We Should Go

### What Is Built & Verified Today (v0.1)
- **Central Control Plane & Gateway (`apps/api`, `apps/executor`, `apps/worker`)**:
  - Streamable HTTP `/mcp` gateway + OAuth 2.1 with PKCE + Dynamic Client Registration
  - Strict credential isolation (`SecretHandle` never serialized to logs, receipts, or MCP output; `apps/api` never holds `GLASSGATE_ROOT_WRAPPING_KEY`)
  - PostgreSQL with Row-Level Security (`FORCE ROW LEVEL SECURITY` + `SET LOCAL app.workspace_id`) and transactional outbox + SSE `/v1/events`
- **One-Pane Web Cockpit (`apps/web`)**:
  - **Connected Apps** central directory (SaaS/dev connectors and custom Streamable HTTP MCP with SSRF validation & tool discovery)
  - **Rules & Profiles** firewall cards with per-connection modes (`Off` / `Read` / `Ask` / `Allow`), **Memory Vault routing** (`All` / `Selected` / `None`), **Semantic Tool Firewall** (`/firewall`), and direct **multi-agent profile binding** (`agentIds` live sync)
  - **People & Roles** member management (`Owner`, `Approver`, `Viewer`), single-use invite links, and Passkeys + recovery codes
  - **Memory Vaults** (first-class `memory_vaults`, FTS/BM25/entity retrieval, proposals/confirmations, per-vault Stateless Mode, JSON/MD export) & inert **Skills (`SKILL.md`)**
- **Companion Apps (`apps/ios`, `apps/macos`)**:
  - Native SwiftUI iOS companion with QR pairing, APNs, biometric P-256 approval proofs, and lockdown view
  - Lightweight SwiftUI macOS menu bar companion with Touch ID P-256 approval popups and SPKI TLS pinning

### Where We Should Go Next (Strategic Roadmap)
1. **A2A Protocol Gateway & Agent-to-Agent Firewall**:
   - Ingest A2A `/.well-known/agent.json` Agent Cards as first-class connected entities.
   - Add A2A task routing rules inside **Profiles** (`agent -> agent` ACLs, payload redaction, and approval gates on delegated tasks).
2. **Hardened Server / Sandbox CLI & Credential Broker**:
   - Ephemeral workload identity + short-lived proxy tokens for Docker/VM/cloud sandboxes returning scoped proxy URLs rather than raw long-lived secrets.
3. **Shared Scoped Filesystem & Sandbox Runner Control**:
   - Unified virtual filesystem / folder mount adapter via S3/WebDAV or a future local relay with path-prefix ACLs per Profile.
   - Central **Runners / Sandboxes** lifecycle panel (status, heartbeat, live pause/kill, resource & route limits) controllable from Web + iOS.

---

## 4. Screen-by-Screen Feature Map (One-Pane Web Cockpit `/<tab>`)

All navigation uses flat `/<tab>` routes (legacy `/w/:workspace/:tab` URLs redirect cleanly into the single-plane UI).

| Screen | Web Route | Sidebar Group | Core Features & Cards |
|---|---|---|---|
| **Overview** | `/` or `/overview` | Control | Gateway topology (`Connected Apps ↔ Agents ↔ Memory Vaults`), quick device/people status, inline **Pending Approvals**, **Recent Activity**, and **Pause all AI**. |
| **Approvals** | `/approvals` | Control | Pending/decided actions & flagged tools splitting **Trusted Verified Facts** from **Agent-Reported Reason (Unverified)**; 1-click **Approve** / **Decline**. |
| **Activity Log** | `/activity` (alias `/privacy`) | Control | Plain-English live SSE feed of every read, write, firewall check, and block, with optional Technical details mode. |
| **Agents** | `/agents` | Gateway | AI client cards (Claude, Gemini, Grok, OpenClaw, Cursor, JetBrains, OpenCode, ChatGPT, Codex, VS Code, Custom CLI), Profile badge & switcher, deep links & setup snippets. |
| **Connected Apps** | `/connections` | Gateway | Central connector & MCP hub (SaaS connectors, multi-account connections, and custom MCP with SSRF-checked **Check**, account renaming & scope limits). |
| **Memory** | `/memory` | Gateway | **Memory Vaults** (`General`, custom vaults, per-vault **Stateless mode**), manual notes, confirm/reject proposals, entity & live search, Project docs, Markdown/JSON export, and **Who can use** visibility summary. |
| **Skills** | `/skills` | Gateway | Master-detail inert `SKILL.md` viewer/editor (executable scripts rejected), SHA-256 hashes, profile `Use skills` visibility, copy/use-in-agent shortcuts. |
| **Rules** | `/profiles` | Gateway | Profiles & safety ceiling: set `Off / Read / Ask / Allow` per connection, **Memory routing** per vault, toggle Skills, and **check which agents belong to each profile** directly. |
| **Firewall** | `/firewall` | Gateway | Semantic & Content Tool Firewall settings, DLP/prompt-injection/taint hooks, flagged tool trust review, BYOK providers, and test simulator. |
| **Devices** | `/devices` | Trust | QR / deep-link pairing for **iPhone** and **Mac**; online status & push readiness. |
| **People** | `/people` | Trust | Team access (`Owner`, `Approver`, `Viewer`), single-use cryptographic invite links with optional 6-char verification code. |
| **Settings** | `/settings` | Trust | Guardrails, emergency lockdown, instance signup policy, **Backup** (secret-free JSON export/import with dry-run diff for owners), **Diagnostics** (rules & simulator, notification/approval tests), and AGPL **About** notices. |
| **OAuth Consent** | `/oauth/consent` | Auth / OAuth | 1-click **Assign Profile** (with Memory Vault routing summary) or **Custom** per-connection overrides when external AI apps connect via OAuth 2.1 + PKCE. |
