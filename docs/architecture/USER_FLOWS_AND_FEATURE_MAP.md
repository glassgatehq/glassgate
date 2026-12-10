# Glassgate — User Flows & Screen-to-Route Feature Map

> **See also:** [`docs/PRODUCT-FEATURE-MAP.md`](../PRODUCT-FEATURE-MAP.md) for consumer personas, user stories, and product-level feature descriptions.

---

## 1. Core Mental Model: Security Profiles → Agents → Mediated Actions

Everything in Glassgate revolves around **4 simple building blocks**:

```
┌──────────────────────┐     assigns      ┌──────────────────────┐
│  Security Profiles   │ ───────────────▶ │        Agents        │
│  (Reusable ruleset:  │   (in Cockpit or │  (Claude, ChatGPT,   │
│   services, actions, │   OAuth Consent) │   Cursor, OpenCode,  │
│   memory, skills)    │                  │   Gemini, CLI, etc.) │
└──────────────────────┘                  └──────────┬───────────┘
                                                     │ calls /mcp
                                                     ▼
┌──────────────────────┐   allow / ask    ┌──────────────────────┐
│  Human & Audit Pane  │ ◀─────────────── │   Policy & Executor  │
│  (Approvals, Privacy │   deny / receipt │  (Deterministic eval │
│   Receipts, Lockdown)│                  │   + SecretHandle)    │
└──────────────────────┘                  └──────────────────────┘
```

1. **Connected Apps** (`/connections`) are linked centrally (including multiple accounts of the same provider).
2. **Rules & Profiles** (`/profiles`) predefine *what* an AI client can touch per connection (`Off / Read / Ask writes / Ask all / Allow`), which **Memory Vaults** it can `read`, `propose`, or `write`, and whether **Skills** are enabled (`Read only`, `Ask first`, or named custom profiles).
3. **Agents** (`/agents`) represent individual AI clients. Every agent is **assigned a Security Profile**—either when created/edited in the cockpit or directly on the **OAuth Consent** screen (`/oauth/consent`, which offers **Saved/Preset Profile** or **Custom**).
4. **Mediated Actions** evaluate every `/mcp` tool call against:
   `Global Lockdown > Workspace Suspend > Revoked Identity > Raw Credential Block > Self-Policy Block > Explicit Deny > Require Approval > Allow > Default Deny` (plus tighten-only Semantic Tool Firewall checks).

---

## 2. Primary User Flows

### Flow A: First-Time Onboarding (Connected Apps → Rules & Memory Vaults → Agents)

```mermaid
flowchart LR
    A[Login via Passkey /] --> B[Connect Apps & Custom MCPs<br/>/connections]
    B --> C[Set Up Memory Vaults & Skills<br/>/memory · /skills]
    C --> D[Create or Pick Security Profile<br/>/profiles]
    D --> E[Register AI Tool & Assign Profile<br/>/agents]
    E --> F[1-Click Deep Link / Snippet<br/>Claude, Cursor, OpenCode, etc.]
    F --> G[Run & Govern in Overview<br/>/overview]
```

**Steps:**
1. User signs in with WebAuthn Passkey on `/`, landing on `/overview`.
2. In **Connected Apps** (`/connections`), user links services (e.g. GitHub, Linear, Gmail, or a custom MCP server via **Check**).
3. In **Memory** (`/memory`) and **Skills** (`/skills`), user organizes **Memory Vaults** (`General`, `Personal`, `Work`, or stateless vaults) and reusable inert `SKILL.md` playbooks.
4. In **Rules** (`/profiles`), user creates or reviews reusable **Security Profiles** specifying per-connection `Off / Read / Ask / Allow`, Memory Vault routing, and Skills access.
5. In **Agents** (`/agents`), user picks an AI surface (Claude, ChatGPT, Gemini, Grok, Cursor, OpenCode, JetBrains, etc.), **assigns a Security Profile**, and gets a scoped token + setup snippet.

---

### Flow B: External OAuth 2.1 Connection (`/oauth/consent`)

When an AI app (ChatGPT, Claude, OpenCode, custom OAuth MCP client) initiates OAuth 2.1 + PKCE:

```mermaid
sequenceDiagram
    participant Client as AI Client (Claude / ChatGPT / OpenCode)
    participant Web as OAuth Consent (/oauth/consent)
    participant API as Control Plane (/v1/oauth/*)

    Client->>Web: Redirect with client_id, redirect_uri, PKCE, scope
    Web->>API: GET /v1/oauth/consent/info
    API-->>Web: Client metadata, workspace, connections, profiles
    Web->>Web: User selects Security Profile (e.g. Read-Only / Balanced / Saved)<br/>OR switches to "Custom" for inline overrides
    Web->>API: POST /v1/oauth/consent/decision (profile / preset + scopes)
    API-->>Web: Authorization code + redirectTo
    Web-->>Client: Redirect back with auth code → exchange for scoped token
```

**Key UX Goal:**
- The consent screen avoids overwhelming the user with raw scope strings.
- The user simply **assigns a Security Profile** (saved workspace profile or built-in preset) **or picks `Custom`** to adjust individual services/capabilities on the fly.

---

### Flow C: Runtime Mediation & Human Approval Execution

```mermaid
flowchart TD
    A[Agent calls tool via POST /mcp] --> B{Deterministic Policy Engine}
    B -->|Kill Switch / Revoked / Out of Profile| C[Fail-Closed Deny + Receipt]
    B -->|Allowed Read / Safe Action| D[Execute in apps/executor]
    B -->|Gated Write / Flagged Tool| E[Create Pending Approval + SSE / APNs Push]
    E --> F{Human Decision<br/>Cockpit / iOS / macOS}
    F -->|Deny or Timeout| C
    F -->|Approve + Proof| D
    D --> G[Return Sanitized Output<br/>No SecretHandle leaks]
    G --> H[Write Plain-English Receipt<br/>/w/:ws/activity]
```

**Steps:**
1. Agent invokes a tool on `/mcp`.
2. Policy engine checks **Security Epoch**, **Agent status**, **Assigned Profile / Policy Revision**, and **Scope limits**.
3. Safe reads execute immediately; gated writes pause with `pending_approval`.
4. User approves or denies from **Overview**, **Approvals**, **iOS app**, or **macOS menu bar**.
5. `apps/executor` executes with isolated credentials and records a metadata-first receipt in **Activity Log** (`/w/:workspace/activity`).

---

### Flow D: Profile Re-Assignment & Blast-Radius Containment

1. **Tighten an Agent**: From **Profiles** (`/w/:workspace/profiles` → *Apply to Agent*) or **Agents** (`/w/:workspace/agents` → *Change Profile*), swap an agent from `Balanced` to `Read-Only`. Subsequent calls immediately enforce the tighter profile.
2. **Revoke One Agent**: Click **Revoke** on a single agent in `/w/:workspace/agents`—all other agents keep running.
3. **Emergency Lockdown**: Click **Pause all AI** in the cockpit header or macOS menu bar (`POST /v1/security/lockdown`) to bump the workspace Security Epoch and halt every agent and pending approval instantly.

---

## 3. Implemented Simplifications & Next Polish

Implemented in the **Profiles → Agents → OAuth Consent** pipeline:
- **First-class `profile_id` binding on Agents** (`0004_agent_profile_link.sql`, `POST /v1/agents`, `PATCH /v1/agents/:id`, `GET /v1/agents`): Agents link directly to a saved `permission_profiles` row and inherit its preset & scopes.
- **Automatic Profile-to-Agent Live Sync** (`PATCH /v1/profiles/:id`): Editing a Security Profile immediately propagates updated presets and scopes to every active linked agent, OAuth client, and session (`syncedAgentsCount`).
- **Saved Security Profiles on `/oauth/consent`** (`GET /v1/oauth/consent/info`, `POST /v1/oauth/consent/decision`): External OAuth clients show the workspace's Security Profiles as 1-click choices alongside a `Custom` override mode.
- **Unified Assign Profile & Save-as-Profile UX** (`ProfilesView.tsx`, `AgentsView.tsx`): Agents can be registered with a Security Profile, switched between profiles or Custom in one drawer, and custom overrides can be promoted into a reusable Security Profile inline.

Next polish candidates:
1. **Inline Dry-Run Test inside Security Profile Cards**: Let users test a sample tool call against a Security Profile (`POST /v1/policies/evaluate`) before assigning it.

---

## 4. Complete Screen-to-Route & Feature Map

### 4.1 Web Cockpit & Auth Routes (`apps/web`)

Flat routes (`/overview`, `/approvals`, `/activity`, `/agents`, `/connections`, `/memory`, `/skills`, `/profiles`, `/firewall`, `/devices`, `/people`, `/settings`) are the primary one-pane navigation; workspace-prefixed `/w/:workspace/:tab` URLs also route directly into the corresponding workspace tab.

| Screen | Web Route | Nav Group | Primary User Stories | UI Features & Controls | Backing API / Transport Routes |
|---|---|---|---|---|---|
| **Login / Boot** | `/` | Public / Auth | Sign in securely with Passkey or offline recovery code; bootstrap flat cockpit | Passkey sign-in (`@simplewebauthn/browser`), recovery code modal, session bootstrap | `GET /v1/auth/me`, `POST /v1/auth/passkey/login/*`, `POST /v1/auth/recovery-codes/redeem` |
| **Overview** | `/` or `/overview` | Control | Monitor active agents, approvals, connections, Memory Vaults, and security epoch; trigger lockdown | Live gateway topology, KPI cards, inline **Pending Approvals** approve/deny, **Pause all AI / Restore** | `GET /v1/account/overview`, `GET /v1/agents`, `GET /v1/approvals`, `GET /v1/activity`, `POST /v1/security/lockdown`, `POST /v1/security/restore`, `GET /v1/events` (SSE) |
| **Approvals** | `/approvals` | Control | Inspect pending writes/signs and flagged tools; approve once or deny | **Trusted Verified Facts** vs. **Agent-Reported Reason (Unverified)** split, policy revision badge, Approve/Deny actions | `GET /v1/approvals`, `POST /v1/approvals/:id/approve`, `POST /v1/approvals/:id/deny`, `POST /v1/firewall/tools/:id/review` |
| **Activity Log** | `/activity` (alias `/privacy`) | Control | Audit every read, write, firewall check, and blocked call in plain English | **Simple Mode** vs. **Advanced Mode** toggle, filter by agent, service/adapter, outcome stage, and search | `GET /v1/activity` |
| **Agents** | `/agents` | Gateway | Connect AI apps, assign Security Profiles, copy setup snippets, and revoke/delete | AI surface cards (Claude, Gemini, Grok, OpenClaw, Cursor, JetBrains, OpenCode, ChatGPT, Codex, VS Code, Custom CLI), profile & org selectors, **Setup Snippet Modal**, **Revoke / Delete** | `GET /v1/agents`, `POST /v1/agents`, `PATCH /v1/agents/:id`, `POST /v1/agents/:id/revoke`, `DELETE /v1/agents/:id`, `/v1/harnesses*` |
| **Connected Apps** | `/connections` | Gateway | Connect SaaS/dev connectors once (multi-account supported) and register custom MCP servers | Category tabs, connector catalog, **Custom App** + SSRF-checked **Check**, scope limits, tool toggles | `GET /v1/connections`, `POST /v1/connections`, `PATCH /v1/connections/:id`, `POST /v1/connections/:id/revoke`, `POST /v1/gateways/discover` |
| **Memory** | `/memory` | Gateway | Organize facts into **Memory Vaults**, toggle per-vault **Stateless Mode**, and inspect vault access | Vault switcher & CRUD, per-vault Stateless switch, manual notes, confirm/reject proposals, entity & search filters, Project docs, JSON/MD export | `GET /v1/memory`, `POST /v1/memory`, `PATCH /v1/memory/:id`, `DELETE /v1/memory/:id`, `/v1/memory/vaults*`, `POST /v1/memory/search`, `GET /v1/memory/export` |
| **Skills** | `/skills` | Gateway | Store and distribute inert `SKILL.md` playbooks separately from Memory Vaults | Master-detail skill viewer, create skill (optional description, executable scripts rejected), SHA-256 hash, profile `Use skills` visibility | `GET /v1/skills`, `POST /v1/skills` |
| **Rules** | `/profiles` | Gateway | Define reusable Profiles, per-connection app rules, **Memory Vault routing**, and workspace safety ceiling | Create/edit/delete profiles, per-connection `Off / Read / Ask / Allow`, per-vault `Off / Read / Propose / Write`, `memoryRouting` default save vault, live agent sync | `GET /v1/profiles`, `POST /v1/profiles`, `PATCH /v1/profiles/:id`, `DELETE /v1/profiles/:id`, `PUT /v1/policies/:id`, `PATCH /v1/workspaces/:id` |
| **Firewall** | `/firewall` | Gateway | Configure Semantic & Content Tool Firewall checks and review flagged tools | Hook rules (prompt injection, PII/DLP, taint flow), flagged tool review, BYOK provider keys, simulator | `GET /v1/firewall/*`, `POST /v1/firewall/test`, `POST /v1/firewall/tools/:id/review` |
| **Devices** | `/devices` | Trust | Pair iPhone and Mac approval companions | Single-use QR / pairing token generator (`ios` / `macos`), device rename/space assignment, revoke | `GET /v1/user-devices`, `GET /v1/devices`, `POST /v1/devices/pairing-challenge`, `POST /v1/user-devices/:id/revoke` |
| **People** | `/people` | Trust | Manage organization members and cryptographic single-use invites | Member list (`Owner`, `Approver`, `Member`), direct add, invite link generator with optional 6-char code | `GET /v1/workspaces/:id/members`, `GET/POST/DELETE /v1/workspaces/:id/invites*` |
| **Settings** | `/settings` | Trust | Manage organizations, policy dry-runs, diagnostics, and AGPL notices | Organization switching/creation/deletion, **Diagnostics** (rules, simulator, notification & approval tests), **About & Open-Source Notices** | `GET/POST/PATCH/DELETE /v1/workspaces*`, `POST /v1/policies/evaluate`, `POST /v1/notifications/test`, `POST /v1/approvals/test` |
| **OAuth Consent** | `/oauth/consent` | Auth / OAuth | Authorize external AI clients in 1 click using a Profile or Custom overrides | Client & org verification, **Profile selector** (showing connected apps & Memory Vault routing) + Custom connection overrides, Authorize / Deny | `GET /v1/oauth/consent/info`, `POST /v1/oauth/consent/decision` |
| **Command Palette** | `⌘K` (Global overlay) | Global | Jump immediately between screens, profiles, or quick actions | Keyboard-driven navigation across all cockpit tabs and lockdown/theme actions | Client-side router + workspace state |

### 4.2 Protocol & Companion Surfaces

| Surface | Entry / Route | Purpose | Key Capabilities |
|---|---|---|---|
| **Central MCP Gateway** | `POST /mcp` (`apps/api`) | Streamable HTTP endpoint for all connected AI clients | OAuth 2.1 bearer auth, security epoch check, deterministic policy evaluation, credential-isolated execution delegation, receipt emission |
| **Live Events Stream** | `GET /v1/events` (`apps/api`) | Real-time cockpit updates | SSE stream for new approvals, access receipts, and security lockdown state |
| **iOS Companion** | `apps/ios` | Mobile approval & security companion | QR pairing, APNs push alerts, hardware-key biometric approval signing, lockdown awareness |
| **macOS Menu Bar** | `apps/macos` | Desktop approval popup & emergency control | Touch ID P-256 approval popups, pending approval badge, quick cockpit launch, global lockdown trigger |
