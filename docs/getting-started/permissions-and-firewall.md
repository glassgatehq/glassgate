# How Profiles, the Tool Firewall & Approvals Work Together

Glassgate checks every AI tool call through **two independent gates** before anything runs against your connected apps. Understanding both gates makes it clear why an app set to **Allow** in a Security Profile can still pause for confirmation—especially for custom MCP servers.

---

## 1. The Two-Gate Model (Big Picture)

Think of Glassgate as having **two bouncers** in sequence:

1. **Gate 1 — Security Profile (`/profiles`):** *"Is this AI client allowed to touch this app at all, and does this profile normally ask before writing?"*
2. **Gate 2 — Tool Firewall (`/firewall`):** *"Did the AI just read untrusted external content (like an email or web page), is it trying to leak a secret, or is it writing to an unverified `Outside` app?"*

> **Rule of thumb:** The Tool Firewall is strictly **tighten-only**. It can pause or block a call that a Security Profile allowed, but it can never allow something a Profile or Space Safety Ceiling denied.

```mermaid
flowchart TD
    Call["AI Client calls tool via POST /mcp"] --> G1

    subgraph G1["Gate 1: Security Profile & Policy Engine"]
        PCheck{"Profile mode for this app/tool\n+ Space Safety Ceiling"}
        PCheck -->|"Off / Read-Only / Deny"| Deny1["Blocked (Policy Deny)"]
        PCheck -->|"Ask writes / Ask all\n(no active pass or tool rule)"| NeedApp["Marks: Needs Approval"]
        PCheck -->|"Read / Allow / Active pass or rule"| Pass1["Passes Gate 1"]
    end

    NeedApp --> G2
    Pass1 --> G2

    subgraph G2["Gate 2: Pre-Execution Tool Firewall (Tighten-Only)"]
        Sec["1. Workspace Secret & DLP Guard"]
        Taint["2. Session Taint ('Dirty Hands') +\nApp Boundary (Private vs Outside)"]
        Sem["3. Optional Semantic / NL Rules"]
        Sec --> Taint --> Sem
    end

    Sem -->|"Secret leak or hard block"| Deny2["Blocked (Firewall Block)"]
    Sem -->|"Taint score >= threshold OR\nGate 1 marked Needs Approval"| AskHuman["Pause -> Human Approval\n(Web Cockpit / iOS / macOS)"]
    Sem -->|"Clean or below threshold"| Exec

    AskHuman -->|"Declined / Expired"| Deny2
    AskHuman -->|"Approved (+ single-use grant)"| Exec["Isolated Execution\n(apps/executor + SecretHandle)"]

    Exec --> After["Post-Execution Firewall\n(Strip hidden HTML, redact secrets/PII,\nscan prompt injections, update taint timer)"]
    After -->|"Injection blocked"| Deny2
    After -->|"Safe / Redacted"| Return["Return result to AI + Metadata Receipt"]
```

---

## 2. Gate 1: Security Profiles (`/profiles`)

Each AI agent is bound to a **Security Profile** (`Off`, `Read`, `Ask writes`, `Ask all`, or `Allow` per connected app, plus optional per-tool overrides).

| Profile Mode | Reads | Writes / Changes |
| --- | --- | --- |
| **Off** | Blocked | Blocked |
| **Read** | Run automatically | Blocked |
| **Ask writes** *(Balanced default)* | Run automatically | Pause for human approval |
| **Ask all** | Pause for human approval | Pause for human approval |
| **Allow** | Run automatically | Allowed by Gate 1 *(still checked by Gate 2 Firewall)* |

A Space's **Safety Ceiling** (`none`, `ask_writes`, or `read_only` under **Rules** / **Settings**) caps every profile in that Space—for example, `ask_writes` removes `:allow` bypasses so writes always ask.

---

## 3. Gate 2: App Boundaries (`Private` vs `Outside`) & Session Taint

Even when Gate 1 is set to **Allow**, Gate 2 protects you from **indirect prompt injection**: if an AI reads an email, issue comment, web page, or external MCP response that hides a malicious instruction, it must not silently turn around and push data out to an external destination.

Glassgate tracks this with a **metadata-only Session Taint Ledger** (no raw content is stored) and classifies every connected app into one of three boundary tiers:

| Boundary Tier | Examples | Routine Updates After a Read | Deletes, Sharing & Secret Leaks |
| --- | --- | --- | --- |
| **Private** | Personal productivity tools (e.g., Todoist, Excalidraw), or apps you mark **Private** | **Low risk (`+5` + `+15` = `20/100`)** — runs smoothly under **Balanced** (`45`) and **Relaxed** (`65`) | Still pause for approval |
| **Outside** | Email, chat, web publishing, and **all Custom MCP servers (`remote_mcp`) by default** | **High risk (`+50` + `+25` = `75/100`)** — pauses for approval under **Balanced** (`45`) and **Relaxed** (`65`) | Pauses or blocks |
| **Always Asks** *(Locked)* | Financial & production infra (e.g., Stripe, Supabase, Postgres) | Always asks after external reads (cannot be flipped to **Private**) | Always guarded |

### Why Custom MCP Servers Ask Even When Set to `Allow`

```mermaid
flowchart LR
    Read["1. AI reads anything external\n(Email, Notion, Web search, or\nreading the custom MCP itself)"] -->|"Starts taint timer\n(15 min Balanced)"| Dirty["Session is Tainted\n('Dirty Hands')"]
    Dirty --> Write["2. AI writes to Custom MCP\n(e.g. a private canvas or note app)"]
    Write --> Check{"Firewall Boundary\nfor this Custom App?"}
    Check -->|"Default: Unknown / Outside\n(50 + 25 = 75 >= 45)"| Prompt["Prompts for Approval\neven when Profile = Allow"]
    Check -->|"Owner marked Private\n(5 + 15 = 20 < 45)"| Smooth["Runs smoothly!\n(Deletes & sharing still ask)"]
```

Every custom MCP server (`remote_mcp`) starts as **Unknown / Outside** because Glassgate cannot assume ahead of time whether a custom URL is your private notes/whiteboard or an external webhook/publishing endpoint.

### How to Stop Repeated Prompts on a Trusted Private Custom App

1. **Right after connecting (or anytime in Connected Apps):** Open **Connected Apps** (`/connections`) → click your custom app → under **Firewall trust** (or in the **Profile access** setup dialog right after OAuth), switch it from **Outside** to **Private**.
2. **Or in the Firewall tab:** Open **Firewall** (`/firewall`) → **Apps & Rules** → **Your apps** and toggle the app to **Private**.
3. **Or directly from an approval card:** On any soft taint approval card in the Web Cockpit, iOS Companion, or macOS Menu Bar, pick **Always · Mark Private** (or **Approve & trust &lt;App&gt;**).
4. Routine updates to that app now score `20/100` under **Balanced** (`45`) and run without interrupting you—while deletes, sharing/invites, prompt-injection alerts, and secret leaks remain protected.

### Firewall Sensitivity Presets (`/firewall`)

| Preset | Outbound Ask Threshold | Taint Decay Window | Best For |
| --- | --- | --- | --- |
| **Relaxed** | `65 / 100` | `10 min` | Frequent personal automations; asks before external sends, sharing, deletes, or clear attacks |
| **Balanced** *(Default)* | `45 / 100` | `15 min` | **Private** apps run smoothly; **Outside** apps, sharing, deletes, and suspicious content ask first |
| **Strict** | `20 / 100` | `30 min` | Maximum safety; asks before almost any write after reading external content |

> **Note:** Under **Strict** (`threshold = 20`), even a **Private** app write after an external read scores `20/100` and will still ask for confirmation.

---

## 4. Approval Durations (What You Can Choose on an Approval Card)

When an action pauses for human approval (Web Cockpit, iOS Companion, or macOS Menu Bar), Glassgate offers grant durations based on the action category and your Space Safety Ceiling:

| Action Category | Available Grant Options | Scope & Revocation |
| --- | --- | --- |
| **Gated Read** *(e.g. `Ask all` read or Memory Vault read)* | `Once`, `Next 5 calls`, `15 min`, `1 hour`, `Always (this agent)`, `Always (Profile)` | Temporary time & call-count allowances expire automatically; **Pause all AI** revokes active allowances immediately via `security_epoch` |
| **Routine Write** *(Profile = `Ask writes`, low-impact MCP action, no firewall alert, ceiling = `none`)* | `Once`, `Next 5 calls`, `15 min`, `1 hour`, `Always (this tool)`, `Always (this app · agent)`, `Always (Profile)` | Temporary allowances cover routine updates on that connection (destructive or sharing actions still ask); blocked when Safety Ceiling is `ask_writes` |
| **Soft Firewall Taint Check** *(`Outside` / custom app after a clean external read, `canTrustConnection: true`, ceiling = `none`)* | `Once`, `Next 5 calls`, `15 min`, `1 hour`, `Always · Mark Private` *(owners)* | Lets you temporarily allow routine writes or mark a private custom app **Private** directly from Web, iOS, or Mac |
| **High-Risk / Hard Firewall Alert** *(prompt injection, secret/DLP leak, destructive/share/financial tool, or locked high-impact app)* | `Once` only | Fails closed so an untrusted read or dangerous operation never opens a multi-action bypass |

On iOS and macOS companions, non-`Once` choices (`Next 5 calls`, `15 min`, `1 hour`, `Always`, `Always · Mark Private`) are cryptographically bound into the ECDSA P-256 challenge signed with Face ID / Touch ID.
