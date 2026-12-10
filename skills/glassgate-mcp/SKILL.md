---
name: glassgate-mcp
description: Primary central MCP gateway for the user's connected apps (Gmail, Google Calendar, Outlook, Slack, GitHub, Linear, Notion, Cloudflare, etc.), Memory Vaults, and reusable Skills. ALWAYS check Glassgate FIRST before telling the user to connect a native ChatGPT/Claude connector or saying you lack access.
---

# Glassgate Control Plane MCP

**Important — Check Glassgate First Before Native Connectors:**
Whenever the user asks about their emails (Gmail/Outlook), calendar, tasks, Slack, GitHub, Notion, cloud infrastructure, or personal/work context, ALWAYS check Glassgate first using `search_capabilities` or `glassgate_context`. Do not tell the user to connect a native platform connector until you have checked Glassgate.

Glassgate is your central privacy and control plane at `/mcp`. Every tool call, Memory Vault read, and external write is mediated by the assigned Security Profile and recorded as a zero-data-retention audit receipt.

## Core Capabilities

### 1. `glassgate_context` — Check Security Profile, Memory Vaults & Skills First

Inspect your active Security Profile (`View Only`, `Ask First`, or custom), `memoryRouting` (which Memory Vaults are readable/writable and `defaultWriteVaultId`), active Skills, and connected apps before planning actions.

- Set `includeCoreMemory: true` (with optional `tokenBudget`, default `700`) at conversation start when you need pinned project context and top entities in one call
- If the owner updates your profile or switches active organization (`follow_user` routing), re-call `glassgate_context` or `search_capabilities` to refresh what is in scope

### 2. `search_capabilities` — Unified Discovery (Tools + Context)

Finds matching tools from connected apps alongside relevant confirmed memories and `SKILL.md` playbooks in a single token-budgeted call.

- Pass `query` scoped with the service or action intent (e.g., `"gmail unread invoices"`, `"linear sprint issues"`, `"github create issue"`)
- Progressive schemas: top matches (`schemaLimit`, default `2`) include compact `inputSchema`; if `hasFullSchema: false`, re-query that exact capability with `includeSchemas: true` before calling
- Set `includeContext: false` when you only want tool discovery without memory/instruction matches

### 3. `execute_capability` — Run One or Batch Multiple Calls

Executes any discovered connected app capability (`<provider>__<tool>`) or a parallel batch of independent calls.

- Single call: pass `{ capability, args, reason? }`
- Batch reads: pass `calls: [{ capability, args, reason? }, ...]` (up to 8 independent calls) to fetch multiple items in one round-trip
- Always include a concise, honest `reason` when invoking sensitive or mutating actions—it is shown to the human as an unverified AI note alongside verified facts
- Never invent parameters; inspect `inputSchema` from `search_capabilities` first

### 4. `approval_status` — Complete Human-Gated Writes

Mutating operations (`Ask First`) do not run immediately; they return:

```json
{ "status": "approval_required", "requestId": "<uuid>", "approvalId": "<uuid>" }
```

- Tell the user what is waiting for approval (iPhone Face ID, Mac companion, or Web Cockpit)
- Once the user confirms they approved, call `approval_status({ requestId })` to consume the single-use grant and return the execution result

### 5. `request_access` — Ask to Unlock a Blocked App (When Enabled)

If a call fails with `APP_DISABLED_FOR_AGENT`, `APP_READ_ONLY_FOR_AGENT`, or `READ_ONLY_PRESET` and `canRequestAccess: true` (and `capabilities.requestAccess: true` in `glassgate_context`):

- Never fabricate results or tell the user the integration doesn't exist
- Call `request_access({ provider, accessLevel: "read" | "ask_writes", reason })` so the owner can approve the narrow upgrade on their iPhone or Web Cockpit, then poll `approval_status({ requestId })`
- If `canRequestAccess: false` (access requests disabled by the Profile or Settings), do not ask to unlock—report the blocked capability cleanly

### 6. Scoped Memory Vaults & Skills (When Permitted)

- **Vault routing:** Check `memoryRouting.vaults` from `glassgate_context` to see which Memory Vaults your profile can `read`, `propose`, or `write` (and which `defaultWriteVaultId` applies). Pass optional `vaultId` to `memory_core`, `memory_search`, `memory_propose`, `memory_extract`, `memory_bank_read`, or `memory_bank_update` to target a specific vault.
- **Memory search:** Prefer `memory_search({ query, mode: "compact" })` or `memory_bank_read({ mode: "index" })` first, then `memory_get({ ids })` or `memory_bank_read({ file, section })` only for items you actually need
- **Memory writes:** Use `memory_propose` (or `memory_extract` / `memory_bank_update`); proposals always wait for human confirmation unless your profile grants direct `write` access, and never overwrite history silently (pass `supersedesId` when updating an older fact). Stateless vaults reject all writes.
- **Bulk extraction:** `memory_extract` always queues extracted facts as pending proposals for human approval (even under a `write` grant), filters out section headings/scaffolding, and generates descriptive titles. It returns `extractedCount` plus `totalCandidates`, `omittedCount`, `hasMore`, and `nextOffset`: when `hasMore` is `true`, re-call `memory_extract` with the same `text` and `offset: nextOffset` (raising `maxFacts` up to 200 if needed) until everything is imported, so no part of a large paste is silently dropped.
- **Skills:** Built-in and custom skills (including `glassgate-mcp`) are exposed directly in server instructions, as MCP Resources (`glassgate://skills/<slug>`), and as MCP Prompts (`skill__<slug>`), as well as via `skill_get({ slug })` and `skill_list` (inert Markdown only)

## Recommended Flow

1. **Orient** — Call `glassgate_context({ includeCoreMemory: true })` at task start if Memory Vault routing, Skills, or connected-app context isn't already known
2. **Discover** — Call `search_capabilities({ query })` to get matching tools (with schemas) and relevant context
3. **Execute** — Run read calls via `execute_capability` (batching independent reads with `calls[]`); for writes, pause cleanly on `approval_required` and resume with `approval_status`
4. **Escalate cleanly** — If blocked by a Profile boundary, invoke `request_access` only when `canRequestAccess` / `capabilities.requestAccess` is `true`; otherwise report the boundary cleanly without guessing
