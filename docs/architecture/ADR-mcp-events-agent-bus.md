# ADR: MCP Events, Cross-Vendor Agent Bus & `@glassgate/sdk`

Status: **Implemented (Local Review — Worktree `feat/mcp-events-agent-bus-sdk`)**

## 1. User Stories

1. **Proactive ChatGPT Monitoring (Webhooks / Work Chats & Dots):**
   As a user, I tell ChatGPT *"Monitor Glassgate for new memory proposals or approval requests and summarize what changed."* ChatGPT discovers Glassgate's events via `events/list`, subscribes via `events/subscribe` with its webhook URL + `whsec_` signing secret, Glassgate verifies the callback from the isolated executor, and pushes signed Standard Webhooks notifications whenever matching events occur.
2. **Zero-Friction Resume After iPhone / Mac Face ID Approval:**
   As a developer running an automated agent (`@glassgate/sdk`, OpenCode, or ChatGPT), when an agent hits `approval_required`, I tap **Approve** on my iPhone 20 minutes later. Glassgate emits `glassgate.approval.resolved` and the waiting agent resumes automatically instead of asking me to re-prompt.
3. **Cross-Vendor Agent Relay ("Pass the Baton" across Grok, ChatGPT, Claude, Antigravity, OpenCode):**
   As a power user running multiple AI clients, I want **Grok** (research) to call `bus_publish(topic="market.brief", ...)` through Glassgate so **ChatGPT** wakes via MCP Events webhook, **OpenCode** receives the event live via `events/stream`, **Grok Bot** can be woken via a sealed Routine Webhook target, and **Claude / Gemini** can drain handoffs on their next turn via `bus_inbox` + `glassgate://bus/threads/{threadId}` hydration — all governed by one Policy, Firewall, and Lockdown button.
4. **Ambient Safety Without Prompt-Injection Cascades:**
   As a workspace owner, I want background event-triggered runs bounded by stricter ambient controls: thin claim-check pointer payloads, server-side debouncing/coalescing and daily delivery budgets, self-echo and hop-count loop breakers, cross-agent taint propagation (tainted event from Agent A escalates Agent B's writes to Face ID approval), and instant halt on Global Lockdown or agent revocation.
5. **Code-First Multi-Provider Agents (`@glassgate/sdk`):**
   As a developer building CI bots or background agents, I want one tiny untrusted TypeScript SDK (`@glassgate/sdk`) that plugs Glassgate's tools and zero-token `events/poll` / `events/stream` triggers directly into **Vercel AI SDK**, **OpenAI / xAI Grok Responses API**, **Anthropic**, and **Google GenAI / ADK** without holding credentials or re-implementing OAuth/MCP plumbing.

---

## 2. Protocol & Dual-Era Compatibility (`2025-11-25` + `2026-07-28`)

| Capability / Method | Legacy (`2025-11-25` / ChatGPT Sketch) | Modern (`2026-07-28` / SEP-3415) | Glassgate Behavior |
| --- | --- | --- | --- |
| Discovery | `initialize` | `server/discover` | Serves **both** on `/mcp` |
| Event Capability | `capabilities.events: {}` | `capabilities.extensions["io.modelcontextprotocol/events"]` | Advertises **both** |
| Callback Verification Error | `-32015` (`CallbackEndpointError`) | `-32027` (`CallbackEndpointError`) | Era-aware (`-32015` on `initialize` era, `-32027` on `2026-07-28` SEP-3415 requests) |
| Delivery Modes | `events/subscribe` (webhook) | `events/subscribe`, `events/poll`, `events/stream` | Supports **all 3** + universal `bus_publish`/`bus_inbox`/`bus_ack` tools |
| Cache / Result Metadata | Standard MCP result | `resultType: "complete"`, `ttlMs`, `cacheScope: "private"` | Emitted automatically on `2026-07-28` requests |

---

## 3. Security Architecture & Privilege Boundaries

```mermaid
flowchart LR
  Pub["Publishers\n(Outbox, Agent A bus_publish)"] --> API["apps/api (glassgate_app)\nPolicy · Firewall · Taint · Echo/Hop Guard\nSSE events/stream · Stateless events/poll"]
  API --> DB[("PostgreSQL (FORCE RLS)\nmcp_event_subscriptions\nagent_bus_events\nmcp_event_deliveries")]
  API -->|"HMAC /internal/events/*"| Exec["apps/executor (glassgate_executor)\nHolds GLASSGATE_ROOT_WRAPPING_KEY\nSeals whsec_ & Bearer targets"]
  Exec --> SecDB[("mcp_event_subscription_secrets\n(executor ONLY · AAD host-pinned)")]
  Exec -->|"DNS-pinned HTTPS\nStandard Webhooks + Rotation Dual-Sign"| Target["ChatGPT / OpenClaw / Grok Bot"]
  Worker["apps/worker (glassgate_worker)"] -->|"Expiry & Retention Sweeps"| DB
```

### Non-Negotiable Invariants Preserved
1. **Executor-only secrets:** Client-supplied `whsec_` signing secrets (and Grok Bot routine Bearer tokens) are stored exclusively in `mcp_event_subscription_secrets`, envelope-encrypted with AES-256-GCM + AAD host-pinning (`allowed_hosts`), with PostgreSQL `REVOKE ALL` from `PUBLIC`, `glassgate_app`, and `glassgate_worker`.
2. **DNS-pinned SSRF defense:** Both callback verification challenges and event deliveries execute inside `apps/executor` using IP-pinned TLS (`pinned-https.ts`), rejecting private/loopback/link-local/NAT64/`192.88.99.0/24`/`2001::/23`/`3fff::/20` addresses, URL credentials/fragments, and 3xx redirects, returning only enum error categories (zero response-body oracle).
3. **Fail-closed live re-check:** Before every webhook delivery attempt (including retries), `apps/executor` re-verifies Global Lockdown, `security_epoch`, workspace suspension, agent/harness revocation/expiry, and subscription `expires_at`.
4. **Cross-agent taint & loop breakers:** Events carry `hopCount` (rejected at `>= maxHops`), self-echo suppression checks recent actor/resource fingerprints, and tainted publishers propagate taint to consumers.

---

## 4. `@glassgate/sdk` Repository Strategy

- **Now (Rapid Evolution):** Keep `@glassgate/sdk` inside this monorepo (`packages/sdk`) so contracts, MCP event schemas, typecheck, and end-to-end integration tests stay strictly synchronized.
- **When Publishing Publicly / Multi-Language (Python, Go):** Split or mirror into a dedicated `glassgatehq/glassgate-sdk` repository under a permissive license (`MIT` or `Apache-2.0`) so closed-source applications can depend on the untrusted client SDK without AGPL-3.0 copyleft friction on the server.
