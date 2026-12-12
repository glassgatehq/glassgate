# Privacy & Data Handling

Glassgate is built around **data minimization**, **user-retained infrastructure**, and **explicit mediation boundaries**.

## Core Principles

1. **No Mandatory Chat Routing:** Ordinary conversations between you and your AI assistants stay with those AI providers. Glassgate only sees explicit tool calls, memory operations, and signing requests routed through its gateway.
2. **Metadata-First Activity Receipts:** By default, full tool payloads and message bodies are not persisted in audit logs. Receipts record which authenticated agent invoked which action, resource class metadata, policy revision, firewall verdict, destination, and outcome.
3. **Stateless Mode & Portable Memory:** Shared memory is opt-in per workspace and can be paused at any time via **Stateless Mode**. All confirmed memories can be exported in standard JSON or Markdown formats.
4. **No Secret Exports:** Credential listings, memory exports, and audit receipts never include plaintext secret values or private keys.
5. **Transient Signing Payloads:** Unsigned Git commit bytes queued for remote approval are stored encrypted with a short operational TTL (default 5 minutes) and purged automatically by `apps/worker` upon completion or expiry.
6. **Privacy-Preserving Telemetry (Opt-Out via Env):** Anonymous PostHog usage telemetry (`@glassgate/telemetry`) is strictly allowlist-filtered and metadata-only (opaque hashed instance ID, event names, provider/client enums, latency, and counts — never secrets, PII, emails, URLs, prompts, memory text, tool args, or Space names; `$process_person_profile: false` and `$geoip_disable: true`). Operators can disable it completely via `GLASSGATE_TELEMETRY=false` (or `DO_NOT_TRACK=1`).
7. **Configurable Retention:** Activity receipts default to 30 days retention and are automatically swept by `apps/worker`. Encrypted backups follow whatever retention schedule the operator configures.

## Honest Data-Flow & Subprocessor Boundaries

When you self-host Glassgate on your own infrastructure (for example, an EU VPS or private server), your control-plane database and logs stay on hardware you control. However, you should account for third parties you explicitly connect:

- **External AI providers (Anthropic, OpenAI, Google, etc.):** Any tool output returned through `/mcp` to an external AI client is transmitted to and processed by that provider under their terms and jurisdiction.
- **Connected SaaS / MCP services:** Tool calls dispatched by `apps/executor` communicate directly with the upstream services you choose to connect.
- **Optional Apple Push Notification service (APNs) & Push Relay:** On self-hosted instances, iPhone push starts **off** by default. If you opt in to the stateless open-source **Glassgate Push Relay** (`https://push.glassgate.org`, configured in Web Settings), `apps/worker` sends only an opaque wake-up ping (your iPhone's APNs device token and generic alert type — never secrets, tool arguments, diffs, emails, Space names, DB UUIDs, or your server URL), authenticated with a local Ed25519 keypair. The relay stores no device tokens or user data. If you use Direct APNs instead, Glassgate sends only an opaque `approvalId` handle and generic alert copy directly to Apple APNs. In both modes, Apple observes delivery metadata (device token and timestamps).
- **Optional external Semantic Firewall providers:** By default, the Semantic Tool Firewall runs locally (heuristics + optional local CPU ONNX sidecar `apps/firewall`). If you explicitly configure optional third-party System One providers (such as Cloudflare Workers AI or TypeSafe), the evaluated firewall prompt state is sent to that provider.
- **Optional runtime model downloads:** If the `firewall` container is enabled in Docker Compose, it downloads the open-weight `Horizon-Labs/prompt-injection-guard-small` ONNX model from Hugging Face Hub on first startup and caches it locally in the `firewall_hf_cache` volume.
