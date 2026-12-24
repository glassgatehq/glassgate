# Changelog

All notable changes to Glassgate will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html) (pre-1.0 releases may include breaking changes documented with explicit migration notes).

## [Unreleased]

### Fixed
- **Supabase Optional `project_ref` Attachment at Connect Time & Scoped-App Guidance (`@glassgate/contracts`, `@glassgate/integrations`, `@glassgate/database`, `apps/api`, `apps/web`):**
  - Added additive forward-only migration `0036_upstream_oauth_allowed_resources.sql` persisting `allowed_resources` on `upstream_oauth_states` so OAuth connections preserve user-configured scope limits across the redirect/callback flow.
  - Added `resolveProviderMcpConnectionConfig` (`@glassgate/integrations`) to automatically attach `?project_ref=<ref>` to the Supabase MCP endpoint (`https://mcp.supabase.com/mcp`) whenever an optional project ref is supplied at connect time (via general OAuth sign-in, custom OAuth app sign-in, or token creation), while preserving other query parameters (such as `read_only=true`), rejecting invalid or multi-project values fail-closed (`INVALID_SUPABASE_PROJECT_REF`), and preventing post-connect project-ref mutation on `PATCH /v1/connections/:id` (`SUPABASE_PROJECT_REF_IMMUTABLE`) so OAuth resource bindings and discovered tools stay in sync.
  - Surfaced **Project ref (optional)** directly in the **Connect Supabase** modal (kept read-only after connecting in **Manage App → Edit**) and added plain-language guidance in the Connect modal recommending a custom scoped app on Supabase (and noting custom-app support for other OAuth providers) so users know they can limit access at the provider instead of granting broad account-wide sign-in.

## [ios-0.4.0] - 2026-12-24

### Added
- **App Store Privacy Manifest & Compliance Hardening (`apps/ios`, `.github/workflows/release-ios.yml`):**
  - Added Apple Privacy Manifest (`apps/ios/Glassgate/PrivacyInfo.xcprivacy`) bundled into `Glassgate.app`, declaring `NSPrivacyTracking = false`, Required Reason API `NSPrivacyAccessedAPICategoryUserDefaults` (`CA92.1`), and unlinked non-tracking analytics data types (`NSPrivacyCollectedDataTypeProductInteraction`, `NSPrivacyCollectedDataTypeDeviceID`), with a fail-closed archive check in `.github/workflows/release-ios.yml` and unit tests verifying the bundled manifest and `Info.plist`.
  - Added `ITSAppUsesNonExemptEncryption = false` (standard Apple OS HTTPS/TLS and CryptoKit digital signatures only) and `NSLocalNetworkUsageDescription` to `apps/ios/project.yml` / `apps/ios/Glassgate/Info.plist`.
  - Added an on-device **Privacy → Anonymous Telemetry** opt-out toggle in **Device** (`DevicesView.swift`).

### Fixed
- **iOS App Review Readiness (`apps/ios`):**
  - Removed the alpha channel from `apps/ios/Glassgate/Assets.xcassets/AppIcon.appiconset/AppIcon.png` (`1024x1024` opaque sRGB RGB PNG) to prevent `ITMS-90717` icon rejections.
  - Updated `NSFaceIDUsageDescription` (removing the retired Git commit signing reference) and clarified `NSCameraUsageDescription`.
  - Handled explicit `AVCaptureDevice.authorizationStatus(for: .video)` states in `QRScannerView.swift` with an optional **Open iOS Settings** action when camera access is denied, while keeping manual pairing accessible and hiding the viewfinder reticle when the camera is unavailable.
  - Updated the Diagnostics push-notification hint in `DevicesView.swift` to reflect the 1-click self-hosted iPhone Push Relay.

## [0.5.2] - 2026-12-14

### Fixed
- **Full MCP `2026-07-28` Wire Compliance with Legacy Backward Compatibility (`apps/api`):**
  - Added an era-aware MCP `2026-07-28` response decorator (`apps/api/src/routes/mcp-protocol-2026.ts`) so `tools/list`, `tools/call`, `prompts/list`, `prompts/get`, `resources/list`, `resources/templates/list`, `resources/read`, and `events/*` include required `resultType: "complete"` (SEP-2322), required `ttlMs` + `cacheScope: "private"` caching hints on cacheable operations (SEP-2549), `_meta["io.modelcontextprotocol/serverInfo"]` (SEP-2575), deterministic `tools/list` ordering, `Mcp-Name` header validation with SEP-2243 `=?base64?...?=` decoding (`-32020`), and SEP-2164 `-32602` error mapping for missing resources — while keeping legacy clients (`2025-11-25`, `2025-06-18`, `2025-03-26`, `2024-11-05`, `2024-10-07`) completely untouched.
  - Included Glassgate's tenant- and profile-scoped dynamic `instructions` in `server/discover`, advertised accurate `tools`/`resources`/`prompts` capabilities without requiring `subscriptions/listen`, and always initialized core `McpServer` list handlers so restricted profiles return empty lists (`[]`) instead of `-32601 Method not found`.
- **OAuth 2.1 / RFC 8252 §7.3 Dynamic Loopback Redirect URIs for CIMD & RFC 9207 Issuer Parameter (`apps/api`, `apps/web`):**
  - Implemented RFC 8252 §7.3 loopback-port matching (`apps/api/src/oauth-redirect.ts`) across `/oauth/authorize`, `/v1/oauth/consent/info`, and `/v1/oauth/consent/decision` so native clients using static Client ID Metadata Documents (CIMD) with portless loopback URIs (such as OpenCode V2's `https://opencode.ai/oauth/opencode/client.json`) work with ephemeral ports while enforcing exact host/path/query matching, blocking non-loopback/dot-segment/fragment/credential abuse, and keeping exact `redirect_uri` verification at `/oauth/token`.
  - Advertised `authorization_response_iss_parameter_supported: true` and emitted the RFC 9207 `iss` parameter on OAuth authorization responses (allow and deny) per MCP `2026-07-28` (SEP-2468).

## [0.5.1] - 2026-12-13

### Security
- **Zero-Trust Default-Deny Agent Handoffs & Cross-Profile Escalation Guard (`@glassgate/contracts`, `@glassgate/database`, `apps/api`, `apps/web`):**
  - Added additive forward-only migration `0035_handoff_routing_and_permissions.sql` introducing per-profile `handoff_routing` (default `off` — fail closed), `FORCE ROW LEVEL SECURITY`-isolated `agent_handoff_routes` directed rules (`agent`/`profile` → `agent`/`profile` with `allow` | `ask` | `deny` precedence), and `agent_bus_events.approval_status` (`approved` | `pending_approval` | `rejected`).
  - Blocked unrestricted workspace-wide agent-to-agent communication: agents with `off` profiles cannot publish, read inboxes, subscribe to `agent.topic.published`, or enumerate peer agents via `bus_agents`; cross-profile handoffs require an explicit route, and any handoff from a narrower/tainted profile to a higher-privilege profile automatically tightens to `pending_approval` (invisible to the target until approved by the owner in **Handoffs**).

### Fixed
- **ChatGPT & MCP `2025-06-18` Protocol Compatibility (`@glassgate/contracts`, `apps/api`, `skills/glassgate-mcp/SKILL.md`):**
  - Added `'2025-06-18'` and `'2024-10-07'` to `SUPPORTED_MCP_PROTOCOL_VERSIONS` so ChatGPT, Claude, and Cursor MCP clients sending `MCP-Protocol-Version: 2025-06-18` are no longer rejected with `-32022`.
  - Registered `bus_publish`, `bus_inbox`, `bus_agents`, and `bus_ack` with proper MCP tool `annotations` (`readOnlyHint`, `idempotentHint`), added flexible target resolution (`to` accepting agent name, client type, or UUID), exposed `handoff__peers` / `handoff__send` / `handoff__inbox` / `handoff__ack` through `search_capabilities` + `execute_capability` (working even when a client caches an older `tools/list`), and documented Handoffs in `skills/glassgate-mcp/SKILL.md`.
- **Automatic Next-Turn Handoff Pickup, Live `GET /mcp` SSE Push & Conversation Deletion (`apps/api`, `apps/web`):**
  - Proactively piggybacked `pendingHandoffs` on `glassgate_context`, `search_capabilities`, and `execute_capability` responses so pull-only clients (ChatGPT, Claude, OpenCode, Cursor) automatically see waiting handoffs on their next Glassgate turn, and added live Streamable HTTP SSE (`GET /mcp` `Accept: text/event-stream`) `notifications/message` push when handoffs are enabled.
  - Added **Permissions ("Who can talk to whom")**, **Needs your approval** review cards (`Approve & send` / `Block`), per-agent pickup badges (`Auto-wake`, `Listening live`, `On next turn`, `Handoffs off`), honest per-app setup guidance, **Delete conversation** (`DELETE /v1/events/bus/threads/:threadId`), and **Clear all conversations** (`DELETE /v1/events/bus`) in **Handoffs (Beta)** and **Profiles**.

### Upgrade Notes
- **Forward-only database migration (`0035_handoff_routing_and_permissions.sql`):** Strictly additive. Existing Security Profiles default to `handoff_routing = off` (fail closed); turn on Handoffs and add allowed routes under **Handoffs → Permissions** (or **Profiles**) for the specific agents/profiles you want collaborating.

## [0.5.0] - 2026-12-13

### Added
- **Memory Vaults v2 (`@glassgate/database`, `@glassgate/contracts`, `@glassgate/memory`, `apps/memory-inference`, `apps/api`, `apps/worker`, `apps/web`, `compose.yaml`):**
  - Additive forward-only migration `0033_memory_v2_foundation.sql` with `FORCE ROW LEVEL SECURITY` across all new tables (`memory_source_chunks`, `memory_summary_nodes`, `memory_briefings`, `memory_entities`, `memory_relations`, `memory_entity_mentions`, `memory_conflicts`), vault archetypes & `personal_private` user-scoped RLS isolation, bi-temporal validity (`valid_from`, `valid_until`, `superseded_by_id`), utility feedback counters, taint/provenance/quarantine fields, and conditional `pgvector` `halfvec` HNSW indexes.
  - Dedicated `internal_mesh`-only CPU ONNX inference sidecar (`apps/memory-inference`, ON by default in `compose.yaml`, isolated from `apps/firewall`) exposing `/v1/embeddings` (`Snowflake/snowflake-arctic-embed-m-v2.0` INT8 ONNX, Apache-2.0) and `/v1/rerank` (`hindsight-ai/hs-rerank-1` INT8 ONNX, MIT), with `GLASSGATE_EMBEDDING_URL` / `GLASSGATE_RERANK_URL` overrides for Ollama, OpenAI, Voyage, or FTS+Graph-only mode (`disabled`).
  - SQL-first 5-stage hybrid retrieval eliminating the 500-row ceiling: PostgreSQL GIN FTS + `pgvector` 0.8+ `halfvec` HNSW (`hnsw.iterative_scan = relaxed_order`) + bounded 1–2 hop recursive CTE Knowledge Graph + RRF fusion + cross-encoder reranking + MMR diversity + **Recall X-Ray (`explain`)** + **Premise-Resistance `supersededWarnings[]`**.
  - 4-layer OWASP ASI06 memory security: Write-Time Taint Quarantine (`quarantine_working` | `propose_flagged` | `block`), read-time trust-tier framing, hardware Face ID / Touch ID step-up read approval (`ask_read`) for restricted vaults, and 1-click agent/session poisoning quarantine (`POST /v1/memory/quarantine`).
  - Six new compact MCP tools (`memory_working`, `memory_timeline`, `memory_graph`, `memory_expand`, `memory_correct`, `memory_feedback`), MCP Vault Resource Templates (`glassgate://vaults/{slug}/briefing`, `glassgate://vaults/{slug}/core`), proactive `supersededWarnings` piggybacking in `search_capabilities`, `apps/worker` sleep-time consolidation jobs (embedding backfill, graph sync, Type I/II contradiction scan, briefing compilation, recurring episodic `skill_promotion`, TTL sweep), Universal Importer (ChatGPT/Claude/Mem0/Obsidian `[[wikilinks]]`), frontmatter Markdown export, and Web Cockpit UI upgrades in `/memory` and `/profiles`.
- **MCP Events, Handoffs UI & `@glassgate/sdk` (Beta) (`@glassgate/contracts`, `@glassgate/database`, `@glassgate/integrations`, `@glassgate/sdk`, `apps/api`, `apps/executor`, `apps/worker`, `apps/web`):**
  - Added dual-era MCP Events support (`2025-11-25` `initialize` + `2026-07-28` `server/discover`) across `events/list`, `events/subscribe`, `events/unsubscribe`, `events/poll`, and `events/stream` SSE push with strict header/version validation (`-32020`, `-32022`), Standard Webhooks dual-key rotation signing, DNS-pinned SSRF-guarded outbound delivery, and clock-driven replay deduplication.
  - Added additive PostgreSQL migration `0034_mcp_events_and_agent_bus.sql` (`FORCE ROW LEVEL SECURITY` on all 6 tables, strict `glassgate_executor`-only ACL isolation for `mcp_event_subscription_secrets`, and column-scoped compound `ON DELETE SET NULL` foreign keys).
  - Added cross-vendor agent handoff tools (`bus_publish` with idempotency `once` key, server-side hop chains & anti-delimiter-spoof sanitization, `bus_inbox` with `0–45s` same-turn long-poll & duplicate webhook suppression, `bus_ack`, `bus_agents`, and `glassgate://bus/threads/{threadId}` hydration), zero-leak opaque wake mode, per-target turn-cap pausing (`held` deliveries with human `Send now` / `Skip`), and Grok Bot Routine wake targets.
  - Added the **Handoffs (Beta)** view in the Web Cockpit (`/events`, `/handoffs`) with live connected-agent status, grouped two-pane handoff conversations with inline human reply, auto-wake management, paused-delivery controls, and copyable quick-start prompts.
  - Added draft TypeScript client library `@glassgate/sdk` (`packages/sdk`) with multi-provider adapters (`openai`, `anthropic`, `ai-sdk`, `google`) and runnable examples.

### Upgrade Notes
- **Zero-collation-mismatch PostgreSQL + `pgvector` upgrade (`glassgate-postgres`):** `compose.yaml` now uses `ghcr.io/glassgatehq/glassgate-postgres` (built directly on `postgres:17.4-alpine` + `pgvector 0.8.0` via `infra/docker/Dockerfile.postgres`), matching the exact Alpine/musl base OS and collation of existing `postgres:17.4-alpine` volumes — no dump/restore or `REINDEX DATABASE` required.
- **Order-independent & zero-downtime migrations (`0033_memory_v2_foundation.sql`, `0034_mcp_events_and_agent_bus.sql`):** Both migrations are strictly additive and backward-compatible with the previous `api`/`web` image. Running `migrate` before recreating `postgres` stays healthy (FTS + Graph + JSONB fallback), and re-running `migrate` after recreating `postgres` automatically enables `vector`, converts existing JSONB embeddings into `halfvec` in SQL, and creates the partial HNSW indexes. Existing memories are asynchronously backfilled into the Knowledge Graph and `pgvector` by `apps/worker`.

## [macos-0.3.1] - 2026-12-12

### Fixed
- **Self-Update Relaunch & Server-Authoritative Web Cockpit URL (`apps/macos`):** Dismiss attached update sheets and windows before terminating during **Install & Relaunch**, spawn the relaunch helper in a detached session (`POSIX_SPAWN_SETSID`) that waits for the previous PID to exit cleanly (plus single-instance cleanup on launch when upgrading from older builds), and resolve **Open Web Cockpit** from the server's configured `webOrigin` (with `/.well-known/oauth-client.json` `client_uri` discovery fallback).

### Changed
- **Independent macOS Release Track (`apps/macos`):** Reads companion version dynamically from bundle metadata and resolves `macos-v*` releases cleanly across server-only `v*` updates.

## [0.4.0] - 2026-12-12

### Added
- **Self-Hosted iPhone Push Relay & Web Settings (`@glassgate/database`, `@glassgate/integrations`, `apps/api`, `apps/worker`, `apps/web`):** Added additive migration `0032_instance_push_settings.sql` with PostgreSQL column-level secret isolation (blocking `glassgate_app` from `SELECT`ing relay private keys/tokens), 1-click Ed25519 Proof-of-Possession + Proof-of-Work push relay enrollment (`POST /v1/instance/push-settings/enroll-relay`), IP-pinned SSRF-guarded custom relay support (step-up gated), automatic 30-day relay certificate renewal + `410 Unregistered` dead-token pruning + burst coalescing + transient retry in `apps/worker`, an **iPhone Push Notifications** configuration card in **Settings → General**, and a 1-click post-pairing push prompt right after pairing a new iPhone in **Devices** (zero iOS app release required).

### Fixed
- **Configurable Long-Running MCP Tool Timeouts (`@glassgate/integrations`, `apps/api`, `apps/executor`, `compose.yaml`):** Added `GLASSGATE_MCP_TOOL_TIMEOUT_MS` (default `180000` ms / 3 min, clamped `5000`–`600000` ms) for upstream federated MCP `tools/call` executions while keeping MCP initialization/discovery handshakes fast (`15000` ms), raised Fastify `requestTimeout` on `apps/api` and `apps/executor`, and switched timed `fetchExecutor()` calls to `node:http`/`node:https` (`nodeFetchWithTimeout`) so long-running tools (such as deep research) are not prematurely aborted by undici's 300s `headersTimeout` ceiling or hardcoded 20–25s `AbortSignal` timeouts.

### Upgrade Notes
- **Forward-only database migration (`0032_instance_push_settings.sql`):** Adds the singleton `instance_push_settings` table (default `mode = 'off'`) with column-level ACLs isolating relay credentials to `glassgate_worker`. Docker Compose runs `migrate` automatically on startup.
- **Backward compatible:** Existing self-hosted `.env` files, `APNS_*` configurations, and shipped iOS/macOS companions continue working without modification; no iOS app update is required to enable the self-hosted Push Relay (`https://push.glassgate.org`) from Web Settings.

## [0.3.1] - 2026-12-12

### Security
- **Self-Hosted & Edge Hardening (`apps/api`, `apps/web`, `compose.yaml`, `compose.traefik.yaml`, `compose.tunnel.yaml`, `infra/deploy/`, `scripts/`):**
  - Added [`compose.tunnel.yaml`](./compose.tunnel.yaml) for zero-open-port Cloudflare Tunnel ingress (no `/var/run/docker.sock` and `ports: !reset []` for zero-downtime `docker rollout`) and updated `infra/deploy/deploy-zero-downtime.sh` and `infra/deploy/auto-update.sh` to auto-select `tunnel` mode when `CLOUDFLARE_TUNNEL_TOKEN` is configured (`GLASSGATE_EDGE_MODE=tunnel|traefik`).
  - Generated distinct per-role runtime PostgreSQL passwords (`GLASSGATE_DB_APP_PASSWORD`, `GLASSGATE_DB_EXECUTOR_PASSWORD`, `GLASSGATE_DB_WORKER_PASSWORD`) by default in `scripts/install.sh` and `scripts/init-env.sh` so runtime containers never share the `glassgate_owner` password.
  - Replaced direct `/var/run/docker.sock` mounting on internet-facing Traefik in `compose.traefik.yaml` with an internal-only read-only `docker-socket-proxy` (`CONTAINERS=1`, `POST=0`, `EXEC=0`, `SECRETS=0`, `AUTH=0`) and added `read_only: true` + `cap_drop: [ALL]` (`NET_BIND_SERVICE` only on Traefik).
  - Hardened Cloudflare Turnstile verification (`apps/api/src/turnstile.ts`, `auth-routes.ts`) to fail closed on missing/mismatched `action` and verify `data.hostname` against `GLASSGATE_WEB_ORIGIN`.
  - Added opt-in `GLASSGATE_TRUST_CF_CONNECTING_IP` support (`apps/api/src/config.ts`, `app.ts`) for per-client rate limiting and Turnstile `remoteip` behind origin-locked Cloudflare proxies (default `false` to prevent spoofing).
  - Filtered build-time loopback URLs (such as `http://localhost:4000`) out of production `Content-Security-Policy` `connect-src` directives in `apps/web/src/proxy.ts`.

### Added
- **Multi-Account Connected Apps & Per-Account Profile Access (`@glassgate/database`, `apps/api`, `@glassgate/approvals`, `@glassgate/policy`, `apps/web`):**
  - Added additive migration `0031_connected_apps_and_account_grants.sql` introducing `connected_apps` (`UNIQUE (workspace_id, app_key)`), `connections.app_id`, and `profile_account_grants` with `FORCE ROW LEVEL SECURITY` and least-privilege role grants, keeping `permission_profiles.allowed_scopes` synchronized for full backward compatibility.
  - Upgraded the Web Cockpit to group accounts under one logical App row in **Connected Apps** (with clickable inline account chips, **Add another account**, Manage Sheet account switcher, and multi-account Profile Access tabs) and an **App → nested Accounts** hierarchy with independent per-account and per-tool rules in **Profiles** and **Agents**.
  - Made the `/mcp` gateway account-aware: `glassgate_context` and `search_capabilities` surface `connectionId` and non-secret `account` labels, `request_access` fails closed with `ACCOUNT_SELECTION_REQUIRED` when multiple accounts of the same provider are locked, `execute_capability` fails closed with `CAPABILITY_AMBIGUOUS` on colliding unqualified tool names, `direct` tool mode disambiguates colliding tools with account labels in descriptions, federated tool approvals surface `Account` in Trusted Verified Facts, and Safety Shield deduplicates already owner-approved tool digests across sibling accounts of the same logical app.

### Changed
- **Independent Monorepo Release Tracks & Cloud iOS Pipeline (`.github/workflows/`, `scripts/bump-version.mjs`, `apps/macos`, `apps/ios`, `apps/web`):** Decoupled releases into three independent tag tracks inside the single monorepo—Server & Web (`v*`, GHCR + GitHub Latest Release), macOS Companion (`macos-v*`, signed & notarized Universal `.dmg`/`.zip` with `make_latest: false`), and iOS Companion (`ios-v*` / manual dispatch → automated cloud `xcodegen` + simulator tests + signed archive → App Store Connect / TestFlight)—added subsystem path filtering to `ci.yml`, `build-images.yml`, and `nightly.yml`, switched iOS and macOS telemetry/version lookups to read bundle metadata dynamically, and updated `MacAppUpdater` and `/api/downloads` to resolve `macos-v*` releases cleanly across server-only `v*` updates.

### Fixed
- **Per-App Bundled MCP Tool Review & One-Click Accept All (`apps/api`, `apps/web`):** Bundled flagged MCP tools per connected app across **Overview**, **Approvals**, and **Safety Shield** with expandable tool details and a bulk `POST /v1/firewall/connections/:id/tools/review` (**Accept all** / **Block all**) flow.
- **Custom MCP App Identity Isolation (`apps/web`, `apps/api`):** Keyed custom (`remote_mcp` / `custom_mcp`) connections by their endpoint identity (`remote_mcp:<origin><path>`) instead of the shared `remote_mcp` provider slug so distinct custom apps display their own name, icon, and brand instead of collapsing under a single "Connected accounts" label.
- **macOS Companion Self-Update Relaunch & Server-Authoritative Web Cockpit URL (`apps/macos`, `apps/api`):** Dismiss attached update sheets and windows before terminating during **Install & Relaunch**, spawn the relaunch helper in a detached session (`POSIX_SPAWN_SETSID`) that waits for the previous PID to exit cleanly (plus single-instance cleanup on launch when upgrading from older builds), and resolve **Open Web Cockpit** from the server's configured `webOrigin` (`GET /v1/account/overview`, `POST /v1/devices/enroll`, `GET /v1/auth/public-config`, with `/.well-known/oauth-client.json` `client_uri` discovery for existing deployments) instead of guessing by stripping `api.` from the API hostname.

### Upgrade Notes
- **Forward-only database migration (`0031_connected_apps_and_account_grants.sql`):** Adds `connected_apps`, nullable `connections.app_id`, and `profile_account_grants`, and backfills existing connections and profile scopes cleanly. Docker Compose runs `migrate` automatically on startup; take an encrypted backup (`scripts/backup-restore.sh`) before upgrading.
- **Backward compatible:** Existing `.env` files, macOS, iOS, Web, and MCP clients continue working without modification. Existing self-hosted deployments can optionally add dedicated `GLASSGATE_DB_{APP,EXECUTOR,WORKER}_PASSWORD` values (keeping `POSTGRES_PASSWORD` unchanged) and, when origin ingress is locked to Cloudflare (`compose.tunnel.yaml` or Cloudflare IP allowlist), set `GLASSGATE_TRUST_CF_CONNECTING_IP=true`.

## [0.3.0] - 2026-12-12

### Added
- **Memory Suggestion Notifications & Companion Review (`apps/api`, `apps/worker`, `apps/ios`, `apps/macos`, `apps/web`):** Emit metadata-only `memory.suggested` / `memory.updated` SSE outbox events and opaque `apns.notify_memory_suggestion` APNs pushes when agents propose memory updates, added account-wide `GET /v1/memory?scope=all&trustStatus=proposed`, and added native **Memory Suggestions** notifications, badges, detail sheets, and Save/Decline/Save All actions in the iOS and macOS companions (plus live SSE updates in Web Cockpit).
- **iOS Companion Offline Demo Mode & Custom URL Scheme (`apps/ios`):** Added an isolated offline Demo Mode (`GlassgateDemoMode.swift`) accessible from onboarding or demo pairing links/QR codes so users and App Store reviewers can explore approvals, Safety Shield, activity logs, and emergency pause without touching real Keychain sessions or hardware signing keys; added explicit `apps/ios/Glassgate/Info.plist` for `glassgate://` URL handling and local networking.

### Security
- **OAuth Connect CSRF Protection (`RFC 9700 §4.7.1`) (`apps/api`, `@glassgate/database`):** Added browser transaction cookie binding (`glassgate_conn_oauth_tx`, `HttpOnly`, `SameSite=Lax`, `Secure` on HTTPS) backed by additive migration `0030_upstream_oauth_tx_binding.sql` (`upstream_oauth_states.tx_hash`), verified with timing-safe comparison on `/v1/connections/oauth/callback` so third-party OAuth authorization codes cannot be attached to an attacker's workspace.
- **Upstream OAuth Endpoint Scheme & SSRF Validation (`@glassgate/integrations`, `apps/api`, `apps/web`):** Strictly validated untrusted remote MCP `authorization_endpoint`, `token_endpoint`, and `resource_documentation` URLs via `assertSafeBrowserAuthorizeUrl()` / `assertAllowedMcpUrl()` (blocking `javascript:`, `data:`, embedded credentials, private IPs, and internal hosts) and added client-side `sanitizeOAuthAuthorizeUrl()` guards before all browser navigations and fallback anchor links.
- **HTTP Security Headers & Runtime CSP (`apps/web`, `apps/api`):** Added runtime-aware `Content-Security-Policy`, `Strict-Transport-Security` (HTTPS non-loopback), `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy`, `Permissions-Policy`, and `Cross-Origin-Opener-Policy: same-origin-allow-popups` in `apps/web/src/proxy.ts` and `apps/api/src/app.ts`, and disabled Next.js `X-Powered-By` (`poweredByHeader: false`).
- **SSE `/v1/events` CORS Allowlist Enforcement (`apps/api`):** Replaced arbitrary `Origin` reflection on hijacked SSE responses with strict verification against the configured `allowedOrigins` set plus `Vary: Origin` and `X-Content-Type-Options: nosniff`.
- **Fail-Closed Default RLS Role in `withWorkspaceTransaction()` (`@glassgate/database`, `apps/api`):** Automatically drops `BYPASSRLS`/superuser login roles (`glassgate_api_login`, `glassgate_worker_login`, `postgres`) to their matching `NOBYPASSRLS` role (`glassgate_app` / `glassgate_worker`) whenever `options.role` is omitted, and added explicit `{ role: 'glassgate_app' }` to all 45 MCP route transaction call sites.
- **Cloudflare Clef Model Allowlist & Hosted Sidecar Guard (`@glassgate/contracts`, `@glassgate/firewall`, `apps/api`, `apps/executor`):** Restricted `cloudflareModel` to the strict `CLOUDFLARE_CLEF_MODELS` enum (`@cf/cloudflare/clef-flash`, `@cf/cloudflare/clef`, `@cf/cloudflare/clef-omni`) across schema validation, API service, provider client, backup export, and executor routes to prevent URL path injection against the Cloudflare API, and prevented hosted-mode firewall health probes from querying tenant-stored sidecar URLs.
- **Approval `grantTarget` Scope Containment (`@glassgate/approvals`, `apps/api`):** Hardened `resolveGrantTargetString()` to fail closed (`INVALID_GRANT_TARGET`) on any `grantTarget` that widens a `tool_always` / `trust_connection` approval or targets an unrelated connection, tool, or memory vault while preserving valid connection-to-tool narrowing.
- **Device Approval-Key Step-Up, Pairing Guards & Push/Revoke IDOR Fixes (`apps/api`):** Required fresh step-up verification for approval-key rotation or non-device-session enrollment on `/v1/user-devices/:id/approval-key`, blocked `recovery` and `device_enroll` sessions from minting `/v1/devices/pairing-challenge` tokens, enforced device ownership / workspace-owner authorization on `/v1/devices/:id/revoke` (without cascading account-level revocation onto another user), and enforced `user_id` ownership on `/v1/push/register`.
- **Approval Dispatch Vault Routing & Fail-Closed Firewall Enforcement (`apps/api`):** Enforced per-profile `memoryRouting` vault restrictions and after-execute firewall scanning on built-in `memory_*` and `github_read_file` approval dispatches (and `memory_bank_update` in `/mcp`), and switched federated MCP after-execute firewall error handling from fail-open to fail-closed in `enforce` mode.
- **Executor Credential Revocation, Local-MCP Guard & IPv6 SSRF Hardening (`apps/executor`, `@glassgate/integrations`, `apps/api`):** Joined `credential_refs` and `connections` inside `resolveSealedSecretHandle()` to reject revoked credentials/connections at unwrap time, gated `allowInsecureLocal` behind executor server configuration (`GLASSGATE_ALLOW_LOCAL_MCP` / non-production), upgraded `isBlockedIp()` to full 8-group IPv6 parsing (blocking uncompressed loopback/IPv4-mapped, NAT64 `64:ff9b::/96` & `64:ff9b:1::/48`, 6to4, Teredo, site-local, zone IDs, IPv4 TEST-NET, and trailing-dot internal hostnames), and removed direct `encrypted_credentials` deletion from `DELETE /v1/workspaces/:id` (relying on `credential_refs` `ON DELETE CASCADE` to uphold privilege separation).

### Fixed
- **Direct Memory Bank Updates & Secret-Redacted Memory Writes (`@glassgate/memory`, `apps/api`, `apps/web`):** Merged direct (`Write`-profile) `memory_bank_update` edits into existing confirmed Memory Bank documents in place (scoped by `vault_id`), downgraded firewall-redacted or secret-like direct memory writes to `proposed` with secret warnings instead of silently auto-confirming, enforced `memory_vault` per-agent rules and explicit workspace `memory.write` policy rules, and advertised `memory:write` in OAuth discovery metadata.
- **Native Multi-Arch Container Builds & Atomic Manifest Publishing (`build-images.yml`, `nightly.yml`):** Replaced QEMU `linux/arm64` emulation with native `ubuntu-24.04-arm` runners alongside `ubuntu-latest` (`linux/amd64`) to eliminate intermittent Next.js/`@vercel/og` `SIGILL` build crashes, and switched to two-stage digest builds with atomic `docker buildx imagetools create` manifest tagging so `:latest`/release tags are never partially published across services.

### Upgrade Notes
- **Forward-only database migration (`0030_upstream_oauth_tx_binding.sql`):** Adds nullable `tx_hash` column to `upstream_oauth_states`. Docker Compose runs `migrate` automatically on startup; take an encrypted backup (`scripts/backup-restore.sh`) before upgrading.
- **In-flight OAuth connect flows:** Any browser OAuth connect popup opened *before* upgrading to `0.3.0` and completed *after* upgrading will be asked to restart the connect flow once so it carries the new `glassgate_conn_oauth_tx` browser binding cookie.
- **Backward compatible:** Existing macOS, iOS, Web, and MCP clients continue working without modification.

## [0.2.0] - 2026-12-11

### Added
- **Call-Count Permission Leases, Connection Trust Approvals & Custom MCP Icons (`#42`):**
  - Added `lease_calls_5` (allow next 5 calls with atomic use countdown) and `trust_connection` approval grant modes across `@glassgate/contracts`, `@glassgate/approvals`, `@glassgate/firewall`, `apps/api`, `apps/web`, `apps/macos`, and `apps/ios`, backed by additive migration `0029_permission_rule_call_leases.sql` (`agent_permission_rules.remaining_uses`).
  - Improved custom MCP icon discovery (`@glassgate/integrations`) with safe HTTPS relative URL resolution, SVG/PNG preference, and OAuth callback/cockpit favicon fallbacks (`apps/api`, `apps/web`).
  - Added [`docs/getting-started/permissions-and-firewall.md`](docs/getting-started/permissions-and-firewall.md) explaining the two-gate Security Profile + Tool Firewall model and upgraded Overview, Approvals, and Connections UI.

### Fixed
- **PostHog Default MCP URL (`#40`):** Updated the PostHog connector catalog `defaultMcpUrl` (`@glassgate/integrations`) to `https://mcp.posthog.com/mcp?mode=tools` so PostHog exposes individual MCP tools instead of its single CLI-mode `exec` tool, enabling per-tool read/write classification, approvals, and firewall rules.
- **Connected Apps Catalog Alignment (`#39`):** Removed 9 unbacked placeholder entries (`filesystem`, `playwright`, `firecrawl`, `brave_search`, `postgres`, `dbt`, `snowflake`, `bigquery`, `datadog`) from `ConnectionsView` (`apps/web`) so the Connected Apps directory matches the backend `CONNECTOR_CATALOG` (`@glassgate/integrations`) 1-to-1.
- **Anonymous Usage Telemetry Default Key Fallback (`#41`):** Fixed `resolveTelemetryConfig()` in `@glassgate/telemetry` and `/api/runtime-config` in `apps/web` treating empty-string `GLASSGATE_POSTHOG_KEY=""` values injected by Docker Compose (`${GLASSGATE_POSTHOG_KEY:-}`) as an explicit key instead of falling back to the built-in OSS PostHog key unless opted out.

### Upgrade Notes
- **Forward-only database migration (`0029_permission_rule_call_leases.sql`):** Adds nullable `remaining_uses` (`CHECK (remaining_uses IS NULL OR remaining_uses >= 0)`) to `agent_permission_rules`. Docker Compose runs `migrate` automatically on startup; take an encrypted backup (`scripts/backup-restore.sh`) before upgrading.
- **Existing PostHog connections:** Connections created before `0.2.0` retain their saved `https://mcp.posthog.com/mcp` URL. Disconnect and reconnect PostHog after upgrading to switch existing connections to `https://mcp.posthog.com/mcp?mode=tools`.
- **Backward compatible:** Existing macOS, iOS, Web, and MCP clients continue working without modification.

## [0.1.3] - 2026-12-11

### Added
- **MCP `2025-11-25` OAuth & Protocol Compliance (`#36`):**
  - Added OAuth Client ID Metadata Document (CIMD) endpoints (`/.well-known/oauth-client.json` for Managed SaaS and public-HTTPS self-hosted instances, plus `/.well-known/oauth-client-local.json` for default `localhost:4000` self-hosted setups) and `GLASSGATE_OAUTH_CLIENT_METADATA_URL` override/opt-out support.
  - Updated upstream MCP OAuth discovery (`discoverUpstreamMcpOAuth`) to follow MCP `2025-11-25` client registration precedence (preconfigured > CIMD > cached/fresh DCR > manual credentials), parse `WWW-Authenticate` `scope` challenges, and forward RFC 8707 `resource` and `token_endpoint_auth_method` through `upstream_oauth_states` (`0028_mcp_oauth_2025_11_25.sql`) and `apps/executor` for both initial token exchange and refresh.
  - Upgraded the federated MCP client (`@glassgate/integrations`) to negotiate `2025-11-25`, send `MCP-Protocol-Version` on post-initialize requests, send `notifications/initialized`, and surface `403 insufficient_scope` re-auth challenges.
  - Added server-side CIMD support (`client_id_metadata_document_supported: true`) in Glassgate's OAuth 2.1 Authorization Server (`apps/api`) with SSRF guards, strict metadata validation, and multi-workspace isolation.
  - Made Custom App URL checks (`/v1/gateways/discover`) OAuth-aware and simplified the Connect modal to a single **Connect** action with manual API keys and custom OAuth credentials grouped cleanly under **Advanced**.
- **Device-Aware Companion App Downloads CTA & `/api/downloads`:**
  - Added a prominent bottom-left sidebar CTA (`Get Mac app` / `Get iPhone app` / `Download apps`), Devices page entry points, and `⌘K` Command Palette action opening a unified **Download Glassgate apps** modal.
  - Added a cached server-side `/api/downloads` route (`apps/web`) that resolves the latest GitHub Release assets for macOS (`.dmg`, `.zip`, `SHA256SUMS.txt`, release notes) and automatically activates Windows downloads when installers are attached (showing **Coming soon** in the meantime), with strict `https://` GitHub host allowlisting.
  - Wired the iPhone App Store link (`https://apps.apple.com/us/app/glassgate-companion/id6843949859`) with a desktop scannable QR code and optional `GLASSGATE_IOS_APP_URL` / `GLASSGATE_GITHUB_REPO` runtime overrides.

### Fixed
- **Custom App (`remote_mcp`) OAuth Credential Scoping & Secret Pinning (`#36`):** Scoped manual `workspace_oauth_apps` credentials per custom app origin (`remote_mcp:<origin>`) so separate custom apps do not overwrite each other's Client IDs, and moved manual `client_secret` sealing after OAuth discovery so `allowedHosts` pins to the discovered `token_endpoint` host rather than the MCP server host.
- **Cockpit Quick Start Step Selection & Dev Overlay:** Fixed an effect in `OnboardingDock` that snapped already-completed steps back to the next incomplete step when clicked, and disabled the idle Next.js dev indicator overlay so it no longer obscures the bottom-right Quick Start pill or bottom-left footer in local development.
- **Release & Nightly Workflow Artifact Downloads (`#37`):** Passed explicit artifact names (`macos-release`, `macos-nightly`) to `actions/download-artifact@v8` in `.github/workflows/release.yml` and `.github/workflows/nightly.yml`.

### Upgrade Notes
- **Forward-only database migration (`0028_mcp_oauth_2025_11_25.sql`):** Adds nullable `resource` and `token_endpoint_auth_method` columns to `upstream_oauth_states`. Docker Compose runs `migrate` automatically on startup; take an encrypted backup (`scripts/backup-restore.sh`) before upgrading.
- **Optional new environment variables:** `GLASSGATE_OAUTH_CLIENT_METADATA_URL`, `GLASSGATE_IOS_APP_URL`, and `GLASSGATE_GITHUB_REPO` (all optional with safe defaults).
- **Backward compatible:** Existing macOS, iOS, Web, and MCP clients continue working without modification.

## [0.1.2] - 2026-12-11

### Security
- **Resolved all 27 GitHub Dependabot vulnerability alerts (`#20`):**
  - Upgraded `zod` from `3.25.76` to `4.6.7` across all workspace packages to remediate `CVE-2023-54404` (`GHSA-mrhx-c7xc-m3w5`, High — OOM via oversized constrained collections), migrated `z.record(key, value)` call sites and `zodToJsonSchema()` to Zod v4 internals, and preserved full API backward compatibility for older macOS/iOS companion clients (`UuidSchema` via `z.guid()` matching Zod v3 / PostgreSQL UUID acceptance and unchanged OpenAPI 3.1.0 schema output).
  - Upgraded `vitest` (and `@vitest/mocker`) from `4.1.2` to `5.1.2` (`#20`, `#32`) across all workspaces to remediate `CVE-2026-84373` (`GHSA-82fw-gwwq-j7x9`) and `CVE-2026-112949` (`GHSA-qxg6-89mg-rqv8`).
  - Removed unused `drizzle-kit` and `drizzle-orm` dependencies from `packages/database/package.json`, eliminating the legacy transitive `esbuild@0.18.20` (`GHSA-67mh-4wv8-2f99`).

### Changed
- **Runtime & tooling dependencies (`#16`, `#21`, `#32`, `#33`, `#34`):** Updated `next` (`16.5.1`), `jose` (`6.3.0`), `lucide-react` (`1.88.0`), `turbo` (`2.11.14`), `@types/node` (`22.20.7`), `@types/react` (`19.3.3`), `@types/react-dom` (`19.3.0`), and Python ONNX firewall sidecar requirements (`fastapi>=0.167.0`, `uvicorn[standard]>=0.56.0`, `onnxruntime>=1.32.0`, `transformers>=5.27.0`, `huggingface-hub>=2.7.0`, `numpy>=2.5.5`, `pydantic>=2.14.4`).
- **CI/CD & Dependabot hygiene (`#21`, `#32`):** Updated GitHub Actions workflows (`actions/checkout@v7`, `actions/setup-python@v7`, `actions/upload-artifact@v7`, `actions/download-artifact@v8`, `softprops/action-gh-release@v3`, and Docker actions v4/v6/v7) to Node 24 / ESM releases, added Node LTS and major-version guardrails to `.github/dependabot.yml`, and updated `NOTICE` and the Web Cockpit Open-Source Notices panel.
- **Documentation (`#19`):** Simplified `README.md` for clearer onboarding and quick-start navigation.

### Upgrade Notes
- **No database migrations required:** No SQL migration files were added or modified since `v0.1.1`.
- **Backward compatible:** Existing macOS (`v0.1.0`/`v0.1.1`), iOS, Web, and MCP clients continue working without modification.

## [0.1.1] - 2026-12-10

### Fixed
- **macOS Companion startup crash (`#17`):** Fixed an `EXC_BREAKPOINT` / `_dispatch_assert_queue_fail` startup crash in notarized universal macOS builds compiled with Xcode 16 / Swift 6.1 by switching notification permission requests to Swift's native `async` `UNUserNotificationCenter.requestAuthorization(options:)` and isolating background `URLSession` delegate callbacks (`GlassgatePinnedSessionDelegate` and `MacUpdateDownloadDelegate`) in `nonisolated static` factories.

## [0.1.0] - 2026-12-10

Initial open-source release of Glassgate under **GNU AGPL-3.0-only**.

### Added
- **Streamable HTTP `/mcp` Gateway & OAuth 2.1:** Router and direct MCP modes (`/mcp` and workspace-scoped `/w/<workspaceId>/mcp`) with OAuth 2.1 + PKCE + Dynamic Client Registration, multi-provider connector catalog, REST virtualizer, and federated remote MCP client.
- **Privilege-Separated Control Plane:** Strict process isolation across `apps/api`, `apps/executor` (exclusive holder of `GLASSGATE_ROOT_WRAPPING_KEY`, AES-256-GCM envelope encryption, non-serializable host-pinned `SecretHandle`, SSRF/redirect guards), `apps/worker` (transactional outbox, opaque APNs push, retention sweeper), and `apps/web` (Next.js 16 cockpit).
- **Spaces & PostgreSQL `FORCE ROW LEVEL SECURITY`:** Multi-workspace isolation enforced via compound workspace foreign keys, transaction-scoped `SET LOCAL app.workspace_id`, and non-superuser `NOBYPASSRLS` database roles (`glassgate_app`, `glassgate_executor`, `glassgate_worker`).
- **Deterministic Policy Engine, Profiles & Scoped Read Leases:** Default-deny evaluation precedence, connection-ID scoped per-app/per-tool rules (`Off / View only / Ask first / Allow all`), live multi-agent profile synchronization, and Workspace Safety Ceilings.
- **Cryptographic Human Approvals & Instant Lockdown:** Canonical RFC 8785 operation digests, P-256 biometric device proofs (iOS Face ID / macOS Touch ID) and WebAuthn passkeys, single-use SQL compare-and-set execution grants, and one-click monotonic `security_epoch` global lockdown.
- **Semantic & Content Tool Firewall:** Layer 0 Unicode/ANSI normalization, HTML hidden-text stripping, deterministic secret/PII redaction, metadata-only session taint tracking, endpoint-verified app boundaries, optional zero-GPU local CPU ONNX sidecar (`apps/firewall`), and opt-in sealed BYOK System One scoring.
- **Portable Memory Vaults & Inert `SKILL.md` Skills:** First-class `memory_vaults` with `FORCE RLS`, per-vault `stateless` mode, per-profile memory routing (`read`, `propose`, `write`, `none`), BM25/entity retrieval, JSON/Markdown export, and inert `SKILL.md` playbooks.
- **Identity, Zero-Data-Retention Audit Receipts & Portable Backups:** WebAuthn passkeys, optional Google OIDC sign-in with account linking, recovery codes, metadata-first activity receipts with live SSE streaming, and secret-free configuration backup/restore.
- **Native SwiftUI Apple Companions (`apps/ios`, `apps/macos`):** Biometric P-256 approvals, RFC 7469 SPKI TLS pinning, Keychain token storage, live SSE inbox, floating macOS approval popup, and built-in verified GitHub Releases macOS updater (`SHA256SUMS.txt` + `codesign` Team ID verification).
- **Platform-Agnostic Self-Hosting & Release Automation:** Single-file pull-only `compose.yaml` (`ghcr.io/glassgatehq/glassgate-*`, multi-arch `linux/amd64` + `linux/arm64`), single-variable `GLASSGATE_DOMAIN` derivation, built-in `--profile tls` Caddy HTTPS, Tailscale/BYO reverse-proxy support, one-command `scripts/install.sh`, encrypted PostgreSQL backup helper (`scripts/backup-restore.sh`), and automated CI / Nightly / Release workflows.
