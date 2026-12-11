# MCP Clients, Connectors & Git Signing

## 1. Connecting AI Clients (Streamable HTTP `/mcp`)

Glassgate exposes standard MCP Streamable HTTP endpoints:

- **Account-routed endpoint:** `<GLASSGATE_PUBLIC_URL>/mcp`
- **Workspace-pinned endpoint:** `<GLASSGATE_PUBLIC_URL>/w/<workspaceId>/mcp`

### Tool Modes

- **Router mode (`?toolMode=router`, recommended for large toolsets):** Exposes compact discovery and execution meta-tools (`glassgate_context`, `search_capabilities`, `execute_capability`, `approval_status`, `request_access` when enabled by workspace & profile, `memory_*`, `skill_list`, `skill_get`) with progressive `inputSchema` disclosure so AI context windows stay small.
- **Direct mode (`?toolMode=direct`):** Exposes permitted federated tools directly in `tools/list` alongside MCP resources (`ui://` apps, resource templates, and clean connected-app instructions) and prompts.

### Authentication

1. **OAuth 2.1 + PKCE (`S256`) with Dynamic Client Registration:** Supported by OAuth-capable MCP clients (Claude, ChatGPT, OpenCode, etc.). Discovery metadata is served at `/.well-known/oauth-protected-resource` and `/.well-known/oauth-authorization-server`. During authorization (`/oauth/consent`), pick a **Security Profile** (`View Only`, `Ask First`, or a custom profile) rather than deciphering raw OAuth scopes.
2. **Scoped Bearer Token:** For editors or CLIs that accept static MCP headers (Cursor, VS Code, Codex CLI, custom scripts), register an AI app in **Agents** (`/agents`, or workspace-scoped `/w/<workspaceId>/agents`), assign a Security Profile, and copy the generated setup snippet. Each client gets its own revocable identity.

### Built-In & Custom Skills (`skills/glassgate-mcp/SKILL.md` + `/skills`)

When an AI client is permitted `skills:read` (and policy allows `skills.read`), Glassgate exposes both the built-in `glassgate-mcp` skill (`skills/glassgate-mcp/SKILL.md`) and all custom skills created in **Skills** (`/skills`) — along with non-executable reference assets — **directly** on connect:

- **MCP `initialize` `instructions`:** Active skills are included directly in server instructions so clients like ChatGPT see them immediately without calling `skill_list`.
- **MCP Resources (`resources/list` / `resources/read`):** Exposed at `glassgate://skills/<slug>` (and `glassgate://skills/<slug>/<assetPath>`).
- **MCP Prompts (`prompts/list` / `prompts/get`):** Exposed as `skill__<slug>`.
- **`skill_get({ slug })`, `glassgate_context`, `search_capabilities`, and `skill_list`:** Custom and built-in skills remain retrievable via `skill_get({ slug })` (including when a skill exceeds the inline instruction budget or when `skills.read` requires human approval).

---

## 2. Upstream Connected Apps & Remote MCP Servers

Configure integrations once under **Connected Apps** (`/connections`, or `/w/<workspaceId>/connections`):

- **Official OAuth MCP servers:** Connect remote MCP servers supporting OAuth 2.1 / DCR (for example, Linear, Notion, PostHog, Cloudflare, and other catalog entries in `packages/integrations/src/catalog.ts`).
- **OAuth App / REST-virtualized connectors:** Connect SaaS APIs (Gmail, Google Calendar, GitHub, Slack, Outlook/Microsoft, Figma, Vercel, Dropbox, Spotify, etc.) using workspace-configured or environment-configured OAuth client credentials. Tokens are exchanged and sealed inside `apps/executor` and pinned to explicit `allowedHosts`.
- **Custom Remote MCP servers:** Register any HTTPS Streamable HTTP MCP URL. Glassgate validates the URL against SSRF/redirect rules, runs tool-poisoning heuristics during **Check actions** (`sync-tools`), and lets you enable or disable individual tools per Security Profile. By default, custom MCP servers start with an **Outside** boundary in the Tool Firewall (`untrusted_external` / `external_egress`) until you mark trusted personal tools **Private** under **Firewall → Apps & Rules**—see [`Profiles, Firewall & Approvals`](../getting-started/permissions-and-firewall.md).

---

## 3. Isolated Credential Storage (`SecretHandle`)

Glassgate seals OAuth tokens and API secrets inside `apps/executor` rather than asking you to duplicate credentials across AI apps:

- **AES-256-GCM envelope encryption:** Workspace secrets are wrapped using `GLASSGATE_ROOT_WRAPPING_KEY` (held exclusively by `apps/executor`) with AAD binding to `workspaceId`, `credentialRefId`, and pinned bare hostnames (`allowedHosts`).
- **Strict non-disclosure:** Agents never receive raw secret values. Decrypted tokens are consumed only inside trusted adapter execution via non-serializable `SecretHandle` objects and redacted from outputs and logs.
