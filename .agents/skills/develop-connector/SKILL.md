---
name: develop-connector
description: Add or modify a Glassgate connector, upstream OAuth app template, REST-to-MCP virtualizer, or federated remote MCP adapter while preserving SecretHandle isolation, SSRF guards, and metadata-first receipts.
---

# Develop a Glassgate Connector

## When to Use

- Adding a new SaaS or remote MCP entry to `packages/integrations/src/catalog.ts`
- Adding or modifying REST-virtualized tools in `packages/integrations/src/rest-virtualizer.ts` or `packages/integrations/src/provider-rest.ts`
- Updating upstream OAuth flows in `apps/api/src/routes/connection-oauth-routes.ts` or `apps/executor/src/index.ts`

## Prerequisites

- Read root [`AGENTS.md`](../../../AGENTS.md) and [`THREAT_MODEL.md`](../../../THREAT_MODEL.md).
- Confirm PostgreSQL is available locally (`pg_isready`) for integration tests.
- Never use live production API keys or real OAuth secrets; use synthetic mock servers in tests.

## Steps

1. **Define connector metadata (`packages/integrations/src/catalog.ts`):**
   - Set explicit bare hostnames in `defaultAllowedHosts` (never wildcards like `*.example.com`, never schemes/paths).
   - Pick the exact `authMode`: `oauth_mcp`, `oauth_app`, or `remote_mcp`.
   - Keep `oauthScopes` strictly least-privilege.
2. **Isolate credentials in `apps/executor`:**
   - Seal all upstream tokens and OAuth client secrets via `apps/executor` (`/internal/credentials/seal`, `/internal/oauth/seal-app-secret`, `/internal/oauth/exchange`) so `apps/api` never unwraps secrets.
   - Pass resolved credentials strictly as `SecretHandle` instances and call `handle.exposeForRequest({ url, headerName })` right at the outbound HTTP call site.
3. **Enforce SSRF & redirect protection:**
   - Route all outbound calls through `validateOutboundUrl()` / `safeHttpsFetch()` / `httpRequest()` in `packages/integrations/src/ssrf.ts`.
   - Never follow HTTP redirects (`redirect: 'manual'`) and never disable private-IP checks except when `allowInsecureLocal` is explicitly passed in loopback tests.
4. **Enforce output redaction & firewall mediation:**
   - Redact tool outputs with `redactSensitiveOutput(text, handle)` before returning from `apps/executor`.
   - Ensure mutating tools default to `require_approval` (`mcp.write`) and read tools route through the Semantic Tool Firewall in `apps/api/src/routes/mcp-route.ts`.
5. **Update env & docs if adding optional OAuth app credentials:**
   - Add empty placeholders to `.env.example`, `compose.yaml` (if needed), and `docs/reference/environment-variables.md`.
6. **Add tests:**
   - Add unit tests in `packages/integrations/test/` covering SSRF, host-pin mismatch (`CredentialEndpointMismatchError`), and output redaction.
   - Add or extend an integration test in `tests/integration/connectors-catalog-and-gmail.test.ts` or `tests/integration/central-mcp-gateway.test.ts` with a synthetic mock upstream server.

## Verification

```bash
pnpm typecheck
pnpm --filter @glassgate/integrations test
pnpm test:security
pnpm vitest run tests/integration/connectors-catalog-and-gmail.test.ts tests/integration/central-mcp-gateway.test.ts
```

## Escalation

Escalate to the repository owner before:
- Registering real third-party OAuth applications or publishing client IDs/secrets
- Relaxing SSRF allowlists, redirect blocks, or host-pinning constraints
- Introducing a new external runtime dependency with a copyleft or unclear license
