---
name: test-gateway
description: Test Glassgate's live Streamable HTTP /mcp gateway, OAuth 2.1 + PKCE registration/consent/token flows, federated MCP tools/resources/prompts, and Semantic Tool Firewall enforcement.
---

# Test the Live MCP Gateway & Firewall

## When to Use

- Modifying `apps/api/src/routes/mcp-route.ts`, `apps/api/src/routes/gateway-routes.ts`, `apps/api/src/routes/auth-routes.ts`, `apps/api/src/routes/firewall-routes.ts`, `apps/api/src/firewall-service.ts`, or `packages/firewall/`
- Verifying MCP client compatibility (router mode vs. direct mode), dynamic instructions, taint escalation, or firewall verdicts

## Prerequisites

- PostgreSQL 17+ running locally (`pg_isready`).
- Built workspace packages (`pnpm build` when shared `packages/*` changed).
- Optional: local Python ONNX firewall sidecar (`pnpm dev:firewall`) if testing ML scoring beyond unit/mocked HTTP.

## Steps

1. **Run unit tests for policy, integrations, and firewall:**
   - Verify deterministic policy evaluation, Layer 0 obfuscation normalization, HTML hidden-content stripping, DLP/secret redaction, and taint ledger state transitions.
2. **Run MCP & OAuth integration suites against live Fastify + Executor + PostgreSQL:**
   - `tests/integration/mcp-oauth-flow.test.ts` — RFC 9728 protected-resource metadata, DCR, PKCE `S256`, audience validation, workspace isolation.
   - `tests/integration/central-mcp-gateway.test.ts` — upstream OAuth sealing, downstream OAuth consent, router mode (`?toolMode=router`), `search_capabilities`, `execute_capability`, `approval_status`, `skill_get`.
   - `tests/integration/mcp-spec-federation.test.ts` — `serverInfo`, federated `ui://` resources, prompts, per-tool overrides, and taint-escalation to human approval.
   - `tests/integration/firewall-gateway.test.ts` — pre/post execution firewall blocks, redactions, BYOK sealed provider keys in `apps/executor`, and firewall API keys.
3. **Optional manual smoke check on a local dev stack:**
   - Start `api`, `executor`, and `web` locally with `GLASSGATE_DEV_AUTH=true` (loopback only).
   - Verify `GET http://localhost:4000/readyz` returns `200`, `POST /mcp` without token returns `401` with `WWW-Authenticate`, and an authorized MCP client lists tools and receives metadata-only receipts in Activity Log.
4. **Never weaken firewall or auth rules to fix a failing test:**
   - If a test triggers taint escalation or a policy deny, inspect whether the security control is working as designed and update the test to verify the security boundary cleanly.

## Verification

```bash
pnpm --filter @glassgate/policy --filter @glassgate/firewall --filter @glassgate/integrations test
pnpm vitest run \
  tests/integration/mcp-oauth-flow.test.ts \
  tests/integration/central-mcp-gateway.test.ts \
  tests/integration/mcp-spec-federation.test.ts \
  tests/integration/firewall-gateway.test.ts
```

## Escalation

Escalate to the owner before:
- Calling live paid Cloudflare Workers AI or TypeSafe endpoints with real API tokens
- Exposing local dev ports or `GLASSGATE_DEV_AUTH=true` beyond loopback (`127.0.0.1` / `localhost`)
