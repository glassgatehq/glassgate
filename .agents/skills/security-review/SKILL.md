---
name: security-review
description: Perform a structured security and threat-model review of a Glassgate PR, subsystem, or release candidate against privilege separation, RLS, SecretHandle isolation, policy precedence, approval binding, SSRF, and public-repo hygiene.
---

# Glassgate Security Review

## When to Use

- Reviewing any change to auth, OAuth, WebAuthn, policy evaluation, approvals, credentials, database migrations, executor, MCP routes, or firewall
- Auditing a branch before public launch or release tagging

## Prerequisites

- Read [`SECURITY.md`](../../../SECURITY.md), [`THREAT_MODEL.md`](../../../THREAT_MODEL.md), and root [`AGENTS.md`](../../../AGENTS.md).
- Inspect the full git diff (`git diff main...HEAD`) before forming conclusions.

## Steps

1. **Privilege separation & secret isolation:**
   - Confirm `apps/api` and `apps/web` never read `GLASSGATE_ROOT_WRAPPING_KEY` or query `encrypted_credentials`, `workspace_oauth_app_secrets`, or `workspace_firewall_secrets`.
   - Confirm resolved secrets stay wrapped in `SecretHandle`, are pinned to explicit `allowedHosts`, and are never logged, returned in MCP tool outputs, or persisted in `access_receipts`.
2. **Tenant isolation & PostgreSQL RLS:**
   - Verify all tenant-owned queries run inside `withWorkspaceTransaction()` with an explicit non-superuser role (`glassgate_app`, `glassgate_worker`, `glassgate_executor`).
   - Check any new tables in `packages/database/migrations/` for `workspace_id`, compound FKs, `ENABLE ROW LEVEL SECURITY`, `FORCE ROW LEVEL SECURITY`, and minimal role `GRANT`s.
3. **Policy precedence & fail-closed behavior:**
   - Verify deny precedence: `Lockdown > Workspace Suspend > Revoked > Raw Credential Block > Self-Policy Block > Explicit Deny > Require Approval > Allow > Default Deny`.
   - Confirm firewall hooks remain strictly tighten-only (`allow -> allow_redacted -> require_approval -> block`).
   - Confirm expired approvals, mismatched operation digests, or stale `security_epoch` fail closed with zero unapproved fallback.
4. **Input, SSRF, OAuth & prompt-injection boundaries:**
   - Verify all user/agent/remote-MCP inputs are Zod-validated and treated as untrusted data.
   - Verify outbound URLs pass `validateOutboundUrl()` and reject HTTP, private/metadata IPs (IPv4, IPv6, IPv4-mapped IPv6), and 3xx redirects.
   - Verify OAuth endpoints validate `redirect_uri`, `S256` PKCE, CSRF state, and `resource` audience.
5. **Deny-path test coverage:**
   - Confirm every new security-sensitive route or rule has negative regression tests (unauthenticated, wrong workspace, revoked agent, insufficient role, tampered digest/redirect).
6. **Public-repo hygiene:**
   - Check for real secrets, `.env` files, personal paths (`/Users/...`), customer/private data, internal strategy notes, or unverified security/compliance claims.

## Verification

```bash
pnpm typecheck
pnpm test
pnpm test:security
pnpm test:integration
pnpm check:hygiene
```

## Escalation

- **If an exposed real secret or exploitable vulnerability is found:** Do **not** print secret values, do **not** open a public issue, and do **not** rewrite Git history automatically. Report file paths/commit SHAs privately to the owner for immediate revocation/rotation and coordinated remediation.
- Escalate any proposed relaxation of RLS, SSRF, approval verification, or lockdown invariants.
