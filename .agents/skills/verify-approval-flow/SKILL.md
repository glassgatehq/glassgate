---
name: verify-approval-flow
description: Verify Glassgate's end-to-end approval, single-use grant, cryptographic P-256 proof, and lockdown epoch flows across API, Executor, and Worker.
---

# Verify Approval Flows

## When to Use

- Changing `@glassgate/approvals`, `@glassgate/contracts` canonical digests, `@glassgate/auth` P-256 verification, `apps/api/src/approval-dispatch.ts`, or `apps/worker`
- Verifying approval anti-replay, multi-device races, or lockdown semantics

## Prerequisites

- PostgreSQL 17+ running locally with `DATABASE_URL` configured (or default `postgresql://postgres:postgres@localhost:5432/glassgate_test`).

## Steps

1. **Verify canonical digest & challenge serialization:**
   - Run `@glassgate/contracts` and `@glassgate/auth` unit tests to confirm RFC 8785 JCS determinism and P-256 signature validation.
2. **Verify database CAS, two-device race & lockdown invariants:**
   - Confirm `tests/security/security.test.ts` and `tests/security/release-hardening.test.ts` exercise:
     - Concurrent two-device approval race (first committed decision wins)
     - Single-use execution grant consumption (replay rejected)
     - Tampered operation digest and unapproved grant rejection
     - Global lockdown monotonic `security_epoch` increment and restore without reviving revoked agents
3. **Verify end-to-end MCP approval flows:**
   - Run `tests/integration/e2e-flows.test.ts` and `tests/integration/central-mcp-gateway.test.ts` to test live `approval_required` -> approve -> `approval_status` resume.
4. **Verify APNs opaque payload boundary (if worker changed):**
   - Inspect `apps/worker/src/index.ts` (`sendGenericApnsNotification`) and confirm push payloads contain only `approvalId` and generic alert strings—never secrets or message bodies.

## Verification

```bash
pnpm --filter @glassgate/contracts --filter @glassgate/auth test
pnpm test:security
pnpm vitest run tests/integration/e2e-flows.test.ts tests/integration/central-mcp-gateway.test.ts
```

## Escalation

Escalate to the owner for manual hardware acceptance gates (never automate against live owner devices without authorization):
- Physical iPhone Face ID Secure Enclave enrollment and live APNs `.p8` push delivery
