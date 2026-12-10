---
name: write-docs
description: Author or update Glassgate public documentation while keeping claims verified against code, links valid, commands tested, and private/internal context excluded.
---

# Write & Maintain Glassgate Documentation

## When to Use

- Updating `README.md`, `ARCHITECTURE.md`, `THREAT_MODEL.md`, `SECURITY.md`, `LICENSING.md`, `CONTRIBUTING.md`, or guides under `docs/`
- Documenting a new feature, environment variable, deployment step, or architectural decision (ADR)

## Prerequisites

- Inspect the actual code, package manifests, `compose.yaml`, `.env.example`, and `apps/api/src/config.ts` before writing; source code is authoritative over existing prose.

## Steps

1. **Place content in the right document (avoid duplication):**
   - Product overview & quickstart -> `README.md` + `docs/getting-started/quickstart.md`
   - Self-hosting & production ops -> `docs/self-hosting/deployment.md`
   - Architecture & diagrams -> `ARCHITECTURE.md` + `docs/architecture/`
   - Security guarantees & threat model -> `SECURITY.md` + `THREAT_MODEL.md` + `PRIVACY.md`
   - Env vars -> `docs/reference/environment-variables.md` (must match `.env.example` and code)
2. **Be accurate and honest about boundaries:**
   - Clearly distinguish **shipped** vs. **experimental** vs. **planned** capabilities.
   - Never claim 100% prompt-injection immunity, zero-knowledge/E2EE for cloud-executed adapters, unverified compliance certifications, or invented SLAs.
   - Keep website URLs minimal and easy to update; prefer repository-relative links between docs.
3. **Protect public-repo confidentiality:**
   - Never include real credentials, private customer/employer details, personal paths (`/Users/...`), or internal commercial strategy plans.
   - Use reserved domains (`example.com`, `example.invalid`, `glassgate.local`) and clearly synthetic placeholder values.
4. **Check links and commands:**
   - Verify every CLI command actually exists in `package.json` or `Makefile` and works as documented.
   - Run the automated docs link checker and hygiene checker.

## Verification

```bash
pnpm check:docs
pnpm check:hygiene
```

## Escalation

Escalate to the owner before:
- Changing legal/licensing statements in `LICENSE`, `LICENSING.md`, or `NOTICE`
- Publishing external security contact emails, formal SLAs, or trademark/entity statements
