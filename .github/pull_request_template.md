## Summary

- Scope of change:
- Linked issue / discussion: Closes #

## Verification & Test Evidence

List the exact commands you ran locally and their observed results (do not mark unrun checks):

- [ ] `pnpm typecheck`
- [ ] `pnpm test`
- [ ] `pnpm test:security`
- [ ] `pnpm test:integration`
- [ ] `pnpm check:docs` & `pnpm check:hygiene`

```text
# Paste brief command summary / outcomes here (synthetic data only)
```

## Security Impact Checklist

- [ ] No secrets, `.env` files, personal paths, or private/customer data added
- [ ] `apps/api` and `apps/web` remain completely isolated from `GLASSGATE_ROOT_WRAPPING_KEY` and credential ciphertext tables
- [ ] Tenant-owned database queries execute inside `withWorkspaceTransaction()` under non-superuser `NOBYPASSRLS` roles
- [ ] Default-deny policy precedence, fail-closed approval checks, and SSRF/redirect guards remain intact (and deny-path regression tests added if touching security-sensitive code)

## UI Screenshots (if applicable)

<!-- Attach synthetic-data-only screenshots for Web Cockpit or companion UI changes. -->

## Documentation & Licensing

- [ ] Updated affected docs (`README.md`, `ARCHITECTURE.md`, `docs/`, or `CHANGELOG.md` for consequential changes)
- [ ] Preserved `AGPL-3.0-only` license headers, `NOTICE`, and AGPL Section 13 source offer where applicable
