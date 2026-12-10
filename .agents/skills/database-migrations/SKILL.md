---
name: database-migrations
description: Author and verify PostgreSQL migrations in packages/database/migrations/ with compound workspace foreign keys, FORCE ROW LEVEL SECURITY, and least-privilege role grants across glassgate_app, glassgate_worker, and glassgate_executor.
---

# Author PostgreSQL Migrations with RLS

## When to Use

- Adding or altering tables, columns, indexes, RLS policies, or role permissions under `packages/database/`

## Prerequisites

- Read `packages/database/src/db.ts`, `packages/database/src/migrate.ts`, and recent migrations in `packages/database/migrations/` (for example, `0001_initial.sql` and `0018_firewall_sealed_provider_secrets.sql`).
- PostgreSQL 17+ running locally.

## Steps

1. **Create a monotonically numbered migration:**
   - Add `packages/database/migrations/<NNNN>_<descriptive_snake_case>.sql` using the next sequential 4-digit prefix. Never edit an already-applied migration file.
   - Make DDL idempotent where practical (`CREATE TABLE IF NOT EXISTS`, `ADD COLUMN IF NOT EXISTS`).
2. **Enforce workspace isolation on every tenant-owned table:**
   - Include `workspace_id UUID NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE`.
   - Use compound foreign keys `(workspace_id, <fk_id>)` where referencing other tenant-owned tables.
   - Enable and force Row-Level Security:
     ```sql
     ALTER TABLE my_table ENABLE ROW LEVEL SECURITY;
     ALTER TABLE my_table FORCE ROW LEVEL SECURITY;
     CREATE POLICY my_table_workspace_isolation ON my_table
       USING (workspace_id = NULLIF(current_setting('app.workspace_id', true), '')::uuid)
       WITH CHECK (workspace_id = NULLIF(current_setting('app.workspace_id', true), '')::uuid);
     ```
3. **Assign strict least-privilege role grants:**
   - Grant `glassgate_app` only what `apps/api` needs; **never** grant `glassgate_app` access to secret ciphertext tables (`encrypted_credentials`, `workspace_oauth_app_secrets`, `workspace_firewall_secrets`, or any new secret table).
   - Grant secret ciphertext tables **only** to `glassgate_executor`.
   - Grant background cleanup/job tables to `glassgate_worker` as needed.
4. **Update TypeScript schema & queries:**
   - Keep `packages/database/src/schema.ts` aligned and execute all tenant queries via `withWorkspaceTransaction(pool, workspaceId, fn, { role })`.
5. **Add cross-workspace and role-denial regression tests:**
   - Extend `tests/security/security.test.ts` to verify Workspace B cannot read Workspace A rows and `glassgate_app` is denied access to any new secret ciphertext table.

## Verification

```bash
pnpm --filter @glassgate/database typecheck
pnpm db:migrate
pnpm db:seed
pnpm test:security
pnpm test:integration
```

## Escalation

Escalate to the owner before:
- Writing destructive migrations (`DROP TABLE`, `DROP COLUMN`, irreversible data transforms) on deployed databases
- Changing existing RLS policies or granting `BYPASSRLS` / superuser privileges (prohibited for runtime roles)
