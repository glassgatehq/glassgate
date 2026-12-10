-- 0020: First-Class Memory Vaults & Profile Memory Routing Rules
-- Enables isolated memory compartments (e.g., General, Personal, Work, Project) inside a single control plane,
-- governed by Profile memory routing rules and enforced with FORCE ROW LEVEL SECURITY + SQL pre-filtering.

CREATE TABLE IF NOT EXISTS memory_vaults (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  workspace_id UUID NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  slug TEXT NOT NULL,
  name TEXT NOT NULL,
  description TEXT NOT NULL DEFAULT '',
  stateless BOOLEAN NOT NULL DEFAULT false,
  is_default BOOLEAN NOT NULL DEFAULT false,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (workspace_id, id),
  UNIQUE (workspace_id, slug)
);

CREATE INDEX IF NOT EXISTS idx_memory_vaults_ws ON memory_vaults(workspace_id, created_at ASC);

ALTER TABLE memory_vaults ENABLE ROW LEVEL SECURITY;
ALTER TABLE memory_vaults FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS workspace_isolation ON memory_vaults;
CREATE POLICY workspace_isolation ON memory_vaults
  USING (workspace_id = NULLIF(current_setting('app.workspace_id', true), '')::uuid)
  WITH CHECK (workspace_id = NULLIF(current_setting('app.workspace_id', true), '')::uuid);

GRANT SELECT, INSERT, UPDATE, DELETE
  ON memory_vaults
  TO glassgate_app, glassgate_worker, glassgate_executor;

-- Attach memories and skills to a Memory Vault via compound workspace FKs
ALTER TABLE memories
  ADD COLUMN IF NOT EXISTS vault_id UUID;

ALTER TABLE skills
  ADD COLUMN IF NOT EXISTS vault_id UUID;

DO $$
DECLARE
  ws RECORD;
  def_vault_id UUID;
BEGIN
  FOR ws IN SELECT id FROM workspaces LOOP
    PERFORM set_config('app.workspace_id', ws.id::text, true);

    INSERT INTO memory_vaults (workspace_id, slug, name, description, is_default)
    VALUES (ws.id, 'default', 'General', 'Default shared memory vault.', true)
    ON CONFLICT (workspace_id, slug) DO NOTHING;

    SELECT id INTO def_vault_id
    FROM memory_vaults
    WHERE workspace_id = ws.id AND is_default = true
    ORDER BY created_at ASC
    LIMIT 1;

    IF def_vault_id IS NULL THEN
      SELECT id INTO def_vault_id
      FROM memory_vaults
      WHERE workspace_id = ws.id
      ORDER BY created_at ASC
      LIMIT 1;
    END IF;

    IF def_vault_id IS NOT NULL THEN
      UPDATE memories
      SET vault_id = def_vault_id
      WHERE workspace_id = ws.id AND vault_id IS NULL;
    END IF;
  END LOOP;
END $$;

DO $$
BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM pg_constraint WHERE conname = 'memories_workspace_vault_fkey'
  ) THEN
    ALTER TABLE memories
      ADD CONSTRAINT memories_workspace_vault_fkey
      FOREIGN KEY (workspace_id, vault_id)
      REFERENCES memory_vaults(workspace_id, id)
      ON DELETE SET NULL;
  END IF;

  IF NOT EXISTS (
    SELECT 1 FROM pg_constraint WHERE conname = 'skills_workspace_vault_fkey'
  ) THEN
    ALTER TABLE skills
      ADD CONSTRAINT skills_workspace_vault_fkey
      FOREIGN KEY (workspace_id, vault_id)
      REFERENCES memory_vaults(workspace_id, id)
      ON DELETE SET NULL;
  END IF;
END $$;

CREATE INDEX IF NOT EXISTS idx_memories_ws_vault
  ON memories(workspace_id, vault_id)
  WHERE deleted_at IS NULL;

CREATE INDEX IF NOT EXISTS idx_skills_ws_vault
  ON skills(workspace_id, vault_id);

-- Explicit memory routing rules on Profiles, Agents, and Harness Bindings
-- JSON shape:
-- {
--   "mode": "all" | "selected" | "none",
--   "vaults": [{ "vaultId": "<uuid>", "access": "read" | "propose" | "write" }],
--   "defaultWriteVaultId": "<uuid> | null"
-- }
ALTER TABLE permission_profiles
  ADD COLUMN IF NOT EXISTS memory_routing JSONB;

ALTER TABLE agents
  ADD COLUMN IF NOT EXISTS memory_routing JSONB;

ALTER TABLE harness_workspace_bindings
  ADD COLUMN IF NOT EXISTS memory_routing JSONB;
