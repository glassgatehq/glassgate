CREATE TABLE IF NOT EXISTS permission_profiles (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  workspace_id UUID NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  name TEXT NOT NULL,
  description TEXT NOT NULL DEFAULT '',
  base_preset TEXT NOT NULL DEFAULT 'balanced' CHECK (base_preset IN ('read-only', 'balanced', 'custom')),
  allowed_scopes JSONB NOT NULL DEFAULT '["mcp:tools","memory:read","memory:propose","skills:read"]'::jsonb,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_permission_profiles_ws ON permission_profiles(workspace_id, created_at DESC);

ALTER TABLE permission_profiles ENABLE ROW LEVEL SECURITY;
ALTER TABLE permission_profiles FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS workspace_isolation ON permission_profiles;
CREATE POLICY workspace_isolation ON permission_profiles
  USING (workspace_id = NULLIF(current_setting('app.workspace_id', true), '')::uuid)
  WITH CHECK (workspace_id = NULLIF(current_setting('app.workspace_id', true), '')::uuid);

GRANT SELECT, INSERT, UPDATE, DELETE ON permission_profiles TO glassgate_app, glassgate_worker, glassgate_executor;
