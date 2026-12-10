-- 0009: Workspace-Scoped Pre-Registered OAuth App Credentials (Google, Slack, GitHub, Spotify, etc.)

CREATE TABLE IF NOT EXISTS workspace_oauth_apps (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  workspace_id UUID NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  provider_key TEXT NOT NULL,
  client_id TEXT NOT NULL,
  client_secret TEXT,
  updated_by UUID REFERENCES users(id) ON DELETE SET NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (workspace_id, provider_key)
);

ALTER TABLE workspace_oauth_apps ENABLE ROW LEVEL SECURITY;
ALTER TABLE workspace_oauth_apps FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS workspace_isolation ON workspace_oauth_apps;
CREATE POLICY workspace_isolation ON workspace_oauth_apps
  USING (workspace_id = NULLIF(current_setting('app.workspace_id', true), '')::uuid)
  WITH CHECK (workspace_id = NULLIF(current_setting('app.workspace_id', true), '')::uuid);

GRANT SELECT, INSERT, UPDATE, DELETE ON workspace_oauth_apps TO glassgate_app, glassgate_worker, glassgate_executor;
