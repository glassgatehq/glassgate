-- 0010: Seal Workspace OAuth App Client Secrets (only glassgate_executor can read/decrypt)

CREATE TABLE IF NOT EXISTS workspace_oauth_app_secrets (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  workspace_id UUID NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  oauth_app_id UUID NOT NULL UNIQUE REFERENCES workspace_oauth_apps(id) ON DELETE CASCADE,
  key_version INTEGER NOT NULL DEFAULT 1,
  wrapped_dek BYTEA NOT NULL,
  dek_nonce BYTEA NOT NULL,
  ciphertext BYTEA NOT NULL,
  data_nonce BYTEA NOT NULL,
  auth_tag BYTEA NOT NULL,
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

ALTER TABLE workspace_oauth_app_secrets ENABLE ROW LEVEL SECURITY;
ALTER TABLE workspace_oauth_app_secrets FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS workspace_isolation ON workspace_oauth_app_secrets;
CREATE POLICY workspace_isolation ON workspace_oauth_app_secrets
  USING (workspace_id = NULLIF(current_setting('app.workspace_id', true), '')::uuid)
  WITH CHECK (workspace_id = NULLIF(current_setting('app.workspace_id', true), '')::uuid);

-- Strictly isolate sealed OAuth client secrets to glassgate_executor (never glassgate_app)
REVOKE ALL ON workspace_oauth_app_secrets FROM PUBLIC, glassgate_app, glassgate_worker;
GRANT SELECT, INSERT, UPDATE, DELETE ON workspace_oauth_app_secrets TO glassgate_executor;

-- Remove plaintext client_secret storage from API-readable tables
ALTER TABLE workspace_oauth_apps DROP COLUMN IF EXISTS client_secret;
ALTER TABLE upstream_oauth_states DROP COLUMN IF EXISTS client_secret;
ALTER TABLE upstream_oauth_states ADD COLUMN IF NOT EXISTS oauth_app_id UUID REFERENCES workspace_oauth_apps(id) ON DELETE SET NULL;
