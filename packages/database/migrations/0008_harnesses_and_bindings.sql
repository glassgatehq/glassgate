-- 0008: Account-Level Harnesses (MCP Consumers), Multi-Workspace Routing & Per-Workspace Firewall Bindings

ALTER TABLE users
  ADD COLUMN IF NOT EXISTS active_workspace_id UUID REFERENCES workspaces(id) ON DELETE SET NULL;

CREATE TABLE IF NOT EXISTS harnesses (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id UUID REFERENCES users(id) ON DELETE CASCADE,
  name TEXT NOT NULL,
  client_type TEXT NOT NULL,
  routing_mode TEXT NOT NULL DEFAULT 'follow_user'
    CHECK (routing_mode IN ('follow_user', 'pinned', 'hard_pinned')),
  active_workspace_id UUID REFERENCES workspaces(id) ON DELETE SET NULL,
  context_epoch BIGINT NOT NULL DEFAULT 1,
  status TEXT NOT NULL DEFAULT 'pending_consent'
    CHECK (status IN ('pending_consent', 'active', 'revoked')),
  last_seen_at TIMESTAMPTZ,
  revoked_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_harnesses_user_id ON harnesses(user_id, created_at DESC);

CREATE TABLE IF NOT EXISTS harness_oauth_clients (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  harness_id UUID NOT NULL REFERENCES harnesses(id) ON DELETE CASCADE,
  client_id TEXT NOT NULL UNIQUE,
  client_secret_hash TEXT,
  redirect_uris JSONB NOT NULL DEFAULT '[]'::jsonb,
  revoked_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS harness_auth_codes (
  code_hash TEXT PRIMARY KEY,
  harness_id UUID NOT NULL REFERENCES harnesses(id) ON DELETE CASCADE,
  user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  client_id TEXT NOT NULL,
  redirect_uri TEXT NOT NULL,
  code_challenge TEXT NOT NULL,
  scopes JSONB NOT NULL DEFAULT '[]'::jsonb,
  resource TEXT,
  expires_at TIMESTAMPTZ NOT NULL,
  consumed_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS harness_sessions (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  harness_id UUID NOT NULL REFERENCES harnesses(id) ON DELETE CASCADE,
  access_token_hash TEXT NOT NULL UNIQUE,
  refresh_token_hash TEXT UNIQUE,
  security_epoch BIGINT NOT NULL,
  expires_at TIMESTAMPTZ NOT NULL,
  revoked_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_harness_sessions_harness_id ON harness_sessions(harness_id);

CREATE TABLE IF NOT EXISTS harness_workspace_bindings (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  workspace_id UUID NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  harness_id UUID NOT NULL REFERENCES harnesses(id) ON DELETE CASCADE,
  agent_id UUID NOT NULL,
  profile_id UUID REFERENCES permission_profiles(id) ON DELETE SET NULL,
  preset TEXT NOT NULL DEFAULT 'balanced' CHECK (preset IN ('read-only', 'balanced', 'custom')),
  allowed_scopes JSONB NOT NULL DEFAULT '["mcp:tools","memory:read","memory:propose","skills:read"]'::jsonb,
  enabled BOOLEAN NOT NULL DEFAULT true,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (workspace_id, harness_id),
  FOREIGN KEY (workspace_id, agent_id) REFERENCES agents(workspace_id, id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_harness_bindings_harness ON harness_workspace_bindings(harness_id);
CREATE INDEX IF NOT EXISTS idx_harness_bindings_profile ON harness_workspace_bindings(workspace_id, profile_id);

ALTER TABLE harness_workspace_bindings ENABLE ROW LEVEL SECURITY;
ALTER TABLE harness_workspace_bindings FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS workspace_isolation ON harness_workspace_bindings;
CREATE POLICY workspace_isolation ON harness_workspace_bindings
  USING (workspace_id = NULLIF(current_setting('app.workspace_id', true), '')::uuid)
  WITH CHECK (workspace_id = NULLIF(current_setting('app.workspace_id', true), '')::uuid);

GRANT SELECT, INSERT, UPDATE, DELETE
  ON harnesses, harness_oauth_clients, harness_auth_codes, harness_sessions, harness_workspace_bindings
  TO glassgate_app, glassgate_worker, glassgate_executor;
