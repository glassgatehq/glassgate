-- 0012: Semantic & Content Tool Firewall (ADR-013), Hosted API Keys, Usage Metering & MCP Tool Pinning

CREATE TABLE IF NOT EXISTS workspace_firewall_configs (
  workspace_id UUID PRIMARY KEY REFERENCES workspaces(id) ON DELETE CASCADE,
  enabled BOOLEAN NOT NULL DEFAULT true,
  mode TEXT NOT NULL DEFAULT 'enforce' CHECK (mode IN ('enforce', 'audit_only')),
  provider TEXT NOT NULL DEFAULT 'hybrid' CHECK (provider IN ('hybrid', 'local', 'cloudflare_clef', 'typesafe_jev', 'heuristic_only')),
  sidecar_url TEXT,
  webhook_url TEXT,
  webhook_secret_hmac TEXT,
  zdr_mode BOOLEAN NOT NULL DEFAULT true,
  task_scope JSONB,
  hooks JSONB NOT NULL DEFAULT '[]'::jsonb,
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS workspace_api_keys (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  workspace_id UUID NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  name TEXT NOT NULL,
  key_prefix TEXT NOT NULL,
  key_hash TEXT NOT NULL UNIQUE,
  profile_id UUID REFERENCES permission_profiles(id) ON DELETE SET NULL,
  scopes JSONB NOT NULL DEFAULT '["firewall:evaluate","gateway:execute"]'::jsonb,
  rate_limit_rpm INTEGER NOT NULL DEFAULT 600,
  monthly_token_quota BIGINT NOT NULL DEFAULT 10000000,
  created_by UUID REFERENCES users(id) ON DELETE SET NULL,
  last_used_at TIMESTAMPTZ,
  revoked_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_workspace_api_keys_ws ON workspace_api_keys(workspace_id, created_at DESC);

CREATE TABLE IF NOT EXISTS firewall_usage_events (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  workspace_id UUID NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  api_key_id UUID REFERENCES workspace_api_keys(id) ON DELETE SET NULL,
  agent_id UUID REFERENCES agents(id) ON DELETE SET NULL,
  trace_id TEXT NOT NULL,
  stage TEXT NOT NULL CHECK (stage IN ('before_execute', 'after_execute', 'discovery')),
  provider TEXT NOT NULL,
  model TEXT NOT NULL,
  tokens_evaluated INTEGER NOT NULL DEFAULT 0,
  latency_ms INTEGER NOT NULL DEFAULT 0,
  outcome TEXT NOT NULL CHECK (outcome IN ('allow', 'allow_redacted', 'require_approval', 'block')),
  hook_id TEXT,
  score DOUBLE PRECISION,
  cost_microcents INTEGER NOT NULL DEFAULT 0,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_firewall_usage_ws_created ON firewall_usage_events(workspace_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_firewall_usage_key ON firewall_usage_events(workspace_id, api_key_id, created_at DESC);

ALTER TABLE tools
  ADD COLUMN IF NOT EXISTS definition_digest TEXT,
  ADD COLUMN IF NOT EXISTS firewall_status TEXT NOT NULL DEFAULT 'clean'
    CHECK (firewall_status IN ('clean', 'poisoning_suspected', 'schema_mutated')),
  ADD COLUMN IF NOT EXISTS firewall_findings JSONB NOT NULL DEFAULT '[]'::jsonb;

DO $$
DECLARE
  tbl TEXT;
  fw_tables TEXT[] := ARRAY['workspace_firewall_configs', 'firewall_usage_events'];
BEGIN
  FOREACH tbl IN ARRAY fw_tables LOOP
    EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', tbl);
    EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', tbl);
    EXECUTE format('DROP POLICY IF EXISTS workspace_isolation ON %I', tbl);
    EXECUTE format(
      'CREATE POLICY workspace_isolation ON %I USING (workspace_id = NULLIF(current_setting(''app.workspace_id'', true), '''')::uuid) WITH CHECK (workspace_id = NULLIF(current_setting(''app.workspace_id'', true), '''')::uuid)',
      tbl
    );
  END LOOP;
END $$;

ALTER TABLE workspace_api_keys ENABLE ROW LEVEL SECURITY;
ALTER TABLE workspace_api_keys FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS workspace_isolation ON workspace_api_keys;
CREATE POLICY workspace_isolation ON workspace_api_keys
  USING (
    workspace_id = NULLIF(current_setting('app.workspace_id', true), '')::uuid
    OR key_hash = NULLIF(current_setting('app.api_key_hash', true), '')
  )
  WITH CHECK (workspace_id = NULLIF(current_setting('app.workspace_id', true), '')::uuid);

GRANT SELECT, INSERT, UPDATE, DELETE
  ON workspace_firewall_configs, workspace_api_keys, firewall_usage_events
  TO glassgate_app, glassgate_worker, glassgate_executor;
