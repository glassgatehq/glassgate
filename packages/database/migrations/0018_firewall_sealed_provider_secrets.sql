-- 0018: Sealed Per-Workspace Firewall Provider Secrets (BYOK Cloudflare Clef / TypeSafe Jev)
-- Mirrors 0010_seal_workspace_oauth_secrets.sql: ciphertext is strictly isolated to glassgate_executor.

ALTER TABLE workspace_firewall_configs
  ADD COLUMN IF NOT EXISTS cloudflare_account_id TEXT,
  ADD COLUMN IF NOT EXISTS cloudflare_model TEXT,
  ADD COLUMN IF NOT EXISTS has_cloudflare_token BOOLEAN NOT NULL DEFAULT false,
  ADD COLUMN IF NOT EXISTS has_typesafe_key BOOLEAN NOT NULL DEFAULT false;

CREATE TABLE IF NOT EXISTS workspace_firewall_secrets (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  workspace_id UUID NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  provider TEXT NOT NULL CHECK (provider IN ('cloudflare_clef', 'typesafe_jev', 'webhook')),
  key_version INTEGER NOT NULL DEFAULT 1,
  wrapped_dek BYTEA NOT NULL,
  dek_nonce BYTEA NOT NULL,
  ciphertext BYTEA NOT NULL,
  data_nonce BYTEA NOT NULL,
  auth_tag BYTEA NOT NULL,
  allowed_hosts JSONB NOT NULL DEFAULT '[]'::jsonb,
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (workspace_id, provider)
);

ALTER TABLE workspace_firewall_secrets ENABLE ROW LEVEL SECURITY;
ALTER TABLE workspace_firewall_secrets FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS workspace_isolation ON workspace_firewall_secrets;
CREATE POLICY workspace_isolation ON workspace_firewall_secrets
  USING (workspace_id = NULLIF(current_setting('app.workspace_id', true), '')::uuid)
  WITH CHECK (workspace_id = NULLIF(current_setting('app.workspace_id', true), '')::uuid);

-- Strictly isolate sealed firewall provider secrets to glassgate_executor (never glassgate_app or glassgate_worker)
REVOKE ALL ON workspace_firewall_secrets FROM PUBLIC, glassgate_app, glassgate_worker;
GRANT SELECT, INSERT, UPDATE, DELETE ON workspace_firewall_secrets TO glassgate_executor;
