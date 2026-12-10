-- 0023: Harden Credential Isolation & OAuth App Secret Host Pinning
-- 1. Close gap from 0001 where glassgate_worker still held privileges on encrypted_credentials.
-- 2. Add allowed_hosts host-pinning column to workspace_oauth_app_secrets for AAD binding & exfiltration prevention.
-- 3. Re-assert strict least-privilege grants across all secret ciphertext tables.

-- Strictly isolate encrypted_credentials ciphertext away from PUBLIC and glassgate_worker
REVOKE ALL ON encrypted_credentials FROM PUBLIC, glassgate_worker;
REVOKE ALL ON encrypted_credentials FROM glassgate_app;
GRANT SELECT (id, workspace_id, credential_ref_id, key_version, created_at, allowed_hosts)
  ON encrypted_credentials TO glassgate_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON encrypted_credentials TO glassgate_executor;

-- Add host-pinning column to workspace_oauth_app_secrets (bound into AES-256-GCM AAD on seal/decrypt)
ALTER TABLE workspace_oauth_app_secrets
  ADD COLUMN IF NOT EXISTS allowed_hosts JSONB NOT NULL DEFAULT '[]'::jsonb;

-- Re-assert strict isolation on workspace_oauth_app_secrets and workspace_firewall_secrets
REVOKE ALL ON workspace_oauth_app_secrets FROM PUBLIC, glassgate_app, glassgate_worker;
GRANT SELECT, INSERT, UPDATE, DELETE ON workspace_oauth_app_secrets TO glassgate_executor;

REVOKE ALL ON workspace_firewall_secrets FROM PUBLIC, glassgate_app, glassgate_worker;
GRANT SELECT, INSERT, UPDATE, DELETE ON workspace_firewall_secrets TO glassgate_executor;
