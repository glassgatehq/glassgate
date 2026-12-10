-- 0021: Scoped Agent Permission Rules, Time-Boxed Read Leases, Grant Modes & macOS Approval Key
-- Implements Three-Layer Effective Permission Model ("Little Snitch for AI") without detaching agents from profiles.

CREATE TABLE IF NOT EXISTS agent_permission_rules (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  workspace_id UUID NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  agent_id UUID NOT NULL,
  target_kind TEXT NOT NULL CHECK (target_kind IN ('connection', 'tool', 'memory_vault')),
  target_id TEXT NOT NULL,
  access_mode TEXT NOT NULL CHECK (access_mode IN ('read', 'propose', 'write')),
  effect TEXT NOT NULL CHECK (effect IN ('allow', 'deny')),
  duration_kind TEXT NOT NULL CHECK (duration_kind IN ('lease', 'persistent')),
  security_epoch BIGINT NOT NULL,
  source_approval_id UUID,
  created_by_user_id UUID REFERENCES users(id),
  created_by_device_id UUID,
  expires_at TIMESTAMPTZ,
  revoked_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  CHECK (
    (duration_kind = 'lease' AND expires_at IS NOT NULL)
    OR (duration_kind = 'persistent' AND expires_at IS NULL)
  ),
  FOREIGN KEY (workspace_id, agent_id) REFERENCES agents(workspace_id, id) ON DELETE CASCADE,
  FOREIGN KEY (workspace_id, source_approval_id) REFERENCES approvals(workspace_id, id) ON DELETE SET NULL
);

CREATE INDEX IF NOT EXISTS idx_agent_permission_rules_active
  ON agent_permission_rules (workspace_id, agent_id, target_kind, target_id)
  WHERE revoked_at IS NULL;

CREATE INDEX IF NOT EXISTS idx_agent_permission_rules_lease_expiry
  ON agent_permission_rules (expires_at)
  WHERE duration_kind = 'lease' AND revoked_at IS NULL;

ALTER TABLE agent_permission_rules ENABLE ROW LEVEL SECURITY;
ALTER TABLE agent_permission_rules FORCE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS agent_permission_rules_workspace_isolation ON agent_permission_rules;
CREATE POLICY agent_permission_rules_workspace_isolation ON agent_permission_rules
  USING (workspace_id = NULLIF(current_setting('app.workspace_id', true), '')::uuid)
  WITH CHECK (workspace_id = NULLIF(current_setting('app.workspace_id', true), '')::uuid);

GRANT SELECT, INSERT, UPDATE, DELETE ON agent_permission_rules TO glassgate_app;
GRANT SELECT, UPDATE ON agent_permission_rules TO glassgate_worker;

ALTER TABLE approvals
  ADD COLUMN IF NOT EXISTS grant_mode TEXT NOT NULL DEFAULT 'once',
  ADD COLUMN IF NOT EXISTS grant_scope TEXT,
  ADD COLUMN IF NOT EXISTS recovery_nonce TEXT,
  ADD COLUMN IF NOT EXISTS recovery_nonce_expires_at TIMESTAMPTZ;

ALTER TABLE user_devices
  ADD COLUMN IF NOT EXISTS approval_public_key_pem TEXT,
  ADD COLUMN IF NOT EXISTS approval_key_algorithm TEXT CHECK (approval_key_algorithm IN ('ecdsa-p256-sha256', 'webauthn-es256')),
  ADD COLUMN IF NOT EXISTS approval_key_fingerprint TEXT;

ALTER TABLE workspaces
  ADD COLUMN IF NOT EXISTS require_oob_git_signing BOOLEAN NOT NULL DEFAULT false;
