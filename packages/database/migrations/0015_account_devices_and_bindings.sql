-- 0014: First-Class Account-Level Devices & Per-Space Bindings

CREATE TABLE IF NOT EXISTS user_devices (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  name TEXT NOT NULL,
  platform TEXT NOT NULL CHECK (platform IN ('ios', 'macos', 'cli')),
  status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'revoked')),
  capabilities JSONB NOT NULL DEFAULT '[]'::jsonb,
  assign_mode TEXT NOT NULL DEFAULT 'all_spaces' CHECK (assign_mode IN ('all_spaces', 'selected')),
  public_key_pem TEXT NOT NULL,
  algorithm TEXT NOT NULL CHECK (algorithm IN ('ecdsa-p256-sha256', 'ed25519')),
  purpose TEXT NOT NULL DEFAULT 'approval' CHECK (purpose IN ('approval', 'node_transport')),
  fingerprint TEXT NOT NULL,
  apns_token_enc BYTEA,
  apns_environment TEXT CHECK (apns_environment IN ('sandbox', 'production')),
  last_seen_at TIMESTAMPTZ,
  revoked_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_user_devices_user_id ON user_devices(user_id, created_at DESC);

CREATE TABLE IF NOT EXISTS account_pairing_challenges (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  created_by UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  challenge_token_hash TEXT NOT NULL UNIQUE,
  device_name TEXT NOT NULL,
  platform TEXT NOT NULL CHECK (platform IN ('ios', 'macos', 'cli')),
  assign_mode TEXT NOT NULL DEFAULT 'all_spaces' CHECK (assign_mode IN ('all_spaces', 'selected')),
  workspace_ids JSONB NOT NULL DEFAULT '[]'::jsonb,
  expires_at TIMESTAMPTZ NOT NULL,
  consumed_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS device_workspace_bindings (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  workspace_id UUID NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  user_device_id UUID NOT NULL REFERENCES user_devices(id) ON DELETE CASCADE,
  device_id UUID NOT NULL,
  enabled BOOLEAN NOT NULL DEFAULT true,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (workspace_id, user_device_id),
  FOREIGN KEY (workspace_id, device_id) REFERENCES devices(workspace_id, id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_device_bindings_user_device ON device_workspace_bindings(user_device_id);

ALTER TABLE device_workspace_bindings ENABLE ROW LEVEL SECURITY;
ALTER TABLE device_workspace_bindings FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS workspace_isolation ON device_workspace_bindings;
CREATE POLICY workspace_isolation ON device_workspace_bindings
  USING (workspace_id = NULLIF(current_setting('app.workspace_id', true), '')::uuid)
  WITH CHECK (workspace_id = NULLIF(current_setting('app.workspace_id', true), '')::uuid);

GRANT SELECT, INSERT, UPDATE, DELETE
  ON user_devices, account_pairing_challenges, device_workspace_bindings
  TO glassgate_app, glassgate_worker, glassgate_executor;
