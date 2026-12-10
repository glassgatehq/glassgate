-- 0017: Auth & OAuth 2.1 Security Hardening
-- 1. Bind device-enrolled human sessions to user_devices + record auth_method
-- 2. Persist WebAuthn challenges in PostgreSQL (atomic single-use, multi-replica safe)
-- 3. Bind OAuth refresh tokens to client_id with explicit refresh_expires_at TTL
-- 4. Gate client_credentials grant behind explicit allow_client_credentials flag
-- 5. Track failed verification code attempts on workspace_invites for brute-force lockout

ALTER TABLE human_sessions
  ADD COLUMN IF NOT EXISTS user_device_id UUID REFERENCES user_devices(id) ON DELETE CASCADE,
  ADD COLUMN IF NOT EXISTS auth_method TEXT NOT NULL DEFAULT 'passkey'
    CHECK (auth_method IN ('passkey', 'recovery', 'device_enroll', 'dev'));

CREATE INDEX IF NOT EXISTS idx_human_sessions_user_device_id
  ON human_sessions(user_device_id)
  WHERE user_device_id IS NOT NULL;

CREATE TABLE IF NOT EXISTS webauthn_challenges (
  id UUID PRIMARY KEY,
  intent TEXT NOT NULL CHECK (intent IN ('signup', 'invite_signup', 'register', 'login', 'step_up', 'delete_workspace')),
  challenge TEXT NOT NULL,
  user_id UUID,
  workspace_id UUID REFERENCES workspaces(id) ON DELETE CASCADE,
  invite_id UUID REFERENCES workspace_invites(id) ON DELETE CASCADE,
  invite_role TEXT,
  email TEXT,
  display_name TEXT,
  workspace_name TEXT,
  rp_id TEXT NOT NULL,
  expected_origins JSONB NOT NULL DEFAULT '[]'::jsonb,
  expires_at TIMESTAMPTZ NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_webauthn_challenges_expires_at
  ON webauthn_challenges(expires_at);

GRANT SELECT, INSERT, UPDATE, DELETE
  ON webauthn_challenges
  TO glassgate_app, glassgate_worker, glassgate_executor;

ALTER TABLE harness_sessions
  ADD COLUMN IF NOT EXISTS client_id TEXT,
  ADD COLUMN IF NOT EXISTS refresh_expires_at TIMESTAMPTZ;

ALTER TABLE agent_sessions
  ADD COLUMN IF NOT EXISTS client_id TEXT,
  ADD COLUMN IF NOT EXISTS refresh_expires_at TIMESTAMPTZ;

ALTER TABLE oauth_clients
  ADD COLUMN IF NOT EXISTS allow_client_credentials BOOLEAN NOT NULL DEFAULT false;

ALTER TABLE harness_oauth_clients
  ADD COLUMN IF NOT EXISTS allow_client_credentials BOOLEAN NOT NULL DEFAULT false;

ALTER TABLE workspace_invites
  ADD COLUMN IF NOT EXISTS failed_attempts INTEGER NOT NULL DEFAULT 0;
