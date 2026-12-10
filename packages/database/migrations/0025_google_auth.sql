-- 0025: Web Sign-In / Sign-Up with Google OIDC
-- 1. Allow 'google' in human_sessions.auth_method
-- 2. Store immutable Google OIDC subject links in user_oauth_identities
-- 3. Store atomic single-use PKCE/nonce/CSRF login states in human_oauth_states

DO $$
DECLARE
  c RECORD;
BEGIN
  FOR c IN
    SELECT conname
    FROM pg_constraint
    WHERE conrelid = 'human_sessions'::regclass
      AND contype = 'c'
      AND pg_get_constraintdef(oid) ILIKE '%auth_method%'
  LOOP
    EXECUTE format('ALTER TABLE human_sessions DROP CONSTRAINT %I', c.conname);
  END LOOP;

  ALTER TABLE human_sessions
    ADD CONSTRAINT human_sessions_auth_method_check
    CHECK (auth_method IN ('passkey', 'google', 'recovery', 'device_enroll', 'dev'));
END $$;

CREATE TABLE IF NOT EXISTS user_oauth_identities (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  provider TEXT NOT NULL CHECK (provider IN ('google')),
  provider_subject TEXT NOT NULL,
  email TEXT NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (provider, provider_subject),
  UNIQUE (user_id, provider)
);

CREATE INDEX IF NOT EXISTS idx_user_oauth_identities_user_id
  ON user_oauth_identities(user_id);

GRANT SELECT, INSERT, UPDATE, DELETE
  ON user_oauth_identities
  TO glassgate_app, glassgate_worker, glassgate_executor;

CREATE TABLE IF NOT EXISTS human_oauth_states (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  state_hash TEXT NOT NULL UNIQUE,
  launch_ticket_hash TEXT UNIQUE,
  tx_hash TEXT,
  launched_at TIMESTAMPTZ,
  provider TEXT NOT NULL CHECK (provider IN ('google')),
  mode TEXT NOT NULL CHECK (mode IN ('signin', 'signup', 'invite', 'link', 'step_up')),
  user_id UUID REFERENCES users(id) ON DELETE CASCADE,
  code_verifier TEXT NOT NULL,
  nonce TEXT NOT NULL,
  web_origin TEXT NOT NULL,
  return_to TEXT NOT NULL,
  invite_token TEXT,
  verification_code TEXT,
  expires_at TIMESTAMPTZ NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_human_oauth_states_expires_at
  ON human_oauth_states(expires_at);

GRANT SELECT, INSERT, UPDATE, DELETE
  ON human_oauth_states
  TO glassgate_app, glassgate_worker, glassgate_executor;
