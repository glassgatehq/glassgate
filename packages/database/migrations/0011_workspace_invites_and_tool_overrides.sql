-- 0011: Workspace Invites (zero-email link + optional 2nd-factor code/email match) & Per-Tool Access Mode Overrides

CREATE TABLE IF NOT EXISTS workspace_invites (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  workspace_id UUID NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  token_hash TEXT NOT NULL UNIQUE,
  invited_email TEXT,
  label TEXT,
  role TEXT NOT NULL DEFAULT 'approver' CHECK (role IN ('owner', 'approver', 'member')),
  require_email_match BOOLEAN NOT NULL DEFAULT false,
  verification_code_hash TEXT,
  created_by UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  expires_at TIMESTAMPTZ NOT NULL,
  consumed_at TIMESTAMPTZ,
  consumed_by UUID REFERENCES users(id) ON DELETE SET NULL,
  revoked_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_workspace_invites_ws ON workspace_invites(workspace_id, created_at DESC);

ALTER TABLE tools
  ADD COLUMN IF NOT EXISTS access_mode_override TEXT CHECK (access_mode_override IN ('read', 'write'));

ALTER TABLE workspace_invites ENABLE ROW LEVEL SECURITY;
ALTER TABLE workspace_invites FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS workspace_isolation ON workspace_invites;
CREATE POLICY workspace_isolation ON workspace_invites
  USING (workspace_id = NULLIF(current_setting('app.workspace_id', true), '')::uuid)
  WITH CHECK (workspace_id = NULLIF(current_setting('app.workspace_id', true), '')::uuid);

GRANT SELECT, INSERT, UPDATE, DELETE
  ON workspace_invites
  TO glassgate_app, glassgate_worker, glassgate_executor;
