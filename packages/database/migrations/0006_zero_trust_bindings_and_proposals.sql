-- 0006: Endpoint-Bound Credential Host Pinning, Workspace Safety Ceiling & Access Request Settings

ALTER TABLE credential_refs
  ADD COLUMN IF NOT EXISTS allowed_hosts JSONB NOT NULL DEFAULT '[]'::jsonb;

ALTER TABLE encrypted_credentials
  ADD COLUMN IF NOT EXISTS allowed_hosts JSONB NOT NULL DEFAULT '[]'::jsonb;

-- Allow glassgate_app to inspect sealed host bindings without granting access to ciphertext or UPDATE
GRANT SELECT (allowed_hosts) ON encrypted_credentials TO glassgate_app;

ALTER TABLE workspaces
  ADD COLUMN IF NOT EXISTS safety_ceiling TEXT NOT NULL DEFAULT 'none'
    CHECK (safety_ceiling IN ('none', 'ask_writes', 'read_only')),
  ADD COLUMN IF NOT EXISTS policy_proposals_enabled BOOLEAN NOT NULL DEFAULT true;
