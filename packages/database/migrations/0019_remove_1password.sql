-- 0019: Remove 1Password provider, op_reference columns, and 1Password SSH signer aliases
-- Standardizes local Git commit signing on generic SSH agent (`ssh_agent`) and removes 1Password metadata.

-- 1. Add generic ssh_agent_status column to node_heartbeats and migrate existing values
ALTER TABLE node_heartbeats
  ADD COLUMN IF NOT EXISTS ssh_agent_status TEXT NOT NULL DEFAULT 'unknown';

DO $$
DECLARE
  ws RECORD;
  has_op_col BOOLEAN;
BEGIN
  SELECT EXISTS (
    SELECT 1
    FROM information_schema.columns
    WHERE table_schema = 'public'
      AND table_name = 'node_heartbeats'
      AND column_name = 'onepassword_status'
  ) INTO has_op_col;

  FOR ws IN SELECT id FROM workspaces LOOP
    PERFORM set_config('app.workspace_id', ws.id::text, true);

    IF has_op_col THEN
      EXECUTE 'UPDATE node_heartbeats SET ssh_agent_status = COALESCE(onepassword_status, ''unknown'') WHERE workspace_id = $1 AND ssh_agent_status = ''unknown'''
        USING ws.id;
    END IF;

    -- Migrate legacy 1Password SSH signing key providers to standard ssh_agent
    UPDATE signing_keys
    SET provider = 'ssh_agent'
    WHERE workspace_id = ws.id
      AND provider IN ('1password_ssh_agent', 'op_ssh_sign');

    -- Remove legacy 1Password connections & credential refs
    DELETE FROM credential_refs
    WHERE workspace_id = ws.id
      AND kind IN ('1password_desktop', '1password_service_account');

    DELETE FROM connections
    WHERE workspace_id = ws.id
      AND provider = '1password';
  END LOOP;
END $$;

-- 2. Update signing_keys default provider and remove legacy 1Password columns
ALTER TABLE signing_keys
  ALTER COLUMN provider SET DEFAULT 'ssh_agent';

ALTER TABLE credential_refs
  DROP COLUMN IF EXISTS op_reference;

ALTER TABLE signing_keys
  DROP COLUMN IF EXISTS op_reference;

ALTER TABLE node_heartbeats
  DROP COLUMN IF EXISTS onepassword_status;
