-- Track whether a workspace has had its one-time starter profiles seeded so that
-- deleting all profiles does not auto-recreate defaults on subsequent reads.
ALTER TABLE workspaces
  ADD COLUMN IF NOT EXISTS starter_profiles_seeded BOOLEAN NOT NULL DEFAULT false;

UPDATE workspaces w
SET starter_profiles_seeded = true
WHERE EXISTS (
  SELECT 1 FROM permission_profiles p WHERE p.workspace_id = w.id
);
