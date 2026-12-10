-- Link agents to reusable Security Profiles (permission_profiles)
ALTER TABLE agents
  ADD COLUMN IF NOT EXISTS profile_id UUID REFERENCES permission_profiles(id) ON DELETE SET NULL;

CREATE INDEX IF NOT EXISTS idx_agents_profile_id ON agents(workspace_id, profile_id);
