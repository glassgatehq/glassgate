-- 0026: Per-profile control over whether AI agents can ask for tool/app access (request_access)
-- Adds allow_access_requests to permission_profiles, agents, and harness_workspace_bindings
-- (default true to preserve existing profile behavior).

ALTER TABLE permission_profiles
  ADD COLUMN IF NOT EXISTS allow_access_requests BOOLEAN NOT NULL DEFAULT true;

ALTER TABLE agents
  ADD COLUMN IF NOT EXISTS allow_access_requests BOOLEAN NOT NULL DEFAULT true;

ALTER TABLE harness_workspace_bindings
  ADD COLUMN IF NOT EXISTS allow_access_requests BOOLEAN NOT NULL DEFAULT true;
