-- 0035: Zero-Trust Profile & Agent-to-Agent Handoff Routing, Approval Gate, & Route Rules
-- Strictly additive & forward-only: preserves default-deny across Security Profiles so
-- agents cannot communicate across profiles until explicitly allowed by the workspace owner.

ALTER TABLE permission_profiles
  ADD COLUMN IF NOT EXISTS handoff_routing JSONB;

ALTER TABLE agents
  ADD COLUMN IF NOT EXISTS handoff_routing JSONB;

ALTER TABLE harness_workspace_bindings
  ADD COLUMN IF NOT EXISTS handoff_routing JSONB;

ALTER TABLE agent_bus_events
  ADD COLUMN IF NOT EXISTS approval_status TEXT NOT NULL DEFAULT 'approved'
    CHECK (approval_status IN ('approved', 'pending_approval', 'rejected')),
  ADD COLUMN IF NOT EXISTS approval_reason TEXT,
  ADD COLUMN IF NOT EXISTS reviewed_by_user_id UUID REFERENCES users(id) ON DELETE SET NULL,
  ADD COLUMN IF NOT EXISTS reviewed_at TIMESTAMPTZ;

CREATE INDEX IF NOT EXISTS idx_agent_bus_events_pending_approval
  ON agent_bus_events (workspace_id, created_at DESC)
  WHERE approval_status = 'pending_approval';

-- Directed handoff permission routes between agents and/or Security Profiles.
-- Precedence (strictest / most specific wins):
--   agent -> agent > agent -> profile / profile -> agent > profile -> profile > same-profile (if enabled) > DEFAULT DENY
CREATE TABLE IF NOT EXISTS agent_handoff_routes (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  workspace_id UUID NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  source_kind TEXT NOT NULL CHECK (source_kind IN ('agent', 'profile')),
  source_id UUID NOT NULL,
  target_kind TEXT NOT NULL CHECK (target_kind IN ('agent', 'profile')),
  target_id UUID NOT NULL,
  effect TEXT NOT NULL CHECK (effect IN ('allow', 'ask', 'deny')),
  allow_escalation BOOLEAN NOT NULL DEFAULT false,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (workspace_id, source_kind, source_id, target_kind, target_id)
);

CREATE INDEX IF NOT EXISTS idx_agent_handoff_routes_workspace
  ON agent_handoff_routes (workspace_id, source_kind, source_id);

ALTER TABLE agent_handoff_routes ENABLE ROW LEVEL SECURITY;
ALTER TABLE agent_handoff_routes FORCE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS agent_handoff_routes_workspace_isolation ON agent_handoff_routes;
CREATE POLICY agent_handoff_routes_workspace_isolation ON agent_handoff_routes
  USING (workspace_id = NULLIF(current_setting('app.workspace_id', true), '')::uuid)
  WITH CHECK (workspace_id = NULLIF(current_setting('app.workspace_id', true), '')::uuid);

GRANT SELECT, INSERT, UPDATE, DELETE ON agent_handoff_routes TO glassgate_app;
GRANT SELECT ON agent_handoff_routes TO glassgate_worker;
