-- 0029: Additive call-count leases (e.g. lease_calls_5) on agent_permission_rules
ALTER TABLE agent_permission_rules
  ADD COLUMN IF NOT EXISTS remaining_uses INTEGER CHECK (remaining_uses IS NULL OR remaining_uses >= 0);
