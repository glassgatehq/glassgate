-- 0024: Record what Watch-only (audit_only) firewall checks would have enforced.
-- `outcome` stays the effective (allowed) result; `audit_outcome` holds the bypassed block/approval
-- so the Cockpit can show "would have blocked" without storing any payload. Non-destructive & idempotent.

ALTER TABLE firewall_usage_events
  ADD COLUMN IF NOT EXISTS audit_outcome TEXT;

DO $$
BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM pg_constraint WHERE conname = 'firewall_usage_events_audit_outcome_check'
  ) THEN
    ALTER TABLE firewall_usage_events
      ADD CONSTRAINT firewall_usage_events_audit_outcome_check
      CHECK (audit_outcome IS NULL OR audit_outcome IN ('require_approval', 'block'));
  END IF;
END $$;
