-- 0013: Per-Agent & Per-Harness Key Expiry (enabled by default, explicitly disableable)

ALTER TABLE agents
  ADD COLUMN IF NOT EXISTS expiry_disabled BOOLEAN NOT NULL DEFAULT false,
  ADD COLUMN IF NOT EXISTS expires_at TIMESTAMPTZ NOT NULL DEFAULT (now() + interval '90 days');

ALTER TABLE harnesses
  ADD COLUMN IF NOT EXISTS expiry_disabled BOOLEAN NOT NULL DEFAULT false,
  ADD COLUMN IF NOT EXISTS expires_at TIMESTAMPTZ NOT NULL DEFAULT (now() + interval '90 days');
