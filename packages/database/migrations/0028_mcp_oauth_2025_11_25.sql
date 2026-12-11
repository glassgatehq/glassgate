-- 0028: MCP 2025-11-25 OAuth support
-- Persist RFC 8707 resource and token_endpoint_auth_method on upstream_oauth_states
-- so /v1/connections/oauth/callback forwards both to apps/executor for token exchange and refresh.

ALTER TABLE upstream_oauth_states
  ADD COLUMN IF NOT EXISTS resource TEXT,
  ADD COLUMN IF NOT EXISTS token_endpoint_auth_method TEXT;
