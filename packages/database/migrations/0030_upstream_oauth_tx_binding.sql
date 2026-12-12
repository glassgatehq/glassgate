-- 0030: Browser transaction binding (tx_hash) on upstream_oauth_states
-- Prevents OAuth Connect CSRF (RFC 9700 Section 4.7.1) by cryptographically binding
-- /v1/connections/oauth/callback to the initiating browser's HttpOnly SameSite=Lax cookie.

ALTER TABLE upstream_oauth_states
  ADD COLUMN IF NOT EXISTS tx_hash TEXT;
