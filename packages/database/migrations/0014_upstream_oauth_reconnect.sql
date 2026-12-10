-- 0014: Support reconnecting an existing connection via upstream OAuth flow

ALTER TABLE upstream_oauth_states
  ADD COLUMN IF NOT EXISTS target_connection_id UUID;
