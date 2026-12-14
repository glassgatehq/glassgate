-- 0036: Persist optional allowed_resources on upstream_oauth_states
-- so OAuth connections preserve user-configured scope limits (e.g. Supabase project_ref, GitHub repos)
-- across the upstream OAuth redirect and callback.

ALTER TABLE upstream_oauth_states
  ADD COLUMN IF NOT EXISTS allowed_resources JSONB NOT NULL DEFAULT '[]'::jsonb;
