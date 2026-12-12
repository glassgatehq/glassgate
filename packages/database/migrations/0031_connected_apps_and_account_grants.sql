-- 0031: First-Class Connected Apps & Structured Profile Account Grants
-- Introduces a two-tier App -> Accounts model:
--   1. `connected_apps`: logical application identity per workspace (built-in provider or normalized custom MCP endpoint)
--   2. `connections.app_id`: links each connected account row to its parent `connected_apps` record via compound workspace FK
--   3. `profile_account_grants`: structured per-profile account access grants synced alongside `allowed_scopes`
-- All new tables enforce FORCE ROW LEVEL SECURITY and least-privilege role grants.

CREATE TABLE IF NOT EXISTS connected_apps (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  workspace_id UUID NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  app_key TEXT NOT NULL,
  provider TEXT NOT NULL,
  display_name TEXT NOT NULL,
  endpoint_url TEXT,
  server_metadata JSONB NOT NULL DEFAULT '{}'::jsonb,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (workspace_id, id),
  UNIQUE (workspace_id, app_key)
);

CREATE INDEX IF NOT EXISTS idx_connected_apps_ws ON connected_apps(workspace_id, created_at ASC);

ALTER TABLE connected_apps ENABLE ROW LEVEL SECURITY;
ALTER TABLE connected_apps FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS workspace_isolation ON connected_apps;
CREATE POLICY workspace_isolation ON connected_apps
  USING (workspace_id = NULLIF(current_setting('app.workspace_id', true), '')::uuid)
  WITH CHECK (workspace_id = NULLIF(current_setting('app.workspace_id', true), '')::uuid);

GRANT SELECT, INSERT, UPDATE, DELETE
  ON connected_apps
  TO glassgate_app, glassgate_worker, glassgate_executor;

-- Link individual account rows (`connections`) to their logical parent app (`connected_apps`)
ALTER TABLE connections
  ADD COLUMN IF NOT EXISTS app_id UUID;

-- Ensure permission_profiles has a compound (workspace_id, id) unique key for compound workspace FKs
DO $$
BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM pg_constraint WHERE conname = 'permission_profiles_workspace_id_id_key'
  ) THEN
    ALTER TABLE permission_profiles
      ADD CONSTRAINT permission_profiles_workspace_id_id_key UNIQUE (workspace_id, id);
  END IF;
END $$;

-- Structured per-profile account grants (mirrors `conn:<connectionId>:<mode>` scopes)
CREATE TABLE IF NOT EXISTS profile_account_grants (
  workspace_id UUID NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  profile_id UUID NOT NULL,
  connection_id UUID NOT NULL,
  access_mode TEXT NOT NULL CHECK (access_mode IN ('off', 'read', 'write', 'ask', 'allow')),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  PRIMARY KEY (workspace_id, profile_id, connection_id),
  FOREIGN KEY (workspace_id, profile_id) REFERENCES permission_profiles(workspace_id, id) ON DELETE CASCADE,
  FOREIGN KEY (workspace_id, connection_id) REFERENCES connections(workspace_id, id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_profile_account_grants_ws_profile
  ON profile_account_grants(workspace_id, profile_id);
CREATE INDEX IF NOT EXISTS idx_profile_account_grants_ws_conn
  ON profile_account_grants(workspace_id, connection_id);

ALTER TABLE profile_account_grants ENABLE ROW LEVEL SECURITY;
ALTER TABLE profile_account_grants FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS workspace_isolation ON profile_account_grants;
CREATE POLICY workspace_isolation ON profile_account_grants
  USING (workspace_id = NULLIF(current_setting('app.workspace_id', true), '')::uuid)
  WITH CHECK (workspace_id = NULLIF(current_setting('app.workspace_id', true), '')::uuid);

GRANT SELECT, INSERT, UPDATE, DELETE
  ON profile_account_grants
  TO glassgate_app, glassgate_worker, glassgate_executor;

-- Backfill `connected_apps`, `connections.app_id`, and `profile_account_grants` for existing workspaces
DO $$
DECLARE
  ws RECORD;
  c RECORD;
  p RECORD;
  v_provider TEXT;
  v_norm_url TEXT;
  v_app_key TEXT;
  v_app_name TEXT;
  v_app_id UUID;
  v_scope TEXT;
  v_conn_id UUID;
  v_mode TEXT;
BEGIN
  FOR ws IN SELECT id FROM workspaces LOOP
    PERFORM set_config('app.workspace_id', ws.id::text, true);

    FOR c IN
      SELECT id, provider, display_name, base_url, COALESCE(server_metadata, '{}'::jsonb) AS server_metadata
      FROM connections
      WHERE workspace_id = ws.id AND app_id IS NULL
      ORDER BY created_at ASC
    LOOP
      v_provider := lower(trim(c.provider));
      IF v_provider IN ('remote_mcp', 'custom') THEN
        IF c.base_url IS NOT NULL AND length(trim(c.base_url)) > 0 THEN
          -- Strip query/fragment and trailing slashes; normalize scheme + host to lowercase
          v_norm_url := regexp_replace(regexp_replace(trim(c.base_url), '[?#].*$', ''), '/+$', '');
          v_norm_url := regexp_replace(
            v_norm_url,
            '^([a-zA-Z][a-zA-Z0-9+.-]*://[^/]+)',
            lower(substring(v_norm_url FROM '^([a-zA-Z][a-zA-Z0-9+.-]*://[^/]+)'))
          );
          v_app_key := 'remote_mcp:' || v_norm_url;
        ELSE
          v_norm_url := NULL;
          v_app_key := 'remote_mcp:conn:' || c.id::text;
        END IF;
        v_app_name := COALESCE(
          NULLIF(trim(c.server_metadata->>'title'), ''),
          NULLIF(trim(c.server_metadata->>'serverName'), ''),
          NULLIF(trim(regexp_replace(c.display_name, '\s*\(\d+\)\s*$', '')), ''),
          'Custom App'
        );
      ELSE
        v_norm_url := NULLIF(trim(COALESCE(c.base_url, '')), '');
        v_app_key := v_provider;
        v_app_name := COALESCE(
          NULLIF(trim(regexp_replace(c.display_name, '\s*\([^)]*\)\s*$', '')), ''),
          c.display_name
        );
      END IF;

      INSERT INTO connected_apps (workspace_id, app_key, provider, display_name, endpoint_url, server_metadata)
      VALUES (ws.id, v_app_key, v_provider, v_app_name, v_norm_url, c.server_metadata)
      ON CONFLICT (workspace_id, app_key) DO NOTHING;

      SELECT id INTO v_app_id
      FROM connected_apps
      WHERE workspace_id = ws.id AND app_key = v_app_key
      LIMIT 1;

      IF v_app_id IS NOT NULL THEN
        UPDATE connections
        SET app_id = v_app_id
        WHERE workspace_id = ws.id AND id = c.id;
      END IF;
    END LOOP;

    -- Backfill explicit conn:<uuid>:<mode> scopes into profile_account_grants
    FOR p IN
      SELECT id, allowed_scopes
      FROM permission_profiles
      WHERE workspace_id = ws.id
    LOOP
      IF jsonb_typeof(p.allowed_scopes) = 'array' THEN
        FOR v_scope IN SELECT jsonb_array_elements_text(p.allowed_scopes) LOOP
          IF v_scope ~ '^conn:[0-9a-fA-F-]{36}:(off|read|write|ask|allow)$' THEN
            v_conn_id := substring(v_scope FROM '^conn:([0-9a-fA-F-]{36}):')::uuid;
            v_mode := substring(v_scope FROM ':(off|read|write|ask|allow)$');
            IF EXISTS (SELECT 1 FROM connections WHERE workspace_id = ws.id AND id = v_conn_id) THEN
              INSERT INTO profile_account_grants (workspace_id, profile_id, connection_id, access_mode)
              VALUES (ws.id, p.id, v_conn_id, v_mode)
              ON CONFLICT (workspace_id, profile_id, connection_id)
              DO UPDATE SET access_mode = EXCLUDED.access_mode, updated_at = now();
            END IF;
          END IF;
        END LOOP;
      END IF;
    END LOOP;
  END LOOP;
END $$;

DO $$
BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM pg_constraint WHERE conname = 'connections_workspace_app_fkey'
  ) THEN
    ALTER TABLE connections
      ADD CONSTRAINT connections_workspace_app_fkey
      FOREIGN KEY (workspace_id, app_id)
      REFERENCES connected_apps(workspace_id, id)
      ON DELETE SET NULL;
  END IF;
END $$;

CREATE INDEX IF NOT EXISTS idx_connections_ws_app
  ON connections(workspace_id, app_id);
