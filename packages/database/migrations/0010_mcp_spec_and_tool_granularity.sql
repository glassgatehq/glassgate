-- 0010: Full MCP Spec Federation (serverInfo, Resources, Prompts, Tool Metadata/_meta) & Per-Tool Granularity

ALTER TABLE connections
  ADD COLUMN IF NOT EXISTS server_metadata JSONB NOT NULL DEFAULT '{}'::jsonb;

ALTER TABLE tools
  ADD COLUMN IF NOT EXISTS metadata JSONB NOT NULL DEFAULT '{}'::jsonb;

CREATE TABLE IF NOT EXISTS connection_resources (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  workspace_id UUID NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  connection_id UUID NOT NULL,
  uri TEXT NOT NULL,
  name TEXT NOT NULL,
  title TEXT,
  description TEXT,
  mime_type TEXT,
  annotations JSONB NOT NULL DEFAULT '{}'::jsonb,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (workspace_id, connection_id, uri),
  FOREIGN KEY (workspace_id, connection_id) REFERENCES connections(workspace_id, id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_connection_resources_conn ON connection_resources(workspace_id, connection_id);

CREATE TABLE IF NOT EXISTS connection_prompts (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  workspace_id UUID NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  connection_id UUID NOT NULL,
  name TEXT NOT NULL,
  title TEXT,
  description TEXT,
  arguments_json JSONB NOT NULL DEFAULT '[]'::jsonb,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (workspace_id, connection_id, name),
  FOREIGN KEY (workspace_id, connection_id) REFERENCES connections(workspace_id, id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_connection_prompts_conn ON connection_prompts(workspace_id, connection_id);

DO $$
DECLARE
  tbl TEXT;
  new_tables TEXT[] := ARRAY['connection_resources', 'connection_prompts'];
BEGIN
  FOREACH tbl IN ARRAY new_tables LOOP
    EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', tbl);
    EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', tbl);
    EXECUTE format('DROP POLICY IF EXISTS workspace_isolation ON %I', tbl);
    EXECUTE format(
      'CREATE POLICY workspace_isolation ON %I USING (workspace_id = NULLIF(current_setting(''app.workspace_id'', true), '''')::uuid) WITH CHECK (workspace_id = NULLIF(current_setting(''app.workspace_id'', true), '''')::uuid)',
      tbl
    );
  END LOOP;
END $$;

GRANT SELECT, INSERT, UPDATE, DELETE
  ON connection_resources, connection_prompts
  TO glassgate_app, glassgate_worker, glassgate_executor;
