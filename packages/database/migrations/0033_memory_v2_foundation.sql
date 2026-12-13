-- 0033: Memory Vaults v2 Foundation
-- Additive, forward-only migration enabling:
--   1. Multi-user vault visibility scopes (workspace_shared | personal_private | agent_private),
--      vault archetypes, and per-vault memory policy_config.
--   2. Five behaviorally distinct memory tiers (working | core | semantic | episodic + graph)
--      plus bi-temporal validity (valid_from / valid_until), utility feedback, taint flags,
--      structured provenance, and 1-click quarantine rollback.
--   3. Lossless verbatim source spans (memory_source_chunks) & compaction summary DAG
--      (memory_summary_nodes).
--   4. Pre-compiled Living Briefings & Entity Dossiers (memory_briefings).
--   5. PostgreSQL-native Knowledge Graph (memory_entities, memory_relations, memory_entity_mentions).
--   6. Human-governed Contradiction, Type-II Cascade, Dedup, Hygiene & Skill-Promotion Queue
--      (memory_conflicts).
--   7. Conditional pgvector halfvec + partial HNSW indexes on memory_embeddings
--      (graceful no-op when the vector extension is not installed on BYO Postgres).
--
-- Security invariants:
--   - Every tenant-owned table enforces ENABLE + FORCE ROW LEVEL SECURITY.
--   - Compound (workspace_id, id) foreign keys prevent cross-workspace linking.
--   - Least-privilege grants to glassgate_app and glassgate_worker only.

-- 1. Extend memory_vaults
ALTER TABLE memory_vaults
  ADD COLUMN IF NOT EXISTS visibility_scope TEXT NOT NULL DEFAULT 'workspace_shared'
    CHECK (visibility_scope IN ('workspace_shared', 'personal_private', 'agent_private')),
  ADD COLUMN IF NOT EXISTS owner_user_id UUID REFERENCES users(id) ON DELETE SET NULL,
  ADD COLUMN IF NOT EXISTS owner_agent_id UUID,
  ADD COLUMN IF NOT EXISTS archetype TEXT NOT NULL DEFAULT 'general'
    CHECK (archetype IN ('general', 'personal', 'project', 'scratchpad', 'reference')),
  ADD COLUMN IF NOT EXISTS policy_config JSONB NOT NULL DEFAULT '{
    "enabledTypes": ["working", "core", "semantic", "episodic", "graph"],
    "defaultTtlDays": { "working": 7, "episodic": null, "semantic": null, "core": null, "sourceChunks": 180 },
    "consolidationMode": "heuristic",
    "taintedWritePolicy": "quarantine_working",
    "autoCompileBriefings": true,
    "coreTokenCap": 1500
  }'::jsonb;

DO $$
BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM pg_constraint WHERE conname = 'memory_vaults_workspace_owner_agent_fkey'
  ) THEN
    ALTER TABLE memory_vaults
      ADD CONSTRAINT memory_vaults_workspace_owner_agent_fkey
      FOREIGN KEY (workspace_id, owner_agent_id)
      REFERENCES agents(workspace_id, id)
      ON DELETE SET NULL;
  END IF;
END $$;

-- Harden memory_vaults RLS so personal_private vaults fail closed unless app.user_id matches owner_user_id
-- (glassgate_worker retains visibility for background consolidation and TTL sweeps).
DROP POLICY IF EXISTS workspace_isolation ON memory_vaults;
CREATE POLICY workspace_isolation ON memory_vaults
  USING (
    workspace_id = NULLIF(current_setting('app.workspace_id', true), '')::uuid
    AND (
      visibility_scope <> 'personal_private'
      OR owner_user_id IS NULL
      OR current_user = 'glassgate_worker'
      OR owner_user_id = NULLIF(current_setting('app.user_id', true), '')::uuid
    )
  )
  WITH CHECK (
    workspace_id = NULLIF(current_setting('app.workspace_id', true), '')::uuid
    AND (
      visibility_scope <> 'personal_private'
      OR owner_user_id IS NULL
      OR current_user = 'glassgate_worker'
      OR owner_user_id = NULLIF(current_setting('app.user_id', true), '')::uuid
    )
  );

-- 2. Lossless Verbatim Source Chunks
CREATE TABLE IF NOT EXISTS memory_source_chunks (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  workspace_id UUID NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  vault_id UUID NOT NULL,
  session_key TEXT,
  source_origin TEXT NOT NULL DEFAULT 'agent'
    CHECK (source_origin IN ('user', 'agent', 'import', 'hook')),
  source_ref TEXT,
  raw_content TEXT NOT NULL,
  content_sha256 TEXT NOT NULL,
  search_vector TSVECTOR GENERATED ALWAYS AS (to_tsvector('english', coalesce(raw_content, ''))) STORED,
  taint_flags JSONB NOT NULL DEFAULT '[]'::jsonb,
  provenance JSONB NOT NULL DEFAULT '{}'::jsonb,
  expires_at TIMESTAMPTZ,
  deleted_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (workspace_id, id),
  FOREIGN KEY (workspace_id, vault_id) REFERENCES memory_vaults(workspace_id, id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_memory_source_chunks_fts
  ON memory_source_chunks USING GIN (search_vector);
CREATE INDEX IF NOT EXISTS idx_memory_source_chunks_session
  ON memory_source_chunks (workspace_id, vault_id, session_key, created_at DESC)
  WHERE deleted_at IS NULL;
CREATE INDEX IF NOT EXISTS idx_memory_source_chunks_expiry
  ON memory_source_chunks (expires_at)
  WHERE deleted_at IS NULL AND expires_at IS NOT NULL;

ALTER TABLE memory_source_chunks ENABLE ROW LEVEL SECURITY;
ALTER TABLE memory_source_chunks FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS workspace_isolation ON memory_source_chunks;
CREATE POLICY workspace_isolation ON memory_source_chunks
  USING (workspace_id = NULLIF(current_setting('app.workspace_id', true), '')::uuid)
  WITH CHECK (workspace_id = NULLIF(current_setting('app.workspace_id', true), '')::uuid);

GRANT SELECT, INSERT, UPDATE, DELETE
  ON memory_source_chunks
  TO glassgate_app, glassgate_worker;

-- 3. Hierarchical Compaction-Resilient Summary DAG
CREATE TABLE IF NOT EXISTS memory_summary_nodes (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  workspace_id UUID NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  vault_id UUID NOT NULL,
  session_key TEXT NOT NULL,
  depth INTEGER NOT NULL DEFAULT 0 CHECK (depth >= 0 AND depth <= 5),
  parent_summary_id UUID,
  summary_text TEXT NOT NULL,
  source_chunk_ids JSONB NOT NULL DEFAULT '[]'::jsonb,
  token_count INTEGER NOT NULL DEFAULT 0,
  covered_from TIMESTAMPTZ NOT NULL,
  covered_until TIMESTAMPTZ NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (workspace_id, id),
  FOREIGN KEY (workspace_id, vault_id) REFERENCES memory_vaults(workspace_id, id) ON DELETE CASCADE,
  FOREIGN KEY (workspace_id, parent_summary_id) REFERENCES memory_summary_nodes(workspace_id, id) ON DELETE SET NULL
);

CREATE INDEX IF NOT EXISTS idx_memory_summary_nodes_session
  ON memory_summary_nodes (workspace_id, vault_id, session_key, depth, covered_until DESC);

ALTER TABLE memory_summary_nodes ENABLE ROW LEVEL SECURITY;
ALTER TABLE memory_summary_nodes FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS workspace_isolation ON memory_summary_nodes;
CREATE POLICY workspace_isolation ON memory_summary_nodes
  USING (workspace_id = NULLIF(current_setting('app.workspace_id', true), '')::uuid)
  WITH CHECK (workspace_id = NULLIF(current_setting('app.workspace_id', true), '')::uuid);

GRANT SELECT, INSERT, UPDATE, DELETE
  ON memory_summary_nodes
  TO glassgate_app, glassgate_worker;

-- 4. Extend memories table
ALTER TABLE memories
  ADD COLUMN IF NOT EXISTS memory_type TEXT NOT NULL DEFAULT 'semantic'
    CHECK (memory_type IN ('working', 'core', 'semantic', 'episodic')),
  ADD COLUMN IF NOT EXISTS block_key TEXT,
  ADD COLUMN IF NOT EXISTS session_key TEXT,
  ADD COLUMN IF NOT EXISTS source_chunk_id UUID,
  ADD COLUMN IF NOT EXISTS confidence REAL NOT NULL DEFAULT 0.85
    CHECK (confidence >= 0.0 AND confidence <= 1.0),
  ADD COLUMN IF NOT EXISTS valid_from TIMESTAMPTZ NOT NULL DEFAULT now(),
  ADD COLUMN IF NOT EXISTS valid_until TIMESTAMPTZ,
  ADD COLUMN IF NOT EXISTS superseded_by_id UUID,
  ADD COLUMN IF NOT EXISTS helpful_count INTEGER NOT NULL DEFAULT 0,
  ADD COLUMN IF NOT EXISTS unhelpful_count INTEGER NOT NULL DEFAULT 0,
  ADD COLUMN IF NOT EXISTS taint_flags JSONB NOT NULL DEFAULT '[]'::jsonb,
  ADD COLUMN IF NOT EXISTS provenance JSONB NOT NULL DEFAULT '{}'::jsonb,
  ADD COLUMN IF NOT EXISTS quarantined_at TIMESTAMPTZ,
  ADD COLUMN IF NOT EXISTS quarantine_reason TEXT;

DO $$
BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM pg_constraint WHERE conname = 'memories_workspace_source_chunk_fkey'
  ) THEN
    ALTER TABLE memories
      ADD CONSTRAINT memories_workspace_source_chunk_fkey
      FOREIGN KEY (workspace_id, source_chunk_id)
      REFERENCES memory_source_chunks(workspace_id, id)
      ON DELETE SET NULL;
  END IF;

  IF NOT EXISTS (
    SELECT 1 FROM pg_constraint WHERE conname = 'memories_workspace_superseded_by_fkey'
  ) THEN
    ALTER TABLE memories
      ADD CONSTRAINT memories_workspace_superseded_by_fkey
      FOREIGN KEY (workspace_id, superseded_by_id)
      REFERENCES memories(workspace_id, id)
      ON DELETE SET NULL;
  END IF;
END $$;

-- Idempotent per-workspace backfill (respects FORCE RLS even under non-superuser table owner)
DO $$
DECLARE
  ws RECORD;
BEGIN
  FOR ws IN SELECT id FROM workspaces LOOP
    PERFORM set_config('app.workspace_id', ws.id::text, true);

    UPDATE memories
    SET memory_type = 'core'
    WHERE workspace_id = ws.id
      AND pinned = true
      AND memory_type = 'semantic';

    -- Preserve true historical valid_from timestamps on pre-existing memories
    UPDATE memories
    SET valid_from = COALESCE(event_date, created_at)
    WHERE workspace_id = ws.id
      AND valid_from > created_at + interval '1 second';

    -- Link existing supersedes_id chains with forward superseded_by_id + valid_until where missing
    UPDATE memories old_m
    SET superseded_by_id = new_m.id,
        valid_until = COALESCE(old_m.valid_until, new_m.created_at)
    FROM memories new_m
    WHERE old_m.workspace_id = ws.id
      AND new_m.workspace_id = ws.id
      AND new_m.supersedes_id = old_m.id
      AND new_m.trust_status = 'confirmed'
      AND new_m.deleted_at IS NULL
      AND old_m.superseded_by_id IS NULL;
  END LOOP;
END $$;

CREATE INDEX IF NOT EXISTS idx_memories_ws_vault_type_active
  ON memories (workspace_id, vault_id, memory_type, updated_at DESC)
  WHERE deleted_at IS NULL AND quarantined_at IS NULL AND trust_status = 'confirmed' AND valid_until IS NULL;

CREATE INDEX IF NOT EXISTS idx_memories_ws_valid_window
  ON memories (workspace_id, vault_id, valid_from, valid_until)
  WHERE deleted_at IS NULL AND quarantined_at IS NULL AND trust_status = 'confirmed';

CREATE INDEX IF NOT EXISTS idx_memories_ws_working_session
  ON memories (workspace_id, vault_id, session_key, expires_at)
  WHERE deleted_at IS NULL AND memory_type = 'working';

CREATE UNIQUE INDEX IF NOT EXISTS idx_memories_ws_vault_core_block
  ON memories (workspace_id, vault_id, block_key)
  WHERE deleted_at IS NULL AND quarantined_at IS NULL AND trust_status = 'confirmed'
    AND memory_type = 'core' AND block_key IS NOT NULL;

CREATE INDEX IF NOT EXISTS idx_memories_provenance_gin
  ON memories USING GIN (provenance);

-- Grant glassgate_worker access to memories & memory_embeddings for sleep-time consolidation and TTL sweeps
GRANT SELECT, INSERT, UPDATE
  ON memories, memory_versions, memory_embeddings
  TO glassgate_worker;

-- 5. Pre-Compiled Living Briefings & Entity Dossiers
CREATE TABLE IF NOT EXISTS memory_briefings (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  workspace_id UUID NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  vault_id UUID NOT NULL,
  briefing_kind TEXT NOT NULL
    CHECK (briefing_kind IN ('vault_briefing', 'entity_dossier', 'memory_bank_compiled')),
  subject_key TEXT NOT NULL,
  title TEXT NOT NULL,
  content_markdown TEXT NOT NULL,
  cited_memory_ids JSONB NOT NULL DEFAULT '[]'::jsonb,
  token_count INTEGER NOT NULL DEFAULT 0,
  trust_status TEXT NOT NULL DEFAULT 'confirmed'
    CHECK (trust_status IN ('proposed', 'confirmed', 'rejected')),
  revision INTEGER NOT NULL DEFAULT 1,
  compiled_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (workspace_id, id),
  UNIQUE (workspace_id, vault_id, briefing_kind, subject_key),
  FOREIGN KEY (workspace_id, vault_id) REFERENCES memory_vaults(workspace_id, id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_memory_briefings_ws_vault
  ON memory_briefings (workspace_id, vault_id, briefing_kind, updated_at DESC);

ALTER TABLE memory_briefings ENABLE ROW LEVEL SECURITY;
ALTER TABLE memory_briefings FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS workspace_isolation ON memory_briefings;
CREATE POLICY workspace_isolation ON memory_briefings
  USING (workspace_id = NULLIF(current_setting('app.workspace_id', true), '')::uuid)
  WITH CHECK (workspace_id = NULLIF(current_setting('app.workspace_id', true), '')::uuid);

GRANT SELECT, INSERT, UPDATE, DELETE
  ON memory_briefings
  TO glassgate_app, glassgate_worker;

-- 6. Canonical Knowledge Graph Entities
CREATE TABLE IF NOT EXISTS memory_entities (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  workspace_id UUID NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  vault_id UUID NOT NULL,
  canonical_name TEXT NOT NULL,
  normalized_name TEXT NOT NULL,
  entity_type TEXT NOT NULL DEFAULT 'concept'
    CHECK (entity_type IN ('person', 'project', 'service', 'repo', 'tool', 'org', 'concept', 'location', 'document')),
  aliases JSONB NOT NULL DEFAULT '[]'::jsonb,
  summary TEXT NOT NULL DEFAULT '',
  mention_count INTEGER NOT NULL DEFAULT 0,
  archived_at TIMESTAMPTZ,
  merged_into_id UUID,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (workspace_id, id),
  UNIQUE (workspace_id, vault_id, normalized_name),
  FOREIGN KEY (workspace_id, vault_id) REFERENCES memory_vaults(workspace_id, id) ON DELETE CASCADE,
  FOREIGN KEY (workspace_id, merged_into_id) REFERENCES memory_entities(workspace_id, id) ON DELETE SET NULL
);

CREATE INDEX IF NOT EXISTS idx_memory_entities_aliases
  ON memory_entities USING GIN (aliases);
CREATE INDEX IF NOT EXISTS idx_memory_entities_ws_vault
  ON memory_entities (workspace_id, vault_id, mention_count DESC)
  WHERE archived_at IS NULL AND merged_into_id IS NULL;

ALTER TABLE memory_entities ENABLE ROW LEVEL SECURITY;
ALTER TABLE memory_entities FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS workspace_isolation ON memory_entities;
CREATE POLICY workspace_isolation ON memory_entities
  USING (workspace_id = NULLIF(current_setting('app.workspace_id', true), '')::uuid)
  WITH CHECK (workspace_id = NULLIF(current_setting('app.workspace_id', true), '')::uuid);

GRANT SELECT, INSERT, UPDATE, DELETE
  ON memory_entities
  TO glassgate_app, glassgate_worker;

-- 7. Bi-Temporal Directed Knowledge Graph Relations
CREATE TABLE IF NOT EXISTS memory_relations (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  workspace_id UUID NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  vault_id UUID NOT NULL,
  source_entity_id UUID NOT NULL,
  target_entity_id UUID NOT NULL,
  relation_type TEXT NOT NULL,
  fact_summary TEXT NOT NULL DEFAULT '',
  confidence REAL NOT NULL DEFAULT 0.8 CHECK (confidence >= 0.0 AND confidence <= 1.0),
  trust_status TEXT NOT NULL DEFAULT 'confirmed'
    CHECK (trust_status IN ('proposed', 'confirmed', 'rejected')),
  valid_from TIMESTAMPTZ NOT NULL DEFAULT now(),
  valid_until TIMESTAMPTZ,
  source_memory_id UUID,
  provenance JSONB NOT NULL DEFAULT '{}'::jsonb,
  quarantined_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (workspace_id, id),
  FOREIGN KEY (workspace_id, vault_id) REFERENCES memory_vaults(workspace_id, id) ON DELETE CASCADE,
  FOREIGN KEY (workspace_id, source_entity_id) REFERENCES memory_entities(workspace_id, id) ON DELETE CASCADE,
  FOREIGN KEY (workspace_id, target_entity_id) REFERENCES memory_entities(workspace_id, id) ON DELETE CASCADE,
  FOREIGN KEY (workspace_id, source_memory_id) REFERENCES memories(workspace_id, id) ON DELETE SET NULL
);

CREATE INDEX IF NOT EXISTS idx_memory_relations_src
  ON memory_relations (workspace_id, vault_id, source_entity_id, relation_type)
  WHERE trust_status = 'confirmed' AND quarantined_at IS NULL AND valid_until IS NULL;
CREATE INDEX IF NOT EXISTS idx_memory_relations_dst
  ON memory_relations (workspace_id, vault_id, target_entity_id, relation_type)
  WHERE trust_status = 'confirmed' AND quarantined_at IS NULL AND valid_until IS NULL;
CREATE INDEX IF NOT EXISTS idx_memory_relations_source_memory
  ON memory_relations (workspace_id, source_memory_id)
  WHERE source_memory_id IS NOT NULL;

ALTER TABLE memory_relations ENABLE ROW LEVEL SECURITY;
ALTER TABLE memory_relations FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS workspace_isolation ON memory_relations;
CREATE POLICY workspace_isolation ON memory_relations
  USING (workspace_id = NULLIF(current_setting('app.workspace_id', true), '')::uuid)
  WITH CHECK (workspace_id = NULLIF(current_setting('app.workspace_id', true), '')::uuid);

GRANT SELECT, INSERT, UPDATE, DELETE
  ON memory_relations
  TO glassgate_app, glassgate_worker;

-- 8. Memory <-> Entity Mention Links
CREATE TABLE IF NOT EXISTS memory_entity_mentions (
  workspace_id UUID NOT NULL,
  vault_id UUID NOT NULL,
  memory_id UUID NOT NULL,
  entity_id UUID NOT NULL,
  role TEXT NOT NULL DEFAULT 'mentioned' CHECK (role IN ('subject', 'object', 'mentioned')),
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  PRIMARY KEY (workspace_id, memory_id, entity_id),
  FOREIGN KEY (workspace_id, vault_id) REFERENCES memory_vaults(workspace_id, id) ON DELETE CASCADE,
  FOREIGN KEY (workspace_id, memory_id) REFERENCES memories(workspace_id, id) ON DELETE CASCADE,
  FOREIGN KEY (workspace_id, entity_id) REFERENCES memory_entities(workspace_id, id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_memory_entity_mentions_ent
  ON memory_entity_mentions (workspace_id, vault_id, entity_id);

ALTER TABLE memory_entity_mentions ENABLE ROW LEVEL SECURITY;
ALTER TABLE memory_entity_mentions FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS workspace_isolation ON memory_entity_mentions;
CREATE POLICY workspace_isolation ON memory_entity_mentions
  USING (workspace_id = NULLIF(current_setting('app.workspace_id', true), '')::uuid)
  WITH CHECK (workspace_id = NULLIF(current_setting('app.workspace_id', true), '')::uuid);

GRANT SELECT, INSERT, UPDATE, DELETE
  ON memory_entity_mentions
  TO glassgate_app, glassgate_worker;

-- 9. Human-Governed Contradiction, Type-II Cascade, Dedup, Hygiene & Skill-Promotion Queue
CREATE TABLE IF NOT EXISTS memory_conflicts (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  workspace_id UUID NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  vault_id UUID NOT NULL,
  conflict_kind TEXT NOT NULL CHECK (
    conflict_kind IN ('contradiction', 'stale_cascade', 'near_duplicate', 'low_utility_prune', 'skill_promotion')
  ),
  existing_memory_id UUID NOT NULL,
  candidate_memory_id UUID,
  trigger_relation_id UUID,
  similarity_score REAL NOT NULL DEFAULT 0.0,
  explanation TEXT NOT NULL,
  suggested_action TEXT NOT NULL CHECK (
    suggested_action IN ('supersede', 'merge', 'coexist', 'archive', 'promote_skill')
  ),
  suggested_payload JSONB NOT NULL DEFAULT '{}'::jsonb,
  status TEXT NOT NULL DEFAULT 'open' CHECK (
    status IN ('open', 'resolved_supersede', 'resolved_merge', 'resolved_coexist', 'dismissed')
  ),
  resolved_by TEXT,
  resolved_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (workspace_id, id),
  FOREIGN KEY (workspace_id, vault_id) REFERENCES memory_vaults(workspace_id, id) ON DELETE CASCADE,
  FOREIGN KEY (workspace_id, existing_memory_id) REFERENCES memories(workspace_id, id) ON DELETE CASCADE,
  FOREIGN KEY (workspace_id, candidate_memory_id) REFERENCES memories(workspace_id, id) ON DELETE CASCADE,
  FOREIGN KEY (workspace_id, trigger_relation_id) REFERENCES memory_relations(workspace_id, id) ON DELETE SET NULL
);

CREATE INDEX IF NOT EXISTS idx_memory_conflicts_open
  ON memory_conflicts (workspace_id, vault_id, status, created_at DESC)
  WHERE status = 'open';

ALTER TABLE memory_conflicts ENABLE ROW LEVEL SECURITY;
ALTER TABLE memory_conflicts FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS workspace_isolation ON memory_conflicts;
CREATE POLICY workspace_isolation ON memory_conflicts
  USING (workspace_id = NULLIF(current_setting('app.workspace_id', true), '')::uuid)
  WITH CHECK (workspace_id = NULLIF(current_setting('app.workspace_id', true), '')::uuid);

GRANT SELECT, INSERT, UPDATE, DELETE
  ON memory_conflicts
  TO glassgate_app, glassgate_worker;

-- 10. Conditional pgvector halfvec storage & partial HNSW indexes on memory_embeddings
ALTER TABLE memory_embeddings
  ADD COLUMN IF NOT EXISTS vault_id UUID,
  ADD COLUMN IF NOT EXISTS updated_at TIMESTAMPTZ NOT NULL DEFAULT now();

DO $$
DECLARE
  ws RECORD;
BEGIN
  FOR ws IN SELECT id FROM workspaces LOOP
    PERFORM set_config('app.workspace_id', ws.id::text, true);
    UPDATE memory_embeddings me
    SET vault_id = m.vault_id
    FROM memories m
    WHERE me.workspace_id = ws.id
      AND m.workspace_id = ws.id
      AND m.id = me.memory_id
      AND me.vault_id IS NULL;
  END LOOP;
END $$;

DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_available_extensions WHERE name = 'vector') THEN
    CREATE EXTENSION IF NOT EXISTS vector;
    ALTER TABLE memory_embeddings
      ADD COLUMN IF NOT EXISTS embedding_halfvec halfvec;

    CREATE INDEX IF NOT EXISTS idx_mem_emb_hnsw_768
      ON memory_embeddings USING hnsw ((embedding_halfvec::halfvec(768)) halfvec_cosine_ops)
      WITH (m = 16, ef_construction = 64)
      WHERE dimensions = 768 AND embedding_halfvec IS NOT NULL;

    CREATE INDEX IF NOT EXISTS idx_mem_emb_hnsw_512
      ON memory_embeddings USING hnsw ((embedding_halfvec::halfvec(512)) halfvec_cosine_ops)
      WITH (m = 16, ef_construction = 64)
      WHERE dimensions = 512 AND embedding_halfvec IS NOT NULL;

    CREATE INDEX IF NOT EXISTS idx_mem_emb_hnsw_1024
      ON memory_embeddings USING hnsw ((embedding_halfvec::halfvec(1024)) halfvec_cosine_ops)
      WITH (m = 16, ef_construction = 64)
      WHERE dimensions = 1024 AND embedding_halfvec IS NOT NULL;

    CREATE INDEX IF NOT EXISTS idx_mem_emb_hnsw_1536
      ON memory_embeddings USING hnsw ((embedding_halfvec::halfvec(1536)) halfvec_cosine_ops)
      WITH (m = 16, ef_construction = 64)
      WHERE dimensions = 1536 AND embedding_halfvec IS NOT NULL;
  END IF;
END $$;
