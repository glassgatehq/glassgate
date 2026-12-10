-- Upgrade memories table for Mem0/Letta/Zep-inspired multi-signal retrieval,
-- entity linking, core pinning, ADD-only supersession history, and recall decay.

ALTER TABLE memories
  ADD COLUMN IF NOT EXISTS entities JSONB NOT NULL DEFAULT '[]'::jsonb,
  ADD COLUMN IF NOT EXISTS pinned BOOLEAN NOT NULL DEFAULT false,
  ADD COLUMN IF NOT EXISTS recall_count INTEGER NOT NULL DEFAULT 0,
  ADD COLUMN IF NOT EXISTS last_recalled_at TIMESTAMPTZ,
  ADD COLUMN IF NOT EXISTS supersedes_id UUID,
  ADD COLUMN IF NOT EXISTS event_date TIMESTAMPTZ,
  ADD COLUMN IF NOT EXISTS metadata JSONB NOT NULL DEFAULT '{}'::jsonb;

CREATE INDEX IF NOT EXISTS idx_memories_entities ON memories USING GIN (entities);
CREATE INDEX IF NOT EXISTS idx_memories_pinned ON memories (workspace_id, pinned) WHERE deleted_at IS NULL;
CREATE INDEX IF NOT EXISTS idx_memories_supersedes ON memories (workspace_id, supersedes_id) WHERE supersedes_id IS NOT NULL;
