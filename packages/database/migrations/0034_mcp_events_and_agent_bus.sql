-- 0034: MCP Events (SEP-3415 / OpenAI ChatGPT Webhooks, Poll, Stream) & Cross-Vendor Agent Bus
-- Enforces compound workspace foreign keys, FORCE ROW LEVEL SECURITY, and strict glassgate_executor-only
-- isolation for webhook signing secrets (whsec_ + rotation grace window) and wake target bearer tokens.

-- 1. Durable MCP Event Subscriptions & Outbound Wake Targets (ChatGPT, OpenClaw, Grok Bot Routines)
CREATE TABLE IF NOT EXISTS mcp_event_subscriptions (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  workspace_id UUID NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  subscription_id TEXT NOT NULL,
  label TEXT,
  principal_kind TEXT NOT NULL CHECK (principal_kind IN ('harness', 'agent', 'target')),
  principal_id UUID NOT NULL,
  agent_id UUID,
  target_kind TEXT NOT NULL DEFAULT 'mcp_webhook' CHECK (target_kind IN ('mcp_webhook', 'grok_bot_webhook')),
  event_name TEXT NOT NULL,
  arguments_json JSONB NOT NULL DEFAULT '{}'::jsonb,
  arguments_canonical_hash TEXT NOT NULL,
  callback_url TEXT NOT NULL,
  callback_host TEXT NOT NULL,
  trigger_profile_id UUID,
  response_level TEXT NOT NULL DEFAULT 'ask_first' CHECK (response_level IN ('observe', 'prepare', 'ask_first', 'act')),
  debounce_ms INTEGER NOT NULL DEFAULT 0 CHECK (debounce_ms >= 0 AND debounce_ms <= 300000),
  daily_budget INTEGER NOT NULL DEFAULT 200 CHECK (daily_budget >= 1 AND daily_budget <= 5000),
  opaque_wake BOOLEAN NOT NULL DEFAULT false,
  max_wakes_per_window INTEGER NOT NULL DEFAULT 10 CHECK (max_wakes_per_window >= 1 AND max_wakes_per_window <= 500),
  status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'suspended', 'revoked', 'expired')),
  security_epoch BIGINT NOT NULL DEFAULT 1,
  expires_at TIMESTAMPTZ,
  last_delivered_at TIMESTAMPTZ,
  last_error_code TEXT,
  failed_since TIMESTAMPTZ,
  consecutive_failures INTEGER NOT NULL DEFAULT 0,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (workspace_id, id),
  UNIQUE (workspace_id, subscription_id),
  FOREIGN KEY (workspace_id, agent_id) REFERENCES agents(workspace_id, id) ON DELETE CASCADE,
  FOREIGN KEY (workspace_id, trigger_profile_id) REFERENCES permission_profiles(workspace_id, id) ON DELETE SET NULL (trigger_profile_id)
);

CREATE INDEX IF NOT EXISTS idx_mcp_event_subs_active
  ON mcp_event_subscriptions (workspace_id, event_name, status)
  WHERE status = 'active';

CREATE INDEX IF NOT EXISTS idx_mcp_event_subs_expiry
  ON mcp_event_subscriptions (expires_at)
  WHERE status = 'active' AND expires_at IS NOT NULL;

-- 2. Sealed Webhook Signing Secrets & Wake Target Bearer Tokens (EXECUTOR ONLY)
CREATE TABLE IF NOT EXISTS mcp_event_subscription_secrets (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  workspace_id UUID NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  subscription_pk UUID NOT NULL UNIQUE,
  secret_kind TEXT NOT NULL DEFAULT 'standard_webhook' CHECK (secret_kind IN ('standard_webhook', 'bearer_token')),
  allowed_hosts JSONB NOT NULL DEFAULT '[]'::jsonb,
  -- Current active secret envelope
  key_version INTEGER NOT NULL DEFAULT 1,
  wrapped_dek BYTEA NOT NULL,
  dek_nonce BYTEA NOT NULL,
  ciphertext BYTEA NOT NULL,
  data_nonce BYTEA NOT NULL,
  auth_tag BYTEA NOT NULL,
  -- Optional previous secret envelope retained briefly during rotation for dual-signing
  prev_key_version INTEGER,
  prev_wrapped_dek BYTEA,
  prev_dek_nonce BYTEA,
  prev_ciphertext BYTEA,
  prev_data_nonce BYTEA,
  prev_auth_tag BYTEA,
  prev_expires_at TIMESTAMPTZ,
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  FOREIGN KEY (workspace_id, subscription_pk) REFERENCES mcp_event_subscriptions(workspace_id, id) ON DELETE CASCADE
);

-- 3. Bounded Callback Endpoint Verification Cache per (workspace, principal, callbackUrl)
CREATE TABLE IF NOT EXISTS mcp_event_callback_verifications (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  workspace_id UUID NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  principal_kind TEXT NOT NULL CHECK (principal_kind IN ('harness', 'agent', 'target')),
  principal_id UUID NOT NULL,
  callback_url_hash TEXT NOT NULL,
  verified_until TIMESTAMPTZ NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (workspace_id, principal_kind, principal_id, callback_url_hash)
);

CREATE INDEX IF NOT EXISTS idx_mcp_event_verif_expiry
  ON mcp_event_callback_verifications (verified_until);

-- 4. Durable Cross-Vendor Agent Bus & Native Workspace Event Log
CREATE TABLE IF NOT EXISTS agent_bus_events (
  seq BIGSERIAL PRIMARY KEY,
  id UUID NOT NULL UNIQUE DEFAULT gen_random_uuid(),
  workspace_id UUID NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  event_id TEXT NOT NULL,
  event_name TEXT NOT NULL,
  topic TEXT,
  publisher_agent_id UUID,
  target_agent_id UUID,
  thread_id TEXT,
  correlation_id TEXT,
  once_key TEXT,
  sender_kind TEXT NOT NULL DEFAULT 'agent' CHECK (sender_kind IN ('agent', 'human_overseer', 'system')),
  hop_count INTEGER NOT NULL DEFAULT 0,
  hops_json JSONB NOT NULL DEFAULT '[]'::jsonb,
  tainted BOOLEAN NOT NULL DEFAULT false,
  payload_json JSONB NOT NULL DEFAULT '{}'::jsonb,
  expires_at TIMESTAMPTZ NOT NULL DEFAULT (now() + interval '7 days'),
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (workspace_id, event_id),
  FOREIGN KEY (workspace_id, publisher_agent_id) REFERENCES agents(workspace_id, id) ON DELETE SET NULL (publisher_agent_id),
  FOREIGN KEY (workspace_id, target_agent_id) REFERENCES agents(workspace_id, id) ON DELETE SET NULL (target_agent_id)
);

CREATE INDEX IF NOT EXISTS idx_agent_bus_events_ws_seq
  ON agent_bus_events (workspace_id, event_name, seq DESC);

CREATE INDEX IF NOT EXISTS idx_agent_bus_events_ws_topic
  ON agent_bus_events (workspace_id, topic, seq DESC)
  WHERE topic IS NOT NULL;

CREATE INDEX IF NOT EXISTS idx_agent_bus_events_ws_thread
  ON agent_bus_events (workspace_id, thread_id, seq ASC)
  WHERE thread_id IS NOT NULL;

CREATE INDEX IF NOT EXISTS idx_agent_bus_events_expiry
  ON agent_bus_events (expires_at);

-- 5. Per-Agent Mailbox Read/Ack State
CREATE TABLE IF NOT EXISTS agent_bus_acks (
  workspace_id UUID NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  agent_id UUID NOT NULL,
  event_id TEXT NOT NULL,
  acked_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  PRIMARY KEY (workspace_id, agent_id, event_id),
  FOREIGN KEY (workspace_id, agent_id) REFERENCES agents(workspace_id, id) ON DELETE CASCADE
);

-- 6. Outbound Webhook Delivery Queue (Claimed via FOR UPDATE SKIP LOCKED in apps/executor)
CREATE TABLE IF NOT EXISTS mcp_event_deliveries (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  workspace_id UUID NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  subscription_pk UUID NOT NULL,
  event_id TEXT NOT NULL,
  event_name TEXT NOT NULL,
  event_seq BIGINT,
  coalesce_key TEXT,
  coalesced_count INTEGER NOT NULL DEFAULT 1,
  payload_json JSONB NOT NULL,
  status TEXT NOT NULL DEFAULT 'queued' CHECK (status IN ('queued', 'held', 'delivering', 'delivered', 'abandoned', 'blocked')),
  attempts INTEGER NOT NULL DEFAULT 0,
  next_attempt_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  locked_at TIMESTAMPTZ,
  last_http_status INTEGER,
  last_error_code TEXT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (workspace_id, subscription_pk, event_id),
  FOREIGN KEY (workspace_id, subscription_pk) REFERENCES mcp_event_subscriptions(workspace_id, id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_mcp_event_deliveries_due
  ON mcp_event_deliveries (next_attempt_at ASC)
  WHERE status = 'queued';

CREATE INDEX IF NOT EXISTS idx_mcp_event_deliveries_sub_day
  ON mcp_event_deliveries (workspace_id, subscription_pk, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_mcp_event_deliveries_coalesce
  ON mcp_event_deliveries (workspace_id, subscription_pk, coalesce_key, status)
  WHERE status = 'queued' AND coalesce_key IS NOT NULL;

-- Lightweight PG NOTIFY wakeup for live SSE `events/stream` consumers (DB rows remain source of truth)
CREATE OR REPLACE FUNCTION notify_glassgate_agent_bus() RETURNS TRIGGER AS $$
BEGIN
  PERFORM pg_notify('glassgate_agent_bus', NEW.workspace_id::text || ':' || NEW.seq::text);
  RETURN NEW;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS trg_agent_bus_notify ON agent_bus_events;
CREATE TRIGGER trg_agent_bus_notify
AFTER INSERT ON agent_bus_events
FOR EACH ROW EXECUTE FUNCTION notify_glassgate_agent_bus();

-- Idempotent additive guards for local worktree re-runs
ALTER TABLE mcp_event_subscriptions
  ADD COLUMN IF NOT EXISTS opaque_wake BOOLEAN NOT NULL DEFAULT false,
  ADD COLUMN IF NOT EXISTS max_wakes_per_window INTEGER NOT NULL DEFAULT 10;

ALTER TABLE agent_bus_events
  ADD COLUMN IF NOT EXISTS once_key TEXT,
  ADD COLUMN IF NOT EXISTS sender_kind TEXT NOT NULL DEFAULT 'agent',
  ADD COLUMN IF NOT EXISTS hops_json JSONB NOT NULL DEFAULT '[]'::jsonb;

CREATE UNIQUE INDEX IF NOT EXISTS idx_agent_bus_events_once
  ON agent_bus_events (workspace_id, publisher_agent_id, once_key)
  WHERE once_key IS NOT NULL AND publisher_agent_id IS NOT NULL;

CREATE INDEX IF NOT EXISTS idx_agent_bus_events_sender_window
  ON agent_bus_events (workspace_id, publisher_agent_id, created_at DESC)
  WHERE publisher_agent_id IS NOT NULL;

CREATE INDEX IF NOT EXISTS idx_mcp_event_deliveries_held
  ON mcp_event_deliveries (workspace_id, status, created_at DESC)
  WHERE status = 'held';

DO $$
BEGIN
  IF EXISTS (
    SELECT 1 FROM pg_constraint
    WHERE conrelid = 'mcp_event_deliveries'::regclass
      AND conname = 'mcp_event_deliveries_status_check'
  ) THEN
    ALTER TABLE mcp_event_deliveries DROP CONSTRAINT mcp_event_deliveries_status_check;
  END IF;
  ALTER TABLE mcp_event_deliveries
    ADD CONSTRAINT mcp_event_deliveries_status_check
    CHECK (status IN ('queued', 'held', 'delivering', 'delivered', 'abandoned', 'blocked'));

  -- Ensure compound FKs only nullify the nullable reference column (never workspace_id) on delete
  IF EXISTS (
    SELECT 1 FROM pg_constraint
    WHERE conrelid = 'agent_bus_events'::regclass
      AND conname = 'agent_bus_events_workspace_id_publisher_agent_id_fkey'
  ) THEN
    ALTER TABLE agent_bus_events DROP CONSTRAINT agent_bus_events_workspace_id_publisher_agent_id_fkey;
  END IF;
  ALTER TABLE agent_bus_events
    ADD CONSTRAINT agent_bus_events_workspace_id_publisher_agent_id_fkey
    FOREIGN KEY (workspace_id, publisher_agent_id) REFERENCES agents(workspace_id, id) ON DELETE SET NULL (publisher_agent_id);

  IF EXISTS (
    SELECT 1 FROM pg_constraint
    WHERE conrelid = 'agent_bus_events'::regclass
      AND conname = 'agent_bus_events_workspace_id_target_agent_id_fkey'
  ) THEN
    ALTER TABLE agent_bus_events DROP CONSTRAINT agent_bus_events_workspace_id_target_agent_id_fkey;
  END IF;
  ALTER TABLE agent_bus_events
    ADD CONSTRAINT agent_bus_events_workspace_id_target_agent_id_fkey
    FOREIGN KEY (workspace_id, target_agent_id) REFERENCES agents(workspace_id, id) ON DELETE SET NULL (target_agent_id);

  IF EXISTS (
    SELECT 1 FROM pg_constraint
    WHERE conrelid = 'mcp_event_subscriptions'::regclass
      AND conname = 'mcp_event_subscriptions_workspace_id_trigger_profile_id_fkey'
  ) THEN
    ALTER TABLE mcp_event_subscriptions DROP CONSTRAINT mcp_event_subscriptions_workspace_id_trigger_profile_id_fkey;
  END IF;
  ALTER TABLE mcp_event_subscriptions
    ADD CONSTRAINT mcp_event_subscriptions_workspace_id_trigger_profile_id_fkey
    FOREIGN KEY (workspace_id, trigger_profile_id) REFERENCES permission_profiles(workspace_id, id) ON DELETE SET NULL (trigger_profile_id);
END $$;

-- Enable & FORCE Row-Level Security on all new tenant-scoped tables
DO $$
DECLARE
  tbl TEXT;
  new_tables TEXT[] := ARRAY[
    'mcp_event_subscriptions',
    'mcp_event_subscription_secrets',
    'mcp_event_callback_verifications',
    'agent_bus_events',
    'agent_bus_acks',
    'mcp_event_deliveries'
  ];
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

-- Least-privilege role grants
GRANT SELECT, INSERT, UPDATE, DELETE
  ON mcp_event_subscriptions, mcp_event_callback_verifications, agent_bus_events, mcp_event_deliveries
  TO glassgate_app, glassgate_worker, glassgate_executor;

GRANT USAGE, SELECT ON SEQUENCE agent_bus_events_seq_seq
  TO glassgate_app, glassgate_worker, glassgate_executor;

GRANT SELECT, INSERT, UPDATE, DELETE
  ON agent_bus_acks
  TO glassgate_app, glassgate_worker;

-- STRICT SECRET ISOLATION: only glassgate_executor may touch mcp_event_subscription_secrets
REVOKE ALL ON mcp_event_subscription_secrets FROM PUBLIC, glassgate_app, glassgate_worker;
GRANT SELECT, INSERT, UPDATE, DELETE ON mcp_event_subscription_secrets TO glassgate_executor;
