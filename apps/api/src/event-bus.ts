import crypto from 'node:crypto';
import type { Pool, PoolClient } from 'pg';
import { withWorkspaceTransaction } from '@glassgate/database';
import {
  MCP_EVENT_DEFAULT_MAX_HOPS,
  MCP_EVENT_DEFAULT_POLL_MS,
  MCP_EVENT_DEFAULT_SENDER_PER_WINDOW,
  MCP_EVENT_MAX_WAIT_SECONDS,
  MCP_EVENT_MIN_POLL_MS,
  MCP_EVENT_SENDER_WINDOW_MS,
  MCP_EVENT_WAKE_WINDOW_MS,
  sanitizeBusPayload,
  type McpEventDefinition,
  type McpEventOccurrence,
} from '@glassgate/contracts';
import { fetchExecutor, type ExecutorClientConfig } from './executor-client.js';
import {
  clampHandoffRoutingForCeiling,
  computePermittedSenderAgentIds,
  evaluateHandoffRoute,
  loadWorkspaceHandoffContextInTx,
  type WorkspaceHandoffContext,
} from './handoff-policy.js';

interface ActiveInboxWaiter {
  workspaceId: string;
  agentId: string;
  topic?: string;
  threadId?: string;
  wake: () => void;
}

interface ActiveLiveSseClient {
  workspaceId: string;
  agentId: string;
  send: (notification: {
    eventId: string;
    topic: string | null;
    summary: string;
    threadId: string | null;
    fromLabel: string;
    senderKind: string;
  }) => void;
  close: () => void;
}

const activeInboxWaiters = new Map<string, Set<ActiveInboxWaiter>>();
const activeLiveSseClients = new Map<string, Set<ActiveLiveSseClient>>();

function waiterKey(workspaceId: string, agentId: string): string {
  return `${workspaceId}:${agentId}`;
}

export function isAgentWaitingInInbox(workspaceId: string, agentId: string): boolean {
  const set = activeInboxWaiters.get(waiterKey(workspaceId, agentId));
  return Boolean(set && set.size > 0);
}

export function isAgentLiveSseConnected(workspaceId: string, agentId: string): boolean {
  const set = activeLiveSseClients.get(waiterKey(workspaceId, agentId));
  return Boolean(set && set.size > 0);
}

export function registerMcpLiveSseClient(client: ActiveLiveSseClient): () => void {
  const key = waiterKey(client.workspaceId, client.agentId);
  let set = activeLiveSseClients.get(key);
  if (!set) {
    set = new Set();
    activeLiveSseClients.set(key, set);
  }
  set.add(client);
  return () => {
    const existing = activeLiveSseClients.get(key);
    if (!existing) return;
    existing.delete(client);
    if (existing.size === 0) activeLiveSseClients.delete(key);
  };
}

function notifyLiveSseClients(input: {
  workspaceId: string;
  eventId: string;
  publisherAgentId?: string | null;
  targetAgentId?: string | null;
  topic?: string | null;
  threadId?: string | null;
  summary: string;
  fromLabel: string;
  senderKind: string;
  allowedTargetAgentIds?: Set<string> | null;
}): void {
  for (const [, set] of activeLiveSseClients) {
    for (const c of set) {
      if (c.workspaceId !== input.workspaceId) continue;
      if (input.targetAgentId && input.targetAgentId !== c.agentId) continue;
      if (input.publisherAgentId && input.publisherAgentId === c.agentId && input.targetAgentId !== c.agentId) {
        continue;
      }
      if (input.allowedTargetAgentIds && !input.allowedTargetAgentIds.has(c.agentId)) {
        continue;
      }
      try {
        c.send({
          eventId: input.eventId,
          topic: input.topic ?? null,
          summary: input.summary,
          threadId: input.threadId ?? null,
          fromLabel: input.fromLabel,
          senderKind: input.senderKind,
        });
      } catch {
        // ignore broken stream write
      }
    }
  }
}

export function hasActiveInboxWaiter(
  workspaceId: string,
  agentId: string,
  topic?: string | null,
  threadId?: string | null,
): boolean {
  const set = activeInboxWaiters.get(waiterKey(workspaceId, agentId));
  if (!set || set.size === 0) return false;
  for (const w of set) {
    if (w.threadId && w.threadId !== threadId) continue;
    if (w.topic && (!topic || !matchesTopicPattern(w.topic, topic))) continue;
    return true;
  }
  return false;
}

function notifyInboxWaiters(input: {
  workspaceId: string;
  publisherAgentId?: string | null;
  targetAgentId?: string | null;
  topic?: string | null;
  threadId?: string | null;
}): void {
  for (const [, set] of activeInboxWaiters) {
    for (const w of set) {
      if (w.workspaceId !== input.workspaceId) continue;
      if (input.targetAgentId && input.targetAgentId !== w.agentId) continue;
      if (input.publisherAgentId && input.publisherAgentId === w.agentId && input.targetAgentId !== w.agentId) {
        continue;
      }
      if (w.threadId && w.threadId !== input.threadId) continue;
      if (w.topic && (!input.topic || !matchesTopicPattern(w.topic, input.topic))) continue;
      w.wake();
    }
  }
}

export function closeAllActiveInboxWaiters(): void {
  for (const set of activeInboxWaiters.values()) {
    for (const w of set) {
      try {
        w.wake();
      } catch {
        // ignore
      }
    }
  }
  activeInboxWaiters.clear();
  for (const set of activeLiveSseClients.values()) {
    for (const c of set) {
      try {
        c.close();
      } catch {
        // ignore
      }
    }
  }
  activeLiveSseClients.clear();
}

export const BUILTIN_MCP_EVENT_DEFINITIONS: readonly McpEventDefinition[] = [
  {
    name: 'glassgate.approval.resolved',
    description:
      'Fired when a human approves, denies, or expires a pending Glassgate approval (e.g. via iPhone Face ID, macOS Menu Bar, or Web Cockpit). Use this to auto-resume paused tasks.',
    delivery: ['webhook', 'push', 'poll'],
    inputSchema: {
      type: 'object',
      properties: {
        approval_id: { type: 'string', description: 'Optional specific approval ID to watch.' },
        agent_id: { type: 'string', description: 'Optional agent ID filter.' },
        status: { type: 'string', enum: ['approved', 'denied', 'expired'], description: 'Optional decision filter.' },
      },
      additionalProperties: false,
    },
    payloadSchema: {
      type: 'object',
      properties: {
        approvalId: { type: 'string' },
        invocationId: { type: 'string' },
        agentId: { type: 'string' },
        status: { type: 'string' },
        grantMode: { type: 'string' },
        action: { type: 'string' },
      },
      required: ['approvalId', 'status'],
      additionalProperties: false,
    },
  },
  {
    name: 'glassgate.approval.requested',
    description: 'Fired when an AI agent triggers an action requiring human approval in Glassgate.',
    delivery: ['webhook', 'push', 'poll'],
    inputSchema: {
      type: 'object',
      properties: {
        provider: { type: 'string', description: 'Optional connector provider filter (e.g. github, linear, gmail).' },
        action: { type: 'string', description: 'Optional policy action filter (e.g. mcp.write).' },
      },
      additionalProperties: false,
    },
    payloadSchema: {
      type: 'object',
      properties: {
        approvalId: { type: 'string' },
        agentId: { type: 'string' },
        provider: { type: 'string' },
        action: { type: 'string' },
        summary: { type: 'string' },
      },
      required: ['approvalId', 'action'],
      additionalProperties: false,
    },
  },
  {
    name: 'glassgate.memory.suggested',
    description: 'Fired when a new memory proposal is queued for human confirmation in a Memory Vault.',
    delivery: ['webhook', 'push', 'poll'],
    inputSchema: {
      type: 'object',
      properties: {
        vault_id: { type: 'string', description: 'Optional Memory Vault UUID filter.' },
        scope: { type: 'string', description: 'Optional memory scope filter (e.g. default, work).' },
      },
      additionalProperties: false,
    },
    payloadSchema: {
      type: 'object',
      properties: {
        memoryId: { type: 'string' },
        vaultId: { type: 'string' },
        scope: { type: 'string' },
        count: { type: 'integer' },
        source: { type: 'string' },
      },
      required: ['scope', 'count'],
      additionalProperties: false,
    },
  },
  {
    name: 'glassgate.memory.updated',
    description: 'Fired when confirmed workspace memory changes in an authorized Memory Vault.',
    delivery: ['webhook', 'push', 'poll'],
    inputSchema: {
      type: 'object',
      properties: {
        vault_id: { type: 'string', description: 'Optional Memory Vault UUID filter.' },
        scope: { type: 'string', description: 'Optional memory scope filter.' },
      },
      additionalProperties: false,
    },
    payloadSchema: {
      type: 'object',
      properties: {
        memoryId: { type: 'string' },
        vaultId: { type: 'string' },
        scope: { type: 'string' },
        count: { type: 'integer' },
        source: { type: 'string' },
      },
      required: ['scope', 'count'],
      additionalProperties: false,
    },
  },
  {
    name: 'glassgate.connection.updated',
    description: 'Fired when a connected app is added, synced, re-authorized, or requires reconnection.',
    delivery: ['webhook', 'push', 'poll'],
    inputSchema: {
      type: 'object',
      properties: {
        connection_id: { type: 'string', description: 'Optional connection UUID filter.' },
        provider: { type: 'string', description: 'Optional provider slug filter (e.g. gmail, linear, tavily).' },
      },
      additionalProperties: false,
    },
    payloadSchema: {
      type: 'object',
      properties: {
        connectionId: { type: 'string' },
        provider: { type: 'string' },
        status: { type: 'string' },
      },
      required: ['connectionId'],
      additionalProperties: false,
    },
  },
  {
    name: 'agent.topic.published',
    description:
      'Cross-vendor Agent Bus event published by another agent (ChatGPT, Claude, Grok, OpenCode, Antigravity, or @glassgate/sdk) via bus_publish. Carries a pointer summary and threadUri for safe context hydration.',
    delivery: ['webhook', 'push', 'poll'],
    inputSchema: {
      type: 'object',
      properties: {
        topic: { type: 'string', description: 'Topic name or prefix wildcard (e.g. "market.brief" or "ci.*").' },
        from_agent_id: { type: 'string', description: 'Optional publisher agent UUID filter.' },
        thread_id: { type: 'string', description: 'Optional shared handoff thread ID filter.' },
      },
      additionalProperties: false,
    },
    payloadSchema: {
      type: 'object',
      properties: {
        topic: { type: 'string' },
        summary: { type: 'string' },
        data: { type: 'object' },
        fromAgentId: { type: 'string' },
        fromAgentName: { type: 'string' },
        targetAgentId: { type: 'string' },
        threadId: { type: 'string' },
        threadUri: { type: 'string' },
        senderKind: { type: 'string', enum: ['agent', 'human_overseer', 'system'] },
        hopCount: { type: 'integer' },
        hops: { type: 'array', items: { type: 'string' } },
        tainted: { type: 'boolean' },
      },
      required: ['topic', 'summary', 'hopCount', 'tainted'],
      additionalProperties: false,
    },
  },
] as const;

const EVENT_DEF_BY_NAME = new Map<string, McpEventDefinition>(
  BUILTIN_MCP_EVENT_DEFINITIONS.map((d) => [d.name, d]),
);

export function getBuiltinEventDefinition(name: string): McpEventDefinition | undefined {
  return EVENT_DEF_BY_NAME.get(name);
}

/**
 * Validates subscription/poll/stream `arguments` against the event definition's `inputSchema`
 * (`additionalProperties: false`, string types, enums).
 */
export function validateEventArguments(
  eventName: string,
  args: Record<string, unknown>,
): { ok: true } | { ok: false; kind: 'notFound' | 'invalidParams'; message: string } {
  const def = getBuiltinEventDefinition(eventName);
  if (!def) {
    return { ok: false, kind: 'notFound', message: `Unknown event type "${eventName}"` };
  }
  const schema = def.inputSchema as {
    properties?: Record<string, { type?: string; enum?: string[] }>;
    required?: string[];
    additionalProperties?: boolean;
  };
  const props = schema.properties ?? {};
  for (const key of Object.keys(args)) {
    if (schema.additionalProperties === false && !(key in props)) {
      return { ok: false, kind: 'invalidParams', message: `Unknown filter argument "${key}" for event "${eventName}"` };
    }
    const spec = props[key];
    const val = args[key];
    if (val === undefined) continue;
    if (spec?.type === 'string' && typeof val !== 'string') {
      return { ok: false, kind: 'invalidParams', message: `Argument "${key}" must be a string` };
    }
    if (spec?.enum && (typeof val !== 'string' || !spec.enum.includes(val))) {
      return {
        ok: false,
        kind: 'invalidParams',
        message: `Argument "${key}" must be one of: ${spec.enum.join(', ')}`,
      };
    }
  }
  for (const reqKey of schema.required ?? []) {
    if (args[reqKey] === undefined) {
      return { ok: false, kind: 'invalidParams', message: `Missing required argument "${reqKey}"` };
    }
  }
  return { ok: true };
}

function matchesTopicPattern(pattern: string, actual: string): boolean {
  if (pattern === '*' || pattern === actual) return true;
  if (pattern.endsWith('*')) {
    return actual.startsWith(pattern.slice(0, -1));
  }
  return false;
}

export function matchesEventFilter(input: {
  eventName: string;
  filterArgs: Record<string, unknown>;
  topic?: string | null;
  publisherAgentId?: string | null;
  targetAgentId?: string | null;
  threadId?: string | null;
  payload: Record<string, unknown>;
  viewerAgentId?: string | null;
}): boolean {
  // Targeted agent messages are only delivered to the intended agent (or workspace-level wake targets with viewerAgentId=null)
  if (input.targetAgentId && input.viewerAgentId && input.targetAgentId !== input.viewerAgentId) {
    return false;
  }

  const args = input.filterArgs ?? {};
  const d = input.payload ?? {};

  if (input.eventName === 'agent.topic.published') {
    if (typeof args.topic === 'string' && (!input.topic || !matchesTopicPattern(args.topic, input.topic))) {
      return false;
    }
    if (typeof args.from_agent_id === 'string' && input.publisherAgentId !== args.from_agent_id) {
      return false;
    }
    if (typeof args.thread_id === 'string' && input.threadId !== args.thread_id) {
      return false;
    }
    return true;
  }

  if (input.eventName === 'glassgate.approval.resolved') {
    if (typeof args.approval_id === 'string' && d.approvalId !== args.approval_id) return false;
    if (typeof args.agent_id === 'string' && d.agentId !== args.agent_id) return false;
    if (typeof args.status === 'string' && d.status !== args.status) return false;
    return true;
  }

  if (input.eventName === 'glassgate.approval.requested') {
    if (typeof args.provider === 'string' && d.provider !== args.provider) return false;
    if (typeof args.action === 'string' && d.action !== args.action) return false;
    return true;
  }

  if (input.eventName === 'glassgate.memory.suggested' || input.eventName === 'glassgate.memory.updated') {
    if (typeof args.vault_id === 'string' && d.vaultId !== args.vault_id) return false;
    if (typeof args.scope === 'string' && d.scope !== args.scope) return false;
    return true;
  }

  if (input.eventName === 'glassgate.connection.updated') {
    if (typeof args.connection_id === 'string' && d.connectionId !== args.connection_id) return false;
    if (typeof args.provider === 'string' && d.provider !== args.provider) return false;
    return true;
  }

  return true;
}

export interface PublishBusEventInput {
  workspaceId: string;
  eventId?: string;
  eventName: string;
  topic?: string | null;
  publisherAgentId?: string | null;
  publisherLabel?: string | null;
  targetAgentId?: string | null;
  threadId?: string | null;
  correlationId?: string | null;
  onceKey?: string | null;
  senderKind?: 'agent' | 'human_overseer' | 'system';
  hopCount?: number;
  maxHops?: number;
  maxSenderPerWindow?: number;
  senderWindowMs?: number;
  tainted?: boolean;
  approvalStatus?: 'approved' | 'pending_approval';
  approvalReason?: string | null;
  data: Record<string, unknown>;
  ttlSeconds?: number;
  /** Optional executor config to nudge immediate delivery after commit */
  executorConfig?: ExecutorClientConfig & { allowLocalMcp?: boolean };
}

export class BusLoopBlockedError extends Error {
  readonly code = 'BUS_HOP_LIMIT_EXCEEDED';
  constructor(hopCount: number, maxHops: number) {
    super(`Event hop count (${hopCount}) reached maximum allowed hops (${maxHops}); blocked to prevent infinite agent loop.`);
    this.name = 'BusLoopBlockedError';
  }
}

export class BusRateLimitError extends Error {
  readonly code = 'BUS_SENDER_RATE_LIMITED';
  constructor(limit: number, windowSec: number) {
    super(`Sender exceeded workspace Agent Bus rate limit (${limit} events per ${windowSec}s).`);
    this.name = 'BusRateLimitError';
  }
}

export interface PublishBusEventResult {
  eventId: string;
  seq: string;
  timestamp: string;
  approvalStatus: 'approved' | 'pending_approval';
  approvalReason: string | null;
  deliveriesQueued: number;
  deliveriesHeld: number;
  suppressedActiveWaiters: number;
  suppressedEcho: boolean;
  deduplicated: boolean;
  hopCount: number;
  hops: string[];
}

async function fanoutSubscriptionsInTx(
  client: PoolClient,
  params: {
    workspaceId: string;
    eventId: string;
    seq: string;
    timestamp: string;
    eventName: string;
    topic?: string | null;
    publisherAgentId?: string | null;
    targetAgentId?: string | null;
    threadId?: string | null;
    senderKind: 'agent' | 'human_overseer' | 'system';
    canonicalData: Record<string, unknown>;
    handoffCtx?: WorkspaceHandoffContext;
  },
): Promise<{ deliveriesQueued: number; deliveriesHeld: number; suppressedActiveWaiters: number }> {
  const subsRes = await client.query<{
    id: string;
    agent_id: string | null;
    arguments_json: Record<string, unknown>;
    debounce_ms: number;
    daily_budget: number;
    max_wakes_per_window: number;
  }>(
    `SELECT id, agent_id, arguments_json, debounce_ms, daily_budget, max_wakes_per_window
     FROM mcp_event_subscriptions
     WHERE workspace_id = $1
       AND event_name = $2
       AND status = 'active'
       AND (expires_at IS NULL OR expires_at > now())`,
    [params.workspaceId, params.eventName],
  );

  let deliveriesQueued = 0;
  let deliveriesHeld = 0;
  let suppressedActiveWaiters = 0;
  const wakeWindowSec = Math.max(60, Math.floor(MCP_EVENT_WAKE_WINDOW_MS / 1000));

  const handoffCtx =
    params.eventName === 'agent.topic.published' && params.senderKind === 'agent' && params.publisherAgentId
      ? (params.handoffCtx ?? (await loadWorkspaceHandoffContextInTx(client, params.workspaceId)))
      : null;
  const publisherSnap =
    handoffCtx && params.publisherAgentId
      ? handoffCtx.agents.find((a) => a.agentId === params.publisherAgentId)
      : undefined;

  for (const sub of subsRes.rows) {
    if (
      params.eventName === 'agent.topic.published' &&
      params.publisherAgentId &&
      sub.agent_id &&
      params.publisherAgentId === sub.agent_id &&
      params.targetAgentId !== sub.agent_id
    ) {
      continue;
    }

    // Enforce zero-trust handoff route policy on agent-bound subscriptions for agent-published topic events
    if (params.eventName === 'agent.topic.published' && params.senderKind === 'agent' && sub.agent_id && handoffCtx) {
      const subTarget = handoffCtx.agents.find((a) => a.agentId === sub.agent_id);
      if (!publisherSnap || !subTarget) continue;
      const routeDec = evaluateHandoffRoute({
        sender: publisherSnap,
        target: subTarget,
        routes: handoffCtx.routes,
        safetyCeiling: handoffCtx.safetyCeiling,
        activeConnectionIds: handoffCtx.activeConnectionIds,
      });
      if (routeDec.effect === 'deny') continue;
    }

    const matched = matchesEventFilter({
      eventName: params.eventName,
      filterArgs: sub.arguments_json ?? {},
      topic: params.topic,
      publisherAgentId: params.publisherAgentId,
      targetAgentId: params.targetAgentId,
      threadId: params.threadId,
      payload: params.canonicalData,
      viewerAgentId: sub.agent_id,
    });
    if (!matched) continue;

    if (
      params.eventName === 'agent.topic.published' &&
      sub.agent_id &&
      hasActiveInboxWaiter(params.workspaceId, sub.agent_id, params.topic, params.threadId)
    ) {
      suppressedActiveWaiters += 1;
      continue;
    }

    const budgetRes = await client.query<{ cnt: string }>(
      `SELECT COUNT(*)::text AS cnt
       FROM mcp_event_deliveries
       WHERE workspace_id = $1
         AND subscription_pk = $2
         AND created_at >= now() - interval '24 hours'`,
      [params.workspaceId, sub.id],
    );
    if (Number(budgetRes.rows[0]?.cnt ?? 0) >= sub.daily_budget) {
      continue;
    }

    const occurrence: McpEventOccurrence = {
      eventId: params.eventId,
      name: params.eventName,
      timestamp: params.timestamp,
      data: params.canonicalData,
      cursor: params.seq,
    };

    if (params.senderKind !== 'human_overseer') {
      const turnCapRes = await client.query<{ cnt: string }>(
        `SELECT COUNT(*)::text AS cnt
         FROM mcp_event_deliveries
         WHERE workspace_id = $1
           AND subscription_pk = $2
           AND status IN ('queued', 'delivering', 'delivered')
           AND created_at >= now() - ($3::int * interval '1 second')`,
        [params.workspaceId, sub.id, wakeWindowSec],
      );
      if (Number(turnCapRes.rows[0]?.cnt ?? 0) >= sub.max_wakes_per_window) {
        await client.query(
          `INSERT INTO mcp_event_deliveries (
             workspace_id, subscription_pk, event_id, event_name, event_seq,
             coalesce_key, coalesced_count, payload_json, status, last_error_code, next_attempt_at
           ) VALUES ($1,$2,$3,$4,$5,NULL,1,$6::jsonb,'held','turn_cap_held',now())
           ON CONFLICT (workspace_id, subscription_pk, event_id) DO NOTHING`,
          [params.workspaceId, sub.id, params.eventId, params.eventName, params.seq, JSON.stringify(occurrence)],
        );
        deliveriesHeld += 1;
        continue;
      }
    }

    const coalesceKey = sub.debounce_ms > 0 ? `${params.eventName}:${params.topic ?? '*'}` : null;
    if (coalesceKey) {
      const existingQueued = await client.query<{ id: string; coalesced_count: number; payload_json: McpEventOccurrence }>(
        `SELECT id, coalesced_count, payload_json
         FROM mcp_event_deliveries
         WHERE workspace_id = $1
           AND subscription_pk = $2
           AND coalesce_key = $3
           AND status = 'queued'
           AND next_attempt_at > now()
         ORDER BY created_at DESC
         LIMIT 1
         FOR UPDATE`,
        [params.workspaceId, sub.id, coalesceKey],
      );
      if (existingQueued.rows[0]) {
        const nextCount = existingQueued.rows[0].coalesced_count + 1;
        const mergedPayload: McpEventOccurrence = {
          ...occurrence,
          eventId: existingQueued.rows[0].payload_json.eventId,
          data: {
            ...occurrence.data,
            coalescedCount: nextCount,
          },
        };
        await client.query(
          `UPDATE mcp_event_deliveries
           SET coalesced_count = $3,
               event_seq = $4,
               payload_json = $5::jsonb,
               updated_at = now()
           WHERE workspace_id = $1 AND id = $2`,
          [params.workspaceId, existingQueued.rows[0].id, nextCount, params.seq, JSON.stringify(mergedPayload)],
        );
        continue;
      }
    }

    const nextAttemptAt = sub.debounce_ms > 0 ? new Date(Date.now() + sub.debounce_ms) : new Date();
    await client.query(
      `INSERT INTO mcp_event_deliveries (
         workspace_id, subscription_pk, event_id, event_name, event_seq,
         coalesce_key, coalesced_count, payload_json, status, next_attempt_at
       ) VALUES ($1,$2,$3,$4,$5,$6,1,$7::jsonb,'queued',$8)
       ON CONFLICT (workspace_id, subscription_pk, event_id) DO NOTHING`,
      [
        params.workspaceId,
        sub.id,
        params.eventId,
        params.eventName,
        params.seq,
        coalesceKey,
        JSON.stringify(occurrence),
        nextAttemptAt,
      ],
    );
    deliveriesQueued += 1;
  }

  return { deliveriesQueued, deliveriesHeld, suppressedActiveWaiters };
}

export async function publishBusEventInTx(
  client: PoolClient,
  input: PublishBusEventInput,
): Promise<PublishBusEventResult> {
  const senderKind = input.senderKind ?? (input.publisherAgentId ? 'agent' : 'system');
  const maxHops = input.maxHops ?? MCP_EVENT_DEFAULT_MAX_HOPS;

  // 1. Idempotency key (`once`) deduplication for safe LLM retries (checked before rate-limit / hop checks)
  if (input.onceKey && input.publisherAgentId) {
    const onceRes = await client.query<{
      event_id: string;
      seq: string;
      hop_count: number;
      hops_json: string[] | null;
      approval_status: 'approved' | 'pending_approval' | 'rejected';
      approval_reason: string | null;
      created_at: Date;
    }>(
      `SELECT event_id, seq, hop_count, hops_json, approval_status, approval_reason, created_at
       FROM agent_bus_events
       WHERE workspace_id = $1
         AND publisher_agent_id = $2
         AND once_key = $3
       LIMIT 1`,
      [input.workspaceId, input.publisherAgentId, input.onceKey],
    );
    if (onceRes.rows[0]) {
      return {
        eventId: onceRes.rows[0].event_id,
        seq: String(onceRes.rows[0].seq),
        timestamp: onceRes.rows[0].created_at.toISOString(),
        approvalStatus: onceRes.rows[0].approval_status === 'pending_approval' ? 'pending_approval' : 'approved',
        approvalReason: onceRes.rows[0].approval_reason ?? null,
        deliveriesQueued: 0,
        deliveriesHeld: 0,
        suppressedActiveWaiters: 0,
        suppressedEcho: false,
        deduplicated: true,
        hopCount: onceRes.rows[0].hop_count,
        hops: Array.isArray(onceRes.rows[0].hops_json) ? onceRes.rows[0].hops_json : [],
      };
    }
  }

  // 2. Server-side hop count & A2A hops[] path computation (never trust caller-supplied `hopCount: 0`!)
  let derivedHopCount = 0;
  let hops: string[] = [];
  const publisherHopLabel =
    senderKind === 'human_overseer'
      ? 'human:overseer'
      : input.publisherLabel ?? (input.publisherAgentId ? `agent:${input.publisherAgentId}` : 'system:glassgate');

  if (senderKind === 'human_overseer') {
    // Human Overseer starts a fresh chain and resets autonomous hop counter
    derivedHopCount = 0;
    hops = ['human:overseer'];
  } else {
    if (input.threadId) {
      const priorRes = await client.query<{
        hop_count: number;
        hops_json: string[] | null;
        sender_kind: string;
      }>(
        `SELECT hop_count, hops_json, sender_kind
         FROM agent_bus_events
         WHERE workspace_id = $1
           AND thread_id = $2
         ORDER BY seq DESC
         LIMIT 1`,
        [input.workspaceId, input.threadId],
      );
      const prior = priorRes.rows[0];
      if (prior) {
        const priorHops = Array.isArray(prior.hops_json) ? prior.hops_json.slice(-20) : [];
        if (prior.sender_kind === 'human_overseer') {
          derivedHopCount = 0;
          hops = [...priorHops, publisherHopLabel];
        } else {
          derivedHopCount = prior.hop_count + 1;
          hops = [...priorHops, publisherHopLabel];
        }
      } else {
        hops = [publisherHopLabel];
      }
    } else {
      hops = [publisherHopLabel];
    }
  }

  const effectiveHopCount =
    senderKind === 'human_overseer' ? 0 : Math.max(derivedHopCount, input.hopCount ?? 0);

  if (senderKind === 'agent' && effectiveHopCount >= maxHops) {
    throw new BusLoopBlockedError(effectiveHopCount, maxHops);
  }

  // 3. Self-echo suppression: if same publisher + correlationId + eventName + topic arrived within 60s, deduplicate
  if (input.correlationId && input.publisherAgentId) {
    const dupRes = await client.query<{
      event_id: string;
      seq: string;
      hop_count: number;
      hops_json: string[] | null;
      created_at: Date;
    }>(
      `SELECT event_id, seq, hop_count, hops_json, created_at
       FROM agent_bus_events
       WHERE workspace_id = $1
         AND publisher_agent_id = $2
         AND event_name = $3
         AND correlation_id = $4
         AND COALESCE(topic, '') = COALESCE($5, '')
         AND created_at >= now() - interval '60 seconds'
       ORDER BY seq DESC
       LIMIT 1`,
      [input.workspaceId, input.publisherAgentId, input.eventName, input.correlationId, input.topic ?? null],
    );
    if (dupRes.rows[0]) {
      return {
        eventId: dupRes.rows[0].event_id,
        seq: String(dupRes.rows[0].seq),
        timestamp: dupRes.rows[0].created_at.toISOString(),
        approvalStatus: 'approved',
        approvalReason: null,
        deliveriesQueued: 0,
        deliveriesHeld: 0,
        suppressedActiveWaiters: 0,
        suppressedEcho: true,
        deduplicated: false,
        hopCount: dupRes.rows[0].hop_count,
        hops: Array.isArray(dupRes.rows[0].hops_json) ? dupRes.rows[0].hops_json : [],
      };
    }
  }

  // 4. Server-side per-sender rate limit (protects against runaway agent publish loops)
  if (senderKind === 'agent' && input.publisherAgentId) {
    const maxSender = input.maxSenderPerWindow ?? MCP_EVENT_DEFAULT_SENDER_PER_WINDOW;
    const windowMs = input.senderWindowMs ?? MCP_EVENT_SENDER_WINDOW_MS;
    const windowSec = Math.max(1, Math.floor(windowMs / 1000));
    const rateRes = await client.query<{ cnt: string }>(
      `SELECT COUNT(*)::text AS cnt
       FROM agent_bus_events
       WHERE workspace_id = $1
         AND publisher_agent_id = $2
         AND created_at >= now() - ($3::int * interval '1 second')`,
      [input.workspaceId, input.publisherAgentId, windowSec],
    );
    if (Number(rateRes.rows[0]?.cnt ?? 0) >= maxSender) {
      throw new BusRateLimitError(maxSender, windowSec);
    }
  }

  // 5. Anti-delimiter-spoof & zero-width/bidi sanitization for untrusted agent-authored payloads
  const sanitizedData =
    senderKind === 'agent'
      ? ((sanitizeBusPayload(input.data) as Record<string, unknown>) ?? {})
      : { ...input.data };

  const canonicalData: Record<string, unknown> =
    input.eventName === 'agent.topic.published'
      ? {
          ...sanitizedData,
          senderKind,
          hopCount: effectiveHopCount,
          hops,
        }
      : sanitizedData;

  const eventId = input.eventId ?? `evt_${crypto.randomUUID().replace(/-/g, '')}`;
  const ttlSeconds = Math.min(Math.max(input.ttlSeconds ?? 7 * 24 * 3600, 60), 30 * 24 * 3600);
  const expiresAt = new Date(Date.now() + ttlSeconds * 1000);
  const approvalStatus: 'approved' | 'pending_approval' =
    senderKind === 'human_overseer' ? 'approved' : (input.approvalStatus ?? 'approved');
  const approvalReason = approvalStatus === 'pending_approval' ? (input.approvalReason ?? 'handoff_approval_required') : null;

  const insRes = await client.query<{ seq: string; created_at: Date }>(
    `INSERT INTO agent_bus_events (
       workspace_id, event_id, event_name, topic, publisher_agent_id, target_agent_id,
       thread_id, correlation_id, once_key, sender_kind, hop_count, hops_json, tainted,
       approval_status, approval_reason, payload_json, expires_at
     ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12::jsonb,$13,$14,$15,$16::jsonb,$17)
     RETURNING seq, created_at`,
    [
      input.workspaceId,
      eventId,
      input.eventName,
      input.topic ?? null,
      input.publisherAgentId ?? null,
      input.targetAgentId ?? null,
      input.threadId ?? null,
      input.correlationId ?? null,
      input.onceKey ?? null,
      senderKind,
      effectiveHopCount,
      JSON.stringify(hops),
      Boolean(input.tainted),
      approvalStatus,
      approvalReason,
      JSON.stringify(canonicalData),
      expiresAt,
    ],
  );
  const seq = String(insRes.rows[0]!.seq);
  const timestamp = insRes.rows[0]!.created_at.toISOString();

  // 6. Fan out deliveries ONLY when approved (pending_approval handoffs stay invisible until owner approves)
  let deliveriesQueued = 0;
  let deliveriesHeld = 0;
  let suppressedActiveWaiters = 0;

  if (approvalStatus === 'approved') {
    const fanout = await fanoutSubscriptionsInTx(client, {
      workspaceId: input.workspaceId,
      eventId,
      seq,
      timestamp,
      eventName: input.eventName,
      topic: input.topic,
      publisherAgentId: input.publisherAgentId,
      targetAgentId: input.targetAgentId,
      threadId: input.threadId,
      senderKind,
      canonicalData,
    });
    deliveriesQueued = fanout.deliveriesQueued;
    deliveriesHeld = fanout.deliveriesHeld;
    suppressedActiveWaiters = fanout.suppressedActiveWaiters;
  }

  // Metadata-only notification into Cockpit SSE outbox so Web Cockpit updates live
  await client.query(
    `INSERT INTO outbox_events (workspace_id, event_type, payload)
     VALUES ($1, $2, $3::jsonb)`,
    [
      input.workspaceId,
      approvalStatus === 'pending_approval' ? 'bus.handoff.approval_required' : 'bus.event.published',
      JSON.stringify({
        eventId,
        eventName: input.eventName,
        topic: input.topic ?? null,
        senderKind,
        approvalStatus,
        approvalReason,
        deliveriesQueued,
        deliveriesHeld,
      }),
    ],
  );

  return {
    eventId,
    seq,
    timestamp,
    approvalStatus,
    approvalReason,
    deliveriesQueued,
    deliveriesHeld,
    suppressedActiveWaiters,
    suppressedEcho: false,
    deduplicated: false,
    hopCount: effectiveHopCount,
    hops,
  };
}

export async function publishBusEvent(
  pool: Pool,
  input: PublishBusEventInput,
): Promise<PublishBusEventResult> {
  const result = await withWorkspaceTransaction(
    pool,
    input.workspaceId,
    async (client) => publishBusEventInTx(client, input),
    { role: 'glassgate_app' },
  );

  // Immediately wake any in-process `bus_inbox(waitSeconds)` long-poll waiters and live GET /mcp SSE streams
  // ONLY when the event is approved (never wake on pending_approval!)
  if (
    !result.suppressedEcho &&
    !result.deduplicated &&
    result.approvalStatus === 'approved' &&
    input.eventName === 'agent.topic.published'
  ) {
    notifyInboxWaiters({
      workspaceId: input.workspaceId,
      publisherAgentId: input.publisherAgentId,
      targetAgentId: input.targetAgentId,
      topic: input.topic,
      threadId: input.threadId,
    });
    const summaryText = typeof input.data?.summary === 'string' ? input.data.summary : input.topic ?? 'New handoff';
    const fromLabel =
      typeof input.data?.fromAgentName === 'string'
        ? input.data.fromAgentName
        : input.publisherLabel ?? 'Glassgate';
    notifyLiveSseClients({
      workspaceId: input.workspaceId,
      eventId: result.eventId,
      publisherAgentId: input.publisherAgentId,
      targetAgentId: input.targetAgentId,
      topic: input.topic,
      threadId: input.threadId,
      summary: summaryText,
      fromLabel,
      senderKind: input.senderKind ?? (input.publisherAgentId ? 'agent' : 'system'),
    });
  }

  // Best-effort non-blocking nudge to executor so webhook delivery fires immediately
  if (result.deliveriesQueued > 0 && input.executorConfig) {
    void fetchExecutor(input.executorConfig, '/internal/events/dispatch-now', {
      method: 'POST',
      body: {
        workspaceId: input.workspaceId,
        limitPerWorkspace: 20,
        allowInsecureLocal: input.executorConfig.allowLocalMcp,
      },
      timeoutMs: 5_000,
    }).catch(() => {
      // Background executor sweep will pick up the queued delivery
    });
  }

  return result;
}

export async function approvePendingBusEvent(
  pool: Pool,
  params: {
    workspaceId: string;
    eventId: string;
    reviewerUserId: string;
    executorConfig?: ExecutorClientConfig & { allowLocalMcp?: boolean };
  },
): Promise<{
  approved: boolean;
  deliveriesQueued: number;
  deliveriesHeld: number;
  eventId: string;
  threadId: string | null;
} | null> {
  const outcome = await withWorkspaceTransaction(
    pool,
    params.workspaceId,
    async (client) => {
      const upd = await client.query<{
        seq: string;
        event_id: string;
        event_name: string;
        topic: string | null;
        publisher_agent_id: string | null;
        target_agent_id: string | null;
        thread_id: string | null;
        sender_kind: 'agent' | 'human_overseer' | 'system';
        payload_json: Record<string, unknown>;
        created_at: Date;
      }>(
        `UPDATE agent_bus_events
         SET approval_status = 'approved',
             reviewed_by_user_id = $3,
             reviewed_at = now()
         WHERE workspace_id = $1
           AND event_id = $2
           AND approval_status = 'pending_approval'
         RETURNING seq, event_id, event_name, topic, publisher_agent_id, target_agent_id,
                   thread_id, sender_kind, payload_json, created_at`,
        [params.workspaceId, params.eventId, params.reviewerUserId],
      );
      const row = upd.rows[0];
      if (!row) return null;

      const fanout = await fanoutSubscriptionsInTx(client, {
        workspaceId: params.workspaceId,
        eventId: row.event_id,
        seq: String(row.seq),
        timestamp: row.created_at.toISOString(),
        eventName: row.event_name,
        topic: row.topic,
        publisherAgentId: row.publisher_agent_id,
        targetAgentId: row.target_agent_id,
        threadId: row.thread_id,
        senderKind: row.sender_kind,
        canonicalData: row.payload_json,
      });

      await client.query(
        `INSERT INTO outbox_events (workspace_id, event_type, payload)
         VALUES ($1, 'bus.event.published', $2::jsonb)`,
        [
          params.workspaceId,
          JSON.stringify({
            eventId: row.event_id,
            eventName: row.event_name,
            topic: row.topic,
            senderKind: row.sender_kind,
            approvalStatus: 'approved',
            deliveriesQueued: fanout.deliveriesQueued,
            deliveriesHeld: fanout.deliveriesHeld,
          }),
        ],
      );

      return { row, fanout };
    },
    { role: 'glassgate_app' },
  );

  if (!outcome) return null;

  const { row, fanout } = outcome;
  if (row.event_name === 'agent.topic.published') {
    notifyInboxWaiters({
      workspaceId: params.workspaceId,
      publisherAgentId: row.publisher_agent_id,
      targetAgentId: row.target_agent_id,
      topic: row.topic,
      threadId: row.thread_id,
    });
    const summaryText = typeof row.payload_json?.summary === 'string' ? row.payload_json.summary : row.topic ?? 'New handoff';
    const fromLabel = typeof row.payload_json?.fromAgentName === 'string' ? row.payload_json.fromAgentName : 'Agent';
    notifyLiveSseClients({
      workspaceId: params.workspaceId,
      eventId: row.event_id,
      publisherAgentId: row.publisher_agent_id,
      targetAgentId: row.target_agent_id,
      topic: row.topic,
      threadId: row.thread_id,
      summary: summaryText,
      fromLabel,
      senderKind: row.sender_kind,
    });
  }

  if (fanout.deliveriesQueued > 0 && params.executorConfig) {
    void fetchExecutor(params.executorConfig, '/internal/events/dispatch-now', {
      method: 'POST',
      body: {
        workspaceId: params.workspaceId,
        limitPerWorkspace: 20,
        allowInsecureLocal: params.executorConfig.allowLocalMcp,
      },
      timeoutMs: 5_000,
    }).catch(() => {});
  }

  return {
    approved: true,
    deliveriesQueued: fanout.deliveriesQueued,
    deliveriesHeld: fanout.deliveriesHeld,
    eventId: row.event_id,
    threadId: row.thread_id,
  };
}

export async function rejectPendingBusEvent(
  pool: Pool,
  params: { workspaceId: string; eventId: string; reviewerUserId: string },
): Promise<boolean> {
  return withWorkspaceTransaction(
    pool,
    params.workspaceId,
    async (client) => {
      const upd = await client.query<{ event_id: string }>(
        `UPDATE agent_bus_events
         SET approval_status = 'rejected',
             reviewed_by_user_id = $3,
             reviewed_at = now()
         WHERE workspace_id = $1
           AND event_id = $2
           AND approval_status = 'pending_approval'
         RETURNING event_id`,
        [params.workspaceId, params.eventId, params.reviewerUserId],
      );
      if ((upd.rowCount ?? 0) > 0) {
        await client.query(
          `INSERT INTO outbox_events (workspace_id, event_type, payload)
           VALUES ($1, 'bus.event.published', $2::jsonb)`,
          [params.workspaceId, JSON.stringify({ eventId: params.eventId, approvalStatus: 'rejected' })],
        );
      }
      return (upd.rowCount ?? 0) > 0;
    },
    { role: 'glassgate_app' },
  );
}

export async function deleteBusThread(
  pool: Pool,
  workspaceId: string,
  threadId: string,
): Promise<{ deletedCount: number }> {
  return withWorkspaceTransaction(
    pool,
    workspaceId,
    async (client) => {
      const res = await client.query<{ event_id: string }>(
        `DELETE FROM agent_bus_events
         WHERE workspace_id = $1
           AND (thread_id = $2 OR event_id = $2)
         RETURNING event_id`,
        [workspaceId, threadId],
      );
      const deletedCount = res.rowCount ?? 0;
      if (deletedCount > 0) {
        await client.query(
          `INSERT INTO outbox_events (workspace_id, event_type, payload)
           VALUES ($1, 'bus.thread.deleted', $2::jsonb)`,
          [workspaceId, JSON.stringify({ threadId, deletedCount })],
        );
      }
      return { deletedCount };
    },
    { role: 'glassgate_app' },
  );
}

export async function clearWorkspaceBusEvents(
  pool: Pool,
  workspaceId: string,
): Promise<{ deletedCount: number }> {
  return withWorkspaceTransaction(
    pool,
    workspaceId,
    async (client) => {
      const res = await client.query(
        `DELETE FROM agent_bus_events
         WHERE workspace_id = $1`,
        [workspaceId],
      );
      const deletedCount = res.rowCount ?? 0;
      if (deletedCount > 0) {
        await client.query(
          `INSERT INTO outbox_events (workspace_id, event_type, payload)
           VALUES ($1, 'bus.thread.deleted', $2::jsonb)`,
          [workspaceId, JSON.stringify({ clearedAll: true, deletedCount })],
        );
      }
      return { deletedCount };
    },
    { role: 'glassgate_app' },
  );
}

export interface PollBusEventsResult {
  events: McpEventOccurrence[];
  cursor: string;
  truncated: boolean;
  hasMore: boolean;
  nextPollMs: number;
  hadTaintedEvent: boolean;
}

export async function pollBusEvents(
  pool: Pool,
  input: {
    workspaceId: string;
    agentId: string;
    eventName: string;
    filterArgs: Record<string, unknown>;
    cursor: string | null | undefined;
    maxAgeMs?: number;
    maxEvents?: number;
  },
): Promise<PollBusEventsResult> {
  const maxEvents = Math.min(Math.max(input.maxEvents ?? 25, 1), 100);

  return withWorkspaceTransaction(
    pool,
    input.workspaceId,
    async (client) => {
      const headRes = await client.query<{ max_seq: string; min_seq: string | null }>(
        `SELECT COALESCE(MAX(seq), 0)::text AS max_seq, MIN(seq)::text AS min_seq
         FROM agent_bus_events
         WHERE workspace_id = $1`,
        [input.workspaceId],
      );
      const maxSeq = BigInt(headRes.rows[0]?.max_seq ?? '0');
      const minSeq = headRes.rows[0]?.min_seq ? BigInt(headRes.rows[0].min_seq) : null;

      // Per SEP-3415: `cursor: null` starts from now (returns no historical events + fresh head cursor)
      if (!input.cursor) {
        return {
          events: [],
          cursor: maxSeq.toString(),
          truncated: false,
          hasMore: false,
          nextPollMs: MCP_EVENT_DEFAULT_POLL_MS,
          hadTaintedEvent: false,
        };
      }

      if (!/^\d+$/.test(input.cursor.trim())) {
        return {
          events: [],
          cursor: maxSeq.toString(),
          truncated: true,
          hasMore: false,
          nextPollMs: MCP_EVENT_DEFAULT_POLL_MS,
          hadTaintedEvent: false,
        };
      }

      const requestedSeq = BigInt(input.cursor.trim());
      let truncated = false;
      if (minSeq !== null && requestedSeq > 0n && requestedSeq < minSeq - 1n) {
        truncated = true;
      }

      const ageFloor =
        typeof input.maxAgeMs === 'number' && input.maxAgeMs > 0
          ? new Date(Date.now() - input.maxAgeMs)
          : null;

      const rowsRes = await client.query<{
        seq: string;
        event_id: string;
        event_name: string;
        topic: string | null;
        publisher_agent_id: string | null;
        target_agent_id: string | null;
        thread_id: string | null;
        sender_kind: string;
        tainted: boolean;
        payload_json: Record<string, unknown>;
        created_at: Date;
      }>(
        `SELECT seq, event_id, event_name, topic, publisher_agent_id, target_agent_id,
                thread_id, sender_kind, tainted, payload_json, created_at
         FROM agent_bus_events
         WHERE workspace_id = $1
           AND event_name = $2
           AND approval_status = 'approved'
           AND seq > $3::bigint
           AND expires_at > now()
           AND ($4::timestamptz IS NULL OR created_at >= $4::timestamptz)
         ORDER BY seq ASC
         LIMIT $5`,
        [input.workspaceId, input.eventName, requestedSeq.toString(), ageFloor, maxEvents * 3 + 1],
      );

      let topicPerm: { receiverEnabled: boolean; allowedSenderIds: Set<string> } | null = null;
      if (input.eventName === 'agent.topic.published') {
        const hCtx = await loadWorkspaceHandoffContextInTx(client, input.workspaceId);
        topicPerm = computePermittedSenderAgentIds(hCtx, input.agentId);
      }

      if (ageFloor && rowsRes.rows.length > 0 && BigInt(rowsRes.rows[0]!.seq) > requestedSeq + 1n) {
        // Check if older matching rows were skipped because of maxAgeMs floor
        const skippedRes = await client.query<{ cnt: string }>(
          `SELECT COUNT(*)::text AS cnt
           FROM agent_bus_events
           WHERE workspace_id = $1
             AND event_name = $2
             AND seq > $3::bigint
             AND seq < $4::bigint
             AND created_at < $5::timestamptz`,
          [input.workspaceId, input.eventName, requestedSeq.toString(), rowsRes.rows[0]!.seq, ageFloor],
        );
        if (Number(skippedRes.rows[0]?.cnt ?? 0) > 0) {
          truncated = true;
        }
      }

      const matchedEvents: McpEventOccurrence[] = [];
      let lastScannedSeq = requestedSeq;
      let hasMore = false;
      let hadTaintedEvent = false;

      for (const row of rowsRes.rows) {
        const rowSeq = BigInt(row.seq);
        if (topicPerm) {
          if (!topicPerm.receiverEnabled) {
            lastScannedSeq = rowSeq;
            continue;
          }
          if (
            row.sender_kind === 'agent' &&
            row.publisher_agent_id &&
            row.publisher_agent_id !== input.agentId &&
            !topicPerm.allowedSenderIds.has(row.publisher_agent_id)
          ) {
            lastScannedSeq = rowSeq;
            continue;
          }
        }
        const matched = matchesEventFilter({
          eventName: row.event_name,
          filterArgs: input.filterArgs,
          topic: row.topic,
          publisherAgentId: row.publisher_agent_id,
          targetAgentId: row.target_agent_id,
          threadId: row.thread_id,
          payload: row.payload_json,
          viewerAgentId: input.agentId,
        });
        if (!matched) {
          lastScannedSeq = rowSeq;
          continue;
        }
        if (matchedEvents.length >= maxEvents) {
          hasMore = true;
          break;
        }
        if (row.tainted) hadTaintedEvent = true;
        lastScannedSeq = rowSeq;
        matchedEvents.push({
          eventId: row.event_id,
          name: row.event_name,
          timestamp: row.created_at.toISOString(),
          data: row.payload_json,
          cursor: row.seq,
        });
      }

      const finalCursor = hasMore ? lastScannedSeq.toString() : (maxSeq > lastScannedSeq ? maxSeq : lastScannedSeq).toString();

      return {
        events: matchedEvents,
        cursor: finalCursor,
        truncated,
        hasMore,
        nextPollMs: hasMore ? MCP_EVENT_MIN_POLL_MS : MCP_EVENT_DEFAULT_POLL_MS,
        hadTaintedEvent,
      };
    },
    { role: 'glassgate_app' },
  );
}

export async function listAgentInbox(
  pool: Pool,
  input: {
    workspaceId: string;
    agentId: string;
    topic?: string;
    threadId?: string;
    cursor?: string;
    unreadOnly?: boolean;
    limit?: number;
  },
) {
  const limit = Math.min(Math.max(input.limit ?? 20, 1), 50);
  const afterSeq = input.cursor && /^\d+$/.test(input.cursor.trim()) ? input.cursor.trim() : '0';

  return withWorkspaceTransaction(
    pool,
    input.workspaceId,
    async (client) => {
      const hCtx = await loadWorkspaceHandoffContextInTx(client, input.workspaceId);
      const { receiverEnabled, allowedSenderIds } = computePermittedSenderAgentIds(hCtx, input.agentId);
      if (!receiverEnabled) {
        return {
          items: [],
          nextCursor: afterSeq,
          hadTaintedEvent: false,
        };
      }

      const res = await client.query<{
        seq: string;
        event_id: string;
        topic: string | null;
        publisher_agent_id: string | null;
        target_agent_id: string | null;
        thread_id: string | null;
        sender_kind: string;
        hop_count: number;
        hops_json: string[] | null;
        tainted: boolean;
        payload_json: Record<string, unknown>;
        created_at: Date;
        acked_at: Date | null;
      }>(
        `SELECT e.seq, e.event_id, e.topic, e.publisher_agent_id, e.target_agent_id,
                e.thread_id, e.sender_kind, e.hop_count, e.hops_json, e.tainted, e.payload_json, e.created_at,
                a.acked_at
         FROM agent_bus_events e
         LEFT JOIN agent_bus_acks a
           ON a.workspace_id = e.workspace_id
          AND a.agent_id = $2
          AND a.event_id = e.event_id
         WHERE e.workspace_id = $1
           AND e.event_name = 'agent.topic.published'
           AND e.approval_status = 'approved'
           AND e.seq > $3::bigint
           AND e.expires_at > now()
           AND (e.target_agent_id IS NULL OR e.target_agent_id = $2)
           AND (e.publisher_agent_id IS NULL OR e.publisher_agent_id <> $2 OR e.target_agent_id = $2)
           AND ($4::text IS NULL OR e.thread_id = $4::text)
           AND ($5::boolean = false OR a.acked_at IS NULL)
         ORDER BY e.seq ASC
         LIMIT $6`,
        [
          input.workspaceId,
          input.agentId,
          afterSeq,
          input.threadId ?? null,
          input.unreadOnly !== false,
          limit * 3,
        ],
      );

      const items = res.rows
        .filter((r) => {
          if (r.sender_kind === 'agent' && r.publisher_agent_id && r.publisher_agent_id !== input.agentId) {
            if (!allowedSenderIds.has(r.publisher_agent_id)) return false;
          }
          return !input.topic || (r.topic ? matchesTopicPattern(input.topic, r.topic) : false);
        })
        .slice(0, limit)
        .map((r) => ({
          eventId: r.event_id,
          seq: String(r.seq),
          topic: r.topic,
          senderKind: r.sender_kind,
          fromAgentId: r.publisher_agent_id,
          targetAgentId: r.target_agent_id,
          threadId: r.thread_id,
          threadUri: r.thread_id ? `glassgate://bus/threads/${encodeURIComponent(r.thread_id)}` : null,
          hopCount: r.hop_count,
          hops: Array.isArray(r.hops_json) ? r.hops_json : [],
          tainted: r.tainted,
          acked: r.acked_at !== null,
          timestamp: r.created_at.toISOString(),
          data: r.payload_json,
        }));

      const nextCursor = items.length > 0 ? items[items.length - 1]!.seq : afterSeq;
      return {
        items,
        nextCursor,
        hadTaintedEvent: items.some((i) => i.tainted),
      };
    },
    { role: 'glassgate_app' },
  );
}

/**
 * Long-polling inbox reader (`waitSeconds: 0..45`, safely below Gemini/ChatGPT 60s tool cutoff).
 * Registers an active waiter so `publishBusEvent` wakes this in-turn call immediately AND
 * suppresses duplicate background webhook turns for the same agent while it is already waiting.
 */
export async function waitForAgentInbox(
  pool: Pool,
  input: {
    workspaceId: string;
    agentId: string;
    topic?: string;
    threadId?: string;
    cursor?: string;
    unreadOnly?: boolean;
    limit?: number;
    waitSeconds?: number;
    checkStillAllowed?: () => Promise<boolean>;
  },
) {
  const initial = await listAgentInbox(pool, input);
  const waitSec = Math.min(Math.max(Math.floor(input.waitSeconds ?? 0), 0), MCP_EVENT_MAX_WAIT_SECONDS);
  if (initial.items.length > 0 || waitSec <= 0) {
    return { ...initial, waitedMs: 0 };
  }

  const startedAt = Date.now();
  const deadline = startedAt + waitSec * 1000;
  const key = waiterKey(input.workspaceId, input.agentId);
  let set = activeInboxWaiters.get(key);
  if (!set) {
    set = new Set();
    activeInboxWaiters.set(key, set);
  }

  let wakeResolve: (() => void) | null = null;
  let wokeEarly = false;
  const waiter: ActiveInboxWaiter = {
    workspaceId: input.workspaceId,
    agentId: input.agentId,
    topic: input.topic,
    threadId: input.threadId,
    wake: () => {
      wokeEarly = true;
      if (wakeResolve) {
        const fn = wakeResolve;
        wakeResolve = null;
        fn();
      }
    },
  };
  set.add(waiter);

  try {
    while (Date.now() < deadline) {
      const remaining = deadline - Date.now();
      if (remaining <= 0) break;

      if (!wokeEarly) {
        await new Promise<void>((resolve) => {
          const sliceMs = Math.min(remaining, 750);
          const timer = setTimeout(() => {
            if (wakeResolve === onDone) wakeResolve = null;
            resolve();
          }, sliceMs);
          const onDone = () => {
            clearTimeout(timer);
            resolve();
          };
          wakeResolve = onDone;
        });
      }
      wokeEarly = false;

      if (input.checkStillAllowed) {
        const ok = await input.checkStillAllowed().catch(() => false);
        if (!ok) {
          return { items: [], nextCursor: initial.nextCursor, hadTaintedEvent: false, waitedMs: Date.now() - startedAt };
        }
      }

      const next = await listAgentInbox(pool, input);
      if (next.items.length > 0) {
        return { ...next, waitedMs: Date.now() - startedAt };
      }
    }
    return { ...initial, waitedMs: Date.now() - startedAt };
  } finally {
    set.delete(waiter);
    if (set.size === 0) activeInboxWaiters.delete(key);
  }
}

export async function listBusAgents(pool: Pool, workspaceId: string) {
  return withWorkspaceTransaction(
    pool,
    workspaceId,
    async (client) => {
      const wsRes = await client.query<{ safety_ceiling: string }>(
        `SELECT COALESCE(safety_ceiling, 'none') AS safety_ceiling FROM workspaces WHERE id = $1`,
        [workspaceId],
      );
      const safetyCeiling = (wsRes.rows[0]?.safety_ceiling as 'none' | 'ask_writes' | 'read_only') ?? 'none';

      const res = await client.query<{
        id: string;
        name: string;
        client_type: string;
        preset: string;
        profile_id: string | null;
        profile_name: string | null;
        effective_handoff_routing: Record<string, unknown> | null;
        status: string;
        last_seen_at: Date | null;
        active_subs: string;
      }>(
        `SELECT a.id,
                a.name,
                a.client_type,
                COALESCE(pp.base_preset, hwb.preset, a.preset) AS preset,
                COALESCE(hwb.profile_id, a.profile_id) AS profile_id,
                pp.name AS profile_name,
                COALESCE(pp.handoff_routing, hwb.handoff_routing, a.handoff_routing) AS effective_handoff_routing,
                a.status,
                a.last_seen_at,
                (
                  SELECT COUNT(*)::text
                  FROM mcp_event_subscriptions s
                  WHERE s.workspace_id = a.workspace_id
                    AND s.agent_id = a.id
                    AND s.status = 'active'
                    AND (s.expires_at IS NULL OR s.expires_at > now())
                ) AS active_subs
         FROM agents a
         LEFT JOIN harness_workspace_bindings hwb
           ON hwb.workspace_id = a.workspace_id AND hwb.agent_id = a.id
         LEFT JOIN permission_profiles pp
           ON pp.workspace_id = a.workspace_id AND pp.id = COALESCE(hwb.profile_id, a.profile_id)
         WHERE a.workspace_id = $1
           AND a.status = 'active'
           AND a.revoked_at IS NULL
         ORDER BY a.last_seen_at DESC NULLS LAST, a.name ASC
         LIMIT 100`,
        [workspaceId],
      );
      return res.rows.map((r) => {
        const routing = clampHandoffRoutingForCeiling(
          r.effective_handoff_routing as Parameters<typeof clampHandoffRoutingForCeiling>[0],
          safetyCeiling,
        );
        const waitingInInbox = isAgentWaitingInInbox(workspaceId, r.id);
        const liveSseConnected = isAgentLiveSseConnected(workspaceId, r.id);
        const activeWebhookSubscriptions = Number(r.active_subs ?? 0);
        const pickupMode: 'off' | 'auto_wake' | 'live_wait' | 'on_next_turn' =
          routing.mode === 'off'
            ? 'off'
            : activeWebhookSubscriptions > 0
              ? 'auto_wake'
              : waitingInInbox || liveSseConnected
                ? 'live_wait'
                : 'on_next_turn';
        return {
          agentId: r.id,
          name: r.name,
          clientType: r.client_type,
          preset: r.preset,
          profileId: r.profile_id,
          profileName: r.profile_name,
          handoffMode: routing.mode,
          status: r.status,
          lastSeenAt: r.last_seen_at?.toISOString() ?? null,
          waitingInInbox,
          liveSseConnected,
          activeWebhookSubscriptions,
          pickupMode,
        };
      });
    },
    { role: 'glassgate_app' },
  );
}

export async function listAgentUnreadPreview(
  pool: Pool,
  workspaceId: string,
  agentId: string,
  limit = 3,
): Promise<{
  count: number;
  items: Array<{
    eventId: string;
    from: string;
    topic: string | null;
    summary: string;
    threadId: string | null;
    timestamp: string;
  }>;
}> {
  try {
    return await withWorkspaceTransaction(
      pool,
      workspaceId,
      async (client) => {
        const hCtx = await loadWorkspaceHandoffContextInTx(client, workspaceId);
        const { receiverEnabled, allowedSenderIds } = computePermittedSenderAgentIds(hCtx, agentId);
        if (!receiverEnabled) return { count: 0, items: [] };

        const res = await client.query<{
          event_id: string;
          topic: string | null;
          publisher_agent_id: string | null;
          sender_kind: string;
          thread_id: string | null;
          payload_json: Record<string, unknown>;
          created_at: Date;
        }>(
          `SELECT e.event_id, e.topic, e.publisher_agent_id, e.sender_kind, e.thread_id, e.payload_json, e.created_at
           FROM agent_bus_events e
           LEFT JOIN agent_bus_acks a
             ON a.workspace_id = e.workspace_id
            AND a.agent_id = $2
            AND a.event_id = e.event_id
           WHERE e.workspace_id = $1
             AND e.event_name = 'agent.topic.published'
             AND e.approval_status = 'approved'
             AND e.expires_at > now()
             AND a.acked_at IS NULL
             AND (e.target_agent_id IS NULL OR e.target_agent_id = $2)
             AND (e.publisher_agent_id IS NULL OR e.publisher_agent_id <> $2 OR e.target_agent_id = $2)
           ORDER BY e.seq DESC
           LIMIT 50`,
          [workspaceId, agentId],
        );

        const visible = res.rows.filter((r) => {
          if (r.sender_kind === 'agent' && r.publisher_agent_id && r.publisher_agent_id !== agentId) {
            return allowedSenderIds.has(r.publisher_agent_id);
          }
          return true;
        });

        return {
          count: visible.length,
          items: visible.slice(0, limit).map((r) => ({
            eventId: r.event_id,
            from:
              typeof r.payload_json?.fromAgentName === 'string'
                ? r.payload_json.fromAgentName
                : r.sender_kind === 'human_overseer'
                  ? 'Workspace Owner'
                  : 'Agent',
            topic: r.topic,
            summary:
              typeof r.payload_json?.summary === 'string'
                ? r.payload_json.summary.slice(0, 220)
                : r.topic ?? 'New handoff',
            threadId: r.thread_id,
            timestamp: r.created_at.toISOString(),
          })),
        };
      },
      { role: 'glassgate_app' },
    );
  } catch {
    return { count: 0, items: [] };
  }
}

export async function countUnreadAgentInbox(pool: Pool, workspaceId: string, agentId: string): Promise<number> {
  const preview = await listAgentUnreadPreview(pool, workspaceId, agentId, 1);
  return preview.count;
}

export async function ackAgentInboxEvents(
  pool: Pool,
  workspaceId: string,
  agentId: string,
  eventIds: string[],
): Promise<number> {
  return withWorkspaceTransaction(
    pool,
    workspaceId,
    async (client) => {
      let acked = 0;
      for (const eventId of eventIds) {
        const res = await client.query(
          `INSERT INTO agent_bus_acks (workspace_id, agent_id, event_id)
           VALUES ($1, $2, $3)
           ON CONFLICT (workspace_id, agent_id, event_id) DO NOTHING`,
          [workspaceId, agentId, eventId],
        );
        acked += res.rowCount ?? 0;
      }
      return acked;
    },
    { role: 'glassgate_app' },
  );
}

export async function readAgentBusThread(
  pool: Pool,
  workspaceId: string,
  threadId: string,
  viewerAgentId: string,
) {
  return withWorkspaceTransaction(
    pool,
    workspaceId,
    async (client) => {
      const hCtx = await loadWorkspaceHandoffContextInTx(client, workspaceId);
      const { receiverEnabled, allowedSenderIds } = computePermittedSenderAgentIds(hCtx, viewerAgentId);
      if (!receiverEnabled) {
        return { threadId, entries: [], hadTaintedEvent: false };
      }

      const res = await client.query<{
        seq: string;
        event_id: string;
        topic: string | null;
        publisher_agent_id: string | null;
        target_agent_id: string | null;
        sender_kind: string;
        hop_count: number;
        hops_json: string[] | null;
        tainted: boolean;
        payload_json: Record<string, unknown>;
        created_at: Date;
      }>(
        `SELECT seq, event_id, topic, publisher_agent_id, target_agent_id,
                sender_kind, hop_count, hops_json, tainted, payload_json, created_at
         FROM agent_bus_events
         WHERE workspace_id = $1
           AND thread_id = $2
           AND approval_status = 'approved'
           AND expires_at > now()
           AND (target_agent_id IS NULL OR target_agent_id = $3 OR publisher_agent_id = $3)
         ORDER BY seq ASC
         LIMIT 50`,
        [workspaceId, threadId, viewerAgentId],
      );

      const permittedRows = res.rows.filter((r) => {
        if (r.publisher_agent_id === viewerAgentId) return true;
        if (r.sender_kind === 'agent' && r.publisher_agent_id) {
          return allowedSenderIds.has(r.publisher_agent_id);
        }
        return true;
      });

      return {
        threadId,
        entries: permittedRows.map((r) => ({
          eventId: r.event_id,
          seq: String(r.seq),
          topic: r.topic,
          senderKind: r.sender_kind,
          fromAgentId: r.publisher_agent_id,
          targetAgentId: r.target_agent_id,
          hopCount: r.hop_count,
          hops: Array.isArray(r.hops_json) ? r.hops_json : [],
          tainted: r.tainted,
          timestamp: r.created_at.toISOString(),
          data: r.payload_json,
        })),
        hadTaintedEvent: permittedRows.some((r) => r.tainted),
      };
    },
    { role: 'glassgate_app' },
  );
}
