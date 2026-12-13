import crypto from 'node:crypto';
import type { FastifyReply, FastifyRequest } from 'fastify';
import type { Pool } from 'pg';
import {
  EventsListParamsSchema,
  EventsPollParamsSchema,
  EventsStreamParamsSchema,
  EventsSubscribeParamsSchema,
  EventsUnsubscribeParamsSchema,
  MCP_EVENTS_EXTENSION_ID,
  MCP_EVENT_ERROR_CODES,
  MCP_EVENT_VERIFICATION_CACHE_TTL_MS,
  MCP_SKILLS_EXTENSION_ID,
  SUPPORTED_MCP_PROTOCOL_VERSIONS,
  computeCanonicalArgumentsHash,
  computeDeterministicSubscriptionId,
  negotiateSubscriptionRefreshBefore,
  resolveMcpEventErrorCode,
  validateWhsecSecret,
  type McpEventErrorEra,
} from '@glassgate/contracts';
import { withWorkspaceTransaction } from '@glassgate/database';
import { getSecurityState } from '@glassgate/approvals';
import { evaluatePolicy } from '@glassgate/policy';
import { assertAllowedMcpUrl, recordAccessReceipt } from '@glassgate/integrations';
import type { ApiConfig } from '../config.js';
import type { AgentAuthContext } from '../auth-middleware.js';
import { fetchExecutor } from '../executor-client.js';
import { buildGlassgateMcpServerInfo } from '../brand-assets.js';
import {
  BUILTIN_MCP_EVENT_DEFINITIONS,
  pollBusEvents,
  validateEventArguments,
} from '../event-bus.js';

const MAX_SUBSCRIPTIONS_PER_AGENT = 50;
const MAX_CONCURRENT_STREAMS_PER_AGENT = 10;
const activeStreamsByAgent = new Map<string, number>();
const activeStreamClosers = new Set<() => void>();

export function closeAllActiveMcpEventStreams(): void {
  for (const closeFn of Array.from(activeStreamClosers)) {
    try {
      closeFn();
    } catch {
      // ignore close errors during shutdown
    }
  }
}

export interface JsonRpcRequestBody {
  jsonrpc?: string;
  id?: string | number | null;
  method?: string;
  params?: Record<string, unknown>;
}

export function detectMcpProtocolEra(req: FastifyRequest, body: JsonRpcRequestBody): McpEventErrorEra {
  const hdr = String(req.headers['mcp-protocol-version'] ?? '').trim();
  if (hdr === '2026-07-28') return '2026-07-28';
  const meta = body.params?._meta as Record<string, unknown> | undefined;
  if (meta && meta['io.modelcontextprotocol/protocolVersion'] === '2026-07-28') {
    return '2026-07-28';
  }
  if (body.method === 'server/discover') return '2026-07-28';
  return 'legacy';
}

function jsonRpcError(
  reply: FastifyReply,
  id: string | number | null | undefined,
  code: number,
  message: string,
  data?: Record<string, unknown>,
) {
  return reply.code(200).send({
    jsonrpc: '2.0',
    id: id ?? null,
    error: {
      code,
      message,
      ...(data ? { data } : {}),
    },
  });
}

function jsonRpcResult(
  reply: FastifyReply,
  id: string | number | null | undefined,
  result: Record<string, unknown>,
  era: McpEventErrorEra,
  cacheable?: { ttlMs: number; cacheScope: 'private' | 'public' },
) {
  const payload =
    era === '2026-07-28'
      ? {
          resultType: 'complete',
          ...(cacheable ? { ttlMs: cacheable.ttlMs, cacheScope: cacheable.cacheScope } : {}),
          ...result,
        }
      : result;
  return reply.code(200).send({
    jsonrpc: '2.0',
    id: id ?? null,
    result: payload,
  });
}

async function checkEventPolicy(
  pool: Pool,
  agent: AgentAuthContext,
  action: 'mcp.events.list' | 'mcp.events.subscribe' | 'mcp.events.poll' | 'mcp.events.stream',
  destination: string,
): Promise<{ allowed: boolean; reasonCode: string; securityEpoch: number }> {
  const sec = await getSecurityState(pool);
  if (!agent.scopes.includes('mcp:tools')) {
    return { allowed: false, reasonCode: 'SCOPE_DENIED', securityEpoch: sec.securityEpoch };
  }
  return withWorkspaceTransaction(
    pool,
    agent.workspaceId,
    async (client) => {
      const wsRes = await client.query<{ suspended: boolean; safety_ceiling: string }>(
        `SELECT suspended, COALESCE(safety_ceiling, 'none') AS safety_ceiling
         FROM workspaces WHERE id = $1`,
        [agent.workspaceId],
      );
      const ws = wsRes.rows[0];
      const polRes = await client.query<{ revision: number; rules: unknown }>(
        `SELECT pv.revision, pv.rules
         FROM policies p
         JOIN policy_versions pv ON pv.policy_id = p.id AND pv.revision = p.current_revision
         WHERE p.workspace_id = $1
         ORDER BY p.created_at ASC
         LIMIT 1`,
        [agent.workspaceId],
      );
      const rules = Array.isArray(polRes.rows[0]?.rules) ? polRes.rows[0]!.rules : [];
      const policyRevision = polRes.rows[0]?.revision ?? 1;

      const evalOnce = (act: string) =>
        evaluatePolicy({
          globalLockdown: sec.lockedDown,
          workspaceSuspended: Boolean(ws?.suspended),
          subjectRevoked: false,
          agentId: agent.agentId,
          action: act,
          accessMode: 'read',
          safetyCeiling: (ws?.safety_ceiling as 'none' | 'ask_writes' | 'read_only') ?? 'none',
          destination,
          policyRevision,
          rules,
        });

      const specific = evalOnce(action);
      if (specific.effect === 'allow') {
        return { allowed: true, reasonCode: specific.reasonCode, securityEpoch: sec.securityEpoch };
      }
      // Hard blocks or explicit deny on the specific event action always win
      if (specific.reasonCode !== 'DEFAULT_DENY') {
        return { allowed: false, reasonCode: specific.reasonCode, securityEpoch: sec.securityEpoch };
      }
      // Fall back to standard read capability (`mcp.read`) when no explicit event rule overrides it
      const readFallback = evalOnce('mcp.read');
      return {
        allowed: readFallback.effect === 'allow',
        reasonCode: readFallback.reasonCode,
        securityEpoch: sec.securityEpoch,
      };
    },
    { role: 'glassgate_app' },
  );
}

function principalForAgent(agent: AgentAuthContext): { kind: 'harness' | 'agent'; id: string } {
  if (agent.harnessId) {
    return { kind: 'harness', id: agent.harnessId };
  }
  return { kind: 'agent', id: agent.agentId };
}

/**
 * Intercepts and handles dual-era `server/discover` (MCP 2026-07-28) and all MCP Events methods
 * (`events/list`, `events/subscribe`, `events/unsubscribe`, `events/poll`, `events/stream`)
 * directly on Glassgate's authenticated `/mcp` endpoint.
 *
 * Returns `true` if the request was handled, or `false` to continue into the standard MCP SDK transport.
 */
export async function maybeHandleMcpDiscoveryOrEvents(params: {
  req: FastifyRequest;
  reply: FastifyReply;
  pool: Pool;
  config: ApiConfig;
  agent: AgentAuthContext;
  metaBase: string;
}): Promise<boolean> {
  const { req, reply, pool, config, agent, metaBase } = params;
  const body = req.body as JsonRpcRequestBody | undefined;
  if (!body || typeof body !== 'object' || typeof body.method !== 'string') {
    return false;
  }

  // Strict MCP 2026-07-28 header & protocol version validation (applies across all /mcp methods)
  const mcpMethodHeader = typeof req.headers['mcp-method'] === 'string' ? req.headers['mcp-method'].trim() : '';
  if (mcpMethodHeader && mcpMethodHeader !== body.method) {
    jsonRpcError(
      reply,
      body.id,
      MCP_EVENT_ERROR_CODES.methodHeaderMismatch,
      `Mcp-Method header "${mcpMethodHeader}" does not match JSON-RPC method "${body.method}"`,
      { headerMethod: mcpMethodHeader, bodyMethod: body.method },
    );
    return true;
  }

  const hdrVersion =
    typeof req.headers['mcp-protocol-version'] === 'string' ? req.headers['mcp-protocol-version'].trim() : '';
  const metaVersion =
    body.params?._meta &&
    typeof body.params._meta === 'object' &&
    typeof (body.params._meta as Record<string, unknown>)['io.modelcontextprotocol/protocolVersion'] === 'string'
      ? String((body.params._meta as Record<string, unknown>)['io.modelcontextprotocol/protocolVersion']).trim()
      : '';
  const requestedVersion = metaVersion || hdrVersion;
  if (
    requestedVersion &&
    !(SUPPORTED_MCP_PROTOCOL_VERSIONS as readonly string[]).includes(requestedVersion)
  ) {
    jsonRpcError(
      reply,
      body.id,
      MCP_EVENT_ERROR_CODES.unsupportedProtocolVersion,
      `Unsupported MCP protocol version "${requestedVersion}"`,
      {
        supported: [...SUPPORTED_MCP_PROTOCOL_VERSIONS],
        requested: requestedVersion,
      },
    );
    return true;
  }

  const method = body.method;
  if (
    method !== 'server/discover' &&
    method !== 'events/list' &&
    method !== 'events/subscribe' &&
    method !== 'events/unsubscribe' &&
    method !== 'events/poll' &&
    method !== 'events/stream'
  ) {
    return false;
  }

  const era = detectMcpProtocolEra(req, body);

  // 1. MCP 2026-07-28 stateless discovery
  if (method === 'server/discover') {
    const serverInfo = buildGlassgateMcpServerInfo(metaBase, config.webOrigin);
    jsonRpcResult(
      reply,
      body.id,
      {
        supportedVersions: [...SUPPORTED_MCP_PROTOCOL_VERSIONS],
        capabilities: {
          tools: { listChanged: true },
          resources: { listChanged: true },
          prompts: { listChanged: true },
          events: {},
          extensions: {
            [MCP_EVENTS_EXTENSION_ID]: { listChanged: true },
            [MCP_SKILLS_EXTENSION_ID]: {},
          },
        },
        _meta: {
          'io.modelcontextprotocol/serverInfo': serverInfo,
        },
      },
      '2026-07-28',
      { ttlMs: 30_000, cacheScope: 'private' },
    );
    return true;
  }

  // 2. events/list
  if (method === 'events/list') {
    const parsed = EventsListParamsSchema.safeParse(body.params);
    if (!parsed.success) {
      jsonRpcError(reply, body.id, MCP_EVENT_ERROR_CODES.invalidParams, parsed.error.issues[0]?.message ?? 'Invalid params');
      return true;
    }
    const policy = await checkEventPolicy(pool, agent, 'mcp.events.list', 'mcp_events');
    if (!policy.allowed) {
      jsonRpcError(reply, body.id, resolveMcpEventErrorCode('forbidden', era), `Forbidden (${policy.reasonCode})`);
      return true;
    }

    const pageSize = 25;
    const offset = parsed.data?.cursor && /^\d+$/.test(parsed.data.cursor) ? Number(parsed.data.cursor) : 0;
    const slice = BUILTIN_MCP_EVENT_DEFINITIONS.slice(offset, offset + pageSize);
    const nextCursor = offset + pageSize < BUILTIN_MCP_EVENT_DEFINITIONS.length ? String(offset + pageSize) : undefined;

    jsonRpcResult(
      reply,
      body.id,
      {
        events: slice,
        ...(nextCursor ? { nextCursor } : {}),
      },
      era,
      { ttlMs: 30_000, cacheScope: 'private' },
    );
    return true;
  }

  // 3. events/subscribe (Webhook mode — OpenAI ChatGPT & SEP-3415)
  if (method === 'events/subscribe') {
    const parsed = EventsSubscribeParamsSchema.safeParse(body.params);
    if (!parsed.success) {
      jsonRpcError(reply, body.id, MCP_EVENT_ERROR_CODES.invalidParams, parsed.error.issues[0]?.message ?? 'Invalid params');
      return true;
    }
    const input = parsed.data;
    if (input.delivery.mode !== 'webhook') {
      jsonRpcError(
        reply,
        body.id,
        resolveMcpEventErrorCode('unsupported', era),
        `Unsupported delivery mode "${input.delivery.mode}"; use "webhook" for events/subscribe`,
        { feature: 'deliveryMode', value: input.delivery.mode },
      );
      return true;
    }

    const argValidation = validateEventArguments(input.name, input.arguments);
    if (!argValidation.ok) {
      if (argValidation.kind === 'notFound') {
        jsonRpcError(reply, body.id, resolveMcpEventErrorCode('notFound', era), argValidation.message, { kind: 'event' });
      } else {
        jsonRpcError(reply, body.id, MCP_EVENT_ERROR_CODES.invalidParams, argValidation.message);
      }
      return true;
    }

    const secretCheck = validateWhsecSecret(input.delivery.secret);
    if (!secretCheck.ok) {
      jsonRpcError(reply, body.id, MCP_EVENT_ERROR_CODES.invalidParams, secretCheck.message);
      return true;
    }

    let callbackParsed: URL;
    try {
      callbackParsed = await assertAllowedMcpUrl(input.delivery.url, config.allowLocalMcp);
    } catch (err) {
      jsonRpcError(
        reply,
        body.id,
        resolveMcpEventErrorCode('callbackEndpointError', era),
        err instanceof Error ? err.message : 'Callback URL blocked by SSRF guard',
        { reason: 'connection_refused' },
      );
      return true;
    }
    const callbackHost = callbackParsed.hostname.replace(/^\[|\]$/g, '').replace(/\.+$/, '').toLowerCase();

    const policy = await checkEventPolicy(pool, agent, 'mcp.events.subscribe', callbackHost);
    if (!policy.allowed) {
      jsonRpcError(reply, body.id, resolveMcpEventErrorCode('forbidden', era), `Forbidden (${policy.reasonCode})`);
      return true;
    }
    if (input.name === 'agent.topic.published' && (agent.handoffRouting?.mode ?? 'off') === 'off') {
      jsonRpcError(
        reply,
        body.id,
        resolveMcpEventErrorCode('forbidden', era),
        'Forbidden (HANDOFFS_DISABLED_FOR_PROFILE): enable Handoffs on this Security Profile in Glassgate -> Handoffs -> Permissions.',
      );
      return true;
    }

    const principal = principalForAgent(agent);
    const subscriptionId = computeDeterministicSubscriptionId({
      workspaceId: agent.workspaceId,
      principalKind: principal.kind,
      principalId: principal.id,
      callbackUrl: input.delivery.url,
      eventName: input.name,
      arguments: input.arguments,
    });
    const canonicalHash = computeCanonicalArgumentsHash(input.arguments);
    const callbackUrlHash = crypto.createHash('sha256').update(input.delivery.url).digest('hex');

    // Check existing subscription, quota, and bounded verification cache inside RLS transaction
    const prep = await withWorkspaceTransaction(
      pool,
      agent.workspaceId,
      async (client) => {
        const existingRes = await client.query<{
          id: string;
          status: string;
          last_delivered_at: Date | null;
          last_error_code: string | null;
          failed_since: Date | null;
        }>(
          `SELECT id, status, last_delivered_at, last_error_code, failed_since
           FROM mcp_event_subscriptions
           WHERE workspace_id = $1 AND subscription_id = $2`,
          [agent.workspaceId, subscriptionId],
        );
        const existing = existingRes.rows[0] ?? null;

        if (!existing) {
          const countRes = await client.query<{ cnt: string }>(
            `SELECT COUNT(*)::text AS cnt
             FROM mcp_event_subscriptions
             WHERE workspace_id = $1 AND agent_id = $2 AND status = 'active'`,
            [agent.workspaceId, agent.agentId],
          );
          if (Number(countRes.rows[0]?.cnt ?? 0) >= MAX_SUBSCRIPTIONS_PER_AGENT) {
            return { quotaExceeded: true as const };
          }
        }

        const verifRes = await client.query<{ verified_until: Date }>(
          `SELECT verified_until
           FROM mcp_event_callback_verifications
           WHERE workspace_id = $1
             AND principal_kind = $2
             AND principal_id = $3
             AND callback_url_hash = $4
             AND verified_until > now()`,
          [agent.workspaceId, principal.kind, principal.id, callbackUrlHash],
        );
        const verificationCached = Boolean(verifRes.rows[0]);

        const headRes = await client.query<{ max_seq: string }>(
          'SELECT COALESCE(MAX(seq), 0)::text AS max_seq FROM agent_bus_events WHERE workspace_id = $1',
          [agent.workspaceId],
        );

        return {
          quotaExceeded: false as const,
          existing,
          verificationCached,
          headCursor: headRes.rows[0]?.max_seq ?? '0',
        };
      },
      { role: 'glassgate_app' },
    );

    if (prep.quotaExceeded) {
      jsonRpcError(
        reply,
        body.id,
        resolveMcpEventErrorCode('resourceExhausted', era),
        `Subscription limit reached (${MAX_SUBSCRIPTIONS_PER_AGENT} active subscriptions per agent)`,
        { limit: 'subscriptions', max: MAX_SUBSCRIPTIONS_PER_AGENT },
      );
      return true;
    }

    const { expiresAt, refreshBefore } = negotiateSubscriptionRefreshBefore(input.ttlMs, {
      allowNoExpiry: false, // Safer self-hosted default: cap infinite grants to 7d refresh cycle
    });

    // Upsert subscription metadata first so executor can bind secret FK cleanly
    const subPk = await withWorkspaceTransaction(
      pool,
      agent.workspaceId,
      async (client) => {
        const upRes = await client.query<{ id: string }>(
          `INSERT INTO mcp_event_subscriptions (
             workspace_id, subscription_id, principal_kind, principal_id, agent_id,
             target_kind, event_name, arguments_json, arguments_canonical_hash,
             callback_url, callback_host, status, security_epoch, expires_at, updated_at
           ) VALUES ($1,$2,$3,$4,$5,'mcp_webhook',$6,$7::jsonb,$8,$9,$10,'active',$11,$12,now())
           ON CONFLICT (workspace_id, subscription_id) DO UPDATE SET
             status = 'active',
             security_epoch = EXCLUDED.security_epoch,
             expires_at = EXCLUDED.expires_at,
             updated_at = now()
           RETURNING id`,
          [
            agent.workspaceId,
            subscriptionId,
            principal.kind,
            principal.id,
            agent.agentId,
            input.name,
            JSON.stringify(input.arguments),
            canonicalHash,
            input.delivery.url,
            callbackHost,
            policy.securityEpoch,
            expiresAt,
          ],
        );
        return upRes.rows[0]!.id;
      },
      { role: 'glassgate_app' },
    );

    const needsVerification = !prep.verificationCached;
    const sealRes = await fetchExecutor(config, '/internal/events/verify-and-seal', {
      method: 'POST',
      body: {
        workspaceId: agent.workspaceId,
        subscriptionPk: subPk,
        subscriptionId,
        callbackUrl: input.delivery.url,
        callbackHost,
        secretKind: 'standard_webhook',
        secret: input.delivery.secret,
        verifyCallback: needsVerification,
        allowInsecureLocal: config.allowLocalMcp,
      },
      timeoutMs: 15_000,
    });

    if (!sealRes.ok) {
      // Roll back newly created subscription if verification failed
      if (!prep.existing) {
        await withWorkspaceTransaction(
          pool,
          agent.workspaceId,
          async (client) => {
            await client.query('DELETE FROM mcp_event_subscriptions WHERE workspace_id = $1 AND id = $2', [
              agent.workspaceId,
              subPk,
            ]);
          },
          { role: 'glassgate_app' },
        );
      }
      const errBody = (await sealRes.json().catch(() => ({}))) as { reason?: string; message?: string };
      const reason = errBody.reason ?? 'connection_refused';
      jsonRpcError(
        reply,
        body.id,
        resolveMcpEventErrorCode('callbackEndpointError', era),
        errBody.message ?? `Callback endpoint verification failed (${reason})`,
        { reason },
      );
      return true;
    }

    // Cache successful verification for bounded period & record metadata-only receipt
    await withWorkspaceTransaction(
      pool,
      agent.workspaceId,
      async (client) => {
        if (needsVerification) {
          const verifiedUntil = new Date(Date.now() + MCP_EVENT_VERIFICATION_CACHE_TTL_MS);
          await client.query(
            `INSERT INTO mcp_event_callback_verifications (
               workspace_id, principal_kind, principal_id, callback_url_hash, verified_until
             ) VALUES ($1,$2,$3,$4,$5)
             ON CONFLICT (workspace_id, principal_kind, principal_id, callback_url_hash)
             DO UPDATE SET verified_until = EXCLUDED.verified_until`,
            [agent.workspaceId, principal.kind, principal.id, callbackUrlHash, verifiedUntil],
          );
        }
        await recordAccessReceipt(client, {
          workspaceId: agent.workspaceId,
          agentId: agent.agentId,
          adapter: 'mcp_events',
          action: 'mcp.events.subscribe',
          stage: 'delivered_to_agent',
          plainSummary: `${prep.existing ? 'Refreshed' : 'Created'} MCP event subscription (${input.name}) for ${callbackHost}.`,
          coverageMode: 'native_resource',
          policyRevision: 1,
          destination: callbackHost,
          resultStatus: 'subscribed',
          traceId: req.id,
        });
        await client.query(
          `INSERT INTO outbox_events (workspace_id, event_type, payload)
           VALUES ($1, 'events.subscription.updated', $2::jsonb)`,
          [
            agent.workspaceId,
            JSON.stringify({ subscriptionId, eventName: input.name, status: 'active' }),
          ],
        );
      },
      { role: 'glassgate_app' },
    );

    const deliveryStatus = prep.existing
      ? {
          active: prep.existing.status === 'active',
          lastDeliveryAt: prep.existing.last_delivered_at?.toISOString() ?? null,
          lastError: prep.existing.last_error_code,
          ...(prep.existing.failed_since ? { failedSince: prep.existing.failed_since.toISOString() } : {}),
        }
      : undefined;

    jsonRpcResult(
      reply,
      body.id,
      {
        id: subscriptionId,
        refreshBefore,
        cursor: prep.headCursor,
        truncated: false,
        ...(deliveryStatus ? { deliveryStatus } : {}),
      },
      era,
    );
    return true;
  }

  // 4. events/unsubscribe
  if (method === 'events/unsubscribe') {
    const parsed = EventsUnsubscribeParamsSchema.safeParse(body.params);
    if (!parsed.success) {
      jsonRpcError(reply, body.id, MCP_EVENT_ERROR_CODES.invalidParams, parsed.error.issues[0]?.message ?? 'Invalid params');
      return true;
    }
    const input = parsed.data;
    const principal = principalForAgent(agent);
    const subscriptionId = computeDeterministicSubscriptionId({
      workspaceId: agent.workspaceId,
      principalKind: principal.kind,
      principalId: principal.id,
      callbackUrl: input.delivery.url,
      eventName: input.name,
      arguments: input.arguments,
    });

    const removedPk = await withWorkspaceTransaction(
      pool,
      agent.workspaceId,
      async (client) => {
        const res = await client.query<{ id: string }>(
          `UPDATE mcp_event_subscriptions
           SET status = 'revoked', updated_at = now()
           WHERE workspace_id = $1 AND subscription_id = $2
           RETURNING id`,
          [agent.workspaceId, subscriptionId],
        );
        const pk = res.rows[0]?.id ?? null;
        if (pk) {
          await client.query(
            `UPDATE mcp_event_deliveries
             SET status = 'blocked', last_error_code = 'unsubscribed', updated_at = now()
             WHERE workspace_id = $1 AND subscription_pk = $2 AND status IN ('queued', 'held')`,
            [agent.workspaceId, pk],
          );
          await client.query(
            `INSERT INTO outbox_events (workspace_id, event_type, payload)
             VALUES ($1, 'events.subscription.updated', $2::jsonb)`,
            [agent.workspaceId, JSON.stringify({ subscriptionId, status: 'revoked' })],
          );
        }
        return pk;
      },
      { role: 'glassgate_app' },
    );

    if (removedPk) {
      await fetchExecutor(config, '/internal/events/delete-secret', {
        method: 'POST',
        body: { workspaceId: agent.workspaceId, subscriptionPk: removedPk },
        timeoutMs: 10_000,
      }).catch(() => {});
    }

    // Per OpenAI spec: unsubscribe is idempotent and returns empty result `{}`
    jsonRpcResult(reply, body.id, {}, era);
    return true;
  }

  // 5. events/poll (Stateless zero-token polling for @glassgate/sdk & lightweight clients)
  if (method === 'events/poll') {
    const parsed = EventsPollParamsSchema.safeParse(body.params);
    if (!parsed.success) {
      jsonRpcError(reply, body.id, MCP_EVENT_ERROR_CODES.invalidParams, parsed.error.issues[0]?.message ?? 'Invalid params');
      return true;
    }
    const input = parsed.data;
    const argValidation = validateEventArguments(input.name, input.arguments);
    if (!argValidation.ok) {
      if (argValidation.kind === 'notFound') {
        jsonRpcError(reply, body.id, resolveMcpEventErrorCode('notFound', era), argValidation.message, { kind: 'event' });
      } else {
        jsonRpcError(reply, body.id, MCP_EVENT_ERROR_CODES.invalidParams, argValidation.message);
      }
      return true;
    }

    const policy = await checkEventPolicy(pool, agent, 'mcp.events.poll', 'mcp_events');
    if (!policy.allowed) {
      jsonRpcError(reply, body.id, resolveMcpEventErrorCode('forbidden', era), `Forbidden (${policy.reasonCode})`);
      return true;
    }

    const pollRes = await pollBusEvents(pool, {
      workspaceId: agent.workspaceId,
      agentId: agent.agentId,
      eventName: input.name,
      filterArgs: input.arguments,
      cursor: input.cursor,
      maxAgeMs: input.maxAgeMs,
      maxEvents: input.maxEvents,
    });

    jsonRpcResult(
      reply,
      body.id,
      {
        events: pollRes.events,
        cursor: pollRes.cursor,
        truncated: pollRes.truncated,
        hasMore: pollRes.hasMore,
        nextPollMs: pollRes.nextPollMs,
      },
      era,
    );
    return true;
  }

  // 6. events/stream (Long-lived SSE push stream for OpenCode & @glassgate/sdk)
  if (method === 'events/stream') {
    const parsed = EventsStreamParamsSchema.safeParse(body.params);
    if (!parsed.success) {
      jsonRpcError(reply, body.id, MCP_EVENT_ERROR_CODES.invalidParams, parsed.error.issues[0]?.message ?? 'Invalid params');
      return true;
    }
    const input = parsed.data;
    const argValidation = validateEventArguments(input.name, input.arguments);
    if (!argValidation.ok) {
      if (argValidation.kind === 'notFound') {
        jsonRpcError(reply, body.id, resolveMcpEventErrorCode('notFound', era), argValidation.message, { kind: 'event' });
      } else {
        jsonRpcError(reply, body.id, MCP_EVENT_ERROR_CODES.invalidParams, argValidation.message);
      }
      return true;
    }

    const policy = await checkEventPolicy(pool, agent, 'mcp.events.stream', 'mcp_events');
    if (!policy.allowed) {
      jsonRpcError(reply, body.id, resolveMcpEventErrorCode('forbidden', era), `Forbidden (${policy.reasonCode})`);
      return true;
    }

    const streamKey = `${agent.workspaceId}:${agent.agentId}`;
    const currentStreams = activeStreamsByAgent.get(streamKey) ?? 0;
    if (currentStreams >= MAX_CONCURRENT_STREAMS_PER_AGENT) {
      jsonRpcError(
        reply,
        body.id,
        resolveMcpEventErrorCode('resourceExhausted', era),
        `Concurrent stream limit reached (${MAX_CONCURRENT_STREAMS_PER_AGENT})`,
        { limit: 'streams', max: MAX_CONCURRENT_STREAMS_PER_AGENT },
      );
      return true;
    }

    activeStreamsByAgent.set(streamKey, currentStreams + 1);
    const subscriptionId = body.id ?? crypto.randomUUID();
    const initial = await pollBusEvents(pool, {
      workspaceId: agent.workspaceId,
      agentId: agent.agentId,
      eventName: input.name,
      filterArgs: input.arguments,
      cursor: input.cursor,
      maxAgeMs: input.maxAgeMs,
      maxEvents: 50,
    });

    reply.hijack();
    reply.raw.writeHead(200, {
      'Content-Type': 'text/event-stream; charset=utf-8',
      'Cache-Control': 'no-cache, no-transform',
      Connection: 'keep-alive',
    });

    const writeNotification = (notifMethod: string, notifParams: Record<string, unknown>) => {
      if (reply.raw.writableEnded || reply.raw.destroyed) return;
      const frame = JSON.stringify({
        jsonrpc: '2.0',
        method: notifMethod,
        params: {
          ...notifParams,
          _meta: { 'io.modelcontextprotocol/subscriptionId': subscriptionId },
        },
      });
      reply.raw.write(`data: ${frame}\n\n`);
    };

    let currentCursor = initial.cursor;
    writeNotification('notifications/events/active', {
      cursor: currentCursor,
      truncated: initial.truncated,
    });

    for (const evt of initial.events) {
      writeNotification('notifications/events/event', evt as unknown as Record<string, unknown>);
    }

    let closed = false;
    let pollInFlight = false;
    let lastHeartbeatAt = Date.now();

    const cleanup = () => {
      if (closed) return;
      closed = true;
      clearInterval(tickTimer);
      activeStreamClosers.delete(forceClose);
      const count = activeStreamsByAgent.get(streamKey) ?? 1;
      if (count <= 1) activeStreamsByAgent.delete(streamKey);
      else activeStreamsByAgent.set(streamKey, count - 1);
    };
    const forceClose = () => {
      cleanup();
      if (!reply.raw.writableEnded && !reply.raw.destroyed) {
        reply.raw.end();
      }
    };
    activeStreamClosers.add(forceClose);

    const tickTimer = setInterval(async () => {
      if (closed || pollInFlight) return;
      pollInFlight = true;
      try {
        const livePolicy = await checkEventPolicy(pool, agent, 'mcp.events.stream', 'mcp_events');
        if (!livePolicy.allowed || livePolicy.securityEpoch !== policy.securityEpoch) {
          writeNotification('notifications/events/terminated', {
            error: {
              code: resolveMcpEventErrorCode('forbidden', era),
              message: 'Forbidden',
              data: { reason: livePolicy.reasonCode },
            },
          });
          if (!reply.raw.writableEnded && !reply.raw.destroyed) {
            reply.raw.write(
              `data: ${JSON.stringify({ jsonrpc: '2.0', id: body.id ?? null, result: { _meta: {} } })}\n\n`,
            );
            reply.raw.end();
          }
          cleanup();
          return;
        }

        const next = await pollBusEvents(pool, {
          workspaceId: agent.workspaceId,
          agentId: agent.agentId,
          eventName: input.name,
          filterArgs: input.arguments,
          cursor: currentCursor,
          maxEvents: 25,
        });
        currentCursor = next.cursor;
        for (const evt of next.events) {
          writeNotification('notifications/events/event', evt as unknown as Record<string, unknown>);
          lastHeartbeatAt = Date.now();
        }
        if (Date.now() - lastHeartbeatAt >= 25_000) {
          writeNotification('notifications/events/heartbeat', { cursor: currentCursor });
          lastHeartbeatAt = Date.now();
        }
      } catch {
        // transient DB read glitch; stream remains open
      } finally {
        pollInFlight = false;
      }
    }, 350);

    req.raw.on('close', cleanup);
    req.raw.on('aborted', cleanup);
    return true;
  }

  return false;
}
