import crypto from 'node:crypto';
import type { FastifyInstance } from 'fastify';
import type { Pool } from 'pg';
import {
  CreateWakeTargetSchema,
  OverseerBroadcastSchema,
  UpsertHandoffRouteSchema,
  UuidSchema,
  computeCanonicalArgumentsHash,
  computeDeterministicSubscriptionId,
  scrubWebhookUrlForDisplay,
  validateWhsecSecret,
  type HandoffRoutingRule,
} from '@glassgate/contracts';
import { withWorkspaceTransaction } from '@glassgate/database';
import { getSecurityState } from '@glassgate/approvals';
import { assertAllowedMcpUrl, recordAccessReceipt } from '@glassgate/integrations';
import type { ApiConfig } from '../config.js';
import { requireHuman, requireWorkspaceAccess, requireWorkspaceRole } from '../auth-middleware.js';
import { fetchExecutor } from '../executor-client.js';
import {
  approvePendingBusEvent,
  clearWorkspaceBusEvents,
  deleteBusThread,
  listBusAgents,
  publishBusEvent,
  rejectPendingBusEvent,
  validateEventArguments,
} from '../event-bus.js';
import {
  clampHandoffRoutingForCeiling,
  computePrivilegeEscalation,
  loadWorkspaceHandoffContextInTx,
} from '../handoff-policy.js';
import { ensureStarterProfiles } from '../profile-helpers.js';

export function registerEventsRoutes(app: FastifyInstance, pool: Pool, config: ApiConfig) {
  app.get('/v1/events/subscriptions', async (req, reply) => {
    const human = await requireHuman(pool, req, reply);
    if (!human) return;
    const q = req.query as { workspaceId?: string };
    const workspaceId = UuidSchema.parse(q.workspaceId);
    if (!(await requireWorkspaceAccess(pool, human.userId, workspaceId, reply, req.id))) return;

    const rows = await withWorkspaceTransaction(
      pool,
      workspaceId,
      async (client) => {
        const res = await client.query<{
          id: string;
          subscription_id: string;
          label: string | null;
          principal_kind: string;
          principal_id: string;
          agent_id: string | null;
          agent_name: string | null;
          target_kind: string;
          event_name: string;
          arguments_json: Record<string, unknown>;
          callback_url: string;
          callback_host: string;
          opaque_wake: boolean;
          max_wakes_per_window: number;
          response_level: string;
          debounce_ms: number;
          daily_budget: number;
          status: string;
          expires_at: Date | null;
          last_delivered_at: Date | null;
          last_error_code: string | null;
          consecutive_failures: number;
          created_at: Date;
          updated_at: Date;
          held_count: string;
          delivered_today: string;
        }>(
          `SELECT s.id, s.subscription_id, s.label, s.principal_kind, s.principal_id, s.agent_id,
                  a.name AS agent_name,
                  s.target_kind, s.event_name, s.arguments_json, s.callback_url, s.callback_host,
                  s.opaque_wake, s.max_wakes_per_window, s.response_level,
                  s.debounce_ms, s.daily_budget, s.status, s.expires_at, s.last_delivered_at,
                  s.last_error_code, s.consecutive_failures, s.created_at, s.updated_at,
                  (
                    SELECT COUNT(*)::text FROM mcp_event_deliveries d
                    WHERE d.workspace_id = s.workspace_id AND d.subscription_pk = s.id AND d.status = 'held'
                  ) AS held_count,
                  (
                    SELECT COUNT(*)::text FROM mcp_event_deliveries d
                    WHERE d.workspace_id = s.workspace_id AND d.subscription_pk = s.id
                      AND d.status = 'delivered' AND d.created_at >= now() - interval '24 hours'
                  ) AS delivered_today
           FROM mcp_event_subscriptions s
           LEFT JOIN agents a ON a.workspace_id = s.workspace_id AND a.id = s.agent_id
           WHERE s.workspace_id = $1
           ORDER BY s.created_at DESC
           LIMIT 200`,
          [workspaceId],
        );
        return res.rows;
      },
      { role: 'glassgate_app' },
    );

    return {
      subscriptions: rows.map((r) => ({
        id: r.id,
        subscriptionId: r.subscription_id,
        label: r.label,
        principalKind: r.principal_kind,
        principalId: r.principal_id,
        agentId: r.agent_id,
        agentName: r.agent_name,
        targetKind: r.target_kind,
        eventName: r.event_name,
        arguments: r.arguments_json,
        callbackHost: r.callback_host,
        callbackUrlRedacted: scrubWebhookUrlForDisplay(r.callback_url),
        opaqueWake: r.opaque_wake,
        maxWakesPerWindow: r.max_wakes_per_window,
        responseLevel: r.response_level,
        debounceMs: r.debounce_ms,
        dailyBudget: r.daily_budget,
        heldCount: Number(r.held_count ?? 0),
        deliveredTodayCount: Number(r.delivered_today ?? 0),
        status: r.status,
        expiresAt: r.expires_at?.toISOString() ?? null,
        lastDeliveredAt: r.last_delivered_at?.toISOString() ?? null,
        lastErrorCode: r.last_error_code,
        consecutiveFailures: r.consecutive_failures,
        createdAt: r.created_at.toISOString(),
        updatedAt: r.updated_at.toISOString(),
      })),
    };
  });

  app.post('/v1/events/wake-targets', async (req, reply) => {
    const human = await requireHuman(pool, req, reply);
    if (!human) return;
    const body = CreateWakeTargetSchema.parse(req.body ?? {});
    if (!(await requireWorkspaceRole(pool, human.userId, body.workspaceId, ['owner', 'approver'], reply, req.id))) {
      return;
    }

    const argCheck = validateEventArguments(body.eventName, body.arguments);
    if (!argCheck.ok) {
      return reply.code(400).send({ code: 'INVALID_EVENT_ARGS', message: argCheck.message, requestId: req.id });
    }

    if (body.targetKind === 'mcp_webhook') {
      const secretCheck = validateWhsecSecret(body.secret);
      if (!secretCheck.ok) {
        return reply.code(400).send({ code: 'INVALID_WEBHOOK_SECRET', message: secretCheck.message, requestId: req.id });
      }
    }

    let parsedUrl: URL;
    try {
      parsedUrl = await assertAllowedMcpUrl(body.callbackUrl, config.allowLocalMcp);
    } catch (err) {
      return reply.code(400).send({
        code: 'SSRF_BLOCKED',
        message: err instanceof Error ? err.message : 'Callback URL blocked by SSRF guard',
        requestId: req.id,
      });
    }
    const callbackHost = parsedUrl.hostname.replace(/^\[|\]$/g, '').replace(/\.+$/, '').toLowerCase();

    const sec = await getSecurityState(pool);
    const principalId = crypto.randomUUID();
    const subscriptionId = computeDeterministicSubscriptionId({
      workspaceId: body.workspaceId,
      principalKind: 'target',
      principalId,
      callbackUrl: body.callbackUrl,
      eventName: body.eventName,
      arguments: body.arguments,
    });
    const canonicalHash = computeCanonicalArgumentsHash(body.arguments);
    const expiresAt = body.expiresAt ? new Date(body.expiresAt) : null;

    const subPk = await withWorkspaceTransaction(
      pool,
      body.workspaceId,
      async (client) => {
        const res = await client.query<{ id: string }>(
          `INSERT INTO mcp_event_subscriptions (
             workspace_id, subscription_id, label, principal_kind, principal_id, agent_id,
             target_kind, event_name, arguments_json, arguments_canonical_hash,
             callback_url, callback_host, opaque_wake, max_wakes_per_window,
             response_level, debounce_ms, daily_budget,
             status, security_epoch, expires_at
           ) VALUES ($1,$2,$3,'target',$4,NULL,$5,$6,$7::jsonb,$8,$9,$10,$11,$12,$13,$14,$15,'active',$16,$17)
           RETURNING id`,
          [
            body.workspaceId,
            subscriptionId,
            body.label,
            principalId,
            body.targetKind,
            body.eventName,
            JSON.stringify(body.arguments),
            canonicalHash,
            body.callbackUrl,
            callbackHost,
            Boolean(body.opaqueWake),
            body.maxWakesPerWindow,
            body.responseLevel,
            body.debounceMs,
            body.dailyBudget,
            sec.securityEpoch,
            expiresAt,
          ],
        );
        return res.rows[0]!.id;
      },
      { role: 'glassgate_app' },
    );

    const sealRes = await fetchExecutor(config, '/internal/events/verify-and-seal', {
      method: 'POST',
      body: {
        workspaceId: body.workspaceId,
        subscriptionPk: subPk,
        subscriptionId,
        callbackUrl: body.callbackUrl,
        callbackHost,
        secretKind: body.targetKind === 'grok_bot_webhook' ? 'bearer_token' : 'standard_webhook',
        secret: body.secret,
        verifyCallback: body.targetKind === 'mcp_webhook',
        allowInsecureLocal: config.allowLocalMcp,
      },
      timeoutMs: 15_000,
    });
    if (!sealRes.ok) {
      await withWorkspaceTransaction(
        pool,
        body.workspaceId,
        async (client) => {
          await client.query('DELETE FROM mcp_event_subscriptions WHERE workspace_id = $1 AND id = $2', [
            body.workspaceId,
            subPk,
          ]);
        },
        { role: 'glassgate_app' },
      );
      const errBody = (await sealRes.json().catch(() => ({}))) as { reason?: string; message?: string };
      return reply.code(422).send({
        code: 'WAKE_TARGET_VERIFY_FAILED',
        reason: errBody.reason ?? 'connection_refused',
        message: errBody.message ?? 'Failed to verify or seal wake target',
        requestId: req.id,
      });
    }

    await withWorkspaceTransaction(
      pool,
      body.workspaceId,
      async (client) => {
        await client.query(
          `INSERT INTO outbox_events (workspace_id, event_type, payload)
           VALUES ($1, 'events.subscription.updated', $2::jsonb)`,
          [body.workspaceId, JSON.stringify({ subscriptionId, eventName: body.eventName, status: 'active' })],
        );
      },
      { role: 'glassgate_app' },
    );

    return reply.code(201).send({
      id: subPk,
      subscriptionId,
      label: body.label,
      targetKind: body.targetKind,
      eventName: body.eventName,
      callbackHost,
      callbackUrlRedacted: scrubWebhookUrlForDisplay(body.callbackUrl),
      opaqueWake: Boolean(body.opaqueWake),
      maxWakesPerWindow: body.maxWakesPerWindow,
      status: 'active',
    });
  });

  app.post('/v1/events/subscriptions/:id/revoke', async (req, reply) => {
    const human = await requireHuman(pool, req, reply);
    if (!human) return;
    const subPk = UuidSchema.parse((req.params as { id: string }).id);
    const body = (req.body ?? {}) as { workspaceId?: string };
    const workspaceId = UuidSchema.parse(body.workspaceId);
    if (!(await requireWorkspaceRole(pool, human.userId, workspaceId, ['owner', 'approver'], reply, req.id))) {
      return;
    }

    const updated = await withWorkspaceTransaction(
      pool,
      workspaceId,
      async (client) => {
        const res = await client.query<{ subscription_id: string }>(
          `UPDATE mcp_event_subscriptions
           SET status = 'revoked', updated_at = now()
           WHERE workspace_id = $1 AND id = $2
           RETURNING subscription_id`,
          [workspaceId, subPk],
        );
        await client.query(
          `UPDATE mcp_event_deliveries
           SET status = 'blocked', last_error_code = 'human_revoked', updated_at = now()
           WHERE workspace_id = $1 AND subscription_pk = $2 AND status IN ('queued', 'held')`,
          [workspaceId, subPk],
        );
        if (res.rows[0]) {
          await client.query(
            `INSERT INTO outbox_events (workspace_id, event_type, payload)
             VALUES ($1, 'events.subscription.updated', $2::jsonb)`,
            [workspaceId, JSON.stringify({ subscriptionId: res.rows[0].subscription_id, status: 'revoked' })],
          );
        }
        return (res.rowCount ?? 0) > 0;
      },
      { role: 'glassgate_app' },
    );

    if (!updated) {
      return reply.code(404).send({ code: 'NOT_FOUND', message: 'Subscription not found', requestId: req.id });
    }

    await fetchExecutor(config, '/internal/events/delete-secret', {
      method: 'POST',
      body: { workspaceId, subscriptionPk: subPk },
      timeoutMs: 10_000,
    }).catch(() => {});

    return { revoked: true, id: subPk };
  });

  app.get('/v1/events/deliveries/held', async (req, reply) => {
    const human = await requireHuman(pool, req, reply);
    if (!human) return;
    const q = req.query as { workspaceId?: string };
    const workspaceId = UuidSchema.parse(q.workspaceId);
    if (!(await requireWorkspaceAccess(pool, human.userId, workspaceId, reply, req.id))) return;

    const rows = await withWorkspaceTransaction(
      pool,
      workspaceId,
      async (client) => {
        const res = await client.query<{
          id: string;
          subscription_pk: string;
          subscription_id: string;
          label: string | null;
          callback_host: string;
          target_kind: string;
          event_id: string;
          event_name: string;
          payload_json: { data?: Record<string, unknown> };
          last_error_code: string | null;
          created_at: Date;
        }>(
          `SELECT d.id, d.subscription_pk, s.subscription_id, s.label, s.callback_host, s.target_kind,
                  d.event_id, d.event_name, d.payload_json, d.last_error_code, d.created_at
           FROM mcp_event_deliveries d
           JOIN mcp_event_subscriptions s
             ON s.workspace_id = d.workspace_id AND s.id = d.subscription_pk
           WHERE d.workspace_id = $1 AND d.status = 'held'
           ORDER BY d.created_at DESC
           LIMIT 100`,
          [workspaceId],
        );
        return res.rows;
      },
      { role: 'glassgate_app' },
    );

    return {
      deliveries: rows.map((r) => ({
        id: r.id,
        subscriptionPk: r.subscription_pk,
        subscriptionId: r.subscription_id,
        subscriptionLabel: r.label,
        callbackHost: r.callback_host,
        targetKind: r.target_kind,
        eventId: r.event_id,
        eventName: r.event_name,
        topic: typeof r.payload_json?.data?.topic === 'string' ? r.payload_json.data.topic : null,
        summary: typeof r.payload_json?.data?.summary === 'string' ? r.payload_json.data.summary : null,
        reason: r.last_error_code ?? 'turn_cap_held',
        createdAt: r.created_at.toISOString(),
      })),
    };
  });

  app.post('/v1/events/deliveries/:id/release', async (req, reply) => {
    const human = await requireHuman(pool, req, reply);
    if (!human) return;
    const deliveryId = UuidSchema.parse((req.params as { id: string }).id);
    const body = (req.body ?? {}) as { workspaceId?: string };
    const workspaceId = UuidSchema.parse(body.workspaceId);
    if (!(await requireWorkspaceRole(pool, human.userId, workspaceId, ['owner', 'approver'], reply, req.id))) {
      return;
    }

    const released = await withWorkspaceTransaction(
      pool,
      workspaceId,
      async (client) => {
        const res = await client.query<{ id: string }>(
          `UPDATE mcp_event_deliveries
           SET status = 'queued',
               last_error_code = NULL,
               next_attempt_at = now(),
               updated_at = now()
           WHERE workspace_id = $1 AND id = $2 AND status = 'held'
           RETURNING id`,
          [workspaceId, deliveryId],
        );
        if (res.rows[0]) {
          await client.query(
            `INSERT INTO outbox_events (workspace_id, event_type, payload)
             VALUES ($1, 'events.subscription.updated', $2::jsonb)`,
            [workspaceId, JSON.stringify({ deliveryId, status: 'released' })],
          );
        }
        return (res.rowCount ?? 0) > 0;
      },
      { role: 'glassgate_app' },
    );

    if (!released) {
      return reply.code(404).send({ code: 'NOT_FOUND', message: 'Held delivery not found', requestId: req.id });
    }

    void fetchExecutor(config, '/internal/events/dispatch-now', {
      method: 'POST',
      body: { workspaceId, limitPerWorkspace: 20, allowInsecureLocal: config.allowLocalMcp },
      timeoutMs: 5_000,
    }).catch(() => {});

    return { released: true, id: deliveryId };
  });

  app.post('/v1/events/deliveries/:id/dismiss', async (req, reply) => {
    const human = await requireHuman(pool, req, reply);
    if (!human) return;
    const deliveryId = UuidSchema.parse((req.params as { id: string }).id);
    const body = (req.body ?? {}) as { workspaceId?: string };
    const workspaceId = UuidSchema.parse(body.workspaceId);
    if (!(await requireWorkspaceRole(pool, human.userId, workspaceId, ['owner', 'approver'], reply, req.id))) {
      return;
    }

    const dismissed = await withWorkspaceTransaction(
      pool,
      workspaceId,
      async (client) => {
        const res = await client.query<{ id: string }>(
          `UPDATE mcp_event_deliveries
           SET status = 'blocked',
               last_error_code = 'human_dismissed',
               updated_at = now()
           WHERE workspace_id = $1 AND id = $2 AND status = 'held'
           RETURNING id`,
          [workspaceId, deliveryId],
        );
        if (res.rows[0]) {
          await client.query(
            `INSERT INTO outbox_events (workspace_id, event_type, payload)
             VALUES ($1, 'events.subscription.updated', $2::jsonb)`,
            [workspaceId, JSON.stringify({ deliveryId, status: 'dismissed' })],
          );
        }
        return (res.rowCount ?? 0) > 0;
      },
      { role: 'glassgate_app' },
    );

    if (!dismissed) {
      return reply.code(404).send({ code: 'NOT_FOUND', message: 'Held delivery not found', requestId: req.id });
    }

    return { dismissed: true, id: deliveryId };
  });

  /**
   * Human Overseer Broadcast: allows a workspace owner/approver to send a high-priority,
   * verified human steering message onto the Agent Bus (resets autonomous hop chains and
   * wakes both long-polling web chats and subscribed background agents).
   */
  app.post('/v1/events/overseer', async (req, reply) => {
    const human = await requireHuman(pool, req, reply);
    if (!human) return;
    const body = OverseerBroadcastSchema.parse(req.body ?? {});
    if (!(await requireWorkspaceRole(pool, human.userId, body.workspaceId, ['owner', 'approver'], reply, req.id))) {
      return;
    }

    const threadId = body.threadId ?? `thr_overseer_${crypto.randomUUID().replace(/-/g, '').slice(0, 12)}`;
    const threadUri = `glassgate://bus/threads/${encodeURIComponent(threadId)}`;
    const senderName = human.displayName || human.email;

    const pub = await publishBusEvent(pool, {
      workspaceId: body.workspaceId,
      eventName: 'agent.topic.published',
      topic: body.topic,
      publisherAgentId: null,
      publisherLabel: 'human:overseer',
      targetAgentId: body.targetAgentId ?? null,
      threadId,
      senderKind: 'human_overseer',
      tainted: false,
      data: {
        topic: body.topic,
        summary: body.summary,
        data: {
          ...(body.message ? { message: body.message } : {}),
          priority: body.priority,
          overseer: {
            userId: human.userId,
            displayName: senderName,
            authority: 'human_verified',
          },
        },
        fromAgentName: `${senderName} (Human Overseer)`,
        ...(body.targetAgentId ? { targetAgentId: body.targetAgentId } : {}),
        threadId,
        threadUri,
        tainted: false,
      },
      executorConfig: {
        executorUrl: config.executorUrl,
        executorAuthToken: config.executorAuthToken,
        allowLocalMcp: config.allowLocalMcp,
      },
    });

    await withWorkspaceTransaction(
      pool,
      body.workspaceId,
      async (client) => {
        await recordAccessReceipt(client, {
          workspaceId: body.workspaceId,
          adapter: 'agent_bus',
          action: 'bus.overseer.broadcast',
          stage: 'written_upstream',
          plainSummary: `Human Overseer (${senderName}) broadcast on "${body.topic}" (${pub.deliveriesQueued} wake queued).`,
          coverageMode: 'native_resource',
          policyRevision: 1,
          destination: `topic:${body.topic}`,
          resultStatus: 'published',
          traceId: req.id,
        });
      },
      { role: 'glassgate_app' },
    );

    return reply.code(201).send({
      eventId: pub.eventId,
      seq: pub.seq,
      topic: body.topic,
      threadId,
      threadUri,
      deliveriesQueued: pub.deliveriesQueued,
      suppressedActiveWaiters: pub.suppressedActiveWaiters,
      timestamp: pub.timestamp,
    });
  });

  app.get('/v1/events/bus', async (req, reply) => {
    const human = await requireHuman(pool, req, reply);
    if (!human) return;
    const q = req.query as { workspaceId?: string; limit?: string };
    const workspaceId = UuidSchema.parse(q.workspaceId);
    if (!(await requireWorkspaceAccess(pool, human.userId, workspaceId, reply, req.id))) return;
    const limit = Math.min(Math.max(Number(q.limit ?? 40) || 40, 1), 100);

    const [rows, busAgents] = await Promise.all([
      withWorkspaceTransaction(
        pool,
        workspaceId,
        async (client) => {
          const res = await client.query<{
            seq: string;
            event_id: string;
            event_name: string;
            topic: string | null;
            publisher_agent_id: string | null;
            publisher_agent_name: string | null;
            target_agent_id: string | null;
            target_agent_name: string | null;
            thread_id: string | null;
            once_key: string | null;
            sender_kind: string;
            hop_count: number;
            hops_json: string[] | null;
            tainted: boolean;
            approval_status: 'approved' | 'pending_approval' | 'rejected';
            approval_reason: string | null;
            reviewed_at: Date | null;
            payload_json: Record<string, unknown>;
            created_at: Date;
          }>(
            `SELECT e.seq, e.event_id, e.event_name, e.topic,
                    e.publisher_agent_id, pub.name AS publisher_agent_name,
                    e.target_agent_id, tgt.name AS target_agent_name,
                    e.thread_id, e.once_key, e.sender_kind, e.hop_count, e.hops_json,
                    e.tainted, e.approval_status, e.approval_reason, e.reviewed_at,
                    e.payload_json, e.created_at
             FROM agent_bus_events e
             LEFT JOIN agents pub ON pub.workspace_id = e.workspace_id AND pub.id = e.publisher_agent_id
             LEFT JOIN agents tgt ON tgt.workspace_id = e.workspace_id AND tgt.id = e.target_agent_id
             WHERE e.workspace_id = $1
               AND e.approval_status <> 'rejected'
             ORDER BY e.seq DESC
             LIMIT $2`,
            [workspaceId, limit],
          );
          return res.rows;
        },
        { role: 'glassgate_app' },
      ),
      listBusAgents(pool, workspaceId),
    ]);

    return {
      agents: busAgents,
      events: rows.map((r) => ({
        seq: String(r.seq),
        eventId: r.event_id,
        eventName: r.event_name,
        topic: r.topic,
        senderKind: r.sender_kind,
        publisherAgentId: r.publisher_agent_id,
        publisherAgentName: r.publisher_agent_name,
        targetAgentId: r.target_agent_id,
        targetAgentName: r.target_agent_name,
        threadId: r.thread_id,
        onceKey: r.once_key,
        hopCount: r.hop_count,
        hops: Array.isArray(r.hops_json) ? r.hops_json : [],
        tainted: r.tainted,
        approvalStatus: r.approval_status,
        approvalReason: r.approval_reason,
        reviewedAt: r.reviewed_at?.toISOString() ?? null,
        data: r.payload_json,
        timestamp: r.created_at.toISOString(),
      })),
    };
  });

  app.post('/v1/events/bus/:eventId/approve', async (req, reply) => {
    const human = await requireHuman(pool, req, reply);
    if (!human) return;
    const eventId = String((req.params as { eventId?: string }).eventId ?? '').trim();
    const body = (req.body ?? {}) as { workspaceId?: string };
    const workspaceId = UuidSchema.parse(body.workspaceId);
    if (!(await requireWorkspaceRole(pool, human.userId, workspaceId, ['owner', 'approver'], reply, req.id))) {
      return;
    }

    const res = await approvePendingBusEvent(pool, {
      workspaceId,
      eventId,
      reviewerUserId: human.userId,
      executorConfig: {
        executorUrl: config.executorUrl,
        executorAuthToken: config.executorAuthToken,
        allowLocalMcp: config.allowLocalMcp,
      },
    });
    if (!res) {
      return reply.code(404).send({ code: 'NOT_FOUND', message: 'Pending handoff not found', requestId: req.id });
    }
    return res;
  });

  app.post('/v1/events/bus/:eventId/reject', async (req, reply) => {
    const human = await requireHuman(pool, req, reply);
    if (!human) return;
    const eventId = String((req.params as { eventId?: string }).eventId ?? '').trim();
    const body = (req.body ?? {}) as { workspaceId?: string };
    const workspaceId = UuidSchema.parse(body.workspaceId);
    if (!(await requireWorkspaceRole(pool, human.userId, workspaceId, ['owner', 'approver'], reply, req.id))) {
      return;
    }

    const ok = await rejectPendingBusEvent(pool, { workspaceId, eventId, reviewerUserId: human.userId });
    if (!ok) {
      return reply.code(404).send({ code: 'NOT_FOUND', message: 'Pending handoff not found', requestId: req.id });
    }
    return { rejected: true, eventId };
  });

  app.delete('/v1/events/bus/threads/:threadId', async (req, reply) => {
    const human = await requireHuman(pool, req, reply);
    if (!human) return;
    const threadId = String((req.params as { threadId?: string }).threadId ?? '').trim();
    if (!threadId || threadId.length > 160) {
      return reply.code(400).send({ code: 'INVALID_THREAD_ID', message: 'Invalid thread ID', requestId: req.id });
    }
    const q = req.query as { workspaceId?: string };
    const body = (req.body ?? {}) as { workspaceId?: string };
    const workspaceId = UuidSchema.parse(q.workspaceId ?? body.workspaceId);
    if (!(await requireWorkspaceRole(pool, human.userId, workspaceId, ['owner', 'approver'], reply, req.id))) {
      return;
    }

    const deleted = await deleteBusThread(pool, workspaceId, threadId);
    return { deleted: true, threadId, deletedCount: deleted.deletedCount };
  });

  app.delete('/v1/events/bus', async (req, reply) => {
    const human = await requireHuman(pool, req, reply);
    if (!human) return;
    const q = req.query as { workspaceId?: string };
    const body = (req.body ?? {}) as { workspaceId?: string };
    const workspaceId = UuidSchema.parse(q.workspaceId ?? body.workspaceId);
    if (!(await requireWorkspaceRole(pool, human.userId, workspaceId, ['owner'], reply, req.id))) {
      return;
    }

    const deleted = await clearWorkspaceBusEvents(pool, workspaceId);
    return { cleared: true, deletedCount: deleted.deletedCount };
  });

  app.get('/v1/events/handoff-permissions', async (req, reply) => {
    const human = await requireHuman(pool, req, reply);
    if (!human) return;
    const q = req.query as { workspaceId?: string };
    const workspaceId = UuidSchema.parse(q.workspaceId);
    if (!(await requireWorkspaceAccess(pool, human.userId, workspaceId, reply, req.id))) return;

    const data = await withWorkspaceTransaction(
      pool,
      workspaceId,
      async (client) => {
        const profiles = await ensureStarterProfiles(client, workspaceId);
        const hCtx = await loadWorkspaceHandoffContextInTx(client, workspaceId);

        const profileById = new Map(profiles.map((p) => [p.id, p]));
        const agentById = new Map(hCtx.agents.map((a) => [a.agentId, a]));

        const enrichedProfiles = profiles.map((p) => {
          const effectiveRouting: HandoffRoutingRule = clampHandoffRoutingForCeiling(
            p.handoff_routing,
            hCtx.safetyCeiling,
          );
          const agentCount = hCtx.agents.filter((a) => a.profileId === p.id).length;
          return {
            id: p.id,
            name: p.name,
            description: p.description,
            basePreset: p.base_preset,
            handoffRouting: effectiveRouting,
            agentCount,
          };
        });

        const enrichedRoutes = hCtx.routes.map((r) => {
          const srcAgent = r.sourceKind === 'agent' ? agentById.get(r.sourceId) : undefined;
          const srcProfile = r.sourceKind === 'profile' ? profileById.get(r.sourceId) : undefined;
          const tgtAgent = r.targetKind === 'agent' ? agentById.get(r.targetId) : undefined;
          const tgtProfile = r.targetKind === 'profile' ? profileById.get(r.targetId) : undefined;

          const srcPriv = srcAgent
            ? { preset: srcAgent.preset, scopes: srcAgent.scopes }
            : srcProfile
              ? { preset: srcProfile.base_preset, scopes: srcProfile.allowed_scopes ?? [] }
              : null;
          const tgtPriv = tgtAgent
            ? { preset: tgtAgent.preset, scopes: tgtAgent.scopes }
            : tgtProfile
              ? { preset: tgtProfile.base_preset, scopes: tgtProfile.allowed_scopes ?? [] }
              : null;

          const escalation =
            srcPriv && tgtPriv
              ? computePrivilegeEscalation(srcPriv, tgtPriv, hCtx.activeConnectionIds)
              : { isEscalation: false, reasons: [] };

          return {
            ...r,
            sourceName: srcAgent?.name ?? srcProfile?.name ?? 'Unknown',
            sourceClientType: srcAgent?.clientType ?? null,
            sourceProfileName: srcAgent?.profileName ?? srcProfile?.name ?? null,
            targetName: tgtAgent?.name ?? tgtProfile?.name ?? 'Unknown',
            targetClientType: tgtAgent?.clientType ?? null,
            targetProfileName: tgtAgent?.profileName ?? tgtProfile?.name ?? null,
            isEscalation: escalation.isEscalation,
            escalationReasons: escalation.reasons,
          };
        });

        return {
          safetyCeiling: hCtx.safetyCeiling,
          profiles: enrichedProfiles,
          agents: hCtx.agents.map((a) => ({
            agentId: a.agentId,
            name: a.name,
            clientType: a.clientType,
            preset: a.preset,
            profileId: a.profileId,
            profileName: a.profileName,
            handoffMode: a.routing.mode,
          })),
          routes: enrichedRoutes,
        };
      },
      { role: 'glassgate_app' },
    );

    return data;
  });

  app.put('/v1/events/handoff-routes', async (req, reply) => {
    const human = await requireHuman(pool, req, reply);
    if (!human) return;
    const body = UpsertHandoffRouteSchema.parse(req.body ?? {});
    if (!(await requireWorkspaceRole(pool, human.userId, body.workspaceId, ['owner'], reply, req.id))) {
      return;
    }
    if (body.sourceKind === body.targetKind && body.sourceId === body.targetId) {
      return reply.code(400).send({
        code: 'INVALID_ROUTE',
        message: 'Source and target cannot be the exact same agent or profile. Use the same-profile toggle instead.',
        requestId: req.id,
      });
    }

    const result = await withWorkspaceTransaction(
      pool,
      body.workspaceId,
      async (client) => {
        // Verify both endpoints belong to this workspace (prevent cross-tenant ID injection)
        const checkEndpoint = async (kind: 'agent' | 'profile', id: string) => {
          const table = kind === 'agent' ? 'agents' : 'permission_profiles';
          const r = await client.query<{ id: string }>(
            `SELECT id FROM ${table} WHERE workspace_id = $1 AND id = $2`,
            [body.workspaceId, id],
          );
          return Boolean(r.rows[0]);
        };
        const srcOk = await checkEndpoint(body.sourceKind, body.sourceId);
        const tgtOk = await checkEndpoint(body.targetKind, body.targetId);
        if (!srcOk || !tgtOk) {
          return null;
        }

        const ins = await client.query<{
          id: string;
          source_kind: string;
          source_id: string;
          target_kind: string;
          target_id: string;
          effect: string;
          allow_escalation: boolean;
          created_at: Date;
          updated_at: Date;
        }>(
          `INSERT INTO agent_handoff_routes (
             workspace_id, source_kind, source_id, target_kind, target_id, effect, allow_escalation
           ) VALUES ($1,$2,$3,$4,$5,$6,$7)
           ON CONFLICT (workspace_id, source_kind, source_id, target_kind, target_id)
           DO UPDATE SET
             effect = EXCLUDED.effect,
             allow_escalation = EXCLUDED.allow_escalation,
             updated_at = now()
           RETURNING id, source_kind, source_id, target_kind, target_id, effect, allow_escalation, created_at, updated_at`,
          [
            body.workspaceId,
            body.sourceKind,
            body.sourceId,
            body.targetKind,
            body.targetId,
            body.effect,
            Boolean(body.allowEscalation),
          ],
        );

        await client.query(
          `INSERT INTO outbox_events (workspace_id, event_type, payload)
           VALUES ($1, 'events.subscription.updated', $2::jsonb)`,
          [body.workspaceId, JSON.stringify({ routeId: ins.rows[0]!.id, effect: body.effect })],
        );

        return ins.rows[0]!;
      },
      { role: 'glassgate_app' },
    );

    if (!result) {
      return reply.code(404).send({
        code: 'ENDPOINT_NOT_FOUND',
        message: 'Source or target agent/profile not found in this workspace',
        requestId: req.id,
      });
    }

    return {
      route: {
        id: result.id,
        sourceKind: result.source_kind,
        sourceId: result.source_id,
        targetKind: result.target_kind,
        targetId: result.target_id,
        effect: result.effect,
        allowEscalation: result.allow_escalation,
        createdAt: result.created_at.toISOString(),
        updatedAt: result.updated_at.toISOString(),
      },
    };
  });

  app.delete('/v1/events/handoff-routes/:id', async (req, reply) => {
    const human = await requireHuman(pool, req, reply);
    if (!human) return;
    const routeId = UuidSchema.parse((req.params as { id: string }).id);
    const q = req.query as { workspaceId?: string };
    const body = (req.body ?? {}) as { workspaceId?: string };
    const workspaceId = UuidSchema.parse(q.workspaceId ?? body.workspaceId);
    if (!(await requireWorkspaceRole(pool, human.userId, workspaceId, ['owner'], reply, req.id))) {
      return;
    }

    const deleted = await withWorkspaceTransaction(
      pool,
      workspaceId,
      async (client) => {
        const res = await client.query(
          `DELETE FROM agent_handoff_routes WHERE workspace_id = $1 AND id = $2`,
          [workspaceId, routeId],
        );
        return (res.rowCount ?? 0) > 0;
      },
      { role: 'glassgate_app' },
    );

    if (!deleted) {
      return reply.code(404).send({ code: 'NOT_FOUND', message: 'Route not found', requestId: req.id });
    }
    return { deleted: true, id: routeId };
  });
}
