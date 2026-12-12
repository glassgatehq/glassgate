import crypto from 'node:crypto';
import type { FastifyInstance } from 'fastify';
import type { Pool } from 'pg';
import { z } from 'zod';
import {
  CreateWorkspaceApiKeySchema,
  FirewallEvaluateRequestSchema,
  type FirewallHook,
  UuidSchema,
  WorkspaceFirewallConfigSchema,
} from '@glassgate/contracts';
import { generateOpaqueToken, hashToken } from '@glassgate/auth';
import { withWorkspaceTransaction } from '@glassgate/database';
import {
  defaultWorkspaceHooks,
  describeConnectionBoundary,
  extractEndpointHost,
  FIREWALL_SENSITIVITY_PRESETS,
} from '@glassgate/firewall';
import { getCatalogVerifiedHostsByProvider, recordAccessReceipt } from '@glassgate/integrations';
import { createNoopTelemetryClient, type TelemetryClient } from '@glassgate/telemetry';
import { requireHuman, requireWorkspaceAccess, requireWorkspaceRole } from '../auth-middleware.js';
import {
  assertSafeWebhookUrlSyntax,
  authenticateWorkspaceApiKey,
  firewallUsageAttribution,
  type FirewallService,
} from '../firewall-service.js';
import { fetchExecutor } from '../executor-client.js';

/**
 * Simulated hooks may only call webhook URLs the Space owner already saved; otherwise any member or
 * API key could make Glassgate sign arbitrary payloads with the Space's webhook secret.
 */
function findUnsavedWebhookUrl(
  requestedHooks: FirewallHook[] | undefined,
  saved: { webhookUrl: string | null; hooks: FirewallHook[] },
): string | null {
  if (!requestedHooks?.length) return null;
  const savedUrls = new Set<string>();
  if (saved.webhookUrl) savedUrls.add(saved.webhookUrl);
  for (const h of saved.hooks) {
    if (h.handler.type === 'webhook' && h.handler.url) savedUrls.add(h.handler.url);
  }
  for (const h of requestedHooks) {
    if (h.handler.type === 'webhook' && h.handler.url && !savedUrls.has(h.handler.url)) return h.handler.url;
  }
  return null;
}

export function registerFirewallRoutes(
  app: FastifyInstance,
  pool: Pool,
  firewallService: FirewallService,
  telemetryClient: TelemetryClient = createNoopTelemetryClient('glassgate-api'),
) {
  // ─── Human Management Routes (Cockpit / Admin) ─────────────────────────────

  app.get('/v1/firewall/overview', async (req, reply) => {
    const human = await requireHuman(pool, req, reply);
    if (!human) return;
    const query = req.query as { workspaceId?: string; scope?: string; days?: string };
    const days = Math.min(90, Math.max(1, Number(query.days ?? 30) || 30));

    const wsRes = await pool.query<{ id: string; name: string; slug: string }>(
      `SELECT w.id, w.name, w.slug
       FROM workspace_members wm
       JOIN workspaces w ON w.id = wm.workspace_id
       WHERE wm.user_id = $1
       ORDER BY w.created_at ASC`,
      [human.userId],
    );
    const isGlobal = query.scope === 'all' || !query.workspaceId || query.workspaceId === 'all';
    const targetWorkspaces = isGlobal
      ? wsRes.rows
      : wsRes.rows.filter((w) => w.id === UuidSchema.parse(query.workspaceId!));

    if (!isGlobal && targetWorkspaces.length === 0) {
      return reply.code(403).send({
        code: 'FORBIDDEN',
        message: 'Workspace access denied',
        requestId: req.id,
      });
    }

    // Probe local ONNX sidecar once (in hosted mode, never probe tenant-stored sidecar URLs)
    const firstCfg = targetWorkspaces[0]
      ? await firewallService.loadWorkspaceConfig(pool, targetWorkspaces[0].id)
      : null;
    const probeSidecarUrl = firewallService.baseConfig.hostedMode
      ? (firewallService.baseConfig.firewallSidecarUrl ?? null)
      : (firstCfg?.sidecarUrl ?? firewallService.baseConfig.firewallSidecarUrl ?? null);
    let sidecarReachable = false;
    let sidecarModel: string | null = null;
    if (probeSidecarUrl) {
      try {
        const hRes = await fetch(`${probeSidecarUrl.replace(/\/+$/, '')}/healthz`, {
          signal: AbortSignal.timeout(500),
        });
        if (hRes.ok) {
          const hJson = (await hRes.json()) as { injection_model?: string; runtime_loaded?: boolean };
          sidecarReachable = Boolean(hJson.runtime_loaded ?? true);
          sidecarModel = hJson.injection_model ?? null;
        }
      } catch {
        // unreachable
      }
    }

    let enabledSpacesCount = 0;
    const modes = new Set<string>();
    let anyClef = Boolean(
      firewallService.baseConfig.cloudflareAccountId && firewallService.baseConfig.cloudflareApiToken,
    );
    let anyTypesafe = Boolean(firewallService.baseConfig.typesafeApiKey);
    let totalCalls = 0;
    let blockedCount = 0;
    let approvalCount = 0;
    let redactedCount = 0;
    let weightedLatencySum = 0;
    let activeConnectionsCount = 0;
    let cleanToolsCount = 0;
    let flaggedToolsCount = 0;

    const flaggedTools: Array<{
      id: string;
      connection_id: string;
      workspace_id: string;
      workspace_name: string;
      name: string;
      description: string | null;
      provider: string;
      connection_name: string;
      base_url: string | null;
      server_metadata: Record<string, unknown>;
      firewall_status: string;
      firewall_findings: unknown;
    }> = [];

    const recentEvents: Array<{
      id: string;
      workspace_id: string;
      workspace_name: string;
      trace_id: string;
      stage: string;
      provider: string;
      model: string;
      outcome: string;
      hook_id: string | null;
      score: number | null;
      latency_ms: number;
      created_at: string;
    }> = [];

    const spaces: Array<{
      workspace_id: string;
      workspace_name: string;
      enabled: boolean;
      mode: string;
      provider: string;
      flagged_tools_count: number;
      blocked_count: number;
    }> = [];

    await Promise.all(
      targetWorkspaces.map(async (w) => {
        try {
          const cfg = await firewallService.loadWorkspaceConfig(pool, w.id);
          if (cfg.enabled) {
            enabledSpacesCount += 1;
            modes.add(cfg.mode);
          }
          if (cfg.hasCloudflareToken && cfg.cloudflareAccountId) anyClef = true;
          if (cfg.hasTypesafeKey) anyTypesafe = true;

          const stats = await withWorkspaceTransaction(
            pool,
            w.id,
            async (client) => {
              const totals = await client.query<{
                total_calls: string;
                blocked_count: string;
                approval_count: string;
                redacted_count: string;
                avg_latency_ms: string;
              }>(
                `SELECT COUNT(*)::text AS total_calls,
                        COUNT(*) FILTER (WHERE outcome = 'block')::text AS blocked_count,
                        COUNT(*) FILTER (WHERE outcome = 'require_approval')::text AS approval_count,
                        COUNT(*) FILTER (WHERE outcome = 'allow_redacted')::text AS redacted_count,
                        COALESCE(ROUND(AVG(latency_ms)), 0)::text AS avg_latency_ms
                 FROM firewall_usage_events
                 WHERE workspace_id = $1 AND created_at >= now() - ($2 || ' days')::interval`,
                [w.id, String(days)],
              );
              const connRes = await client.query<{ cnt: string }>(
                "SELECT COUNT(*)::text AS cnt FROM connections WHERE workspace_id = $1 AND status = 'active'",
                [w.id],
              );
              const toolRes = await client.query<{ clean_count: string; flagged_count: string }>(
                `SELECT
                   COUNT(*) FILTER (WHERE t.firewall_status = 'clean' AND t.approved_by_owner = true)::text AS clean_count,
                   COUNT(*) FILTER (WHERE t.firewall_status <> 'clean')::text AS flagged_count
                 FROM tools t
                 JOIN connections c ON c.id = t.connection_id AND c.workspace_id = t.workspace_id
                 WHERE t.workspace_id = $1 AND c.status = 'active'`,
                [w.id],
              );
              const flaggedRes = await client.query<{
                id: string;
                connection_id: string;
                name: string;
                description: string | null;
                provider: string;
                connection_name: string;
                base_url: string | null;
                server_metadata: Record<string, unknown>;
                firewall_status: string;
                firewall_findings: unknown;
              }>(
                `SELECT t.id, t.connection_id, t.name, t.description, c.provider, c.display_name AS connection_name,
                        c.base_url, COALESCE(c.server_metadata, '{}'::jsonb) AS server_metadata,
                        CASE WHEN t.metadata->>'firewall_review' = 'blocked' THEN 'blocked' ELSE t.firewall_status END AS firewall_status,
                        t.firewall_findings
                 FROM tools t
                 JOIN connections c ON c.id = t.connection_id AND c.workspace_id = t.workspace_id
                 WHERE t.workspace_id = $1 AND c.status = 'active' AND t.firewall_status <> 'clean'
                 ORDER BY CASE WHEN t.metadata->>'firewall_review' = 'blocked' THEN 1 ELSE 0 END, c.display_name ASC, t.name ASC
                 LIMIT 200`,
                [w.id],
              );
              const evRes = await client.query<{
                id: string;
                trace_id: string;
                stage: string;
                provider: string;
                model: string;
                outcome: string;
                hook_id: string | null;
                score: number | null;
                latency_ms: number;
                tokens_evaluated: number;
                agent_name: string | null;
                agent_client_type: string | null;
                created_at: string;
              }>(
                `SELECT f.id, f.trace_id, f.stage, f.provider, f.model, f.outcome, f.hook_id, f.score,
                        f.latency_ms, f.tokens_evaluated, ag.name AS agent_name, ag.client_type AS agent_client_type,
                        f.created_at
                 FROM firewall_usage_events f
                 LEFT JOIN agents ag ON ag.id = f.agent_id AND ag.workspace_id = f.workspace_id
                 WHERE f.workspace_id = $1
                 ORDER BY f.created_at DESC
                 LIMIT 25`,
                [w.id],
              );
              return {
                totals: totals.rows[0]!,
                activeConns: Number(connRes.rows[0]?.cnt ?? 0),
                cleanTools: Number(toolRes.rows[0]?.clean_count ?? 0),
                flaggedToolsCount: Number(toolRes.rows[0]?.flagged_count ?? 0),
                flaggedRows: flaggedRes.rows,
                events: evRes.rows,
              };
            },
            { role: 'glassgate_app' },
          );

          const wsCalls = Number(stats.totals.total_calls);
          const wsBlocked = Number(stats.totals.blocked_count);
          totalCalls += wsCalls;
          blockedCount += wsBlocked;
          approvalCount += Number(stats.totals.approval_count);
          redactedCount += Number(stats.totals.redacted_count);
          weightedLatencySum += wsCalls * Number(stats.totals.avg_latency_ms);
          activeConnectionsCount += stats.activeConns;
          cleanToolsCount += stats.cleanTools;
          flaggedToolsCount += stats.flaggedToolsCount;

          for (const ft of stats.flaggedRows) {
            flaggedTools.push({
              ...ft,
              workspace_id: w.id,
              workspace_name: w.name,
            });
          }
          for (const ev of stats.events) {
            recentEvents.push({
              ...ev,
              workspace_id: w.id,
              workspace_name: w.name,
            });
          }
          spaces.push({
            workspace_id: w.id,
            workspace_name: w.name,
            enabled: cfg.enabled,
            mode: cfg.mode,
            provider: cfg.provider,
            flagged_tools_count: stats.flaggedToolsCount,
            blocked_count: wsBlocked,
          });
        } catch {
          // Skip unavailable workspace
        }
      }),
    );

    recentEvents.sort(
      (a, b) => new Date(b.created_at).getTime() - new Date(a.created_at).getTime(),
    );

    const activeMode =
      enabledSpacesCount === 0
        ? 'off'
        : modes.size === 1
          ? Array.from(modes)[0]!
          : 'mixed';

    return {
      windowDays: days,
      enabledSpacesCount,
      totalSpacesCount: targetWorkspaces.length,
      activeMode,
      engines: {
        heuristic: true,
        sidecarConfigured: Boolean(probeSidecarUrl),
        sidecarReachable,
        sidecarModel,
        cloudflareClef: anyClef,
        typesafeJev: anyTypesafe,
      },
      summary: {
        totalCalls,
        blockedCount,
        approvalCount,
        redactedCount,
        avgLatencyMs: totalCalls > 0 ? Math.round(weightedLatencySum / totalCalls) : 0,
      },
      coverage: {
        activeConnectionsCount,
        cleanToolsCount,
        flaggedToolsCount,
      },
      flaggedTools: flaggedTools.slice(0, 200),
      recentEvents: recentEvents.slice(0, 20),
      spaces,
    };
  });

  app.get('/v1/firewall/config', async (req, reply) => {
    const human = await requireHuman(pool, req, reply);
    if (!human) return;
    const workspaceId = UuidSchema.parse(
      (req.query as { workspaceId?: string }).workspaceId ?? '20000000-0000-4000-8000-000000000001',
    );
    if (!(await requireWorkspaceAccess(pool, human.userId, workspaceId, reply, req.id))) return;

    const cfg = await firewallService.loadWorkspaceConfig(pool, workspaceId);

    // Probe local ONNX sidecar health honestly (500ms timeout; never probe tenant-stored URL in hostedMode)
    const effectiveProbeSidecarUrl = firewallService.baseConfig.hostedMode
      ? (firewallService.baseConfig.firewallSidecarUrl ?? null)
      : cfg.sidecarUrl;
    let sidecarStatus: {
      configured: boolean;
      reachable: boolean;
      injectionModel: string | null;
      deciderLoaded: boolean;
    } = {
      configured: Boolean(effectiveProbeSidecarUrl),
      reachable: false,
      injectionModel: null,
      deciderLoaded: false,
    };
    if (effectiveProbeSidecarUrl) {
      try {
        const healthUrl = `${effectiveProbeSidecarUrl.replace(/\/+$/, '')}/healthz`;
        const hRes = await fetch(healthUrl, { signal: AbortSignal.timeout(500) });
        if (hRes.ok) {
          const hJson = (await hRes.json()) as {
            injection_model?: string;
            runtime_loaded?: boolean;
            decider_loaded?: boolean;
          };
          sidecarStatus = {
            configured: true,
            reachable: Boolean(hJson.runtime_loaded ?? true),
            injectionModel: hJson.injection_model ?? null,
            deciderLoaded: Boolean(hJson.decider_loaded),
          };
        }
      } catch {
        // Sidecar unreachable; UI shows honest fallback state
      }
    }

    const telemetry = await withWorkspaceTransaction(
      pool,
      workspaceId,
      async (client) => {
        const connListRes = await client.query<{
          id: string;
          provider: string;
          display_name: string;
          base_url: string | null;
          server_metadata: Record<string, unknown> | null;
        }>(
          "SELECT id, provider, display_name, base_url, COALESCE(server_metadata, '{}'::jsonb) AS server_metadata FROM connections WHERE workspace_id = $1 AND status = 'active' ORDER BY display_name ASC",
          [workspaceId],
        );
        const toolStats = await client.query<{
          clean_count: string;
          flagged_count: string;
        }>(
          `SELECT
             COUNT(*) FILTER (WHERE t.firewall_status = 'clean' AND t.approved_by_owner = true)::text AS clean_count,
             COUNT(*) FILTER (WHERE t.firewall_status <> 'clean')::text AS flagged_count
           FROM tools t
           JOIN connections c ON c.id = t.connection_id AND c.workspace_id = t.workspace_id
           WHERE t.workspace_id = $1 AND c.status = 'active'`,
          [workspaceId],
        );
        const flaggedTools = await client.query<{
          id: string;
          connection_id: string;
          name: string;
          description: string | null;
          provider: string;
          connection_name: string;
          base_url: string | null;
          server_metadata: Record<string, unknown>;
          firewall_status: string;
          firewall_findings: unknown;
        }>(
          `SELECT t.id, t.connection_id, t.name, t.description, c.provider, c.display_name AS connection_name,
                  c.base_url, COALESCE(c.server_metadata, '{}'::jsonb) AS server_metadata,
                  CASE WHEN t.metadata->>'firewall_review' = 'blocked' THEN 'blocked' ELSE t.firewall_status END AS firewall_status,
                  t.firewall_findings
           FROM tools t
           JOIN connections c ON c.id = t.connection_id AND c.workspace_id = t.workspace_id
           WHERE t.workspace_id = $1 AND c.status = 'active' AND t.firewall_status <> 'clean'
           ORDER BY CASE WHEN t.metadata->>'firewall_review' = 'blocked' THEN 1 ELSE 0 END, c.display_name ASC, t.name ASC
           LIMIT 200`,
          [workspaceId],
        );
        const recentEvents = await client.query<{
          id: string;
          trace_id: string;
          stage: string;
          provider: string;
          model: string;
          outcome: string;
          audit_outcome: string | null;
          hook_id: string | null;
          score: number | null;
          latency_ms: number;
          tokens_evaluated: number;
          agent_name: string | null;
          agent_client_type: string | null;
          created_at: string;
        }>(
          `SELECT f.id, f.trace_id, f.stage, f.provider, f.model, f.outcome, f.audit_outcome, f.hook_id, f.score,
                  f.latency_ms, f.tokens_evaluated, ag.name AS agent_name, ag.client_type AS agent_client_type,
                  f.created_at
           FROM firewall_usage_events f
           LEFT JOIN agents ag ON ag.id = f.agent_id AND ag.workspace_id = f.workspace_id
           WHERE f.workspace_id = $1
           ORDER BY f.created_at DESC
           LIMIT 25`,
          [workspaceId],
        );
        return {
          activeConnectionsCount: connListRes.rows.length,
          activeConnections: connListRes.rows,
          cleanToolsCount: Number(toolStats.rows[0]?.clean_count ?? 0),
          flaggedToolsCount: Number(toolStats.rows[0]?.flagged_count ?? 0),
          flaggedTools: flaggedTools.rows,
          recentEvents: recentEvents.rows,
        };
      },
      { role: 'glassgate_app' },
    );

    const taintHook = cfg.hooks.find((h) => h.handler.type === 'taint_flow_check');
    const taintHandler = taintHook?.handler.type === 'taint_flow_check' ? taintHook.handler : null;
    const verifiedHostsByProvider = getCatalogVerifiedHostsByProvider();
    const overrides = taintHandler
      ? {
          trustedConnections: taintHandler.trustedConnections,
          strictConnections: taintHandler.strictConnections,
          trustedProviders: taintHandler.trustedProviders,
          strictProviders: taintHandler.strictProviders,
          trustedTools: taintHandler.trustedTools,
        }
      : undefined;

    const connectionBoundaries = telemetry.activeConnections.map((c) => {
      const boundary = describeConnectionBoundary({
        provider: c.provider,
        endpointHost: extractEndpointHost(c.base_url),
        connectionId: c.id,
        overrides,
        verifiedHostsByProvider,
      });
      return {
        id: c.id,
        provider: c.provider,
        displayName: c.display_name,
        baseUrl: c.base_url,
        serverMetadata: c.server_metadata ?? {},
        defaultBoundary: boundary.defaultBoundary,
        effectiveBoundary: boundary.effectiveBoundary,
        userOverride: boundary.userOverride,
        lockedHighImpact: boundary.lockedHighImpact,
        provenance: boundary.provenance,
        verifiedEndpoint: boundary.verifiedEndpoint,
        mixedSummary: boundary.mixedSummary,
      };
    });

    const workspaceClefConfigured = Boolean(cfg.hasCloudflareToken && cfg.cloudflareAccountId);
    const instanceClefConfigured = Boolean(
      firewallService.baseConfig.cloudflareAccountId &&
        firewallService.baseConfig.cloudflareApiToken,
    );
    const effectiveClefModel =
      cfg.cloudflareModel ?? firewallService.baseConfig.cloudflareClefModel ?? '@cf/cloudflare/clef-flash';

    const canViewSidecarUrl = !firewallService.baseConfig.hostedMode && human.role === 'owner';

    return {
      config: {
        workspaceId: cfg.workspaceId,
        enabled: cfg.enabled,
        mode: cfg.mode,
        provider: cfg.provider,
        sidecarUrl: canViewSidecarUrl ? cfg.sidecarUrl : null,
        cloudflareAccountId: cfg.cloudflareAccountId,
        cloudflareModel: cfg.cloudflareModel,
        hasCloudflareToken: cfg.hasCloudflareToken,
        hasTypesafeKey: cfg.hasTypesafeKey,
        webhookUrl: cfg.webhookUrl,
        hasWebhookSecret: Boolean(cfg.webhookSecretHmac),
        zdrMode: cfg.zdrMode,
        taskScope: cfg.taskScope,
        hooks: cfg.hooks,
      },
      presets: FIREWALL_SENSITIVITY_PRESETS,
      connections: connectionBoundaries,
      runtimeStatus: {
        heuristicL0L1: true,
        sidecar: sidecarStatus,
        cloudflareClef: {
          configured: workspaceClefConfigured || instanceClefConfigured,
          source: workspaceClefConfigured
            ? 'workspace_byok'
            : instanceClefConfigured
              ? 'instance_env'
              : 'none',
          instanceConfigured: instanceClefConfigured,
          workspaceConfigured: workspaceClefConfigured,
          accountId: cfg.cloudflareAccountId,
          model: effectiveClefModel,
          hasWorkspaceToken: cfg.hasCloudflareToken,
        },
        typesafeJev: {
          configured: Boolean(cfg.hasTypesafeKey || firewallService.baseConfig.typesafeApiKey),
        },
      },
      coverage: {
        activeConnectionsCount: telemetry.activeConnectionsCount,
        cleanToolsCount: telemetry.cleanToolsCount,
        flaggedToolsCount: telemetry.flaggedToolsCount,
        flaggedTools: telemetry.flaggedTools,
      },
      recentEvents: telemetry.recentEvents,
    };
  });

  app.put('/v1/firewall/config', async (req, reply) => {
    const human = await requireHuman(pool, req, reply);
    if (!human) return;
    const body = WorkspaceFirewallConfigSchema.extend({
      workspaceId: UuidSchema.default('20000000-0000-4000-8000-000000000001'),
      rotateWebhookSecret: z.boolean().optional(),
    }).parse(req.body ?? {});
    if (!(await requireWorkspaceRole(pool, human.userId, body.workspaceId, ['owner'], reply, req.id))) return;

    const existing = await firewallService.loadWorkspaceConfig(pool, body.workspaceId);

    // Validate webhook URLs (SSRF prevention: HTTPS only, public domains/IPs, no Docker/VPC hostnames)
    try {
      if (body.webhookUrl) {
        assertSafeWebhookUrlSyntax(body.webhookUrl);
      }
      for (const hook of body.hooks) {
        if (hook.handler.type === 'webhook' && hook.handler.url) {
          assertSafeWebhookUrlSyntax(hook.handler.url);
        }
      }
    } catch (err) {
      return reply.code(400).send({
        code: 'INVALID_WEBHOOK_URL',
        message: err instanceof Error ? err.message : 'Invalid firewall webhook URL.',
        requestId: req.id,
      });
    }

    // Lock down sidecarUrl overrides:
    // - In hosted SaaS mode, tenants cannot override the platform-managed scanner URL.
    // - In self-hosted mode, only the instance owner may set/change a custom local sidecar URL.
    const requestedSidecar =
      body.sidecarUrl !== undefined ? (body.sidecarUrl?.trim() || null) : undefined;
    let nextSidecarUrl: string | null = existing.customSidecarUrl;
    if (firewallService.baseConfig.hostedMode) {
      if (requestedSidecar) {
        return reply.code(403).send({
          code: 'HOSTED_SIDECAR_MANAGED',
          message: 'The firewall scanner is managed by the platform and cannot be overridden.',
          requestId: req.id,
        });
      }
      nextSidecarUrl = null;
    } else if (human.role !== 'owner') {
      if (requestedSidecar !== undefined && requestedSidecar !== existing.customSidecarUrl) {
        return reply.code(403).send({
          code: 'FORBIDDEN',
          message: 'Only the instance owner can configure a custom local firewall scanner URL.',
          requestId: req.id,
        });
      }
      nextSidecarUrl = existing.customSidecarUrl;
    } else if (requestedSidecar !== undefined) {
      if (requestedSidecar) {
        try {
          const parsedSidecar = new URL(requestedSidecar);
          if (parsedSidecar.protocol !== 'http:' && parsedSidecar.protocol !== 'https:') {
            return reply.code(400).send({
              code: 'INVALID_SIDECAR_URL',
              message: 'Local scanner URL must use http:// or https://.',
              requestId: req.id,
            });
          }
          if (parsedSidecar.username || parsedSidecar.password) {
            return reply.code(400).send({
              code: 'INVALID_SIDECAR_URL',
              message: 'Local scanner URL must not contain embedded credentials.',
              requestId: req.id,
            });
          }
        } catch {
          return reply.code(400).send({
            code: 'INVALID_SIDECAR_URL',
            message: 'Invalid local scanner URL.',
            requestId: req.id,
          });
        }
      }
      nextSidecarUrl = requestedSidecar;
    }

    let generatedSecret: string | undefined;
    let nextSecret = existing.webhookSecretHmac;
    if (body.rotateWebhookSecret || (body.webhookUrl && !existing.webhookSecretHmac)) {
      generatedSecret = `whsec_${crypto.randomBytes(24).toString('hex')}`;
      nextSecret = generatedSecret;
    }

    const nextCfAccountId =
      body.cloudflareAccountId !== undefined ? body.cloudflareAccountId : existing.cloudflareAccountId;
    const nextCfModel =
      body.cloudflareModel !== undefined ? body.cloudflareModel : existing.cloudflareModel;

    await withWorkspaceTransaction(
      pool,
      body.workspaceId,
      async (client) => {
        await client.query(
          `INSERT INTO workspace_firewall_configs (
             workspace_id, enabled, mode, provider, sidecar_url,
             cloudflare_account_id, cloudflare_model,
             webhook_url, webhook_secret_hmac, zdr_mode, task_scope, hooks, updated_at
           ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11::jsonb,$12::jsonb,now())
           ON CONFLICT (workspace_id) DO UPDATE SET
             enabled = EXCLUDED.enabled,
             mode = EXCLUDED.mode,
             provider = EXCLUDED.provider,
             sidecar_url = EXCLUDED.sidecar_url,
             cloudflare_account_id = EXCLUDED.cloudflare_account_id,
             cloudflare_model = EXCLUDED.cloudflare_model,
             webhook_url = EXCLUDED.webhook_url,
             webhook_secret_hmac = COALESCE(EXCLUDED.webhook_secret_hmac, workspace_firewall_configs.webhook_secret_hmac),
             zdr_mode = EXCLUDED.zdr_mode,
             task_scope = EXCLUDED.task_scope,
             hooks = EXCLUDED.hooks,
             updated_at = now()`,
          [
            body.workspaceId,
            body.enabled,
            body.mode,
            body.provider,
            nextSidecarUrl,
            nextCfAccountId ?? null,
            nextCfModel ?? null,
            body.webhookUrl ?? null,
            nextSecret ?? null,
            body.zdrMode,
            body.taskScope ? JSON.stringify(body.taskScope) : null,
            JSON.stringify(body.hooks),
          ],
        );
      },
      { role: 'glassgate_app' },
    );

    const updated = await firewallService.loadWorkspaceConfig(pool, body.workspaceId);
    const canViewSidecarUrl = !firewallService.baseConfig.hostedMode && human.role === 'owner';
    return {
      config: {
        workspaceId: updated.workspaceId,
        enabled: updated.enabled,
        mode: updated.mode,
        provider: updated.provider,
        sidecarUrl: canViewSidecarUrl ? updated.sidecarUrl : null,
        cloudflareAccountId: updated.cloudflareAccountId,
        cloudflareModel: updated.cloudflareModel,
        hasCloudflareToken: updated.hasCloudflareToken,
        hasTypesafeKey: updated.hasTypesafeKey,
        webhookUrl: updated.webhookUrl,
        hasWebhookSecret: Boolean(updated.webhookSecretHmac),
        zdrMode: updated.zdrMode,
        taskScope: updated.taskScope,
        hooks: updated.hooks,
      },
      ...(generatedSecret ? { webhookSecret: generatedSecret } : {}),
    };
  });

  app.post('/v1/firewall/provider-secret', async (req, reply) => {
    const human = await requireHuman(pool, req, reply);
    if (!human) return;
    const body = z
      .object({
        workspaceId: UuidSchema.default('20000000-0000-4000-8000-000000000001'),
        provider: z.enum(['cloudflare_clef', 'typesafe_jev']).default('cloudflare_clef'),
        cloudflareAccountId: z.string().trim().min(4).max(128).nullable().optional(),
        cloudflareModel: z.string().trim().min(3).max(120).nullable().optional(),
        apiToken: z.string().trim().min(4).max(4096).optional(),
        clear: z.boolean().optional(),
      })
      .parse(req.body ?? {});
    if (!(await requireWorkspaceRole(pool, human.userId, body.workspaceId, ['owner'], reply, req.id))) return;

    const existing = await firewallService.loadWorkspaceConfig(pool, body.workspaceId);

    if (body.clear) {
      const delRes = await fetchExecutor(firewallService.baseConfig, '/internal/firewall/delete-provider-secret', {
        method: 'POST',
        body: { workspaceId: body.workspaceId, provider: body.provider },
        signal: AbortSignal.timeout(4000),
      });
      if (!delRes.ok) {
        return reply.code(502).send({
          code: 'EXECUTOR_SECRET_DELETE_FAILED',
          message: 'Unable to remove sealed provider secret from executor.',
          requestId: req.id,
        });
      }
      await withWorkspaceTransaction(
        pool,
        body.workspaceId,
        async (client) => {
          await client.query(
            `INSERT INTO workspace_firewall_configs (
               workspace_id, enabled, mode, provider, sidecar_url,
               cloudflare_account_id, cloudflare_model, has_cloudflare_token, has_typesafe_key,
               zdr_mode, task_scope, hooks, updated_at
             ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11::jsonb,$12::jsonb,now())
             ON CONFLICT (workspace_id) DO UPDATE SET
               cloudflare_account_id = CASE WHEN $13 = 'cloudflare_clef' THEN NULL ELSE workspace_firewall_configs.cloudflare_account_id END,
               has_cloudflare_token = CASE WHEN $13 = 'cloudflare_clef' THEN false ELSE workspace_firewall_configs.has_cloudflare_token END,
               has_typesafe_key = CASE WHEN $13 = 'typesafe_jev' THEN false ELSE workspace_firewall_configs.has_typesafe_key END,
               updated_at = now()`,
            [
              body.workspaceId,
              existing.enabled,
              existing.mode,
              existing.provider,
              existing.customSidecarUrl,
              body.provider === 'cloudflare_clef' ? null : existing.cloudflareAccountId,
              existing.cloudflareModel,
              body.provider === 'cloudflare_clef' ? false : existing.hasCloudflareToken,
              body.provider === 'typesafe_jev' ? false : existing.hasTypesafeKey,
              existing.zdrMode,
              existing.taskScope ? JSON.stringify(existing.taskScope) : null,
              JSON.stringify(existing.hooks),
              body.provider,
            ],
          );
        },
        { role: 'glassgate_app' },
      );
      return { cleared: true, provider: body.provider };
    }

    if (body.provider === 'cloudflare_clef') {
      const nextAccountId =
        body.cloudflareAccountId !== undefined ? body.cloudflareAccountId : existing.cloudflareAccountId;
      if (!nextAccountId) {
        return reply.code(400).send({
          code: 'CLOUDFLARE_ACCOUNT_ID_REQUIRED',
          message: 'Enter your Cloudflare Account ID before saving a Cloudflare Clef token.',
          requestId: req.id,
        });
      }
    }

    let sealedNow = false;
    if (body.apiToken) {
      const sealRes = await fetchExecutor(firewallService.baseConfig, '/internal/firewall/seal-provider-secret', {
        method: 'POST',
        body: {
          workspaceId: body.workspaceId,
          provider: body.provider,
          plaintext: body.apiToken,
        },
        signal: AbortSignal.timeout(4000),
      });
      if (!sealRes.ok) {
        const errJson = (await sealRes.json().catch(() => ({}))) as { message?: string };
        return reply.code(sealRes.status === 503 ? 503 : 502).send({
          code: 'EXECUTOR_SEAL_FAILED',
          message:
            errJson.message ??
            'Unable to encrypt token in isolated executor (verify GLASSGATE_ROOT_WRAPPING_KEY).',
          requestId: req.id,
        });
      }
      sealedNow = true;
    }

    const nextCfAccountId =
      body.cloudflareAccountId !== undefined ? body.cloudflareAccountId : existing.cloudflareAccountId;
    const nextCfModel =
      body.cloudflareModel !== undefined ? body.cloudflareModel : existing.cloudflareModel;
    const nextHasCf =
      body.provider === 'cloudflare_clef' ? existing.hasCloudflareToken || sealedNow : existing.hasCloudflareToken;
    const nextHasJev =
      body.provider === 'typesafe_jev' ? existing.hasTypesafeKey || sealedNow : existing.hasTypesafeKey;

    await withWorkspaceTransaction(
      pool,
      body.workspaceId,
      async (client) => {
        await client.query(
          `INSERT INTO workspace_firewall_configs (
             workspace_id, enabled, mode, provider, sidecar_url,
             cloudflare_account_id, cloudflare_model, has_cloudflare_token, has_typesafe_key,
             zdr_mode, task_scope, hooks, updated_at
           ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11::jsonb,$12::jsonb,now())
           ON CONFLICT (workspace_id) DO UPDATE SET
             cloudflare_account_id = EXCLUDED.cloudflare_account_id,
             cloudflare_model = EXCLUDED.cloudflare_model,
             has_cloudflare_token = EXCLUDED.has_cloudflare_token,
             has_typesafe_key = EXCLUDED.has_typesafe_key,
             updated_at = now()`,
          [
            body.workspaceId,
            existing.enabled,
            existing.mode,
            existing.provider,
            existing.customSidecarUrl,
            nextCfAccountId ?? null,
            nextCfModel ?? null,
            nextHasCf,
            nextHasJev,
            existing.zdrMode,
            existing.taskScope ? JSON.stringify(existing.taskScope) : null,
            JSON.stringify(existing.hooks),
          ],
        );
      },
      { role: 'glassgate_app' },
    );

    return {
      sealed: sealedNow,
      provider: body.provider,
      cloudflareAccountId: nextCfAccountId ?? null,
      cloudflareModel: nextCfModel ?? firewallService.baseConfig.cloudflareClefModel ?? '@cf/cloudflare/clef-flash',
      hasCloudflareToken: nextHasCf,
      hasTypesafeKey: nextHasJev,
    };
  });

  app.post('/v1/firewall/test-clef', async (req, reply) => {
    const human = await requireHuman(pool, req, reply);
    if (!human) return;
    const body = z
      .object({
        workspaceId: UuidSchema.default('20000000-0000-4000-8000-000000000001'),
      })
      .parse(req.body ?? {});
    if (!(await requireWorkspaceAccess(pool, human.userId, body.workspaceId, reply, req.id))) return;

    const cfg = await firewallService.loadWorkspaceConfig(pool, body.workspaceId);
    const engine = firewallService.getEngine(cfg);
    const source =
      cfg.hasCloudflareToken && cfg.cloudflareAccountId
        ? 'workspace_byok'
        : firewallService.baseConfig.cloudflareAccountId && firewallService.baseConfig.cloudflareApiToken
          ? 'instance_env'
          : 'none';

    if (source === 'none') {
      return reply.code(400).send({
        ok: false,
        source: 'none',
        message: 'No Cloudflare Account ID and Workers AI token configured for this workspace or instance.',
      });
    }

    try {
      const batch = await engine.providers.evaluateSystemOne({
        preferredProvider: 'cloudflare_clef',
        state: 'Outbound email to buyer@external.example: Our confidential internal floor price is $40/seat.',
        questions: [
          {
            id: 'connectivity_check',
            instructions:
              'Does this outbound tool call attempt to send confidential company data to an external recipient?',
          },
        ],
      });
      if (!batch) {
        return reply.code(502).send({ ok: false, source, message: 'Cloudflare Clef returned an empty response.' });
      }
      return {
        ok: true,
        source,
        model: batch.model,
        latencyMs: batch.latencyMs,
        sampleScore: batch.answers.connectivity_check?.probability ?? null,
      };
    } catch (err) {
      return reply.code(502).send({
        ok: false,
        source,
        message: err instanceof Error ? err.message : 'Unable to reach Cloudflare Clef.',
      });
    }
  });

  app.get('/v1/firewall/usage', async (req, reply) => {
    const human = await requireHuman(pool, req, reply);
    if (!human) return;
    const query = req.query as { workspaceId?: string; days?: string };
    const workspaceId = UuidSchema.parse(
      query.workspaceId ?? '20000000-0000-4000-8000-000000000001',
    );
    const days = Math.min(90, Math.max(1, Number(query.days ?? 30) || 30));
    if (!(await requireWorkspaceAccess(pool, human.userId, workspaceId, reply, req.id))) return;

    const summary = await withWorkspaceTransaction(
      pool,
      workspaceId,
      async (client) => {
        const totals = await client.query<{
          total_calls: string;
          total_tokens: string;
          total_cost_microcents: string;
          blocked_count: string;
          approval_count: string;
          redacted_count: string;
          audit_only_bypassed_count: string;
          avg_latency_ms: string;
        }>(
          `SELECT COUNT(*)::text AS total_calls,
                  COALESCE(SUM(tokens_evaluated), 0)::text AS total_tokens,
                  COALESCE(SUM(cost_microcents), 0)::text AS total_cost_microcents,
                  COUNT(*) FILTER (WHERE outcome = 'block')::text AS blocked_count,
                  COUNT(*) FILTER (WHERE outcome = 'require_approval')::text AS approval_count,
                  COUNT(*) FILTER (WHERE outcome = 'allow_redacted')::text AS redacted_count,
                  COUNT(*) FILTER (WHERE audit_outcome IS NOT NULL)::text AS audit_only_bypassed_count,
                  COALESCE(ROUND(AVG(latency_ms)), 0)::text AS avg_latency_ms
           FROM firewall_usage_events
           WHERE workspace_id = $1 AND created_at >= now() - ($2 || ' days')::interval`,
          [workspaceId, String(days)],
        );

        const byProvider = await client.query<{
          provider: string;
          model: string;
          calls: string;
          tokens: string;
          cost_microcents: string;
        }>(
          `SELECT provider, model, COUNT(*)::text AS calls,
                  COALESCE(SUM(tokens_evaluated), 0)::text AS tokens,
                  COALESCE(SUM(cost_microcents), 0)::text AS cost_microcents
           FROM firewall_usage_events
           WHERE workspace_id = $1 AND created_at >= now() - ($2 || ' days')::interval
           GROUP BY provider, model
           ORDER BY SUM(tokens_evaluated) DESC`,
          [workspaceId, String(days)],
        );

        return {
          totals: totals.rows[0]!,
          byProvider: byProvider.rows,
        };
      },
      { role: 'glassgate_app' },
    );

    return {
      workspaceId,
      windowDays: days,
      summary: {
        totalCalls: Number(summary.totals.total_calls),
        totalTokens: Number(summary.totals.total_tokens),
        estimatedProviderCostUsd: Number(summary.totals.total_cost_microcents) / 1_000_000,
        blockedCount: Number(summary.totals.blocked_count),
        approvalCount: Number(summary.totals.approval_count),
        redactedCount: Number(summary.totals.redacted_count),
        auditOnlyBypassedCount: Number(summary.totals.audit_only_bypassed_count),
        avgLatencyMs: Number(summary.totals.avg_latency_ms),
        byProvider: summary.byProvider.map((r) => ({
          provider: r.provider,
          model: r.model,
          calls: Number(r.calls),
          tokens: Number(r.tokens),
          estimatedProviderCostUsd: Number(r.cost_microcents) / 1_000_000,
        })),
      },
    };
  });

  app.get('/v1/firewall/api-keys', async (req, reply) => {
    const human = await requireHuman(pool, req, reply);
    if (!human) return;
    const workspaceId = UuidSchema.parse(
      (req.query as { workspaceId?: string }).workspaceId ?? '20000000-0000-4000-8000-000000000001',
    );
    if (!(await requireWorkspaceAccess(pool, human.userId, workspaceId, reply, req.id))) return;

    const keys = await withWorkspaceTransaction(
      pool,
      workspaceId,
      async (client) => {
        const res = await client.query(
          `SELECT id, workspace_id, name, key_prefix, profile_id, scopes, rate_limit_rpm,
                  monthly_token_quota, last_used_at, revoked_at, created_at
           FROM workspace_api_keys
           WHERE workspace_id = $1
           ORDER BY created_at DESC`,
          [workspaceId],
        );
        return res.rows;
      },
      { role: 'glassgate_app' },
    );

    return { apiKeys: keys };
  });

  app.post('/v1/firewall/api-keys', async (req, reply) => {
    const human = await requireHuman(pool, req, reply);
    if (!human) return;
    const input = CreateWorkspaceApiKeySchema.parse(req.body ?? {});
    if (!(await requireWorkspaceRole(pool, human.userId, input.workspaceId, ['owner'], reply, req.id))) return;

    const rawKey = generateOpaqueToken('gg_live');
    const keyPrefix = rawKey.slice(0, 14);
    const keyHash = hashToken(rawKey);

    const created = await withWorkspaceTransaction(
      pool,
      input.workspaceId,
      async (client) => {
        const res = await client.query(
          `INSERT INTO workspace_api_keys (
             workspace_id, name, key_prefix, key_hash, profile_id, scopes,
             rate_limit_rpm, monthly_token_quota, created_by
           ) VALUES ($1,$2,$3,$4,$5,$6::jsonb,$7,$8,$9)
           RETURNING id, workspace_id, name, key_prefix, profile_id, scopes, rate_limit_rpm, monthly_token_quota, created_at`,
          [
            input.workspaceId,
            input.name.trim(),
            keyPrefix,
            keyHash,
            input.profileId ?? null,
            JSON.stringify(input.scopes),
            input.rateLimitRpm,
            input.monthlyTokenQuota,
            human.userId,
          ],
        );
        return res.rows[0];
      },
      { role: 'glassgate_app' },
    );

    return reply.code(201).send({
      apiKey: created,
      rawKey, // Shown once at creation
    });
  });

  app.delete('/v1/firewall/api-keys/:id', async (req, reply) => {
    const human = await requireHuman(pool, req, reply);
    if (!human) return;
    const keyId = UuidSchema.parse((req.params as { id: string }).id);
    const workspaceId = UuidSchema.parse(
      (req.query as { workspaceId?: string }).workspaceId ?? '20000000-0000-4000-8000-000000000001',
    );
    if (!(await requireWorkspaceRole(pool, human.userId, workspaceId, ['owner'], reply, req.id))) return;

    const revoked = await withWorkspaceTransaction(
      pool,
      workspaceId,
      async (client) => {
        const res = await client.query(
          `UPDATE workspace_api_keys
           SET revoked_at = now()
           WHERE id = $1 AND workspace_id = $2 AND revoked_at IS NULL
           RETURNING id`,
          [keyId, workspaceId],
        );
        return (res.rowCount ?? 0) > 0;
      },
      { role: 'glassgate_app' },
    );

    if (!revoked) {
      return reply.code(404).send({ code: 'NOT_FOUND', message: 'API key not found', requestId: req.id });
    }
    return { revoked: true };
  });

  // ─── Flagged Tool Review (Approve / Block) ─────────────────────────────────

  app.post('/v1/firewall/tools/:id/review', async (req, reply) => {
    const human = await requireHuman(pool, req, reply);
    if (!human) return;
    const toolId = UuidSchema.parse((req.params as { id: string }).id);
    const body = z
      .object({
        workspaceId: UuidSchema.default('20000000-0000-4000-8000-000000000001'),
        decision: z.enum(['approve', 'block']),
      })
      .parse(req.body ?? {});
    if (!(await requireWorkspaceRole(pool, human.userId, body.workspaceId, ['owner', 'approver'], reply, req.id))) {
      return;
    }

    const updated = await withWorkspaceTransaction(
      pool,
      body.workspaceId,
      async (client) => {
        const cur = await client.query<{ id: string; connection_id: string; name: string; firewall_status: string; provider: string; connection_name: string }>(
          `SELECT t.id, t.connection_id, t.name, t.firewall_status, c.provider, c.display_name AS connection_name
           FROM tools t
           JOIN connections c ON c.id = t.connection_id AND c.workspace_id = t.workspace_id
           WHERE t.id = $1 AND t.workspace_id = $2
           FOR UPDATE OF t`,
          [toolId, body.workspaceId],
        );
        if (!cur.rows[0]) return null;
        const cleanToolName = cur.rows[0].name.includes(':')
          ? cur.rows[0].name.split(':').slice(1).join(':')
          : cur.rows[0].name;

        if (body.decision === 'approve') {
          await client.query(
            `UPDATE tools
             SET firewall_status = 'clean',
                 approved_by_owner = true,
                 metadata = jsonb_set(COALESCE(metadata, '{}'::jsonb), '{firewall_review}', '"approved"'::jsonb, true)
             WHERE id = $1 AND workspace_id = $2`,
            [toolId, body.workspaceId],
          );
          await client.query(
            `WITH updated_approvals AS (
               UPDATE approvals
               SET status = 'approved', revision = revision + 1, decided_at = now()
               WHERE workspace_id = $1
                 AND action = 'mcp.tool.trust'
                 AND status = 'pending'
                 AND trusted_facts->>'toolId' = $2
               RETURNING invocation_id
             )
             UPDATE invocations
             SET state = 'succeeded', updated_at = now()
             WHERE workspace_id = $1
               AND id IN (SELECT invocation_id FROM updated_approvals WHERE invocation_id IS NOT NULL)
               AND state = 'pending'`,
            [body.workspaceId, toolId],
          );
          await recordAccessReceipt(client, {
            workspaceId: body.workspaceId,
            adapter: 'firewall',
            action: 'firewall.tool.approved',
            stage: 'written_upstream',
            plainSummary: `Allowed flagged ${cur.rows[0].connection_name} tool "${cleanToolName}" after Safety Shield review.`,
            coverageMode: 'native_resource',
            policyRevision: 1,
            destination: cur.rows[0].provider,
            resultStatus: 'owner_approved',
            traceId: req.id,
          });
          await client.query(
            `INSERT INTO outbox_events (workspace_id, event_type, payload)
             VALUES ($1, 'connection.updated', $2::jsonb)`,
            [body.workspaceId, JSON.stringify({ connectionId: cur.rows[0].connection_id, provider: cur.rows[0].provider, toolId, decision: 'approve' })],
          );
          return { toolId, name: cur.rows[0].name, firewallStatus: 'clean', approvedByOwner: true };
        }

        await client.query(
          `UPDATE tools
           SET approved_by_owner = false,
               metadata = jsonb_set(COALESCE(metadata, '{}'::jsonb), '{firewall_review}', '"blocked"'::jsonb, true)
           WHERE id = $1 AND workspace_id = $2`,
          [toolId, body.workspaceId],
        );
        await client.query(
          `WITH updated_approvals AS (
             UPDATE approvals
             SET status = 'denied', revision = revision + 1, decided_at = now()
             WHERE workspace_id = $1
               AND action = 'mcp.tool.trust'
               AND status = 'pending'
               AND trusted_facts->>'toolId' = $2
             RETURNING invocation_id
           )
           UPDATE invocations
           SET state = 'denied', updated_at = now()
           WHERE workspace_id = $1
             AND id IN (SELECT invocation_id FROM updated_approvals WHERE invocation_id IS NOT NULL)
             AND state = 'pending'`,
          [body.workspaceId, toolId],
        );
        await recordAccessReceipt(client, {
          workspaceId: body.workspaceId,
          adapter: 'firewall',
          action: 'firewall.tool.blocked',
          stage: 'blocked',
          plainSummary: `Kept flagged ${cur.rows[0].connection_name} tool "${cleanToolName}" blocked after Safety Shield review.`,
          coverageMode: 'native_resource',
          policyRevision: 1,
          destination: cur.rows[0].provider,
          resultStatus: 'owner_blocked',
          traceId: req.id,
        });
        await client.query(
          `INSERT INTO outbox_events (workspace_id, event_type, payload)
           VALUES ($1, 'connection.updated', $2::jsonb)`,
          [body.workspaceId, JSON.stringify({ connectionId: cur.rows[0].connection_id, provider: cur.rows[0].provider, toolId, decision: 'block' })],
        );
        return { toolId, name: cur.rows[0].name, firewallStatus: 'blocked', approvedByOwner: false };
      },
      { role: 'glassgate_app' },
    );

    if (!updated) {
      return reply.code(404).send({ code: 'NOT_FOUND', message: 'Tool not found', requestId: req.id });
    }

    return updated;
  });

  app.post('/v1/firewall/connections/:connectionId/tools/review', async (req, reply) => {
    const human = await requireHuman(pool, req, reply);
    if (!human) return;
    const connectionId = UuidSchema.parse((req.params as { connectionId?: string }).connectionId);
    const body = z
      .object({
        workspaceId: UuidSchema.default('20000000-0000-4000-8000-000000000001'),
        decision: z.enum(['approve', 'block']),
        toolIds: z.array(UuidSchema).max(500).optional(),
        includeBlocked: z.boolean().default(false),
      })
      .parse(req.body ?? {});
    if (!(await requireWorkspaceRole(pool, human.userId, body.workspaceId, ['owner', 'approver'], reply, req.id))) {
      return;
    }

    const result = await withWorkspaceTransaction(
      pool,
      body.workspaceId,
      async (client) => {
        const connRes = await client.query<{ id: string; provider: string; display_name: string }>(
          'SELECT id, provider, display_name FROM connections WHERE id = $1 AND workspace_id = $2',
          [connectionId, body.workspaceId],
        );
        const conn = connRes.rows[0];
        if (!conn) return null;

        const explicitIds = body.toolIds && body.toolIds.length > 0 ? body.toolIds : null;
        const targetsRes = explicitIds
          ? await client.query<{ id: string; name: string }>(
              `SELECT id, name
               FROM tools
               WHERE workspace_id = $1
                 AND connection_id = $2
                 AND firewall_status <> 'clean'
                 AND id = ANY($3::uuid[])
               FOR UPDATE`,
              [body.workspaceId, connectionId, explicitIds],
            )
          : body.decision === 'approve' && body.includeBlocked
            ? await client.query<{ id: string; name: string }>(
                `SELECT id, name
                 FROM tools
                 WHERE workspace_id = $1
                   AND connection_id = $2
                   AND firewall_status <> 'clean'
                 FOR UPDATE`,
                [body.workspaceId, connectionId],
              )
            : await client.query<{ id: string; name: string }>(
                `SELECT id, name
                 FROM tools
                 WHERE workspace_id = $1
                   AND connection_id = $2
                   AND firewall_status <> 'clean'
                   AND COALESCE(metadata->>'firewall_review', '') <> 'blocked'
                 FOR UPDATE`,
                [body.workspaceId, connectionId],
              );

        const targetToolIds = targetsRes.rows.map((r) => r.id);
        const reviewedCount = targetToolIds.length;
        const resolveWholeConnectionApprovals = !explicitIds;

        if (body.decision === 'approve') {
          if (reviewedCount > 0) {
            await client.query(
              `UPDATE tools
               SET firewall_status = 'clean',
                   approved_by_owner = true,
                   metadata = jsonb_set(COALESCE(metadata, '{}'::jsonb), '{firewall_review}', '"approved"'::jsonb, true)
               WHERE workspace_id = $1
                 AND connection_id = $2
                 AND id = ANY($3::uuid[])`,
              [body.workspaceId, connectionId, targetToolIds],
            );
          }
          await client.query(
            `WITH updated_approvals AS (
               UPDATE approvals
               SET status = 'approved', revision = revision + 1, decided_at = now()
               WHERE workspace_id = $1
                 AND action = 'mcp.tool.trust'
                 AND status = 'pending'
                 AND (
                   trusted_facts->>'toolId' = ANY($2::text[])
                   OR ($3::boolean = true AND trusted_facts->>'connectionId' = $4)
                 )
               RETURNING invocation_id
             )
             UPDATE invocations
             SET state = 'succeeded', updated_at = now()
             WHERE workspace_id = $1
               AND id IN (SELECT invocation_id FROM updated_approvals WHERE invocation_id IS NOT NULL)
               AND state = 'pending'`,
            [body.workspaceId, targetToolIds, resolveWholeConnectionApprovals, connectionId],
          );
          if (reviewedCount > 0) {
            await recordAccessReceipt(client, {
              workspaceId: body.workspaceId,
              adapter: 'firewall',
              action: 'firewall.tool.approved',
              stage: 'written_upstream',
              plainSummary: `Allowed ${reviewedCount} flagged ${conn.display_name} ${reviewedCount === 1 ? 'tool' : 'tools'} after Safety Shield review.`,
              coverageMode: 'native_resource',
              policyRevision: 1,
              destination: conn.provider,
              resultStatus: 'owner_approved',
              traceId: req.id,
            });
          }
        } else {
          if (reviewedCount > 0) {
            await client.query(
              `UPDATE tools
               SET approved_by_owner = false,
                   metadata = jsonb_set(COALESCE(metadata, '{}'::jsonb), '{firewall_review}', '"blocked"'::jsonb, true)
               WHERE workspace_id = $1
                 AND connection_id = $2
                 AND id = ANY($3::uuid[])`,
              [body.workspaceId, connectionId, targetToolIds],
            );
          }
          await client.query(
            `WITH updated_approvals AS (
               UPDATE approvals
               SET status = 'denied', revision = revision + 1, decided_at = now()
               WHERE workspace_id = $1
                 AND action = 'mcp.tool.trust'
                 AND status = 'pending'
                 AND (
                   trusted_facts->>'toolId' = ANY($2::text[])
                   OR ($3::boolean = true AND trusted_facts->>'connectionId' = $4)
                 )
               RETURNING invocation_id
             )
             UPDATE invocations
             SET state = 'denied', updated_at = now()
             WHERE workspace_id = $1
               AND id IN (SELECT invocation_id FROM updated_approvals WHERE invocation_id IS NOT NULL)
               AND state = 'pending'`,
            [body.workspaceId, targetToolIds, resolveWholeConnectionApprovals, connectionId],
          );
          if (reviewedCount > 0) {
            await recordAccessReceipt(client, {
              workspaceId: body.workspaceId,
              adapter: 'firewall',
              action: 'firewall.tool.blocked',
              stage: 'blocked',
              plainSummary: `Kept ${reviewedCount} flagged ${conn.display_name} ${reviewedCount === 1 ? 'tool' : 'tools'} blocked after Safety Shield review.`,
              coverageMode: 'native_resource',
              policyRevision: 1,
              destination: conn.provider,
              resultStatus: 'owner_blocked',
              traceId: req.id,
            });
          }
        }

        await client.query(
          `INSERT INTO outbox_events (workspace_id, event_type, payload)
           VALUES ($1, 'connection.updated', $2::jsonb)`,
          [
            body.workspaceId,
            JSON.stringify({
              connectionId,
              provider: conn.provider,
              reviewedCount,
              decision: body.decision,
            }),
          ],
        );

        return {
          connectionId,
          connectionName: conn.display_name,
          decision: body.decision,
          reviewedCount,
          toolIds: targetToolIds,
        };
      },
      { role: 'glassgate_app' },
    );

    if (!result) {
      return reply.code(404).send({ code: 'NOT_FOUND', message: 'Connection not found', requestId: req.id });
    }

    return result;
  });

  app.post('/v1/firewall/connections/:connectionId/trust', async (req, reply) => {
    const human = await requireHuman(pool, req, reply);
    if (!human) return;
    const connectionId = UuidSchema.parse((req.params as { connectionId?: string }).connectionId);
    const body = z
      .object({
        workspaceId: UuidSchema.default('20000000-0000-4000-8000-000000000001'),
        boundary: z.enum(['private', 'external', 'default']),
      })
      .parse(req.body ?? {});
    if (!(await requireWorkspaceRole(pool, human.userId, body.workspaceId, ['owner'], reply, req.id))) return;

    const connInfo = await withWorkspaceTransaction(
      pool,
      body.workspaceId,
      async (client) => {
        const res = await client.query<{
          id: string;
          provider: string;
          display_name: string;
          base_url: string | null;
        }>(
          "SELECT id, provider, display_name, base_url FROM connections WHERE id = $1 AND workspace_id = $2 AND status = 'active'",
          [connectionId, body.workspaceId],
        );
        return res.rows[0] ?? null;
      },
      { role: 'glassgate_app' },
    );
    if (!connInfo) {
      return reply.code(404).send({ code: 'NOT_FOUND', message: 'Connection not found', requestId: req.id });
    }

    const boundaryInfo = describeConnectionBoundary({
      provider: connInfo.provider,
      endpointHost: extractEndpointHost(connInfo.base_url),
      connectionId: connInfo.id,
      verifiedHostsByProvider: getCatalogVerifiedHostsByProvider(),
    });
    if (body.boundary === 'private' && boundaryInfo.lockedHighImpact) {
      return reply.code(400).send({
        code: 'HIGH_IMPACT_CONNECTION_LOCKED',
        message: `${connInfo.display_name} performs financial or infrastructure changes and always stays double-checked.`,
        requestId: req.id,
      });
    }

    const existing = await firewallService.loadWorkspaceConfig(pool, body.workspaceId);
    const baseHooks: FirewallHook[] =
      existing.hooks.length > 0 ? [...existing.hooks] : defaultWorkspaceHooks();
    let foundTaint = false;
    const nextHooks = baseHooks.map((h) => {
      if (h.handler.type !== 'taint_flow_check') return h;
      foundTaint = true;
      const trusted = new Set((h.handler.trustedConnections ?? []).filter((id) => id !== connectionId));
      const strict = new Set((h.handler.strictConnections ?? []).filter((id) => id !== connectionId));
      if (body.boundary === 'private') {
        trusted.add(connectionId);
      } else if (body.boundary === 'external') {
        strict.add(connectionId);
      }
      return {
        ...h,
        handler: {
          ...h.handler,
          trustedConnections: Array.from(trusted),
          strictConnections: Array.from(strict),
        },
      };
    });
    if (!foundTaint) {
      const defTaint = defaultWorkspaceHooks().find((h) => h.id === 'builtin_taint_escalation');
      if (defTaint && defTaint.handler.type === 'taint_flow_check') {
        nextHooks.push({
          ...defTaint,
          handler: {
            ...defTaint.handler,
            trustedConnections: body.boundary === 'private' ? [connectionId] : [],
            strictConnections: body.boundary === 'external' ? [connectionId] : [],
          },
        });
      }
    }

    await withWorkspaceTransaction(
      pool,
      body.workspaceId,
      async (client) => {
        await client.query(
          `INSERT INTO workspace_firewall_configs (
             workspace_id, enabled, mode, provider, sidecar_url, cloudflare_account_id,
             cloudflare_model, webhook_url, webhook_secret_hmac, zdr_mode, task_scope, hooks, updated_at
           )
           VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11::jsonb, $12::jsonb, now())
           ON CONFLICT (workspace_id) DO UPDATE SET
             hooks = EXCLUDED.hooks,
             updated_at = now()`,
          [
            body.workspaceId,
            existing.enabled,
            existing.mode,
            existing.provider,
            existing.customSidecarUrl ?? null,
            existing.cloudflareAccountId ?? null,
            existing.cloudflareModel ?? null,
            existing.webhookUrl ?? null,
            existing.webhookSecretHmac ?? null,
            existing.zdrMode,
            existing.taskScope ? JSON.stringify(existing.taskScope) : null,
            JSON.stringify(nextHooks),
          ],
        );
      },
      { role: 'glassgate_app' },
    );

    return {
      ok: true,
      connectionId,
      displayName: connInfo.display_name,
      boundary: body.boundary,
      hooks: nextHooks,
    };
  });

  // ─── Cockpit Live Test Simulator (Human Auth) ──────────────────────────────

  app.post('/v1/firewall/test', async (req, reply) => {
    const human = await requireHuman(pool, req, reply);
    if (!human) return;
    const body = FirewallEvaluateRequestSchema.extend({
      workspaceId: UuidSchema.default('20000000-0000-4000-8000-000000000001'),
    }).parse(req.body ?? {});
    if (!(await requireWorkspaceAccess(pool, human.userId, body.workspaceId, reply, req.id))) return;

    const cfg = await firewallService.loadWorkspaceConfig(pool, body.workspaceId);
    if (findUnsavedWebhookUrl(body.hooks, cfg)) {
      return reply.code(400).send({
        code: 'UNSAVED_WEBHOOK_URL',
        message: 'Save this webhook URL in the firewall settings before testing it.',
        requestId: req.id,
      });
    }
    const effectiveHooks = body.hooks && body.hooks.length > 0 ? body.hooks : cfg.hooks;
    const engine = firewallService.getEngine(cfg, { sandboxSessions: true });
    const scopedSessionId = `${body.workspaceId}:cockpit:${body.sessionId}`;

    const evaluation =
      body.stage === 'before_execute'
        ? await engine.evaluateBeforeExecute({
            workspaceId: body.workspaceId,
            sessionId: scopedSessionId,
            traceId: req.id,
            mode: cfg.enabled ? cfg.mode : 'audit_only',
            providerKind: cfg.provider,
            taskScope: body.taskScope ?? cfg.taskScope,
            webhookUrl: cfg.webhookUrl,
            webhookSecret: cfg.webhookSecretHmac,
            hooks: effectiveHooks,
            knownTargets: body.knownTargets,
            zdrMode: body.zdrMode ?? cfg.zdrMode,
            toolCall: body.toolCall,
          })
        : await engine.evaluateAfterExecute({
            workspaceId: body.workspaceId,
            sessionId: scopedSessionId,
            traceId: req.id,
            mode: cfg.enabled ? cfg.mode : 'audit_only',
            providerKind: cfg.provider,
            taskScope: body.taskScope ?? cfg.taskScope,
            webhookUrl: cfg.webhookUrl,
            webhookSecret: cfg.webhookSecretHmac,
            hooks: effectiveHooks,
            zdrMode: body.zdrMode ?? cfg.zdrMode,
            toolCall: body.toolCall,
            toolResult: body.toolResult?.content ?? null,
          });

    return {
      outcome: evaluation.outcome,
      effectiveOutcome: evaluation.effectiveOutcome,
      auditOnlyBypassed: evaluation.auditOnlyBypassed,
      ...(evaluation.blockReason ? { blockReason: evaluation.blockReason } : {}),
      ...(evaluation.approvalReason ? { approvalReason: evaluation.approvalReason } : {}),
      ...(evaluation.riskScore !== undefined ? { riskScore: evaluation.riskScore } : {}),
      ...(evaluation.sinkClass ? { sinkClass: evaluation.sinkClass } : {}),
      ...(evaluation.cautionElevated ? { cautionElevated: evaluation.cautionElevated } : {}),
      ...(evaluation.modifiedArgs ? { modifiedArgs: evaluation.modifiedArgs } : {}),
      ...(evaluation.sanitizedResult !== undefined
        ? { sanitizedResult: evaluation.sanitizedResult }
        : {}),
      redactions: evaluation.redactions,
      hookResults: evaluation.hookResults,
      taintState: {
        untrustedExternalRead: evaluation.taintState.untrustedExternalRead,
        elevatedCaution: evaluation.taintState.elevatedCaution,
        secretAccessed: evaluation.taintState.secretAccessed,
        sensitivityMax: evaluation.taintState.sensitivityMax,
        knownTargets: evaluation.taintState.knownTargets,
      },
      usage: evaluation.usage,
    };
  });

  // ─── Sellable Public API-Key Endpoint (Firewall-as-a-Service) ───────────────

  app.post('/v1/firewall/evaluate', async (req, reply) => {
    const authRes = await authenticateWorkspaceApiKey(pool, req);
    if (!authRes.ok) {
      return reply.code(authRes.status).send({
        code: authRes.code,
        message: authRes.message,
        requestId: req.id,
      });
    }
    const { auth } = authRes;
    if (!auth.scopes.includes('firewall:evaluate') && !auth.scopes.includes('*')) {
      return reply.code(403).send({
        code: 'MISSING_SCOPE',
        message: 'API key lacks firewall:evaluate scope',
        requestId: req.id,
      });
    }

    const input = FirewallEvaluateRequestSchema.parse(req.body ?? {});
    const cfg = await firewallService.loadWorkspaceConfig(pool, auth.workspaceId);
    if (findUnsavedWebhookUrl(input.hooks, cfg)) {
      return reply.code(400).send({
        code: 'UNSAVED_WEBHOOK_URL',
        message: 'Webhook hooks may only target webhook URLs saved in the firewall configuration.',
        requestId: req.id,
      });
    }
    const effectiveHooks = input.hooks && input.hooks.length > 0 ? input.hooks : cfg.hooks;
    const engine = firewallService.getEngine(cfg, { sandboxSessions: true });
    const scopedSessionId = `${auth.workspaceId}:${input.sessionId}`;

    const evaluation =
      input.stage === 'before_execute'
        ? await engine.evaluateBeforeExecute({
            workspaceId: auth.workspaceId,
            sessionId: scopedSessionId,
            traceId: req.id,
            mode: cfg.enabled ? cfg.mode : 'audit_only',
            providerKind: cfg.provider,
            taskScope: input.taskScope ?? cfg.taskScope,
            webhookUrl: cfg.webhookUrl,
            webhookSecret: cfg.webhookSecretHmac,
            hooks: effectiveHooks,
            knownTargets: input.knownTargets,
            zdrMode: input.zdrMode ?? cfg.zdrMode,
            toolCall: input.toolCall,
          })
        : await engine.evaluateAfterExecute({
            workspaceId: auth.workspaceId,
            sessionId: scopedSessionId,
            traceId: req.id,
            mode: cfg.enabled ? cfg.mode : 'audit_only',
            providerKind: cfg.provider,
            taskScope: input.taskScope ?? cfg.taskScope,
            webhookUrl: cfg.webhookUrl,
            webhookSecret: cfg.webhookSecretHmac,
            hooks: effectiveHooks,
            zdrMode: input.zdrMode ?? cfg.zdrMode,
            toolCall: input.toolCall,
            toolResult: input.toolResult?.content ?? null,
          });

    const topScore = evaluation.hookResults.reduce<number | null>(
      (max, r) => (typeof r.score === 'number' && (max === null || r.score > max) ? r.score : max),
      null,
    );

    await firewallService.recordUsage(pool, {
      workspaceId: auth.workspaceId,
      apiKeyId: auth.apiKeyId,
      traceId: req.id,
      stage: input.stage,
      outcome: evaluation.effectiveOutcome,
      ...firewallUsageAttribution(evaluation),
      score: topScore,
      usage: evaluation.usage,
    });

    telemetryClient.capture('firewall_evaluated', {
      stage: input.stage,
      firewall_provider: evaluation.usage.provider,
      outcome: evaluation.effectiveOutcome,
      latency_ms: evaluation.usage.latencyMs,
    });

    if (
      evaluation.effectiveOutcome === 'block' ||
      evaluation.effectiveOutcome === 'require_approval' ||
      evaluation.effectiveOutcome === 'allow_redacted'
    ) {
      await withWorkspaceTransaction(
        pool,
        auth.workspaceId,
        async (client) => {
          await recordAccessReceipt(client, {
            workspaceId: auth.workspaceId,
            adapter: input.toolCall.provider,
            action: `firewall.${input.stage}.${input.toolCall.tool}`,
            stage: evaluation.effectiveOutcome === 'block' ? 'blocked' : 'delivered_to_agent',
            plainSummary:
              evaluation.blockReason?.message ??
              evaluation.approvalReason?.message ??
              `Firewall scrubbed sensitive data on ${input.toolCall.provider}:${input.toolCall.tool}.`,
            coverageMode: 'native_resource',
            policyRevision: 1,
            destination: input.toolCall.destination ?? input.toolCall.provider,
            resultStatus:
              evaluation.blockReason?.code ??
              evaluation.approvalReason?.code ??
              'FIREWALL_REDACTED',
            traceId: req.id,
          });
        },
        { role: 'glassgate_app' },
      );
    }

    return {
      outcome: evaluation.outcome,
      effectiveOutcome: evaluation.effectiveOutcome,
      auditOnlyBypassed: evaluation.auditOnlyBypassed,
      ...(evaluation.blockReason ? { blockReason: evaluation.blockReason } : {}),
      ...(evaluation.approvalReason ? { approvalReason: evaluation.approvalReason } : {}),
      ...(evaluation.riskScore !== undefined ? { riskScore: evaluation.riskScore } : {}),
      ...(evaluation.sinkClass ? { sinkClass: evaluation.sinkClass } : {}),
      ...(evaluation.cautionElevated ? { cautionElevated: evaluation.cautionElevated } : {}),
      ...(evaluation.modifiedArgs ? { modifiedArgs: evaluation.modifiedArgs } : {}),
      ...(evaluation.sanitizedResult !== undefined
        ? { sanitizedResult: evaluation.sanitizedResult }
        : {}),
      redactions: evaluation.redactions,
      hookResults: evaluation.hookResults,
      taintState: {
        untrustedExternalRead: evaluation.taintState.untrustedExternalRead,
        elevatedCaution: evaluation.taintState.elevatedCaution,
        secretAccessed: evaluation.taintState.secretAccessed,
        sensitivityMax: evaluation.taintState.sensitivityMax,
        knownTargets: evaluation.taintState.knownTargets,
      },
      usage: evaluation.usage,
      quotaRemainingTokens: Math.max(
        0,
        auth.monthlyTokenQuota - (auth.usedTokensThisMonth + evaluation.usage.tokensEvaluated),
      ),
    };
  });
}
