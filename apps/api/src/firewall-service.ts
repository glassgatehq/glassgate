import net from 'node:net';
import type { FastifyRequest } from 'fastify';
import type { Pool } from 'pg';
import { hashToken } from '@glassgate/auth';
import { withTransaction, withWorkspaceTransaction } from '@glassgate/database';
import { getCatalogVerifiedHostsByProvider, isBlockedIp, validateOutboundUrl } from '@glassgate/integrations';
import {
  CLOUDFLARE_CLEF_MODELS,
  type FirewallHook,
  type FirewallOutcome,
  type FirewallProviderKind,
  type TaskScope,
} from '@glassgate/contracts';
import {
  defaultWorkspaceHooks,
  FirewallEngine,
  mergeDefaultSemanticHooks,
  SessionTaintLedger,
  type DecisionBatchResult,
  type FirewallEvaluationResult,
  type FirewallUsageSummary,
} from '@glassgate/firewall';
import type { ApiConfig } from './config.js';
import { fetchExecutor } from './executor-client.js';

/**
 * Validates user-supplied firewall webhook URLs at config-save time without performing live DNS
 * (live DNS + IP validation runs at dispatch time via validateOutboundUrl).
 * Blocks non-HTTPS schemes, embedded credentials, loopback/private IPs, internal hostnames,
 * and single-label Docker/VPC service names (e.g. "executor", "firewall", "postgres").
 */
export function assertSafeWebhookUrlSyntax(rawUrl: string): void {
  let url: URL;
  try {
    url = new URL(rawUrl);
  } catch {
    throw new Error('Invalid webhook URL.');
  }
  if (url.protocol !== 'https:') {
    throw new Error('Webhook URL must use https://.');
  }
  if (url.username || url.password) {
    throw new Error('Webhook URL must not contain embedded credentials.');
  }
  const hostname = url.hostname.replace(/^\[|\]$/g, '').toLowerCase();
  if (
    !hostname ||
    hostname === 'localhost' ||
    hostname.endsWith('.local') ||
    hostname.endsWith('.internal') ||
    hostname.endsWith('.localhost')
  ) {
    throw new Error(`Webhook hostname "${hostname}" is not allowed.`);
  }
  if (net.isIP(hostname)) {
    if (isBlockedIp(hostname)) {
      throw new Error(`Webhook IP "${hostname}" is blocked (private/loopback/link-local).`);
    }
    return;
  }
  if (!hostname.includes('.')) {
    throw new Error(`Webhook hostname "${hostname}" must be a fully qualified public domain.`);
  }
}

export interface LoadedWorkspaceFirewallConfig {
  workspaceId: string;
  enabled: boolean;
  mode: 'enforce' | 'audit_only';
  provider: FirewallProviderKind;
  /** Effective sidecar URL used internally by the server (never expose operator env URL to non-owners). */
  sidecarUrl: string | null;
  /** Explicit workspace DB override (always null in hosted mode). */
  customSidecarUrl: string | null;
  cloudflareAccountId: string | null;
  cloudflareModel: string | null;
  hasCloudflareToken: boolean;
  hasTypesafeKey: boolean;
  webhookUrl: string | null;
  webhookSecretHmac: string | null;
  zdrMode: boolean;
  taskScope: TaskScope | null;
  hooks: FirewallHook[];
}

export interface WorkspaceApiKeyAuth {
  apiKeyId: string;
  workspaceId: string;
  name: string;
  profileId: string | null;
  scopes: string[];
  rateLimitRpm: number;
  monthlyTokenQuota: number;
  usedTokensThisMonth: number;
}

export class FirewallService {
  readonly baseConfig: ApiConfig;
  private readonly defaultEngine: FirewallEngine;
  // Caller-chosen session ids (Cockpit simulator, API-key evaluate) live in a separate taint ledger so
  // they can never read, poison, or evict the gateway's per-agent taint sessions.
  private readonly sandboxDefaultEngine: FirewallEngine;
  private readonly verifiedHostsByProvider: Record<string, string[]>;

  constructor(config: ApiConfig) {
    this.baseConfig = config;
    this.verifiedHostsByProvider = getCatalogVerifiedHostsByProvider();
    const providerOptions = {
      sidecarUrl: config.firewallSidecarUrl,
      cloudflareAccountId: config.cloudflareAccountId,
      cloudflareApiToken: config.cloudflareApiToken,
      cloudflareModel: config.cloudflareClefModel,
      typesafeApiKey: config.typesafeApiKey,
      typesafeBaseUrl: config.typesafeBaseUrl,
      validateWebhookUrl: config.firewallFetchImpl
        ? undefined
        : async (url: string) => {
            await validateOutboundUrl(url);
          },
      fetchImpl: config.firewallFetchImpl,
    };
    this.defaultEngine = new FirewallEngine({
      providerOptions,
      verifiedHostsByProvider: this.verifiedHostsByProvider,
    });
    this.sandboxDefaultEngine = new FirewallEngine({
      taintLedger: new SessionTaintLedger({ verifiedHostsByProvider: this.verifiedHostsByProvider }),
      providerOptions,
      verifiedHostsByProvider: this.verifiedHostsByProvider,
    });
  }

  getEngine(
    cfgOrSidecar?: LoadedWorkspaceFirewallConfig | string | null,
    options?: { sandboxSessions?: boolean },
  ): FirewallEngine {
    const cfg = typeof cfgOrSidecar === 'object' && cfgOrSidecar !== null ? cfgOrSidecar : null;
    const sidecarUrl = this.baseConfig.hostedMode
      ? this.baseConfig.firewallSidecarUrl
      : cfg
        ? (cfg.sidecarUrl ?? this.baseConfig.firewallSidecarUrl)
        : (typeof cfgOrSidecar === 'string' && cfgOrSidecar
            ? cfgOrSidecar
            : this.baseConfig.firewallSidecarUrl);

    const hasWorkspaceByokClef = Boolean(cfg?.hasCloudflareToken && cfg?.cloudflareAccountId);
    const hasWorkspaceByokJev = Boolean(cfg?.hasTypesafeKey);
    const rawCfModel = cfg?.cloudflareModel ?? this.baseConfig.cloudflareClefModel;
    const effectiveCfModel =
      rawCfModel && (CLOUDFLARE_CLEF_MODELS as readonly string[]).includes(rawCfModel)
        ? rawCfModel
        : this.baseConfig.cloudflareClefModel;

    const baseEngine = options?.sandboxSessions ? this.sandboxDefaultEngine : this.defaultEngine;
    if (
      !hasWorkspaceByokClef &&
      !hasWorkspaceByokJev &&
      sidecarUrl === this.baseConfig.firewallSidecarUrl &&
      effectiveCfModel === this.baseConfig.cloudflareClefModel
    ) {
      return baseEngine;
    }

    const workspaceId = cfg?.workspaceId;
    const cfAccountId = cfg?.cloudflareAccountId ?? undefined;

    return new FirewallEngine({
      taintLedger: baseEngine.taintLedger,
      verifiedHostsByProvider: this.verifiedHostsByProvider,
      providerOptions: {
        sidecarUrl,
        cloudflareAccountId: this.baseConfig.cloudflareAccountId,
        cloudflareApiToken: this.baseConfig.cloudflareApiToken,
        cloudflareModel: effectiveCfModel,
        typesafeApiKey: this.baseConfig.typesafeApiKey,
        typesafeBaseUrl: this.baseConfig.typesafeBaseUrl,
        hasSealedCloudflareClef: hasWorkspaceByokClef,
        hasSealedTypesafeJev: hasWorkspaceByokJev,
        sealedSystemOneEvaluator:
          workspaceId && (hasWorkspaceByokClef || hasWorkspaceByokJev)
            ? async ({ provider, state, questions }) => {
                const res = await fetchExecutor(this.baseConfig, '/internal/firewall/evaluate-systemone', {
                  method: 'POST',
                  body: {
                    workspaceId,
                    provider,
                    cloudflareAccountId: cfAccountId,
                    cloudflareModel: effectiveCfModel,
                    typesafeBaseUrl: this.baseConfig.typesafeBaseUrl,
                    state,
                    questions,
                  },
                  signal: AbortSignal.timeout(4500),
                });
                if (!res.ok) {
                  const errBody = (await res.json().catch(() => ({}))) as { message?: string };
                  throw new Error(errBody.message ?? `Executor sealed ${provider} failed (HTTP ${res.status})`);
                }
                return (await res.json()) as DecisionBatchResult;
              }
            : undefined,
        validateWebhookUrl: this.baseConfig.firewallFetchImpl
          ? undefined
          : async (url) => {
              await validateOutboundUrl(url);
            },
        fetchImpl: this.baseConfig.firewallFetchImpl,
      },
    });
  }

  async loadWorkspaceConfig(
    pool: Pool,
    workspaceId: string,
  ): Promise<LoadedWorkspaceFirewallConfig> {
    return withWorkspaceTransaction(
      pool,
      workspaceId,
      async (client) => {
        const res = await client.query<{
          workspace_id: string;
          enabled: boolean;
          mode: 'enforce' | 'audit_only';
          provider: FirewallProviderKind;
          sidecar_url: string | null;
          cloudflare_account_id: string | null;
          cloudflare_model: string | null;
          has_cloudflare_token: boolean;
          has_typesafe_key: boolean;
          webhook_url: string | null;
          webhook_secret_hmac: string | null;
          zdr_mode: boolean;
          task_scope: TaskScope | null;
          hooks: FirewallHook[];
        }>(
          `SELECT workspace_id, enabled, mode, provider, sidecar_url,
                  cloudflare_account_id, cloudflare_model, has_cloudflare_token, has_typesafe_key,
                  webhook_url, webhook_secret_hmac, zdr_mode, task_scope, hooks
           FROM workspace_firewall_configs
           WHERE workspace_id = $1`,
          [workspaceId],
        );
        const row = res.rows[0];
        if (!row) {
          return {
            workspaceId,
            enabled: true,
            mode: 'enforce',
            provider: 'hybrid',
            sidecarUrl: this.baseConfig.firewallSidecarUrl ?? null,
            customSidecarUrl: null,
            cloudflareAccountId: null,
            cloudflareModel: null,
            hasCloudflareToken: false,
            hasTypesafeKey: false,
            webhookUrl: null,
            webhookSecretHmac: null,
            zdrMode: true,
            taskScope: null,
            hooks: defaultWorkspaceHooks(),
          };
        }
        const customSidecarUrl = this.baseConfig.hostedMode ? null : (row.sidecar_url ?? null);
        return {
          workspaceId: row.workspace_id,
          enabled: row.enabled,
          mode: row.mode,
          provider: row.provider,
          sidecarUrl: customSidecarUrl ?? this.baseConfig.firewallSidecarUrl ?? null,
          customSidecarUrl,
          cloudflareAccountId: row.cloudflare_account_id,
          cloudflareModel: row.cloudflare_model,
          hasCloudflareToken: Boolean(row.has_cloudflare_token),
          hasTypesafeKey: Boolean(row.has_typesafe_key),
          webhookUrl: row.webhook_url,
          webhookSecretHmac: row.webhook_secret_hmac,
          zdrMode: row.zdr_mode,
          taskScope: row.task_scope,
          hooks: mergeDefaultSemanticHooks(row.hooks),
        };
      },
      { role: 'glassgate_app' },
    );
  }

  async recordUsage(
    pool: Pool,
    params: {
      workspaceId: string;
      apiKeyId?: string | null;
      agentId?: string | null;
      traceId: string;
      stage: 'before_execute' | 'after_execute' | 'discovery';
      outcome: FirewallOutcome;
      hookId?: string | null;
      score?: number | null;
      auditOutcome?: 'block' | 'require_approval' | null;
      usage: FirewallUsageSummary;
    },
  ): Promise<void> {
    await withWorkspaceTransaction(
      pool,
      params.workspaceId,
      async (client) => {
        await client.query(
          `INSERT INTO firewall_usage_events (
             workspace_id, api_key_id, agent_id, trace_id, stage, provider, model,
             tokens_evaluated, latency_ms, outcome, hook_id, score, cost_microcents, audit_outcome
           ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14)`,
          [
            params.workspaceId,
            params.apiKeyId ?? null,
            params.agentId ?? null,
            params.traceId,
            params.stage,
            params.usage.provider,
            params.usage.model,
            params.usage.tokensEvaluated,
            Math.max(0, Math.round(params.usage.latencyMs)),
            params.outcome,
            params.hookId ?? null,
            params.score ?? null,
            params.usage.costMicrocents,
            params.auditOutcome ?? null,
          ],
        );
      },
      { role: 'glassgate_app' },
    );
  }
}

/**
 * Attributes a usage row to the hook that blocked or held the call. In Watch-only (`audit_only`) mode the
 * engine drops block/approval reasons, so the would-be outcome and hook come from the per-hook results.
 */
export function firewallUsageAttribution(evaluation: FirewallEvaluationResult): {
  hookId: string | null;
  auditOutcome: 'block' | 'require_approval' | null;
} {
  const enforcedHookId = evaluation.blockReason?.hookId ?? evaluation.approvalReason?.hookId ?? null;
  if (!evaluation.auditOnlyBypassed) return { hookId: enforcedHookId, auditOutcome: null };
  const auditOutcome =
    evaluation.outcome === 'block' || evaluation.outcome === 'require_approval' ? evaluation.outcome : null;
  const trigger = evaluation.hookResults.find(
    (r) => r.status === 'evaluated' && r.outcome === auditOutcome,
  );
  return { hookId: enforcedHookId ?? trigger?.hookId ?? null, auditOutcome };
}

export async function authenticateWorkspaceApiKey(
  pool: Pool,
  req: FastifyRequest,
): Promise<
  | { ok: true; auth: WorkspaceApiKeyAuth }
  | { ok: false; status: 401 | 403 | 429; code: string; message: string }
> {
  const xApiKey = typeof req.headers['x-api-key'] === 'string' ? req.headers['x-api-key'].trim() : '';
  const authHeader = req.headers.authorization;
  const bearer = authHeader?.startsWith('Bearer gg_live_') ? authHeader.slice(7).trim() : '';
  const rawKey = xApiKey || bearer;

  if (!rawKey || !rawKey.startsWith('gg_live_')) {
    return {
      ok: false,
      status: 401,
      code: 'API_KEY_REQUIRED',
      message: 'Valid Glassgate API key (x-api-key: gg_live_... or Bearer gg_live_...) required',
    };
  }

  const keyHash = hashToken(rawKey);
  const keyRow = await withTransaction(
    pool,
    async (client) => {
      await client.query("SELECT set_config('app.api_key_hash', $1, true)", [keyHash]);
      const res = await client.query<{
        id: string;
        workspace_id: string;
        name: string;
        profile_id: string | null;
        scopes: string[];
        rate_limit_rpm: number;
        monthly_token_quota: string;
        revoked_at: Date | null;
      }>(
        `SELECT id, workspace_id, name, profile_id, scopes, rate_limit_rpm, monthly_token_quota, revoked_at
         FROM workspace_api_keys
         WHERE key_hash = $1
         LIMIT 1`,
        [keyHash],
      );
      return res.rows[0];
    },
    { role: 'glassgate_app' },
  );

  if (!keyRow || keyRow.revoked_at) {
    return {
      ok: false,
      status: 401,
      code: 'INVALID_API_KEY',
      message: 'API key is invalid or revoked',
    };
  }

  const secRes = await pool.query<{ locked_down: boolean }>(
    'SELECT locked_down FROM security_state WHERE id = 1',
  );
  if (secRes.rows[0]?.locked_down) {
    return {
      ok: false,
      status: 403,
      code: 'LOCKDOWN_ACTIVE',
      message: 'Global security lockdown is active',
    };
  }

  const wsRes = await pool.query<{ suspended: boolean }>(
    'SELECT suspended FROM workspaces WHERE id = $1',
    [keyRow.workspace_id],
  );
  if (wsRes.rows[0]?.suspended) {
    return {
      ok: false,
      status: 403,
      code: 'WORKSPACE_SUSPENDED',
      message: 'Workspace is suspended',
    };
  }

  const quota = Number(keyRow.monthly_token_quota ?? 10_000_000);
  const usedTokensThisMonth = await withWorkspaceTransaction(
    pool,
    keyRow.workspace_id,
    async (client) => {
      const usageRes = await client.query<{ total: string }>(
        `SELECT COALESCE(SUM(tokens_evaluated), 0)::text AS total
         FROM firewall_usage_events
         WHERE workspace_id = $1
           AND created_at >= date_trunc('month', now())`,
        [keyRow.workspace_id],
      );
      await client.query(
        'UPDATE workspace_api_keys SET last_used_at = now() WHERE id = $1 AND workspace_id = $2',
        [keyRow.id, keyRow.workspace_id],
      );
      return Number(usageRes.rows[0]?.total ?? 0);
    },
    { role: 'glassgate_app' },
  );

  if (usedTokensThisMonth >= quota) {
    return {
      ok: false,
      status: 429,
      code: 'MONTHLY_TOKEN_QUOTA_EXCEEDED',
      message: `Workspace monthly firewall token quota (${quota.toLocaleString()}) exceeded.`,
    };
  }

  return {
    ok: true,
    auth: {
      apiKeyId: keyRow.id,
      workspaceId: keyRow.workspace_id,
      name: keyRow.name,
      profileId: keyRow.profile_id,
      scopes: Array.isArray(keyRow.scopes) ? keyRow.scopes : [],
      rateLimitRpm: keyRow.rate_limit_rpm,
      monthlyTokenQuota: quota,
      usedTokensThisMonth,
    },
  };
}
