import fsSync from 'node:fs';
import fs from 'node:fs/promises';
import http2 from 'node:http2';
import path from 'node:path';
import { importPKCS8, SignJWT } from 'jose';
import type { Pool } from 'pg';
import pino from 'pino';
import { createPgPool, withWorkspaceTransaction } from '@glassgate/database';
import {
  renewPushRelayCertificate,
  resolveEffectivePushConfig,
  sendViaPushRelay,
  type InstancePushDbRow,
  type PushDeliveryMode,
  type RelayHttpRequester,
  type ResolvedPushConfig,
} from '@glassgate/integrations';
import {
  backfillMissingEmbeddingsBatch,
  compileVaultBriefing,
  distillWorkspaceEpisodes,
  scanWorkspaceContradictions,
  sweepExpiredWorkspaceMemories,
  syncUnindexedMemoryGraphsBatch,
} from '@glassgate/memory';
import { TelemetryClient, createNoopTelemetryClient, resolveTelemetryConfig } from '@glassgate/telemetry';

const logger = pino({
  name: 'glassgate-worker',
  redact: [
    '*.apnsToken',
    '*.deviceToken',
    '*.apnsPrivateKey',
    '*.relayPrivateKeyPem',
    '*.relayBearerToken',
    '*.authorization',
  ],
});

function loadDotEnvIfPresent() {
  if (process.env.NODE_ENV === 'test' || process.env.VITEST) return;
  const candidates = [
    path.resolve(process.cwd(), '.env'),
    path.resolve(process.cwd(), '.env.local'),
    path.resolve(process.cwd(), '../../.env'),
    path.resolve(process.cwd(), '../../.env.local'),
  ];
  for (const file of candidates) {
    if (!fsSync.existsSync(file)) continue;
    const raw = fsSync.readFileSync(file, 'utf8');
    for (const line of raw.split(/\r?\n/)) {
      const trimmed = line.trim();
      if (!trimmed || trimmed.startsWith('#')) continue;
      const eq = trimmed.indexOf('=');
      if (eq <= 0) continue;
      const key = trimmed.slice(0, eq).trim();
      let val = trimmed.slice(eq + 1).trim();
      if ((val.startsWith('"') && val.endsWith('"')) || (val.startsWith("'") && val.endsWith("'"))) {
        val = val.slice(1, -1);
      }
      if (
        key &&
        (key.startsWith('GLASSGATE_ROOT_WRAPPING_KEY') || key.startsWith('GLASSGATE_EXECUTOR_AUTH_TOKEN'))
      ) {
        continue;
      }
      if (key && process.env[key] === undefined) {
        process.env[key] = val;
      }
    }
  }
}

export interface ApnsConfig {
  keyId?: string;
  teamId?: string;
  bundleId?: string;
  privateKeyPath?: string;
  privateKey?: string;
  useSandbox?: boolean;
}

export interface WorkerPushOptions {
  hostedMode?: boolean;
  pushModeEnv?: string;
  pushRelayUrlEnv?: string;
  pushRelayTokenEnv?: string;
  allowLocalRelayForTest?: boolean;
  relayRequester?: RelayHttpRequester;
  disableCoalescing?: boolean;
  coalesceWindowMs?: number;
}

const DEFAULT_COALESCE_WINDOW_MS = 10_000;
const recentApprovalPushByTarget = new Map<string, number>();

function isTruthyFlag(raw: string | undefined): boolean {
  if (!raw) return false;
  const lower = raw.trim().toLowerCase();
  return lower === 'true' || lower === '1' || lower === 'yes' || lower === 'on';
}

async function loadApnsPrivateKeyPem(apnsConfig: ApnsConfig): Promise<string | null> {
  if (apnsConfig.privateKey && apnsConfig.privateKey.trim().length > 0) {
    let raw = apnsConfig.privateKey.trim();
    if ((raw.startsWith('"') && raw.endsWith('"')) || (raw.startsWith("'") && raw.endsWith("'"))) {
      raw = raw.slice(1, -1).trim();
    }
    raw = raw.replace(/\\n/g, '\n');
    if (!raw.includes('-----BEGIN')) {
      const decoded = Buffer.from(raw, 'base64').toString('utf8').trim();
      if (decoded.includes('-----BEGIN')) {
        return decoded;
      }
    }
    return raw;
  }
  if (!apnsConfig.privateKeyPath) return null;
  const candidates = path.isAbsolute(apnsConfig.privateKeyPath)
    ? [apnsConfig.privateKeyPath]
    : [
        path.resolve(process.cwd(), apnsConfig.privateKeyPath),
        path.resolve(process.cwd(), '../..', apnsConfig.privateKeyPath),
      ];
  for (const candidate of candidates) {
    if (fsSync.existsSync(candidate)) {
      return fs.readFile(candidate, 'utf8');
    }
  }
  return fs.readFile(apnsConfig.privateKeyPath, 'utf8');
}

const PERMANENT_APNS_REMOVE_REASONS = new Set([
  'Unregistered',
  'ExpiredToken',
  'BadDeviceToken',
  'DeviceTokenNotForTopic',
  'TopicDisallowed',
]);

export async function sendGenericApnsNotification(
  apnsConfig: ApnsConfig,
  deviceToken: string,
  approvalId: string,
  options?: { title?: string; body?: string; kind?: string; category?: string; memoryId?: string; count?: number },
): Promise<{ delivered: boolean; status: string; removeToken?: boolean; retryable?: boolean }> {
  if (
    !apnsConfig.keyId ||
    !apnsConfig.teamId ||
    !apnsConfig.bundleId ||
    (!apnsConfig.privateKeyPath && !apnsConfig.privateKey)
  ) {
    return { delivered: false, status: 'apns_unconfigured_opaque_skipped' };
  }

  const p8 = await loadApnsPrivateKeyPem(apnsConfig);
  if (!p8) {
    return { delivered: false, status: 'apns_private_key_missing' };
  }
  const key = await importPKCS8(p8, 'ES256');
  const jwt = await new SignJWT({})
    .setProtectedHeader({ alg: 'ES256', kid: apnsConfig.keyId })
    .setIssuer(apnsConfig.teamId)
    .setIssuedAt()
    .sign(key);

  const host = apnsConfig.useSandbox !== false ? 'https://api.sandbox.push.apple.com' : 'https://api.push.apple.com';

  // Strictly generic opaque payload: NO secret values, NO commit diffs, NO message bodies, NO memory text!
  const category =
    options?.category !== undefined
      ? options.category
      : options?.kind === 'test'
        ? undefined
        : 'APPROVAL_REQUEST';
  const payload = JSON.stringify({
    aps: {
      alert: {
        title: options?.title ?? 'Glassgate Approval Requested',
        body: options?.body ?? 'Open Glassgate to review and authorize a pending request.',
      },
      sound: 'default',
      ...(category ? { category } : {}),
    },
    glassgate: {
      ...(options?.kind === 'memory_suggestion'
        ? {
            kind: 'memory_suggestion',
            ...(options.memoryId ? { memoryId: options.memoryId } : {}),
            ...(typeof options.count === 'number' ? { count: options.count } : {}),
          }
        : {
            approvalId,
            ...(options?.kind ? { kind: options.kind } : {}),
          }),
    },
  });

  return new Promise((resolve) => {
    let settled = false;
    const finish = (res: { delivered: boolean; status: string; removeToken?: boolean; retryable?: boolean }) => {
      if (settled) return;
      settled = true;
      resolve(res);
    };
    const client = http2.connect(host);
    const timer = setTimeout(() => {
      try {
        client.close();
      } catch {
        // ignore
      }
      finish({ delivered: false, status: 'apns_timeout', retryable: true });
    }, 10_000);

    client.on('error', (err) => {
      clearTimeout(timer);
      try {
        client.close();
      } catch {
        // ignore
      }
      finish({ delivered: false, status: `apns_error:${err.message}`, retryable: true });
    });

    const req = client.request({
      ':method': 'POST',
      ':path': `/3/device/${deviceToken}`,
      authorization: `bearer ${jwt}`,
      'apns-topic': apnsConfig.bundleId,
      'apns-push-type': 'alert',
      'apns-priority': '10',
      'content-type': 'application/json',
    });
    req.setEncoding('utf8');
    let status = 0;
    let body = '';
    req.on('response', (headers) => {
      status = Number(headers[':status'] ?? 0);
    });
    req.on('data', (chunk) => {
      body += String(chunk);
    });
    req.on('error', (err) => {
      clearTimeout(timer);
      try {
        client.close();
      } catch {
        // ignore
      }
      finish({ delivered: false, status: `apns_req_error:${err.message}`, retryable: true });
    });
    req.on('end', () => {
      clearTimeout(timer);
      try {
        client.close();
      } catch {
        // ignore
      }
      if (status === 200) {
        finish({ delivered: true, status: 'http_200' });
      } else {
        const trimmedBody = body.trim().slice(0, 180);
        let reason: string | undefined;
        try {
          const parsed = JSON.parse(body) as { reason?: unknown };
          if (typeof parsed.reason === 'string') reason = parsed.reason;
        } catch {
          // ignore
        }
        const removeToken = status === 410 || Boolean(reason && PERMANENT_APNS_REMOVE_REASONS.has(reason));
        const retryable = status === 429 || status >= 500;
        finish({
          delivered: false,
          status: trimmedBody ? `http_${status}:${trimmedBody}` : `http_${status}`,
          removeToken,
          retryable,
        });
      }
    });
    req.end(payload);
  });
}

async function loadWorkerPushConfig(
  pool: Pool,
  apnsConfig: ApnsConfig,
  options?: WorkerPushOptions,
): Promise<ResolvedPushConfig> {
  const dbRes = await pool
    .query<InstancePushDbRow>(
      `SELECT mode, relay_preset, relay_url, relay_auth_mode, relay_instance_id,
              relay_public_key_spki, relay_certificate, relay_cert_expires_at,
              relay_cert_renew_after, relay_private_key_pem, relay_bearer_token,
              has_relay_credentials, updated_by, updated_at
       FROM instance_push_settings
       WHERE id = 1`,
    )
    .catch(() => ({ rows: [] as InstancePushDbRow[] }));

  const row = dbRes.rows[0] ?? null;
  return resolveEffectivePushConfig({
    env: {
      hostedMode: options?.hostedMode ?? isTruthyFlag(process.env.GLASSGATE_HOSTED_MODE),
      pushModeEnv: options?.pushModeEnv ?? process.env.GLASSGATE_PUSH_MODE,
      pushRelayUrlEnv: options?.pushRelayUrlEnv ?? process.env.GLASSGATE_PUSH_RELAY_URL,
      pushRelayTokenEnv: options?.pushRelayTokenEnv ?? process.env.GLASSGATE_PUSH_RELAY_TOKEN,
      apnsKeyId: apnsConfig.keyId,
      apnsTeamId: apnsConfig.teamId,
      apnsBundleId: apnsConfig.bundleId,
      apnsPrivateKeyPath: apnsConfig.privateKeyPath,
      apnsPrivateKey: apnsConfig.privateKey,
      apnsSandboxDefault: apnsConfig.useSandbox,
    },
    dbRow: row,
    requireApnsPrivateKey: true,
  });
}

async function maybeRenewRelayCert(
  pool: Pool,
  pushCfg: ResolvedPushConfig,
  options?: WorkerPushOptions,
): Promise<ResolvedPushConfig> {
  if (
    pushCfg.effectiveMode !== 'relay' ||
    pushCfg.relayAuthMode !== 'ed25519_pop' ||
    !pushCfg.relayCertificate ||
    !pushCfg.relayPrivateKeyPem ||
    !pushCfg.relayCertRenewAfter
  ) {
    return pushCfg;
  }
  const nowMs = Date.now();
  const renewAtMs = Date.parse(pushCfg.relayCertRenewAfter);
  const expiresAtMs = pushCfg.relayCertExpiresAt ? Date.parse(pushCfg.relayCertExpiresAt) : Number.POSITIVE_INFINITY;
  if (!Number.isFinite(renewAtMs) || nowMs < renewAtMs || nowMs >= expiresAtMs) {
    return pushCfg;
  }
  try {
    const renewed = await renewPushRelayCertificate(
      {
        baseUrl: pushCfg.relayBaseUrl,
        certificate: pushCfg.relayCertificate,
        privateKeyPem: pushCfg.relayPrivateKeyPem,
      },
      {
        allowInsecureLocalForTest: options?.allowLocalRelayForTest,
        customRequester: options?.relayRequester,
      },
    );
    await pool
      .query(
        `UPDATE instance_push_settings
         SET relay_certificate = $1,
             relay_cert_expires_at = $2::timestamptz,
             relay_cert_renew_after = $3::timestamptz,
             updated_at = now()
         WHERE id = 1`,
        [renewed.certificate, renewed.expiresAt, renewed.renewAfter],
      )
      .catch(() => {});
    logger.info({ instanceId: renewed.instanceId }, 'Renewed push relay Ed25519 certificate');
    return {
      ...pushCfg,
      relayCertificate: renewed.certificate,
      relayCertExpiresAt: renewed.expiresAt,
      relayCertRenewAfter: renewed.renewAfter,
    };
  } catch (err) {
    logger.warn(
      { err: err instanceof Error ? err.message : 'renew_failed' },
      'Push relay certificate auto-renewal failed; continuing with existing certificate',
    );
    return pushCfg;
  }
}

async function pruneStaleDeviceToken(pool: Pool, workspaceId: string, token: string): Promise<void> {
  const tokenBuf = Buffer.from(token, 'utf8');
  await pool
    .query('DELETE FROM push_subscriptions WHERE workspace_id = $1 AND apns_token_enc = $2', [
      workspaceId,
      tokenBuf,
    ])
    .catch(() => {});
  await pool
    .query('UPDATE user_devices SET apns_token_enc = NULL WHERE apns_token_enc = $1', [tokenBuf])
    .catch(() => {});
}

function shouldCoalesceApprovalPush(
  workspaceId: string,
  token: string,
  windowMs: number,
  nowMs = Date.now(),
): boolean {
  if (windowMs <= 0) return false;
  const key = `${workspaceId}:${token}`;
  const prev = recentApprovalPushByTarget.get(key);
  if (prev !== undefined && nowMs - prev < windowMs) {
    return true;
  }
  recentApprovalPushByTarget.set(key, nowMs);
  if (recentApprovalPushByTarget.size > 5000) {
    for (const [k, ts] of recentApprovalPushByTarget.entries()) {
      if (nowMs - ts >= windowMs) {
        recentApprovalPushByTarget.delete(k);
      }
    }
  }
  return false;
}

export async function runWorkerSweep(
  pool: Pool,
  apnsConfig: ApnsConfig = {},
  telemetry: TelemetryClient = createNoopTelemetryClient('glassgate-worker'),
  options?: WorkerPushOptions,
): Promise<{
  expiredApprovals: number;
  expiredLeases: number;
  purgedReceipts: number;
  processedJobs: number;
}> {
  // 1. Expire overdue pending approvals & temporary read leases (fail closed)
  const expApp = await pool.query(
    `UPDATE approvals SET status = 'expired'
     WHERE status = 'pending' AND expires_at <= now()
     RETURNING id, invocation_id`,
  );
  for (const row of expApp.rows) {
    await pool.query("UPDATE invocations SET state = 'expired', updated_at = now() WHERE id = $1 AND state = 'pending'", [
      row.invocation_id,
    ]);
  }
  const expLeases = await pool.query(
    `UPDATE agent_permission_rules
     SET revoked_at = now()
     WHERE duration_kind = 'lease'
       AND revoked_at IS NULL
       AND expires_at <= now()`,
  );

  // 2. Purge retention-expired activity receipts & MCP event/bus expiry sweeps
  const purged = await pool.query('DELETE FROM access_receipts WHERE retain_until <= now()');

  // Sweep expired MCP event subscriptions, callback verification caches, expired bus events & old deliveries (strictly per workspace with FORCE RLS)
  try {
    const wsRows = await pool.query<{ id: string }>('SELECT id FROM workspaces');
    for (const ws of wsRows.rows) {
      await withWorkspaceTransaction(
        pool,
        ws.id,
        async (client) => {
          await client.query(
            `UPDATE mcp_event_subscriptions
             SET status = 'expired', updated_at = now()
             WHERE workspace_id = $1 AND status = 'active' AND expires_at IS NOT NULL AND expires_at <= now()`,
            [ws.id],
          );
          await client.query(
            'DELETE FROM mcp_event_callback_verifications WHERE workspace_id = $1 AND verified_until <= now()',
            [ws.id],
          );
          await client.query(
            'DELETE FROM agent_bus_events WHERE workspace_id = $1 AND expires_at <= now()',
            [ws.id],
          );
          await client.query(
            `DELETE FROM mcp_event_deliveries
             WHERE workspace_id = $1
               AND status IN ('delivered', 'abandoned', 'blocked')
               AND updated_at <= now() - interval '7 days'`,
            [ws.id],
          );
        },
        { role: 'glassgate_worker' },
      );
    }
  } catch {
    // non-fatal when migration 0033 is not yet applied
  }

  // 3. Process queued jobs using FOR UPDATE SKIP LOCKED
  let processedJobs = 0;
  const jobsRes = await pool.query<{
    id: string;
    workspace_id: string;
    job_type: string;
    attempts: number;
    payload: { approvalId?: string; memoryId?: string; vaultId?: string; count?: number; batchSize?: number };
  }>(
    `UPDATE jobs SET status = 'running', locked_at = now(), attempts = attempts + 1
     WHERE id IN (
       SELECT id FROM jobs
       WHERE status = 'queued' AND run_after <= now()
       ORDER BY created_at ASC
       LIMIT 20
       FOR UPDATE SKIP LOCKED
     )
     RETURNING id, workspace_id, job_type, attempts, payload`,
  );

  let pushCfg: ResolvedPushConfig | null = null;
  const coalesceWindowMs = options?.disableCoalescing
    ? 0
    : options?.coalesceWindowMs ?? DEFAULT_COALESCE_WINDOW_MS;

  for (const job of jobsRes.rows) {
    try {
      if (
        (job.job_type === 'apns.notify_approval' && job.payload.approvalId) ||
        job.job_type === 'apns.notify_memory_suggestion' ||
        job.job_type === 'apns.notify_test'
      ) {
        if (!pushCfg) {
          pushCfg = await loadWorkerPushConfig(pool, apnsConfig, options);
          pushCfg = await maybeRenewRelayCert(pool, pushCfg, options);
        }

        const pushMode: PushDeliveryMode = pushCfg.effectiveMode;

        // Skip ghost pushes if the approval was already resolved or expired before the worker sweep ran
        if (job.job_type === 'apns.notify_approval' && job.payload.approvalId) {
          const appCheck = await pool
            .query<{ status: string; still_valid: boolean }>(
              'SELECT status, (expires_at > now()) AS still_valid FROM approvals WHERE id = $1 AND workspace_id = $2',
              [job.payload.approvalId, job.workspace_id],
            )
            .catch(() => ({ rows: [] as Array<{ status: string; still_valid: boolean }> }));
          const appRow = appCheck.rows[0];
          if (appRow && (appRow.status !== 'pending' || !appRow.still_valid)) {
            await pool.query(
              "UPDATE jobs SET status = 'completed', last_error = $2, updated_at = now() WHERE id = $1",
              [job.id, 'approval_already_resolved'],
            );
            processedJobs++;
            continue;
          }
        }

        const subs = await pool.query<{ apns_token_enc: Buffer | null; environment: string | null }>(
          `SELECT ps.apns_token_enc, ps.environment
           FROM push_subscriptions ps
           JOIN devices d ON d.id = ps.device_id AND d.workspace_id = ps.workspace_id
           WHERE ps.workspace_id = $1 AND d.status = 'active' AND ps.apns_token_enc IS NOT NULL`,
          [job.workspace_id],
        );

        // Also include active account-level user_devices bound to this workspace (or assign_mode = 'all_spaces')
        // so push notifications work even if push_subscriptions wasn't backfilled yet for a new Space.
        const userDevSubs = await pool
          .query<{ apns_token_enc: Buffer | null; environment: string | null }>(
            `SELECT DISTINCT ud.apns_token_enc, ud.apns_environment AS environment
             FROM user_devices ud
             JOIN workspace_members wm ON wm.user_id = ud.user_id AND wm.workspace_id = $1
             LEFT JOIN device_workspace_bindings dwb
               ON dwb.user_device_id = ud.id AND dwb.workspace_id = $1
             WHERE ud.status = 'active'
               AND ud.apns_token_enc IS NOT NULL
               AND (
                 (dwb.id IS NOT NULL AND dwb.enabled = true)
                 OR (dwb.id IS NULL AND ud.assign_mode = 'all_spaces')
               )`,
            [job.workspace_id],
          )
          .catch(() => ({ rows: [] as Array<{ apns_token_enc: Buffer | null; environment: string | null }> }));

        const dedupedTargets = new Map<string, { token: string; environment: string | null }>();
        for (const sub of [...subs.rows, ...userDevSubs.rows]) {
          if (!sub.apns_token_enc) continue;
          const token = sub.apns_token_enc.toString('utf8').trim();
          if (!token) continue;
          if (!dedupedTargets.has(token)) {
            dedupedTargets.set(token, { token, environment: sub.environment ?? null });
          }
        }

        if (dedupedTargets.size === 0) {
          await pool.query(
            "UPDATE jobs SET status = 'completed', last_error = $2, updated_at = now() WHERE id = $1",
            [job.id, 'no_active_push_subscriptions'],
          );
          telemetry.capture('worker_apns_dispatched', {
            outcome: 'no_subscriptions',
            push_mode: pushMode,
            sandbox: apnsConfig.useSandbox !== false,
          });
          processedJobs++;
          continue;
        }

        if (pushMode === 'off' || !pushCfg.pushConfigured) {
          const skipReason =
            pushMode === 'off' ? 'apns_unconfigured_opaque_skipped' : 'push_relay_unconfigured_skipped';
          await pool.query(
            "UPDATE jobs SET status = 'completed', last_error = $2, updated_at = now() WHERE id = $1",
            [job.id, skipReason],
          );
          telemetry.capture('worker_apns_dispatched', {
            outcome: 'unconfigured',
            push_mode: pushMode,
            sandbox: apnsConfig.useSandbox !== false,
          });
          processedJobs++;
          continue;
        }

        const isTest = job.job_type === 'apns.notify_test';
        const isMemorySuggestion = job.job_type === 'apns.notify_memory_suggestion';
        const suggestionCount =
          typeof job.payload.count === 'number' && job.payload.count > 1 ? Math.floor(job.payload.count) : 1;
        let deliveredCount = 0;
        let attemptedCount = 0;
        let coalescedCount = 0;
        let anyRetryable = false;
        let maxRetryAfterSeconds = 0;
        const failureStatuses: string[] = [];

        for (const target of dedupedTargets.values()) {
          // Debounce rapid burst approvals to the same iPhone (never coalesce explicit test notifications)
          if (
            !isTest &&
            !isMemorySuggestion &&
            shouldCoalesceApprovalPush(job.workspace_id, target.token, coalesceWindowMs)
          ) {
            coalescedCount++;
            continue;
          }

          attemptedCount++;
          let res: {
            delivered: boolean;
            status: string;
            removeToken?: boolean;
            retryable?: boolean;
            retryAfterSeconds?: number;
          };

          if (pushMode === 'relay') {
            const targetEnv: 'production' | 'sandbox' =
              target.environment === 'sandbox' ? 'sandbox' : 'production';
            res = await sendViaPushRelay(
              {
                baseUrl: pushCfg.relayBaseUrl,
                authMode: pushCfg.relayAuthMode,
                certificate: pushCfg.relayCertificate,
                privateKeyPem: pushCfg.relayPrivateKeyPem,
                bearerToken: pushCfg.relayBearerToken,
                deviceToken: target.token,
                environment: targetEnv,
                kind: isTest ? 'test' : isMemorySuggestion ? 'memory_suggestion' : 'approval',
                ...(isMemorySuggestion ? { count: suggestionCount } : {}),
              },
              {
                allowInsecureLocalForTest: options?.allowLocalRelayForTest,
                customRequester: options?.relayRequester,
              },
            );
          } else {
            const useSandbox =
              target.environment === 'production'
                ? false
                : target.environment === 'sandbox'
                  ? true
                  : apnsConfig.useSandbox;
            res = await sendGenericApnsNotification(
              { ...apnsConfig, useSandbox },
              target.token,
              job.payload.approvalId ?? job.payload.memoryId ?? 'test-ping',
              isTest
                ? {
                    title: 'Glassgate Test Notification',
                    body: 'Push notifications to this device are working.',
                    kind: 'test',
                  }
                : isMemorySuggestion
                  ? {
                      title: suggestionCount > 1 ? 'Glassgate Memory Suggestions' : 'Glassgate Memory Suggestion',
                      body:
                        suggestionCount > 1
                          ? `Open Glassgate to review ${suggestionCount} new memory suggestions.`
                          : 'Open Glassgate to review a new memory suggestion.',
                      kind: 'memory_suggestion',
                      category: 'MEMORY_SUGGESTION',
                      memoryId: job.payload.memoryId,
                      count: suggestionCount,
                    }
                  : undefined,
            );
          }

          if (res.delivered) {
            deliveredCount++;
          } else {
            failureStatuses.push(res.status);
            if (res.retryable) {
              anyRetryable = true;
              if (res.retryAfterSeconds && res.retryAfterSeconds > maxRetryAfterSeconds) {
                maxRetryAfterSeconds = res.retryAfterSeconds;
              }
            }
            if (res.removeToken) {
              await pruneStaleDeviceToken(pool, job.workspace_id, target.token);
              logger.info(
                { jobType: job.job_type, pushMode, status: res.status },
                'Pruned unregistered or invalid APNs device token',
              );
            } else {
              logger.warn(
                {
                  approvalId: job.payload.approvalId,
                  memoryId: job.payload.memoryId,
                  jobType: job.job_type,
                  pushMode,
                  status: res.status,
                },
                'Push notification delivery skipped or failed',
              );
            }
          }
        }

        const onlyUnconfigured =
          failureStatuses.length > 0 && failureStatuses.every((s) => s === 'apns_unconfigured_opaque_skipped');
        if (attemptedCount > 0 && deliveredCount === 0 && !onlyUnconfigured) {
          const errSummary = failureStatuses.join('; ').slice(0, 300);
          if (anyRetryable && job.attempts < 3) {
            const delaySec = Math.min(120, Math.max(maxRetryAfterSeconds, job.attempts === 1 ? 5 : 15));
            await pool.query(
              `UPDATE jobs
               SET status = 'queued',
                   run_after = now() + ($3 || ' seconds')::interval,
                   last_error = $2,
                   updated_at = now()
               WHERE id = $1`,
              [job.id, errSummary, String(delaySec)],
            );
            telemetry.capture('worker_apns_dispatched', {
              outcome: 'retry_queued',
              push_mode: pushMode,
              sandbox: apnsConfig.useSandbox !== false,
            });
            continue;
          }

          await pool.query(
            "UPDATE jobs SET status = 'failed', last_error = $2, updated_at = now() WHERE id = $1",
            [job.id, errSummary],
          );
          telemetry.capture('worker_apns_dispatched', {
            outcome: 'failed',
            push_mode: pushMode,
            sandbox: apnsConfig.useSandbox !== false,
          });
          continue;
        }
        if (onlyUnconfigured) {
          await pool.query(
            "UPDATE jobs SET status = 'completed', last_error = $2, updated_at = now() WHERE id = $1",
            [job.id, 'apns_unconfigured_opaque_skipped'],
          );
          telemetry.capture('worker_apns_dispatched', {
            outcome: 'unconfigured',
            push_mode: pushMode,
            sandbox: apnsConfig.useSandbox !== false,
          });
          processedJobs++;
          continue;
        }
        if (attemptedCount === 0 && coalescedCount > 0) {
          await pool.query(
            "UPDATE jobs SET status = 'completed', last_error = NULL, updated_at = now() WHERE id = $1",
            [job.id],
          );
          processedJobs++;
          continue;
        }
        if (deliveredCount > 0) {
          telemetry.capture('worker_apns_dispatched', {
            outcome: 'delivered',
            push_mode: pushMode,
            sandbox: apnsConfig.useSandbox !== false,
          });
        }
      } else if (job.job_type === 'memory.backfill_embeddings') {
        await backfillMissingEmbeddingsBatch(pool, job.workspace_id, job.payload.batchSize ?? 32);
      } else if (job.job_type === 'memory.sync_graph') {
        await syncUnindexedMemoryGraphsBatch(pool, job.workspace_id, job.payload.batchSize ?? 25);
      } else if (job.job_type === 'memory.scan_contradictions') {
        await scanWorkspaceContradictions(pool, job.workspace_id);
      } else if (job.job_type === 'memory.compile_briefings' && job.payload.vaultId) {
        await compileVaultBriefing(pool, {
          workspaceId: job.workspace_id,
          vaultId: job.payload.vaultId,
          role: 'glassgate_worker',
        });
      } else if (job.job_type === 'memory.distill_episodes') {
        await distillWorkspaceEpisodes(pool, job.workspace_id);
      } else if (job.job_type === 'memory.sweep_expired') {
        await sweepExpiredWorkspaceMemories(pool, job.workspace_id);
      }
      await pool.query("UPDATE jobs SET status = 'completed', last_error = NULL, updated_at = now() WHERE id = $1", [
        job.id,
      ]);
      processedJobs++;
    } catch (err) {
      await pool.query(
        "UPDATE jobs SET status = 'failed', last_error = $2, updated_at = now() WHERE id = $1",
        [job.id, err instanceof Error ? err.message.slice(0, 300) : 'unknown'],
      );
    }
  }

  const result = {
    expiredApprovals: expApp.rowCount ?? 0,
    expiredLeases: expLeases.rowCount ?? 0,
    purgedReceipts: purged.rowCount ?? 0,
    processedJobs,
  };

  if (result.expiredApprovals + result.expiredLeases + result.purgedReceipts + result.processedJobs > 0) {
    telemetry.capture('worker_sweep_completed', {
      expired_approvals: result.expiredApprovals,
      expired_leases: result.expiredLeases,
      purged_receipts: result.purgedReceipts,
      processed_jobs: result.processedJobs,
    });
  }

  return result;
}

export async function runMemoryMaintenanceSweep(pool: Pool) {
  const wsRes = await pool.query<{ id: string }>('SELECT id FROM workspaces ORDER BY created_at ASC LIMIT 200');
  let expiredMemories = 0;
  let embeddedCount = 0;
  let syncedGraphs = 0;
  let conflictsOpened = 0;
  let skillPromotions = 0;

  for (const ws of wsRes.rows) {
    try {
      const swept = await sweepExpiredWorkspaceMemories(pool, ws.id);
      expiredMemories += swept.expiredMemories;
      const emb = await backfillMissingEmbeddingsBatch(pool, ws.id, 16);
      embeddedCount += emb.embeddedCount;
      const graph = await syncUnindexedMemoryGraphsBatch(pool, ws.id, 16);
      syncedGraphs += graph.syncedMemories;
      const contradictions = await scanWorkspaceContradictions(pool, ws.id);
      conflictsOpened += contradictions.conflictsOpened;
      const distilled = await distillWorkspaceEpisodes(pool, ws.id);
      skillPromotions += distilled.skillPromotionsQueued;
    } catch (err) {
      logger.warn({ workspaceId: ws.id, err }, 'Memory maintenance sweep failed for workspace');
    }
  }

  return { expiredMemories, embeddedCount, syncedGraphs, conflictsOpened, skillPromotions };
}

const isEntrypoint = (() => {
  try {
    const entry = process.argv[1];
    return Boolean(
      entry &&
        (import.meta.url === `file://${entry}` ||
          import.meta.url === `file://${fsSync.realpathSync(entry)}`),
    );
  } catch {
    return false;
  }
})();

if (isEntrypoint) {
  loadDotEnvIfPresent();
  const pool = createPgPool();
  const apnsConfig: ApnsConfig = {
    keyId: process.env.APNS_KEY_ID,
    teamId: process.env.APNS_TEAM_ID,
    bundleId: process.env.APNS_BUNDLE_ID,
    privateKeyPath: process.env.APNS_PRIVATE_KEY_PATH,
    privateKey: process.env.APNS_PRIVATE_KEY,
    useSandbox: process.env.APNS_SANDBOX !== 'false',
  };
  const telemetry = new TelemetryClient({
    config: resolveTelemetryConfig({ service: 'glassgate-worker' }),
  });

  void loadWorkerPushConfig(pool, apnsConfig)
    .then((initialPush) => {
      logger.info(
        {
          pushMode: initialPush.effectiveMode,
          pushConfigured: initialPush.pushConfigured,
          relayHost: initialPush.relayHost,
          bundleId: initialPush.apnsBundleId,
          useSandbox: apnsConfig.useSandbox,
        },
        'Glassgate worker started',
      );
      telemetry.capture('worker_started', {
        apns_configured: initialPush.pushConfigured,
        push_mode: initialPush.effectiveMode,
        sandbox: apnsConfig.useSandbox,
      });
    })
    .catch(() => {
      logger.info({ bundleId: apnsConfig.bundleId }, 'Glassgate worker started');
    });

  const timer = setInterval(() => {
    runWorkerSweep(pool, apnsConfig, telemetry).catch((err) => logger.error({ err }, 'Worker sweep failed'));
  }, 3000);

  const memoryTimer = setInterval(() => {
    runMemoryMaintenanceSweep(pool).catch((err) => logger.error({ err }, 'Memory maintenance sweep failed'));
  }, 5 * 60_000);

  const shutdown = async () => {
    clearInterval(timer);
    clearInterval(memoryTimer);
    await telemetry.shutdown();
    await pool.end();
    process.exit(0);
  };
  process.on('SIGINT', shutdown);
  process.on('SIGTERM', shutdown);
}
