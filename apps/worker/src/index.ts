import fsSync from 'node:fs';
import fs from 'node:fs/promises';
import http2 from 'node:http2';
import path from 'node:path';
import { importPKCS8, SignJWT } from 'jose';
import type { Pool } from 'pg';
import pino from 'pino';
import { createPgPool } from '@glassgate/database';
import { TelemetryClient, createNoopTelemetryClient, resolveTelemetryConfig } from '@glassgate/telemetry';

const logger = pino({ name: 'glassgate-worker' });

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

export async function sendGenericApnsNotification(
  apnsConfig: ApnsConfig,
  deviceToken: string,
  approvalId: string,
  options?: { title?: string; body?: string; kind?: string; category?: string; memoryId?: string; count?: number },
): Promise<{ delivered: boolean; status: string }> {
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
    const finish = (res: { delivered: boolean; status: string }) => {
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
      finish({ delivered: false, status: 'apns_timeout' });
    }, 10_000);

    client.on('error', (err) => {
      clearTimeout(timer);
      try {
        client.close();
      } catch {
        // ignore
      }
      finish({ delivered: false, status: `apns_error:${err.message}` });
    });

    const req = client.request({
      ':method': 'POST',
      ':path': `/3/device/${deviceToken}`,
      authorization: `bearer ${jwt}`,
      'apns-topic': apnsConfig.bundleId,
      'apns-push-type': 'alert',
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
      finish({ delivered: false, status: `apns_req_error:${err.message}` });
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
        finish({
          delivered: false,
          status: trimmedBody ? `http_${status}:${trimmedBody}` : `http_${status}`,
        });
      }
    });
    req.end(payload);
  });
}

export async function runWorkerSweep(
  pool: Pool,
  apnsConfig: ApnsConfig = {},
  telemetry: TelemetryClient = createNoopTelemetryClient('glassgate-worker'),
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

  // 2. Purge retention-expired activity receipts
  const purged = await pool.query('DELETE FROM access_receipts WHERE retain_until <= now()');

  // 3. Process queued jobs using FOR UPDATE SKIP LOCKED
  let processedJobs = 0;
  const jobsRes = await pool.query<{
    id: string;
    workspace_id: string;
    job_type: string;
    payload: { approvalId?: string; memoryId?: string; count?: number };
  }>(
    `UPDATE jobs SET status = 'running', locked_at = now(), attempts = attempts + 1
     WHERE id IN (
       SELECT id FROM jobs
       WHERE status = 'queued' AND run_after <= now()
       ORDER BY created_at ASC
       LIMIT 20
       FOR UPDATE SKIP LOCKED
     )
     RETURNING id, workspace_id, job_type, payload`,
  );

  for (const job of jobsRes.rows) {
    try {
      if (
        (job.job_type === 'apns.notify_approval' && job.payload.approvalId) ||
        job.job_type === 'apns.notify_memory_suggestion' ||
        job.job_type === 'apns.notify_test'
      ) {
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

        const isTest = job.job_type === 'apns.notify_test';
        const isMemorySuggestion = job.job_type === 'apns.notify_memory_suggestion';
        const suggestionCount =
          typeof job.payload.count === 'number' && job.payload.count > 1 ? Math.floor(job.payload.count) : 1;
        let deliveredCount = 0;
        let attemptedCount = 0;
        const failureStatuses: string[] = [];
        for (const target of dedupedTargets.values()) {
          attemptedCount++;
          const useSandbox =
            target.environment === 'production'
              ? false
              : target.environment === 'sandbox'
                ? true
                : apnsConfig.useSandbox;
          const res = await sendGenericApnsNotification(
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
          if (res.delivered) {
            deliveredCount++;
          } else {
            failureStatuses.push(res.status);
            logger.warn(
              {
                approvalId: job.payload.approvalId,
                memoryId: job.payload.memoryId,
                jobType: job.job_type,
                status: res.status,
              },
              'APNs delivery skipped or failed',
            );
          }
        }
        const onlyUnconfigured =
          failureStatuses.length > 0 && failureStatuses.every((s) => s === 'apns_unconfigured_opaque_skipped');
        if (attemptedCount > 0 && deliveredCount === 0 && !onlyUnconfigured) {
          await pool.query(
            "UPDATE jobs SET status = 'failed', last_error = $2, updated_at = now() WHERE id = $1",
            [job.id, failureStatuses.join('; ').slice(0, 300)],
          );
          telemetry.capture('worker_apns_dispatched', {
            outcome: 'failed',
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
            sandbox: apnsConfig.useSandbox !== false,
          });
          processedJobs++;
          continue;
        }
        if (attemptedCount === 0) {
          await pool.query(
            "UPDATE jobs SET status = 'completed', last_error = $2, updated_at = now() WHERE id = $1",
            [job.id, 'no_active_push_subscriptions'],
          );
          telemetry.capture('worker_apns_dispatched', {
            outcome: 'no_subscriptions',
            sandbox: apnsConfig.useSandbox !== false,
          });
          processedJobs++;
          continue;
        }
        if (deliveredCount > 0) {
          telemetry.capture('worker_apns_dispatched', {
            outcome: 'delivered',
            sandbox: apnsConfig.useSandbox !== false,
          });
        }
      }
      await pool.query("UPDATE jobs SET status = 'completed', last_error = NULL, updated_at = now() WHERE id = $1", [job.id]);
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

  if (
    result.expiredApprovals + result.expiredLeases + result.purgedReceipts + result.processedJobs > 0
  ) {
    telemetry.capture('worker_sweep_completed', {
      expired_approvals: result.expiredApprovals,
      expired_leases: result.expiredLeases,
      purged_receipts: result.purgedReceipts,
      processed_jobs: result.processedJobs,
    });
  }

  return result;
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
  const apnsConfigured = Boolean(
    apnsConfig.keyId && apnsConfig.teamId && apnsConfig.bundleId && (apnsConfig.privateKeyPath || apnsConfig.privateKey),
  );

  logger.info(
    {
      apnsConfigured,
      bundleId: apnsConfig.bundleId,
      useSandbox: apnsConfig.useSandbox,
    },
    'Glassgate worker started',
  );
  telemetry.capture('worker_started', {
    apns_configured: apnsConfigured,
    sandbox: apnsConfig.useSandbox,
  });
  const timer = setInterval(() => {
    runWorkerSweep(pool, apnsConfig, telemetry).catch((err) => logger.error({ err }, 'Worker sweep failed'));
  }, 3000);

  const shutdown = async () => {
    clearInterval(timer);
    await telemetry.shutdown();
    await pool.end();
    process.exit(0);
  };
  process.on('SIGINT', shutdown);
  process.on('SIGTERM', shutdown);
}
