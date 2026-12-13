import type { Pool } from 'pg';
import { withWorkspaceTransaction } from '@glassgate/database';
import {
  MCP_EVENT_SECRET_ROTATION_GRACE_MS,
  type McpEventOccurrence,
} from '@glassgate/contracts';
import {
  RootKeyring,
  SecretHandle,
  decryptEnvelopeSecret,
  encryptEnvelopeSecret,
  normalizeAllowedHosts,
} from '@glassgate/credentials';
import {
  recordAccessReceipt,
  sendBearerWakeWebhook,
  sendSignedWebhookEvent,
  type PinnedHttpsOptions,
} from '@glassgate/integrations';

const RETRY_BACKOFF_SECONDS = [5, 20, 60, 180, 420] as const;
const MAX_DELIVERY_ATTEMPTS = RETRY_BACKOFF_SECONDS.length;
const AUTO_SUSPEND_CONSECUTIVE_FAILURES = 20;

export async function sealEventSubscriptionSecret(
  pool: Pool,
  keyring: RootKeyring,
  input: {
    workspaceId: string;
    subscriptionPk: string;
    callbackHost: string;
    secretKind: 'standard_webhook' | 'bearer_token';
    secretPlaintext: string;
  },
): Promise<{ keyVersion: number; rotated: boolean }> {
  const canonicalHosts = normalizeAllowedHosts([input.callbackHost]);
  const env = encryptEnvelopeSecret({
    keyring,
    workspaceId: input.workspaceId,
    credentialRefId: input.subscriptionPk,
    plaintext: input.secretPlaintext,
    allowedHosts: canonicalHosts,
  });

  let rotated = false;
  await withWorkspaceTransaction(
    pool,
    input.workspaceId,
    async (client) => {
      const existingRes = await client.query<{
        key_version: number;
        wrapped_dek: Buffer;
        dek_nonce: Buffer;
        ciphertext: Buffer;
        data_nonce: Buffer;
        auth_tag: Buffer;
        allowed_hosts: string[] | null;
      }>(
        `SELECT key_version, wrapped_dek, dek_nonce, ciphertext, data_nonce, auth_tag, allowed_hosts
         FROM mcp_event_subscription_secrets
         WHERE workspace_id = $1 AND subscription_pk = $2
         FOR UPDATE`,
        [input.workspaceId, input.subscriptionPk],
      );
      const existing = existingRes.rows[0];

      if (!existing) {
        await client.query(
          `INSERT INTO mcp_event_subscription_secrets (
             workspace_id, subscription_pk, secret_kind, allowed_hosts,
             key_version, wrapped_dek, dek_nonce, ciphertext, data_nonce, auth_tag, updated_at
           ) VALUES ($1,$2,$3,$4::jsonb,$5,$6,$7,$8,$9,$10,now())`,
          [
            input.workspaceId,
            input.subscriptionPk,
            input.secretKind,
            JSON.stringify(canonicalHosts),
            env.keyVersion,
            env.wrappedDek,
            env.dekNonce,
            env.ciphertext,
            env.dataNonce,
            env.authTag,
          ],
        );
        return;
      }

      // Check whether the secret actually changed so we only retain a dual-sign grace window on real rotation
      let changed = true;
      try {
        const prevPlain = decryptEnvelopeSecret({
          keyring,
          workspaceId: input.workspaceId,
          credentialRefId: input.subscriptionPk,
          envelope: {
            keyVersion: existing.key_version,
            wrappedDek: existing.wrapped_dek,
            dekNonce: existing.dek_nonce,
            ciphertext: existing.ciphertext,
            dataNonce: existing.data_nonce,
            authTag: existing.auth_tag,
          },
          allowedHosts: Array.isArray(existing.allowed_hosts) ? existing.allowed_hosts : canonicalHosts,
        });
        changed = prevPlain !== input.secretPlaintext;
      } catch {
        changed = true;
      }

      rotated = changed;
      if (changed) {
        const prevExpiresAt = new Date(Date.now() + MCP_EVENT_SECRET_ROTATION_GRACE_MS);
        await client.query(
          `UPDATE mcp_event_subscription_secrets
           SET secret_kind = $3,
               allowed_hosts = $4::jsonb,
               prev_key_version = key_version,
               prev_wrapped_dek = wrapped_dek,
               prev_dek_nonce = dek_nonce,
               prev_ciphertext = ciphertext,
               prev_data_nonce = data_nonce,
               prev_auth_tag = auth_tag,
               prev_expires_at = $11,
               key_version = $5,
               wrapped_dek = $6,
               dek_nonce = $7,
               ciphertext = $8,
               data_nonce = $9,
               auth_tag = $10,
               updated_at = now()
           WHERE workspace_id = $1 AND subscription_pk = $2`,
          [
            input.workspaceId,
            input.subscriptionPk,
            input.secretKind,
            JSON.stringify(canonicalHosts),
            env.keyVersion,
            env.wrappedDek,
            env.dekNonce,
            env.ciphertext,
            env.dataNonce,
            env.authTag,
            prevExpiresAt,
          ],
        );
      } else {
        await client.query(
          `UPDATE mcp_event_subscription_secrets
           SET secret_kind = $3,
               allowed_hosts = $4::jsonb,
               updated_at = now()
           WHERE workspace_id = $1 AND subscription_pk = $2`,
          [input.workspaceId, input.subscriptionPk, input.secretKind, JSON.stringify(canonicalHosts)],
        );
      }
    },
    { role: 'glassgate_executor' },
  );

  return { keyVersion: env.keyVersion, rotated };
}

export async function deleteEventSubscriptionSecret(
  pool: Pool,
  workspaceId: string,
  subscriptionPk: string,
): Promise<void> {
  await withWorkspaceTransaction(
    pool,
    workspaceId,
    async (client) => {
      await client.query(
        'DELETE FROM mcp_event_subscription_secrets WHERE workspace_id = $1 AND subscription_pk = $2',
        [workspaceId, subscriptionPk],
      );
    },
    { role: 'glassgate_executor' },
  );
}

export interface EventDeliverySweepResult {
  claimed: number;
  delivered: number;
  retried: number;
  abandoned: number;
  blocked: number;
}

interface ClaimedDeliveryRow {
  delivery_id: string;
  subscription_pk: string;
  event_id: string;
  event_name: string;
  event_seq: string | null;
  payload_json: McpEventOccurrence;
  attempts: number;
  subscription_id: string;
  principal_kind: 'harness' | 'agent' | 'target';
  principal_id: string;
  agent_id: string | null;
  target_kind: 'mcp_webhook' | 'grok_bot_webhook';
  callback_url: string;
  callback_host: string;
  opaque_wake: boolean;
  sub_status: string;
  sub_security_epoch: string;
  sub_expires_at: Date | null;
  consecutive_failures: number;
}

/**
 * Claims and dispatches due outbound MCP Event webhook & wake-target deliveries.
 * Runs exclusively under `glassgate_executor` so `whsec_` and wake bearer secrets
 * never leave the isolated executor process.
 */
export async function runEventDeliverySweep(
  pool: Pool,
  keyring: RootKeyring | undefined,
  options?: {
    workspaceId?: string;
    limitPerWorkspace?: number;
    allowInsecureLocalForTest?: boolean;
    pinnedOptions?: PinnedHttpsOptions;
  },
): Promise<EventDeliverySweepResult> {
  const totals: EventDeliverySweepResult = {
    claimed: 0,
    delivered: 0,
    retried: 0,
    abandoned: 0,
    blocked: 0,
  };
  if (!keyring) return totals;

  const limit = Math.min(Math.max(options?.limitPerWorkspace ?? 20, 1), 100);
  const wsIds: string[] = options?.workspaceId
    ? [options.workspaceId]
    : (await pool.query<{ id: string }>('SELECT id FROM workspaces ORDER BY created_at ASC')).rows.map((r) => r.id);

  for (const workspaceId of wsIds) {
    // 1. Claim due deliveries inside FORCE RLS transaction
    const claimed = await withWorkspaceTransaction(
      pool,
      workspaceId,
      async (client) => {
        // Reclaim stale 'delivering' locks older than 2 minutes (crash recovery)
        await client.query(
          `UPDATE mcp_event_deliveries
           SET status = 'queued', locked_at = NULL, updated_at = now()
           WHERE workspace_id = $1 AND status = 'delivering' AND locked_at < now() - interval '2 minutes'`,
          [workspaceId],
        );

        const res = await client.query<ClaimedDeliveryRow>(
          `WITH due AS (
             SELECT id
             FROM mcp_event_deliveries
             WHERE workspace_id = $1
               AND status = 'queued'
               AND next_attempt_at <= now()
             ORDER BY next_attempt_at ASC, created_at ASC
             LIMIT $2
             FOR UPDATE SKIP LOCKED
           ),
           updated AS (
             UPDATE mcp_event_deliveries d
             SET status = 'delivering',
                 attempts = d.attempts + 1,
                 locked_at = now(),
                 updated_at = now()
             FROM due
             WHERE d.id = due.id
             RETURNING d.id, d.subscription_pk, d.event_id, d.event_name, d.event_seq, d.payload_json, d.attempts
           )
           SELECT u.id AS delivery_id,
                  u.subscription_pk,
                  u.event_id,
                  u.event_name,
                  u.event_seq,
                  u.payload_json,
                  u.attempts,
                  s.subscription_id,
                  s.principal_kind,
                  s.principal_id,
                  s.agent_id,
                  s.target_kind,
                  s.callback_url,
                  s.callback_host,
                  s.opaque_wake,
                  s.status AS sub_status,
                  s.security_epoch AS sub_security_epoch,
                  s.expires_at AS sub_expires_at,
                  s.consecutive_failures
           FROM updated u
           JOIN mcp_event_subscriptions s
             ON s.workspace_id = $1 AND s.id = u.subscription_pk`,
          [workspaceId, limit],
        );
        return res.rows;
      },
      { role: 'glassgate_executor' },
    );

    if (claimed.length === 0) continue;
    totals.claimed += claimed.length;

    for (const row of claimed) {
      // 2. Live fail-closed authorization & revocation re-check + secret unwrap inside RLS transaction
      const authAndSecrets = await withWorkspaceTransaction(
        pool,
        workspaceId,
        async (client) => {
          const secRes = await client.query<{
            locked_down: boolean;
            security_epoch: string;
            workspace_suspended: boolean;
          }>(
            `SELECT sec.locked_down, sec.security_epoch, w.suspended AS workspace_suspended
             FROM security_state sec
             JOIN workspaces w ON w.id = $1
             WHERE sec.id = 1`,
            [workspaceId],
          );
          const sec = secRes.rows[0];
          if (!sec || sec.locked_down || sec.workspace_suspended) {
            return { allowed: false as const, blockReason: 'lockdown_or_suspended' };
          }
          if (Number(row.sub_security_epoch) !== Number(sec.security_epoch)) {
            await client.query(
              `UPDATE mcp_event_subscriptions
               SET status = 'revoked', last_error_code = 'epoch_mismatch', updated_at = now()
               WHERE workspace_id = $1 AND id = $2`,
              [workspaceId, row.subscription_pk],
            );
            return { allowed: false as const, blockReason: 'epoch_mismatch' };
          }
          if (row.sub_status !== 'active') {
            return { allowed: false as const, blockReason: `subscription_${row.sub_status}` };
          }
          if (row.sub_expires_at && row.sub_expires_at.getTime() <= Date.now()) {
            await client.query(
              `UPDATE mcp_event_subscriptions
               SET status = 'expired', updated_at = now()
               WHERE workspace_id = $1 AND id = $2`,
              [workspaceId, row.subscription_pk],
            );
            return { allowed: false as const, blockReason: 'subscription_expired' };
          }

          if (row.agent_id) {
            const agRes = await client.query<{
              status: string;
              revoked_at: Date | null;
              expiry_disabled: boolean;
              expires_at: Date | null;
            }>(
              `SELECT status, revoked_at, expiry_disabled, expires_at
               FROM agents
               WHERE workspace_id = $1 AND id = $2`,
              [workspaceId, row.agent_id],
            );
            const ag = agRes.rows[0];
            if (
              !ag ||
              ag.status !== 'active' ||
              ag.revoked_at !== null ||
              (!ag.expiry_disabled && ag.expires_at && ag.expires_at.getTime() <= Date.now())
            ) {
              await client.query(
                `UPDATE mcp_event_subscriptions
                 SET status = 'revoked', last_error_code = 'agent_revoked', updated_at = now()
                 WHERE workspace_id = $1 AND id = $2`,
                [workspaceId, row.subscription_pk],
              );
              return { allowed: false as const, blockReason: 'agent_revoked' };
            }
          }

          if (row.principal_kind === 'harness') {
            const hRes = await client.query<{
              status: string;
              revoked_at: Date | null;
              expiry_disabled: boolean;
              expires_at: Date | null;
            }>(
              `SELECT status, revoked_at, expiry_disabled, expires_at
               FROM harnesses
               WHERE id = $1`,
              [row.principal_id],
            );
            const h = hRes.rows[0];
            if (
              !h ||
              h.status !== 'active' ||
              h.revoked_at !== null ||
              (!h.expiry_disabled && h.expires_at && h.expires_at.getTime() <= Date.now())
            ) {
              await client.query(
                `UPDATE mcp_event_subscriptions
                 SET status = 'revoked', last_error_code = 'harness_revoked', updated_at = now()
                 WHERE workspace_id = $1 AND id = $2`,
                [workspaceId, row.subscription_pk],
              );
              return { allowed: false as const, blockReason: 'harness_revoked' };
            }
          }

          const secretRes = await client.query<{
            secret_kind: 'standard_webhook' | 'bearer_token';
            allowed_hosts: string[] | null;
            key_version: number;
            wrapped_dek: Buffer;
            dek_nonce: Buffer;
            ciphertext: Buffer;
            data_nonce: Buffer;
            auth_tag: Buffer;
            prev_key_version: number | null;
            prev_wrapped_dek: Buffer | null;
            prev_dek_nonce: Buffer | null;
            prev_ciphertext: Buffer | null;
            prev_data_nonce: Buffer | null;
            prev_auth_tag: Buffer | null;
            prev_expires_at: Date | null;
          }>(
            `SELECT secret_kind, allowed_hosts,
                    key_version, wrapped_dek, dek_nonce, ciphertext, data_nonce, auth_tag,
                    prev_key_version, prev_wrapped_dek, prev_dek_nonce, prev_ciphertext, prev_data_nonce, prev_auth_tag, prev_expires_at
             FROM mcp_event_subscription_secrets
             WHERE workspace_id = $1 AND subscription_pk = $2`,
            [workspaceId, row.subscription_pk],
          );
          const sRow = secretRes.rows[0];
          if (!sRow) {
            return { allowed: false as const, blockReason: 'secret_missing' };
          }

          const hosts = Array.isArray(sRow.allowed_hosts) && sRow.allowed_hosts.length > 0
            ? sRow.allowed_hosts
            : [row.callback_host];
          const primaryPlain = decryptEnvelopeSecret({
            keyring,
            workspaceId,
            credentialRefId: row.subscription_pk,
            envelope: {
              keyVersion: sRow.key_version,
              wrappedDek: sRow.wrapped_dek,
              dekNonce: sRow.dek_nonce,
              ciphertext: sRow.ciphertext,
              dataNonce: sRow.data_nonce,
              authTag: sRow.auth_tag,
            },
            allowedHosts: hosts,
          });
          const primaryHandle = new SecretHandle(primaryPlain, {
            alias: row.subscription_pk,
            provider: 'mcp_event_webhook',
            allowedHosts: hosts,
            allowedHeaders: [sRow.secret_kind === 'bearer_token' ? 'Authorization' : 'webhook-signature'],
          });

          let prevHandle: SecretHandle | undefined;
          if (
            sRow.prev_expires_at &&
            sRow.prev_expires_at.getTime() > Date.now() &&
            sRow.prev_key_version !== null &&
            sRow.prev_wrapped_dek &&
            sRow.prev_dek_nonce &&
            sRow.prev_ciphertext &&
            sRow.prev_data_nonce &&
            sRow.prev_auth_tag
          ) {
            try {
              const prevPlain = decryptEnvelopeSecret({
                keyring,
                workspaceId,
                credentialRefId: row.subscription_pk,
                envelope: {
                  keyVersion: sRow.prev_key_version,
                  wrappedDek: sRow.prev_wrapped_dek,
                  dekNonce: sRow.prev_dek_nonce,
                  ciphertext: sRow.prev_ciphertext,
                  dataNonce: sRow.prev_data_nonce,
                  authTag: sRow.prev_auth_tag,
                },
                allowedHosts: hosts,
              });
              prevHandle = new SecretHandle(prevPlain, {
                alias: `${row.subscription_pk}:prev`,
                provider: 'mcp_event_webhook',
                allowedHosts: hosts,
                allowedHeaders: ['webhook-signature'],
              });
            } catch {
              prevHandle = undefined;
            }
          }

          return {
            allowed: true as const,
            secretKind: sRow.secret_kind,
            primaryHandle,
            prevHandle,
          };
        },
        { role: 'glassgate_executor' },
      );

      if (!authAndSecrets.allowed) {
        totals.blocked += 1;
        await withWorkspaceTransaction(
          pool,
          workspaceId,
          async (client) => {
            await client.query(
              `UPDATE mcp_event_deliveries
               SET status = 'blocked',
                   last_error_code = $3,
                   locked_at = NULL,
                   updated_at = now()
               WHERE workspace_id = $1 AND id = $2`,
              [workspaceId, row.delivery_id, authAndSecrets.blockReason],
            );
            await recordAccessReceipt(client, {
              workspaceId,
              agentId: row.agent_id ?? undefined,
              adapter: row.target_kind,
              action: 'mcp.events.deliver',
              stage: 'blocked',
              plainSummary: `Blocked webhook delivery for ${row.event_name} to ${row.callback_host} (${authAndSecrets.blockReason}).`,
              coverageMode: 'native_resource',
              policyRevision: 1,
              destination: row.callback_host,
              resultStatus: `blocked:${authAndSecrets.blockReason}`,
              traceId: row.event_id,
            });
          },
          { role: 'glassgate_executor' },
        );
        continue;
      }

      // 3. Execute signed outbound HTTP POST (strictly outside DB transaction)
      const allowLocal = Boolean(options?.allowInsecureLocalForTest);
      const pinnedOpts: PinnedHttpsOptions = {
        ...options?.pinnedOptions,
        allowedHosts: [row.callback_host],
        allowInsecureLocalForTest: allowLocal,
      };

      const outcome =
        row.target_kind === 'grok_bot_webhook' || authAndSecrets.secretKind === 'bearer_token'
          ? await sendBearerWakeWebhook(
              {
                callbackUrl: row.callback_url,
                bearerToken: authAndSecrets.primaryHandle.exposeForRequest({
                  url: row.callback_url,
                  headerName: 'Authorization',
                  allowInsecureLocal: allowLocal,
                }),
                event: row.payload_json,
                opaqueWake: row.opaque_wake,
              },
              pinnedOpts,
            )
          : await sendSignedWebhookEvent(
              {
                subscriptionId: row.subscription_id,
                callbackUrl: row.callback_url,
                secret: authAndSecrets.primaryHandle.exposeForRequest({
                  url: row.callback_url,
                  headerName: 'webhook-signature',
                  allowInsecureLocal: allowLocal,
                }),
                previousSecret: authAndSecrets.prevHandle?.exposeForRequest({
                  url: row.callback_url,
                  headerName: 'webhook-signature',
                  allowInsecureLocal: allowLocal,
                }),
                event: row.payload_json,
                opaqueWake: row.opaque_wake,
              },
              pinnedOpts,
            );

      // 4. Persist outcome, retry schedule, health counters & metadata-only receipt
      await withWorkspaceTransaction(
        pool,
        workspaceId,
        async (client) => {
          if (outcome.accepted) {
            totals.delivered += 1;
            await client.query(
              `UPDATE mcp_event_deliveries
               SET status = 'delivered',
                   last_http_status = $3,
                   last_error_code = NULL,
                   locked_at = NULL,
                   updated_at = now()
               WHERE workspace_id = $1 AND id = $2`,
              [workspaceId, row.delivery_id, outcome.status ?? 200],
            );
            await client.query(
              `UPDATE mcp_event_subscriptions
               SET last_delivered_at = now(),
                   last_error_code = NULL,
                   failed_since = NULL,
                   consecutive_failures = 0,
                   updated_at = now()
               WHERE workspace_id = $1 AND id = $2`,
              [workspaceId, row.subscription_pk],
            );
          } else if (outcome.retryable && row.attempts < MAX_DELIVERY_ATTEMPTS) {
            totals.retried += 1;
            const delaySec = RETRY_BACKOFF_SECONDS[Math.min(row.attempts - 1, RETRY_BACKOFF_SECONDS.length - 1)] ?? 60;
            await client.query(
              `UPDATE mcp_event_deliveries
               SET status = 'queued',
                   last_http_status = $3,
                   last_error_code = $4,
                   next_attempt_at = now() + ($5::int * interval '1 second'),
                   locked_at = NULL,
                   updated_at = now()
               WHERE workspace_id = $1 AND id = $2`,
              [workspaceId, row.delivery_id, outcome.status ?? null, outcome.errorCode ?? 'http_5xx', delaySec],
            );
            await client.query(
              `UPDATE mcp_event_subscriptions
               SET last_error_code = $3,
                   failed_since = COALESCE(failed_since, now()),
                   consecutive_failures = consecutive_failures + 1,
                   updated_at = now()
               WHERE workspace_id = $1 AND id = $2`,
              [workspaceId, row.subscription_pk, outcome.errorCode ?? 'http_5xx'],
            );
          } else {
            totals.abandoned += 1;
            await client.query(
              `UPDATE mcp_event_deliveries
               SET status = 'abandoned',
                   last_http_status = $3,
                   last_error_code = $4,
                   locked_at = NULL,
                   updated_at = now()
               WHERE workspace_id = $1 AND id = $2`,
              [workspaceId, row.delivery_id, outcome.status ?? null, outcome.errorCode ?? 'http_5xx'],
            );
            const nextFailures = row.consecutive_failures + 1;
            const shouldSuspend = nextFailures >= AUTO_SUSPEND_CONSECUTIVE_FAILURES;
            await client.query(
              `UPDATE mcp_event_subscriptions
               SET last_error_code = $3,
                   failed_since = COALESCE(failed_since, now()),
                   consecutive_failures = $4,
                   status = CASE WHEN $5 THEN 'suspended' ELSE status END,
                   updated_at = now()
               WHERE workspace_id = $1 AND id = $2`,
              [workspaceId, row.subscription_pk, outcome.errorCode ?? 'http_5xx', nextFailures, shouldSuspend],
            );
          }

          await recordAccessReceipt(client, {
            workspaceId,
            agentId: row.agent_id ?? undefined,
            adapter: row.target_kind,
            action: 'mcp.events.deliver',
            stage: outcome.accepted ? 'delivered_to_agent' : 'delivery_unknown',
            plainSummary: outcome.accepted
              ? `Delivered MCP event ${row.event_name} to ${row.callback_host} (HTTP ${outcome.status ?? 200}).`
              : `Failed delivering MCP event ${row.event_name} to ${row.callback_host} (${outcome.errorCode ?? 'error'}).`,
            coverageMode: 'native_resource',
            policyRevision: 1,
            destination: row.callback_host,
            resultStatus: outcome.accepted ? `http_${outcome.status ?? 200}` : (outcome.errorCode ?? 'failed'),
            traceId: row.event_id,
          });
        },
        { role: 'glassgate_executor' },
      );
    }
  }

  return totals;
}
