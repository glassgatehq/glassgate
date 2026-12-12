import type { FastifyInstance } from 'fastify';
import type { Pool } from 'pg';
import { z } from 'zod';
import {
  checkPushRelayHealth,
  enrollWithPushRelay,
  normalizeAndValidateRelayBaseUrl,
  OFFICIAL_PUSH_RELAY_BASE_URL,
  resolveEffectivePushConfig,
  SsrfBlockedError,
  type InstancePushDbRow,
  type ResolvedPushConfig,
} from '@glassgate/integrations';
import type { TelemetryClient } from '@glassgate/telemetry';
import { requireHuman } from '../auth-middleware.js';
import type { ApiConfig } from '../config.js';

export interface PublicPushSettingsResponse {
  isInstanceOwner: boolean;
  hostedMode: boolean;
  effectiveMode: 'off' | 'relay' | 'direct_apns';
  pushConfigured: boolean;
  canConfigure: boolean;
  // Owner-only operational fields
  mode?: 'off' | 'relay' | 'direct_apns';
  managedByEnv?: boolean;
  relayPreset?: 'official' | 'custom';
  relayUrl?: string;
  defaultRelayUrl?: string;
  relayHost?: string | null;
  relayAuthMode?: 'ed25519_pop' | 'static_bearer';
  relayInstanceId?: string | null;
  hasRelayCredentials?: boolean;
  relayCertExpiresAt?: string | null;
  directApnsEnvReady?: boolean;
  apnsBundleId?: string;
  apnsSandboxDefault?: boolean;
  stepUpVerified?: boolean;
  updatedAt?: string | null;
}

export async function readApiPushSettings(
  pool: Pool,
  config: ApiConfig,
): Promise<{ resolved: ResolvedPushConfig; updatedAt: string | null }> {
  // Query ONLY non-secret metadata columns (PostgreSQL ACL strictly denies glassgate_app SELECT on secret columns)
  const dbRes = await pool
    .query<InstancePushDbRow>(
      `SELECT mode, relay_preset, relay_url, relay_auth_mode, relay_instance_id,
              relay_public_key_spki, relay_certificate, relay_cert_expires_at,
              relay_cert_renew_after, has_relay_credentials, updated_by, updated_at
       FROM instance_push_settings
       WHERE id = 1`,
    )
    .catch(() => ({ rows: [] as InstancePushDbRow[] }));

  const row = dbRes.rows[0] ?? null;
  const resolved = resolveEffectivePushConfig({
    env: {
      hostedMode: config.hostedMode,
      pushModeEnv: process.env.GLASSGATE_PUSH_MODE,
      pushRelayUrlEnv: process.env.GLASSGATE_PUSH_RELAY_URL,
      pushRelayTokenEnv: process.env.GLASSGATE_PUSH_RELAY_TOKEN,
      apnsKeyId: process.env.APNS_KEY_ID,
      apnsTeamId: process.env.APNS_TEAM_ID,
      apnsBundleId: process.env.APNS_BUNDLE_ID,
      apnsSandboxDefault: process.env.APNS_SANDBOX !== 'false',
    },
    dbRow: row,
    requireApnsPrivateKey: false,
  });

  const updatedAt =
    row?.updated_at instanceof Date
      ? row.updated_at.toISOString()
      : typeof row?.updated_at === 'string'
        ? row.updated_at
        : null;

  return { resolved, updatedAt };
}

function formatOwnerPushSettings(
  resolved: ResolvedPushConfig,
  updatedAt: string | null,
  stepUpVerified: boolean,
): PublicPushSettingsResponse {
  return {
    isInstanceOwner: true,
    hostedMode: resolved.hostedMode,
    effectiveMode: resolved.effectiveMode,
    pushConfigured: resolved.pushConfigured,
    canConfigure: !resolved.hostedMode && !resolved.managedByEnv,
    mode: resolved.savedMode,
    managedByEnv: resolved.managedByEnv,
    relayPreset: resolved.relayPreset,
    relayUrl: resolved.relayBaseUrl,
    defaultRelayUrl: OFFICIAL_PUSH_RELAY_BASE_URL,
    relayHost: resolved.relayHost,
    relayAuthMode: resolved.relayAuthMode,
    relayInstanceId: resolved.relayInstanceId,
    hasRelayCredentials: resolved.hasRelayCredentials,
    relayCertExpiresAt: resolved.relayCertExpiresAt,
    directApnsEnvReady: resolved.directApnsEnvReady,
    apnsBundleId: resolved.apnsBundleId,
    apnsSandboxDefault: resolved.apnsSandboxDefault,
    stepUpVerified,
    updatedAt,
  };
}

export function registerPushSettingsRoutes(
  app: FastifyInstance,
  pool: Pool,
  config: ApiConfig,
  telemetry: TelemetryClient,
): void {
  const relayRequestOptions = {
    allowInsecureLocalForTest: Boolean(config.allowLocalPushRelayForTest),
    customRequester: config.pushRelayRequester,
  };

  app.get('/v1/instance/push-settings', async (req, reply) => {
    const human = await requireHuman(pool, req, reply);
    if (!human) return;

    const { resolved, updatedAt } = await readApiPushSettings(pool, config);
    if (human.role !== 'owner') {
      return {
        isInstanceOwner: false,
        hostedMode: resolved.hostedMode,
        effectiveMode: resolved.effectiveMode,
        pushConfigured: resolved.pushConfigured,
        canConfigure: false,
      } satisfies PublicPushSettingsResponse;
    }

    return formatOwnerPushSettings(resolved, updatedAt, human.stepUpVerified);
  });

  app.patch('/v1/instance/push-settings', async (req, reply) => {
    const human = await requireHuman(pool, req, reply);
    if (!human) return;
    if (human.role !== 'owner') {
      return reply.code(403).send({
        code: 'FORBIDDEN',
        message: 'Only the instance owner can configure push notifications.',
        requestId: req.id,
      });
    }
    if (human.authMethod === 'device_enroll' || human.authMethod === 'recovery') {
      return reply.code(403).send({
        code: 'FORBIDDEN_SESSION',
        message: 'Sign in via the Web Cockpit to update instance push settings.',
        requestId: req.id,
      });
    }

    const current = await readApiPushSettings(pool, config);
    if (current.resolved.hostedMode) {
      return reply.code(403).send({
        code: 'HOSTED_MODE_LOCKED',
        message: 'Push notifications are managed automatically on hosted Glassgate.',
        requestId: req.id,
      });
    }
    if (current.resolved.managedByEnv) {
      return reply.code(403).send({
        code: 'ENV_MANAGED',
        message: 'Push settings are locked by GLASSGATE_PUSH_MODE in server environment variables.',
        requestId: req.id,
      });
    }

    const body = z
      .object({
        mode: z.enum(['off', 'relay', 'direct_apns']),
        relayPreset: z.enum(['official', 'custom']).optional(),
        relayUrl: z.string().trim().max(512).optional(),
        relayAuthMode: z.enum(['ed25519_pop', 'static_bearer']).optional(),
        relayBearerToken: z.string().trim().min(16).max(512).optional(),
        clearRelayCredentials: z.boolean().optional(),
      })
      .parse(req.body ?? {});

    if (body.mode === 'direct_apns' && !current.resolved.directApnsEnvReady) {
      return reply.code(400).send({
        code: 'APNS_ENV_NOT_CONFIGURED',
        message:
          'Direct APNs requires APNS_KEY_ID, APNS_TEAM_ID, and APNS_BUNDLE_ID on api/worker plus APNS_PRIVATE_KEY on worker.',
        requestId: req.id,
      });
    }

    const nextPreset = body.relayPreset ?? current.resolved.relayPreset;
    const nextAuthMode =
      nextPreset === 'official' ? 'ed25519_pop' : body.relayAuthMode ?? current.resolved.relayAuthMode;

    // Require fresh Passkey / session step-up when configuring a custom relay URL to prevent stale-session token harvesting
    if (body.mode === 'relay' && nextPreset === 'custom' && !human.stepUpVerified) {
      return reply.code(403).send({
        code: 'STEP_UP_REQUIRED',
        message: 'Verify your passkey before configuring a custom push relay URL.',
        requestId: req.id,
      });
    }

    let normalizedCustomUrl: string | null = current.resolved.relayPreset === 'custom' ? current.resolved.relayBaseUrl : null;
    if (nextPreset === 'official') {
      normalizedCustomUrl = OFFICIAL_PUSH_RELAY_BASE_URL;
    } else if (body.relayUrl !== undefined) {
      try {
        normalizedCustomUrl = await normalizeAndValidateRelayBaseUrl(body.relayUrl, relayRequestOptions);
      } catch (err) {
        return reply.code(400).send({
          code: err instanceof SsrfBlockedError ? 'SSRF_BLOCKED' : 'INVALID_RELAY_URL',
          message: err instanceof Error ? err.message : 'Invalid custom relay URL.',
          requestId: req.id,
        });
      }
    } else if (body.mode === 'relay' && !normalizedCustomUrl) {
      return reply.code(400).send({
        code: 'INVALID_RELAY_URL',
        message: 'A valid HTTPS custom relay URL is required.',
        requestId: req.id,
      });
    }

    // Separate UPDATE branches so glassgate_app NEVER references secret columns on the RHS of SQL expressions
    if (body.clearRelayCredentials) {
      await pool.query(
        `UPDATE instance_push_settings
         SET mode = $1,
             relay_preset = $2,
             relay_url = $3,
             relay_auth_mode = $4,
             relay_instance_id = NULL,
             relay_public_key_spki = NULL,
             relay_certificate = NULL,
             relay_cert_expires_at = NULL,
             relay_cert_renew_after = NULL,
             relay_private_key_pem = NULL,
             relay_bearer_token = NULL,
             has_relay_credentials = false,
             updated_by = $5,
             updated_at = now()
         WHERE id = 1`,
        [body.mode, nextPreset, normalizedCustomUrl, nextAuthMode, human.userId],
      );
    } else if (body.relayBearerToken && nextPreset === 'custom' && nextAuthMode === 'static_bearer') {
      await pool.query(
        `UPDATE instance_push_settings
         SET mode = $1,
             relay_preset = $2,
             relay_url = $3,
             relay_auth_mode = 'static_bearer',
             relay_instance_id = NULL,
             relay_public_key_spki = NULL,
             relay_certificate = NULL,
             relay_cert_expires_at = NULL,
             relay_cert_renew_after = NULL,
             relay_private_key_pem = NULL,
             relay_bearer_token = $4,
             has_relay_credentials = true,
             updated_by = $5,
             updated_at = now()
         WHERE id = 1`,
        [body.mode, nextPreset, normalizedCustomUrl, body.relayBearerToken, human.userId],
      );
    } else {
      await pool.query(
        `UPDATE instance_push_settings
         SET mode = $1,
             relay_preset = $2,
             relay_url = $3,
             relay_auth_mode = $4,
             updated_by = $5,
             updated_at = now()
         WHERE id = 1`,
        [body.mode, nextPreset, normalizedCustomUrl, nextAuthMode, human.userId],
      );
    }

    telemetry.capture('push_settings_updated', { push_mode: body.mode, preset: nextPreset });

    const updated = await readApiPushSettings(pool, config);
    return formatOwnerPushSettings(updated.resolved, updated.updatedAt, human.stepUpVerified);
  });

  app.post(
    '/v1/instance/push-settings/enroll-relay',
    { config: { rateLimit: { max: 8, timeWindow: '1 minute' } } },
    async (req, reply) => {
      const human = await requireHuman(pool, req, reply);
      if (!human) return;
      if (human.role !== 'owner') {
        return reply.code(403).send({
          code: 'FORBIDDEN',
          message: 'Only the instance owner can enroll this server with a push relay.',
          requestId: req.id,
        });
      }
      if (human.authMethod === 'device_enroll' || human.authMethod === 'recovery') {
        return reply.code(403).send({
          code: 'FORBIDDEN_SESSION',
          message: 'Sign in via the Web Cockpit to enable push notifications.',
          requestId: req.id,
        });
      }

      const current = await readApiPushSettings(pool, config);
      if (current.resolved.hostedMode) {
        return reply.code(403).send({
          code: 'HOSTED_MODE_LOCKED',
          message: 'Push notifications are managed automatically on hosted Glassgate.',
          requestId: req.id,
        });
      }
      if (current.resolved.managedByEnv) {
        return reply.code(403).send({
          code: 'ENV_MANAGED',
          message: 'Push settings are locked by GLASSGATE_PUSH_MODE in server environment variables.',
          requestId: req.id,
        });
      }

      const body = z
        .object({
          preset: z.enum(['official', 'custom']).default('official'),
          relayUrl: z.string().trim().max(512).optional(),
        })
        .parse(req.body ?? {});

      let targetBaseUrl = OFFICIAL_PUSH_RELAY_BASE_URL;
      if (body.preset === 'custom') {
        if (!human.stepUpVerified) {
          return reply.code(403).send({
            code: 'STEP_UP_REQUIRED',
            message: 'Verify your passkey before enrolling with a custom push relay URL.',
            requestId: req.id,
          });
        }
        if (!body.relayUrl) {
          return reply.code(400).send({
            code: 'INVALID_RELAY_URL',
            message: 'Custom relay URL is required.',
            requestId: req.id,
          });
        }
        try {
          targetBaseUrl = await normalizeAndValidateRelayBaseUrl(body.relayUrl, relayRequestOptions);
        } catch (err) {
          return reply.code(400).send({
            code: err instanceof SsrfBlockedError ? 'SSRF_BLOCKED' : 'INVALID_RELAY_URL',
            message: err instanceof Error ? err.message : 'Invalid custom relay URL.',
            requestId: req.id,
          });
        }
      }

      let enrolled;
      try {
        enrolled = await enrollWithPushRelay(targetBaseUrl, relayRequestOptions);
      } catch (err) {
        const msg = err instanceof Error ? err.message : 'Unable to enroll with push relay.';
        return reply.code(502).send({
          code: 'RELAY_ENROLL_FAILED',
          message: msg,
          requestId: req.id,
        });
      }

      await pool.query(
        `INSERT INTO instance_push_settings (
           id, mode, relay_preset, relay_url, relay_auth_mode,
           relay_instance_id, relay_public_key_spki, relay_certificate,
           relay_cert_expires_at, relay_cert_renew_after,
           relay_private_key_pem, relay_bearer_token, has_relay_credentials,
           updated_by, updated_at
         )
         VALUES (1, 'relay', $1, $2, 'ed25519_pop', $3, $4, $5, $6::timestamptz, $7::timestamptz, $8, NULL, true, $9, now())
         ON CONFLICT (id) DO UPDATE SET
           mode = 'relay',
           relay_preset = EXCLUDED.relay_preset,
           relay_url = EXCLUDED.relay_url,
           relay_auth_mode = 'ed25519_pop',
           relay_instance_id = EXCLUDED.relay_instance_id,
           relay_public_key_spki = EXCLUDED.relay_public_key_spki,
           relay_certificate = EXCLUDED.relay_certificate,
           relay_cert_expires_at = EXCLUDED.relay_cert_expires_at,
           relay_cert_renew_after = EXCLUDED.relay_cert_renew_after,
           relay_private_key_pem = EXCLUDED.relay_private_key_pem,
           relay_bearer_token = NULL,
           has_relay_credentials = true,
           updated_by = EXCLUDED.updated_by,
           updated_at = now()`,
        [
          body.preset,
          enrolled.baseUrl,
          enrolled.instanceId,
          enrolled.publicKeySpkiBase64,
          enrolled.certificate,
          enrolled.expiresAt,
          enrolled.renewAfter,
          enrolled.privateKeyPem,
          human.userId,
        ],
      );

      telemetry.capture('push_relay_enrolled', { push_mode: 'relay', preset: body.preset });

      const updated = await readApiPushSettings(pool, config);
      return {
        ...formatOwnerPushSettings(updated.resolved, updated.updatedAt, human.stepUpVerified),
        limits: enrolled.limits ?? null,
      };
    },
  );

  app.post(
    '/v1/instance/push-settings/check-relay',
    { config: { rateLimit: { max: 12, timeWindow: '1 minute' } } },
    async (req, reply) => {
      const human = await requireHuman(pool, req, reply);
      if (!human) return;
      if (human.role !== 'owner') {
        return reply.code(403).send({
          code: 'FORBIDDEN',
          message: 'Only the instance owner can test push relay connectivity.',
          requestId: req.id,
        });
      }
      if (config.hostedMode) {
        return reply.code(403).send({
          code: 'HOSTED_MODE_LOCKED',
          message: 'Push relay checks are only available on self-hosted instances.',
          requestId: req.id,
        });
      }

      const body = z
        .object({
          preset: z.enum(['official', 'custom']).default('official'),
          relayUrl: z.string().trim().max(512).optional(),
        })
        .parse(req.body ?? {});

      const targetBaseUrl = body.preset === 'official' ? OFFICIAL_PUSH_RELAY_BASE_URL : body.relayUrl ?? '';
      if (!targetBaseUrl) {
        return reply.code(400).send({
          code: 'INVALID_RELAY_URL',
          message: 'Custom relay URL is required.',
          requestId: req.id,
        });
      }

      try {
        await normalizeAndValidateRelayBaseUrl(targetBaseUrl, relayRequestOptions);
      } catch (err) {
        return reply.code(400).send({
          code: err instanceof SsrfBlockedError ? 'SSRF_BLOCKED' : 'INVALID_RELAY_URL',
          message: err instanceof Error ? err.message : 'Invalid custom relay URL.',
          requestId: req.id,
        });
      }

      return checkPushRelayHealth(targetBaseUrl, relayRequestOptions);
    },
  );
}
