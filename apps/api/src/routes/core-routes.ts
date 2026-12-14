import type { FastifyInstance } from 'fastify';
import type { Pool } from 'pg';
import crypto from 'node:crypto';
import os from 'node:os';
import { fetchExecutor } from '../executor-client.js';
import { publishBusEvent } from '../event-bus.js';
import { readApiPushSettings } from './push-settings-routes.js';
import {
  ApprovalChallengeRequestSchema,
  ApproveApprovalRequestSchema,
  CreateAgentSchema,
  CreateConnectionSchema,
  CreateMemorySchema,
  CreateMemoryVaultSchema,
  CreateProfileSchema,
  CreateSkillSchema,
  CreateWorkspaceSchema,
  DenyApprovalRequestSchema,
  EnrollApprovalKeySchema,
  EnrollDeviceSchema,
  EvaluatePolicyRequestSchema,
  IsoTimestampSchema,
  LockdownRequestSchema,
  MemoryConflictResolutionSchema,
  MemoryFeedbackSignalSchema,
  MemoryRoutingRuleSchema,
  MemoryTypeSchema,
  MemoryVaultArchetypeSchema,
  MemoryVaultPolicyConfigSchema,
  MemoryVaultVisibilitySchema,
  PairDeviceRequestSchema,
  PolicyRuleSchema,
  PreviewProfileImpactSchema,
  RecoverExpiredReadLeaseSchema,
  RegisterPushSchema,
  SearchMemorySchema,
  ApprovalProofSchema,
  UpdateAgentSchema,
  UpdateConnectionSchema,
  UpdatePolicySchema,
  UpdateProfileSchema,
  UpdateUserDeviceSchema,
  UpdateWorkspaceSchema,
  UuidSchema,
  computeOperationDigest,
  type GrantMode,
  type MemoryRoutingRule,
} from '@glassgate/contracts';
import { withWorkspaceTransaction } from '@glassgate/database';
import {
  analyzePolicyDiff,
  analyzeProfileChange,
  evaluatePolicy,
  proveWithinBoundary,
  rulesForPreset,
  rulesForWorkspaceCeiling,
  type WorkspaceSafetyCeiling,
} from '@glassgate/policy';
import {
  InvalidConnectorConfigError,
  resolvePinnedHostsForProvider,
  resolveProviderMcpConnectionConfig,
  recordAccessReceipt,
} from '@glassgate/integrations';
import {
  ApprovalError,
  applyApprovalGrantRule,
  approveRequestWithProof,
  buildApprovalChallenge,
  computeExecutionGrantExpiresAt,
  consumeSingleUseGrant,
  createPendingApproval,
  denyApprovalRequest,
  determineGrantPolicy,
  getSecurityState,
  recoverExpiredReadLease,
  restoreFromLockdown,
  restoreWorkspaceLockdown,
  triggerGlobalLockdown,
  triggerWorkspaceLockdown,
} from '@glassgate/approvals';
import { generateOpaqueToken, hashToken, publicKeyFingerprint } from '@glassgate/auth';
import {
  archiveMemoryEntity,
  backfillMissingEmbeddingsBatch,
  compileVaultBriefing,
  confirmAllMemoryProposals,
  confirmMemoryProposal,
  correctMemory,
  createMemoryVault,
  createOrProposeMemory,
  deleteMemory,
  deleteMemoryVault,
  ensureDefaultMemoryVaultInTx,
  expandSourceChunkOrSummary,
  exportWorkspaceMemories,
  getMemoryTimeline,
  importUniversalMemories,
  ingestTextAsMemories,
  initMemoryBank,
  listMemoryConflicts,
  listMemoryVaults,
  listVaultBriefings,
  listWorkspaceEntities,
  mergeMemoryEntities,
  probeMemoryInferenceHealth,
  quarantineMemoriesByProvenance,
  queryMemoryGraph,
  recordMemoryFeedback,
  resolveMemoryConflict,
  searchAuthorizedMemoriesDetailed,
  updateMemory,
  updateMemoryVault,
} from '@glassgate/memory';
import { SkillValidationError, upsertSkill } from '@glassgate/skills';
import { createNoopTelemetryClient, type TelemetryClient } from '@glassgate/telemetry';
import { z } from 'zod';
import { dispatchApprovedInvocation } from '../approval-dispatch.js';
import type { ApiConfig } from '../config.js';
import { FirewallService } from '../firewall-service.js';
import { requireHuman, requireWorkspaceAccess, requireWorkspaceRole } from '../auth-middleware.js';
import {
  ensureConnectedAppForConnection,
  syncProfileAccountGrants,
} from '../connection-app-helpers.js';
import {
  ensureStarterProfiles,
  lockNewConnectionInWorkspace,
  rulesForWorkspaceProfile,
  type PermissionProfileRow,
} from '../profile-helpers.js';

interface UserDeviceRow {
  id: string;
  user_id: string;
  name: string;
  platform: 'ios' | 'macos';
  status: 'active' | 'revoked';
  capabilities: string[];
  assign_mode: 'all_spaces' | 'selected';
  public_key_pem: string;
  algorithm: 'ecdsa-p256-sha256' | 'ed25519';
  purpose: 'approval';
  fingerprint: string;
  approval_public_key_pem?: string | null;
  approval_key_algorithm?: 'ecdsa-p256-sha256' | 'webauthn-es256' | null;
  approval_key_fingerprint?: string | null;
  apns_token_enc: Buffer | null;
  apns_environment: 'sandbox' | 'production' | null;
  last_seen_at: string | null;
  revoked_at: string | null;
  created_at: string;
}

function buildPairingUri(
  instanceUrl: string,
  workspaceId: string | null,
  pairingToken: string,
  tlsSpkiPins: string[] = [],
): string {
  const params = new URLSearchParams();
  params.set('url', instanceUrl);
  if (workspaceId) params.set('ws', workspaceId);
  params.set('token', pairingToken);
  if (tlsSpkiPins.length > 0) {
    params.set('pins', tlsSpkiPins.join(','));
  }
  return `glassgate://pair?${params.toString()}`;
}

async function bindUserDeviceToWorkspace(
  pool: Pool,
  input: {
    userDeviceId: string;
    workspaceId: string;
    userId: string;
    name: string;
    platform: string;
    capabilities: string[];
    purpose: string;
    algorithm: string;
    publicKeyPem: string;
    fingerprint: string;
    approvalPublicKeyPem?: string | null;
    approvalKeyAlgorithm?: string | null;
    approvalKeyFingerprint?: string | null;
    apnsTokenEnc?: Buffer | null;
    apnsEnvironment?: 'sandbox' | 'production' | null;
  },
): Promise<{ deviceId: string }> {
  return withWorkspaceTransaction(
    pool,
    input.workspaceId,
    async (client) => {
      const existing = await client.query<{ device_id: string }>(
        'SELECT device_id FROM device_workspace_bindings WHERE workspace_id = $1 AND user_device_id = $2',
        [input.workspaceId, input.userDeviceId],
      );

      let deviceId: string;

      if (existing.rows[0]) {
        deviceId = existing.rows[0].device_id;
        await client.query(
          `UPDATE devices
           SET name = $2, platform = $3, status = 'active', revoked_at = NULL,
               capabilities = $4::jsonb, last_seen_at = now()
           WHERE id = $1 AND workspace_id = $5`,
          [deviceId, input.name, input.platform, JSON.stringify(input.capabilities), input.workspaceId],
        );
        await client.query(
          'UPDATE device_workspace_bindings SET enabled = true, updated_at = now() WHERE workspace_id = $1 AND user_device_id = $2',
          [input.workspaceId, input.userDeviceId],
        );
        const keyRes = await client.query<{ id: string }>(
          `SELECT id FROM device_keys
           WHERE workspace_id = $1 AND device_id = $2 AND fingerprint = $3 AND purpose = $4
           LIMIT 1`,
          [input.workspaceId, deviceId, input.fingerprint, input.purpose],
        );
        if (keyRes.rows[0]) {
          await client.query('UPDATE device_keys SET revoked_at = NULL WHERE id = $1', [keyRes.rows[0].id]);
        } else {
          await client.query(
            `INSERT INTO device_keys (workspace_id, device_id, purpose, algorithm, public_key_pem, fingerprint, enrolled_by)
             VALUES ($1,$2,$3,$4,$5,$6,$7)`,
            [
              input.workspaceId,
              deviceId,
              input.purpose,
              input.algorithm,
              input.publicKeyPem,
              input.fingerprint,
              input.userId,
            ],
          );
        }
      } else {
        const devRes = await client.query<{ id: string }>(
          `INSERT INTO devices (workspace_id, user_id, name, platform, capabilities, last_seen_at)
           VALUES ($1,$2,$3,$4,$5::jsonb,now()) RETURNING id`,
          [input.workspaceId, input.userId, input.name, input.platform, JSON.stringify(input.capabilities)],
        );
        deviceId = devRes.rows[0]!.id;

        await client.query(
          `INSERT INTO device_keys (workspace_id, device_id, purpose, algorithm, public_key_pem, fingerprint, enrolled_by)
           VALUES ($1,$2,$3,$4,$5,$6,$7)`,
          [
            input.workspaceId,
            deviceId,
            input.purpose,
            input.algorithm,
            input.publicKeyPem,
            input.fingerprint,
            input.userId,
          ],
        );

        await client.query(
          `INSERT INTO device_workspace_bindings (workspace_id, user_device_id, device_id, enabled)
           VALUES ($1,$2,$3,true)
           ON CONFLICT (workspace_id, user_device_id) DO UPDATE SET
             device_id = EXCLUDED.device_id,
             enabled = true,
             updated_at = now()`,
          [input.workspaceId, input.userDeviceId, deviceId],
        );
      }

      if (input.approvalPublicKeyPem && input.approvalKeyFingerprint) {
        const apKeyRes = await client.query<{ id: string }>(
          `SELECT id FROM device_keys
           WHERE workspace_id = $1 AND device_id = $2 AND fingerprint = $3 AND purpose = 'approval'
           LIMIT 1`,
          [input.workspaceId, deviceId, input.approvalKeyFingerprint],
        );
        if (apKeyRes.rows[0]) {
          await client.query('UPDATE device_keys SET revoked_at = NULL WHERE id = $1', [apKeyRes.rows[0].id]);
        } else {
          await client.query(
            `INSERT INTO device_keys (workspace_id, device_id, purpose, algorithm, public_key_pem, fingerprint, enrolled_by)
             VALUES ($1,$2,'approval',$3,$4,$5,$6)`,
            [
              input.workspaceId,
              deviceId,
              input.approvalKeyAlgorithm ?? 'ecdsa-p256-sha256',
              input.approvalPublicKeyPem,
              input.approvalKeyFingerprint,
              input.userId,
            ],
          );
        }
      }

      if (input.apnsTokenEnc) {
        const opaqueHandle = crypto.randomBytes(16).toString('hex');
        await client.query('DELETE FROM push_subscriptions WHERE workspace_id = $1 AND device_id = $2', [
          input.workspaceId,
          deviceId,
        ]);
        await client.query(
          `INSERT INTO push_subscriptions (workspace_id, device_id, apns_token_enc, opaque_handle, environment)
           VALUES ($1,$2,$3,$4,$5)`,
          [
            input.workspaceId,
            deviceId,
            input.apnsTokenEnc,
            opaqueHandle,
            input.apnsEnvironment ?? 'sandbox',
          ],
        );
      }

      await client.query(
        `INSERT INTO outbox_events (workspace_id, event_type, payload)
         VALUES ($1, 'device.enrolled', $2::jsonb)`,
        [
          input.workspaceId,
          JSON.stringify({
            deviceId,
            userDeviceId: input.userDeviceId,
            deviceName: input.name,
            platform: input.platform,
            fingerprint: input.fingerprint,
          }),
        ],
      );

      return { deviceId };
    },
    { role: 'glassgate_app' },
  );
}

async function unbindUserDeviceFromWorkspace(
  pool: Pool,
  input: { userDeviceId: string; workspaceId: string },
): Promise<boolean> {
  return withWorkspaceTransaction(
    pool,
    input.workspaceId,
    async (client) => {
      const bindRes = await client.query<{ device_id: string }>(
        'SELECT device_id FROM device_workspace_bindings WHERE workspace_id = $1 AND user_device_id = $2',
        [input.workspaceId, input.userDeviceId],
      );
      const deviceId = bindRes.rows[0]?.device_id;
      if (!deviceId) return false;

      await client.query(
        'UPDATE device_workspace_bindings SET enabled = false, updated_at = now() WHERE workspace_id = $1 AND user_device_id = $2',
        [input.workspaceId, input.userDeviceId],
      );
      await client.query(
        "UPDATE devices SET status = 'revoked', revoked_at = now() WHERE id = $1 AND workspace_id = $2",
        [deviceId, input.workspaceId],
      );
      await client.query('UPDATE device_keys SET revoked_at = now() WHERE device_id = $1 AND workspace_id = $2', [
        deviceId,
        input.workspaceId,
      ]);
      await client.query('DELETE FROM push_subscriptions WHERE workspace_id = $1 AND device_id = $2', [
        input.workspaceId,
        deviceId,
      ]);
      await client.query(
        `INSERT INTO outbox_events (workspace_id, event_type, payload)
         VALUES ($1, 'device.revoked', $2::jsonb)`,
        [input.workspaceId, JSON.stringify({ deviceId, userDeviceId: input.userDeviceId })],
      );
      return true;
    },
    { role: 'glassgate_app' },
  );
}

async function listUserDevicesForHuman(pool: Pool, userId: string) {
  const [wsRes, devRes] = await Promise.all([
    pool.query<{ id: string; name: string; slug: string }>(
      `SELECT w.id, w.name, w.slug
       FROM workspace_members wm
       JOIN workspaces w ON w.id = wm.workspace_id
       WHERE wm.user_id = $1
       ORDER BY w.created_at ASC`,
      [userId],
    ),
    pool.query<UserDeviceRow>(
      `SELECT id, user_id, name, platform, status, capabilities, assign_mode,
              public_key_pem, algorithm, purpose, fingerprint,
              approval_public_key_pem, approval_key_algorithm, approval_key_fingerprint,
              apns_token_enc, apns_environment, last_seen_at, revoked_at, created_at
       FROM user_devices
       WHERE user_id = $1
       ORDER BY created_at DESC`,
      [userId],
    ),
  ]);

  type DeviceBindingInfo = {
    id: string;
    workspace_id: string;
    workspace_name: string;
    user_device_id: string;
    device_id: string;
    enabled: boolean;
    device_status: string;
    has_push: boolean;
  };

  const bindingsByDevice = new Map<string, DeviceBindingInfo[]>();
  const legacyDevices: Array<{
    id: string;
    name: string;
    platform: 'ios' | 'macos';
    status: 'active' | 'revoked';
    assign_mode: 'selected';
    capabilities: string[];
    purpose: 'approval';
    algorithm: 'ecdsa-p256-sha256' | 'ed25519';
    fingerprint: string;
    has_push: boolean;
    apns_environment: 'sandbox' | 'production' | null;
    last_seen_at: string | null;
    revoked_at: string | null;
    created_at: string;
    bindings: DeviceBindingInfo[];
  }> = [];

  await Promise.all(
    wsRes.rows.map(async (w) => {
      try {
        const result = await withWorkspaceTransaction(
          pool,
          w.id,
          async (client) => {
            const res = await client.query<Omit<DeviceBindingInfo, 'workspace_name'>>(
              `SELECT dwb.id, dwb.workspace_id, dwb.user_device_id, dwb.device_id, dwb.enabled,
                      d.status AS device_status,
                      (ps.id IS NOT NULL) AS has_push
               FROM device_workspace_bindings dwb
               JOIN devices d ON d.id = dwb.device_id AND d.workspace_id = dwb.workspace_id
               LEFT JOIN push_subscriptions ps ON ps.device_id = d.id AND ps.workspace_id = d.workspace_id
               WHERE dwb.workspace_id = $1`,
              [w.id],
            );

            // Also surface legacy workspace-scoped devices that aren't linked to user_devices yet
            const legacyRes = await client.query<{
              id: string;
              name: string;
              platform: 'ios' | 'macos';
              status: 'active' | 'revoked';
              capabilities: unknown;
              purpose: 'approval' | null;
              algorithm: 'ecdsa-p256-sha256' | 'ed25519' | null;
              fingerprint: string | null;
              last_seen_at: string | null;
              revoked_at: string | null;
              created_at: string;
              has_push: boolean;
              apns_environment: 'sandbox' | 'production' | null;
            }>(
              `SELECT d.id, d.name, d.platform, d.status, d.capabilities,
                      dk.purpose, dk.algorithm, dk.fingerprint,
                      d.last_seen_at, d.revoked_at, d.created_at,
                      (ps.id IS NOT NULL) AS has_push,
                      ps.environment AS apns_environment
               FROM devices d
               LEFT JOIN device_workspace_bindings dwb
                 ON dwb.device_id = d.id AND dwb.workspace_id = d.workspace_id
               LEFT JOIN device_keys dk
                 ON dk.device_id = d.id AND dk.workspace_id = d.workspace_id AND dk.revoked_at IS NULL
               LEFT JOIN push_subscriptions ps
                 ON ps.device_id = d.id AND ps.workspace_id = d.workspace_id
               WHERE d.workspace_id = $1
                 AND d.user_id = $2
                 AND dwb.id IS NULL
               ORDER BY d.created_at DESC`,
              [w.id, userId],
            );
            return { bindings: res.rows, legacy: legacyRes.rows };
          },
          { role: 'glassgate_app' },
        );
        for (const r of result.bindings) {
          const list = bindingsByDevice.get(r.user_device_id) ?? [];
          list.push({ ...r, workspace_name: w.name });
          bindingsByDevice.set(r.user_device_id, list);
        }
        for (const ld of result.legacy) {
          legacyDevices.push({
            id: ld.id,
            name: ld.name,
            platform: ld.platform,
            status: ld.status,
            assign_mode: 'selected',
            capabilities: Array.isArray(ld.capabilities) ? (ld.capabilities as string[]) : [],
            purpose: ld.purpose ?? 'approval',
            algorithm: ld.algorithm ?? 'ecdsa-p256-sha256',
            fingerprint: ld.fingerprint ?? '',
            has_push: Boolean(ld.has_push),
            apns_environment: ld.apns_environment ?? null,
            last_seen_at: ld.last_seen_at,
            revoked_at: ld.revoked_at,
            created_at: ld.created_at,
            bindings: [
              {
                id: `legacy-${ld.id}`,
                workspace_id: w.id,
                workspace_name: w.name,
                user_device_id: ld.id,
                device_id: ld.id,
                enabled: ld.status === 'active',
                device_status: ld.status,
                has_push: Boolean(ld.has_push),
              },
            ],
          });
        }
      } catch {
        // Skip inaccessible workspace
      }
    }),
  );

  const accountDevices = devRes.rows.map((d) => {
    const bindings = bindingsByDevice.get(d.id) ?? [];
    const activeBindings = bindings.filter((b) => b.enabled && b.device_status === 'active');
    return {
      id: d.id,
      name: d.name,
      platform: d.platform,
      status: d.status,
      assign_mode: d.assign_mode,
      capabilities: Array.isArray(d.capabilities) ? d.capabilities : [],
      purpose: d.purpose,
      algorithm: d.algorithm,
      fingerprint: d.fingerprint,
      approval_key_fingerprint: d.approval_key_fingerprint ?? null,
      has_approval_key: d.purpose === 'approval' || Boolean(d.approval_public_key_pem),
      has_push: Boolean(d.apns_token_enc) || activeBindings.some((b) => b.has_push),
      apns_environment: d.apns_environment,
      last_seen_at: d.last_seen_at,
      revoked_at: d.revoked_at,
      created_at: d.created_at,
      bindings,
    };
  });

  return [...accountDevices, ...legacyDevices].sort(
    (a, b) => new Date(String(b.created_at)).getTime() - new Date(String(a.created_at)).getTime(),
  );
}

export function registerCoreRoutes(
  app: FastifyInstance,
  pool: Pool,
  config: ApiConfig,
  firewallService: FirewallService = new FirewallService(config),
  telemetry: TelemetryClient = createNoopTelemetryClient('glassgate-api'),
  allowedOrigins?: ReadonlySet<string>,
) {
  const sseAllowedOrigins = allowedOrigins ?? new Set<string>([config.webOrigin]);

  async function emitApprovalResolvedBusEvent(
    workspaceId: string,
    approvalId: string,
    status: 'approved' | 'denied' | 'expired',
    grantMode?: string,
  ): Promise<void> {
    try {
      const meta = await withWorkspaceTransaction(
        pool,
        workspaceId,
        async (client) => {
          const r = await client.query<{
            invocation_id: string | null;
            subject_id: string | null;
            action: string | null;
          }>(
            'SELECT invocation_id, subject_id, action FROM approvals WHERE id = $1 AND workspace_id = $2',
            [approvalId, workspaceId],
          );
          return r.rows[0] ?? null;
        },
        { role: 'glassgate_app' },
      );
      await publishBusEvent(pool, {
        workspaceId,
        eventName: 'glassgate.approval.resolved',
        targetAgentId: meta?.subject_id ?? null,
        data: {
          approvalId,
          ...(meta?.invocation_id ? { invocationId: meta.invocation_id } : {}),
          ...(meta?.subject_id ? { agentId: meta.subject_id } : {}),
          status,
          ...(grantMode ? { grantMode } : {}),
          ...(meta?.action ? { action: meta.action } : {}),
        },
        executorConfig: {
          executorUrl: config.executorUrl,
          executorAuthToken: config.executorAuthToken,
          allowLocalMcp: config.allowLocalMcp,
        },
      });
    } catch {
      // non-fatal best-effort bus notification
    }
  }

  // Workspaces
  app.get('/v1/workspaces', async (req, reply) => {
    const human = await requireHuman(pool, req, reply);
    if (!human) return;
    const res = await pool.query(
      `SELECT w.id, w.slug, w.name, COALESCE(w.profile, 'personal') AS profile,
              COALESCE(w.safety_ceiling, 'none') AS safety_ceiling,
              COALESCE(w.policy_proposals_enabled, true) AS policy_proposals_enabled,
              w.suspended, w.retention_days, wm.role, w.created_at
       FROM workspaces w
       JOIN workspace_members wm ON wm.workspace_id = w.id
       WHERE wm.user_id = $1
       ORDER BY w.created_at ASC`,
      [human.userId],
    );
    return { workspaces: res.rows };
  });

  app.post('/v1/workspaces', async (req, reply) => {
    const human = await requireHuman(pool, req, reply);
    if (!human) return;
    const body = CreateWorkspaceSchema.parse(req.body);
    const wsRes = await pool.query<{ id: string }>(
      'INSERT INTO workspaces (slug, name, profile) VALUES ($1, $2, $3) RETURNING id',
      [body.slug, body.name, body.profile],
    );
    const workspaceId = wsRes.rows[0]!.id;
    await pool.query(
      "INSERT INTO workspace_members (workspace_id, user_id, role) VALUES ($1, $2, 'owner')",
      [workspaceId, human.userId],
    );

    const { policyName, rules } = rulesForWorkspaceProfile(body.profile);

    await withWorkspaceTransaction(pool, workspaceId, async (client) => {
      const pRes = await client.query<{ id: string }>(
        `INSERT INTO policies (workspace_id, name, current_revision) VALUES ($1, $2, 1) RETURNING id`,
        [workspaceId, policyName],
      );
      const policyId = pRes.rows[0]!.id;
      await client.query(
        `INSERT INTO policy_versions (workspace_id, policy_id, revision, rules, created_by)
         VALUES ($1, $2, 1, $3::jsonb, $4)`,
        [workspaceId, policyId, JSON.stringify(rules), human.userId],
      );
      await ensureStarterProfiles(client, workspaceId);
      await ensureDefaultMemoryVaultInTx(client, workspaceId);
    }, { role: 'glassgate_app' });

    // Auto-assign account-level devices configured for all Spaces
    const autoDevices = await pool.query<UserDeviceRow>(
      `SELECT id, user_id, name, platform, status, capabilities, assign_mode,
              public_key_pem, algorithm, purpose, fingerprint,
              approval_public_key_pem, approval_key_algorithm, approval_key_fingerprint,
              apns_token_enc, apns_environment
       FROM user_devices
       WHERE user_id = $1 AND status = 'active' AND assign_mode = 'all_spaces'`,
      [human.userId],
    );
    for (const ud of autoDevices.rows) {
      await bindUserDeviceToWorkspace(pool, {
        userDeviceId: ud.id,
        workspaceId,
        userId: human.userId,
        name: ud.name,
        platform: ud.platform,
        capabilities: Array.isArray(ud.capabilities) ? ud.capabilities : [],
        purpose: ud.purpose,
        algorithm: ud.algorithm,
        publicKeyPem: ud.public_key_pem,
        fingerprint: ud.fingerprint,
        approvalPublicKeyPem: ud.approval_public_key_pem,
        approvalKeyAlgorithm: ud.approval_key_algorithm,
        approvalKeyFingerprint: ud.approval_key_fingerprint,
        apnsTokenEnc: ud.apns_token_enc,
        apnsEnvironment: ud.apns_environment,
      }).catch(() => {});
    }

    telemetry.capture('space_created', { preset: body.profile });

    return reply.code(201).send({ id: workspaceId, slug: body.slug, name: body.name, profile: body.profile });
  });

  app.patch('/v1/workspaces/:id', async (req, reply) => {
    const human = await requireHuman(pool, req, reply);
    if (!human) return;
    const workspaceId = UuidSchema.parse((req.params as { id: string }).id);
    if (!(await requireWorkspaceRole(pool, human.userId, workspaceId, ['owner'], reply, req.id))) return;

    const body = UpdateWorkspaceSchema.parse(req.body ?? {});

    if (body.suspended === false && !human.stepUpVerified) {
      const current = await pool.query<{ suspended: boolean }>('SELECT suspended FROM workspaces WHERE id = $1', [
        workspaceId,
      ]);
      if (current.rows[0]?.suspended) {
        return reply.code(403).send({
          code: 'STEP_UP_REQUIRED',
          message:
            'Resuming paused AI access requires fresh passkey step-up. Devices can resume with a signed proof via POST /v1/workspaces/:id/restore.',
          requestId: req.id,
        });
      }
    }

    await pool.query(
      `UPDATE workspaces
       SET name = COALESCE($2, name),
           profile = COALESCE($3, profile),
           safety_ceiling = COALESCE($4, safety_ceiling),
           suspended = COALESCE($5, suspended),
           policy_proposals_enabled = COALESCE($6, policy_proposals_enabled)
       WHERE id = $1`,
      [
        workspaceId,
        body.name ?? null,
        body.profile ?? null,
        body.safetyCeiling ?? null,
        body.suspended ?? null,
        body.policyProposalsEnabled ?? null,
      ],
    );

    if (body.profile) {
      const { policyName, rules } = rulesForWorkspaceProfile(body.profile);
      await withWorkspaceTransaction(pool, workspaceId, async (client) => {
        const existing = await client.query<{ id: string; current_revision: number }>(
          'SELECT id, current_revision FROM policies WHERE workspace_id = $1 ORDER BY created_at ASC LIMIT 1',
          [workspaceId],
        );
        const cur = existing.rows[0];
        if (cur) {
          const nextRev = cur.current_revision + 1;
          await client.query('UPDATE policies SET name = $2, current_revision = $3 WHERE id = $1', [
            cur.id,
            policyName,
            nextRev,
          ]);
          await client.query(
            `INSERT INTO policy_versions (workspace_id, policy_id, revision, rules, created_by)
             VALUES ($1, $2, $3, $4::jsonb, $5)`,
            [workspaceId, cur.id, nextRev, JSON.stringify(rules), human.userId],
          );
        } else {
          const pRes = await client.query<{ id: string }>(
            'INSERT INTO policies (workspace_id, name, current_revision) VALUES ($1, $2, 1) RETURNING id',
            [workspaceId, policyName],
          );
          await client.query(
            `INSERT INTO policy_versions (workspace_id, policy_id, revision, rules, created_by)
             VALUES ($1, $2, 1, $3::jsonb, $4)`,
            [workspaceId, pRes.rows[0]!.id, JSON.stringify(rules), human.userId],
          );
        }
      }, { role: 'glassgate_app' });
    }

    if (body.suspended === true) {
      await triggerWorkspaceLockdown(pool, workspaceId, human.userId, 'AI access paused by owner');
    } else if (body.suspended === false) {
      await restoreWorkspaceLockdown(pool, workspaceId, human.userId);
    }

    return { id: workspaceId, updated: true };
  });

  // Tenant-scoped Emergency Lockdown & Restore (workspace owner)
  app.post('/v1/workspaces/:id/lockdown', async (req, reply) => {
    const human = await requireHuman(pool, req, reply);
    if (!human) return;
    const workspaceId = UuidSchema.parse((req.params as { id: string }).id);
    if (!(await requireWorkspaceRole(pool, human.userId, workspaceId, ['owner'], reply, req.id))) return;

    const body = LockdownRequestSchema.parse(req.body ?? {});
    const state = await triggerWorkspaceLockdown(
      pool,
      workspaceId,
      human.userId,
      body.reason ?? 'Owner paused AI access',
    );
    telemetry.capture('security_lockdown_triggered', { locked_down: true, scope: 'workspace' });
    return state;
  });

  app.post('/v1/workspaces/:id/restore', async (req, reply) => {
    const human = await requireHuman(pool, req, reply);
    if (!human) return;
    const workspaceId = UuidSchema.parse((req.params as { id: string }).id);
    if (!(await requireWorkspaceRole(pool, human.userId, workspaceId, ['owner'], reply, req.id))) return;

    let verifiedByDeviceProof = false;
    const rawBody = (req.body ?? {}) as {
      deviceProof?: { deviceId?: string; signatureBase64?: string; challenge?: string };
    };
    if (!human.stepUpVerified && rawBody.deviceProof?.deviceId && rawBody.deviceProof?.signatureBase64) {
      const parsedDeviceId = UuidSchema.safeParse(rawBody.deviceProof.deviceId);
      if (parsedDeviceId.success) {
        const devRes = await pool.query<{
          public_key_pem: string;
          algorithm: 'ecdsa-p256-sha256' | 'ed25519';
          purpose: 'approval';
          approval_public_key_pem: string | null;
          approval_key_algorithm: 'ecdsa-p256-sha256' | 'webauthn-es256' | null;
          status: string;
          revoked_at: Date | null;
        }>(
          `SELECT public_key_pem, algorithm, purpose,
                  approval_public_key_pem, approval_key_algorithm,
                  status, revoked_at
           FROM user_devices
           WHERE id = $1 AND user_id = $2`,
          [parsedDeviceId.data, human.userId],
        );
        const dev = devRes.rows[0];
        if (dev && dev.status === 'active' && !dev.revoked_at) {
          const sec = await getSecurityState(pool);
          const candidateChallenges = [
            `glassgate:workspace-restore:${config.instanceId}:${workspaceId}:${sec.securityEpoch}`,
            `glassgate:restore:${config.instanceId}:${sec.securityEpoch}`,
          ];
          const { verifyApprovalSignature } = await import('@glassgate/auth');
          const verifyPem =
            dev.approval_public_key_pem ?? (dev.purpose === 'approval' ? dev.public_key_pem : null);
          const verifyAlg = dev.approval_public_key_pem
            ? (dev.approval_key_algorithm ?? 'ecdsa-p256-sha256')
            : dev.algorithm;
          if (verifyPem) {
            verifiedByDeviceProof = candidateChallenges.some((expectedChallenge) =>
              verifyApprovalSignature({
                algorithm: verifyAlg,
                publicKeyPem: verifyPem,
                canonicalChallenge: expectedChallenge,
                signatureBase64: rawBody.deviceProof!.signatureBase64!,
              }),
            );
          }
        }
      }
    }
    if (!human.stepUpVerified && !verifiedByDeviceProof) {
      return reply.code(403).send({
        code: 'STEP_UP_REQUIRED',
        message: 'Fresh passkey step-up verification or signed active device proof required to restore access',
        requestId: req.id,
      });
    }

    const state = await restoreWorkspaceLockdown(pool, workspaceId, human.userId);
    telemetry.capture('security_lockdown_restored', {
      locked_down: false,
      scope: 'workspace',
      auth_method: verifiedByDeviceProof ? 'device_proof' : 'passkey',
    });
    return state;
  });

  // Workspace People / Members
  app.get('/v1/workspaces/:id/members', async (req, reply) => {
    const human = await requireHuman(pool, req, reply);
    if (!human) return;
    const workspaceId = UuidSchema.parse((req.params as { id: string }).id);
    if (!(await requireWorkspaceAccess(pool, human.userId, workspaceId, reply, req.id))) return;

    const res = await pool.query(
      `SELECT u.id AS user_id, u.email, u.display_name, wm.role, wm.created_at
       FROM workspace_members wm
       JOIN users u ON u.id = wm.user_id
       WHERE wm.workspace_id = $1
       ORDER BY CASE wm.role WHEN 'owner' THEN 0 WHEN 'approver' THEN 1 ELSE 2 END, wm.created_at ASC`,
      [workspaceId],
    );
    return { members: res.rows };
  });

  app.post('/v1/workspaces/:id/members', async (req, reply) => {
    const human = await requireHuman(pool, req, reply);
    if (!human) return;
    const workspaceId = UuidSchema.parse((req.params as { id: string }).id);
    if (!(await requireWorkspaceAccess(pool, human.userId, workspaceId, reply, req.id))) return;

    const callerRoleRes = await pool.query<{ role: string }>(
      'SELECT role FROM workspace_members WHERE workspace_id = $1 AND user_id = $2',
      [workspaceId, human.userId],
    );
    if (callerRoleRes.rows[0]?.role !== 'owner') {
      return reply.code(403).send({
        code: 'FORBIDDEN',
        message: 'Only workspace owners can add or update members',
        requestId: req.id,
      });
    }

    const body = z
      .object({
        email: z.string().email().max(160),
        displayName: z.string().min(1).max(100).optional(),
        role: z.enum(['owner', 'approver', 'member']).default('member'),
      })
      .parse(req.body ?? {});

    const cleanEmail = body.email.trim().toLowerCase();
    const fallbackName =
      body.displayName?.trim() ||
      cleanEmail
        .split('@')[0]!
        .replace(/[._-]+/g, ' ')
        .replace(/\b\w/g, (c) => c.toUpperCase());

    const existingMemberRes = await pool.query<{ user_id: string }>(
      `SELECT wm.user_id
       FROM workspace_members wm
       JOIN users u ON u.id = wm.user_id
       WHERE wm.workspace_id = $1 AND lower(trim(u.email)) = $2`,
      [workspaceId, cleanEmail],
    );
    if ((existingMemberRes.rowCount ?? 0) > 0) {
      return reply.code(409).send({
        code: 'EMAIL_ALREADY_EXISTS',
        message: 'A person with this email already exists.',
        requestId: req.id,
      });
    }

    const existingUserRes = await pool.query<{ id: string; email: string; display_name: string }>(
      'SELECT id, email, display_name FROM users WHERE lower(trim(email)) = $1 LIMIT 1',
      [cleanEmail],
    );
    let targetUser = existingUserRes.rows[0];
    if (!targetUser) {
      const userRes = await pool.query<{ id: string; email: string; display_name: string }>(
        `INSERT INTO users (email, display_name, role)
         VALUES ($1, $2, 'member')
         RETURNING id, email, display_name`,
        [cleanEmail, fallbackName],
      );
      targetUser = userRes.rows[0]!;
    }

    const memberRes = await pool.query<{ created_at: string }>(
      `INSERT INTO workspace_members (workspace_id, user_id, role)
       VALUES ($1, $2, $3)
       RETURNING created_at`,
      [workspaceId, targetUser.id, body.role],
    );

    return reply.code(201).send({
      member: {
        user_id: targetUser.id,
        email: targetUser.email,
        display_name: targetUser.display_name,
        role: body.role,
        created_at: memberRes.rows[0]!.created_at,
      },
    });
  });

  app.delete('/v1/workspaces/:id/members/:userId', async (req, reply) => {
    const human = await requireHuman(pool, req, reply);
    if (!human) return;
    const params = req.params as { id: string; userId: string };
    const workspaceId = UuidSchema.parse(params.id);
    const targetUserId = UuidSchema.parse(params.userId);
    if (!(await requireWorkspaceAccess(pool, human.userId, workspaceId, reply, req.id))) return;

    const callerRoleRes = await pool.query<{ role: string }>(
      'SELECT role FROM workspace_members WHERE workspace_id = $1 AND user_id = $2',
      [workspaceId, human.userId],
    );
    if (callerRoleRes.rows[0]?.role !== 'owner') {
      return reply.code(403).send({
        code: 'FORBIDDEN',
        message: 'Only workspace owners can remove members',
        requestId: req.id,
      });
    }

    const ownersRes = await pool.query<{ user_id: string }>(
      "SELECT user_id FROM workspace_members WHERE workspace_id = $1 AND role = 'owner'",
      [workspaceId],
    );
    if (ownersRes.rows.length <= 1 && ownersRes.rows[0]?.user_id === targetUserId) {
      return reply.code(400).send({
        code: 'LAST_OWNER',
        message: 'Cannot remove the last owner of a workspace',
        requestId: req.id,
      });
    }

    await pool.query('DELETE FROM workspace_members WHERE workspace_id = $1 AND user_id = $2', [
      workspaceId,
      targetUserId,
    ]);
    return { removed: true };
  });

  // Workspace Invite Links (zero-email + optional 2nd-factor code / email confirmation)
  app.get('/v1/workspaces/:id/invites', async (req, reply) => {
    const human = await requireHuman(pool, req, reply);
    if (!human) return;
    const workspaceId = UuidSchema.parse((req.params as { id: string }).id);
    if (!(await requireWorkspaceAccess(pool, human.userId, workspaceId, reply, req.id))) return;

    const rows = await withWorkspaceTransaction(
      pool,
      workspaceId,
      async (client) => {
        const res = await client.query<{
          id: string;
          invited_email: string | null;
          label: string | null;
          role: string;
          require_email_match: boolean;
          has_verification_code: boolean;
          expires_at: Date;
          consumed_at: Date | null;
          revoked_at: Date | null;
          created_at: Date;
        }>(
          `SELECT id, invited_email, label, role, require_email_match,
                  (verification_code_hash IS NOT NULL) AS has_verification_code,
                  expires_at, consumed_at, revoked_at, created_at
           FROM workspace_invites
           WHERE workspace_id = $1
           ORDER BY created_at DESC
           LIMIT 50`,
          [workspaceId],
        );
        return res.rows;
      },
      { role: 'glassgate_app' },
    );
    return { invites: rows };
  });

  app.post('/v1/workspaces/:id/invites', async (req, reply) => {
    const human = await requireHuman(pool, req, reply);
    if (!human) return;
    const workspaceId = UuidSchema.parse((req.params as { id: string }).id);
    if (!(await requireWorkspaceAccess(pool, human.userId, workspaceId, reply, req.id))) return;

    const callerRoleRes = await pool.query<{ role: string }>(
      'SELECT role FROM workspace_members WHERE workspace_id = $1 AND user_id = $2',
      [workspaceId, human.userId],
    );
    if (callerRoleRes.rows[0]?.role !== 'owner') {
      return reply.code(403).send({
        code: 'FORBIDDEN',
        message: 'Only workspace owners can create invite links',
        requestId: req.id,
      });
    }

    const body = z
      .object({
        email: z.string().trim().toLowerCase().email('A valid email address is required').max(160),
        label: z.string().trim().max(100).optional(),
        role: z.enum(['owner', 'approver', 'member']).default('approver'),
        requireEmailMatch: z.boolean().default(true),
        requireVerificationCode: z.boolean().default(true),
        expiresInHours: z.number().int().min(1).max(168).default(72),
      })
      .parse(req.body ?? {});

    const cleanEmail = body.email.trim().toLowerCase();
    const existingMemberRes = await pool.query<{ user_id: string }>(
      `SELECT wm.user_id
       FROM workspace_members wm
       JOIN users u ON u.id = wm.user_id
       WHERE wm.workspace_id = $1 AND lower(trim(u.email)) = $2`,
      [workspaceId, cleanEmail],
    );
    if ((existingMemberRes.rowCount ?? 0) > 0) {
      return reply.code(409).send({
        code: 'EMAIL_ALREADY_EXISTS',
        message: 'A person with this email already exists.',
        requestId: req.id,
      });
    }

    const existingInvite = await withWorkspaceTransaction(
      pool,
      workspaceId,
      async (client) => {
        const res = await client.query<{ id: string }>(
          `SELECT id
           FROM workspace_invites
           WHERE workspace_id = $1
             AND lower(trim(invited_email)) = $2
             AND consumed_at IS NULL
             AND revoked_at IS NULL
             AND expires_at > now()
           LIMIT 1`,
          [workspaceId, cleanEmail],
        );
        return (res.rowCount ?? 0) > 0;
      },
      { role: 'glassgate_app' },
    );
    if (existingInvite) {
      return reply.code(409).send({
        code: 'INVITE_ALREADY_EXISTS',
        message: 'An active invite already exists for this email.',
        requestId: req.id,
      });
    }

    const requireEmailMatch = Boolean(body.requireEmailMatch);
    const inviteToken = generateOpaqueToken('gg_inv', 32);
    const tokenHash = hashToken(inviteToken);
    const expiresAt = new Date(Date.now() + body.expiresInHours * 3600_000).toISOString();

    let plainVerificationCode: string | null = null;
    let verificationCodeHash: string | null = null;
    if (body.requireVerificationCode) {
      const alphabet = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
      const bytes = crypto.randomBytes(6);
      const raw = Array.from(bytes, (b) => alphabet[b % alphabet.length]!).join('');
      plainVerificationCode = `${raw.slice(0, 3)}-${raw.slice(3, 6)}`;
      verificationCodeHash = hashToken(raw);
    }

    const created = await withWorkspaceTransaction(
      pool,
      workspaceId,
      async (client) => {
        const res = await client.query<{
          id: string;
          invited_email: string | null;
          label: string | null;
          role: string;
          require_email_match: boolean;
          expires_at: Date;
          created_at: Date;
        }>(
          `INSERT INTO workspace_invites (
             workspace_id, token_hash, invited_email, label, role,
             require_email_match, verification_code_hash, created_by, expires_at
           ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)
           RETURNING id, invited_email, label, role, require_email_match, expires_at, created_at`,
          [
            workspaceId,
            tokenHash,
            cleanEmail,
            body.label?.trim() || null,
            body.role,
            requireEmailMatch,
            verificationCodeHash,
            human.userId,
            expiresAt,
          ],
        );
        return res.rows[0]!;
      },
      { role: 'glassgate_app' },
    );

    const reqOrigin = typeof req.headers.origin === 'string' ? req.headers.origin : config.webOrigin;
    const baseWeb = reqOrigin.replace(/\/+$/, '');
    const inviteUrl = `${baseWeb}/invite?token=${encodeURIComponent(inviteToken)}`;

    return reply.code(201).send({
      invite: {
        ...created,
        has_verification_code: Boolean(verificationCodeHash),
        consumed_at: null,
        revoked_at: null,
      },
      inviteToken,
      inviteUrl,
      verificationCode: plainVerificationCode,
    });
  });

  app.delete('/v1/workspaces/:id/invites/:inviteId', async (req, reply) => {
    const human = await requireHuman(pool, req, reply);
    if (!human) return;
    const params = req.params as { id: string; inviteId: string };
    const workspaceId = UuidSchema.parse(params.id);
    const inviteId = UuidSchema.parse(params.inviteId);
    if (!(await requireWorkspaceAccess(pool, human.userId, workspaceId, reply, req.id))) return;

    const callerRoleRes = await pool.query<{ role: string }>(
      'SELECT role FROM workspace_members WHERE workspace_id = $1 AND user_id = $2',
      [workspaceId, human.userId],
    );
    if (callerRoleRes.rows[0]?.role !== 'owner') {
      return reply.code(403).send({
        code: 'FORBIDDEN',
        message: 'Only workspace owners can revoke invites',
        requestId: req.id,
      });
    }

    await withWorkspaceTransaction(
      pool,
      workspaceId,
      async (client) => {
        await client.query(
          'UPDATE workspace_invites SET revoked_at = now() WHERE id = $1 AND workspace_id = $2 AND revoked_at IS NULL',
          [inviteId, workspaceId],
        );
      },
      { role: 'glassgate_app' },
    );
    return { revoked: true };
  });

  // Agents
  const DEFAULT_AGENT_EXPIRY_DAYS = 90;
  const NON_EXPIRING_SESSION_TIMESTAMP = '9999-12-31T23:59:59.000Z';

  app.get('/v1/agents', async (req, reply) => {
    const human = await requireHuman(pool, req, reply);
    if (!human) return;
    const workspaceId = UuidSchema.parse((req.query as { workspaceId?: string }).workspaceId ?? '20000000-0000-4000-8000-000000000001');
    if (!(await requireWorkspaceAccess(pool, human.userId, workspaceId, reply, req.id))) return;

    const sec = await getSecurityState(pool);
    const rows = await withWorkspaceTransaction(pool, workspaceId, async (client) => {
      const res = await client.query(
        `SELECT a.id, a.workspace_id, a.name, a.client_type, a.attribution_confidence, a.preset,
                CASE WHEN hwb.id IS NOT NULL THEN hwb.profile_id ELSE a.profile_id END AS profile_id,
                pp.name AS profile_name,
                COALESCE(pp.memory_routing, CASE WHEN hwb.id IS NOT NULL THEN hwb.memory_routing ELSE a.memory_routing END) AS memory_routing,
                COALESCE(pp.allow_access_requests, a.allow_access_requests) AS allow_access_requests,
                a.status, a.allowed_scopes, a.last_seen_at, a.expiry_disabled, a.expires_at,
                a.revoked_at, a.created_at,
                hwb.enabled AS binding_enabled
         FROM agents a
         LEFT JOIN harness_workspace_bindings hwb ON hwb.agent_id = a.id AND hwb.workspace_id = a.workspace_id
         LEFT JOIN permission_profiles pp ON pp.id = (CASE WHEN hwb.id IS NOT NULL THEN hwb.profile_id ELSE a.profile_id END) AND pp.workspace_id = a.workspace_id
         WHERE a.workspace_id = $1
         ORDER BY a.created_at DESC`,
        [workspaceId],
      );
      const rulesRes = await client.query<{
        id: string;
        agent_id: string;
        target_kind: string;
        target_id: string;
        access_mode: string;
        effect: string;
        duration_kind: string;
        remaining_uses: number | null;
        security_epoch: string;
        source_approval_id: string | null;
        expires_at: string | null;
        created_at: string;
      }>(
        `SELECT id, agent_id, target_kind, target_id, access_mode, effect, duration_kind,
                remaining_uses, security_epoch, source_approval_id, expires_at, created_at
         FROM agent_permission_rules
         WHERE workspace_id = $1
           AND revoked_at IS NULL
           AND (expires_at IS NULL OR expires_at > now())
           AND (remaining_uses IS NULL OR remaining_uses > 0)
           AND (duration_kind = 'persistent' OR security_epoch = $2)
         ORDER BY created_at DESC`,
        [workspaceId, sec.securityEpoch],
      );
      const rulesByAgent = new Map<string, typeof rulesRes.rows>();
      for (const r of rulesRes.rows) {
        const list = rulesByAgent.get(r.agent_id) ?? [];
        list.push(r);
        rulesByAgent.set(r.agent_id, list);
      }
      return res.rows.map((ag) => ({
        ...ag,
        permission_rules: rulesByAgent.get(String(ag.id)) ?? [],
      }));
    }, { role: 'glassgate_app' });
    return { agents: rows };
  });

  app.get('/v1/agents/:id/rules', async (req, reply) => {
    const human = await requireHuman(pool, req, reply);
    if (!human) return;
    const agentId = UuidSchema.parse((req.params as { id: string }).id);
    const q = req.query as { workspaceId?: string; includeInactive?: string };
    const workspaceId = UuidSchema.parse(q.workspaceId ?? '20000000-0000-4000-8000-000000000001');
    if (!(await requireWorkspaceAccess(pool, human.userId, workspaceId, reply, req.id))) return;

    const sec = await getSecurityState(pool);
    const includeInactive = q.includeInactive === 'true';
    const rules = await withWorkspaceTransaction(pool, workspaceId, async (client) => {
      const res = await client.query(
        `SELECT r.id, r.workspace_id, r.agent_id, r.target_kind, r.target_id, r.access_mode,
                r.effect, r.duration_kind, r.remaining_uses, r.security_epoch, r.source_approval_id,
                r.created_by_user_id, r.created_by_device_id, r.expires_at, r.revoked_at, r.created_at
         FROM agent_permission_rules r
         WHERE r.workspace_id = $1
           AND r.agent_id = $2
           AND (
             $3::boolean = true
             OR (
               r.revoked_at IS NULL
               AND (r.expires_at IS NULL OR r.expires_at > now())
               AND (r.remaining_uses IS NULL OR r.remaining_uses > 0)
               AND (r.duration_kind = 'persistent' OR r.security_epoch = $4)
             )
           )
         ORDER BY r.created_at DESC`,
        [workspaceId, agentId, includeInactive, sec.securityEpoch],
      );
      return res.rows;
    }, { role: 'glassgate_app' });
    return { rules, securityEpoch: sec.securityEpoch };
  });

  app.delete('/v1/agents/:id/rules/:ruleId', async (req, reply) => {
    const human = await requireHuman(pool, req, reply);
    if (!human) return;
    const params = req.params as { id: string; ruleId: string };
    const agentId = UuidSchema.parse(params.id);
    const ruleId = UuidSchema.parse(params.ruleId);
    const q = req.query as { workspaceId?: string };
    const bodyWs = ((req.body ?? {}) as { workspaceId?: string }).workspaceId;
    const workspaceId = UuidSchema.parse(q.workspaceId ?? bodyWs ?? '20000000-0000-4000-8000-000000000001');
    if (!(await requireWorkspaceRole(pool, human.userId, workspaceId, ['owner', 'approver'], reply, req.id))) return;

    const revoked = await withWorkspaceTransaction(pool, workspaceId, async (client) => {
      const res = await client.query<{ id: string; target_kind: string; target_id: string; duration_kind: string }>(
        `UPDATE agent_permission_rules
         SET revoked_at = now()
         WHERE id = $1 AND agent_id = $2 AND workspace_id = $3 AND revoked_at IS NULL
         RETURNING id, target_kind, target_id, duration_kind`,
        [ruleId, agentId, workspaceId],
      );
      const row = res.rows[0];
      if (!row) return null;
      await client.query(
        `INSERT INTO outbox_events (workspace_id, event_type, payload)
         VALUES ($1, 'agent_permission_rule.revoked', $2::jsonb)`,
        [workspaceId, JSON.stringify({ ruleId: row.id, agentId })],
      );
      return row;
    }, { role: 'glassgate_app' });

    if (!revoked) {
      return reply.code(404).send({ code: 'NOT_FOUND', message: 'Active permission rule not found', requestId: req.id });
    }
    return { revoked: true, ruleId };
  });

  app.post('/v1/agents', async (req, reply) => {
    const human = await requireHuman(pool, req, reply);
    if (!human) return;
    const input = CreateAgentSchema.parse(req.body);
    if (!(await requireWorkspaceRole(pool, human.userId, input.workspaceId, ['owner'], reply, req.id))) return;

    const clientId = generateOpaqueToken('gg_cid', 16);
    const clientSecret = generateOpaqueToken('gg_csec', 24);
    const accessToken = generateOpaqueToken('gg_ag', 32);
    const sec = await getSecurityState(pool);
    const expiryDisabled = input.expiryDisabled ?? false;
    const expiresInDays = input.expiresInDays ?? DEFAULT_AGENT_EXPIRY_DAYS;
    const agentExpiresAt = new Date(Date.now() + expiresInDays * 86_400_000).toISOString();
    const sessionExpiresAt = expiryDisabled ? NON_EXPIRING_SESSION_TIMESTAMP : agentExpiresAt;

    const agent = await withWorkspaceTransaction(pool, input.workspaceId, async (client) => {
      let resolvedPreset = input.preset;
      let resolvedScopes = input.allowedScopes;
      let resolvedProfileId: string | null = null;
      const isNoAccess = !input.profileId && resolvedScopes.length === 0;
      let resolvedMemoryRouting: MemoryRoutingRule | null =
        input.memoryRouting !== undefined
          ? input.memoryRouting
          : isNoAccess
            ? { mode: 'none', vaults: [], defaultWriteVaultId: null }
            : null;
      let resolvedAllowAccessRequests =
        input.allowAccessRequests !== undefined
          ? input.allowAccessRequests
          : isNoAccess
            ? false
            : true;

      let resolvedHandoffRouting = input.handoffRouting ?? null;
      if (input.profileId) {
        const profRes = await client.query<PermissionProfileRow>(
          `SELECT id, workspace_id, name, description, base_preset, allowed_scopes, memory_routing, handoff_routing, allow_access_requests
           FROM permission_profiles
           WHERE id = $1 AND workspace_id = $2`,
          [input.profileId, input.workspaceId],
        );
        const prof = profRes.rows[0];
        if (!prof) {
          return null;
        }
        resolvedProfileId = prof.id;
        resolvedPreset = prof.base_preset;
        resolvedScopes = Array.isArray(prof.allowed_scopes) ? prof.allowed_scopes : input.allowedScopes;
        resolvedMemoryRouting = prof.memory_routing ?? null;
        resolvedHandoffRouting = prof.handoff_routing ?? null;
        resolvedAllowAccessRequests = prof.allow_access_requests ?? true;
      }

      const res = await client.query<{ id: string }>(
        `INSERT INTO agents (workspace_id, name, client_type, attribution_confidence, preset, profile_id, allowed_scopes, memory_routing, handoff_routing, allow_access_requests, expiry_disabled, expires_at)
         VALUES ($1,$2,$3,$4,$5,$6,$7::jsonb,$8::jsonb,$9::jsonb,$10,$11,$12) RETURNING id`,
        [
          input.workspaceId,
          input.name,
          input.clientType,
          input.attributionConfidence,
          resolvedPreset,
          resolvedProfileId,
          JSON.stringify(resolvedScopes),
          resolvedMemoryRouting ? JSON.stringify(resolvedMemoryRouting) : null,
          resolvedHandoffRouting ? JSON.stringify(resolvedHandoffRouting) : null,
          resolvedAllowAccessRequests,
          expiryDisabled,
          agentExpiresAt,
        ],
      );
      const agentId = res.rows[0]!.id;
      await client.query(
        `INSERT INTO oauth_clients (workspace_id, agent_id, client_id, client_secret_hash, allowed_scopes, allow_client_credentials)
         VALUES ($1,$2,$3,$4,$5::jsonb,true)`,
        [input.workspaceId, agentId, clientId, hashToken(clientSecret), JSON.stringify(resolvedScopes)],
      );
      await client.query(
        `INSERT INTO agent_sessions (workspace_id, agent_id, client_id, access_token_hash, scopes, security_epoch, expires_at)
         VALUES ($1,$2,$3,$4,$5::jsonb,$6,$7)`,
        [
          input.workspaceId,
          agentId,
          clientId,
          hashToken(accessToken),
          JSON.stringify(resolvedScopes),
          sec.securityEpoch,
          sessionExpiresAt,
        ],
      );
      return {
        id: agentId,
        clientId,
        clientSecret,
        accessToken,
        profileId: resolvedProfileId,
        preset: resolvedPreset,
        allowedScopes: resolvedScopes,
        allowAccessRequests: resolvedAllowAccessRequests,
        expiryDisabled,
        expiresAt: agentExpiresAt,
      };
    }, { role: 'glassgate_app' });

    if (!agent) {
      return reply.code(404).send({ code: 'PROFILE_NOT_FOUND', message: 'Security profile not found', requestId: req.id });
    }

    telemetry.capture('agent_created', {
      client_type: input.clientType,
      preset: agent.preset,
      registration_source: 'manual',
    });

    return reply.code(201).send(agent);
  });

  app.patch('/v1/agents/:id', async (req, reply) => {
    const human = await requireHuman(pool, req, reply);
    if (!human) return;
    const agentId = UuidSchema.parse((req.params as { id: string }).id);
    const body = UpdateAgentSchema.parse(req.body ?? {});
    if (!(await requireWorkspaceRole(pool, human.userId, body.workspaceId, ['owner'], reply, req.id))) return;

    const result = await withWorkspaceTransaction(pool, body.workspaceId, async (client) => {
      const curAgentRes = await client.query<{
        id: string;
        name: string;
        preset: 'read-only' | 'balanced' | 'custom';
        allowed_scopes: string[];
        expiry_disabled: boolean;
        expires_at: Date;
      }>(
        `SELECT id, name, preset, allowed_scopes, expiry_disabled, expires_at
         FROM agents
         WHERE id = $1 AND workspace_id = $2 AND revoked_at IS NULL
         FOR UPDATE`,
        [agentId, body.workspaceId],
      );
      const curAgent = curAgentRes.rows[0];
      if (!curAgent) return { error: 'NOT_FOUND' as const };

      if (body.name && body.name !== curAgent.name) {
        const dup = await client.query(
          'SELECT 1 FROM agents WHERE workspace_id = $1 AND name = $2 AND id <> $3',
          [body.workspaceId, body.name, agentId],
        );
        if ((dup.rowCount ?? 0) > 0) {
          return { error: 'NAME_CONFLICT' as const };
        }
      }

      let nextPreset = body.preset ?? null;
      let nextScopes = body.allowedScopes ?? null;
      let updateMemoryRouting = body.memoryRouting !== undefined;
      let nextMemoryRouting: MemoryRoutingRule | null = body.memoryRouting ?? null;
      let nextAllowAccessRequests: boolean | null = body.allowAccessRequests ?? null;
      let updateProfileColumn = false;
      let nextProfileId: string | null = null;

      if (body.profileId !== undefined) {
        updateProfileColumn = true;
        if (body.profileId === null) {
          nextProfileId = null;
          if (Array.isArray(body.allowedScopes) && body.allowedScopes.length === 0) {
            if (body.memoryRouting === undefined) {
              updateMemoryRouting = true;
              nextMemoryRouting = { mode: 'none', vaults: [], defaultWriteVaultId: null };
            }
            if (body.allowAccessRequests === undefined) {
              nextAllowAccessRequests = false;
            }
          }
        } else {
          const profRes = await client.query<PermissionProfileRow>(
            `SELECT id, base_preset, allowed_scopes, memory_routing, allow_access_requests
             FROM permission_profiles
             WHERE id = $1 AND workspace_id = $2`,
            [body.profileId, body.workspaceId],
          );
          const prof = profRes.rows[0];
          if (!prof) return { error: 'PROFILE_NOT_FOUND' as const };
          nextProfileId = prof.id;
          nextPreset = prof.base_preset;
          nextScopes = Array.isArray(prof.allowed_scopes) ? prof.allowed_scopes : [];
          updateMemoryRouting = true;
          nextMemoryRouting = prof.memory_routing ?? null;
          nextAllowAccessRequests = prof.allow_access_requests ?? true;
        }
      } else if (
        body.preset !== undefined ||
        body.allowedScopes !== undefined ||
        body.memoryRouting !== undefined ||
        body.allowAccessRequests !== undefined
      ) {
        // Explicit custom/preset edit without a profileId detaches from a named profile
        updateProfileColumn = true;
        nextProfileId = null;
      }

      if (nextPreset || nextScopes || updateMemoryRouting) {
        const wsRes = await client.query<{ safety_ceiling: WorkspaceSafetyCeiling }>(
          "SELECT COALESCE(safety_ceiling, 'none') AS safety_ceiling FROM workspaces WHERE id = $1",
          [body.workspaceId],
        );
        const safetyCeiling: WorkspaceSafetyCeiling = wsRes.rows[0]?.safety_ceiling ?? 'none';
        if (safetyCeiling !== 'none') {
          const connRes = await client.query<{ id: string; provider: string; display_name: string }>(
            "SELECT id, provider, display_name FROM connections WHERE workspace_id = $1 AND status = 'active'",
            [body.workspaceId],
          );
          const impact = analyzeProfileChange({
            afterPreset: nextPreset ?? curAgent.preset ?? 'balanced',
            afterScopes: nextScopes ?? curAgent.allowed_scopes ?? [],
            afterMemoryRouting: updateMemoryRouting ? nextMemoryRouting : undefined,
            providers: connRes.rows.map((c) => ({ id: c.id, provider: c.provider, displayName: c.display_name })),
            linkedAgentNames: [],
            safetyCeiling,
          });
          if (impact.ceilingCheck.status !== 'within_boundary') {
            return { ceilingError: impact.ceilingCheck };
          }
        }
      }

      const expiryChanged =
        body.expiryDisabled !== undefined || body.expiresInDays !== undefined || body.expiresAt !== undefined;
      const nextExpiryDisabled = body.expiryDisabled ?? curAgent.expiry_disabled;
      let nextExpiresAt = curAgent.expires_at;
      if (body.expiresAt !== undefined) {
        nextExpiresAt = new Date(body.expiresAt);
      } else if (body.expiresInDays !== undefined) {
        nextExpiresAt = new Date(Date.now() + body.expiresInDays * 86_400_000);
      } else if (body.expiryDisabled === false && (curAgent.expiry_disabled || curAgent.expires_at.getTime() <= Date.now())) {
        nextExpiresAt = new Date(Date.now() + DEFAULT_AGENT_EXPIRY_DAYS * 86_400_000);
      }

      const res = await client.query(
        `UPDATE agents
         SET name = COALESCE($3, name),
             preset = COALESCE($4, preset),
             allowed_scopes = COALESCE($5::jsonb, allowed_scopes),
             profile_id = CASE WHEN $6::boolean THEN $7::uuid ELSE profile_id END,
             expiry_disabled = $8,
             expires_at = $9,
             memory_routing = CASE WHEN $10::boolean THEN $11::jsonb ELSE memory_routing END,
             allow_access_requests = COALESCE($12::boolean, allow_access_requests)
         WHERE id = $1 AND workspace_id = $2 AND revoked_at IS NULL
         RETURNING id, workspace_id, name, client_type, preset, profile_id, status, allowed_scopes, memory_routing, allow_access_requests, expiry_disabled, expires_at`,
        [
          agentId,
          body.workspaceId,
          body.name ?? null,
          nextPreset,
          nextScopes ? JSON.stringify(nextScopes) : null,
          updateProfileColumn,
          nextProfileId,
          nextExpiryDisabled,
          nextExpiresAt.toISOString(),
          updateMemoryRouting,
          nextMemoryRouting ? JSON.stringify(nextMemoryRouting) : null,
          nextAllowAccessRequests,
        ],
      );
      await client.query(
        `UPDATE harness_workspace_bindings
         SET preset = COALESCE($3, preset),
             allowed_scopes = COALESCE($4::jsonb, allowed_scopes),
             profile_id = CASE WHEN $5::boolean THEN $6::uuid ELSE profile_id END,
             memory_routing = CASE WHEN $7::boolean THEN $8::jsonb ELSE memory_routing END,
             allow_access_requests = COALESCE($9::boolean, allow_access_requests),
             updated_at = now()
         WHERE agent_id = $1 AND workspace_id = $2`,
        [
          agentId,
          body.workspaceId,
          nextPreset,
          nextScopes ? JSON.stringify(nextScopes) : null,
          updateProfileColumn,
          nextProfileId,
          updateMemoryRouting,
          nextMemoryRouting ? JSON.stringify(nextMemoryRouting) : null,
          nextAllowAccessRequests,
        ],
      );
      if (nextScopes) {
        await client.query(
          'UPDATE oauth_clients SET allowed_scopes = $3::jsonb WHERE agent_id = $1 AND workspace_id = $2',
          [agentId, body.workspaceId, JSON.stringify(nextScopes)],
        );
        await client.query(
          'UPDATE agent_sessions SET scopes = $3::jsonb WHERE agent_id = $1 AND workspace_id = $2 AND revoked_at IS NULL',
          [agentId, body.workspaceId, JSON.stringify(nextScopes)],
        );
      }
      if (expiryChanged) {
        const syncedSessionExpiry = nextExpiryDisabled
          ? NON_EXPIRING_SESSION_TIMESTAMP
          : nextExpiresAt.toISOString();
        await client.query(
          `UPDATE agent_sessions
           SET expires_at = $3
           WHERE agent_id = $1 AND workspace_id = $2 AND revoked_at IS NULL AND refresh_token_hash IS NULL`,
          [agentId, body.workspaceId, syncedSessionExpiry],
        );
        await client.query(
          `INSERT INTO audit_events (workspace_id, event_type, actor_type, actor_id, trace_id, metadata)
           VALUES ($1, 'agent.expiry_updated', 'human', $2, $3, $4::jsonb)`,
          [
            body.workspaceId,
            human.userId,
            req.id,
            JSON.stringify({
              agentId,
              agentName: res.rows[0]?.name ?? curAgent.name,
              expiryDisabled: nextExpiryDisabled,
              expiresAt: nextExpiresAt.toISOString(),
            }),
          ],
        );
      }
      return { agent: res.rows[0] };
    }, { role: 'glassgate_app' });

    if ('error' in result) {
      if (result.error === 'NAME_CONFLICT') {
        return reply.code(409).send({
          code: 'AGENT_NAME_EXISTS',
          message: 'An agent with this name already exists',
          requestId: req.id,
        });
      }
      if (result.error === 'NOT_FOUND') {
        return reply.code(404).send({ code: 'NOT_FOUND', message: 'Agent not found', requestId: req.id });
      }
      return reply.code(404).send({ code: 'PROFILE_NOT_FOUND', message: 'Security profile not found', requestId: req.id });
    }
    if ('ceilingError' in result && result.ceilingError) {
      return reply.code(403).send({
        code: 'SAFETY_CEILING_EXCEEDED',
        message: result.ceilingError.message,
        counterexample: result.ceilingError.counterexample,
        requestId: req.id,
      });
    }
    if (!result.agent) {
      return reply.code(404).send({ code: 'NOT_FOUND', message: 'Agent not found', requestId: req.id });
    }
    return { agent: result.agent };
  });

  app.post('/v1/agents/:id/revoke', async (req, reply) => {
    const human = await requireHuman(pool, req, reply);
    if (!human) return;
    const agentId = UuidSchema.parse((req.params as { id: string }).id);
    const workspaceId = UuidSchema.parse(((req.body ?? {}) as { workspaceId?: string }).workspaceId ?? '20000000-0000-4000-8000-000000000001');
    if (!(await requireWorkspaceRole(pool, human.userId, workspaceId, ['owner'], reply, req.id))) return;

    await withWorkspaceTransaction(pool, workspaceId, async (client) => {
      await client.query(
        "UPDATE agents SET status = 'revoked', revoked_at = now() WHERE id = $1 AND workspace_id = $2",
        [agentId, workspaceId],
      );
      await client.query(
        'UPDATE agent_sessions SET revoked_at = now() WHERE agent_id = $1 AND workspace_id = $2 AND revoked_at IS NULL',
        [agentId, workspaceId],
      );
      await client.query(
        "UPDATE approvals SET status = 'cancelled', decided_at = now() WHERE subject_id = $1 AND workspace_id = $2 AND status = 'pending'",
        [agentId, workspaceId],
      );
      await client.query(
        `INSERT INTO outbox_events (workspace_id, event_type, payload)
         VALUES ($1, 'agent.revoked', $2::jsonb)`,
        [workspaceId, JSON.stringify({ agentId })],
      );
    }, { role: 'glassgate_app' });

    telemetry.capture('agent_revoked', {});
    return { agentId, status: 'revoked' };
  });

  app.delete('/v1/agents/:id', async (req, reply) => {
    const human = await requireHuman(pool, req, reply);
    if (!human) return;
    const agentId = UuidSchema.parse((req.params as { id: string }).id);
    const q = req.query as { workspaceId?: string };
    const bodyWs = ((req.body ?? {}) as { workspaceId?: string }).workspaceId;
    const workspaceId = UuidSchema.parse(q.workspaceId ?? bodyWs ?? '20000000-0000-4000-8000-000000000001');
    if (!(await requireWorkspaceRole(pool, human.userId, workspaceId, ['owner'], reply, req.id))) return;

    const deleted = await withWorkspaceTransaction(pool, workspaceId, async (client) => {
      await client.query(
        "UPDATE approvals SET status = 'cancelled', decided_at = now() WHERE subject_id = $1 AND workspace_id = $2 AND status = 'pending'",
        [agentId, workspaceId],
      );
      const del = await client.query<{ id: string }>(
        'DELETE FROM agents WHERE id = $1 AND workspace_id = $2 RETURNING id',
        [agentId, workspaceId],
      );
      return (del.rowCount ?? 0) > 0;
    }, { role: 'glassgate_app' });

    if (!deleted) {
      return reply.code(404).send({ code: 'NOT_FOUND', message: 'Agent not found', requestId: req.id });
    }
    return { agentId, deleted: true };
  });

  // Global Active Space & Account-Level Harnesses (MCP Consumers)
  app.post('/v1/users/me/active-workspace', async (req, reply) => {
    const human = await requireHuman(pool, req, reply);
    if (!human) return;
    const body = z
      .object({
        workspaceId: UuidSchema,
        verification: z
          .object({
            method: z.enum(['explicit_confirm', 'passkey']).optional(),
            acknowledgedContextReset: z.boolean().optional(),
          })
          .optional(),
      })
      .parse(req.body ?? {});
    if (!(await requireWorkspaceAccess(pool, human.userId, body.workspaceId, reply, req.id))) return;

    const prevRes = await pool.query<{ active_workspace_id: string | null }>(
      'SELECT active_workspace_id FROM users WHERE id = $1',
      [human.userId],
    );
    const previousWorkspaceId = prevRes.rows[0]?.active_workspace_id ?? null;

    await pool.query('UPDATE users SET active_workspace_id = $2 WHERE id = $1', [
      human.userId,
      body.workspaceId,
    ]);
    const bumped = await pool.query<{ id: string; name: string }>(
      `UPDATE harnesses
       SET context_epoch = context_epoch + 1
       WHERE user_id = $1 AND routing_mode = 'follow_user' AND revoked_at IS NULL
       RETURNING id, name`,
      [human.userId],
    );

    if ((bumped.rowCount ?? 0) > 0 && previousWorkspaceId !== body.workspaceId) {
      await withWorkspaceTransaction(
        pool,
        body.workspaceId,
        async (client) => {
          await client.query(
            `INSERT INTO audit_events (workspace_id, event_type, actor_type, actor_id, trace_id, metadata)
             VALUES ($1, 'harness.active_workspace_switched', 'human', $2, $3, $4::jsonb)`,
            [
              body.workspaceId,
              human.userId,
              req.id,
              JSON.stringify({
                fromWorkspaceId: previousWorkspaceId,
                toWorkspaceId: body.workspaceId,
                affectedHarnesses: bumped.rows.map((h) => ({ id: h.id, name: h.name })),
                verificationMethod: human.stepUpVerified && human.authMethod === 'passkey' ? 'passkey' : 'explicit_confirm',
                acknowledgedContextReset: Boolean(body.verification?.acknowledgedContextReset),
              }),
            ],
          );
        },
        { role: 'glassgate_app' },
      );
    }

    return {
      activeWorkspaceId: body.workspaceId,
      affectedHarnessesCount: bumped.rowCount ?? 0,
    };
  });

  app.get('/v1/harnesses', async (req, reply) => {
    const human = await requireHuman(pool, req, reply);
    if (!human) return;

    const [wsRes, harnessRes] = await Promise.all([
      pool.query<{ id: string; name: string; slug: string }>(
        `SELECT w.id, w.name, w.slug
         FROM workspace_members wm
         JOIN workspaces w ON w.id = wm.workspace_id
         WHERE wm.user_id = $1
         ORDER BY w.created_at ASC`,
        [human.userId],
      ),
      pool.query<{
        id: string;
        name: string;
        client_type: string;
        routing_mode: 'follow_user' | 'pinned' | 'hard_pinned';
        active_workspace_id: string | null;
        context_epoch: string;
        status: string;
        last_seen_at: string | null;
        expiry_disabled: boolean;
        expires_at: string | null;
        revoked_at: string | null;
        created_at: string;
      }>(
        `SELECT id, name, client_type, routing_mode, active_workspace_id, context_epoch,
                status, last_seen_at, expiry_disabled, expires_at, revoked_at, created_at
         FROM harnesses
         WHERE user_id = $1 AND status <> 'pending_consent'
         ORDER BY created_at DESC`,
        [human.userId],
      ),
    ]);

    const userWorkspaces = wsRes.rows;
    const wsNameMap = new Map(userWorkspaces.map((w) => [w.id, w.name]));
    const fallbackWsId = human.activeWorkspaceId ?? userWorkspaces[0]?.id ?? null;

    type BindingInfo = {
      id: string;
      workspace_id: string;
      workspace_name: string;
      harness_id: string;
      agent_id: string;
      profile_id: string | null;
      profile_name: string | null;
      preset: 'read-only' | 'balanced' | 'custom';
      allowed_scopes: string[];
      memory_routing: MemoryRoutingRule | null;
      allow_access_requests: boolean;
      enabled: boolean;
    };

    const secForRules = await getSecurityState(pool);
    const bindingsByHarness = new Map<string, BindingInfo[]>();
    await Promise.all(
      userWorkspaces.map(async (w) => {
        const rows = await withWorkspaceTransaction(
          pool,
          w.id,
          async (client) => {
            const res = await client.query<Omit<BindingInfo, 'workspace_name'>>(
              `SELECT b.id, b.workspace_id, b.harness_id, b.agent_id, b.profile_id,
                      pp.name AS profile_name,
                      COALESCE(pp.base_preset, b.preset) AS preset,
                      COALESCE(pp.allowed_scopes, b.allowed_scopes) AS allowed_scopes,
                      COALESCE(pp.memory_routing, b.memory_routing) AS memory_routing,
                      COALESCE(pp.allow_access_requests, b.allow_access_requests) AS allow_access_requests,
                      b.enabled
               FROM harness_workspace_bindings b
               LEFT JOIN permission_profiles pp ON pp.id = b.profile_id AND pp.workspace_id = b.workspace_id
               WHERE b.workspace_id = $1`,
              [w.id],
            );
            const rulesRes = await client.query<{
              id: string;
              agent_id: string;
              target_kind: string;
              target_id: string;
              access_mode: string;
              effect: string;
              duration_kind: string;
              security_epoch: string;
              expires_at: string | null;
              created_at: string;
            }>(
              `SELECT id, agent_id, target_kind, target_id, access_mode, effect, duration_kind,
                      security_epoch, expires_at, created_at
               FROM agent_permission_rules
               WHERE workspace_id = $1
                 AND revoked_at IS NULL
                 AND (expires_at IS NULL OR expires_at > now())
                 AND (duration_kind = 'persistent' OR security_epoch = $2)
               ORDER BY created_at DESC`,
              [w.id, secForRules.securityEpoch],
            );
            const rMap = new Map<string, typeof rulesRes.rows>();
            for (const r of rulesRes.rows) {
              const list = rMap.get(r.agent_id) ?? [];
              list.push(r);
              rMap.set(r.agent_id, list);
            }
            return res.rows.map((row) => ({ ...row, permission_rules: rMap.get(row.agent_id) ?? [] }));
          },
          { role: 'glassgate_app' },
        );
        for (const r of rows) {
          const list = bindingsByHarness.get(r.harness_id) ?? [];
          list.push({ ...r, workspace_name: w.name });
          bindingsByHarness.set(r.harness_id, list);
        }
      }),
    );

    const harnesses = harnessRes.rows.map((h) => {
      const bindings = bindingsByHarness.get(h.id) ?? [];
      const effectiveWorkspaceId =
        h.routing_mode === 'follow_user'
          ? human.activeWorkspaceId ?? h.active_workspace_id ?? fallbackWsId
          : h.active_workspace_id ?? fallbackWsId;
      const effectiveBinding =
        bindings.find((b) => b.workspace_id === effectiveWorkspaceId && b.enabled) ?? null;
      return {
        id: h.id,
        name: h.name,
        client_type: h.client_type,
        routing_mode: h.routing_mode,
        active_workspace_id: h.active_workspace_id,
        effective_workspace_id: effectiveWorkspaceId,
        effective_workspace_name: effectiveWorkspaceId ? wsNameMap.get(effectiveWorkspaceId) ?? null : null,
        effective_binding: effectiveBinding,
        context_epoch: Number(h.context_epoch),
        status: h.status,
        last_seen_at: h.last_seen_at,
        expiry_disabled: h.expiry_disabled,
        expires_at: h.expires_at,
        revoked_at: h.revoked_at,
        created_at: h.created_at,
        bindings,
      };
    });

    return { harnesses, activeWorkspaceId: human.activeWorkspaceId ?? fallbackWsId };
  });

  // Global Account / Gateway Overview (aggregates across all Spaces the user belongs to, preserving per-Space RLS)
  app.get('/v1/account/overview', async (req, reply) => {
    const human = await requireHuman(pool, req, reply);
    if (!human) return;

    const [wsRes, secState, harnessRes] = await Promise.all([
      pool.query<{
        id: string;
        slug: string;
        name: string;
        profile: 'personal' | 'work' | 'sandbox';
        safety_ceiling: 'none' | 'ask_writes' | 'read_only';
        policy_proposals_enabled: boolean;
        suspended: boolean;
        retention_days: number;
        role: string;
      }>(
        `SELECT w.id, w.slug, w.name, COALESCE(w.profile, 'personal') AS profile,
                COALESCE(w.safety_ceiling, 'none') AS safety_ceiling,
                COALESCE(w.policy_proposals_enabled, true) AS policy_proposals_enabled,
                w.suspended, w.retention_days, wm.role
         FROM workspaces w
         JOIN workspace_members wm ON wm.workspace_id = w.id
         WHERE wm.user_id = $1
         ORDER BY w.created_at ASC`,
        [human.userId],
      ),
      getSecurityState(pool),
      pool.query<{
        id: string;
        name: string;
        client_type: string;
        routing_mode: 'follow_user' | 'pinned' | 'hard_pinned';
        active_workspace_id: string | null;
        context_epoch: string;
        status: string;
        last_seen_at: string | null;
        expiry_disabled: boolean;
        expires_at: string | null;
        revoked_at: string | null;
        created_at: string;
      }>(
        `SELECT id, name, client_type, routing_mode, active_workspace_id, context_epoch,
                status, last_seen_at, expiry_disabled, expires_at, revoked_at, created_at
         FROM harnesses
         WHERE user_id = $1 AND status <> 'pending_consent'
         ORDER BY created_at DESC`,
        [human.userId],
      ),
    ]);

    const userWorkspaces = wsRes.rows;
    const wsIds = userWorkspaces.map((w) => w.id);
    const wsNameMap = new Map(userWorkspaces.map((w) => [w.id, w.name]));
    const activeWorkspaceId =
      (human.activeWorkspaceId && userWorkspaces.some((w) => w.id === human.activeWorkspaceId)
        ? human.activeWorkspaceId
        : null) ??
      userWorkspaces[0]?.id ??
      null;

    const membersCountMap = new Map<string, number>();
    if (wsIds.length > 0) {
      const mCounts = await pool.query<{ workspace_id: string; cnt: number }>(
        'SELECT workspace_id, COUNT(*)::int AS cnt FROM workspace_members WHERE workspace_id = ANY($1::uuid[]) GROUP BY workspace_id',
        [wsIds],
      );
      for (const row of mCounts.rows) {
        membersCountMap.set(row.workspace_id, row.cnt);
      }
    }

    type BindingInfo = {
      id: string;
      workspace_id: string;
      workspace_name: string;
      harness_id: string;
      agent_id: string;
      profile_id: string | null;
      profile_name: string | null;
      preset: 'read-only' | 'balanced' | 'custom';
      allowed_scopes: string[];
      memory_routing: MemoryRoutingRule | null;
      allow_access_requests: boolean;
      enabled: boolean;
    };

    const bindingsByHarness = new Map<string, BindingInfo[]>();
    const allApprovals: Array<Record<string, unknown>> = [];
    const allReceipts: Array<Record<string, unknown>> = [];
    const standaloneAgents: Array<Record<string, unknown>> = [];

    const workspaceSummaries = await Promise.all(
      userWorkspaces.map(async (w) => {
        try {
          const data = await withWorkspaceTransaction(
            pool,
            w.id,
            async (client) => {
              const profilesList = await ensureStarterProfiles(client, w.id);
              const bindRes = await client.query<Omit<BindingInfo, 'workspace_name'>>(
                `SELECT b.id, b.workspace_id, b.harness_id, b.agent_id, b.profile_id,
                        pp.name AS profile_name,
                        COALESCE(pp.base_preset, b.preset) AS preset,
                        COALESCE(pp.allowed_scopes, b.allowed_scopes) AS allowed_scopes,
                        COALESCE(pp.memory_routing, b.memory_routing) AS memory_routing,
                        COALESCE(pp.allow_access_requests, b.allow_access_requests) AS allow_access_requests,
                        b.enabled
                 FROM harness_workspace_bindings b
                 LEFT JOIN permission_profiles pp ON pp.id = b.profile_id AND pp.workspace_id = b.workspace_id
                 WHERE b.workspace_id = $1`,
                [w.id],
              );
              const connRes = await client.query<{
                id: string;
                provider: string;
                display_name: string;
                tool_count: number;
              }>(
                `SELECT c.id, c.provider, c.display_name,
                        COALESCE((SELECT count(*)::int FROM tools t WHERE t.connection_id = c.id AND t.workspace_id = c.workspace_id), 0) AS tool_count
                 FROM connections c
                 WHERE c.workspace_id = $1 AND c.status = 'active'
                 ORDER BY c.created_at DESC`,
                [w.id],
              );
              const agRes = await client.query<{
                id: string;
                name: string;
                client_type: string;
                attribution_confidence: string;
                preset: string;
                profile_id: string | null;
                profile_name: string | null;
                allow_access_requests: boolean;
                status: string;
                allowed_scopes: string[];
                last_seen_at: string | null;
                expiry_disabled: boolean;
                expires_at: string | null;
                created_at: string;
              }>(
                `SELECT a.id, a.name, a.client_type, a.attribution_confidence, a.preset,
                        a.profile_id, pp.name AS profile_name,
                        COALESCE(pp.allow_access_requests, a.allow_access_requests) AS allow_access_requests,
                        a.status, a.allowed_scopes, a.last_seen_at, a.expiry_disabled, a.expires_at, a.created_at
                 FROM agents a
                 LEFT JOIN permission_profiles pp ON pp.id = a.profile_id AND pp.workspace_id = a.workspace_id
                 WHERE a.workspace_id = $1
                 ORDER BY a.created_at DESC`,
                [w.id],
              );
              const countsRes = await client.query<{
                pending_approvals: number;
                memories: number;
                skills: number;
                devices: number;
              }>(
                `SELECT
                   (SELECT count(*)::int FROM approvals WHERE workspace_id = $1 AND status = 'pending') AS pending_approvals,
                   (SELECT count(*)::int FROM memories WHERE workspace_id = $1 AND deleted_at IS NULL) AS memories,
                   (SELECT count(*)::int FROM skills WHERE workspace_id = $1) AS skills,
                   (SELECT count(*)::int FROM devices WHERE workspace_id = $1 AND status = 'active') AS devices`,
                [w.id],
              );
              const appRes = await client.query<{
                id: string;
                workspace_id: string;
                invocation_id: string;
                subject_id: string;
                agent_name: string | null;
                agent_client_type: string | null;
                action: string;
                resource_summary: string;
                destination: string;
                key_fingerprint: string | null;
                operation_digest: string;
                policy_revision: number;
                security_epoch: string;
                revision: number;
                status: string;
                grant_mode: string;
                grant_scope: string | null;
                trusted_facts: Record<string, unknown> | null;
                agent_reported_reason: string | null;
                expires_at: string;
                decided_at: string | null;
                created_at: string;
                result_summary: Record<string, unknown> | null;
                safety_ceiling: WorkspaceSafetyCeiling;
                profile_id: string | null;
                profile_name: string | null;
              }>(
                `SELECT ap.id, ap.workspace_id, ap.invocation_id, ap.subject_id,
                        ag.name AS agent_name, ag.client_type AS agent_client_type,
                        ap.action, ap.resource_summary,
                        ap.destination, ap.key_fingerprint, ap.operation_digest, ap.policy_revision, ap.security_epoch,
                        ap.revision, ap.status, ap.grant_mode, ap.grant_scope, ap.trusted_facts, ap.agent_reported_reason,
                        ap.expires_at, ap.decided_at, ap.created_at,
                        inv.result_summary,
                        COALESCE(ws.safety_ceiling, 'none') AS safety_ceiling,
                        ag.profile_id, pp.name AS profile_name
                 FROM approvals ap
                 LEFT JOIN agents ag ON ag.id = ap.subject_id AND ag.workspace_id = ap.workspace_id
                 LEFT JOIN permission_profiles pp ON pp.id = ag.profile_id AND pp.workspace_id = ag.workspace_id
                 LEFT JOIN invocations inv ON inv.id = ap.invocation_id AND inv.workspace_id = ap.workspace_id
                 LEFT JOIN workspaces ws ON ws.id = ap.workspace_id
                 WHERE ap.workspace_id = $1
                 ORDER BY ap.created_at DESC LIMIT 25`,
                [w.id],
              );
              const mappedApps = appRes.rows.map((r) => {
                const { result_summary, safety_ceiling, ...rest } = r;
                return {
                  ...rest,
                  grant_policy: determineGrantPolicy({
                    action: r.action,
                    trustedFacts: r.trusted_facts,
                    resultSummary: result_summary,
                    safetyCeiling: safety_ceiling,
                  }),
                };
              });
              const recRes = await client.query(
                `SELECT ar.*, MAX(ag.name) AS agent_name, MAX(ag.client_type) AS agent_client_type,
                        COALESCE(
                          json_agg(
                            json_build_object(
                              'resourceType', rr.resource_type,
                              'resourceId', rr.resource_id,
                              'displayLabel', rr.display_label,
                              'accessKind', rr.access_kind
                            )
                          ) FILTER (WHERE rr.id IS NOT NULL),
                          '[]'::json
                        ) AS resources
                 FROM access_receipts ar
                 LEFT JOIN agents ag ON ag.id = ar.agent_id AND ag.workspace_id = ar.workspace_id
                 LEFT JOIN receipt_resources rr ON rr.receipt_id = ar.id AND rr.workspace_id = ar.workspace_id
                 WHERE ar.workspace_id = $1
                 GROUP BY ar.id
                 ORDER BY ar.created_at DESC
                 LIMIT 25`,
                [w.id],
              );
              const fwRes = await client.query<{
                id: string;
                agent_id: string | null;
                agent_name: string | null;
                agent_client_type: string | null;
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
                created_at: Date;
              }>(
                `SELECT f.id, f.agent_id, ag.name AS agent_name, ag.client_type AS agent_client_type,
                        f.trace_id, f.stage, f.provider, f.model, f.outcome, f.audit_outcome, f.hook_id, f.score,
                        f.latency_ms, f.tokens_evaluated, f.created_at
                 FROM firewall_usage_events f
                 LEFT JOIN agents ag ON ag.id = f.agent_id AND ag.workspace_id = f.workspace_id
                 WHERE f.workspace_id = $1
                 ORDER BY f.created_at DESC
                 LIMIT 20`,
                [w.id],
              );
              return {
                profilesCount: profilesList.length,
                profiles: profilesList.map((p) => ({
                  id: p.id,
                  name: p.name,
                  base_preset: p.base_preset,
                })),
                bindings: bindRes.rows,
                activeConnections: connRes.rows,
                agents: agRes.rows,
                counts: countsRes.rows[0] ?? { pending_approvals: 0, memories: 0, skills: 0, devices: 0 },
                approvals: mappedApps,
                receipts: recRes.rows,
                firewallEvents: fwRes.rows,
              };
            },
            { role: 'glassgate_app' },
          );

          const boundAgentIds = new Set(data.bindings.map((b) => b.agent_id));
          for (const b of data.bindings) {
            const list = bindingsByHarness.get(b.harness_id) ?? [];
            list.push({ ...b, workspace_name: w.name });
            bindingsByHarness.set(b.harness_id, list);
          }

          const wsStandalone = data.agents.filter((a) => !boundAgentIds.has(a.id));
          for (const sa of wsStandalone) {
            standaloneAgents.push({
              ...sa,
              workspace_id: w.id,
              workspace_name: w.name,
              workspace_slug: w.slug,
            });
          }

          for (const ap of data.approvals) {
            allApprovals.push({
              ...ap,
              workspace_id: w.id,
              workspace_name: w.name,
              workspace_slug: w.slug,
            });
          }

          for (const rc of data.receipts) {
            allReceipts.push({
              ...rc,
              workspace_id: w.id,
              workspace_name: w.name,
              workspace_slug: w.slug,
            });
          }
          for (const fw of data.firewallEvents) {
            allReceipts.push(
              formatFirewallAuditRow(fw, {
                workspace_id: w.id,
                workspace_name: w.name,
                workspace_slug: w.slug,
              }),
            );
          }

          return {
            ...w,
            activeConnections: data.activeConnections,
            connectionsCount: data.activeConnections.length,
            profilesCount: data.profilesCount,
            profiles: data.profiles,
            pendingApprovalsCount: data.counts.pending_approvals,
            memoriesCount: data.counts.memories,
            skillsCount: data.counts.skills,
            devicesCount: data.counts.devices,
            membersCount: membersCountMap.get(w.id) ?? 1,
            standaloneAgentsCount: wsStandalone.filter((a) => a.status === 'active').length,
          };
        } catch {
          return {
            ...w,
            activeConnections: [],
            connectionsCount: 0,
            profilesCount: 0,
            profiles: [],
            pendingApprovalsCount: 0,
            memoriesCount: 0,
            skillsCount: 0,
            devicesCount: 0,
            membersCount: membersCountMap.get(w.id) ?? 1,
            standaloneAgentsCount: 0,
          };
        }
      }),
    );

    const harnesses = harnessRes.rows.map((h) => {
      const bindings = bindingsByHarness.get(h.id) ?? [];
      const effectiveWorkspaceId =
        h.routing_mode === 'follow_user'
          ? human.activeWorkspaceId ?? h.active_workspace_id ?? activeWorkspaceId
          : h.active_workspace_id ?? activeWorkspaceId;
      const effectiveBinding =
        bindings.find((b) => b.workspace_id === effectiveWorkspaceId && b.enabled) ?? null;
      return {
        id: h.id,
        name: h.name,
        client_type: h.client_type,
        routing_mode: h.routing_mode,
        active_workspace_id: h.active_workspace_id,
        effective_workspace_id: effectiveWorkspaceId,
        effective_workspace_name: effectiveWorkspaceId ? wsNameMap.get(effectiveWorkspaceId) ?? null : null,
        effective_binding: effectiveBinding,
        context_epoch: Number(h.context_epoch),
        status: h.status,
        last_seen_at: h.last_seen_at,
        expiry_disabled: h.expiry_disabled,
        expires_at: h.expires_at,
        revoked_at: h.revoked_at,
        created_at: h.created_at,
        bindings,
      };
    });

    allApprovals.sort((a, b) => new Date(String(b.created_at)).getTime() - new Date(String(a.created_at)).getTime());
    allReceipts.sort((a, b) => new Date(String(b.created_at)).getTime() - new Date(String(a.created_at)).getTime());
    standaloneAgents.sort((a, b) => new Date(String(b.created_at ?? 0)).getTime() - new Date(String(a.created_at ?? 0)).getTime());
    const userDevices = await listUserDevicesForHuman(pool, human.userId);

    return {
      activeWorkspaceId,
      webOrigin: config.webOrigin,
      security: {
        ...secState,
        instanceId: config.instanceId,
        instanceLockdownAvailable: !config.hostedMode && human.role === 'owner',
        instanceRestoreAvailable: human.role === 'owner',
      },
      features: {
        enableDiagnostics: config.diagnosticsEnabled,
      },
      workspaces: workspaceSummaries,
      harnesses,
      userDevices,
      standaloneAgents,
      approvals: allApprovals.slice(0, 60),
      receipts: allReceipts.slice(0, 60),
    };
  });

  app.post('/v1/harnesses', async (req, reply) => {
    const human = await requireHuman(pool, req, reply);
    if (!human) return;
    const body = z
      .object({
        name: z.string().min(1).max(80),
        clientType: z
          .enum(['claude', 'codex', 'chatgpt', 'opencode', 'gemini', 'grok', 'muse', 'openclaw', 'cursor', 'jetbrains', 'vscode', 'cli', 'custom'])
          .default('custom'),
        routingMode: z.enum(['follow_user', 'pinned', 'hard_pinned']).default('follow_user'),
        activeWorkspaceId: UuidSchema.optional(),
        expiryDisabled: z.boolean().optional(),
        expiresInDays: z.number().int().min(1).max(3650).optional(),
        bindings: z
          .array(
            z.object({
              workspaceId: UuidSchema,
              profileId: UuidSchema.nullable().optional(),
              preset: z.enum(['read-only', 'balanced', 'custom']).optional(),
              allowedScopes: z.array(z.string().min(1)).optional(),
              memoryRouting: MemoryRoutingRuleSchema.nullable().optional(),
              allowAccessRequests: z.boolean().optional(),
            }),
          )
          .min(1),
      })
      .parse(req.body ?? {});

    const activeWsId = body.activeWorkspaceId ?? body.bindings[0]!.workspaceId;
    const wsIds = Array.from(new Set([activeWsId, ...body.bindings.map((b) => b.workspaceId)]));
    const memberRes = await pool.query<{ workspace_id: string }>(
      "SELECT workspace_id FROM workspace_members WHERE user_id = $1 AND workspace_id = ANY($2::uuid[]) AND role = 'owner'",
      [human.userId, wsIds],
    );
    if (memberRes.rows.length !== wsIds.length) {
      return reply.code(403).send({ code: 'FORBIDDEN', message: 'Owner role required to connect agents', requestId: req.id });
    }

    const clientId = generateOpaqueToken('gg_cid', 16);
    const clientSecret = generateOpaqueToken('gg_csec', 24);
    const accessToken = generateOpaqueToken('gg_ag', 32);
    const sec = await getSecurityState(pool);
    const expiryDisabled = body.expiryDisabled ?? false;
    const expiresInDays = body.expiresInDays ?? DEFAULT_AGENT_EXPIRY_DAYS;
    const harnessExpiresAt = new Date(Date.now() + expiresInDays * 86_400_000).toISOString();
    const sessionExpiresAt = expiryDisabled ? NON_EXPIRING_SESSION_TIMESTAMP : harnessExpiresAt;

    const hRes = await pool.query<{ id: string }>(
      `INSERT INTO harnesses (user_id, name, client_type, routing_mode, active_workspace_id, status, expiry_disabled, expires_at)
       VALUES ($1, $2, $3, $4, $5, 'active', $6, $7)
       RETURNING id`,
      [human.userId, body.name.trim(), body.clientType, body.routingMode, activeWsId, expiryDisabled, harnessExpiresAt],
    );
    const harnessId = hRes.rows[0]!.id;
    await pool.query(
      `INSERT INTO harness_oauth_clients (harness_id, client_id, client_secret_hash, redirect_uris, allow_client_credentials)
       VALUES ($1, $2, $3, '[]'::jsonb, true)`,
      [harnessId, clientId, hashToken(clientSecret)],
    );
    await pool.query(
      `INSERT INTO harness_sessions (harness_id, client_id, access_token_hash, security_epoch, expires_at)
       VALUES ($1, $2, $3, $4, $5)`,
      [harnessId, clientId, hashToken(accessToken), sec.securityEpoch, sessionExpiresAt],
    );
    await pool.query(
      'UPDATE users SET active_workspace_id = COALESCE(active_workspace_id, $2) WHERE id = $1',
      [human.userId, activeWsId],
    );

    const defaultScopes = ['mcp:tools', 'memory:read', 'memory:propose', 'skills:read'];
    let canUseHarnessIdForAgent = true;
    for (const b of body.bindings) {
      const assignHarnessId = canUseHarnessIdForAgent && b.workspaceId === activeWsId;
      if (assignHarnessId) canUseHarnessIdForAgent = false;
      const bRes = await withWorkspaceTransaction(
        pool,
        b.workspaceId,
        async (client) => {
          let finalPreset: 'read-only' | 'balanced' | 'custom' = b.preset ?? 'balanced';
          let finalScopes = b.allowedScopes ?? defaultScopes;
          let finalProfileId: string | null = null;
          const isNoAccess = !b.profileId && Array.isArray(b.allowedScopes) && b.allowedScopes.length === 0;
          let finalMemoryRouting: MemoryRoutingRule | null =
            b.memoryRouting !== undefined
              ? b.memoryRouting
              : isNoAccess
                ? { mode: 'none', vaults: [], defaultWriteVaultId: null }
                : null;
          let finalAllowAccessRequests =
            b.allowAccessRequests !== undefined
              ? b.allowAccessRequests
              : isNoAccess
                ? false
                : true;
          if (b.profileId) {
            const profRes = await client.query<PermissionProfileRow>(
              'SELECT id, base_preset, allowed_scopes, memory_routing, allow_access_requests FROM permission_profiles WHERE id = $1 AND workspace_id = $2',
              [b.profileId, b.workspaceId],
            );
            const prof = profRes.rows[0];
            if (!prof) return { error: 'PROFILE_NOT_FOUND' as const };
            finalProfileId = prof.id;
            finalPreset = prof.base_preset;
            finalScopes = Array.isArray(prof.allowed_scopes) ? prof.allowed_scopes : finalScopes;
            finalMemoryRouting = prof.memory_routing ?? null;
            finalAllowAccessRequests = prof.allow_access_requests ?? true;
          }
          const wsRow = await client.query<{ safety_ceiling: WorkspaceSafetyCeiling }>(
            "SELECT COALESCE(safety_ceiling, 'none') AS safety_ceiling FROM workspaces WHERE id = $1",
            [b.workspaceId],
          );
          const safetyCeiling = wsRow.rows[0]?.safety_ceiling ?? 'none';
          if (safetyCeiling !== 'none') {
            const connRes = await client.query<{ id: string; provider: string; display_name: string }>(
              "SELECT id, provider, display_name FROM connections WHERE workspace_id = $1 AND status = 'active'",
              [b.workspaceId],
            );
            const impact = analyzeProfileChange({
              afterPreset: finalPreset,
              afterScopes: finalScopes,
              afterMemoryRouting: finalMemoryRouting,
              providers: connRes.rows.map((c) => ({ id: c.id, provider: c.provider, displayName: c.display_name })),
              linkedAgentNames: [],
              safetyCeiling,
            });
            if (impact.ceilingCheck.status !== 'within_boundary') {
              return { ceilingError: impact.ceilingCheck };
            }
          }

          const uniqueName = `${body.name.trim()} (${harnessId.slice(-6)})`;
          const candidateAgentId = assignHarnessId ? harnessId : crypto.randomUUID();
          const agRes = await client.query<{ id: string }>(
            `INSERT INTO agents (id, workspace_id, name, client_type, attribution_confidence, preset, profile_id, status, allowed_scopes, memory_routing, allow_access_requests, expiry_disabled, expires_at)
             VALUES ($1, $2, $3, $4, 'high', $5, $6, 'active', $7::jsonb, $8::jsonb, $9, $10, $11)
             RETURNING id`,
            [
              candidateAgentId,
              b.workspaceId,
              uniqueName,
              body.clientType,
              finalPreset,
              finalProfileId,
              JSON.stringify(finalScopes),
              finalMemoryRouting ? JSON.stringify(finalMemoryRouting) : null,
              finalAllowAccessRequests,
              expiryDisabled,
              harnessExpiresAt,
            ],
          );
          const agentId = agRes.rows[0]!.id;
          await client.query(
            `INSERT INTO harness_workspace_bindings (workspace_id, harness_id, agent_id, profile_id, preset, allowed_scopes, memory_routing, allow_access_requests, enabled)
             VALUES ($1, $2, $3, $4, $5, $6::jsonb, $7::jsonb, $8, true)`,
            [
              b.workspaceId,
              harnessId,
              agentId,
              finalProfileId,
              finalPreset,
              JSON.stringify(finalScopes),
              finalMemoryRouting ? JSON.stringify(finalMemoryRouting) : null,
              finalAllowAccessRequests,
            ],
          );
          return { ok: true as const };
        },
        { role: 'glassgate_app' },
      );

      if ('error' in bRes) {
        await pool.query('DELETE FROM harnesses WHERE id = $1', [harnessId]);
        return reply.code(404).send({ code: 'PROFILE_NOT_FOUND', message: 'Security profile not found', requestId: req.id });
      }
      if ('ceilingError' in bRes && bRes.ceilingError) {
        await pool.query('DELETE FROM harnesses WHERE id = $1', [harnessId]);
        return reply.code(403).send({
          code: 'SAFETY_CEILING_EXCEEDED',
          message: bRes.ceilingError.message,
          counterexample: bRes.ceilingError.counterexample,
          requestId: req.id,
        });
      }
    }

    telemetry.capture('harness_created', {
      client_type: body.clientType,
      routing_mode: body.routingMode,
    });

    return reply.code(201).send({
      id: harnessId,
      name: body.name.trim(),
      clientType: body.clientType,
      routingMode: body.routingMode,
      activeWorkspaceId: activeWsId,
      expiryDisabled,
      expiresAt: harnessExpiresAt,
      clientId,
      clientSecret,
      accessToken,
    });
  });

  app.patch('/v1/harnesses/:id', async (req, reply) => {
    const human = await requireHuman(pool, req, reply);
    if (!human) return;
    const harnessId = UuidSchema.parse((req.params as { id: string }).id);
    const body = z
      .object({
        name: z.string().trim().min(1).max(80).optional(),
        routingMode: z.enum(['follow_user', 'pinned', 'hard_pinned']).optional(),
        activeWorkspaceId: UuidSchema.nullable().optional(),
        expiryDisabled: z.boolean().optional(),
        expiresInDays: z.number().int().min(1).max(3650).optional(),
        expiresAt: IsoTimestampSchema.optional(),
        verification: z
          .object({
            method: z.enum(['explicit_confirm', 'passkey']).optional(),
            acknowledgedContextReset: z.boolean().optional(),
          })
          .optional(),
      })
      .parse(req.body ?? {});

    const existing = await pool.query<{
      id: string;
      name: string;
      routing_mode: string;
      active_workspace_id: string | null;
      expiry_disabled: boolean;
      expires_at: Date;
    }>(
      'SELECT id, name, routing_mode, active_workspace_id, expiry_disabled, expires_at FROM harnesses WHERE id = $1 AND user_id = $2 AND revoked_at IS NULL',
      [harnessId, human.userId],
    );
    const curHarness = existing.rows[0];
    if (!curHarness) {
      return reply.code(404).send({ code: 'NOT_FOUND', message: 'Harness not found', requestId: req.id });
    }

    if (body.activeWorkspaceId) {
      if (!(await requireWorkspaceAccess(pool, human.userId, body.activeWorkspaceId, reply, req.id))) return;
    }

    const expiryChanged =
      body.expiryDisabled !== undefined || body.expiresInDays !== undefined || body.expiresAt !== undefined;
    const nextExpiryDisabled = body.expiryDisabled ?? curHarness.expiry_disabled;
    let nextExpiresAt = curHarness.expires_at;
    if (body.expiresAt !== undefined) {
      nextExpiresAt = new Date(body.expiresAt);
    } else if (body.expiresInDays !== undefined) {
      nextExpiresAt = new Date(Date.now() + body.expiresInDays * 86_400_000);
    } else if (body.expiryDisabled === false && (curHarness.expiry_disabled || curHarness.expires_at.getTime() <= Date.now())) {
      nextExpiresAt = new Date(Date.now() + DEFAULT_AGENT_EXPIRY_DAYS * 86_400_000);
    }

    const updated = await pool.query<{
      id: string;
      name: string;
      client_type: string;
      routing_mode: string;
      active_workspace_id: string | null;
      context_epoch: string;
      status: string;
      expiry_disabled: boolean;
      expires_at: string | null;
    }>(
      `UPDATE harnesses
       SET name = COALESCE($3, name),
           routing_mode = COALESCE($4, routing_mode),
           active_workspace_id = CASE WHEN $5::boolean THEN $6::uuid ELSE active_workspace_id END,
           context_epoch = CASE WHEN $4 IS NOT NULL OR $5::boolean THEN context_epoch + 1 ELSE context_epoch END,
           expiry_disabled = $7,
           expires_at = $8
       WHERE id = $1 AND user_id = $2 AND revoked_at IS NULL
       RETURNING id, name, client_type, routing_mode, active_workspace_id, context_epoch, status, expiry_disabled, expires_at`,
      [
        harnessId,
        human.userId,
        body.name?.trim() ?? null,
        body.routingMode ?? null,
        body.activeWorkspaceId !== undefined,
        body.activeWorkspaceId ?? null,
        nextExpiryDisabled,
        nextExpiresAt.toISOString(),
      ],
    );

    if (expiryChanged) {
      const syncedSessionExpiry = nextExpiryDisabled
        ? NON_EXPIRING_SESSION_TIMESTAMP
        : nextExpiresAt.toISOString();
      await pool.query(
        `UPDATE harness_sessions
         SET expires_at = $2
         WHERE harness_id = $1 AND revoked_at IS NULL AND refresh_token_hash IS NULL`,
        [harnessId, syncedSessionExpiry],
      );
      const wsRows = await pool.query<{ workspace_id: string }>(
        'SELECT workspace_id FROM workspace_members WHERE user_id = $1',
        [human.userId],
      );
      for (const w of wsRows.rows) {
        await withWorkspaceTransaction(
          pool,
          w.workspace_id,
          async (client) => {
            await client.query(
              `UPDATE agents a
               SET expiry_disabled = $3,
                   expires_at = $4
               FROM harness_workspace_bindings b
               WHERE b.workspace_id = $1
                 AND b.harness_id = $2
                 AND a.id = b.agent_id
                 AND a.workspace_id = b.workspace_id`,
              [w.workspace_id, harnessId, nextExpiryDisabled, nextExpiresAt.toISOString()],
            );
          },
          { role: 'glassgate_app' },
        ).catch(() => {});
      }
    }

    const auditWsId = body.activeWorkspaceId ?? curHarness.active_workspace_id;
    if (auditWsId && (body.routingMode !== undefined || body.activeWorkspaceId !== undefined)) {
      await withWorkspaceTransaction(
        pool,
        auditWsId,
        async (client) => {
          await client.query(
            `INSERT INTO audit_events (workspace_id, event_type, actor_type, actor_id, trace_id, metadata)
             VALUES ($1, 'harness.routing_updated', 'human', $2, $3, $4::jsonb)`,
            [
              auditWsId,
              human.userId,
              req.id,
              JSON.stringify({
                harnessId,
                harnessName: curHarness.name,
                fromRoutingMode: curHarness.routing_mode,
                toRoutingMode: body.routingMode ?? curHarness.routing_mode,
                fromWorkspaceId: curHarness.active_workspace_id,
                toWorkspaceId: body.activeWorkspaceId ?? curHarness.active_workspace_id,
                verificationMethod: human.stepUpVerified && human.authMethod === 'passkey' ? 'passkey' : 'explicit_confirm',
                acknowledgedContextReset: Boolean(body.verification?.acknowledgedContextReset),
              }),
            ],
          );
        },
        { role: 'glassgate_app' },
      ).catch(() => {});
    }
    if (auditWsId && expiryChanged) {
      await withWorkspaceTransaction(
        pool,
        auditWsId,
        async (client) => {
          await client.query(
            `INSERT INTO audit_events (workspace_id, event_type, actor_type, actor_id, trace_id, metadata)
             VALUES ($1, 'harness.expiry_updated', 'human', $2, $3, $4::jsonb)`,
            [
              auditWsId,
              human.userId,
              req.id,
              JSON.stringify({
                harnessId,
                harnessName: updated.rows[0]?.name ?? curHarness.name,
                expiryDisabled: nextExpiryDisabled,
                expiresAt: nextExpiresAt.toISOString(),
              }),
            ],
          );
        },
        { role: 'glassgate_app' },
      ).catch(() => {});
    }
    return { harness: updated.rows[0] };
  });

  app.put('/v1/harnesses/:id/bindings/:workspaceId', async (req, reply) => {
    const human = await requireHuman(pool, req, reply);
    if (!human) return;
    const params = req.params as { id: string; workspaceId: string };
    const harnessId = UuidSchema.parse(params.id);
    const workspaceId = UuidSchema.parse(params.workspaceId);
    if (!(await requireWorkspaceRole(pool, human.userId, workspaceId, ['owner'], reply, req.id))) return;

    const hRes = await pool.query<{ id: string; name: string; client_type: string }>(
      'SELECT id, name, client_type FROM harnesses WHERE id = $1 AND user_id = $2 AND revoked_at IS NULL',
      [harnessId, human.userId],
    );
    const harness = hRes.rows[0];
    if (!harness) {
      return reply.code(404).send({ code: 'NOT_FOUND', message: 'Harness not found', requestId: req.id });
    }

    const body = z
      .object({
        profileId: UuidSchema.nullable().optional(),
        preset: z.enum(['read-only', 'balanced', 'custom']).optional(),
        allowedScopes: z.array(z.string().min(1)).optional(),
        memoryRouting: MemoryRoutingRuleSchema.nullable().optional(),
        allowAccessRequests: z.boolean().optional(),
        enabled: z.boolean().optional(),
      })
      .parse(req.body ?? {});

    const defaultScopes = ['mcp:tools', 'memory:read', 'memory:propose', 'skills:read'];
    const idInUseGlobal = await pool.query('SELECT 1 FROM agents WHERE id = $1', [harnessId]);
    const canUseHarnessId = (idInUseGlobal.rowCount ?? 0) === 0;
    const result = await withWorkspaceTransaction(
      pool,
      workspaceId,
      async (client) => {
        const curRes = await client.query<{
          agent_id: string;
          profile_id: string | null;
          preset: 'read-only' | 'balanced' | 'custom';
          allowed_scopes: string[];
          memory_routing: MemoryRoutingRule | null;
          allow_access_requests: boolean;
          enabled: boolean;
        }>(
          `SELECT agent_id, profile_id, preset, allowed_scopes, memory_routing, allow_access_requests, enabled
           FROM harness_workspace_bindings
           WHERE workspace_id = $1 AND harness_id = $2`,
          [workspaceId, harnessId],
        );
        const cur = curRes.rows[0];

        let nextPreset: 'read-only' | 'balanced' | 'custom' = body.preset ?? cur?.preset ?? 'balanced';
        let nextScopes: string[] = body.allowedScopes ?? cur?.allowed_scopes ?? defaultScopes;
        let nextProfileId: string | null = cur?.profile_id ?? null;
        const isExplicitNoAccess =
          (body.profileId === null || !cur?.profile_id) &&
          Array.isArray(body.allowedScopes) &&
          body.allowedScopes.length === 0;
        let nextMemoryRouting: MemoryRoutingRule | null =
          body.memoryRouting !== undefined
            ? body.memoryRouting
            : isExplicitNoAccess
              ? { mode: 'none', vaults: [], defaultWriteVaultId: null }
              : (cur?.memory_routing ?? null);
        let nextAllowAccessRequests: boolean =
          body.allowAccessRequests !== undefined
            ? body.allowAccessRequests
            : isExplicitNoAccess
              ? false
              : (cur?.allow_access_requests ?? true);

        if (body.profileId !== undefined) {
          if (body.profileId === null) {
            nextProfileId = null;
          } else {
            const profRes = await client.query<PermissionProfileRow>(
              'SELECT id, base_preset, allowed_scopes, memory_routing, allow_access_requests FROM permission_profiles WHERE id = $1 AND workspace_id = $2',
              [body.profileId, workspaceId],
            );
            const prof = profRes.rows[0];
            if (!prof) return { error: 'PROFILE_NOT_FOUND' as const };
            nextProfileId = prof.id;
            nextPreset = prof.base_preset;
            nextScopes = Array.isArray(prof.allowed_scopes) ? prof.allowed_scopes : nextScopes;
            nextMemoryRouting = prof.memory_routing ?? null;
            nextAllowAccessRequests = prof.allow_access_requests ?? true;
          }
        } else if (
          body.preset !== undefined ||
          body.allowedScopes !== undefined ||
          body.memoryRouting !== undefined ||
          body.allowAccessRequests !== undefined
        ) {
          nextProfileId = null;
        }

        const wsRes = await client.query<{ safety_ceiling: WorkspaceSafetyCeiling }>(
          "SELECT COALESCE(safety_ceiling, 'none') AS safety_ceiling FROM workspaces WHERE id = $1",
          [workspaceId],
        );
        const safetyCeiling = wsRes.rows[0]?.safety_ceiling ?? 'none';
        if (safetyCeiling !== 'none') {
          const connRes = await client.query<{ id: string; provider: string; display_name: string }>(
            "SELECT id, provider, display_name FROM connections WHERE workspace_id = $1 AND status = 'active'",
            [workspaceId],
          );
          const impact = analyzeProfileChange({
            afterPreset: nextPreset,
            afterScopes: nextScopes,
            afterMemoryRouting: nextMemoryRouting,
            providers: connRes.rows.map((c) => ({ id: c.id, provider: c.provider, displayName: c.display_name })),
            linkedAgentNames: [],
            safetyCeiling,
          });
          if (impact.ceilingCheck.status !== 'within_boundary') {
            return { ceilingError: impact.ceilingCheck };
          }
        }

        const nextEnabled = body.enabled ?? cur?.enabled ?? true;
        let agentId = cur?.agent_id;
        const uniqueName = `${harness.name} (${harnessId.slice(-6)})`;
        if (agentId) {
          await client.query(
            `UPDATE agents
             SET preset = $3,
                 profile_id = $4,
                 allowed_scopes = $5::jsonb,
                 memory_routing = $6::jsonb,
                 allow_access_requests = $7,
                 status = $8,
                 revoked_at = CASE WHEN $8 = 'active' THEN NULL ELSE now() END
             WHERE id = $1 AND workspace_id = $2`,
            [
              agentId,
              workspaceId,
              nextPreset,
              nextProfileId,
              JSON.stringify(nextScopes),
              nextMemoryRouting ? JSON.stringify(nextMemoryRouting) : null,
              nextAllowAccessRequests,
              nextEnabled ? 'active' : 'revoked',
            ],
          );
        } else {
          const candidateAgentId = canUseHarnessId ? harnessId : crypto.randomUUID();
          const agIns = await client.query<{ id: string }>(
            `INSERT INTO agents (id, workspace_id, name, client_type, attribution_confidence, preset, profile_id, status, allowed_scopes, memory_routing, allow_access_requests)
             VALUES ($1, $2, $3, $4, 'high', $5, $6, $7, $8::jsonb, $9::jsonb, $10)
             ON CONFLICT (workspace_id, name) DO UPDATE SET
               preset = EXCLUDED.preset,
               profile_id = EXCLUDED.profile_id,
               allowed_scopes = EXCLUDED.allowed_scopes,
               memory_routing = EXCLUDED.memory_routing,
               allow_access_requests = EXCLUDED.allow_access_requests,
               status = EXCLUDED.status,
               revoked_at = NULL
             RETURNING id`,
            [
              candidateAgentId,
              workspaceId,
              uniqueName,
              harness.client_type,
              nextPreset,
              nextProfileId,
              nextEnabled ? 'active' : 'revoked',
              JSON.stringify(nextScopes),
              nextMemoryRouting ? JSON.stringify(nextMemoryRouting) : null,
              nextAllowAccessRequests,
            ],
          );
          agentId = agIns.rows[0]!.id;
        }

        const upRes = await client.query(
          `INSERT INTO harness_workspace_bindings (workspace_id, harness_id, agent_id, profile_id, preset, allowed_scopes, memory_routing, allow_access_requests, enabled)
           VALUES ($1, $2, $3, $4, $5, $6::jsonb, $7::jsonb, $8, $9)
           ON CONFLICT (workspace_id, harness_id) DO UPDATE SET
             profile_id = EXCLUDED.profile_id,
             preset = EXCLUDED.preset,
             allowed_scopes = EXCLUDED.allowed_scopes,
             memory_routing = EXCLUDED.memory_routing,
             allow_access_requests = EXCLUDED.allow_access_requests,
             enabled = EXCLUDED.enabled,
             updated_at = now()
           RETURNING id, workspace_id, harness_id, agent_id, profile_id, preset, allowed_scopes, memory_routing, allow_access_requests, enabled`,
          [
            workspaceId,
            harnessId,
            agentId,
            nextProfileId,
            nextPreset,
            JSON.stringify(nextScopes),
            nextMemoryRouting ? JSON.stringify(nextMemoryRouting) : null,
            nextAllowAccessRequests,
            nextEnabled,
          ],
        );
        await client.query(
          `INSERT INTO audit_events (workspace_id, event_type, actor_type, actor_id, trace_id, metadata)
           VALUES ($1, 'harness.profile_changed', 'human', $2, $3, $4::jsonb)`,
          [
            workspaceId,
            human.userId,
            req.id,
            JSON.stringify({
              harnessId,
              harnessName: harness.name,
              fromProfileId: cur?.profile_id ?? null,
              toProfileId: nextProfileId,
              fromPreset: cur?.preset ?? null,
              toPreset: nextPreset,
              enabled: nextEnabled,
            }),
          ],
        );
        return { binding: upRes.rows[0] };
      },
      { role: 'glassgate_app' },
    );

    if ('error' in result) {
      return reply.code(404).send({ code: 'PROFILE_NOT_FOUND', message: 'Security profile not found', requestId: req.id });
    }
    if ('ceilingError' in result && result.ceilingError) {
      return reply.code(403).send({
        code: 'SAFETY_CEILING_EXCEEDED',
        message: result.ceilingError.message,
        counterexample: result.ceilingError.counterexample,
        requestId: req.id,
      });
    }
    return result;
  });

  app.delete('/v1/harnesses/:id/bindings/:workspaceId', async (req, reply) => {
    const human = await requireHuman(pool, req, reply);
    if (!human) return;
    const params = req.params as { id: string; workspaceId: string };
    const harnessId = UuidSchema.parse(params.id);
    const workspaceId = UuidSchema.parse(params.workspaceId);
    if (!(await requireWorkspaceRole(pool, human.userId, workspaceId, ['owner'], reply, req.id))) return;

    const hRes = await pool.query<{ id: string }>(
      'SELECT id FROM harnesses WHERE id = $1 AND user_id = $2',
      [harnessId, human.userId],
    );
    if (!hRes.rows[0]) {
      return reply.code(404).send({ code: 'NOT_FOUND', message: 'Harness not found', requestId: req.id });
    }

    await withWorkspaceTransaction(
      pool,
      workspaceId,
      async (client) => {
        const del = await client.query<{ agent_id: string }>(
          'DELETE FROM harness_workspace_bindings WHERE workspace_id = $1 AND harness_id = $2 RETURNING agent_id',
          [workspaceId, harnessId],
        );
        const agentId = del.rows[0]?.agent_id;
        if (agentId) {
          await client.query(
            "UPDATE agents SET status = 'revoked', revoked_at = now() WHERE id = $1 AND workspace_id = $2",
            [agentId, workspaceId],
          );
          await client.query(
            "UPDATE approvals SET status = 'cancelled', decided_at = now() WHERE subject_id = $1 AND workspace_id = $2 AND status = 'pending'",
            [agentId, workspaceId],
          );
        }
      },
      { role: 'glassgate_app' },
    );
    return { removed: true };
  });

  app.post('/v1/harnesses/:id/revoke', async (req, reply) => {
    const human = await requireHuman(pool, req, reply);
    if (!human) return;
    const harnessId = UuidSchema.parse((req.params as { id: string }).id);

    const hRes = await pool.query<{ id: string }>(
      "UPDATE harnesses SET status = 'revoked', revoked_at = now() WHERE id = $1 AND user_id = $2 RETURNING id",
      [harnessId, human.userId],
    );
    if (!hRes.rows[0]) {
      return reply.code(404).send({ code: 'NOT_FOUND', message: 'Harness not found', requestId: req.id });
    }
    await pool.query('UPDATE harness_sessions SET revoked_at = now() WHERE harness_id = $1 AND revoked_at IS NULL', [
      harnessId,
    ]);
    await pool.query('UPDATE harness_oauth_clients SET revoked_at = now() WHERE harness_id = $1 AND revoked_at IS NULL', [
      harnessId,
    ]);

    const wsRows = await pool.query<{ workspace_id: string }>(
      'SELECT workspace_id FROM workspace_members WHERE user_id = $1',
      [human.userId],
    );
    for (const w of wsRows.rows) {
      await withWorkspaceTransaction(
        pool,
        w.workspace_id,
        async (client) => {
          const bRes = await client.query<{ agent_id: string }>(
            'UPDATE harness_workspace_bindings SET enabled = false, updated_at = now() WHERE workspace_id = $1 AND harness_id = $2 RETURNING agent_id',
            [w.workspace_id, harnessId],
          );
          const agentId = bRes.rows[0]?.agent_id;
          if (agentId) {
            await client.query(
              "UPDATE agents SET status = 'revoked', revoked_at = now() WHERE id = $1 AND workspace_id = $2",
              [agentId, w.workspace_id],
            );
            await client.query(
              "UPDATE approvals SET status = 'cancelled', decided_at = now() WHERE subject_id = $1 AND workspace_id = $2 AND status = 'pending'",
              [agentId, w.workspace_id],
            );
            await client.query(
              `INSERT INTO outbox_events (workspace_id, event_type, payload)
               VALUES ($1, 'agent.revoked', $2::jsonb)`,
              [w.workspace_id, JSON.stringify({ agentId, harnessId })],
            );
          }
        },
        { role: 'glassgate_app' },
      );
    }

    telemetry.capture('harness_revoked', {});
    return { harnessId, status: 'revoked' };
  });

  app.delete('/v1/harnesses/:id', async (req, reply) => {
    const human = await requireHuman(pool, req, reply);
    if (!human) return;
    const harnessId = UuidSchema.parse((req.params as { id: string }).id);

    const existing = await pool.query<{ id: string }>(
      'SELECT id FROM harnesses WHERE id = $1 AND user_id = $2',
      [harnessId, human.userId],
    );
    if (!existing.rows[0]) {
      return reply.code(404).send({ code: 'NOT_FOUND', message: 'Agent not found', requestId: req.id });
    }

    const wsRows = await pool.query<{ workspace_id: string }>(
      'SELECT workspace_id FROM workspace_members WHERE user_id = $1',
      [human.userId],
    );
    for (const w of wsRows.rows) {
      await withWorkspaceTransaction(
        pool,
        w.workspace_id,
        async (client) => {
          const bRes = await client.query<{ agent_id: string }>(
            'DELETE FROM harness_workspace_bindings WHERE workspace_id = $1 AND harness_id = $2 RETURNING agent_id',
            [w.workspace_id, harnessId],
          );
          for (const row of bRes.rows) {
            await client.query(
              "UPDATE approvals SET status = 'cancelled', decided_at = now() WHERE subject_id = $1 AND workspace_id = $2 AND status = 'pending'",
              [row.agent_id, w.workspace_id],
            );
            await client.query('DELETE FROM agents WHERE id = $1 AND workspace_id = $2', [
              row.agent_id,
              w.workspace_id,
            ]);
          }
        },
        { role: 'glassgate_app' },
      ).catch(() => {});
    }

    await pool.query('DELETE FROM harnesses WHERE id = $1 AND user_id = $2', [harnessId, human.userId]);
    return { harnessId, deleted: true };
  });

  // Reusable Permission Profiles
  app.get('/v1/profiles', async (req, reply) => {
    const human = await requireHuman(pool, req, reply);
    if (!human) return;
    const workspaceId = UuidSchema.parse(
      (req.query as { workspaceId?: string }).workspaceId ?? '20000000-0000-4000-8000-000000000001',
    );
    if (!(await requireWorkspaceAccess(pool, human.userId, workspaceId, reply, req.id))) return;

    const profiles = await withWorkspaceTransaction(pool, workspaceId, async (client) => {
      const list = await ensureStarterProfiles(client, workspaceId);
      const grantsRes = await client.query<{
        profile_id: string;
        connection_id: string;
        access_mode: string;
      }>(
        'SELECT profile_id, connection_id, access_mode FROM profile_account_grants WHERE workspace_id = $1',
        [workspaceId],
      );
      const grantsByProfile = new Map<string, Array<{ connectionId: string; accessMode: string }>>();
      for (const g of grantsRes.rows) {
        const arr = grantsByProfile.get(g.profile_id) ?? [];
        arr.push({ connectionId: g.connection_id, accessMode: g.access_mode });
        grantsByProfile.set(g.profile_id, arr);
      }
      return list.map((p) => ({
        ...p,
        account_grants: grantsByProfile.get(p.id) ?? [],
      }));
    }, { role: 'glassgate_app' });

    return { profiles };
  });

  app.post('/v1/profiles/preview-impact', async (req, reply) => {
    const human = await requireHuman(pool, req, reply);
    if (!human) return;
    const body = PreviewProfileImpactSchema.parse(req.body ?? {});
    if (!(await requireWorkspaceAccess(pool, human.userId, body.workspaceId, reply, req.id))) return;

    const preview = await withWorkspaceTransaction(pool, body.workspaceId, async (client) => {
      const wsRes = await client.query<{ safety_ceiling: WorkspaceSafetyCeiling }>(
        "SELECT COALESCE(safety_ceiling, 'none') AS safety_ceiling FROM workspaces WHERE id = $1",
        [body.workspaceId],
      );
      const safetyCeiling: WorkspaceSafetyCeiling = wsRes.rows[0]?.safety_ceiling ?? 'none';

      const connRes = await client.query<{ id: string; provider: string; display_name: string }>(
        "SELECT id, provider, display_name FROM connections WHERE workspace_id = $1 AND status = 'active'",
        [body.workspaceId],
      );

      let beforePreset: 'read-only' | 'balanced' | 'custom' | undefined;
      let beforeScopes: string[] | undefined;
      let beforeMemoryRouting: MemoryRoutingRule | null | undefined;
      if (body.profileId) {
        const pRes = await client.query<{
          base_preset: 'read-only' | 'balanced' | 'custom';
          allowed_scopes: string[];
          memory_routing: MemoryRoutingRule | null;
        }>(
          'SELECT base_preset, allowed_scopes, memory_routing FROM permission_profiles WHERE id = $1 AND workspace_id = $2',
          [body.profileId, body.workspaceId],
        );
        if (pRes.rows[0]) {
          beforePreset = pRes.rows[0].base_preset;
          beforeScopes = pRes.rows[0].allowed_scopes;
          beforeMemoryRouting = pRes.rows[0].memory_routing;
        }
      }

      let linkedAgentNames: string[] = [];
      if (body.agentIds && body.agentIds.length > 0) {
        const agRes = await client.query<{ name: string }>(
          'SELECT name FROM agents WHERE workspace_id = $1 AND id = ANY($2::uuid[]) AND revoked_at IS NULL',
          [body.workspaceId, body.agentIds],
        );
        linkedAgentNames = agRes.rows.map((r) => r.name);
      } else if (body.profileId) {
        const agRes = await client.query<{ name: string }>(
          'SELECT name FROM agents WHERE workspace_id = $1 AND profile_id = $2 AND revoked_at IS NULL',
          [body.workspaceId, body.profileId],
        );
        linkedAgentNames = agRes.rows.map((r) => r.name);
      }

      return analyzeProfileChange({
        beforePreset,
        beforeScopes,
        beforeMemoryRouting,
        afterPreset: body.basePreset,
        afterScopes: body.allowedScopes,
        afterMemoryRouting: body.memoryRouting,
        providers: connRes.rows.map((c) => ({ id: c.id, provider: c.provider, displayName: c.display_name })),
        linkedAgentNames,
        safetyCeiling,
      });
    }, { role: 'glassgate_app' });

    return { preview };
  });

  app.post('/v1/profiles', async (req, reply) => {
    const human = await requireHuman(pool, req, reply);
    if (!human) return;
    const body = CreateProfileSchema.parse(req.body ?? {});
    if (!(await requireWorkspaceRole(pool, human.userId, body.workspaceId, ['owner'], reply, req.id))) return;

    const result = await withWorkspaceTransaction(pool, body.workspaceId, async (client) => {
      const wsRes = await client.query<{ safety_ceiling: WorkspaceSafetyCeiling }>(
        "SELECT COALESCE(safety_ceiling, 'none') AS safety_ceiling FROM workspaces WHERE id = $1",
        [body.workspaceId],
      );
      const safetyCeiling: WorkspaceSafetyCeiling = wsRes.rows[0]?.safety_ceiling ?? 'none';
      const connRes = await client.query<{ id: string; provider: string; display_name: string }>(
        "SELECT id, provider, display_name FROM connections WHERE workspace_id = $1 AND status = 'active'",
        [body.workspaceId],
      );
      const impact = analyzeProfileChange({
        afterPreset: body.basePreset,
        afterScopes: body.allowedScopes,
        afterMemoryRouting: body.memoryRouting,
        providers: connRes.rows.map((c) => ({ id: c.id, provider: c.provider, displayName: c.display_name })),
        linkedAgentNames: [],
        safetyCeiling,
      });
      if (impact.ceilingCheck.status !== 'within_boundary') {
        return { ceilingError: impact.ceilingCheck };
      }

      const res = await client.query<PermissionProfileRow>(
        `INSERT INTO permission_profiles (workspace_id, name, description, base_preset, allowed_scopes, memory_routing, handoff_routing, allow_access_requests)
         VALUES ($1,$2,$3,$4,$5::jsonb,$6::jsonb,$7::jsonb,$8)
         RETURNING id, workspace_id, name, description, base_preset, allowed_scopes, memory_routing, handoff_routing, allow_access_requests, created_at, updated_at`,
        [
          body.workspaceId,
          body.name.trim(),
          body.description.trim(),
          body.basePreset,
          JSON.stringify(body.allowedScopes),
          body.memoryRouting ? JSON.stringify(body.memoryRouting) : null,
          body.handoffRouting ? JSON.stringify(body.handoffRouting) : null,
          body.allowAccessRequests,
        ],
      );
      await client.query(
        'UPDATE workspaces SET starter_profiles_seeded = true WHERE id = $1 AND starter_profiles_seeded = false',
        [body.workspaceId],
      );
      const created = res.rows[0]!;
      await syncProfileAccountGrants(client, body.workspaceId, created.id, created.allowed_scopes);
      let syncedCount = 0;

      if (body.agentIds && body.agentIds.length > 0) {
        const bound = await client.query<{ id: string }>(
          `UPDATE agents
           SET profile_id = $3,
               preset = $4,
               allowed_scopes = $5::jsonb,
               memory_routing = $6::jsonb,
               handoff_routing = $7::jsonb,
               allow_access_requests = $8
           WHERE workspace_id = $1 AND id = ANY($2::uuid[]) AND revoked_at IS NULL
           RETURNING id`,
          [
            body.workspaceId,
            body.agentIds,
            created.id,
            created.base_preset,
            JSON.stringify(created.allowed_scopes),
            created.memory_routing ? JSON.stringify(created.memory_routing) : null,
            created.handoff_routing ? JSON.stringify(created.handoff_routing) : null,
            created.allow_access_requests,
          ],
        );
        const boundIds = bound.rows.map((r) => r.id);
        syncedCount = boundIds.length;
        if (boundIds.length > 0) {
          await client.query(
            `UPDATE harness_workspace_bindings
             SET profile_id = $3,
                 preset = $4,
                 allowed_scopes = $5::jsonb,
                 memory_routing = $6::jsonb,
                 handoff_routing = $7::jsonb,
                 allow_access_requests = $8,
                 updated_at = now()
             WHERE workspace_id = $1 AND agent_id = ANY($2::uuid[])`,
            [
              body.workspaceId,
              boundIds,
              created.id,
              created.base_preset,
              JSON.stringify(created.allowed_scopes),
              created.memory_routing ? JSON.stringify(created.memory_routing) : null,
              created.handoff_routing ? JSON.stringify(created.handoff_routing) : null,
              created.allow_access_requests,
            ],
          );
          await client.query(
            `UPDATE oauth_clients SET allowed_scopes = $3::jsonb WHERE workspace_id = $1 AND agent_id = ANY($2::uuid[])`,
            [body.workspaceId, boundIds, JSON.stringify(created.allowed_scopes)],
          );
          await client.query(
            `UPDATE agent_sessions SET scopes = $3::jsonb WHERE workspace_id = $1 AND agent_id = ANY($2::uuid[]) AND revoked_at IS NULL`,
            [body.workspaceId, boundIds, JSON.stringify(created.allowed_scopes)],
          );
        }
      }

      return { profile: created, syncedAgentsCount: syncedCount, impact };
    }, { role: 'glassgate_app' });

    if ('ceilingError' in result && result.ceilingError) {
      return reply.code(403).send({
        code: 'SAFETY_CEILING_EXCEEDED',
        message: result.ceilingError.message,
        counterexample: result.ceilingError.counterexample,
        requestId: req.id,
      });
    }

    return reply.code(201).send(result);
  });

  app.patch('/v1/profiles/:id', async (req, reply) => {
    const human = await requireHuman(pool, req, reply);
    if (!human) return;
    const profileId = UuidSchema.parse((req.params as { id: string }).id);
    const body = UpdateProfileSchema.parse(req.body ?? {});
    if (!(await requireWorkspaceRole(pool, human.userId, body.workspaceId, ['owner'], reply, req.id))) return;

    const result = await withWorkspaceTransaction(pool, body.workspaceId, async (client) => {
      const prevRes = await client.query<PermissionProfileRow>(
        `SELECT id, workspace_id, name, description, base_preset, allowed_scopes, memory_routing, handoff_routing, allow_access_requests
         FROM permission_profiles WHERE id = $1 AND workspace_id = $2 FOR UPDATE`,
        [profileId, body.workspaceId],
      );
      const prevProfile = prevRes.rows[0];
      if (!prevProfile) return null;

      const nextPreset = body.basePreset ?? prevProfile.base_preset;
      const nextScopes = body.allowedScopes ?? prevProfile.allowed_scopes;
      const updateRouting = body.memoryRouting !== undefined;
      const nextMemoryRouting = updateRouting ? body.memoryRouting : prevProfile.memory_routing;
      const updateHandoffRouting = body.handoffRouting !== undefined;
      const nextHandoffRouting = updateHandoffRouting ? body.handoffRouting : prevProfile.handoff_routing;

      const wsRes = await client.query<{ safety_ceiling: WorkspaceSafetyCeiling }>(
        "SELECT COALESCE(safety_ceiling, 'none') AS safety_ceiling FROM workspaces WHERE id = $1",
        [body.workspaceId],
      );
      const safetyCeiling: WorkspaceSafetyCeiling = wsRes.rows[0]?.safety_ceiling ?? 'none';
      const connRes = await client.query<{ id: string; provider: string; display_name: string }>(
        "SELECT id, provider, display_name FROM connections WHERE workspace_id = $1 AND status = 'active'",
        [body.workspaceId],
      );
      const impact = analyzeProfileChange({
        beforePreset: prevProfile.base_preset,
        beforeScopes: prevProfile.allowed_scopes,
        beforeMemoryRouting: prevProfile.memory_routing,
        afterPreset: nextPreset,
        afterScopes: nextScopes,
        afterMemoryRouting: nextMemoryRouting,
        providers: connRes.rows.map((c) => ({ id: c.id, provider: c.provider, displayName: c.display_name })),
        linkedAgentNames: [],
        safetyCeiling,
      });
      if (impact.ceilingCheck.status !== 'within_boundary') {
        return { ceilingError: impact.ceilingCheck };
      }

      const res = await client.query<PermissionProfileRow>(
        `UPDATE permission_profiles
         SET name = COALESCE($3, name),
             description = COALESCE($4, description),
             base_preset = COALESCE($5, base_preset),
             allowed_scopes = COALESCE($6::jsonb, allowed_scopes),
             memory_routing = CASE WHEN $7::boolean THEN $8::jsonb ELSE memory_routing END,
             handoff_routing = CASE WHEN $9::boolean THEN $10::jsonb ELSE handoff_routing END,
             allow_access_requests = COALESCE($11::boolean, allow_access_requests),
             updated_at = now()
         WHERE id = $1 AND workspace_id = $2
         RETURNING id, workspace_id, name, description, base_preset, allowed_scopes, memory_routing, handoff_routing, allow_access_requests, created_at, updated_at`,
        [
          profileId,
          body.workspaceId,
          body.name?.trim() ?? null,
          body.description?.trim() ?? null,
          body.basePreset ?? null,
          body.allowedScopes ? JSON.stringify(body.allowedScopes) : null,
          updateRouting,
          nextMemoryRouting ? JSON.stringify(nextMemoryRouting) : null,
          updateHandoffRouting,
          nextHandoffRouting ? JSON.stringify(nextHandoffRouting) : null,
          body.allowAccessRequests ?? null,
        ],
      );
      const updatedProfile = res.rows[0];
      if (!updatedProfile) return null;

      await syncProfileAccountGrants(client, body.workspaceId, updatedProfile.id, updatedProfile.allowed_scopes);

      if (body.agentIds !== undefined) {
        // Detach any agents removed from this profile's selection
        await client.query(
          `UPDATE agents
           SET profile_id = NULL
           WHERE workspace_id = $1 AND profile_id = $2 AND NOT (id = ANY($3::uuid[])) AND revoked_at IS NULL`,
          [body.workspaceId, profileId, body.agentIds],
        );
        await client.query(
          `UPDATE harness_workspace_bindings
           SET profile_id = NULL, updated_at = now()
           WHERE workspace_id = $1 AND profile_id = $2 AND NOT (agent_id = ANY($3::uuid[]))`,
          [body.workspaceId, profileId, body.agentIds],
        );
        // Bind all selected agents to this profile
        if (body.agentIds.length > 0) {
          await client.query(
            `UPDATE agents
             SET profile_id = $2
             WHERE workspace_id = $1 AND id = ANY($3::uuid[]) AND revoked_at IS NULL`,
            [body.workspaceId, profileId, body.agentIds],
          );
          await client.query(
            `UPDATE harness_workspace_bindings
             SET profile_id = $2, updated_at = now()
             WHERE workspace_id = $1 AND agent_id = ANY($3::uuid[])`,
            [body.workspaceId, profileId, body.agentIds],
          );
        }
      }

      // Sync updated preset, allowed_scopes, memory_routing, handoff_routing & allow_access_requests to all active agents & harness bindings bound to this profile
      const syncedAgents = await client.query<{ id: string }>(
        `UPDATE agents
         SET preset = $3,
             allowed_scopes = $4::jsonb,
             memory_routing = $5::jsonb,
             handoff_routing = $6::jsonb,
             allow_access_requests = $7
         WHERE workspace_id = $1 AND profile_id = $2 AND revoked_at IS NULL
         RETURNING id`,
        [
          body.workspaceId,
          profileId,
          updatedProfile.base_preset,
          JSON.stringify(updatedProfile.allowed_scopes),
          updatedProfile.memory_routing ? JSON.stringify(updatedProfile.memory_routing) : null,
          updatedProfile.handoff_routing ? JSON.stringify(updatedProfile.handoff_routing) : null,
          updatedProfile.allow_access_requests,
        ],
      );
      await client.query(
        `UPDATE harness_workspace_bindings
         SET preset = $3,
             allowed_scopes = $4::jsonb,
             memory_routing = $5::jsonb,
             handoff_routing = $6::jsonb,
             allow_access_requests = $7,
             updated_at = now()
         WHERE workspace_id = $1 AND profile_id = $2`,
        [
          body.workspaceId,
          profileId,
          updatedProfile.base_preset,
          JSON.stringify(updatedProfile.allowed_scopes),
          updatedProfile.memory_routing ? JSON.stringify(updatedProfile.memory_routing) : null,
          updatedProfile.handoff_routing ? JSON.stringify(updatedProfile.handoff_routing) : null,
          updatedProfile.allow_access_requests,
        ],
      );
      const syncedIds = syncedAgents.rows.map((r) => r.id);
      if (syncedIds.length > 0) {
        await client.query(
          `UPDATE oauth_clients
           SET allowed_scopes = $3::jsonb
           WHERE workspace_id = $1 AND agent_id = ANY($2::uuid[])`,
          [body.workspaceId, syncedIds, JSON.stringify(updatedProfile.allowed_scopes)],
        );
        await client.query(
          `UPDATE agent_sessions
           SET scopes = $3::jsonb
           WHERE workspace_id = $1 AND agent_id = ANY($2::uuid[]) AND revoked_at IS NULL`,
          [body.workspaceId, syncedIds, JSON.stringify(updatedProfile.allowed_scopes)],
        );
      }

      return { profile: updatedProfile, syncedAgentsCount: syncedIds.length, impact };
    }, { role: 'glassgate_app' });

    if (!result) return reply.code(404).send({ code: 'NOT_FOUND', message: 'Profile not found', requestId: req.id });
    if ('ceilingError' in result && result.ceilingError) {
      return reply.code(403).send({
        code: 'SAFETY_CEILING_EXCEEDED',
        message: result.ceilingError.message,
        counterexample: result.ceilingError.counterexample,
        requestId: req.id,
      });
    }
    return result;
  });

  app.delete('/v1/profiles/:id', async (req, reply) => {
    const human = await requireHuman(pool, req, reply);
    if (!human) return;
    const profileId = UuidSchema.parse((req.params as { id: string }).id);
    const workspaceId = UuidSchema.parse(
      (req.query as { workspaceId?: string }).workspaceId ?? '20000000-0000-4000-8000-000000000001',
    );
    if (!(await requireWorkspaceRole(pool, human.userId, workspaceId, ['owner'], reply, req.id))) return;

    const deleted = await withWorkspaceTransaction(pool, workspaceId, async (client) => {
      const res = await client.query(
        'DELETE FROM permission_profiles WHERE id = $1 AND workspace_id = $2',
        [profileId, workspaceId],
      );
      return (res.rowCount ?? 0) > 0;
    }, { role: 'glassgate_app' });

    if (!deleted) return reply.code(404).send({ code: 'NOT_FOUND', message: 'Profile not found', requestId: req.id });
    return { deleted: true };
  });

  // Connections (never return raw secrets)
  app.get('/v1/connections', async (req, reply) => {
    const human = await requireHuman(pool, req, reply);
    if (!human) return;
    const workspaceId = UuidSchema.parse((req.query as { workspaceId?: string }).workspaceId ?? '20000000-0000-4000-8000-000000000001');
    if (!(await requireWorkspaceAccess(pool, human.userId, workspaceId, reply, req.id))) return;

    const connections = await withWorkspaceTransaction(pool, workspaceId, async (client) => {
      const res = await client.query(
        `SELECT c.id, c.workspace_id, c.app_id, ca.app_key, ca.display_name AS app_display_name,
                c.provider, c.display_name, c.status, c.base_url,
                c.allowed_scopes, c.allowed_resources, c.upstream_revocation_status,
                COALESCE(c.server_metadata, '{}'::jsonb) AS server_metadata,
                c.created_at,
                cr.id AS credential_ref_id, cr.kind AS credential_kind, cr.alias,
                COALESCE(cr.allowed_hosts, '[]'::jsonb) AS allowed_hosts,
                COALESCE((SELECT count(*)::int FROM tools t WHERE t.connection_id = c.id AND t.workspace_id = c.workspace_id), 0) AS tool_count,
                COALESCE((SELECT count(*)::int FROM tools t WHERE t.connection_id = c.id AND t.workspace_id = c.workspace_id AND t.firewall_status <> 'clean' AND COALESCE(t.metadata->>'firewall_review', '') <> 'blocked'), 0) AS flagged_tool_count,
                COALESCE((SELECT count(*)::int FROM connection_resources cr2 WHERE cr2.connection_id = c.id AND cr2.workspace_id = c.workspace_id), 0) AS resource_count,
                COALESCE((SELECT count(*)::int FROM connection_prompts cp WHERE cp.connection_id = c.id AND cp.workspace_id = c.workspace_id), 0) AS prompt_count
         FROM connections c
         LEFT JOIN connected_apps ca ON ca.id = c.app_id AND ca.workspace_id = c.workspace_id
         LEFT JOIN credential_refs cr ON cr.connection_id = c.id AND cr.workspace_id = c.workspace_id
         WHERE c.workspace_id = $1
         ORDER BY c.created_at DESC`,
        [workspaceId],
      );
      return res.rows;
    }, { role: 'glassgate_app' });

    const connectedAppsMap = new Map<
      string,
      {
        id: string | null;
        appKey: string;
        provider: string;
        displayName: string;
        endpointUrl: string | null;
        accountIds: string[];
      }
    >();
    for (const c of connections as Array<Record<string, unknown>>) {
      if (c.status !== 'active') continue;
      const appKey = String(c.app_key ?? c.provider);
      const existing = connectedAppsMap.get(appKey);
      if (existing) {
        existing.accountIds.push(String(c.id));
      } else {
        connectedAppsMap.set(appKey, {
          id: typeof c.app_id === 'string' ? c.app_id : null,
          appKey,
          provider: String(c.provider),
          displayName: String(c.app_display_name ?? c.display_name),
          endpointUrl: typeof c.base_url === 'string' ? c.base_url : null,
          accountIds: [String(c.id)],
        });
      }
    }

    return { connections, connectedApps: Array.from(connectedAppsMap.values()) };
  });

  app.get('/v1/tools', async (req, reply) => {
    const human = await requireHuman(pool, req, reply);
    if (!human) return;
    const workspaceId = UuidSchema.parse(
      (req.query as { workspaceId?: string }).workspaceId ?? '20000000-0000-4000-8000-000000000001',
    );
    if (!(await requireWorkspaceAccess(pool, human.userId, workspaceId, reply, req.id))) return;

    const tools = await withWorkspaceTransaction(pool, workspaceId, async (client) => {
      const res = await client.query(
        `SELECT t.id, t.connection_id, t.name, t.description, t.access_mode,
                COALESCE(t.metadata, '{}'::jsonb) AS metadata,
                c.provider, c.display_name AS connection_name
         FROM tools t
         JOIN connections c ON c.id = t.connection_id AND c.workspace_id = t.workspace_id
         WHERE t.workspace_id = $1 AND c.status = 'active'
         ORDER BY c.display_name ASC, t.name ASC`,
        [workspaceId],
      );
      return res.rows.map((r) => {
        const idx = String(r.name).indexOf(':');
        return {
          ...r,
          raw_name: idx > 0 ? String(r.name).slice(idx + 1) : String(r.name),
        };
      });
    }, { role: 'glassgate_app' });

    return { tools };
  });

  app.patch('/v1/connections/:id', async (req, reply) => {
    const human = await requireHuman(pool, req, reply);
    if (!human) return;
    const connId = UuidSchema.parse((req.params as { id: string }).id);
    const body = UpdateConnectionSchema.parse(req.body ?? {});
    if (!(await requireWorkspaceRole(pool, human.userId, body.workspaceId, ['owner'], reply, req.id))) return;

    let updated:
      | {
          row: {
            id: string;
            provider: string;
            base_url: string | null;
            display_name: string;
            allowed_resources: string[];
          };
          credentialRefId: string | null;
          pinnedHosts: string[];
        }
      | null;
    try {
      updated = await withWorkspaceTransaction(pool, body.workspaceId, async (client) => {
        const existingRes = await client.query<{
          id: string;
          provider: string;
          base_url: string | null;
          display_name: string;
          allowed_resources: string[];
        }>(
          'SELECT id, provider, base_url, display_name, allowed_resources FROM connections WHERE id = $1 AND workspace_id = $2',
          [connId, body.workspaceId],
        );
        const existing = existingRes.rows[0];
        if (!existing) return null;

        let nextAllowedResources: string[] | null = null;
        if (body.allowedResources !== undefined || body.projectRef !== undefined) {
          if (existing.provider.toLowerCase() === 'supabase') {
            const currentCfg = resolveProviderMcpConnectionConfig({
              provider: existing.provider,
              mcpUrl: existing.base_url,
              allowedResources: Array.isArray(existing.allowed_resources) ? existing.allowed_resources : [],
              clearProjectRefWhenEmpty: false,
            });
            const requestedCfg = resolveProviderMcpConnectionConfig({
              provider: existing.provider,
              mcpUrl: existing.base_url,
              allowedResources: body.allowedResources,
              projectRef: body.projectRef,
              clearProjectRefWhenEmpty: true,
            });
            if ((requestedCfg.projectRef ?? null) !== (currentCfg.projectRef ?? null)) {
              throw new InvalidConnectorConfigError(
                'SUPABASE_PROJECT_REF_IMMUTABLE',
                'Supabase project scope can only be set when connecting so your sign-in and available actions stay in sync. Connect another Supabase account to use a different project.',
              );
            }
          } else {
            const resolvedCfg = resolveProviderMcpConnectionConfig({
              provider: existing.provider,
              mcpUrl: existing.base_url,
              allowedResources: body.allowedResources,
              projectRef: body.projectRef,
              clearProjectRefWhenEmpty: true,
            });
            nextAllowedResources = resolvedCfg.allowedResources ?? [];
          }
        }

        const res = await client.query<{
          id: string;
          provider: string;
          base_url: string | null;
          display_name: string;
          allowed_resources: string[];
        }>(
          `UPDATE connections
           SET display_name = COALESCE($3, display_name),
               allowed_resources = COALESCE($4::jsonb, allowed_resources),
               status = CASE WHEN $5::boolean THEN 'active' ELSE status END,
               revoked_at = CASE WHEN $5::boolean THEN NULL ELSE revoked_at END,
               upstream_revocation_status = CASE WHEN $5::boolean THEN 'not_revoked' ELSE upstream_revocation_status END
           WHERE id = $1 AND workspace_id = $2
           RETURNING id, provider, base_url, display_name, allowed_resources`,
          [
            connId,
            body.workspaceId,
            body.displayName ?? null,
            nextAllowedResources !== null ? JSON.stringify(nextAllowedResources) : null,
            Boolean(body.secretValue),
          ],
        );
        const row = res.rows[0];
        if (!row) return null;

        let credentialRefId: string | null = null;
        let pinnedHosts: string[] = [];
        if (body.secretValue) {
          pinnedHosts = resolvePinnedHostsForProvider(row.provider, row.base_url ?? undefined);
          const existingRef = await client.query<{ id: string }>(
            `SELECT id FROM credential_refs
             WHERE connection_id = $1 AND workspace_id = $2
             ORDER BY created_at DESC LIMIT 1`,
            [connId, body.workspaceId],
          );
          const nextKind = 'encrypted_secret';
          if (existingRef.rows[0]) {
            credentialRefId = existingRef.rows[0].id;
            await client.query(
              `UPDATE credential_refs
               SET kind = $3,
                   revoked_at = NULL,
                   allowed_hosts = $4::jsonb
               WHERE id = $1 AND workspace_id = $2`,
              [credentialRefId, body.workspaceId, nextKind, JSON.stringify(pinnedHosts)],
            );
          } else {
            const inserted = await client.query<{ id: string }>(
              `INSERT INTO credential_refs (workspace_id, connection_id, kind, alias, allowed_hosts)
               VALUES ($1,$2,$3,$4,$5::jsonb) RETURNING id`,
              [
                body.workspaceId,
                connId,
                nextKind,
                `${row.provider}_${connId.slice(0, 8)}`,
                JSON.stringify(pinnedHosts),
              ],
            );
            credentialRefId = inserted.rows[0]!.id;
          }
        }
        return { row, credentialRefId, pinnedHosts };
      }, { role: 'glassgate_app' });
    } catch (err) {
      if (err instanceof InvalidConnectorConfigError) {
        return reply.code(400).send({
          code: err.code,
          message: err.message,
          requestId: req.id,
        });
      }
      throw err;
    }

    if (!updated) {
      return reply.code(404).send({ code: 'NOT_FOUND', message: 'Connection not found', requestId: req.id });
    }

    if (body.secretValue && updated.credentialRefId) {
      let sealRes: Response | null = null;
      try {
        sealRes = await fetchExecutor(config, '/internal/credentials/seal', {
          method: 'POST',
          body: {
            workspaceId: body.workspaceId,
            credentialRefId: updated.credentialRefId,
            plaintext: body.secretValue,
            allowedHosts: updated.pinnedHosts,
          },
        });
      } catch (err) {
        req.log.error({ err, executorUrl: config.executorUrl }, 'Executor unreachable while rotating credential');
      }
      if (!sealRes?.ok) {
        return reply.code(503).send({
          code: 'EXECUTOR_SEAL_FAILED',
          message: 'Failed to seal credential inside isolated executor',
          requestId: req.id,
        });
      }
    }

    return {
      connection: {
        id: updated.row.id,
        display_name: updated.row.display_name,
        base_url: updated.row.base_url,
        allowed_resources: updated.row.allowed_resources,
      },
    };
  });

  app.post('/v1/connections', async (req, reply) => {
    const human = await requireHuman(pool, req, reply);
    if (!human) return;
    const input = CreateConnectionSchema.parse(req.body);
    if (!(await requireWorkspaceRole(pool, human.userId, input.workspaceId, ['owner'], reply, req.id))) return;

    let resolvedCfg;
    try {
      resolvedCfg = resolveProviderMcpConnectionConfig({
        provider: input.provider,
        mcpUrl: input.baseUrl,
        allowedResources: input.allowedResources,
        projectRef: input.projectRef,
        clearProjectRefWhenEmpty: false,
      });
    } catch (err) {
      if (err instanceof InvalidConnectorConfigError) {
        return reply.code(400).send({
          code: err.code,
          message: err.message,
          requestId: req.id,
        });
      }
      throw err;
    }
    const resolvedBaseUrl = resolvedCfg.mcpUrl ?? input.baseUrl;
    const resolvedAllowedResources = resolvedCfg.allowedResources ?? input.allowedResources;
    const pinnedHosts = resolvePinnedHostsForProvider(input.provider, resolvedBaseUrl);

    const created = await withWorkspaceTransaction(pool, input.workspaceId, async (client) => {
      const connRes = await client.query<{ id: string }>(
        `INSERT INTO connections (workspace_id, provider, display_name, base_url, allowed_scopes, allowed_resources)
         VALUES ($1,$2,$3,$4,$5::jsonb,$6::jsonb) RETURNING id`,
        [
          input.workspaceId,
          input.provider,
          input.displayName,
          resolvedBaseUrl ?? null,
          JSON.stringify(input.allowedScopes),
          JSON.stringify(resolvedAllowedResources),
        ],
      );
      const connectionId = connRes.rows[0]!.id;
      await ensureConnectedAppForConnection(client, input.workspaceId, {
        connectionId,
        provider: input.provider,
        displayName: input.displayName,
        baseUrl: resolvedBaseUrl ?? null,
      });

      const refRes = await client.query<{ id: string }>(
        `INSERT INTO credential_refs (workspace_id, connection_id, kind, alias, allowed_hosts)
         VALUES ($1,$2,$3,$4,$5::jsonb) RETURNING id`,
        [
          input.workspaceId,
          connectionId,
          input.credentialKind,
          `${input.provider}_${connectionId.slice(0, 8)}`,
          JSON.stringify(pinnedHosts),
        ],
      );
      if (!(input.secretValue && input.credentialKind === 'encrypted_secret')) {
        await lockNewConnectionInWorkspace(client, input.workspaceId, connectionId);
      }
      return { connectionId, credentialRefId: refRes.rows[0]!.id, allowedHosts: pinnedHosts };
    }, { role: 'glassgate_app' });

    if (input.secretValue && input.credentialKind === 'encrypted_secret') {
      let sealRes: Response | null = null;
      try {
        sealRes = await fetchExecutor(config, '/internal/credentials/seal', {
          method: 'POST',
          body: {
            workspaceId: input.workspaceId,
            credentialRefId: created.credentialRefId,
            plaintext: input.secretValue,
            allowedHosts: pinnedHosts,
          },
        });
      } catch (err) {
        req.log.error({ err, executorUrl: config.executorUrl }, 'Executor unreachable while sealing credential');
      }
      if (!sealRes?.ok) {
        await withWorkspaceTransaction(pool, input.workspaceId, async (client) => {
          await client.query('DELETE FROM connections WHERE id = $1 AND workspace_id = $2', [created.connectionId, input.workspaceId]);
        }, { role: 'glassgate_app' }).catch(() => {});
        return reply.code(503).send({
          code: 'EXECUTOR_SEAL_FAILED',
          message: 'Failed to seal credential inside isolated executor',
          requestId: req.id,
        });
      }
      await withWorkspaceTransaction(pool, input.workspaceId, async (client) => {
        await lockNewConnectionInWorkspace(client, input.workspaceId, created.connectionId);
      }, { role: 'glassgate_app' });
    }

    telemetry.capture('connection_created', {
      provider: input.provider,
      kind: input.credentialKind,
    });
    return reply.code(201).send(created);
  });

  app.post('/v1/connections/:id/revoke', async (req, reply) => {
    const human = await requireHuman(pool, req, reply);
    if (!human) return;
    const connId = UuidSchema.parse((req.params as { id: string }).id);
    const workspaceId = UuidSchema.parse(((req.body ?? {}) as { workspaceId?: string }).workspaceId ?? '20000000-0000-4000-8000-000000000001');
    if (!(await requireWorkspaceRole(pool, human.userId, workspaceId, ['owner'], reply, req.id))) return;

    await withWorkspaceTransaction(pool, workspaceId, async (client) => {
      await client.query(
        "UPDATE connections SET status = 'revoked', revoked_at = now(), upstream_revocation_status = 'gateway_blocked_upstream_manual_revoke_advised' WHERE id = $1 AND workspace_id = $2",
        [connId, workspaceId],
      );
      await client.query(
        'UPDATE credential_refs SET revoked_at = now() WHERE connection_id = $1 AND workspace_id = $2',
        [connId, workspaceId],
      );
    }, { role: 'glassgate_app' });

    telemetry.capture('connection_revoked', {});
    return { id: connId, status: 'revoked', upstreamStatus: 'gateway_blocked_upstream_manual_revoke_advised' };
  });

  // Policies
  app.get('/v1/policies', async (req, reply) => {
    const human = await requireHuman(pool, req, reply);
    if (!human) return;
    const workspaceId = UuidSchema.parse(
      (req.query as { workspaceId?: string }).workspaceId ?? '20000000-0000-4000-8000-000000000001',
    );
    if (!(await requireWorkspaceAccess(pool, human.userId, workspaceId, reply, req.id))) return;

    const policy = await withWorkspaceTransaction(pool, workspaceId, async (client) => {
      const res = await client.query(
        `SELECT p.id, p.name, p.current_revision, pv.rules, pv.created_at
         FROM policies p
         JOIN policy_versions pv ON pv.policy_id = p.id AND pv.revision = p.current_revision
         WHERE p.workspace_id = $1
         ORDER BY p.created_at ASC LIMIT 1`,
        [workspaceId],
      );
      return res.rows[0] ?? null;
    }, { role: 'glassgate_app' });
    return { policy };
  });

  app.get('/v1/policies/:id', async (req, reply) => {
    const human = await requireHuman(pool, req, reply);
    if (!human) return;
    const policyId = UuidSchema.parse((req.params as { id: string }).id);
    const workspaceId = UuidSchema.parse((req.query as { workspaceId?: string }).workspaceId ?? '20000000-0000-4000-8000-000000000001');
    if (!(await requireWorkspaceAccess(pool, human.userId, workspaceId, reply, req.id))) return;

    const policy = await withWorkspaceTransaction(pool, workspaceId, async (client) => {
      const res = await client.query(
        `SELECT p.id, p.name, p.current_revision, pv.rules, pv.created_at
         FROM policies p
         JOIN policy_versions pv ON pv.policy_id = p.id AND pv.revision = p.current_revision
         WHERE p.id = $1 AND p.workspace_id = $2`,
        [policyId, workspaceId],
      );
      return res.rows[0];
    }, { role: 'glassgate_app' });
    if (!policy) return reply.code(404).send({ code: 'NOT_FOUND', message: 'Policy not found', requestId: req.id });
    return { policy };
  });

  app.put('/v1/policies/:id', async (req, reply) => {
    const human = await requireHuman(pool, req, reply);
    if (!human) return;
    const policyId = UuidSchema.parse((req.params as { id: string }).id);
    const body = UpdatePolicySchema.parse(req.body);
    if (!(await requireWorkspaceRole(pool, human.userId, body.workspaceId, ['owner'], reply, req.id))) return;

    const updated = await withWorkspaceTransaction(pool, body.workspaceId, async (client) => {
      const wsRes = await client.query<{ safety_ceiling: WorkspaceSafetyCeiling }>(
        "SELECT COALESCE(safety_ceiling, 'none') AS safety_ceiling FROM workspaces WHERE id = $1",
        [body.workspaceId],
      );
      const ceilingRules = rulesForWorkspaceCeiling(wsRes.rows[0]?.safety_ceiling ?? 'none');
      if (ceilingRules) {
        const proof = proveWithinBoundary(body.rules, ceilingRules);
        if (proof.status !== 'within_boundary') {
          return { ceilingError: proof };
        }
      }

      const pRes = await client.query<{ current_revision: number }>(
        'SELECT current_revision FROM policies WHERE id = $1 AND workspace_id = $2 FOR UPDATE',
        [policyId, body.workspaceId],
      );
      const current = pRes.rows[0];
      if (!current) return null;

      const prevVersion = await client.query<{ rules: unknown }>(
        'SELECT rules FROM policy_versions WHERE policy_id = $1 AND revision = $2',
        [policyId, current.current_revision],
      );
      const prevRules = (prevVersion.rows[0]?.rules as Parameters<typeof analyzePolicyDiff>[0]) ?? [];
      const riskFindings = analyzePolicyDiff(prevRules, body.rules);

      const nextRev = current.current_revision + 1;
      await client.query('UPDATE policies SET current_revision = $1 WHERE id = $2', [nextRev, policyId]);
      await client.query(
        `INSERT INTO policy_versions (workspace_id, policy_id, revision, rules, created_by)
         VALUES ($1,$2,$3,$4::jsonb,$5)`,
        [body.workspaceId, policyId, nextRev, JSON.stringify(body.rules), human.userId],
      );
      await client.query(
        `UPDATE agent_permission_rules
         SET revoked_at = now()
         WHERE workspace_id = $1 AND duration_kind = 'lease' AND revoked_at IS NULL`,
        [body.workspaceId],
      );
      return { policyId, revision: nextRev, riskFindings };
    }, { role: 'glassgate_app' });

    if (!updated) return reply.code(404).send({ code: 'NOT_FOUND', message: 'Policy not found', requestId: req.id });
    if ('ceilingError' in updated && updated.ceilingError) {
      return reply.code(403).send({
        code: 'SAFETY_CEILING_EXCEEDED',
        message: updated.ceilingError.message,
        counterexample: updated.ceilingError.counterexample,
        requestId: req.id,
      });
    }
    return updated;
  });

  app.post('/v1/policies/evaluate', async (req, reply) => {
    const human = await requireHuman(pool, req, reply);
    if (!human) return;
    const body = EvaluatePolicyRequestSchema.parse(req.body);
    if (!(await requireWorkspaceAccess(pool, human.userId, body.workspaceId, reply, req.id))) return;

    const sec = await getSecurityState(pool);
    const data = await withWorkspaceTransaction(pool, body.workspaceId, async (client) => {
      const ag = await client.query<{ status: string; revoked_at: Date | null; preset: string }>(
        'SELECT status, revoked_at, preset FROM agents WHERE id = $1 AND workspace_id = $2',
        [body.agentId, body.workspaceId],
      );
      const pv = await client.query<{ revision: number; rules: unknown }>(
        `SELECT pv.revision, pv.rules FROM policies p
         JOIN policy_versions pv ON pv.policy_id = p.id AND pv.revision = p.current_revision
         WHERE p.workspace_id = $1 ORDER BY p.created_at ASC LIMIT 1`,
        [body.workspaceId],
      );
      const ws = await client.query<{ suspended: boolean; safety_ceiling: WorkspaceSafetyCeiling }>(
        "SELECT suspended, COALESCE(safety_ceiling, 'none') AS safety_ceiling FROM workspaces WHERE id = $1",
        [body.workspaceId],
      );
      const rules = (pv.rows[0]?.rules as ReturnType<typeof rulesForPreset>) ?? [];
      return evaluatePolicy({
        globalLockdown: sec.lockedDown,
        workspaceSuspended: ws.rows[0]?.suspended ?? false,
        subjectRevoked: !ag.rows[0] || ag.rows[0].status !== 'active' || Boolean(ag.rows[0].revoked_at),
        agentId: body.agentId,
        action: body.action,
        safetyCeiling: ws.rows[0]?.safety_ceiling ?? 'none',
        resource: { type: body.resourceType, id: body.resourceId },
        destination: body.destination,
        policyRevision: pv.rows[0]?.revision ?? 1,
        rules,
      });
    }, { role: 'glassgate_app' });
    return { decision: data };
  });

  // Approvals
  app.get('/v1/approvals', async (req, reply) => {
    const human = await requireHuman(pool, req, reply);
    if (!human) return;
    const q = req.query as { workspaceId?: string; scope?: string; status?: string };

    const mapApprovalRows = (rows: Array<Record<string, unknown>>) =>
      rows.map((r) => {
        const resultSummary = (r.result_summary as Record<string, unknown> | null) ?? null;
        const safetyCeiling = (r.safety_ceiling as WorkspaceSafetyCeiling) ?? 'none';
        const trustedFacts = (r.trusted_facts as Record<string, unknown> | null) ?? null;
        const action = String(r.action);
        const { result_summary: _rs, safety_ceiling: _sc, ...rest } = r;
        return {
          ...rest,
          grant_policy: determineGrantPolicy({
            action,
            trustedFacts,
            resultSummary,
            safetyCeiling,
          }),
        };
      });

    if (q.scope === 'all' || q.workspaceId === 'all') {
      const wsRes = await pool.query<{ id: string; name: string; slug: string }>(
        `SELECT w.id, w.name, w.slug
         FROM workspace_members wm
         JOIN workspaces w ON w.id = wm.workspace_id
         WHERE wm.user_id = $1
         ORDER BY w.created_at ASC`,
        [human.userId],
      );
      const merged: Array<Record<string, unknown>> = [];
      await Promise.all(
        wsRes.rows.map(async (w) => {
          try {
            const rows = await withWorkspaceTransaction(
              pool,
              w.id,
              async (client) => {
                const res = await client.query(
                  `SELECT ap.id, ap.workspace_id, ap.invocation_id, ap.subject_id,
                          ag.name AS agent_name, ag.client_type AS agent_client_type,
                          ag.profile_id, pp.name AS profile_name,
                          (SELECT count(*)::int FROM agents a2 WHERE a2.workspace_id = ap.workspace_id AND a2.profile_id = ag.profile_id AND a2.revoked_at IS NULL) AS profile_agents_count,
                          ap.action, ap.resource_summary,
                          ap.destination, ap.key_fingerprint, ap.operation_digest, ap.policy_revision, ap.security_epoch,
                          ap.revision, ap.status, ap.grant_mode, ap.grant_scope, ap.trusted_facts, ap.agent_reported_reason,
                          ap.expires_at, ap.decided_at, ap.created_at,
                          inv.result_summary,
                          COALESCE(ws.safety_ceiling, 'none') AS safety_ceiling
                   FROM approvals ap
                   LEFT JOIN agents ag ON ag.id = ap.subject_id AND ag.workspace_id = ap.workspace_id
                   LEFT JOIN permission_profiles pp ON pp.id = ag.profile_id AND pp.workspace_id = ag.workspace_id
                   LEFT JOIN invocations inv ON inv.id = ap.invocation_id AND inv.workspace_id = ap.workspace_id
                   LEFT JOIN workspaces ws ON ws.id = ap.workspace_id
                   WHERE ap.workspace_id = $1 AND ($2::text IS NULL OR ap.status = $2)
                   ORDER BY ap.created_at DESC LIMIT 50`,
                  [w.id, q.status ?? null],
                );
                return mapApprovalRows(res.rows as Array<Record<string, unknown>>);
              },
              { role: 'glassgate_app' },
            );
            for (const row of rows) {
              merged.push({ ...row, workspace_id: w.id, workspace_name: w.name, workspace_slug: w.slug });
            }
          } catch {
            // Skip deleted workspace
          }
        }),
      );
      merged.sort((a, b) => new Date(String(b.created_at)).getTime() - new Date(String(a.created_at)).getTime());
      return { approvals: merged.slice(0, 100) };
    }

    const workspaceId = UuidSchema.parse(q.workspaceId ?? '20000000-0000-4000-8000-000000000001');
    if (!(await requireWorkspaceAccess(pool, human.userId, workspaceId, reply, req.id))) return;

    const approvals = await withWorkspaceTransaction(pool, workspaceId, async (client) => {
      const res = await client.query(
        `SELECT ap.id, ap.workspace_id, ap.invocation_id, ap.subject_id,
                ag.name AS agent_name, ag.client_type AS agent_client_type,
                ag.profile_id, pp.name AS profile_name,
                (SELECT count(*)::int FROM agents a2 WHERE a2.workspace_id = ap.workspace_id AND a2.profile_id = ag.profile_id AND a2.revoked_at IS NULL) AS profile_agents_count,
                ap.action, ap.resource_summary,
                ap.destination, ap.key_fingerprint, ap.operation_digest, ap.policy_revision, ap.security_epoch,
                ap.revision, ap.status, ap.grant_mode, ap.grant_scope, ap.trusted_facts, ap.agent_reported_reason,
                ap.expires_at, ap.decided_at, ap.created_at,
                inv.result_summary,
                COALESCE(ws.safety_ceiling, 'none') AS safety_ceiling
         FROM approvals ap
         LEFT JOIN agents ag ON ag.id = ap.subject_id AND ag.workspace_id = ap.workspace_id
         LEFT JOIN permission_profiles pp ON pp.id = ag.profile_id AND pp.workspace_id = ag.workspace_id
         LEFT JOIN invocations inv ON inv.id = ap.invocation_id AND inv.workspace_id = ap.workspace_id
         LEFT JOIN workspaces ws ON ws.id = ap.workspace_id
         WHERE ap.workspace_id = $1 AND ($2::text IS NULL OR ap.status = $2)
         ORDER BY ap.created_at DESC LIMIT 100`,
        [workspaceId, q.status ?? null],
      );
      return mapApprovalRows(res.rows as Array<Record<string, unknown>>);
    }, { role: 'glassgate_app' });
    return { approvals };
  });

  app.post('/v1/approvals/:id/challenge', async (req, reply) => {
    const human = await requireHuman(pool, req, reply);
    if (!human) return;
    const approvalId = UuidSchema.parse((req.params as { id: string }).id);
    const body = ApprovalChallengeRequestSchema.parse(req.body ?? {});
    const workspaceId = body.workspaceId;
    if (!(await requireWorkspaceAccess(pool, human.userId, workspaceId, reply, req.id))) return;

    try {
      const result = await buildApprovalChallenge(pool, workspaceId, approvalId, config.instanceId, {
        grantMode: body.grantMode,
        grantTarget: body.grantTarget,
        recoverExpiredRead: body.recoverExpiredRead,
        userId: human.userId,
      });

      return result;
    } catch (err) {
      if (err instanceof ApprovalError) {
        const status =
          err.code === 'NOT_FOUND'
            ? 404
            : err.code === 'EXPIRED'
              ? 410
              : err.code === 'GRANT_MODE_NOT_PERMITTED' || err.code === 'INVALID_GRANT_TARGET' || err.code === 'RECOVERY_NOT_PERMITTED'
                ? 400
                : err.code === 'FORBIDDEN'
                  ? 403
                  : 409;
        return reply.code(status).send({ code: err.code, message: err.message, requestId: req.id });
      }
      throw err;
    }
  });

  app.post('/v1/approvals/:id/approve', async (req, reply) => {
    const human = await requireHuman(pool, req, reply);
    if (!human) return;
    const approvalId = UuidSchema.parse((req.params as { id: string }).id);
    const body = ApproveApprovalRequestSchema.parse(req.body);
    if (!(await requireWorkspaceRole(pool, human.userId, body.workspaceId, ['owner', 'approver'], reply, req.id))) return;

    if (body.elicitationChoice) {
      const choiceCheck = await withWorkspaceTransaction(
        pool,
        body.workspaceId,
        async (client) => {
          const res = await client.query<{
            invocation_id: string;
            result_summary: Record<string, unknown> | null;
          }>(
            `SELECT a.invocation_id, i.result_summary
             FROM approvals a
             JOIN invocations i ON i.id = a.invocation_id AND i.workspace_id = a.workspace_id
             WHERE a.id = $1 AND a.workspace_id = $2`,
            [approvalId, body.workspaceId],
          );
          return res.rows[0] ?? null;
        },
        { role: 'glassgate_app' },
      );
      if (choiceCheck?.result_summary?.kind === 'federated_mcp_elicitation') {
        if (body.elicitationChoice.startsWith('DENY')) {
          return reply.code(400).send({
            code: 'INVALID_ELICITATION_CHOICE',
            message: 'Use /deny to decline an approval request',
            requestId: req.id,
          });
        }
        const prompts = Array.isArray(choiceCheck.result_summary.prompts)
          ? (choiceCheck.result_summary.prompts as Array<{ options?: Array<{ value?: unknown }> }>)
          : [];
        const options = prompts[0]?.options ?? [];
        if (options.length > 0 && !options.some((o) => String(o.value) === body.elicitationChoice)) {
          return reply.code(400).send({
            code: 'INVALID_ELICITATION_CHOICE',
            message: 'Selected confirmation option is not valid for this request',
            requestId: req.id,
          });
        }
      }
    }

    try {
      if (body.proof) {
        const res = await approveRequestWithProof(pool, {
          workspaceId: body.workspaceId,
          approvalId,
          instanceId: config.instanceId,
          proof: body.proof,
          userId: human.userId,
          grantMode: body.grantMode,
          grantTarget: body.grantTarget,
        });

        if (body.elicitationChoice) {
          await withWorkspaceTransaction(
            pool,
            body.workspaceId,
            async (client) => {
              await client.query(
                `UPDATE invocations i
                 SET result_summary = jsonb_set(COALESCE(i.result_summary, '{}'::jsonb), '{selectedChoice}', to_jsonb($3::text), true),
                     updated_at = now()
                 FROM approvals a
                 WHERE a.id = $1 AND a.workspace_id = $2 AND i.id = a.invocation_id`,
                [approvalId, body.workspaceId, body.elicitationChoice],
              );
            },
            { role: 'glassgate_app' },
          ).catch(() => {});
        }

        const execution = await dispatchApprovedInvocation({
          pool,
          config,
          firewallService,
          workspaceId: body.workspaceId,
          approvalId,
          grantId: res.grantId,
          traceId: req.id,
          elicitationChoice: body.elicitationChoice,
        }).catch((err: unknown) => ({
          dispatched: false,
          status: 'deferred' as const,
          message: err instanceof Error ? err.message : 'Deferred execution',
        }));
        telemetry.capture('approval_decided', {
          decision: 'approved',
          grant_mode: res.grantMode,
          auth_method: 'device_proof',
        });
        void emitApprovalResolvedBusEvent(body.workspaceId, approvalId, 'approved', res.grantMode);
        return { ...res, execution };
      }

      // Cockpit session approval path (requires verified human session + step-up; NEVER device_enroll)
      if (human.authMethod === 'device_enroll') {
        return reply.code(403).send({
          code: 'DEVICE_PROOF_REQUIRED',
          message: 'Device-enrolled sessions must provide a cryptographic P-256 device proof',
          requestId: req.id,
        });
      }
      if (!body.ownerSessionConfirm || !human.stepUpVerified) {
        return reply.code(400).send({
          code: 'PROOF_REQUIRED',
          message: 'Cryptographic device proof or step-up human session confirmation required',
          requestId: req.id,
        });
      }

      const res = await withWorkspaceTransaction(pool, body.workspaceId, async (client) => {
        const sec = await getSecurityState(client);
        if (sec.lockedDown) throw new ApprovalError('LOCKDOWN_ACTIVE', 'Lockdown active');
        const appRes = await client.query<{
          id: string;
          invocation_id: string;
          action: string;
          operation_digest: string;
          status: string;
          trusted_facts: Record<string, unknown> | null;
          expires_at: Date;
          security_epoch: string;
          agent_id: string | null;
          result_summary: Record<string, unknown> | null;
          safety_ceiling: WorkspaceSafetyCeiling;
          workspace_suspended: boolean;
        }>(
          `SELECT a.*, i.agent_id, i.result_summary, COALESCE(w.safety_ceiling, 'none') AS safety_ceiling, w.suspended AS workspace_suspended
           FROM approvals a
           JOIN invocations i ON i.id = a.invocation_id AND i.workspace_id = a.workspace_id
           JOIN workspaces w ON w.id = a.workspace_id
           WHERE a.id = $1 AND a.workspace_id = $2
           FOR UPDATE OF a`,
          [approvalId, body.workspaceId],
        );
        const app = appRes.rows[0];
        if (!app) throw new ApprovalError('NOT_FOUND', 'Approval not found');
        if (app.workspace_suspended) {
          throw new ApprovalError('WORKSPACE_SUSPENDED', 'Cannot approve while AI access is paused');
        }
        if (app.status !== 'pending') throw new ApprovalError('INVALID_STATE', `Approval is ${app.status}`);
        if (app.expires_at.getTime() <= Date.now()) throw new ApprovalError('EXPIRED', 'Approval expired');
        if (Number(app.security_epoch) !== sec.securityEpoch) throw new ApprovalError('EPOCH_MISMATCH', 'Epoch changed');

        const grantPolicy = determineGrantPolicy({
          action: app.action,
          trustedFacts: app.trusted_facts,
          resultSummary: app.result_summary,
          safetyCeiling: app.safety_ceiling,
        });
        const requestedGrantMode: GrantMode = body.grantMode ?? 'once';
        if (!grantPolicy.permittedGrantModes.includes(requestedGrantMode)) {
          if (
            !(
              requestedGrantMode === 'once' &&
              (grantPolicy.category === 'access_request_read' || grantPolicy.category === 'access_request_write')
            )
          ) {
            throw new ApprovalError(
              'GRANT_MODE_NOT_PERMITTED',
              `Grant mode "${requestedGrantMode}" is not permitted for ${grantPolicy.category} actions`,
            );
          }
        }

        const appliedRule = await applyApprovalGrantRule(client, {
          workspaceId: body.workspaceId,
          approvalId: app.id,
          agentId: app.agent_id,
          securityEpoch: sec.securityEpoch,
          grantMode: requestedGrantMode,
          grantPolicy,
          grantTarget: body.grantTarget,
          userId: human.userId,
        });

        await client.query(
          `UPDATE approvals
           SET status = 'approved',
               revision = revision + 1,
               decided_at = now(),
               grant_mode = $2,
               grant_scope = $3
           WHERE id = $1`,
          [app.id, appliedRule.appliedGrantMode, appliedRule.grantScope],
        );
        await client.query(
          `UPDATE invocations
           SET state = 'approved',
               result_summary = CASE
                 WHEN $2::text IS NOT NULL
                 THEN jsonb_set(COALESCE(result_summary, '{}'::jsonb), '{selectedChoice}', to_jsonb($2::text), true)
                 ELSE result_summary
               END,
               updated_at = now()
           WHERE id = $1`,
          [app.invocation_id, body.elicitationChoice ?? null],
        );
        const grantExpiresAt = computeExecutionGrantExpiresAt();
        const gRes = await client.query<{ id: string }>(
          `INSERT INTO execution_grants (workspace_id, approval_id, invocation_id, operation_digest, security_epoch, max_uses, expires_at)
           VALUES ($1,$2,$3,$4,$5,1,$6) RETURNING id`,
          [body.workspaceId, app.id, app.invocation_id, app.operation_digest, sec.securityEpoch, grantExpiresAt],
        );
        await client.query(
          `INSERT INTO outbox_events (workspace_id, event_type, payload) VALUES ($1, 'approval.approved', $2::jsonb)`,
          [
            body.workspaceId,
            JSON.stringify({
              approvalId: app.id,
              invocationId: app.invocation_id,
              grantId: gRes.rows[0]!.id,
              grantMode: appliedRule.appliedGrantMode,
              ruleId: appliedRule.ruleId,
            }),
          ],
        );
        return {
          grantId: gRes.rows[0]!.id,
          status: 'approved' as const,
          grantMode: appliedRule.appliedGrantMode,
          ruleId: appliedRule.ruleId,
        };
      }, { role: 'glassgate_app' });

      const execution = await dispatchApprovedInvocation({
        pool,
        config,
        firewallService,
        workspaceId: body.workspaceId,
        approvalId,
        grantId: res.grantId,
        traceId: req.id,
        elicitationChoice: body.elicitationChoice,
      }).catch((err: unknown) => ({
        dispatched: false,
        status: 'deferred' as const,
        message: err instanceof Error ? err.message : 'Deferred execution',
      }));

      telemetry.capture('approval_decided', {
        decision: 'approved',
        grant_mode: res.grantMode,
        auth_method: 'session_step_up',
      });
      void emitApprovalResolvedBusEvent(body.workspaceId, approvalId, 'approved', res.grantMode);
      return { ...res, execution };
    } catch (err) {
      if (err instanceof ApprovalError) {
        const status =
          err.code === 'NOT_FOUND'
            ? 404
            : err.code === 'EXPIRED'
              ? 410
              : err.code === 'GRANT_MODE_NOT_PERMITTED' || err.code === 'INVALID_GRANT_TARGET' || err.code === 'RECOVERY_NOT_PERMITTED'
                ? 400
                : err.code === 'INVALID_PROOF' ||
                    err.code === 'DEVICE_REVOKED' ||
                    err.code === 'FORBIDDEN' ||
                    err.code === 'SAFETY_CEILING_EXCEEDED'
                  ? 403
                  : 409;
        return reply.code(status).send({ code: err.code, message: err.message, requestId: req.id });
      }
      throw err;
    }
  });

  app.post('/v1/approvals/:id/recover-lease', async (req, reply) => {
    const human = await requireHuman(pool, req, reply);
    if (!human) return;
    const approvalId = UuidSchema.parse((req.params as { id: string }).id);
    const body = RecoverExpiredReadLeaseSchema.parse(req.body ?? {});
    if (!(await requireWorkspaceRole(pool, human.userId, body.workspaceId, ['owner', 'approver'], reply, req.id))) return;

    if (!body.proof && human.authMethod === 'device_enroll') {
      return reply.code(403).send({
        code: 'DEVICE_PROOF_REQUIRED',
        message: 'Device-enrolled sessions must provide a cryptographic P-256 device proof',
        requestId: req.id,
      });
    }

    try {
      const res = await recoverExpiredReadLease(pool, {
        workspaceId: body.workspaceId,
        approvalId,
        instanceId: config.instanceId,
        grantMode: body.grantMode,
        grantTarget: body.grantTarget,
        userId: human.userId,
        proof: body.proof,
        ownerSessionConfirm: body.ownerSessionConfirm,
        stepUpVerified: human.stepUpVerified,
        authMethod: human.authMethod,
      });
      return { recovered: true, ...res };
    } catch (err) {
      if (err instanceof ApprovalError) {
        const status =
          err.code === 'NOT_FOUND'
            ? 404
            : err.code === 'GRANT_MODE_NOT_PERMITTED' || err.code === 'INVALID_GRANT_TARGET' || err.code === 'RECOVERY_NOT_PERMITTED'
              ? 400
              : err.code === 'INVALID_PROOF' ||
                  err.code === 'DEVICE_REVOKED' ||
                  err.code === 'FORBIDDEN' ||
                  err.code === 'SAFETY_CEILING_EXCEEDED'
                ? 403
                : 409;
        return reply.code(status).send({ code: err.code, message: err.message, requestId: req.id });
      }
      throw err;
    }
  });

  app.post('/v1/approvals/:id/deny', async (req, reply) => {
    const human = await requireHuman(pool, req, reply);
    if (!human) return;
    const approvalId = UuidSchema.parse((req.params as { id: string }).id);
    const body = DenyApprovalRequestSchema.parse(req.body ?? {});
    const workspaceId = body.workspaceId;
    if (!(await requireWorkspaceRole(pool, human.userId, workspaceId, ['owner', 'approver'], reply, req.id))) return;

    try {
      const res = await denyApprovalRequest(pool, workspaceId, approvalId, body.deviceId);
      // If this was a flagged-tool trust review, mark the tool explicitly blocked
      await withWorkspaceTransaction(
        pool,
        workspaceId,
        async (client) => {
          const apRes = await client.query<{ action: string; trusted_facts: Record<string, unknown> | null }>(
            'SELECT action, trusted_facts FROM approvals WHERE id = $1 AND workspace_id = $2',
            [approvalId, workspaceId],
          );
          const ap = apRes.rows[0];
          const toolId = typeof ap?.trusted_facts?.toolId === 'string' ? ap.trusted_facts.toolId : null;
          if (ap?.action === 'mcp.tool.trust' && toolId) {
            await client.query(
              `UPDATE tools
               SET approved_by_owner = false,
                   metadata = jsonb_set(COALESCE(metadata, '{}'::jsonb), '{firewall_review}', '"blocked"'::jsonb, true)
               WHERE id = $1 AND workspace_id = $2`,
              [toolId, workspaceId],
            );
          }
        },
        { role: 'glassgate_app' },
      ).catch(() => {});
      telemetry.capture('approval_decided', { decision: 'denied' });
      void emitApprovalResolvedBusEvent(workspaceId, approvalId, 'denied');
      return res;
    } catch (err) {
      if (err instanceof ApprovalError) {
        return reply.code(409).send({ code: err.code, message: err.message, requestId: req.id });
      }
      throw err;
    }
  });

  app.delete('/v1/approvals/:id', async (req, reply) => {
    const human = await requireHuman(pool, req, reply);
    if (!human) return;
    const approvalId = UuidSchema.parse((req.params as { id: string }).id);
    const q = req.query as { workspaceId?: string };
    const bodyWs = ((req.body ?? {}) as { workspaceId?: string }).workspaceId;
    const workspaceId = UuidSchema.parse(q.workspaceId ?? bodyWs ?? '20000000-0000-4000-8000-000000000001');
    if (!(await requireWorkspaceRole(pool, human.userId, workspaceId, ['owner', 'approver'], reply, req.id))) return;

    const deleted = await withWorkspaceTransaction(
      pool,
      workspaceId,
      async (client) => {
        const cur = await client.query<{ id: string; invocation_id: string | null; status: string }>(
          'SELECT id, invocation_id, status FROM approvals WHERE id = $1 AND workspace_id = $2 FOR UPDATE',
          [approvalId, workspaceId],
        );
        const row = cur.rows[0];
        if (!row) return false;
        if (row.invocation_id && row.status === 'pending') {
          await client.query(
            "UPDATE invocations SET state = 'denied', updated_at = now() WHERE id = $1 AND workspace_id = $2 AND state = 'pending'",
            [row.invocation_id, workspaceId],
          );
        }
        await client.query('DELETE FROM approvals WHERE id = $1 AND workspace_id = $2', [approvalId, workspaceId]);
        return true;
      },
      { role: 'glassgate_app' },
    );

    if (!deleted) {
      return reply.code(404).send({ code: 'NOT_FOUND', message: 'Approval request not found', requestId: req.id });
    }
    return { approvalId, deleted: true };
  });

  // Activity / Unified Audit Log (Access Receipts + Zero-Data-Retention Firewall Checks)
  function formatFirewallAuditRow(
    f: {
      id: string;
      agent_id: string | null;
      agent_name: string | null;
      agent_client_type: string | null;
      agent_profile_id?: string | null;
      agent_profile_name?: string | null;
      agent_preset?: string | null;
      trace_id: string;
      stage: string;
      provider: string;
      model: string;
      outcome: string;
      audit_outcome?: string | null;
      hook_id: string | null;
      score: number | null;
      latency_ms: number;
      tokens_evaluated: number;
      created_at: Date | string;
    },
    wsMeta?: { workspace_id: string; workspace_name: string; workspace_slug: string },
  ): Record<string, unknown> {
    const dirLabel =
      f.stage === 'before_execute'
        ? 'tool call'
        : f.stage === 'after_execute'
          ? 'tool output'
          : 'tool schema';
    const hookPretty = f.hook_id
      ? f.hook_id.replace(/^builtin_/, '').replace(/_/g, ' ')
      : null;
    const hookSuffix = hookPretty ? ` (${hookPretty})` : '';
    const outcomeSummary =
      f.audit_outcome === 'block'
        ? `Firewall would have blocked ${dirLabel}${hookSuffix} — allowed in Watch only mode`
        : f.audit_outcome === 'require_approval'
          ? `Firewall would have held ${dirLabel} for approval${hookSuffix} — allowed in Watch only mode`
          : f.outcome === 'block'
            ? `Firewall blocked ${dirLabel}${hookSuffix}`
            : f.outcome === 'require_approval'
              ? `Firewall held ${dirLabel} for approval${hookSuffix}`
              : f.outcome === 'allow_redacted'
                ? `Firewall redacted sensitive data from ${dirLabel}`
                : `Firewall screened ${dirLabel} — passed (${f.latency_ms}ms)`;
    const receiptStage =
      f.outcome === 'block'
        ? 'blocked'
        : f.outcome === 'require_approval'
          ? 'firewall_held'
          : f.outcome === 'allow_redacted'
            ? 'firewall_redacted'
            : 'firewall_passed';
    return {
      id: `fw-${f.id}`,
      agent_id: f.agent_id,
      agent_name: f.agent_name,
      agent_client_type: f.agent_client_type,
      agent_profile_id: f.agent_profile_id ?? null,
      agent_profile_name: f.agent_profile_name ?? null,
      agent_preset: f.agent_preset ?? null,
      adapter: 'firewall',
      action: `firewall.${f.stage}.${f.outcome}`,
      stage: receiptStage,
      plain_summary: outcomeSummary,
      agent_reported_reason: null,
      coverage_mode: 'zero_data_retention',
      policy_revision: 1,
      destination: f.model || f.provider || 'firewall',
      result_status: f.outcome,
      trace_id: f.trace_id,
      created_at: f.created_at instanceof Date ? f.created_at.toISOString() : String(f.created_at),
      resources: [],
      firewall_meta: {
        stage: f.stage,
        outcome: f.outcome,
        audit_outcome: f.audit_outcome ?? null,
        provider: f.provider,
        model: f.model,
        hook_id: f.hook_id,
        score: f.score,
        latency_ms: f.latency_ms,
        tokens_evaluated: f.tokens_evaluated,
        zdr: true,
      },
      ...(wsMeta ?? {}),
    };
  }

  app.get('/v1/activity', async (req, reply) => {
    const human = await requireHuman(pool, req, reply);
    if (!human) return;
    const q = req.query as { workspaceId?: string; scope?: string; agentId?: string; limit?: string };
    const isAllLimit = String(q.limit ?? '').toLowerCase() === 'all';
    const parsedLimit = Number(q.limit ?? 50);
    const limit = isAllLimit
      ? 2000
      : Math.min(Math.max(Number.isFinite(parsedLimit) ? Math.trunc(parsedLimit) : 50, 1), 2000);

    if (q.scope === 'all' || q.workspaceId === 'all') {
      const wsRes = await pool.query<{ id: string; name: string; slug: string }>(
        `SELECT w.id, w.name, w.slug
         FROM workspace_members wm
         JOIN workspaces w ON w.id = wm.workspace_id
         WHERE wm.user_id = $1
         ORDER BY w.created_at ASC`,
        [human.userId],
      );
      const merged: Array<Record<string, unknown>> = [];
      let totalCount = 0;
      await Promise.all(
        wsRes.rows.map(async (w) => {
          try {
            const { receiptRows, fwRows, wsTotal } = await withWorkspaceTransaction(
              pool,
              w.id,
              async (client) => {
                const perWsLimit = Math.min(limit, 500);
                const res = await client.query(
                  `SELECT ar.*, MAX(ag.name) AS agent_name, MAX(ag.client_type) AS agent_client_type,
                          MAX(ag.profile_id::text) AS agent_profile_id,
                          MAX(pp.name) AS agent_profile_name,
                          MAX(ag.preset) AS agent_preset,
                          COALESCE(
                            json_agg(
                              json_build_object(
                                'resourceType', rr.resource_type,
                                'resourceId', rr.resource_id,
                                'displayLabel', rr.display_label,
                                'accessKind', rr.access_kind
                              )
                            ) FILTER (WHERE rr.id IS NOT NULL),
                            '[]'::json
                          ) AS resources
                   FROM access_receipts ar
                   LEFT JOIN agents ag ON ag.id = ar.agent_id AND ag.workspace_id = ar.workspace_id
                   LEFT JOIN permission_profiles pp ON pp.id = ag.profile_id AND pp.workspace_id = ag.workspace_id
                   LEFT JOIN receipt_resources rr ON rr.receipt_id = ar.id AND rr.workspace_id = ar.workspace_id
                   WHERE ar.workspace_id = $1 AND ($2::uuid IS NULL OR ar.agent_id = $2)
                   GROUP BY ar.id
                   ORDER BY ar.created_at DESC
                   LIMIT $3`,
                  [w.id, q.agentId ?? null, perWsLimit],
                );
                const fw = await client.query<{
                  id: string;
                  agent_id: string | null;
                  agent_name: string | null;
                  agent_client_type: string | null;
                  agent_profile_id: string | null;
                  agent_profile_name: string | null;
                  agent_preset: string | null;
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
                  created_at: Date;
                }>(
                  `SELECT f.id, f.agent_id, ag.name AS agent_name, ag.client_type AS agent_client_type,
                          ag.profile_id::text AS agent_profile_id, pp.name AS agent_profile_name, ag.preset AS agent_preset,
                          f.trace_id, f.stage, f.provider, f.model, f.outcome, f.audit_outcome, f.hook_id, f.score,
                          f.latency_ms, f.tokens_evaluated, f.created_at
                   FROM firewall_usage_events f
                   LEFT JOIN agents ag ON ag.id = f.agent_id AND ag.workspace_id = f.workspace_id
                   LEFT JOIN permission_profiles pp ON pp.id = ag.profile_id AND pp.workspace_id = ag.workspace_id
                   WHERE f.workspace_id = $1 AND ($2::uuid IS NULL OR f.agent_id = $2)
                   ORDER BY f.created_at DESC
                   LIMIT $3`,
                  [w.id, q.agentId ?? null, perWsLimit],
                );
                const countRes = await client.query<{ total: number }>(
                  `SELECT (
                     (SELECT COUNT(*)::int FROM access_receipts ar WHERE ar.workspace_id = $1 AND ($2::uuid IS NULL OR ar.agent_id = $2)) +
                     (SELECT COUNT(*)::int FROM firewall_usage_events f WHERE f.workspace_id = $1 AND ($2::uuid IS NULL OR f.agent_id = $2))
                   ) AS total`,
                  [w.id, q.agentId ?? null],
                );
                return { receiptRows: res.rows, fwRows: fw.rows, wsTotal: countRes.rows[0]?.total ?? 0 };
              },
              { role: 'glassgate_app' },
            );
            totalCount += wsTotal;
            const wsMeta = { workspace_id: w.id, workspace_name: w.name, workspace_slug: w.slug };
            for (const row of receiptRows) {
              merged.push({ ...row, ...wsMeta });
            }
            for (const fw of fwRows) {
              merged.push(formatFirewallAuditRow(fw, wsMeta));
            }
          } catch {
            // Skip deleted workspace
          }
        }),
      );
      merged.sort((a, b) => new Date(String(b.created_at)).getTime() - new Date(String(a.created_at)).getTime());
      const sliced = merged.slice(0, limit);
      return { receipts: sliced, totalCount, hasMore: totalCount > sliced.length };
    }

    const workspaceId = UuidSchema.parse(q.workspaceId ?? '20000000-0000-4000-8000-000000000001');
    if (!(await requireWorkspaceAccess(pool, human.userId, workspaceId, reply, req.id))) return;

    const { receipts, totalCount } = await withWorkspaceTransaction(pool, workspaceId, async (client) => {
      const res = await client.query(
        `SELECT ar.*, MAX(ag.name) AS agent_name, MAX(ag.client_type) AS agent_client_type,
                MAX(ag.profile_id::text) AS agent_profile_id,
                MAX(pp.name) AS agent_profile_name,
                MAX(ag.preset) AS agent_preset,
                COALESCE(
                  json_agg(
                    json_build_object(
                      'resourceType', rr.resource_type,
                      'resourceId', rr.resource_id,
                      'displayLabel', rr.display_label,
                      'accessKind', rr.access_kind
                    )
                  ) FILTER (WHERE rr.id IS NOT NULL),
                  '[]'::json
                ) AS resources
         FROM access_receipts ar
         LEFT JOIN agents ag ON ag.id = ar.agent_id AND ag.workspace_id = ar.workspace_id
         LEFT JOIN permission_profiles pp ON pp.id = ag.profile_id AND pp.workspace_id = ag.workspace_id
         LEFT JOIN receipt_resources rr ON rr.receipt_id = ar.id AND rr.workspace_id = ar.workspace_id
         WHERE ar.workspace_id = $1 AND ($2::uuid IS NULL OR ar.agent_id = $2)
         GROUP BY ar.id
         ORDER BY ar.created_at DESC
         LIMIT $3`,
        [workspaceId, q.agentId ?? null, limit],
      );
      const fw = await client.query<{
        id: string;
        agent_id: string | null;
        agent_name: string | null;
        agent_client_type: string | null;
        agent_profile_id: string | null;
        agent_profile_name: string | null;
        agent_preset: string | null;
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
        created_at: Date;
      }>(
        `SELECT f.id, f.agent_id, ag.name AS agent_name, ag.client_type AS agent_client_type,
                ag.profile_id::text AS agent_profile_id, pp.name AS agent_profile_name, ag.preset AS agent_preset,
                f.trace_id, f.stage, f.provider, f.model, f.outcome, f.audit_outcome, f.hook_id, f.score,
                f.latency_ms, f.tokens_evaluated, f.created_at
         FROM firewall_usage_events f
         LEFT JOIN agents ag ON ag.id = f.agent_id AND ag.workspace_id = f.workspace_id
         LEFT JOIN permission_profiles pp ON pp.id = ag.profile_id AND pp.workspace_id = ag.workspace_id
         WHERE f.workspace_id = $1 AND ($2::uuid IS NULL OR f.agent_id = $2)
         ORDER BY f.created_at DESC
         LIMIT $3`,
        [workspaceId, q.agentId ?? null, limit],
      );
      const countRes = await client.query<{ total: number }>(
        `SELECT (
           (SELECT COUNT(*)::int FROM access_receipts ar WHERE ar.workspace_id = $1 AND ($2::uuid IS NULL OR ar.agent_id = $2)) +
           (SELECT COUNT(*)::int FROM firewall_usage_events f WHERE f.workspace_id = $1 AND ($2::uuid IS NULL OR f.agent_id = $2))
         ) AS total`,
        [workspaceId, q.agentId ?? null],
      );
      const combined: Array<Record<string, unknown>> = [
        ...res.rows,
        ...fw.rows.map((f) => formatFirewallAuditRow(f)),
      ];
      combined.sort((a, b) => new Date(String(b.created_at)).getTime() - new Date(String(a.created_at)).getTime());
      return {
        receipts: combined.slice(0, limit),
        totalCount: countRes.rows[0]?.total ?? combined.length,
      };
    }, { role: 'glassgate_app' });
    return { receipts, totalCount, hasMore: totalCount > receipts.length };
  });

  // Real-Time SSE with persisted replay cursor
  app.get('/v1/events', async (req, reply) => {
    const q = req.query as { workspaceId?: string; scope?: string; sinceId?: string };
    const human = await requireHuman(pool, req, reply);
    if (!human) return;
    const isGlobalScope = q.scope === 'all' || q.workspaceId === 'all';
    const workspaceId = isGlobalScope
      ? null
      : UuidSchema.parse(q.workspaceId ?? '20000000-0000-4000-8000-000000000001');
    if (workspaceId && !(await requireWorkspaceAccess(pool, human.userId, workspaceId, reply, req.id))) return;

    const getTargetWorkspaceIds = async (): Promise<string[]> => {
      if (workspaceId) return [workspaceId];
      const res = await pool.query<{ workspace_id: string }>(
        'SELECT workspace_id FROM workspace_members WHERE user_id = $1',
        [human.userId],
      );
      return res.rows.map((r) => r.workspace_id);
    };

    let targetWsIds = await getTargetWorkspaceIds();

    const lastEventHeader = req.headers['last-event-id'];
    const hasCursor = lastEventHeader !== undefined || q.sinceId !== undefined;
    let lastId = Number(lastEventHeader ?? q.sinceId ?? 0);
    if (Number.isNaN(lastId)) lastId = 0;

    if (!hasCursor) {
      const maxIds = await Promise.all(
        targetWsIds.map((wId) =>
          withWorkspaceTransaction(
            pool,
            wId,
            async (client) => {
              const res = await client.query<{ max_id: string }>(
                'SELECT COALESCE(MAX(id), 0) AS max_id FROM outbox_events WHERE workspace_id = $1',
                [wId],
              );
              return Number(res.rows[0]?.max_id ?? '0') || 0;
            },
            { role: 'glassgate_app' },
          ).catch(() => 0),
        ),
      );
      lastId = maxIds.length > 0 ? Math.max(...maxIds) : 0;
    }

    const reqOrigin = typeof req.headers.origin === 'string' ? req.headers.origin : undefined;
    const corsOrigin = reqOrigin && sseAllowedOrigins.has(reqOrigin) ? reqOrigin : undefined;
    reply.hijack();
    reply.raw.writeHead(200, {
      'Content-Type': 'text/event-stream; charset=utf-8',
      'Cache-Control': 'no-cache, no-transform',
      Connection: 'keep-alive',
      'X-Accel-Buffering': 'no',
      'X-Content-Type-Options': 'nosniff',
      Vary: 'Origin',
      ...(corsOrigin
        ? { 'Access-Control-Allow-Origin': corsOrigin, 'Access-Control-Allow-Credentials': 'true' }
        : {}),
    });
    reply.raw.flushHeaders?.();
    const safeWrite = (chunk: string): boolean => {
      if (reply.raw.writableEnded || reply.raw.destroyed) return false;
      try {
        reply.raw.write(chunk);
        return true;
      } catch {
        return false;
      }
    };
    safeWrite('retry: 3000\n: connected\n\n');

    let closed = false;
    const sendPending = async () => {
      if (closed || reply.raw.writableEnded || reply.raw.destroyed) return;
      try {
        const perWsEvents = await Promise.all(
          targetWsIds.map((wId) =>
            withWorkspaceTransaction(
              pool,
              wId,
              async (client) => {
                const res = await client.query<{ id: string; event_type: string; payload: unknown; created_at: Date }>(
                  'SELECT id, event_type, payload, created_at FROM outbox_events WHERE workspace_id = $1 AND id > $2 ORDER BY id ASC LIMIT 50',
                  [wId, lastId],
                );
                return res.rows.map((r) => ({ ...r, workspaceId: wId }));
              },
              { role: 'glassgate_app' },
            ).catch(() => [] as Array<{ id: string; event_type: string; payload: unknown; created_at: Date; workspaceId: string }>),
          ),
        );
        if (closed) return;
        const events = perWsEvents.flat().sort((a, b) => Number(a.id) - Number(b.id));
        for (const ev of events) {
          lastId = Math.max(lastId, Number(ev.id));
          const enrichedPayload =
            ev.payload && typeof ev.payload === 'object' && !Array.isArray(ev.payload)
              ? { ...(ev.payload as Record<string, unknown>), workspaceId: ev.workspaceId }
              : ev.payload;
          if (!safeWrite(`id: ${ev.id}\nevent: ${ev.event_type}\ndata: ${JSON.stringify(enrichedPayload)}\n\n`)) {
            cleanup();
            return;
          }
        }
      } catch {
        // Ignore transient poll error on closing connection
      }
    };

    let tick = 0;
    const timer = setInterval(() => {
      if (closed || reply.raw.writableEnded || reply.raw.destroyed) {
        cleanup();
        return;
      }
      tick += 1;
      if (isGlobalScope && tick % 10 === 0) {
        void getTargetWorkspaceIds().then((ids) => {
          targetWsIds = ids;
        }).catch(() => {});
      }
      void sendPending();
      if (tick % 20 === 0) {
        if (!safeWrite(': keepalive\n\n')) {
          cleanup();
        }
      }
    }, 500);

    const cleanup = () => {
      if (closed) return;
      closed = true;
      clearInterval(timer);
    };

    req.raw.on('close', cleanup);
    reply.raw.on('close', cleanup);
    await sendPending();
  });

  // Scoped Memory & First-Class Memory Vaults
  app.get('/v1/memory/vaults', async (req, reply) => {
    const human = await requireHuman(pool, req, reply);
    if (!human) return;
    const workspaceId = UuidSchema.parse(
      (req.query as { workspaceId?: string }).workspaceId ?? '20000000-0000-4000-8000-000000000001',
    );
    if (!(await requireWorkspaceAccess(pool, human.userId, workspaceId, reply, req.id))) return;

    const vaults = await listMemoryVaults(pool, workspaceId, { userId: human.userId });
    return { vaults };
  });

  app.post('/v1/memory/vaults', async (req, reply) => {
    const human = await requireHuman(pool, req, reply);
    if (!human) return;
    const body = CreateMemoryVaultSchema.parse(req.body ?? {});
    if (!(await requireWorkspaceRole(pool, human.userId, body.workspaceId, ['owner'], reply, req.id))) return;

    const vault = await createMemoryVault(pool, { ...body, ownerUserId: human.userId, userId: human.userId });
    return reply.code(201).send({ vault });
  });

  app.patch('/v1/memory/vaults/:id', async (req, reply) => {
    const human = await requireHuman(pool, req, reply);
    if (!human) return;
    const vaultId = UuidSchema.parse((req.params as { id: string }).id);
    const body = z
      .object({
        workspaceId: UuidSchema.default('20000000-0000-4000-8000-000000000001'),
        name: z.string().min(1).max(80).optional(),
        description: z.string().max(240).optional(),
        stateless: z.boolean().optional(),
        archetype: MemoryVaultArchetypeSchema.optional(),
        visibilityScope: MemoryVaultVisibilitySchema.optional(),
        policyConfig: MemoryVaultPolicyConfigSchema.partial().optional(),
      })
      .parse(req.body ?? {});
    if (!(await requireWorkspaceRole(pool, human.userId, body.workspaceId, ['owner'], reply, req.id))) return;

    const vault = await updateMemoryVault(pool, { ...body, vaultId, userId: human.userId });
    if (!vault) {
      return reply.code(404).send({ code: 'NOT_FOUND', message: 'Memory vault not found', requestId: req.id });
    }
    return { vault };
  });

  app.delete('/v1/memory/vaults/:id', async (req, reply) => {
    const human = await requireHuman(pool, req, reply);
    if (!human) return;
    const vaultId = UuidSchema.parse((req.params as { id: string }).id);
    const workspaceId = UuidSchema.parse(
      (req.query as { workspaceId?: string }).workspaceId ?? '20000000-0000-4000-8000-000000000001',
    );
    if (!(await requireWorkspaceRole(pool, human.userId, workspaceId, ['owner'], reply, req.id))) return;

    const res = await deleteMemoryVault(pool, workspaceId, vaultId, human.userId);
    if (!res.deleted) {
      if (res.reason === 'CANNOT_DELETE_DEFAULT') {
        return reply.code(400).send({
          code: 'CANNOT_DELETE_DEFAULT_VAULT',
          message: 'The default memory vault cannot be deleted.',
          requestId: req.id,
        });
      }
      return reply.code(404).send({ code: 'NOT_FOUND', message: 'Memory vault not found', requestId: req.id });
    }
    return { deleted: true };
  });

  app.post('/v1/memory/search', async (req, reply) => {
    const human = await requireHuman(pool, req, reply);
    if (!human) return;
    const input = SearchMemorySchema.parse(req.body);
    if (!(await requireWorkspaceAccess(pool, human.userId, input.workspaceId, reply, req.id))) return;

    const searchRes = await searchAuthorizedMemoriesDetailed(pool, {
      ...input,
      includeExplain: input.includeExplain ?? true,
      maxClassification: 'restricted',
      recordRecall: false,
      userId: human.userId,
    });
    telemetry.capture('memory_searched', { count: searchRes.memories.length });
    return {
      results: searchRes.memories,
      supersededWarnings: searchRes.supersededWarnings,
      meta: searchRes.meta,
    };
  });

  app.get('/v1/memory/entities', async (req, reply) => {
    const human = await requireHuman(pool, req, reply);
    if (!human) return;
    const q = req.query as { workspaceId?: string; vaultId?: string };
    const workspaceId = UuidSchema.parse(q.workspaceId ?? '20000000-0000-4000-8000-000000000001');
    const vaultId = q.vaultId ? UuidSchema.parse(q.vaultId) : undefined;
    if (!(await requireWorkspaceAccess(pool, human.userId, workspaceId, reply, req.id))) return;

    const entities = await listWorkspaceEntities(pool, {
      workspaceId,
      vaultId,
      maxClassification: 'restricted',
    });
    return { entities };
  });

  app.post('/v1/memory/extract', async (req, reply) => {
    const human = await requireHuman(pool, req, reply);
    if (!human) return;
    const body = z
      .object({
        workspaceId: UuidSchema.default('20000000-0000-4000-8000-000000000001'),
        vaultId: UuidSchema.optional(),
        rawText: z.string().min(1).max(30_000),
        scope: z.string().min(1).max(120).default('default'),
        classification: z.enum(['general', 'sensitive', 'restricted']).default('general'),
        maxFacts: z.number().int().min(1).max(200).optional(),
        offset: z.number().int().min(0).optional(),
      })
      .parse(req.body ?? {});
    if (!(await requireWorkspaceRole(pool, human.userId, body.workspaceId, ['owner'], reply, req.id))) return;

    const result = await ingestTextAsMemories(pool, {
      workspaceId: body.workspaceId,
      vaultId: body.vaultId,
      rawText: body.rawText,
      scope: body.scope,
      classification: body.classification,
      maxFacts: body.maxFacts,
      offset: body.offset,
      sourceOrigin: 'user',
      sourceRef: 'paste-extract',
      actorId: human.userId,
    });
    return reply.code(201).send(result);
  });

  app.get('/v1/memory', async (req, reply) => {
    const human = await requireHuman(pool, req, reply);
    if (!human) return;
    const q = req.query as {
      workspaceId?: string;
      scope?: string;
      vaultId?: string;
      trustStatus?: string;
    };
    const trustStatus = q.trustStatus
      ? z.enum(['proposed', 'confirmed', 'rejected']).parse(q.trustStatus)
      : null;

    if (q.scope === 'all' || q.workspaceId === 'all') {
      const wsRes = await pool.query<{ id: string; name: string; slug: string }>(
        `SELECT w.id, w.name, w.slug
         FROM workspace_members wm
         JOIN workspaces w ON w.id = wm.workspace_id
         WHERE wm.user_id = $1
         ORDER BY w.created_at ASC`,
        [human.userId],
      );
      const merged: Array<Record<string, unknown>> = [];
      await Promise.all(
        wsRes.rows.map(async (w) => {
          try {
            const rows = await withWorkspaceTransaction(
              pool,
              w.id,
              async (client) => {
                const res = await client.query(
                  `SELECT m.id, m.workspace_id, m.vault_id, v.name AS vault_name, m.scope, m.category, m.classification,
                          m.trust_status, m.source_origin, m.source_ref,
                          m.title, m.content, m.entities, m.pinned, m.recall_count, m.last_recalled_at,
                          m.supersedes_id, m.event_date,
                          m.revision, m.contains_secret_warning, m.created_at, m.updated_at
                   FROM memories m
                   LEFT JOIN memory_vaults v ON v.id = m.vault_id AND v.workspace_id = m.workspace_id
                   WHERE m.workspace_id = $1
                     AND m.deleted_at IS NULL
                     AND ($2::text IS NULL OR m.trust_status = $2)
                   ORDER BY m.updated_at DESC
                   LIMIT 50`,
                  [w.id, trustStatus],
                );
                return res.rows as Array<Record<string, unknown>>;
              },
              { role: 'glassgate_app' },
            );
            for (const row of rows) {
              merged.push({
                ...row,
                workspace_id: w.id,
                workspace_name: w.name,
                workspace_slug: w.slug,
              });
            }
          } catch {
            // Skip deleted workspace
          }
        }),
      );
      merged.sort(
        (a, b) =>
          new Date(String(b.updated_at ?? b.created_at ?? 0)).getTime() -
          new Date(String(a.updated_at ?? a.created_at ?? 0)).getTime(),
      );
      return { memories: merged.slice(0, 100) };
    }

    const workspaceId = UuidSchema.parse(q.workspaceId ?? '20000000-0000-4000-8000-000000000001');
    const vaultId = q.vaultId ? UuidSchema.parse(q.vaultId) : null;
    const rawMemoryType = (req.query as { memoryType?: string }).memoryType;
    const memoryType = rawMemoryType ? MemoryTypeSchema.parse(rawMemoryType) : null;
    const includeSuperseded = (req.query as { includeSuperseded?: string }).includeSuperseded === 'true';
    if (!(await requireWorkspaceAccess(pool, human.userId, workspaceId, reply, req.id))) return;

    const memories = await withWorkspaceTransaction(pool, workspaceId, async (client) => {
      const res = await client.query(
        `SELECT m.id, m.workspace_id, m.vault_id, v.name AS vault_name, m.scope, m.memory_type, m.block_key,
                m.session_key, m.source_chunk_id, m.category, m.classification,
                m.trust_status, m.source_origin, m.source_ref,
                m.title, m.content, m.entities, m.pinned, m.recall_count, m.last_recalled_at,
                m.helpful_count, m.unhelpful_count, m.confidence,
                m.supersedes_id, m.superseded_by_id, m.valid_from, m.valid_until, m.event_date,
                m.taint_flags, m.provenance, m.quarantined_at, m.expires_at,
                m.revision, m.contains_secret_warning, m.created_at, m.updated_at
         FROM memories m
         LEFT JOIN memory_vaults v ON v.id = m.vault_id AND v.workspace_id = m.workspace_id
         WHERE m.workspace_id = $1
           AND m.deleted_at IS NULL
           AND m.quarantined_at IS NULL
           AND ($2::uuid IS NULL OR m.vault_id = $2)
           AND ($3::text IS NULL OR m.trust_status = $3)
           AND ($4::text IS NULL OR m.memory_type = $4)
           AND ($5::boolean OR m.valid_until IS NULL)
         ORDER BY m.pinned DESC, m.updated_at DESC LIMIT 200`,
        [workspaceId, vaultId, trustStatus, memoryType, includeSuperseded],
      );
      return res.rows;
    }, { role: 'glassgate_app', userId: human.userId });
    return { memories };
  });

  app.post('/v1/memory', async (req, reply) => {
    const human = await requireHuman(pool, req, reply);
    if (!human) return;
    const input = CreateMemorySchema.parse(req.body);
    if (!(await requireWorkspaceRole(pool, human.userId, input.workspaceId, ['owner'], reply, req.id))) return;

    const created = await createOrProposeMemory(pool, { ...input, actorId: human.userId, userId: human.userId });
    telemetry.capture('memory_created', {
      classification: input.classification,
      category: input.category,
    });
    return reply.code(201).send(created);
  });

  app.post('/v1/memory/bank/init', async (req, reply) => {
    const human = await requireHuman(pool, req, reply);
    if (!human) return;
    const body = z
      .object({
        workspaceId: UuidSchema.default('20000000-0000-4000-8000-000000000001'),
        vaultId: UuidSchema.optional(),
      })
      .parse(req.body ?? {});
    if (!(await requireWorkspaceRole(pool, human.userId, body.workspaceId, ['owner'], reply, req.id))) return;

    const result = await initMemoryBank(pool, body.workspaceId, human.userId, body.vaultId, human.userId);
    return reply.code(201).send(result);
  });

  app.patch('/v1/memory/:id', async (req, reply) => {
    const human = await requireHuman(pool, req, reply);
    if (!human) return;
    const memoryId = UuidSchema.parse((req.params as { id: string }).id);
    const body = z
      .object({
        workspaceId: UuidSchema.default('20000000-0000-4000-8000-000000000001'),
        vaultId: UuidSchema.optional(),
        title: z.string().min(1).max(200).optional(),
        content: z.string().min(1).max(20000).optional(),
        scope: z.string().min(1).max(120).optional(),
        category: z.string().min(1).max(80).optional(),
        memoryType: MemoryTypeSchema.optional(),
        blockKey: z.string().min(1).max(80).nullable().optional(),
        classification: z.enum(['general', 'sensitive', 'restricted']).optional(),
        pinned: z.boolean().optional(),
      })
      .parse(req.body ?? {});
    if (!(await requireWorkspaceRole(pool, human.userId, body.workspaceId, ['owner'], reply, req.id))) return;

    const updated = await updateMemory(pool, { ...body, memoryId, actorId: human.userId, userId: human.userId });
    if (!updated) return reply.code(404).send({ code: 'NOT_FOUND', message: 'Memory not found', requestId: req.id });
    return updated;
  });

  app.delete('/v1/memory/:id', async (req, reply) => {
    const human = await requireHuman(pool, req, reply);
    if (!human) return;
    const memoryId = UuidSchema.parse((req.params as { id: string }).id);
    const workspaceId = UuidSchema.parse(
      (req.query as { workspaceId?: string }).workspaceId ?? '20000000-0000-4000-8000-000000000001',
    );
    if (!(await requireWorkspaceRole(pool, human.userId, workspaceId, ['owner'], reply, req.id))) return;

    const ok = await deleteMemory(pool, workspaceId, memoryId);
    if (!ok) return reply.code(404).send({ code: 'NOT_FOUND', message: 'Memory not found', requestId: req.id });
    await withWorkspaceTransaction(
      pool,
      workspaceId,
      async (client) => {
        await client.query(
          `INSERT INTO outbox_events (workspace_id, event_type, payload)
           VALUES ($1, 'memory.updated', $2::jsonb)`,
          [workspaceId, JSON.stringify({ memoryId, deleted: true })],
        );
      },
      { role: 'glassgate_app' },
    );
    return { deleted: true };
  });

  app.post('/v1/memory/:id/confirm', async (req, reply) => {
    const human = await requireHuman(pool, req, reply);
    if (!human) return;
    const memoryId = UuidSchema.parse((req.params as { id: string }).id);
    const body = z.object({ workspaceId: UuidSchema, decision: z.enum(['confirmed', 'rejected']) }).parse(req.body);
    if (!(await requireWorkspaceRole(pool, human.userId, body.workspaceId, ['owner'], reply, req.id))) return;

    const ok = await confirmMemoryProposal(pool, body.workspaceId, memoryId, body.decision);
    if (!ok) return reply.code(404).send({ code: 'NOT_FOUND', message: 'Memory not found', requestId: req.id });
    await withWorkspaceTransaction(
      pool,
      body.workspaceId,
      async (client) => {
        await client.query(
          `INSERT INTO outbox_events (workspace_id, event_type, payload)
           VALUES ($1, 'memory.updated', $2::jsonb)`,
          [body.workspaceId, JSON.stringify({ memoryId, trustStatus: body.decision })],
        );
      },
      { role: 'glassgate_app' },
    );
    return { id: memoryId, trustStatus: body.decision };
  });

  app.post('/v1/memory/confirm-all', async (req, reply) => {
    const human = await requireHuman(pool, req, reply);
    if (!human) return;
    const body = z
      .object({
        workspaceId: UuidSchema.default('20000000-0000-4000-8000-000000000001'),
        decision: z.enum(['confirmed', 'rejected']).default('confirmed'),
      })
      .parse(req.body ?? {});
    if (!(await requireWorkspaceRole(pool, human.userId, body.workspaceId, ['owner'], reply, req.id))) return;

    const result = await confirmAllMemoryProposals(pool, body.workspaceId, body.decision);
    if (result.updatedCount > 0) {
      await withWorkspaceTransaction(
        pool,
        body.workspaceId,
        async (client) => {
          await client.query(
            `INSERT INTO outbox_events (workspace_id, event_type, payload)
             VALUES ($1, 'memory.updated', $2::jsonb)`,
            [body.workspaceId, JSON.stringify({ updatedCount: result.updatedCount, trustStatus: body.decision })],
          );
        },
        { role: 'glassgate_app' },
      );
    }
    return { updatedCount: result.updatedCount, decision: body.decision };
  });

  app.get('/v1/memory/export', async (req, reply) => {
    const human = await requireHuman(pool, req, reply);
    if (!human) return;
    const q = req.query as {
      workspaceId?: string;
      format?: 'json' | 'markdown' | 'frontmatter_markdown';
      vaultId?: string;
    };
    const workspaceId = UuidSchema.parse(q.workspaceId ?? '20000000-0000-4000-8000-000000000001');
    const vaultId = q.vaultId ? UuidSchema.parse(q.vaultId) : undefined;
    if (!(await requireWorkspaceAccess(pool, human.userId, workspaceId, reply, req.id))) return;

    const format =
      q.format === 'markdown'
        ? 'markdown'
        : q.format === 'frontmatter_markdown'
          ? 'frontmatter_markdown'
          : 'json';
    const data = await exportWorkspaceMemories(pool, workspaceId, format, vaultId, human.userId);
    telemetry.capture('memory_exported', { format });
    if (format === 'markdown' || format === 'frontmatter_markdown') {
      return reply.type('text/markdown; charset=utf-8').send(data);
    }
    return reply.type('application/json; charset=utf-8').send(data);
  });

  // ─── Memory Vaults v2 REST Endpoints (Conflicts, Graph, Briefings, Timeline, Quarantine, Import, Inference) ───

  app.get('/v1/memory/conflicts', async (req, reply) => {
    const human = await requireHuman(pool, req, reply);
    if (!human) return;
    const q = req.query as { workspaceId?: string; vaultId?: string; status?: 'open' | 'all' };
    const workspaceId = UuidSchema.parse(q.workspaceId ?? '20000000-0000-4000-8000-000000000001');
    const vaultId = q.vaultId ? UuidSchema.parse(q.vaultId) : undefined;
    if (!(await requireWorkspaceAccess(pool, human.userId, workspaceId, reply, req.id))) return;

    const conflicts = await listMemoryConflicts(pool, {
      workspaceId,
      vaultId,
      status: q.status === 'all' ? 'all' : 'open',
      userId: human.userId,
    });
    return { conflicts };
  });

  app.post('/v1/memory/conflicts/:id/resolve', async (req, reply) => {
    const human = await requireHuman(pool, req, reply);
    if (!human) return;
    const conflictId = UuidSchema.parse((req.params as { id: string }).id);
    const body = z
      .object({
        workspaceId: UuidSchema.default('20000000-0000-4000-8000-000000000001'),
        resolution: MemoryConflictResolutionSchema,
        mergedTitle: z.string().min(1).max(200).optional(),
        mergedContent: z.string().min(1).max(20000).optional(),
      })
      .parse(req.body ?? {});
    if (!(await requireWorkspaceRole(pool, human.userId, body.workspaceId, ['owner'], reply, req.id))) return;

    const res = await resolveMemoryConflict(pool, {
      workspaceId: body.workspaceId,
      conflictId,
      resolution: body.resolution,
      actorId: human.userId,
      mergedTitle: body.mergedTitle,
      mergedContent: body.mergedContent,
      userId: human.userId,
    });
    if (!res.resolved) {
      return reply.code(404).send({ code: 'NOT_FOUND', message: 'Conflict not found or already resolved', requestId: req.id });
    }
    return res;
  });

  app.get('/v1/memory/graph', async (req, reply) => {
    const human = await requireHuman(pool, req, reply);
    if (!human) return;
    const q = req.query as {
      workspaceId?: string;
      vaultId?: string;
      action?: 'neighbors' | 'path' | 'subgraph' | 'overview';
      entity?: string;
      targetEntity?: string;
      relationType?: string;
      maxHops?: string;
      includeHistorical?: string;
    };
    const workspaceId = UuidSchema.parse(q.workspaceId ?? '20000000-0000-4000-8000-000000000001');
    const vaultId = q.vaultId ? UuidSchema.parse(q.vaultId) : undefined;
    if (!(await requireWorkspaceAccess(pool, human.userId, workspaceId, reply, req.id))) return;

    const action =
      q.action === 'neighbors' || q.action === 'path' || q.action === 'subgraph' ? q.action : 'overview';
    const graph = await queryMemoryGraph(pool, {
      workspaceId,
      vaultId,
      action,
      entity: q.entity,
      targetEntity: q.targetEntity,
      relationType: q.relationType,
      maxHops: q.maxHops ? Number(q.maxHops) : 2,
      includeHistorical: q.includeHistorical === 'true',
      userId: human.userId,
    });
    return graph;
  });

  app.post('/v1/memory/entities/:id/merge', async (req, reply) => {
    const human = await requireHuman(pool, req, reply);
    if (!human) return;
    const sourceEntityId = UuidSchema.parse((req.params as { id: string }).id);
    const body = z
      .object({
        workspaceId: UuidSchema.default('20000000-0000-4000-8000-000000000001'),
        targetEntityId: UuidSchema,
      })
      .parse(req.body ?? {});
    if (!(await requireWorkspaceRole(pool, human.userId, body.workspaceId, ['owner'], reply, req.id))) return;

    const res = await mergeMemoryEntities(pool, {
      workspaceId: body.workspaceId,
      sourceEntityId,
      targetEntityId: body.targetEntityId,
      userId: human.userId,
    });
    if (!res.merged) {
      return reply.code(400).send({ code: 'MERGE_FAILED', message: 'Entities could not be merged', requestId: req.id });
    }
    return res;
  });

  app.post('/v1/memory/entities/:id/archive', async (req, reply) => {
    const human = await requireHuman(pool, req, reply);
    if (!human) return;
    const entityId = UuidSchema.parse((req.params as { id: string }).id);
    const body = z
      .object({ workspaceId: UuidSchema.default('20000000-0000-4000-8000-000000000001') })
      .parse(req.body ?? {});
    if (!(await requireWorkspaceRole(pool, human.userId, body.workspaceId, ['owner'], reply, req.id))) return;

    const archived = await archiveMemoryEntity(pool, body.workspaceId, entityId, human.userId);
    if (!archived) return reply.code(404).send({ code: 'NOT_FOUND', message: 'Entity not found', requestId: req.id });
    return { archived: true };
  });

  app.get('/v1/memory/briefings', async (req, reply) => {
    const human = await requireHuman(pool, req, reply);
    if (!human) return;
    const q = req.query as { workspaceId?: string; vaultId?: string };
    const workspaceId = UuidSchema.parse(q.workspaceId ?? '20000000-0000-4000-8000-000000000001');
    const vaultId = q.vaultId ? UuidSchema.parse(q.vaultId) : undefined;
    if (!(await requireWorkspaceAccess(pool, human.userId, workspaceId, reply, req.id))) return;

    const briefings = await listVaultBriefings(pool, { workspaceId, vaultId, userId: human.userId });
    return { briefings };
  });

  app.post('/v1/memory/briefings/refresh', async (req, reply) => {
    const human = await requireHuman(pool, req, reply);
    if (!human) return;
    const body = z
      .object({
        workspaceId: UuidSchema.default('20000000-0000-4000-8000-000000000001'),
        vaultId: UuidSchema,
      })
      .parse(req.body ?? {});
    if (!(await requireWorkspaceRole(pool, human.userId, body.workspaceId, ['owner'], reply, req.id))) return;

    const briefing = await compileVaultBriefing(pool, {
      workspaceId: body.workspaceId,
      vaultId: body.vaultId,
      userId: human.userId,
    });
    if (!briefing) return reply.code(404).send({ code: 'NOT_FOUND', message: 'Vault not found', requestId: req.id });
    return { briefing };
  });

  app.get('/v1/memory/timeline', async (req, reply) => {
    const human = await requireHuman(pool, req, reply);
    if (!human) return;
    const q = req.query as {
      workspaceId?: string;
      vaultId?: string;
      anchorMemoryId?: string;
      entity?: string;
      from?: string;
      to?: string;
      limit?: string;
    };
    const workspaceId = UuidSchema.parse(q.workspaceId ?? '20000000-0000-4000-8000-000000000001');
    const vaultId = q.vaultId ? UuidSchema.parse(q.vaultId) : undefined;
    const anchorMemoryId = q.anchorMemoryId ? UuidSchema.parse(q.anchorMemoryId) : undefined;
    if (!(await requireWorkspaceAccess(pool, human.userId, workspaceId, reply, req.id))) return;

    const timeline = await getMemoryTimeline(pool, {
      workspaceId,
      vaultId,
      anchorMemoryId,
      entity: q.entity,
      fromIso: q.from,
      toIso: q.to,
      maxClassification: 'restricted',
      limit: q.limit ? Number(q.limit) : 30,
      userId: human.userId,
    });
    return timeline;
  });

  app.get('/v1/memory/chunks/:id', async (req, reply) => {
    const human = await requireHuman(pool, req, reply);
    if (!human) return;
    const chunkId = UuidSchema.parse((req.params as { id: string }).id);
    const workspaceId = UuidSchema.parse(
      (req.query as { workspaceId?: string }).workspaceId ?? '20000000-0000-4000-8000-000000000001',
    );
    if (!(await requireWorkspaceAccess(pool, human.userId, workspaceId, reply, req.id))) return;

    const expanded = await expandSourceChunkOrSummary(pool, { workspaceId, chunkId, userId: human.userId });
    if (!expanded) return reply.code(404).send({ code: 'NOT_FOUND', message: 'Source chunk not found', requestId: req.id });
    return expanded;
  });

  app.post('/v1/memory/:id/feedback', async (req, reply) => {
    const human = await requireHuman(pool, req, reply);
    if (!human) return;
    const memoryId = UuidSchema.parse((req.params as { id: string }).id);
    const body = z
      .object({
        workspaceId: UuidSchema.default('20000000-0000-4000-8000-000000000001'),
        signal: MemoryFeedbackSignalSchema,
        note: z.string().max(300).optional(),
      })
      .parse(req.body ?? {});
    if (!(await requireWorkspaceRole(pool, human.userId, body.workspaceId, ['owner'], reply, req.id))) return;

    const res = await recordMemoryFeedback(pool, {
      workspaceId: body.workspaceId,
      memoryId,
      signal: body.signal,
      note: body.note,
      actorId: human.userId,
      userId: human.userId,
    });
    if (!res.updated) return reply.code(404).send({ code: 'NOT_FOUND', message: 'Memory not found', requestId: req.id });
    return res;
  });

  app.post('/v1/memory/:id/correct', async (req, reply) => {
    const human = await requireHuman(pool, req, reply);
    if (!human) return;
    const targetMemoryId = UuidSchema.parse((req.params as { id: string }).id);
    const body = z
      .object({
        workspaceId: UuidSchema.default('20000000-0000-4000-8000-000000000001'),
        action: z.enum(['supersede', 'mark_stale', 'dispute']).default('supersede'),
        replacementTitle: z.string().min(1).max(200).optional(),
        replacementContent: z.string().min(1).max(20000).optional(),
        reason: z.string().min(2).max(300),
      })
      .parse(req.body ?? {});
    if (!(await requireWorkspaceRole(pool, human.userId, body.workspaceId, ['owner'], reply, req.id))) return;

    const res = await correctMemory(pool, {
      workspaceId: body.workspaceId,
      targetMemoryId,
      action: body.action,
      replacementTitle: body.replacementTitle,
      replacementContent: body.replacementContent,
      reason: body.reason,
      actorId: human.userId,
      sourceOrigin: 'user',
      autoConfirm: true,
      userId: human.userId,
    });
    if (!res.ok) return reply.code(404).send({ code: res.error, message: 'Memory not found', requestId: req.id });
    return res;
  });

  app.post('/v1/memory/quarantine', async (req, reply) => {
    const human = await requireHuman(pool, req, reply);
    if (!human) return;
    const body = z
      .object({
        workspaceId: UuidSchema.default('20000000-0000-4000-8000-000000000001'),
        agentId: z.string().min(1).max(160).optional(),
        sessionId: z.string().min(1).max(160).optional(),
        sinceIso: IsoTimestampSchema.optional(),
        reason: z.string().min(3).max(300).default('Owner initiated agent poisoning quarantine'),
      })
      .parse(req.body ?? {});
    if (!body.agentId && !body.sessionId) {
      return reply.code(400).send({
        code: 'QUARANTINE_FILTER_REQUIRED',
        message: 'Provide agentId or sessionId to quarantine.',
        requestId: req.id,
      });
    }
    if (!(await requireWorkspaceRole(pool, human.userId, body.workspaceId, ['owner'], reply, req.id))) return;

    const res = await quarantineMemoriesByProvenance(pool, { ...body, userId: human.userId });
    return res;
  });

  app.post('/v1/memory/import', async (req, reply) => {
    const human = await requireHuman(pool, req, reply);
    if (!human) return;
    const body = z
      .object({
        workspaceId: UuidSchema.default('20000000-0000-4000-8000-000000000001'),
        vaultId: UuidSchema.optional(),
        format: z.enum(['auto', 'mem0_json', 'chatgpt_claude', 'obsidian_markdown', 'markdown']).default('auto'),
        payload: z.string().min(1).max(200_000),
        filename: z.string().max(200).optional(),
        scope: z.string().min(1).max(120).optional(),
        classification: z.enum(['general', 'sensitive', 'restricted']).default('general'),
      })
      .parse(req.body ?? {});
    if (!(await requireWorkspaceRole(pool, human.userId, body.workspaceId, ['owner'], reply, req.id))) return;

    const result = await importUniversalMemories(pool, {
      ...body,
      actorId: human.userId,
      userId: human.userId,
    });
    return reply.code(201).send(result);
  });

  app.get('/v1/memory/inference/status', async (req, reply) => {
    const human = await requireHuman(pool, req, reply);
    if (!human) return;
    const workspaceId = UuidSchema.parse(
      (req.query as { workspaceId?: string }).workspaceId ?? '20000000-0000-4000-8000-000000000001',
    );
    if (!(await requireWorkspaceAccess(pool, human.userId, workspaceId, reply, req.id))) return;

    const health = await probeMemoryInferenceHealth();
    const counts = await withWorkspaceTransaction(
      pool,
      workspaceId,
      async (client) => {
        const res = await client.query<{ total_confirmed: number; embedded_count: number; graph_entities: number; graph_relations: number }>(
          `SELECT
             (SELECT count(*)::int FROM memories WHERE workspace_id = $1 AND deleted_at IS NULL AND quarantined_at IS NULL AND trust_status = 'confirmed') AS total_confirmed,
             (SELECT count(*)::int FROM memory_embeddings WHERE workspace_id = $1) AS embedded_count,
             (SELECT count(*)::int FROM memory_entities WHERE workspace_id = $1 AND archived_at IS NULL AND merged_into_id IS NULL) AS graph_entities,
             (SELECT count(*)::int FROM memory_relations WHERE workspace_id = $1 AND trust_status = 'confirmed' AND quarantined_at IS NULL AND valid_until IS NULL) AS graph_relations`,
          [workspaceId],
        );
        return res.rows[0] ?? { total_confirmed: 0, embedded_count: 0, graph_entities: 0, graph_relations: 0 };
      },
      { role: 'glassgate_app', userId: human.userId },
    );
    return { health, stats: counts };
  });

  app.post('/v1/memory/embeddings/reindex', async (req, reply) => {
    const human = await requireHuman(pool, req, reply);
    if (!human) return;
    const body = z
      .object({
        workspaceId: UuidSchema.default('20000000-0000-4000-8000-000000000001'),
        batchSize: z.number().int().min(1).max(64).default(32),
      })
      .parse(req.body ?? {});
    if (!(await requireWorkspaceRole(pool, human.userId, body.workspaceId, ['owner'], reply, req.id))) return;

    const result = await backfillMissingEmbeddingsBatch(pool, body.workspaceId, body.batchSize);
    return result;
  });

  // Skills
  app.get('/v1/skills', async (req, reply) => {
    const human = await requireHuman(pool, req, reply);
    if (!human) return;
    const workspaceId = UuidSchema.parse((req.query as { workspaceId?: string }).workspaceId ?? '20000000-0000-4000-8000-000000000001');
    if (!(await requireWorkspaceAccess(pool, human.userId, workspaceId, reply, req.id))) return;

    const skills = await withWorkspaceTransaction(pool, workspaceId, async (client) => {
      const res = await client.query(
        `SELECT s.id, s.slug, s.name, s.description, s.current_version_hash, s.assigned_agent_ids, sv.skill_markdown, s.updated_at
         FROM skills s
         JOIN skill_versions sv ON sv.skill_id = s.id AND sv.version_hash = s.current_version_hash
         WHERE s.workspace_id = $1 ORDER BY s.updated_at DESC`,
        [workspaceId],
      );
      return res.rows;
    }, { role: 'glassgate_app' });
    return { skills };
  });

  app.post('/v1/skills', async (req, reply) => {
    const human = await requireHuman(pool, req, reply);
    if (!human) return;
    const input = CreateSkillSchema.parse(req.body);
    if (!(await requireWorkspaceRole(pool, human.userId, input.workspaceId, ['owner'], reply, req.id))) return;

    try {
      const created = await upsertSkill(pool, input);
      telemetry.capture('skill_upserted', {});
      return reply.code(201).send(created);
    } catch (err) {
      if (err instanceof SkillValidationError) {
        return reply.code(400).send({ code: 'INVALID_SKILL_ASSET', message: err.message, requestId: req.id });
      }
      throw err;
    }
  });

  // Security State & Lockdown
  app.get('/v1/security/state', async (req, reply) => {
    const human = await requireHuman(pool, req, reply);
    if (!human) return;
    const state = await getSecurityState(pool);
    return {
      ...state,
      instanceId: config.instanceId,
      instanceLockdownAvailable: !config.hostedMode && human.role === 'owner',
      instanceRestoreAvailable: human.role === 'owner',
    };
  });

  app.post('/v1/security/lockdown', async (req, reply) => {
    const human = await requireHuman(pool, req, reply);
    if (!human) return;
    if (config.hostedMode) {
      return reply.code(403).send({
        code: 'INSTANCE_LOCKDOWN_SELF_HOSTED_ONLY',
        message:
          'Instance-wide lockdown is only available on self-hosted deployments. Use account lockdown (POST /v1/workspaces/:id/lockdown) to pause AI access.',
        requestId: req.id,
      });
    }
    if (human.role !== 'owner') {
      return reply.code(403).send({
        code: 'FORBIDDEN',
        message: 'Only the instance owner can trigger global lockdown.',
        requestId: req.id,
      });
    }
    const body = LockdownRequestSchema.parse(req.body ?? {});
    const state = await triggerGlobalLockdown(pool, human.userId, body.reason ?? 'Owner triggered emergency lockdown');
    telemetry.capture('security_lockdown_triggered', { locked_down: true });
    return state;
  });

  app.post('/v1/security/restore', async (req, reply) => {
    const human = await requireHuman(pool, req, reply);
    if (!human) return;
    if (human.role !== 'owner') {
      return reply.code(403).send({
        code: 'FORBIDDEN',
        message: 'Only the instance owner can restore from global lockdown.',
        requestId: req.id,
      });
    }
    let verifiedByDeviceProof = false;
    const rawBody = (req.body ?? {}) as {
      deviceProof?: { deviceId?: string; signatureBase64?: string; challenge?: string };
    };
    if (!human.stepUpVerified && rawBody.deviceProof?.deviceId && rawBody.deviceProof?.signatureBase64) {
      const parsedDeviceId = UuidSchema.safeParse(rawBody.deviceProof.deviceId);
      if (parsedDeviceId.success) {
        const devRes = await pool.query<{
          public_key_pem: string;
          algorithm: 'ecdsa-p256-sha256' | 'ed25519';
          purpose: 'approval';
          approval_public_key_pem: string | null;
          approval_key_algorithm: 'ecdsa-p256-sha256' | 'webauthn-es256' | null;
          status: string;
          revoked_at: Date | null;
        }>(
          `SELECT public_key_pem, algorithm, purpose,
                  approval_public_key_pem, approval_key_algorithm,
                  status, revoked_at
           FROM user_devices
           WHERE id = $1 AND user_id = $2`,
          [parsedDeviceId.data, human.userId],
        );
        const dev = devRes.rows[0];
        if (dev && dev.status === 'active' && !dev.revoked_at) {
          const sec = await getSecurityState(pool);
          const expectedChallenge = `glassgate:restore:${config.instanceId}:${sec.securityEpoch}`;
          const { verifyApprovalSignature } = await import('@glassgate/auth');
          // Prefer enrolled biometric approval key; require explicit approval purpose
          const verifyPem =
            dev.approval_public_key_pem ?? (dev.purpose === 'approval' ? dev.public_key_pem : null);
          const verifyAlg = dev.approval_public_key_pem
            ? (dev.approval_key_algorithm ?? 'ecdsa-p256-sha256')
            : dev.algorithm;
          if (verifyPem) {
            verifiedByDeviceProof = verifyApprovalSignature({
              algorithm: verifyAlg,
              publicKeyPem: verifyPem,
              canonicalChallenge: expectedChallenge,
              signatureBase64: rawBody.deviceProof.signatureBase64,
            });
          }
        }
      }
    }
    if (!human.stepUpVerified && !verifiedByDeviceProof) {
      return reply.code(403).send({
        code: 'STEP_UP_REQUIRED',
        message: 'Fresh passkey step-up verification or signed active device proof required to restore',
        requestId: req.id,
      });
    }
    const state = await restoreFromLockdown(pool, human.userId);
    telemetry.capture('security_lockdown_restored', {
      locked_down: false,
      auth_method: verifiedByDeviceProof ? 'device_proof' : 'passkey',
    });
    return state;
  });

  // Account-Level First-Class Devices & Per-Space Bindings
  app.get('/v1/user-devices', async (req, reply) => {
    const human = await requireHuman(pool, req, reply);
    if (!human) return;
    const devices = await listUserDevicesForHuman(pool, human.userId);
    return { devices };
  });

  app.patch('/v1/user-devices/:id', async (req, reply) => {
    const human = await requireHuman(pool, req, reply);
    if (!human) return;
    const userDeviceId = UuidSchema.parse((req.params as { id: string }).id);
    const body = UpdateUserDeviceSchema.parse(req.body ?? {});

    const devRes = await pool.query<UserDeviceRow>(
      `SELECT id, user_id, name, platform, status, capabilities, assign_mode,
              public_key_pem, algorithm, purpose, fingerprint,
              approval_public_key_pem, approval_key_algorithm, approval_key_fingerprint,
              apns_token_enc, apns_environment
       FROM user_devices WHERE id = $1 AND user_id = $2`,
      [userDeviceId, human.userId],
    );
    const cur = devRes.rows[0];
    if (!cur) {
      return reply.code(404).send({ code: 'NOT_FOUND', message: 'Device not found', requestId: req.id });
    }
    if (cur.status !== 'active') {
      return reply.code(409).send({ code: 'DEVICE_REVOKED', message: 'Device is revoked', requestId: req.id });
    }

    const nextName = body.name ?? cur.name;
    const nextAssignMode = body.assignMode ?? cur.assign_mode;
    await pool.query(
      'UPDATE user_devices SET name = $2, assign_mode = $3 WHERE id = $1 AND user_id = $4',
      [userDeviceId, nextName, nextAssignMode, human.userId],
    );

    const wsRows = await pool.query<{ workspace_id: string }>(
      'SELECT workspace_id FROM workspace_members WHERE user_id = $1',
      [human.userId],
    );

    if (nextAssignMode === 'all_spaces') {
      for (const w of wsRows.rows) {
        await bindUserDeviceToWorkspace(pool, {
          userDeviceId,
          workspaceId: w.workspace_id,
          userId: human.userId,
          name: nextName,
          platform: cur.platform,
          capabilities: Array.isArray(cur.capabilities) ? cur.capabilities : [],
          purpose: cur.purpose,
          algorithm: cur.algorithm,
          publicKeyPem: cur.public_key_pem,
          fingerprint: cur.fingerprint,
          approvalPublicKeyPem: cur.approval_public_key_pem,
          approvalKeyAlgorithm: cur.approval_key_algorithm,
          approvalKeyFingerprint: cur.approval_key_fingerprint,
          apnsTokenEnc: cur.apns_token_enc,
          apnsEnvironment: cur.apns_environment,
        });
      }
    } else if (body.name) {
      for (const w of wsRows.rows) {
        await withWorkspaceTransaction(
          pool,
          w.workspace_id,
          async (client) => {
            await client.query(
              `UPDATE devices d
               SET name = $2
               FROM device_workspace_bindings dwb
               WHERE dwb.workspace_id = $1 AND dwb.user_device_id = $3 AND dwb.enabled = true
                 AND d.id = dwb.device_id AND d.workspace_id = dwb.workspace_id`,
              [w.workspace_id, nextName, userDeviceId],
            );
          },
          { role: 'glassgate_app' },
        ).catch(() => {});
      }
    }

    const devices = await listUserDevicesForHuman(pool, human.userId);
    return { device: devices.find((d) => d.id === userDeviceId) ?? null };
  });

  app.put('/v1/user-devices/:id/bindings/:workspaceId', async (req, reply) => {
    const human = await requireHuman(pool, req, reply);
    if (!human) return;
    const params = req.params as { id: string; workspaceId: string };
    const userDeviceId = UuidSchema.parse(params.id);
    const workspaceId = UuidSchema.parse(params.workspaceId);
    if (!(await requireWorkspaceAccess(pool, human.userId, workspaceId, reply, req.id))) return;

    const devRes = await pool.query<UserDeviceRow>(
      `SELECT id, user_id, name, platform, status, capabilities, assign_mode,
              public_key_pem, algorithm, purpose, fingerprint,
              approval_public_key_pem, approval_key_algorithm, approval_key_fingerprint,
              apns_token_enc, apns_environment
       FROM user_devices WHERE id = $1 AND user_id = $2`,
      [userDeviceId, human.userId],
    );
    const ud = devRes.rows[0];
    if (!ud) {
      return reply.code(404).send({ code: 'NOT_FOUND', message: 'Device not found', requestId: req.id });
    }
    if (ud.status !== 'active') {
      return reply.code(409).send({ code: 'DEVICE_REVOKED', message: 'Device is revoked', requestId: req.id });
    }

    const bound = await bindUserDeviceToWorkspace(pool, {
      userDeviceId,
      workspaceId,
      userId: human.userId,
      name: ud.name,
      platform: ud.platform,
      capabilities: Array.isArray(ud.capabilities) ? ud.capabilities : [],
      purpose: ud.purpose,
      algorithm: ud.algorithm,
      publicKeyPem: ud.public_key_pem,
      fingerprint: ud.fingerprint,
      approvalPublicKeyPem: ud.approval_public_key_pem,
      approvalKeyAlgorithm: ud.approval_key_algorithm,
      approvalKeyFingerprint: ud.approval_key_fingerprint,
      apnsTokenEnc: ud.apns_token_enc,
      apnsEnvironment: ud.apns_environment,
    });
    return { bound: true, workspaceId, userDeviceId, ...bound };
  });

  // Enroll or rotate a Touch ID / Secure Enclave P-256 approval key on an active user device (e.g. macOS)
  app.post('/v1/user-devices/:id/approval-key', async (req, reply) => {
    const human = await requireHuman(pool, req, reply);
    if (!human) return;
    const userDeviceId = UuidSchema.parse((req.params as { id: string }).id);
    const body = EnrollApprovalKeySchema.parse(req.body ?? {});

    const devRes = await pool.query<UserDeviceRow>(
      `SELECT id, user_id, name, platform, status, capabilities, assign_mode,
              public_key_pem, algorithm, purpose, fingerprint,
              approval_public_key_pem, approval_key_algorithm, approval_key_fingerprint
       FROM user_devices WHERE id = $1 AND user_id = $2`,
      [userDeviceId, human.userId],
    );
    const ud = devRes.rows[0];
    if (!ud) {
      return reply.code(404).send({ code: 'NOT_FOUND', message: 'Device not found', requestId: req.id });
    }
    if (ud.status !== 'active') {
      return reply.code(409).send({ code: 'DEVICE_REVOKED', message: 'Device is revoked', requestId: req.id });
    }

    const expectedChallenge = `glassgate:approval-key:v1:${userDeviceId}`;
    if (body.challenge && body.challenge !== expectedChallenge) {
      return reply.code(400).send({
        code: 'INVALID_CHALLENGE',
        message: 'Approval key possession challenge mismatch',
        requestId: req.id,
      });
    }

    const { verifyApprovalSignature } = await import('@glassgate/auth');
    const verified = verifyApprovalSignature({
      algorithm: body.algorithm,
      publicKeyPem: body.publicKeyPem,
      canonicalChallenge: expectedChallenge,
      signatureBase64: body.possessionSignatureBase64,
    });
    if (!verified) {
      return reply.code(403).send({
        code: 'POSSESSION_PROOF_FAILED',
        message: 'Approval key possession proof invalid',
        requestId: req.id,
      });
    }

    const fingerprint = publicKeyFingerprint(body.publicKeyPem);
    const isOwnDeviceSession = human.userDeviceId === userDeviceId;
    const isInitialOrIdempotentEnrollment =
      !ud.approval_public_key_pem || ud.approval_key_fingerprint === fingerprint;
    if (!human.stepUpVerified && !(isOwnDeviceSession && isInitialOrIdempotentEnrollment)) {
      return reply.code(403).send({
        code: 'STEP_UP_REQUIRED',
        message: 'Fresh passkey or Google step-up verification is required to enroll or rotate a device approval key.',
        requestId: req.id,
      });
    }

    const existingCaps = Array.isArray(ud.capabilities) ? ud.capabilities : [];
    const mergedCaps = Array.from(new Set([...existingCaps, ...body.capabilities]));

    await pool.query(
      `UPDATE user_devices
       SET approval_public_key_pem = $2,
           approval_key_algorithm = $3,
           approval_key_fingerprint = $4,
           capabilities = $5::jsonb,
           last_seen_at = now()
       WHERE id = $1 AND user_id = $6`,
      [userDeviceId, body.publicKeyPem, body.algorithm, fingerprint, JSON.stringify(mergedCaps), human.userId],
    );

    const wsRows = await pool.query<{ workspace_id: string }>(
      'SELECT workspace_id FROM workspace_members WHERE user_id = $1',
      [human.userId],
    );

    let syncedWorkspaces = 0;
    for (const w of wsRows.rows) {
      const synced = await withWorkspaceTransaction(
        pool,
        w.workspace_id,
        async (client) => {
          const bindRes = await client.query<{ device_id: string }>(
            `SELECT device_id FROM device_workspace_bindings
             WHERE workspace_id = $1 AND user_device_id = $2 AND enabled = true`,
            [w.workspace_id, userDeviceId],
          );
          const deviceId = bindRes.rows[0]?.device_id;
          if (!deviceId) return false;

          await client.query(
            `UPDATE devices SET capabilities = $2::jsonb, last_seen_at = now()
             WHERE id = $1 AND workspace_id = $3`,
            [deviceId, JSON.stringify(mergedCaps), w.workspace_id],
          );
          await client.query(
            `UPDATE device_keys
             SET revoked_at = now()
             WHERE workspace_id = $1 AND device_id = $2 AND purpose = 'approval' AND fingerprint <> $3 AND revoked_at IS NULL`,
            [w.workspace_id, deviceId, fingerprint],
          );
          const existingKey = await client.query<{ id: string }>(
            `SELECT id FROM device_keys
             WHERE workspace_id = $1 AND device_id = $2 AND purpose = 'approval' AND fingerprint = $3
             LIMIT 1`,
            [w.workspace_id, deviceId, fingerprint],
          );
          if (existingKey.rows[0]) {
            await client.query('UPDATE device_keys SET revoked_at = NULL WHERE id = $1', [existingKey.rows[0].id]);
          } else {
            await client.query(
              `INSERT INTO device_keys (workspace_id, device_id, purpose, algorithm, public_key_pem, fingerprint, enrolled_by)
               VALUES ($1,$2,'approval',$3,$4,$5,$6)`,
              [w.workspace_id, deviceId, body.algorithm, body.publicKeyPem, fingerprint, human.userId],
            );
          }
          return true;
        },
        { role: 'glassgate_app' },
      ).catch(() => false);
      if (synced) syncedWorkspaces += 1;
    }

    return reply.code(201).send({
      userDeviceId,
      fingerprint,
      algorithm: body.algorithm,
      capabilities: mergedCaps,
      syncedWorkspaces,
    });
  });

  app.delete('/v1/user-devices/:id/bindings/:workspaceId', async (req, reply) => {
    const human = await requireHuman(pool, req, reply);
    if (!human) return;
    const params = req.params as { id: string; workspaceId: string };
    const userDeviceId = UuidSchema.parse(params.id);
    const workspaceId = UuidSchema.parse(params.workspaceId);
    if (!(await requireWorkspaceAccess(pool, human.userId, workspaceId, reply, req.id))) return;

    const devRes = await pool.query<{ id: string; assign_mode: string }>(
      'SELECT id, assign_mode FROM user_devices WHERE id = $1 AND user_id = $2',
      [userDeviceId, human.userId],
    );
    if (!devRes.rows[0]) {
      return reply.code(404).send({ code: 'NOT_FOUND', message: 'Device not found', requestId: req.id });
    }
    if (devRes.rows[0].assign_mode === 'all_spaces') {
      await pool.query("UPDATE user_devices SET assign_mode = 'selected' WHERE id = $1 AND user_id = $2", [
        userDeviceId,
        human.userId,
      ]);
    }
    await unbindUserDeviceFromWorkspace(pool, { userDeviceId, workspaceId });
    return { removed: true, workspaceId, userDeviceId };
  });

  app.post('/v1/user-devices/:id/revoke', async (req, reply) => {
    const human = await requireHuman(pool, req, reply);
    if (!human) return;
    const userDeviceId = UuidSchema.parse((req.params as { id: string }).id);

    const upd = await pool.query<{ id: string }>(
      "UPDATE user_devices SET status = 'revoked', revoked_at = now(), apns_token_enc = NULL WHERE id = $1 AND user_id = $2 RETURNING id",
      [userDeviceId, human.userId],
    );
    if (!upd.rows[0]) {
      return reply.code(404).send({ code: 'NOT_FOUND', message: 'Device not found', requestId: req.id });
    }

    // Immediately revoke every human session bound to this device
    await pool.query(
      'UPDATE human_sessions SET revoked_at = now() WHERE user_device_id = $1 AND revoked_at IS NULL',
      [userDeviceId],
    );

    const wsRows = await pool.query<{ workspace_id: string }>(
      'SELECT workspace_id FROM workspace_members WHERE user_id = $1',
      [human.userId],
    );
    for (const w of wsRows.rows) {
      await unbindUserDeviceFromWorkspace(pool, { userDeviceId, workspaceId: w.workspace_id }).catch(() => {});
    }
    return { deviceId: userDeviceId, status: 'revoked' };
  });

  // Devices & Pairing (Workspace-scoped & Account-level compatible)
  app.get('/v1/devices', async (req, reply) => {
    const human = await requireHuman(pool, req, reply);
    if (!human) return;
    const workspaceId = UuidSchema.parse((req.query as { workspaceId?: string }).workspaceId ?? '20000000-0000-4000-8000-000000000001');
    if (!(await requireWorkspaceAccess(pool, human.userId, workspaceId, reply, req.id))) return;

    const devices = await withWorkspaceTransaction(pool, workspaceId, async (client) => {
      const res = await client.query(
        `SELECT d.id, d.name, d.platform, d.status, d.capabilities, d.last_seen_at, d.revoked_at,
                dk.fingerprint, dk.purpose, dk.algorithm,
                dwb.user_device_id,
                (ps.id IS NOT NULL) AS has_push
         FROM devices d
         LEFT JOIN device_keys dk ON dk.device_id = d.id AND dk.workspace_id = d.workspace_id AND dk.revoked_at IS NULL
         LEFT JOIN device_workspace_bindings dwb ON dwb.device_id = d.id AND dwb.workspace_id = d.workspace_id
         LEFT JOIN push_subscriptions ps ON ps.device_id = d.id AND ps.workspace_id = d.workspace_id
         WHERE d.workspace_id = $1
         ORDER BY d.created_at DESC`,
        [workspaceId],
      );
      return res.rows;
    }, { role: 'glassgate_app' });
    return { devices };
  });

  app.post('/v1/devices/pairing-challenge', async (req, reply) => {
    const human = await requireHuman(pool, req, reply);
    if (!human) return;
    if (human.authMethod === 'device_enroll' || human.authMethod === 'recovery') {
      return reply.code(403).send({
        code: 'STEP_UP_REQUIRED',
        message: 'Interactive passkey or Google session required to pair a new approval device.',
        requestId: req.id,
      });
    }
    const body = PairDeviceRequestSchema.parse(req.body);

    const isAccountScope =
      body.scope === 'account' ||
      (!body.workspaceId && body.scope !== 'workspace') ||
      Boolean(body.workspaceIds && body.workspaceIds.length > 0) ||
      body.assignMode === 'all_spaces';

    const pairingToken = generateOpaqueToken('gg_pair', 24);
    const expiresAt = new Date(Date.now() + 300_000).toISOString();
    let responseWorkspaceId: string | null = body.workspaceId ?? null;
    let resolvedAssignMode: 'all_spaces' | 'selected' = body.assignMode ?? (isAccountScope ? 'all_spaces' : 'selected');

    if (isAccountScope) {
      const targetIds = body.workspaceIds ?? (body.workspaceId ? [body.workspaceId] : []);
      for (const wsId of targetIds) {
        if (!(await requireWorkspaceAccess(pool, human.userId, wsId, reply, req.id))) return;
      }
      if (!responseWorkspaceId) {
        if (targetIds[0]) {
          responseWorkspaceId = targetIds[0];
        } else {
          const wsRow = await pool.query<{ workspace_id: string }>(
            'SELECT workspace_id FROM workspace_members WHERE user_id = $1 ORDER BY created_at ASC LIMIT 1',
            [human.userId],
          );
          responseWorkspaceId = human.activeWorkspaceId ?? wsRow.rows[0]?.workspace_id ?? null;
        }
      }
      await pool.query(
        `INSERT INTO account_pairing_challenges
           (created_by, challenge_token_hash, device_name, platform, assign_mode, workspace_ids, expires_at)
         VALUES ($1,$2,$3,$4,$5,$6::jsonb,$7)`,
        [
          human.userId,
          hashToken(pairingToken),
          body.deviceName,
          body.platform,
          resolvedAssignMode,
          JSON.stringify(targetIds),
          expiresAt,
        ],
      );
    } else {
      const workspaceId = body.workspaceId ?? '20000000-0000-4000-8000-000000000001';
      if (!(await requireWorkspaceAccess(pool, human.userId, workspaceId, reply, req.id))) return;
      responseWorkspaceId = workspaceId;
      resolvedAssignMode = 'selected';
      await withWorkspaceTransaction(pool, workspaceId, async (client) => {
        await client.query(
          `INSERT INTO pairing_challenges (workspace_id, created_by, challenge_token_hash, device_name, platform, expires_at)
           VALUES ($1,$2,$3,$4,$5,$6)`,
          [workspaceId, human.userId, hashToken(pairingToken), body.deviceName, body.platform, expiresAt],
        );
      }, { role: 'glassgate_app' });
    }

    let resolvedInstanceUrl = config.publicUrl;
    if (body.platform === 'ios') {
      try {
        const parsed = new URL(config.publicUrl);
        if (parsed.hostname === 'localhost' || parsed.hostname === '127.0.0.1') {
          const nets = os.networkInterfaces();
          const preferred = nets.en0 ?? Object.values(nets).flat();
          const lan = preferred?.find((n) => n && n.family === 'IPv4' && !n.internal);
          if (lan?.address) {
            parsed.hostname = lan.address;
            resolvedInstanceUrl = parsed.toString().replace(/\/$/, '');
          }
        }
      } catch {
        // fallback to configured publicUrl
      }
    }

    return reply.code(201).send({
      pairingToken,
      expiresAt,
      instanceUrl: resolvedInstanceUrl,
      webOrigin: config.webOrigin,
      workspaceId: responseWorkspaceId,
      scope: isAccountScope ? 'account' : 'workspace',
      assignMode: resolvedAssignMode,
      tlsSpkiPins: config.tlsSpkiPins,
      pairingUri: buildPairingUri(resolvedInstanceUrl, responseWorkspaceId, pairingToken, config.tlsSpkiPins),
    });
  });

  app.post('/v1/devices/enroll', async (req, reply) => {
    const body = EnrollDeviceSchema.parse(req.body);

    const tokenHash = hashToken(body.pairingToken);
    const wsChRes = await pool.query<{
      id: string;
      workspace_id: string;
      created_by: string;
      device_name: string;
      platform: string;
      expires_at: Date;
      consumed_at: Date | null;
    }>('SELECT * FROM pairing_challenges WHERE challenge_token_hash = $1', [tokenHash]);
    const wsCh = wsChRes.rows[0];

    let accCh: {
      id: string;
      created_by: string;
      device_name: string;
      platform: string;
      assign_mode: 'all_spaces' | 'selected';
      workspace_ids: string[];
      expires_at: Date;
      consumed_at: Date | null;
    } | undefined;
    if (!wsCh) {
      const accRes = await pool.query<{
        id: string;
        created_by: string;
        device_name: string;
        platform: string;
        assign_mode: 'all_spaces' | 'selected';
        workspace_ids: string[];
        expires_at: Date;
        consumed_at: Date | null;
      }>('SELECT * FROM account_pairing_challenges WHERE challenge_token_hash = $1', [tokenHash]);
      accCh = accRes.rows[0];
    }

    const ch = wsCh ?? accCh;
    if (!ch || ch.consumed_at || ch.expires_at.getTime() <= Date.now()) {
      return reply.code(400).send({ code: 'INVALID_PAIRING_TOKEN', message: 'Pairing token invalid or expired', requestId: req.id });
    }

    // Verify proof of possession over pairingToken
    const { verifyApprovalSignature } = await import('@glassgate/auth');
    const verified = verifyApprovalSignature({
      algorithm: body.algorithm,
      publicKeyPem: body.publicKeyPem,
      canonicalChallenge: body.pairingToken,
      signatureBase64: body.possessionSignatureBase64,
    });
    if (!verified) {
      return reply.code(403).send({ code: 'POSSESSION_PROOF_FAILED', message: 'Key possession proof invalid', requestId: req.id });
    }

    if (wsCh) {
      const upd = await withWorkspaceTransaction(pool, wsCh.workspace_id, async (client) => {
        return client.query(
          'UPDATE pairing_challenges SET consumed_at = now() WHERE id = $1 AND consumed_at IS NULL',
          [wsCh.id],
        );
      }, { role: 'glassgate_app' });
      if ((upd.rowCount ?? 0) === 0) {
        return reply.code(400).send({ code: 'INVALID_PAIRING_TOKEN', message: 'Pairing challenge already consumed', requestId: req.id });
      }
    } else if (accCh) {
      const upd = await pool.query(
        'UPDATE account_pairing_challenges SET consumed_at = now() WHERE id = $1 AND consumed_at IS NULL',
        [accCh.id],
      );
      if ((upd.rowCount ?? 0) === 0) {
        return reply.code(400).send({ code: 'INVALID_PAIRING_TOKEN', message: 'Pairing challenge already consumed', requestId: req.id });
      }
    }

    const fingerprint = publicKeyFingerprint(body.publicKeyPem);
    const assignMode: 'all_spaces' | 'selected' = accCh ? accCh.assign_mode : 'selected';

    // Determine target workspaces
    const userWorkspacesRes = await pool.query<{ id: string; name: string }>(
      `SELECT w.id, w.name
       FROM workspace_members wm
       JOIN workspaces w ON w.id = wm.workspace_id
       WHERE wm.user_id = $1
       ORDER BY w.created_at ASC`,
      [ch.created_by],
    );
    const memberWsMap = new Map(userWorkspacesRes.rows.map((w) => [w.id, w.name]));

    let targetWorkspaceIds: string[] = [];
    if (wsCh) {
      targetWorkspaceIds = [wsCh.workspace_id];
    } else if (accCh) {
      if (accCh.assign_mode === 'all_spaces') {
        targetWorkspaceIds = userWorkspacesRes.rows.map((w) => w.id);
      } else {
        const requested = Array.isArray(accCh.workspace_ids) ? accCh.workspace_ids : [];
        targetWorkspaceIds = requested.filter((id) => memberWsMap.has(id));
      }
    }

    // Create first-class account-level user_device
    const userDevRes = await pool.query<{ id: string }>(
      `INSERT INTO user_devices (
         user_id, name, platform, capabilities, assign_mode,
         public_key_pem, algorithm, purpose, fingerprint, last_seen_at
       ) VALUES ($1,$2,$3,$4::jsonb,$5,$6,$7,$8,$9,now())
       RETURNING id`,
      [
        ch.created_by,
        ch.device_name,
        ch.platform,
        JSON.stringify(body.capabilities),
        assignMode,
        body.publicKeyPem,
        body.algorithm,
        body.purpose,
        fingerprint,
      ],
    );
    const userDeviceId = userDevRes.rows[0]!.id;

    const assignedWorkspaces: Array<{ workspaceId: string; workspaceName: string; deviceId: string }> = [];
    for (const wsId of targetWorkspaceIds) {
      const bound = await bindUserDeviceToWorkspace(pool, {
        userDeviceId,
        workspaceId: wsId,
        userId: ch.created_by,
        name: ch.device_name,
        platform: ch.platform,
        capabilities: body.capabilities,
        purpose: body.purpose,
        algorithm: body.algorithm,
        publicKeyPem: body.publicKeyPem,
        fingerprint,
      });
      assignedWorkspaces.push({
        workspaceId: wsId,
        workspaceName: memberWsMap.get(wsId) ?? 'Account',
        deviceId: bound.deviceId,
      });
    }

    // Issue a device-bound human session token (never grants WebAuthn stepUp; revoked immediately with device)
    const sessionToken = generateOpaqueToken('gg_hs', 32);
    await pool.query(
      `INSERT INTO human_sessions (user_id, token_hash, user_device_id, auth_method, step_up_verified_at, expires_at)
       VALUES ($1, $2, $3, 'device_enroll', NULL, $4)`,
      [ch.created_by, hashToken(sessionToken), userDeviceId, new Date(Date.now() + 30 * 86_400_000).toISOString()],
    );

    const primary = assignedWorkspaces[0] ?? null;
    const primaryWorkspaceId = primary?.workspaceId ?? userWorkspacesRes.rows[0]?.id ?? null;
    const primaryWorkspaceName =
      primary?.workspaceName ?? (primaryWorkspaceId ? memberWsMap.get(primaryWorkspaceId) ?? 'Account' : 'Account');

    telemetry.capture('device_enrolled', { platform: ch.platform });

    return reply.code(201).send({
      deviceId: wsCh && primary ? primary.deviceId : userDeviceId,
      userDeviceId,
      workspaceId: primaryWorkspaceId,
      workspaceName: primaryWorkspaceName,
      webOrigin: config.webOrigin,
      assignMode,
      assignedWorkspaces,
      deviceName: ch.device_name,
      platform: ch.platform,
      fingerprint,
      sessionToken,
    });
  });

  app.post('/v1/devices/:id/revoke', async (req, reply) => {
    const human = await requireHuman(pool, req, reply);
    if (!human) return;
    const deviceId = UuidSchema.parse((req.params as { id: string }).id);
    const workspaceId = UuidSchema.parse(((req.body ?? {}) as { workspaceId?: string }).workspaceId ?? '20000000-0000-4000-8000-000000000001');
    if (!(await requireWorkspaceAccess(pool, human.userId, workspaceId, reply, req.id))) return;

    const callerRoleRes = await pool.query<{ role: string }>(
      'SELECT role FROM workspace_members WHERE workspace_id = $1 AND user_id = $2',
      [workspaceId, human.userId],
    );
    const isWorkspaceOwner = callerRoleRes.rows[0]?.role === 'owner';

    const revokeResult = await withWorkspaceTransaction(pool, workspaceId, async (client) => {
      const devOwnerRes = await client.query<{ id: string; user_id: string }>(
        'SELECT id, user_id FROM devices WHERE id = $1 AND workspace_id = $2',
        [deviceId, workspaceId],
      );
      const linkRes = await client.query<{ user_device_id: string; device_id: string }>(
        'SELECT user_device_id, device_id FROM device_workspace_bindings WHERE workspace_id = $1 AND (device_id = $2 OR user_device_id = $2)',
        [workspaceId, deviceId],
      );
      const targetDeviceId = devOwnerRes.rows[0]?.id ?? linkRes.rows[0]?.device_id ?? deviceId;
      let targetOwnerId = devOwnerRes.rows[0]?.user_id ?? null;
      if (!targetOwnerId && linkRes.rows[0]?.device_id) {
        const d2 = await client.query<{ user_id: string }>(
          'SELECT user_id FROM devices WHERE id = $1 AND workspace_id = $2',
          [linkRes.rows[0].device_id, workspaceId],
        );
        targetOwnerId = d2.rows[0]?.user_id ?? null;
      }
      if (!targetOwnerId) {
        return { forbidden: false, notFound: true as const, linkedUserDeviceId: null, targetOwnerId: null };
      }
      if (targetOwnerId !== human.userId && !isWorkspaceOwner) {
        return { forbidden: true as const, notFound: false, linkedUserDeviceId: null, targetOwnerId };
      }

      await client.query(
        "UPDATE devices SET status = 'revoked', revoked_at = now() WHERE id = $1 AND workspace_id = $2",
        [targetDeviceId, workspaceId],
      );
      await client.query(
        'UPDATE device_keys SET revoked_at = now() WHERE device_id = $1 AND workspace_id = $2',
        [targetDeviceId, workspaceId],
      );
      await client.query(
        'DELETE FROM push_subscriptions WHERE device_id = $1 AND workspace_id = $2',
        [targetDeviceId, workspaceId],
      );
      if (linkRes.rows[0]?.user_device_id) {
        await client.query(
          'UPDATE device_workspace_bindings SET enabled = false, updated_at = now() WHERE workspace_id = $1 AND user_device_id = $2',
          [workspaceId, linkRes.rows[0].user_device_id],
        );
      }
      await client.query(
        `INSERT INTO outbox_events (workspace_id, event_type, payload)
         VALUES ($1, 'device.revoked', $2::jsonb)`,
        [workspaceId, JSON.stringify({ deviceId: targetDeviceId })],
      );
      return {
        forbidden: false,
        notFound: false,
        linkedUserDeviceId: linkRes.rows[0]?.user_device_id ?? null,
        targetOwnerId,
      };
    }, { role: 'glassgate_app' });

    if (revokeResult.forbidden) {
      return reply.code(403).send({
        code: 'FORBIDDEN',
        message: 'You may only revoke your own devices unless you are a workspace owner.',
        requestId: req.id,
      });
    }
    if (revokeResult.notFound) {
      return reply.code(404).send({
        code: 'NOT_FOUND',
        message: 'Device not found in workspace',
        requestId: req.id,
      });
    }

    // Only cascade account-level user_device / session revocation for the caller's own device
    const linkedUserDeviceId = revokeResult.linkedUserDeviceId;
    if (linkedUserDeviceId && revokeResult.targetOwnerId === human.userId) {
      await pool.query(
        "UPDATE user_devices SET assign_mode = 'selected' WHERE id = $1 AND user_id = $2 AND assign_mode = 'all_spaces'",
        [linkedUserDeviceId, human.userId],
      );
      const remaining = await pool.query<{ cnt: string }>(
        `SELECT COUNT(*)::text AS cnt
         FROM devices d
         JOIN device_workspace_bindings dwb ON dwb.device_id = d.id AND dwb.workspace_id = d.workspace_id
         WHERE dwb.user_device_id = $1 AND dwb.enabled = true AND d.status = 'active' AND d.revoked_at IS NULL`,
        [linkedUserDeviceId],
      );
      if (Number(remaining.rows[0]?.cnt ?? 0) === 0) {
        await pool.query(
          "UPDATE user_devices SET status = 'revoked', revoked_at = now() WHERE id = $1 AND user_id = $2 AND revoked_at IS NULL",
          [linkedUserDeviceId, human.userId],
        );
        await pool.query(
          'UPDATE human_sessions SET revoked_at = now() WHERE user_device_id = $1 AND user_id = $2 AND revoked_at IS NULL',
          [linkedUserDeviceId, human.userId],
        );
      }
    }
    telemetry.capture('device_revoked', {});
    return { deviceId, status: 'revoked' };
  });

  app.post('/v1/push/register', async (req, reply) => {
    const human = await requireHuman(pool, req, reply);
    if (!human) return;
    const body = RegisterPushSchema.parse(req.body);

    const opaqueHandle = crypto.randomBytes(16).toString('hex');
    const apnsBuf = Buffer.from(body.apnsToken, 'utf8');

    // Check if deviceId is an account-level user_device (or maps to one in workspaceId)
    let matchedUserDeviceId: string | null = null;
    const udDirect = await pool.query<{ id: string; status: string }>(
      'SELECT id, status FROM user_devices WHERE id = $1 AND user_id = $2',
      [body.deviceId, human.userId],
    );
    if (udDirect.rows[0]) {
      if (udDirect.rows[0].status !== 'active') {
        return reply.code(404).send({ code: 'DEVICE_NOT_ACTIVE', message: 'Active device not found', requestId: req.id });
      }
      matchedUserDeviceId = udDirect.rows[0].id;
    } else if (body.workspaceId) {
      if (!(await requireWorkspaceAccess(pool, human.userId, body.workspaceId, reply, req.id))) return;
      const mapped = await withWorkspaceTransaction(
        pool,
        body.workspaceId,
        async (client) => {
          const r = await client.query<{ user_device_id: string }>(
            `SELECT dwb.user_device_id
             FROM device_workspace_bindings dwb
             JOIN devices d ON d.id = dwb.device_id AND d.workspace_id = dwb.workspace_id
             WHERE dwb.workspace_id = $1 AND dwb.device_id = $2 AND dwb.enabled = true AND d.user_id = $3`,
            [body.workspaceId!, body.deviceId, human.userId],
          );
          return r.rows[0]?.user_device_id ?? null;
        },
        { role: 'glassgate_app' },
      );
      if (mapped) {
        const ownedCheck = await pool.query<{ id: string }>(
          "SELECT id FROM user_devices WHERE id = $1 AND user_id = $2 AND status = 'active'",
          [mapped, human.userId],
        );
        matchedUserDeviceId = ownedCheck.rows[0]?.id ?? null;
      }
    }

    if (matchedUserDeviceId) {
      const udFullRes = await pool.query<UserDeviceRow>(
        `SELECT id, user_id, name, platform, status, capabilities, assign_mode,
                public_key_pem, algorithm, purpose, fingerprint
         FROM user_devices WHERE id = $1 AND user_id = $2`,
        [matchedUserDeviceId, human.userId],
      );
      const udFull = udFullRes.rows[0];
      await pool.query(
        'UPDATE user_devices SET apns_token_enc = $2, apns_environment = $3, last_seen_at = now() WHERE id = $1 AND user_id = $4',
        [matchedUserDeviceId, apnsBuf, body.environment, human.userId],
      );
      const wsRows = await pool.query<{ workspace_id: string }>(
        'SELECT workspace_id FROM workspace_members WHERE user_id = $1',
        [human.userId],
      );
      let syncedCount = 0;
      for (const w of wsRows.rows) {
        const synced = await withWorkspaceTransaction(
          pool,
          w.workspace_id,
          async (client) => {
            const bind = await client.query<{ device_id: string; status: string; enabled: boolean }>(
              `SELECT dwb.device_id, d.status, dwb.enabled
               FROM device_workspace_bindings dwb
               JOIN devices d ON d.id = dwb.device_id AND d.workspace_id = dwb.workspace_id
               WHERE dwb.workspace_id = $1 AND dwb.user_device_id = $2`,
              [w.workspace_id, matchedUserDeviceId],
            );
            const row = bind.rows[0];
            if (!row) {
              return 'missing' as const;
            }
            if (!row.enabled || row.status !== 'active') return 'skipped' as const;
            await client.query('DELETE FROM push_subscriptions WHERE workspace_id = $1 AND device_id = $2', [
              w.workspace_id,
              row.device_id,
            ]);
            await client.query(
              `INSERT INTO push_subscriptions (workspace_id, device_id, apns_token_enc, opaque_handle, environment)
               VALUES ($1,$2,$3,$4,$5)`,
              [w.workspace_id, row.device_id, apnsBuf, crypto.randomBytes(16).toString('hex'), body.environment],
            );
            return 'synced' as const;
          },
          { role: 'glassgate_app' },
        ).catch(() => 'skipped' as const);
        if (synced === 'synced') {
          syncedCount += 1;
        } else if (synced === 'missing' && udFull && udFull.assign_mode === 'all_spaces') {
          await bindUserDeviceToWorkspace(pool, {
            userDeviceId: udFull.id,
            workspaceId: w.workspace_id,
            userId: human.userId,
            name: udFull.name,
            platform: udFull.platform,
            capabilities: Array.isArray(udFull.capabilities) ? udFull.capabilities : [],
            purpose: udFull.purpose,
            algorithm: udFull.algorithm,
            publicKeyPem: udFull.public_key_pem,
            fingerprint: udFull.fingerprint,
            apnsTokenEnc: apnsBuf,
            apnsEnvironment: body.environment,
          }).catch(() => {});
          syncedCount += 1;
        }
      }
      return { opaqueHandle, registered: true, syncedSpaces: syncedCount };
    }

    if (!body.workspaceId) {
      return reply.code(404).send({ code: 'DEVICE_NOT_ACTIVE', message: 'Active device not found', requestId: req.id });
    }
    if (!(await requireWorkspaceAccess(pool, human.userId, body.workspaceId, reply, req.id))) return;

    const registered = await withWorkspaceTransaction(pool, body.workspaceId, async (client) => {
      const devRes = await client.query<{ status: string }>(
        'SELECT status FROM devices WHERE id = $1 AND workspace_id = $2 AND user_id = $3',
        [body.deviceId, body.workspaceId, human.userId],
      );
      if (!devRes.rows[0] || devRes.rows[0].status !== 'active') {
        return false;
      }
      await client.query(
        'DELETE FROM push_subscriptions WHERE workspace_id = $1 AND device_id = $2',
        [body.workspaceId, body.deviceId],
      );
      await client.query(
        `INSERT INTO push_subscriptions (workspace_id, device_id, apns_token_enc, opaque_handle, environment)
         VALUES ($1,$2,$3,$4,$5)`,
        [body.workspaceId, body.deviceId, apnsBuf, opaqueHandle, body.environment],
      );
      return true;
    }, { role: 'glassgate_app' });
    if (!registered) {
      return reply.code(404).send({ code: 'DEVICE_NOT_ACTIVE', message: 'Active device not found in workspace', requestId: req.id });
    }
    return { opaqueHandle, registered: true };
  });

  // Diagnostics: Push Status, Test Push Notification & Test Approval Flow
  app.get('/v1/push/status', async (req, reply) => {
    const human = await requireHuman(pool, req, reply);
    if (!human) return;
    const q = req.query as { workspaceId?: string };

    const { resolved: pushCfg } = await readApiPushSettings(pool, config);
    const apnsConfigured = pushCfg.pushConfigured;
    const apnsBundleId = pushCfg.apnsBundleId;
    const apnsSandboxDefault = pushCfg.apnsSandboxDefault;

    let thisDeviceHasPush = false;
    let thisDeviceEnvironment: string | null = null;
    if (human.userDeviceId) {
      const udRes = await pool.query<{ has_push: boolean; apns_environment: string | null }>(
        'SELECT (apns_token_enc IS NOT NULL) AS has_push, apns_environment FROM user_devices WHERE id = $1 AND user_id = $2',
        [human.userDeviceId, human.userId],
      );
      thisDeviceHasPush = Boolean(udRes.rows[0]?.has_push);
      thisDeviceEnvironment = udRes.rows[0]?.apns_environment ?? null;
    }

    const wsRes = await pool.query<{ workspace_id: string }>(
      'SELECT workspace_id FROM workspace_members WHERE user_id = $1 ORDER BY created_at ASC',
      [human.userId],
    );
    const wsIds = q.workspaceId
      ? [UuidSchema.parse(q.workspaceId)].filter((id) => wsRes.rows.some((r) => r.workspace_id === id))
      : wsRes.rows.map((r) => r.workspace_id);

    let pushSubscriptionsCount = 0;
    let lastApnsJob: { status: string; last_error: string | null; updated_at: string } | null = null;

    for (const wsId of wsIds) {
      try {
        const res = await withWorkspaceTransaction(
          pool,
          wsId,
          async (client) => {
            const subRes = await client.query<{ cnt: string }>(
              `SELECT COUNT(*)::text AS cnt
               FROM push_subscriptions ps
               JOIN devices d ON d.id = ps.device_id AND d.workspace_id = ps.workspace_id
               WHERE ps.workspace_id = $1 AND d.status = 'active'`,
              [wsId],
            );
            const jobRes = await client.query<{
              status: string;
              last_error: string | null;
              updated_at: string;
            }>(
              `SELECT status, last_error, updated_at
               FROM jobs
               WHERE workspace_id = $1 AND job_type IN ('apns.notify_test', 'apns.notify_approval', 'apns.notify_memory_suggestion')
               ORDER BY updated_at DESC
               LIMIT 1`,
              [wsId],
            );
            return {
              cnt: Number(subRes.rows[0]?.cnt ?? 0),
              job: jobRes.rows[0] ?? null,
            };
          },
          { role: 'glassgate_app' },
        );
        pushSubscriptionsCount += res.cnt;
        if (
          res.job &&
          (!lastApnsJob ||
            new Date(res.job.updated_at).getTime() > new Date(lastApnsJob.updated_at).getTime())
        ) {
          lastApnsJob = res.job;
        }
      } catch {
        // skip unavailable workspace
      }
    }

    const exposeOperatorDetails = !config.hostedMode || human.role === 'owner';
    return {
      apnsConfigured,
      pushMode: pushCfg.effectiveMode,
      ...(exposeOperatorDetails ? { apnsBundleId, apnsSandboxDefault, relayHost: pushCfg.relayHost } : {}),
      thisDeviceHasPush,
      thisDeviceEnvironment,
      pushSubscriptionsCount,
      ...(exposeOperatorDetails ? { lastApnsJob } : { lastApnsJob: null }),
    };
  });

  app.post('/v1/notifications/test', async (req, reply) => {
    const human = await requireHuman(pool, req, reply);
    if (!human) return;
    const body = z
      .object({
        workspaceId: UuidSchema.default('20000000-0000-4000-8000-000000000001'),
      })
      .parse(req.body ?? {});
    if (!(await requireWorkspaceRole(pool, human.userId, body.workspaceId, ['owner', 'approver'], reply, req.id))) return;

    const { resolved: pushCfg } = await readApiPushSettings(pool, config);
    const apnsConfigured = pushCfg.pushConfigured;

    // Ensure any active user_device bound to this Space with an APNs token has a push_subscriptions row
    await withWorkspaceTransaction(
      pool,
      body.workspaceId,
      async (client) => {
        const missingPush = await client.query<{
          device_id: string;
          apns_token_enc: Buffer;
          apns_environment: string | null;
        }>(
          `SELECT dwb.device_id, ud.apns_token_enc, ud.apns_environment
           FROM device_workspace_bindings dwb
           JOIN devices d ON d.id = dwb.device_id AND d.workspace_id = dwb.workspace_id
           JOIN user_devices ud ON ud.id = dwb.user_device_id
           LEFT JOIN push_subscriptions ps ON ps.device_id = d.id AND ps.workspace_id = d.workspace_id
           WHERE dwb.workspace_id = $1
             AND dwb.enabled = true
             AND d.status = 'active'
             AND ud.status = 'active'
             AND ud.apns_token_enc IS NOT NULL
             AND ps.id IS NULL`,
          [body.workspaceId],
        );
        for (const row of missingPush.rows) {
          await client.query(
            `INSERT INTO push_subscriptions (workspace_id, device_id, apns_token_enc, opaque_handle, environment)
             VALUES ($1,$2,$3,$4,$5)`,
            [
              body.workspaceId,
              row.device_id,
              row.apns_token_enc,
              crypto.randomBytes(16).toString('hex'),
              row.apns_environment ?? 'sandbox',
            ],
          );
        }
      },
      { role: 'glassgate_app' },
    ).catch(() => {});

    const summary = await withWorkspaceTransaction(
      pool,
      body.workspaceId,
      async (client) => {
        const devRes = await client.query<{
          id: string;
          name: string;
          platform: string;
          has_push: boolean;
          environment: string | null;
        }>(
          `SELECT d.id, d.name, d.platform,
                  (ps.id IS NOT NULL) AS has_push,
                  ps.environment
           FROM devices d
           LEFT JOIN push_subscriptions ps ON ps.device_id = d.id AND ps.workspace_id = d.workspace_id
           WHERE d.workspace_id = $1 AND d.status = 'active'
           ORDER BY d.created_at DESC`,
          [body.workspaceId],
        );

        const lastJobRes = await client.query<{
          status: string;
          last_error: string | null;
          updated_at: string;
        }>(
          `SELECT status, last_error, updated_at
           FROM jobs
           WHERE workspace_id = $1 AND job_type IN ('apns.notify_test', 'apns.notify_approval', 'apns.notify_memory_suggestion')
           ORDER BY updated_at DESC
           LIMIT 1`,
          [body.workspaceId],
        );

        const pushSubs = devRes.rows.filter((d) => d.has_push);
        await client.query(
          `INSERT INTO outbox_events (workspace_id, event_type, payload)
           VALUES ($1, 'notification.test', $2::jsonb)`,
          [
            body.workspaceId,
            JSON.stringify({
              requestedBy: human.email,
              devicesCount: devRes.rows.length,
              pushSubscriptionsCount: pushSubs.length,
              timestamp: new Date().toISOString(),
            }),
          ],
        );

        if (pushSubs.length > 0) {
          await client.query(
            `INSERT INTO jobs (workspace_id, job_type, payload)
             VALUES ($1, 'apns.notify_test', $2::jsonb)`,
            [
              body.workspaceId,
              JSON.stringify({ requestedBy: human.displayName || human.email }),
            ],
          );
        }

        return {
          activeDevicesCount: devRes.rows.length,
          pushSubscriptionsCount: pushSubs.length,
          devices: devRes.rows,
          lastApnsJob: lastJobRes.rows[0] ?? null,
        };
      },
      { role: 'glassgate_app' },
    );

    const exposeOperatorDetails = !config.hostedMode || human.role === 'owner';
    return {
      ok: true,
      sseBroadcast: true,
      apnsConfigured,
      pushMode: pushCfg.effectiveMode,
      ...(exposeOperatorDetails ? { relayHost: pushCfg.relayHost } : {}),
      queuedApnsPush: summary.pushSubscriptionsCount > 0,
      ...summary,
      ...(exposeOperatorDetails ? {} : { lastApnsJob: null }),
    };
  });

  app.post('/v1/approvals/test', async (req, reply) => {
    const human = await requireHuman(pool, req, reply);
    if (!human) return;
    const body = z
      .object({
        workspaceId: UuidSchema.default('20000000-0000-4000-8000-000000000001'),
        ttlSeconds: z.number().int().min(30).max(600).default(180),
      })
      .parse(req.body ?? {});
    if (!(await requireWorkspaceRole(pool, human.userId, body.workspaceId, ['owner', 'approver'], reply, req.id))) return;

    const sec = await getSecurityState(pool);
    if (sec.lockedDown) {
      return reply.code(423).send({
        code: 'LOCKDOWN_ACTIVE',
        message: 'Cannot dispatch a test approval while emergency lockdown is active.',
        requestId: req.id,
      });
    }
    const wsStateRes = await pool.query<{ suspended: boolean }>(
      'SELECT suspended FROM workspaces WHERE id = $1',
      [body.workspaceId],
    );
    if (wsStateRes.rows[0]?.suspended) {
      return reply.code(423).send({
        code: 'WORKSPACE_SUSPENDED',
        message: 'Cannot dispatch a test approval while AI access is paused.',
        requestId: req.id,
      });
    }

    const action = 'glassgate.test.approval';
    const resourceSummary = 'Diagnostic test approval from Cockpit';
    const destination = 'glassgate.local';
    const digest = computeOperationDigest({
      workspaceId: body.workspaceId,
      subjectId: human.userId,
      action,
      resource: { kind: 'diagnostic_test', nonce: crypto.randomUUID() },
      destination,
      argumentsHash: '0',
      policyRevision: 1,
    });

    const created = await withWorkspaceTransaction(
      pool,
      body.workspaceId,
      async (client) => {
        const inv = await client.query<{ id: string }>(
          `INSERT INTO invocations (
             workspace_id, action, resource_summary, destination,
             operation_digest, policy_revision, security_epoch, state, agent_reported_reason, result_summary
           ) VALUES ($1,$2,$3,$4,$5,1,$6,'pending',$7,$8::jsonb)
           RETURNING id`,
          [
            body.workspaceId,
            action,
            resourceSummary,
            destination,
            digest,
            sec.securityEpoch,
            'Sent from Settings → Testing to verify push & approval delivery.',
            JSON.stringify({ kind: 'diagnostic_test' }),
          ],
        );
        const invocationId = inv.rows[0]!.id;
        const appRes = await createPendingApproval(client, {
          workspaceId: body.workspaceId,
          invocationId,
          subjectId: human.userId,
          action,
          resourceSummary,
          destination,
          operationDigest: digest,
          policyRevision: 1,
          securityEpoch: sec.securityEpoch,
          trustedFacts: {
            kind: 'diagnostic_test',
            note: 'Harmless test request. Approving or denying verifies end-to-end device & UI sync.',
            requestedBy: human.email,
          },
          agentReportedReason: 'Diagnostic test approval',
          ttlSeconds: body.ttlSeconds,
        });
        return { invocationId, ...appRes };
      },
      { role: 'glassgate_app' },
    );

    return reply.code(201).send(created);
  });
}
