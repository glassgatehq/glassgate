import crypto from 'node:crypto';
import type { FastifyInstance } from 'fastify';
import type { Pool, PoolClient } from 'pg';
import {
  BackupBundlePayloadSchema,
  CloudflareClefModelSchema,
  ExportBackupQuerySchema,
  ImportBackupRequestSchema,
  PolicyRuleSchema,
  canonicalJson,
  getGlassgateBuildInfo,
  type BackupBundle,
  type BackupBundlePayload,
  type BackupFirewallEntry,
  type BackupMemoryEntry,
  type BackupMemoryVaultEntry,
  type BackupProfileEntry,
  type BackupProfileMemoryRouting,
  type BackupSections,
  type BackupSkillEntry,
  type BackupWorkspaceEntry,
  type ImportBackupResponse,
  type ImportBackupWorkspaceResult,
  type MemoryRoutingRule,
  type PolicyRule,
  type WorkspaceProfile,
} from '@glassgate/contracts';
import { withWorkspaceTransaction } from '@glassgate/database';
import { defaultWorkspaceHooks, mergeDefaultSemanticHooks } from '@glassgate/firewall';
import { detectLikelySecretWarning, ensureDefaultMemoryVaultInTx, extractEntities } from '@glassgate/memory';
import {
  analyzePolicyDiff,
  analyzeProfileChange,
  proveWithinBoundary,
  rulesForWorkspaceCeiling,
  type WorkspaceSafetyCeiling,
} from '@glassgate/policy';
import { SkillValidationError, computeSkillVersionHash, validateSkillAssetPath } from '@glassgate/skills';
import { createNoopTelemetryClient, type TelemetryClient } from '@glassgate/telemetry';
import { requireHuman, requireWorkspaceRole } from '../auth-middleware.js';
import type { ApiConfig } from '../config.js';
import { assertSafeWebhookUrlSyntax } from '../firewall-service.js';
import {
  ensureStarterProfiles,
  rulesForWorkspaceProfile,
  type PermissionProfileRow,
} from '../profile-helpers.js';

function computeBackupChecksum(payload: BackupBundlePayload): string {
  return crypto.createHash('sha256').update(canonicalJson(payload)).digest('hex');
}

function parseOptionalBoolFlag(raw: 'true' | 'false' | undefined, fallback: boolean): boolean {
  if (raw === 'true') return true;
  if (raw === 'false') return false;
  return fallback;
}

function serializeProfileMemoryRouting(
  routing: MemoryRoutingRule | null | undefined,
  vaultIdToSlug: Map<string, string>,
): BackupProfileMemoryRouting | null | undefined {
  if (routing === undefined) return undefined;
  if (routing === null) return null;
  const vaults = (routing.vaults ?? [])
    .map((v) => {
      const slug = vaultIdToSlug.get(v.vaultId);
      if (!slug) return null;
      return { vaultSlug: slug, access: v.access };
    })
    .filter((v): v is { vaultSlug: string; access: 'read' | 'propose' | 'write' } => v !== null);

  return {
    mode: routing.mode ?? 'all',
    vaults,
    defaultWriteVaultSlug: routing.defaultWriteVaultId
      ? (vaultIdToSlug.get(routing.defaultWriteVaultId) ?? null)
      : null,
  };
}

function resolveProfileMemoryRouting(
  routing: BackupProfileMemoryRouting | null | undefined,
  vaultSlugToId: Map<string, string>,
): MemoryRoutingRule | null | undefined {
  if (routing === undefined) return undefined;
  if (routing === null) return null;
  const vaults = routing.vaults
    .map((v) => {
      const vaultId = vaultSlugToId.get(v.vaultSlug);
      if (!vaultId) return null;
      return { vaultId, access: v.access };
    })
    .filter((v): v is { vaultId: string; access: 'read' | 'propose' | 'write' } => v !== null);

  const defaultWriteVaultId = routing.defaultWriteVaultSlug
    ? (vaultSlugToId.get(routing.defaultWriteVaultSlug) ?? null)
    : null;

  return {
    mode: routing.mode,
    vaults,
    defaultWriteVaultId,
  };
}

function mergePolicyRulesById(existing: PolicyRule[], incoming: PolicyRule[]): PolicyRule[] {
  const byId = new Map<string, PolicyRule>();
  const order: string[] = [];
  for (const r of existing) {
    byId.set(r.id, r);
    order.push(r.id);
  }
  for (const r of incoming) {
    if (!byId.has(r.id)) {
      order.push(r.id);
    }
    byId.set(r.id, r);
  }
  return order.map((id) => byId.get(id)!);
}

function mapRiskSeverity(severity: 'high' | 'medium' | 'info'): 'high' | 'warning' | 'info' {
  if (severity === 'medium') return 'warning';
  return severity;
}

class BackupHttpError extends Error {
  readonly statusCode: number;
  readonly code: string;
  readonly counterexample?: unknown;

  constructor(statusCode: number, code: string, message: string, counterexample?: unknown) {
    super(message);
    this.statusCode = statusCode;
    this.code = code;
    this.counterexample = counterexample;
  }
}

async function allocateUniqueWorkspaceSlug(pool: Pool, preferredSlug: string): Promise<string> {
  const base = preferredSlug.toLowerCase().replace(/[^a-z0-9-]+/g, '-').replace(/^-+|-+$/g, '') || 'space';
  for (let i = 0; i < 20; i += 1) {
    const candidate = i === 0 ? base : `${base}-${i + 1}`;
    const exists = await pool.query<{ id: string }>('SELECT id FROM workspaces WHERE slug = $1', [candidate]);
    if (!exists.rows[0]) return candidate;
  }
  return `${base}-${crypto.randomBytes(3).toString('hex')}`;
}

async function syncBoundAgentsForProfile(
  client: PoolClient,
  workspaceId: string,
  profile: PermissionProfileRow,
) {
  const syncedAgents = await client.query<{ id: string }>(
    `UPDATE agents
     SET preset = $3,
         allowed_scopes = $4::jsonb,
         memory_routing = $5::jsonb,
         allow_access_requests = $6
     WHERE workspace_id = $1 AND profile_id = $2 AND revoked_at IS NULL
     RETURNING id`,
    [
      workspaceId,
      profile.id,
      profile.base_preset,
      JSON.stringify(profile.allowed_scopes),
      profile.memory_routing ? JSON.stringify(profile.memory_routing) : null,
      profile.allow_access_requests,
    ],
  );
  await client.query(
    `UPDATE harness_workspace_bindings
     SET preset = $3,
         allowed_scopes = $4::jsonb,
         memory_routing = $5::jsonb,
         allow_access_requests = $6,
         updated_at = now()
     WHERE workspace_id = $1 AND profile_id = $2`,
    [
      workspaceId,
      profile.id,
      profile.base_preset,
      JSON.stringify(profile.allowed_scopes),
      profile.memory_routing ? JSON.stringify(profile.memory_routing) : null,
      profile.allow_access_requests,
    ],
  );
  const syncedIds = syncedAgents.rows.map((r) => r.id);
  if (syncedIds.length > 0) {
    await client.query(
      `UPDATE oauth_clients
       SET allowed_scopes = $3::jsonb
       WHERE workspace_id = $1 AND agent_id = ANY($2::uuid[])`,
      [workspaceId, syncedIds, JSON.stringify(profile.allowed_scopes)],
    );
    await client.query(
      `UPDATE agent_sessions
       SET scopes = $3::jsonb
       WHERE workspace_id = $1 AND agent_id = ANY($2::uuid[]) AND revoked_at IS NULL`,
      [workspaceId, syncedIds, JSON.stringify(profile.allowed_scopes)],
    );
  }
}

interface WorkspacePlan {
  entry: BackupWorkspaceEntry;
  kind: 'existing' | 'create' | 'skip';
  existingWs?: {
    id: string;
    slug: string;
    name: string;
    safety_ceiling: WorkspaceSafetyCeiling;
  };
  preview: ImportBackupWorkspaceResult;
  nextRules: PolicyRule[];
  policyApplied: boolean;
  memoriesToInsert: BackupMemoryEntry[];
}

async function buildPlanForExistingWorkspace(
  pool: Pool,
  ws: { id: string; slug: string; name: string; safety_ceiling: WorkspaceSafetyCeiling },
  entry: BackupWorkspaceEntry,
  sections: BackupSections,
  mode: 'merge' | 'replace',
): Promise<WorkspacePlan> {
  return withWorkspaceTransaction(
    pool,
    ws.id,
    async (client): Promise<WorkspacePlan> => {
      const effectiveCeiling: WorkspaceSafetyCeiling =
        sections.guardrails && entry.guardrails ? entry.guardrails.safetyCeiling : ws.safety_ceiling;

      const connRes = await client.query<{ id: string; provider: string; display_name: string }>(
        "SELECT id, provider, display_name FROM connections WHERE workspace_id = $1 AND status = 'active'",
        [ws.id],
      );
      const providerRefs = connRes.rows.map((c) => ({
        id: c.id,
        provider: c.provider,
        displayName: c.display_name,
      }));

      const polRes = await client.query<{ id: string; name: string; current_revision: number; rules: unknown }>(
        `SELECT p.id, p.name, p.current_revision, pv.rules
         FROM policies p
         JOIN policy_versions pv ON pv.policy_id = p.id AND pv.revision = p.current_revision
         WHERE p.workspace_id = $1
         ORDER BY p.created_at ASC
         LIMIT 1`,
        [ws.id],
      );
      const existingPolicy = polRes.rows[0];
      const prevRules: PolicyRule[] =
        existingPolicy && Array.isArray(existingPolicy.rules)
          ? existingPolicy.rules
              .map((r) => PolicyRuleSchema.safeParse(r))
              .filter((r): r is { success: true; data: PolicyRule } => r.success)
              .map((r) => r.data)
          : [];

      let nextRules: PolicyRule[] = prevRules;
      let policyApplied = false;
      if (sections.policy && entry.policy) {
        nextRules =
          mode === 'replace' ? entry.policy.rules : mergePolicyRulesById(prevRules, entry.policy.rules);

        const ceilingRules = rulesForWorkspaceCeiling(effectiveCeiling);
        if (ceilingRules) {
          const proof = proveWithinBoundary(nextRules, ceilingRules);
          if (proof.status !== 'within_boundary') {
            throw new BackupHttpError(403, 'SAFETY_CEILING_EXCEEDED', proof.message, proof.counterexample);
          }
        }
        policyApplied = true;
      }

      const riskFindings = policyApplied
        ? analyzePolicyDiff(prevRules, nextRules).map((f) => ({
            severity: mapRiskSeverity(f.severity),
            code: f.code,
            message: `${f.title}: ${f.detail}`,
          }))
        : [];

      const existingVaultsRes = await client.query<{ slug: string }>(
        'SELECT slug FROM memory_vaults WHERE workspace_id = $1',
        [ws.id],
      );
      const existingVaultSlugs = new Set(existingVaultsRes.rows.map((v) => v.slug));
      let vaultsCreated = 0;
      let vaultsUpdated = 0;
      for (const v of sections.memoryVaults ? (entry.memoryVaults ?? []) : []) {
        if (existingVaultSlugs.has(v.slug)) vaultsUpdated += 1;
        else vaultsCreated += 1;
      }

      const existingProfilesRes = await client.query<PermissionProfileRow>(
        `SELECT id, workspace_id, name, description, base_preset, allowed_scopes, memory_routing
         FROM permission_profiles
         WHERE workspace_id = $1
         ORDER BY created_at ASC`,
        [ws.id],
      );
      const existingByName = new Map(
        existingProfilesRes.rows.map((p) => [p.name.trim().toLowerCase(), p]),
      );
      const incomingProfiles = sections.profiles ? (entry.profiles ?? []) : [];
      const incomingProfileNames = new Set(incomingProfiles.map((p) => p.name.trim().toLowerCase()));

      let profilesCreated = 0;
      let profilesUpdated = 0;
      let profilesDeleted = 0;

      for (const prof of incomingProfiles) {
        const prev = existingByName.get(prof.name.trim().toLowerCase());
        const impact = analyzeProfileChange({
          beforePreset: prev?.base_preset,
          beforeScopes: prev?.allowed_scopes,
          afterPreset: prof.basePreset,
          afterScopes: prof.allowedScopes,
          providers: providerRefs,
          linkedAgentNames: [],
          safetyCeiling: effectiveCeiling,
        });
        if (impact.ceilingCheck.status !== 'within_boundary') {
          throw new BackupHttpError(
            403,
            'SAFETY_CEILING_EXCEEDED',
            impact.ceilingCheck.message,
            impact.ceilingCheck.counterexample,
          );
        }
        if (prev) profilesUpdated += 1;
        else profilesCreated += 1;
      }
      if (mode === 'replace' && sections.profiles && entry.profiles) {
        for (const existingProf of existingProfilesRes.rows) {
          if (!incomingProfileNames.has(existingProf.name.trim().toLowerCase())) {
            profilesDeleted += 1;
          }
        }
      }

      const incomingMemories = sections.memories ? (entry.memories ?? []) : [];
      const existingMemRes = await client.query<{ title: string; content: string }>(
        'SELECT title, content FROM memories WHERE workspace_id = $1 AND deleted_at IS NULL',
        [ws.id],
      );
      const existingMemKeys = new Set(
        existingMemRes.rows.map((m) => `${m.title.trim().toLowerCase()}\0${m.content.trim()}`),
      );
      let memImported = 0;
      let memSkippedDup = 0;
      let memSkippedSecret = 0;
      const memoriesToInsert: BackupMemoryEntry[] = [];
      for (const mem of incomingMemories) {
        if (detectLikelySecretWarning(`${mem.title}\n${mem.content}`)) {
          memSkippedSecret += 1;
          continue;
        }
        const dedupeKey = `${mem.title.trim().toLowerCase()}\0${mem.content.trim()}`;
        if (mode === 'merge' && existingMemKeys.has(dedupeKey)) {
          memSkippedDup += 1;
          continue;
        }
        existingMemKeys.add(dedupeKey);
        memoriesToInsert.push(mem);
        memImported += 1;
      }

      const firewallApplied = Boolean(sections.firewall && entry.firewall);
      const skillsUpserted = sections.skills && entry.skills ? entry.skills.length : 0;

      return {
        entry,
        kind: 'existing',
        existingWs: ws,
        nextRules,
        policyApplied,
        memoriesToInsert,
        preview: {
          sourceSlug: entry.slug,
          sourceName: entry.name,
          workspaceId: ws.id,
          workspaceSlug: ws.slug,
          workspaceName: ws.name,
          action: 'updated',
          guardrailsUpdated: Boolean(sections.guardrails && entry.guardrails),
          policy: {
            applied: policyApplied,
            previousRevision: existingPolicy?.current_revision ?? null,
            newRevision: policyApplied ? (existingPolicy?.current_revision ?? 0) + 1 : null,
            ruleCount: policyApplied ? nextRules.length : 0,
            riskFindings,
          },
          profiles: {
            created: profilesCreated,
            updated: profilesUpdated,
            deleted: profilesDeleted,
          },
          firewall: {
            applied: firewallApplied,
            hookCount: entry.firewall?.hooks.length ?? 0,
          },
          memoryVaults: {
            created: vaultsCreated,
            updated: vaultsUpdated,
          },
          skills: {
            upserted: skillsUpserted,
          },
          memories: {
            imported: memImported,
            skippedDuplicates: memSkippedDup,
            skippedSecretWarnings: memSkippedSecret,
          },
        },
      };
    },
    { role: 'glassgate_app' },
  );
}

function buildPlanForNewWorkspace(
  entry: BackupWorkspaceEntry,
  sections: BackupSections,
  mode: 'merge' | 'replace',
): WorkspacePlan {
  const effectiveCeiling: WorkspaceSafetyCeiling =
    sections.guardrails && entry.guardrails ? entry.guardrails.safetyCeiling : 'none';
  const ceilingRules = rulesForWorkspaceCeiling(effectiveCeiling);

  const { rules: rawStarterRules } = rulesForWorkspaceProfile(entry.profile);
  const starterRules = rawStarterRules as PolicyRule[];
  let nextRules: PolicyRule[] = starterRules;
  let policyApplied = false;
  if (sections.policy && entry.policy) {
    nextRules =
      mode === 'replace' ? entry.policy.rules : mergePolicyRulesById(starterRules, entry.policy.rules);
    policyApplied = true;
  }

  if (ceilingRules && policyApplied) {
    const proof = proveWithinBoundary(nextRules, ceilingRules);
    if (proof.status !== 'within_boundary') {
      throw new BackupHttpError(403, 'SAFETY_CEILING_EXCEEDED', proof.message, proof.counterexample);
    }
  }

  if (sections.profiles && entry.profiles) {
    for (const prof of entry.profiles) {
      const impact = analyzeProfileChange({
        afterPreset: prof.basePreset,
        afterScopes: prof.allowedScopes,
        providers: [],
        linkedAgentNames: [],
        safetyCeiling: effectiveCeiling,
      });
      if (impact.ceilingCheck.status !== 'within_boundary') {
        throw new BackupHttpError(
          403,
          'SAFETY_CEILING_EXCEEDED',
          impact.ceilingCheck.message,
          impact.ceilingCheck.counterexample,
        );
      }
    }
  }

  const riskFindings = policyApplied
    ? analyzePolicyDiff([], nextRules).map((f) => ({
        severity: mapRiskSeverity(f.severity),
        code: f.code,
        message: `${f.title}: ${f.detail}`,
      }))
    : [];

  const incomingMemories = sections.memories ? (entry.memories ?? []) : [];
  const memoriesToInsert: BackupMemoryEntry[] = [];
  let memSkippedSecret = 0;
  for (const mem of incomingMemories) {
    if (detectLikelySecretWarning(`${mem.title}\n${mem.content}`)) {
      memSkippedSecret += 1;
      continue;
    }
    memoriesToInsert.push(mem);
  }

  return {
    entry,
    kind: 'create',
    nextRules,
    policyApplied,
    memoriesToInsert,
    preview: {
      sourceSlug: entry.slug,
      sourceName: entry.name,
      workspaceId: null,
      workspaceSlug: entry.slug,
      workspaceName: entry.name,
      action: 'created',
      guardrailsUpdated: Boolean(sections.guardrails && entry.guardrails),
      policy: {
        applied: policyApplied,
        previousRevision: null,
        newRevision: policyApplied ? 1 : null,
        ruleCount: policyApplied ? nextRules.length : 0,
        riskFindings,
      },
      profiles: {
        created: sections.profiles && entry.profiles ? entry.profiles.length : 0,
        updated: 0,
        deleted: 0,
      },
      firewall: {
        applied: Boolean(sections.firewall && entry.firewall),
        hookCount: sections.firewall && entry.firewall ? entry.firewall.hooks.length : 0,
      },
      memoryVaults: {
        created: sections.memoryVaults && entry.memoryVaults ? entry.memoryVaults.length : 0,
        updated: 0,
      },
      skills: {
        upserted: sections.skills && entry.skills ? entry.skills.length : 0,
      },
      memories: {
        imported: memoriesToInsert.length,
        skippedDuplicates: 0,
        skippedSecretWarnings: memSkippedSecret,
      },
    },
  };
}

export function registerBackupRoutes(
  app: FastifyInstance,
  pool: Pool,
  telemetry: TelemetryClient = createNoopTelemetryClient('glassgate-api'),
  config?: Pick<ApiConfig, 'hostedMode'>,
) {
  const hostedMode = Boolean(config?.hostedMode);
  app.get('/v1/backups/export', async (req, reply) => {
    const human = await requireHuman(pool, req, reply);
    if (!human) return;

    const query = ExportBackupQuerySchema.parse(req.query ?? {});
    const isInstanceScope = query.scope === 'instance';

    if (isInstanceScope && human.role !== 'owner') {
      return reply.code(403).send({
        code: 'FORBIDDEN',
        message: 'Only the instance owner can export an instance-wide backup.',
        requestId: req.id,
      });
    }

    const sections: BackupSections = {
      instanceSettings: isInstanceScope && parseOptionalBoolFlag(query.includeInstanceSettings, true),
      guardrails: parseOptionalBoolFlag(query.includeGuardrails, true),
      policy: parseOptionalBoolFlag(query.includePolicy, true),
      profiles: parseOptionalBoolFlag(query.includeProfiles, true),
      firewall: parseOptionalBoolFlag(query.includeFirewall, true),
      skills: parseOptionalBoolFlag(query.includeSkills, true),
      memoryVaults: parseOptionalBoolFlag(query.includeMemoryVaults, true),
      memories: parseOptionalBoolFlag(query.includeMemories, false),
    };

    interface TargetWorkspaceRow {
      id: string;
      slug: string;
      name: string;
      profile: WorkspaceProfile;
      safety_ceiling: WorkspaceSafetyCeiling;
      policy_proposals_enabled: boolean;
      retention_days: number;
    }

    let targetWorkspaces: TargetWorkspaceRow[] = [];

    if (isInstanceScope) {
      const wsRes = await pool.query<TargetWorkspaceRow>(
        `SELECT w.id, w.slug, w.name,
                COALESCE(w.profile, 'personal') AS profile,
                COALESCE(w.safety_ceiling, 'none') AS safety_ceiling,
                COALESCE(w.policy_proposals_enabled, true) AS policy_proposals_enabled,
                COALESCE(w.retention_days, 30) AS retention_days
         FROM workspaces w
         JOIN workspace_members wm ON wm.workspace_id = w.id
         WHERE wm.user_id = $1 AND wm.role = 'owner'
         ORDER BY w.created_at ASC`,
        [human.userId],
      );
      targetWorkspaces = wsRes.rows;
    } else {
      const targetWsId = query.workspaceId ?? human.activeWorkspaceId ?? '20000000-0000-4000-8000-000000000001';
      if (!(await requireWorkspaceRole(pool, human.userId, targetWsId, ['owner'], reply, req.id))) {
        return;
      }
      const wsRes = await pool.query<TargetWorkspaceRow>(
        `SELECT id, slug, name,
                COALESCE(profile, 'personal') AS profile,
                COALESCE(safety_ceiling, 'none') AS safety_ceiling,
                COALESCE(policy_proposals_enabled, true) AS policy_proposals_enabled,
                COALESCE(retention_days, 30) AS retention_days
         FROM workspaces
         WHERE id = $1`,
        [targetWsId],
      );
      targetWorkspaces = wsRes.rows;
    }

    if (targetWorkspaces.length === 0) {
      return reply.code(404).send({
        code: 'NOT_FOUND',
        message: 'No configuration available to export.',
        requestId: req.id,
      });
    }

    let instanceSettings: { allowPublicSignup: boolean; allowedSignupEmails: string[] } | undefined;
    if (sections.instanceSettings) {
      const instRes = await pool.query<{ allow_public_signup: boolean; allowed_signup_emails: unknown }>(
        'SELECT allow_public_signup, allowed_signup_emails FROM instance_settings WHERE id = 1',
      );
      const row = instRes.rows[0];
      const emails = Array.isArray(row?.allowed_signup_emails)
        ? row.allowed_signup_emails.filter((v): v is string => typeof v === 'string')
        : [];
      instanceSettings = {
        allowPublicSignup: row?.allow_public_signup ?? true,
        allowedSignupEmails: emails,
      };
    }

    let excludedSecretWarningMemories = 0;
    const exportedWorkspaces: BackupWorkspaceEntry[] = [];

    for (const ws of targetWorkspaces) {
      const entry = await withWorkspaceTransaction(
        pool,
        ws.id,
        async (client) => {
          const vaultsRes = await client.query<{
            id: string;
            slug: string;
            name: string;
            description: string;
            stateless: boolean;
            is_default: boolean;
          }>(
            `SELECT id, slug, name, description, stateless, is_default
             FROM memory_vaults
             WHERE workspace_id = $1
             ORDER BY is_default DESC, created_at ASC`,
            [ws.id],
          );
          const vaultIdToSlug = new Map(vaultsRes.rows.map((v) => [v.id, v.slug]));

          const out: BackupWorkspaceEntry = {
            slug: ws.slug,
            name: ws.name,
            profile: ws.profile,
          };

          if (sections.guardrails) {
            out.guardrails = {
              safetyCeiling: ws.safety_ceiling,
              policyProposalsEnabled: ws.policy_proposals_enabled,
              retentionDays: ws.retention_days,
            };
          }

          if (sections.policy) {
            const polRes = await client.query<{ name: string; rules: unknown }>(
              `SELECT p.name, pv.rules
               FROM policies p
               JOIN policy_versions pv ON pv.policy_id = p.id AND pv.revision = p.current_revision
               WHERE p.workspace_id = $1
               ORDER BY p.created_at ASC
               LIMIT 1`,
              [ws.id],
            );
            if (polRes.rows[0]) {
              const rawRules = Array.isArray(polRes.rows[0].rules) ? polRes.rows[0].rules : [];
              const parsedRules = rawRules
                .map((r) => PolicyRuleSchema.safeParse(r))
                .filter((r): r is { success: true; data: PolicyRule } => r.success)
                .map((r) => r.data);
              out.policy = {
                name: polRes.rows[0].name,
                rules: parsedRules,
              };
            }
          }

          if (sections.profiles) {
            const profRes = await client.query<PermissionProfileRow>(
              `SELECT id, workspace_id, name, description, base_preset, allowed_scopes, memory_routing, allow_access_requests
               FROM permission_profiles
               WHERE workspace_id = $1
               ORDER BY created_at ASC`,
              [ws.id],
            );
            out.profiles = profRes.rows.map((p): BackupProfileEntry => ({
              name: p.name,
              description: p.description ?? '',
              basePreset: p.base_preset,
              allowedScopes: Array.isArray(p.allowed_scopes) ? p.allowed_scopes : [],
              allowAccessRequests: p.allow_access_requests ?? true,
              ...(p.memory_routing !== undefined
                ? { memoryRouting: serializeProfileMemoryRouting(p.memory_routing, vaultIdToSlug) }
                : {}),
            }));
          }

          if (sections.firewall) {
            // Query only non-secret columns (never webhook_secret_hmac or workspace_firewall_secrets)
            const fwRes = await client.query<{
              enabled: boolean;
              mode: 'enforce' | 'audit_only';
              provider: 'hybrid' | 'local' | 'cloudflare_clef' | 'typesafe_jev' | 'heuristic_only';
              sidecar_url: string | null;
              cloudflare_account_id: string | null;
              cloudflare_model: string | null;
              webhook_url: string | null;
              zdr_mode: boolean;
              task_scope: BackupFirewallEntry['taskScope'];
              hooks: unknown;
            }>(
              `SELECT enabled, mode, provider, sidecar_url,
                      cloudflare_account_id, cloudflare_model,
                      webhook_url, zdr_mode, task_scope, hooks
               FROM workspace_firewall_configs
               WHERE workspace_id = $1`,
              [ws.id],
            );
            const fw = fwRes.rows[0];
            const canIncludeSidecar = !hostedMode && human.role === 'owner';
            const parsedCfModel = CloudflareClefModelSchema.safeParse(fw?.cloudflare_model);
            out.firewall = fw
              ? {
                  enabled: fw.enabled,
                  mode: fw.mode,
                  provider: fw.provider,
                  sidecarUrl: canIncludeSidecar ? fw.sidecar_url : null,
                  cloudflareAccountId: fw.cloudflare_account_id,
                  cloudflareModel: parsedCfModel.success ? parsedCfModel.data : null,
                  webhookUrl: fw.webhook_url,
                  zdrMode: fw.zdr_mode,
                  taskScope: fw.task_scope,
                  hooks: mergeDefaultSemanticHooks(fw.hooks as Parameters<typeof mergeDefaultSemanticHooks>[0]),
                }
              : {
                  enabled: true,
                  mode: 'enforce',
                  provider: 'hybrid',
                  sidecarUrl: null,
                  cloudflareAccountId: null,
                  cloudflareModel: null,
                  webhookUrl: null,
                  zdrMode: true,
                  taskScope: null,
                  hooks: defaultWorkspaceHooks(),
                };
          }

          if (sections.memoryVaults) {
            out.memoryVaults = vaultsRes.rows.map((v): BackupMemoryVaultEntry => ({
              slug: v.slug,
              name: v.name,
              description: v.description ?? '',
              stateless: Boolean(v.stateless),
              isDefault: Boolean(v.is_default),
            }));
          }

          if (sections.skills) {
            const skRes = await client.query<{
              id: string;
              slug: string;
              name: string;
              description: string;
              current_version_hash: string;
              vault_id: string | null;
              skill_markdown: string;
            }>(
              `SELECT s.id, s.slug, s.name, s.description, s.current_version_hash, s.vault_id, sv.skill_markdown
               FROM skills s
               JOIN skill_versions sv ON sv.skill_id = s.id AND sv.version_hash = s.current_version_hash
               WHERE s.workspace_id = $1
               ORDER BY s.slug ASC`,
              [ws.id],
            );
            const skillsOut: BackupSkillEntry[] = [];
            for (const sk of skRes.rows) {
              const assetsRes = await client.query<{ file_path: string; content: string }>(
                `SELECT file_path, content
                 FROM skill_assets
                 WHERE workspace_id = $1 AND skill_id = $2 AND version_hash = $3 AND executable_blocked = false
                 ORDER BY file_path ASC`,
                [ws.id, sk.id, sk.current_version_hash],
              );
              skillsOut.push({
                slug: sk.slug,
                name: sk.name,
                description: sk.description ?? '',
                skillMarkdown: sk.skill_markdown,
                referenceFiles: assetsRes.rows.map((a) => ({ path: a.file_path, content: a.content })),
                vaultSlug: sk.vault_id ? (vaultIdToSlug.get(sk.vault_id) ?? null) : null,
              });
            }
            out.skills = skillsOut;
          }

          if (sections.memories) {
            const memRes = await client.query<{
              vault_id: string | null;
              scope: string;
              category: string;
              classification: 'general' | 'sensitive' | 'restricted';
              trust_status: 'proposed' | 'confirmed' | 'rejected';
              title: string;
              content: string;
              pinned: boolean;
              source_ref: string | null;
              expires_at: Date | null;
              contains_secret_warning: boolean;
            }>(
              `SELECT vault_id, scope, category, classification, trust_status,
                      title, content, pinned, source_ref, expires_at, contains_secret_warning
               FROM memories
               WHERE workspace_id = $1 AND deleted_at IS NULL
               ORDER BY pinned DESC, created_at ASC`,
              [ws.id],
            );
            const safeMemories: BackupMemoryEntry[] = [];
            for (const m of memRes.rows) {
              if (m.contains_secret_warning || detectLikelySecretWarning(`${m.title}\n${m.content}`)) {
                excludedSecretWarningMemories += 1;
                continue;
              }
              safeMemories.push({
                vaultSlug: m.vault_id ? (vaultIdToSlug.get(m.vault_id) ?? null) : null,
                scope: m.scope,
                category: m.category,
                classification: m.classification,
                trustStatus: m.trust_status,
                title: m.title,
                content: m.content,
                pinned: Boolean(m.pinned),
                sourceRef: m.source_ref,
                expiresAt: m.expires_at ? m.expires_at.toISOString() : null,
              });
            }
            out.memories = safeMemories;
          }

          await client.query(
            `INSERT INTO audit_events (workspace_id, event_type, actor_type, actor_id, trace_id, metadata)
             VALUES ($1, 'backup.exported', 'human', $2, $3, $4::jsonb)`,
            [
              ws.id,
              human.userId,
              req.id,
              JSON.stringify({
                scope: isInstanceScope ? 'instance' : 'workspace',
                sections,
              }),
            ],
          );

          return out;
        },
        { role: 'glassgate_app' },
      );

      exportedWorkspaces.push(entry);
    }

    const buildInfo = getGlassgateBuildInfo();
    const payload = BackupBundlePayloadSchema.parse({
      format: 'glassgate.backup.v1',
      schemaVersion: 1,
      scope: isInstanceScope ? 'instance' : 'workspace',
      exportedAt: new Date().toISOString(),
      glassgateVersion: buildInfo.version,
      secretsIncluded: false,
      ...(excludedSecretWarningMemories > 0 ? { excludedSecretWarningMemories } : {}),
      ...(instanceSettings ? { instanceSettings } : {}),
      workspaces: exportedWorkspaces,
    });

    const bundle: BackupBundle = {
      ...payload,
      checksumSha256: computeBackupChecksum(payload),
    };

    telemetry.capture('backup_exported', {
      scope: bundle.scope,
      workspace_count: bundle.workspaces.length,
      include_memories: sections.memories,
    });

    if (query.download === 'true') {
      const dateTag = new Date().toISOString().slice(0, 10);
      const nameTag = bundle.scope === 'instance' ? 'instance' : (bundle.workspaces[0]?.slug ?? 'space');
      reply.header(
        'Content-Disposition',
        `attachment; filename="glassgate-backup-${nameTag}-${dateTag}.json"`,
      );
    }

    return bundle;
  });

  app.post('/v1/backups/import', { bodyLimit: 16 * 1024 * 1024 }, async (req, reply) => {
    const human = await requireHuman(pool, req, reply);
    if (!human) return;

    const rawBody = (req.body ?? {}) as { bundle?: unknown };
    const rawBundleObj =
      rawBody && typeof rawBody === 'object' && rawBody.bundle && typeof rawBody.bundle === 'object'
        ? (rawBody.bundle as Record<string, unknown>)
        : null;

    const parsedReq = ImportBackupRequestSchema.parse(req.body ?? {});
    const { bundle, mode, dryRun, targetWorkspaceId, sourceWorkspaceSlug, createMissingWorkspaces } = parsedReq;

    let checksumStatus: ImportBackupResponse['checksumStatus'] = 'missing';
    if (bundle.checksumSha256) {
      let checksumMatched = false;
      if (rawBundleObj) {
        const { checksumSha256: _ignoredRaw, ...rawWithoutChecksum } = rawBundleObj;
        const rawDigest = crypto
          .createHash('sha256')
          .update(canonicalJson(rawWithoutChecksum))
          .digest('hex');
        if (rawDigest === bundle.checksumSha256) {
          checksumMatched = true;
        }
      }
      if (!checksumMatched) {
        const { checksumSha256: _ignoredParsed, ...parsedPayload } = bundle;
        const parsedDigest = computeBackupChecksum(parsedPayload);
        if (parsedDigest === bundle.checksumSha256) {
          checksumMatched = true;
        }
      }

      if (checksumMatched) {
        checksumStatus = 'valid';
      } else if (parsedReq.allowUnverifiedChecksum) {
        checksumStatus = 'mismatch_overridden';
      } else {
        return reply.code(400).send({
          code: 'BACKUP_CHECKSUM_MISMATCH',
          message: 'Backup checksum does not match bundle contents. Re-export or confirm unverified import.',
          requestId: req.id,
        });
      }
    }

    const sections: BackupSections = {
      instanceSettings: parsedReq.sections?.instanceSettings ?? !targetWorkspaceId,
      guardrails: parsedReq.sections?.guardrails ?? true,
      policy: parsedReq.sections?.policy ?? true,
      profiles: parsedReq.sections?.profiles ?? true,
      firewall: parsedReq.sections?.firewall ?? true,
      skills: parsedReq.sections?.skills ?? true,
      memoryVaults: parsedReq.sections?.memoryVaults ?? true,
      memories: parsedReq.sections?.memories ?? true,
    };

    const wantsInstanceRestore = !targetWorkspaceId;
    if ((wantsInstanceRestore || (sections.instanceSettings && Boolean(bundle.instanceSettings))) && human.role !== 'owner') {
      return reply.code(403).send({
        code: 'FORBIDDEN',
        message: 'Only the instance owner can restore instance-wide backups or instance settings.',
        requestId: req.id,
      });
    }

    if (targetWorkspaceId) {
      if (!(await requireWorkspaceRole(pool, human.userId, targetWorkspaceId, ['owner'], reply, req.id))) {
        return;
      }
    }

    let entriesToProcess: BackupWorkspaceEntry[] = bundle.workspaces;
    if (targetWorkspaceId) {
      if (sourceWorkspaceSlug) {
        const match = bundle.workspaces.find((w) => w.slug === sourceWorkspaceSlug);
        if (!match) {
          return reply.code(404).send({
            code: 'SOURCE_WORKSPACE_NOT_FOUND',
            message: `Backup bundle does not contain configuration "${sourceWorkspaceSlug}".`,
            requestId: req.id,
          });
        }
        entriesToProcess = [match];
      } else {
        const targetMeta = await pool.query<{ slug: string }>('SELECT slug FROM workspaces WHERE id = $1', [
          targetWorkspaceId,
        ]);
        const targetSlug = targetMeta.rows[0]?.slug;
        const slugMatch = targetSlug ? bundle.workspaces.find((w) => w.slug === targetSlug) : undefined;
        entriesToProcess = [slugMatch ?? bundle.workspaces[0]!];
      }
    }

    if (sections.firewall) {
      for (const entry of entriesToProcess) {
        if (!entry.firewall) continue;
        try {
          if (entry.firewall.webhookUrl) {
            assertSafeWebhookUrlSyntax(entry.firewall.webhookUrl);
          }
          for (const hook of entry.firewall.hooks) {
            if (hook.handler.type === 'webhook' && hook.handler.url) {
              assertSafeWebhookUrlSyntax(hook.handler.url);
            }
          }
        } catch (err) {
          return reply.code(400).send({
            code: 'INVALID_WEBHOOK_URL',
            message: err instanceof Error ? err.message : 'Invalid firewall webhook URL in backup bundle.',
            requestId: req.id,
          });
        }
      }
    }

    if (sections.skills) {
      for (const entry of entriesToProcess) {
        for (const sk of entry.skills ?? []) {
          for (const f of sk.referenceFiles ?? []) {
            try {
              validateSkillAssetPath(f.path);
            } catch (err) {
              if (err instanceof SkillValidationError) {
                return reply.code(400).send({
                  code: 'INVALID_SKILL_ASSET',
                  message: err.message,
                  requestId: req.id,
                });
              }
              throw err;
            }
          }
        }
      }
    }

    // ── Phase 1: Read-only validation & planning across all target spaces ────
    const plans: WorkspacePlan[] = [];
    try {
      for (const entry of entriesToProcess) {
        if (targetWorkspaceId) {
          const wsRes = await pool.query<{
            id: string;
            slug: string;
            name: string;
            safety_ceiling: WorkspaceSafetyCeiling;
          }>(
            `SELECT id, slug, name, COALESCE(safety_ceiling, 'none') AS safety_ceiling
             FROM workspaces WHERE id = $1`,
            [targetWorkspaceId],
          );
          if (!wsRes.rows[0]) {
            throw new BackupHttpError(404, 'NOT_FOUND', 'Target configuration not found.');
          }
          plans.push(await buildPlanForExistingWorkspace(pool, wsRes.rows[0], entry, sections, mode));
        } else {
          const existingBySlug = await pool.query<{
            id: string;
            slug: string;
            name: string;
            safety_ceiling: WorkspaceSafetyCeiling;
            role: string | null;
          }>(
            `SELECT w.id, w.slug, w.name,
                    COALESCE(w.safety_ceiling, 'none') AS safety_ceiling,
                    wm.role
             FROM workspaces w
             LEFT JOIN workspace_members wm ON wm.workspace_id = w.id AND wm.user_id = $2
             WHERE w.slug = $1`,
            [entry.slug, human.userId],
          );
          const match = existingBySlug.rows[0];
          if (match) {
            if (match.role === 'owner') {
              plans.push(
                await buildPlanForExistingWorkspace(
                  pool,
                  {
                    id: match.id,
                    slug: match.slug,
                    name: match.name,
                    safety_ceiling: match.safety_ceiling,
                  },
                  entry,
                  sections,
                  mode,
                ),
              );
            } else if (!createMissingWorkspaces) {
              plans.push({
                entry,
                kind: 'skip',
                nextRules: [],
                policyApplied: false,
                memoriesToInsert: [],
                preview: {
                  sourceSlug: entry.slug,
                  sourceName: entry.name,
                  workspaceId: null,
                  workspaceSlug: entry.slug,
                  workspaceName: entry.name,
                  action: 'skipped',
                  reason: 'Owner access is required to restore into this backup target.',
                  guardrailsUpdated: false,
                  policy: { applied: false, previousRevision: null, newRevision: null, ruleCount: 0, riskFindings: [] },
                  profiles: { created: 0, updated: 0, deleted: 0 },
                  firewall: { applied: false, hookCount: 0 },
                  memoryVaults: { created: 0, updated: 0 },
                  skills: { upserted: 0 },
                  memories: { imported: 0, skippedDuplicates: 0, skippedSecretWarnings: 0 },
                },
              });
            } else {
              plans.push(buildPlanForNewWorkspace(entry, sections, mode));
            }
          } else if (!createMissingWorkspaces) {
            plans.push({
              entry,
              kind: 'skip',
              nextRules: [],
              policyApplied: false,
              memoriesToInsert: [],
              preview: {
                sourceSlug: entry.slug,
                sourceName: entry.name,
                workspaceId: null,
                workspaceSlug: entry.slug,
                workspaceName: entry.name,
                action: 'skipped',
                reason: 'No matching target found to restore.',
                guardrailsUpdated: false,
                policy: { applied: false, previousRevision: null, newRevision: null, ruleCount: 0, riskFindings: [] },
                profiles: { created: 0, updated: 0, deleted: 0 },
                firewall: { applied: false, hookCount: 0 },
                memoryVaults: { created: 0, updated: 0 },
                skills: { upserted: 0 },
                memories: { imported: 0, skippedDuplicates: 0, skippedSecretWarnings: 0 },
              },
            });
          } else {
            plans.push(buildPlanForNewWorkspace(entry, sections, mode));
          }
        }
      }
    } catch (err) {
      if (err instanceof BackupHttpError) {
        return reply.code(err.statusCode).send({
          code: err.code,
          message: err.message,
          ...(err.counterexample ? { counterexample: err.counterexample } : {}),
          requestId: req.id,
        });
      }
      throw err;
    }

    const instanceSettingsWillApply = Boolean(
      sections.instanceSettings && bundle.instanceSettings && human.role === 'owner',
    );

    if (dryRun) {
      telemetry.capture('backup_imported', {
        dry_run: true,
        mode,
        workspace_count: plans.length,
      });
      return {
        dryRun: true,
        mode,
        checksumStatus,
        instanceSettingsApplied: instanceSettingsWillApply,
        workspaces: plans.map((p) => p.preview),
      };
    }

    // ── Phase 2: Commit validated changes ────────────────────────────────────
    if (instanceSettingsWillApply && bundle.instanceSettings) {
      const cleanEmails = Array.from(
        new Set(bundle.instanceSettings.allowedSignupEmails.map((e) => e.trim().toLowerCase()).filter(Boolean)),
      );
      await pool.query(
        `INSERT INTO instance_settings (id, allow_public_signup, allowed_signup_emails, updated_by, updated_at)
         VALUES (1, $1, $2::jsonb, $3, now())
         ON CONFLICT (id) DO UPDATE SET
           allow_public_signup = EXCLUDED.allow_public_signup,
           allowed_signup_emails = EXCLUDED.allowed_signup_emails,
           updated_by = EXCLUDED.updated_by,
           updated_at = now()`,
        [bundle.instanceSettings.allowPublicSignup, JSON.stringify(cleanEmails), human.userId],
      );
    }

    const finalResults: ImportBackupWorkspaceResult[] = [];

    for (const plan of plans) {
      if (plan.kind === 'skip') {
        finalResults.push(plan.preview);
        continue;
      }

      const entry = plan.entry;
      let targetWs: { id: string; slug: string; name: string; created: boolean };

      if (plan.kind === 'create') {
        const newSlug = await allocateUniqueWorkspaceSlug(pool, entry.slug);
        const wsInsert = await pool.query<{ id: string; slug: string; name: string }>(
          `INSERT INTO workspaces (
             slug, name, profile, safety_ceiling, policy_proposals_enabled, retention_days
           ) VALUES ($1, $2, $3, $4, $5, $6)
           RETURNING id, slug, name`,
          [
            newSlug,
            entry.name,
            entry.profile,
            sections.guardrails && entry.guardrails ? entry.guardrails.safetyCeiling : 'none',
            sections.guardrails && entry.guardrails ? entry.guardrails.policyProposalsEnabled : true,
            sections.guardrails && entry.guardrails ? entry.guardrails.retentionDays : 30,
          ],
        );
        const createdWs = wsInsert.rows[0]!;
        await pool.query(
          "INSERT INTO workspace_members (workspace_id, user_id, role) VALUES ($1, $2, 'owner')",
          [createdWs.id, human.userId],
        );
        const { policyName, rules: defaultRules } = rulesForWorkspaceProfile(entry.profile);
        await withWorkspaceTransaction(
          pool,
          createdWs.id,
          async (client) => {
            const pRes = await client.query<{ id: string }>(
              'INSERT INTO policies (workspace_id, name, current_revision) VALUES ($1, $2, 1) RETURNING id',
              [createdWs.id, policyName],
            );
            await client.query(
              `INSERT INTO policy_versions (workspace_id, policy_id, revision, rules, created_by)
               VALUES ($1, $2, 1, $3::jsonb, $4)`,
              [createdWs.id, pRes.rows[0]!.id, JSON.stringify(defaultRules), human.userId],
            );
            await ensureStarterProfiles(client, createdWs.id);
            await ensureDefaultMemoryVaultInTx(client, createdWs.id);
          },
          { role: 'glassgate_app' },
        );
        targetWs = { ...createdWs, created: true };
      } else {
        targetWs = {
          id: plan.existingWs!.id,
          slug: plan.existingWs!.slug,
          name: plan.existingWs!.name,
          created: false,
        };
      }

      const committed = await withWorkspaceTransaction(
        pool,
        targetWs.id,
        async (client): Promise<ImportBackupWorkspaceResult> => {
          if (sections.guardrails && entry.guardrails && !targetWs.created) {
            await client.query(
              `UPDATE workspaces
               SET safety_ceiling = $2,
                   policy_proposals_enabled = $3,
                   retention_days = $4
               WHERE id = $1`,
              [
                targetWs.id,
                entry.guardrails.safetyCeiling,
                entry.guardrails.policyProposalsEnabled,
                entry.guardrails.retentionDays,
              ],
            );
          }

          // 1. Memory Vaults
          const existingVaultsRes = await client.query<{ id: string; slug: string }>(
            'SELECT id, slug FROM memory_vaults WHERE workspace_id = $1',
            [targetWs.id],
          );
          const vaultSlugToId = new Map(existingVaultsRes.rows.map((v) => [v.slug, v.id]));

          if (sections.memoryVaults && entry.memoryVaults && entry.memoryVaults.length > 0) {
            const incomingHasDefault = entry.memoryVaults.some((v) => v.isDefault);
            if (incomingHasDefault) {
              await client.query('UPDATE memory_vaults SET is_default = false WHERE workspace_id = $1', [
                targetWs.id,
              ]);
            }
            for (const v of entry.memoryVaults) {
              const upserted = await client.query<{ id: string }>(
                `INSERT INTO memory_vaults (workspace_id, slug, name, description, stateless, is_default)
                 VALUES ($1, $2, $3, $4, $5, $6)
                 ON CONFLICT (workspace_id, slug) DO UPDATE SET
                   name = EXCLUDED.name,
                   description = EXCLUDED.description,
                   stateless = EXCLUDED.stateless,
                   is_default = EXCLUDED.is_default,
                   updated_at = now()
                 RETURNING id`,
                [targetWs.id, v.slug, v.name, v.description ?? '', v.stateless, v.isDefault],
              );
              vaultSlugToId.set(v.slug, upserted.rows[0]!.id);
            }
          }
          const defaultVault = await ensureDefaultMemoryVaultInTx(client, targetWs.id);
          vaultSlugToId.set(defaultVault.slug, defaultVault.id);

          // 2. Policy Rules
          let prevPolicyRev: number | null = null;
          let newPolicyRev: number | null = null;
          if (plan.policyApplied && entry.policy) {
            const polRes = await client.query<{ id: string; current_revision: number }>(
              'SELECT id, current_revision FROM policies WHERE workspace_id = $1 ORDER BY created_at ASC LIMIT 1 FOR UPDATE',
              [targetWs.id],
            );
            const existingPol = polRes.rows[0];
            if (existingPol) {
              prevPolicyRev = existingPol.current_revision;
              newPolicyRev = existingPol.current_revision + 1;
              await client.query('UPDATE policies SET name = $2, current_revision = $3 WHERE id = $1', [
                existingPol.id,
                entry.policy.name,
                newPolicyRev,
              ]);
              await client.query(
                `INSERT INTO policy_versions (workspace_id, policy_id, revision, rules, created_by)
                 VALUES ($1, $2, $3, $4::jsonb, $5)`,
                [targetWs.id, existingPol.id, newPolicyRev, JSON.stringify(plan.nextRules), human.userId],
              );
            } else {
              newPolicyRev = 1;
              const insPol = await client.query<{ id: string }>(
                'INSERT INTO policies (workspace_id, name, current_revision) VALUES ($1, $2, 1) RETURNING id',
                [targetWs.id, entry.policy.name],
              );
              await client.query(
                `INSERT INTO policy_versions (workspace_id, policy_id, revision, rules, created_by)
                 VALUES ($1, $2, 1, $3::jsonb, $4)`,
                [targetWs.id, insPol.rows[0]!.id, JSON.stringify(plan.nextRules), human.userId],
              );
            }
            await client.query(
              `UPDATE agent_permission_rules
               SET revoked_at = now()
               WHERE workspace_id = $1 AND duration_kind = 'lease' AND revoked_at IS NULL`,
              [targetWs.id],
            );
          }

          // 3. Permission Profiles
          if (sections.profiles && entry.profiles) {
            const existingProfilesRes = await client.query<PermissionProfileRow>(
              `SELECT id, workspace_id, name, description, base_preset, allowed_scopes, memory_routing, allow_access_requests
               FROM permission_profiles
               WHERE workspace_id = $1
               ORDER BY created_at ASC`,
              [targetWs.id],
            );
            const existingByName = new Map(
              existingProfilesRes.rows.map((p) => [p.name.trim().toLowerCase(), p]),
            );
            const incomingNames = new Set(entry.profiles.map((p) => p.name.trim().toLowerCase()));

            if (mode === 'replace') {
              for (const existingProf of existingProfilesRes.rows) {
                if (!incomingNames.has(existingProf.name.trim().toLowerCase())) {
                  await client.query(
                    'UPDATE agents SET profile_id = NULL WHERE workspace_id = $1 AND profile_id = $2',
                    [targetWs.id, existingProf.id],
                  );
                  await client.query(
                    'UPDATE harness_workspace_bindings SET profile_id = NULL, updated_at = now() WHERE workspace_id = $1 AND profile_id = $2',
                    [targetWs.id, existingProf.id],
                  );
                  await client.query('DELETE FROM permission_profiles WHERE workspace_id = $1 AND id = $2', [
                    targetWs.id,
                    existingProf.id,
                  ]);
                }
              }
            }

            for (const prof of entry.profiles) {
              const resolvedRouting = resolveProfileMemoryRouting(prof.memoryRouting, vaultSlugToId);
              const allowAccessRequests = prof.allowAccessRequests ?? true;
              const existingProf = existingByName.get(prof.name.trim().toLowerCase());
              if (existingProf) {
                const updateRouting = resolvedRouting !== undefined;
                const nextRouting = updateRouting ? resolvedRouting : existingProf.memory_routing;
                const updRes = await client.query<PermissionProfileRow>(
                  `UPDATE permission_profiles
                   SET name = $3,
                       description = $4,
                       base_preset = $5,
                       allowed_scopes = $6::jsonb,
                       memory_routing = CASE WHEN $7::boolean THEN $8::jsonb ELSE memory_routing END,
                       allow_access_requests = $9,
                       updated_at = now()
                   WHERE id = $1 AND workspace_id = $2
                   RETURNING id, workspace_id, name, description, base_preset, allowed_scopes, memory_routing, allow_access_requests`,
                  [
                    existingProf.id,
                    targetWs.id,
                    prof.name.trim(),
                    prof.description.trim(),
                    prof.basePreset,
                    JSON.stringify(prof.allowedScopes),
                    updateRouting,
                    nextRouting ? JSON.stringify(nextRouting) : null,
                    allowAccessRequests,
                  ],
                );
                if (updRes.rows[0]) {
                  await syncBoundAgentsForProfile(client, targetWs.id, updRes.rows[0]);
                }
              } else {
                await client.query(
                  `INSERT INTO permission_profiles (workspace_id, name, description, base_preset, allowed_scopes, memory_routing, allow_access_requests)
                   VALUES ($1, $2, $3, $4, $5::jsonb, $6::jsonb, $7)`,
                  [
                    targetWs.id,
                    prof.name.trim(),
                    prof.description.trim(),
                    prof.basePreset,
                    JSON.stringify(prof.allowedScopes),
                    resolvedRouting ? JSON.stringify(resolvedRouting) : null,
                    allowAccessRequests,
                  ],
                );
              }
            }

            await client.query(
              'UPDATE workspaces SET starter_profiles_seeded = true WHERE id = $1 AND starter_profiles_seeded = false',
              [targetWs.id],
            );
          }

          // 4. Semantic Firewall Config & Hooks (preserves webhook_secret_hmac)
          if (sections.firewall && entry.firewall) {
            const fw = entry.firewall;
            if (fw.webhookUrl) {
              assertSafeWebhookUrlSyntax(fw.webhookUrl);
            }
            for (const hook of fw.hooks) {
              if (hook.handler.type === 'webhook' && hook.handler.url) {
                assertSafeWebhookUrlSyntax(hook.handler.url);
              }
            }
            const allowImportedSidecar = !hostedMode && human.role === 'owner';
            const importedSidecarUrl = allowImportedSidecar ? (fw.sidecarUrl ?? null) : null;
            await client.query(
              `INSERT INTO workspace_firewall_configs (
                 workspace_id, enabled, mode, provider, sidecar_url,
                 cloudflare_account_id, cloudflare_model, webhook_url,
                 zdr_mode, task_scope, hooks, updated_at
               ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10::jsonb,$11::jsonb,now())
               ON CONFLICT (workspace_id) DO UPDATE SET
                 enabled = EXCLUDED.enabled,
                 mode = EXCLUDED.mode,
                 provider = EXCLUDED.provider,
                 sidecar_url = CASE WHEN $12 THEN EXCLUDED.sidecar_url ELSE workspace_firewall_configs.sidecar_url END,
                 cloudflare_account_id = EXCLUDED.cloudflare_account_id,
                 cloudflare_model = EXCLUDED.cloudflare_model,
                 webhook_url = EXCLUDED.webhook_url,
                 zdr_mode = EXCLUDED.zdr_mode,
                 task_scope = EXCLUDED.task_scope,
                 hooks = EXCLUDED.hooks,
                 updated_at = now()`,
              [
                targetWs.id,
                fw.enabled,
                fw.mode,
                fw.provider,
                importedSidecarUrl,
                fw.cloudflareAccountId ?? null,
                fw.cloudflareModel ?? null,
                fw.webhookUrl ?? null,
                fw.zdrMode,
                fw.taskScope ? JSON.stringify(fw.taskScope) : null,
                JSON.stringify(fw.hooks),
                allowImportedSidecar,
              ],
            );
          }

          // 5. Inert Skills
          if (sections.skills && entry.skills) {
            for (const sk of entry.skills) {
              const versionHash = computeSkillVersionHash(sk.slug, sk.skillMarkdown, sk.referenceFiles);
              const resolvedVaultId = sk.vaultSlug ? (vaultSlugToId.get(sk.vaultSlug) ?? defaultVault.id) : null;
              const skUpsert = await client.query<{ id: string }>(
                `INSERT INTO skills (workspace_id, vault_id, slug, name, description, current_version_hash)
                 VALUES ($1, $2, $3, $4, $5, $6)
                 ON CONFLICT (workspace_id, slug) DO UPDATE SET
                   vault_id = COALESCE(EXCLUDED.vault_id, skills.vault_id),
                   name = EXCLUDED.name,
                   description = EXCLUDED.description,
                   current_version_hash = EXCLUDED.current_version_hash,
                   updated_at = now()
                 RETURNING id`,
                [targetWs.id, resolvedVaultId, sk.slug, sk.name, sk.description ?? '', versionHash],
              );
              const skillId = skUpsert.rows[0]!.id;
              const verRes = await client.query<{ id: string }>(
                `INSERT INTO skill_versions (workspace_id, skill_id, version_hash, skill_markdown)
                 VALUES ($1, $2, $3, $4)
                 ON CONFLICT (skill_id, version_hash) DO NOTHING
                 RETURNING id`,
                [targetWs.id, skillId, versionHash, sk.skillMarkdown],
              );
              if (verRes.rows[0]) {
                for (const f of sk.referenceFiles) {
                  await client.query(
                    `INSERT INTO skill_assets (workspace_id, skill_id, version_hash, file_path, content, executable_blocked)
                     VALUES ($1, $2, $3, $4, $5, false)`,
                    [targetWs.id, skillId, versionHash, f.path, f.content],
                  );
                }
              }
            }
          }

          // 6. Memories
          if (sections.memories && plan.memoriesToInsert.length > 0) {
            for (const mem of plan.memoriesToInsert) {
              const resolvedVaultId = mem.vaultSlug
                ? (vaultSlugToId.get(mem.vaultSlug) ?? defaultVault.id)
                : defaultVault.id;
              const fullText = `${mem.title}\n${mem.content}`;
              const entities = extractEntities(fullText).map((e) => e.text);
              const mRes = await client.query<{ id: string }>(
                `INSERT INTO memories (
                   workspace_id, vault_id, scope, category, classification, trust_status,
                   source_origin, source_ref, title, content, contains_secret_warning,
                   expires_at, entities, pinned
                 ) VALUES ($1,$2,$3,$4,$5,$6,'import',$7,$8,$9,false,$10,$11::jsonb,$12)
                 RETURNING id`,
                [
                  targetWs.id,
                  resolvedVaultId,
                  mem.scope,
                  mem.category,
                  mem.classification,
                  mem.trustStatus,
                  mem.sourceRef ?? 'backup-import',
                  mem.title,
                  mem.content,
                  mem.expiresAt ? new Date(mem.expiresAt) : null,
                  JSON.stringify(entities),
                  mem.pinned,
                ],
              );
              await client.query(
                `INSERT INTO memory_versions (workspace_id, memory_id, revision, title, content, changed_by)
                 VALUES ($1, $2, 1, $3, $4, $5)`,
                [targetWs.id, mRes.rows[0]!.id, mem.title, mem.content, human.userId],
              );
            }
          }

          await client.query(
            `INSERT INTO audit_events (workspace_id, event_type, actor_type, actor_id, trace_id, metadata)
             VALUES ($1, 'backup.imported', 'human', $2, $3, $4::jsonb)`,
            [
              targetWs.id,
              human.userId,
              req.id,
              JSON.stringify({
                mode,
                checksumStatus,
                policyApplied: plan.policyApplied,
                profiles: plan.preview.profiles,
                firewallApplied: plan.preview.firewall.applied,
                memoryVaults: plan.preview.memoryVaults,
                skillsUpserted: plan.preview.skills.upserted,
                memoriesImported: plan.preview.memories.imported,
              }),
            ],
          );

          return {
            ...plan.preview,
            workspaceId: targetWs.id,
            workspaceSlug: targetWs.slug,
            workspaceName: targetWs.name,
            action: targetWs.created ? 'created' : 'updated',
            policy: {
              ...plan.preview.policy,
              previousRevision: targetWs.created ? null : prevPolicyRev ?? plan.preview.policy.previousRevision,
              newRevision: plan.policyApplied ? newPolicyRev : plan.preview.policy.newRevision,
            },
          };
        },
        { role: 'glassgate_app' },
      );

      finalResults.push(committed);
    }

    telemetry.capture('backup_imported', {
      dry_run: false,
      mode,
      workspace_count: finalResults.length,
    });

    return {
      dryRun: false,
      mode,
      checksumStatus,
      instanceSettingsApplied: instanceSettingsWillApply,
      workspaces: finalResults,
    };
  });
}
