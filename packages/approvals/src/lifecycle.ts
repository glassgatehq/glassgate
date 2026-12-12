import type { Pool, PoolClient } from 'pg';
import crypto from 'node:crypto';
import {
  serializeApprovalChallenge,
  type ApprovalChallengePayload,
  type ApprovalProof,
  type FirewallHook,
  type GrantMode,
  type GrantTargetKind,
  type MemoryRoutingRule,
} from '@glassgate/contracts';
import { verifyApprovalSignature } from '@glassgate/auth';
import { withWorkspaceTransaction } from '@glassgate/database';
import {
  defaultWorkspaceHooks,
  describeConnectionBoundary,
  extractEndpointHost,
  mergeDefaultSemanticHooks,
} from '@glassgate/firewall';
import { analyzeProfileChange, type WorkspaceSafetyCeiling } from '@glassgate/policy';

export interface SecurityState {
  securityEpoch: number;
  lockedDown: boolean;
  reason: string | null;
}

export interface WorkspaceLockdownState {
  workspaceId: string;
  suspended: boolean;
  reason: string | null;
  securityEpoch: number;
  globalLockedDown: boolean;
}

export async function getSecurityState(client: PoolClient | Pool): Promise<SecurityState> {
  const res = await client.query<{
    security_epoch: string;
    locked_down: boolean;
    reason: string | null;
  }>('SELECT security_epoch, locked_down, reason FROM security_state WHERE id = 1');
  const row = res.rows[0];
  if (!row) {
    return { securityEpoch: 1, lockedDown: false, reason: null };
  }
  return {
    securityEpoch: Number(row.security_epoch),
    lockedDown: row.locked_down,
    reason: row.reason,
  };
}

export const APPROVAL_TTL_DEFAULTS = {
  write_mutation: 86_400, // 24 hours — async writes dispatch server-side on approval
  access_request_write: 86_400, // 24 hours — access unlock applies on approval
  access_request_read: 86_400, // 24 hours — read access unlock applies on approval
  gated_read: 3_600, // 1 hour — live agent reads (expired reads remain recoverable via recover-lease)
  firewall_flagged: 1_800, // 30 minutes — suspicious/DLP/taint alerts stay short-lived
  diagnostic: 300, // 5 minutes — diagnostic pings
  mcp_tool_trust: 86_400, // 24 hours — flagged/mutated upstream tool schema review
} as const;

/**
 * Single-use execution grants are consumed immediately upon approval (server-side dispatch
 * or immediate agent pickup), so they stay short-lived independently of how long the
 * pending approval waited for human review.
 */
export const EXECUTION_GRANT_TTL_SECONDS = 120;

const LEGACY_STARTER_WRITE_RULE_IDS = new Set([
  'ws-bal-mcp-w',
  'rule-mcp-write',
  'rule-github-issue-create',
]);

function isLegacyStarterWriteRule(ruleId: string | null | undefined): boolean {
  if (!ruleId) return false;
  return (
    LEGACY_STARTER_WRITE_RULE_IDS.has(ruleId) ||
    ruleId.endsWith('-bal-mcp-w') ||
    ruleId.endsWith('-bal-gh-w')
  );
}

export function computeExecutionGrantExpiresAt(nowMs = Date.now()): string {
  return new Date(nowMs + EXECUTION_GRANT_TTL_SECONDS * 1000).toISOString();
}

export function resolveApprovalTtlSeconds(input: {
  action: string;
  trustedFacts?: Record<string, unknown> | null;
  resultSummary?: Record<string, unknown> | null;
  ruleTtlSeconds?: number | null;
  matchedRuleId?: string | null;
}): number {
  const policy = determineGrantPolicy({
    action: input.action,
    trustedFacts: input.trustedFacts,
    resultSummary: input.resultSummary,
  });
  const isToolTrust =
    input.action === 'mcp.tool.trust' || input.resultSummary?.kind === 'mcp_tool_trust';
  const categoryDefault = isToolTrust
    ? APPROVAL_TTL_DEFAULTS.mcp_tool_trust
    : APPROVAL_TTL_DEFAULTS[policy.category];

  // Workspaces created before per-category TTLs stamped ttlSeconds: 300 on built-in write starter
  // rules. Upgrade those legacy starter rules silently to the category default while preserving
  // any explicit custom policy rule TTL.
  const rawRuleTtl =
    typeof input.ruleTtlSeconds === 'number' && Number.isFinite(input.ruleTtlSeconds)
      ? input.ruleTtlSeconds
      : null;
  const effectiveRuleTtl =
    rawRuleTtl === 300 &&
    policy.category === 'write_mutation' &&
    isLegacyStarterWriteRule(input.matchedRuleId)
      ? null
      : rawRuleTtl;

  let ttl = effectiveRuleTtl ?? categoryDefault;

  // Tighten-only caps: Firewall-flagged calls must never inherit
  // a long async-write TTL from an underlying policy rule.
  if (policy.category === 'firewall_flagged') {
    ttl = Math.min(ttl, APPROVAL_TTL_DEFAULTS.firewall_flagged);
  }

  return Math.min(Math.max(Math.round(ttl), 30), 86_400);
}

export interface CreateApprovalInput {
  workspaceId: string;
  invocationId: string;
  subjectId: string;
  action: string;
  resourceSummary: string;
  destination: string;
  keyFingerprint?: string | null;
  operationDigest: string;
  policyRevision: number;
  securityEpoch: number;
  trustedFacts: Record<string, unknown>;
  agentReportedReason?: string | null;
  ttlSeconds?: number;
}

export async function createPendingApproval(
  client: PoolClient,
  input: CreateApprovalInput,
): Promise<{ approvalId: string; nonce: string; expiresAt: string; ttlSeconds: number }> {
  const ttl = resolveApprovalTtlSeconds({
    action: input.action,
    trustedFacts: input.trustedFacts,
    ruleTtlSeconds: input.ttlSeconds,
  });
  const nonce = crypto.randomBytes(24).toString('hex');
  const expiresAt = new Date(Date.now() + ttl * 1000).toISOString();

  const res = await client.query<{ id: string }>(
    `INSERT INTO approvals (
       workspace_id, invocation_id, subject_id, action, resource_summary,
       destination, key_fingerprint, operation_digest, policy_revision,
       security_epoch, nonce, status, trusted_facts, agent_reported_reason, expires_at
     ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,'pending',$12::jsonb,$13,$14)
     RETURNING id`,
    [
      input.workspaceId,
      input.invocationId,
      input.subjectId,
      input.action,
      input.resourceSummary,
      input.destination,
      input.keyFingerprint ?? null,
      input.operationDigest,
      input.policyRevision,
      input.securityEpoch,
      nonce,
      JSON.stringify(input.trustedFacts),
      input.agentReportedReason ?? null,
      expiresAt,
    ],
  );
  const approvalId = res.rows[0]!.id;

  await client.query(
    `INSERT INTO outbox_events (workspace_id, event_type, payload)
     VALUES ($1, 'approval.created', $2::jsonb)`,
    [
      input.workspaceId,
      JSON.stringify({
        approvalId,
        invocationId: input.invocationId,
        action: input.action,
        resourceSummary: input.resourceSummary,
        expiresAt,
      }),
    ],
  );

  // Enqueue APNs notification job (opaque payload only)
  await client.query(
    `INSERT INTO jobs (workspace_id, job_type, payload, idempotency_key)
     VALUES ($1, 'apns.notify_approval', $2::jsonb, $3)
     ON CONFLICT (idempotency_key) DO NOTHING`,
    [
      input.workspaceId,
      JSON.stringify({ approvalId, action: input.action }),
      `apns:approval:${approvalId}`,
    ],
  );

  return { approvalId, nonce, expiresAt, ttlSeconds: ttl };
}

export type ApprovalActionCategory =
  | 'gated_read'
  | 'access_request_read'
  | 'access_request_write'
  | 'write_mutation'
  | 'firewall_flagged'
  | 'diagnostic';

export interface GrantPolicyInfo {
  category: ApprovalActionCategory;
  permittedGrantModes: GrantMode[];
  defaultGrantMode: GrantMode;
  recoverableWhenExpired: boolean;
  targetKind: GrantTargetKind;
  defaultTargetId: string;
  accessMode: 'read' | 'propose' | 'write';
  provider?: string;
  connectionId?: string;
  toolName?: string;
}

const READ_BUILTIN_TOOLS = new Set([
  'github_read_file',
  'memory_core',
  'memory_search',
  'memory_get',
  'memory_bank_read',
  'skill_list',
  'skill_get',
]);

export function determineGrantPolicy(input: {
  action: string;
  trustedFacts?: Record<string, unknown> | null;
  resultSummary?: Record<string, unknown> | null;
  safetyCeiling?: WorkspaceSafetyCeiling;
}): GrantPolicyInfo {
  const facts = input.trustedFacts ?? {};
  const summary = input.resultSummary ?? {};
  const ceiling = input.safetyCeiling ?? 'none';

  const toolName =
    typeof facts.tool === 'string'
      ? facts.tool
      : typeof summary.toolName === 'string'
        ? summary.toolName
        : undefined;
  const provider =
    typeof facts.provider === 'string'
      ? facts.provider
      : typeof summary.provider === 'string'
        ? summary.provider
        : input.action.startsWith('github.')
          ? 'github'
          : input.action.startsWith('memory.')
            ? 'memory'
            : undefined;
  const connectionId =
    typeof facts.connectionId === 'string' && facts.connectionId
      ? facts.connectionId
      : typeof summary.connectionId === 'string' && summary.connectionId
        ? summary.connectionId
        : undefined;

  if (facts.firewallAlert) {
    const alertObj =
      typeof facts.firewallAlert === 'object' && facts.firewallAlert !== null
        ? (facts.firewallAlert as Record<string, unknown>)
        : null;
    const fwConnId =
      connectionId ??
      (alertObj && typeof alertObj.connectionId === 'string' && alertObj.connectionId
        ? alertObj.connectionId
        : undefined);
    const isSoftTrustable = Boolean(
      ceiling === 'none' &&
        alertObj?.softCheck === true &&
        alertObj?.canTrustConnection === true &&
        fwConnId,
    );
    const permittedGrantModes: GrantMode[] = isSoftTrustable
      ? ['once', 'lease_calls_5', 'lease_15m', 'lease_1h', 'trust_connection']
      : ['once'];
    return {
      category: 'firewall_flagged',
      permittedGrantModes,
      defaultGrantMode: 'once',
      recoverableWhenExpired: false,
      targetKind: isSoftTrustable && fwConnId ? 'connection' : 'tool',
      defaultTargetId:
        isSoftTrustable && fwConnId
          ? fwConnId
          : fwConnId && toolName
            ? `${fwConnId}:${toolName}`
            : input.action,
      accessMode: summary.accessMode === 'read' ? 'read' : 'write',
      provider,
      connectionId: fwConnId,
      toolName,
    };
  }

  if (
    input.action === 'glassgate.test.approval' ||
    facts.kind === 'diagnostic_test' ||
    input.action === 'mcp.tool.trust' ||
    summary.kind === 'mcp_tool_trust'
  ) {
    return {
      category: 'diagnostic',
      permittedGrantModes: ['once'],
      defaultGrantMode: 'once',
      recoverableWhenExpired: false,
      targetKind: 'tool',
      defaultTargetId: input.action,
      accessMode: 'write',
    };
  }

  if (input.action === 'profile.access.request' || summary.kind === 'access_request') {
    const accessLevel =
      facts.accessLevel === 'read' || summary.accessLevel === 'read' ? 'read' : 'ask_writes';
    const targetId = connectionId ?? provider ?? 'unknown';
    if (accessLevel === 'read') {
      return {
        category: 'access_request_read',
        permittedGrantModes: ['lease_15m', 'lease_1h', 'agent_always', 'profile_always'],
        defaultGrantMode: 'lease_15m',
        recoverableWhenExpired: true,
        targetKind: 'connection',
        defaultTargetId: targetId,
        accessMode: 'read',
        provider,
        connectionId,
      };
    }
    return {
      category: 'access_request_write',
      permittedGrantModes: ['once', 'agent_always', 'profile_always'],
      defaultGrantMode: 'agent_always',
      recoverableWhenExpired: false,
      targetKind: 'connection',
      defaultTargetId: targetId,
      accessMode: 'write',
      provider,
      connectionId,
    };
  }

  const isMemoryRead =
    input.action === 'memory.search' ||
    input.action === 'memory.bank.read' ||
    (toolName ? ['memory_core', 'memory_search', 'memory_get', 'memory_bank_read'].includes(toolName) : false);

  if (isMemoryRead) {
    const vaultId =
      typeof facts.vaultId === 'string' && facts.vaultId
        ? facts.vaultId
        : typeof (summary.args as Record<string, unknown> | undefined)?.vaultId === 'string'
          ? String((summary.args as Record<string, unknown>).vaultId)
          : '*';
    return {
      category: 'gated_read',
      permittedGrantModes: ['once', 'lease_calls_5', 'lease_15m', 'lease_1h', 'agent_always', 'profile_always'],
      defaultGrantMode: 'lease_15m',
      recoverableWhenExpired: true,
      targetKind: 'memory_vault',
      defaultTargetId: vaultId,
      accessMode: 'read',
      provider: 'memory',
      toolName,
    };
  }

  const isReadTool =
    summary.accessMode === 'read' ||
    input.action === 'mcp.read' ||
    input.action === 'github.repo.read' ||
    input.action === 'skills.read' ||
    (toolName ? READ_BUILTIN_TOOLS.has(toolName) : false);

  if (isReadTool) {
    const targetKind: GrantTargetKind =
      input.action === 'skills.read' ? 'tool' : 'connection';
    const defaultTargetId =
      input.action === 'skills.read'
        ? 'skills:read'
        : connectionId ?? provider ?? input.action;
    return {
      category: 'gated_read',
      permittedGrantModes: ['once', 'lease_calls_5', 'lease_15m', 'lease_1h', 'agent_always', 'profile_always'],
      defaultGrantMode: 'lease_15m',
      recoverableWhenExpired: true,
      targetKind,
      defaultTargetId,
      accessMode: 'read',
      provider,
      connectionId,
      toolName,
    };
  }

  // Write / mutation
  const lockedHighImpact = facts.lockedHighImpact === true;
  const actionImpact = typeof facts.actionImpact === 'string' ? facts.actionImpact : undefined;
  const isRoutineMcpWrite =
    ceiling === 'none' &&
    input.action.startsWith('mcp.') &&
    !lockedHighImpact &&
    (!actionImpact || actionImpact === 'low');
  const canToolAlways =
    ceiling === 'none' &&
    !lockedHighImpact &&
    actionImpact !== 'destructive' &&
    actionImpact !== 'financial_or_infra' &&
    (input.action.startsWith('mcp.') || input.action === 'github.issue.create');
  const writeTargetId =
    connectionId && toolName
      ? `${connectionId}:${toolName}`
      : provider && toolName
        ? `${provider}:${toolName}`
        : input.action;
  const permittedWriteModes: GrantMode[] = isRoutineMcpWrite
    ? [
        'once',
        'lease_calls_5',
        'lease_15m',
        'lease_1h',
        'tool_always',
        ...(connectionId ? (['agent_always', 'profile_always'] as GrantMode[]) : []),
      ]
    : canToolAlways
      ? ['once', 'tool_always']
      : ['once'];
  return {
    category: 'write_mutation',
    permittedGrantModes: permittedWriteModes,
    defaultGrantMode: 'once',
    recoverableWhenExpired: false,
    targetKind: isRoutineMcpWrite && connectionId ? 'connection' : 'tool',
    defaultTargetId: isRoutineMcpWrite && connectionId ? connectionId : writeTargetId,
    accessMode: 'write',
    provider,
    connectionId,
    toolName,
  };
}

export function resolveGrantTargetString(
  policy: GrantPolicyInfo,
  grantMode: GrantMode,
  requestedGrantTarget?: string,
): { targetKind: GrantTargetKind; targetId: string; accessMode: 'read' | 'propose' | 'write'; grantTarget?: string } {
  if (grantMode === 'once') {
    return {
      targetKind: policy.targetKind,
      targetId: policy.defaultTargetId,
      accessMode: policy.accessMode,
      grantTarget: undefined,
    };
  }

  if (grantMode === 'trust_connection') {
    const id = policy.connectionId ?? policy.defaultTargetId;
    const expected = `firewall_private:${id}`;
    if (requestedGrantTarget && requestedGrantTarget !== expected) {
      throw new ApprovalError(
        'INVALID_GRANT_TARGET',
        'Requested grantTarget does not match this approval connection scope',
      );
    }
    return {
      targetKind: 'connection',
      targetId: id,
      accessMode: policy.accessMode,
      grantTarget: expected,
    };
  }

  const derivedToolId =
    policy.connectionId && policy.toolName
      ? `${policy.connectionId}:${policy.toolName}`
      : policy.provider && policy.toolName
        ? `${policy.provider}:${policy.toolName}`
        : policy.defaultTargetId;

  if (grantMode === 'tool_always') {
    const expected = `tool:${derivedToolId}`;
    if (requestedGrantTarget && requestedGrantTarget !== expected) {
      throw new ApprovalError(
        'INVALID_GRANT_TARGET',
        'Requested grantTarget cannot widen or alter a tool_always approval',
      );
    }
    return {
      targetKind: 'tool',
      targetId: derivedToolId,
      accessMode: 'write',
      grantTarget: expected,
    };
  }

  const defaultGrantTarget = `${policy.targetKind}:${policy.defaultTargetId}`;

  if (requestedGrantTarget) {
    if (requestedGrantTarget === defaultGrantTarget) {
      return {
        targetKind: policy.targetKind,
        targetId: policy.defaultTargetId,
        accessMode: policy.accessMode,
        grantTarget: defaultGrantTarget,
      };
    }

    // Only permit narrowing a connection-scoped approval down to this approval's own specific tool
    const allowedNarrowToolTargets = new Set<string>();
    if (policy.targetKind === 'connection' && policy.toolName) {
      if (policy.connectionId) {
        allowedNarrowToolTargets.add(`tool:${policy.connectionId}:${policy.toolName}`);
      }
      if (policy.provider) {
        allowedNarrowToolTargets.add(`tool:${policy.provider}:${policy.toolName}`);
      }
    }
    if (allowedNarrowToolTargets.has(requestedGrantTarget)) {
      return {
        targetKind: 'tool',
        targetId: requestedGrantTarget.slice('tool:'.length),
        accessMode: policy.accessMode,
        grantTarget: requestedGrantTarget,
      };
    }

    throw new ApprovalError(
      'INVALID_GRANT_TARGET',
      'Requested grantTarget is outside the scope of this approval',
    );
  }

  return {
    targetKind: policy.targetKind,
    targetId: policy.defaultTargetId,
    accessMode: policy.accessMode,
    grantTarget: defaultGrantTarget,
  };
}

export interface BuildApprovalChallengeOptions {
  grantMode?: GrantMode;
  grantTarget?: string;
  recoverExpiredRead?: boolean;
  userId?: string;
}

export async function buildApprovalChallenge(
  pool: Pool,
  workspaceId: string,
  approvalId: string,
  instanceId: string,
  options: BuildApprovalChallengeOptions = {},
): Promise<{
  challenge: ApprovalChallengePayload;
  canonicalChallenge: string;
  revision: number;
  grantPolicy: GrantPolicyInfo;
}> {
  return withWorkspaceTransaction(pool, workspaceId, async (client) => {
    const sec = await getSecurityState(client);
    if (sec.lockedDown) {
      throw new ApprovalError('LOCKDOWN_ACTIVE', 'Cannot issue approval challenge while security lockdown is active');
    }

    const res = await client.query<{
      id: string;
      workspace_id: string;
      subject_id: string;
      action: string;
      resource_summary: string;
      destination: string;
      key_fingerprint: string | null;
      operation_digest: string;
      policy_revision: number;
      security_epoch: string;
      nonce: string;
      revision: number;
      status: string;
      trusted_facts: Record<string, unknown> | null;
      expires_at: Date;
      result_summary: Record<string, unknown> | null;
      safety_ceiling: WorkspaceSafetyCeiling;
      workspace_suspended: boolean;
    }>(
      `SELECT a.*, i.result_summary, COALESCE(w.safety_ceiling, 'none') AS safety_ceiling, w.suspended AS workspace_suspended
       FROM approvals a
       JOIN invocations i ON i.id = a.invocation_id AND i.workspace_id = a.workspace_id
       JOIN workspaces w ON w.id = a.workspace_id
       WHERE a.id = $1 AND a.workspace_id = $2`,
      [approvalId, workspaceId],
    );
    const row = res.rows[0];
    if (!row) {
      throw new ApprovalError('NOT_FOUND', 'Approval request not found');
    }
    if (row.workspace_suspended) {
      throw new ApprovalError('WORKSPACE_SUSPENDED', 'Cannot issue approval challenge while AI access is paused');
    }

    const grantPolicy = determineGrantPolicy({
      action: row.action,
      trustedFacts: row.trusted_facts,
      resultSummary: row.result_summary,
      safetyCeiling: row.safety_ceiling,
    });

    const requestedGrantMode: GrantMode = options.grantMode ?? 'once';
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

    if (requestedGrantMode === 'profile_always' || requestedGrantMode === 'trust_connection') {
      if (options.userId) {
        const memRes = await client.query<{ role: string }>(
          'SELECT role FROM workspace_members WHERE workspace_id = $1 AND user_id = $2',
          [workspaceId, options.userId],
        );
        if (memRes.rows[0]?.role !== 'owner') {
          throw new ApprovalError(
            'FORBIDDEN',
            requestedGrantMode === 'trust_connection'
              ? 'Only workspace owners can mark connections as Private in the Firewall'
              : 'Only workspace owners can update shared Security Profiles',
          );
        }
      }
    }

    const resolvedTarget = resolveGrantTargetString(grantPolicy, requestedGrantMode, options.grantTarget);

    if (options.recoverExpiredRead) {
      if (!grantPolicy.recoverableWhenExpired) {
        throw new ApprovalError(
          'RECOVERY_NOT_PERMITTED',
          'Only expired read and read-access requests can be recovered as a read lease',
        );
      }
      if (row.status === 'pending' && row.expires_at.getTime() <= Date.now()) {
        await client.query("UPDATE approvals SET status = 'expired' WHERE id = $1", [row.id]);
        await client.query("UPDATE invocations SET state = 'expired', updated_at = now() WHERE id = (SELECT invocation_id FROM approvals WHERE id = $1)", [row.id]);
      } else if (row.status !== 'expired') {
        throw new ApprovalError('INVALID_STATE', `Approval is ${row.status}, not expired`);
      }
      if (
        requestedGrantMode !== 'lease_15m' &&
        requestedGrantMode !== 'lease_1h' &&
        requestedGrantMode !== 'agent_always'
      ) {
        throw new ApprovalError('GRANT_MODE_NOT_PERMITTED', 'Expired read recovery requires lease_15m, lease_1h, or agent_always');
      }
      if (Number(row.security_epoch) !== sec.securityEpoch) {
        throw new ApprovalError('EPOCH_MISMATCH', 'Security epoch changed since request was created');
      }
      const recoveryNonce = crypto.randomBytes(24).toString('hex');
      const recoveryExpiresAt = new Date(Date.now() + 120_000);
      await client.query(
        'UPDATE approvals SET recovery_nonce = $2, recovery_nonce_expires_at = $3 WHERE id = $1',
        [row.id, recoveryNonce, recoveryExpiresAt.toISOString()],
      );
      const challenge: ApprovalChallengePayload = {
        approvalId: row.id,
        workspaceId: row.workspace_id,
        instanceId,
        operationDigest: row.operation_digest,
        subjectId: row.subject_id,
        action: row.action,
        resourceSummary: row.resource_summary,
        destination: row.destination,
        keyFingerprint: row.key_fingerprint,
        policyRevision: row.policy_revision,
        securityEpoch: sec.securityEpoch,
        nonce: recoveryNonce,
        expiresAt: recoveryExpiresAt.toISOString(),
        purpose: 'execution_approval',
        grantMode: requestedGrantMode,
        ...(resolvedTarget.grantTarget ? { grantTarget: resolvedTarget.grantTarget } : {}),
      };
      return {
        challenge,
        canonicalChallenge: serializeApprovalChallenge(challenge),
        revision: row.revision,
        grantPolicy,
      };
    }

    if (row.status !== 'pending') {
      throw new ApprovalError('INVALID_STATE', `Approval is already ${row.status}`);
    }
    if (row.expires_at.getTime() <= Date.now()) {
      throw new ApprovalError('EXPIRED', 'Approval request has expired');
    }

    const challenge: ApprovalChallengePayload = {
      approvalId: row.id,
      workspaceId: row.workspace_id,
      instanceId,
      operationDigest: row.operation_digest,
      subjectId: row.subject_id,
      action: row.action,
      resourceSummary: row.resource_summary,
      destination: row.destination,
      keyFingerprint: row.key_fingerprint,
      policyRevision: row.policy_revision,
      securityEpoch: Number(row.security_epoch),
      nonce: row.nonce,
      expiresAt: row.expires_at.toISOString(),
      purpose: 'execution_approval',
      ...(requestedGrantMode !== 'once'
        ? {
            grantMode: requestedGrantMode,
            ...(resolvedTarget.grantTarget ? { grantTarget: resolvedTarget.grantTarget } : {}),
          }
        : {}),
    };
    return {
      challenge,
      canonicalChallenge: serializeApprovalChallenge(challenge),
      revision: row.revision,
      grantPolicy,
    };
  }, { role: 'glassgate_app' });
}

export class ApprovalError extends Error {
  constructor(
    public readonly code:
      | 'NOT_FOUND'
      | 'INVALID_STATE'
      | 'EXPIRED'
      | 'LOCKDOWN_ACTIVE'
      | 'WORKSPACE_SUSPENDED'
      | 'EPOCH_MISMATCH'
      | 'REVISION_CONFLICT'
      | 'INVALID_PROOF'
      | 'DEVICE_REVOKED'
      | 'GRANT_CONSUMED'
      | 'GRANT_MODE_NOT_PERMITTED'
      | 'INVALID_GRANT_TARGET'
      | 'FORBIDDEN'
      | 'FEATURE_DISABLED'
      | 'SAFETY_CEILING_EXCEEDED'
      | 'RECOVERY_NOT_PERMITTED',
    message: string,
  ) {
    super(message);
  }
}

export interface AppliedRuleResult {
  ruleId: string | null;
  appliedGrantMode: GrantMode;
  grantScope: string | null;
  updatedProfileId?: string | null;
}

export async function applyApprovalGrantRule(
  client: PoolClient,
  params: {
    workspaceId: string;
    approvalId: string;
    agentId: string | null;
    securityEpoch: number;
    grantMode: GrantMode;
    grantPolicy: GrantPolicyInfo;
    grantTarget?: string;
    userId?: string | null;
    deviceId?: string | null;
  },
): Promise<AppliedRuleResult> {
  let effectiveMode = params.grantMode;

  // Backward compatibility: legacy callers approving `request_access` without specifying a grantMode
  // pass 'once', which maps to the category's default rule (15m read lease or ask_writes unlock).
  if (
    effectiveMode === 'once' &&
    (params.grantPolicy.category === 'access_request_read' || params.grantPolicy.category === 'access_request_write')
  ) {
    effectiveMode = params.grantPolicy.defaultGrantMode;
  }

  if (effectiveMode === 'once') {
    return { ruleId: null, appliedGrantMode: 'once', grantScope: null };
  }

  if (!params.agentId) {
    return { ruleId: null, appliedGrantMode: effectiveMode, grantScope: null };
  }

  const resolved = resolveGrantTargetString(params.grantPolicy, effectiveMode, params.grantTarget);

  if (effectiveMode === 'trust_connection') {
    if (params.userId) {
      const memRes = await client.query<{ role: string }>(
        'SELECT role FROM workspace_members WHERE workspace_id = $1 AND user_id = $2',
        [params.workspaceId, params.userId],
      );
      if (memRes.rows[0]?.role !== 'owner') {
        throw new ApprovalError('FORBIDDEN', 'Only workspace owners can mark connections as Private in the Firewall');
      }
    }
    const targetConnId = params.grantPolicy.connectionId ?? resolved.targetId;
    const connRes = await client.query<{
      id: string;
      provider: string;
      display_name: string;
      base_url: string | null;
    }>(
      "SELECT id, provider, display_name, base_url FROM connections WHERE id = $1 AND workspace_id = $2 AND status = 'active'",
      [targetConnId, params.workspaceId],
    );
    const connRow = connRes.rows[0];
    if (!connRow) {
      throw new ApprovalError('NOT_FOUND', 'Connection not found');
    }
    const boundaryInfo = describeConnectionBoundary({
      provider: connRow.provider,
      endpointHost: extractEndpointHost(connRow.base_url),
      connectionId: connRow.id,
    });
    if (boundaryInfo.lockedHighImpact) {
      throw new ApprovalError(
        'GRANT_MODE_NOT_PERMITTED',
        `${connRow.display_name} performs high-impact changes and cannot be marked Private`,
      );
    }

    const fwRes = await client.query<{
      enabled: boolean;
      mode: string;
      provider: string;
      sidecar_url: string | null;
      cloudflare_account_id: string | null;
      cloudflare_model: string | null;
      webhook_url: string | null;
      webhook_secret_hmac: string | null;
      zdr_mode: boolean;
      task_scope: unknown;
      hooks: FirewallHook[];
    }>(
      `SELECT enabled, mode, provider, sidecar_url, cloudflare_account_id, cloudflare_model,
              webhook_url, webhook_secret_hmac, zdr_mode, task_scope, hooks
       FROM workspace_firewall_configs
       WHERE workspace_id = $1
       FOR UPDATE`,
      [params.workspaceId],
    );
    const fwRow = fwRes.rows[0];
    const baseHooks: FirewallHook[] = fwRow?.hooks?.length
      ? mergeDefaultSemanticHooks(fwRow.hooks)
      : defaultWorkspaceHooks();
    let foundTaint = false;
    const nextHooks = baseHooks.map((h) => {
      if (h.handler.type !== 'taint_flow_check') return h;
      foundTaint = true;
      const trusted = new Set((h.handler.trustedConnections ?? []).filter((id) => id !== targetConnId));
      const strict = new Set((h.handler.strictConnections ?? []).filter((id) => id !== targetConnId));
      trusted.add(targetConnId);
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
            trustedConnections: [targetConnId],
            strictConnections: [],
          },
        });
      }
    }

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
        params.workspaceId,
        fwRow?.enabled ?? true,
        fwRow?.mode ?? 'enforce',
        fwRow?.provider ?? 'hybrid',
        fwRow?.sidecar_url ?? null,
        fwRow?.cloudflare_account_id ?? null,
        fwRow?.cloudflare_model ?? null,
        fwRow?.webhook_url ?? null,
        fwRow?.webhook_secret_hmac ?? null,
        fwRow?.zdr_mode ?? true,
        fwRow?.task_scope ? JSON.stringify(fwRow.task_scope) : null,
        JSON.stringify(nextHooks),
      ],
    );

    await client.query(
      `INSERT INTO outbox_events (workspace_id, event_type, payload)
       VALUES ($1, 'firewall.connection_trusted', $2::jsonb)`,
      [
        params.workspaceId,
        JSON.stringify({
          connectionId: targetConnId,
          provider: connRow.provider,
          boundary: 'private',
          approvalId: params.approvalId,
        }),
      ],
    );

    return {
      ruleId: null,
      appliedGrantMode: 'trust_connection',
      grantScope: `firewall_private:${targetConnId}`,
    };
  }

  if (effectiveMode === 'profile_always') {
    if (params.userId) {
      const memRes = await client.query<{ role: string }>(
        'SELECT role FROM workspace_members WHERE workspace_id = $1 AND user_id = $2',
        [params.workspaceId, params.userId],
      );
      if (memRes.rows[0]?.role !== 'owner') {
        throw new ApprovalError('FORBIDDEN', 'Only workspace owners can update shared Security Profiles');
      }
    }

    const agRes = await client.query<{ profile_id: string | null }>(
      `SELECT COALESCE(a.profile_id, b.profile_id) AS profile_id
       FROM agents a
       LEFT JOIN harness_workspace_bindings b ON b.agent_id = a.id AND b.workspace_id = a.workspace_id
       WHERE a.id = $1 AND a.workspace_id = $2
       LIMIT 1`,
      [params.agentId, params.workspaceId],
    );
    const profileId = agRes.rows[0]?.profile_id ?? null;
    if (!profileId) {
      throw new ApprovalError(
        'GRANT_MODE_NOT_PERMITTED',
        'Agent is not attached to a shared Security Profile; use "Always (this agent)" instead',
      );
    }

    const profRes = await client.query<{
      id: string;
      name: string;
      base_preset: 'read-only' | 'balanced' | 'custom';
      allowed_scopes: string[];
      memory_routing: MemoryRoutingRule | null;
    }>(
      `SELECT id, name, base_preset, allowed_scopes, memory_routing
       FROM permission_profiles
       WHERE id = $1 AND workspace_id = $2
       FOR UPDATE`,
      [profileId, params.workspaceId],
    );
    const prof = profRes.rows[0];
    if (!prof) {
      throw new ApprovalError('NOT_FOUND', 'Attached Security Profile not found');
    }

    const wsRes = await client.query<{ safety_ceiling: WorkspaceSafetyCeiling }>(
      "SELECT COALESCE(safety_ceiling, 'none') AS safety_ceiling FROM workspaces WHERE id = $1",
      [params.workspaceId],
    );
    const safetyCeiling = wsRes.rows[0]?.safety_ceiling ?? 'none';

    const connRes = await client.query<{ id: string; provider: string; display_name: string }>(
      "SELECT id, provider, display_name FROM connections WHERE workspace_id = $1 AND status = 'active'",
      [params.workspaceId],
    );

    const scopes = Array.isArray(prof.allowed_scopes) ? [...prof.allowed_scopes] : [];
    const nextSet = new Set(scopes);
    const provider = params.grantPolicy.provider;
    const connectionId = params.grantPolicy.connectionId;

    if (params.grantPolicy.targetKind === 'memory_vault') {
      nextSet.add('memory:read');
    } else if (params.grantPolicy.category === 'access_request_write' && (provider || connectionId)) {
      if (!nextSet.has('mcp:tools')) nextSet.add('mcp:tools');
      const matchingConns = connectionId
        ? connRes.rows.filter((x) => x.id === connectionId)
        : connRes.rows.filter((x) => x.provider === provider);
      for (const c of matchingConns) {
        nextSet.delete(`conn:${c.id}:off`);
        nextSet.delete(`conn:${c.id}:read`);
        nextSet.delete(`conn:${c.id}:ask`);
        nextSet.add(`conn:${c.id}:write`);
      }
      if (provider && !connectionId) {
        nextSet.delete(`app:${provider}:off`);
        nextSet.delete(`app:${provider}:read`);
      }
    } else if (params.grantPolicy.category === 'write_mutation' && (provider || connectionId)) {
      if (!nextSet.has('mcp:tools')) nextSet.add('mcp:tools');
      const matchingConns = connectionId
        ? connRes.rows.filter((c) => c.id === connectionId)
        : connRes.rows.filter((c) => c.provider === provider);
      for (const c of matchingConns) {
        nextSet.delete(`conn:${c.id}:off`);
        nextSet.delete(`conn:${c.id}:read`);
        nextSet.delete(`conn:${c.id}:write`);
        nextSet.delete(`conn:${c.id}:ask`);
        nextSet.add(`conn:${c.id}:allow`);
      }
      if (provider && !connectionId) {
        nextSet.delete(`app:${provider}:off`);
        nextSet.delete(`app:${provider}:read`);
        nextSet.delete(`app:${provider}:write`);
        nextSet.delete(`app:${provider}:ask`);
        nextSet.add(`app:${provider}:allow`);
      }
    } else if (provider || connectionId) {
      if (!nextSet.has('mcp:tools')) nextSet.add('mcp:tools');
      const matchingConns = connectionId
        ? connRes.rows.filter((c) => c.id === connectionId)
        : connRes.rows.filter((c) => c.provider === provider);
      for (const c of matchingConns) {
        const hasConnDisableOrAsk = nextSet.has(`conn:${c.id}:off`) || nextSet.has(`conn:${c.id}:ask`);
        const hasLegacyProviderRestrict =
          Boolean(connectionId) &&
          (nextSet.has(`app:${c.provider}:off`) || nextSet.has(`app:${c.provider}:ask`)) &&
          !nextSet.has(`conn:${c.id}:read`) &&
          !nextSet.has(`conn:${c.id}:write`) &&
          !nextSet.has(`conn:${c.id}:allow`);
        if (hasConnDisableOrAsk || hasLegacyProviderRestrict) {
          nextSet.delete(`conn:${c.id}:off`);
          nextSet.delete(`conn:${c.id}:ask`);
          nextSet.add(`conn:${c.id}:read`);
        }
      }
      if (provider && !connectionId) {
        if (nextSet.has(`app:${provider}:off`) || nextSet.has(`app:${provider}:ask`)) {
          nextSet.delete(`app:${provider}:off`);
          nextSet.delete(`app:${provider}:ask`);
          nextSet.add(`app:${provider}:read`);
        }
      }
    }

    const nextScopes = Array.from(nextSet);
    const nextPreset: 'read-only' | 'balanced' | 'custom' =
      params.grantPolicy.category === 'write_mutation' ||
      (prof.base_preset === 'read-only' && params.grantPolicy.category === 'access_request_write')
        ? 'custom'
        : prof.base_preset;

    const impact = analyzeProfileChange({
      beforePreset: prof.base_preset,
      beforeScopes: prof.allowed_scopes,
      beforeMemoryRouting: prof.memory_routing,
      afterPreset: nextPreset,
      afterScopes: nextScopes,
      afterMemoryRouting: prof.memory_routing,
      providers: connRes.rows.map((c) => ({ id: c.id, provider: c.provider, displayName: c.display_name })),
      linkedAgentNames: [],
      safetyCeiling,
    });
    if (impact.ceilingCheck.status !== 'within_boundary') {
      throw new ApprovalError('SAFETY_CEILING_EXCEEDED', impact.ceilingCheck.message);
    }

    await client.query(
      `UPDATE permission_profiles
       SET base_preset = $3, allowed_scopes = $4::jsonb, updated_at = now()
       WHERE id = $1 AND workspace_id = $2`,
      [profileId, params.workspaceId, nextPreset, JSON.stringify(nextScopes)],
    );
    const validConnIds = new Set(connRes.rows.map((c) => c.id));
    for (const s of nextScopes) {
      const m = /^conn:([0-9a-fA-F-]{36}):(off|read|write|ask|allow)$/.exec(s);
      if (!m || !validConnIds.has(m[1]!)) continue;
      await client.query(
        `INSERT INTO profile_account_grants (workspace_id, profile_id, connection_id, access_mode, updated_at)
         VALUES ($1, $2, $3, $4, now())
         ON CONFLICT (workspace_id, profile_id, connection_id)
         DO UPDATE SET access_mode = EXCLUDED.access_mode, updated_at = now()`,
        [params.workspaceId, profileId, m[1]!, m[2]!],
      );
    }
    await client.query(
      `UPDATE agents
       SET preset = $3, allowed_scopes = $4::jsonb
       WHERE workspace_id = $1 AND profile_id = $2 AND revoked_at IS NULL`,
      [params.workspaceId, profileId, nextPreset, JSON.stringify(nextScopes)],
    );
    await client.query(
      `UPDATE harness_workspace_bindings
       SET preset = $3, allowed_scopes = $4::jsonb, updated_at = now()
       WHERE workspace_id = $1 AND profile_id = $2`,
      [params.workspaceId, profileId, nextPreset, JSON.stringify(nextScopes)],
    );
    await client.query(
      `UPDATE oauth_clients oc
       SET allowed_scopes = $3::jsonb
       FROM agents a
       WHERE oc.workspace_id = $1 AND oc.agent_id = a.id AND a.profile_id = $2`,
      [params.workspaceId, profileId, JSON.stringify(nextScopes)],
    );
    await client.query(
      `UPDATE agent_sessions s
       SET scopes = $3::jsonb
       FROM agents a
       WHERE s.workspace_id = $1 AND s.agent_id = a.id AND a.profile_id = $2 AND s.revoked_at IS NULL`,
      [params.workspaceId, profileId, JSON.stringify(nextScopes)],
    );

    return {
      ruleId: null,
      appliedGrantMode: 'profile_always',
      grantScope: `profile:${profileId}`,
      updatedProfileId: profileId,
    };
  }

  const durationKind: 'lease' | 'persistent' =
    effectiveMode === 'lease_calls_5' || effectiveMode === 'lease_15m' || effectiveMode === 'lease_1h'
      ? 'lease'
      : 'persistent';
  const remainingUses = effectiveMode === 'lease_calls_5' ? 5 : null;
  const expiresAt =
    effectiveMode === 'lease_15m'
      ? new Date(Date.now() + 15 * 60_000).toISOString()
      : effectiveMode === 'lease_1h'
        ? new Date(Date.now() + 60 * 60_000).toISOString()
        : effectiveMode === 'lease_calls_5'
          ? new Date(Date.now() + 24 * 60 * 60_000).toISOString()
          : null;

  // Determine target IDs (for provider-level access_request with multiple connections, cover all active connections of that provider)
  const targetIds: string[] = [resolved.targetId];
  if (
    resolved.targetKind === 'connection' &&
    params.grantPolicy.provider &&
    !params.grantPolicy.connectionId
  ) {
    const connRows = await client.query<{ id: string }>(
      "SELECT id FROM connections WHERE workspace_id = $1 AND provider = $2 AND status = 'active'",
      [params.workspaceId, params.grantPolicy.provider],
    );
    for (const r of connRows.rows) {
      if (!targetIds.includes(r.id)) targetIds.push(r.id);
    }
  }

  let primaryRuleId: string | null = null;
  for (const tid of targetIds) {
    await client.query(
      `UPDATE agent_permission_rules
       SET revoked_at = now()
       WHERE workspace_id = $1
         AND agent_id = $2
         AND target_kind = $3
         AND target_id = $4
         AND access_mode = $5
         AND duration_kind = $6
         AND revoked_at IS NULL`,
      [params.workspaceId, params.agentId, resolved.targetKind, tid, resolved.accessMode, durationKind],
    );

    const ins = await client.query<{ id: string }>(
      `INSERT INTO agent_permission_rules (
         workspace_id, agent_id, target_kind, target_id, access_mode, effect,
         duration_kind, security_epoch, source_approval_id, created_by_user_id,
         created_by_device_id, expires_at, remaining_uses
       ) VALUES ($1,$2,$3,$4,$5,'allow',$6,$7,$8,$9,$10,$11,$12)
       RETURNING id`,
      [
        params.workspaceId,
        params.agentId,
        resolved.targetKind,
        tid,
        resolved.accessMode,
        durationKind,
        params.securityEpoch,
        params.approvalId,
        params.userId ?? null,
        params.deviceId ?? null,
        expiresAt,
        remainingUses,
      ],
    );
    if (!primaryRuleId) primaryRuleId = ins.rows[0]!.id;
  }

  await client.query(
    `INSERT INTO outbox_events (workspace_id, event_type, payload)
     VALUES ($1, 'agent_permission_rule.created', $2::jsonb)`,
    [
      params.workspaceId,
      JSON.stringify({
        ruleId: primaryRuleId,
        agentId: params.agentId,
        targetKind: resolved.targetKind,
        targetId: resolved.targetId,
        accessMode: resolved.accessMode,
        durationKind,
        grantMode: effectiveMode,
        expiresAt,
        remainingUses,
      }),
    ],
  );

  return {
    ruleId: primaryRuleId,
    appliedGrantMode: effectiveMode,
    grantScope: resolved.grantTarget ?? `${resolved.targetKind}:${resolved.targetId}`,
  };
}

export async function approveRequestWithProof(
  pool: Pool,
  params: {
    workspaceId: string;
    approvalId: string;
    instanceId: string;
    proof: ApprovalProof;
    userId?: string;
    grantMode?: GrantMode;
    grantTarget?: string;
  },
): Promise<{
  grantId: string;
  status: 'approved';
  grantMode: GrantMode;
  ruleId?: string | null;
}> {
  return withWorkspaceTransaction(pool, params.workspaceId, async (client) => {
    const sec = await getSecurityState(client);
    if (sec.lockedDown) {
      throw new ApprovalError('LOCKDOWN_ACTIVE', 'Cannot approve while security lockdown is active');
    }

    const appRes = await client.query<{
      id: string;
      workspace_id: string;
      invocation_id: string;
      subject_id: string;
      action: string;
      resource_summary: string;
      destination: string;
      key_fingerprint: string | null;
      operation_digest: string;
      policy_revision: number;
      security_epoch: string;
      nonce: string;
      revision: number;
      status: string;
      trusted_facts: Record<string, unknown> | null;
      expires_at: Date;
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
      [params.approvalId, params.workspaceId],
    );
    const app = appRes.rows[0];
    if (!app) throw new ApprovalError('NOT_FOUND', 'Approval not found');
    if (app.workspace_suspended) {
      throw new ApprovalError('WORKSPACE_SUSPENDED', 'Cannot approve while AI access is paused');
    }
    if (app.status !== 'pending') {
      throw new ApprovalError('INVALID_STATE', `First decision wins: approval is ${app.status}`);
    }
    if (app.revision !== params.proof.expectedRevision) {
      throw new ApprovalError('REVISION_CONFLICT', 'Approval revision mismatch');
    }
    if (app.expires_at.getTime() <= Date.now()) {
      await client.query(
        "UPDATE approvals SET status = 'expired' WHERE id = $1",
        [app.id],
      );
      await client.query(
        "UPDATE invocations SET state = 'expired', updated_at = now() WHERE id = $1",
        [app.invocation_id],
      );
      throw new ApprovalError('EXPIRED', 'Approval request expired');
    }
    if (Number(app.security_epoch) !== sec.securityEpoch) {
      throw new ApprovalError('EPOCH_MISMATCH', 'Security epoch changed since request was created');
    }
    if (params.proof.challengeNonce !== app.nonce) {
      throw new ApprovalError('INVALID_PROOF', 'Challenge nonce mismatch');
    }
    if (!params.proof.userVerified) {
      throw new ApprovalError('INVALID_PROOF', 'User verification required');
    }

    const grantPolicy = determineGrantPolicy({
      action: app.action,
      trustedFacts: app.trusted_facts,
      resultSummary: app.result_summary,
      safetyCeiling: app.safety_ceiling,
    });
    const signedGrantMode: GrantMode = params.grantMode ?? 'once';
    if (!grantPolicy.permittedGrantModes.includes(signedGrantMode)) {
      if (
        !(
          signedGrantMode === 'once' &&
          (grantPolicy.category === 'access_request_read' || grantPolicy.category === 'access_request_write')
        )
      ) {
        throw new ApprovalError(
          'GRANT_MODE_NOT_PERMITTED',
          `Grant mode "${signedGrantMode}" is not permitted for ${grantPolicy.category} actions`,
        );
      }
    }

    // Look up enrolled device key (supports workspace device ID or account-level user_device_id via binding)
    const devRes = await client.query<{
      resolved_device_id: string;
      device_status: string;
      device_revoked_at: Date | null;
      public_key_pem: string;
      key_revoked_at: Date | null;
      user_id: string;
      binding_enabled: boolean | null;
      user_device_status: string | null;
      user_device_revoked_at: Date | null;
    }>(
      `SELECT d.id AS resolved_device_id,
              d.status AS device_status, d.revoked_at AS device_revoked_at,
              dk.public_key_pem, dk.revoked_at AS key_revoked_at, d.user_id,
              dwb.enabled AS binding_enabled,
              ud.status AS user_device_status, ud.revoked_at AS user_device_revoked_at
       FROM devices d
       JOIN device_keys dk ON dk.device_id = d.id AND dk.workspace_id = d.workspace_id
       LEFT JOIN device_workspace_bindings dwb
         ON dwb.device_id = d.id AND dwb.workspace_id = d.workspace_id
       LEFT JOIN user_devices ud
         ON ud.id = dwb.user_device_id
       WHERE d.workspace_id = $2
         AND (d.id = $1 OR (dwb.user_device_id = $1 AND dwb.enabled = true))
         AND dk.purpose = 'approval'
       ORDER BY dk.created_at DESC LIMIT 1`,
      [params.proof.deviceId, params.workspaceId],
    );
    const dev = devRes.rows[0];
    if (
      !dev ||
      dev.device_revoked_at ||
      dev.key_revoked_at ||
      dev.device_status !== 'active' ||
      dev.binding_enabled === false ||
      (dev.user_device_status && dev.user_device_status !== 'active') ||
      dev.user_device_revoked_at
    ) {
      throw new ApprovalError('DEVICE_REVOKED', 'Approving device or key is revoked or inactive');
    }

    const resolvedTarget = resolveGrantTargetString(grantPolicy, signedGrantMode, params.grantTarget);

    const challenge: ApprovalChallengePayload = {
      approvalId: app.id,
      workspaceId: app.workspace_id,
      instanceId: params.instanceId,
      operationDigest: app.operation_digest,
      subjectId: app.subject_id,
      action: app.action,
      resourceSummary: app.resource_summary,
      destination: app.destination,
      keyFingerprint: app.key_fingerprint,
      policyRevision: app.policy_revision,
      securityEpoch: Number(app.security_epoch),
      nonce: app.nonce,
      expiresAt: app.expires_at.toISOString(),
      purpose: 'execution_approval',
      ...(signedGrantMode !== 'once'
        ? {
            grantMode: signedGrantMode,
            ...(resolvedTarget.grantTarget ? { grantTarget: resolvedTarget.grantTarget } : {}),
          }
        : {}),
    };
    const canonicalChallenge = serializeApprovalChallenge(challenge);

    const valid = verifyApprovalSignature({
      algorithm: params.proof.algorithm,
      publicKeyPem: dev.public_key_pem,
      canonicalChallenge,
      signatureBase64: params.proof.signatureBase64,
    });
    if (!valid) {
      throw new ApprovalError('INVALID_PROOF', 'Cryptographic signature verification failed');
    }

    const appliedRule = await applyApprovalGrantRule(client, {
      workspaceId: params.workspaceId,
      approvalId: app.id,
      agentId: app.agent_id,
      securityEpoch: sec.securityEpoch,
      grantMode: signedGrantMode,
      grantPolicy,
      grantTarget: params.grantTarget,
      userId: params.userId ?? dev.user_id,
      deviceId: dev.resolved_device_id,
    });

    await client.query(
      `INSERT INTO approval_proofs (
         workspace_id, approval_id, device_id, user_id, algorithm,
         canonical_challenge, signature_base64, user_verified
       ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8)`,
      [
        params.workspaceId,
        app.id,
        dev.resolved_device_id,
        params.userId ?? dev.user_id,
        params.proof.algorithm,
        canonicalChallenge,
        params.proof.signatureBase64,
        params.proof.userVerified,
      ],
    );

    await client.query(
      `UPDATE approvals
       SET status = 'approved',
           revision = revision + 1,
           decided_at = now(),
           decided_by_device_id = $2,
           grant_mode = $3,
           grant_scope = $4
       WHERE id = $1`,
      [app.id, dev.resolved_device_id, appliedRule.appliedGrantMode, appliedRule.grantScope],
    );
    await client.query(
      "UPDATE invocations SET state = 'approved', updated_at = now() WHERE id = $1",
      [app.invocation_id],
    );

    const grantExpiresAt = computeExecutionGrantExpiresAt();
    const grantRes = await client.query<{ id: string }>(
      `INSERT INTO execution_grants (
         workspace_id, approval_id, invocation_id, operation_digest,
         security_epoch, max_uses, expires_at
       ) VALUES ($1,$2,$3,$4,$5,1,$6)
       RETURNING id`,
      [
        params.workspaceId,
        app.id,
        app.invocation_id,
        app.operation_digest,
        sec.securityEpoch,
        grantExpiresAt,
      ],
    );

    await client.query(
      `INSERT INTO outbox_events (workspace_id, event_type, payload)
       VALUES ($1, 'approval.approved', $2::jsonb)`,
      [
        params.workspaceId,
        JSON.stringify({
          approvalId: app.id,
          invocationId: app.invocation_id,
          grantId: grantRes.rows[0]!.id,
          action: app.action,
          grantMode: appliedRule.appliedGrantMode,
          ruleId: appliedRule.ruleId,
        }),
      ],
    );

    return {
      grantId: grantRes.rows[0]!.id,
      status: 'approved',
      grantMode: appliedRule.appliedGrantMode,
      ruleId: appliedRule.ruleId,
    };
  }, { role: 'glassgate_app' });
}

export async function recoverExpiredReadLease(
  pool: Pool,
  params: {
    workspaceId: string;
    approvalId: string;
    instanceId: string;
    grantMode: 'lease_15m' | 'lease_1h' | 'agent_always';
    grantTarget?: string;
    userId: string;
    proof?: ApprovalProof;
    ownerSessionConfirm?: boolean;
    stepUpVerified?: boolean;
    authMethod?: string;
  },
): Promise<{
  ruleId: string | null;
  grantMode: GrantMode;
  grantScope: string | null;
  approvalStatus: 'expired';
}> {
  return withWorkspaceTransaction(pool, params.workspaceId, async (client) => {
    const sec = await getSecurityState(client);
    if (sec.lockedDown) {
      throw new ApprovalError('LOCKDOWN_ACTIVE', 'Cannot grant read lease while security lockdown is active');
    }

    const appRes = await client.query<{
      id: string;
      workspace_id: string;
      invocation_id: string;
      subject_id: string;
      action: string;
      resource_summary: string;
      destination: string;
      key_fingerprint: string | null;
      operation_digest: string;
      policy_revision: number;
      security_epoch: string;
      revision: number;
      status: string;
      trusted_facts: Record<string, unknown> | null;
      expires_at: Date;
      recovery_nonce: string | null;
      recovery_nonce_expires_at: Date | null;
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
      [params.approvalId, params.workspaceId],
    );
    const app = appRes.rows[0];
    if (!app) {
      throw new ApprovalError('NOT_FOUND', 'Approval not found');
    }
    if (app.workspace_suspended) {
      throw new ApprovalError('WORKSPACE_SUSPENDED', 'Cannot grant read lease while AI access is paused');
    }

    if (app.status === 'pending' && app.expires_at.getTime() <= Date.now()) {
      await client.query("UPDATE approvals SET status = 'expired' WHERE id = $1", [app.id]);
      await client.query("UPDATE invocations SET state = 'expired', updated_at = now() WHERE id = $1", [app.invocation_id]);
      app.status = 'expired';
    }

    if (app.status !== 'expired') {
      throw new ApprovalError('INVALID_STATE', `Approval is ${app.status}; recovery only applies to expired reads`);
    }

    const grantPolicy = determineGrantPolicy({
      action: app.action,
      trustedFacts: app.trusted_facts,
      resultSummary: app.result_summary,
      safetyCeiling: app.safety_ceiling,
    });
    if (!grantPolicy.recoverableWhenExpired) {
      throw new ApprovalError(
        'RECOVERY_NOT_PERMITTED',
        'Only expired read and read-access requests can be recovered as a read lease',
      );
    }

    if (Number(app.security_epoch) !== sec.securityEpoch) {
      throw new ApprovalError('EPOCH_MISMATCH', 'Security epoch changed since request was created');
    }

    let resolvedDeviceId: string | null = null;
    if (params.proof) {
      if (!params.proof.userVerified) {
        throw new ApprovalError('INVALID_PROOF', 'User verification required');
      }
      if (
        !app.recovery_nonce ||
        !app.recovery_nonce_expires_at ||
        app.recovery_nonce_expires_at.getTime() <= Date.now() ||
        params.proof.challengeNonce !== app.recovery_nonce
      ) {
        throw new ApprovalError('INVALID_PROOF', 'Recovery challenge nonce missing, expired, or mismatched');
      }

      const devRes = await client.query<{
        resolved_device_id: string;
        device_status: string;
        device_revoked_at: Date | null;
        public_key_pem: string;
        key_revoked_at: Date | null;
        binding_enabled: boolean | null;
        user_device_status: string | null;
        user_device_revoked_at: Date | null;
      }>(
        `SELECT d.id AS resolved_device_id,
                d.status AS device_status, d.revoked_at AS device_revoked_at,
                dk.public_key_pem, dk.revoked_at AS key_revoked_at,
                dwb.enabled AS binding_enabled,
                ud.status AS user_device_status, ud.revoked_at AS user_device_revoked_at
         FROM devices d
         JOIN device_keys dk ON dk.device_id = d.id AND dk.workspace_id = d.workspace_id
         LEFT JOIN device_workspace_bindings dwb
           ON dwb.device_id = d.id AND dwb.workspace_id = d.workspace_id
         LEFT JOIN user_devices ud
           ON ud.id = dwb.user_device_id
         WHERE d.workspace_id = $2
           AND (d.id = $1 OR (dwb.user_device_id = $1 AND dwb.enabled = true))
           AND dk.purpose = 'approval'
         ORDER BY dk.created_at DESC LIMIT 1`,
        [params.proof.deviceId, params.workspaceId],
      );
      const dev = devRes.rows[0];
      if (
        !dev ||
        dev.device_revoked_at ||
        dev.key_revoked_at ||
        dev.device_status !== 'active' ||
        dev.binding_enabled === false ||
        (dev.user_device_status && dev.user_device_status !== 'active') ||
        dev.user_device_revoked_at
      ) {
        throw new ApprovalError('DEVICE_REVOKED', 'Approving device or key is revoked or inactive');
      }

      const resolvedTarget = resolveGrantTargetString(grantPolicy, params.grantMode, params.grantTarget);
      const challenge: ApprovalChallengePayload = {
        approvalId: app.id,
        workspaceId: app.workspace_id,
        instanceId: params.instanceId,
        operationDigest: app.operation_digest,
        subjectId: app.subject_id,
        action: app.action,
        resourceSummary: app.resource_summary,
        destination: app.destination,
        keyFingerprint: app.key_fingerprint,
        policyRevision: app.policy_revision,
        securityEpoch: sec.securityEpoch,
        nonce: app.recovery_nonce,
        expiresAt: app.recovery_nonce_expires_at.toISOString(),
        purpose: 'execution_approval',
        grantMode: params.grantMode,
        ...(resolvedTarget.grantTarget ? { grantTarget: resolvedTarget.grantTarget } : {}),
      };
      const canonicalChallenge = serializeApprovalChallenge(challenge);
      const valid = verifyApprovalSignature({
        algorithm: params.proof.algorithm,
        publicKeyPem: dev.public_key_pem,
        canonicalChallenge,
        signatureBase64: params.proof.signatureBase64,
      });
      if (!valid) {
        throw new ApprovalError('INVALID_PROOF', 'Cryptographic signature verification failed');
      }
      resolvedDeviceId = dev.resolved_device_id;

      // Consume recovery nonce atomically (original approval stays 'expired')
      await client.query(
        'UPDATE approvals SET recovery_nonce = NULL, recovery_nonce_expires_at = NULL WHERE id = $1',
        [app.id],
      );
    } else if (params.ownerSessionConfirm && params.stepUpVerified && params.authMethod !== 'device_enroll') {
      // Verified Web Cockpit step-up session
    } else {
      throw new ApprovalError(
        'INVALID_PROOF',
        'Cryptographic device proof or step-up human session confirmation required',
      );
    }

    const applied = await applyApprovalGrantRule(client, {
      workspaceId: params.workspaceId,
      approvalId: app.id,
      agentId: app.agent_id,
      securityEpoch: sec.securityEpoch,
      grantMode: params.grantMode,
      grantPolicy,
      grantTarget: params.grantTarget,
      userId: params.userId,
      deviceId: resolvedDeviceId,
    });

    return {
      ruleId: applied.ruleId,
      grantMode: applied.appliedGrantMode,
      grantScope: applied.grantScope,
      approvalStatus: 'expired',
    };
  }, { role: 'glassgate_app' });
}

export async function denyApprovalRequest(
  pool: Pool,
  workspaceId: string,
  approvalId: string,
  deviceId?: string,
): Promise<{ status: 'denied' }> {
  return withWorkspaceTransaction(pool, workspaceId, async (client) => {
    const res = await client.query<{ id: string; invocation_id: string; status: string }>(
      'SELECT id, invocation_id, status FROM approvals WHERE id = $1 AND workspace_id = $2 FOR UPDATE',
      [approvalId, workspaceId],
    );
    const app = res.rows[0];
    if (!app) throw new ApprovalError('NOT_FOUND', 'Approval not found');
    if (app.status !== 'pending') {
      throw new ApprovalError('INVALID_STATE', `Approval is already ${app.status}`);
    }
    let resolvedDeviceId: string | null = deviceId ?? null;
    if (deviceId) {
      const devLookup = await client.query<{ id: string }>(
        `SELECT d.id
         FROM devices d
         LEFT JOIN device_workspace_bindings dwb
           ON dwb.device_id = d.id AND dwb.workspace_id = d.workspace_id
         WHERE d.workspace_id = $2
           AND (d.id = $1 OR (dwb.user_device_id = $1 AND dwb.enabled = true))
         LIMIT 1`,
        [deviceId, workspaceId],
      );
      resolvedDeviceId = devLookup.rows[0]?.id ?? deviceId;
    }
    await client.query(
      "UPDATE approvals SET status = 'denied', revision = revision + 1, decided_at = now(), decided_by_device_id = $2 WHERE id = $1",
      [app.id, resolvedDeviceId],
    );
    await client.query(
      "UPDATE invocations SET state = 'denied', updated_at = now() WHERE id = $1",
      [app.invocation_id],
    );
    await client.query(
      `INSERT INTO outbox_events (workspace_id, event_type, payload)
       VALUES ($1, 'approval.denied', $2::jsonb)`,
      [workspaceId, JSON.stringify({ approvalId: app.id, invocationId: app.invocation_id })],
    );
    return { status: 'denied' };
  }, { role: 'glassgate_app' });
}

/**
 * Atomically consumes a single-use execution grant immediately before upstream/node dispatch.
 * Fails closed if lockdown is active, epoch changed, grant expired, or already used.
 */
export async function consumeSingleUseGrant(
  pool: Pool,
  workspaceId: string,
  grantId: string,
  expectedDigest: string,
  options?: { role?: 'glassgate_app' | 'glassgate_executor' },
): Promise<{
  grantId: string;
  approvalId: string;
  invocationId: string;
  securityEpoch: number;
}> {
  return withWorkspaceTransaction(pool, workspaceId, async (client) => {
    const sec = await getSecurityState(client);
    if (sec.lockedDown) {
      throw new ApprovalError('LOCKDOWN_ACTIVE', 'Lockdown active at dispatch time');
    }
    const wsRes = await client.query<{ suspended: boolean }>(
      'SELECT suspended FROM workspaces WHERE id = $1',
      [workspaceId],
    );
    if (wsRes.rows[0]?.suspended) {
      throw new ApprovalError('WORKSPACE_SUSPENDED', 'AI access is paused at dispatch time');
    }

    const res = await client.query<{
      id: string;
      approval_id: string;
      invocation_id: string;
      security_epoch: string;
    }>(
      `UPDATE execution_grants
       SET used_at = now()
       WHERE id = $1
         AND workspace_id = $2
         AND operation_digest = $3
         AND security_epoch = $4
         AND used_at IS NULL
         AND expires_at > now()
       RETURNING id, approval_id, invocation_id, security_epoch`,
      [grantId, workspaceId, expectedDigest, sec.securityEpoch],
    );
    const grant = res.rows[0];
    if (!grant) {
      throw new ApprovalError('GRANT_CONSUMED', 'Execution grant invalid, expired, stale epoch, or already consumed');
    }

    await client.query(
      "UPDATE invocations SET state = 'dispatching', updated_at = now() WHERE id = $1",
      [grant.invocation_id],
    );

    return {
      grantId: grant.id,
      approvalId: grant.approval_id,
      invocationId: grant.invocation_id,
      securityEpoch: Number(grant.security_epoch),
    };
  }, { role: options?.role ?? 'glassgate_executor' });
}

export async function triggerGlobalLockdown(
  pool: Pool,
  userId: string,
  reason: string,
): Promise<SecurityState> {
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const secRes = await client.query<{ security_epoch: string }>(
      `UPDATE security_state
       SET security_epoch = security_epoch + 1,
           locked_down = true,
           reason = $1,
           updated_by = $2,
           updated_at = now()
       WHERE id = 1
       RETURNING security_epoch`,
      [reason, userId],
    );
    const newEpoch = Number(secRes.rows[0]!.security_epoch);

    // Revoke all active agent & harness sessions, consume outstanding OAuth codes,
    // cancel pending approvals, expire unused grants, and immediately revoke all temporary read leases
    await client.query('UPDATE agent_sessions SET revoked_at = now() WHERE revoked_at IS NULL');
    await client.query('UPDATE harness_sessions SET revoked_at = now() WHERE revoked_at IS NULL');
    await client.query('UPDATE oauth_auth_codes SET consumed_at = now() WHERE consumed_at IS NULL');
    await client.query('UPDATE harness_auth_codes SET consumed_at = now() WHERE consumed_at IS NULL');
    await client.query("UPDATE approvals SET status = 'cancelled', decided_at = now() WHERE status = 'pending'");
    await client.query("UPDATE invocations SET state = 'cancelled', updated_at = now() WHERE state IN ('requested', 'pending', 'approved')");
    await client.query('UPDATE execution_grants SET expires_at = now() WHERE used_at IS NULL AND expires_at > now()');
    await client.query("UPDATE agent_permission_rules SET revoked_at = now() WHERE duration_kind = 'lease' AND revoked_at IS NULL");

    // Emit outbox events per workspace so SSE subscribers receive instant notification
    const wsRes = await client.query<{ id: string }>('SELECT id FROM workspaces');
    for (const ws of wsRes.rows) {
      await client.query(
        `INSERT INTO outbox_events (workspace_id, event_type, payload)
         VALUES ($1, 'security.lockdown', $2::jsonb)`,
        [ws.id, JSON.stringify({ securityEpoch: newEpoch, reason })],
      );
    }

    await client.query(
      `INSERT INTO revocation_events (target_type, security_epoch, reason, upstream_status, actor_user_id)
       VALUES ('global_lockdown', $1, $2, 'gateway_blocked_upstream_manual_check_may_apply', $3)`,
      [newEpoch, reason, userId],
    );

    await client.query('COMMIT');
    return { securityEpoch: newEpoch, lockedDown: true, reason };
  } catch (err) {
    await client.query('ROLLBACK').catch(() => {});
    throw err;
  } finally {
    client.release();
  }
}

export async function restoreFromLockdown(
  pool: Pool,
  userId: string,
): Promise<SecurityState> {
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const secRes = await client.query<{ security_epoch: string }>(
      `UPDATE security_state
       SET security_epoch = security_epoch + 1,
           locked_down = false,
           reason = NULL,
           updated_by = $1,
           updated_at = now()
       WHERE id = 1
       RETURNING security_epoch`,
      [userId],
    );
    const newEpoch = Number(secRes.rows[0]!.security_epoch);
    const wsRes = await client.query<{ id: string }>('SELECT id FROM workspaces');
    for (const ws of wsRes.rows) {
      await client.query(
        `INSERT INTO outbox_events (workspace_id, event_type, payload)
         VALUES ($1, 'security.restored', $2::jsonb)`,
        [ws.id, JSON.stringify({ securityEpoch: newEpoch })],
      );
    }
    await client.query('COMMIT');
    return { securityEpoch: newEpoch, lockedDown: false, reason: null };
  } catch (err) {
    await client.query('ROLLBACK').catch(() => {});
    throw err;
  } finally {
    client.release();
  }
}

/**
 * Fail-closed tenant-scoped Space lockdown.
 * Runs strictly inside withWorkspaceTransaction (FORCE RLS) so it can never affect other Spaces.
 */
export async function triggerWorkspaceLockdown(
  pool: Pool,
  workspaceId: string,
  userId: string,
  reason: string,
): Promise<WorkspaceLockdownState> {
  return withWorkspaceTransaction(
    pool,
    workspaceId,
    async (client) => {
      const sec = await getSecurityState(client);
      await client.query('UPDATE workspaces SET suspended = true WHERE id = $1', [workspaceId]);

      // Revoke active workspace-scoped agent sessions, consume pending OAuth codes,
      // cancel pending approvals & invocations, expire unused grants, and revoke temporary read leases
      await client.query(
        'UPDATE agent_sessions SET revoked_at = now() WHERE workspace_id = $1 AND revoked_at IS NULL',
        [workspaceId],
      );
      await client.query(
        'UPDATE oauth_auth_codes SET consumed_at = now() WHERE workspace_id = $1 AND consumed_at IS NULL',
        [workspaceId],
      );
      await client.query(
        "UPDATE approvals SET status = 'cancelled', decided_at = now() WHERE workspace_id = $1 AND status = 'pending'",
        [workspaceId],
      );
      await client.query(
        "UPDATE invocations SET state = 'cancelled', updated_at = now() WHERE workspace_id = $1 AND state IN ('requested', 'pending', 'approved')",
        [workspaceId],
      );
      await client.query(
        'UPDATE execution_grants SET expires_at = now() WHERE workspace_id = $1 AND used_at IS NULL AND expires_at > now()',
        [workspaceId],
      );
      await client.query(
        "UPDATE agent_permission_rules SET revoked_at = now() WHERE workspace_id = $1 AND duration_kind = 'lease' AND revoked_at IS NULL",
        [workspaceId],
      );

      await client.query(
        `INSERT INTO outbox_events (workspace_id, event_type, payload)
         VALUES ($1, 'workspace.lockdown', $2::jsonb)`,
        [workspaceId, JSON.stringify({ workspaceId, securityEpoch: sec.securityEpoch, reason })],
      );

      await client.query(
        `INSERT INTO revocation_events (workspace_id, target_type, target_id, security_epoch, reason, upstream_status, actor_user_id)
         VALUES ($1, 'workspace_lockdown', $1, $2, $3, 'gateway_blocked_upstream_manual_check_may_apply', $4)`,
        [workspaceId, sec.securityEpoch, reason, userId],
      );

      return {
        workspaceId,
        suspended: true,
        reason,
        securityEpoch: sec.securityEpoch,
        globalLockedDown: sec.lockedDown,
      };
    },
    { role: 'glassgate_app' },
  );
}

/**
 * Restores a paused Space without reviving previously revoked agents, tokens, or devices.
 */
export async function restoreWorkspaceLockdown(
  pool: Pool,
  workspaceId: string,
  userId: string,
): Promise<WorkspaceLockdownState> {
  return withWorkspaceTransaction(
    pool,
    workspaceId,
    async (client) => {
      const sec = await getSecurityState(client);
      await client.query('UPDATE workspaces SET suspended = false WHERE id = $1', [workspaceId]);

      await client.query(
        `INSERT INTO outbox_events (workspace_id, event_type, payload)
         VALUES ($1, 'workspace.restored', $2::jsonb)`,
        [workspaceId, JSON.stringify({ workspaceId, securityEpoch: sec.securityEpoch, restoredBy: userId })],
      );

      return {
        workspaceId,
        suspended: false,
        reason: null,
        securityEpoch: sec.securityEpoch,
        globalLockedDown: sec.lockedDown,
      };
    },
    { role: 'glassgate_app' },
  );
}
