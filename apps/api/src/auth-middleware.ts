import type { FastifyRequest, FastifyReply } from 'fastify';
import type { Pool } from 'pg';
import type { HandoffRoutingRule, MemoryRoutingRule } from '@glassgate/contracts';
import { hashToken } from '@glassgate/auth';
import { withWorkspaceTransaction } from '@glassgate/database';
import { clampMemoryRoutingForCeiling } from './profile-helpers.js';
import { clampHandoffRoutingForCeiling } from './handoff-policy.js';

export const STEP_UP_MAX_AGE_MS = 10 * 60_000;

export type HumanAuthMethod = 'passkey' | 'google' | 'recovery' | 'device_enroll' | 'dev';

export interface HumanAuthContext {
  userId: string;
  email: string;
  displayName: string;
  role: string;
  sessionId: string;
  authMethod: HumanAuthMethod;
  userDeviceId: string | null;
  authVia: 'cookie' | 'bearer';
  stepUpVerified: boolean;
  stepUpVerifiedAt: Date | null;
  sessionCreatedAt: Date;
  activeWorkspaceId: string | null;
}

export interface AgentAuthContext {
  agentId: string;
  workspaceId: string;
  workspaceName?: string;
  harnessId?: string;
  routingMode?: 'follow_user' | 'pinned' | 'hard_pinned';
  name: string;
  clientType: string;
  preset: string;
  profileId?: string | null;
  profileName?: string | null;
  scopes: string[];
  memoryRouting?: MemoryRoutingRule | null;
  handoffRouting?: HandoffRoutingRule;
  safetyCeiling?: 'none' | 'ask_writes' | 'read_only';
  allowAccessRequests: boolean;
  securityEpoch: number;
  contextEpoch?: number;
}

export type AgentAuthResult =
  | { ok: true; agent: AgentAuthContext }
  | { ok: false; status: 401 | 403 | 409; code: string; message: string };

export async function authenticateHuman(
  pool: Pool,
  req: FastifyRequest,
): Promise<HumanAuthContext | null> {
  const cookieToken = req.cookies?.glassgate_session;
  const authHeader = req.headers.authorization;
  const bearer = authHeader?.startsWith('Bearer gg_hs_') ? authHeader.slice(7).trim() : undefined;
  const authVia: 'cookie' | 'bearer' = bearer ? 'bearer' : 'cookie';
  const rawToken = bearer || cookieToken;
  if (!rawToken) return null;

  const tokenHash = hashToken(rawToken);
  const res = await pool.query<{
    session_id: string;
    user_id: string;
    email: string;
    display_name: string;
    role: string;
    step_up_verified_at: Date | null;
    auth_method: HumanAuthMethod;
    user_device_id: string | null;
    session_created_at: Date;
    active_workspace_id: string | null;
    device_status: string | null;
    device_revoked_at: Date | null;
  }>(
    `SELECT hs.id AS session_id, u.id AS user_id, u.email, u.display_name, u.role,
            hs.step_up_verified_at, hs.auth_method, hs.user_device_id, hs.created_at AS session_created_at,
            u.active_workspace_id,
            ud.status AS device_status, ud.revoked_at AS device_revoked_at
     FROM human_sessions hs
     JOIN users u ON u.id = hs.user_id
     LEFT JOIN user_devices ud ON ud.id = hs.user_device_id
     WHERE hs.token_hash = $1
       AND hs.revoked_at IS NULL
       AND hs.expires_at > now()`,
    [tokenHash],
  );
  const row = res.rows[0];
  if (!row) return null;
  if (row.user_device_id && (row.device_status !== 'active' || row.device_revoked_at !== null)) {
    return null;
  }
  const stepUpVerified = Boolean(
    row.step_up_verified_at &&
      row.auth_method !== 'recovery' &&
      row.auth_method !== 'device_enroll' &&
      Date.now() - row.step_up_verified_at.getTime() <= STEP_UP_MAX_AGE_MS,
  );
  return {
    userId: row.user_id,
    email: row.email,
    displayName: row.display_name,
    role: row.role,
    sessionId: row.session_id,
    authMethod: row.auth_method ?? 'passkey',
    userDeviceId: row.user_device_id ?? null,
    authVia,
    stepUpVerified,
    stepUpVerifiedAt: row.step_up_verified_at ?? null,
    sessionCreatedAt: row.session_created_at,
    activeWorkspaceId: row.active_workspace_id ?? null,
  };
}

export async function requireHuman(
  pool: Pool,
  req: FastifyRequest,
  reply: FastifyReply,
): Promise<HumanAuthContext | null> {
  const auth = await authenticateHuman(pool, req);
  if (!auth) {
    await reply.code(401).send({
      code: 'UNAUTHORIZED',
      message: 'Human authentication required',
      requestId: req.id,
    });
    return null;
  }
  return auth;
}

export async function requireWorkspaceAccess(
  pool: Pool,
  userId: string,
  workspaceId: string,
  reply: FastifyReply,
  requestId: string,
): Promise<boolean> {
  const res = await pool.query(
    'SELECT 1 FROM workspace_members WHERE workspace_id = $1 AND user_id = $2',
    [workspaceId, userId],
  );
  if ((res.rowCount ?? 0) === 0) {
    await reply.code(403).send({
      code: 'FORBIDDEN',
      message: 'Workspace access denied',
      requestId,
    });
    return false;
  }
  return true;
}

export async function requireWorkspaceRole(
  pool: Pool,
  userId: string,
  workspaceId: string,
  allowedRoles: ReadonlyArray<'owner' | 'approver' | 'member'>,
  reply: FastifyReply,
  requestId: string,
): Promise<'owner' | 'approver' | 'member' | null> {
  const res = await pool.query<{ role: string }>(
    'SELECT role FROM workspace_members WHERE workspace_id = $1 AND user_id = $2',
    [workspaceId, userId],
  );
  const role = res.rows[0]?.role;
  if (!role || !allowedRoles.includes(role as 'owner' | 'approver' | 'member')) {
    await reply.code(403).send({
      code: 'FORBIDDEN',
      message: 'Insufficient workspace role for this action',
      requestId,
    });
    return null;
  }
  return role as 'owner' | 'approver' | 'member';
}

export async function resolveAgentAuth(
  pool: Pool,
  req: FastifyRequest,
  expectedWorkspaceId?: string,
): Promise<AgentAuthResult> {
  const authHeader = req.headers.authorization;
  if (!authHeader?.startsWith('Bearer ')) {
    return {
      ok: false,
      status: 401,
      code: 'UNAUTHORIZED',
      message: 'Valid agent OAuth token required (or lockdown/revocation active)',
    };
  }
  const rawToken = authHeader.slice(7).trim();
  if (!rawToken || rawToken.startsWith('gg_hs_')) {
    return {
      ok: false,
      status: 401,
      code: 'UNAUTHORIZED',
      message: 'Valid agent OAuth token required (or lockdown/revocation active)',
    };
  }

  const tokenHash = hashToken(rawToken);

  // 1. Account-level Harness sessions (/mcp dynamic routing + pinned /w/:workspaceId/mcp)
  const harnessRes = await pool.query<{
    harness_id: string;
    user_id: string | null;
    harness_name: string;
    client_type: string;
    routing_mode: 'follow_user' | 'pinned' | 'hard_pinned';
    active_workspace_id: string | null;
    user_active_workspace_id: string | null;
    context_epoch: string;
    harness_status: string;
    harness_revoked_at: Date | null;
    expiry_disabled: boolean;
    harness_expires_at: Date | null;
    security_epoch: string;
    current_epoch: string;
    locked_down: boolean;
  }>(
    `SELECT h.id AS harness_id, h.user_id, h.name AS harness_name, h.client_type,
            h.routing_mode, h.active_workspace_id, u.active_workspace_id AS user_active_workspace_id,
            h.context_epoch, h.status AS harness_status, h.revoked_at AS harness_revoked_at,
            h.expiry_disabled, h.expires_at AS harness_expires_at,
            hs.security_epoch, sec.security_epoch AS current_epoch, sec.locked_down
     FROM harness_sessions hs
     JOIN harnesses h ON h.id = hs.harness_id
     LEFT JOIN users u ON u.id = h.user_id
     CROSS JOIN security_state sec
     WHERE hs.access_token_hash = $1
       AND hs.revoked_at IS NULL
       AND hs.expires_at > now()
       AND sec.id = 1`,
    [tokenHash],
  );
  const hRow = harnessRes.rows[0];
  if (hRow) {
    if (
      hRow.locked_down ||
      hRow.harness_revoked_at ||
      hRow.harness_status !== 'active' ||
      !hRow.user_id ||
      Number(hRow.security_epoch) !== Number(hRow.current_epoch)
    ) {
      return {
        ok: false,
        status: 401,
        code: 'UNAUTHORIZED',
        message: 'Valid agent OAuth token required (or lockdown/revocation active)',
      };
    }
    if (!hRow.expiry_disabled && (!hRow.harness_expires_at || hRow.harness_expires_at.getTime() <= Date.now())) {
      return {
        ok: false,
        status: 401,
        code: 'AGENT_EXPIRED',
        message: 'Agent credentials have expired. Re-authenticate or disable expiry in Glassgate.',
      };
    }

    let targetWorkspaceId: string | null = null;
    if (expectedWorkspaceId) {
      if (hRow.routing_mode === 'follow_user' || hRow.active_workspace_id !== expectedWorkspaceId) {
        return {
          ok: false,
          status: 403,
          code: 'FORBIDDEN',
          message: 'Agent token is not authorized for this account',
        };
      }
      targetWorkspaceId = expectedWorkspaceId;
    } else if (hRow.routing_mode === 'follow_user') {
      targetWorkspaceId = hRow.user_active_workspace_id ?? hRow.active_workspace_id;
      if (!targetWorkspaceId) {
        const firstWs = await pool.query<{ workspace_id: string }>(
          'SELECT workspace_id FROM workspace_members WHERE user_id = $1 ORDER BY created_at ASC LIMIT 1',
          [hRow.user_id],
        );
        targetWorkspaceId = firstWs.rows[0]?.workspace_id ?? null;
      }
    } else {
      targetWorkspaceId = hRow.active_workspace_id;
    }

    if (!targetWorkspaceId) {
      return {
        ok: false,
        status: 409,
        code: 'NO_ACTIVE_WORKSPACE',
        message: 'No active context selected for this AI app. Open Glassgate to configure it.',
      };
    }

    const wsRes = await pool.query<{
      name: string;
      suspended: boolean;
      safety_ceiling: string;
      policy_proposals_enabled: boolean;
    }>(
      `SELECT w.name, w.suspended, COALESCE(w.safety_ceiling, 'none') AS safety_ceiling,
              COALESCE(w.policy_proposals_enabled, true) AS policy_proposals_enabled
       FROM workspaces w
       JOIN workspace_members wm ON wm.workspace_id = w.id
       WHERE w.id = $1 AND wm.user_id = $2`,
      [targetWorkspaceId, hRow.user_id],
    );
    const ws = wsRes.rows[0];
    if (!ws) {
      return {
        ok: false,
        status: 403,
        code: 'FORBIDDEN',
        message: 'Workspace access denied',
      };
    }
    if (ws.suspended) {
      return {
        ok: false,
        status: 403,
        code: 'WORKSPACE_SUSPENDED',
        message: 'AI access is currently paused.',
      };
    }

    const binding = await withWorkspaceTransaction(
      pool,
      targetWorkspaceId,
      async (client) => {
        const bRes = await client.query<{
          agent_id: string;
          profile_id: string | null;
          profile_name: string | null;
          profile_preset: string | null;
          profile_scopes: string[] | null;
          profile_memory_routing: MemoryRoutingRule | null;
          profile_handoff_routing: HandoffRoutingRule | null;
          profile_allow_access_requests: boolean | null;
          preset: string;
          allowed_scopes: string[];
          binding_memory_routing: MemoryRoutingRule | null;
          binding_handoff_routing: HandoffRoutingRule | null;
          binding_allow_access_requests: boolean | null;
          enabled: boolean;
          agent_status: string;
          agent_revoked_at: Date | null;
        }>(
          `SELECT b.agent_id, b.profile_id, pp.name AS profile_name,
                  pp.base_preset AS profile_preset, pp.allowed_scopes AS profile_scopes,
                  pp.memory_routing AS profile_memory_routing,
                  pp.handoff_routing AS profile_handoff_routing,
                  pp.allow_access_requests AS profile_allow_access_requests,
                  b.preset, b.allowed_scopes, b.memory_routing AS binding_memory_routing,
                  b.handoff_routing AS binding_handoff_routing,
                  b.allow_access_requests AS binding_allow_access_requests, b.enabled,
                  a.status AS agent_status, a.revoked_at AS agent_revoked_at
           FROM harness_workspace_bindings b
           JOIN agents a ON a.id = b.agent_id AND a.workspace_id = b.workspace_id
           LEFT JOIN permission_profiles pp ON pp.id = b.profile_id AND pp.workspace_id = b.workspace_id
           WHERE b.workspace_id = $1 AND b.harness_id = $2`,
          [targetWorkspaceId, hRow.harness_id],
        );
        const row = bRes.rows[0];
        if (!row || !row.enabled || row.agent_revoked_at || row.agent_status !== 'active') {
          return null;
        }
        await client.query('UPDATE agents SET last_seen_at = now() WHERE id = $1 AND workspace_id = $2', [
          row.agent_id,
          targetWorkspaceId,
        ]);
        return row;
      },
      { role: 'glassgate_app' },
    );

    if (!binding) {
      return {
        ok: false,
        status: 403,
        code: 'NO_WORKSPACE_BINDING',
        message: `"${hRow.harness_name}" does not have access yet. Assign a Security Profile in Glassgate.`,
      };
    }

    await pool.query('UPDATE harnesses SET last_seen_at = now() WHERE id = $1', [hRow.harness_id]);

    let effectivePreset = binding.profile_preset ?? binding.preset;
    let effectiveScopes = Array.isArray(binding.profile_scopes)
      ? binding.profile_scopes
      : Array.isArray(binding.allowed_scopes)
        ? binding.allowed_scopes
        : [];

    if (ws.safety_ceiling === 'read_only') {
      effectivePreset = 'read-only';
      effectiveScopes = effectiveScopes.filter(
        (s) => s !== 'memory:propose' && s !== 'memory:write' && !s.endsWith(':allow'),
      );
    } else if (ws.safety_ceiling === 'ask_writes') {
      effectiveScopes = effectiveScopes.filter((s) => s !== 'memory:write' && !s.endsWith(':allow'));
    }

    const rawRouting = binding.profile_id
      ? (binding.profile_memory_routing ?? binding.binding_memory_routing ?? null)
      : (binding.binding_memory_routing ?? null);
    const effectiveSafetyCeiling = (ws.safety_ceiling as 'none' | 'ask_writes' | 'read_only') ?? 'none';
    const effectiveMemoryRouting = clampMemoryRoutingForCeiling(rawRouting, effectivePreset, effectiveSafetyCeiling);
    const rawHandoffRouting = binding.profile_id
      ? (binding.profile_handoff_routing ?? binding.binding_handoff_routing ?? null)
      : (binding.binding_handoff_routing ?? null);
    const effectiveHandoffRouting = clampHandoffRoutingForCeiling(rawHandoffRouting, effectiveSafetyCeiling);
    const profileAllowAccessRequests = binding.profile_id
      ? (binding.profile_allow_access_requests ?? binding.binding_allow_access_requests ?? true)
      : (binding.binding_allow_access_requests ?? true);
    const allowAccessRequests = Boolean(ws.policy_proposals_enabled) && Boolean(profileAllowAccessRequests);

    return {
      ok: true,
      agent: {
        agentId: binding.agent_id,
        workspaceId: targetWorkspaceId,
        workspaceName: ws.name,
        harnessId: hRow.harness_id,
        routingMode: hRow.routing_mode,
        name: hRow.harness_name,
        clientType: hRow.client_type,
        preset: effectivePreset,
        profileId: binding.profile_id,
        profileName: binding.profile_name,
        scopes: effectiveScopes,
        memoryRouting: effectiveMemoryRouting,
        handoffRouting: effectiveHandoffRouting,
        safetyCeiling: effectiveSafetyCeiling,
        allowAccessRequests,
        securityEpoch: Number(hRow.security_epoch),
        contextEpoch: Number(hRow.context_epoch),
      },
    };
  }

  // 2. Legacy workspace-scoped Agent sessions (/w/:workspaceId/mcp & manual workspace tokens)
  const res = await pool.query<{
    agent_id: string;
    workspace_id: string;
    workspace_name: string;
    workspace_suspended: boolean;
    safety_ceiling: string;
    policy_proposals_enabled: boolean;
    name: string;
    client_type: string;
    preset: string;
    profile_id: string | null;
    profile_name: string | null;
    profile_memory_routing: MemoryRoutingRule | null;
    profile_handoff_routing: HandoffRoutingRule | null;
    profile_allow_access_requests: boolean | null;
    agent_memory_routing: MemoryRoutingRule | null;
    agent_handoff_routing: HandoffRoutingRule | null;
    agent_allow_access_requests: boolean | null;
    scopes: string[];
    security_epoch: string;
    agent_status: string;
    agent_revoked_at: Date | null;
    expiry_disabled: boolean;
    agent_expires_at: Date | null;
    current_epoch: string;
    locked_down: boolean;
  }>(
    `SELECT a.id AS agent_id, a.workspace_id, w.name AS workspace_name, w.suspended AS workspace_suspended,
            COALESCE(w.safety_ceiling, 'none') AS safety_ceiling,
            COALESCE(w.policy_proposals_enabled, true) AS policy_proposals_enabled,
            a.name, a.client_type, a.preset, a.profile_id, pp.name AS profile_name,
            pp.memory_routing AS profile_memory_routing,
            pp.handoff_routing AS profile_handoff_routing,
            pp.allow_access_requests AS profile_allow_access_requests,
            a.memory_routing AS agent_memory_routing,
            a.handoff_routing AS agent_handoff_routing,
            a.allow_access_requests AS agent_allow_access_requests,
            s.scopes, s.security_epoch, a.status AS agent_status,
            a.revoked_at AS agent_revoked_at,
            a.expiry_disabled, a.expires_at AS agent_expires_at,
            sec.security_epoch AS current_epoch, sec.locked_down
     FROM agent_sessions s
     JOIN agents a ON a.id = s.agent_id AND a.workspace_id = s.workspace_id
     JOIN workspaces w ON w.id = a.workspace_id
     LEFT JOIN permission_profiles pp ON pp.id = a.profile_id AND pp.workspace_id = a.workspace_id
     CROSS JOIN security_state sec
     WHERE s.access_token_hash = $1
       AND s.revoked_at IS NULL
       AND s.expires_at > now()
       AND sec.id = 1`,
    [tokenHash],
  );
  const row = res.rows[0];
  if (!row || row.locked_down || row.agent_revoked_at || row.agent_status !== 'active') {
    return {
      ok: false,
      status: 401,
      code: 'UNAUTHORIZED',
      message: 'Valid agent OAuth token required (or lockdown/revocation active)',
    };
  }
  if (!row.expiry_disabled && (!row.agent_expires_at || row.agent_expires_at.getTime() <= Date.now())) {
    return {
      ok: false,
      status: 401,
      code: 'AGENT_EXPIRED',
      message: 'Agent credentials have expired. Re-authenticate or disable expiry in Glassgate.',
    };
  }
  if (Number(row.security_epoch) !== Number(row.current_epoch)) {
    return {
      ok: false,
      status: 401,
      code: 'UNAUTHORIZED',
      message: 'Valid agent OAuth token required (or lockdown/revocation active)',
    };
  }
  if (expectedWorkspaceId && row.workspace_id !== expectedWorkspaceId) {
    return {
      ok: false,
      status: 403,
      code: 'FORBIDDEN',
      message: 'Agent token is not authorized for this account',
    };
  }
  if (row.workspace_suspended) {
    return {
      ok: false,
      status: 403,
      code: 'WORKSPACE_SUSPENDED',
      message: 'AI access is currently paused.',
    };
  }

  let effectivePreset = row.preset;
  let effectiveScopes = Array.isArray(row.scopes) ? row.scopes : [];
  if (row.safety_ceiling === 'read_only') {
    effectivePreset = 'read-only';
    effectiveScopes = effectiveScopes.filter(
      (s) => s !== 'memory:propose' && s !== 'memory:write' && !s.endsWith(':allow'),
    );
  } else if (row.safety_ceiling === 'ask_writes') {
    effectiveScopes = effectiveScopes.filter((s) => s !== 'memory:write' && !s.endsWith(':allow'));
  }

  await withWorkspaceTransaction(
    pool,
    row.workspace_id,
    async (client) => {
      await client.query('UPDATE agents SET last_seen_at = now() WHERE id = $1 AND workspace_id = $2', [
        row.agent_id,
        row.workspace_id,
      ]);
    },
    { role: 'glassgate_app' },
  );

  const rawLegacyRouting = row.profile_id
    ? (row.profile_memory_routing ?? row.agent_memory_routing ?? null)
    : (row.agent_memory_routing ?? null);
  const legacyCeiling = (row.safety_ceiling as 'none' | 'ask_writes' | 'read_only') ?? 'none';
  const effectiveLegacyRouting = clampMemoryRoutingForCeiling(rawLegacyRouting, effectivePreset, legacyCeiling);
  const rawLegacyHandoffRouting = row.profile_id
    ? (row.profile_handoff_routing ?? row.agent_handoff_routing ?? null)
    : (row.agent_handoff_routing ?? null);
  const effectiveLegacyHandoffRouting = clampHandoffRoutingForCeiling(rawLegacyHandoffRouting, legacyCeiling);
  const legacyProfileAllowsAccessRequests = row.profile_id
    ? (row.profile_allow_access_requests ?? row.agent_allow_access_requests ?? true)
    : (row.agent_allow_access_requests ?? true);
  const allowAccessRequests = Boolean(row.policy_proposals_enabled) && Boolean(legacyProfileAllowsAccessRequests);

  return {
    ok: true,
    agent: {
      agentId: row.agent_id,
      workspaceId: row.workspace_id,
      workspaceName: row.workspace_name,
      name: row.name,
      clientType: row.client_type,
      preset: effectivePreset,
      profileId: row.profile_id,
      profileName: row.profile_name,
      scopes: effectiveScopes,
      memoryRouting: effectiveLegacyRouting,
      handoffRouting: effectiveLegacyHandoffRouting,
      safetyCeiling: legacyCeiling,
      allowAccessRequests,
      securityEpoch: Number(row.security_epoch),
    },
  };
}

export async function authenticateAgent(
  pool: Pool,
  req: FastifyRequest,
): Promise<AgentAuthContext | null> {
  const res = await resolveAgentAuth(pool, req);
  return res.ok ? res.agent : null;
}
