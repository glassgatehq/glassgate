import type { Pool, PoolClient } from 'pg';
import {
  DEFAULT_HANDOFF_ROUTING,
  HandoffRoutingRuleSchema,
  type HandoffMode,
  type HandoffRouteEffect,
  type HandoffRouteEndpointKind,
  type HandoffRoutingRule,
} from '@glassgate/contracts';
import { withWorkspaceTransaction } from '@glassgate/database';

export interface HandoffAgentSnapshot {
  agentId: string;
  name: string;
  clientType: string;
  preset: string;
  profileId: string | null;
  profileName: string | null;
  scopes: string[];
  routing: HandoffRoutingRule;
  status: string;
  lastSeenAt: string | null;
}

export interface HandoffRouteRecord {
  id: string;
  workspaceId: string;
  sourceKind: HandoffRouteEndpointKind;
  sourceId: string;
  targetKind: HandoffRouteEndpointKind;
  targetId: string;
  effect: HandoffRouteEffect;
  allowEscalation: boolean;
  createdAt: string;
  updatedAt: string;
}

export interface PrivilegeEscalationAssessment {
  isEscalation: boolean;
  reasons: string[];
}

export interface HandoffDecision {
  effect: 'allow' | 'ask' | 'deny';
  reasonCode: string;
  escalation: PrivilegeEscalationAssessment;
  matchedRouteId: string | null;
}

export function clampHandoffRoutingForCeiling(
  raw: HandoffRoutingRule | null | undefined,
  safetyCeiling: 'none' | 'ask_writes' | 'read_only' = 'none',
): HandoffRoutingRule {
  const parsed = raw ? HandoffRoutingRuleSchema.safeParse(raw) : null;
  const base: HandoffRoutingRule = parsed?.success ? parsed.data : { ...DEFAULT_HANDOFF_ROUTING };

  let mode: HandoffMode = base.mode;
  if (safetyCeiling === 'read_only' && (mode === 'allow' || mode === 'ask_first')) {
    mode = 'receive_only';
  } else if (safetyCeiling === 'ask_writes' && mode === 'allow') {
    mode = 'ask_first';
  }

  return {
    mode,
    allowSameProfile: mode === 'off' || mode === 'receive_only' ? false : Boolean(base.allowSameProfile),
    allowBroadcast: mode === 'off' || mode === 'receive_only' ? false : Boolean(base.allowBroadcast),
  };
}

function presetPrivilegeRank(preset: string): number {
  if (preset === 'read-only') return 1;
  return 2;
}

function connectionAccessLevel(scopes: string[], connectionId: string, preset: string): number {
  const prefix = `conn:${connectionId}:`;
  const match = scopes.find((s) => s.startsWith(prefix));
  if (match) {
    const mode = match.slice(prefix.length);
    if (mode === 'off') return 0;
    if (mode === 'read') return 1;
    if (mode === 'ask') return 2;
    if (mode === 'allow') return 3;
    return 0;
  }
  // Legacy / implicit fallback when no explicit conn:<id>:* scope exists:
  if (preset === 'read-only') return 1;
  return 2;
}

export function computePrivilegeEscalation(
  sender: Pick<HandoffAgentSnapshot, 'preset' | 'scopes'>,
  target: Pick<HandoffAgentSnapshot, 'preset' | 'scopes'>,
  activeConnectionIds: string[] = [],
): PrivilegeEscalationAssessment {
  const reasons: string[] = [];

  if (presetPrivilegeRank(target.preset) > presetPrivilegeRank(sender.preset)) {
    reasons.push('target_higher_preset');
  }

  const senderCanWriteMem = sender.preset !== 'read-only' && sender.scopes.includes('memory:write');
  const targetCanWriteMem = target.preset !== 'read-only' && target.scopes.includes('memory:write');
  if (targetCanWriteMem && !senderCanWriteMem) {
    reasons.push('target_memory_write');
  }

  const connIds = new Set<string>(activeConnectionIds);
  for (const s of [...sender.scopes, ...target.scopes]) {
    if (s.startsWith('conn:')) {
      const parts = s.split(':');
      if (parts[1]) connIds.add(parts[1]);
    }
  }
  for (const connId of connIds) {
    const sLvl = connectionAccessLevel(sender.scopes, connId, sender.preset);
    const tLvl = connectionAccessLevel(target.scopes, connId, target.preset);
    if (tLvl > sLvl) {
      reasons.push('target_broader_app_access');
      break;
    }
  }

  return {
    isEscalation: reasons.length > 0,
    reasons,
  };
}

function strictestEffect(a: HandoffRouteEffect, b: HandoffRouteEffect): HandoffRouteEffect {
  if (a === 'deny' || b === 'deny') return 'deny';
  if (a === 'ask' || b === 'ask') return 'ask';
  return 'allow';
}

export function evaluateHandoffRoute(params: {
  sender: HandoffAgentSnapshot;
  target: HandoffAgentSnapshot;
  routes: HandoffRouteRecord[];
  safetyCeiling?: 'none' | 'ask_writes' | 'read_only';
  isTainted?: boolean;
  activeConnectionIds?: string[];
}): HandoffDecision {
  const { sender, target, routes, safetyCeiling = 'none', isTainted = false, activeConnectionIds = [] } = params;
  const escalation = computePrivilegeEscalation(sender, target, activeConnectionIds);

  const senderRouting = clampHandoffRoutingForCeiling(sender.routing, safetyCeiling);
  const targetRouting = clampHandoffRoutingForCeiling(target.routing, safetyCeiling);

  // 1. Profile opt-in gates (strict default-deny!)
  if (senderRouting.mode === 'off' || senderRouting.mode === 'receive_only') {
    return {
      effect: 'deny',
      reasonCode: senderRouting.mode === 'off' ? 'HANDOFFS_DISABLED_FOR_PROFILE' : 'HANDOFF_SENDING_DISABLED',
      escalation,
      matchedRouteId: null,
    };
  }
  if (targetRouting.mode === 'off') {
    return {
      effect: 'deny',
      reasonCode: 'HANDOFF_TARGET_DISABLED',
      escalation,
      matchedRouteId: null,
    };
  }

  // 2. Match most-specific directed route
  const agentToAgent = routes.find(
    (r) =>
      r.sourceKind === 'agent' &&
      r.sourceId === sender.agentId &&
      r.targetKind === 'agent' &&
      r.targetId === target.agentId,
  );

  let matchedEffect: HandoffRouteEffect | null = null;
  let matchedAllowEscalation = false;
  let matchedRouteId: string | null = null;

  if (agentToAgent) {
    matchedEffect = agentToAgent.effect;
    matchedAllowEscalation = agentToAgent.allowEscalation;
    matchedRouteId = agentToAgent.id;
  } else {
    const agentToProfile = target.profileId
      ? routes.find(
          (r) =>
            r.sourceKind === 'agent' &&
            r.sourceId === sender.agentId &&
            r.targetKind === 'profile' &&
            r.targetId === target.profileId,
        )
      : undefined;
    const profileToAgent = sender.profileId
      ? routes.find(
          (r) =>
            r.sourceKind === 'profile' &&
            r.sourceId === sender.profileId &&
            r.targetKind === 'agent' &&
            r.targetId === target.agentId,
        )
      : undefined;

    if (agentToProfile && profileToAgent) {
      matchedEffect = strictestEffect(agentToProfile.effect, profileToAgent.effect);
      matchedAllowEscalation = agentToProfile.allowEscalation && profileToAgent.allowEscalation;
      matchedRouteId = agentToProfile.effect === 'deny' ? agentToProfile.id : profileToAgent.id;
    } else if (agentToProfile) {
      matchedEffect = agentToProfile.effect;
      matchedAllowEscalation = agentToProfile.allowEscalation;
      matchedRouteId = agentToProfile.id;
    } else if (profileToAgent) {
      matchedEffect = profileToAgent.effect;
      matchedAllowEscalation = profileToAgent.allowEscalation;
      matchedRouteId = profileToAgent.id;
    } else if (sender.profileId && target.profileId) {
      const profileToProfile = routes.find(
        (r) =>
          r.sourceKind === 'profile' &&
          r.sourceId === sender.profileId &&
          r.targetKind === 'profile' &&
          r.targetId === target.profileId,
      );
      if (profileToProfile) {
        matchedEffect = profileToProfile.effect;
        matchedAllowEscalation = profileToProfile.allowEscalation;
        matchedRouteId = profileToProfile.id;
      } else if (sender.profileId === target.profileId && senderRouting.allowSameProfile) {
        matchedEffect = senderRouting.mode === 'allow' ? 'allow' : 'ask';
        matchedAllowEscalation = false;
      }
    }
  }

  // 3. Default deny when no route matched
  if (!matchedEffect) {
    return {
      effect: 'deny',
      reasonCode: 'HANDOFF_ROUTE_NOT_ALLOWED',
      escalation,
      matchedRouteId: null,
    };
  }

  if (matchedEffect === 'deny') {
    return {
      effect: 'deny',
      reasonCode: 'HANDOFF_EXPLICITLY_DENIED',
      escalation,
      matchedRouteId,
    };
  }

  // 4. Tighten-only safety invariants (never weaken!)
  if (senderRouting.mode === 'ask_first') {
    return {
      effect: 'ask',
      reasonCode: 'profile_ask_first',
      escalation,
      matchedRouteId,
    };
  }
  if (safetyCeiling === 'ask_writes') {
    return {
      effect: 'ask',
      reasonCode: 'workspace_safety_ceiling',
      escalation,
      matchedRouteId,
    };
  }
  if (isTainted) {
    return {
      effect: 'ask',
      reasonCode: 'tainted_session_guard',
      escalation,
      matchedRouteId,
    };
  }
  if (escalation.isEscalation && !matchedAllowEscalation) {
    return {
      effect: 'ask',
      reasonCode: 'privilege_escalation_guard',
      escalation,
      matchedRouteId,
    };
  }

  if (matchedEffect === 'ask') {
    return {
      effect: 'ask',
      reasonCode: 'route_ask_first',
      escalation,
      matchedRouteId,
    };
  }

  return {
    effect: 'allow',
    reasonCode: 'HANDOFF_ALLOWED',
    escalation,
    matchedRouteId,
  };
}

export interface WorkspaceHandoffContext {
  safetyCeiling: 'none' | 'ask_writes' | 'read_only';
  activeConnectionIds: string[];
  agents: HandoffAgentSnapshot[];
  routes: HandoffRouteRecord[];
}

export async function loadWorkspaceHandoffContextInTx(
  client: PoolClient,
  workspaceId: string,
): Promise<WorkspaceHandoffContext> {
  const wsRes = await client.query<{ safety_ceiling: string }>(
    `SELECT COALESCE(safety_ceiling, 'none') AS safety_ceiling
     FROM workspaces WHERE id = $1`,
    [workspaceId],
  );
  const connRes = await client.query<{ id: string }>(
    `SELECT id FROM connections WHERE workspace_id = $1 AND status = 'active'`,
    [workspaceId],
  );
  const agentsRes = await client.query<{
    id: string;
    name: string;
    client_type: string;
    preset: string;
    profile_id: string | null;
    profile_name: string | null;
    effective_scopes: unknown;
    effective_handoff_routing: HandoffRoutingRule | null;
    status: string;
    last_seen_at: Date | null;
  }>(
    `SELECT a.id,
            a.name,
            a.client_type,
            COALESCE(pp.base_preset, hwb.preset, a.preset) AS preset,
            COALESCE(hwb.profile_id, a.profile_id) AS profile_id,
            pp.name AS profile_name,
            COALESCE(pp.allowed_scopes, hwb.allowed_scopes, a.allowed_scopes) AS effective_scopes,
            COALESCE(pp.handoff_routing, hwb.handoff_routing, a.handoff_routing) AS effective_handoff_routing,
            a.status,
            a.last_seen_at
     FROM agents a
     LEFT JOIN harness_workspace_bindings hwb
       ON hwb.workspace_id = a.workspace_id AND hwb.agent_id = a.id
     LEFT JOIN permission_profiles pp
       ON pp.workspace_id = a.workspace_id AND pp.id = COALESCE(hwb.profile_id, a.profile_id)
     WHERE a.workspace_id = $1
       AND a.status = 'active'
       AND a.revoked_at IS NULL
     ORDER BY a.last_seen_at DESC NULLS LAST, a.name ASC
     LIMIT 200`,
    [workspaceId],
  );
  const routesRes = await client.query<{
    id: string;
    workspace_id: string;
    source_kind: HandoffRouteEndpointKind;
    source_id: string;
    target_kind: HandoffRouteEndpointKind;
    target_id: string;
    effect: HandoffRouteEffect;
    allow_escalation: boolean;
    created_at: Date;
    updated_at: Date;
  }>(
    `SELECT id, workspace_id, source_kind, source_id, target_kind, target_id,
            effect, allow_escalation, created_at, updated_at
     FROM agent_handoff_routes
     WHERE workspace_id = $1
     ORDER BY created_at ASC`,
    [workspaceId],
  );

  const safetyCeiling = (wsRes.rows[0]?.safety_ceiling as 'none' | 'ask_writes' | 'read_only') ?? 'none';

  return {
    safetyCeiling,
    activeConnectionIds: connRes.rows.map((r) => r.id),
    agents: agentsRes.rows.map((r) => ({
      agentId: r.id,
      name: r.name,
      clientType: r.client_type,
      preset: r.preset,
      profileId: r.profile_id,
      profileName: r.profile_name,
      scopes: Array.isArray(r.effective_scopes)
        ? r.effective_scopes.filter((s): s is string => typeof s === 'string')
        : [],
      routing: clampHandoffRoutingForCeiling(r.effective_handoff_routing, safetyCeiling),
      status: r.status,
      lastSeenAt: r.last_seen_at?.toISOString() ?? null,
    })),
    routes: routesRes.rows.map((r) => ({
      id: r.id,
      workspaceId: r.workspace_id,
      sourceKind: r.source_kind,
      sourceId: r.source_id,
      targetKind: r.target_kind,
      targetId: r.target_id,
      effect: r.effect,
      allowEscalation: r.allow_escalation,
      createdAt: r.created_at.toISOString(),
      updatedAt: r.updated_at.toISOString(),
    })),
  };
}

export async function loadWorkspaceHandoffContext(
  pool: Pool,
  workspaceId: string,
): Promise<WorkspaceHandoffContext> {
  return withWorkspaceTransaction(
    pool,
    workspaceId,
    async (client) => loadWorkspaceHandoffContextInTx(client, workspaceId),
    { role: 'glassgate_app' },
  );
}

/**
 * Resolve a target string (`to` name/clientType/UUID or explicit `targetAgentId`) ONLY against
 * peers the caller is permitted to interact with (or all active agents when computing deny reason).
 */
export function resolveTargetPeerAgent(
  ctx: WorkspaceHandoffContext,
  senderAgentId: string,
  targetRef: { targetAgentId?: string; to?: string },
):
  | { status: 'none' }
  | { status: 'found'; agent: HandoffAgentSnapshot }
  | { status: 'not_found'; query: string }
  | { status: 'ambiguous'; query: string; candidates: Array<{ agentId: string; name: string; clientType: string }> } {
  const raw = (targetRef.targetAgentId ?? targetRef.to ?? '').trim();
  if (!raw) return { status: 'none' };

  const others = ctx.agents.filter((a) => a.agentId !== senderAgentId);
  const byId = others.find((a) => a.agentId === raw);
  if (byId) return { status: 'found', agent: byId };

  // Also allow self-target if caller explicitly passed their own UUID
  const selfExact = ctx.agents.find((a) => a.agentId === raw);
  if (selfExact) return { status: 'found', agent: selfExact };

  const q = raw.toLowerCase();
  const exactName = others.filter((a) => a.name.toLowerCase() === q);
  if (exactName.length === 1) return { status: 'found', agent: exactName[0]! };
  if (exactName.length > 1) {
    return {
      status: 'ambiguous',
      query: raw,
      candidates: exactName.map((a) => ({ agentId: a.agentId, name: a.name, clientType: a.clientType })),
    };
  }

  const exactClient = others.filter((a) => a.clientType.toLowerCase() === q);
  if (exactClient.length === 1) return { status: 'found', agent: exactClient[0]! };
  if (exactClient.length > 1) {
    return {
      status: 'ambiguous',
      query: raw,
      candidates: exactClient.map((a) => ({ agentId: a.agentId, name: a.name, clientType: a.clientType })),
    };
  }

  const partial = others.filter(
    (a) => a.name.toLowerCase().includes(q) || a.clientType.toLowerCase().includes(q),
  );
  if (partial.length === 1) return { status: 'found', agent: partial[0]! };
  if (partial.length > 1) {
    return {
      status: 'ambiguous',
      query: raw,
      candidates: partial.map((a) => ({ agentId: a.agentId, name: a.name, clientType: a.clientType })),
    };
  }

  return { status: 'not_found', query: raw };
}

/**
 * Compute the set of sender agent IDs permitted to deliver handoffs to `receiverAgentId`.
 * Note: Human Overseer messages (`publisher_agent_id IS NULL AND sender_kind = 'human_overseer'`)
 * are always permitted as long as receiver's profile mode is not `'off'`.
 */
export function computePermittedSenderAgentIds(
  ctx: WorkspaceHandoffContext,
  receiverAgentId: string,
): { receiverEnabled: boolean; allowedSenderIds: Set<string> } {
  const receiver = ctx.agents.find((a) => a.agentId === receiverAgentId);
  if (!receiver || receiver.routing.mode === 'off') {
    return { receiverEnabled: false, allowedSenderIds: new Set() };
  }
  const allowedSenderIds = new Set<string>();
  for (const candidate of ctx.agents) {
    if (candidate.agentId === receiverAgentId) continue;
    const dec = evaluateHandoffRoute({
      sender: candidate,
      target: receiver,
      routes: ctx.routes,
      safetyCeiling: ctx.safetyCeiling,
      activeConnectionIds: ctx.activeConnectionIds,
    });
    if (dec.effect !== 'deny') {
      allowedSenderIds.add(candidate.agentId);
    }
  }
  return { receiverEnabled: true, allowedSenderIds };
}
