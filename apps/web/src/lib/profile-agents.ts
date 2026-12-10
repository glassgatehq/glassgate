import type {
  AgentItem,
  AgentPermissionRuleItem,
  HarnessBindingItem,
  HarnessItem,
  PermissionProfileItem,
} from '../components/types';
import { isNoAccessAssignment } from './grants';

export interface ResolvedProfileAgent {
  id: string;
  name: string;
  clientType: string;
  profileId: string | null;
  profileName: string | null;
  hasNoAccess?: boolean;
  permissionRules: AgentPermissionRuleItem[];
}

export function isAgentExpired(
  expiryDisabled?: boolean,
  expiresAt?: string | null,
  nowMs: number = Date.now(),
): boolean {
  if (expiryDisabled) return false;
  if (!expiresAt) return false;
  const ms = new Date(expiresAt).getTime();
  return !Number.isNaN(ms) && ms <= nowMs;
}

export function resolveActiveWorkspaceAgents(params: {
  workspaceId?: string;
  agents: AgentItem[];
  harnesses?: HarnessItem[];
  profiles: PermissionProfileItem[];
  nowMs?: number;
}): ResolvedProfileAgent[] {
  const { workspaceId, agents, harnesses = [], profiles, nowMs = Date.now() } = params;
  const profileMap = new Map(profiles.map((p) => [p.id, p]));

  // Map every harness binding's agent_id to its owning harness & binding.
  // When workspaceId is provided, prefer the binding for that workspace.
  const harnessByAgentId = new Map<string, { harness: HarnessItem; binding: HarnessBindingItem }>();
  for (const h of harnesses) {
    for (const b of h.bindings) {
      if (!workspaceId || b.workspace_id === workspaceId) {
        harnessByAgentId.set(b.agent_id, { harness: h, binding: b });
      } else if (!harnessByAgentId.has(b.agent_id)) {
        harnessByAgentId.set(b.agent_id, { harness: h, binding: b });
      }
    }
  }

  const out: ResolvedProfileAgent[] = [];
  const seenIds = new Set<string>();

  for (const ag of agents) {
    if (ag.status !== 'active' || isAgentExpired(ag.expiry_disabled, ag.expires_at, nowMs)) {
      continue;
    }
    if (ag.binding_enabled === false) {
      continue;
    }

    const harnessEntry = harnessByAgentId.get(ag.id);
    if (harnessEntry) {
      const { harness, binding } = harnessEntry;
      if (
        harness.status !== 'active' ||
        isAgentExpired(harness.expiry_disabled, harness.expires_at, nowMs) ||
        !binding.enabled ||
        (workspaceId && binding.workspace_id !== workspaceId)
      ) {
        continue;
      }
      const effectiveProfileId = binding.profile_id ?? null;
      const effectiveProfileName = effectiveProfileId
        ? (profileMap.get(effectiveProfileId)?.name ?? binding.profile_name ?? ag.profile_name ?? null)
        : null;
      const hasNoAccess = isNoAccessAssignment({
        profileId: effectiveProfileId,
        allowedScopes: binding.allowed_scopes ?? ag.allowed_scopes,
        memoryRouting: binding.memory_routing ?? ag.memory_routing ?? null,
      });
      seenIds.add(ag.id);
      out.push({
        id: ag.id,
        name: harness.name,
        clientType: harness.client_type,
        profileId: effectiveProfileId,
        profileName: effectiveProfileName,
        hasNoAccess,
        permissionRules: binding.permission_rules ?? ag.permission_rules ?? [],
      });
    } else {
      const effectiveProfileId = ag.profile_id ?? null;
      const effectiveProfileName = effectiveProfileId
        ? (profileMap.get(effectiveProfileId)?.name ?? ag.profile_name ?? null)
        : null;
      const hasNoAccess = isNoAccessAssignment({
        profileId: effectiveProfileId,
        allowedScopes: ag.allowed_scopes,
        memoryRouting: ag.memory_routing ?? null,
      });
      seenIds.add(ag.id);
      out.push({
        id: ag.id,
        name: ag.name,
        clientType: ag.client_type,
        profileId: effectiveProfileId,
        profileName: effectiveProfileName,
        hasNoAccess,
        permissionRules: ag.permission_rules ?? [],
      });
    }
  }

  if (workspaceId) {
    for (const h of harnesses) {
      if (h.status !== 'active' || isAgentExpired(h.expiry_disabled, h.expires_at, nowMs)) {
        continue;
      }
      const binding = h.bindings.find((b) => b.workspace_id === workspaceId && b.enabled);
      if (!binding || seenIds.has(binding.agent_id)) continue;
      const effectiveProfileId = binding.profile_id ?? null;
      const effectiveProfileName = effectiveProfileId
        ? (profileMap.get(effectiveProfileId)?.name ?? binding.profile_name ?? null)
        : null;
      const hasNoAccess = isNoAccessAssignment({
        profileId: effectiveProfileId,
        allowedScopes: binding.allowed_scopes,
        memoryRouting: binding.memory_routing ?? null,
      });
      seenIds.add(binding.agent_id);
      out.push({
        id: binding.agent_id,
        name: h.name,
        clientType: h.client_type,
        profileId: effectiveProfileId,
        profileName: effectiveProfileName,
        hasNoAccess,
        permissionRules: binding.permission_rules ?? [],
      });
    }
  }

  return out;
}
