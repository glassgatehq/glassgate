import type {
  AgentItem,
  HarnessItem,
  MemoryRoutingRule,
  MemoryVaultAccess,
  MemoryVaultItem,
  PermissionProfileItem,
  PolicyRecord,
  PolicyRule,
} from '../components/types';

export type SafetyCeiling = 'none' | 'ask_writes' | 'read_only';
export type EffectiveVaultAccess = 'off' | 'ask_read' | 'read' | 'propose' | 'write';

export const NO_ACCESS_MEMORY_ROUTING: MemoryRoutingRule = {
  mode: 'none',
  vaults: [],
  defaultWriteVaultId: null,
};

export function hasAnyCapabilityScope(scopes?: string[] | null): boolean {
  if (!Array.isArray(scopes) || scopes.length === 0) return false;
  return scopes.some((s) => typeof s === 'string' && s.length > 0 && !s.endsWith(':off'));
}

export function isNoAccessAssignment(params: {
  profileId?: string | null;
  allowedScopes?: string[] | null;
  memoryRouting?: MemoryRoutingRule | null;
}): boolean {
  if (params.profileId) return false;
  if (!Array.isArray(params.allowedScopes)) return false;
  if (hasAnyCapabilityScope(params.allowedScopes)) return false;
  const mr = params.memoryRouting;
  if (mr?.mode === 'selected' && mr.vaults.length > 0) return false;
  return true;
}
export type GrantCapReason =
  | 'ceiling_read_only'
  | 'ceiling_ask_writes'
  | 'preset_read_only'
  | 'vault_stateless'
  | 'policy_read_blocked'
  | 'policy_propose_blocked';

function isWorkspaceWideRule(r: PolicyRule): boolean {
  const sub = r.subject as { anyAgent?: boolean; agentId?: string; agentIds?: string[] } | undefined;
  if (!sub) return true;
  if (sub.anyAgent) return true;
  return !sub.agentId && !(sub.agentIds && sub.agentIds.length > 0);
}

export function resolveWorkspaceMemoryPolicy(
  policy: PolicyRecord | null | undefined,
  safetyCeiling: SafetyCeiling = 'none',
): {
  readEffect: 'allow' | 'require_approval' | 'deny';
  proposeEffect: 'allow' | 'require_approval' | 'deny';
  maxClassification: 'general' | 'sensitive' | 'restricted';
} {
  const rules = policy?.rules ?? [];
  const readRule = rules.find((r) => r.action === 'memory.search' && isWorkspaceWideRule(r));
  const proposeRule = rules.find((r) => r.action === 'memory.propose' && isWorkspaceWideRule(r));
  const rawMax = readRule?.constraints?.maxClassification;
  const maxClassification =
    rawMax === 'general' || rawMax === 'sensitive' || rawMax === 'restricted' ? rawMax : 'sensitive';

  return {
    readEffect: readRule?.effect ?? 'allow',
    proposeEffect:
      safetyCeiling === 'read_only' ? 'deny' : (proposeRule?.effect ?? 'allow'),
    maxClassification,
  };
}

export function canClassificationBeRead(
  classification: string,
  maxClassification: 'general' | 'sensitive' | 'restricted',
): boolean {
  if (maxClassification === 'restricted') return true;
  if (maxClassification === 'sensitive') return classification !== 'restricted';
  return classification === 'general';
}

export function resolveEffectiveAccessForRouting(params: {
  memoryRouting?: MemoryRoutingRule | null;
  allowedScopes: string[];
  preset: 'read-only' | 'balanced' | 'custom' | string;
  vaultId: string;
  vaultStateless?: boolean;
  safetyCeiling?: SafetyCeiling;
  policy?: PolicyRecord | null;
}): {
  configured: EffectiveVaultAccess;
  effective: EffectiveVaultAccess;
  isDefaultWriteVault: boolean;
  capReason?: GrantCapReason;
} {
  const ceiling = params.safetyCeiling ?? 'none';
  const memPol = resolveWorkspaceMemoryPolicy(params.policy, ceiling);
  const mr = params.memoryRouting;

  let configured: EffectiveVaultAccess = 'off';
  let isDefaultWriteVault = false;

  if (mr?.mode === 'none') {
    configured = 'off';
  } else if (mr?.mode === 'selected') {
    const route = (mr.vaults ?? []).find((v) => v.vaultId === params.vaultId);
    configured = route?.access ?? 'off';
    isDefaultWriteVault =
      mr.defaultWriteVaultId === params.vaultId && (configured === 'propose' || configured === 'write');
  } else {
    const scopes = params.allowedScopes ?? [];
    if (scopes.includes('memory:write')) configured = 'write';
    else if (scopes.includes('memory:propose')) configured = 'propose';
    else if (scopes.includes('memory:read')) configured = 'read';
    isDefaultWriteVault = mr?.defaultWriteVaultId === params.vaultId && (configured === 'propose' || configured === 'write');
  }

  if (configured === 'off') {
    return { configured, effective: 'off', isDefaultWriteVault: false };
  }

  if (memPol.readEffect === 'deny') {
    return {
      configured,
      effective: 'off',
      isDefaultWriteVault: false,
      capReason: 'policy_read_blocked',
    };
  }

  let effective: EffectiveVaultAccess = configured;
  let capReason: GrantCapReason | undefined;

  const isPresetReadOnly = params.preset === 'read-only' || params.preset === 'read_only';
  if (ceiling === 'read_only' && (effective === 'propose' || effective === 'write')) {
    effective = 'read';
    capReason = 'ceiling_read_only';
  } else if (isPresetReadOnly && (effective === 'propose' || effective === 'write')) {
    effective = 'read';
    capReason = 'preset_read_only';
  } else if (memPol.proposeEffect === 'deny' && (effective === 'propose' || effective === 'write')) {
    effective = 'read';
    capReason = 'policy_propose_blocked';
  } else if (params.vaultStateless && (effective === 'propose' || effective === 'write')) {
    effective = 'read';
    capReason = 'vault_stateless';
  } else if (ceiling === 'ask_writes' && effective === 'write') {
    effective = 'propose';
    capReason = 'ceiling_ask_writes';
  }

  return {
    configured,
    effective,
    isDefaultWriteVault: effective === 'propose' || effective === 'write' ? isDefaultWriteVault : false,
    capReason,
  };
}

export function resolveVaultAgentsSummary(params: {
  vault: MemoryVaultItem;
  workspaceId?: string;
  agents: AgentItem[];
  harnesses: HarnessItem[];
  profiles: PermissionProfileItem[];
  safetyCeiling?: SafetyCeiling;
  policy?: PolicyRecord | null;
}): Array<{
  id: string;
  name: string;
  clientType: string;
  profileId: string | null;
  profileName: string;
  configured: EffectiveVaultAccess;
  effective: EffectiveVaultAccess;
  capReason?: GrantCapReason;
}> {
  const profileMap = new Map(params.profiles.map((p) => [p.id, p]));
  const activeHarnesses = params.harnesses.filter(
    (h) =>
      h.status === 'active' &&
      (!params.workspaceId ||
        h.effective_workspace_id === params.workspaceId ||
        h.active_workspace_id === params.workspaceId ||
        h.bindings.some((b) => b.workspace_id === params.workspaceId && b.enabled)),
  );
  const harnessAgentIds = new Set(params.harnesses.flatMap((h) => h.bindings.map((b) => b.agent_id)));
  const standalone = params.agents.filter((a) => a.status === 'active' && !harnessAgentIds.has(a.id));

  const out: Array<{
    id: string;
    name: string;
    clientType: string;
    profileId: string | null;
    profileName: string;
    configured: EffectiveVaultAccess;
    effective: EffectiveVaultAccess;
    capReason?: GrantCapReason;
  }> = [];

  for (const h of activeHarnesses) {
    const binding =
      (params.workspaceId
        ? h.bindings.find((b) => b.workspace_id === params.workspaceId && b.enabled)
        : null) ?? h.effective_binding;
    if (!binding) continue;
    const prof = binding.profile_id ? profileMap.get(binding.profile_id) : undefined;
    const res = resolveEffectiveAccessForRouting({
      memoryRouting: prof?.memory_routing ?? binding.memory_routing ?? null,
      allowedScopes: prof?.allowed_scopes ?? binding.allowed_scopes ?? [],
      preset: prof?.base_preset ?? binding.preset,
      vaultId: params.vault.id,
      vaultStateless: params.vault.stateless,
      safetyCeiling: params.safetyCeiling,
      policy: params.policy,
    });
    const bindingNoAccess = isNoAccessAssignment({
      profileId: binding.profile_id,
      allowedScopes: prof?.allowed_scopes ?? binding.allowed_scopes,
      memoryRouting: prof?.memory_routing ?? binding.memory_routing ?? null,
    });
    out.push({
      id: binding.agent_id || h.id,
      name: h.name,
      clientType: h.client_type,
      profileId: binding.profile_id,
      profileName:
        prof?.name ??
        binding.profile_name ??
        (bindingNoAccess
          ? 'No profile'
          : binding.preset === 'read-only'
            ? 'Read only'
            : binding.preset === 'custom'
              ? 'Custom'
              : 'Ask first'),
      configured: res.configured,
      effective: res.effective,
      capReason: res.capReason,
    });
  }

  for (const ag of standalone) {
    const prof = ag.profile_id ? profileMap.get(ag.profile_id) : undefined;
    const res = resolveEffectiveAccessForRouting({
      memoryRouting: prof?.memory_routing ?? ag.memory_routing ?? null,
      allowedScopes: prof?.allowed_scopes ?? ag.allowed_scopes ?? [],
      preset: prof?.base_preset ?? ag.preset,
      vaultId: params.vault.id,
      vaultStateless: params.vault.stateless,
      safetyCeiling: params.safetyCeiling,
      policy: params.policy,
    });
    const agNoAccess = isNoAccessAssignment({
      profileId: ag.profile_id ?? null,
      allowedScopes: prof?.allowed_scopes ?? ag.allowed_scopes,
      memoryRouting: prof?.memory_routing ?? ag.memory_routing ?? null,
    });
    out.push({
      id: ag.id,
      name: ag.name,
      clientType: ag.client_type,
      profileId: ag.profile_id ?? null,
      profileName:
        prof?.name ??
        ag.profile_name ??
        (agNoAccess
          ? 'No profile'
          : ag.preset === 'read-only'
            ? 'Read only'
            : ag.preset === 'custom'
              ? 'Custom'
              : 'Ask first'),
      configured: res.configured,
      effective: res.effective,
      capReason: res.capReason,
    });
  }

  return out;
}

export function buildUpdatedProfileForVaultAccess(params: {
  profile: PermissionProfileItem;
  allVaults: MemoryVaultItem[];
  targetVaultId: string;
  access: 'off' | MemoryVaultAccess;
}): {
  basePreset: 'read-only' | 'balanced' | 'custom';
  allowedScopes: string[];
  memoryRouting: MemoryRoutingRule;
} {
  const { profile, allVaults, targetVaultId, access } = params;
  const currentScopes = new Set(profile.allowed_scopes ?? []);
  const currentRouting = profile.memory_routing;

  // Materialize existing 'all' or legacy routing into explicit per-vault entries so changing one vault preserves the rest
  let baseVaultRoutes: Array<{ vaultId: string; access: MemoryVaultAccess }> = [];
  if (currentRouting?.mode === 'selected') {
    baseVaultRoutes = [...(currentRouting.vaults ?? [])];
  } else if (currentRouting?.mode !== 'none') {
    const fallbackAccess: MemoryVaultAccess = currentScopes.has('memory:write') && profile.base_preset !== 'read-only'
      ? 'write'
      : currentScopes.has('memory:propose') && profile.base_preset !== 'read-only'
        ? 'propose'
        : 'read';
    if (currentScopes.has('memory:read') || currentScopes.has('memory:propose') || currentScopes.has('memory:write')) {
      baseVaultRoutes = allVaults.map((v) => ({
        vaultId: v.id,
        access: v.stateless && fallbackAccess !== 'read' ? 'read' : fallbackAccess,
      }));
    }
  }

  const nextVaults = baseVaultRoutes.filter((r) => r.vaultId !== targetVaultId);
  if (access !== 'off') {
    nextVaults.push({ vaultId: targetVaultId, access });
  }

  const nextPreset: 'read-only' | 'balanced' | 'custom' =
    profile.base_preset === 'read-only' && (access === 'propose' || access === 'write')
      ? 'custom'
      : profile.base_preset;

  const writableIds = nextVaults.filter((r) => r.access === 'propose' || r.access === 'write').map((r) => r.vaultId);
  const defaultWriteVaultId =
    currentRouting?.defaultWriteVaultId && writableIds.includes(currentRouting.defaultWriteVaultId)
      ? currentRouting.defaultWriteVaultId
      : (writableIds[0] ?? null);

  if (nextVaults.length > 0) currentScopes.add('memory:read');
  else currentScopes.delete('memory:read');

  if (writableIds.length > 0) currentScopes.add('memory:propose');
  else currentScopes.delete('memory:propose');

  if (nextVaults.some((r) => r.access === 'write')) currentScopes.add('memory:write');
  else currentScopes.delete('memory:write');

  return {
    basePreset: nextPreset,
    allowedScopes: Array.from(currentScopes),
    memoryRouting:
      nextVaults.length === 0
        ? { mode: 'none', vaults: [], defaultWriteVaultId: null }
        : { mode: 'selected', vaults: nextVaults, defaultWriteVaultId },
  };
}

export function resolveProfileAppAccess(
  profile: PermissionProfileItem,
  provider: string,
  connectionId?: string,
): { mode: 'off' | 'read' | 'ask' | 'ask_all' | 'allow'; label: string; hasCustomTools: boolean } {
  const scopes = profile.allowed_scopes ?? [];
  const hasCustomTools = scopes.some(
    (s) => s.startsWith(`tool:${provider}:`) || (connectionId ? s.startsWith(`tool:${connectionId}:`) : false),
  );
  if (!scopes.includes('mcp:tools')) {
    return { mode: 'off', label: 'Off', hasCustomTools };
  }
  if (connectionId) {
    if (scopes.includes(`conn:${connectionId}:off`)) return { mode: 'off', label: 'Off', hasCustomTools };
    if (scopes.includes(`conn:${connectionId}:read`)) return { mode: 'read', label: 'Read only', hasCustomTools };
    if (scopes.includes(`conn:${connectionId}:allow`)) {
      return profile.base_preset === 'read-only'
        ? { mode: 'read', label: 'Read only', hasCustomTools }
        : { mode: 'allow', label: 'Auto-allow', hasCustomTools };
    }
    if (scopes.includes(`conn:${connectionId}:ask`)) {
      return profile.base_preset === 'read-only'
        ? { mode: 'read', label: 'Read only', hasCustomTools }
        : { mode: 'ask_all', label: 'Always ask', hasCustomTools };
    }
    if (scopes.includes(`conn:${connectionId}:write`)) {
      return profile.base_preset === 'read-only'
        ? { mode: 'read', label: 'Read only', hasCustomTools }
        : { mode: 'ask', label: 'Asks on writes', hasCustomTools };
    }
  }
  if (scopes.includes(`app:${provider}:off`)) {
    return { mode: 'off', label: 'Off', hasCustomTools };
  }
  if (scopes.includes(`app:${provider}:read`) || profile.base_preset === 'read-only') {
    return { mode: 'read', label: 'Read only', hasCustomTools };
  }
  if (scopes.includes(`app:${provider}:allow`)) {
    return { mode: 'allow', label: 'Auto-allow', hasCustomTools };
  }
  if (scopes.includes(`app:${provider}:ask`)) {
    return { mode: 'ask_all', label: 'Always ask', hasCustomTools };
  }
  return { mode: 'ask', label: 'Asks on writes', hasCustomTools };
}

const SECRET_DRAFT_PATTERNS = [
  /\bsk-[A-Za-z0-9_-]{16,}\b/,
  /\bsk-ant-[A-Za-z0-9_-]{16,}\b/,
  /\bghp_[A-Za-z0-9]{20,}\b/,
  /\bgithub_pat_[A-Za-z0-9_]{20,}\b/,
  /\bglpat-[A-Za-z0-9_-]{16,}\b/,
  /\bxox[baprs]-[A-Za-z0-9-]{12,}\b/,
  /\bAKIA[0-9A-Z]{16}\b/,
  /-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----/,
  /\bBearer\s+[A-Za-z0-9._-]{24,}\b/i,
];

export function looksLikeSecretDraft(text: string): boolean {
  if (!text.trim()) return false;
  return SECRET_DRAFT_PATTERNS.some((re) => re.test(text));
}

export function vaultAccessLabel(access: EffectiveVaultAccess): string {
  switch (access) {
    case 'write':
      return 'Auto-save';
    case 'propose':
      return 'Suggests';
    case 'read':
      return 'Read only';
    case 'ask_read':
      return 'Ask to read';
    default:
      return 'Off';
  }
}

export function capReasonLabel(reason?: GrantCapReason): string | null {
  switch (reason) {
    case 'ceiling_read_only':
      return 'Capped by Read-only safety ceiling';
    case 'ceiling_ask_writes':
      return 'Capped by Ask-on-writes ceiling';
    case 'preset_read_only':
      return 'Capped by Read-only profile preset';
    case 'vault_stateless':
      return 'Writes paused by Stateless Mode';
    case 'policy_read_blocked':
      return 'Memory search blocked in Safety Ceiling';
    case 'policy_propose_blocked':
      return 'Memory suggestions disabled in Safety Ceiling';
    default:
      return null;
  }
}
