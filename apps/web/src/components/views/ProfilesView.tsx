'use client';

import React, { useMemo, useState } from 'react';
import {
  AlertTriangle,
  Bot,
  Check,
  ChevronDown,
  ChevronUp,
  Database,
  Layers,
  Mail,
  Pencil,
  Plus,
  ShieldCheck,
  Trash2,
  User,
  X,
} from 'lucide-react';
import type {
  AgentItem,
  ConnectionItem,
  HandoffMode,
  HandoffRoutingRule,
  HarnessItem,
  MemoryRoutingRule,
  MemoryVaultItem,
  PermissionProfileItem,
  WorkspaceToolItem,
} from '../types';
import {
  getConnectionAccountIdentity,
  groupConnectionsByApp,
  type LogicalAppGroup,
} from '../../lib/connection-identity';
import { resolveActiveWorkspaceAgents } from '../../lib/profile-agents';
import { BrandIcon, getConnectorBrand, resolveConnectionBrand } from '../ui/BrandIcon';
import { Badge } from '../ui/badge';
import { Button } from '../ui/button';
import { ConfirmDialog } from '../ui/confirm-dialog';
import { Dialog, DialogDescription, DialogHeader, DialogTitle } from '../ui/dialog';
import { Input } from '../ui/input';
import { Label } from '../ui/label';
import { Empty, TabsList, TabsTrigger } from '../ui/primitives-extra';
import { CountPill, ResourceSearchInput, RowTag } from '../ui/resource-list';
import { Select } from '../ui/select';
import { Alert } from '../ui/sheet';
import { Switch } from '../ui/switch';

type AppMode = 'off' | 'read' | 'write' | 'ask' | 'allow';

const AGENT_BRAND_DOMAINS: Record<string, { domain?: string; simpleIconSlug?: string }> = {
  claude: { domain: 'claude.ai', simpleIconSlug: 'anthropic' },
  gemini: { domain: 'gemini.google.com', simpleIconSlug: 'googlegemini' },
  grok: { domain: 'grok.com' },
  muse: { domain: 'ai.meta.com' },
  openclaw: { domain: 'openclaw.ai' },
  cursor: { domain: 'cursor.com', simpleIconSlug: 'cursor' },
  jetbrains: { domain: 'jetbrains.com', simpleIconSlug: 'jetbrains' },
  opencode: { domain: 'opencode.ai' },
  chatgpt: { domain: 'chatgpt.com' },
  codex: { domain: 'openai.com' },
  vscode: { domain: 'code.visualstudio.com' },
  cli: { domain: 'modelcontextprotocol.io' },
};

function presetBadgeLabel(preset: 'read-only' | 'balanced' | 'custom'): string {
  if (preset === 'read-only') return 'Read only';
  if (preset === 'balanced') return 'Ask first';
  return 'Custom';
}

function getAppModeFromScopes(
  list: string[],
  provider: string,
  preset?: 'read-only' | 'balanced' | 'custom',
  connectionId?: string,
): AppMode {
  if (!list.includes('mcp:tools')) return 'off';
  if (connectionId) {
    if (list.includes(`conn:${connectionId}:off`)) return 'off';
    if (list.includes(`conn:${connectionId}:read`)) return 'read';
    if (list.includes(`conn:${connectionId}:allow`)) return preset === 'read-only' ? 'read' : 'allow';
    if (list.includes(`conn:${connectionId}:ask`)) return preset === 'read-only' ? 'read' : 'ask';
    if (list.includes(`conn:${connectionId}:write`)) return preset === 'read-only' ? 'read' : 'write';
  }
  if (list.includes(`app:${provider}:off`)) return 'off';
  if (list.includes(`app:${provider}:read`) || preset === 'read-only') return 'read';
  if (list.includes(`app:${provider}:allow`)) return 'allow';
  if (list.includes(`app:${provider}:ask`)) return 'ask';
  return 'write';
}

function summarizeMemoryRouting(
  routing: MemoryRoutingRule | null | undefined,
  vaults: MemoryVaultItem[],
  scopes: string[],
  preset: 'read-only' | 'balanced' | 'custom',
): string | null {
  if (routing?.mode === 'none') return 'Memory: Off (Stateless)';
  if (routing?.mode === 'selected') {
    if (routing.vaults.length === 0) return 'Memory: Off (0 vaults)';
    const vaultMap = new Map(vaults.map((v) => [v.id, v.name]));
    const names = routing.vaults
      .slice(0, 2)
      .map((r) => `${vaultMap.get(r.vaultId) ?? 'Vault'} (${r.access === 'write' ? 'Write' : r.access === 'propose' ? 'Propose' : 'Read'})`);
    const extra = routing.vaults.length > 2 ? ` +${routing.vaults.length - 2}` : '';
    return `Memory: ${names.join(', ')}${extra}`;
  }
  if (!scopes.includes('memory:read')) return null;
  if (scopes.includes('memory:write') && preset !== 'read-only') return 'Memory: All vaults (Write)';
  if (scopes.includes('memory:propose') && preset !== 'read-only') return 'Memory: All vaults (Propose)';
  return 'Memory: All vaults (Read)';
}

export function ProfilesView({
  workspaceId,
  profiles,
  connections,
  agents,
  harnesses = [],
  tools = [],
  memoryVaults = [],
  safetyCeiling = 'none',
  workspacePolicyProposalsEnabled = true,
  initialOpenCreate = false,
  onConsumeInitialOpenCreate,
  onCreateProfile,
  onUpdateProfile,
  onDeleteProfile,
  onApplyToAgent: _onApplyToAgent,
  onOpenBackup,
}: {
  workspaceId?: string;
  profiles: PermissionProfileItem[];
  connections: ConnectionItem[];
  agents: AgentItem[];
  harnesses?: HarnessItem[];
  tools?: WorkspaceToolItem[];
  memoryVaults?: MemoryVaultItem[];
  safetyCeiling?: 'none' | 'ask_writes' | 'read_only';
  workspacePolicyProposalsEnabled?: boolean;
  initialOpenCreate?: boolean;
  onConsumeInitialOpenCreate?: () => void;
  onCreateProfile: (input: {
    name: string;
    description: string;
    basePreset: 'read-only' | 'balanced' | 'custom';
    allowedScopes: string[];
    memoryRouting?: MemoryRoutingRule | null;
    handoffRouting?: HandoffRoutingRule | null;
    allowAccessRequests?: boolean;
    agentIds?: string[];
  }) => Promise<void>;
  onUpdateProfile: (
    id: string,
    input: {
      name?: string;
      description?: string;
      basePreset?: 'read-only' | 'balanced' | 'custom';
      allowedScopes?: string[];
      memoryRouting?: MemoryRoutingRule | null;
      handoffRouting?: HandoffRoutingRule | null;
      allowAccessRequests?: boolean;
      agentIds?: string[];
    },
  ) => Promise<void>;
  onDeleteProfile: (id: string) => Promise<void>;
  onApplyToAgent: (
    agentId: string,
    input: { profileId: string; preset?: 'read-only' | 'balanced' | 'custom'; allowedScopes?: string[] },
  ) => Promise<void>;
  onOpenBackup?: () => void;
}) {
  const activeConns = useMemo(() => connections.filter((c) => c.status === 'active'), [connections]);
  const appGroups = useMemo(
    () => groupConnectionsByApp(activeConns, (provider) => getConnectorBrand(provider).name),
    [activeConns],
  );
  const resolvedAgents = useMemo(
    () => resolveActiveWorkspaceAgents({ workspaceId, agents, harnesses, profiles }),
    [workspaceId, agents, harnesses, profiles],
  );
  const activeAgentIdSet = useMemo(() => new Set(resolvedAgents.map((a) => a.id)), [resolvedAgents]);

  const [editing, setEditing] = useState<PermissionProfileItem | null>(null);
  const [creating, setCreating] = useState(false);
  const [name, setName] = useState('');
  const [description, setDescription] = useState('');
  const [basePreset, setBasePreset] = useState<'read-only' | 'balanced' | 'custom'>('balanced');
  const [scopes, setScopes] = useState<string[]>(['mcp:tools', 'memory:read', 'memory:propose', 'skills:read']);
  const [memoryRouting, setMemoryRouting] = useState<MemoryRoutingRule>({
    mode: 'all',
    vaults: [],
    defaultWriteVaultId: null,
  });
  const [handoffRouting, setHandoffRouting] = useState<HandoffRoutingRule>({
    mode: 'off',
    allowSameProfile: false,
    allowBroadcast: false,
  });
  const [allowAccessRequests, setAllowAccessRequests] = useState(true);
  const [selectedAgentIds, setSelectedAgentIds] = useState<string[]>([]);
  const [saving, setSaving] = useState(false);
  const [saveError, setSaveError] = useState<string | null>(null);

  const [confirmDelete, setConfirmDelete] = useState<PermissionProfileItem | null>(null);
  const [expandedToolConnId, setExpandedToolConnId] = useState<string | null>(null);

  function getToolMode(provider: string, rawName: string, connectionId?: string): 'inherit' | AppMode {
    const prefixes = connectionId
      ? [`tool:${connectionId}:${rawName}`, `tool:${provider}:${rawName}`]
      : [`tool:${provider}:${rawName}`];
    for (const prefix of prefixes) {
      if (scopes.includes(`${prefix}:off`)) return 'off';
      if (scopes.includes(`${prefix}:read`)) return 'read';
      if (scopes.includes(`${prefix}:write`) || scopes.includes(`${prefix}:ask`)) return 'write';
      if (scopes.includes(`${prefix}:allow`)) return 'allow';
    }
    return 'inherit';
  }

  function setToolMode(provider: string, rawName: string, mode: 'inherit' | AppMode, connectionId?: string) {
    const prefix = connectionId ? `tool:${connectionId}:${rawName}` : `tool:${provider}:${rawName}`;
    const legacyPrefix = `tool:${provider}:${rawName}`;
    const sameProviderCount = activeConns.filter((c) => c.provider === provider).length;
    const clearLegacy = !connectionId || sameProviderCount <= 1;
    setBasePreset('custom');
    setScopes((prev) => {
      const cleaned = prev.filter((s) => {
        if (
          s === `${prefix}:off` ||
          s === `${prefix}:read` ||
          s === `${prefix}:write` ||
          s === `${prefix}:ask` ||
          s === `${prefix}:allow`
        ) {
          return false;
        }
        if (
          clearLegacy &&
          (s === `${legacyPrefix}:off` ||
            s === `${legacyPrefix}:read` ||
            s === `${legacyPrefix}:write` ||
            s === `${legacyPrefix}:ask` ||
            s === `${legacyPrefix}:allow`)
        ) {
          return false;
        }
        return true;
      });
      if (mode === 'inherit') return cleaned;
      return [...cleaned, `${prefix}:${mode}`];
    });
  }

  function openNew() {
    setEditing(null);
    setCreating(true);
    setSaveError(null);
    setName('');
    setDescription('');
    setBasePreset('balanced');
    setScopes([
      'mcp:tools',
      'memory:read',
      'memory:propose',
      'skills:read',
      ...activeConns.map((c) => `conn:${c.id}:off`),
    ]);
    setMemoryRouting({ mode: 'all', vaults: [], defaultWriteVaultId: null });
    setHandoffRouting({ mode: 'off', allowSameProfile: false, allowBroadcast: false });
    setAllowAccessRequests(true);
    setSelectedAgentIds([]);
    setExpandedToolConnId(null);
  }

  React.useEffect(() => {
    if (!initialOpenCreate) return;
    openNew();
    onConsumeInitialOpenCreate?.();
  }, [initialOpenCreate, onConsumeInitialOpenCreate]);

  function openEdit(p: PermissionProfileItem) {
    setCreating(false);
    setEditing(p);
    setSaveError(null);
    setName(p.name);
    setDescription(p.description ?? '');
    setBasePreset(p.base_preset);
    setScopes(p.allowed_scopes ?? ['mcp:tools', 'memory:read', 'skills:read']);
    setMemoryRouting(
      p.memory_routing ?? {
        mode: (p.allowed_scopes ?? []).includes('memory:read') ? 'all' : 'none',
        vaults: [],
        defaultWriteVaultId: null,
      },
    );
    setHandoffRouting(
      p.handoff_routing ?? {
        mode: 'off',
        allowSameProfile: false,
        allowBroadcast: false,
      },
    );
    setAllowAccessRequests(p.allow_access_requests ?? true);
    setSelectedAgentIds(resolvedAgents.filter((a) => a.profileId === p.id).map((a) => a.id));
    setExpandedToolConnId(null);
  }

  function toggleAgentInProfile(agentId: string) {
    setSelectedAgentIds((prev) =>
      prev.includes(agentId) ? prev.filter((id) => id !== agentId) : [...prev, agentId],
    );
  }

  function setAppMode(provider: string, mode: AppMode, connectionId?: string) {
    setBasePreset('custom');
    setScopes((prev) => {
      const sameProviderCount = activeConns.filter((c) => c.provider === provider).length;
      const cleaned = prev.filter((s) => {
        if (connectionId && s.startsWith(`conn:${connectionId}:`)) return false;
        if (sameProviderCount <= 1 && s.startsWith(`app:${provider}:`)) return false;
        return true;
      });
      if (!cleaned.includes('mcp:tools') && mode !== 'off') {
        cleaned.push('mcp:tools');
      }
      if (connectionId) {
        return [...cleaned, `conn:${connectionId}:${mode}`];
      }
      if (mode === 'off') return [...cleaned, `app:${provider}:off`];
      if (mode === 'read') return [...cleaned, `app:${provider}:read`];
      if (mode === 'ask') return [...cleaned, `app:${provider}:ask`];
      if (mode === 'allow') return [...cleaned, `app:${provider}:allow`];
      return cleaned;
    });
  }

  function setGroupAppMode(group: LogicalAppGroup, mode: AppMode) {
    setBasePreset('custom');
    setScopes((prev) => {
      const groupConnIds = new Set(group.accounts.map((a) => a.id));
      const sameProviderAllCovered =
        !group.isCustom &&
        activeConns.filter((c) => c.provider === group.provider).every((c) => groupConnIds.has(c.id));
      const cleaned = prev.filter((s) => {
        for (const cid of groupConnIds) {
          if (s.startsWith(`conn:${cid}:`)) return false;
        }
        if (sameProviderAllCovered && s.startsWith(`app:${group.provider}:`)) return false;
        return true;
      });
      if (!cleaned.includes('mcp:tools') && mode !== 'off') {
        cleaned.push('mcp:tools');
      }
      return [...cleaned, ...group.accounts.map((a) => `conn:${a.id}:${mode}`)];
    });
  }

  function setVaultRouteAccess(vaultId: string, access: 'off' | 'ask_read' | 'read' | 'propose' | 'write') {
    setBasePreset((prev) => (prev === 'read-only' && (access === 'propose' || access === 'write') ? 'custom' : prev));
    setMemoryRouting((prev) => {
      const rest = (prev.vaults ?? []).filter((v) => v.vaultId !== vaultId);
      const nextVaults = access === 'off' ? rest : [...rest, { vaultId, access }];
      const writableIds = nextVaults.filter((v) => v.access === 'propose' || v.access === 'write').map((v) => v.vaultId);
      const nextDefaultWrite =
        prev.defaultWriteVaultId && writableIds.includes(prev.defaultWriteVaultId)
          ? prev.defaultWriteVaultId
          : (writableIds[0] ?? null);
      return {
        mode: 'selected',
        vaults: nextVaults,
        defaultWriteVaultId: nextDefaultWrite,
      };
    });
  }

  function toggleCap(scopeKey: string, enabled: boolean) {
    setBasePreset((prev) => {
      if (prev === 'read-only' && (scopeKey === 'memory:propose' || scopeKey === 'memory:write') && enabled) {
        return 'custom';
      }
      return prev === 'read-only' || prev === 'balanced' ? 'custom' : prev;
    });
    setScopes((prev) => {
      if (!enabled) {
        if (scopeKey === 'memory:propose') {
          return prev.filter((s) => s !== 'memory:propose' && s !== 'memory:write');
        }
        return prev.filter((s) => s !== scopeKey);
      }
      const next = new Set([...prev, scopeKey]);
      if (scopeKey === 'memory:write') {
        next.add('memory:propose');
        next.add('memory:read');
      }
      return Array.from(next);
    });
  }

  const modalOpen = creating || Boolean(editing);
  const initialLinkedAgents = editing ? resolvedAgents.filter((a) => a.profileId === editing.id) : [];
  const effectiveSelectedAgentIds = useMemo(
    () => selectedAgentIds.filter((id) => activeAgentIdSet.has(id)),
    [selectedAgentIds, activeAgentIdSet],
  );

  const silentWriteApps = activeConns
    .filter((c) => getAppModeFromScopes(scopes, c.provider, basePreset, c.id) === 'allow')
    .map((c) => c.display_name);
  const askFirstApps = activeConns
    .filter((c) => getAppModeFromScopes(scopes, c.provider, basePreset, c.id) === 'write')
    .map((c) => c.display_name);
  const askAllApps = activeConns
    .filter((c) => getAppModeFromScopes(scopes, c.provider, basePreset, c.id) === 'ask')
    .map((c) => c.display_name);
  const readOnlyApps = activeConns
    .filter((c) => getAppModeFromScopes(scopes, c.provider, basePreset, c.id) === 'read')
    .map((c) => c.display_name);

  const hasDirectMemoryWrite =
    (memoryRouting.mode === 'selected'
      ? memoryRouting.vaults.some((v) => v.access === 'write')
      : memoryRouting.mode === 'all' && scopes.includes('memory:write')) && basePreset !== 'read-only';
  const hasProposeMemory =
    (memoryRouting.mode === 'selected'
      ? memoryRouting.vaults.some((v) => v.access === 'propose' || v.access === 'write')
      : memoryRouting.mode === 'all' && (scopes.includes('memory:propose') || scopes.includes('memory:write'))) &&
    basePreset !== 'read-only';
  const hasAllowToolOverrides =
    basePreset !== 'read-only' && scopes.some((s) => s.startsWith('tool:') && s.endsWith(':allow'));
  const hasWriteOrAllowToolOverrides =
    basePreset !== 'read-only' &&
    scopes.some((s) => s.startsWith('tool:') && (s.endsWith(':write') || s.endsWith(':ask') || s.endsWith(':allow')));
  const ceilingViolation =
    safetyCeiling === 'read_only' &&
    (silentWriteApps.length > 0 ||
      askFirstApps.length > 0 ||
      askAllApps.length > 0 ||
      hasProposeMemory ||
      hasWriteOrAllowToolOverrides ||
      (basePreset === 'balanced' && activeConns.length === 0))
      ? 'Glassgate is locked to Read only — set apps to Read or Off and disable memory suggestions.'
      : safetyCeiling === 'ask_writes' && (silentWriteApps.length > 0 || hasDirectMemoryWrite || hasAllowToolOverrides)
        ? `Safety ceiling requires approval for changes — "${silentWriteApps.length > 0 ? silentWriteApps.join(', ') : hasAllowToolOverrides ? 'Auto-allow action override' : 'Write memory directly'}" cannot auto-approve writes.`
        : null;

  const [profileSearch, setProfileSearch] = useState('');
  const filteredProfiles = useMemo(() => {
    const q = profileSearch.trim().toLowerCase();
    if (!q) return profiles;
    return profiles.filter((p) => {
      const hay = `${p.name} ${p.description ?? ''} ${presetBadgeLabel(p.base_preset)}`.toLowerCase();
      return hay.includes(q);
    });
  }, [profiles, profileSearch]);

  return (
    <section className="flex flex-col gap-7">
      {/* Header */}
      <div className="flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between">
        <div className="min-w-0 flex-1">
          <h1 className="text-2xl font-semibold tracking-tight text-foreground">Profiles</h1>
          <p className="mt-1 text-sm text-muted-foreground">
            Create profiles that control what your AI agents can access.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2 shrink-0 self-start sm:self-auto">
          {onOpenBackup && (
            <Button size="default" variant="outline" onClick={onOpenBackup} className="h-9">
              Export / Import
            </Button>
          )}
          <Button size="default" onClick={openNew} className="h-9">
            <Plus />
            New profile
          </Button>
        </div>
      </div>

      {/* Search + Count Pill + Hairline Profiles Table */}
      {profiles.length === 0 ? (
        <Empty
          icon={<Layers className="size-5" />}
          title="No profiles yet"
          description="Create your first profile to choose what AI agents can access."
          action={
            <Button size="sm" onClick={openNew}>
              <Plus />
              New profile
            </Button>
          }
        />
      ) : (
        <div className="flex flex-col gap-3">
          <div className="flex flex-wrap items-center gap-2">
            <ResourceSearchInput
              value={profileSearch}
              onChange={setProfileSearch}
              placeholder="Search profiles..."
              ariaLabel="Search profiles"
              className="sm:max-w-md"
            />
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <CountPill
              filtered={filteredProfiles.length}
              total={profiles.length}
              singular="profile"
              plural="profiles"
              isFiltered={Boolean(profileSearch.trim())}
            />
            {safetyCeiling !== 'none' && (
              <span className="inline-flex items-center rounded-md bg-muted px-2.5 py-1 text-xs font-medium text-foreground">
                Safety ceiling: {safetyCeiling === 'read_only' ? 'Read only' : 'Always ask on writes'}
              </span>
            )}
          </div>

          {filteredProfiles.length === 0 ? (
            <Empty
              icon={<Layers className="size-5" />}
              title="No matching profiles"
              description="Try adjusting your search query."
              action={
                <Button size="sm" variant="outline" onClick={() => setProfileSearch('')}>
                  Clear search
                </Button>
              }
            />
          ) : (
            <div className="w-full">
              <div className="hidden md:grid md:grid-cols-[minmax(180px,1.5fr)_minmax(180px,1.4fr)_minmax(110px,0.9fr)_124px] items-center gap-4 border-b border-border py-2.5 text-[11px] font-medium uppercase tracking-wider text-muted-foreground">
                <div>Profile</div>
                <div>Permissions</div>
                <div>Agents</div>
                <div className="text-right">
                  <span className="sr-only">Actions</span>
                </div>
              </div>

              <div className="divide-y divide-border/70 border-t border-border md:border-t-0">
                {filteredProfiles.map((p) => {
                  const pScopes = p.allowed_scopes ?? [];
                  const linkedAgents = resolvedAgents.filter((a) => a.profileId === p.id);
                  const canUseApps = pScopes.includes('mcp:tools');
                  const canUseSkills = pScopes.includes('skills:read');
                  const memSummary = summarizeMemoryRouting(p.memory_routing, memoryVaults, pScopes, p.base_preset);

                  const enabledAccountsCount = activeConns.filter(
                    (c) => getAppModeFromScopes(pScopes, c.provider, p.base_preset, c.id) !== 'off',
                  ).length;
                  const enabledAppsCount = appGroups.filter((g) =>
                    g.accounts.some(
                      (c) => getAppModeFromScopes(pScopes, c.provider, p.base_preset, c.id) !== 'off',
                    ),
                  ).length;
                  const appsSummaryLabel = !canUseApps
                    ? null
                    : activeConns.length === 0
                      ? 'Apps'
                      : enabledAccountsCount > enabledAppsCount
                        ? `Apps (${enabledAppsCount} · ${enabledAccountsCount} accounts)`
                        : `Apps (${enabledAppsCount})`;

                  const handoffMode = p.handoff_routing?.mode ?? 'off';
                  const handoffLabel =
                    handoffMode === 'off'
                      ? null
                      : handoffMode === 'receive_only'
                        ? 'Handoffs (Receive)'
                        : handoffMode === 'ask_first'
                          ? 'Handoffs (Ask first)'
                          : 'Handoffs (Allow)';

                  const enabledCaps = [
                    appsSummaryLabel,
                    memSummary,
                    canUseSkills ? 'Skills' : null,
                    handoffLabel,
                    p.allow_access_requests === false ? 'No access requests' : null,
                  ].filter((x): x is string => Boolean(x));

                  const profileHasWrites =
                    p.base_preset !== 'read-only' &&
                    (activeConns.some((c) =>
                      ['write', 'ask', 'allow'].includes(getAppModeFromScopes(pScopes, c.provider, p.base_preset, c.id)),
                    ) ||
                      (p.memory_routing?.mode === 'selected'
                        ? p.memory_routing.vaults.some((v) => v.access === 'propose' || v.access === 'write')
                        : p.memory_routing?.mode !== 'none' &&
                          (pScopes.includes('memory:propose') || pScopes.includes('memory:write'))) ||
                      pScopes.some(
                        (s) => s.startsWith('tool:') && (s.endsWith(':write') || s.endsWith(':ask') || s.endsWith(':allow')),
                      ));
                  const profileHasAutoAllow =
                    p.base_preset !== 'read-only' &&
                    (pScopes.some((s) => s.endsWith(':allow')) ||
                      (p.memory_routing?.mode === 'selected'
                        ? p.memory_routing.vaults.some((v) => v.access === 'write')
                        : p.memory_routing?.mode !== 'none' && pScopes.includes('memory:write')));
                  const cappedByCeiling =
                    (safetyCeiling === 'read_only' && (p.base_preset === 'balanced' || profileHasWrites)) ||
                    (safetyCeiling === 'ask_writes' && profileHasAutoAllow);

                  return (
                    <div
                      key={p.id}
                      className="grid grid-cols-1 gap-2.5 py-3.5 transition-colors hover:bg-muted/35 md:grid-cols-[minmax(180px,1.5fr)_minmax(180px,1.4fr)_minmax(110px,0.9fr)_124px] md:items-center md:gap-4"
                    >
                      <div className="min-w-0">
                        <div className="flex flex-wrap items-center gap-2">
                          <span className="text-sm font-semibold text-foreground truncate">{p.name}</span>
                          <RowTag tone={p.base_preset === 'custom' ? 'accent' : 'neutral'}>
                            {presetBadgeLabel(p.base_preset)}
                          </RowTag>
                          {cappedByCeiling && (
                            <RowTag
                              tone="warning"
                              title="This profile's permissions are capped by the Safety Ceiling below."
                            >
                              Capped by ceiling
                            </RowTag>
                          )}
                        </div>
                        {p.description && (
                          <p className="mt-0.5 text-xs text-muted-foreground line-clamp-2">{p.description}</p>
                        )}
                      </div>

                      <div className="flex flex-wrap items-center gap-1.5">
                        {enabledCaps.length > 0 ? (
                          enabledCaps.map((cap) => (
                            <RowTag key={cap} tone="neutral">
                              {cap}
                            </RowTag>
                          ))
                        ) : (
                          <span className="text-xs text-muted-foreground">No permissions</span>
                        )}
                      </div>

                      <div className="min-w-0 text-xs text-muted-foreground">
                        {linkedAgents.length > 0 ? (
                          <div className="flex flex-col gap-0.5 min-w-0">
                            <span className="font-medium text-foreground truncate">
                              {linkedAgents.map((ag) => ag.name).join(', ')}
                            </span>
                            {(() => {
                              const activeRuleCount = linkedAgents.reduce(
                                (sum, ag) =>
                                  sum +
                                  ag.permissionRules.filter(
                                    (r) =>
                                      !r.revoked_at &&
                                      (!r.expires_at || new Date(r.expires_at).getTime() > Date.now()),
                                  ).length,
                                0,
                              );
                              return activeRuleCount > 0 ? (
                                <span className="text-[11px] text-primary">
                                  +{activeRuleCount} active {activeRuleCount === 1 ? 'rule' : 'rules'}
                                </span>
                              ) : null;
                            })()}
                          </div>
                        ) : (
                          <span>None</span>
                        )}
                      </div>

                      <div className="flex items-center justify-start md:justify-end gap-1.5">
                        <Button
                          variant="outline"
                          size="sm"
                          className="h-7 px-2.5 text-xs"
                          onClick={() => openEdit(p)}
                          aria-label={`Edit ${p.name}`}
                        >
                          <Pencil className="size-3" />
                          Edit
                        </Button>
                        <Button
                          variant="ghost"
                          size="sm"
                          className="h-7 w-7 p-0 text-muted-foreground hover:text-destructive"
                          onClick={() => setConfirmDelete(p)}
                          title="Delete profile"
                          aria-label={`Delete ${p.name}`}
                        >
                          <Trash2 className="size-3.5" />
                        </Button>
                      </div>
                    </div>
                  );
                })}
              </div>
            </div>
          )}
        </div>
      )}

      {/* Create / Edit Profile Modal (NOT dismissible on backdrop click) */}
      <Dialog
        open={modalOpen}
        closeOnBackdropClick={false}
        className="max-w-4xl max-h-[90vh] flex flex-col p-0 overflow-hidden"
        onOpenChange={(v) => {
          if (!v && !saving) {
            setCreating(false);
            setEditing(null);
          }
        }}
      >
        <div className="border-b border-border px-4 py-3.5 pr-11 sm:px-6 sm:py-4 sm:pr-12 shrink-0">
          <DialogHeader className="pb-0">
            <DialogTitle>{editing ? 'Edit profile' : 'New profile'}</DialogTitle>
            <DialogDescription>
              Turn rules on or off to control what AI agents using this profile can do.
            </DialogDescription>
          </DialogHeader>
        </div>

        <form
          onSubmit={async (e) => {
            e.preventDefault();
            if (!name.trim()) return;
            setSaving(true);
            setSaveError(null);
            try {
              const normalizedRouting: MemoryRoutingRule =
                memoryRouting.mode === 'none'
                  ? { mode: 'none', vaults: [], defaultWriteVaultId: null }
                  : memoryRouting.mode === 'selected'
                    ? {
                        mode: 'selected',
                        vaults: memoryRouting.vaults,
                        defaultWriteVaultId: memoryRouting.defaultWriteVaultId ?? null,
                      }
                    : {
                        mode: 'all',
                        vaults: [],
                        defaultWriteVaultId: memoryRouting.defaultWriteVaultId ?? null,
                      };
              const finalScopes = (() => {
                const next = new Set(scopes);
                if (normalizedRouting.mode === 'none') {
                  next.delete('memory:read');
                  next.delete('memory:propose');
                  next.delete('memory:write');
                } else if (normalizedRouting.mode === 'selected') {
                  if (normalizedRouting.vaults.length > 0) next.add('memory:read');
                  else next.delete('memory:read');
                  if (normalizedRouting.vaults.some((v) => v.access === 'propose' || v.access === 'write')) {
                    next.add('memory:propose');
                  } else {
                    next.delete('memory:propose');
                  }
                  if (normalizedRouting.vaults.some((v) => v.access === 'write')) {
                    next.add('memory:write');
                  } else {
                    next.delete('memory:write');
                  }
                }
                return Array.from(next);
              })();
              if (editing) {
                await onUpdateProfile(editing.id, {
                  name: name.trim(),
                  description: description.trim(),
                  basePreset,
                  allowedScopes: finalScopes,
                  memoryRouting: normalizedRouting,
                  handoffRouting,
                  allowAccessRequests,
                  agentIds: effectiveSelectedAgentIds,
                });
              } else {
                await onCreateProfile({
                  name: name.trim(),
                  description: description.trim(),
                  basePreset,
                  allowedScopes: finalScopes,
                  memoryRouting: normalizedRouting,
                  handoffRouting,
                  allowAccessRequests,
                  agentIds: effectiveSelectedAgentIds,
                });
              }
              setCreating(false);
              setEditing(null);
            } catch (err) {
              setSaveError(err instanceof Error ? err.message : 'Failed to save profile.');
            } finally {
              setSaving(false);
            }
          }}
          className="flex min-h-0 flex-1 flex-col"
        >
          <div className="flex-1 overflow-y-auto px-4 py-4 sm:px-6 sm:py-5 flex flex-col gap-5">
            {editing ? (
              effectiveSelectedAgentIds.length > 0 ? (
                <Alert className="py-2.5 text-xs">
                  Changes apply immediately to <strong>{effectiveSelectedAgentIds.length}</strong> assigned AI{' '}
                  {effectiveSelectedAgentIds.length === 1 ? 'agent' : 'agents'}.
                </Alert>
              ) : initialLinkedAgents.length > 0 ? (
                <Alert className="py-2.5 text-xs">
                  Saving will unassign <strong>{initialLinkedAgents.length}</strong> AI{' '}
                  {initialLinkedAgents.length === 1 ? 'agent' : 'agents'} from this profile (they will keep their current rules as custom).
                </Alert>
              ) : null
            ) : (
              effectiveSelectedAgentIds.length > 0 && (
                <Alert className="py-2.5 text-xs">
                  This profile will be assigned to <strong>{effectiveSelectedAgentIds.length}</strong> AI{' '}
                  {effectiveSelectedAgentIds.length === 1 ? 'agent' : 'agents'} when created.
                </Alert>
              )
            )}

            {/* Name & optional note */}
            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
              <div className="flex flex-col gap-1.5">
                <Label htmlFor="prof-name">Profile name</Label>
                <Input
                  id="prof-name"
                  value={name}
                  onChange={(e) => setName(e.target.value)}
                  placeholder="e.g., Reading Helper, Work Assistant"
                  required
                  autoFocus
                />
              </div>
              <div className="flex flex-col gap-1.5">
                <Label htmlFor="prof-desc">Short note (optional)</Label>
                <Input
                  id="prof-desc"
                  value={description}
                  onChange={(e) => setDescription(e.target.value)}
                  placeholder="When to use this profile"
                />
              </div>
            </div>

            {/* Mode selector */}
            <div className="flex flex-col gap-2">
              <span className="text-xs font-semibold">Default mode</span>
              <div className="grid grid-cols-1 gap-2 sm:grid-cols-3">
                {(
                  [
                    ['read-only', 'Read only', 'View only, no changes'],
                    ['balanced', 'Ask first', 'Asks before changes'],
                    ['custom', 'Custom', 'Mix rules per app'],
                  ] as const
                ).map(([id, label, sub]) => (
                  <button
                    key={id}
                    type="button"
                    onClick={() => {
                      setBasePreset(id);
                      if (id === 'read-only') {
                        setMemoryRouting((prev) =>
                          prev.mode === 'selected'
                            ? {
                                mode: 'selected',
                                vaults: prev.vaults.map((v) => ({ vaultId: v.vaultId, access: 'read' as const })),
                                defaultWriteVaultId: null,
                              }
                            : { ...prev, defaultWriteVaultId: null },
                        );
                        setScopes((prev) => {
                          const preserved = prev.filter(
                            (s) =>
                              (s.startsWith('conn:') && s.endsWith(':off')) ||
                              (s.startsWith('app:') && s.endsWith(':off')) ||
                              (s.startsWith('tool:') && (s.endsWith(':off') || s.endsWith(':read'))),
                          );
                          return Array.from(new Set(['mcp:tools', 'memory:read', 'skills:read', ...preserved]));
                        });
                      } else if (id === 'balanced') {
                        setScopes((prev) => {
                          const preserved = prev.filter(
                            (s) =>
                              (s.startsWith('conn:') && s.endsWith(':off')) ||
                              (s.startsWith('app:') && s.endsWith(':off')) ||
                              s.startsWith('tool:'),
                          );
                          return Array.from(
                            new Set(['mcp:tools', 'memory:read', 'memory:propose', 'skills:read', ...preserved]),
                          );
                        });
                      }
                    }}
                    className={`rounded-xl border px-3.5 py-2.5 text-left cursor-pointer transition-colors ${
                      basePreset === id
                        ? 'border-primary bg-primary/8'
                        : 'border-border hover:bg-muted/30'
                    }`}
                  >
                    <div className="flex items-center justify-between gap-1">
                      <span className="text-xs font-semibold">{label}</span>
                      {basePreset === id && <Check className="size-3.5 text-primary" />}
                    </div>
                    <div className="text-[11px] text-muted-foreground mt-0.5">{sub}</div>
                  </button>
                ))}
              </div>
            </div>

            {/* Core Rules Switches */}
            <div className="flex flex-col gap-2">
              <span className="text-xs font-semibold">Core capabilities</span>
              <div className="rounded-xl border border-border divide-y divide-border">
                {(
                  [
                    [
                      'mcp:tools',
                      'Use connected apps',
                      'Access apps like Linear, GitHub, Gmail, or Notion',
                    ],
                    [
                      'skills:read',
                      'Use skills',
                      'Read saved instructions. Separate from Memory Vaults.',
                    ],
                  ] as const
                ).map(([scopeKey, label, hint]) => {
                  const checked = scopes.includes(scopeKey);
                  return (
                    <div key={scopeKey} className="flex items-center justify-between gap-3 px-4 py-3">
                      <div className="min-w-0">
                        <div className="text-xs font-medium">{label}</div>
                        <div className="text-[11px] text-muted-foreground">{hint}</div>
                      </div>
                      <Switch
                        checked={checked}
                        aria-label={label}
                        onCheckedChange={(val) => toggleCap(scopeKey, val)}
                      />
                    </div>
                  );
                })}
                <div className="flex items-center justify-between gap-3 px-4 py-3">
                  <div className="min-w-0">
                    <div className="text-xs font-medium">Let agents ask for access</div>
                    <div className="text-[11px] text-muted-foreground">
                      Allow agents to request unlock when a tool or app is blocked by this profile.
                      {!workspacePolicyProposalsEnabled && ' Disabled workspace-wide in Settings.'}
                    </div>
                  </div>
                  <Switch
                    checked={allowAccessRequests}
                    aria-label="Let agents ask for access"
                    onCheckedChange={setAllowAccessRequests}
                  />
                </div>
              </div>
            </div>

            {/* Memory Routing Rule */}
            <div className="flex flex-col gap-2">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-1.5">
                  <Database className="size-3.5 text-primary" />
                  <span className="text-xs font-semibold">Memory routing rule</span>
                </div>
                <TabsList>
                  {(
                    [
                      ['all', 'All vaults'],
                      ['selected', 'Specific vaults'],
                      ['none', 'No memory'],
                    ] as const
                  ).map(([modeVal, label]) => (
                    <TabsTrigger
                      key={modeVal}
                      active={memoryRouting.mode === modeVal}
                      onClick={() => {
                        setMemoryRouting((prev) => {
                          if (modeVal === 'none') {
                            return { mode: 'none', vaults: [], defaultWriteVaultId: null };
                          }
                          if (modeVal === 'selected') {
                            const fallbackVault = memoryVaults[0];
                            const nextVaults =
                              prev.vaults.length > 0
                                ? prev.vaults
                                : fallbackVault
                                  ? [
                                      {
                                        vaultId: fallbackVault.id,
                                        access: (basePreset === 'read-only' ? 'read' : 'propose') as
                                          | 'read'
                                          | 'propose'
                                          | 'write',
                                      },
                                    ]
                                  : [];
                            return {
                              mode: 'selected',
                              vaults: nextVaults,
                              defaultWriteVaultId:
                                prev.defaultWriteVaultId ??
                                (nextVaults[0]?.access !== 'read' ? nextVaults[0]?.vaultId ?? null : null),
                            };
                          }
                          return { mode: 'all', vaults: [], defaultWriteVaultId: prev.defaultWriteVaultId ?? null };
                        });
                        if (modeVal === 'all' && !scopes.includes('memory:read')) {
                          setScopes((prev) => Array.from(new Set([...prev, 'memory:read'])));
                        }
                      }}
                      className="px-2 py-0.5 text-[11px]"
                    >
                      {label}
                    </TabsTrigger>
                  ))}
                </TabsList>
              </div>

              {memoryRouting.mode === 'none' ? (
                <div className="rounded-xl border border-dashed border-border px-4 py-3 text-xs text-muted-foreground">
                  Stateless profile — agents using this profile cannot search, read, or propose any memories.
                </div>
              ) : memoryRouting.mode === 'all' ? (
                <div className="rounded-xl border border-border divide-y divide-border">
                  {(
                    [
                      ['memory:read', 'Read memory', 'Search confirmed notes across all vaults'],
                      ['memory:propose', 'Suggest memory updates', 'Propose new notes for your approval'],
                      ['memory:write', 'Write memory directly', 'Save new notes as confirmed without asking'],
                    ] as const
                  ).map(([scopeKey, label, hint]) => {
                    const isDisabled =
                      basePreset === 'read-only' &&
                      (scopeKey === 'memory:propose' || scopeKey === 'memory:write');
                    const checked = !isDisabled && scopes.includes(scopeKey);
                    return (
                      <div key={scopeKey} className="flex items-center justify-between gap-3 px-4 py-2.5">
                        <div className="min-w-0">
                          <div className="text-xs font-medium">{label}</div>
                          <div className="text-[11px] text-muted-foreground">{hint}</div>
                        </div>
                        <Switch
                          checked={checked}
                          disabled={isDisabled}
                          aria-label={label}
                          onCheckedChange={(val) => toggleCap(scopeKey, val)}
                        />
                      </div>
                    );
                  })}
                  {memoryVaults.length > 1 && scopes.includes('memory:propose') && basePreset !== 'read-only' && (
                    <div className="flex flex-wrap items-center justify-between gap-3 px-4 py-2.5">
                      <div className="min-w-0">
                        <div className="text-xs font-medium">Default save vault</div>
                        <div className="text-[11px] text-muted-foreground">
                          Where new agent memory proposals route by default.
                        </div>
                      </div>
                      <Select
                        aria-label="Default save vault"
                        value={memoryRouting.defaultWriteVaultId ?? ''}
                        onChange={(e) =>
                          setMemoryRouting((prev) => ({
                            ...prev,
                            defaultWriteVaultId: e.target.value || null,
                          }))
                        }
                        className="h-8 w-44 text-xs"
                      >
                        <option value="">General (default)</option>
                        {memoryVaults.map((v) => (
                          <option key={v.id} value={v.id}>
                            {v.name}
                          </option>
                        ))}
                      </Select>
                    </div>
                  )}
                </div>
              ) : memoryVaults.length === 0 ? (
                <div className="rounded-xl border border-dashed border-border px-4 py-3 text-xs text-muted-foreground">
                  Create a Memory Vault under Memory first to route agents to specific vaults.
                </div>
              ) : (
                <div className="rounded-xl border border-border divide-y divide-border">
                  {memoryVaults.map((v) => {
                    const route = memoryRouting.vaults.find((r) => r.vaultId === v.id);
                    const vAccess: 'off' | 'ask_read' | 'read' | 'propose' | 'write' = route?.access ?? 'off';
                    return (
                      <div key={v.id} className="flex flex-wrap items-center justify-between gap-3 px-4 py-2.5">
                        <div className="min-w-0">
                          <div className="flex items-center gap-1.5">
                            <span className="text-xs font-medium">{v.name}</span>
                            {v.stateless && <RowTag tone="warning">Stateless</RowTag>}
                            {v.visibility_scope === 'personal_private' && <RowTag tone="accent">Private</RowTag>}
                          </div>
                          <div className="text-[11px] text-muted-foreground">
                            {v.memory_count} {v.memory_count === 1 ? 'note' : 'notes'}
                            {v.description ? ` · ${v.description}` : ''}
                          </div>
                        </div>
                        <TabsList>
                          {(
                            [
                              ['off', 'Off'],
                              ['ask_read', 'Ask read'],
                              ['read', 'Read'],
                              ['propose', 'Propose'],
                              ['write', 'Write'],
                            ] as const
                          ).map(([acc, label]) => {
                            const disabled =
                              (acc === 'propose' || acc === 'write') &&
                              (basePreset === 'read-only' || v.stateless);
                            return (
                              <TabsTrigger
                                key={acc}
                                active={vAccess === acc}
                                disabled={disabled}
                                onClick={() => setVaultRouteAccess(v.id, acc)}
                                className="px-2 py-0.5 text-[11px] disabled:opacity-40"
                              >
                                {label}
                              </TabsTrigger>
                            );
                          })}
                        </TabsList>
                      </div>
                    );
                  })}
                  {memoryRouting.vaults.some((r) => r.access === 'propose' || r.access === 'write') && (
                    <div className="flex flex-wrap items-center justify-between gap-3 px-4 py-2.5 bg-muted/20">
                      <div className="min-w-0">
                        <div className="text-xs font-medium">Default save vault</div>
                        <div className="text-[11px] text-muted-foreground">
                          New memories from agents in this profile automatically route here.
                        </div>
                      </div>
                      <Select
                        aria-label="Default save vault"
                        value={memoryRouting.defaultWriteVaultId ?? ''}
                        onChange={(e) =>
                          setMemoryRouting((prev) => ({
                            ...prev,
                            defaultWriteVaultId: e.target.value || null,
                          }))
                        }
                        className="h-8 w-44 text-xs"
                      >
                        {memoryRouting.vaults
                          .filter((r) => r.access === 'propose' || r.access === 'write')
                          .map((r) => {
                            const v = memoryVaults.find((mv) => mv.id === r.vaultId);
                            return (
                              <option key={r.vaultId} value={r.vaultId}>
                                {v?.name ?? r.vaultId}
                              </option>
                            );
                          })}
                      </Select>
                    </div>
                  )}
                </div>
              )}
            </div>

            {/* Agent Handoffs Access (Default-Deny) */}
            <div className="flex flex-col gap-2">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex flex-col gap-0.5">
                  <span className="text-xs font-semibold">Agent handoffs</span>
                  <span className="text-[11px] text-muted-foreground">
                    Off by default so agents on different security profiles cannot trigger each other. Manage specific allowed routes in Handoffs → Permissions.
                  </span>
                </div>
                <div className="inline-flex items-center rounded-md border border-border bg-muted/40 p-0.5">
                  {(
                    [
                      ['off', 'Off'],
                      ['receive_only', 'Receive only'],
                      ['ask_first', 'Ask first'],
                      ['allow', 'Allow'],
                    ] as Array<[HandoffMode, string]>
                  ).map(([modeVal, label]) => {
                    const active = handoffRouting.mode === modeVal;
                    const disabled =
                      (safetyCeiling === 'read_only' && (modeVal === 'ask_first' || modeVal === 'allow')) ||
                      (safetyCeiling === 'ask_writes' && modeVal === 'allow');
                    return (
                      <button
                        key={modeVal}
                        type="button"
                        disabled={disabled}
                        onClick={() =>
                          setHandoffRouting((prev) => ({
                            ...prev,
                            mode: modeVal,
                            allowSameProfile: modeVal === 'off' || modeVal === 'receive_only' ? false : prev.allowSameProfile,
                            allowBroadcast: modeVal === 'off' || modeVal === 'receive_only' ? false : prev.allowBroadcast,
                          }))
                        }
                        className={`rounded px-2.5 py-1 text-[11px] font-medium transition-colors cursor-pointer disabled:opacity-45 disabled:cursor-not-allowed ${
                          active
                            ? 'bg-background text-foreground shadow-2xs'
                            : 'text-muted-foreground hover:text-foreground'
                        }`}
                      >
                        {label}
                      </button>
                    );
                  })}
                </div>
              </div>
              {(handoffRouting.mode === 'ask_first' || handoffRouting.mode === 'allow') && (
                <div className="rounded-xl border border-border px-4 py-3 flex flex-col gap-2.5 bg-muted/15">
                  <div className="flex items-center justify-between gap-3">
                    <div className="min-w-0">
                      <div className="text-xs font-medium">Allow handoffs within this same profile</div>
                      <div className="text-[11px] text-muted-foreground">
                        Agents assigned to this exact profile can message each other without an extra route rule.
                      </div>
                    </div>
                    <Switch
                      checked={handoffRouting.allowSameProfile}
                      onCheckedChange={(checked) =>
                        setHandoffRouting((prev) => ({ ...prev, allowSameProfile: checked }))
                      }
                      aria-label="Allow handoffs within this same profile"
                    />
                  </div>
                  <div className="text-[11px] text-muted-foreground">
                    Cross-profile handoffs to a higher-privilege profile always pause for your approval unless explicitly overridden.
                  </div>
                </div>
              )}
            </div>

            {/* Per-App Rules */}
            {scopes.includes('mcp:tools') && (
              activeConns.length > 0 ? (
                <div className="flex flex-col gap-2">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex flex-col gap-0.5">
                      <span className="text-xs font-semibold">Rules per connected app</span>
                      <span className="text-[11px] text-muted-foreground">
                        New apps start Off by default — enable only the ones this profile should access.
                      </span>
                    </div>
                    <div className="flex flex-wrap items-center gap-2 text-[11px] text-muted-foreground">
                      <button
                        type="button"
                        onClick={() => {
                          setBasePreset('custom');
                          setScopes((prev) => [
                            ...prev.filter((s) => !s.startsWith('app:') && !s.startsWith('conn:')),
                            ...activeConns.map((c) => `conn:${c.id}:read`),
                          ]);
                        }}
                        className="hover:text-foreground cursor-pointer"
                      >
                        All Read
                      </button>
                      <span>·</span>
                      <button
                        type="button"
                        onClick={() => {
                          setBasePreset('custom');
                          setScopes((prev) => [
                            ...prev.filter((s) => !s.startsWith('app:') && !s.startsWith('conn:')),
                            ...activeConns.map((c) => `conn:${c.id}:write`),
                          ]);
                        }}
                        className="hover:text-foreground cursor-pointer"
                      >
                        All Ask writes
                      </button>
                      <span>·</span>
                      <button
                        type="button"
                        onClick={() => {
                          setBasePreset('custom');
                          setScopes((prev) => [
                            ...prev.filter((s) => !s.startsWith('app:') && !s.startsWith('conn:')),
                            ...activeConns.map((c) => `conn:${c.id}:ask`),
                          ]);
                        }}
                        className="hover:text-foreground cursor-pointer"
                      >
                        All Ask all
                      </button>
                      <span>·</span>
                      <button
                        type="button"
                        onClick={() => {
                          setBasePreset('custom');
                          setScopes((prev) => [
                            ...prev.filter((s) => !s.startsWith('app:') && !s.startsWith('conn:')),
                            ...activeConns.map((c) => `conn:${c.id}:off`),
                          ]);
                        }}
                        className="hover:text-foreground cursor-pointer"
                      >
                        All Off
                      </button>
                    </div>
                  </div>

                  <div className="rounded-xl border border-border divide-y divide-border" data-testid="profile-app-rules">
                    {appGroups.map((group) => {
                      const isMultiAccount = group.accounts.length > 1;
                      const primaryBrand = resolveConnectionBrand(group.primary);

                      const renderToolOverrides = (c: ConnectionItem, connTools: WorkspaceToolItem[]) => (
                        <div className="border-t border-border/60 bg-muted/20 px-4 py-2.5 flex flex-col gap-1.5 max-h-48 overflow-y-auto">
                          {connTools.map((t) => {
                            const tMode = getToolMode(c.provider, t.raw_name, c.id);
                            return (
                              <div
                                key={t.id}
                                className="flex flex-wrap items-center justify-between gap-2 py-1 text-[11px]"
                              >
                                <div className="min-w-0 flex items-center gap-1.5">
                                  <span className="font-mono truncate max-w-full sm:max-w-[320px]" title={t.raw_name}>
                                    {t.raw_name}
                                  </span>
                                  <span className="text-[10px] text-muted-foreground">({t.access_mode})</span>
                                </div>
                                <TabsList>
                                  {(['inherit', 'off', 'read', 'write', 'allow'] as const).map((m) => (
                                    <TabsTrigger
                                      key={m}
                                      active={tMode === m}
                                      onClick={() => setToolMode(c.provider, t.raw_name, m, c.id)}
                                      className="px-1.5 py-0.5 text-[10px]"
                                    >
                                      {m === 'inherit'
                                        ? 'Default'
                                        : m === 'off'
                                          ? 'Off'
                                          : m === 'read'
                                            ? 'Read'
                                            : m === 'write'
                                              ? 'Ask'
                                              : 'Allow'}
                                    </TabsTrigger>
                                  ))}
                                </TabsList>
                              </div>
                            );
                          })}
                        </div>
                      );

                      if (!isMultiAccount) {
                        const c = group.primary;
                        const mode = getAppModeFromScopes(scopes, c.provider, basePreset, c.id);
                        const isOn = mode !== 'off';
                        const accInfo = getConnectionAccountIdentity(c);
                        const subtitleIdentity =
                          accInfo.identityLabel && accInfo.identityLabel !== c.display_name
                            ? accInfo.identityLabel
                            : group.isCustom && group.hostLabel
                              ? group.hostLabel
                              : null;
                        const connTools = tools.filter((t) => t.connection_id === c.id);
                        const overrideCount = connTools.filter(
                          (t) => getToolMode(c.provider, t.raw_name, c.id) !== 'inherit',
                        ).length;
                        const isExpanded = expandedToolConnId === c.id;

                        return (
                          <div key={group.appKey} className="flex flex-col" data-testid={`profile-app-group-${group.appKey}`}>
                            <div className="flex flex-wrap items-center justify-between gap-3 px-4 py-2.5">
                              <div className="flex items-center gap-2.5 min-w-0">
                                <div className="flex size-7 shrink-0 items-center justify-center rounded-md border border-border bg-white/95 dark:bg-muted/60 p-1">
                                  <BrandIcon
                                    name={c.display_name}
                                    domain={primaryBrand.domain}
                                    simpleIconSlug={primaryBrand.simpleIconSlug}
                                    iconUrl={primaryBrand.iconUrl}
                                    className="size-4"
                                  />
                                </div>
                                <div className="min-w-0 flex flex-col">
                                  <span className="text-xs font-medium truncate">{c.display_name}</span>
                                  <div className="flex flex-wrap items-center gap-x-2 gap-y-0.5 text-[10px] text-muted-foreground">
                                    {subtitleIdentity && (
                                      <span className="truncate max-w-[220px]">{subtitleIdentity}</span>
                                    )}
                                    {connTools.length > 0 && isOn && (
                                      <button
                                        type="button"
                                        onClick={() => setExpandedToolConnId(isExpanded ? null : c.id)}
                                        className="inline-flex items-center gap-1 hover:text-foreground cursor-pointer text-left"
                                      >
                                        <span>
                                          {connTools.length} actions
                                          {overrideCount > 0 ? ` · ${overrideCount} custom` : ''}
                                        </span>
                                        {isExpanded ? <ChevronUp className="size-2.5" /> : <ChevronDown className="size-2.5" />}
                                      </button>
                                    )}
                                  </div>
                                </div>
                              </div>

                              <div className="flex items-center gap-2.5 shrink-0">
                                {isOn ? (
                                  <TabsList>
                                    {(
                                      [
                                        ['read', 'Read', 'View only — reads run automatically; changes are blocked'],
                                        ['write', 'Ask writes', 'Reads run automatically; writes ask for approval'],
                                        ['ask', 'Ask all', 'Always ask for approval before every read or write'],
                                        ['allow', 'Allow', 'Reads and writes run automatically without asking'],
                                      ] as const
                                    ).map(([m, label, title]) => (
                                      <TabsTrigger
                                        key={m}
                                        active={mode === m}
                                        title={title}
                                        onClick={() => setAppMode(c.provider, m, c.id)}
                                        className="px-2 py-0.5 text-[11px]"
                                      >
                                        {label}
                                      </TabsTrigger>
                                    ))}
                                  </TabsList>
                                ) : (
                                  <span className="text-[11px] text-muted-foreground">Off</span>
                                )}
                                <Switch
                                  checked={isOn}
                                  aria-label={`Enable ${c.display_name}`}
                                  onCheckedChange={(checked) =>
                                    setAppMode(
                                      c.provider,
                                      checked ? (basePreset === 'read-only' ? 'read' : 'write') : 'off',
                                      c.id,
                                    )
                                  }
                                />
                              </div>
                            </div>

                            {isOn && isExpanded && connTools.length > 0 && renderToolOverrides(c, connTools)}
                          </div>
                        );
                      }

                      // Multi-account App group: App parent header + nested per-account grants
                      const enabledInGroup = group.accounts.filter(
                        (a) => getAppModeFromScopes(scopes, a.provider, basePreset, a.id) !== 'off',
                      );
                      const anyOn = enabledInGroup.length > 0;
                      const allOn = enabledInGroup.length === group.accounts.length;

                      return (
                        <div
                          key={group.appKey}
                          className="flex flex-col"
                          data-testid={`profile-app-group-${group.appKey}`}
                        >
                          <div className="flex flex-wrap items-center justify-between gap-3 px-4 py-2.5 bg-background">
                            <div className="flex items-center gap-2.5 min-w-0">
                              <div className="flex size-7 shrink-0 items-center justify-center rounded-md border border-border bg-white/95 dark:bg-muted/60 p-1">
                                <BrandIcon
                                  name={group.appName}
                                  domain={primaryBrand.domain}
                                  simpleIconSlug={primaryBrand.simpleIconSlug}
                                  iconUrl={primaryBrand.iconUrl}
                                  className="size-4"
                                />
                              </div>
                              <div className="min-w-0 flex flex-col">
                                <div className="flex flex-wrap items-center gap-1.5">
                                  <span className="text-xs font-semibold text-foreground truncate">
                                    {group.appName}
                                  </span>
                                  <RowTag tone={anyOn ? 'accent' : 'neutral'}>
                                    {enabledInGroup.length} of {group.accounts.length} accounts
                                  </RowTag>
                                </div>
                                {group.isCustom && group.hostLabel && (
                                  <span className="text-[10px] text-muted-foreground truncate">
                                    {group.hostLabel}
                                  </span>
                                )}
                              </div>
                            </div>

                            <div className="flex items-center gap-2.5 shrink-0">
                              <span className="text-[11px] text-muted-foreground">
                                {allOn ? 'All accounts' : anyOn ? 'Selected accounts' : 'Off'}
                              </span>
                              <Switch
                                checked={anyOn}
                                aria-label={`Enable all ${group.appName} accounts`}
                                onCheckedChange={(checked) =>
                                  setGroupAppMode(
                                    group,
                                    checked ? (basePreset === 'read-only' ? 'read' : 'write') : 'off',
                                  )
                                }
                              />
                            </div>
                          </div>

                          <div className="border-t border-border/60 bg-muted/15 divide-y divide-border/50">
                            {group.accounts.map((acc) => {
                              const mode = getAppModeFromScopes(scopes, acc.provider, basePreset, acc.id);
                              const isOn = mode !== 'off';
                              const accInfo = getConnectionAccountIdentity(acc);
                              const connTools = tools.filter((t) => t.connection_id === acc.id);
                              const overrideCount = connTools.filter(
                                (t) => getToolMode(acc.provider, t.raw_name, acc.id) !== 'inherit',
                              ).length;
                              const isExpanded = expandedToolConnId === acc.id;

                              return (
                                <div key={acc.id} className="flex flex-col" data-testid={`profile-account-row-${acc.id}`}>
                                  <div className="flex flex-wrap items-center justify-between gap-3 pl-10 pr-4 py-2">
                                    <div className="min-w-0 flex flex-col">
                                      <div className="flex items-center gap-1.5 min-w-0">
                                        {accInfo.email ? (
                                          <Mail className="size-3 shrink-0 text-muted-foreground/80" />
                                        ) : (
                                          <User className="size-3 shrink-0 text-muted-foreground/80" />
                                        )}
                                        <span className="text-xs font-medium text-foreground truncate">
                                          {acc.display_name}
                                        </span>
                                      </div>
                                      <div className="flex flex-wrap items-center gap-x-2 gap-y-0.5 pl-4.5 text-[10px] text-muted-foreground">
                                        {accInfo.identityLabel && accInfo.identityLabel !== acc.display_name && (
                                          <span className="truncate max-w-[240px]">{accInfo.identityLabel}</span>
                                        )}
                                        {connTools.length > 0 && isOn && (
                                          <button
                                            type="button"
                                            onClick={() => setExpandedToolConnId(isExpanded ? null : acc.id)}
                                            className="inline-flex items-center gap-1 hover:text-foreground cursor-pointer text-left"
                                          >
                                            <span>
                                              {connTools.length} actions
                                              {overrideCount > 0 ? ` · ${overrideCount} custom` : ''}
                                            </span>
                                            {isExpanded ? <ChevronUp className="size-2.5" /> : <ChevronDown className="size-2.5" />}
                                          </button>
                                        )}
                                      </div>
                                    </div>

                                    <div className="flex items-center gap-2.5 shrink-0">
                                      {isOn ? (
                                        <TabsList>
                                          {(
                                            [
                                              ['read', 'Read', 'View only — reads run automatically; changes are blocked'],
                                              ['write', 'Ask writes', 'Reads run automatically; writes ask for approval'],
                                              ['ask', 'Ask all', 'Always ask for approval before every read or write'],
                                              ['allow', 'Allow', 'Reads and writes run automatically without asking'],
                                            ] as const
                                          ).map(([m, label, title]) => (
                                            <TabsTrigger
                                              key={m}
                                              active={mode === m}
                                              title={title}
                                              onClick={() => setAppMode(acc.provider, m, acc.id)}
                                              className="px-2 py-0.5 text-[11px]"
                                            >
                                              {label}
                                            </TabsTrigger>
                                          ))}
                                        </TabsList>
                                      ) : (
                                        <span className="text-[11px] text-muted-foreground">Off</span>
                                      )}
                                      <Switch
                                        checked={isOn}
                                        aria-label={`Enable ${acc.display_name}`}
                                        onCheckedChange={(checked) =>
                                          setAppMode(
                                            acc.provider,
                                            checked ? (basePreset === 'read-only' ? 'read' : 'write') : 'off',
                                            acc.id,
                                          )
                                        }
                                      />
                                    </div>
                                  </div>

                                  {isOn && isExpanded && connTools.length > 0 && renderToolOverrides(acc, connTools)}
                                </div>
                              );
                            })}
                          </div>
                        </div>
                      );
                    })}
                  </div>
                </div>
              ) : (
                <div className="rounded-xl border border-dashed border-border px-4 py-3 text-xs text-muted-foreground">
                  No apps connected yet. Connect apps first to set per-app rules.
                </div>
              )
            )}

            {/* Assigned AI agents */}
            {resolvedAgents.length > 0 && (
              <div className="flex flex-col gap-2">
                <span className="text-xs font-semibold">
                  AI agents using this profile ({effectiveSelectedAgentIds.length})
                </span>
                <div className="rounded-xl border border-border divide-y divide-border">
                  {resolvedAgents.map((ag) => {
                    const checked = effectiveSelectedAgentIds.includes(ag.id);
                    const displayAgentName = ag.name;
                    const brand = AGENT_BRAND_DOMAINS[ag.clientType];
                    const isCurrentlyThisProfile = Boolean(editing && ag.profileId === editing.id);
                    let subLabel: string | null = null;
                    const currentLabel = ag.profileName ?? (ag.hasNoAccess ? 'No access' : 'Custom');
                    if (isCurrentlyThisProfile && !checked) {
                      subLabel = 'Will be unassigned (Custom)';
                    } else if (!isCurrentlyThisProfile && checked) {
                      subLabel = `Currently: ${currentLabel} · will switch to this profile`;
                    } else if (!isCurrentlyThisProfile && (ag.profileName || ag.hasNoAccess)) {
                      subLabel = `Currently: ${currentLabel}`;
                    }
                    return (
                      <div
                        key={ag.id}
                        className="flex items-center justify-between gap-3 px-4 py-2.5 text-xs"
                      >
                        <div className="flex items-center gap-2.5 min-w-0">
                          <div className="flex size-6 shrink-0 items-center justify-center rounded-md border border-border bg-white/95 dark:bg-muted/60 p-1">
                            <BrandIcon
                              name={displayAgentName}
                              domain={brand?.domain}
                              simpleIconSlug={brand?.simpleIconSlug}
                              fallbackIcon={<Bot className="size-3.5" />}
                              className="size-3.5"
                            />
                          </div>
                          <div className="min-w-0">
                            <div className="font-medium truncate">{displayAgentName}</div>
                            {subLabel && (
                              <div className="text-[11px] text-muted-foreground truncate">
                                {subLabel}
                              </div>
                            )}
                          </div>
                        </div>
                        <Switch
                          checked={checked}
                          aria-label={`Assign to ${displayAgentName}`}
                          onCheckedChange={() => toggleAgentInProfile(ag.id)}
                        />
                      </div>
                    );
                  })}
                </div>
              </div>
            )}

            {/* Safety status banner */}
            {saveError && (
              <Alert variant="destructive" className="py-2.5 text-xs flex items-start gap-2">
                <AlertTriangle className="size-4 shrink-0 mt-0.5" />
                <span>{saveError}</span>
              </Alert>
            )}
            {ceilingViolation ? (
              <Alert variant="destructive" className="py-2.5 text-xs flex items-start gap-2">
                <AlertTriangle className="size-4 shrink-0 mt-0.5" />
                <span>{ceilingViolation}</span>
              </Alert>
            ) : silentWriteApps.length > 0 ? (
              <div className="rounded-xl border border-amber-500/40 bg-amber-500/10 px-4 py-2.5 text-xs text-amber-900 dark:text-amber-200 flex items-start gap-2">
                <AlertTriangle className="size-4 shrink-0 mt-0.5 text-amber-600 dark:text-amber-400" />
                <span>
                  Changes in <strong>{silentWriteApps.join(', ')}</strong> will run automatically without asking.
                </span>
              </div>
            ) : (
              <div className="rounded-xl border border-emerald-500/30 bg-emerald-500/5 px-4 py-2.5 text-xs text-muted-foreground flex items-center gap-2">
                <ShieldCheck className="size-4 shrink-0 text-emerald-600 dark:text-emerald-400" />
                <span>
                  {askAllApps.length > 0 && askFirstApps.length > 0
                    ? `Safe: Every read and write in ${askAllApps.join(', ')} asks for approval; changes to ${askFirstApps.join(', ')} ask for approval.`
                    : askAllApps.length > 0
                      ? `Strict: Every read and write in ${askAllApps.join(', ')} asks for your approval.`
                      : askFirstApps.length > 0
                        ? `Safe: Reads run automatically; changes to ${askFirstApps.join(', ')} ask for approval.`
                        : readOnlyApps.length > 0
                          ? 'Safe: Read-only access across connected apps.'
                          : 'Safe: No connected app access granted.'}
                </span>
              </div>
            )}
          </div>

          <div className="flex items-center justify-end gap-2 border-t border-border bg-muted/20 px-6 py-3.5 shrink-0">
            <Button
              type="button"
              variant="outline"
              disabled={saving}
              onClick={() => {
                setCreating(false);
                setEditing(null);
              }}
            >
              Cancel
            </Button>
            <Button type="submit" disabled={saving || !name.trim() || Boolean(ceilingViolation)}>
              {saving ? 'Saving…' : editing ? 'Save profile' : 'Create profile'}
            </Button>
          </div>
        </form>
      </Dialog>

      <ConfirmDialog
        open={Boolean(confirmDelete)}
        onOpenChange={(v) => {
          if (!v) setConfirmDelete(null);
        }}
        title={confirmDelete ? `Delete "${confirmDelete.name}"?` : 'Delete profile?'}
        description="Assigned AI agents will keep their current rules as custom settings, and this saved profile will be removed."
        confirmLabel="Delete profile"
        busyLabel="Deleting…"
        onConfirm={async () => {
          if (!confirmDelete) return;
          await onDeleteProfile(confirmDelete.id);
        }}
      />
    </section>
  );
}
