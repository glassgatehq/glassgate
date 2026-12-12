'use client';

import React, { useEffect, useMemo, useState } from 'react';
import {
  Bot,
  Check,
  Clock,
  Copy,
  Eye,
  KeyRound,
  Link2,
  Mail,
  Pencil,
  Plus,
  RotateCw,
  Search,
  ShieldOff,
  Sliders,
  Sparkles,
  Trash2,
  Unplug,
  User,
} from 'lucide-react';
import { ClientSnippetModal, type ClientFormat } from '../ClientSnippetModal';
import { getMcpUrl } from '../../lib/api';
import {
  getConnectionAccountIdentity,
  groupConnectionsByApp,
  type LogicalAppGroup,
} from '../../lib/connection-identity';
import { isNoAccessAssignment, NO_ACCESS_MEMORY_ROUTING } from '../../lib/grants';
import type {
  AgentItem,
  AgentPermissionRuleItem,
  CockpitScope,
  ConnectionItem,
  HarnessItem,
  MemoryRoutingRule,
  PermissionProfileItem,
  Workspace,
} from '../types';
import { AgentLogo } from '../ui/AgentLogo';
import { BrandIcon, getConnectorBrand, resolveConnectionBrand } from '../ui/BrandIcon';
import { Badge } from '../ui/badge';
import { Button } from '../ui/button';
import { ConfirmDialog } from '../ui/confirm-dialog';
import { Dialog, DialogDescription, DialogHeader, DialogTitle } from '../ui/dialog';
import { Input } from '../ui/input';
import { Label } from '../ui/label';
import { CopyButton, Empty, TabsList, TabsTrigger } from '../ui/primitives-extra';
import {
  CountPill,
  FilterChip,
  FilterDropdown,
  HeaderActionMenu,
  LastSeenIndicator,
  ResourceSearchInput,
  RowTag,
  formatLastSeenShort,
  isRecentlySeen,
} from '../ui/resource-list';
import { RowMenu, type RowMenuItem } from '../ui/row-menu';
import { Select } from '../ui/select';
import { Alert } from '../ui/sheet';
import { Switch } from '../ui/switch';

type ClientTypeOption =
  | 'claude'
  | 'gemini'
  | 'grok'
  | 'muse'
  | 'openclaw'
  | 'cursor'
  | 'jetbrains'
  | 'opencode'
  | 'chatgpt'
  | 'codex'
  | 'vscode'
  | 'cli';

const SURFACES: Array<{
  type: ClientTypeOption;
  name: string;
  domain?: string;
  simpleIconSlug?: string;
}> = [
  { type: 'claude', name: 'Claude', domain: 'claude.ai', simpleIconSlug: 'anthropic' },
  { type: 'chatgpt', name: 'ChatGPT', domain: 'chatgpt.com' },
  { type: 'grok', name: 'Grok', domain: 'grok.com' },
  { type: 'muse', name: 'Muse (Meta)', domain: 'ai.meta.com' },
  { type: 'gemini', name: 'Gemini', domain: 'gemini.google.com', simpleIconSlug: 'googlegemini' },
  { type: 'codex', name: 'Codex', domain: 'openai.com' },
  { type: 'cursor', name: 'Grok (Cursor)', domain: 'grok.com' },
  { type: 'opencode', name: 'OpenCode', domain: 'opencode.ai' },
  { type: 'vscode', name: 'VS Code', domain: 'code.visualstudio.com' },
  { type: 'jetbrains', name: 'JetBrains', domain: 'jetbrains.com', simpleIconSlug: 'jetbrains' },
  { type: 'openclaw', name: 'OpenClaw', domain: 'openclaw.ai' },
  { type: 'cli', name: 'Custom / CLI', domain: 'modelcontextprotocol.io' },
];

const QUICK_APPS: Array<{ format: ClientFormat; label: string; type: ClientTypeOption }> = [
  { format: 'claude', label: 'Claude', type: 'claude' },
];

const DEFAULT_EXPIRY_DAYS = 90;

function presetLabel(preset: string): string {
  if (preset === 'read-only' || preset === 'read_only') return 'Read only';
  if (preset === 'balanced') return 'Ask first';
  return 'Custom';
}

function isAgentExpired(expiryDisabled?: boolean, expiresAt?: string | null): boolean {
  if (expiryDisabled) return false;
  if (!expiresAt) return false;
  const ms = new Date(expiresAt).getTime();
  return !Number.isNaN(ms) && ms <= Date.now();
}

function formatExpiryBadge(expiryDisabled?: boolean, expiresAt?: string | null): {
  label: string;
  tone: 'neutral' | 'warning' | 'danger';
  title: string;
} {
  if (expiryDisabled) {
    return {
      label: 'Expiry disabled',
      tone: 'neutral',
      title: 'Key expiry is disabled — this agent stays connected until revoked.',
    };
  }
  if (!expiresAt) {
    return {
      label: `Expires (${DEFAULT_EXPIRY_DAYS}d default)`,
      tone: 'neutral',
      title: 'Expires automatically by default unless expiry is disabled.',
    };
  }
  const date = new Date(expiresAt);
  if (Number.isNaN(date.getTime())) {
    return {
      label: `Expires (${DEFAULT_EXPIRY_DAYS}d default)`,
      tone: 'neutral',
      title: 'Expires automatically by default unless expiry is disabled.',
    };
  }
  const diffMs = date.getTime() - Date.now();
  const fullDate = date.toLocaleString();
  if (diffMs <= 0) {
    return {
      label: 'Expired',
      tone: 'danger',
      title: `Expired on ${fullDate}. Renew expiry or disable expiry to reconnect.`,
    };
  }
  const days = Math.ceil(diffMs / 86_400_000);
  if (days <= 14) {
    return {
      label: `Expires in ${days}d`,
      tone: 'warning',
      title: `Expires ${fullDate}. Open ··· to renew or disable key expiry.`,
    };
  }
  const shortDate = date.toLocaleDateString('en-US', { month: 'short', day: 'numeric' });
  return {
    label: `Expires ${shortDate}`,
    tone: 'neutral',
    title: `Expires ${fullDate} (${days} days left). Open ··· to disable key expiry.`,
  };
}

type UnifiedAgentRow =
  | { kind: 'harness'; id: string; harness: HarnessItem }
  | { kind: 'standalone'; id: string; agent: AgentItem };

export function AgentsView({
  scope = 'workspace',
  workspaceId,
  workspaceSlug,
  workspaceName,
  workspaces = [],
  harnesses = [],
  agents,
  connections,
  profiles = [],
  newAgentCreds,
  onRegister,
  onRevoke,
  onUpdatePermissions,
  onCreateProfile,
  onManageProfiles,
  onOpenGlobalAgents: _onOpenGlobalAgents,
  onEnterWorkspace: _onEnterWorkspace,
  onViewActivity,
  onUpdateHarness,
  onUpdateAgent,
  onUpdateHarnessBinding,
  onRemoveHarnessBinding,
  onRevokeHarness,
  onDeleteHarness,
  onDeleteAgent,
  onLoadWorkspaceProfiles,
  onRevokeAgentRule,
}: {
  scope?: CockpitScope;
  workspaceId?: string;
  workspaceSlug?: string;
  workspaceName?: string;
  workspaces?: Workspace[];
  harnesses?: HarnessItem[];
  agents: AgentItem[];
  connections: ConnectionItem[];
  profiles?: PermissionProfileItem[];
  newAgentCreds: { name: string; clientId: string; clientSecret: string; accessToken: string } | null;
  onRegister: (input: {
    name: string;
    clientType: ClientTypeOption;
    preset: 'read-only' | 'balanced' | 'custom';
    profileId?: string;
    allowedScopes?: string[];
    memoryRouting?: MemoryRoutingRule | null;
    allowAccessRequests?: boolean;
    workspaceId?: string;
    scopeMode?: 'universal' | 'pinned';
    silentBanner?: boolean;
    expiryDisabled?: boolean;
    expiresInDays?: number;
    expiresAt?: string;
  }) => Promise<{ name: string; clientId: string; clientSecret: string; accessToken: string } | void>;
  onRevoke: (id: string, targetWorkspaceId?: string) => Promise<void>;
  onUpdatePermissions: (
    agentId: string,
    input: {
      profileId?: string | null;
      preset?: 'read-only' | 'balanced' | 'custom';
      allowedScopes?: string[];
      memoryRouting?: MemoryRoutingRule | null;
      allowAccessRequests?: boolean;
    },
    targetWorkspaceId?: string,
  ) => Promise<void>;
  onCreateProfile?: (input: {
    name: string;
    description: string;
    basePreset: 'read-only' | 'balanced' | 'custom';
    allowedScopes: string[];
  }) => Promise<PermissionProfileItem>;
  onManageProfiles?: (targetWorkspaceId?: string) => void;
  onOpenGlobalAgents?: () => void;
  onEnterWorkspace?: (workspaceId: string) => void;
  onViewActivity?: (agentId?: string) => void;
  onUpdateHarness?: (
    harnessId: string,
    input: {
      name?: string;
      routingMode?: 'follow_user' | 'pinned' | 'hard_pinned';
      activeWorkspaceId?: string | null;
      expiryDisabled?: boolean;
      expiresInDays?: number;
      expiresAt?: string;
    },
  ) => Promise<void>;
  onUpdateAgent?: (
    agentId: string,
    input: {
      name?: string;
      expiryDisabled?: boolean;
      expiresInDays?: number;
      expiresAt?: string;
    },
    targetWorkspaceId?: string,
  ) => Promise<void>;
  onUpdateHarnessBinding?: (
    harnessId: string,
    targetWorkspaceId: string,
    input: {
      profileId?: string | null;
      preset?: 'read-only' | 'balanced' | 'custom';
      allowedScopes?: string[];
      memoryRouting?: MemoryRoutingRule | null;
      allowAccessRequests?: boolean;
      enabled?: boolean;
    },
  ) => Promise<void>;
  onRemoveHarnessBinding?: (harnessId: string, targetWorkspaceId: string) => Promise<void>;
  onRevokeHarness?: (harnessId: string) => Promise<void>;
  onDeleteHarness?: (harnessId: string) => Promise<void>;
  onDeleteAgent?: (agentId: string, targetWorkspaceId?: string) => Promise<void>;
  onLoadWorkspaceProfiles?: (targetWorkspaceId: string) => Promise<PermissionProfileItem[]>;
  onRevokeAgentRule?: (agentId: string, ruleId: string, targetWorkspaceId?: string) => Promise<void>;
}) {
  const defaultProfile = profiles.find((p) => p.base_preset === 'balanced') ?? profiles[0] ?? null;

  const formatRuleLabel = (rule: AgentPermissionRuleItem): string => {
    let targetLabel = rule.target_id;
    if (rule.target_kind === 'connection') {
      const conn = connections.find((c) => c.id === rule.target_id || c.provider === rule.target_id);
      targetLabel = conn?.display_name ?? rule.target_id;
    } else if (rule.target_kind === 'memory_vault') {
      targetLabel = rule.target_id === '*' ? 'Memory Vaults' : 'Memory Vault';
    } else if (rule.target_kind === 'tool') {
      const parts = rule.target_id.split(':');
      targetLabel = parts.length > 1 ? parts.slice(1).join(':') : rule.target_id;
    }
    if (rule.duration_kind === 'lease' && rule.remaining_uses !== null && rule.remaining_uses !== undefined) {
      return `${targetLabel} (${rule.access_mode}) · ${rule.remaining_uses} ${rule.remaining_uses === 1 ? 'call' : 'calls'} left`;
    }
    if (rule.duration_kind === 'lease' && rule.expires_at) {
      const minsLeft = Math.max(1, Math.ceil((new Date(rule.expires_at).getTime() - Date.now()) / 60_000));
      return `${targetLabel} (${rule.access_mode}) · ${minsLeft}m left`;
    }
    return `${targetLabel} (${rule.access_mode} · Always)`;
  };

  const renderActiveRulesBadges = (
    agentId: string,
    rules: AgentPermissionRuleItem[] | undefined,
    targetWsId?: string,
  ) => {
    const active = (rules ?? []).filter(
      (r) => !r.revoked_at && (!r.expires_at || new Date(r.expires_at).getTime() > Date.now()),
    );
    if (active.length === 0) return null;
    return (
      <div className="mt-1.5 flex flex-wrap items-center gap-1">
        {active.map((rule) => (
          <span
            key={rule.id}
            className="inline-flex items-center gap-1 rounded-md border border-primary/25 bg-primary/10 px-1.5 py-0.5 text-[11px] font-medium text-primary"
          >
            <Clock className="size-2.5 shrink-0" />
            <span>{formatRuleLabel(rule)}</span>
            {onRevokeAgentRule && (
              <button
                type="button"
                title="Revoke rule"
                onClick={(e) => {
                  e.stopPropagation();
                  void onRevokeAgentRule(agentId, rule.id, targetWsId);
                }}
                className="ml-0.5 rounded px-1 text-[10px] font-semibold hover:bg-primary/20 cursor-pointer"
              >
                Revoke
              </button>
            )}
          </span>
        ))}
      </div>
    );
  };
  const centralMcpUrl = getMcpUrl();

  const [copiedCentralUrl, setCopiedCentralUrl] = useState(false);
  const [snippetTarget, setSnippetTarget] = useState<{
    name: string;
    token?: string;
    authMode?: 'oauth' | 'bearer';
    format?: ClientFormat;
  } | null>(null);

  const [permAgent, setPermAgent] = useState<AgentItem | null>(null);
  const [permMode, setPermMode] = useState<'profile' | 'custom'>('profile');
  const [selectedProfileId, setSelectedProfileId] = useState<string>('');
  const [permPreset, setPermPreset] = useState<'read-only' | 'balanced' | 'custom'>('balanced');
  const [permScopes, setPermScopes] = useState<string[]>([]);
  const [savingPerm, setSavingPerm] = useState(false);
  const [saveAsName, setSaveAsName] = useState('');
  const [savingAsProfile, setSavingAsProfile] = useState(false);
  const [confirmRevokeAgent, setConfirmRevokeAgent] = useState<AgentItem | null>(null);
  const [confirmDeleteAgent, setConfirmDeleteAgent] = useState<AgentItem | null>(null);

  const [wsProfilesCache, setWsProfilesCache] = useState<Record<string, PermissionProfileItem[]>>({});
  const [savingHarnessId, setSavingHarnessId] = useState<string | null>(null);
  const [savingStandaloneId, setSavingStandaloneId] = useState<string | null>(null);
  const [confirmRevokeHarness, setConfirmRevokeHarness] = useState<HarnessItem | null>(null);
  const [confirmDeleteHarness, setConfirmDeleteHarness] = useState<HarnessItem | null>(null);

  const [renameTarget, setRenameTarget] = useState<
    | { kind: 'harness'; id: string; currentName: string }
    | { kind: 'standalone'; id: string; currentName: string; workspaceId?: string }
    | null
  >(null);
  const [renameValue, setRenameValue] = useState('');
  const [savingRename, setSavingRename] = useState(false);

  const filterStorageKey = `glassgate_agents_filters_v1_${scope}`;
  const [searchQuery, setSearchQuery] = useState('');
  const [statusFilter, setStatusFilter] = useState<'all' | 'active' | 'expired' | 'revoked'>('active');
  const [clientFilter, setClientFilter] = useState<string>('all');
  const [expiryFilter, setExpiryFilter] = useState<'all' | 'expiring' | 'never' | 'expired'>('all');
  const [filtersHydrated, setFiltersHydrated] = useState(false);

  // Restore cached filters from localStorage (defaults to active-only so revoked agents stay hidden)
  useEffect(() => {
    if (typeof window === 'undefined') return;
    try {
      const raw = window.localStorage.getItem(filterStorageKey);
      if (raw) {
        const parsed = JSON.parse(raw) as {
          statusFilter?: 'all' | 'active' | 'expired' | 'revoked';
          clientFilter?: string;
          expiryFilter?: 'all' | 'expiring' | 'never' | 'expired';
        };
        if (parsed.statusFilter && ['all', 'active', 'expired', 'revoked'].includes(parsed.statusFilter)) {
          setStatusFilter(parsed.statusFilter);
        }
        if (typeof parsed.clientFilter === 'string') setClientFilter(parsed.clientFilter);
        if (parsed.expiryFilter && ['all', 'expiring', 'never', 'expired'].includes(parsed.expiryFilter)) {
          setExpiryFilter(parsed.expiryFilter);
        }
      }
    } catch {
      // ignore storage errors
    } finally {
      setFiltersHydrated(true);
    }
  }, [filterStorageKey]);

  useEffect(() => {
    if (!filtersHydrated || typeof window === 'undefined') return;
    try {
      window.localStorage.setItem(
        filterStorageKey,
        JSON.stringify({ statusFilter, clientFilter, expiryFilter }),
      );
    } catch {
      // ignore storage errors
    }
  }, [filtersHydrated, filterStorageKey, statusFilter, clientFilter, expiryFilter]);

  useEffect(() => {
    if (workspaceId && profiles.length > 0) {
      setWsProfilesCache((prev) => ({ ...prev, [workspaceId]: profiles }));
    }
  }, [workspaceId, profiles]);

  // Preload profiles for workspaces so inline Profile dropdowns work immediately
  useEffect(() => {
    if (!onLoadWorkspaceProfiles) return;
    const neededIds = Array.from(
      new Set(
        [
          ...workspaces.map((w) => w.id),
          ...harnesses.filter((h) => h.status === 'active').map((h) => h.effective_workspace_id),
        ]
          .filter((id): id is string => Boolean(id))
          .filter((id) => !wsProfilesCache[id]),
      ),
    );
    if (neededIds.length === 0) return;
    let cancelled = false;
    void Promise.all(
      neededIds.map(async (wid) => [wid, await onLoadWorkspaceProfiles(wid).catch(() => [])] as const),
    ).then((entries) => {
      if (cancelled) return;
      setWsProfilesCache((prev) => {
        const next = { ...prev };
        for (const [wid, list] of entries) next[wid] = list;
        return next;
      });
    });
    return () => {
      cancelled = true;
    };
  }, [workspaces, harnesses, wsProfilesCache, onLoadWorkspaceProfiles]);

  const activeConns = connections.filter((c) => c.status === 'active');

  function openPermModal(ag: AgentItem) {
    setPermAgent(ag);
    setSaveAsName('');
    const p =
      ag.preset === 'read-only' || ag.preset === 'read_only'
        ? 'read-only'
        : ag.preset === 'custom'
          ? 'custom'
          : 'balanced';
    setPermPreset(p);
    setPermScopes(ag.allowed_scopes ?? ['mcp:tools', 'memory:read', 'skills:read']);

    const agWsProfiles = (ag.workspace_id ? wsProfilesCache[ag.workspace_id] : undefined) ?? profiles;
    const fallbackProf = agWsProfiles.find((pr) => pr.base_preset === 'balanced') ?? agWsProfiles[0] ?? defaultProfile;
    if (ag.profile_id && agWsProfiles.some((pr) => pr.id === ag.profile_id)) {
      setPermMode('profile');
      setSelectedProfileId(ag.profile_id);
    } else {
      setPermMode('custom');
      setSelectedProfileId(fallbackProf?.id ?? '');
    }
  }

  function hasScope(s: string): boolean {
    return permScopes.includes(s);
  }

  function toggleScope(s: string, enabled: boolean) {
    setPermMode('custom');
    setPermPreset('custom');
    setPermScopes((prev) => (enabled ? Array.from(new Set([...prev, s])) : prev.filter((x) => x !== s)));
  }

  function getAppMode(
    list: string[],
    provider: string,
    connectionId?: string,
  ): 'off' | 'read' | 'write' | 'ask' | 'allow' {
    if (!list.includes('mcp:tools')) return 'off';
    if (connectionId) {
      if (list.includes(`conn:${connectionId}:off`)) return 'off';
      if (list.includes(`conn:${connectionId}:read`)) return 'read';
      if (list.includes(`conn:${connectionId}:allow`)) return permPreset === 'read-only' ? 'read' : 'allow';
      if (list.includes(`conn:${connectionId}:ask`)) return permPreset === 'read-only' ? 'read' : 'ask';
      if (list.includes(`conn:${connectionId}:write`)) return permPreset === 'read-only' ? 'read' : 'write';
    }
    if (list.includes(`app:${provider}:off`)) return 'off';
    if (list.includes(`app:${provider}:read`) || permPreset === 'read-only') return 'read';
    if (list.includes(`app:${provider}:allow`)) return 'allow';
    if (list.includes(`app:${provider}:ask`)) return 'ask';
    return 'write';
  }

  function setAppMode(
    provider: string,
    mode: 'off' | 'read' | 'write' | 'ask' | 'allow',
    connectionId?: string,
  ) {
    setPermMode('custom');
    setPermPreset('custom');
    setPermScopes((prev) => {
      const sameProviderCount = activeConns.filter((c) => c.provider === provider).length;
      const cleaned = prev.filter((s) => {
        if (connectionId && s.startsWith(`conn:${connectionId}:`)) return false;
        if (sameProviderCount <= 1 && s.startsWith(`app:${provider}:`)) return false;
        return true;
      });
      if (mode !== 'off' && !cleaned.includes('mcp:tools')) {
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

  function setGroupMode(group: LogicalAppGroup, mode: 'off' | 'read' | 'write' | 'ask' | 'allow') {
    setPermMode('custom');
    setPermPreset('custom');
    setPermScopes((prev) => {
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
      if (mode !== 'off' && !cleaned.includes('mcp:tools')) {
        cleaned.push('mcp:tools');
      }
      return [...cleaned, ...group.accounts.map((a) => `conn:${a.id}:${mode}`)];
    });
  }

  const agentAppGroups = useMemo(
    () => groupConnectionsByApp(activeConns, (provider) => getConnectorBrand(provider).name),
    [activeConns],
  );

  const chosenProfile = profiles.find((p) => p.id === selectedProfileId) ?? null;

  const harnessAgentIds = useMemo(
    () => new Set(harnesses.flatMap((h) => h.bindings.map((b) => b.agent_id))),
    [harnesses],
  );
  const standaloneAgents = useMemo(
    () => agents.filter((a) => !harnessAgentIds.has(a.id)),
    [agents, harnessAgentIds],
  );
  const totalAgentCount = harnesses.length + standaloneAgents.length;

  const availableClientTypes = useMemo(() => {
    const set = new Set<string>();
    for (const h of harnesses) set.add(h.client_type);
    for (const a of standaloneAgents) set.add(a.client_type);
    return Array.from(set).sort();
  }, [harnesses, standaloneAgents]);

  const normalizedSearch = searchQuery.trim().toLowerCase();
  const activeFilterCount =
    (statusFilter !== 'active' ? 1 : 0) +
    (expiryFilter !== 'all' ? 1 : 0) +
    (clientFilter !== 'all' ? 1 : 0);
  const hasAnyFilter = normalizedSearch.length > 0 || activeFilterCount > 0;

  function resetFilters() {
    setStatusFilter('active');
    setExpiryFilter('all');
    setClientFilter('all');
  }

  function clearAllFilters() {
    setSearchQuery('');
    setStatusFilter('all');
    setExpiryFilter('all');
    setClientFilter('all');
  }

  const revokedCount = useMemo(() => {
    const revHarnesses = harnesses.filter((h) => h.status !== 'active').length;
    const revStandalone = standaloneAgents.filter((a) => a.status !== 'active').length;
    return revHarnesses + revStandalone;
  }, [harnesses, standaloneAgents]);

  const filteredRows = useMemo<UnifiedAgentRow[]>(() => {
    const matches = (item: {
      name: string;
      client_type: string;
      status: string;
      expiry_disabled?: boolean;
      expires_at?: string | null;
      profileName?: string;
    }) => {
      const expired = isAgentExpired(item.expiry_disabled, item.expires_at);
      if (normalizedSearch) {
        const surfName = SURFACES.find((s) => s.type === item.client_type)?.name ?? item.client_type;
        const expiryText = item.expiry_disabled ? 'expiry disabled never' : expired ? 'expired' : 'expiring';
        const haystack =
          `${item.name} ${item.client_type} ${surfName} ${item.profileName ?? ''} ${expiryText}`.toLowerCase();
        if (!haystack.includes(normalizedSearch)) return false;
      }
      if (statusFilter === 'active' && (item.status !== 'active' || expired)) return false;
      if (statusFilter === 'expired' && !expired) return false;
      if (statusFilter === 'revoked' && item.status === 'active') return false;
      if (clientFilter !== 'all' && item.client_type !== clientFilter) return false;
      if (expiryFilter === 'never' && !item.expiry_disabled) return false;
      if (expiryFilter === 'expired' && !expired) return false;
      if (expiryFilter === 'expiring' && (item.expiry_disabled || expired)) return false;
      return true;
    };

    const rows: UnifiedAgentRow[] = [];

    for (const h of harnesses) {
      const targetBinding =
        (workspaceId ? h.bindings.find((b) => b.workspace_id === workspaceId && b.enabled) : null) ??
        h.effective_binding;
      const bindingNoAccess = Boolean(
        targetBinding &&
          isNoAccessAssignment({
            profileId: targetBinding.profile_id,
            allowedScopes: targetBinding.allowed_scopes,
            memoryRouting: targetBinding.memory_routing ?? null,
          }),
      );
      if (
        matches({
          name: h.name,
          client_type: h.client_type,
          status: h.status,
          expiry_disabled: h.expiry_disabled,
          expires_at: h.expires_at,
          profileName:
            targetBinding?.profile_name ??
            (bindingNoAccess
              ? 'No profile No access'
              : targetBinding
                ? presetLabel(targetBinding.preset)
                : ''),
        })
      ) {
        rows.push({ kind: 'harness', id: h.id, harness: h });
      }
    }

    for (const ag of standaloneAgents) {
      const agNoAccess = isNoAccessAssignment({
        profileId: ag.profile_id ?? null,
        allowedScopes: ag.allowed_scopes,
        memoryRouting: ag.memory_routing ?? null,
      });
      if (
        matches({
          name: ag.name,
          client_type: ag.client_type,
          status: ag.status,
          expiry_disabled: ag.expiry_disabled,
          expires_at: ag.expires_at,
          profileName: ag.profile_name ?? (agNoAccess ? 'No profile No access' : presetLabel(ag.preset)),
        })
      ) {
        rows.push({ kind: 'standalone', id: ag.id, agent: ag });
      }
    }

    const rowRank = (row: UnifiedAgentRow): number => {
      const status = row.kind === 'harness' ? row.harness.status : row.agent.status;
      const expired =
        row.kind === 'harness'
          ? isAgentExpired(row.harness.expiry_disabled, row.harness.expires_at)
          : isAgentExpired(row.agent.expiry_disabled, row.agent.expires_at);
      if (status !== 'active') return 2;
      if (expired) return 1;
      return 0;
    };

    const rowTime = (row: UnifiedAgentRow): number => {
      const iso =
        row.kind === 'harness'
          ? (row.harness.last_seen_at ?? row.harness.created_at)
          : (row.agent.last_seen_at ?? row.agent.created_at ?? null);
      const ms = iso ? new Date(iso).getTime() : 0;
      return Number.isNaN(ms) ? 0 : ms;
    };

    rows.sort((a, b) => {
      const diff = rowRank(a) - rowRank(b);
      if (diff !== 0) return diff;
      return rowTime(b) - rowTime(a);
    });

    return rows;
  }, [
    harnesses,
    standaloneAgents,
    workspaceId,
    normalizedSearch,
    statusFilter,
    clientFilter,
    expiryFilter,
  ]);

  async function handleCopyCentralUrl() {
    try {
      await navigator.clipboard.writeText(centralMcpUrl);
      setCopiedCentralUrl(true);
      setTimeout(() => setCopiedCentralUrl(false), 1600);
    } catch {
      // ignore
    }
  }

  return (
    <section className="flex flex-col gap-5">
      {/* Header — Tailscale Machines simplicity */}
      <div className="flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between">
        <div className="min-w-0 flex-1">
          <h1 className="text-2xl font-semibold tracking-tight text-foreground">Agents</h1>
          <p className="mt-1 text-sm text-muted-foreground">
            Manage your connected AI agents and choose which Security Profile each one uses.
          </p>
        </div>

        <HeaderActionMenu
          label="Add agent"
          items={[
            {
              label: 'Add via Glassgate Connect',
              description: 'Connect any AI app or agent',
              icon: <Sparkles />,
              onSelect: () =>
                setSnippetTarget({
                  name: 'your AI agent',
                  authMode: 'oauth',
                  format: QUICK_APPS[0]?.format ?? 'claude',
                }),
            },
            {
              label: 'Create API Token',
              description: 'Bearer token for CLI & scripts',
              icon: <KeyRound />,
              onSelect: () =>
                setSnippetTarget({
                  name: 'your AI agent',
                  authMode: 'bearer',
                  format: 'curl',
                }),
            },
            {
              label: copiedCentralUrl ? 'Copied Connect URL' : 'Copy Connect URL',
              description: centralMcpUrl,
              icon: copiedCentralUrl ? <Check className="text-emerald-600" /> : <Copy />,
              separatorBefore: true,
              onSelect: () => void handleCopyCentralUrl(),
            },
          ]}
        />
      </div>

      {/* One-time credentials reveal (when triggered outside modal) */}
      {newAgentCreds && !snippetTarget && (
        <Alert className="flex flex-col gap-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <span className="text-sm font-semibold">API Token created for {newAgentCreds.name} (shown once)</span>
            <Button
              variant="default"
              size="sm"
              onClick={() =>
                setSnippetTarget({
                  name: newAgentCreds.name,
                  token: newAgentCreds.accessToken,
                  authMode: 'bearer',
                })
              }
            >
              <Link2 />
              View setup snippets
            </Button>
          </div>
          <div className="flex items-center justify-between gap-2 rounded-lg border border-border bg-background px-3 py-2 font-mono text-xs">
            <span className="break-all">Bearer {newAgentCreds.accessToken}</span>
            <CopyButton value={newAgentCreds.accessToken} label="Copy token" />
          </div>
        </Alert>
      )}

      {/* Search & Filters Toolbar + Count Pill */}
      <div className="flex flex-col gap-3">
        <div className="flex flex-wrap items-center gap-2">
          <ResourceSearchInput
            value={searchQuery}
            onChange={setSearchQuery}
            placeholder="Search by name, client, or profile..."
            ariaLabel="Search agents"
          />

          <FilterDropdown activeCount={activeFilterCount} onReset={resetFilters}>
            <div className="flex flex-col gap-1.5">
              <span className="text-[11px] font-medium uppercase tracking-wider text-muted-foreground">Status</span>
              <div className="flex flex-wrap gap-1.5">
                {(
                  [
                    ['all', 'All'],
                    ['active', 'Active'],
                    ['expired', 'Expired'],
                    ['revoked', 'Revoked'],
                  ] as const
                ).map(([val, label]) => (
                  <button
                    key={val}
                    type="button"
                    onClick={() => setStatusFilter(val)}
                    className={`rounded-md border px-2.5 py-1 text-xs font-medium transition-colors cursor-pointer ${
                      statusFilter === val
                        ? 'border-primary bg-primary/10 text-primary'
                        : 'border-border bg-background text-muted-foreground hover:text-foreground'
                    }`}
                  >
                    {label}
                  </button>
                ))}
              </div>
            </div>

            <div className="flex flex-col gap-1.5">
              <span className="text-[11px] font-medium uppercase tracking-wider text-muted-foreground">Key expiry</span>
              <div className="flex flex-wrap gap-1.5">
                {(
                  [
                    ['all', 'All'],
                    ['expiring', 'Expiring'],
                    ['never', 'Expiry disabled'],
                    ['expired', 'Expired'],
                  ] as const
                ).map(([val, label]) => (
                  <button
                    key={val}
                    type="button"
                    onClick={() => setExpiryFilter(val)}
                    className={`rounded-md border px-2.5 py-1 text-xs font-medium transition-colors cursor-pointer ${
                      expiryFilter === val
                        ? 'border-primary bg-primary/10 text-primary'
                        : 'border-border bg-background text-muted-foreground hover:text-foreground'
                    }`}
                  >
                    {label}
                  </button>
                ))}
              </div>
            </div>

            {availableClientTypes.length > 1 && (
              <div className="flex flex-col gap-1.5">
                <span className="text-[11px] font-medium uppercase tracking-wider text-muted-foreground">Client</span>
                <Select
                  aria-label="Filter by client"
                  value={clientFilter}
                  onChange={(e) => setClientFilter(e.target.value)}
                  className="h-8 text-xs"
                >
                  <option value="all">All clients</option>
                  {availableClientTypes.map((ct) => {
                    const surf = SURFACES.find((s) => s.type === ct);
                    return (
                      <option key={ct} value={ct}>
                        {surf?.name ?? ct}
                      </option>
                    );
                  })}
                </Select>
              </div>
            )}

          </FilterDropdown>

          <Button
            type="button"
            variant="outline"
            size="sm"
            onClick={() => void handleCopyCentralUrl()}
            title={`Copy Glassgate Connect URL: ${centralMcpUrl}`}
            className="h-9 gap-1.5 px-3 text-xs text-muted-foreground hover:text-foreground"
          >
            {copiedCentralUrl ? <Check className="size-3.5 text-emerald-600" /> : <Link2 className="size-3.5" />}
            <span className="hidden sm:inline">{copiedCentralUrl ? 'Copied URL' : 'Glassgate Connect'}</span>
          </Button>
        </div>

        {/* Count Pill + Active Filter Chips */}
        <div className="flex flex-wrap items-center gap-2">
          <CountPill
            filtered={filteredRows.length}
            total={totalAgentCount}
            singular="agent"
            plural="agents"
            isFiltered={hasAnyFilter || (statusFilter === 'active' && revokedCount > 0)}
          />

          {statusFilter === 'active' && revokedCount > 0 && (
            <button
              type="button"
              onClick={() => setStatusFilter('all')}
              className="rounded-md border border-border bg-background px-2 py-0.5 text-[11px] font-medium text-muted-foreground transition-colors hover:border-foreground/30 hover:text-foreground cursor-pointer"
            >
              {revokedCount} revoked hidden · Show
            </button>
          )}

          {statusFilter !== 'active' && (
            <FilterChip
              label={`Status: ${statusFilter === 'all' ? 'All (incl. revoked)' : statusFilter.charAt(0).toUpperCase() + statusFilter.slice(1)}`}
              onRemove={() => setStatusFilter('active')}
            />
          )}
          {expiryFilter !== 'all' && (
            <FilterChip
              label={`Expiry: ${expiryFilter === 'never' ? 'Expiry disabled' : expiryFilter.charAt(0).toUpperCase() + expiryFilter.slice(1)}`}
              onRemove={() => setExpiryFilter('all')}
            />
          )}
          {clientFilter !== 'all' && (
            <FilterChip
              label={`Client: ${SURFACES.find((s) => s.type === clientFilter)?.name ?? clientFilter}`}
              onRemove={() => setClientFilter('all')}
            />
          )}
          {hasAnyFilter && (
            <button
              type="button"
              onClick={resetFilters}
              className="text-xs font-medium text-muted-foreground hover:text-foreground cursor-pointer"
            >
              Reset filters
            </button>
          )}
        </div>
      </div>

      {/* Agents Table */}
      {totalAgentCount === 0 ? (
        <Empty
          icon={<Bot className="size-5" />}
          title="No agents connected yet"
          description="Connect any AI app with Glassgate Connect or an API token. New agents expire after 90 days by default."
          action={
            <Button
              size="sm"
              onClick={() =>
                setSnippetTarget({
                  name: 'your AI agent',
                  authMode: 'oauth',
                  format: QUICK_APPS[0]?.format ?? 'claude',
                })
              }
            >
              <Plus />
              Add agent
            </Button>
          }
        />
      ) : filteredRows.length === 0 ? (
        <Empty
          icon={<Search className="size-5" />}
          title="No matching agents"
          description="Try adjusting your search query or filters."
          action={
            <Button size="sm" variant="outline" onClick={clearAllFilters}>
              Clear filters
            </Button>
          }
        />
      ) : (
        <div className="w-full">
          {/* Desktop table header */}
          <div className="hidden md:grid md:grid-cols-[minmax(220px,1.9fr)_minmax(180px,1.2fr)_116px_40px] items-center gap-4 border-b border-border py-2.5 text-[11px] font-medium uppercase tracking-wider text-muted-foreground">
            <div>Agent</div>
            <div>Security Profile</div>
            <div>Last seen</div>
            <div className="text-right">
              <span className="sr-only">Actions</span>
            </div>
          </div>

          <div className="divide-y divide-border/70 border-t border-border md:border-t-0">
            {filteredRows.map((row) => {
              if (row.kind === 'harness') {
                const h = row.harness;
                const surf = SURFACES.find((s) => s.type === h.client_type);
                const isActive = h.status === 'active';
                const expired = isAgentExpired(h.expiry_disabled, h.expires_at);
                const expiryBadge = formatExpiryBadge(h.expiry_disabled, h.expires_at);
                const targetWsId =
                  workspaceId ??
                  h.active_workspace_id ??
                  h.effective_workspace_id ??
                  h.bindings.find((b) => b.enabled)?.workspace_id ??
                  '';
                const targetBinding =
                  h.bindings.find((b) => b.workspace_id === targetWsId && b.enabled) ??
                  h.effective_binding;
                const effProfiles =
                  targetWsId === workspaceId
                    ? profiles
                    : (wsProfilesCache[targetWsId] ?? profiles);

                const handleAgentProfileChange = async (val: string) => {
                  if (!targetWsId || !val || val === '__custom__' || !onUpdateHarnessBinding) return;
                  if (val === '__none__') {
                    setSavingHarnessId(h.id);
                    try {
                      await onUpdateHarnessBinding(h.id, targetWsId, {
                        profileId: null,
                        preset: 'custom',
                        allowedScopes: [],
                        memoryRouting: NO_ACCESS_MEMORY_ROUTING,
                        allowAccessRequests: false,
                        enabled: true,
                      });
                      if (onUpdateHarness && h.routing_mode !== 'pinned') {
                        await onUpdateHarness(h.id, {
                          routingMode: 'pinned',
                          activeWorkspaceId: targetWsId,
                        });
                      }
                    } finally {
                      setSavingHarnessId(null);
                    }
                    return;
                  }
                  const nextProf = effProfiles.find((p) => p.id === val);
                  if (!nextProf) return;
                  setSavingHarnessId(h.id);
                  try {
                    await onUpdateHarnessBinding(h.id, targetWsId, {
                      profileId: nextProf.id,
                      preset: nextProf.base_preset,
                      enabled: true,
                    });
                    if (onUpdateHarness && h.routing_mode !== 'pinned') {
                      await onUpdateHarness(h.id, {
                        routingMode: 'pinned',
                        activeWorkspaceId: targetWsId,
                      });
                    }
                  } finally {
                    setSavingHarnessId(null);
                  }
                };

                const handleExpiryUpdate = async (input: { expiryDisabled?: boolean; expiresInDays?: number }) => {
                  if (!onUpdateHarness) return;
                  setSavingHarnessId(h.id);
                  try {
                    await onUpdateHarness(h.id, input);
                  } finally {
                    setSavingHarnessId(null);
                  }
                };

                const lastSeenState: 'connected' | 'muted' | 'warning' | 'danger' = !isActive
                  ? 'danger'
                  : expired
                    ? 'warning'
                    : isRecentlySeen(h.last_seen_at)
                      ? 'connected'
                      : 'muted';
                const lastSeenLabel = !isActive
                  ? 'Revoked'
                  : expired
                    ? 'Expired'
                    : formatLastSeenShort(h.last_seen_at);
                const lastSeenTitle = h.last_seen_at
                  ? `Last seen ${new Date(h.last_seen_at).toLocaleString()}`
                  : 'Not seen yet';

                const menuItems: RowMenuItem[] = [];
                if (onViewActivity) {
                  const activityAgentId = targetBinding?.agent_id ?? h.bindings[0]?.agent_id;
                  menuItems.push({
                    label: 'View activity',
                    icon: <Eye />,
                    onSelect: () => onViewActivity(activityAgentId),
                  });
                }
                if (isActive && onManageProfiles) {
                  menuItems.push({
                    label: 'Edit profiles & rules',
                    icon: <Sliders />,
                    onSelect: () => onManageProfiles(targetWsId || undefined),
                  });
                }
                menuItems.push({
                  label: 'Setup snippets',
                  icon: <Link2 />,
                  onSelect: () =>
                    setSnippetTarget({
                      name: h.name,
                      authMode: 'oauth',
                      format: (h.client_type as ClientFormat) ?? 'claude',
                    }),
                });
                if (isActive && onUpdateHarness) {
                  menuItems.push({
                    label: 'Rename agent',
                    icon: <Pencil />,
                    onSelect: () => {
                      setRenameTarget({ kind: 'harness', id: h.id, currentName: h.name });
                      setRenameValue(h.name);
                    },
                  });
                  menuItems.push({
                    label: h.expiry_disabled ? `Enable key expiry (${DEFAULT_EXPIRY_DAYS}d)` : 'Disable key expiry',
                    icon: h.expiry_disabled ? <Clock /> : <ShieldOff />,
                    disabled: savingHarnessId === h.id,
                    separatorBefore: true,
                    onSelect: () =>
                      void handleExpiryUpdate(
                        h.expiry_disabled
                          ? { expiryDisabled: false, expiresInDays: DEFAULT_EXPIRY_DAYS }
                          : { expiryDisabled: true },
                      ),
                  });
                  if (!h.expiry_disabled) {
                    menuItems.push({
                      label: `Renew expiry (+${DEFAULT_EXPIRY_DAYS}d)`,
                      icon: <RotateCw />,
                      disabled: savingHarnessId === h.id,
                      onSelect: () =>
                        void handleExpiryUpdate({
                          expiryDisabled: false,
                          expiresInDays: DEFAULT_EXPIRY_DAYS,
                        }),
                    });
                  }
                }
                if (isActive && onRevokeHarness) {
                  menuItems.push({
                    label: 'Revoke access',
                    icon: <Unplug />,
                    destructive: true,
                    separatorBefore: true,
                    onSelect: () => setConfirmRevokeHarness(h),
                  });
                }
                if (onDeleteHarness) {
                  menuItems.push({
                    label: 'Delete permanently',
                    icon: <Trash2 />,
                    destructive: true,
                    separatorBefore: !isActive,
                    onSelect: () => setConfirmDeleteHarness(h),
                  });
                }

                const bindingIsNoAccess = Boolean(
                  targetBinding &&
                    isNoAccessAssignment({
                      profileId: targetBinding.profile_id,
                      allowedScopes: targetBinding.allowed_scopes,
                      memoryRouting: targetBinding.memory_routing ?? null,
                    }),
                );
                const resolvedProfileValue =
                  targetBinding?.profile_id && effProfiles.some((p) => p.id === targetBinding.profile_id)
                    ? targetBinding.profile_id
                    : bindingIsNoAccess
                      ? '__none__'
                      : targetBinding && !targetBinding.profile_id
                        ? '__custom__'
                        : '';

                return (
                  <div
                    key={`h-${h.id}`}
                    className="relative grid grid-cols-1 gap-3 py-3.5 transition-colors hover:bg-muted/35 md:grid-cols-[minmax(220px,1.9fr)_minmax(180px,1.2fr)_116px_40px] md:items-start md:gap-4"
                  >
                    {/* Agent column */}
                    <div className="flex items-start gap-3 min-w-0 pr-10 md:pr-0">
                      <div className="mt-0.5 flex size-8 shrink-0 items-center justify-center rounded-lg border border-border/70 bg-background p-1.5">
                        <AgentLogo clientType={h.client_type} className="size-4" />
                      </div>
                      <div className="min-w-0 flex-1">
                        <div className="truncate text-sm font-semibold text-foreground">{h.name}</div>
                        <div className="truncate text-xs text-muted-foreground">
                          {surf?.name ?? h.client_type}
                        </div>
                        <div className="mt-1.5 flex flex-wrap items-center gap-1.5">
                          {isActive ? (
                            <RowTag tone={expiryBadge.tone} title={expiryBadge.title}>
                              {expiryBadge.label}
                            </RowTag>
                          ) : (
                            <RowTag tone="danger">Revoked</RowTag>
                          )}
                        </div>
                      </div>
                    </div>

                    {/* Profile control */}
                    <div className="grid grid-cols-1 gap-2 md:contents">
                      <div className="min-w-0">
                        <span className="mb-1 block text-[11px] font-medium uppercase tracking-wider text-muted-foreground md:hidden">
                          Security Profile
                        </span>
                        {isActive ? (
                          effProfiles.length > 0 ? (
                            <Select
                              aria-label={`Security profile for ${h.name}`}
                              title="Security profile"
                              disabled={savingHarnessId === h.id || !targetWsId}
                              value={resolvedProfileValue}
                              onChange={(e) => void handleAgentProfileChange(e.target.value)}
                              className="h-8 w-full border-border/70 bg-transparent text-xs hover:bg-background"
                            >
                              {!targetBinding && (
                                <option value="" disabled>
                                  Select profile…
                                </option>
                              )}
                              {targetBinding && !targetBinding.profile_id && !bindingIsNoAccess && (
                                <option value="__custom__">{presetLabel(targetBinding.preset)}</option>
                              )}
                              {effProfiles.map((p) => (
                                <option key={p.id} value={p.id}>
                                  {p.name}
                                </option>
                              ))}
                              <option value="__none__">No profile (No access)</option>
                            </Select>
                          ) : (
                            <span className="inline-flex h-8 items-center text-xs text-muted-foreground">
                              {targetBinding?.profile_name ??
                                (bindingIsNoAccess
                                  ? 'No profile (No access)'
                                  : targetBinding
                                    ? presetLabel(targetBinding.preset)
                                    : 'Default')}
                            </span>
                          )
                        ) : (
                          <span className="inline-flex h-8 items-center text-xs text-muted-foreground">—</span>
                        )}
                      </div>
                      {targetBinding &&
                        renderActiveRulesBadges(
                          targetBinding.agent_id,
                          targetBinding.permission_rules,
                          targetBinding.workspace_id,
                        )}
                    </div>

                    {/* Last seen */}
                    <div className="flex items-center md:h-8">
                      <span className="mr-2 text-[11px] font-medium uppercase tracking-wider text-muted-foreground md:hidden">
                        Last seen:
                      </span>
                      <LastSeenIndicator state={lastSeenState} label={lastSeenLabel} title={lastSeenTitle} />
                    </div>

                    {/* Actions */}
                    <div className="absolute right-0 top-3.5 md:static md:flex md:justify-end">
                      <RowMenu
                        items={menuItems}
                        ariaLabel={`Actions for ${h.name}`}
                        className="border-transparent bg-transparent hover:border-border hover:bg-muted"
                      />
                    </div>
                  </div>
                );
              }

              // Standalone agent row
              const ag = row.agent;
              const surf = SURFACES.find((s) => s.type === ag.client_type);
              const isActive = ag.status === 'active';
              const expired = isAgentExpired(ag.expiry_disabled, ag.expires_at);
              const expiryBadge = formatExpiryBadge(ag.expiry_disabled, ag.expires_at);
              const agWsId = ag.workspace_id ?? workspaceId;
              const agProfiles = (agWsId ? wsProfilesCache[agWsId] : undefined) ?? profiles;

              const handleStandaloneExpiryUpdate = async (input: {
                expiryDisabled?: boolean;
                expiresInDays?: number;
              }) => {
                if (!onUpdateAgent) return;
                setSavingStandaloneId(ag.id);
                try {
                  await onUpdateAgent(ag.id, input, ag.workspace_id);
                } finally {
                  setSavingStandaloneId(null);
                }
              };

              const lastSeenState: 'connected' | 'muted' | 'warning' | 'danger' = !isActive
                ? 'danger'
                : expired
                  ? 'warning'
                  : isRecentlySeen(ag.last_seen_at)
                    ? 'connected'
                    : 'muted';
              const lastSeenLabel = !isActive
                ? 'Revoked'
                : expired
                  ? 'Expired'
                  : formatLastSeenShort(ag.last_seen_at);
              const lastSeenTitle = ag.last_seen_at
                ? `Last seen ${new Date(ag.last_seen_at).toLocaleString()}`
                : 'Not seen yet';

              const menuItems: RowMenuItem[] = [];
              if (isActive) {
                menuItems.push({
                  label: 'Edit permissions',
                  icon: <Sliders />,
                  onSelect: () => openPermModal(ag),
                });
              }
              if (onViewActivity) {
                menuItems.push({
                  label: 'View activity',
                  icon: <Eye />,
                  onSelect: () => onViewActivity(ag.id),
                });
              }
              menuItems.push({
                label: 'Setup snippets',
                icon: <Link2 />,
                onSelect: () =>
                  setSnippetTarget({
                    name: ag.name,
                    authMode: 'bearer',
                    format: (ag.client_type as ClientFormat) ?? 'curl',
                  }),
              });
              if (isActive && onUpdateAgent) {
                menuItems.push({
                  label: 'Rename agent',
                  icon: <Pencil />,
                  onSelect: () => {
                    setRenameTarget({
                      kind: 'standalone',
                      id: ag.id,
                      currentName: ag.name,
                      workspaceId: ag.workspace_id,
                    });
                    setRenameValue(ag.name);
                  },
                });
                menuItems.push({
                  label: ag.expiry_disabled ? `Enable key expiry (${DEFAULT_EXPIRY_DAYS}d)` : 'Disable key expiry',
                  icon: ag.expiry_disabled ? <Clock /> : <ShieldOff />,
                  disabled: savingStandaloneId === ag.id,
                  separatorBefore: true,
                  onSelect: () =>
                    void handleStandaloneExpiryUpdate(
                      ag.expiry_disabled
                        ? { expiryDisabled: false, expiresInDays: DEFAULT_EXPIRY_DAYS }
                        : { expiryDisabled: true },
                    ),
                });
                if (!ag.expiry_disabled) {
                  menuItems.push({
                    label: `Renew expiry (+${DEFAULT_EXPIRY_DAYS}d)`,
                    icon: <RotateCw />,
                    disabled: savingStandaloneId === ag.id,
                    onSelect: () =>
                      void handleStandaloneExpiryUpdate({
                        expiryDisabled: false,
                        expiresInDays: DEFAULT_EXPIRY_DAYS,
                      }),
                  });
                }
              }
              if (isActive) {
                menuItems.push({
                  label: 'Revoke access',
                  icon: <Unplug />,
                  destructive: true,
                  separatorBefore: true,
                  onSelect: () => setConfirmRevokeAgent(ag),
                });
              }
              if (onDeleteAgent) {
                menuItems.push({
                  label: 'Delete permanently',
                  icon: <Trash2 />,
                  destructive: true,
                  separatorBefore: !isActive,
                  onSelect: () => setConfirmDeleteAgent(ag),
                });
              }

              return (
                <div
                  key={`a-${ag.id}`}
                  className="relative grid grid-cols-1 gap-3 py-3.5 transition-colors hover:bg-muted/35 md:grid-cols-[minmax(220px,1.9fr)_minmax(180px,1.2fr)_116px_40px] md:items-start md:gap-4"
                >
                  <div className="flex items-start gap-3 min-w-0 pr-10 md:pr-0">
                    <div className="mt-0.5 flex size-8 shrink-0 items-center justify-center rounded-lg border border-border/70 bg-background p-1.5">
                      <AgentLogo clientType={ag.client_type} className="size-4" />
                    </div>
                    <div className="min-w-0 flex-1">
                      <div className="truncate text-sm font-semibold text-foreground">{ag.name}</div>
                      <div className="truncate text-xs text-muted-foreground">
                        {surf?.name ?? ag.client_type}
                      </div>
                      <div className="mt-1.5 flex flex-wrap items-center gap-1.5">
                        {isActive ? (
                          <RowTag tone={expiryBadge.tone} title={expiryBadge.title}>
                            {expiryBadge.label}
                          </RowTag>
                        ) : (
                          <RowTag tone="danger">Revoked</RowTag>
                        )}
                      </div>
                    </div>
                  </div>

                  <div className="grid grid-cols-1 gap-2 md:contents">
                    <div className="min-w-0">
                      <span className="mb-1 block text-[11px] font-medium uppercase tracking-wider text-muted-foreground md:hidden">
                        Profile
                      </span>
                      {(() => {
                        const agIsNoAccess = isNoAccessAssignment({
                          profileId: ag.profile_id ?? null,
                          allowedScopes: ag.allowed_scopes,
                          memoryRouting: ag.memory_routing ?? null,
                        });
                        if (isActive && agProfiles.length > 0) {
                          return (
                            <Select
                              aria-label={`Profile for ${ag.name}`}
                              disabled={savingStandaloneId === ag.id}
                              value={ag.profile_id ?? (agIsNoAccess ? '__none__' : '__custom__')}
                              onChange={async (e) => {
                                const nextVal = e.target.value;
                                if (nextVal === '__custom__') {
                                  openPermModal(ag);
                                  return;
                                }
                                setSavingStandaloneId(ag.id);
                                try {
                                  if (nextVal === '__none__') {
                                    await onUpdatePermissions(
                                      ag.id,
                                      {
                                        profileId: null,
                                        preset: 'custom',
                                        allowedScopes: [],
                                        memoryRouting: NO_ACCESS_MEMORY_ROUTING,
                                        allowAccessRequests: false,
                                      },
                                      agWsId,
                                    );
                                  } else {
                                    await onUpdatePermissions(ag.id, { profileId: nextVal }, agWsId);
                                  }
                                } finally {
                                  setSavingStandaloneId(null);
                                }
                              }}
                              className="h-8 w-full border-border/70 bg-transparent text-xs hover:bg-background"
                            >
                              {!ag.profile_id && !agIsNoAccess && (
                                <option value="__custom__">Custom ({presetLabel(ag.preset)})</option>
                              )}
                              {agProfiles.map((p) => (
                                <option key={p.id} value={p.id}>
                                  {p.name}
                                </option>
                              ))}
                              <option value="__none__">No profile (No access)</option>
                            </Select>
                          );
                        }
                        return (
                          <span className="inline-flex h-8 items-center text-xs text-muted-foreground">
                            {ag.profile_name ?? (agIsNoAccess ? 'No profile (No access)' : presetLabel(ag.preset))}
                          </span>
                        );
                      })()}
                    </div>
                    {renderActiveRulesBadges(ag.id, ag.permission_rules, agWsId)}
                  </div>

                  <div className="flex items-center md:h-8">
                    <span className="mr-2 text-[11px] font-medium uppercase tracking-wider text-muted-foreground md:hidden">
                      Last seen:
                    </span>
                    <LastSeenIndicator state={lastSeenState} label={lastSeenLabel} title={lastSeenTitle} />
                  </div>

                  <div className="absolute right-0 top-3.5 md:static md:flex md:justify-end">
                    <RowMenu
                      items={menuItems}
                      ariaLabel={`Actions for ${ag.name}`}
                      className="border-transparent bg-transparent hover:border-border hover:bg-muted"
                    />
                  </div>
                </div>
              );
            })}
          </div>
        </div>
      )}

      {/* Rename Agent Dialog */}
      <Dialog
        open={Boolean(renameTarget)}
        onOpenChange={(v) => {
          if (!v && !savingRename) setRenameTarget(null);
        }}
        className="max-w-md"
      >
        {renameTarget && (
          <form
            onSubmit={async (e) => {
              e.preventDefault();
              const trimmed = renameValue.trim();
              if (!trimmed || trimmed === renameTarget.currentName) {
                setRenameTarget(null);
                return;
              }
              setSavingRename(true);
              try {
                if (renameTarget.kind === 'harness' && onUpdateHarness) {
                  await onUpdateHarness(renameTarget.id, { name: trimmed });
                } else if (renameTarget.kind === 'standalone' && onUpdateAgent) {
                  await onUpdateAgent(renameTarget.id, { name: trimmed }, renameTarget.workspaceId);
                }
                setRenameTarget(null);
              } finally {
                setSavingRename(false);
              }
            }}
            className="flex flex-col gap-4"
          >
            <DialogHeader>
              <DialogTitle>Rename agent</DialogTitle>
              <DialogDescription>
                Choose a clear name to identify this agent in approvals and activity logs.
              </DialogDescription>
            </DialogHeader>
            <div className="flex flex-col gap-1.5">
              <Label htmlFor="rename-agent-input">Agent name</Label>
              <Input
                id="rename-agent-input"
                value={renameValue}
                onChange={(e) => setRenameValue(e.target.value)}
                autoFocus
                maxLength={80}
                required
              />
            </div>
            <div className="flex items-center justify-end gap-2">
              <Button type="button" variant="outline" size="sm" disabled={savingRename} onClick={() => setRenameTarget(null)}>
                Cancel
              </Button>
              <Button type="submit" size="sm" disabled={savingRename || !renameValue.trim()}>
                {savingRename ? 'Saving…' : 'Save name'}
              </Button>
            </div>
          </form>
        )}
      </Dialog>

      {/* Edit Rules Modal for pinned agent (non-backdrop-dismissible) */}
      <Dialog
        open={Boolean(permAgent)}
        closeOnBackdropClick={false}
        className="max-w-4xl max-h-[90vh] flex flex-col p-0 overflow-hidden"
        onOpenChange={(v) => {
          if (!v && !savingPerm) setPermAgent(null);
        }}
      >
        {permAgent && (() => {
          const agentSurf = SURFACES.find((s) => s.type === permAgent.client_type);
          const permProfiles = (permAgent.workspace_id ? wsProfilesCache[permAgent.workspace_id] : undefined) ?? profiles;
          return (
            <>
              <div className="border-b border-border px-4 py-3.5 pr-11 sm:px-6 sm:py-4 sm:pr-12 shrink-0">
                <DialogHeader className="pb-0">
                  <DialogTitle>{permAgent.name} · Rules</DialogTitle>
                  <DialogDescription>
                    Choose a saved profile or turn individual rules on or off for this agent.
                  </DialogDescription>
                </DialogHeader>
              </div>

              <div className="flex-1 overflow-y-auto px-6 py-5 flex flex-col gap-5">
                <div className="flex flex-col gap-2">
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-xs font-semibold">Profile</span>
                    {onManageProfiles && (
                      <button
                        type="button"
                        onClick={() => {
                          setPermAgent(null);
                          onManageProfiles(permAgent.workspace_id);
                        }}
                        className="text-[11px] font-medium text-muted-foreground hover:text-foreground cursor-pointer"
                      >
                        Manage profiles
                      </button>
                    )}
                  </div>

                  <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
                    {permProfiles.map((prof) => {
                      const isSelected = permMode === 'profile' && selectedProfileId === prof.id;
                      return (
                        <button
                          key={prof.id}
                          type="button"
                          onClick={() => {
                            setPermMode('profile');
                            setSelectedProfileId(prof.id);
                            setPermPreset(prof.base_preset);
                            setPermScopes(prof.allowed_scopes ?? ['mcp:tools', 'memory:read', 'skills:read']);
                          }}
                          className={`flex items-start justify-between gap-2 rounded-xl border p-3 text-left transition-colors cursor-pointer ${
                            isSelected ? 'border-primary bg-primary/8' : 'border-border hover:bg-muted/30'
                          }`}
                        >
                          <div className="min-w-0 flex-1">
                            <div className="flex items-center gap-2">
                              <span className="text-xs font-semibold truncate">{prof.name}</span>
                              <Badge variant="outline" className="text-[10px]">
                                {presetLabel(prof.base_preset)}
                              </Badge>
                            </div>
                            {prof.description && (
                              <p className="mt-0.5 text-[11px] text-muted-foreground line-clamp-2">
                                {prof.description}
                              </p>
                            )}
                          </div>
                          {isSelected && <Check className="size-4 shrink-0 text-primary mt-0.5" />}
                        </button>
                      );
                    })}

                    <button
                      type="button"
                      onClick={() => setPermMode('custom')}
                      className={`flex items-start justify-between gap-2 rounded-xl border p-3 text-left transition-colors cursor-pointer ${
                        permMode === 'custom' ? 'border-primary bg-primary/8' : 'border-border hover:bg-muted/30'
                      }`}
                    >
                      <div>
                        <div className="text-xs font-semibold">Custom rules</div>
                        <p className="mt-0.5 text-[11px] text-muted-foreground">
                          Override rules for {agentSurf?.name ?? permAgent.name} only.
                        </p>
                      </div>
                      {permMode === 'custom' && <Check className="size-4 shrink-0 text-primary mt-0.5" />}
                    </button>
                  </div>
                </div>

                {permMode === 'custom' && (
                  <>
                    <div className="flex flex-col gap-2">
                      <span className="text-xs font-semibold">What is allowed</span>
                      <div className="rounded-xl border border-border divide-y divide-border">
                        {(
                          [
                            ['mcp:tools', 'Use connected apps'],
                            ['memory:read', 'Read memory'],
                            ['memory:propose', 'Suggest memory updates'],
                            ['memory:write', 'Write memory directly'],
                            ['skills:read', 'Use skills'],
                          ] as const
                        ).map(([scopeKey, label]) => (
                          <div key={scopeKey} className="flex items-center justify-between px-4 py-2.5 text-xs">
                            <span className="font-medium">{label}</span>
                            <Switch
                              checked={hasScope(scopeKey)}
                              aria-label={label}
                              onCheckedChange={(val) => toggleScope(scopeKey, val)}
                            />
                          </div>
                        ))}
                      </div>
                    </div>

                    {hasScope('mcp:tools') && agentAppGroups.length > 0 && (
                      <div className="flex flex-col gap-2">
                        <span className="text-xs font-semibold">Apps</span>
                        <div className="rounded-xl border border-border divide-y divide-border">
                          {agentAppGroups.map((group) => {
                            const brand = resolveConnectionBrand(group.primary);
                            if (group.accounts.length === 1) {
                              const c = group.primary;
                              const mode = getAppMode(permScopes, c.provider, c.id);
                              const isOn = mode !== 'off';
                              const accInfo = getConnectionAccountIdentity(c);
                              return (
                                <div key={group.appKey} className="flex flex-wrap items-center justify-between gap-2 px-4 py-2.5">
                                  <div className="flex items-center gap-2.5 min-w-0">
                                    <div className="flex size-7 shrink-0 items-center justify-center rounded-md border border-border bg-white/95 dark:bg-muted/60 p-1">
                                      <BrandIcon
                                        name={c.display_name}
                                        domain={brand.domain}
                                        simpleIconSlug={brand.simpleIconSlug}
                                        iconUrl={brand.iconUrl}
                                        className="size-4"
                                      />
                                    </div>
                                    <div className="min-w-0 flex flex-col">
                                      <span className="text-xs font-medium truncate">{c.display_name}</span>
                                      {accInfo.identityLabel && accInfo.identityLabel !== c.display_name && (
                                        <span className="text-[10px] text-muted-foreground truncate">
                                          {accInfo.identityLabel}
                                        </span>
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
                                      onCheckedChange={(val) => setAppMode(c.provider, val ? 'write' : 'off', c.id)}
                                    />
                                  </div>
                                </div>
                              );
                            }

                            const enabledInGroup = group.accounts.filter(
                              (a) => getAppMode(permScopes, a.provider, a.id) !== 'off',
                            );
                            const anyOn = enabledInGroup.length > 0;
                            return (
                              <div key={group.appKey} className="flex flex-col">
                                <div className="flex flex-wrap items-center justify-between gap-2 px-4 py-2.5">
                                  <div className="flex items-center gap-2.5 min-w-0">
                                    <div className="flex size-7 shrink-0 items-center justify-center rounded-md border border-border bg-white/95 dark:bg-muted/60 p-1">
                                      <BrandIcon
                                        name={group.appName}
                                        domain={brand.domain}
                                        simpleIconSlug={brand.simpleIconSlug}
                                        iconUrl={brand.iconUrl}
                                        className="size-4"
                                      />
                                    </div>
                                    <div className="flex flex-wrap items-center gap-1.5 min-w-0">
                                      <span className="text-xs font-semibold truncate">{group.appName}</span>
                                      <RowTag tone={anyOn ? 'accent' : 'neutral'}>
                                        {enabledInGroup.length} of {group.accounts.length} accounts
                                      </RowTag>
                                    </div>
                                  </div>
                                  <Switch
                                    checked={anyOn}
                                    aria-label={`Enable all ${group.appName} accounts`}
                                    onCheckedChange={(val) => setGroupMode(group, val ? 'write' : 'off')}
                                  />
                                </div>
                                <div className="border-t border-border/60 bg-muted/15 divide-y divide-border/50">
                                  {group.accounts.map((acc) => {
                                    const mode = getAppMode(permScopes, acc.provider, acc.id);
                                    const isOn = mode !== 'off';
                                    const accInfo = getConnectionAccountIdentity(acc);
                                    return (
                                      <div key={acc.id} className="flex flex-wrap items-center justify-between gap-2 pl-10 pr-4 py-2">
                                        <div className="min-w-0 flex flex-col">
                                          <div className="flex items-center gap-1.5 min-w-0">
                                            {accInfo.email ? (
                                              <Mail className="size-3 shrink-0 text-muted-foreground/80" />
                                            ) : (
                                              <User className="size-3 shrink-0 text-muted-foreground/80" />
                                            )}
                                            <span className="text-xs font-medium truncate">{acc.display_name}</span>
                                          </div>
                                          {accInfo.identityLabel && accInfo.identityLabel !== acc.display_name && (
                                            <span className="pl-4.5 text-[10px] text-muted-foreground truncate">
                                              {accInfo.identityLabel}
                                            </span>
                                          )}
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
                                            onCheckedChange={(val) => setAppMode(acc.provider, val ? 'write' : 'off', acc.id)}
                                          />
                                        </div>
                                      </div>
                                    );
                                  })}
                                </div>
                              </div>
                            );
                          })}
                        </div>
                      </div>
                    )}

                    {onCreateProfile && (
                      <div className="flex items-center gap-2 rounded-xl border border-dashed border-border p-3">
                        <Input
                          value={saveAsName}
                          onChange={(e) => setSaveAsName(e.target.value)}
                          placeholder="Save these rules as a reusable profile..."
                          className="h-8 text-xs"
                        />
                        <Button
                          type="button"
                          variant="outline"
                          size="sm"
                          disabled={!saveAsName.trim() || savingAsProfile}
                          onClick={async () => {
                            if (!saveAsName.trim()) return;
                            setSavingAsProfile(true);
                            try {
                              const created = await onCreateProfile({
                                name: saveAsName.trim(),
                                description: `Saved from ${permAgent.name}`,
                                basePreset: permPreset,
                                allowedScopes: permScopes,
                              });
                              setSelectedProfileId(created.id);
                              setPermMode('profile');
                              setSaveAsName('');
                            } finally {
                              setSavingAsProfile(false);
                            }
                          }}
                        >
                          {savingAsProfile ? 'Saving…' : 'Save as profile'}
                        </Button>
                      </div>
                    )}
                  </>
                )}
              </div>

              <div className="flex items-center justify-end gap-2 border-t border-border bg-muted/20 px-6 py-3.5 shrink-0">
                <Button type="button" variant="outline" disabled={savingPerm} onClick={() => setPermAgent(null)}>
                  Cancel
                </Button>
                <Button
                  disabled={savingPerm || (permMode === 'profile' && !selectedProfileId)}
                  onClick={async () => {
                    setSavingPerm(true);
                    try {
                      const targetWs = permAgent.workspace_id ?? workspaceId;
                      if (permMode === 'profile' && selectedProfileId) {
                        await onUpdatePermissions(permAgent.id, { profileId: selectedProfileId }, targetWs);
                      } else {
                        await onUpdatePermissions(
                          permAgent.id,
                          {
                            profileId: null,
                            preset: permPreset,
                            allowedScopes: permScopes,
                          },
                          targetWs,
                        );
                      }
                      setPermAgent(null);
                    } finally {
                      setSavingPerm(false);
                    }
                  }}
                >
                  {savingPerm
                    ? 'Saving…'
                    : permMode === 'profile' && chosenProfile
                      ? `Assign "${chosenProfile.name}"`
                      : 'Save rules'}
                </Button>
              </div>
            </>
          );
        })()}
      </Dialog>

      {/* Central Setup & Token Modal */}
      <ClientSnippetModal
        open={Boolean(snippetTarget)}
        onClose={() => setSnippetTarget(null)}
        agentName={snippetTarget?.name ?? 'your AI agent'}
        bearerToken={snippetTarget?.token}
        initialAuthMode={snippetTarget?.authMode}
        initialFormat={snippetTarget?.format}
        workspaceId={workspaceId}
        profiles={profiles}
        onCreateToken={async (input) => {
          const created = await onRegister({
            ...input,
            silentBanner: true,
          });
          if (!created) {
            throw new Error('Failed to create API token');
          }
          return created;
        }}
      />

      <ConfirmDialog
        open={Boolean(confirmRevokeAgent)}
        onOpenChange={(v) => {
          if (!v) setConfirmRevokeAgent(null);
        }}
        title={confirmRevokeAgent ? `Revoke ${confirmRevokeAgent.name}?` : 'Revoke AI agent?'}
        description="This AI agent will immediately lose access to your connected apps and Memory Bank. You can permanently delete it afterwards."
        confirmLabel="Revoke access"
        busyLabel="Revoking…"
        onConfirm={async () => {
          if (!confirmRevokeAgent) return;
          await onRevoke(confirmRevokeAgent.id, confirmRevokeAgent.workspace_id);
        }}
      />

      <ConfirmDialog
        open={Boolean(confirmDeleteAgent)}
        onOpenChange={(v) => {
          if (!v) setConfirmDeleteAgent(null);
        }}
        title={confirmDeleteAgent ? `Delete ${confirmDeleteAgent.name} permanently?` : 'Delete AI agent permanently?'}
        description="This revokes all credentials and permanently removes this agent from Glassgate. This cannot be undone."
        confirmLabel="Delete permanently"
        busyLabel="Deleting…"
        onConfirm={async () => {
          if (!confirmDeleteAgent || !onDeleteAgent) return;
          await onDeleteAgent(confirmDeleteAgent.id, confirmDeleteAgent.workspace_id);
        }}
      />

      <ConfirmDialog
        open={Boolean(confirmRevokeHarness)}
        onOpenChange={(v) => {
          if (!v) setConfirmRevokeHarness(null);
        }}
        title={confirmRevokeHarness ? `Revoke ${confirmRevokeHarness.name}?` : 'Revoke AI agent?'}
        description="This immediately revokes its Glassgate Connect access. You can permanently delete it afterwards."
        confirmLabel="Revoke access"
        busyLabel="Revoking…"
        onConfirm={async () => {
          if (!confirmRevokeHarness || !onRevokeHarness) return;
          await onRevokeHarness(confirmRevokeHarness.id);
        }}
      />

      <ConfirmDialog
        open={Boolean(confirmDeleteHarness)}
        onOpenChange={(v) => {
          if (!v) setConfirmDeleteHarness(null);
        }}
        title={confirmDeleteHarness ? `Delete ${confirmDeleteHarness.name} permanently?` : 'Delete AI agent permanently?'}
        description="This immediately revokes its tokens and permanently removes this agent from Glassgate. This cannot be undone."
        confirmLabel="Delete permanently"
        busyLabel="Deleting…"
        onConfirm={async () => {
          if (!confirmDeleteHarness || !onDeleteHarness) return;
          await onDeleteHarness(confirmDeleteHarness.id);
        }}
      />
    </section>
  );
}
