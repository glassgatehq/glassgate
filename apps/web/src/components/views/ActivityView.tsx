'use client';

import React, { useEffect, useMemo, useState } from 'react';
import {
  Activity,
  ChevronDown,
  ChevronUp,
  Database,
  Eye,
  Loader2,
  Lock,
  Search,
  Shield,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react';
import { GatewayTopology } from '../GatewayTopology';
import type {
  AgentItem,
  ApprovalItem,
  ConnectionItem,
  HarnessItem,
  MemoryVaultItem,
  NavTab,
  PermissionProfileItem,
  ReceiptItem,
  SkillItem,
  WorkspaceToolItem,
} from '../types';
import { BrandIcon, getConnectorBrand } from '../ui/BrandIcon';
import { Badge } from '../ui/badge';
import { Button } from '../ui/button';
import { CopyButton, Empty } from '../ui/primitives-extra';
import {
  CountPill,
  FilterChip,
  ResourceSearchInput,
  RowTag,
} from '../ui/resource-list';
import { Select } from '../ui/select';

function friendlyStage(stage: string): string {
  switch (stage) {
    case 'retrieved_upstream':
      return 'Read';
    case 'delivered_to_agent':
      return 'Shared with AI';
    case 'written_upstream':
      return 'Completed';
    case 'blocked':
      return 'Blocked';
    case 'firewall_passed':
      return 'Firewall passed';
    case 'firewall_redacted':
      return 'Redacted';
    case 'firewall_held':
      return 'Held for approval';
    default:
      return stage;
  }
}

function adapterDisplayName(adapter: string): string {
  if (adapter === 'firewall') return 'Safety Shield';
  if (adapter === 'memory') return 'Memory Bank';
  if (adapter === 'skills') return 'Skills';
  return getConnectorBrand(adapter).name;
}

function presetDisplayName(preset?: string | null): string | null {
  if (!preset) return null;
  if (preset === 'read-only' || preset === 'read_only') return 'Read only';
  if (preset === 'balanced') return 'Ask first';
  if (preset === 'custom') return 'Custom';
  return preset;
}

function isFirewallReceipt(r: ReceiptItem): boolean {
  return r.adapter === 'firewall' || Boolean(r.firewall_meta) || r.stage.startsWith('firewall_');
}

function extractToolInfo(r: ReceiptItem): { key: string; label: string; rawTool: string } {
  const act = r.action || '';
  if (act.startsWith('mcp.')) {
    const parts = act.split('.');
    const provider = parts[1] ?? r.adapter;
    const rawTool = parts.slice(2).join('.') || act;
    return {
      key: `mcp:${provider}:${rawTool}`,
      label: `${adapterDisplayName(provider)} · ${rawTool}`,
      rawTool,
    };
  }
  if (act.startsWith('firewall.')) {
    const sub = act.slice('firewall.'.length);
    return {
      key: `action:${act}`,
      label: `Safety Shield · ${sub}`,
      rawTool: sub,
    };
  }
  const mcpRes = r.resources.find((res) => res.resourceType === 'mcp_tool' && res.resourceId.includes(':'));
  if (mcpRes) {
    const idx = mcpRes.resourceId.indexOf(':');
    const provider = mcpRes.resourceId.slice(0, idx);
    const rawTool = mcpRes.resourceId.slice(idx + 1);
    return {
      key: `mcp:${provider}:${rawTool}`,
      label: `${adapterDisplayName(provider)} · ${rawTool}`,
      rawTool,
    };
  }
  return {
    key: `action:${act}`,
    label: `${adapterDisplayName(r.adapter)} · ${act}`,
    rawTool: act,
  };
}

function formatRelative(iso: string): string {
  const sec = Math.max(0, Math.floor((Date.now() - new Date(iso).getTime()) / 1000));
  if (sec < 10) return 'Just now';
  if (sec < 60) return `${sec}s ago`;
  if (sec < 3600) return `${Math.floor(sec / 60)}m ago`;
  if (sec < 86400) return `${Math.floor(sec / 3600)}h ago`;
  return new Date(iso).toLocaleDateString();
}

function dayGroupLabel(iso: string): string {
  const d = new Date(iso);
  const now = new Date();
  const startOfToday = new Date(now.getFullYear(), now.getMonth(), now.getDate()).getTime();
  const startOfItem = new Date(d.getFullYear(), d.getMonth(), d.getDate()).getTime();
  const diffDays = Math.round((startOfToday - startOfItem) / 86_400_000);
  if (diffDays === 0) return 'Today';
  if (diffDays === 1) return 'Yesterday';
  return d.toLocaleDateString(undefined, { weekday: 'short', month: 'short', day: 'numeric' });
}

type StageTab = 'all' | 'reads' | 'writes' | 'firewall' | 'blocked';

export function ActivityView({
  workspaceId,
  standaloneAgents = [],
  receipts,
  totalReceiptsCount,
  hasMoreReceipts = false,
  activityLimit = 50,
  loadingLimit = false,
  onChangeActivityLimit,
  harnesses = [],
  agents = [],
  profiles = [],
  tools = [],
  connections = [],
  memoryVaults = [],
  skills = [],
  approvals = [],
  lockedDown = false,
  advancedReceipts,
  onToggleAdvanced,
  liveMode = true,
  liveConnected = false,
  onToggleLiveMode,
  onRefresh: _onRefresh,
  onNavigate,
  onAddAgent,
  onAddConnection,
  onAddSkill,
  initialAgentFilter,
}: {
  workspaceId?: string;
  standaloneAgents?: AgentItem[];
  receipts: ReceiptItem[];
  totalReceiptsCount?: number;
  hasMoreReceipts?: boolean;
  activityLimit?: number | 'all';
  loadingLimit?: boolean;
  onChangeActivityLimit?: (limit: number | 'all') => Promise<void> | void;
  harnesses?: HarnessItem[];
  agents?: AgentItem[];
  profiles?: PermissionProfileItem[];
  tools?: WorkspaceToolItem[];
  connections?: ConnectionItem[];
  memoryVaults?: MemoryVaultItem[];
  skills?: SkillItem[];
  approvals?: ApprovalItem[];
  lockedDown?: boolean;
  advancedReceipts: boolean;
  onToggleAdvanced: () => void;
  liveMode?: boolean;
  liveConnected?: boolean;
  onToggleLiveMode?: () => void;
  onRefresh?: () => void;
  onNavigate?: (tab: NavTab) => void;
  onAddAgent?: () => void;
  onAddConnection?: () => void;
  onAddSkill?: () => void;
  initialAgentFilter?: string | null;
}) {
  const [search, setSearch] = useState('');
  const [stageTab, setStageTab] = useState<StageTab>('all');
  const [agentFilter, setAgentFilter] = useState<string>(initialAgentFilter || 'all');
  const [profileFilter, setProfileFilter] = useState<string>('all');
  const [adapterFilter, setAdapterFilter] = useState<string>('all');
  const [toolFilter, setToolFilter] = useState<string>('all');
  const [expandedRowIds, setExpandedRowIds] = useState<Record<string, boolean>>({});

  useEffect(() => {
    if (initialAgentFilter) {
      setAgentFilter(initialAgentFilter);
    }
  }, [initialAgentFilter]);

  const profileNameMap = useMemo(() => {
    const map = new Map<string, string>();
    for (const p of profiles) {
      map.set(p.id, p.name);
    }
    return map;
  }, [profiles]);

  // Build lookup map for agent_id -> agent name, clientType, and profile metadata
  const agentLookup = useMemo(() => {
    const map = new Map<
      string,
      {
        name: string;
        clientType: string;
        profileKey: string | null;
        profileName: string | null;
      }
    >();

    const toProfileInfo = (
      profileId?: string | null,
      profileName?: string | null,
      preset?: string | null,
    ) => {
      if (profileId) {
        return {
          profileKey: `profile:${profileId}`,
          profileName: profileName ?? profileNameMap.get(profileId) ?? presetDisplayName(preset) ?? 'Profile',
        };
      }
      const pName = presetDisplayName(preset);
      return {
        profileKey: preset ? `preset:${preset}` : null,
        profileName: pName,
      };
    };

    for (const a of agents) {
      const pi = toProfileInfo(a.profile_id, a.profile_name, a.preset);
      map.set(a.id, { name: a.name, clientType: a.client_type, ...pi });
    }
    for (const a of standaloneAgents) {
      const existing = map.get(a.id);
      const pi = toProfileInfo(a.profile_id, a.profile_name, a.preset);
      map.set(a.id, {
        name: existing?.name ?? a.name,
        clientType: existing?.clientType ?? a.client_type,
        profileKey: existing?.profileKey ?? pi.profileKey,
        profileName: existing?.profileName ?? pi.profileName,
      });
    }
    for (const h of harnesses) {
      const effBinding =
        (workspaceId ? h.bindings.find((b) => b.workspace_id === workspaceId) : null) ??
        h.effective_binding ??
        h.bindings[0] ??
        null;
      const hPi = toProfileInfo(effBinding?.profile_id, effBinding?.profile_name, effBinding?.preset);
      map.set(h.id, { name: h.name, clientType: h.client_type, ...hPi });
      for (const b of h.bindings) {
        const bPi = toProfileInfo(b.profile_id, b.profile_name, b.preset);
        map.set(b.agent_id, { name: h.name, clientType: h.client_type, ...bPi });
      }
    }
    for (const r of receipts) {
      if (!r.agent_id) continue;
      const existing = map.get(r.agent_id);
      const rPi = toProfileInfo(r.agent_profile_id, r.agent_profile_name, r.agent_preset);
      if (!existing) {
        map.set(r.agent_id, {
          name: r.agent_name ?? `Agent ${r.agent_id.slice(0, 6)}`,
          clientType: r.agent_client_type ?? 'custom',
          ...rPi,
        });
      } else if (!existing.profileKey && rPi.profileKey) {
        map.set(r.agent_id, { ...existing, ...rPi });
      }
    }
    return map;
  }, [agents, standaloneAgents, harnesses, receipts, profileNameMap, workspaceId]);

  const resolveReceiptProfile = (r: ReceiptItem): { key: string | null; label: string | null } => {
    if (r.agent_profile_id) {
      return {
        key: `profile:${r.agent_profile_id}`,
        label: r.agent_profile_name ?? profileNameMap.get(r.agent_profile_id) ?? presetDisplayName(r.agent_preset) ?? 'Profile',
      };
    }
    if (r.agent_id) {
      const meta = agentLookup.get(r.agent_id);
      if (meta?.profileKey) {
        return { key: meta.profileKey, label: meta.profileName };
      }
    }
    if (r.agent_preset) {
      return {
        key: `preset:${r.agent_preset}`,
        label: presetDisplayName(r.agent_preset),
      };
    }
    return { key: null, label: null };
  };

  const counts = useMemo(() => {
    let reads = 0;
    let writes = 0;
    let firewall = 0;
    let blocked = 0;
    for (const r of receipts) {
      if (isFirewallReceipt(r)) firewall++;
      if (r.stage === 'blocked') blocked++;
      else if (r.stage === 'written_upstream') writes++;
      else if (!isFirewallReceipt(r)) reads++;
    }
    return { all: receipts.length, reads, writes, firewall, blocked };
  }, [receipts]);

  const uniqueAdapters = useMemo(() => {
    const set = new Set<string>();
    for (const r of receipts) {
      if (r.adapter) set.add(r.adapter);
    }
    for (const c of connections) {
      if (c.status === 'active' && c.provider) set.add(c.provider);
    }
    return Array.from(set).sort((a, b) => adapterDisplayName(a).localeCompare(adapterDisplayName(b)));
  }, [receipts, connections]);

  const availableAgents = useMemo(() => {
    const options = new Map<string, string>();
    const harnessAgentIds = new Set(harnesses.flatMap((h) => h.bindings.map((b) => b.agent_id)));

    for (const h of harnesses) {
      options.set(h.id, h.name);
    }
    for (const a of agents) {
      if (!harnessAgentIds.has(a.id)) {
        options.set(a.id, a.name);
      }
    }
    for (const r of receipts) {
      if (!r.agent_id) continue;
      if (harnessAgentIds.has(r.agent_id)) {
        const ownerHarness = harnesses.find((h) => h.bindings.some((b) => b.agent_id === r.agent_id));
        if (ownerHarness) {
          options.set(ownerHarness.id, ownerHarness.name);
          continue;
        }
      }
      if (!options.has(r.agent_id)) {
        const resolved = agentLookup.get(r.agent_id);
        options.set(r.agent_id, resolved?.name ?? r.agent_name ?? `Agent ${r.agent_id.slice(0, 6)}`);
      }
    }
    if (agentFilter !== 'all' && !options.has(agentFilter)) {
      const resolved = agentLookup.get(agentFilter);
      if (resolved) options.set(agentFilter, resolved.name);
    }
    return Array.from(options.entries()).sort((a, b) => a[1].localeCompare(b[1]));
  }, [harnesses, agents, receipts, agentLookup, agentFilter]);

  const availableProfiles = useMemo(() => {
    const options = new Map<string, string>();
    for (const p of profiles) {
      options.set(`profile:${p.id}`, p.name);
    }
    for (const r of receipts) {
      const rp = resolveReceiptProfile(r);
      if (rp.key && rp.label && !options.has(rp.key)) {
        options.set(rp.key, rp.label);
      }
    }
    return Array.from(options.entries()).sort((a, b) => a[1].localeCompare(b[1]));
  }, [profiles, receipts, agentLookup, profileNameMap]);

  const availableTools = useMemo(() => {
    const options = new Map<string, { label: string; adapter: string }>();
    for (const t of tools) {
      if (adapterFilter !== 'all' && t.provider !== adapterFilter) continue;
      const key = `mcp:${t.provider}:${t.raw_name}`;
      options.set(key, {
        label: `${adapterDisplayName(t.provider)} · ${t.raw_name}`,
        adapter: t.provider,
      });
    }
    for (const r of receipts) {
      if (adapterFilter !== 'all' && r.adapter !== adapterFilter) continue;
      const info = extractToolInfo(r);
      if (!options.has(info.key)) {
        options.set(info.key, { label: info.label, adapter: r.adapter });
      }
    }
    return Array.from(options.entries()).sort((a, b) => a[1].label.localeCompare(b[1].label));
  }, [tools, receipts, adapterFilter]);

  useEffect(() => {
    if (toolFilter !== 'all' && !availableTools.some(([k]) => k === toolFilter)) {
      setToolFilter('all');
    }
  }, [availableTools, toolFilter]);

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    const matchedAgentIds = new Set<string>();
    if (agentFilter !== 'all') {
      matchedAgentIds.add(agentFilter);
      const harnessMatch = harnesses.find((h) => h.id === agentFilter);
      if (harnessMatch) {
        for (const b of harnessMatch.bindings) matchedAgentIds.add(b.agent_id);
      }
    }
    return receipts.filter((r) => {
      if (stageTab === 'blocked' && r.stage !== 'blocked') return false;
      if (stageTab === 'firewall' && !isFirewallReceipt(r)) return false;
      if (stageTab === 'writes' && r.stage !== 'written_upstream') return false;
      if (stageTab === 'reads' && (r.stage === 'blocked' || r.stage === 'written_upstream' || isFirewallReceipt(r))) return false;
      if (agentFilter !== 'all' && (!r.agent_id || !matchedAgentIds.has(r.agent_id))) return false;
      if (profileFilter !== 'all') {
        const rp = resolveReceiptProfile(r);
        if (rp.key !== profileFilter) return false;
      }
      if (adapterFilter !== 'all' && r.adapter !== adapterFilter) return false;
      if (toolFilter !== 'all') {
        const info = extractToolInfo(r);
        if (info.key !== toolFilter) return false;
      }
      if (!q) return true;
      const agentName = r.agent_id ? (agentLookup.get(r.agent_id)?.name ?? r.agent_name ?? '').toLowerCase() : '';
      const profLabel = (resolveReceiptProfile(r).label ?? '').toLowerCase();
      const toolLabel = extractToolInfo(r).label.toLowerCase();
      return (
        r.plain_summary.toLowerCase().includes(q) ||
        r.action.toLowerCase().includes(q) ||
        r.adapter.toLowerCase().includes(q) ||
        adapterDisplayName(r.adapter).toLowerCase().includes(q) ||
        agentName.includes(q) ||
        profLabel.includes(q) ||
        toolLabel.includes(q) ||
        r.resources.some((res) => res.displayLabel.toLowerCase().includes(q))
      );
    });
  }, [
    receipts,
    search,
    stageTab,
    agentFilter,
    profileFilter,
    adapterFilter,
    toolFilter,
    agentLookup,
    harnesses,
  ]);

  const groupedByDay = useMemo(() => {
    const groups: Array<{ label: string; items: ReceiptItem[] }> = [];
    for (const item of filtered) {
      const label = dayGroupLabel(item.created_at);
      const last = groups[groups.length - 1];
      if (last && last.label === label) {
        last.items.push(item);
      } else {
        groups.push({ label, items: [item] });
      }
    }
    return groups;
  }, [filtered]);

  const activeFilterCount =
    (stageTab !== 'all' ? 1 : 0) +
    (agentFilter !== 'all' ? 1 : 0) +
    (profileFilter !== 'all' ? 1 : 0) +
    (adapterFilter !== 'all' ? 1 : 0) +
    (toolFilter !== 'all' ? 1 : 0);

  const hasActiveFilters = Boolean(search.trim()) || activeFilterCount > 0;
  const knownTotal = Math.max(totalReceiptsCount ?? receipts.length, receipts.length);

  function resetDropdownFilters() {
    setStageTab('all');
    setAgentFilter('all');
    setProfileFilter('all');
    setAdapterFilter('all');
    setToolFilter('all');
  }

  function clearAllFilters() {
    setSearch('');
    resetDropdownFilters();
  }

  return (
    <section className="flex flex-col gap-5">
      {/* Header */}
      <div className="flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between">
        <div className="min-w-0 flex-1">
          <div className="flex flex-wrap items-center gap-2.5">
            <h1 className="text-2xl font-semibold tracking-tight text-foreground">Activity Log</h1>
            <span
              className="inline-flex items-center gap-1 rounded-full border border-emerald-500/30 bg-emerald-500/5 px-2.5 py-0.5 text-[11px] font-medium text-emerald-700 dark:text-emerald-400"
              title="Zero Data Retention: tool call arguments and responses are never stored."
            >
              <Lock className="size-3" />
              Zero Data Retention
            </span>
          </div>
          <p className="mt-1 text-sm text-muted-foreground">
            Track every agent action, tool call, profile context, firewall check, and approval.
          </p>
        </div>

        <Button
          variant={advancedReceipts ? 'default' : 'outline'}
          size="sm"
          onClick={onToggleAdvanced}
          className="h-9 shrink-0 self-start sm:self-auto"
        >
          <Eye className="size-3.5" />
          {advancedReceipts ? 'Hide technical details' : 'Technical details'}
        </Button>
      </div>

      {/* Collapsible Live Gateway Topology Graph */}
      {onNavigate && (
        <GatewayTopology
          workspaceId={workspaceId}
          harnesses={harnesses}
          agents={agents}
          connections={connections}
          memoryVaults={memoryVaults}
          skills={skills}
          approvals={approvals}
          receipts={receipts}
          lockedDown={lockedDown}
          liveMode={liveMode}
          liveConnected={liveConnected}
          onToggleLiveMode={onToggleLiveMode}
          storageKey="activity"
          defaultCollapsed
          hideActivityLink
          onNavigate={onNavigate}
          onAddAgent={onAddAgent}
          onAddConnection={onAddConnection}
          onAddSkill={onAddSkill}
        />
      )}

      {/* Search, Direct Agent/Profile/App/Tool Filters, Stage Tabs & Event Limit */}
      <div className="flex flex-col gap-2.5">
        <div className="flex flex-col gap-2 xl:flex-row xl:items-center">
          <ResourceSearchInput
            value={search}
            onChange={setSearch}
            placeholder="Search activity, agents, tools, profiles, or resources..."
            ariaLabel="Search activity"
            className="xl:w-72 xl:shrink-0"
          />

          <div className="grid flex-1 grid-cols-2 gap-2 sm:grid-cols-4">
            <Select
              value={agentFilter}
              onChange={(e) => setAgentFilter(e.target.value)}
              aria-label="Filter by AI agent"
              className="h-9 text-xs"
            >
              <option value="all">All agents</option>
              {availableAgents.map(([id, label]) => (
                <option key={id} value={id}>
                  {label}
                </option>
              ))}
            </Select>

            <Select
              value={profileFilter}
              onChange={(e) => setProfileFilter(e.target.value)}
              aria-label="Filter by security profile"
              className="h-9 text-xs"
            >
              <option value="all">All profiles</option>
              {availableProfiles.map(([key, label]) => (
                <option key={key} value={key}>
                  {label}
                </option>
              ))}
            </Select>

            <Select
              value={adapterFilter}
              onChange={(e) => setAdapterFilter(e.target.value)}
              aria-label="Filter by app"
              className="h-9 text-xs"
            >
              <option value="all">All apps</option>
              {uniqueAdapters.map((ad) => (
                <option key={ad} value={ad}>
                  {adapterDisplayName(ad)}
                </option>
              ))}
            </Select>

            <Select
              value={toolFilter}
              onChange={(e) => setToolFilter(e.target.value)}
              aria-label="Filter by tool"
              className="h-9 text-xs"
            >
              <option value="all">All tools</option>
              {availableTools.map(([key, info]) => (
                <option key={key} value={key}>
                  {info.label}
                </option>
              ))}
            </Select>
          </div>
        </div>

        {/* Type filter tabs + Limit selector */}
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex flex-wrap items-center gap-1.5">
            {(
              [
                ['all', `All (${counts.all})`],
                ['reads', `Reads (${counts.reads})`],
                ['writes', `Changes (${counts.writes})`],
                ['firewall', `Firewall (${counts.firewall})`],
                ['blocked', `Blocked (${counts.blocked})`],
              ] as const
            ).map(([val, label]) => (
              <button
                key={val}
                type="button"
                onClick={() => setStageTab(val)}
                className={`rounded-md border px-2.5 py-1 text-xs font-medium transition-colors cursor-pointer ${
                  stageTab === val
                    ? 'border-primary bg-primary/10 text-primary'
                    : 'border-border bg-background text-muted-foreground hover:text-foreground'
                }`}
              >
                {label}
              </button>
            ))}
          </div>

          {onChangeActivityLimit && (
            <div className="flex items-center gap-1.5 text-xs text-muted-foreground">
              <span>Show:</span>
              <div className="inline-flex rounded-lg border border-border bg-background p-0.5">
                {(
                  [
                    [50, '50'],
                    [200, '200'],
                    ['all', knownTotal > 50 ? `All (${knownTotal})` : 'All'],
                  ] as const
                ).map(([val, label]) => {
                  const active = activityLimit === val;
                  return (
                    <button
                      key={String(val)}
                      type="button"
                      disabled={loadingLimit}
                      data-testid={`activity-limit-${val}`}
                      onClick={() => void onChangeActivityLimit(val)}
                      className={`rounded-md px-2 py-0.5 text-[11px] font-medium transition-colors cursor-pointer ${
                        active
                          ? 'bg-primary text-primary-foreground'
                          : 'text-muted-foreground hover:text-foreground'
                      }`}
                    >
                      {label}
                    </button>
                  );
                })}
              </div>
              {loadingLimit && <Loader2 className="size-3.5 animate-spin text-muted-foreground" />}
            </div>
          )}
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <CountPill
            filtered={filtered.length}
            total={knownTotal}
            singular="event"
            plural="events"
            isFiltered={hasActiveFilters || knownTotal > receipts.length}
          />
          {hasMoreReceipts && onChangeActivityLimit && activityLimit !== 'all' && (
            <button
              type="button"
              disabled={loadingLimit}
              onClick={() => void onChangeActivityLimit('all')}
              className="rounded-md border border-border bg-background px-2 py-0.5 text-[11px] font-medium text-primary hover:bg-primary/5 transition-colors cursor-pointer"
            >
              Load all {knownTotal} events
            </button>
          )}
          {stageTab !== 'all' && (
            <FilterChip
              label={`Type: ${stageTab === 'reads' ? 'Reads' : stageTab === 'writes' ? 'Changes' : stageTab === 'firewall' ? 'Firewall' : 'Blocked'}`}
              onRemove={() => setStageTab('all')}
            />
          )}
          {agentFilter !== 'all' && (
            <FilterChip
              label={`Agent: ${availableAgents.find(([id]) => id === agentFilter)?.[1] ?? 'Agent'}`}
              onRemove={() => setAgentFilter('all')}
            />
          )}
          {profileFilter !== 'all' && (
            <FilterChip
              label={`Profile: ${availableProfiles.find(([k]) => k === profileFilter)?.[1] ?? 'Profile'}`}
              onRemove={() => setProfileFilter('all')}
            />
          )}
          {adapterFilter !== 'all' && (
            <FilterChip
              label={`App: ${adapterDisplayName(adapterFilter)}`}
              onRemove={() => setAdapterFilter('all')}
            />
          )}
          {toolFilter !== 'all' && (
            <FilterChip
              label={`Tool: ${availableTools.find(([k]) => k === toolFilter)?.[1].label ?? toolFilter}`}
              onRemove={() => setToolFilter('all')}
            />
          )}
          {hasActiveFilters && (
            <button
              type="button"
              onClick={clearAllFilters}
              className="text-xs font-medium text-muted-foreground hover:text-foreground cursor-pointer"
            >
              Clear all
            </button>
          )}
        </div>
      </div>

      {/* Activity Feed */}
      {filtered.length === 0 ? (
        hasActiveFilters ? (
          <Empty
            icon={<Search className="size-5" />}
            title="No matching activity"
            description={
              hasMoreReceipts && onChangeActivityLimit && activityLimit !== 'all'
                ? `No matches in the newest ${receipts.length} events (${knownTotal} total). Try loading all events or clearing your filters.`
                : 'Try clearing your search or changing the filters above.'
            }
            action={
              <div className="flex flex-wrap items-center justify-center gap-2">
                {hasMoreReceipts && onChangeActivityLimit && activityLimit !== 'all' && (
                  <Button size="sm" onClick={() => void onChangeActivityLimit('all')}>
                    Load all {knownTotal} events
                  </Button>
                )}
                <Button variant="outline" size="sm" onClick={clearAllFilters}>
                  Reset filters
                </Button>
              </div>
            }
          />
        ) : (
          <Empty
            icon={<Activity className="size-5" />}
            title="No activity yet"
            description={
              liveMode
                ? 'Live stream is listening. Every AI tool call, Memory read, and approval appears here automatically.'
                : 'Live stream is paused. Turn on Live stream or click Refresh to check for new AI activity.'
            }
          />
        )
      ) : (
        <div className="flex flex-col gap-5">
          {groupedByDay.map((group) => (
            <div key={group.label} className="flex flex-col gap-2">
              <div className="flex items-center justify-between">
                <span className="text-[11px] font-medium uppercase tracking-wider text-muted-foreground">
                  {group.label}
                </span>
                <span className="text-[11px] text-muted-foreground tabular-nums">
                  {group.items.length} {group.items.length === 1 ? 'event' : 'events'}
                </span>
              </div>

              <div className="divide-y divide-border/70 border-t border-b border-border/70">
                {group.items.map((r) => {
                  const ageSec = (Date.now() - new Date(r.created_at).getTime()) / 1000;
                  const isBrandNew = liveMode && ageSec >= 0 && ageSec < 25;
                  const adapterName = adapterDisplayName(r.adapter);
                  const brand = getConnectorBrand(r.adapter);
                  const agentMeta = r.agent_id ? agentLookup.get(r.agent_id) : undefined;
                  const resolvedProfile = resolveReceiptProfile(r);
                  const toolInfo = extractToolInfo(r);
                  const isRowExpanded = advancedReceipts || Boolean(expandedRowIds[r.id]);

                  return (
                    <div
                      key={r.id}
                      className={`flex flex-col transition-colors ${isBrandNew ? 'bg-primary/[0.03]' : ''}`}
                    >
                      <button
                        type="button"
                        onClick={() =>
                          setExpandedRowIds((prev) => ({ ...prev, [r.id]: !prev[r.id] }))
                        }
                        className="flex w-full flex-col gap-2 px-1 py-3.5 sm:px-2 text-left hover:bg-muted/35 transition-colors cursor-pointer"
                      >
                        <div className="flex flex-col gap-2 sm:flex-row sm:items-center sm:justify-between sm:gap-3">
                          <div className="flex items-start gap-3 min-w-0 flex-1">
                            <div className="mt-0.5 flex size-8 shrink-0 items-center justify-center rounded-lg border border-border/70 bg-white/95 dark:bg-muted/60 p-1.5">
                              {r.adapter === 'firewall' ? (
                                r.stage === 'blocked' ? (
                                  <ShieldAlert className="size-4 text-destructive" />
                                ) : r.stage === 'firewall_passed' ? (
                                  <ShieldCheck className="size-4 text-emerald-600 dark:text-emerald-400" />
                                ) : (
                                  <Shield className="size-4 text-amber-500" />
                                )
                              ) : r.adapter === 'memory' ? (
                                <Database className="size-4 text-primary" />
                              ) : (
                                <BrandIcon
                                  name={adapterName}
                                  domain={brand.domain}
                                  simpleIconSlug={brand.simpleIconSlug}
                                  className="size-4"
                                />
                              )}
                            </div>

                            <div className="flex flex-col gap-1 min-w-0 flex-1">
                              <span className="text-sm font-medium leading-snug text-foreground break-words">
                                {r.plain_summary}
                              </span>

                              <div className="flex flex-wrap items-center gap-1.5 text-xs text-muted-foreground">
                                {agentMeta && (
                                  <>
                                    <span className="font-medium text-foreground/80">{agentMeta.name}</span>
                                    {resolvedProfile.label && (
                                      <span className="rounded bg-muted px-1.5 py-0.5 text-[10px] font-medium text-muted-foreground">
                                        {resolvedProfile.label}
                                      </span>
                                    )}
                                    <span>·</span>
                                  </>
                                )}
                                <span>{adapterName}</span>
                                <span>·</span>
                                <span className="font-mono text-[11px]">{toolInfo.rawTool}</span>
                                {r.resources.length > 0 && (
                                  <>
                                    <span>·</span>
                                    <span className="font-mono text-[11px] truncate max-w-full sm:max-w-[260px]">
                                      {r.resources
                                        .slice(0, 2)
                                        .map((res) => res.displayLabel)
                                        .join(', ')}
                                      {r.resources.length > 2 ? ` +${r.resources.length - 2}` : ''}
                                    </span>
                                  </>
                                )}
                              </div>
                            </div>
                          </div>

                          <div className="flex items-center justify-between sm:justify-end gap-2 pl-11 sm:pl-0 shrink-0">
                            <div className="flex items-center gap-1.5">
                              {isBrandNew && <RowTag tone="accent">New</RowTag>}
                              <RowTag
                                tone={
                                  r.stage === 'blocked'
                                    ? 'danger'
                                    : r.stage === 'firewall_held' || r.stage === 'firewall_redacted'
                                      ? 'warning'
                                      : r.stage === 'written_upstream'
                                        ? 'accent'
                                        : 'neutral'
                                }
                              >
                                {r.stage === 'blocked' && <ShieldAlert className="size-3" />}
                                {r.stage === 'firewall_passed' && <ShieldCheck className="size-3 text-emerald-600 dark:text-emerald-400" />}
                                {friendlyStage(r.stage)}
                              </RowTag>
                            </div>
                            <div className="flex items-center gap-1.5">
                              <span
                                className="text-xs text-muted-foreground tabular-nums min-w-[44px] text-right"
                                title={new Date(r.created_at).toLocaleString()}
                              >
                                {formatRelative(r.created_at)}
                              </span>
                              {isRowExpanded ? (
                                <ChevronUp className="size-3.5 text-muted-foreground" />
                              ) : (
                                <ChevronDown className="size-3.5 text-muted-foreground" />
                              )}
                            </div>
                          </div>
                        </div>
                      </button>

                      {isRowExpanded && (
                        <div className="border-t border-border/60 bg-muted/25 px-3 py-3 sm:px-4 sm:pl-14 flex flex-col gap-3 text-xs">
                          <div className="grid grid-cols-2 gap-x-4 gap-y-2 sm:grid-cols-4">
                            <div>
                              <div className="text-[10px] uppercase tracking-wider text-muted-foreground">Source</div>
                              <div className="font-medium text-foreground">{adapterName}</div>
                            </div>
                            <div>
                              <div className="text-[10px] uppercase tracking-wider text-muted-foreground">Action / Tool</div>
                              <div className="font-mono text-[11px] text-foreground break-all">{r.action}</div>
                            </div>
                            <div>
                              <div className="text-[10px] uppercase tracking-wider text-muted-foreground">
                                {r.firewall_meta ? 'Engine & Speed' : 'Destination'}
                              </div>
                              <div className="font-mono text-[11px] text-foreground break-all">
                                {r.firewall_meta
                                  ? `${r.firewall_meta.model || r.firewall_meta.provider} · ${r.firewall_meta.latency_ms}ms`
                                  : r.destination}
                              </div>
                            </div>
                            <div>
                              <div className="text-[10px] uppercase tracking-wider text-muted-foreground">
                                {resolvedProfile.label ? 'Profile & Outcome' : 'Outcome'}
                              </div>
                              <div className="font-medium text-foreground">
                                {resolvedProfile.label ? `${resolvedProfile.label} · ` : ''}
                                {r.firewall_meta
                                  ? `${r.firewall_meta.outcome}${typeof r.firewall_meta.score === 'number' ? ` (${Math.round(r.firewall_meta.score * 100)}%)` : ''}`
                                  : r.result_status}
                              </div>
                            </div>
                          </div>

                          {r.resources.length > 0 && (
                            <div className="flex flex-wrap gap-1.5">
                              {r.resources.map((res, idx) => (
                                <Badge key={idx} variant="outline" className="font-mono text-[11px] max-w-full truncate">
                                  {res.accessKind}: {res.displayLabel}
                                </Badge>
                              ))}
                            </div>
                          )}

                          {r.agent_reported_reason && (
                            <div className="rounded-lg border border-border/60 bg-background/70 px-2.5 py-1.5 text-[11px] text-foreground/90">
                              <span className="font-medium text-muted-foreground">Agent note: </span>
                              {r.agent_reported_reason}
                            </div>
                          )}

                          <div className="flex flex-wrap items-center justify-between gap-2 border-t border-border/50 pt-2 text-[11px] text-muted-foreground">
                            <span className="inline-flex items-center gap-1.5">
                              <Lock className="size-3 text-emerald-600 dark:text-emerald-400 shrink-0" />
                              Zero Data Retention · Tool payloads not stored
                              {r.firewall_meta && r.firewall_meta.tokens_evaluated > 0
                                ? ` · ${r.firewall_meta.tokens_evaluated} tokens screened`
                                : ''}
                            </span>
                            <div className="flex items-center gap-2 font-mono">
                              <span className="truncate max-w-[180px]" title={r.trace_id}>
                                trace: {r.trace_id.slice(0, 14)}…
                              </span>
                              <CopyButton value={r.trace_id} label="Copy trace ID" />
                            </div>
                          </div>
                        </div>
                      )}
                    </div>
                  );
                })}
              </div>
            </div>
          ))}

          {hasMoreReceipts && onChangeActivityLimit && activityLimit !== 'all' && (
            <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-border bg-muted/20 px-4 py-3 text-xs">
              <span className="text-muted-foreground">
                Showing the newest <strong className="text-foreground">{receipts.length}</strong> of{' '}
                <strong className="text-foreground">{knownTotal}</strong> events.
              </span>
              <div className="flex items-center gap-2">
                {receipts.length < 200 && knownTotal > 50 && (
                  <Button
                    type="button"
                    size="sm"
                    variant="outline"
                    disabled={loadingLimit}
                    onClick={() => void onChangeActivityLimit(200)}
                  >
                    Load 200
                  </Button>
                )}
                <Button
                  type="button"
                  size="sm"
                  disabled={loadingLimit}
                  onClick={() => void onChangeActivityLimit('all')}
                >
                  {loadingLimit ? 'Loading…' : `Show all ${knownTotal} events`}
                </Button>
              </div>
            </div>
          )}
        </div>
      )}
    </section>
  );
}
