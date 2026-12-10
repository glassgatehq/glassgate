'use client';

import React, { useEffect, useMemo, useRef, useState } from 'react';
import {
  ChevronDown,
  ChevronUp,
  Database,
  FileCode2,
  Lock,
  Plus,
  ShieldCheck,
  Store,
  X,
} from 'lucide-react';
import type {
  AgentItem,
  ApprovalItem,
  ConnectionItem,
  HarnessItem,
  MemoryRoutingRule,
  MemoryVaultItem,
  NavTab,
  ReceiptItem,
  SkillItem,
} from './types';
import { AgentLogo } from './ui/AgentLogo';
import { BrandIcon, BrandMark, resolveConnectionBrand } from './ui/BrandIcon';
import { Switch } from './ui/switch';
import {
  reconcileSlotLayout,
  targetMatchesApproval,
  targetMatchesReceipt,
  type SlotSwapState,
  type TargetNodeItem,
} from './topology-layout';
import { isNoAccessAssignment } from '../lib/grants';

function distributeX(count: number, minX = 88, maxX = 712, centerX = 400): number[] {
  if (count <= 0) return [];
  if (count === 1) return [centerX];
  const step = (maxX - minX) / (count - 1);
  return Array.from({ length: count }, (_, i) => minX + i * step);
}

function shortPreset(preset?: string | null): string {
  if (!preset) return 'Blocked';
  if (preset === 'read-only' || preset === 'read_only') return 'View only';
  if (preset === 'balanced') return 'Ask first';
  return 'Custom';
}

const ACTIVE_TRAFFIC_WINDOW_MS = 8_000;
const MAX_DIRECT_TOP = 6;
const MAX_DIRECT_BOTTOM = 6;

function isFirewallReceipt(r: ReceiptItem): boolean {
  return r.adapter === 'firewall' || Boolean(r.firewall_meta) || r.stage.startsWith('firewall_');
}

function parseUrlHost(url?: string | null): string | null {
  if (!url) return null;
  try {
    return new URL(url).host;
  } catch {
    return null;
  }
}

export function GatewayTopology({
  workspaceId,
  harnesses,
  agents,
  connections,
  memoryVaults = [],
  skills = [],
  approvals,
  receipts,
  lockedDown,
  liveMode = true,
  liveConnected = false,
  onToggleLiveMode,
  storageKey,
  defaultCollapsed = false,
  hideActivityLink: _hideActivityLink = false,
  onNavigate,
  onAddAgent,
  onAddConnection,
  onAddSkill,
}: {
  workspaceId?: string;
  harnesses: HarnessItem[];
  agents: AgentItem[];
  connections: ConnectionItem[];
  memoryVaults?: MemoryVaultItem[];
  skills?: SkillItem[];
  approvals: ApprovalItem[];
  receipts: ReceiptItem[];
  lockedDown: boolean;
  liveMode?: boolean;
  liveConnected?: boolean;
  onToggleLiveMode?: () => void;
  storageKey?: string;
  defaultCollapsed?: boolean;
  hideActivityLink?: boolean;
  onNavigate: (tab: NavTab) => void;
  onAddAgent?: () => void;
  onAddConnection?: () => void;
  onAddSkill?: () => void;
}) {
  const [hoveredAgentId, setHoveredAgentId] = useState<string | null>(null);
  const [hoveredTargetKey, setHoveredTargetKey] = useState<string | null>(null);
  const [collapsed, setCollapsed] = useState<boolean>(defaultCollapsed);
  const [addSourceMenuOpen, setAddSourceMenuOpen] = useState(false);
  const [showAllDrawer, setShowAllDrawer] = useState<'agents' | 'targets' | null>(null);
  const [nowMs, setNowMs] = useState<number>(() => Date.now());
  const [agentSwapState, setAgentSwapState] = useState<SlotSwapState | null>(null);
  const [targetSwapState, setTargetSwapState] = useState<SlotSwapState | null>(null);
  const addMenuRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    if (!storageKey || typeof window === 'undefined') return;
    try {
      const saved = window.localStorage.getItem(`glassgate_topology_collapsed_${storageKey}`);
      if (saved === 'true') setCollapsed(true);
      else if (saved === 'false') setCollapsed(false);
    } catch {
      // ignore storage failure
    }
  }, [storageKey]);

  useEffect(() => {
    if (!addSourceMenuOpen) return;
    const onPointerDown = (e: MouseEvent) => {
      if (addMenuRef.current && e.target instanceof Node && !addMenuRef.current.contains(e.target)) {
        setAddSourceMenuOpen(false);
      }
    };
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') setAddSourceMenuOpen(false);
    };
    window.addEventListener('mousedown', onPointerDown);
    window.addEventListener('keydown', onKeyDown);
    return () => {
      window.removeEventListener('mousedown', onPointerDown);
      window.removeEventListener('keydown', onKeyDown);
    };
  }, [addSourceMenuOpen]);

  function toggleCollapsed() {
    setCollapsed((prev) => {
      const next = !prev;
      if (storageKey && typeof window !== 'undefined') {
        try {
          window.localStorage.setItem(`glassgate_topology_collapsed_${storageKey}`, String(next));
        } catch {
          // ignore
        }
      }
      return next;
    });
  }

  const rawAgents = useMemo(() => {
    const activeHarnesses = harnesses.filter(
      (h) =>
        h.status === 'active' &&
        (h.effective_workspace_id === workspaceId ||
          h.active_workspace_id === workspaceId ||
          h.bindings.some((x) => x.workspace_id === workspaceId && x.enabled)),
    );
    const harnessAgentIds = new Set(harnesses.flatMap((h) => h.bindings.map((b) => b.agent_id)));
    const standalone = agents.filter((a) => a.status === 'active' && !harnessAgentIds.has(a.id));

    return [
      ...activeHarnesses.map((h) => {
        const b = h.bindings.find((x) => x.workspace_id === workspaceId && x.enabled);
        const bNoAccess = Boolean(
          b &&
            isNoAccessAssignment({
              profileId: b.profile_id,
              allowedScopes: b.allowed_scopes,
              memoryRouting: (b.memory_routing ?? null) as MemoryRoutingRule | null,
            }),
        );
        return {
          id: b?.agent_id ?? h.id,
          harnessId: h.id,
          name: h.name,
          clientType: h.client_type,
          admitted: Boolean(b),
          inThisSpace: h.effective_workspace_id === workspaceId,
          profileLabel: b ? (b.profile_name ?? (bNoAccess ? 'No access' : shortPreset(b.preset))) : 'Blocked',
          scopes: b?.allowed_scopes ?? [],
          memoryRouting: (b?.memory_routing ?? null) as MemoryRoutingRule | null,
        };
      }),
      ...standalone.map((a) => {
        const aNoAccess = isNoAccessAssignment({
          profileId: a.profile_id ?? null,
          allowedScopes: a.allowed_scopes,
          memoryRouting: (a.memory_routing ?? null) as MemoryRoutingRule | null,
        });
        return {
          id: a.id,
          harnessId: undefined,
          name: a.name,
          clientType: a.client_type,
          admitted: true,
          inThisSpace: true,
          profileLabel: a.profile_name ?? (aNoAccess ? 'No access' : shortPreset(a.preset)),
          scopes: a.allowed_scopes ?? [],
          memoryRouting: (a.memory_routing ?? null) as MemoryRoutingRule | null,
        };
      }),
    ];
  }, [harnesses, agents, workspaceId]);

  const rawTargets = useMemo(() => {
    const activeConns = connections.filter((c) => c.status === 'active');
    const connItems: TargetNodeItem[] = activeConns.map((c) => {
      const needsReconnect = Boolean(
        c.upstream_revocation_status && c.upstream_revocation_status !== 'not_revoked',
      );
      const isLocal = c.provider === 'git' || c.provider === 'filesystem';
      const subtitle = needsReconnect
        ? 'Needs reconnect'
        : typeof c.tool_count === 'number' && c.tool_count > 0
          ? `${c.tool_count} ${c.tool_count === 1 ? 'tool' : 'tools'}`
          : isLocal
            ? 'Local'
            : '0 tools';
      return {
        key: `conn:${c.id}`,
        label: c.display_name,
        subtitle,
        kind: 'connection',
        connectionId: c.id,
        provider: c.provider,
        baseUrlHost: parseUrlHost(c.base_url),
        needsReconnect,
        brand: resolveConnectionBrand(c),
        toolCount: c.tool_count,
      };
    });

    const vaultItems: TargetNodeItem[] =
      memoryVaults.length > 0
        ? memoryVaults.map((v) => ({
            key: `vault:${v.id}`,
            label: `${v.name} Vault`,
            subtitle: v.stateless
              ? 'Stateless'
              : `${v.memory_count} ${v.memory_count === 1 ? 'note' : 'notes'}`,
            kind: 'memory',
            vaultId: v.id,
          }))
        : [
            {
              key: 'memory',
              label: 'General Vault',
              subtitle: 'Memory',
              kind: 'memory',
            },
          ];

    const skillItems: TargetNodeItem[] = skills.map((s) => ({
      key: `skill:${s.id}`,
      label: s.name,
      subtitle: 'Skill',
      kind: 'skills',
      skillSlug: s.slug,
    }));

    return {
      all: [...connItems, ...vaultItems, ...skillItems],
      connItems,
      vaultItems,
      skillItems,
    };
  }, [connections, memoryVaults, skills]);

  // Identify live traffic (recent receipt pulse within ACTIVE_TRAFFIC_WINDOW_MS or pending approvals)
  const pendingApprovals = useMemo(
    () => approvals.filter((a) => a.status === 'pending'),
    [approvals],
  );
  const latestReceipt = receipts[0] ?? null;

  useEffect(() => {
    if (!liveMode || !latestReceipt) return;
    const now = Date.now();
    setNowMs(now);
    const elapsed = now - new Date(latestReceipt.created_at).getTime();
    const remaining = ACTIVE_TRAFFIC_WINDOW_MS - elapsed;
    if (remaining <= 0) return;
    const timer = setTimeout(() => setNowMs(Date.now()), remaining + 50);
    return () => clearTimeout(timer);
  }, [liveMode, latestReceipt]);

  const latestIsFresh =
    liveMode && latestReceipt
      ? nowMs - new Date(latestReceipt.created_at).getTime() < ACTIVE_TRAFFIC_WINDOW_MS
      : false;

  const activeTargetReceipt = useMemo(() => {
    if (!latestReceipt) return null;
    if (!isFirewallReceipt(latestReceipt)) return latestReceipt;

    if (latestReceipt.trace_id) {
      const byTrace = receipts.find(
        (r) => !isFirewallReceipt(r) && r.trace_id === latestReceipt.trace_id,
      );
      if (byTrace) return byTrace;
    }

    const latestTs = new Date(latestReceipt.created_at).getTime();
    const nearby = receipts.find((r) => {
      if (isFirewallReceipt(r)) return false;
      if (latestReceipt.agent_id && r.agent_id !== latestReceipt.agent_id) return false;
      return Math.abs(latestTs - new Date(r.created_at).getTime()) <= 5_000;
    });
    return nearby ?? null;
  }, [latestReceipt, receipts]);

  const activeAgentId = latestReceipt?.agent_id ?? activeTargetReceipt?.agent_id ?? null;
  const isBlockedActivity =
    latestReceipt?.stage === 'blocked' || activeTargetReceipt?.stage === 'blocked';

  const activeAgentKeys = useMemo(() => {
    const keys: string[] = [];
    for (const ag of rawAgents) {
      const isPending = pendingApprovals.some(
        (a) => a.subject_id === ag.id || (Boolean(ag.harnessId) && a.subject_id === ag.harnessId),
      );
      const isTraffic =
        latestIsFresh &&
        (activeAgentId === ag.id || (Boolean(ag.harnessId) && activeAgentId === ag.harnessId));
      if (isPending || isTraffic) keys.push(ag.id);
    }
    return keys;
  }, [rawAgents, pendingApprovals, latestIsFresh, activeAgentId]);

  const activeTargetKeys = useMemo(() => {
    const keys: string[] = [];
    for (const t of rawTargets.all) {
      const isPending = pendingApprovals.some((a) => targetMatchesApproval(t, a, rawTargets.all));
      const isTraffic =
        latestIsFresh &&
        Boolean(activeTargetReceipt) &&
        targetMatchesReceipt(t, activeTargetReceipt!, rawTargets.all);
      if (isPending || isTraffic) keys.push(t.key);
    }
    return keys;
  }, [rawTargets.all, pendingApprovals, latestIsFresh, activeTargetReceipt]);

  const baseVisibleAgents = useMemo(() => {
    const withKeys = rawAgents.map((ag) => ({ ...ag, key: ag.id }));
    if (withKeys.length <= MAX_DIRECT_TOP) return withKeys;
    return withKeys.slice(0, MAX_DIRECT_TOP - 1);
  }, [rawAgents]);

  const rawAgentsWithKeys = useMemo(
    () => rawAgents.map((ag) => ({ ...ag, key: ag.id })),
    [rawAgents],
  );

  const reconciledAgents = useMemo(
    () =>
      reconcileSlotLayout({
        workspaceId,
        allItems: rawAgentsWithKeys,
        baseVisible: baseVisibleAgents,
        activeKeys: activeAgentKeys,
        prevState: agentSwapState,
      }),
    [workspaceId, rawAgentsWithKeys, baseVisibleAgents, activeAgentKeys, agentSwapState],
  );

  useEffect(() => {
    if (reconciledAgents.nextState !== agentSwapState) {
      setAgentSwapState(reconciledAgents.nextState);
    }
  }, [reconciledAgents.nextState, agentSwapState]);

  const visibleRawAgents = reconciledAgents.visibleItems;
  const hiddenAgentCount = rawAgents.length - visibleRawAgents.length;

  const baseVisibleTargets = useMemo(() => {
    if (rawTargets.all.length <= MAX_DIRECT_BOTTOM) return rawTargets.all;
    // Keep Apps + Memory Vaults + Skills represented on the canvas
    const budget = MAX_DIRECT_BOTTOM - 1; // leave 1 slot for "+N more"
    const picked: Array<(typeof rawTargets.all)[number]> = [];
    const skillKeep = rawTargets.skillItems.length > 0 ? 1 : 0;
    const vaultKeep = rawTargets.vaultItems.length > 0 ? 1 : 0;
    const connBudget = Math.max(1, budget - skillKeep - vaultKeep);
    picked.push(...rawTargets.connItems.slice(0, connBudget));
    if (vaultKeep) picked.push(rawTargets.vaultItems[0]!);
    if (skillKeep) picked.push(rawTargets.skillItems[0]!);
    if (picked.length < budget) {
      const usedKeys = new Set(picked.map((p) => p.key));
      for (const item of rawTargets.all) {
        if (picked.length >= budget) break;
        if (!usedKeys.has(item.key)) {
          picked.push(item);
          usedKeys.add(item.key);
        }
      }
    }
    return picked;
  }, [rawTargets]);

  const reconciledTargets = useMemo(
    () =>
      reconcileSlotLayout({
        workspaceId,
        allItems: rawTargets.all,
        baseVisible: baseVisibleTargets,
        activeKeys: activeTargetKeys,
        prevState: targetSwapState,
      }),
    [workspaceId, rawTargets.all, baseVisibleTargets, activeTargetKeys, targetSwapState],
  );

  useEffect(() => {
    if (reconciledTargets.nextState !== targetSwapState) {
      setTargetSwapState(reconciledTargets.nextState);
    }
  }, [reconciledTargets.nextState, targetSwapState]);

  const visibleRawTargets = reconciledTargets.visibleItems;
  const hiddenTargetCount = rawTargets.all.length - visibleRawTargets.length;

  const canvasHeight = 360;
  const topY = 64;
  const hubX = 400;
  const hubY = 182;
  const botY = 296;

  const topSlotCount = visibleRawAgents.length + (hiddenAgentCount > 0 ? 1 : 0) + 1;
  const bottomSlotCount = visibleRawTargets.length + (hiddenTargetCount > 0 ? 1 : 0) + 1;

  const { agentNodes, moreAgentsX, addAgentSlotX } = useMemo(() => {
    const xs = distributeX(topSlotCount, 76, 724, hubX);
    let idx = 0;
    const nodes = visibleRawAgents.map((node) => ({ ...node, x: xs[idx++]!, y: topY }));
    const moreX = hiddenAgentCount > 0 ? xs[idx++]! : null;
    const addX = xs[idx] ?? hubX;
    return { agentNodes: nodes, moreAgentsX: moreX, addAgentSlotX: addX };
  }, [visibleRawAgents, hiddenAgentCount, topSlotCount]);

  const { targetNodes, moreTargetsX, addTargetSlotX } = useMemo(() => {
    const xs = distributeX(bottomSlotCount, 76, 724, hubX);
    let idx = 0;
    const nodes = visibleRawTargets.map((item) => ({ ...item, x: xs[idx++]!, y: botY }));
    const moreX = hiddenTargetCount > 0 ? xs[idx++]! : null;
    const addX = xs[idx] ?? hubX;
    return { targetNodes: nodes, moreTargetsX: moreX, addTargetSlotX: addX };
  }, [visibleRawTargets, hiddenTargetCount, bottomSlotCount]);

  const hoveredAgent = agentNodes.find((a) => a.id === hoveredAgentId) ?? null;

  function isTargetPermittedForAgent(
    agent: (typeof agentNodes)[number],
    target: (typeof targetNodes)[number],
  ): boolean {
    if (!agent.admitted) return false;
    if (target.kind === 'memory') {
      const mr = agent.memoryRouting;
      if (mr?.mode === 'none') return false;
      if (mr?.mode === 'selected') {
        if (!target.vaultId) return mr.vaults.length > 0;
        return mr.vaults.some((v) => v.vaultId === target.vaultId);
      }
      return (
        agent.scopes.includes('memory:read') ||
        agent.scopes.includes('memory:propose') ||
        agent.scopes.includes('memory:write')
      );
    }
    if (target.kind === 'skills') return agent.scopes.includes('skills:read');
    if (target.provider) {
      if (!agent.scopes.includes('mcp:tools')) return false;
      if (target.connectionId) {
        if (agent.scopes.includes(`conn:${target.connectionId}:off`)) return false;
        if (
          agent.scopes.includes(`conn:${target.connectionId}:read`) ||
          agent.scopes.includes(`conn:${target.connectionId}:write`) ||
          agent.scopes.includes(`conn:${target.connectionId}:ask`) ||
          agent.scopes.includes(`conn:${target.connectionId}:allow`)
        ) {
          return true;
        }
      }
      return !agent.scopes.includes(`app:${target.provider}:off`);
    }
    return true;
  }

  const activeConnCount = rawTargets.connItems.length;

  return (
    <div className="rounded-2xl border border-border bg-card overflow-hidden">
      {/* Canvas Header */}
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-border/70 px-5 py-3 bg-muted/20">
        <div className="flex flex-wrap items-center gap-2 min-w-0">
          <span className="text-xs font-semibold">Live Map</span>
          <span className="hidden sm:inline-flex items-center gap-1 text-[11px] text-muted-foreground">
            · {rawAgents.length} {rawAgents.length === 1 ? 'agent' : 'agents'} · {activeConnCount}{' '}
            {activeConnCount === 1 ? 'app' : 'apps'}
            {skills.length > 0 ? ` · ${skills.length} ${skills.length === 1 ? 'skill' : 'skills'}` : ''}
            {collapsed ? ` · ${memoryVaults.length || 1} ${(memoryVaults.length || 1) === 1 ? 'vault' : 'vaults'}` : ''}
          </span>
        </div>
        <div className="flex flex-wrap items-center gap-2.5 text-[11px] text-muted-foreground">
          {lockedDown ? (
            <span className="inline-flex items-center gap-1 font-medium text-destructive">
              <Lock className="size-3" />
              Lockdown active
            </span>
          ) : (
            <div className="flex items-center gap-2">
              <span>{liveMode ? (liveConnected ? 'Live' : 'Connecting…') : 'Paused'}</span>
              {onToggleLiveMode && (
                <Switch
                  checked={liveMode}
                  onCheckedChange={() => onToggleLiveMode()}
                  aria-label="Toggle live stream"
                />
              )}
            </div>
          )}

          <button
            type="button"
            onClick={toggleCollapsed}
            aria-expanded={!collapsed}
            data-testid="topology-collapse-btn"
            className="inline-flex items-center gap-1 rounded-md border border-border bg-background/80 px-2 py-1 text-[11px] font-medium text-muted-foreground hover:bg-muted hover:text-foreground cursor-pointer transition-colors"
            title={collapsed ? 'Show live map' : 'Hide live map'}
          >
            {collapsed ? (
              <>
                <ChevronDown className="size-3" />
                <span>Show</span>
              </>
            ) : (
              <>
                <ChevronUp className="size-3" />
                <span>Collapse</span>
              </>
            )}
          </button>
        </div>
      </div>

      {!collapsed && (
        <>
          {/* Topology Canvas */}
          <div className="relative h-[344px] sm:h-[360px] w-full bg-[radial-gradient(circle_at_50%_50%,rgba(109,40,217,0.045),transparent_70%)] select-none">
            <svg
              viewBox={`0 0 800 ${canvasHeight}`}
              preserveAspectRatio="none"
              className="pointer-events-none absolute inset-0 h-full w-full"
              aria-hidden="true"
            >
              {/* Top curves: AI Agents -> Glassgate Hub */}
              {agentNodes.map((ag) => {
                const startY = ag.y + 44;
                const endY = hubY - 28;
                const d = `M ${ag.x} ${startY} C ${ag.x} ${(startY + endY) / 2}, ${hubX} ${(startY + endY) / 2}, ${hubX} ${endY}`;
                const isBlocked = !ag.admitted || lockedDown;
                const isHovered = hoveredAgentId === ag.id;
                const isPending = pendingApprovals.some(
                  (a) =>
                    a.subject_id === ag.id ||
                    (Boolean(ag.harnessId) && a.subject_id === ag.harnessId),
                );
                const isActiveTraffic =
                  latestIsFresh &&
                  (activeAgentId === ag.id || (Boolean(ag.harnessId) && activeAgentId === ag.harnessId));
                const isBlockedTraffic = isActiveTraffic && isBlockedActivity;
                const hoveredTarget = hoveredTargetKey
                  ? targetNodes.find((tn) => tn.key === hoveredTargetKey) ?? null
                  : null;
                const permittedForHoveredTarget = hoveredTarget ? isTargetPermittedForAgent(ag, hoveredTarget) : null;

                const showFlow =
                  liveMode &&
                  !isBlocked &&
                  permittedForHoveredTarget !== false &&
                  (isActiveTraffic || isPending || isHovered || permittedForHoveredTarget === true || ag.inThisSpace);

                let stroke = 'currentColor';
                let opacity = isBlocked ? 0.12 : 0.24;
                let width = 1.5;
                let dash: string | undefined = isBlocked ? '4 4' : undefined;

                if (isPending) {
                  stroke = '#f59e0b';
                  opacity = showFlow ? 0.32 : 0.9;
                  width = 2.4;
                  dash = '6 4';
                } else if (isBlockedTraffic) {
                  stroke = '#ef4444';
                  opacity = showFlow ? 0.32 : 0.85;
                  width = 2.2;
                } else if (isActiveTraffic) {
                  stroke = '#10b981';
                  opacity = showFlow ? 0.32 : 0.85;
                  width = 2.4;
                } else if ((isHovered && !isBlocked) || permittedForHoveredTarget === true) {
                  stroke = '#7c3aed';
                  opacity = showFlow ? 0.32 : 0.85;
                  width = 2.2;
                } else if (permittedForHoveredTarget === false) {
                  opacity = 0.08;
                  dash = '3 4';
                }

                const flowColor = isPending
                  ? '#f59e0b'
                  : isBlockedTraffic
                    ? '#ef4444'
                    : isActiveTraffic
                      ? '#10b981'
                      : '#7c3aed';
                const flowFast = isActiveTraffic || isPending || isHovered || permittedForHoveredTarget === true;

                return (
                  <g key={`edge-top-${ag.id}`}>
                    <path
                      d={d}
                      fill="none"
                      stroke={stroke}
                      strokeOpacity={opacity}
                      strokeWidth={width}
                      strokeDasharray={dash}
                      vectorEffect="non-scaling-stroke"
                      className={isHovered || isActiveTraffic || isPending ? 'transition-all duration-300' : 'text-border'}
                    />
                    {showFlow && (
                      <path
                        d={d}
                        fill="none"
                        stroke={flowColor}
                        strokeOpacity={flowFast ? 0.95 : 0.36}
                        strokeWidth={flowFast ? 2.4 : 1.6}
                        strokeLinecap="round"
                        vectorEffect="non-scaling-stroke"
                        className={flowFast ? 'gg-flow-line-fast' : 'gg-flow-line'}
                      />
                    )}
                  </g>
                );
              })}

              {moreAgentsX !== null && (
                <path
                  d={`M ${moreAgentsX} ${topY + 44} C ${moreAgentsX} ${(topY + 44 + hubY - 28) / 2}, ${hubX} ${(topY + 44 + hubY - 28) / 2}, ${hubX} ${hubY - 28}`}
                  fill="none"
                  stroke="currentColor"
                  strokeOpacity={0.2}
                  strokeWidth={1.5}
                  vectorEffect="non-scaling-stroke"
                  className="text-border"
                />
              )}

              <path
                d={`M ${addAgentSlotX} ${topY + 44} C ${addAgentSlotX} ${(topY + 44 + hubY - 28) / 2}, ${hubX} ${(topY + 44 + hubY - 28) / 2}, ${hubX} ${hubY - 28}`}
                fill="none"
                stroke="currentColor"
                strokeOpacity={0.14}
                strokeWidth={1.25}
                strokeDasharray="4 4"
                vectorEffect="non-scaling-stroke"
                className="text-border"
              />

              {/* Bottom curves: Glassgate Hub -> Connected Apps, Vaults & Skills */}
              {targetNodes.map((t) => {
                const startY = hubY + 34;
                const endY = t.y - 26;
                const d = `M ${hubX} ${startY} C ${hubX} ${(startY + endY) / 2}, ${t.x} ${(startY + endY) / 2}, ${t.x} ${endY}`;
                const isHoveredTarget = hoveredTargetKey === t.key;
                const permittedForHoveredAgent = hoveredAgent ? isTargetPermittedForAgent(hoveredAgent, t) : null;
                const anyAgentPermitted = agentNodes.some((ag) => isTargetPermittedForAgent(ag, t));
                const isPendingDest = pendingApprovals.some((a) =>
                  targetMatchesApproval(t, a, rawTargets.all),
                );
                const isActiveTraffic =
                  latestIsFresh &&
                  Boolean(activeTargetReceipt) &&
                  targetMatchesReceipt(t, activeTargetReceipt!, rawTargets.all);
                const isBlockedTraffic = isActiveTraffic && isBlockedActivity;

                const showFlow =
                  liveMode &&
                  !lockedDown &&
                  !('needsReconnect' in t && t.needsReconnect) &&
                  permittedForHoveredAgent !== false &&
                  (isActiveTraffic || isPendingDest || permittedForHoveredAgent === true || isHoveredTarget || anyAgentPermitted);

                let stroke = 'currentColor';
                let opacity = 0.24;
                let width = 1.5;
                let dash: string | undefined;

                if (('needsReconnect' in t && t.needsReconnect) || isPendingDest) {
                  stroke = '#f59e0b';
                  opacity = showFlow ? 0.32 : 0.85;
                  width = 'needsReconnect' in t && t.needsReconnect ? 2 : 2.4;
                  dash = '6 4';
                } else if (isBlockedTraffic) {
                  stroke = '#ef4444';
                  opacity = showFlow ? 0.32 : 0.85;
                  width = 2.2;
                } else if (isActiveTraffic) {
                  stroke = '#10b981';
                  opacity = showFlow ? 0.32 : 0.85;
                  width = 2.4;
                } else if (permittedForHoveredAgent === true || isHoveredTarget) {
                  stroke = '#7c3aed';
                  opacity = showFlow ? 0.32 : 0.85;
                  width = 2.2;
                } else if (permittedForHoveredAgent === false) {
                  opacity = 0.08;
                  dash = '3 4';
                }

                const flowColor = isPendingDest
                  ? '#f59e0b'
                  : isBlockedTraffic
                    ? '#ef4444'
                    : isActiveTraffic
                      ? '#10b981'
                      : '#7c3aed';
                const flowFast = isActiveTraffic || isPendingDest || permittedForHoveredAgent === true || isHoveredTarget;

                return (
                  <g key={`edge-bot-${t.key}`}>
                    <path
                      d={d}
                      fill="none"
                      stroke={stroke}
                      strokeOpacity={opacity}
                      strokeWidth={width}
                      strokeDasharray={dash}
                      vectorEffect="non-scaling-stroke"
                      className="text-border transition-all duration-300"
                    />
                    {showFlow && (
                      <path
                        d={d}
                        fill="none"
                        stroke={flowColor}
                        strokeOpacity={flowFast ? 0.95 : 0.36}
                        strokeWidth={flowFast ? 2.4 : 1.6}
                        strokeLinecap="round"
                        vectorEffect="non-scaling-stroke"
                        className={flowFast ? 'gg-flow-line-fast' : 'gg-flow-line'}
                      />
                    )}
                  </g>
                );
              })}

              {moreTargetsX !== null && (
                <path
                  d={`M ${hubX} ${hubY + 34} C ${hubX} ${(hubY + 34 + botY - 26) / 2}, ${moreTargetsX} ${(hubY + 34 + botY - 26) / 2}, ${moreTargetsX} ${botY - 26}`}
                  fill="none"
                  stroke="currentColor"
                  strokeOpacity={0.2}
                  strokeWidth={1.5}
                  vectorEffect="non-scaling-stroke"
                  className="text-border"
                />
              )}

              <path
                d={`M ${hubX} ${hubY + 34} C ${hubX} ${(hubY + 34 + botY - 26) / 2}, ${addTargetSlotX} ${(hubY + 34 + botY - 26) / 2}, ${addTargetSlotX} ${botY - 26}`}
                fill="none"
                stroke="currentColor"
                strokeOpacity={0.14}
                strokeWidth={1.25}
                strokeDasharray="4 4"
                vectorEffect="non-scaling-stroke"
                className="text-border"
              />
            </svg>

            {/* Top Row: AI Agents */}
            {agentNodes.map((ag) => {
              const isDimmed = !ag.admitted || !ag.inThisSpace || lockedDown;
              const isRecent =
                latestIsFresh &&
                (activeAgentId === ag.id || (Boolean(ag.harnessId) && activeAgentId === ag.harnessId));
              const isPending = pendingApprovals.some(
                (a) =>
                  a.subject_id === ag.id ||
                  (Boolean(ag.harnessId) && a.subject_id === ag.harnessId),
              );
              return (
                <button
                  key={ag.id}
                  type="button"
                  onMouseEnter={() => setHoveredAgentId(ag.id)}
                  onMouseLeave={() => setHoveredAgentId(null)}
                  onClick={() => onNavigate('agents')}
                  style={{ left: `${(ag.x / 800) * 100}%`, top: `${(ag.y / canvasHeight) * 100}%` }}
                  className="absolute -translate-x-1/2 -translate-y-1/2 flex flex-col items-center gap-1 group cursor-pointer"
                  title={`${ag.name} · ${ag.profileLabel}`}
                >
                  <div
                    className={`relative flex size-11 sm:size-12 items-center justify-center rounded-2xl border bg-card shadow-xs transition-all group-hover:-translate-y-0.5 ${
                      isPending
                        ? 'border-amber-500/70 ring-2 ring-amber-500/20'
                        : isRecent
                          ? isBlockedActivity
                            ? 'border-destructive/70 ring-2 ring-destructive/20'
                            : 'border-emerald-500/70 ring-2 ring-emerald-500/20'
                          : isDimmed
                            ? 'border-border/60 opacity-50 grayscale'
                            : 'border-border group-hover:border-primary/50'
                    }`}
                  >
                    <AgentLogo clientType={ag.clientType} className="size-5 sm:size-6" />
                  </div>
                  <div className="flex flex-col items-center leading-tight max-w-[88px]">
                    <span className="text-[11px] font-medium text-foreground truncate max-w-full">
                      {ag.name.split(' ')[0]}
                    </span>
                    <span
                      className={`text-[10px] truncate max-w-full ${
                        ag.admitted ? 'text-muted-foreground' : 'text-destructive/80'
                      }`}
                    >
                      {ag.profileLabel}
                    </span>
                  </div>
                </button>
              );
            })}

            {moreAgentsX !== null && (
              <button
                type="button"
                onClick={() => setShowAllDrawer((prev) => (prev === 'agents' ? null : 'agents'))}
                style={{ left: `${(moreAgentsX / 800) * 100}%`, top: `${(topY / canvasHeight) * 100}%` }}
                className="absolute -translate-x-1/2 -translate-y-1/2 flex flex-col items-center gap-1 group cursor-pointer"
                title={`View all ${rawAgents.length} agents`}
              >
                <div
                  className={`flex size-11 sm:size-12 items-center justify-center rounded-2xl border bg-card text-xs font-semibold shadow-xs transition-all group-hover:-translate-y-0.5 ${
                    showAllDrawer === 'agents'
                      ? 'border-primary text-primary ring-2 ring-primary/20'
                      : 'border-border text-muted-foreground group-hover:border-primary/50 group-hover:text-foreground'
                  }`}
                >
                  +{hiddenAgentCount}
                </div>
                <div className="flex flex-col items-center leading-tight max-w-[88px]">
                  <span className="text-[11px] font-medium text-muted-foreground group-hover:text-foreground">
                    More
                  </span>
                  <span className="text-[10px] text-muted-foreground/80">{rawAgents.length} total</span>
                </div>
              </button>
            )}

            {/* Top Row: Direct + Add Agent Button */}
            <button
              type="button"
              data-testid="topology-add-agent-btn"
              onClick={() => (onAddAgent ? onAddAgent() : onNavigate('agents'))}
              style={{ left: `${(addAgentSlotX / 800) * 100}%`, top: `${(topY / canvasHeight) * 100}%` }}
              className="absolute -translate-x-1/2 -translate-y-1/2 flex flex-col items-center gap-1 group cursor-pointer"
              title="Connect another AI agent"
            >
              <div className="flex size-11 sm:size-12 items-center justify-center rounded-2xl border border-dashed border-border/90 bg-card/85 text-muted-foreground group-hover:border-primary group-hover:text-primary group-hover:-translate-y-0.5 transition-all shadow-xs">
                <Plus className="size-5" />
              </div>
              <div className="flex flex-col items-center leading-tight max-w-[88px]">
                <span className="text-[11px] font-medium text-muted-foreground group-hover:text-foreground truncate max-w-full">
                  {rawAgents.length === 0 ? 'Connect AI Agent' : 'Add agent'}
                </span>
                <span className="text-[10px] text-transparent select-none">·</span>
              </div>
            </button>

            {/* Center Hub: Glassgate Connect */}
            <button
              type="button"
              onClick={() => onNavigate('profiles')}
              style={{ left: '50%', top: `${(hubY / canvasHeight) * 100}%` }}
              className="absolute -translate-x-1/2 -translate-y-1/2 flex flex-col items-center gap-1 group cursor-pointer z-10"
              title="Glassgate Connect"
            >
              <div
                className={`flex size-13 sm:size-14 items-center justify-center rounded-2xl border-2 bg-card shadow-sm transition-transform group-hover:scale-105 ${
                  lockedDown ? 'border-destructive/60' : 'border-primary/35'
                }`}
              >
                <BrandMark className="size-7" />
              </div>
              <span className="inline-flex items-center gap-1 rounded-full border border-border bg-background/90 px-2 py-0.5 text-[10px] font-medium text-muted-foreground shadow-2xs">
                <ShieldCheck className="size-2.5 text-primary" />
                {lockedDown ? 'Paused' : 'Glassgate'}
              </span>
            </button>

            {/* Bottom Row: Connected Apps + Memory Vaults + Skills */}
            {targetNodes.map((t) => {
              const brand = 'brand' in t ? t.brand ?? null : null;
              const needsReconnect = 'needsReconnect' in t ? Boolean(t.needsReconnect) : false;
              const dimmedByHover = hoveredAgent ? !isTargetPermittedForAgent(hoveredAgent, t) : false;
              const isPendingDest = pendingApprovals.some((a) =>
                targetMatchesApproval(t, a, rawTargets.all),
              );
              const isRecent =
                latestIsFresh &&
                Boolean(activeTargetReceipt) &&
                targetMatchesReceipt(t, activeTargetReceipt!, rawTargets.all);
              return (
                <button
                  key={t.key}
                  type="button"
                  data-target-key={t.key}
                  onMouseEnter={() => setHoveredTargetKey(t.key)}
                  onMouseLeave={() => setHoveredTargetKey(null)}
                  onClick={() =>
                    onNavigate(t.kind === 'memory' ? 'memory' : t.kind === 'skills' ? 'skills' : 'connections')
                  }
                  style={{ left: `${(t.x / 800) * 100}%`, top: `${(t.y / canvasHeight) * 100}%` }}
                  className={`absolute -translate-x-1/2 -translate-y-1/2 flex flex-col items-center gap-1 group cursor-pointer transition-opacity ${
                    dimmedByHover ? 'opacity-35' : 'opacity-100'
                  }`}
                  title={`${t.label} · ${t.subtitle}`}
                >
                  <div
                    className={`flex size-10 sm:size-11 items-center justify-center rounded-xl border bg-card shadow-xs transition-all group-hover:-translate-y-0.5 ${
                      needsReconnect || isPendingDest
                        ? 'border-amber-500/70 ring-2 ring-amber-500/20'
                        : isRecent
                          ? isBlockedActivity
                            ? 'border-destructive/70 ring-2 ring-destructive/20'
                            : 'border-emerald-500/70 ring-2 ring-emerald-500/20'
                          : 'border-border group-hover:border-primary/50'
                    }`}
                  >
                    {t.kind === 'memory' ? (
                      <Database className="size-4 sm:size-5 text-primary" />
                    ) : t.kind === 'skills' ? (
                      <FileCode2 className="size-4 sm:size-5 text-primary" />
                    ) : (
                      <BrandIcon
                        name={t.label}
                        domain={brand?.domain}
                        simpleIconSlug={brand?.simpleIconSlug}
                        iconUrl={brand?.iconUrl}
                        className="size-5"
                      />
                    )}
                  </div>
                  <div className="flex flex-col items-center leading-tight max-w-[46px] sm:max-w-[84px]">
                    <span className="text-[10px] sm:text-[11px] font-medium text-muted-foreground group-hover:text-foreground truncate max-w-full">
                      {t.label}
                    </span>
                    <span
                      className={`text-[9.5px] truncate max-w-full ${
                        needsReconnect ? 'font-medium text-amber-600 dark:text-amber-400' : 'text-muted-foreground/80'
                      }`}
                    >
                      {t.subtitle}
                    </span>
                  </div>
                </button>
              );
            })}

            {moreTargetsX !== null && (
              <button
                type="button"
                onClick={() => setShowAllDrawer((prev) => (prev === 'targets' ? null : 'targets'))}
                style={{ left: `${(moreTargetsX / 800) * 100}%`, top: `${(botY / canvasHeight) * 100}%` }}
                className="absolute -translate-x-1/2 -translate-y-1/2 flex flex-col items-center gap-1 group cursor-pointer"
                title={`View all ${rawTargets.all.length} apps, vaults, and skills`}
              >
                <div
                  className={`flex size-10 sm:size-11 items-center justify-center rounded-xl border bg-card text-xs font-semibold shadow-xs transition-all group-hover:-translate-y-0.5 ${
                    showAllDrawer === 'targets'
                      ? 'border-primary text-primary ring-2 ring-primary/20'
                      : 'border-border text-muted-foreground group-hover:border-primary/50 group-hover:text-foreground'
                  }`}
                >
                  +{hiddenTargetCount}
                </div>
                <div className="flex flex-col items-center leading-tight max-w-[46px] sm:max-w-[84px]">
                  <span className="text-[10px] sm:text-[11px] font-medium text-muted-foreground group-hover:text-foreground">
                    More
                  </span>
                  <span className="text-[9.5px] text-muted-foreground/80 truncate max-w-full">{rawTargets.all.length} total</span>
                </div>
              </button>
            )}

            {/* Bottom Row: Direct + Add App / Tool / Skill Button */}
            <div
              ref={addMenuRef}
              style={{ left: `${(addTargetSlotX / 800) * 100}%`, top: `${(botY / canvasHeight) * 100}%` }}
              className="absolute -translate-x-1/2 -translate-y-1/2 z-20"
            >
              {addSourceMenuOpen && (
                <div
                  role="menu"
                  aria-label="Add tools, skills, or memory"
                  className="absolute bottom-full right-0 mb-2 w-48 rounded-xl border border-border bg-popover p-1.5 shadow-lg"
                >
                  <button
                    type="button"
                    role="menuitem"
                    onClick={() => {
                      setAddSourceMenuOpen(false);
                      if (onAddConnection) onAddConnection();
                      else onNavigate('connections');
                    }}
                    className="flex w-full items-center gap-2.5 rounded-lg px-2.5 py-2 text-left text-xs font-medium text-foreground hover:bg-muted/70 transition-colors cursor-pointer"
                  >
                    <Store className="size-3.5 text-primary shrink-0" />
                    <span>Connect app / tools</span>
                  </button>
                  <button
                    type="button"
                    role="menuitem"
                    onClick={() => {
                      setAddSourceMenuOpen(false);
                      if (onAddSkill) onAddSkill();
                      else onNavigate('skills');
                    }}
                    className="flex w-full items-center gap-2.5 rounded-lg px-2.5 py-2 text-left text-xs font-medium text-foreground hover:bg-muted/70 transition-colors cursor-pointer"
                  >
                    <FileCode2 className="size-3.5 text-primary shrink-0" />
                    <span>Add skill</span>
                  </button>
                  <button
                    type="button"
                    role="menuitem"
                    onClick={() => {
                      setAddSourceMenuOpen(false);
                      onNavigate('memory');
                    }}
                    className="flex w-full items-center gap-2.5 rounded-lg px-2.5 py-2 text-left text-xs font-medium text-foreground hover:bg-muted/70 transition-colors cursor-pointer"
                  >
                    <Database className="size-3.5 text-primary shrink-0" />
                    <span>Memory vaults</span>
                  </button>
                </div>
              )}

              <button
                type="button"
                data-testid="topology-add-source-btn"
                aria-haspopup="menu"
                aria-expanded={addSourceMenuOpen}
                onClick={() => setAddSourceMenuOpen((v) => !v)}
                className="flex flex-col items-center gap-1 group cursor-pointer"
                title="Add connected app, tools, or skill"
              >
                <div className="flex size-10 sm:size-11 items-center justify-center rounded-xl border border-dashed border-border/90 bg-card/85 text-muted-foreground group-hover:border-primary group-hover:text-primary group-hover:-translate-y-0.5 transition-all shadow-xs">
                  <Plus className="size-4 sm:size-5" />
                </div>
                <div className="flex flex-col items-center leading-tight max-w-[46px] sm:max-w-[84px]">
                  <span className="text-[10px] sm:text-[11px] font-medium text-muted-foreground group-hover:text-foreground truncate max-w-full">
                    Add tool / skill
                  </span>
                  <span className="text-[9.5px] text-transparent select-none">·</span>
                </div>
              </button>
            </div>
          </div>

          {/* Expandable Full Inventory Drawer when "+N more" is clicked */}
          {showAllDrawer && (
            <div className="border-t border-border/70 bg-muted/15 px-5 py-3.5 flex flex-col gap-2.5">
              <div className="flex items-center justify-between gap-2">
                <span className="text-xs font-semibold text-foreground">
                  {showAllDrawer === 'agents'
                    ? `All connected agents (${rawAgents.length})`
                    : `All connected apps, vaults & skills (${rawTargets.all.length})`}
                </span>
                <button
                  type="button"
                  onClick={() => setShowAllDrawer(null)}
                  className="rounded-md p-1 text-muted-foreground hover:bg-muted hover:text-foreground cursor-pointer"
                  aria-label="Close list"
                >
                  <X className="size-3.5" />
                </button>
              </div>
              <div className="flex flex-wrap gap-2 max-h-40 overflow-y-auto">
                {showAllDrawer === 'agents'
                  ? rawAgents.map((ag) => (
                      <button
                        key={ag.id}
                        type="button"
                        onClick={() => onNavigate('agents')}
                        className="inline-flex items-center gap-2 rounded-lg border border-border bg-background px-2.5 py-1.5 text-xs hover:border-primary/50 cursor-pointer"
                      >
                        <AgentLogo clientType={ag.clientType} className="size-3.5" />
                        <span className="font-medium text-foreground">{ag.name}</span>
                        <span className="text-[11px] text-muted-foreground">· {ag.profileLabel}</span>
                      </button>
                    ))
                  : rawTargets.all.map((t) => (
                      <button
                        key={t.key}
                        type="button"
                        onClick={() =>
                          onNavigate(t.kind === 'memory' ? 'memory' : t.kind === 'skills' ? 'skills' : 'connections')
                        }
                        className="inline-flex items-center gap-2 rounded-lg border border-border bg-background px-2.5 py-1.5 text-xs hover:border-primary/50 cursor-pointer"
                      >
                        {t.kind === 'memory' ? (
                          <Database className="size-3.5 text-primary" />
                        ) : t.kind === 'skills' ? (
                          <FileCode2 className="size-3.5 text-primary" />
                        ) : (
                          <BrandIcon
                            name={t.label}
                            domain={'brand' in t ? t.brand?.domain : undefined}
                            simpleIconSlug={'brand' in t ? t.brand?.simpleIconSlug : undefined}
                            iconUrl={'brand' in t ? t.brand?.iconUrl : undefined}
                            className="size-3.5"
                          />
                        )}
                        <span className="font-medium text-foreground">{t.label}</span>
                        <span
                          className={`text-[11px] ${
                            'needsReconnect' in t && t.needsReconnect
                              ? 'font-medium text-amber-600 dark:text-amber-400'
                              : 'text-muted-foreground'
                          }`}
                        >
                          · {t.subtitle}
                        </span>
                      </button>
                    ))}
              </div>
            </div>
          )}
        </>
      )}
    </div>
  );
}
