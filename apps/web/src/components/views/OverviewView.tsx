'use client';

import React, { useMemo, useState } from 'react';
import {
  AlertTriangle,
  ArrowRight,
  Check,
  Plug,
  ShieldAlert,
  Sparkles,
  Lock,
  Unlock,
  X,
} from 'lucide-react';
import { groupConnectionsByApp } from '../../lib/connection-identity';
import { groupFlaggedToolsByApp, isToolTrustApproval } from '../../lib/flagged-tools';
import { BrandIcon, resolveConnectionBrand } from '../ui/BrandIcon';
import { GatewayTopology } from '../GatewayTopology';
import {
  ApprovalLogoPair,
  buildAgentLookup,
  describeApproval,
  formatExpiry,
  getVisibleGrantModes,
  grantModeButtonLabel,
  isApprovalExpired,
  resolveAgentInfo,
  resolveToolInfo,
} from './ApprovalsView';
import type {
  AgentItem,
  ApprovalItem,
  ConnectionItem,
  DeviceItem,
  FlaggedToolItem,
  GrantMode,
  HarnessItem,
  MemoryVaultItem,
  NavTab,
  PermissionProfileItem,
  ReceiptItem,
  SecurityState,
  SkillItem,
  WorkspaceMember,
} from '../types';
import { Badge } from '../ui/badge';
import { Button } from '../ui/button';
import { Dialog, DialogDescription, DialogHeader, DialogTitle } from '../ui/dialog';
import { StatusPill } from '../ui/data-list';

function formatRelativeTime(iso: string): string {
  const diffSec = Math.max(0, Math.floor((Date.now() - new Date(iso).getTime()) / 1000));
  if (diffSec < 60) return 'Just now';
  if (diffSec < 3600) return `${Math.floor(diffSec / 60)}m ago`;
  if (diffSec < 86400) return `${Math.floor(diffSec / 3600)}h ago`;
  return new Date(iso).toLocaleDateString();
}

function friendlyApprovalTitle(a: ApprovalItem): string {
  if (a.action === 'github.issue.create') return 'Create GitHub issue';
  if (a.action === 'github.pr.merge') return 'Merge pull request';
  return a.resource_summary.replace(/^([a-z0-9_-]+):/i, (_, p) => `${p.charAt(0).toUpperCase() + p.slice(1)} · `);
}

export function OverviewView({
  workspaceId,
  currentUserRole,
  harnesses = [],
  agents,
  standaloneAgents = [],
  connections,
  profiles = [],
  memoryVaults = [],
  skills = [],
  approvals,
  flaggedTools = [],
  receipts,
  security,
  lockedDown,
  canControlLockdown = true,
  liveMode = true,
  liveConnected = false,
  onToggleLiveMode,
  onNavigate,
  onAddAgent,
  onAddConnection,
  onAddSkill,
  showQuickStartResume = false,
  quickStartCompleted = 0,
  quickStartTotal = 3,
  onOpenQuickStart,
  onLockdown,
  onRestore,
  onApprove,
  onDeny,
  onReviewConnectionTools,
}: {
  workspaceId?: string;
  currentUserRole?: string;
  harnesses?: HarnessItem[];
  agents: AgentItem[];
  standaloneAgents?: AgentItem[];
  connections: ConnectionItem[];
  profiles?: PermissionProfileItem[];
  memoryVaults?: MemoryVaultItem[];
  skills?: SkillItem[];
  devices?: DeviceItem[];
  members?: WorkspaceMember[];
  approvals: ApprovalItem[];
  flaggedTools?: FlaggedToolItem[];
  receipts: ReceiptItem[];
  security: SecurityState;
  lockedDown?: boolean;
  canControlLockdown?: boolean;
  liveMode?: boolean;
  liveConnected?: boolean;
  onToggleLiveMode?: () => void;
  onNavigate: (tab: NavTab) => void;
  onAddAgent?: () => void;
  onAddConnection?: () => void;
  onAddSkill?: () => void;
  showQuickStartResume?: boolean;
  quickStartCompleted?: number;
  quickStartTotal?: number;
  onOpenQuickStart?: () => void;
  onRefresh?: () => void;
  onLockdown: () => Promise<void>;
  onRestore: () => Promise<void>;
  onApprove: (
    id: string,
    targetWorkspaceId?: string,
    elicitationChoice?: string,
    grantMode?: GrantMode,
    grantTarget?: string,
  ) => Promise<void>;
  onDeny: (id: string, targetWorkspaceId?: string) => Promise<void>;
  onReviewConnectionTools?: (
    connectionId: string,
    targetWorkspaceId: string,
    decision: 'approve' | 'block',
    opts?: { includeBlocked?: boolean; appName?: string },
  ) => Promise<void>;
}) {
  const [reviewApproval, setReviewApproval] = useState<ApprovalItem | null>(null);
  const [selectedMode, setSelectedMode] = useState<GrantMode>('once');
  const [confirmProfile, setConfirmProfile] = useState(false);
  const [modalBusy, setModalBusy] = useState<'approve' | 'deny' | null>(null);
  const [modalError, setModalError] = useState<string | null>(null);
  const [rowDenyBusyId, setRowDenyBusyId] = useState<string | null>(null);
  const [bundleAcceptBusyKey, setBundleAcceptBusyKey] = useState<string | null>(null);

  const activeHarnesses = harnesses.filter(
    (h) =>
      h.status === 'active' &&
      (h.effective_workspace_id === workspaceId ||
        h.active_workspace_id === workspaceId ||
        h.bindings.some((b) => b.workspace_id === workspaceId && b.enabled)),
  );
  const harnessAgentIds = new Set(harnesses.flatMap((h) => h.bindings.map((b) => b.agent_id)));
  const standaloneActiveAgents = agents.filter((a) => a.status === 'active' && !harnessAgentIds.has(a.id));
  const totalActiveAgentsCount = activeHarnesses.length + standaloneActiveAgents.length;
  const activeConnections = connections.filter((c) => c.status === 'active');
  const connectedAppGroups = useMemo(() => groupConnectionsByApp(activeConnections), [activeConnections]);
  const totalToolsCount = connectedAppGroups.reduce((acc, g) => acc + g.maxToolsCount, 0);
  const reconnectNeededConns = activeConnections.filter(
    (c) => c.upstream_revocation_status && c.upstream_revocation_status !== 'not_revoked',
  );
  const pendingApprovals = approvals.filter((a) => a.status === 'pending' && !isApprovalExpired(a));
  const regularPendingApprovals = useMemo(
    () => pendingApprovals.filter((a) => !isToolTrustApproval(a)),
    [pendingApprovals],
  );
  const toolReviewBundles = useMemo(
    () =>
      groupFlaggedToolsByApp({
        flaggedTools,
        pendingApprovals,
        connections,
        includeBlocked: false,
      }),
    [flaggedTools, pendingApprovals, connections],
  );
  const totalWaitingCount =
    regularPendingApprovals.length +
    toolReviewBundles.reduce((sum, b) => sum + b.pendingCount, 0);
  const hasWaitingItems = regularPendingApprovals.length > 0 || toolReviewBundles.length > 0;
  const agentLookup = useMemo(
    () => buildAgentLookup(harnesses, agents, standaloneAgents),
    [harnesses, agents, standaloneAgents],
  );
  const isPaused = lockedDown ?? security.lockedDown;

  function openApprovalModal(a: ApprovalItem) {
    const visible = getVisibleGrantModes(a, currentUserRole);
    const defaultMode = a.grant_policy?.defaultGrantMode ?? 'once';
    setSelectedMode(visible.includes(defaultMode) ? defaultMode : (visible[0] ?? 'once'));
    setConfirmProfile(false);
    setModalError(null);
    setReviewApproval(a);
  }

  function shortGrantLabel(mode: GrantMode, isRead: boolean): string {
    switch (mode) {
      case 'lease_calls_5':
        return '5 calls';
      case 'lease_15m':
        return '15 min';
      case 'lease_1h':
        return '1 hour';
      case 'tool_always':
        return 'Always · tool';
      case 'agent_always':
        return isRead ? 'Always · agent' : 'Always · app';
      case 'profile_always':
        return 'Always · profile';
      case 'trust_connection':
        return 'Always · Mark Private';
      default:
        return 'Once';
    }
  }

  function grantModeHint(
    mode: GrantMode,
    isRead: boolean,
    appName: string,
    profileName?: string | null,
    profileAgentsCount?: number,
  ): string {
    switch (mode) {
      case 'lease_calls_5':
        return `Allow the next 5 ${isRead ? 'reads' : 'routine actions'} without asking again.`;
      case 'lease_15m':
        return `Allow ${isRead ? `${appName} reads` : `routine ${appName} updates`} for 15 minutes.`;
      case 'lease_1h':
        return `Allow ${isRead ? `${appName} reads` : `routine ${appName} updates`} for 1 hour.`;
      case 'tool_always':
        return 'Always allow this specific tool for this agent.';
      case 'agent_always':
        return `Always allow ${isRead ? `${appName} reads` : `routine ${appName} updates`} for this agent.`;
      case 'profile_always': {
        const count = profileAgentsCount ?? 1;
        return `Updates ${profileName ?? 'this Security Profile'} (${count} ${count === 1 ? 'agent' : 'agents'}).`;
      }
      case 'trust_connection':
        return `Marks ${appName} Private in Firewall; deletes and sharing stay guarded.`;
      default:
        return 'Approve only this single request.';
    }
  }

  return (
    <section className="flex flex-col gap-7">
      {/* Header */}
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div className="flex flex-col gap-1">
          <div className="flex flex-wrap items-center gap-2.5">
            <h1 className="text-2xl font-semibold tracking-tight">Overview</h1>
            {isPaused && <StatusPill label="Paused" tone="danger" />}
          </div>
          <p className="text-sm text-muted-foreground">
            Monitor your agents, connected apps, memory, and approval rules here.
          </p>
        </div>

        {canControlLockdown && (
          <div className="flex items-center gap-2">
            {!isPaused ? (
              <Button
                variant="outline"
                size="sm"
                data-testid="lockdown-btn"
                title="Pause all AI access"
                onClick={onLockdown}
                className="text-destructive hover:text-destructive"
              >
                <Lock />
                Pause all AI
              </Button>
            ) : (
              <Button size="sm" data-testid="restore-btn" onClick={onRestore}>
                <Unlock />
                Resume AI
              </Button>
            )}
          </div>
        )}
      </div>

      {/* Live Gateway Topology Canvas */}
      <GatewayTopology
        workspaceId={workspaceId}
        harnesses={harnesses}
        agents={agents}
        connections={connections}
        memoryVaults={memoryVaults}
        skills={skills}
        approvals={approvals}
        receipts={receipts}
        lockedDown={isPaused}
        liveMode={liveMode}
        liveConnected={liveConnected}
        onToggleLiveMode={onToggleLiveMode}
        storageKey="overview"
        onNavigate={onNavigate}
        onAddAgent={onAddAgent}
        onAddConnection={onAddConnection}
        onAddSkill={onAddSkill}
      />

      {reconnectNeededConns.length > 0 && (
        <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-amber-500/40 bg-amber-500/10 px-4 py-3 text-xs">
          <span className="text-foreground">
            <strong className="font-semibold">
              {reconnectNeededConns.map((c) => c.display_name).join(', ')}
            </strong>{' '}
            {reconnectNeededConns.length === 1 ? 'session expired' : 'sessions expired'} — reconnect to restore agent tool calls.
          </span>
          <Button size="sm" variant="outline" className="h-7 text-xs" onClick={() => onNavigate('connections')}>
            Open Connected Apps
          </Button>
        </div>
      )}

      {/* Quiet 6-stat summary strip */}
      <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 gap-px rounded-xl border border-border/80 bg-border/60 overflow-hidden">
        <button
          type="button"
          onClick={() => onNavigate('agents')}
          className="bg-card px-4 py-3.5 sm:px-5 text-left transition-colors hover:bg-muted/50 cursor-pointer"
        >
          <div className="text-xl font-semibold tracking-tight tabular-nums">{totalActiveAgentsCount}</div>
          <div className="mt-0.5 text-xs text-muted-foreground">Agents</div>
        </button>

        <button
          type="button"
          onClick={() => onNavigate('connections')}
          className="bg-card px-4 py-3.5 sm:px-5 text-left transition-colors hover:bg-muted/50 cursor-pointer"
        >
          <div className="text-xl font-semibold tracking-tight tabular-nums">{connectedAppGroups.length}</div>
          <div className="mt-0.5 text-xs text-muted-foreground">
            Connected apps
            {activeConnections.length > connectedAppGroups.length
              ? ` · ${activeConnections.length} accounts`
              : totalToolsCount > 0
                ? ` · ${totalToolsCount} tools`
                : ''}
          </div>
        </button>

        <button
          type="button"
          onClick={() => onNavigate('memory')}
          className="bg-card px-4 py-3.5 sm:px-5 text-left transition-colors hover:bg-muted/50 cursor-pointer"
        >
          <div className="text-xl font-semibold tracking-tight tabular-nums">{memoryVaults.length || 1}</div>
          <div className="mt-0.5 text-xs text-muted-foreground">Memory vaults</div>
        </button>

        <button
          type="button"
          onClick={() => onNavigate('skills')}
          className="bg-card px-4 py-3.5 sm:px-5 text-left transition-colors hover:bg-muted/50 cursor-pointer"
        >
          <div className="text-xl font-semibold tracking-tight tabular-nums">{skills.length}</div>
          <div className="mt-0.5 text-xs text-muted-foreground">Skills</div>
        </button>

        <button
          type="button"
          onClick={() => onNavigate('profiles')}
          className="bg-card px-4 py-3.5 sm:px-5 text-left transition-colors hover:bg-muted/50 cursor-pointer"
        >
          <div className="text-xl font-semibold tracking-tight tabular-nums">{profiles.length}</div>
          <div className="mt-0.5 text-xs text-muted-foreground">Profiles</div>
        </button>

        <button
          type="button"
          onClick={() => onNavigate('approvals')}
          className="bg-card px-4 py-3.5 sm:px-5 text-left transition-colors hover:bg-muted/50 cursor-pointer"
        >
          <div
            className={`text-xl font-semibold tracking-tight tabular-nums ${totalWaitingCount > 0 ? 'text-primary' : ''}`}
          >
            {totalWaitingCount}
          </div>
          <div className="mt-0.5 text-xs text-muted-foreground">Waiting on you</div>
        </button>
      </div>

      {/* Approvals (only prominent when pending) & Recent Activity */}
      <div className={`grid grid-cols-1 gap-6 ${hasWaitingItems ? 'lg:grid-cols-2' : ''}`}>
        {hasWaitingItems && (
          <div className="flex flex-col gap-2.5">
            <div className="flex items-center justify-between">
              <h2 className="text-sm font-semibold">Waiting for your approval ({totalWaitingCount})</h2>
              <button
                type="button"
                onClick={() => onNavigate('approvals')}
                className="text-xs font-medium text-muted-foreground hover:text-foreground cursor-pointer"
              >
                See all
              </button>
            </div>

            <div className="divide-y divide-border/70 border-t border-b border-border/70">
              {toolReviewBundles.slice(0, 3).map((bundle) => {
                const brand = resolveConnectionBrand({
                  provider: bundle.provider,
                  base_url: bundle.baseUrl,
                  server_metadata: bundle.serverMetadata,
                });
                const isAccepting = bundleAcceptBusyKey === bundle.key;
                return (
                  <div
                    key={bundle.key}
                    className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 py-3.5 px-1 -mx-1 rounded-lg hover:bg-muted/35 transition-colors"
                  >
                    <button
                      type="button"
                      onClick={() => onNavigate('approvals')}
                      className="flex items-center gap-3 min-w-0 flex-1 text-left cursor-pointer"
                    >
                      <div className="flex size-7 shrink-0 items-center justify-center rounded-lg border border-border/80 bg-white dark:bg-muted/60 p-1 shadow-2xs">
                        <BrandIcon
                          name={bundle.appName}
                          domain={brand.domain}
                          simpleIconSlug={brand.simpleIconSlug}
                          iconUrl={brand.iconUrl}
                          fallbackIcon={<Plug className="size-3.5" />}
                          className="size-3.5"
                        />
                      </div>
                      <div className="flex flex-col gap-0.5 min-w-0">
                        <span className="text-sm font-medium truncate">
                          {bundle.appName} · {bundle.pendingCount} scanned {bundle.pendingCount === 1 ? 'tool' : 'tools'}
                        </span>
                        <span className="text-xs text-muted-foreground truncate">
                          Held by Safety Shield for review
                        </span>
                      </div>
                    </button>
                    <div className="flex items-center gap-2 shrink-0">
                      {onReviewConnectionTools && bundle.connectionId && (bundle.workspaceId ?? workspaceId) && (
                        <Button
                          size="sm"
                          className="flex-1 sm:flex-initial"
                          disabled={isAccepting}
                          onClick={async () => {
                            const targetWs = bundle.workspaceId ?? workspaceId;
                            if (!bundle.connectionId || !targetWs) return;
                            setBundleAcceptBusyKey(bundle.key);
                            try {
                              await onReviewConnectionTools(bundle.connectionId, targetWs, 'approve', {
                                appName: bundle.appName,
                              });
                            } finally {
                              setBundleAcceptBusyKey(null);
                            }
                          }}
                        >
                          <Check />
                          {isAccepting
                            ? 'Accepting...'
                            : bundle.pendingCount === 1
                              ? 'Allow'
                              : `Accept all (${bundle.pendingCount})`}
                        </Button>
                      )}
                      <Button
                        size="sm"
                        variant="outline"
                        className="flex-1 sm:flex-initial"
                        onClick={() => onNavigate('approvals')}
                      >
                        Review
                      </Button>
                    </div>
                  </div>
                );
              })}
              {regularPendingApprovals.slice(0, Math.max(0, 4 - Math.min(toolReviewBundles.length, 3))).map((a) => {
                const isDenying = rowDenyBusyId === a.id;
                return (
                  <div
                    key={a.id}
                    role="button"
                    tabIndex={0}
                    onClick={() => openApprovalModal(a)}
                    onKeyDown={(e) => {
                      if (e.key === 'Enter' || e.key === ' ') {
                        e.preventDefault();
                        openApprovalModal(a);
                      }
                    }}
                    className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 py-3.5 px-1 -mx-1 rounded-lg hover:bg-muted/35 transition-colors cursor-pointer"
                  >
                    <div className="flex items-center gap-3 min-w-0 flex-1">
                      <ApprovalLogoPair approval={a} agentMap={agentLookup} connections={connections} compact />
                      <div className="flex flex-col gap-0.5 min-w-0">
                        <span className="text-sm font-medium truncate">{friendlyApprovalTitle(a)}</span>
                        <span className="text-xs text-muted-foreground">{formatRelativeTime(a.created_at)}</span>
                      </div>
                    </div>
                    <div className="flex items-center gap-2 shrink-0" onClick={(e) => e.stopPropagation()}>
                      <Button
                        size="sm"
                        className="flex-1 sm:flex-initial"
                        disabled={isDenying}
                        onClick={() => openApprovalModal(a)}
                      >
                        <Check />
                        Approve
                      </Button>
                      <Button
                        size="sm"
                        variant="outline"
                        className="flex-1 sm:flex-initial"
                        disabled={isDenying}
                        onClick={async () => {
                          setRowDenyBusyId(a.id);
                          try {
                            await onDeny(a.id, a.workspace_id);
                          } finally {
                            setRowDenyBusyId(null);
                          }
                        }}
                      >
                        <X />
                        {isDenying ? 'Declining...' : 'Decline'}
                      </Button>
                    </div>
                  </div>
                );
              })}
            </div>
          </div>
        )}

        {(receipts.length > 0 || hasWaitingItems) && (
          <div className="flex flex-col gap-2.5">
            <div className="flex items-center justify-between">
              <h2 className="text-sm font-semibold">Recent activity</h2>
              <button
                type="button"
                onClick={() => onNavigate('activity')}
                className="text-xs font-medium text-muted-foreground hover:text-foreground cursor-pointer"
              >
                Open log
              </button>
            </div>

            <div className="divide-y divide-border/70 border-t border-b border-border/70">
              {receipts.length === 0 ? (
                <div className="py-5 text-sm text-muted-foreground">No AI activity recorded yet.</div>
              ) : (
                receipts.slice(0, 5).map((r) => (
                  <div key={r.id} className="flex items-center justify-between gap-3 py-3">
                    <div className="flex items-center gap-2 min-w-0">
                      <span className="text-sm truncate">{r.plain_summary}</span>
                      {r.stage === 'blocked' && <Badge variant="destructive">Blocked</Badge>}
                    </div>
                    <span className="text-xs text-muted-foreground shrink-0 tabular-nums">
                      {formatRelativeTime(r.created_at)}
                    </span>
                  </div>
                ))
              )}
            </div>
          </div>
        )}
      </div>

      {/* Subtle Quick Start reopen strip — shown only if the user hid the bottom guide before completing setup */}
      {showQuickStartResume && onOpenQuickStart && (
        <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-border/80 bg-card px-4 py-3">
          <div className="flex items-center gap-2.5 min-w-0">
            <span className="flex size-8 shrink-0 items-center justify-center rounded-lg bg-primary/10 text-primary">
              <Sparkles className="size-4" />
            </span>
            <div className="min-w-0">
              <div className="text-sm font-medium text-foreground">
                Quick Start · {quickStartCompleted} of {quickStartTotal} complete
              </div>
              <p className="text-xs text-muted-foreground">
                Connect your first agent, connect a tool, and set up a profile with memory.
              </p>
            </div>
          </div>
          <Button type="button" size="sm" variant="outline" onClick={onOpenQuickStart} className="shrink-0">
            Resume Quick Start
            <ArrowRight className="size-3.5" />
          </Button>
        </div>
      )}

      {/* Overview Approval Modal */}
      <Dialog
        open={Boolean(reviewApproval)}
        onOpenChange={(open) => {
          if (!open && !modalBusy) {
            setReviewApproval(null);
            setModalError(null);
          }
        }}
        className="max-w-md"
      >
        {reviewApproval && (() => {
          const agentInfo = resolveAgentInfo(reviewApproval, agentLookup);
          const toolInfo = resolveToolInfo(reviewApproval, connections);
          const friendly = describeApproval(reviewApproval, toolInfo);
          const visibleModes = getVisibleGrantModes(reviewApproval, currentUserRole);
          const effectiveMode: GrantMode = visibleModes.includes(selectedMode)
            ? selectedMode
            : (visibleModes[0] ?? 'once');
          const isReadGrant = reviewApproval.grant_policy?.accessMode === 'read';
          const ucOptions = friendly.upstreamConfirmation?.options ?? [];
          const ucAllowOptions = ucOptions.filter((o) => !o.value.startsWith('DENY'));
          const ucDenyOption = ucOptions.find((o) => o.value.startsWith('DENY'));
          const requiresProfileConfirm =
            effectiveMode === 'profile_always' &&
            (reviewApproval.profile_agents_count ?? 0) > 1 &&
            !confirmProfile;
          const primaryApproveLabel = grantModeButtonLabel(effectiveMode, {
            isReadGrant,
            profileName: reviewApproval.profile_name,
            appName: toolInfo.appName,
            onceLabel: ucAllowOptions[0]?.label,
          });
          const primaryDenyLabel = ucDenyOption?.label ?? 'Decline';

          return (
            <div className="flex flex-col gap-3.5">
              <DialogHeader className="pb-0 pr-6">
                <div className="flex items-center gap-3">
                  <ApprovalLogoPair
                    approval={reviewApproval}
                    agentMap={agentLookup}
                    connections={connections}
                    compact
                  />
                  <div className="min-w-0">
                    <DialogTitle className="text-base leading-snug">{friendly.title}</DialogTitle>
                    <DialogDescription className="mt-0.5 text-xs">
                      {agentInfo.name} → {toolInfo.appName}
                      {reviewApproval.destination ? ` · ${reviewApproval.destination}` : ''}
                      {' · '}
                      {formatExpiry(reviewApproval.expires_at, reviewApproval.status)}
                    </DialogDescription>
                  </div>
                </div>
              </DialogHeader>

              {friendly.firewallAlert?.message && (
                <div
                  className={`flex items-start gap-2 rounded-lg border px-3 py-2 text-xs leading-relaxed ${
                    friendly.firewallAlert.softCheck
                      ? 'border-border/70 bg-muted/30 text-muted-foreground'
                      : 'border-destructive/30 bg-destructive/5 text-destructive'
                  }`}
                >
                  {friendly.firewallAlert.softCheck ? (
                    <ShieldAlert className="size-3.5 mt-0.5 shrink-0" />
                  ) : (
                    <AlertTriangle className="size-3.5 mt-0.5 shrink-0" />
                  )}
                  <span>{friendly.firewallAlert.message}</span>
                </div>
              )}

              {reviewApproval.agent_reported_reason && (
                <div className="rounded-lg border border-border/60 bg-muted/20 px-3 py-2 text-xs text-muted-foreground">
                  <span className="font-medium text-foreground">Agent note (unverified):</span>{' '}
                  {reviewApproval.agent_reported_reason}
                </div>
              )}

              {visibleModes.length > 1 && (
                <div className="flex flex-col gap-2">
                  <span className="text-xs font-medium text-foreground">Allow for</span>
                  <div className="flex flex-wrap gap-1.5">
                    {visibleModes.map((mode) => {
                      const active = effectiveMode === mode;
                      return (
                        <button
                          key={mode}
                          type="button"
                          disabled={Boolean(modalBusy)}
                          onClick={() => {
                            setSelectedMode(mode);
                            setConfirmProfile(false);
                            setModalError(null);
                          }}
                          className={`rounded-lg border px-2.5 py-1.5 text-xs font-medium transition-colors cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring ${
                            active
                              ? 'border-primary bg-primary/10 text-primary'
                              : 'border-border/80 bg-background text-foreground/85 hover:bg-muted/50'
                          }`}
                        >
                          {shortGrantLabel(mode, isReadGrant)}
                        </button>
                      );
                    })}
                  </div>
                  <p className="text-[11px] text-muted-foreground">
                    {grantModeHint(
                      effectiveMode,
                      isReadGrant,
                      toolInfo.appName,
                      reviewApproval.profile_name,
                      reviewApproval.profile_agents_count,
                    )}
                    {requiresProfileConfirm ? ' Click Confirm to apply.' : ''}
                  </p>
                </div>
              )}

              {modalError && (
                <div className="flex items-start gap-2 rounded-lg border border-destructive/30 bg-destructive/5 px-3 py-2 text-xs text-destructive">
                  <AlertTriangle className="size-3.5 mt-0.5 shrink-0" />
                  <span>{modalError}</span>
                </div>
              )}

              <div className="flex items-center justify-between gap-2 pt-1">
                <Button
                  type="button"
                  size="sm"
                  variant="outline"
                  disabled={Boolean(modalBusy)}
                  onClick={async () => {
                    setModalBusy('deny');
                    setModalError(null);
                    try {
                      await onDeny(reviewApproval.id, reviewApproval.workspace_id);
                      setReviewApproval(null);
                    } catch (err) {
                      setModalError(err instanceof Error ? err.message : 'Failed to decline request.');
                    } finally {
                      setModalBusy(null);
                    }
                  }}
                >
                  <X className="size-3.5" />
                  {modalBusy === 'deny' ? 'Declining...' : primaryDenyLabel}
                </Button>

                <Button
                  type="button"
                  size="sm"
                  disabled={Boolean(modalBusy)}
                  onClick={async () => {
                    if (requiresProfileConfirm) {
                      setConfirmProfile(true);
                      return;
                    }
                    setModalBusy('approve');
                    setModalError(null);
                    try {
                      await onApprove(
                        reviewApproval.id,
                        reviewApproval.workspace_id,
                        ucAllowOptions[0]?.value,
                        effectiveMode,
                      );
                      setReviewApproval(null);
                    } catch (err) {
                      setModalError(err instanceof Error ? err.message : 'Failed to approve request.');
                    } finally {
                      setModalBusy(null);
                    }
                  }}
                >
                  <Check className="size-3.5" />
                  {modalBusy === 'approve'
                    ? 'Approving...'
                    : requiresProfileConfirm
                      ? `Confirm (${reviewApproval.profile_agents_count} agents)`
                      : primaryApproveLabel}
                </Button>
              </div>
            </div>
          );
        })()}
      </Dialog>
    </section>
  );
}
