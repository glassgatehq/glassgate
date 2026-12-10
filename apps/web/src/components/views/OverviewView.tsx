'use client';

import React, { useMemo } from 'react';
import {
  ArrowRight,
  Check,
  Lock,
  Sparkles,
  Unlock,
  X,
} from 'lucide-react';
import { GatewayTopology } from '../GatewayTopology';
import { ApprovalLogoPair, buildAgentLookup } from './ApprovalsView';
import type {
  AgentItem,
  ApprovalItem,
  ConnectionItem,
  DeviceItem,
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
  harnesses = [],
  agents,
  connections,
  profiles = [],
  memoryVaults = [],
  skills = [],
  approvals,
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
}: {
  workspaceId?: string;
  harnesses?: HarnessItem[];
  agents: AgentItem[];
  connections: ConnectionItem[];
  profiles?: PermissionProfileItem[];
  memoryVaults?: MemoryVaultItem[];
  skills?: SkillItem[];
  devices?: DeviceItem[];
  members?: WorkspaceMember[];
  approvals: ApprovalItem[];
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
  onApprove: (id: string) => Promise<void>;
  onDeny: (id: string) => Promise<void>;
}) {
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
  const totalToolsCount = activeConnections.reduce((acc, c) => acc + (c.tool_count ?? 0), 0);
  const reconnectNeededConns = activeConnections.filter(
    (c) => c.upstream_revocation_status && c.upstream_revocation_status !== 'not_revoked',
  );
  const pendingApprovals = approvals.filter((a) => a.status === 'pending');
  const agentLookup = useMemo(() => buildAgentLookup(harnesses, agents), [harnesses, agents]);
  const isPaused = lockedDown ?? security.lockedDown;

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
          <div className="text-xl font-semibold tracking-tight tabular-nums">{activeConnections.length}</div>
          <div className="mt-0.5 text-xs text-muted-foreground">
            Connected apps{totalToolsCount > 0 ? ` · ${totalToolsCount} tools` : ''}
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
            className={`text-xl font-semibold tracking-tight tabular-nums ${pendingApprovals.length > 0 ? 'text-primary' : ''}`}
          >
            {pendingApprovals.length}
          </div>
          <div className="mt-0.5 text-xs text-muted-foreground">Waiting on you</div>
        </button>
      </div>

      {/* Approvals (only prominent when pending) & Recent Activity */}
      <div className={`grid grid-cols-1 gap-6 ${pendingApprovals.length > 0 ? 'lg:grid-cols-2' : ''}`}>
        {pendingApprovals.length > 0 && (
          <div className="flex flex-col gap-2.5">
            <div className="flex items-center justify-between">
              <h2 className="text-sm font-semibold">Waiting for your approval ({pendingApprovals.length})</h2>
              <button
                type="button"
                onClick={() => onNavigate('approvals')}
                className="text-xs font-medium text-muted-foreground hover:text-foreground cursor-pointer"
              >
                See all
              </button>
            </div>

            <div className="divide-y divide-border/70 border-t border-b border-border/70">
              {pendingApprovals.slice(0, 4).map((a) => (
                <div key={a.id} className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 py-3.5">
                  <div className="flex items-center gap-3 min-w-0 flex-1">
                    <ApprovalLogoPair approval={a} agentMap={agentLookup} connections={connections} compact />
                    <div className="flex flex-col gap-0.5 min-w-0">
                      <span className="text-sm font-medium truncate">{friendlyApprovalTitle(a)}</span>
                      <span className="text-xs text-muted-foreground">{formatRelativeTime(a.created_at)}</span>
                    </div>
                  </div>
                  <div className="flex items-center gap-2 shrink-0">
                    <Button size="sm" className="flex-1 sm:flex-initial" onClick={() => onApprove(a.id)}>
                      <Check />
                      Approve
                    </Button>
                    <Button size="sm" variant="outline" className="flex-1 sm:flex-initial" onClick={() => onDeny(a.id)}>
                      <X />
                      Decline
                    </Button>
                  </div>
                </div>
              ))}
            </div>
          </div>
        )}

        {(receipts.length > 0 || pendingApprovals.length > 0) && (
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
    </section>
  );
}
