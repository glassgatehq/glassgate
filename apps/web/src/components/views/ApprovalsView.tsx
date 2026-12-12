'use client';

import React, { useMemo, useState } from 'react';
import {
  AlertTriangle,
  ArrowRight,
  Bot,
  Check,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  Clock,
  Database,
  FileCode2,
  ShieldAlert,
  UserCheck,
  X,
} from 'lucide-react';
import type {
  AgentItem,
  ApprovalItem,
  CockpitScope,
  ConnectionItem,
  FlaggedToolItem,
  GrantMode,
  HarnessItem,
  NavTab,
  Workspace,
} from '../types';
import { isCustomAppProvider } from '../../lib/connection-identity';
import {
  groupFlaggedToolsByApp,
  isToolTrustApproval,
  type BundledFlaggedToolItem,
  type FlaggedToolAppBundle,
} from '../../lib/flagged-tools';
import { FlaggedToolBundles } from '../FlaggedToolBundles';
import { BrandIcon, BrandMark, getAgentBrand, getConnectorBrand, resolveConnectionBrand } from '../ui/BrandIcon';
import { Badge } from '../ui/badge';
import { Button } from '../ui/button';
import { CopyButton, Empty } from '../ui/primitives-extra';
import {
  CountPill,
  FilterChip,
  FilterDropdown,
  ResourceSearchInput,
  RowTag,
} from '../ui/resource-list';
import { Select } from '../ui/select';
import { Sheet } from '../ui/sheet';

type StatusFilter = 'all' | 'pending' | 'approved' | 'denied';

interface UpstreamConfirmation {
  source: string;
  title: string;
  message: string;
  questionTitle: string;
  fieldKey?: string;
  options: Array<{ value: string; label: string }>;
  learnMoreUrl?: string;
}

interface FirewallAlertFacts {
  code?: string;
  message?: string;
  connectionId?: string;
  canTrustConnection?: boolean;
  softCheck?: boolean;
  riskScore?: number;
  sinkClass?: string;
  sourceProvider?: string;
}

interface FriendlyApproval {
  title: string;
  summary: string;
  contextSnippet: string | null;
  rows: Array<{ label: string; value: string }>;
  argsPreview: Record<string, unknown> | null;
  firewallAlert: FirewallAlertFacts | null;
  upstreamConfirmation: UpstreamConfirmation | null;
}

interface ResolvedAgentInfo {
  name: string;
  clientType: string | null;
  isHumanTest?: boolean;
}

interface ResolvedToolInfo {
  appName: string;
  toolName: string | null;
  providerKey: string;
  domain?: string;
  simpleIconSlug?: string;
  iconUrl?: string;
  kind: 'connector' | 'memory' | 'skills' | 'glassgate';
}

function formatRelative(iso: string): string {
  const sec = Math.max(0, Math.floor((Date.now() - new Date(iso).getTime()) / 1000));
  if (sec < 10) return 'Just now';
  if (sec < 60) return `${sec}s ago`;
  if (sec < 3600) return `${Math.floor(sec / 60)}m ago`;
  if (sec < 86400) return `${Math.floor(sec / 3600)}h ago`;
  return new Date(iso).toLocaleDateString();
}

function formatPendingAge(iso: string): string {
  const sec = Math.max(0, Math.floor((Date.now() - new Date(iso).getTime()) / 1000));
  if (sec < 60) return `${sec}s ago`;
  if (sec < 3600) return `${Math.floor(sec / 60)}m ago`;
  if (sec < 86400) return `${Math.floor(sec / 3600)}h ago`;
  return `${Math.floor(sec / 86400)}d ago`;
}

export function isApprovalExpired(a: ApprovalItem): boolean {
  if (a.status !== 'pending') return false;
  return new Date(a.expires_at).getTime() <= Date.now();
}

function isExpiringSoon(expiresAt: string): boolean {
  const remainingMs = new Date(expiresAt).getTime() - Date.now();
  return remainingMs > 0 && remainingMs <= 15 * 60_000;
}

function isStalePending(a: ApprovalItem): boolean {
  if (a.status !== 'pending' || isApprovalExpired(a)) return false;
  return Date.now() - new Date(a.created_at).getTime() >= 15 * 60_000;
}

export function formatExpiry(expiresAt: string, status: string): string {
  if (status !== 'pending') return status === 'denied' ? 'Declined' : status.charAt(0).toUpperCase() + status.slice(1);
  const diffMin = Math.round((new Date(expiresAt).getTime() - Date.now()) / 60_000);
  if (diffMin <= 0) return 'Expired';
  if (diffMin === 1) return 'Expires in 1m';
  if (diffMin < 60) return `Expires in ${diffMin}m`;
  if (diffMin < 6 * 60) {
    const hrs = Math.floor(diffMin / 60);
    const remMin = diffMin % 60;
    return remMin > 0 ? `Expires in ${hrs}h ${remMin}m` : `Expires in ${hrs}h`;
  }
  if (diffMin < 48 * 60) {
    return `Expires in ${Math.round(diffMin / 60)}h`;
  }
  return `Expires in ${Math.round(diffMin / 1440)}d`;
}

function inferClientTypeFromName(name: string | null | undefined): string | null {
  if (!name) return null;
  const lower = name.toLowerCase();
  for (const key of ['claude', 'cursor', 'chatgpt', 'codex', 'opencode', 'gemini', 'grok', 'muse', 'openclaw', 'jetbrains', 'vscode']) {
    if (lower.includes(key)) return key;
  }
  return null;
}

function inferProviderFromDestination(dest: string): string | null {
  const d = dest.toLowerCase();
  if (d.includes('github')) return 'github';
  if (d.includes('linear')) return 'linear';
  if (d.includes('slack')) return 'slack';
  if (d.includes('notion')) return 'notion';
  if (d.includes('gmail') || d.includes('mail.google')) return 'gmail';
  if (d.includes('calendar.google')) return 'google_calendar';
  if (d.includes('drive.google')) return 'google_drive';
  if (d.includes('docs.google')) return 'google_docs';
  if (d.includes('outlook')) return 'outlook';
  if (d.includes('figma')) return 'figma';
  if (d.includes('gitlab')) return 'gitlab';
  if (d.includes('jira') || d.includes('atlassian')) return 'jira';
  if (d.includes('supabase')) return 'supabase';
  if (d.includes('vercel')) return 'vercel';
  if (d.includes('sentry')) return 'sentry';
  if (d.includes('stripe')) return 'stripe';
  if (d.includes('asana')) return 'asana';
  return null;
}

export function resolveAgentInfo(
  a: ApprovalItem,
  agentMap: Map<string, { name: string; clientType: string | null }>,
): ResolvedAgentInfo {
  const facts = a.trusted_facts ?? {};
  if (a.action === 'glassgate.test.approval' || facts.kind === 'diagnostic_test') {
    const reqBy = typeof facts.requestedBy === 'string' && facts.requestedBy.trim() ? facts.requestedBy.trim() : null;
    return {
      name: reqBy ?? 'Diagnostic test',
      clientType: null,
      isHumanTest: true,
    };
  }

  if (a.subject_id) {
    const found = agentMap.get(a.subject_id);
    if (found) {
      return {
        name: found.name,
        clientType: found.clientType ?? inferClientTypeFromName(found.name),
      };
    }
  }

  const factName =
    (typeof facts.agentName === 'string' && facts.agentName.trim()) ||
    (typeof facts.clientName === 'string' && facts.clientName.trim()) ||
    null;
  const factClientType =
    (typeof facts.clientType === 'string' && facts.clientType.trim()) ||
    inferClientTypeFromName(factName);

  return {
    name: factName ?? 'AI Agent',
    clientType: factClientType,
  };
}

export function resolveToolInfo(a: ApprovalItem, connections: ConnectionItem[]): ResolvedToolInfo {
  const facts = a.trusted_facts ?? {};
  const factProvider = typeof facts.provider === 'string' && facts.provider.trim() ? facts.provider.trim() : null;
  const factService = typeof facts.service === 'string' && facts.service.trim() ? facts.service.trim() : null;
  const factTool = typeof facts.tool === 'string' && facts.tool.trim() ? facts.tool.trim() : null;

  if (a.action === 'glassgate.test.approval' || facts.kind === 'diagnostic_test') {
    return {
      appName: 'Glassgate',
      toolName: 'test.approval',
      providerKey: 'glassgate',
      kind: 'glassgate',
    };
  }

  if (a.action.startsWith('memory.') || factTool?.startsWith('memory_') || factProvider === 'memory') {
    return {
      appName: 'Memory Bank',
      toolName: factTool ?? a.action,
      providerKey: 'memory',
      kind: 'memory',
    };
  }

  if (a.action.startsWith('skill.') || factTool?.startsWith('skill_') || factProvider === 'skills') {
    return {
      appName: 'Skills',
      toolName: factTool ?? a.action,
      providerKey: 'skills',
      kind: 'skills',
    };
  }

  let providerKey = factProvider;
  if (!providerKey && a.action.startsWith('github.')) providerKey = 'github';
  if (!providerKey) {
    const colonMatch = a.resource_summary.match(/^([a-z0-9_-]+):/i);
    if (colonMatch?.[1]) {
      providerKey = colonMatch[1].toLowerCase().replace(/-/g, '_');
    }
  }
  if (!providerKey) {
    providerKey = inferProviderFromDestination(a.destination) ?? a.destination;
  }

  const factConnectionId =
    typeof facts.connectionId === 'string' && facts.connectionId
      ? facts.connectionId
      : typeof (facts.firewallAlert as Record<string, unknown> | undefined)?.connectionId === 'string'
        ? String((facts.firewallAlert as Record<string, unknown>).connectionId)
        : null;

  const matchedConn =
    (factConnectionId ? connections.find((c) => c.id === factConnectionId) : undefined) ??
    (factService
      ? connections.find((c) => c.display_name.toLowerCase() === factService.toLowerCase())
      : undefined) ??
    (!isCustomAppProvider(providerKey)
      ? connections.find((c) => c.provider.toLowerCase() === providerKey!.toLowerCase())
      : undefined);

  const brand = matchedConn
    ? { ...getConnectorBrand(providerKey), ...resolveConnectionBrand(matchedConn) }
    : getConnectorBrand(providerKey);
  const appName =
    factService ??
    matchedConn?.display_name ??
    (brand.name !== providerKey ? brand.name : a.destination);

  let derivedToolName = factTool;
  if (!derivedToolName && a.resource_summary.includes(':')) {
    const afterColon = a.resource_summary.split(':').slice(1).join(':').trim();
    if (afterColon) derivedToolName = afterColon;
  }

  return {
    appName,
    toolName: derivedToolName,
    providerKey,
    domain: brand.domain,
    simpleIconSlug: brand.simpleIconSlug,
    iconUrl: brand.iconUrl,
    kind: 'connector',
  };
}

export function describeApproval(a: ApprovalItem, toolInfo: ResolvedToolInfo): FriendlyApproval {
  const facts = a.trusted_facts ?? {};
  const str = (key: string): string | null => {
    const val = facts[key];
    return typeof val === 'string' && val.trim() ? val.trim() : null;
  };
  const argsPreview =
    typeof facts.argsPreview === 'object' && facts.argsPreview !== null && !Array.isArray(facts.argsPreview)
      ? (facts.argsPreview as Record<string, unknown>)
      : null;
  const firewallAlert =
    typeof facts.firewallAlert === 'object' && facts.firewallAlert !== null
      ? (facts.firewallAlert as FirewallAlertFacts)
      : null;

  let upstreamConfirmation: UpstreamConfirmation | null = null;
  if (typeof facts.upstreamConfirmation === 'object' && facts.upstreamConfirmation !== null) {
    const uc = facts.upstreamConfirmation as Record<string, unknown>;
    const rawOpts = Array.isArray(uc.options) ? uc.options : [];
    const options = rawOpts
      .filter((o): o is { value: unknown; label: unknown } => Boolean(o && typeof o === 'object'))
      .map((o) => ({
        value: typeof o.value === 'string' ? o.value : String(o.value ?? ''),
        label: typeof o.label === 'string' ? o.label : String(o.value ?? ''),
      }))
      .filter((o) => o.value.length > 0);
    const rawLearnMore = typeof uc.learnMoreUrl === 'string' ? uc.learnMoreUrl.trim() : '';
    const learnMoreUrl = rawLearnMore.startsWith('https://') ? rawLearnMore : undefined;
    if (typeof uc.message === 'string' && uc.message.trim()) {
      upstreamConfirmation = {
        source: typeof uc.source === 'string' && uc.source.trim() ? uc.source.trim() : a.destination,
        title: typeof uc.title === 'string' && uc.title.trim() ? uc.title.trim() : `${toolInfo.appName} confirmation`,
        message: uc.message.trim(),
        questionTitle:
          typeof uc.questionTitle === 'string' && uc.questionTitle.trim()
            ? uc.questionTitle.trim()
            : 'Confirm this action?',
        fieldKey: typeof uc.fieldKey === 'string' ? uc.fieldKey : undefined,
        options,
        ...(learnMoreUrl ? { learnMoreUrl } : {}),
      };
    }
  }

  if (a.action === 'mcp.tool.trust' || facts.kind === 'mcp_tool_trust') {
    const service = str('service') ?? toolInfo.appName;
    const tool = str('tool') ?? toolInfo.toolName ?? a.resource_summary;
    const fwStatus = str('firewallStatus');
    const impacts = Array.isArray(facts.plainImpacts)
      ? facts.plainImpacts.filter((x): x is string => typeof x === 'string')
      : [];
    const rows: Array<{ label: string; value: string }> = [
      { label: 'App', value: service },
      { label: 'Tool', value: tool },
      {
        label: 'Reason',
        value:
          fwStatus === 'schema_mutated'
            ? 'Tool definition changed after initial connection'
            : 'Safety Shield flagged suspicious instructions in tool definition',
      },
      { label: 'Expiry', value: formatExpiry(a.expires_at, a.status) },
    ];
    return {
      title: `Review flagged tool · ${tool}`,
      summary:
        impacts[0] ??
        `Safety Shield held "${tool}" from ${service} for review. Approve only if you trust this app.`,
      contextSnippet: impacts[0] ?? `${service} · ${tool}`,
      rows,
      argsPreview: null,
      firewallAlert: {
        code: fwStatus === 'schema_mutated' ? 'SCHEMA_MUTATED' : 'POISONING_SUSPECTED',
        message: impacts.join(' · ') || 'Suspicious tool metadata detected by Safety Shield.',
      },
      upstreamConfirmation: null,
    };
  }

  if (a.action === 'glassgate.test.approval' || facts.kind === 'diagnostic_test') {
    return {
      title: 'Test approval notification',
      summary: str('note') ?? 'Harmless test request to verify Cockpit, Mac, and iPhone approval delivery.',
      contextSnippet: 'Diagnostic verification',
      rows: [
        { label: 'Type', value: 'End-to-end delivery test' },
        { label: 'Status', value: formatExpiry(a.expires_at, a.status) },
      ],
      argsPreview: null,
      firewallAlert,
      upstreamConfirmation: null,
    };
  }

  if (a.action === 'github.issue.create') {
    const repo = str('repo') ?? 'GitHub repository';
    const title = str('title') ?? a.resource_summary;
    return {
      title: `Create issue in ${repo}`,
      summary: `Requests permission to open a new issue in ${repo}.`,
      contextSnippet: title,
      rows: [
        { label: 'Service', value: 'GitHub' },
        { label: 'Repository', value: repo },
        { label: 'Issue title', value: title },
        { label: 'Expiry', value: formatExpiry(a.expires_at, a.status) },
      ],
      argsPreview,
      firewallAlert,
      upstreamConfirmation: null,
    };
  }

  if (a.action === 'profile.access.request') {
    const service = str('service') ?? toolInfo.appName;
    const accountLabel = str('accountLabel');
    const agentName = str('agentName') ?? 'AI agent';
    const accessLevel =
      str('accessLevel') === 'ask_writes'
        ? 'Ask first (reads + approval for writes)'
        : 'View only (read-only)';
    const impacts = Array.isArray(facts.plainImpacts)
      ? facts.plainImpacts.filter((x): x is string => typeof x === 'string')
      : [];
    const displayTarget =
      accountLabel && accountLabel !== service ? `${service} (${accountLabel})` : service;
    return {
      title: `Unlock ${displayTarget} for ${agentName}`,
      summary: impacts[0] ?? `${agentName} is asking to unlock ${accessLevel.toLowerCase()} access to ${displayTarget}.`,
      contextSnippet: accountLabel && accountLabel !== service ? `${accountLabel} · ${accessLevel}` : accessLevel,
      rows: [
        { label: 'AI agent', value: agentName },
        { label: 'Connected app', value: service },
        ...(accountLabel && accountLabel !== service ? [{ label: 'Account', value: accountLabel }] : []),
        { label: 'Requested level', value: accessLevel },
        {
          label: 'Safety check',
          value: str('ceilingStatus') === 'within_boundary' ? 'Passed safety ceiling' : 'Review required',
        },
        { label: 'Expiry', value: formatExpiry(a.expires_at, a.status) },
      ],
      argsPreview: null,
      firewallAlert,
      upstreamConfirmation: null,
    };
  }

  const rawTool = toolInfo.toolName;
  const accountLabel = str('accountLabel');
  const humanTool = rawTool ? rawTool.replace(/[_-]+/g, ' ') : a.resource_summary;
  const formattedTool = humanTool.charAt(0).toUpperCase() + humanTool.slice(1);
  const title = toolInfo.appName && !formattedTool.toLowerCase().startsWith(toolInfo.appName.toLowerCase())
    ? `${formattedTool} in ${toolInfo.appName}`
    : formattedTool;
  const appWithAccount =
    accountLabel && accountLabel !== toolInfo.appName ? `${toolInfo.appName} (${accountLabel})` : toolInfo.appName;

  // Pick a concise snippet from argsPreview if available
  let contextSnippet: string | null = null;
  if (upstreamConfirmation) {
    const firstLine = upstreamConfirmation.message.split('\n').find((l) => l.trim().length > 0)?.replace(/\*\*/g, '').trim();
    if (firstLine) contextSnippet = firstLine;
  }
  if (!contextSnippet && argsPreview) {
    for (const key of ['title', 'name', 'subject', 'repo', 'repository', 'channel', 'to', 'path', 'query', 'file']) {
      const val = argsPreview[key];
      if (typeof val === 'string' && val.trim()) {
        contextSnippet = val.trim();
        break;
      }
    }
  }
  if (!contextSnippet && a.agent_reported_reason) {
    contextSnippet = a.agent_reported_reason;
  }

  return {
    title,
    summary: upstreamConfirmation
      ? upstreamConfirmation.questionTitle
      : `Requests one-time permission to run ${rawTool ?? a.action} via ${appWithAccount}.`,
    contextSnippet,
    rows: [
      { label: 'Connected app', value: toolInfo.appName },
      ...(accountLabel && accountLabel !== toolInfo.appName ? [{ label: 'Account', value: accountLabel }] : []),
      ...(rawTool ? [{ label: 'Tool', value: rawTool }] : []),
      { label: 'Destination', value: a.destination },
      { label: 'Expiry', value: formatExpiry(a.expires_at, a.status) },
    ],
    argsPreview,
    firewallAlert,
    upstreamConfirmation,
  };
}

export function buildAgentLookup(
  harnesses: HarnessItem[] = [],
  agents: AgentItem[] = [],
  standaloneAgents: AgentItem[] = [],
): Map<string, { name: string; clientType: string | null }> {
  const map = new Map<string, { name: string; clientType: string | null }>();
  for (const h of harnesses) {
    for (const b of h.bindings) {
      map.set(b.agent_id, { name: h.name, clientType: h.client_type });
    }
  }
  for (const ag of [...standaloneAgents, ...agents]) {
    if (!map.has(ag.id)) {
      map.set(ag.id, { name: ag.name, clientType: ag.client_type });
    }
  }
  return map;
}

export function getVisibleGrantModes(a: ApprovalItem, currentUserRole?: string): GrantMode[] {
  const permittedModes = a.grant_policy?.permittedGrantModes ?? ['once'];
  const wsRole = currentUserRole ?? 'owner';
  return permittedModes.filter((m) => {
    if (m === 'profile_always') return wsRole === 'owner' && Boolean(a.profile_id);
    if (m === 'trust_connection') return wsRole === 'owner';
    return true;
  });
}

export function grantModeOptionLabel(
  mode: GrantMode,
  opts: { isReadGrant?: boolean; profileName?: string | null } = {},
): string {
  const { isReadGrant = false, profileName } = opts;
  switch (mode) {
    case 'lease_calls_5':
      return 'Next 5 calls';
    case 'lease_15m':
      return isReadGrant ? 'Reads · 15 min' : 'Allow · 15 min';
    case 'lease_1h':
      return isReadGrant ? 'Reads · 1 hour' : 'Allow · 1 hour';
    case 'agent_always':
      return isReadGrant ? 'Always (this agent)' : 'Always (this app · agent)';
    case 'profile_always':
      return `Always (${profileName ?? 'Profile'})`;
    case 'tool_always':
      return 'Always (this tool)';
    case 'trust_connection':
      return 'Always · Mark Private';
    default:
      return 'Once only';
  }
}

export function grantModeButtonLabel(
  mode: GrantMode,
  opts: { isReadGrant?: boolean; profileName?: string | null; appName?: string; onceLabel?: string } = {},
): string {
  const { isReadGrant = false, profileName, appName = 'app', onceLabel } = opts;
  if (onceLabel && mode === 'once') return onceLabel;
  switch (mode) {
    case 'lease_calls_5':
      return 'Allow (5 calls)';
    case 'lease_15m':
      return isReadGrant ? 'Allow Reads (15 min)' : 'Allow (15 min)';
    case 'lease_1h':
      return isReadGrant ? 'Allow Reads (1 hour)' : 'Allow (1 hour)';
    case 'agent_always':
      return isReadGrant ? 'Always (this agent)' : 'Always (this app)';
    case 'profile_always':
      return `Always (${profileName ?? 'Profile'})`;
    case 'tool_always':
      return 'Always (this tool)';
    case 'trust_connection':
      return `Approve & trust ${appName}`;
    default:
      return 'Approve once';
  }
}

export function ApprovalLogoPair({
  approval,
  agentMap,
  connections = [],
  compact = false,
}: {
  approval: ApprovalItem;
  agentMap: Map<string, { name: string; clientType: string | null }>;
  connections?: ConnectionItem[];
  compact?: boolean;
}) {
  const agent = resolveAgentInfo(approval, agentMap);
  const tool = resolveToolInfo(approval, connections);
  const boxSize = compact ? 'size-7 rounded-lg p-1' : 'size-9 rounded-xl p-1.5';
  const iconSize = compact ? 'size-3.5' : 'size-4';
  return (
    <div className="flex items-center gap-1.5 shrink-0">
      <AgentLogoBadge agent={agent} boxSize={boxSize} iconSize={iconSize} />
      <ArrowRight className="size-3 text-muted-foreground/60 shrink-0" />
      <ToolLogoBadge tool={tool} boxSize={boxSize} iconSize={iconSize} />
    </div>
  );
}

function AgentLogoBadge({
  agent,
  boxSize = 'size-9 rounded-xl p-1.5',
  iconSize = 'size-4',
}: {
  agent: ResolvedAgentInfo;
  boxSize?: string;
  iconSize?: string;
}) {
  const brand = getAgentBrand(agent.clientType);
  return (
    <div
      className={`flex shrink-0 items-center justify-center border border-border/80 bg-white dark:bg-muted/60 shadow-2xs ${boxSize}`}
      title={agent.name}
    >
      {agent.isHumanTest ? (
        <UserCheck className={`${iconSize} text-primary`} />
      ) : brand.domain || brand.simpleIconSlug ? (
        <BrandIcon
          name={agent.name}
          domain={brand.domain}
          simpleIconSlug={brand.simpleIconSlug}
          className={iconSize}
          fallbackIcon={<Bot className={`${iconSize} text-muted-foreground`} />}
        />
      ) : (
        <Bot className={`${iconSize} text-muted-foreground`} />
      )}
    </div>
  );
}

function ToolLogoBadge({
  tool,
  boxSize = 'size-9 rounded-xl p-1.5',
  iconSize = 'size-4',
}: {
  tool: ResolvedToolInfo;
  boxSize?: string;
  iconSize?: string;
}) {
  return (
    <div
      className={`flex shrink-0 items-center justify-center border border-border/80 bg-white dark:bg-muted/60 shadow-2xs ${boxSize}`}
      title={tool.appName}
    >
      {tool.kind === 'glassgate' ? (
        <BrandMark className={iconSize} />
      ) : tool.kind === 'memory' ? (
        <Database className={`${iconSize} text-primary`} />
      ) : tool.kind === 'skills' ? (
        <FileCode2 className={`${iconSize} text-primary`} />
      ) : (
        <BrandIcon
          name={tool.appName}
          domain={tool.domain}
          simpleIconSlug={tool.simpleIconSlug}
          iconUrl={tool.iconUrl}
          className={iconSize}
        />
      )}
    </div>
  );
}

function formatGrantModeLabel(mode: GrantMode | undefined): string | null {
  switch (mode) {
    case 'lease_calls_5':
      return '5 calls';
    case 'lease_15m':
      return '15 min';
    case 'lease_1h':
      return '1 hour';
    case 'agent_always':
      return 'Always (this agent)';
    case 'profile_always':
      return 'Always (Profile)';
    case 'tool_always':
      return 'Always (this tool)';
    case 'trust_connection':
      return 'Marked Private';
    default:
      return null;
  }
}

export function ApprovalsView({
  currentUserRole,
  approvals,
  flaggedTools = [],
  harnesses = [],
  agents = [],
  standaloneAgents = [],
  connections = [],
  onApprove,
  onRecoverLease,
  onDeny,
  onReviewFlaggedTool,
  onReviewConnectionTools,
  onTrustConnection,
}: {
  currentUserRole?: string;
  approvals: ApprovalItem[];
  flaggedTools?: FlaggedToolItem[];
  harnesses?: HarnessItem[];
  agents?: AgentItem[];
  standaloneAgents?: AgentItem[];
  connections?: ConnectionItem[];
  onApprove: (
    id: string,
    targetWorkspaceId?: string,
    elicitationChoice?: string,
    grantMode?: GrantMode,
    grantTarget?: string,
  ) => Promise<void>;
  onRecoverLease?: (
    id: string,
    targetWorkspaceId?: string,
    grantMode?: 'lease_15m' | 'lease_1h' | 'agent_always',
  ) => Promise<void>;
  onDeny: (id: string, targetWorkspaceId?: string) => Promise<void>;
  onReviewFlaggedTool?: (toolId: string, workspaceId: string, decision: 'approve' | 'block') => Promise<void>;
  onReviewConnectionTools?: (
    connectionId: string,
    workspaceId: string,
    decision: 'approve' | 'block',
    opts?: { includeBlocked?: boolean; appName?: string },
  ) => Promise<void>;
  onTrustConnection?: (connectionId: string, workspaceId: string | undefined, appName: string) => Promise<void>;
}) {
  const [filter, setFilter] = useState<StatusFilter>('all');
  const [searchQuery, setSearchQuery] = useState('');
  const [expandedRows, setExpandedRows] = useState<Record<string, boolean>>({});
  const [expandedTech, setExpandedTech] = useState<Record<string, boolean>>({});
  const [selectedGrantModes, setSelectedGrantModes] = useState<Record<string, GrantMode>>({});
  const [profileConfirmIds, setProfileConfirmIds] = useState<Record<string, boolean>>({});
  const [busyIds, setBusyIds] = useState<Record<string, 'approve' | 'deny' | 'recover'>>({});
  const [rawSelected, setRawSelected] = useState<ApprovalItem | null>(null);

  // Bundle ALL pending mcp.tool.trust approvals + unlinked flagged tools per app so users can
  // inspect or click "Accept all" per application instead of approving individual scanned tools.
  const pendingToolTrustApprovals = useMemo(
    () => approvals.filter((a) => isToolTrustApproval(a) && a.status === 'pending' && !isApprovalExpired(a)),
    [approvals],
  );
  const pendingToolTrustApprovalIds = useMemo(
    () => new Set(pendingToolTrustApprovals.map((a) => a.id)),
    [pendingToolTrustApprovals],
  );

  const allToolReviewBundles = useMemo(
    () =>
      groupFlaggedToolsByApp({
        flaggedTools,
        pendingApprovals: pendingToolTrustApprovals,
        connections,
        includeBlocked: false,
      }),
    [flaggedTools, pendingToolTrustApprovals, connections],
  );

  const totalPendingBundledTools = useMemo(
    () => allToolReviewBundles.reduce((sum, b) => sum + b.pendingCount, 0),
    [allToolReviewBundles],
  );

  const agentLookup = useMemo(
    () => buildAgentLookup(harnesses, agents, standaloneAgents),
    [harnesses, standaloneAgents, agents],
  );

  const normalizedSearch = searchQuery.trim().toLowerCase();

  const visibleToolReviewBundles = useMemo(() => {
    if (filter !== 'all' && filter !== 'pending') return [];
    if (!normalizedSearch) return allToolReviewBundles;
    return allToolReviewBundles
      .map((bundle) => {
        const appMatches = `${bundle.appName} ${bundle.provider}`.toLowerCase().includes(normalizedSearch);
        if (appMatches) return bundle;
        const matchingTools = bundle.tools.filter((t) =>
          `${t.rawToolName} ${t.description ?? ''} ${t.findings.map((f) => f.detail ?? f.code ?? '').join(' ')}`
            .toLowerCase()
            .includes(normalizedSearch),
        );
        if (matchingTools.length === 0) return null;
        return {
          ...bundle,
          tools: matchingTools,
          pendingCount: matchingTools.filter((t) => t.firewallStatus !== 'blocked').length,
          blockedCount: matchingTools.filter((t) => t.firewallStatus === 'blocked').length,
          mutatedCount: matchingTools.filter((t) => t.firewallStatus === 'schema_mutated').length,
        };
      })
      .filter((b): b is FlaggedToolAppBundle => b !== null);
  }, [allToolReviewBundles, filter, normalizedSearch]);

  const regularApprovals = useMemo(
    () => approvals.filter((a) => !pendingToolTrustApprovalIds.has(a.id)),
    [approvals, pendingToolTrustApprovalIds],
  );

  const filtered = useMemo(() => {
    return regularApprovals.filter((a) => {
      if (filter !== 'all' && a.status !== filter) return false;
      if (normalizedSearch) {
        const agentInfo = resolveAgentInfo(a, agentLookup);
        const toolInfo = resolveToolInfo(a, connections);
        const hay =
          `${a.action} ${a.resource_summary} ${a.destination} ${agentInfo.name} ${toolInfo.appName} ${toolInfo.toolName ?? ''}`.toLowerCase();
        if (!hay.includes(normalizedSearch)) return false;
      }
      return true;
    });
  }, [regularApprovals, filter, normalizedSearch, agentLookup, connections]);

  const activeFilterCount = filter !== 'all' ? 1 : 0;
  const hasAnyFilter = normalizedSearch.length > 0 || activeFilterCount > 0;

  const counts = useMemo(
    () => ({
      all: regularApprovals.length + totalPendingBundledTools,
      pending:
        regularApprovals.filter((a) => a.status === 'pending' && !isApprovalExpired(a)).length +
        totalPendingBundledTools,
      approved: regularApprovals.filter((a) => a.status === 'approved').length,
      denied: regularApprovals.filter((a) => a.status === 'denied').length,
    }),
    [regularApprovals, totalPendingBundledTools],
  );

  async function handleBundleDecision(bundle: FlaggedToolAppBundle, decision: 'approve' | 'block') {
    if (bundle.connectionId && bundle.workspaceId && onReviewConnectionTools) {
      await onReviewConnectionTools(bundle.connectionId, bundle.workspaceId, decision, {
        appName: bundle.appName,
      });
      return;
    }
    for (const t of bundle.tools) {
      await handleBundledToolDecision(t, decision);
    }
  }

  async function handleBundledToolDecision(tool: BundledFlaggedToolItem, decision: 'approve' | 'block') {
    if (tool.toolId && tool.workspaceId && onReviewFlaggedTool) {
      await onReviewFlaggedTool(tool.toolId, tool.workspaceId, decision);
      return;
    }
    if (tool.approvalId) {
      if (decision === 'approve') {
        await onApprove(tool.approvalId, tool.workspaceId ?? undefined);
      } else {
        await onDeny(tool.approvalId, tool.workspaceId ?? undefined);
      }
    }
  }

  const sections = useMemo(() => {
    if (filter !== 'all') {
      return [{ label: null as string | null, items: filtered }];
    }
    const pendingItems = filtered.filter((a) => a.status === 'pending' && !isApprovalExpired(a));
    const resolvedItems = filtered.filter((a) => a.status !== 'pending' || isApprovalExpired(a));
    if (pendingItems.length > 0 && resolvedItems.length > 0) {
      return [
        { label: `Waiting on you (${pendingItems.length})`, items: pendingItems },
        { label: 'History', items: resolvedItems },
      ];
    }
    return [{ label: null as string | null, items: filtered }];
  }, [filtered, filter]);

  async function handleAction(
    a: ApprovalItem,
    action: 'approve' | 'deny' | 'recover',
    elicitationChoice?: string,
    grantMode?: GrantMode,
  ) {
    setBusyIds((prev) => ({ ...prev, [a.id]: action }));
    try {
      if (action === 'approve') {
        await onApprove(a.id, a.workspace_id, elicitationChoice, grantMode);
      } else if (action === 'recover' && onRecoverLease) {
        await onRecoverLease(a.id, a.workspace_id, 'lease_15m');
      } else {
        await onDeny(a.id, a.workspace_id);
      }
    } finally {
      setBusyIds((prev) => {
        const next = { ...prev };
        delete next[a.id];
        return next;
      });
    }
  }

  function renderApprovalRow(a: ApprovalItem) {
    const agentInfo = resolveAgentInfo(a, agentLookup);
    const toolInfo = resolveToolInfo(a, connections);
    const friendly = describeApproval(a, toolInfo);
    const expired = a.status === 'expired' || isApprovalExpired(a);
    const isPending = a.status === 'pending' && !expired;
    const stalePending = isPending && isStalePending(a);
    const expiringSoon = isPending && isExpiringSoon(a.expires_at);
    const pendingAgeLabel = stalePending ? formatPendingAge(a.created_at) : null;
    const isExpanded = Boolean(expandedRows[a.id]);
    const showTech = Boolean(expandedTech[a.id]);
    const busy = busyIds[a.id];
    const ucOptions = friendly.upstreamConfirmation?.options ?? [];
    const ucAllowOptions = ucOptions.filter((o) => !o.value.startsWith('DENY'));
    const ucDenyOption = ucOptions.find((o) => o.value.startsWith('DENY'));

    const grantPolicy = a.grant_policy;
    const permittedModes = grantPolicy?.permittedGrantModes ?? ['once'];
    const isLockedOnce =
      permittedModes.length === 1 && permittedModes[0] === 'once';
    const wsRole = currentUserRole ?? 'owner';
    const visibleModes = getVisibleGrantModes(a, wsRole);
    const isReadGrant = grantPolicy?.accessMode === 'read';
    const defaultMode: GrantMode = grantPolicy?.defaultGrantMode ?? 'once';
    const chosenMode: GrantMode = selectedGrantModes[a.id] ?? defaultMode;
    const effectiveMode: GrantMode = visibleModes.includes(chosenMode) ? chosenMode : defaultMode;

    const optionLabel = (mode: GrantMode): string =>
      grantModeOptionLabel(mode, { isReadGrant, profileName: a.profile_name });

    const primaryApproveLabel = grantModeButtonLabel(effectiveMode, {
      isReadGrant,
      profileName: a.profile_name,
      appName: toolInfo.appName,
      onceLabel: ucAllowOptions[0]?.label,
    });
    const primaryDenyLabel = ucDenyOption?.label ?? 'Deny';
    const approvedModeBadge = a.status === 'approved' ? formatGrantModeLabel(a.grant_mode) : null;
    const canRecoverExpiredRead = Boolean(expired && grantPolicy?.recoverableWhenExpired && onRecoverLease);
    const requiresProfileConfirm =
      effectiveMode === 'profile_always' && (a.profile_agents_count ?? 0) > 1 && !profileConfirmIds[a.id];

    return (
      <div
        key={a.id}
        className={`flex flex-col transition-colors ${
          isPending ? 'border-l-2 border-l-primary bg-primary/[0.02]' : ''
        }`}
      >
        <div
          role="button"
          tabIndex={0}
          aria-expanded={isExpanded}
          onClick={() => setExpandedRows((prev) => ({ ...prev, [a.id]: !prev[a.id] }))}
          onKeyDown={(e) => {
            if (e.key === 'Enter' || e.key === ' ') {
              e.preventDefault();
              setExpandedRows((prev) => ({ ...prev, [a.id]: !prev[a.id] }));
            }
          }}
          className="flex flex-col gap-3 px-2 py-3.5 sm:px-3 sm:flex-row sm:items-center sm:justify-between hover:bg-muted/35 transition-colors cursor-pointer"
        >
          {/* Left: Paired Agent -> Tool Logos + Request Summary */}
          <div className="flex items-start sm:items-center gap-3 min-w-0 flex-1">
            <div className="flex items-center gap-1.5 shrink-0 pt-0.5 sm:pt-0">
              <AgentLogoBadge agent={agentInfo} />
              <ArrowRight className="size-3 text-muted-foreground/60 shrink-0" />
              <ToolLogoBadge tool={toolInfo} />
            </div>

            <div className="flex flex-col gap-1 min-w-0 flex-1">
              <div className="flex flex-wrap items-center gap-1.5 min-w-0">
                <span className="text-sm font-medium text-foreground truncate">{friendly.title}</span>
                {toolInfo.toolName && (
                  <RowTag tone="neutral" className="hidden sm:inline-flex font-mono">
                    {toolInfo.toolName}
                  </RowTag>
                )}
                {friendly.firewallAlert && (
                  <RowTag tone={friendly.firewallAlert.softCheck ? 'warning' : 'danger'}>
                    <ShieldAlert className="size-2.5" />
                    {friendly.firewallAlert.softCheck ? 'Safety check' : 'Firewall review'}
                  </RowTag>
                )}
                {pendingAgeLabel && (
                  <RowTag tone="warning" title="This request has been waiting in your queue; verify context is still current before approving.">
                    <Clock className="size-2.5" />
                    Requested {pendingAgeLabel}
                  </RowTag>
                )}
              </div>

              <div className="flex flex-wrap items-center gap-x-1.5 gap-y-0.5 text-xs text-muted-foreground">
                <span className="font-medium text-foreground/80">{agentInfo.name}</span>
                <ArrowRight className="size-3 text-muted-foreground/70 shrink-0" aria-hidden="true" />
                <span className="font-medium text-foreground/80">{toolInfo.appName}</span>

                {friendly.contextSnippet && (
                  <>
                    <span aria-hidden="true">·</span>
                    <span className="truncate max-w-full sm:max-w-[260px] text-muted-foreground">
                      {friendly.contextSnippet}
                    </span>
                  </>
                )}

                <span aria-hidden="true">·</span>
                <span className="tabular-nums">{formatRelative(a.created_at)}</span>

                {isPending && (
                  <>
                    <span aria-hidden="true">·</span>
                    <span
                      className={`inline-flex items-center gap-1 tabular-nums ${
                        expiringSoon
                          ? 'text-amber-600 dark:text-amber-400 font-medium'
                          : 'text-muted-foreground'
                      }`}
                    >
                      <Clock className="size-3" />
                      {formatExpiry(a.expires_at, a.status)}
                    </span>
                  </>
                )}
              </div>
            </div>
          </div>

          {/* Right: Quick Approve / Deny or Status Badge + Expand */}
          <div className="flex flex-wrap items-center justify-between sm:justify-end gap-2 shrink-0">
            {isPending ? (
              <div
                className="flex flex-wrap items-center gap-2 flex-1 sm:flex-initial"
                onClick={(e) => e.stopPropagation()}
              >
                {visibleModes.length > 1 ? (
                  <Select
                    aria-label="Grant duration"
                    value={effectiveMode}
                    onClick={(e) => e.stopPropagation()}
                    onChange={(e) => {
                      const nextMode = e.target.value as GrantMode;
                      setSelectedGrantModes((prev) => ({ ...prev, [a.id]: nextMode }));
                      setProfileConfirmIds((prev) => ({ ...prev, [a.id]: false }));
                    }}
                    className="h-8 w-auto min-w-[140px] text-xs"
                  >
                    {visibleModes.map((m) => (
                      <option key={m} value={m}>
                        {optionLabel(m)}
                      </option>
                    ))}
                  </Select>
                ) : isLockedOnce && Boolean(friendly.firewallAlert) ? (
                  <RowTag tone="neutral" title="Single-use only for security">
                    Once only
                  </RowTag>
                ) : null}
                <Button
                  size="sm"
                  disabled={Boolean(busy)}
                  onClick={(e) => {
                    e.stopPropagation();
                    if (requiresProfileConfirm) {
                      setProfileConfirmIds((prev) => ({ ...prev, [a.id]: true }));
                      setExpandedRows((prev) => ({ ...prev, [a.id]: true }));
                      return;
                    }
                    void handleAction(a, 'approve', ucAllowOptions[0]?.value, effectiveMode);
                  }}
                  className="h-8 flex-1 sm:flex-initial px-3"
                >
                  <Check className="size-3.5" />
                  {busy === 'approve'
                    ? 'Approving...'
                    : requiresProfileConfirm
                      ? `Confirm (${a.profile_agents_count} agents)`
                      : primaryApproveLabel}
                </Button>
                <Button
                  size="sm"
                  variant="outline"
                  disabled={Boolean(busy)}
                  onClick={(e) => {
                    e.stopPropagation();
                    void handleAction(a, 'deny');
                  }}
                  className="h-8 flex-1 sm:flex-initial px-3"
                >
                  <X className="size-3.5" />
                  {busy === 'deny' ? 'Denying...' : primaryDenyLabel}
                </Button>
              </div>
            ) : (
              <div className="flex items-center gap-2">
                {canRecoverExpiredRead && (
                  <Button
                    size="sm"
                    variant="secondary"
                    disabled={Boolean(busy)}
                    onClick={(e) => {
                      e.stopPropagation();
                      void handleAction(a, 'recover');
                    }}
                    className="h-7 px-2.5 text-xs"
                  >
                    <Clock className="size-3" />
                    {busy === 'recover' ? 'Unlocking...' : 'Unlock Reads for 15 min'}
                  </Button>
                )}
                {approvedModeBadge && (
                  <RowTag tone="neutral">{approvedModeBadge}</RowTag>
                )}
                <RowTag
                  tone={
                    expired
                      ? 'warning'
                      : a.status === 'approved'
                        ? 'accent'
                        : a.status === 'denied'
                          ? 'danger'
                          : 'neutral'
                  }
                >
                  {expired ? 'Expired' : a.status === 'approved' ? 'Approved' : 'Declined'}
                </RowTag>
              </div>
            )}

            <span className="flex size-7 items-center justify-center rounded-md text-muted-foreground">
              {isExpanded ? <ChevronUp className="size-4" /> : <ChevronDown className="size-4" />}
            </span>
          </div>
        </div>

        {/* Expanded Detail Drawer */}
        {isExpanded && (
          <div className="border-t border-border/60 bg-muted/20 px-3 py-3.5 sm:px-5 sm:py-4 flex flex-col gap-3.5">
            <p className="text-xs sm:text-sm text-muted-foreground leading-relaxed">{friendly.summary}</p>

            {pendingAgeLabel && (
              <div className="flex items-start gap-2 rounded-lg border border-amber-500/30 bg-amber-500/10 px-3 py-2 text-xs text-amber-800 dark:text-amber-200">
                <Clock className="size-3.5 mt-0.5 shrink-0" />
                <span>
                  {grantPolicy?.accessMode === 'read'
                    ? `Requested ${pendingAgeLabel}. The agent session may have moved on — allowing reads for 15 min or 1 hour lets it retry without waiting again.`
                    : `Requested ${pendingAgeLabel}. Double-check that this action is still relevant — approving now will execute it immediately.`}
                </span>
              </div>
            )}

            {friendly.upstreamConfirmation && (
              <div className="flex flex-col gap-2.5 rounded-xl border border-primary/25 bg-primary/[0.03] px-4 py-3 text-xs">
                <div className="flex items-center justify-between gap-2">
                  <span className="font-semibold text-foreground">
                    {friendly.upstreamConfirmation.title}
                  </span>
                  <span className="text-[11px] text-muted-foreground font-mono">
                    {friendly.upstreamConfirmation.source}
                  </span>
                </div>
                <p className="whitespace-pre-wrap text-foreground/90 leading-relaxed">
                  {friendly.upstreamConfirmation.message}
                </p>
                {isPending && ucAllowOptions.length > 1 && (
                  <div className="flex flex-wrap items-center gap-2 pt-1">
                    {ucAllowOptions.map((opt, idx) => (
                      <Button
                        key={opt.value}
                        size="sm"
                        variant={idx === 0 ? 'default' : 'secondary'}
                        disabled={Boolean(busy)}
                        onClick={() => void handleAction(a, 'approve', opt.value)}
                        className="h-7 px-2.5 text-xs"
                      >
                        <Check className="size-3" />
                        {opt.label}
                      </Button>
                    ))}
                  </div>
                )}
                {friendly.upstreamConfirmation.learnMoreUrl && (
                  <a
                    href={friendly.upstreamConfirmation.learnMoreUrl}
                    target="_blank"
                    rel="noopener noreferrer"
                    className="self-start text-[11px] text-primary hover:underline"
                  >
                    Learn more
                  </a>
                )}
              </div>
            )}

            {friendly.firewallAlert?.message && (
              <div
                className={`flex flex-col gap-2.5 rounded-xl border px-4 py-3 text-xs ${
                  friendly.firewallAlert.softCheck
                    ? 'border-border/70 bg-background/80 text-foreground'
                    : 'border-destructive/30 bg-destructive/5 text-destructive'
                }`}
              >
                <div className="flex items-start gap-2.5">
                  {friendly.firewallAlert.softCheck ? (
                    <ShieldAlert className="size-4 mt-0.5 shrink-0 text-muted-foreground" />
                  ) : (
                    <AlertTriangle className="size-4 mt-0.5 shrink-0" />
                  )}
                  <div className="flex flex-col gap-1 min-w-0">
                    {friendly.firewallAlert.softCheck && (
                      <span className="font-medium text-foreground">Safety check</span>
                    )}
                    <span className={friendly.firewallAlert.softCheck ? 'text-muted-foreground leading-relaxed' : ''}>
                      {friendly.firewallAlert.message}
                    </span>
                  </div>
                </div>
                {(() => {
                  const trustConnId = friendly.firewallAlert.connectionId;
                  const trustHandler = onTrustConnection;
                  if (
                    !isPending ||
                    wsRole !== 'owner' ||
                    !trustHandler ||
                    !friendly.firewallAlert.canTrustConnection ||
                    !trustConnId
                  ) {
                    return null;
                  }
                  const confirmedConnId: string = trustConnId;
                  return (
                    <div className="flex flex-wrap items-center justify-between gap-3 border-t border-border/60 pt-2.5">
                      <span className="text-[11px] text-muted-foreground">
                        If {toolInfo.appName} is private, you can allow routine updates without asking again (deletes, sharing &amp; hidden tricks still stay guarded).
                      </span>
                      <Button
                        size="sm"
                        variant="outline"
                        disabled={Boolean(busy)}
                        onClick={async (e) => {
                          e.stopPropagation();
                          setBusyIds((prev) => ({ ...prev, [a.id]: 'approve' }));
                          try {
                            await trustHandler(confirmedConnId, a.workspace_id, toolInfo.appName);
                            await onApprove(a.id, a.workspace_id, ucAllowOptions[0]?.value, 'once');
                          } finally {
                            setBusyIds((prev) => {
                              const next = { ...prev };
                              delete next[a.id];
                              return next;
                            });
                          }
                        }}
                        className="h-7 px-2.5 text-xs shrink-0"
                      >
                        Approve &amp; trust {toolInfo.appName}
                      </Button>
                    </div>
                  );
                })()}
              </div>
            )}

            {isPending && effectiveMode === 'profile_always' && a.profile_name && (
              <div className="flex items-start gap-2 rounded-lg border border-amber-500/30 bg-amber-500/10 px-3 py-2 text-xs text-amber-700 dark:text-amber-300">
                <AlertTriangle className="size-3.5 mt-0.5 shrink-0" />
                <span>
                  Updating <strong>{a.profile_name}</strong> affects{' '}
                  <strong>{a.profile_agents_count ?? 1}</strong>{' '}
                  {(a.profile_agents_count ?? 1) === 1 ? 'agent' : 'agents'} on this Security Profile.
                  {requiresProfileConfirm ? ' Click Confirm again to apply to the shared profile.' : ''}
                </span>
              </div>
            )}

            <div className="grid grid-cols-1 gap-x-6 gap-y-2 rounded-xl border border-border/60 bg-background/70 px-4 py-3 sm:grid-cols-2">
              {friendly.rows.map((row) => (
                <div key={row.label} className="flex items-baseline justify-between gap-3 text-xs">
                  <span className="text-muted-foreground shrink-0">{row.label}</span>
                  <span className="font-medium text-right truncate">{row.value}</span>
                </div>
              ))}
            </div>

            {friendly.argsPreview && Object.keys(friendly.argsPreview).length > 0 && (
              <div className="flex flex-col gap-1.5">
                <span className="text-[11px] font-semibold uppercase tracking-wider text-muted-foreground">
                  Parameters
                </span>
                <pre className="overflow-auto rounded-lg border border-border/60 bg-background/80 p-3 font-mono text-[11px] text-foreground/85 max-h-48">
                  {JSON.stringify(friendly.argsPreview, null, 2)}
                </pre>
              </div>
            )}

            {a.agent_reported_reason && (
              <div className="text-xs text-muted-foreground rounded-lg border border-border/50 bg-background/60 px-3 py-2">
                <span className="font-medium text-foreground">Note from AI agent (unverified):</span>{' '}
                {a.agent_reported_reason}
              </div>
            )}

            <div className="flex flex-col gap-2 border-t border-border/50 pt-2.5">
              <button
                type="button"
                onClick={() => setExpandedTech((prev) => ({ ...prev, [a.id]: !prev[a.id] }))}
                className="flex w-full items-center justify-between text-xs font-medium text-muted-foreground hover:text-foreground cursor-pointer"
              >
                <span>Technical details</span>
                {showTech ? <ChevronUp className="size-3.5" /> : <ChevronDown className="size-3.5" />}
              </button>

              {showTech && (
                <div className="flex flex-col gap-2 rounded-lg border border-border bg-muted/30 p-3 font-mono text-[11px] text-muted-foreground">
                  <div className="flex items-center justify-between gap-2">
                    <span className="truncate">Digest: {a.operation_digest}</span>
                    <CopyButton value={a.operation_digest} label="Copy" />
                  </div>
                  {a.key_fingerprint && <div className="truncate">Key: {a.key_fingerprint}</div>}
                  <div>
                    Destination: {a.destination} · Policy rev {a.policy_revision}
                  </div>
                  <Button
                    variant="ghost"
                    size="sm"
                    onClick={() => setRawSelected(a)}
                    className="self-start h-7 px-2 text-xs font-sans"
                  >
                    Inspect raw payload
                  </Button>
                </div>
              )}
            </div>
          </div>
        )}
      </div>
    );
  }

  return (
    <section className="flex flex-col gap-5">
      {/* Header */}
      <div className="flex flex-col gap-1">
        <div className="flex flex-wrap items-center gap-2.5">
          <h1 className="text-2xl font-semibold tracking-tight text-foreground">Approvals</h1>
          {counts.pending > 0 && (
            <Badge variant="default" className="tabular-nums">
              {counts.pending} waiting
            </Badge>
          )}
        </div>
        <p className="text-sm text-muted-foreground">
          Review and approve sensitive actions your agents request.
        </p>
      </div>

      {/* Bundled Scanned Tools waiting for owner review, grouped per app */}
      {visibleToolReviewBundles.length > 0 && (onReviewConnectionTools || onReviewFlaggedTool) && (
        <div
          className="rounded-xl border border-amber-500/40 bg-amber-500/5 px-4 py-3.5 space-y-3"
          data-testid="approvals-tool-safety-review"
        >
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2 text-xs font-semibold text-foreground">
              <AlertTriangle className="size-4 text-amber-500 shrink-0" />
              <span>
                Tool safety review (
                {visibleToolReviewBundles.reduce((sum, b) => sum + b.pendingCount, 0)} across{' '}
                {visibleToolReviewBundles.length}{' '}
                {visibleToolReviewBundles.length === 1 ? 'app' : 'apps'})
              </span>
            </div>
            <span className="text-[11px] text-muted-foreground">
              Grouped per app — inspect tools or accept all for each app
            </span>
          </div>
          <FlaggedToolBundles
            bundles={visibleToolReviewBundles}
            canReview={currentUserRole !== 'member'}
            onAcceptAll={(bundle) => handleBundleDecision(bundle, 'approve')}
            onBlockAll={(bundle) => handleBundleDecision(bundle, 'block')}
            onReviewTool={(tool, decision) => handleBundledToolDecision(tool, decision)}
          />
        </div>
      )}

      {/* Search, Filters & Count Pill */}
      <div className="flex flex-col gap-3">
        <div className="flex flex-wrap items-center gap-2">
          <ResourceSearchInput
            value={searchQuery}
            onChange={setSearchQuery}
            placeholder="Search approvals by agent, app, or action..."
            ariaLabel="Search approvals"
          />

          <FilterDropdown
            activeCount={activeFilterCount}
            onReset={() => {
              setFilter('all');
            }}
          >
            <div className="flex flex-col gap-1.5">
              <span className="text-[11px] font-medium uppercase tracking-wider text-muted-foreground">Status</span>
              <div className="flex flex-wrap gap-1.5">
                {(
                  [
                    ['all', `All (${counts.all})`],
                    ['pending', `Pending (${counts.pending})`],
                    ['approved', `Approved (${counts.approved})`],
                    ['denied', `Denied (${counts.denied})`],
                  ] as const
                ).map(([val, label]) => (
                  <button
                    key={val}
                    type="button"
                    onClick={() => setFilter(val)}
                    className={`rounded-md border px-2.5 py-1 text-xs font-medium transition-colors cursor-pointer ${
                      filter === val
                        ? 'border-primary bg-primary/10 text-primary'
                        : 'border-border bg-background text-muted-foreground hover:text-foreground'
                    }`}
                  >
                    {label}
                  </button>
                ))}
              </div>
            </div>

          </FilterDropdown>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <CountPill
            filtered={filtered.length + visibleToolReviewBundles.reduce((sum, b) => sum + b.pendingCount, 0)}
            total={counts.all}
            singular="request"
            plural="requests"
            isFiltered={hasAnyFilter}
          />
          {filter !== 'all' && (
            <FilterChip
              label={`Status: ${filter.charAt(0).toUpperCase() + filter.slice(1)}`}
              onRemove={() => setFilter('all')}
            />
          )}
          {hasAnyFilter && (
            <button
              type="button"
              onClick={() => {
                setSearchQuery('');
                setFilter('all');
              }}
              className="text-xs font-medium text-muted-foreground hover:text-foreground cursor-pointer"
            >
              Clear all
            </button>
          )}
        </div>
      </div>

      {filtered.length === 0 && visibleToolReviewBundles.length === 0 ? (
        <Empty
          icon={<CheckCircle2 className="size-5 text-primary" />}
          title={hasAnyFilter ? 'No matching approvals' : 'No approval requests'}
          description={
            hasAnyFilter
              ? 'Try adjusting your search query or filters.'
              : 'When an AI agent asks to write data or sign a Git commit, you will see a plain summary here.'
          }
          action={
            hasAnyFilter ? (
              <Button
                size="sm"
                variant="outline"
                onClick={() => {
                  setSearchQuery('');
                  setFilter('all');
                }}
              >
                Clear filters
              </Button>
            ) : undefined
          }
        />
      ) : filtered.length > 0 ? (
        <div className="flex flex-col gap-5">
          {sections.map((section, idx) => (
            <div key={section.label ?? idx} className="flex flex-col gap-2">
              {section.label && (
                <div className="flex items-center justify-between">
                  <span className="text-[11px] font-medium uppercase tracking-wider text-muted-foreground">
                    {section.label}
                  </span>
                </div>
              )}
              <div className="divide-y divide-border/70 border-t border-b border-border/70">
                {section.items.map((a) => renderApprovalRow(a))}
              </div>
            </div>
          ))}
        </div>
      ) : null}

      <Sheet
        open={Boolean(rawSelected)}
        onOpenChange={(v) => {
          if (!v) setRawSelected(null);
        }}
        title="Raw approval payload"
        description={rawSelected ? `Invocation ${rawSelected.invocation_id}` : undefined}
      >
        {rawSelected && (
          <div className="flex flex-col gap-3">
            <div className="flex justify-end">
              <CopyButton value={JSON.stringify(rawSelected, null, 2)} label="Copy JSON" />
            </div>
            <pre className="overflow-auto rounded-lg border border-border bg-muted/40 p-4 font-mono text-xs">
              {JSON.stringify(rawSelected, null, 2)}
            </pre>
          </div>
        )}
      </Sheet>
    </section>
  );
}
