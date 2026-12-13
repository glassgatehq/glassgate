'use client';

import React, { useEffect, useMemo, useState } from 'react';
import {
  AlertTriangle,
  ArrowRight,
  Bell,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  Code2,
  EyeOff,
  MessageSquarePlus,
  Play,
  Plus,
  RefreshCw,
  Send,
  ShieldAlert,
  SlidersHorizontal,
  Sparkles,
  Trash2,
  User,
  Webhook,
  X,
} from 'lucide-react';
import { getMcpUrl } from '../../lib/api';
import type {
  AgentItem,
  BusAgentStatusItem,
  BusEventItem,
  EventSubscriptionItem,
  HeldDeliveryItem,
} from '../types';
import { AgentLogo } from '../ui/AgentLogo';
import { Badge } from '../ui/badge';
import { Button } from '../ui/button';
import { ConfirmDialog } from '../ui/confirm-dialog';
import { Dialog, DialogDescription, DialogHeader, DialogTitle } from '../ui/dialog';
import { Input } from '../ui/input';
import { Label } from '../ui/label';
import { CopyButton, TabsList, TabsTrigger } from '../ui/primitives-extra';
import {
  LastSeenIndicator,
  ResourceSearchInput,
  RowTag,
} from '../ui/resource-list';
import { RowMenu } from '../ui/row-menu';
import { Select } from '../ui/select';
import { Alert } from '../ui/sheet';
import { Switch } from '../ui/switch';
import { Textarea } from '../ui/textarea';

type HandoffsTab = 'conversations' | 'autowake' | 'guide';

const TRIGGER_OPTIONS = [
  { value: 'agent.topic.published', label: 'When an agent shares an update' },
  { value: 'glassgate.approval.resolved', label: 'When an approval is decided' },
  { value: 'glassgate.approval.requested', label: 'When an agent asks for approval' },
  { value: 'glassgate.memory.updated', label: 'When saved memory changes' },
  { value: 'glassgate.memory.suggested', label: 'When a new memory is suggested' },
  { value: 'glassgate.connection.updated', label: 'When a connected app changes' },
] as const;

const TRIGGER_SHORT_LABEL: Record<string, string> = {
  'agent.topic.published': 'Agent updates',
  'glassgate.approval.resolved': 'Approval decisions',
  'glassgate.approval.requested': 'Approval requests',
  'glassgate.memory.updated': 'Memory changes',
  'glassgate.memory.suggested': 'Memory suggestions',
  'glassgate.connection.updated': 'App changes',
};

const QUICK_TRY_PROMPTS = [
  {
    title: 'Pass work between two AIs',
    subtitle: 'Paste this into Claude or OpenCode — ChatGPT can pick it up automatically.',
    prompt: 'Summarize our latest changes, then post a handoff on Glassgate for ChatGPT to draft release notes and wait for its reply.',
    logos: ['claude', 'chatgpt'] as const,
  },
  {
    title: 'Ask a coding agent to wait for review',
    subtitle: 'Works inside ChatGPT, Claude, Gemini, or Grok with zero webhook setup.',
    prompt: 'Check who is connected on Glassgate, send the open bug to OpenCode, and wait for its update in this same chat.',
    logos: ['chatgpt', 'opencode'] as const,
  },
  {
    title: 'Resume automatically after iPhone approval',
    subtitle: 'Sensitive writes pause for Face ID on your phone and continue as soon as you approve.',
    prompt: 'Draft the release announcement and send it once I approve it on Glassgate.',
    logos: ['claude', 'grok'] as const,
  },
] as const;

function formatRelative(iso: string | null | undefined): string {
  if (!iso) return 'Never';
  const sec = Math.max(0, Math.floor((Date.now() - new Date(iso).getTime()) / 1000));
  if (sec < 10) return 'Just now';
  if (sec < 60) return `${sec}s ago`;
  if (sec < 3600) return `${Math.floor(sec / 60)}m ago`;
  if (sec < 86400) return `${Math.floor(sec / 3600)}h ago`;
  return new Date(iso).toLocaleDateString('en-US', { month: 'short', day: 'numeric' });
}

function friendlyTopicLabel(topic: string | null | undefined, eventName: string): string {
  if (!topic) return TRIGGER_SHORT_LABEL[eventName] ?? 'Update';
  if (topic === 'overseer.steer') return 'Team note';
  if (topic === 'pr.ready') return 'Release & PR';
  const cleaned = topic.replace(/[._:/-]+/g, ' ').trim();
  if (!cleaned) return 'Update';
  return cleaned.charAt(0).toUpperCase() + cleaned.slice(1);
}

function friendlyTopicFilter(topic: string): string {
  const clean = topic.replace(/\*+$/, '').replace(/[._:/-]+$/g, '').replace(/[._:/-]+/g, ' ').trim();
  return clean ? `${clean} updates` : 'all updates';
}

function inferClientType(
  name: string | null | undefined,
  targetKind?: string,
  agentMap?: Map<string, AgentItem>,
  agentId?: string | null,
): string {
  if (agentId && agentMap?.has(agentId)) {
    return agentMap.get(agentId)!.client_type;
  }
  if (targetKind === 'grok_bot_webhook') return 'grok';
  const lower = (name ?? '').toLowerCase();
  if (lower.includes('chatgpt') || lower.includes('openai')) return 'chatgpt';
  if (lower.includes('claude')) return 'claude';
  if (lower.includes('grok')) return 'grok';
  if (lower.includes('gemini')) return 'gemini';
  if (lower.includes('opencode')) return 'opencode';
  if (lower.includes('codex')) return 'codex';
  if (lower.includes('cursor')) return 'cursor';
  if (lower.includes('openclaw')) return 'openclaw';
  return 'cli';
}

function extractSummary(ev: BusEventItem): string {
  if (typeof ev.data?.summary === 'string' && ev.data.summary.trim()) {
    return ev.data.summary.trim();
  }
  if (typeof ev.data?.action === 'string') {
    return `${TRIGGER_SHORT_LABEL[ev.eventName] ?? ev.eventName} · ${ev.data.action}`;
  }
  return TRIGGER_SHORT_LABEL[ev.eventName] ?? ev.eventName;
}

function friendlyWakeSummary(sub: EventSubscriptionItem): string {
  const trigger = TRIGGER_SHORT_LABEL[sub.eventName] ?? sub.eventName;
  const topic = typeof sub.arguments?.topic === 'string' && sub.arguments.topic ? sub.arguments.topic : null;
  const parts: string[] = [topic ? `Watches ${friendlyTopicFilter(topic)}` : `Watches ${trigger.toLowerCase()}`];
  parts.push(`${sub.deliveredTodayCount} of ${sub.dailyBudget} used today`);
  parts.push(`pauses after ${sub.maxWakesPerWindow} in 10 min`);
  return parts.join(' · ');
}

interface HandoffThread {
  id: string;
  threadId: string | null;
  title: string;
  primaryTopic: string;
  messages: BusEventItem[]; // chronological: oldest -> newest
  latest: BusEventItem;
  participants: Array<{ key: string; name: string; isYou: boolean; clientType: string }>;
  hasExternalData: boolean;
  hasUrgent: boolean;
}

export function EventsBusView({
  canManage = true,
  lockedDown = false,
  agents = [],
  busAgents = [],
  subscriptions = [],
  heldDeliveries = [],
  busEvents = [],
  onRefresh,
  onCreateWakeTarget,
  onRevokeSubscription,
  onReleaseHeldDelivery,
  onDismissHeldDelivery,
  onSendOverseerBroadcast,
}: {
  workspaceId: string;
  canManage?: boolean;
  lockedDown?: boolean;
  agents?: AgentItem[];
  busAgents?: BusAgentStatusItem[];
  subscriptions: EventSubscriptionItem[];
  heldDeliveries: HeldDeliveryItem[];
  busEvents: BusEventItem[];
  onRefresh: () => Promise<void> | void;
  onCreateWakeTarget: (input: {
    label: string;
    targetKind: 'grok_bot_webhook' | 'mcp_webhook';
    eventName: string;
    topic?: string;
    callbackUrl: string;
    secret: string;
    opaqueWake: boolean;
    maxWakesPerWindow: number;
    responseLevel: 'observe' | 'prepare' | 'ask_first' | 'act';
    debounceMs: number;
    dailyBudget: number;
  }) => Promise<void>;
  onRevokeSubscription: (id: string) => Promise<void>;
  onReleaseHeldDelivery: (id: string) => Promise<void>;
  onDismissHeldDelivery: (id: string) => Promise<void>;
  onSendOverseerBroadcast: (input: {
    topic: string;
    summary: string;
    message: string;
    priority: 'normal' | 'urgent';
    targetAgentId: string | null;
    threadId?: string;
  }) => Promise<void>;
}) {
  const [activeTab, setActiveTab] = useState<HandoffsTab>('conversations');
  const [searchQuery, setSearchQuery] = useState('');
  const [selectedThreadKey, setSelectedThreadKey] = useState<string | null>(null);
  const [expandedDetailId, setExpandedDetailId] = useState<string | null>(null);

  // Thread inline reply state
  const [replyText, setReplyText] = useState('');
  const [replyUrgent, setReplyUrgent] = useState(false);
  const [sendingReply, setSendingReply] = useState(false);
  const [replyError, setReplyError] = useState<string | null>(null);

  // New message modal (start a fresh broadcast or direct note)
  const [newMsgOpen, setNewMsgOpen] = useState(false);
  const [newMsgTarget, setNewMsgTarget] = useState<string>('all');
  const [newMsgSummary, setNewMsgSummary] = useState('');
  const [newMsgDetails, setNewMsgDetails] = useState('');
  const [newMsgUrgent, setNewMsgUrgent] = useState(false);
  const [sendingNewMsg, setSendingNewMsg] = useState(false);
  const [newMsgError, setNewMsgError] = useState<string | null>(null);

  // Add auto-wake modal
  const [addWakeOpen, setAddWakeOpen] = useState(false);
  const [wtKind, setWtKind] = useState<'grok_bot_webhook' | 'mcp_webhook'>('grok_bot_webhook');
  const [wtLabel, setWtLabel] = useState('');
  const [wtEventName, setWtEventName] = useState('agent.topic.published');
  const [wtTopic, setWtTopic] = useState('');
  const [wtUrl, setWtUrl] = useState('');
  const [wtSecret, setWtSecret] = useState('');
  const [wtOpaqueWake, setWtOpaqueWake] = useState(true);
  const [showAdvancedLimits, setShowAdvancedLimits] = useState(false);
  const [wtResponseLevel, setWtResponseLevel] = useState<'observe' | 'prepare' | 'ask_first' | 'act'>('prepare');
  const [wtDebounceSec, setWtDebounceSec] = useState('0');
  const [wtDailyBudget, setWtDailyBudget] = useState('200');
  const [wtTurnCap, setWtTurnCap] = useState('10');
  const [savingTarget, setSavingTarget] = useState(false);
  const [saveTargetError, setSaveTargetError] = useState<string | null>(null);

  const [showDevSdk, setShowDevSdk] = useState(false);
  const [confirmRemoveSub, setConfirmRemoveSub] = useState<EventSubscriptionItem | null>(null);
  const [busyActionId, setBusyActionId] = useState<string | null>(null);

  const activeAgents = useMemo(() => agents.filter((a) => a.status === 'active'), [agents]);
  const agentById = useMemo(() => new Map(agents.map((a) => [a.id, a])), [agents]);
  const activeSubs = useMemo(() => subscriptions.filter((s) => s.status === 'active'), [subscriptions]);
  const inactiveSubs = useMemo(() => subscriptions.filter((s) => s.status !== 'active'), [subscriptions]);

  // Build "Ready to collaborate" collaborator chips combining active agents + custom wake targets (like Grok routines)
  const collaborators = useMemo(() => {
    const items: Array<{
      key: string;
      name: string;
      clientType: string;
      status: 'waiting' | 'autowake' | 'ready';
      statusLabel: string;
    }> = [];
    const seenNames = new Set<string>();

    // First show agents that are actively waiting or subscribed, then recently seen active agents
    const busAgentList = busAgents.length > 0
      ? busAgents
      : activeAgents.map((a) => ({
          agentId: a.id,
          name: a.name,
          clientType: a.client_type,
          preset: a.preset,
          status: a.status,
          lastSeenAt: a.last_seen_at,
          waitingInInbox: false,
          activeWebhookSubscriptions: activeSubs.filter((s) => s.agentId === a.id).length,
        }));

    const prioritized = [...busAgentList].sort((a, b) => {
      const score = (x: BusAgentStatusItem) =>
        (x.waitingInInbox ? 4 : 0) + (x.activeWebhookSubscriptions > 0 ? 2 : 0) + (x.lastSeenAt ? 1 : 0);
      return score(b) - score(a);
    });

    for (const ag of prioritized) {
      if (seenNames.has(ag.name.toLowerCase())) continue;
      seenNames.add(ag.name.toLowerCase());
      const status = ag.waitingInInbox
        ? 'waiting'
        : ag.activeWebhookSubscriptions > 0
          ? 'autowake'
          : 'ready';
      items.push({
        key: `agent:${ag.agentId}`,
        name: ag.name,
        clientType: ag.clientType,
        status,
        statusLabel:
          status === 'waiting'
            ? 'Waiting for reply'
            : status === 'autowake'
              ? 'Auto-wake on'
              : 'Ready',
      });
    }

    // Add standalone wake targets (e.g. Grok routines not tied to a single agent row)
    for (const sub of activeSubs) {
      if (sub.agentId) continue;
      const label = sub.label || sub.callbackHost;
      if (seenNames.has(label.toLowerCase())) continue;
      seenNames.add(label.toLowerCase());
      items.push({
        key: `sub:${sub.id}`,
        name: label,
        clientType: inferClientType(label, sub.targetKind),
        status: 'autowake',
        statusLabel: 'Auto-wake on',
      });
    }

    const rank = { waiting: 3, autowake: 2, ready: 1 } as const;
    return items.sort((a, b) => rank[b.status] - rank[a.status]);
  }, [busAgents, activeAgents, activeSubs]);

  // Group flat events into natural human conversations by threadId (sorted by latest activity)
  const threads = useMemo<HandoffThread[]>(() => {
    const groups = new Map<string, BusEventItem[]>();
    for (const ev of busEvents) {
      const key = ev.threadId ? `thread:${ev.threadId}` : `single:${ev.eventId}`;
      const list = groups.get(key) ?? [];
      list.push(ev);
      groups.set(key, list);
    }

    const built: HandoffThread[] = [];
    for (const [key, list] of groups) {
      const chronological = [...list].sort((a, b) => Number(a.seq) - Number(b.seq));
      const first = chronological[0]!;
      const latest = chronological[chronological.length - 1]!;

      const partMap = new Map<string, { key: string; name: string; isYou: boolean; clientType: string }>();
      let hasExternalData = false;
      let hasUrgent = false;

      for (const m of chronological) {
        if (m.tainted) hasExternalData = true;
        const nested = m.data && typeof m.data.data === 'object' && m.data.data !== null
          ? (m.data.data as Record<string, unknown>)
          : null;
        if (nested?.priority === 'urgent') hasUrgent = true;

        if (m.senderKind === 'human_overseer') {
          partMap.set('you', { key: 'you', name: 'You', isYou: true, clientType: 'you' });
        } else if (m.publisherAgentName || m.publisherAgentId) {
          const pKey = m.publisherAgentId ?? m.publisherAgentName ?? 'agent';
          if (!partMap.has(pKey)) {
            partMap.set(pKey, {
              key: pKey,
              name: m.publisherAgentName ?? 'AI Agent',
              isYou: false,
              clientType: inferClientType(m.publisherAgentName, undefined, agentById, m.publisherAgentId),
            });
          }
        }
        if (m.targetAgentName || m.targetAgentId) {
          const tKey = m.targetAgentId ?? m.targetAgentName ?? 'target';
          if (!partMap.has(tKey)) {
            partMap.set(tKey, {
              key: tKey,
              name: m.targetAgentName ?? 'AI Agent',
              isYou: false,
              clientType: inferClientType(m.targetAgentName, undefined, agentById, m.targetAgentId),
            });
          }
        }
      }

      const firstNonOverseerTopic =
        chronological.find((m) => m.topic && m.topic !== 'overseer.steer')?.topic ?? first.topic ?? 'overseer.steer';

      built.push({
        id: key,
        threadId: first.threadId,
        title: friendlyTopicLabel(firstNonOverseerTopic, first.eventName),
        primaryTopic: firstNonOverseerTopic,
        messages: chronological,
        latest,
        participants: Array.from(partMap.values()),
        hasExternalData,
        hasUrgent,
      });
    }

    return built.sort((a, b) => Number(b.latest.seq) - Number(a.latest.seq));
  }, [busEvents, agentById]);

  const filteredThreads = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    if (!q) return threads;
    return threads.filter((t) => {
      const partNames = t.participants.map((p) => p.name).join(' ');
      const summaries = t.messages.map((m) => extractSummary(m)).join(' ');
      return `${t.title} ${partNames} ${summaries}`.toLowerCase().includes(q);
    });
  }, [threads, searchQuery]);

  useEffect(() => {
    setSelectedThreadKey((current) => {
      if (current && filteredThreads.some((t) => t.id === current)) return current;
      return filteredThreads[0]?.id ?? null;
    });
  }, [filteredThreads]);

  const selectedThread = useMemo(
    () => filteredThreads.find((t) => t.id === selectedThreadKey) ?? filteredThreads[0] ?? null,
    [filteredThreads, selectedThreadKey],
  );

  async function handleThreadReply(e: React.FormEvent) {
    e.preventDefault();
    if (!replyText.trim() || !selectedThread) return;
    setReplyError(null);
    setSendingReply(true);
    try {
      await onSendOverseerBroadcast({
        topic: selectedThread.primaryTopic || 'overseer.steer',
        summary: replyText.trim(),
        message: '',
        priority: replyUrgent ? 'urgent' : 'normal',
        targetAgentId: null,
        threadId: selectedThread.threadId ?? undefined,
      });
      setReplyText('');
      setReplyUrgent(false);
    } catch (err) {
      setReplyError(err instanceof Error ? err.message : 'Could not send reply');
    } finally {
      setSendingReply(false);
    }
  }

  async function handleSendNewMessage(e: React.FormEvent) {
    e.preventDefault();
    if (!newMsgSummary.trim()) return;
    setNewMsgError(null);
    setSendingNewMsg(true);
    try {
      await onSendOverseerBroadcast({
        topic: 'overseer.steer',
        summary: newMsgSummary.trim(),
        message: newMsgDetails.trim(),
        priority: newMsgUrgent ? 'urgent' : 'normal',
        targetAgentId: newMsgTarget === 'all' ? null : newMsgTarget,
      });
      setNewMsgOpen(false);
      setNewMsgSummary('');
      setNewMsgDetails('');
      setNewMsgUrgent(false);
      setNewMsgTarget('all');
      setActiveTab('conversations');
    } catch (err) {
      setNewMsgError(err instanceof Error ? err.message : 'Could not send message');
    } finally {
      setSendingNewMsg(false);
    }
  }

  async function handleCreateAutoWake(e: React.FormEvent) {
    e.preventDefault();
    setSaveTargetError(null);
    setSavingTarget(true);
    try {
      await onCreateWakeTarget({
        label: wtLabel.trim(),
        targetKind: wtKind,
        eventName: wtEventName,
        topic: wtEventName === 'agent.topic.published' && wtTopic.trim() ? wtTopic.trim() : undefined,
        callbackUrl: wtUrl.trim(),
        secret: wtSecret.trim(),
        opaqueWake: wtOpaqueWake,
        maxWakesPerWindow: Math.max(1, Math.min(500, Number(wtTurnCap) || 10)),
        responseLevel: wtResponseLevel,
        debounceMs: Math.max(0, Math.min(300_000, Math.round((Number(wtDebounceSec) || 0) * 1000))),
        dailyBudget: Math.max(1, Math.min(5000, Number(wtDailyBudget) || 200)),
      });
      setAddWakeOpen(false);
      setWtLabel('');
      setWtTopic('');
      setWtUrl('');
      setWtSecret('');
      setShowAdvancedLimits(false);
      setActiveTab('autowake');
    } catch (err) {
      setSaveTargetError(err instanceof Error ? err.message : 'Could not save auto-wake');
    } finally {
      setSavingTarget(false);
    }
  }

  const mcpUrl = getMcpUrl();
  const sdkSnippet = `import { Glassgate } from '@glassgate/sdk';

const gg = new Glassgate({
  baseUrl: '${mcpUrl.replace(/\/mcp$/, '')}',
  token: process.env.GLASSGATE_TOKEN!,
});

// Listen for handoffs in real time (zero tokens while idle)
gg.events.on(
  'agent.topic.published',
  { topic: 'pr.*' },
  async (event) => {
    console.log(event.data.summary);
    await gg.inbox.ack([event.eventId]);
  },
  { mode: 'stream' },
);`;

  const pausedBanner =
    heldDeliveries.length > 0 ? (
      <div className="rounded-xl border border-amber-500/35 bg-amber-500/[0.06] p-3.5 sm:p-4">
        <div className="flex items-start gap-2.5">
          <AlertTriangle className="mt-0.5 size-4 shrink-0 text-amber-600 dark:text-amber-400" />
          <div className="min-w-0 flex-1">
            <div className="text-sm font-semibold text-foreground">
              {heldDeliveries.length === 1
                ? '1 auto-wake paused for safety'
                : `${heldDeliveries.length} auto-wakes paused for safety`}
            </div>
            <p className="mt-0.5 text-xs text-muted-foreground">
              An AI hit its safety limit for rapid wakes. Nothing was lost — send it now or skip it.
            </p>
          </div>
        </div>
        <div className="mt-3 flex flex-col gap-2">
          {heldDeliveries.map((item) => (
            <div
              key={item.id}
              data-testid={`held-delivery-${item.id}`}
              className="flex flex-col gap-2.5 rounded-lg border border-border bg-card px-3.5 py-2.5 sm:flex-row sm:items-center sm:justify-between"
            >
              <div className="flex min-w-0 items-center gap-3">
                <span className="flex size-8 shrink-0 items-center justify-center rounded-lg border border-border bg-background">
                  <AgentLogo
                    clientType={inferClientType(item.subscriptionLabel, item.targetKind)}
                    className="size-4"
                  />
                </span>
                <div className="min-w-0">
                  <div className="flex flex-wrap items-center gap-1.5">
                    <span className="text-sm font-medium text-foreground">
                      {item.subscriptionLabel ?? item.callbackHost}
                    </span>
                    <RowTag tone="warning">{friendlyTopicLabel(item.topic, item.eventName)}</RowTag>
                    <span className="text-xs text-muted-foreground">{formatRelative(item.createdAt)}</span>
                  </div>
                  {item.summary && (
                    <p className="mt-0.5 truncate text-xs text-muted-foreground">{item.summary}</p>
                  )}
                </div>
              </div>
              {canManage && (
                <div className="flex items-center gap-1.5 shrink-0">
                  <Button
                    type="button"
                    size="sm"
                    disabled={busyActionId === item.id}
                    onClick={async () => {
                      setBusyActionId(item.id);
                      try {
                        await onReleaseHeldDelivery(item.id);
                      } finally {
                        setBusyActionId(null);
                      }
                    }}
                    className="h-8 gap-1 px-3 text-xs"
                  >
                    <Play className="size-3" />
                    Send now
                  </Button>
                  <Button
                    type="button"
                    size="sm"
                    variant="outline"
                    disabled={busyActionId === item.id}
                    onClick={async () => {
                      setBusyActionId(item.id);
                      try {
                        await onDismissHeldDelivery(item.id);
                      } finally {
                        setBusyActionId(null);
                      }
                    }}
                    className="h-8 gap-1 px-2.5 text-xs"
                  >
                    <X className="size-3" />
                    Skip
                  </Button>
                </div>
              )}
            </div>
          ))}
        </div>
      </div>
    ) : null;

  return (
    <section className="flex flex-col gap-5" data-testid="events-bus-view">
      {/* Header — matches Agents, Memory, and Skills */}
      <div className="flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between">
        <div className="min-w-0 flex-1">
          <div className="flex flex-wrap items-center gap-2.5">
            <h1 className="text-2xl font-semibold tracking-tight text-foreground">Handoffs</h1>
            <Badge variant="secondary" className="rounded-full px-2 py-0.5 text-[11px] font-medium">
              Beta
            </Badge>
            {heldDeliveries.length > 0 && (
              <button
                type="button"
                onClick={() => setActiveTab('autowake')}
                className="inline-flex min-h-6 items-center rounded-full bg-amber-500/15 px-2.5 text-xs font-medium text-amber-700 hover:bg-amber-500/20 dark:text-amber-400 cursor-pointer transition-colors"
              >
                {heldDeliveries.length} paused
              </button>
            )}
          </div>
          <p className="mt-1 text-sm text-muted-foreground">
            Watch your AIs pass work to each other, step in anytime, or wake an agent automatically.
          </p>
        </div>

        <div className="flex items-center gap-2 shrink-0 self-start sm:self-auto">
          {canManage && (
            <Button
              type="button"
              size="default"
              data-testid="new-handoff-note-btn"
              onClick={() => {
                setNewMsgError(null);
                setNewMsgOpen(true);
              }}
              className="h-9 gap-1.5"
            >
              <MessageSquarePlus className="size-4" />
              Message agents
            </Button>
          )}
          {canManage && (
            <Button
              type="button"
              variant="outline"
              size="default"
              data-testid="add-wake-target-btn"
              onClick={() => {
                setSaveTargetError(null);
                setAddWakeOpen(true);
              }}
              className="h-9 gap-1.5"
            >
              <Bell className="size-3.5" />
              Add auto-wake
            </Button>
          )}
          <RowMenu
            ariaLabel="Handoff actions"
            className="size-9 shrink-0"
            items={[
              {
                label: 'Refresh',
                icon: <RefreshCw />,
                onSelect: () => void onRefresh(),
              },
              {
                label: 'How it works & prompts',
                icon: <Sparkles />,
                onSelect: () => setActiveTab('guide'),
              },
            ]}
          />
        </div>
      </div>

      {lockedDown && (
        <Alert variant="destructive" className="flex items-center gap-2.5 text-xs">
          <AlertTriangle className="size-4 shrink-0" />
          <span>AI access is paused. Handoffs and automatic wake-ups are on hold until you resume access.</span>
        </Alert>
      )}

      {/* Live "Who can collaborate" strip — instantly shows which AIs are ready/listening */}
      {collaborators.length > 0 && (
        <div className="flex flex-wrap items-center gap-2">
          <span className="text-xs font-medium text-muted-foreground mr-1">Connected:</span>
          {collaborators.slice(0, 4).map((col) => (
            <div
              key={col.key}
              className="inline-flex items-center gap-2 rounded-full border border-border bg-card px-2.5 py-1 text-xs shadow-2xs"
            >
              <AgentLogo clientType={col.clientType} className="size-3.5 shrink-0" />
              <span className="font-medium text-foreground max-w-[140px] truncate">{col.name}</span>
              <span
                className={`inline-flex items-center gap-1 text-[11px] ${
                  col.status === 'waiting'
                    ? 'text-primary font-medium'
                    : col.status === 'autowake'
                      ? 'text-emerald-600 dark:text-emerald-400'
                      : 'text-muted-foreground'
                }`}
              >
                <span
                  className={`size-1.5 rounded-full ${
                    col.status === 'waiting'
                      ? 'bg-primary animate-pulse'
                      : col.status === 'autowake'
                        ? 'bg-emerald-500'
                        : 'bg-muted-foreground/45'
                  }`}
                />
                {col.statusLabel}
              </span>
            </div>
          ))}
          {collaborators.length > 4 && (
            <span className="text-xs text-muted-foreground">+{collaborators.length - 4} more</span>
          )}
        </div>
      )}

      {/* Clean Segmented Tabs */}
      <div className="flex items-center justify-between gap-3">
        <TabsList>
          <TabsTrigger
            data-testid="events-subtab-bus"
            active={activeTab === 'conversations'}
            onClick={() => setActiveTab('conversations')}
          >
            Conversations{threads.length > 0 ? ` (${threads.length})` : ''}
          </TabsTrigger>
          <TabsTrigger
            data-testid="events-subtab-subscriptions"
            active={activeTab === 'autowake'}
            onClick={() => setActiveTab('autowake')}
          >
            Auto-wake{activeSubs.length > 0 ? ` (${activeSubs.length})` : ''}
          </TabsTrigger>
          <TabsTrigger
            data-testid="events-subtab-connect"
            active={activeTab === 'guide'}
            onClick={() => setActiveTab('guide')}
          >
            How it works
          </TabsTrigger>
        </TabsList>
      </div>

      {/* TAB 1: Conversations (Grouped Master-Detail Threads + Inline Reply) */}
      {activeTab === 'conversations' && (
        <div className="flex flex-col gap-4">
          {pausedBanner}

          {threads.length === 0 ? (
            /* Helpful First-Run Experience instead of a dead empty box */
            <div className="flex flex-col gap-4">
              <div className="rounded-xl border border-border bg-card p-5">
                <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
                  <div>
                    <h2 className="text-base font-semibold text-foreground">Your AIs can already talk to each other</h2>
                    <p className="mt-0.5 text-sm text-muted-foreground">
                      No webhooks needed. Try pasting any of these into Claude, ChatGPT, Grok, Gemini, or OpenCode — handoffs will appear right here.
                    </p>
                  </div>
                  {canManage && (
                    <Button
                      size="sm"
                      variant="outline"
                      onClick={() => setNewMsgOpen(true)}
                      className="shrink-0 self-start sm:self-auto"
                    >
                      <MessageSquarePlus className="size-3.5" />
                      Send first note
                    </Button>
                  )}
                </div>

                <div className="mt-4 grid grid-cols-1 gap-3 md:grid-cols-3">
                  {QUICK_TRY_PROMPTS.map((item) => (
                    <div
                      key={item.title}
                      className="flex flex-col justify-between gap-3 rounded-xl border border-border bg-muted/25 p-3.5"
                    >
                      <div>
                        <div className="flex items-center gap-1.5">
                          {item.logos.map((logo) => (
                            <span
                              key={logo}
                              className="flex size-6 items-center justify-center rounded-md border border-border bg-background"
                            >
                              <AgentLogo clientType={logo} className="size-3.5" />
                            </span>
                          ))}
                        </div>
                        <div className="mt-2.5 text-sm font-medium text-foreground">{item.title}</div>
                        <p className="mt-0.5 text-xs text-muted-foreground">{item.subtitle}</p>
                        <p className="mt-2 rounded-lg border border-border/80 bg-card px-2.5 py-2 text-xs text-foreground/90 italic">
                          &ldquo;{item.prompt}&rdquo;
                        </p>
                      </div>
                      <CopyButton value={item.prompt} label="Copy prompt" className="self-start" />
                    </div>
                  ))}
                </div>
              </div>
            </div>
          ) : (
            /* Master-Detail Two-Pane Threads Card (matches SkillsView visual elegance!) */
            <div className="grid min-h-[460px] grid-cols-1 overflow-hidden rounded-xl border border-border bg-card lg:grid-cols-[310px_minmax(0,1fr)]">
              {/* Left Pane: Thread List */}
              <div className="flex flex-col border-b border-border lg:border-b-0 lg:border-r lg:bg-muted/25">
                <div className="border-b border-border/70 p-3">
                  <ResourceSearchInput
                    value={searchQuery}
                    onChange={setSearchQuery}
                    placeholder="Search handoffs..."
                    ariaLabel="Search handoffs"
                  />
                </div>
                <div role="listbox" aria-label="Handoff conversations" className="flex flex-col divide-y divide-border/60">
                  {filteredThreads.length === 0 ? (
                    <div className="px-4 py-8 text-center text-xs text-muted-foreground">
                      No matching conversations.
                    </div>
                  ) : (
                    filteredThreads.map((thread) => {
                      const active = selectedThread?.id === thread.id;
                      const latestSummary = extractSummary(thread.latest);
                      return (
                        <button
                          key={thread.id}
                          type="button"
                          role="option"
                          aria-selected={active}
                          data-testid={`thread-item-${thread.threadId ?? thread.id}`}
                          onClick={() => setSelectedThreadKey(thread.id)}
                          className={`flex flex-col gap-1.5 px-3.5 py-3 text-left transition-colors cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-ring ${
                            active ? 'bg-accent/80 text-accent-foreground' : 'hover:bg-muted/50'
                          }`}
                        >
                          <div className="flex items-center justify-between gap-2">
                            <div className="flex items-center gap-1.5 min-w-0">
                              {/* Stacked participant logos */}
                              <span className="flex items-center -space-x-1 shrink-0">
                                {thread.participants.slice(0, 3).map((p) => (
                                  <span
                                    key={p.key}
                                    title={p.name}
                                    className={`flex size-5 items-center justify-center rounded-full border border-border ${
                                      p.isYou ? 'bg-primary/15 text-primary' : 'bg-background'
                                    }`}
                                  >
                                    {p.isYou ? (
                                      <User className="size-3" />
                                    ) : (
                                      <AgentLogo clientType={p.clientType} className="size-3" />
                                    )}
                                  </span>
                                ))}
                              </span>
                              <span className="truncate text-sm font-medium text-foreground">
                                {thread.title}
                              </span>
                            </div>
                            <span className="shrink-0 text-[11px] text-muted-foreground tabular-nums">
                              {formatRelative(thread.latest.timestamp)}
                            </span>
                          </div>

                          <p className="line-clamp-2 text-xs text-muted-foreground leading-snug">
                            {latestSummary}
                          </p>

                          <div className="flex items-center justify-between gap-2 text-[11px] text-muted-foreground">
                            <span className="truncate">
                              {thread.participants.map((p) => p.name).join(' · ')}
                            </span>
                            <span className="flex items-center gap-1.5 shrink-0">
                              {thread.hasUrgent && (
                                <span className="size-1.5 rounded-full bg-destructive" title="Urgent note" />
                              )}
                              {thread.hasExternalData && (
                                <span className="size-1.5 rounded-full bg-amber-500" title="Includes external data" />
                              )}
                              <span className="rounded bg-muted px-1.5 py-0.5 font-medium tabular-nums">
                                {thread.messages.length}
                              </span>
                            </span>
                          </div>
                        </button>
                      );
                    })
                  )}
                </div>
              </div>

              {/* Right Pane: Selected Conversation Timeline + Inline Reply */}
              {selectedThread ? (
                <div className="flex flex-col justify-between min-w-0">
                  <div>
                    {/* Thread Header */}
                    <div className="flex flex-wrap items-center justify-between gap-2 border-b border-border/70 px-5 py-3.5">
                      <div className="min-w-0">
                        <div className="flex flex-wrap items-center gap-2">
                          <h2 className="text-base font-semibold text-foreground">{selectedThread.title}</h2>
                          {selectedThread.hasUrgent && <RowTag tone="danger">Urgent</RowTag>}
                          {selectedThread.hasExternalData && (
                            <RowTag
                              tone="warning"
                              title="An update in this thread came from external web or email content, so follow-up actions stay extra cautious."
                            >
                              <ShieldAlert className="size-3" />
                              External data
                            </RowTag>
                          )}
                        </div>
                        <p className="mt-0.5 text-xs text-muted-foreground">
                          {selectedThread.participants.map((p) => p.name).join(' ↔ ')} ·{' '}
                          {selectedThread.messages.length}{' '}
                          {selectedThread.messages.length === 1 ? 'message' : 'messages'}
                        </p>
                      </div>
                    </div>

                    {/* Chronological Messages */}
                    <div className="flex flex-col divide-y divide-border/60">
                      {selectedThread.messages.map((ev) => {
                        const isYou = ev.senderKind === 'human_overseer';
                        const isSystem = ev.senderKind === 'system';
                        const summary = extractSummary(ev);
                        const nested =
                          ev.data && typeof ev.data.data === 'object' && ev.data.data !== null
                            ? (ev.data.data as Record<string, unknown>)
                            : null;
                        const extraNote = typeof nested?.message === 'string' && nested.message.trim() ? nested.message.trim() : null;
                        const isUrgent = nested?.priority === 'urgent';
                        const senderName = isYou
                          ? 'You'
                          : ev.publisherAgentName ?? (isSystem ? 'Glassgate' : 'AI Agent');
                        const clientType = inferClientType(ev.publisherAgentName, undefined, agentById, ev.publisherAgentId);
                        const detailOpen = expandedDetailId === ev.eventId;

                        return (
                          <div
                            key={ev.eventId}
                            data-testid={`bus-event-${ev.eventId}`}
                            className={`px-5 py-4 ${isYou ? 'bg-primary/[0.03]' : ''}`}
                          >
                            <div className="flex items-start gap-3">
                              {isYou ? (
                                <span className="mt-0.5 flex size-8 shrink-0 items-center justify-center rounded-lg bg-primary/15 text-primary">
                                  <User className="size-4" />
                                </span>
                              ) : (
                                <span className="mt-0.5 flex size-8 shrink-0 items-center justify-center rounded-lg border border-border bg-background">
                                  <AgentLogo clientType={clientType} className="size-4" />
                                </span>
                              )}

                              <div className="min-w-0 flex-1">
                                <div className="flex flex-wrap items-center justify-between gap-2">
                                  <div className="flex flex-wrap items-center gap-1.5">
                                    <span className="text-sm font-medium text-foreground">{senderName}</span>
                                    {ev.targetAgentName && (
                                      <span className="inline-flex items-center gap-1 text-xs text-muted-foreground">
                                        <ArrowRight className="size-3" />
                                        <span className="text-foreground/90">{ev.targetAgentName}</span>
                                      </span>
                                    )}
                                    {isUrgent && <RowTag tone="danger">Urgent</RowTag>}
                                    {ev.tainted && (
                                      <RowTag
                                        tone="warning"
                                        title="Included external web or email content, so follow-up actions stay extra cautious."
                                      >
                                        <ShieldAlert className="size-3" />
                                        External data
                                      </RowTag>
                                    )}
                                  </div>
                                  <span className="text-xs text-muted-foreground tabular-nums">
                                    {formatRelative(ev.timestamp)}
                                  </span>
                                </div>

                                <p className="mt-1 text-sm text-foreground leading-relaxed">{summary}</p>
                                {extraNote && (
                                  <p className="mt-1 whitespace-pre-wrap text-xs text-muted-foreground leading-relaxed">
                                    {extraNote}
                                  </p>
                                )}

                                <div className="mt-2 flex items-center justify-between gap-2">
                                  <span className="text-[11px] text-muted-foreground">
                                    {isYou
                                      ? 'Your instruction — wakes active agents and resets loop limits'
                                      : 'Agent update — never grants approvals'}
                                  </span>
                                  <button
                                    type="button"
                                    onClick={() => setExpandedDetailId(detailOpen ? null : ev.eventId)}
                                    className="text-[11px] text-muted-foreground hover:text-foreground cursor-pointer"
                                  >
                                    {detailOpen ? 'Hide details' : 'Details'}
                                  </button>
                                </div>

                                {detailOpen && (
                                  <pre className="mt-2 max-h-48 overflow-auto rounded-lg border border-border bg-muted/40 p-2.5 font-mono text-[11px] text-foreground">
                                    {JSON.stringify(ev.data, null, 2)}
                                  </pre>
                                )}
                              </div>
                            </div>
                          </div>
                        );
                      })}
                    </div>
                  </div>

                  {/* Inline Reply to Thread */}
                  {canManage && (
                    <form
                      onSubmit={handleThreadReply}
                      className="border-t border-border bg-muted/20 p-3.5"
                    >
                      {replyError && (
                        <Alert variant="destructive" className="mb-2.5 text-xs">
                          {replyError}
                        </Alert>
                      )}
                      <div className="flex flex-col gap-2 sm:flex-row sm:items-center">
                        <Input
                          data-testid="overseer-summary-input"
                          value={replyText}
                          onChange={(e) => setReplyText(e.target.value)}
                          placeholder="Step in or reply to this handoff..."
                          className="h-9 flex-1 bg-background text-sm"
                        />
                        <div className="flex items-center justify-between gap-2 sm:justify-end shrink-0">
                          <label className="inline-flex items-center gap-1.5 text-xs text-muted-foreground cursor-pointer select-none">
                            <Switch
                              checked={replyUrgent}
                              onCheckedChange={setReplyUrgent}
                              aria-label="Mark reply urgent"
                            />
                            <span>Urgent</span>
                          </label>
                          <Button
                            type="submit"
                            data-testid="overseer-send-btn"
                            disabled={sendingReply || !replyText.trim()}
                            className="h-9 gap-1.5 px-3.5"
                          >
                            <Send className="size-3.5" />
                            {sendingReply ? 'Sending...' : 'Reply'}
                          </Button>
                        </div>
                      </div>
                    </form>
                  )}
                </div>
              ) : null}
            </div>
          )}
        </div>
      )}

      {/* TAB 2: Auto-wake (Background AI watchers + Paused triggers) */}
      {activeTab === 'autowake' && (
        <div className="flex flex-col gap-4">
          {pausedBanner}

          {subscriptions.length === 0 ? (
            <div className="rounded-xl border border-border bg-card p-6 text-center">
              <div className="mx-auto mb-3 flex size-10 items-center justify-center rounded-lg border border-border bg-muted/60 text-muted-foreground">
                <Bell className="size-5" />
              </div>
              <h2 className="text-sm font-semibold text-foreground">No automatic wake-ups yet</h2>
              <p className="mx-auto mt-1 max-w-md text-xs text-muted-foreground leading-relaxed">
                Apps like ChatGPT register here automatically when you turn on triggers. You can also add a Grok routine or custom webhook manually.
              </p>
              {canManage && (
                <Button size="sm" onClick={() => setAddWakeOpen(true)} className="mt-4">
                  <Plus />
                  Add auto-wake
                </Button>
              )}
            </div>
          ) : (
            <div className="flex flex-col gap-4">
              {activeSubs.length > 0 && (
                <div className="overflow-hidden rounded-xl border border-border bg-card divide-y divide-border/70">
                  {activeSubs.map((sub) => {
                    const isGrok = sub.targetKind === 'grok_bot_webhook';
                    const title = sub.label || sub.agentName || sub.callbackHost;
                    const logoType = inferClientType(title, sub.targetKind, agentById, sub.agentId);
                    const state = sub.consecutiveFailures > 0 ? 'warning' : 'connected';

                    return (
                      <div
                        key={sub.id}
                        data-testid={`subscription-row-${sub.subscriptionId}`}
                        className="flex flex-col gap-3 px-4 py-3.5 sm:flex-row sm:items-center sm:justify-between"
                      >
                        <div className="flex min-w-0 items-start gap-3">
                          <span className="mt-0.5 flex size-9 shrink-0 items-center justify-center rounded-lg border border-border bg-background">
                            {logoType === 'cli' ? (
                              <Webhook className="size-4 text-muted-foreground" />
                            ) : (
                              <AgentLogo clientType={logoType} className="size-5" />
                            )}
                          </span>
                          <div className="min-w-0 flex-1">
                            <div className="flex flex-wrap items-center gap-2">
                              <span className="text-sm font-medium text-foreground">{title}</span>
                              <RowTag tone={isGrok ? 'accent' : 'neutral'}>
                                {isGrok ? 'Grok routine' : 'Auto-wake'}
                              </RowTag>
                              {sub.opaqueWake && (
                                <RowTag
                                  tone="neutral"
                                  title="Only sends a wake ping — no message content leaves Glassgate."
                                >
                                  <EyeOff className="size-3" />
                                  Private ping
                                </RowTag>
                              )}
                              {sub.heldCount > 0 && (
                                <RowTag tone="warning">{sub.heldCount} paused</RowTag>
                              )}
                            </div>
                            <p className="mt-0.5 text-xs text-muted-foreground">
                              {friendlyWakeSummary(sub)}
                            </p>
                            <div className="mt-1 flex flex-wrap items-center gap-x-3 gap-y-0.5 text-[11px] text-muted-foreground">
                              <span>Last woke: {formatRelative(sub.lastDeliveredAt)}</span>
                              {sub.lastErrorCode && (
                                <span className="text-destructive">Issue: {sub.lastErrorCode}</span>
                              )}
                            </div>
                          </div>
                        </div>

                        <div className="flex items-center justify-between gap-3 sm:justify-end shrink-0">
                          <LastSeenIndicator
                            state={state}
                            label={
                              sub.consecutiveFailures > 0
                                ? `Retrying (${sub.consecutiveFailures})`
                                : 'Active'
                            }
                          />
                          {canManage && (
                            <RowMenu
                              ariaLabel={`Actions for ${title}`}
                              items={[
                                {
                                  label: 'Remove auto-wake',
                                  icon: <Trash2 />,
                                  destructive: true,
                                  onSelect: () => setConfirmRemoveSub(sub),
                                },
                              ]}
                            />
                          )}
                        </div>
                      </div>
                    );
                  })}
                </div>
              )}

              {inactiveSubs.length > 0 && (
                <div className="flex flex-col gap-2">
                  <div className="px-1 text-xs font-medium text-muted-foreground">
                    Inactive ({inactiveSubs.length})
                  </div>
                  <div className="overflow-hidden rounded-xl border border-border/70 bg-card/60 divide-y divide-border/60">
                    {inactiveSubs.map((sub) => (
                      <div
                        key={sub.id}
                        className="flex items-center justify-between gap-3 px-4 py-3 opacity-70"
                      >
                        <div className="min-w-0">
                          <div className="truncate text-sm font-medium text-foreground">
                            {sub.label || sub.agentName || sub.callbackHost}
                          </div>
                          <div className="truncate text-xs text-muted-foreground">
                            {friendlyWakeSummary(sub)}
                          </div>
                        </div>
                        <LastSeenIndicator state="muted" label={sub.status} />
                      </div>
                    ))}
                  </div>
                </div>
              )}
            </div>
          )}
        </div>
      )}

      {/* TAB 3: How it works (3 Copyable Prompts + Collapsible Developer SDK) */}
      {activeTab === 'guide' && (
        <div className="flex flex-col gap-4">
          <div className="rounded-xl border border-border bg-card p-5">
            <div className="flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between">
              <div>
                <h2 className="text-base font-semibold text-foreground">Try a handoff in 10 seconds</h2>
                <p className="mt-1 text-sm text-muted-foreground">
                  Every AI you connect in Agents can already hand off work and wait for replies — no extra setup needed.
                </p>
              </div>
              <div className="flex items-center gap-1.5 shrink-0">
                {(['chatgpt', 'claude', 'grok', 'gemini', 'opencode'] as const).map((app) => (
                  <span
                    key={app}
                    className="flex size-8 items-center justify-center rounded-lg border border-border bg-background"
                    title={app}
                  >
                    <AgentLogo clientType={app} className="size-4" />
                  </span>
                ))}
              </div>
            </div>

            <div className="mt-4 grid grid-cols-1 gap-3 md:grid-cols-3">
              {QUICK_TRY_PROMPTS.map((item) => (
                <div
                  key={item.title}
                  className="flex flex-col justify-between gap-3 rounded-xl border border-border bg-muted/25 p-3.5"
                >
                  <div>
                    <div className="flex items-center gap-1.5">
                      {item.logos.map((logo) => (
                        <span
                          key={logo}
                          className="flex size-6 items-center justify-center rounded-md border border-border bg-background"
                        >
                          <AgentLogo clientType={logo} className="size-3.5" />
                        </span>
                      ))}
                    </div>
                    <div className="mt-2.5 text-sm font-medium text-foreground">{item.title}</div>
                    <p className="mt-0.5 text-xs text-muted-foreground">{item.subtitle}</p>
                    <p className="mt-2 rounded-lg border border-border/80 bg-card px-2.5 py-2 text-xs text-foreground/90 italic">
                      &ldquo;{item.prompt}&rdquo;
                    </p>
                  </div>
                  <CopyButton value={item.prompt} label="Copy prompt" className="self-start" />
                </div>
              ))}
            </div>

            <div className="mt-4 flex flex-col gap-2 rounded-lg border border-border bg-muted/35 p-3 sm:flex-row sm:items-center sm:justify-between">
              <div className="flex items-center gap-2 min-w-0">
                <CheckCircle2 className="size-4 shrink-0 text-emerald-500" />
                <div className="min-w-0">
                  <div className="text-[11px] font-medium text-muted-foreground">Glassgate connection URL</div>
                  <code className="block truncate font-mono text-xs text-foreground">{mcpUrl}</code>
                </div>
              </div>
              <CopyButton value={mcpUrl} label="Copy URL" />
            </div>
          </div>

          {/* Collapsible Developer SDK card so non-developers stay uncluttered */}
          <div className="overflow-hidden rounded-xl border border-border bg-card">
            <button
              type="button"
              onClick={() => setShowDevSdk((v) => !v)}
              className="flex w-full items-center justify-between gap-3 px-5 py-3.5 text-left hover:bg-muted/30 transition-colors cursor-pointer"
            >
              <div className="flex items-center gap-2.5 min-w-0">
                <Code2 className="size-4 shrink-0 text-muted-foreground" />
                <div className="min-w-0">
                  <div className="text-sm font-medium text-foreground">Build with code (@glassgate/sdk)</div>
                  <div className="text-xs text-muted-foreground">
                    Stream live updates from a TypeScript script or background worker.
                  </div>
                </div>
              </div>
              {showDevSdk ? (
                <ChevronDown className="size-4 shrink-0 text-muted-foreground" />
              ) : (
                <ChevronRight className="size-4 shrink-0 text-muted-foreground" />
              )}
            </button>
            {showDevSdk && (
              <div className="border-t border-border px-5 py-4">
                <div className="mb-2 flex items-center justify-between gap-2">
                  <span className="text-xs text-muted-foreground">TypeScript example</span>
                  <CopyButton value={sdkSnippet} />
                </div>
                <pre className="overflow-x-auto rounded-lg border border-border bg-muted/40 p-3.5 font-mono text-xs leading-relaxed text-foreground">
                  {sdkSnippet}
                </pre>
              </div>
            )}
          </div>
        </div>
      )}

      {/* Message Agents Modal */}
      <Dialog open={newMsgOpen} onOpenChange={setNewMsgOpen} className="max-w-lg">
        <DialogHeader>
          <DialogTitle>Message your AI agents</DialogTitle>
          <DialogDescription>
            Send a note or instruction to steer active agents, pause a task, or start a new handoff.
          </DialogDescription>
        </DialogHeader>

        <form onSubmit={handleSendNewMessage} className="flex flex-col gap-3.5">
          {newMsgError && (
            <Alert variant="destructive" className="text-xs">
              {newMsgError}
            </Alert>
          )}

          <div className="flex flex-col gap-1.5">
            <Label htmlFor="new-msg-target" className="text-xs">
              Send to
            </Label>
            <Select id="new-msg-target" value={newMsgTarget} onChange={(e) => setNewMsgTarget(e.target.value)}>
              <option value="all">All connected agents</option>
              {activeAgents.map((ag) => (
                <option key={ag.id} value={ag.id}>
                  {ag.name}
                </option>
              ))}
            </Select>
          </div>

          <div className="flex flex-col gap-1.5">
            <Label htmlFor="new-msg-summary" className="text-xs">
              Message
            </Label>
            <Input
              id="new-msg-summary"
              value={newMsgSummary}
              onChange={(e) => setNewMsgSummary(e.target.value)}
              placeholder="e.g. Hold off on emailing customers until I review the draft"
              required
            />
          </div>

          <div className="flex flex-col gap-1.5">
            <Label htmlFor="new-msg-details" className="text-xs">
              Extra context (optional)
            </Label>
            <Textarea
              id="new-msg-details"
              value={newMsgDetails}
              onChange={(e) => setNewMsgDetails(e.target.value)}
              placeholder="Add any helpful details or next steps..."
              rows={3}
            />
          </div>

          <div className="flex items-center justify-between rounded-xl border border-border bg-muted/30 px-3 py-2.5">
            <div>
              <div className="text-xs font-medium text-foreground">Mark as urgent</div>
              <div className="text-[11px] text-muted-foreground">Highlights this note at the top of agent updates.</div>
            </div>
            <Switch checked={newMsgUrgent} onCheckedChange={setNewMsgUrgent} aria-label="Mark as urgent" />
          </div>

          <div className="mt-1 flex items-center justify-end gap-2">
            <Button type="button" variant="outline" onClick={() => setNewMsgOpen(false)}>
              Cancel
            </Button>
            <Button type="submit" disabled={sendingNewMsg || !newMsgSummary.trim()}>
              <Send className="size-3.5" />
              {sendingNewMsg ? 'Sending...' : 'Send message'}
            </Button>
          </div>
        </form>
      </Dialog>

      {/* Add Auto-Wake Modal */}
      <Dialog open={addWakeOpen} onOpenChange={setAddWakeOpen} className="max-w-lg">
        <DialogHeader>
          <DialogTitle>Add auto-wake</DialogTitle>
          <DialogDescription>
            Automatically wake an AI app when something happens in Glassgate. Your secret stays locked on the server.
          </DialogDescription>
        </DialogHeader>

        <form onSubmit={handleCreateAutoWake} className="flex flex-col gap-4">
          {saveTargetError && (
            <Alert variant="destructive" className="text-xs">
              {saveTargetError}
            </Alert>
          )}

          <div className="grid grid-cols-2 gap-2.5">
            <button
              type="button"
              onClick={() => {
                setWtKind('grok_bot_webhook');
                setWtOpaqueWake(true);
              }}
              className={`flex items-center gap-2.5 rounded-xl border p-3 text-left transition-colors cursor-pointer ${
                wtKind === 'grok_bot_webhook'
                  ? 'border-primary bg-primary/[0.06]'
                  : 'border-border bg-background hover:bg-muted/40'
              }`}
            >
              <span className="flex size-8 shrink-0 items-center justify-center rounded-lg border border-border bg-card">
                <AgentLogo clientType="grok" className="size-4" />
              </span>
              <span className="min-w-0">
                <span className="block text-xs font-semibold text-foreground">Grok routine</span>
                <span className="block text-[11px] text-muted-foreground">Bearer token</span>
              </span>
            </button>

            <button
              type="button"
              onClick={() => {
                setWtKind('mcp_webhook');
                setWtOpaqueWake(false);
              }}
              className={`flex items-center gap-2.5 rounded-xl border p-3 text-left transition-colors cursor-pointer ${
                wtKind === 'mcp_webhook'
                  ? 'border-primary bg-primary/[0.06]'
                  : 'border-border bg-background hover:bg-muted/40'
              }`}
            >
              <span className="flex size-8 shrink-0 items-center justify-center rounded-lg border border-border bg-card">
                <Webhook className="size-4 text-muted-foreground" />
              </span>
              <span className="min-w-0">
                <span className="block text-xs font-semibold text-foreground">App webhook</span>
                <span className="block text-[11px] text-muted-foreground">Signed webhook</span>
              </span>
            </button>
          </div>

          <div className="flex flex-col gap-1.5">
            <Label htmlFor="wt-label" className="text-xs">
              Name
            </Label>
            <Input
              id="wt-label"
              data-testid="wt-label-input"
              value={wtLabel}
              onChange={(e) => setWtLabel(e.target.value)}
              placeholder="e.g. Grok Market Analyst"
              required
            />
          </div>

          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <div className="flex flex-col gap-1.5">
              <Label htmlFor="wt-event" className="text-xs">
                When to wake
              </Label>
              <Select id="wt-event" value={wtEventName} onChange={(e) => setWtEventName(e.target.value)}>
                {TRIGGER_OPTIONS.map((opt) => (
                  <option key={opt.value} value={opt.value}>
                    {opt.label}
                  </option>
                ))}
              </Select>
            </div>

            {wtEventName === 'agent.topic.published' && (
              <div className="flex flex-col gap-1.5">
                <Label htmlFor="wt-topic" className="text-xs">
                  Only for topic (optional)
                </Label>
                <Input
                  id="wt-topic"
                  value={wtTopic}
                  onChange={(e) => setWtTopic(e.target.value)}
                  placeholder="e.g. market or pr"
                />
              </div>
            )}
          </div>

          <div className="flex flex-col gap-1.5">
            <Label htmlFor="wt-url" className="text-xs">
              Webhook URL
            </Label>
            <Input
              id="wt-url"
              data-testid="wt-url-input"
              type="url"
              value={wtUrl}
              onChange={(e) => setWtUrl(e.target.value)}
              placeholder={
                wtKind === 'grok_bot_webhook'
                  ? 'https://api.x.ai/v1/routines/.../webhook'
                  : 'https://hooks.example.com/events'
              }
              required
            />
          </div>

          <div className="flex flex-col gap-1.5">
            <Label htmlFor="wt-secret" className="text-xs">
              {wtKind === 'grok_bot_webhook' ? 'Routine token' : 'Signing secret (whsec_...)'}
            </Label>
            <Input
              id="wt-secret"
              data-testid="wt-secret-input"
              type="password"
              autoComplete="off"
              value={wtSecret}
              onChange={(e) => setWtSecret(e.target.value)}
              placeholder={wtKind === 'grok_bot_webhook' ? 'Paste routine token...' : 'whsec_...'}
              required
            />
          </div>

          <div className="flex items-start justify-between gap-3 rounded-xl border border-border bg-muted/30 p-3">
            <div className="min-w-0">
              <div className="text-xs font-medium text-foreground">Keep message private</div>
              <p className="mt-0.5 text-xs text-muted-foreground">
                Only send a wake ping — no message text leaves Glassgate. The app reads details after signing in.
              </p>
            </div>
            <Switch
              id="wt-opaque-wake"
              checked={wtOpaqueWake}
              onCheckedChange={setWtOpaqueWake}
              aria-label="Keep message private"
            />
          </div>

          <div className="rounded-xl border border-border/80">
            <button
              type="button"
              onClick={() => setShowAdvancedLimits((v) => !v)}
              className="flex w-full items-center justify-between px-3 py-2.5 text-xs font-medium text-muted-foreground hover:text-foreground cursor-pointer"
            >
              <span className="flex items-center gap-2">
                <SlidersHorizontal className="size-3.5" />
                <span>Safety limits &amp; timing</span>
              </span>
              <span className="text-[11px] font-normal">
                {wtDailyBudget}/day · pause after {wtTurnCap} in 10m
              </span>
            </button>

            {showAdvancedLimits && (
              <div className="grid grid-cols-2 gap-3 border-t border-border/70 p-3">
                <div className="flex flex-col gap-1">
                  <Label htmlFor="wt-budget" className="text-xs">
                    Daily limit
                  </Label>
                  <Input
                    id="wt-budget"
                    type="number"
                    min={1}
                    max={5000}
                    value={wtDailyBudget}
                    onChange={(e) => setWtDailyBudget(e.target.value)}
                  />
                </div>
                <div className="flex flex-col gap-1">
                  <Label htmlFor="wt-turncap" className="text-xs">
                    Pause after (per 10 min)
                  </Label>
                  <Input
                    id="wt-turncap"
                    type="number"
                    min={1}
                    max={500}
                    value={wtTurnCap}
                    onChange={(e) => setWtTurnCap(e.target.value)}
                  />
                </div>
                <div className="flex flex-col gap-1">
                  <Label htmlFor="wt-level" className="text-xs">
                    Default behavior
                  </Label>
                  <Select
                    id="wt-level"
                    value={wtResponseLevel}
                    onChange={(e) => setWtResponseLevel(e.target.value as 'observe' | 'prepare' | 'ask_first' | 'act')}
                  >
                    <option value="observe">Read only</option>
                    <option value="prepare">Draft a response</option>
                    <option value="ask_first">Ask before acting</option>
                    <option value="act">Act automatically</option>
                  </Select>
                </div>
                <div className="flex flex-col gap-1">
                  <Label htmlFor="wt-debounce" className="text-xs">
                    Wait &amp; bundle (seconds)
                  </Label>
                  <Input
                    id="wt-debounce"
                    type="number"
                    min={0}
                    max={300}
                    value={wtDebounceSec}
                    onChange={(e) => setWtDebounceSec(e.target.value)}
                  />
                </div>
              </div>
            )}
          </div>

          <div className="mt-1 flex items-center justify-end gap-2">
            <Button type="button" variant="outline" onClick={() => setAddWakeOpen(false)}>
              Cancel
            </Button>
            <Button type="submit" data-testid="wt-submit-btn" disabled={savingTarget}>
              {savingTarget ? 'Saving...' : 'Save auto-wake'}
            </Button>
          </div>
        </form>
      </Dialog>

      <ConfirmDialog
        open={Boolean(confirmRemoveSub)}
        onOpenChange={(open) => {
          if (!open) setConfirmRemoveSub(null);
        }}
        title="Remove auto-wake?"
        description={
          confirmRemoveSub
            ? `Glassgate will stop waking "${confirmRemoveSub.label || confirmRemoveSub.agentName || confirmRemoveSub.callbackHost}" and permanently delete its stored secret.`
            : ''
        }
        confirmLabel="Remove"
        onConfirm={async () => {
          if (!confirmRemoveSub) return;
          await onRevokeSubscription(confirmRemoveSub.id);
          setConfirmRemoveSub(null);
        }}
      />
    </section>
  );
}
