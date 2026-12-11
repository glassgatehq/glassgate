'use client';

import React, { useEffect, useMemo, useRef, useState } from 'react';
import {
  ArrowRight,
  Bot,
  Check,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  Copy,
  Database,
  FileText,
  GitBranch,
  Layers,
  Mail,
  Maximize2,
  Minimize2,
  Plug,
  Plus,
  Shield,
  Star,
  Store,
  Wand2,
  X,
} from 'lucide-react';
import { cn } from '@/lib/utils';
import { getMcpUrl, initRuntimeApiBase } from '../lib/api';
import {
  AGENT_MEMORY_INTRO_PROMPT,
  buildAgentOnboardingPrompt,
  MEMORY_IMPORT_PROMPT,
  type OnboardingClientFormat,
  type OnboardingMode,
  type OnboardingProgress,
  type OnboardingStepId,
} from '../lib/onboarding-prompts';
import { trackWebEvent } from '../lib/telemetry';
import type { ClientFormat } from './ClientSnippetModal';
import type { ConnectionItem } from './types';
import type { ConnectorProvider } from './views/ConnectionsView';
import { AgentLogo } from './ui/AgentLogo';
import { BrandIcon, getConnectorBrand } from './ui/BrandIcon';
import { Button } from './ui/button';
import { Dialog, DialogDescription, DialogHeader, DialogTitle } from './ui/dialog';
import { Switch } from './ui/switch';

const QUICK_AGENTS: Array<{
  id: OnboardingClientFormat;
  label: string;
  shortLabel?: string;
}> = [
  { id: 'chatgpt', label: 'ChatGPT' },
  { id: 'claude', label: 'Claude' },
  { id: 'grok', label: 'Grok' },
  { id: 'muse', label: 'Muse (Meta)', shortLabel: 'Muse' },
  { id: 'gemini', label: 'Gemini' },
  { id: 'codex', label: 'Codex' },
  { id: 'cursor', label: 'Grok (Cursor)' },
  { id: 'curl', label: 'Other' },
];

const QUICK_TOOLS: Array<{
  provider: ConnectorProvider;
  fallbackIcon: React.ReactNode;
}> = [
  { provider: 'gmail', fallbackIcon: <Mail className="size-3.5" /> },
  { provider: 'google_calendar', fallbackIcon: <FileText className="size-3.5" /> },
  { provider: 'google_docs', fallbackIcon: <FileText className="size-3.5" /> },
  { provider: 'linear', fallbackIcon: <Layers className="size-3.5" /> },
  { provider: 'notion', fallbackIcon: <FileText className="size-3.5" /> },
  { provider: 'todoist', fallbackIcon: <FileText className="size-3.5" /> },
  { provider: 'github', fallbackIcon: <GitBranch className="size-3.5" /> },
  { provider: 'remote_mcp', fallbackIcon: <Plug className="size-3.5" /> },
];

export function QuickStartProgressRing({
  completed,
  total,
  size = 28,
  strokeWidth = 2.5,
  className,
}: {
  completed: number;
  total: number;
  size?: number;
  strokeWidth?: number;
  className?: string;
}) {
  const allDone = completed >= total && total > 0;
  const radius = (size - strokeWidth) / 2;
  const circumference = 2 * Math.PI * radius;
  const ratio = total > 0 ? Math.min(1, Math.max(0, completed / total)) : 0;
  const dashOffset = circumference * (1 - ratio);

  return (
    <span
      className={cn('relative inline-flex shrink-0 items-center justify-center', className)}
      style={{ width: size, height: size }}
      aria-hidden="true"
    >
      <svg width={size} height={size} viewBox={`0 0 ${size} ${size}`} className="-rotate-90">
        <circle
          cx={size / 2}
          cy={size / 2}
          r={radius}
          fill="none"
          stroke="currentColor"
          strokeWidth={strokeWidth}
          className="text-border/80"
        />
        <circle
          cx={size / 2}
          cy={size / 2}
          r={radius}
          fill="none"
          stroke="currentColor"
          strokeWidth={strokeWidth}
          strokeLinecap="round"
          strokeDasharray={circumference}
          strokeDashoffset={dashOffset}
          className={cn(
            'transition-[stroke-dashoffset,color] duration-500 ease-out motion-reduce:transition-none',
            allDone ? 'text-emerald-600 dark:text-emerald-400' : 'text-primary',
          )}
        />
      </svg>
      <span className="absolute inset-0 flex items-center justify-center">
        {allDone ? (
          <Check className="size-3.5 text-emerald-600 dark:text-emerald-400" strokeWidth={2.5} />
        ) : (
          <span
            className="font-semibold tabular-nums text-foreground"
            style={{ fontSize: size <= 22 ? 9.5 : 10.5 }}
          >
            {completed}
          </span>
        )}
      </span>
    </span>
  );
}

interface OnboardingDockProps {
  mode: OnboardingMode;
  onChangeMode: (next: OnboardingMode) => void;
  progress: OnboardingProgress;
  activeAgentsCount: number;
  activeConnections: ConnectionItem[];
  profilesCount: number;
  noteMemoriesCount: number;
  onOpenConnectAgent: (options?: { format?: ClientFormat; setupTab?: 'setup' | 'prompt' }) => void;
  onConnectTool: (provider?: ConnectorProvider) => void;
  onCreateProfile: () => void;
  onUseDefaultProfiles: () => void;
  onOpenMemoryExtract: () => void;
  onOpenMemory: () => void;
  onCopiedMemoryPrompt: () => void;
}

export function OnboardingDock({
  mode,
  onChangeMode,
  progress,
  activeAgentsCount,
  activeConnections,
  profilesCount,
  noteMemoriesCount,
  onOpenConnectAgent,
  onConnectTool,
  onCreateProfile,
  onUseDefaultProfiles,
  onOpenMemoryExtract,
  onOpenMemory,
  onCopiedMemoryPrompt,
}: OnboardingDockProps) {
  const [activeStep, setActiveStep] = useState<OnboardingStepId>(progress.nextStepId);
  const [selectedAgent, setSelectedAgent] = useState<OnboardingClientFormat>('chatgpt');
  const [includeMemoryInAgentPrompt, setIncludeMemoryInAgentPrompt] = useState(false);
  const [showPromptPreview, setShowPromptPreview] = useState(false);
  const [memoryTab, setMemoryTab] = useState<'import' | 'intro'>('import');
  const [copiedKey, setCopiedKey] = useState<string | null>(null);
  const [mcpUrl, setMcpUrl] = useState<string>(() => getMcpUrl());

  useEffect(() => {
    setMcpUrl(getMcpUrl());
    void initRuntimeApiBase().then(() => setMcpUrl(getMcpUrl()));
  }, []);

  const prevAgentDoneRef = useRef(progress.agentDone);
  const prevToolDoneRef = useRef(progress.toolDone);

  useEffect(() => {
    const agentJustFinished = !prevAgentDoneRef.current && progress.agentDone;
    const toolJustFinished = !prevToolDoneRef.current && progress.toolDone;
    prevAgentDoneRef.current = progress.agentDone;
    prevToolDoneRef.current = progress.toolDone;

    if (progress.allDone) return;
    if (agentJustFinished || toolJustFinished) {
      setActiveStep(progress.nextStepId);
    }
  }, [progress.agentDone, progress.toolDone, progress.allDone, progress.nextStepId]);

  const activeProviders = useMemo(
    () => new Set(activeConnections.map((c) => c.provider.toLowerCase())),
    [activeConnections],
  );

  const selectedAgentMeta =
    QUICK_AGENTS.find((a) => a.id === selectedAgent) ?? QUICK_AGENTS[0]!;
  const selectedAgentLabel = selectedAgentMeta.label;

  const agentPrompt = useMemo(
    () =>
      buildAgentOnboardingPrompt({
        client: selectedAgent,
        mcpUrl,
        authMode: 'oauth',
        includeMemoryIntro: includeMemoryInAgentPrompt,
      }),
    [selectedAgent, mcpUrl, includeMemoryInAgentPrompt],
  );

  const activeMemoryPrompt =
    memoryTab === 'import' ? MEMORY_IMPORT_PROMPT : AGENT_MEMORY_INTRO_PROMPT;

  async function copyValue(key: string, text: string, onAfter?: () => void) {
    try {
      await navigator.clipboard.writeText(text);
      setCopiedKey(key);
      setTimeout(() => setCopiedKey((cur) => (cur === key ? null : cur)), 1800);
      onAfter?.();
    } catch {
      // ignore clipboard restrictions
    }
  }

  if (mode === 'hidden') return null;

  const progressPct = Math.round((progress.completedCount / progress.totalSteps) * 100);
  const headerSubtitle = progress.allDone
    ? 'All 3 quick wins ready'
    : `${progress.completedCount} of ${progress.totalSteps} complete`;

  const steps: Array<{
    id: OnboardingStepId;
    num: number;
    title: string;
    shortTitle: string;
    done: boolean;
    statusTag?: string;
    icon: React.ReactNode;
  }> = [
    {
      id: 'agent',
      num: 1,
      title: 'Connect your first agent',
      shortTitle: 'Connect first agent',
      done: progress.agentDone,
      statusTag: progress.agentDone ? `${activeAgentsCount} active` : undefined,
      icon: <Bot className="size-3.5" />,
    },
    {
      id: 'tool',
      num: 2,
      title: 'Connect your first tool',
      shortTitle: 'Connect first tool',
      done: progress.toolDone,
      statusTag: progress.toolDone ? `${activeConnections.length} connected` : undefined,
      icon: <Store className="size-3.5" />,
    },
    {
      id: 'profile_memory',
      num: 3,
      title: 'Create a profile & seed memory',
      shortTitle: 'Profile & memory',
      done: progress.profileMemoryDone,
      statusTag: progress.profileMemoryDone
        ? 'Ready'
        : progress.profileDone || progress.memoryDone
          ? '1/2'
          : undefined,
      icon: <Shield className="size-3.5" />,
    },
  ];

  function renderAgentBody(spacious: boolean) {
    const promptCopied = copiedKey === 'agent-prompt';
    return (
      <div className="flex flex-col gap-3.5">
        <p className="text-[12.5px] leading-relaxed text-muted-foreground">
          Pick your assistant and paste one onboarding prompt — most agents connect themselves.
        </p>

        {/* Clean 4×2 Personal Bots & Coding Agents Grid */}
        <div
          className="grid grid-cols-4 gap-1.5"
          role="radiogroup"
          aria-label="Choose agent for onboarding prompt"
        >
          {QUICK_AGENTS.map((ag) => {
            const active = selectedAgent === ag.id;
            return (
              <button
                key={ag.id}
                type="button"
                role="radio"
                aria-checked={active}
                aria-label={ag.label}
                onClick={() => setSelectedAgent(ag.id)}
                className={cn(
                  'flex flex-col items-center justify-center gap-1.5 rounded-xl border px-1.5 py-2 text-center transition-all cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring',
                  active
                    ? 'border-primary/60 bg-primary/[0.06] text-foreground shadow-2xs ring-1 ring-primary/20'
                    : 'border-border/70 bg-background/70 text-muted-foreground hover:border-border hover:bg-muted/40 hover:text-foreground',
                )}
              >
                <span className="flex size-7 items-center justify-center rounded-lg border border-black/[0.05] dark:border-white/[0.07] bg-white dark:bg-zinc-900">
                  <AgentLogo clientType={ag.id} className="size-4" />
                </span>
                <span className="w-full truncate text-[11px] font-medium leading-tight">
                  {ag.shortLabel ?? ag.label}
                </span>
              </button>
            );
          })}
        </div>

        {/* Prompt box (compact by default in dock, always visible in modal) */}
        {(spacious || showPromptPreview) && (
          <div className="relative overflow-hidden rounded-xl border border-border/80 bg-muted/25">
            <div className="flex items-center justify-between gap-2 border-b border-border/60 px-3 py-1.5">
              <span className="text-[11px] font-medium text-muted-foreground">
                Prompt for {selectedAgentLabel}
              </span>
              <button
                type="button"
                onClick={() =>
                  void copyValue('mcp-url', mcpUrl, () => {
                    void trackWebEvent('cockpit_onboarding_action', { step: 'agent', action: 'copy_url' });
                  })
                }
                className="text-[11px] font-medium text-muted-foreground hover:text-foreground transition-colors cursor-pointer"
              >
                {copiedKey === 'mcp-url' ? 'Copied URL' : 'Copy URL'}
              </button>
            </div>
            <pre
              className={cn(
                'overflow-y-auto whitespace-pre-wrap px-3 py-2.5 pb-5 font-mono text-[11.5px] leading-relaxed text-foreground/90',
                spacious ? 'max-h-44' : 'max-h-24',
              )}
            >
              {agentPrompt}
            </pre>
            <div
              aria-hidden="true"
              className="pointer-events-none absolute inset-x-0 bottom-0 h-5 bg-gradient-to-t from-muted/80 to-transparent"
            />
          </div>
        )}

        {spacious && (
          <div className="flex items-center justify-between gap-3 rounded-xl bg-muted/35 px-3.5 py-2.5">
            <div className="min-w-0">
              <div className="text-xs font-medium text-foreground">Include memory intro</div>
              <p className="text-[11.5px] text-muted-foreground">
                Ask {selectedAgentLabel} to suggest preferences it already knows (no secrets).
              </p>
            </div>
            <Switch
              checked={includeMemoryInAgentPrompt}
              onCheckedChange={setIncludeMemoryInAgentPrompt}
              aria-label="Include memory seed step in agent onboarding prompt"
            />
          </div>
        )}

        {/* Primary CTA + quiet secondary */}
        <div className="flex flex-col gap-2">
          <Button
            type="button"
            size="sm"
            data-testid="onboarding-copy-agent-prompt"
            onClick={() =>
              void copyValue('agent-prompt', agentPrompt, () => {
                void trackWebEvent('cockpit_onboarding_action', {
                  step: 'agent',
                  action: 'copy_prompt',
                  client_type: selectedAgent,
                });
              })
            }
            className={cn(
              'h-9 w-full px-3.5 text-xs font-medium transition-colors',
              promptCopied && 'bg-emerald-600 hover:bg-emerald-600 text-white',
            )}
          >
            {promptCopied ? <Check className="size-3.5" /> : <Copy className="size-3.5" />}
            {promptCopied ? `Copied for ${selectedAgentLabel}` : `Copy prompt for ${selectedAgentLabel}`}
          </Button>

          <div className="flex items-center justify-between gap-2 px-0.5 text-[11.5px] text-muted-foreground">
            {!spacious ? (
              <button
                type="button"
                onClick={() => setShowPromptPreview((v) => !v)}
                className="hover:text-foreground transition-colors cursor-pointer"
              >
                {showPromptPreview ? 'Hide prompt' : 'Preview prompt'}
              </button>
            ) : (
              <button
                type="button"
                onClick={() =>
                  void copyValue('mcp-url', mcpUrl, () => {
                    void trackWebEvent('cockpit_onboarding_action', { step: 'agent', action: 'copy_url' });
                  })
                }
                className="hover:text-foreground transition-colors cursor-pointer"
              >
                {copiedKey === 'mcp-url' ? 'Copied MCP link' : 'Copy MCP link'}
              </button>
            )}
            <button
              type="button"
              data-testid="onboarding-open-agent-setup"
              onClick={() => {
                onChangeMode('pill');
                onOpenConnectAgent({ format: selectedAgent, setupTab: 'setup' });
              }}
              className="inline-flex items-center gap-1 hover:text-foreground transition-colors cursor-pointer"
            >
              <span>All setup options</span>
              <ArrowRight className="size-3" />
            </button>
          </div>
        </div>
      </div>
    );
  }

  function renderToolBody(spacious: boolean) {
    return (
      <div className="flex flex-col gap-3.5">
        <p className="text-[12.5px] leading-relaxed text-muted-foreground">
          Connect your everyday apps once. Agents borrow access without ever seeing your passwords.
        </p>

        <div className={cn('grid gap-1.5', spacious ? 'grid-cols-2 sm:grid-cols-4' : 'grid-cols-2')}>
          {QUICK_TOOLS.map((tool) => {
            const isMore = tool.provider === 'remote_mcp';
            const brand = getConnectorBrand(tool.provider);
            const displayLabel = isMore ? 'More apps' : brand.name;
            const isConnected = !isMore && activeProviders.has(tool.provider);
            return (
              <button
                key={tool.provider}
                type="button"
                data-testid={`onboarding-tool-${tool.provider}`}
                onClick={() => {
                  onChangeMode('pill');
                  onConnectTool(isMore ? undefined : tool.provider);
                  void trackWebEvent('cockpit_onboarding_action', {
                    step: 'tool',
                    action: isMore ? 'browse_all' : 'pick_connector',
                    provider: tool.provider,
                  });
                }}
                className={cn(
                  'relative flex items-center gap-2 rounded-xl border px-2.5 py-2 text-left transition-all cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring',
                  isConnected
                    ? 'border-emerald-500/40 bg-emerald-500/[0.06] text-foreground'
                    : 'border-border/70 bg-background/70 text-foreground hover:border-primary/45 hover:bg-muted/40',
                )}
              >
                <span className="flex size-7 shrink-0 items-center justify-center rounded-lg border border-black/[0.05] dark:border-white/[0.07] bg-white dark:bg-zinc-900">
                  {isMore ? (
                    <Plug className="size-3.5 text-muted-foreground" />
                  ) : (
                    <BrandIcon
                      name={brand.name}
                      domain={brand.domain}
                      simpleIconSlug={brand.simpleIconSlug}
                      iconUrl={brand.iconUrl}
                      fallbackIcon={tool.fallbackIcon}
                      className="size-4"
                    />
                  )}
                </span>
                <span className="min-w-0 flex-1 truncate text-[11.5px] font-medium leading-tight">
                  {displayLabel}
                </span>
                {isConnected && (
                  <Check className="size-3.5 shrink-0 text-emerald-600 dark:text-emerald-400" strokeWidth={2.75} />
                )}
              </button>
            );
          })}
        </div>

        <div className="flex items-center justify-end px-0.5">
          <button
            type="button"
            data-testid="onboarding-browse-apps"
            onClick={() => {
              onChangeMode('pill');
              onConnectTool(undefined);
            }}
            className="inline-flex items-center gap-1 text-[11.5px] font-medium text-muted-foreground hover:text-foreground transition-colors cursor-pointer"
          >
            <span>Browse all 80+ apps</span>
            <ArrowRight className="size-3" />
          </button>
        </div>
      </div>
    );
  }

  function renderProfileMemoryBody(spacious: boolean) {
    const memPromptCopied = copiedKey === `memory-${memoryTab}`;
    return (
      <div className="flex flex-col gap-3.5">
        <p className="text-[12.5px] leading-relaxed text-muted-foreground">
          A <strong className="font-medium text-foreground">Profile</strong> sets what an agent can read or change.{' '}
          <strong className="font-medium text-foreground">Memory</strong> shares your preferences and projects so you never repeat yourself.
        </p>

        {/* Unified two-row quiet card */}
        <div className="overflow-hidden rounded-xl border border-border/80 bg-background/70 divide-y divide-border/70">
          {/* Row 1: Profile */}
          <div className="flex items-start justify-between gap-3 px-3.5 py-3">
            <div className="flex items-start gap-2.5 min-w-0">
              <span
                className={cn(
                  'mt-0.5 flex size-5 shrink-0 items-center justify-center rounded-full',
                  progress.profileDone
                    ? 'bg-emerald-500/15 text-emerald-600 dark:text-emerald-400'
                    : 'bg-primary/10 text-primary',
                )}
              >
                {progress.profileDone ? <Check className="size-3" strokeWidth={2.75} /> : <Shield className="size-3" />}
              </span>
              <div className="min-w-0">
                <div className="text-xs font-semibold text-foreground">
                  {progress.profileDone ? 'Profile ready' : 'Security Profile'}
                </div>
                <p className="mt-0.5 text-[11.5px] leading-snug text-muted-foreground">
                  {progress.profileDone
                    ? `${profilesCount} ${profilesCount === 1 ? 'profile' : 'profiles'} active.`
                    : 'Decide if agents read only or ask before acting.'}
                </p>
              </div>
            </div>

            <div className="flex shrink-0 items-center gap-2">
              {!progress.profileDone && profilesCount > 0 && (
                <button
                  type="button"
                  data-testid="onboarding-use-default-profiles"
                  onClick={() => {
                    onUseDefaultProfiles();
                    void trackWebEvent('cockpit_onboarding_action', { step: 'profile', action: 'keep_defaults' });
                  }}
                  className="text-[11px] font-medium text-muted-foreground hover:text-foreground transition-colors cursor-pointer"
                >
                  Use defaults
                </button>
              )}
              <Button
                type="button"
                size="sm"
                variant={progress.profileDone ? 'outline' : 'default'}
                data-testid="onboarding-create-profile-btn"
                onClick={() => {
                  onChangeMode('pill');
                  onCreateProfile();
                  void trackWebEvent('cockpit_onboarding_action', { step: 'profile', action: 'open_create' });
                }}
                className="h-7 px-2.5 text-[11.5px]"
              >
                <Plus className="size-3" />
                Create
              </Button>
            </div>
          </div>

          {/* Row 2: Memory */}
          <div className="flex flex-col gap-2.5 px-3.5 py-3">
            <div className="flex items-center justify-between gap-2">
              <div className="flex items-center gap-2.5 min-w-0">
                <span
                  className={cn(
                    'flex size-5 shrink-0 items-center justify-center rounded-full',
                    progress.memoryDone
                      ? 'bg-emerald-500/15 text-emerald-600 dark:text-emerald-400'
                      : 'bg-primary/10 text-primary',
                  )}
                >
                  {progress.memoryDone ? (
                    <Check className="size-3" strokeWidth={2.75} />
                  ) : (
                    <Database className="size-3" />
                  )}
                </span>
                <span className="text-xs font-semibold text-foreground truncate">
                  {noteMemoriesCount > 0
                    ? `${noteMemoriesCount} memory ${noteMemoriesCount === 1 ? 'note' : 'notes'} saved`
                    : 'Shared Memory'}
                </span>
              </div>

              <div className="inline-flex rounded-lg bg-muted p-0.5 text-[11px]">
                <button
                  type="button"
                  onClick={() => setMemoryTab('import')}
                  className={cn(
                    'rounded-md px-2 py-0.5 font-medium transition-colors cursor-pointer',
                    memoryTab === 'import'
                      ? 'bg-card text-foreground shadow-2xs'
                      : 'text-muted-foreground hover:text-foreground',
                  )}
                >
                  Import
                </button>
                <button
                  type="button"
                  onClick={() => setMemoryTab('intro')}
                  className={cn(
                    'rounded-md px-2 py-0.5 font-medium transition-colors cursor-pointer',
                    memoryTab === 'intro'
                      ? 'bg-card text-foreground shadow-2xs'
                      : 'text-muted-foreground hover:text-foreground',
                  )}
                >
                  Let agent know
                </button>
              </div>
            </div>

            <p className="text-[11.5px] leading-snug text-muted-foreground">
              {memoryTab === 'import'
                ? 'Bring notes over from ChatGPT, Claude, or Cursor in one paste.'
                : 'Teach your agent to check Glassgate first and ask 3 quick questions about you.'}
            </p>

            {spacious && (
              <div className="relative overflow-hidden rounded-lg border border-border/70 bg-muted/30">
                <pre className="max-h-32 overflow-y-auto whitespace-pre-wrap px-2.5 py-2 pb-4 font-mono text-[11px] leading-relaxed text-foreground/90">
                  {activeMemoryPrompt}
                </pre>
                <div
                  aria-hidden="true"
                  className="pointer-events-none absolute inset-x-0 bottom-0 h-4 bg-gradient-to-t from-muted/90 to-transparent"
                />
              </div>
            )}

            <div className="flex flex-wrap items-center gap-2 pt-0.5">
              <Button
                type="button"
                size="sm"
                data-testid="onboarding-copy-memory-prompt"
                onClick={() =>
                  void copyValue(`memory-${memoryTab}`, activeMemoryPrompt, () => {
                    onCopiedMemoryPrompt();
                    void trackWebEvent('cockpit_onboarding_action', {
                      step: 'memory',
                      action: memoryTab === 'import' ? 'copy_import_prompt' : 'copy_intro_prompt',
                    });
                  })
                }
                className={cn(
                  'h-7 flex-1 px-2.5 text-[11.5px] transition-colors',
                  memPromptCopied && 'bg-emerald-600 hover:bg-emerald-600 text-white',
                )}
              >
                {memPromptCopied ? <Check className="size-3" /> : <Copy className="size-3" />}
                {memPromptCopied
                  ? 'Copied prompt'
                  : memoryTab === 'import'
                    ? 'Copy import prompt'
                    : 'Copy intro prompt'}
              </Button>
              {memoryTab === 'import' ? (
                <Button
                  type="button"
                  variant="outline"
                  size="sm"
                  data-testid="onboarding-open-paste-extract"
                  onClick={() => {
                    onChangeMode('pill');
                    onOpenMemoryExtract();
                    void trackWebEvent('cockpit_onboarding_action', { step: 'memory', action: 'open_extract' });
                  }}
                  className="h-7 px-2.5 text-[11.5px] bg-background"
                >
                  <Wand2 className="size-3" />
                  Paste &amp; extract
                </Button>
              ) : (
                <Button
                  type="button"
                  variant="outline"
                  size="sm"
                  onClick={() => {
                    onChangeMode('pill');
                    onOpenMemory();
                  }}
                  className="h-7 px-2.5 text-[11.5px] bg-background"
                >
                  Open Memory
                </Button>
              )}
            </div>
          </div>
        </div>
      </div>
    );
  }

  function renderStepBody(stepId: OnboardingStepId, spacious: boolean) {
    if (stepId === 'agent') return renderAgentBody(spacious);
    if (stepId === 'tool') return renderToolBody(spacious);
    return renderProfileMemoryBody(spacious);
  }

  // Minimized floating bottom-right pill
  if (mode === 'pill') {
    return (
      <button
        type="button"
        data-testid="onboarding-pill"
        onClick={() => onChangeMode('dock')}
        aria-label={`Open Quick Start guide (${progress.completedCount} of ${progress.totalSteps} complete)`}
        className="gg-dock-enter fixed bottom-4 right-4 sm:bottom-5 sm:right-5 z-40 inline-flex items-center gap-2.5 rounded-full border border-border/80 bg-card/92 pl-2 pr-3.5 py-1.5 text-xs font-medium text-foreground shadow-[0_12px_32px_-10px_rgba(0,0,0,0.16)] dark:shadow-[0_16px_40px_-8px_rgba(0,0,0,0.65)] backdrop-blur-xl transition-all hover:border-primary/45 hover:bg-card cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
      >
        <QuickStartProgressRing completed={progress.completedCount} total={progress.totalSteps} size={22} strokeWidth={2.5} />
        <span className="font-semibold tracking-tight">Quick Start</span>
        <span className="rounded-full bg-muted/80 px-1.5 py-0.5 text-[10.5px] font-medium tabular-nums text-muted-foreground">
          {progress.allDone ? 'Done' : `${progress.completedCount}/${progress.totalSteps}`}
        </span>
        <ChevronUp className="size-3.5 text-muted-foreground" />
      </button>
    );
  }

  // Expanded spacious centered modal
  if (mode === 'modal') {
    const activeMeta = steps.find((s) => s.id === activeStep) ?? steps[0]!;
    return (
      <Dialog
        open
        onOpenChange={(open) => {
          if (!open) onChangeMode('pill');
        }}
        className="max-w-3xl max-h-[90dvh] flex flex-col p-0 overflow-hidden rounded-2xl"
      >
        {/* Header */}
        <div className="relative border-b border-border/70 px-6 py-4 pr-14 shrink-0">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="flex items-center gap-3 min-w-0">
              <QuickStartProgressRing completed={progress.completedCount} total={progress.totalSteps} size={32} strokeWidth={2.75} />
              <DialogHeader className="pb-0 gap-0.5">
                <DialogTitle className="text-[16.5px] font-semibold tracking-tight">Quick Start</DialogTitle>
                <DialogDescription className="text-xs text-muted-foreground">
                  {progress.allDone
                    ? 'Everything is connected — your AI setup is ready.'
                    : 'Three quick steps to connect your bots, tools, and memory.'}
                </DialogDescription>
              </DialogHeader>
            </div>
            <Button
              type="button"
              variant="outline"
              size="sm"
              onClick={() => onChangeMode('dock')}
              className="mr-1 h-8 px-2.5 text-xs shrink-0"
            >
              <Minimize2 className="size-3.5" />
              Dock to bottom
            </Button>
          </div>
          <div className="mt-3.5 h-[2px] w-full overflow-hidden rounded-full bg-muted">
            <div
              className={cn(
                'h-full rounded-full transition-[width] duration-500 ease-out motion-reduce:transition-none',
                progress.allDone ? 'bg-emerald-500' : 'bg-primary',
              )}
              style={{ width: `${progressPct}%` }}
            />
          </div>
        </div>

        {/* Two-column body */}
        <div className="grid flex-1 min-h-0 grid-cols-1 md:grid-cols-[232px_1fr] divide-y md:divide-y-0 md:divide-x divide-border/70 overflow-y-auto">
          {/* Stepper rail */}
          <div className="flex flex-col justify-between gap-4 bg-muted/15 p-4">
            <div className="flex flex-col gap-1" role="tablist" aria-label="Quick Start steps">
              {steps.map((step) => {
                const isSelected = activeStep === step.id;
                return (
                  <button
                    key={step.id}
                    type="button"
                    role="tab"
                    aria-selected={isSelected}
                    onClick={() => setActiveStep(step.id)}
                    className={cn(
                      'flex items-center gap-2.5 rounded-xl border px-3 py-2.5 text-left transition-all cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring',
                      isSelected
                        ? 'border-primary/35 bg-card shadow-2xs'
                        : 'border-transparent hover:bg-muted/50',
                    )}
                  >
                    <span
                      className={cn(
                        'flex size-5 shrink-0 items-center justify-center rounded-full text-[11px] font-semibold',
                        step.done
                          ? 'bg-emerald-500/15 text-emerald-600 dark:text-emerald-400'
                          : isSelected
                            ? 'bg-primary text-primary-foreground'
                            : 'bg-muted text-muted-foreground',
                      )}
                    >
                      {step.done ? <Check className="size-3" strokeWidth={2.75} /> : step.num}
                    </span>
                    <span className="min-w-0 flex-1">
                      <span
                        className={cn(
                          'block text-[12.5px] font-medium leading-snug truncate',
                          step.done && !isSelected ? 'text-muted-foreground' : 'text-foreground',
                        )}
                      >
                        {step.shortTitle}
                      </span>
                      {step.statusTag && (
                        <span
                          className={cn(
                            'mt-0.5 inline-block text-[10.5px] font-medium',
                            step.done ? 'text-emerald-600 dark:text-emerald-400' : 'text-muted-foreground',
                          )}
                        >
                          {step.statusTag}
                        </span>
                      )}
                    </span>
                  </button>
                );
              })}
            </div>

            {progress.allDone && (
              <div className="rounded-xl border border-emerald-500/25 bg-emerald-500/[0.06] p-3 flex flex-col gap-2">
                <div className="flex items-center gap-1.5 text-xs font-semibold text-emerald-700 dark:text-emerald-300">
                  <CheckCircle2 className="size-4 shrink-0" />
                  All set!
                </div>
                <p className="text-[11px] leading-snug text-muted-foreground">
                  Reopen anytime from ⌘K.
                </p>
                <Button
                  type="button"
                  size="sm"
                  onClick={() => onChangeMode('hidden')}
                  className="h-7 w-full text-xs"
                >
                  Finish
                </Button>
              </div>
            )}
          </div>

          {/* Focused step detail */}
          <div className="flex flex-col gap-4 p-6 overflow-y-auto">
            <div className="flex items-center justify-between gap-3">
              <div className="flex items-center gap-2 text-[11px] font-medium uppercase tracking-wider text-primary">
                {activeMeta.icon}
                <span>Step {activeMeta.num} of 3</span>
              </div>
              {activeMeta.done && (
                <span className="inline-flex shrink-0 items-center gap-1 rounded-full bg-emerald-500/12 px-2.5 py-0.5 text-[11px] font-medium text-emerald-700 dark:text-emerald-300">
                  <Check className="size-3" strokeWidth={2.75} />
                  Complete
                </span>
              )}
            </div>
            <h3 className="-mt-2 text-[16px] font-semibold tracking-tight text-foreground">
              {activeMeta.title}
            </h3>

            {renderStepBody(activeMeta.id, true)}
          </div>
        </div>

        {/* Quiet GitHub Star Footer */}
        <div className="flex items-center justify-center border-t border-border/70 bg-muted/15 px-6 py-2.5 shrink-0">
          <a
            href="https://github.com/glassgatehq/glassgate"
            target="_blank"
            rel="noopener noreferrer"
            data-testid="onboarding-github-star"
            className="inline-flex items-center gap-1.5 text-[11.5px] text-muted-foreground hover:text-foreground transition-colors"
          >
            <Star className="size-3.5 text-amber-500" />
            <span>Enjoy Glassgate?</span>
            <span className="font-medium text-foreground underline decoration-border underline-offset-2">
              Star us on GitHub
            </span>
          </a>
        </div>
      </Dialog>
    );
  }

  // Default: Floating bottom-right docked window (single calm unified surface)
  return (
    <aside
      aria-label="Quick Start onboarding guide"
      data-testid="onboarding-dock"
      className="gg-dock-enter fixed bottom-4 right-4 left-4 sm:left-auto sm:bottom-5 sm:right-5 sm:w-[392px] z-40 flex flex-col overflow-hidden rounded-[20px] border border-border/80 bg-card/95 text-card-foreground shadow-[0_24px_56px_-16px_rgba(0,0,0,0.18),0_4px_16px_-4px_rgba(0,0,0,0.06)] dark:shadow-[0_28px_64px_-12px_rgba(0,0,0,0.75)] backdrop-blur-xl"
    >
      {/* Determinate progress hairline */}
      <div className="h-[2px] w-full bg-muted/60">
        <div
          className={cn(
            'h-full transition-[width] duration-500 ease-out motion-reduce:transition-none',
            progress.allDone ? 'bg-emerald-500' : 'bg-gradient-to-r from-primary to-violet-400',
          )}
          style={{ width: `${progressPct}%` }}
        />
      </div>

      {/* Header */}
      <div className="flex items-center justify-between gap-2 border-b border-border/60 px-4 py-3">
        <div className="flex items-center gap-2.5 min-w-0">
          <QuickStartProgressRing completed={progress.completedCount} total={progress.totalSteps} size={26} strokeWidth={2.5} />
          <div className="min-w-0">
            <h2 className="text-[13.5px] font-semibold tracking-tight text-foreground truncate">
              Quick Start
            </h2>
            <p className="text-[11px] text-muted-foreground truncate">{headerSubtitle}</p>
          </div>
        </div>

        <div className="flex items-center gap-0.5 shrink-0">
          <button
            type="button"
            data-testid="onboarding-expand-modal"
            onClick={() => onChangeMode('modal')}
            aria-label="Expand Quick Start to modal"
            title="Expand"
            className="flex size-7 items-center justify-center rounded-lg text-muted-foreground hover:bg-muted/70 hover:text-foreground transition-colors cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
          >
            <Maximize2 className="size-3.5" />
          </button>
          <button
            type="button"
            data-testid="onboarding-minimize-btn"
            onClick={() => onChangeMode('pill')}
            aria-label="Minimize Quick Start"
            title="Minimize"
            className="flex size-7 items-center justify-center rounded-lg text-muted-foreground hover:bg-muted/70 hover:text-foreground transition-colors cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
          >
            <ChevronDown className="size-4" />
          </button>
          <button
            type="button"
            data-testid="onboarding-dismiss-btn"
            onClick={() => onChangeMode('hidden')}
            aria-label="Hide Quick Start"
            title="Hide (reopen from sidebar or ⌘K)"
            className="flex size-7 items-center justify-center rounded-lg text-muted-foreground hover:bg-muted/70 hover:text-foreground transition-colors cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
          >
            <X className="size-3.5" />
          </button>
        </div>
      </div>

      {/* Unified hairline accordion inside the dock */}
      <div className="max-h-[calc(100dvh-140px)] overflow-y-auto divide-y divide-border/60">
        {progress.allDone && (
          <div className="bg-emerald-500/[0.06] px-4 py-3 flex items-center justify-between gap-3">
            <div className="min-w-0">
              <div className="flex items-center gap-1.5 text-xs font-semibold text-emerald-700 dark:text-emerald-300">
                <CheckCircle2 className="size-3.5 shrink-0" />
                You&apos;re all set
              </div>
              <p className="mt-0.5 text-[11px] text-muted-foreground">
                {activeAgentsCount} {activeAgentsCount === 1 ? 'agent' : 'agents'} · {activeConnections.length}{' '}
                {activeConnections.length === 1 ? 'app' : 'apps'} · {profilesCount} profiles
              </p>
            </div>
            <Button
              type="button"
              size="sm"
              onClick={() => onChangeMode('hidden')}
              className="h-7 shrink-0 px-3 text-xs"
            >
              Done
            </Button>
          </div>
        )}

        {steps.map((step) => {
          const isOpen = activeStep === step.id;
          return (
            <div key={step.id} data-testid={`onboarding-step-${step.id}`}>
              <button
                type="button"
                aria-expanded={isOpen}
                onClick={() => setActiveStep(step.id)}
                className={cn(
                  'flex w-full items-center gap-2.5 px-4 py-3 text-left transition-colors cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring focus-visible:ring-inset',
                  isOpen ? 'bg-muted/20' : 'hover:bg-muted/25',
                )}
              >
                <span
                  className={cn(
                    'flex size-5 shrink-0 items-center justify-center rounded-full text-[11px] font-semibold transition-colors',
                    step.done
                      ? 'bg-emerald-500/15 text-emerald-600 dark:text-emerald-400'
                      : isOpen
                        ? 'bg-primary text-primary-foreground'
                        : 'bg-muted text-muted-foreground',
                  )}
                >
                  {step.done ? <Check className="size-3" strokeWidth={2.75} /> : step.num}
                </span>

                <span className="min-w-0 flex-1">
                  <span
                    className={cn(
                      'block text-[13px] font-medium leading-snug truncate',
                      step.done && !isOpen ? 'text-muted-foreground line-through decoration-border' : 'text-foreground',
                    )}
                  >
                    {step.title}
                  </span>
                </span>

                {step.statusTag && (
                  <span
                    className={cn(
                      'shrink-0 text-[11px] font-medium',
                      step.done ? 'text-emerald-600 dark:text-emerald-400' : 'text-muted-foreground',
                    )}
                  >
                    {step.statusTag}
                  </span>
                )}

                <ChevronDown
                  className={cn(
                    'size-3.5 shrink-0 text-muted-foreground transition-transform duration-200',
                    isOpen && 'rotate-180 text-foreground',
                  )}
                />
              </button>

              {isOpen && (
                <div className="px-4 pb-4 pt-1">
                  {renderStepBody(step.id, false)}
                </div>
              )}
            </div>
          );
        })}
      </div>

      {/* Quiet GitHub Star Footer */}
      <div className="border-t border-border/60 bg-muted/15 px-4 py-2.5 text-center">
        <a
          href="https://github.com/glassgatehq/glassgate"
          target="_blank"
          rel="noopener noreferrer"
          data-testid="onboarding-github-star"
          className="inline-flex items-center gap-1.5 text-[11.5px] text-muted-foreground hover:text-foreground transition-colors"
        >
          <Star className="size-3.5 text-amber-500" />
          <span>Enjoy Glassgate?</span>
          <span className="font-medium text-foreground underline decoration-border underline-offset-2">
            Star us on GitHub
          </span>
        </a>
      </div>
    </aside>
  );
}
