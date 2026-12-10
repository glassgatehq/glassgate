'use client';

import React, { useEffect, useMemo, useRef, useState } from 'react';
import { Check, ChevronDown, ChevronRight, Copy, ExternalLink, MessageSquareText, Terminal } from 'lucide-react';
import { cn } from '@/lib/utils';
import { getMcpUrl, initRuntimeApiBase } from '../lib/api';
import { NO_ACCESS_MEMORY_ROUTING } from '../lib/grants';
import { buildAgentOnboardingPrompt } from '../lib/onboarding-prompts';
import { trackWebEvent } from '../lib/telemetry';
import type { MemoryRoutingRule, PermissionProfileItem } from './types';
import { AgentLogo } from './ui/AgentLogo';
import { Button } from './ui/button';
import { Dialog, DialogDescription, DialogHeader, DialogTitle } from './ui/dialog';
import { Input } from './ui/input';
import { Label } from './ui/label';
import { CopyButton, TabsList, TabsTrigger } from './ui/primitives-extra';
import { Select } from './ui/select';
import { Switch } from './ui/switch';

export type ClientFormat =
  | 'chatgpt'
  | 'claude'
  | 'grok'
  | 'muse'
  | 'gemini'
  | 'codex'
  | 'cursor'
  | 'opencode'
  | 'vscode'
  | 'jetbrains'
  | 'openclaw'
  | 'curl';

const FEATURED_APPS: Array<{ id: ClientFormat; name: string }> = [
  { id: 'chatgpt', name: 'ChatGPT' },
  { id: 'claude', name: 'Claude' },
  { id: 'grok', name: 'Grok' },
  { id: 'muse', name: 'Muse (Meta)' },
  { id: 'gemini', name: 'Gemini' },
  { id: 'codex', name: 'Codex' },
  { id: 'cursor', name: 'Grok (Cursor)' },
  { id: 'opencode', name: 'OpenCode' },
  { id: 'vscode', name: 'VS Code' },
  { id: 'jetbrains', name: 'JetBrains' },
  { id: 'openclaw', name: 'OpenClaw' },
  { id: 'curl', name: 'Other / CLI' },
];

function encodeBase64(str: string): string {
  if (typeof window !== 'undefined' && typeof window.btoa === 'function') {
    return window.btoa(unescape(encodeURIComponent(str)));
  }
  return '';
}

function defaultFormatFromName(name: string): ClientFormat {
  const lower = name.toLowerCase();
  if (lower.includes('chatgpt')) return 'chatgpt';
  if (lower.includes('cursor')) return 'cursor';
  if (lower.includes('opencode')) return 'opencode';
  if (lower.includes('vs code') || lower.includes('vscode')) return 'vscode';
  if (lower.includes('codex')) return 'codex';
  if (lower.includes('gemini')) return 'gemini';
  if (lower.includes('jetbrains')) return 'jetbrains';
  if (lower.includes('muse')) return 'muse';
  if (lower.includes('openclaw')) return 'openclaw';
  if (lower.includes('grok')) return 'grok';
  if (lower.includes('curl') || lower.includes('cli')) return 'curl';
  return 'claude';
}

function normalizeFormat(fmt?: string, fallbackName?: string): ClientFormat {
  if (fmt === 'cli' || fmt === 'custom') return 'curl';
  if (
    fmt === 'claude' ||
    fmt === 'chatgpt' ||
    fmt === 'cursor' ||
    fmt === 'gemini' ||
    fmt === 'vscode' ||
    fmt === 'opencode' ||
    fmt === 'codex' ||
    fmt === 'jetbrains' ||
    fmt === 'grok' ||
    fmt === 'muse' ||
    fmt === 'openclaw' ||
    fmt === 'curl'
  ) {
    return fmt;
  }
  return defaultFormatFromName(fallbackName ?? '');
}

export function ClientSnippetModal({
  open,
  onClose,
  agentName,
  bearerToken,
  workspaceId,
  initialAuthMode,
  initialFormat,
  initialSetupTab,
  profiles = [],
  onCreateToken,
}: {
  open: boolean;
  onClose: () => void;
  agentName: string;
  bearerToken?: string;
  workspaceId?: string;
  initialAuthMode?: 'oauth' | 'bearer';
  initialFormat?: ClientFormat | 'cli' | 'custom';
  initialSetupTab?: 'setup' | 'prompt';
  profiles?: PermissionProfileItem[];
  onCreateToken?: (input: {
    name: string;
    clientType: 'claude' | 'gemini' | 'grok' | 'muse' | 'openclaw' | 'cursor' | 'jetbrains' | 'opencode' | 'chatgpt' | 'codex' | 'vscode' | 'cli';
    preset: 'read-only' | 'balanced' | 'custom';
    profileId?: string;
    allowedScopes?: string[];
    memoryRouting?: MemoryRoutingRule | null;
    allowAccessRequests?: boolean;
    workspaceId?: string;
    scopeMode: 'universal' | 'pinned';
  }) => Promise<{ accessToken: string; name: string }>;
}) {
  const [format, setFormat] = useState<ClientFormat>(() => normalizeFormat(initialFormat, agentName));
  const [authMode, setAuthMode] = useState<'oauth' | 'bearer'>(
    initialAuthMode ?? (bearerToken ? 'bearer' : 'oauth'),
  );
  const [setupTab, setSetupTab] = useState<'setup' | 'prompt'>(initialSetupTab ?? 'setup');
  const [includeMemoryInPrompt, setIncludeMemoryInPrompt] = useState(false);
  const [copiedUrl, setCopiedUrl] = useState(false);
  const [copiedPrompt, setCopiedPrompt] = useState(false);
  const [showAdvancedConfig, setShowAdvancedConfig] = useState(false);

  const [issuedToken, setIssuedToken] = useState<string | undefined>(bearerToken);
  const [tokenName, setTokenName] = useState('');
  const [tokenProfileChoice, setTokenProfileChoice] = useState<string>('balanced');
  const [creatingToken, setCreatingToken] = useState(false);
  const [tokenError, setTokenError] = useState<string | null>(null);
  const wasOpenRef = useRef(false);

  const [mcpUrl, setMcpUrl] = useState<string>(() => getMcpUrl());

  useEffect(() => {
    const justOpened = open && !wasOpenRef.current;
    wasOpenRef.current = open;
    if (!justOpened) return;
    setMcpUrl(getMcpUrl());
    void initRuntimeApiBase().then(() => setMcpUrl(getMcpUrl()));
    setAuthMode(initialAuthMode ?? (bearerToken ? 'bearer' : 'oauth'));
    setFormat(normalizeFormat(initialFormat, agentName));
    setSetupTab(initialSetupTab ?? 'setup');
    setIncludeMemoryInPrompt(false);
    setIssuedToken(bearerToken);
    setTokenName('');
    setTokenError(null);
    setShowAdvancedConfig(false);
    setCopiedUrl(false);
    setCopiedPrompt(false);
    if (profiles.length > 0) {
      const def = profiles.find((p) => p.base_preset === 'balanced') ?? profiles[0];
      if (def) setTokenProfileChoice(`profile:${def.id}`);
    } else {
      setTokenProfileChoice('balanced');
    }
  }, [open, bearerToken, initialAuthMode, initialFormat, initialSetupTab, agentName, profiles]);

  const activeToken = issuedToken ?? bearerToken;
  const tokenPlaceholder = activeToken ?? '<YOUR_API_TOKEN>';

  const mcpServerEntry =
    authMode === 'oauth'
      ? { url: mcpUrl }
      : { url: mcpUrl, headers: { Authorization: `Bearer ${tokenPlaceholder}` } };

  const cursorDeepLink = `cursor://anysphere.cursor-deeplink/mcp/install?name=glassgate&config=${encodeURIComponent(
    encodeBase64(JSON.stringify(mcpServerEntry)),
  )}`;

  const vscodeDeepLink = `vscode:mcp/install?${encodeURIComponent(
    JSON.stringify({
      name: 'glassgate',
      type: 'http',
      ...mcpServerEntry,
    }),
  )}`;

  type AppGuide = {
    label: string;
    subtitle: string;
    mode: 'deep_link' | 'link_steps' | 'code_direct';
    deepLink?: { label: string; href: string };
    steps?: string[];
    codeLabel: string;
    codeHint: string;
    code: string;
    toggleLabel?: string;
  };

  const guides: Record<ClientFormat, AppGuide> = {
    claude: {
      label: 'Claude',
      subtitle: 'Claude Desktop, claude.ai, or Claude Code',
      mode: authMode === 'oauth' ? 'link_steps' : 'code_direct',
      steps: [
        'Copy the Glassgate link above.',
        'In Claude, open Settings → Connectors → Add custom connector.',
        'Paste the link and sign in with your browser to pick a Security Profile.',
      ],
      toggleLabel: 'Using Claude Code in terminal?',
      codeLabel: authMode === 'oauth' ? 'Claude Code command' : 'Claude config',
      codeHint:
        authMode === 'oauth' ? 'Run in Terminal' : 'claude_desktop_config.json',
      code:
        authMode === 'oauth'
          ? `claude mcp add --transport http glassgate ${mcpUrl}`
          : JSON.stringify({ mcpServers: { glassgate: mcpServerEntry } }, null, 2),
    },
    chatgpt: {
      label: 'ChatGPT',
      subtitle: 'ChatGPT Desktop or chatgpt.com',
      mode: authMode === 'oauth' ? 'link_steps' : 'code_direct',
      steps: [
        'Copy the Glassgate link above.',
        'In ChatGPT, open Settings → Apps & Connectors → Create.',
        'Paste the link, select OAuth, and sign in to choose a Security Profile.',
      ],
      codeLabel: 'Connection details',
      codeHint: 'ChatGPT connector fields',
      code:
        authMode === 'oauth'
          ? `URL: ${mcpUrl}\nAuthentication: OAuth`
          : `URL: ${mcpUrl}\nAuthorization header: Bearer ${tokenPlaceholder}`,
    },
    cursor: {
      label: 'Grok (Cursor)',
      subtitle: 'One-click setup for Grok (Cursor)',
      mode: 'deep_link',
      deepLink: {
        label: 'Open in Grok',
        href: cursorDeepLink,
      },
      steps: [
        authMode === 'oauth'
          ? 'Click Open in Grok to add Glassgate, then sign in once in your browser to choose a Security Profile.'
          : 'Click Open in Grok to install with your new token.',
      ],
      toggleLabel: 'Or add manually',
      codeLabel: 'Manual config',
      codeHint: '~/.cursor/mcp.json',
      code: JSON.stringify({ mcpServers: { glassgate: mcpServerEntry } }, null, 2),
    },
    gemini: {
      label: 'Gemini',
      subtitle: 'Gemini CLI',
      mode: 'code_direct',
      steps: [
        authMode === 'oauth'
          ? 'Add this entry to your Gemini settings file, then restart Gemini to sign in.'
          : 'Add this entry to your Gemini settings file and restart Gemini.',
      ],
      codeLabel: 'Settings file',
      codeHint: '~/.gemini/settings.json',
      code: JSON.stringify(
        {
          mcpServers: {
            glassgate:
              authMode === 'oauth'
                ? { httpUrl: mcpUrl }
                : { httpUrl: mcpUrl, headers: { Authorization: `Bearer ${tokenPlaceholder}` } },
          },
        },
        null,
        2,
      ),
    },
    vscode: {
      label: 'VS Code',
      subtitle: 'One-click setup for Visual Studio Code',
      mode: 'deep_link',
      deepLink: {
        label: 'Install in VS Code',
        href: vscodeDeepLink,
      },
      steps: [
        authMode === 'oauth'
          ? 'Click Install in VS Code, then sign in once in your browser to choose a Security Profile.'
          : 'Click Install in VS Code to add Glassgate with your new token.',
      ],
      toggleLabel: 'Or add manually',
      codeLabel: 'Manual config',
      codeHint: '.vscode/mcp.json',
      code: JSON.stringify(
        { servers: { glassgate: { type: 'http', ...mcpServerEntry } } },
        null,
        2,
      ),
    },
    opencode: {
      label: 'OpenCode',
      subtitle: 'OpenCode CLI & Desktop',
      mode: 'code_direct',
      steps: [
        authMode === 'oauth'
          ? 'Add this to your OpenCode config file, then restart OpenCode to sign in.'
          : 'Add this to your OpenCode config file and restart OpenCode.',
      ],
      codeLabel: 'Config file',
      codeHint: '~/.config/opencode/opencode.json',
      code: JSON.stringify(
        {
          $schema: 'https://opencode.ai/config.json',
          mcp: {
            glassgate: {
              type: 'remote',
              ...mcpServerEntry,
            },
          },
        },
        null,
        2,
      ),
    },
    codex: {
      label: 'Codex',
      subtitle: 'OpenAI Codex CLI',
      mode: 'code_direct',
      steps: [
        authMode === 'oauth'
          ? 'Run these two commands in Terminal, then approve in your browser.'
          : 'Add this to your Codex config and export your token in your shell.',
      ],
      codeLabel: authMode === 'oauth' ? 'Terminal commands' : 'Codex config',
      codeHint: authMode === 'oauth' ? 'Run in Terminal' : '~/.codex/config.toml',
      code:
        authMode === 'oauth'
          ? `codex mcp add glassgate --url ${mcpUrl}\ncodex mcp login glassgate`
          : `[mcp_servers.glassgate]\nurl = "${mcpUrl}"\nbearer_token_env_var = "GLASSGATE_AGENT_TOKEN"\n\n# export GLASSGATE_AGENT_TOKEN="${tokenPlaceholder}"`,
    },
    jetbrains: {
      label: 'JetBrains',
      subtitle: 'JetBrains IDEs & AI Assistant',
      mode: authMode === 'oauth' ? 'link_steps' : 'code_direct',
      steps: [
        'Copy the Glassgate link above.',
        'Open Settings → Tools → AI Assistant → Model Context Protocol (MCP).',
        'Add an HTTP server with this link and sign in to choose a Security Profile.',
      ],
      toggleLabel: 'Show JSON config',
      codeLabel: 'JSON config',
      codeHint: 'JetBrains MCP configuration',
      code: JSON.stringify(
        { mcpServers: { glassgate: { type: 'http', ...mcpServerEntry } } },
        null,
        2,
      ),
    },
    grok: {
      label: 'Grok',
      subtitle: 'Grok connector',
      mode: authMode === 'oauth' ? 'link_steps' : 'code_direct',
      steps: [
        'Copy the Glassgate link above.',
        'Open Grok connector settings and paste the link.',
        'Sign in with your browser to choose which apps and memory Grok can reach.',
      ],
      toggleLabel: 'Show JSON config',
      codeLabel: 'JSON config',
      codeHint: 'Remote connector config',
      code: JSON.stringify(
        {
          mcp: {
            servers: {
              glassgate: {
                transport: 'streamable-http',
                ...mcpServerEntry,
              },
            },
          },
        },
        null,
        2,
      ),
    },
    muse: {
      label: 'Muse (Meta)',
      subtitle: 'Meta personal AI agent',
      mode: authMode === 'oauth' ? 'link_steps' : 'code_direct',
      steps: [
        'Copy the Glassgate link above — or use Prompt to Onboard.',
        'Add Glassgate as a custom MCP connector in Muse.',
        'Sign in once in your browser to choose a Security Profile.',
      ],
      toggleLabel: 'Show JSON config',
      codeLabel: 'JSON config',
      codeHint: 'Muse MCP connector config',
      code: JSON.stringify(
        {
          mcp: {
            servers: {
              glassgate: {
                transport: 'streamable-http',
                ...mcpServerEntry,
              },
            },
          },
        },
        null,
        2,
      ),
    },
    openclaw: {
      label: 'OpenClaw',
      subtitle: 'OpenClaw agent',
      mode: authMode === 'oauth' ? 'link_steps' : 'code_direct',
      steps: [
        'Copy the Glassgate link above or use the config snippet below.',
        'Add Glassgate as an HTTP connector in OpenClaw.',
        'Approve once in your browser to assign a Security Profile.',
      ],
      toggleLabel: 'Show JSON config',
      codeLabel: 'JSON config',
      codeHint: 'OpenClaw connector config',
      code: JSON.stringify(
        {
          mcp: {
            servers: {
              glassgate: {
                transport: 'streamable-http',
                ...mcpServerEntry,
              },
            },
          },
        },
        null,
        2,
      ),
    },
    curl: {
      label: 'Other / CLI',
      subtitle: 'Any MCP-compatible app or script',
      mode: authMode === 'oauth' ? 'link_steps' : 'code_direct',
      steps: [
        'Copy the Glassgate link above.',
        'Paste it into any AI app that accepts a remote MCP link.',
        'Sign in with your browser when prompted to choose a Security Profile.',
      ],
      toggleLabel: 'Show cURL example',
      codeLabel: 'cURL request',
      codeHint: 'Terminal / script',
      code: `curl -sS -X POST "${mcpUrl}" \\\n  -H "Authorization: Bearer ${tokenPlaceholder}" \\\n  -H "Content-Type: application/json" \\\n  -H "Accept: application/json, text/event-stream" \\\n  -d '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"${agentName}","version":"0.1.0"}}}'`,
    },
  };

  const active = guides[format];
  const onboardingPrompt = useMemo(
    () =>
      buildAgentOnboardingPrompt({
        client: format,
        mcpUrl,
        authMode,
        includeMemoryIntro: includeMemoryInPrompt,
      }),
    [format, mcpUrl, authMode, includeMemoryInPrompt],
  );

  const dialogTitle =
    agentName === 'your AI agent'
      ? 'Connect an Agent'
      : agentName.startsWith('Skill:')
        ? `Share ${agentName}`
        : `Connect ${agentName}`;

  async function handleCopyUrl() {
    try {
      await navigator.clipboard.writeText(mcpUrl);
      setCopiedUrl(true);
      setTimeout(() => setCopiedUrl(false), 1600);
      void trackWebEvent('cockpit_client_snippet_copied', { client_type: format, setup_mode: 'url' });
    } catch {
      // ignore
    }
  }

  async function handleCopyPrompt() {
    try {
      await navigator.clipboard.writeText(onboardingPrompt);
      setCopiedPrompt(true);
      setTimeout(() => setCopiedPrompt(false), 1800);
      void trackWebEvent('cockpit_client_snippet_copied', { client_type: format, setup_mode: 'prompt' });
    } catch {
      // ignore
    }
  }

  function selectFormat(next: ClientFormat) {
    setFormat(next);
    setShowAdvancedConfig(false);
    setCopiedPrompt(false);
  }

  return (
    <Dialog
      open={open}
      onOpenChange={(v) => {
        if (!v) onClose();
      }}
      className="max-w-2xl max-h-[90dvh] flex flex-col p-0 overflow-hidden rounded-2xl"
    >
      {/* Header */}
      <div className="border-b border-border/80 px-5 py-4 pr-12 sm:px-6 shrink-0 flex flex-col gap-3.5">
        <DialogHeader className="pb-0">
          <DialogTitle className="text-[18px] font-semibold tracking-tight">{dialogTitle}</DialogTitle>
          <DialogDescription className="text-[13px] text-zinc-600 dark:text-zinc-400">
            {authMode === 'oauth'
              ? 'Choose your AI app to connect it safely to your tools and memory.'
              : 'Create an API token and copy the setup for your script or tool.'}
          </DialogDescription>
        </DialogHeader>

        {/* Connection method segmented control (text-only per Apple HIG) */}
        <div className="flex flex-wrap items-center justify-between gap-2.5">
          <TabsList className="flex w-full sm:w-[280px]">
            <TabsTrigger active={authMode === 'oauth'} onClick={() => setAuthMode('oauth')} className="flex-1 py-1.5">
              Browser Sign-In
            </TabsTrigger>
            <TabsTrigger active={authMode === 'bearer'} onClick={() => setAuthMode('bearer')} className="flex-1 py-1.5">
              API Token
            </TabsTrigger>
          </TabsList>
          <span className="text-xs text-zinc-600 dark:text-zinc-400">
            {authMode === 'oauth' ? 'Recommended — no keys to copy' : 'For scripts, CI, and headless CLI'}
          </span>
        </div>
      </div>

      {/* Scrollable body */}
      <div className="flex-1 overflow-y-auto px-5 py-5 sm:px-6 flex flex-col gap-5">
        {/* API Token Form / Reveal (shown right up front when API Token mode is chosen) */}
        {authMode === 'bearer' && (
          activeToken ? (
            <div className="rounded-xl border border-emerald-500/35 bg-emerald-500/[0.06] p-4 flex flex-col gap-2.5">
              <div className="flex items-center justify-between gap-2">
                <span className="inline-flex items-center gap-1.5 text-[13px] font-semibold text-foreground">
                  <Check className="size-4 text-emerald-600 dark:text-emerald-400" />
                  Bearer Token ready (shown once)
                </span>
                <CopyButton value={activeToken} label="Copy token" />
              </div>
              <code className="break-all rounded-lg border border-border bg-background px-3 py-2 font-mono text-xs text-foreground">
                {activeToken}
              </code>
              <span className="text-xs text-zinc-600 dark:text-zinc-400">
                Already included in the setup instructions below.
              </span>
            </div>
          ) : onCreateToken ? (
            <form
              onSubmit={async (e) => {
                e.preventDefault();
                if (!tokenName.trim()) return;
                setCreatingToken(true);
                setTokenError(null);
                try {
                  const mappedClient =
                    format === 'curl' ? 'cli' : (format as Parameters<typeof onCreateToken>[0]['clientType']);
                  let preset: 'read-only' | 'balanced' | 'custom' = 'balanced';
                  let profileId: string | undefined;
                  let allowedScopes: string[] | undefined;
                  let memoryRouting: MemoryRoutingRule | null | undefined;
                  let allowAccessRequests: boolean | undefined;
                  if (tokenProfileChoice === 'none') {
                    preset = 'custom';
                    profileId = undefined;
                    allowedScopes = [];
                    memoryRouting = NO_ACCESS_MEMORY_ROUTING;
                    allowAccessRequests = false;
                  } else if (tokenProfileChoice.startsWith('profile:')) {
                    profileId = tokenProfileChoice.slice('profile:'.length);
                    preset = profiles.find((p) => p.id === profileId)?.base_preset ?? 'balanced';
                  } else {
                    preset = tokenProfileChoice as 'read-only' | 'balanced' | 'custom';
                  }
                  const created = await onCreateToken({
                    name: tokenName.trim(),
                    clientType: mappedClient,
                    preset,
                    profileId,
                    ...(allowedScopes !== undefined ? { allowedScopes } : {}),
                    ...(memoryRouting !== undefined ? { memoryRouting } : {}),
                    ...(allowAccessRequests !== undefined ? { allowAccessRequests } : {}),
                    workspaceId,
                    scopeMode: 'universal',
                  });
                  setIssuedToken(created.accessToken);
                } catch (err) {
                  setTokenError(err instanceof Error ? err.message : 'Unable to create token');
                } finally {
                  setCreatingToken(false);
                }
              }}
              className="rounded-xl border border-border bg-muted/30 p-4 flex flex-col gap-3"
            >
              <div className="flex flex-wrap items-baseline justify-between gap-1">
                <span className="text-[13px] font-semibold text-foreground">Create an API token</span>
                <span className="text-xs text-zinc-600 dark:text-zinc-400">Expires after 90 days by default</span>
              </div>
              <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-12 items-end">
                <div className="flex flex-col gap-1.5 sm:col-span-5">
                  <Label htmlFor="modal-token-name" className="text-xs text-foreground">
                    Name
                  </Label>
                  <Input
                    id="modal-token-name"
                    value={tokenName}
                    onChange={(e) => setTokenName(e.target.value)}
                    placeholder="e.g., My CLI Script"
                    className="h-9 text-[13px] bg-background"
                    required
                  />
                </div>
                <div className="flex flex-col gap-1.5 sm:col-span-4">
                  <Label htmlFor="modal-token-profile" className="text-xs text-foreground">
                    Profile
                  </Label>
                  <Select
                    id="modal-token-profile"
                    value={tokenProfileChoice}
                    onChange={(e) => setTokenProfileChoice(e.target.value)}
                    className="h-9 text-[13px] bg-background"
                  >
                    {profiles.length > 0 ? (
                      profiles.map((p) => (
                        <option key={p.id} value={`profile:${p.id}`}>
                          {p.name}
                        </option>
                      ))
                    ) : (
                      <>
                        <option value="balanced">Ask first</option>
                        <option value="read-only">Read only</option>
                      </>
                    )}
                    <option value="none">No profile (No access)</option>
                  </Select>
                </div>
                <div className="sm:col-span-3">
                  <Button
                    type="submit"
                    disabled={creatingToken || !tokenName.trim()}
                    className="w-full h-9 text-[13px]"
                  >
                    {creatingToken ? 'Creating…' : 'Create Token'}
                  </Button>
                </div>
              </div>
              {tokenError && <span className="text-xs text-destructive">{tokenError}</span>}
            </form>
          ) : null
        )}

        {/* App Picker Grid */}
        <div className="flex flex-col gap-2.5">
          <div className="flex items-center justify-between gap-2">
            <span className="text-xs font-medium text-zinc-600 dark:text-zinc-400">Choose your AI assistant</span>
          </div>

          <div className="grid grid-cols-2 gap-2 sm:grid-cols-4">
            {FEATURED_APPS.map((app) => {
              const selected = format === app.id;
              return (
                <button
                  key={app.id}
                  type="button"
                  aria-pressed={selected}
                  onClick={() => selectFormat(app.id)}
                  className={cn(
                    'relative flex flex-col items-center justify-center gap-2 rounded-xl border px-2 py-2.5 text-center transition-all cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring min-h-[72px]',
                    selected
                      ? 'border-primary bg-primary/[0.06] ring-1 ring-primary/30 shadow-2xs'
                      : 'border-border/85 bg-card hover:border-border hover:bg-muted/45',
                  )}
                >
                  {selected && (
                    <span
                      aria-hidden="true"
                      className="absolute right-1.5 top-1.5 flex size-4 items-center justify-center rounded-full bg-primary text-primary-foreground"
                    >
                      <Check className="size-2.5" strokeWidth={3} />
                    </span>
                  )}
                  <span className="flex size-8 items-center justify-center rounded-[10px] border border-black/[0.06] dark:border-white/[0.08] bg-white dark:bg-zinc-900 shadow-2xs">
                    {app.id === 'curl' ? (
                      <Terminal className="size-4 text-foreground" />
                    ) : (
                      <AgentLogo clientType={app.id} className="size-4.5" />
                    )}
                  </span>
                  <span className="text-[12px] font-medium leading-tight text-foreground">{app.name}</span>
                </button>
              );
            })}
          </div>
        </div>

        {/* Focused Setup Card for Selected App */}
        <div className="rounded-2xl border border-border bg-muted/20 p-4 sm:p-5 flex flex-col gap-4">
          {/* Card title row */}
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="flex items-center gap-3 min-w-0">
              <span className="flex size-10 shrink-0 items-center justify-center rounded-xl border border-black/[0.06] dark:border-white/[0.08] bg-white dark:bg-zinc-900 shadow-2xs">
                <AgentLogo clientType={format} className="size-5" />
              </span>
              <div className="min-w-0">
                <div className="text-[14px] font-semibold text-foreground leading-snug">{active.label}</div>
                <div className="text-xs text-zinc-600 dark:text-zinc-400 truncate">{active.subtitle}</div>
              </div>
            </div>

            <div className="flex flex-wrap items-center gap-2 shrink-0">
              <TabsList className="p-0.5">
                <TabsTrigger
                  active={setupTab === 'setup'}
                  onClick={() => setSetupTab('setup')}
                  className="px-2.5 py-1 text-[11.5px]"
                >
                  Setup
                </TabsTrigger>
                <TabsTrigger
                  active={setupTab === 'prompt'}
                  onClick={() => setSetupTab('prompt')}
                  data-testid="agent-onboard-prompt-tab"
                  className="px-2.5 py-1 text-[11.5px]"
                >
                  Prompt to Onboard
                </TabsTrigger>
              </TabsList>

              {setupTab === 'setup' && active.mode !== 'link_steps' && (
                <Button
                  type="button"
                  variant="outline"
                  size="sm"
                  onClick={() => void handleCopyUrl()}
                  className="h-8 px-2.5 text-xs shrink-0 bg-background"
                  title={`Copy Glassgate link: ${mcpUrl}`}
                >
                  {copiedUrl ? <Check className="size-3.5 text-emerald-600 dark:text-emerald-400" /> : <Copy className="size-3.5" />}
                  {copiedUrl ? 'Copied link' : 'Copy link'}
                </Button>
              )}
            </div>
          </div>

          {setupTab === 'prompt' ? (
            <div className="flex flex-col gap-3.5" data-testid="agent-onboard-prompt-panel">
              <p className="text-[13px] leading-relaxed text-zinc-700 dark:text-zinc-300">
                {authMode === 'oauth'
                  ? `Paste this prompt directly into ${active.label}. Most agents can register Glassgate MCP, trigger browser sign-in, and verify your tools automatically.`
                  : `Paste this prompt into ${active.label}. It references $GLASSGATE_AGENT_TOKEN instead of embedding your raw token in chat history.`}
              </p>

              <div className="rounded-xl border border-border bg-card overflow-hidden">
                <div className="flex flex-wrap items-center justify-between gap-2 border-b border-border/80 bg-muted/30 px-3.5 py-2">
                  <span className="inline-flex items-center gap-1.5 text-xs font-medium text-zinc-600 dark:text-zinc-400">
                    <MessageSquareText className="size-3.5 text-primary" />
                    Onboarding prompt for {active.label}
                  </span>
                  <Button
                    type="button"
                    size="sm"
                    onClick={() => void handleCopyPrompt()}
                    data-testid="copy-agent-onboard-prompt-btn"
                    className="h-7 px-2.5 text-xs"
                  >
                    {copiedPrompt ? <Check className="size-3.5" /> : <Copy className="size-3.5" />}
                    {copiedPrompt ? 'Copied prompt' : 'Copy prompt'}
                  </Button>
                </div>
                <pre className="max-h-56 overflow-y-auto whitespace-pre-wrap p-3.5 font-mono text-xs leading-relaxed text-foreground">
                  {onboardingPrompt}
                </pre>
              </div>

              <div className="flex items-center justify-between gap-3 rounded-xl border border-border/80 bg-card/70 px-3.5 py-2.5">
                <div className="min-w-0">
                  <div className="text-xs font-medium text-foreground">Also seed Memory Vault</div>
                  <p className="text-[11.5px] text-zinc-600 dark:text-zinc-400">
                    Ask {active.label} to propose preferences and projects it already knows (no secrets).
                  </p>
                </div>
                <Switch
                  checked={includeMemoryInPrompt}
                  onCheckedChange={setIncludeMemoryInPrompt}
                  aria-label="Include memory seed step in onboarding prompt"
                />
              </div>
            </div>
          ) : (
            <>
              {/* Primary action area */}
              {active.mode === 'deep_link' && active.deepLink && (
                <div className="flex flex-col gap-3">
                  <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 rounded-xl border border-border bg-card p-3.5">
                    <p className="text-[13px] leading-relaxed text-zinc-700 dark:text-zinc-300">
                      {active.steps?.[0]}
                    </p>
                    <a href={active.deepLink.href} className="shrink-0">
                      <Button type="button" className="w-full sm:w-auto h-10 px-4 text-[13px]">
                        <ExternalLink className="size-4" />
                        {active.deepLink.label}
                      </Button>
                    </a>
                  </div>
                </div>
              )}

              {active.mode === 'link_steps' && (
                <div className="flex flex-col gap-3.5">
                  <div className="flex items-center justify-between gap-2.5 rounded-xl border border-border bg-card p-2 pl-3.5 shadow-2xs">
                    <code className="truncate font-mono text-xs text-foreground">{mcpUrl}</code>
                    <Button
                      type="button"
                      size="sm"
                      onClick={() => void handleCopyUrl()}
                      className="h-8 px-3 text-xs shrink-0"
                    >
                      {copiedUrl ? <Check className="size-3.5" /> : <Copy className="size-3.5" />}
                      {copiedUrl ? 'Copied' : 'Copy Link'}
                    </Button>
                  </div>

                  {active.steps && active.steps.length > 0 && (
                    <ol className="flex flex-col gap-2 pl-0.5">
                      {active.steps.map((step, idx) => (
                        <li key={idx} className="flex items-start gap-2.5 text-[13px] leading-snug text-zinc-700 dark:text-zinc-300">
                          <span className="mt-0.5 flex size-5 shrink-0 items-center justify-center rounded-full bg-muted text-[11px] font-semibold text-foreground">
                            {idx + 1}
                          </span>
                          <span>{step}</span>
                        </li>
                      ))}
                    </ol>
                  )}
                </div>
              )}

              {active.mode === 'code_direct' && (
                <div className="flex flex-col gap-3">
                  {active.steps?.[0] && (
                    <p className="text-[13px] leading-relaxed text-zinc-700 dark:text-zinc-300">{active.steps[0]}</p>
                  )}
                  <div className="rounded-xl border border-border bg-card overflow-hidden">
                    <div className="flex items-center justify-between border-b border-border/80 bg-muted/30 px-3.5 py-2">
                      <span className="text-xs font-medium text-zinc-600 dark:text-zinc-400">{active.codeHint}</span>
                      <CopyButton value={active.code} />
                    </div>
                    <pre className="overflow-x-auto p-3.5 font-mono text-xs leading-relaxed text-foreground">
                      {active.code}
                    </pre>
                  </div>
                </div>
              )}

              {/* Progressive disclosure for optional manual/CLI config */}
              {active.mode !== 'code_direct' && active.toggleLabel && (
                <div className="flex flex-col gap-2.5 pt-0.5">
                  <button
                    type="button"
                    aria-expanded={showAdvancedConfig}
                    onClick={() => setShowAdvancedConfig((v) => !v)}
                    className="inline-flex w-fit items-center gap-1.5 text-xs font-medium text-zinc-600 dark:text-zinc-400 hover:text-foreground transition-colors cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring rounded-sm"
                  >
                    {showAdvancedConfig ? <ChevronDown className="size-3.5" /> : <ChevronRight className="size-3.5" />}
                    <span>{active.toggleLabel}</span>
                  </button>

                  {showAdvancedConfig && (
                    <div className="rounded-xl border border-border bg-card overflow-hidden">
                      <div className="flex items-center justify-between border-b border-border/80 bg-muted/30 px-3.5 py-2">
                        <span className="text-xs font-medium text-zinc-600 dark:text-zinc-400">{active.codeHint}</span>
                        <CopyButton value={active.code} />
                      </div>
                      <pre className="overflow-x-auto p-3.5 font-mono text-xs leading-relaxed text-foreground">
                        {active.code}
                      </pre>
                    </div>
                  )}
                </div>
              )}

              {/* Quick 1-click Prompt to Onboard banner */}
              <div className="flex flex-wrap items-center justify-between gap-2.5 rounded-xl border border-primary/20 bg-primary/[0.04] px-3.5 py-2.5">
                <div className="flex items-center gap-2 min-w-0">
                  <MessageSquareText className="size-4 shrink-0 text-primary" />
                  <span className="text-xs text-foreground">
                    Prefer letting <span className="font-medium">{active.label}</span> connect itself via prompt?
                  </span>
                </div>
                <div className="flex items-center gap-1.5 shrink-0">
                  <Button
                    type="button"
                    variant="outline"
                    size="sm"
                    onClick={() => setSetupTab('prompt')}
                    className="h-7 px-2.5 text-xs bg-background"
                  >
                    View prompt
                  </Button>
                  <Button
                    type="button"
                    size="sm"
                    onClick={() => void handleCopyPrompt()}
                    className="h-7 px-2.5 text-xs"
                  >
                    {copiedPrompt ? <Check className="size-3.5" /> : <Copy className="size-3.5" />}
                    {copiedPrompt ? 'Copied' : 'Copy prompt'}
                  </Button>
                </div>
              </div>
            </>
          )}
        </div>
      </div>

      {/* Footer */}
      <div className="flex items-center justify-end border-t border-border/80 bg-muted/20 px-5 py-3 sm:px-6 shrink-0">
        <Button type="button" variant="outline" size="sm" onClick={onClose} className="min-h-[36px] px-4">
          Done
        </Button>
      </div>
    </Dialog>
  );
}
