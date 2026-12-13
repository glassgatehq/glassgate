'use client';

import React, { useEffect, useMemo, useState } from 'react';
import Link from 'next/link';
import type {
  BackupBundle,
  BackupSections,
  ImportBackupRequest,
  ImportBackupResponse,
} from '@glassgate/contracts/api';
import {
  AlertTriangle,
  BellRing,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  Download,
  FileJson,
  Lock,
  Play,
  RefreshCw,
  Scale,
  ShieldCheck,
  Smartphone,
  Unlock,
  Upload,
} from 'lucide-react';
import {
  getCachedRuntimeVersionInfo,
  getRuntimeSourceUrl,
  getRuntimeTelemetryConfig,
  getRuntimeVersionInfo,
  type RuntimeTelemetryConfig,
  type RuntimeVersionInfo,
} from '../../lib/api';
import { getBrowserTelemetryOptOut, setBrowserTelemetryOptOut } from '../../lib/telemetry';
import type {
  AgentItem,
  InstancePushSettings,
  PolicyRecord,
  PushDeliveryMode,
  PushRelayCheckResult,
  SecurityState,
  Workspace,
} from '../types';
import { Badge } from '../ui/badge';
import { Button } from '../ui/button';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '../ui/card';
import { Input } from '../ui/input';
import { Label } from '../ui/label';
import { Select } from '../ui/select';
import { Switch } from '../ui/switch';
import { Textarea } from '../ui/textarea';
import { Alert } from '../ui/sheet';

const OSS_NOTICES: Array<{ name: string; license: string; note: string }> = [
  {
    name: 'Mem0 OSS (github.com/mem0ai/mem0)',
    license: 'Apache-2.0',
    note: 'Retrieval and entity-scoring algorithms adapted in @glassgate/memory (Copyright Mem0).',
  },
  {
    name: 'Next.js, React & Tailwind CSS',
    license: 'MIT',
    note: 'Web cockpit framework, UI rendering, and design tokens.',
  },
  {
    name: 'Fastify & @fastify/*',
    license: 'MIT',
    note: 'Control-plane HTTP API, CORS, cookies, rate limiting, and WebSocket transport.',
  },
  {
    name: '@modelcontextprotocol/sdk',
    license: 'MIT',
    note: 'Model Context Protocol server and client integration SDK.',
  },
  {
    name: '@simplewebauthn/browser & @simplewebauthn/server',
    license: 'MIT',
    note: 'WebAuthn / Passkey registration and biometric authentication.',
  },
  {
    name: 'TypeScript & Playwright',
    license: 'Apache-2.0',
    note: 'Static typing and automated browser verification.',
  },
  {
    name: 'jose, pino, pg & zod',
    license: 'MIT',
    note: 'JOSE/JWT verification, structured logging, PostgreSQL client, and schema validation.',
  },
  {
    name: 'Lucide React',
    license: 'ISC',
    note: 'Interface iconography.',
  },
  {
    name: 'FastAPI, ONNX Runtime & Horizon-Labs/prompt-injection-guard-small',
    license: 'MIT / Apache-2.0',
    note: 'Optional local CPU Semantic Tool Firewall sidecar (apps/firewall).',
  },
  {
    name: 'Snowflake/snowflake-arctic-embed-m-v2.0 & hindsight-ai/hs-rerank-1',
    license: 'Apache-2.0 / MIT',
    note: 'Local CPU ONNX embeddings and reranking sidecar for Memory Vaults v2 (apps/memory-inference).',
  },
  {
    name: 'pgvector',
    license: 'PostgreSQL',
    note: 'Vector similarity search extension compiled on PostgreSQL 17.4 Alpine (infra/docker/Dockerfile.postgres).',
  },
];

type SafetyCeiling = 'none' | 'ask_writes' | 'read_only';

const SAFETY_CEILING_OPTIONS: Array<{ value: SafetyCeiling; label: string; description: string }> = [
  {
    value: 'none',
    label: 'No ceiling',
    description: 'Each profile decides what its AI apps may do.',
  },
  {
    value: 'ask_writes',
    label: 'Ask before changes',
    description: 'AI apps can read freely. Every write, send, or delete waits for your approval, even if a profile allows it.',
  },
  {
    value: 'read_only',
    label: 'View only',
    description: 'AI apps can only read. Writes, sends, and deletes are blocked, even if a profile allows them.',
  },
];

const POLICY_DECISION_LABELS: Record<string, string> = {
  allow: 'Allowed',
  require_approval: 'Asks you first',
  deny: 'Blocked',
};

const POLICY_REASON_LABELS: Record<string, string> = {
  LOCKDOWN_ACTIVE: 'Instance-wide lockdown is on.',
  WORKSPACE_SUSPENDED: 'AI access is paused.',
  IDENTITY_REVOKED: 'This AI agent is revoked or inactive.',
  RAW_CREDENTIAL_DISCLOSURE_BLOCKED: 'Raw credentials can never be handed to an AI app.',
  SELF_POLICY_EXPANSION_BLOCKED: 'AI apps can never change their own permissions.',
  SAFETY_CEILING_EXCEEDED: 'The safety ceiling blocks this.',
  EXPLICIT_DENY: 'A rule explicitly blocks this.',
  REQUIRE_APPROVAL: 'A rule (or the safety ceiling) requires your approval.',
  ALLOW: 'A rule allows this.',
  CONSTRAINT_VIOLATION: 'A rule matched, but its limits (destination or repository) do not.',
  DEFAULT_DENY: 'No rule allows this, so it is blocked by default.',
};

export interface NotificationTestResult {
  ok: boolean;
  sseBroadcast: boolean;
  apnsConfigured: boolean;
  pushMode?: PushDeliveryMode;
  relayHost?: string | null;
  queuedApnsPush: boolean;
  activeDevicesCount: number;
  pushSubscriptionsCount: number;
  devices: Array<{
    id: string;
    name: string;
    platform: string;
    has_push: boolean;
    environment: string | null;
  }>;
  lastApnsJob?: {
    status: string;
    last_error: string | null;
    updated_at: string;
  } | null;
}

const PUSH_MODE_OPTIONS: Array<{
  value: PushDeliveryMode;
  label: string;
  badge?: string;
  description: string;
}> = [
  {
    value: 'off',
    label: 'Off',
    description: 'No push alerts. Approvals still appear live here, in the Mac menu bar, and when the iPhone app is open.',
  },
  {
    value: 'relay',
    label: 'Push Relay',
    badge: 'Recommended',
    description: 'Works with the App Store iPhone app. Sends only a generic alert so your data never leaves your server.',
  },
  {
    value: 'direct_apns',
    label: 'Direct APNs',
    description: 'For your own custom-built iPhone app using Apple keys in your server environment.',
  },
];

export function SettingsView({
  activeWorkspace,
  agents,
  policy,
  security,
  hostedMode = false,
  initialSubTab,
  onUpdateGuardrails,
  onEvaluatePolicy,
  onTestNotification,
  onTestApproval,
  onLockdownSpace,
  onRestoreSpace,
  onToggleLockdown,
  instanceSettings,
  onUpdateInstanceSettings,
  pushSettings,
  onUpdatePushSettings,
  onEnrollPushRelay,
  onCheckPushRelay,
  onExportBackup,
  onImportBackup,
}: {
  activeWorkspace: Workspace | undefined;
  agents: AgentItem[];
  policy: PolicyRecord | null;
  security?: SecurityState;
  hostedMode?: boolean;
  initialSubTab?: 'general' | 'backup' | 'diagnostics' | 'about';
  instanceSettings?: {
    isInstanceOwner: boolean;
    allowPublicSignup?: boolean;
    allowedSignupEmails?: string[];
    envAdminEmails?: string[];
    totalUsers?: number;
  } | null;
  onUpdateInstanceSettings?: (input: {
    allowPublicSignup?: boolean;
    allowedSignupEmails?: string[];
  }) => Promise<void>;
  pushSettings?: InstancePushSettings | null;
  onUpdatePushSettings?: (input: {
    mode: PushDeliveryMode;
    relayPreset?: 'official' | 'custom';
    relayUrl?: string;
    relayAuthMode?: 'ed25519_pop' | 'static_bearer';
    relayBearerToken?: string;
    clearRelayCredentials?: boolean;
  }) => Promise<InstancePushSettings>;
  onEnrollPushRelay?: (input?: {
    preset?: 'official' | 'custom';
    relayUrl?: string;
  }) => Promise<InstancePushSettings>;
  onCheckPushRelay?: (input?: {
    preset?: 'official' | 'custom';
    relayUrl?: string;
  }) => Promise<PushRelayCheckResult>;
  onExportBackup?: (input: {
    scope: 'workspace' | 'instance';
    workspaceId?: string;
    sections: BackupSections;
  }) => Promise<BackupBundle>;
  onImportBackup?: (input: ImportBackupRequest) => Promise<ImportBackupResponse>;
  onUpdateGuardrails?: (input: { safetyCeiling?: SafetyCeiling; policyProposalsEnabled?: boolean }) => Promise<void>;
  onEvaluatePolicy: (input: {
    agentId: string;
    action: string;
    destination: string;
  }) => Promise<{ effect: string; reasonCode: string; matchedRuleId?: string }>;
  onTestNotification?: () => Promise<NotificationTestResult>;
  onTestApproval?: () => Promise<{ approvalId: string; expiresAt: string }>;
  onLockdownSpace?: () => Promise<void>;
  onRestoreSpace?: () => Promise<void>;
  onToggleLockdown?: () => Promise<void>;
}) {
  const [activeTab, setActiveTab] = useState<'general' | 'backup' | 'diagnostics' | 'about'>(initialSubTab ?? 'general');
  const [versionInfo, setVersionInfo] = useState<RuntimeVersionInfo>(() => getCachedRuntimeVersionInfo());

  useEffect(() => {
    if (initialSubTab) {
      setActiveTab(initialSubTab);
    }
  }, [initialSubTab]);

  const [showOssNotices, setShowOssNotices] = useState(false);
  const [evalAgentId, setEvalAgentId] = useState(agents[0]?.id ?? '');
  const [evalAction, setEvalAction] = useState('github.issue.create');
  const [evalDest, setEvalDest] = useState('api.github.com');
  const [evalResult, setEvalResult] = useState<{ effect: string; reasonCode: string; matchedRuleId?: string } | null>(
    null,
  );

  const [testingPush, setTestingPush] = useState(false);
  const [pushResult, setPushResult] = useState<NotificationTestResult | null>(null);
  const [browserNotifPerm, setBrowserNotifPerm] = useState<string>('unsupported');
  const [testingApproval, setTestingApproval] = useState(false);
  const [telemetryCfg, setTelemetryCfg] = useState<RuntimeTelemetryConfig | null>(null);
  const [browserTelemetryOptOut, setBrowserTelemetryOptOutState] = useState(false);

  useEffect(() => {
    if (typeof window !== 'undefined' && 'Notification' in window) {
      setBrowserNotifPerm(window.Notification.permission);
    }
    setBrowserTelemetryOptOutState(getBrowserTelemetryOptOut());
    void getRuntimeTelemetryConfig().then(setTelemetryCfg).catch(() => {});
    void getRuntimeVersionInfo().then(setVersionInfo).catch(() => {});
  }, []);
  const [approvalTestResult, setApprovalTestResult] = useState<{ approvalId: string; expiresAt: string } | null>(null);
  const [testError, setTestError] = useState<string | null>(null);

  const [allowlistInput, setAllowlistInput] = useState('');
  const [savingInstancePolicy, setSavingInstancePolicy] = useState(false);
  const [instancePolicyMsg, setInstancePolicyMsg] = useState<string | null>(null);
  const [togglingSpaceLockdown, setTogglingSpaceLockdown] = useState(false);
  const [confirmGlobalLockdown, setConfirmGlobalLockdown] = useState(false);
  const [togglingGlobalLockdown, setTogglingGlobalLockdown] = useState(false);

  const isInstanceOwner = Boolean(instanceSettings?.isInstanceOwner);
  const isWorkspaceOwner = activeWorkspace?.role === 'owner' || activeWorkspace?.role === undefined;
  const spaceSuspended = Boolean(activeWorkspace?.suspended);
  const canManageBackup = isInstanceOwner || isWorkspaceOwner;
  const currentCeiling: SafetyCeiling = activeWorkspace?.safety_ceiling ?? 'none';
  const [savingGuardrails, setSavingGuardrails] = useState(false);
  const [guardrailsError, setGuardrailsError] = useState<string | null>(null);
  const [evalError, setEvalError] = useState<string | null>(null);

  // Self-hosted iPhone Push Settings UI state
  const [selectedPushMode, setSelectedPushMode] = useState<PushDeliveryMode>(pushSettings?.effectiveMode ?? 'off');
  const [useCustomRelay, setUseCustomRelay] = useState(pushSettings?.relayPreset === 'custom');
  const [customRelayUrl, setCustomRelayUrl] = useState(
    pushSettings?.relayPreset === 'custom' && pushSettings.relayUrl ? pushSettings.relayUrl : '',
  );
  const [customRelayAuthMode, setCustomRelayAuthMode] = useState<'ed25519_pop' | 'static_bearer'>(
    pushSettings?.relayAuthMode ?? 'ed25519_pop',
  );
  const [customRelayBearerToken, setCustomRelayBearerToken] = useState('');
  const [savingPushSettings, setSavingPushSettings] = useState(false);
  const [enrollingPushRelay, setEnrollingPushRelay] = useState(false);
  const [checkingPushRelay, setCheckingPushRelay] = useState(false);
  const [pushRelayCheck, setPushRelayCheck] = useState<PushRelayCheckResult | null>(null);
  const [pushConfigMessage, setPushConfigMessage] = useState<string | null>(null);
  const [pushConfigError, setPushConfigError] = useState<string | null>(null);

  useEffect(() => {
    if (!pushSettings) return;
    setSelectedPushMode(pushSettings.effectiveMode);
    setUseCustomRelay(pushSettings.relayPreset === 'custom');
    if (pushSettings.relayPreset === 'custom' && pushSettings.relayUrl) {
      setCustomRelayUrl(pushSettings.relayUrl);
    }
    if (pushSettings.relayAuthMode) {
      setCustomRelayAuthMode(pushSettings.relayAuthMode);
    }
  }, [
    pushSettings?.effectiveMode,
    pushSettings?.relayPreset,
    pushSettings?.relayUrl,
    pushSettings?.relayAuthMode,
  ]);

  async function saveGuardrails(input: { safetyCeiling?: SafetyCeiling; policyProposalsEnabled?: boolean }) {
    if (!onUpdateGuardrails) return;
    setSavingGuardrails(true);
    setGuardrailsError(null);
    try {
      await onUpdateGuardrails(input);
    } catch (err) {
      setGuardrailsError(err instanceof Error ? err.message : 'Could not update guardrails.');
    } finally {
      setSavingGuardrails(false);
    }
  }

  const [exportSections, setExportSections] = useState<BackupSections>({
    instanceSettings: true,
    guardrails: true,
    policy: true,
    profiles: true,
    firewall: true,
    skills: true,
    memoryVaults: true,
    memories: false,
  });
  const [exportingBackup, setExportingBackup] = useState(false);
  const [exportedBundle, setExportedBundle] = useState<BackupBundle | null>(null);
  const [exportError, setExportError] = useState<string | null>(null);

  const [importJsonText, setImportJsonText] = useState('');
  const [importFileName, setImportFileName] = useState<string | null>(null);
  const [importMode, setImportMode] = useState<'merge' | 'replace'>('merge');
  const [allowUnverifiedChecksum, setAllowUnverifiedChecksum] = useState(false);
  const [importSections, setImportSections] = useState<BackupSections>({
    instanceSettings: true,
    guardrails: true,
    policy: true,
    profiles: true,
    firewall: true,
    skills: true,
    memoryVaults: true,
    memories: true,
  });
  const [previewingImport, setPreviewingImport] = useState(false);
  const [applyingImport, setApplyingImport] = useState(false);
  const [importPreview, setImportPreview] = useState<ImportBackupResponse | null>(null);
  const [importResult, setImportResult] = useState<ImportBackupResponse | null>(null);
  const [importError, setImportError] = useState<string | null>(null);

  const parsedImportBundle = useMemo<{ bundle: BackupBundle | null; error: string | null }>(() => {
    const trimmed = importJsonText.trim();
    if (!trimmed) return { bundle: null, error: null };
    try {
      const parsed = JSON.parse(trimmed) as BackupBundle;
      if (!parsed || typeof parsed !== 'object' || parsed.format !== 'glassgate.backup.v1' || !Array.isArray(parsed.workspaces)) {
        return { bundle: null, error: 'File does not look like a Glassgate backup bundle (format: glassgate.backup.v1).' };
      }
      return { bundle: parsed, error: null };
    } catch {
      return { bundle: null, error: 'Invalid JSON syntax.' };
    }
  }, [importJsonText]);

  useEffect(() => {
    if (parsedImportBundle.bundle) {
      setImportPreview(null);
      setImportResult(null);
      setImportError(null);
    }
  }, [parsedImportBundle.bundle]);

  useEffect(() => {
    if (instanceSettings?.allowedSignupEmails) {
      setAllowlistInput(instanceSettings.allowedSignupEmails.join(', '));
    }
  }, [instanceSettings?.allowedSignupEmails]);

  async function handleExportDownload() {
    if (!onExportBackup) return;
    setExportingBackup(true);
    setExportError(null);
    try {
      const scope = isInstanceOwner ? 'instance' : 'workspace';
      const bundle = await onExportBackup({
        scope,
        workspaceId: activeWorkspace?.id,
        sections: {
          ...exportSections,
          instanceSettings: isInstanceOwner && exportSections.instanceSettings,
        },
      });
      setExportedBundle(bundle);
      if (typeof window !== 'undefined') {
        const blob = new Blob([JSON.stringify(bundle, null, 2)], { type: 'application/json' });
        const url = URL.createObjectURL(blob);
        const a = document.createElement('a');
        const dateTag = new Date().toISOString().slice(0, 10);
        a.href = url;
        a.download = `glassgate-backup-${dateTag}.json`;
        document.body.appendChild(a);
        a.click();
        a.remove();
        URL.revokeObjectURL(url);
      }
    } catch (err) {
      setExportError(err instanceof Error ? err.message : 'Failed to export backup.');
    } finally {
      setExportingBackup(false);
    }
  }

  async function handleRunImport(dryRun: boolean) {
    if (!onImportBackup || !parsedImportBundle.bundle) return;
    if (dryRun) setPreviewingImport(true);
    else setApplyingImport(true);
    setImportError(null);
    try {
      const res = await onImportBackup({
        bundle: parsedImportBundle.bundle,
        mode: importMode,
        dryRun,
        targetWorkspaceId: activeWorkspace?.id,
        createMissingWorkspaces: false,
        allowUnverifiedChecksum,
        sections: {
          ...importSections,
          instanceSettings: isInstanceOwner && importSections.instanceSettings,
        },
      });
      if (dryRun) {
        setImportPreview(res);
        setImportResult(null);
      } else {
        setImportResult(res);
        setImportPreview(res);
      }
    } catch (err) {
      setImportError(err instanceof Error ? err.message : 'Backup import failed.');
    } finally {
      if (dryRun) setPreviewingImport(false);
      else setApplyingImport(false);
    }
  }

  return (
    <section className="flex flex-col gap-6">
      <div className="flex flex-col gap-1">
        <h1 className="text-2xl font-semibold tracking-tight text-foreground">Settings</h1>
        <p className="text-sm text-muted-foreground">
          {hostedMode
            ? 'Manage guardrails, emergency lockdown, backups, and diagnostics.'
            : 'Manage guardrails, emergency lockdown, backups, diagnostics, and open-source notices.'}
        </p>
      </div>

      {/* Prominent Top Underline Tabs */}
      <div
        role="tablist"
        aria-label="Settings sections"
        className="flex items-center gap-6 border-b border-border"
      >
        {(
          [
            { id: 'general' as const, label: 'General' },
            { id: 'backup' as const, label: 'Backup' },
            { id: 'diagnostics' as const, label: 'Diagnostics' },
            { id: 'about' as const, label: 'About' },
          ]
        ).map((t) => {
          const isActive = activeTab === t.id;
          return (
            <button
              key={t.id}
              type="button"
              role="tab"
              aria-selected={isActive}
              onClick={() => setActiveTab(t.id)}
              className={`-mb-px whitespace-nowrap border-b-2 pb-3 pt-1 text-sm transition-colors cursor-pointer ${
                isActive
                  ? 'border-primary font-semibold text-foreground'
                  : 'border-transparent font-medium text-muted-foreground hover:border-border hover:text-foreground'
              }`}
            >
              {t.label}
            </button>
          );
        })}
      </div>

      {/* GENERAL: GUARDRAILS & SECURITY */}
      {activeTab === 'general' && (
        <>
          {onUpdateGuardrails && (
            <Card className="overflow-hidden" data-testid="guardrails-card">
              <div className="border-b border-border px-5 py-4">
                <h2 className="text-sm font-semibold">Guardrails</h2>
                <p className="text-xs text-muted-foreground">
                  A hard limit for every AI app. Profiles and rules can be stricter, never looser.
                </p>
              </div>
              <div className="flex flex-col gap-3 px-5 py-4">
                <div className="text-sm font-medium" id="safety-ceiling-label">
                  Safety ceiling
                </div>
                <div role="radiogroup" aria-labelledby="safety-ceiling-label" className="grid gap-2 sm:grid-cols-3">
                  {SAFETY_CEILING_OPTIONS.map((opt) => {
                    const selected = currentCeiling === opt.value;
                    return (
                      <button
                        key={opt.value}
                        type="button"
                        role="radio"
                        aria-checked={selected}
                        data-testid={`safety-ceiling-${opt.value}`}
                        disabled={!isWorkspaceOwner || savingGuardrails}
                        onClick={() => {
                          if (!selected) void saveGuardrails({ safetyCeiling: opt.value });
                        }}
                        className={`flex flex-col gap-1 rounded-lg border px-3.5 py-3 text-left transition-colors disabled:cursor-not-allowed ${
                          selected
                            ? 'border-primary bg-primary/5 ring-1 ring-primary'
                            : 'border-border hover:border-foreground/30 disabled:hover:border-border'
                        } ${!isWorkspaceOwner && !selected ? 'opacity-60' : ''}`}
                      >
                        <span className="flex items-center gap-2 text-sm font-medium">
                          {opt.label}
                          {selected && <CheckCircle2 className="size-3.5 text-primary" />}
                        </span>
                        <span className="text-xs leading-relaxed text-muted-foreground">{opt.description}</span>
                      </button>
                    );
                  })}
                </div>
              </div>
              <div className="flex items-center justify-between gap-4 border-t border-border px-5 py-3.5">
                <div>
                  <div className="text-sm font-medium" id="policy-proposals-label">
                    Let AI apps ask for access
                  </div>
                  <div className="text-xs text-muted-foreground">
                    When a profile blocks something, the AI app can send you a one-tap unlock request on your iPhone,
                    Mac, or here. You still decide. The safety ceiling always applies.
                  </div>
                </div>
                <Switch
                  aria-label="Let AI apps ask for access"
                  checked={activeWorkspace?.policy_proposals_enabled ?? true}
                  disabled={!isWorkspaceOwner || savingGuardrails}
                  onCheckedChange={(next) => void saveGuardrails({ policyProposalsEnabled: next })}
                />
              </div>
              {(!isWorkspaceOwner || guardrailsError) && (
                <div className="border-t border-border px-5 py-3">
                  {guardrailsError ? (
                    <p className="text-xs text-destructive" role="alert">
                      {guardrailsError}
                    </p>
                  ) : (
                    <p className="text-xs text-muted-foreground">Only owners can change guardrails.</p>
                  )}
                </div>
              )}
            </Card>
          )}

      {/* SECURITY */}
      <div className="flex flex-col gap-6">
          {isWorkspaceOwner && onLockdownSpace && onRestoreSpace && (
            <Card className="flex flex-wrap items-center justify-between gap-3 px-5 py-4" data-testid="space-lockdown-card">
              <div className="min-w-0 flex-1">
                <div className="flex items-center gap-2">
                  <h2 className="text-sm font-semibold">Pause AI access</h2>
                  <Badge variant={spaceSuspended ? 'destructive' : 'secondary'} className="text-[10px]">
                    {spaceSuspended ? 'Paused' : 'Active'}
                  </Badge>
                </div>
                <p className="mt-0.5 text-xs text-muted-foreground">
                  {spaceSuspended
                    ? 'AI apps are paused until you resume. Resuming requires your passkey.'
                    : 'Emergency stop: signs out active AI sessions, cancels pending approvals, and revokes temporary read access.'}
                </p>
              </div>
              <Button
                type="button"
                size="sm"
                data-testid="space-lockdown-btn"
                variant={spaceSuspended ? 'outline' : 'destructive'}
                disabled={togglingSpaceLockdown}
                onClick={async () => {
                  setTogglingSpaceLockdown(true);
                  try {
                    if (spaceSuspended) {
                      await onRestoreSpace();
                    } else {
                      await onLockdownSpace();
                    }
                  } finally {
                    setTogglingSpaceLockdown(false);
                  }
                }}
              >
                {spaceSuspended ? <Unlock className="size-3.5" /> : <Lock className="size-3.5" />}
                {spaceSuspended ? 'Resume AI' : 'Pause all AI'}
              </Button>
            </Card>
          )}

          {isInstanceOwner && security && onToggleLockdown && (!hostedMode || security.lockedDown) && (
            <Card className="overflow-hidden" data-testid="global-lockdown-card">
              <div className="flex flex-wrap items-center justify-between gap-3 px-5 py-4">
                <div className="min-w-0 flex-1">
                  <div className="flex flex-wrap items-center gap-2">
                    <h2 className="text-sm font-semibold">Instance-wide lockdown</h2>
                    <Badge variant={security.lockedDown ? 'destructive' : 'secondary'} className="text-[10px]">
                      {security.lockedDown ? 'Locked down' : 'Normal'}
                    </Badge>
                    <Badge variant="outline" className="text-[10px]">
                      {hostedMode ? 'Instance owner' : 'Self-hosted · instance owner'}
                    </Badge>
                  </div>
                  <p className="mt-0.5 text-xs text-muted-foreground">
                    {hostedMode
                      ? 'An instance-wide lockdown from before hosted mode is still active. Restore access to resume AI access. New instance-wide lockdowns are not available on the managed service; accounts pause their own AI access.'
                      : 'Stops AI access for every account and every person on this server, signs out all AI apps, and cancels every pending approval. Resuming requires your passkey or a paired device.'}
                  </p>
                </div>
                {security.lockedDown ? (
                  <Button
                    type="button"
                    size="sm"
                    variant="outline"
                    disabled={togglingGlobalLockdown}
                    onClick={async () => {
                      setTogglingGlobalLockdown(true);
                      try {
                        await onToggleLockdown();
                      } finally {
                        setTogglingGlobalLockdown(false);
                      }
                    }}
                  >
                    <Unlock className="size-3.5" />
                    Restore access
                  </Button>
                ) : !confirmGlobalLockdown ? (
                  <Button
                    type="button"
                    size="sm"
                    variant="destructive"
                    data-testid="global-lockdown-init-btn"
                    onClick={() => setConfirmGlobalLockdown(true)}
                  >
                    <Lock className="size-3.5" />
                    Lock down everything
                  </Button>
                ) : null}
              </div>
              {!security.lockedDown && confirmGlobalLockdown && (
                <div
                  className="flex flex-wrap items-center justify-between gap-3 border-t border-destructive/20 bg-destructive/5 px-5 py-3"
                  data-testid="global-lockdown-confirm-bar"
                >
                  <span className="text-xs font-medium text-destructive">
                    This immediately stops AI access for everyone on this server, not just your account.
                  </span>
                  <div className="flex items-center gap-2">
                    <Button
                      type="button"
                      size="sm"
                      variant="outline"
                      disabled={togglingGlobalLockdown}
                      onClick={() => setConfirmGlobalLockdown(false)}
                    >
                      Cancel
                    </Button>
                    <Button
                      type="button"
                      size="sm"
                      variant="destructive"
                      data-testid="global-lockdown-confirm-btn"
                      disabled={togglingGlobalLockdown}
                      onClick={async () => {
                        setTogglingGlobalLockdown(true);
                        try {
                          await onToggleLockdown();
                          setConfirmGlobalLockdown(false);
                        } finally {
                          setTogglingGlobalLockdown(false);
                        }
                      }}
                    >
                      <Lock className="size-3.5" />
                      {togglingGlobalLockdown ? 'Locking down…' : 'Lock down everything'}
                    </Button>
                  </div>
                </div>
              )}
            </Card>
          )}

          {instanceSettings?.isInstanceOwner && !hostedMode && pushSettings && (
            <Card className="overflow-hidden" data-testid="push-settings-card" id="iphone-push-settings">
              <div className="flex flex-wrap items-center justify-between gap-3 border-b border-border px-5 py-4">
                <div className="min-w-0 flex-1">
                  <div className="flex flex-wrap items-center gap-2">
                    <Smartphone className="size-4 text-primary" />
                    <h2 className="text-sm font-semibold">iPhone Push Notifications</h2>
                    <Badge
                      variant={pushSettings.pushConfigured ? 'secondary' : 'outline'}
                      className="text-[10px]"
                      data-testid="push-settings-status-badge"
                    >
                      {pushSettings.managedByEnv
                        ? `Managed via env · ${pushSettings.effectiveMode === 'relay' ? 'Push Relay' : pushSettings.effectiveMode === 'direct_apns' ? 'Direct APNs' : 'Off'}`
                        : pushSettings.effectiveMode === 'relay' && pushSettings.pushConfigured
                          ? `Push Relay · Active`
                          : pushSettings.effectiveMode === 'direct_apns' && pushSettings.pushConfigured
                            ? 'Direct APNs · Active'
                            : 'Off'}
                    </Badge>
                  </div>
                  <p className="mt-0.5 text-xs text-muted-foreground">
                    Get notified on your iPhone when an AI asks for approval. Only a generic &ldquo;Open Glassgate&rdquo;
                    alert is sent — your data stays on your server.
                  </p>
                </div>
              </div>

              <div className="flex flex-col gap-4 px-5 py-4">
                {pushSettings.managedByEnv && (
                  <Alert className="py-2 text-xs">
                    Push delivery is locked by server environment variables (<code className="font-mono">GLASSGATE_PUSH_MODE</code>).
                    Update your deployment config to change it.
                  </Alert>
                )}

                {/* 3-Mode Selector */}
                <div role="radiogroup" aria-label="iPhone push notification mode" className="grid gap-2 sm:grid-cols-3">
                  {PUSH_MODE_OPTIONS.map((opt) => {
                    const selected = selectedPushMode === opt.value;
                    const disabled = !pushSettings.canConfigure || savingPushSettings || enrollingPushRelay;
                    return (
                      <button
                        key={opt.value}
                        type="button"
                        role="radio"
                        aria-checked={selected}
                        data-testid={`push-mode-${opt.value}`}
                        disabled={disabled}
                        onClick={async () => {
                          setSelectedPushMode(opt.value);
                          setPushConfigError(null);
                          setPushConfigMessage(null);
                          setPushRelayCheck(null);
                          if (opt.value === 'off' && pushSettings.effectiveMode !== 'off' && onUpdatePushSettings) {
                            setSavingPushSettings(true);
                            try {
                              await onUpdatePushSettings({ mode: 'off' });
                              setPushConfigMessage('iPhone push notifications turned off.');
                            } catch (err) {
                              setPushConfigError(err instanceof Error ? err.message : 'Could not update push mode.');
                            } finally {
                              setSavingPushSettings(false);
                            }
                          }
                        }}
                        className={`flex flex-col gap-1 rounded-lg border px-3.5 py-3 text-left transition-colors disabled:cursor-not-allowed ${
                          selected
                            ? 'border-primary bg-primary/5 ring-1 ring-primary'
                            : 'border-border hover:border-foreground/30 disabled:hover:border-border'
                        } ${disabled && !selected ? 'opacity-60' : ''}`}
                      >
                        <span className="flex flex-wrap items-center gap-1.5 text-sm font-medium">
                          {opt.label}
                          {opt.badge && (
                            <Badge variant="secondary" className="text-[10px] px-1.5 py-0">
                              {opt.badge}
                            </Badge>
                          )}
                          {selected && <CheckCircle2 className="size-3.5 text-primary" />}
                        </span>
                        <span className="text-xs leading-relaxed text-muted-foreground">{opt.description}</span>
                      </button>
                    );
                  })}
                </div>

                {/* Push Relay Panel */}
                {selectedPushMode === 'relay' && (
                  <div className="flex flex-col gap-3 rounded-lg border border-border bg-muted/20 p-4">
                    <div className="flex items-start gap-2.5 text-xs text-muted-foreground">
                      <ShieldCheck className="mt-0.5 size-4 shrink-0 text-primary" />
                      <div className="leading-relaxed">
                        <span className="font-medium text-foreground">Privacy:</span> Only a generic &ldquo;Open
                        Glassgate&rdquo; alert goes through the relay — never your prompts, emails, secrets, Space
                        names, or server address.
                      </div>
                    </div>

                    {!useCustomRelay ? (
                      <div className="flex flex-col gap-3 border-t border-border/70 pt-3">
                        <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                          <div className="flex flex-col gap-0.5">
                            <span className="font-medium text-foreground">
                              Official Glassgate Push Relay
                            </span>
                            <span className="font-mono text-[11px] text-muted-foreground">
                              {pushSettings.defaultRelayUrl ?? 'https://push.glassgate.org'}
                              {pushSettings.hasRelayCredentials && pushSettings.relayInstanceId
                                ? ` · ${pushSettings.relayInstanceId.slice(0, 14)}…`
                                : ''}
                            </span>
                          </div>
                          {pushSettings.effectiveMode === 'relay' &&
                          pushSettings.relayPreset === 'official' &&
                          pushSettings.pushConfigured ? (
                            <span className="inline-flex items-center gap-1.5 text-xs font-medium text-emerald-600 dark:text-emerald-400">
                              <CheckCircle2 className="size-3.5" />
                              Connected
                              {pushSettings.relayCertExpiresAt
                                ? ` · cert renews before ${new Date(pushSettings.relayCertExpiresAt).toLocaleDateString()}`
                                : ''}
                            </span>
                          ) : null}
                        </div>

                        <div className="flex flex-wrap items-center gap-2">
                          {pushSettings.canConfigure && onEnrollPushRelay && (
                            <Button
                              type="button"
                              size="sm"
                              data-testid="enroll-official-relay-btn"
                              variant={
                                pushSettings.effectiveMode === 'relay' &&
                                pushSettings.relayPreset === 'official' &&
                                pushSettings.pushConfigured
                                  ? 'outline'
                                  : 'default'
                              }
                              disabled={enrollingPushRelay || savingPushSettings}
                              onClick={async () => {
                                setEnrollingPushRelay(true);
                                setPushConfigError(null);
                                setPushConfigMessage(null);
                                try {
                                  await onEnrollPushRelay({ preset: 'official' });
                                  setPushConfigMessage(
                                    'Connected to Glassgate Push Relay! Paired iPhones will receive lock-screen alerts within seconds.',
                                  );
                                } catch (err) {
                                  setPushConfigError(
                                    err instanceof Error ? err.message : 'Could not connect to Glassgate Push Relay.',
                                  );
                                } finally {
                                  setEnrollingPushRelay(false);
                                }
                              }}
                            >
                              {pushSettings.effectiveMode === 'relay' &&
                              pushSettings.relayPreset === 'official' &&
                              pushSettings.pushConfigured ? (
                                <RefreshCw className="size-3.5" />
                              ) : (
                                <BellRing className="size-3.5" />
                              )}
                              {enrollingPushRelay
                                ? 'Turning on…'
                                : pushSettings.effectiveMode === 'relay' &&
                                    pushSettings.relayPreset === 'official' &&
                                    pushSettings.pushConfigured
                                  ? 'Reconnect'
                                  : 'Turn on Push Relay'}
                            </Button>
                          )}

                          {onCheckPushRelay && (
                            <Button
                              type="button"
                              size="sm"
                              variant="outline"
                              disabled={checkingPushRelay}
                              onClick={async () => {
                                setCheckingPushRelay(true);
                                setPushConfigError(null);
                                try {
                                  const res = await onCheckPushRelay({ preset: 'official' });
                                  setPushRelayCheck(res);
                                } catch (err) {
                                  setPushConfigError(err instanceof Error ? err.message : 'Health check failed.');
                                } finally {
                                  setCheckingPushRelay(false);
                                }
                              }}
                            >
                              {checkingPushRelay ? 'Checking…' : 'Test Connection'}
                            </Button>
                          )}

                          {pushSettings.effectiveMode === 'relay' &&
                            pushSettings.pushConfigured &&
                            onTestNotification && (
                              <Button
                                type="button"
                                size="sm"
                                variant="ghost"
                                disabled={testingPush}
                                onClick={async () => {
                                  setTestingPush(true);
                                  setPushConfigError(null);
                                  try {
                                    const res = await onTestNotification();
                                    setPushResult(res);
                                    setPushConfigMessage(
                                      res.pushSubscriptionsCount > 0
                                        ? 'Test push queued for your paired iPhone!'
                                        : 'Live SSE ping sent (pair an iPhone in Devices to receive APNs push).',
                                    );
                                  } catch (err) {
                                    setPushConfigError(err instanceof Error ? err.message : 'Test push failed.');
                                  } finally {
                                    setTestingPush(false);
                                  }
                                }}
                              >
                                <BellRing className="size-3.5" />
                                {testingPush ? 'Sending…' : 'Send Test Push'}
                              </Button>
                            )}
                        </div>
                      </div>
                    ) : (
                      <div className="flex flex-col gap-3 border-t border-border/70 pt-3">
                        <div className="grid gap-3 sm:grid-cols-2">
                          <div className="flex flex-col gap-1.5">
                            <Label htmlFor="custom-push-relay-url" className="text-xs">
                              Custom relay HTTPS URL
                            </Label>
                            <Input
                              id="custom-push-relay-url"
                              value={customRelayUrl}
                              onChange={(e) => setCustomRelayUrl(e.target.value)}
                              placeholder="https://push.example.com"
                              disabled={!pushSettings.canConfigure}
                              className="font-mono text-xs"
                            />
                          </div>
                          <div className="flex flex-col gap-1.5">
                            <Label htmlFor="custom-push-relay-auth" className="text-xs">
                              Relay authentication
                            </Label>
                            <Select
                              id="custom-push-relay-auth"
                              value={customRelayAuthMode}
                              disabled={!pushSettings.canConfigure}
                              onChange={(e) =>
                                setCustomRelayAuthMode(e.target.value as 'ed25519_pop' | 'static_bearer')
                              }
                              className="text-xs"
                            >
                              <option value="ed25519_pop">Automatic pairing (Recommended)</option>
                              <option value="static_bearer">Bearer token (Private relay)</option>
                            </Select>
                          </div>
                        </div>

                        {customRelayAuthMode === 'static_bearer' && (
                          <div className="flex flex-col gap-1.5">
                            <div className="flex items-center justify-between gap-2">
                              <Label htmlFor="custom-push-relay-token" className="text-xs">
                                Relay bearer token (write-only)
                              </Label>
                              {pushSettings.relayPreset === 'custom' && pushSettings.hasRelayCredentials && (
                                <Badge variant="secondary" className="text-[10px]">
                                  Token saved
                                </Badge>
                              )}
                            </div>
                            <Input
                              id="custom-push-relay-token"
                              type="password"
                              value={customRelayBearerToken}
                              onChange={(e) => setCustomRelayBearerToken(e.target.value)}
                              placeholder="Paste 32+ character bearer token…"
                              disabled={!pushSettings.canConfigure}
                              className="font-mono text-xs"
                            />
                          </div>
                        )}

                        <div className="flex flex-wrap items-center gap-2">
                          {pushSettings.canConfigure && customRelayAuthMode === 'ed25519_pop' && onEnrollPushRelay && (
                            <Button
                              type="button"
                              size="sm"
                              disabled={!customRelayUrl.trim() || enrollingPushRelay}
                              onClick={async () => {
                                setEnrollingPushRelay(true);
                                setPushConfigError(null);
                                setPushConfigMessage(null);
                                try {
                                  await onEnrollPushRelay({ preset: 'custom', relayUrl: customRelayUrl.trim() });
                                  setPushConfigMessage('Enrolled with custom push relay.');
                                } catch (err) {
                                  setPushConfigError(err instanceof Error ? err.message : 'Custom relay enrollment failed.');
                                } finally {
                                  setEnrollingPushRelay(false);
                                }
                              }}
                            >
                              <BellRing className="size-3.5" />
                              {enrollingPushRelay ? 'Enrolling…' : 'Enroll Custom Relay'}
                            </Button>
                          )}

                          {pushSettings.canConfigure && customRelayAuthMode === 'static_bearer' && onUpdatePushSettings && (
                            <Button
                              type="button"
                              size="sm"
                              disabled={!customRelayUrl.trim() || savingPushSettings}
                              onClick={async () => {
                                setSavingPushSettings(true);
                                setPushConfigError(null);
                                setPushConfigMessage(null);
                                try {
                                  await onUpdatePushSettings({
                                    mode: 'relay',
                                    relayPreset: 'custom',
                                    relayUrl: customRelayUrl.trim(),
                                    relayAuthMode: 'static_bearer',
                                    ...(customRelayBearerToken.trim()
                                      ? { relayBearerToken: customRelayBearerToken.trim() }
                                      : {}),
                                  });
                                  setCustomRelayBearerToken('');
                                  setPushConfigMessage('Saved custom push relay settings.');
                                } catch (err) {
                                  setPushConfigError(err instanceof Error ? err.message : 'Could not save custom relay.');
                                } finally {
                                  setSavingPushSettings(false);
                                }
                              }}
                            >
                              {savingPushSettings ? 'Saving…' : 'Save Custom Relay'}
                            </Button>
                          )}

                          {onCheckPushRelay && (
                            <Button
                              type="button"
                              size="sm"
                              variant="outline"
                              disabled={!customRelayUrl.trim() || checkingPushRelay}
                              onClick={async () => {
                                setCheckingPushRelay(true);
                                setPushConfigError(null);
                                try {
                                  const res = await onCheckPushRelay({
                                    preset: 'custom',
                                    relayUrl: customRelayUrl.trim(),
                                  });
                                  setPushRelayCheck(res);
                                } catch (err) {
                                  setPushConfigError(err instanceof Error ? err.message : 'Health check failed.');
                                } finally {
                                  setCheckingPushRelay(false);
                                }
                              }}
                            >
                              {checkingPushRelay ? 'Checking…' : 'Test Connection'}
                            </Button>
                          )}
                        </div>
                      </div>
                    )}

                    {pushSettings.canConfigure && (
                      <div className="border-t border-border/60 pt-2">
                        <button
                          type="button"
                          onClick={() => {
                            setUseCustomRelay((v) => !v);
                            setPushRelayCheck(null);
                            setPushConfigError(null);
                          }}
                          className="inline-flex items-center gap-1 text-[11px] font-medium text-muted-foreground hover:text-foreground cursor-pointer"
                        >
                          {useCustomRelay ? <ChevronUp className="size-3.5" /> : <ChevronDown className="size-3.5" />}
                          {useCustomRelay
                            ? 'Switch back to official Glassgate Push Relay'
                            : 'Advanced: Use a custom self-hosted push relay URL'}
                        </button>
                      </div>
                    )}
                  </div>
                )}

                {/* Direct APNs Panel */}
                {selectedPushMode === 'direct_apns' && (
                  <div className="flex flex-col gap-3 rounded-lg border border-border bg-muted/20 p-4 text-xs">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <span className="font-medium text-foreground">Direct APNs Environment Status</span>
                      <Badge variant={pushSettings.directApnsEnvReady ? 'secondary' : 'outline'} className="text-[10px]">
                        {pushSettings.directApnsEnvReady ? 'Env IDs ready' : 'APNS_* env vars missing'}
                      </Badge>
                    </div>
                    <p className="leading-relaxed text-muted-foreground">
                      For self-built iPhone apps compiled under your own Apple Developer Team. Set{' '}
                      <code className="font-mono">APNS_KEY_ID</code>, <code className="font-mono">APNS_TEAM_ID</code>,
                      and <code className="font-mono">APNS_BUNDLE_ID</code> on <code className="font-mono">api</code>{' '}
                      and <code className="font-mono">worker</code>, and pass <code className="font-mono">APNS_PRIVATE_KEY</code>{' '}
                      to <code className="font-mono">worker</code> only (the <code className="font-mono">.p8</code> key
                      is never stored in PostgreSQL or exposed to the Web Cockpit).
                    </p>
                    {pushSettings.canConfigure && onUpdatePushSettings && (
                      <div className="flex items-center gap-2">
                        <Button
                          type="button"
                          size="sm"
                          disabled={
                            !pushSettings.directApnsEnvReady ||
                            savingPushSettings ||
                            pushSettings.effectiveMode === 'direct_apns'
                          }
                          onClick={async () => {
                            setSavingPushSettings(true);
                            setPushConfigError(null);
                            setPushConfigMessage(null);
                            try {
                              await onUpdatePushSettings({ mode: 'direct_apns' });
                              setPushConfigMessage('Switched iPhone push delivery to Direct APNs.');
                            } catch (err) {
                              setPushConfigError(err instanceof Error ? err.message : 'Could not enable Direct APNs.');
                            } finally {
                              setSavingPushSettings(false);
                            }
                          }}
                        >
                          {pushSettings.effectiveMode === 'direct_apns'
                            ? 'Direct APNs Active'
                            : savingPushSettings
                              ? 'Saving…'
                              : 'Use Direct APNs'}
                        </Button>
                      </div>
                    )}
                  </div>
                )}

                {pushRelayCheck && (
                  <div className="rounded-lg border border-border bg-background/70 px-3.5 py-2.5 text-xs flex flex-wrap items-center justify-between gap-2">
                    {pushRelayCheck.reachable ? (
                      <span className="inline-flex items-center gap-1.5 font-medium text-emerald-600 dark:text-emerald-400">
                        <CheckCircle2 className="size-3.5" />
                        Relay reachable ({pushRelayCheck.latencyMs}ms · v{pushRelayCheck.version ?? '1'} ·{' '}
                        {pushRelayCheck.bundleId ?? 'com.glassgate.companion'})
                      </span>
                    ) : (
                      <span className="inline-flex items-center gap-1.5 text-destructive">
                        <AlertTriangle className="size-3.5" />
                        {pushRelayCheck.error ?? 'Relay unreachable'}
                      </span>
                    )}
                  </div>
                )}

                {pushConfigMessage && (
                  <p className="text-xs text-emerald-600 dark:text-emerald-400">{pushConfigMessage}</p>
                )}
                {pushConfigError && (
                  <p className="text-xs text-destructive" role="alert">
                    {pushConfigError}
                  </p>
                )}
              </div>
            </Card>
          )}

          {instanceSettings?.isInstanceOwner && onUpdateInstanceSettings ? (
            <Card className="overflow-hidden">
              <div className="flex flex-wrap items-center justify-between gap-3 border-b border-border px-5 py-4">
                <div>
                  <div className="flex items-center gap-2">
                    <h2 className="text-sm font-semibold">Instance Signups</h2>
                    <Badge variant={instanceSettings.allowPublicSignup ? 'outline' : 'secondary'}>
                      {instanceSettings.allowPublicSignup ? 'Open' : 'Invite / Allowlist only'}
                    </Badge>
                  </div>
                  <p className="text-xs text-muted-foreground">
                    Control who can create a brand-new account on this Glassgate instance ({instanceSettings.totalUsers ?? 1}{' '}
                    {(instanceSettings.totalUsers ?? 1) === 1 ? 'user' : 'users'} registered). Single-use invite links work even when public signups are disabled.
                  </p>
                </div>
                <Button
                  type="button"
                  size="sm"
                  variant={instanceSettings.allowPublicSignup ? 'default' : 'outline'}
                  disabled={savingInstancePolicy}
                  onClick={async () => {
                    setSavingInstancePolicy(true);
                    setInstancePolicyMsg(null);
                    try {
                      await onUpdateInstanceSettings({
                        allowPublicSignup: !instanceSettings.allowPublicSignup,
                      });
                      setInstancePolicyMsg(
                        !instanceSettings.allowPublicSignup
                          ? 'Public signups enabled.'
                          : 'Public signups disabled. Existing accounts and invite links still work.',
                      );
                    } catch (err) {
                      setInstancePolicyMsg(err instanceof Error ? err.message : 'Update failed');
                    } finally {
                      setSavingInstancePolicy(false);
                    }
                  }}
                >
                  {instanceSettings.allowPublicSignup ? 'Disable public signups' : 'Enable public signups'}
                </Button>
              </div>

              <form
                onSubmit={async (e) => {
                  e.preventDefault();
                  setSavingInstancePolicy(true);
                  setInstancePolicyMsg(null);
                  try {
                    const parsedEmails = allowlistInput
                      .split(',')
                      .map((s) => s.trim().toLowerCase())
                      .filter(Boolean);
                    await onUpdateInstanceSettings({
                      allowedSignupEmails: parsedEmails,
                    });
                    setInstancePolicyMsg('Saved approved signup emails.');
                  } catch (err) {
                    setInstancePolicyMsg(err instanceof Error ? err.message : 'Unable to save emails');
                  } finally {
                    setSavingInstancePolicy(false);
                  }
                }}
                className="flex flex-col gap-3 px-5 py-4"
              >
                <div className="flex flex-col gap-1.5">
                  <Label htmlFor="allowed-signup-emails" className="text-xs">
                    Approved signup emails (optional allowlist)
                  </Label>
                  <div className="flex flex-col gap-2 sm:flex-row">
                    <Input
                      id="allowed-signup-emails"
                      value={allowlistInput}
                      onChange={(e) => setAllowlistInput(e.target.value)}
                      placeholder="teammate@company.com, admin@company.com"
                      className="flex-1 text-xs font-mono"
                    />
                    <Button type="submit" size="sm" variant="outline" disabled={savingInstancePolicy}>
                      {savingInstancePolicy ? 'Saving...' : 'Save allowlist'}
                    </Button>
                  </div>
                  <p className="text-[11px] text-muted-foreground">
                    When public signups are disabled, only emails listed here
                    {instanceSettings.envAdminEmails && instanceSettings.envAdminEmails.length > 0
                      ? ` (plus env GLASSGATE_ADMIN_EMAILS: ${instanceSettings.envAdminEmails.join(', ')})`
                      : ''}{' '}
                    can self-register. Leave empty to lock down self-signup and onboard teammates via People invite links.
                  </p>
                  {instancePolicyMsg && <p className="text-xs text-muted-foreground">{instancePolicyMsg}</p>}
                </div>
              </form>
            </Card>
          ) : null}
        </div>
        </>
      )}

      {/* BACKUP & RESTORE */}
      {activeTab === 'backup' && (
        <div className="flex flex-col gap-6" data-testid="backup-settings-panel">
          {!canManageBackup ? (
            <Alert className="text-xs">
              Only Owners can export or restore configuration backups.
            </Alert>
          ) : (
            <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
              {/* Export Configuration Backup */}
              <Card className="flex flex-col justify-between gap-4 p-5">
                <div className="flex flex-col gap-4">
                  <div className="flex items-start justify-between gap-3">
                    <div>
                      <div className="flex items-center gap-2">
                        <Download className="size-4 text-primary" />
                        <h2 className="text-sm font-semibold">Export Configuration Backup</h2>
                      </div>
                      <p className="mt-1 text-xs text-muted-foreground">
                        Download a portable JSON snapshot of your rules, profiles, firewall hooks, vaults, and skills.
                      </p>
                    </div>
                    <Badge variant="secondary" className="shrink-0 text-[10px]">
                      Zero secrets
                    </Badge>
                  </div>

                  <div className="flex flex-col gap-2">
                    <Label className="text-xs">Included sections</Label>
                    <div className="grid grid-cols-1 gap-2 sm:grid-cols-2 rounded-lg border border-border bg-muted/20 p-3">
                      {(
                        [
                          { key: 'guardrails', label: 'Guardrails & safety ceiling' },
                          { key: 'policy', label: 'Policy rules' },
                          { key: 'profiles', label: 'Permission profiles' },
                          { key: 'firewall', label: 'Firewall config & hooks' },
                          { key: 'memoryVaults', label: 'Memory vaults' },
                          { key: 'skills', label: 'Inert skills (SKILL.md)' },
                          ...(isInstanceOwner
                            ? [{ key: 'instanceSettings' as const, label: 'Signup policy' }]
                            : []),
                          { key: 'memories', label: 'Memories (excludes flagged secrets)' },
                        ] as Array<{ key: keyof BackupSections; label: string }>
                      ).map((item) => (
                        <label
                          key={item.key}
                          className="flex items-center gap-2 text-xs text-foreground cursor-pointer select-none"
                        >
                          <Switch
                            checked={exportSections[item.key]}
                            onCheckedChange={(checked) =>
                              setExportSections((prev) => ({ ...prev, [item.key]: checked }))
                            }
                          />
                          <span>{item.label}</span>
                        </label>
                      ))}
                    </div>
                  </div>

                  <p className="text-[11px] leading-relaxed text-muted-foreground">
                    Credentials, OAuth tokens, passkeys, API keys, and firewall webhook secrets are never exported.
                  </p>
                </div>

                <div className="flex flex-col gap-2">
                  {exportError && (
                    <Alert variant="destructive" className="py-2 text-xs">
                      {exportError}
                    </Alert>
                  )}
                  {exportedBundle && (
                    <div className="rounded-lg border border-border bg-muted/30 px-3 py-2 text-xs flex flex-wrap items-center justify-between gap-2">
                      <span className="inline-flex items-center gap-1.5 font-medium text-emerald-600 dark:text-emerald-400">
                        <CheckCircle2 className="size-3.5" />
                        Backup downloaded
                      </span>
                      <span className="font-mono text-[11px] text-muted-foreground">
                        sha256:{exportedBundle.checksumSha256?.slice(0, 12)}…
                      </span>
                    </div>
                  )}
                  <Button
                    type="button"
                    size="sm"
                    disabled={exportingBackup || !onExportBackup}
                    onClick={() => void handleExportDownload()}
                    data-testid="export-backup-btn"
                  >
                    <Download className="size-3.5" />
                    {exportingBackup ? 'Preparing backup...' : 'Download backup JSON'}
                  </Button>
                </div>
              </Card>

              {/* Import & Restore Backup */}
              <Card className="flex flex-col justify-between gap-4 p-5">
                <div className="flex flex-col gap-4">
                  <div>
                    <div className="flex items-center gap-2">
                      <Upload className="size-4 text-primary" />
                      <h2 className="text-sm font-semibold">Import &amp; Restore Backup</h2>
                    </div>
                    <p className="mt-1 text-xs text-muted-foreground">
                      Preview differences with a dry run before applying rules, profiles, or settings.
                    </p>
                  </div>

                  <div className="flex flex-col gap-2">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <Label htmlFor="backup-file-input" className="text-xs">
                        Backup JSON file
                      </Label>
                      {importFileName && (
                        <span className="inline-flex items-center gap-1 text-[11px] font-mono text-muted-foreground">
                          <FileJson className="size-3" />
                          {importFileName}
                        </span>
                      )}
                    </div>
                    <Input
                      id="backup-file-input"
                      type="file"
                      accept="application/json,.json"
                      className="h-9 text-xs cursor-pointer"
                      onChange={async (e) => {
                        const file = e.target.files?.[0];
                        if (!file) return;
                        setImportFileName(file.name);
                        const text = await file.text();
                        setImportJsonText(text);
                      }}
                    />
                    <Textarea
                      aria-label="Backup JSON payload"
                      value={importJsonText}
                      onChange={(e) => setImportJsonText(e.target.value)}
                      placeholder='Paste a "glassgate.backup.v1" JSON bundle or choose a file above...'
                      rows={4}
                      className="font-mono text-[11px]"
                    />
                    {parsedImportBundle.error && (
                      <p className="text-xs text-destructive">{parsedImportBundle.error}</p>
                    )}
                    {parsedImportBundle.bundle && (
                      <div className="flex flex-wrap items-center gap-2 rounded-lg border border-border bg-muted/25 px-3 py-2 text-[11px]">
                        <Badge variant="outline" className="font-mono text-[10px]">
                          {parsedImportBundle.bundle.format}
                        </Badge>
                        <span className="text-muted-foreground">
                          Exported {new Date(parsedImportBundle.bundle.exportedAt).toLocaleString()}
                        </span>
                      </div>
                    )}
                  </div>

                  {parsedImportBundle.bundle && (
                    <div className="flex flex-col gap-3 rounded-lg border border-border bg-muted/15 p-3">
                      <div className="flex flex-col gap-1.5">
                        <Label htmlFor="import-mode" className="text-xs">
                          Restore mode
                        </Label>
                        <Select
                          id="import-mode"
                          value={importMode}
                          onChange={(e) => setImportMode(e.target.value as 'merge' | 'replace')}
                          className="h-8 text-xs"
                        >
                          <option value="merge">Merge (preserve existing extras)</option>
                          <option value="replace">Replace (overwrite policy &amp; profiles)</option>
                        </Select>
                      </div>

                      <div className="grid grid-cols-2 gap-1.5 pt-1 border-t border-border/60">
                        {(
                          [
                            { key: 'guardrails', label: 'Guardrails' },
                            { key: 'policy', label: 'Policy rules' },
                            { key: 'profiles', label: 'Profiles' },
                            { key: 'firewall', label: 'Firewall' },
                            { key: 'memoryVaults', label: 'Memory vaults' },
                            { key: 'skills', label: 'Skills' },
                            ...(isInstanceOwner
                              ? [{ key: 'instanceSettings' as const, label: 'Signup policy' }]
                              : []),
                            { key: 'memories', label: 'Memories' },
                          ] as Array<{ key: keyof BackupSections; label: string }>
                        ).map((item) => (
                          <label
                            key={item.key}
                            className="flex items-center gap-2 text-[11px] text-muted-foreground cursor-pointer select-none"
                          >
                            <input
                              type="checkbox"
                              checked={importSections[item.key]}
                              onChange={(e) =>
                                setImportSections((prev) => ({ ...prev, [item.key]: e.target.checked }))
                              }
                              className="size-3.5 accent-primary"
                            />
                            <span>{item.label}</span>
                          </label>
                        ))}
                      </div>

                      <label className="flex items-center gap-2 text-[11px] text-muted-foreground cursor-pointer select-none">
                        <input
                          type="checkbox"
                          checked={allowUnverifiedChecksum}
                          onChange={(e) => setAllowUnverifiedChecksum(e.target.checked)}
                          className="size-3.5 accent-primary"
                        />
                        <span>Allow manually edited bundles (override checksum check)</span>
                      </label>
                    </div>
                  )}
                </div>

                <div className="flex flex-col gap-2.5">
                  {importError && (
                    <Alert variant="destructive" className="py-2 text-xs">
                      {importError}
                    </Alert>
                  )}

                  {importPreview && (
                    <div
                      className="rounded-lg border border-border bg-muted/30 p-3 text-xs flex flex-col gap-2"
                      data-testid="import-preview-summary"
                    >
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <span className="inline-flex items-center gap-1.5 font-semibold">
                          <ShieldCheck className="size-3.5 text-primary" />
                          {importResult ? 'Restore applied' : 'Dry-run preview'}
                        </span>
                        <Badge
                          variant={importPreview.checksumStatus === 'valid' ? 'secondary' : 'outline'}
                          className="text-[10px]"
                        >
                          Checksum: {importPreview.checksumStatus}
                        </Badge>
                      </div>
                      {importPreview.instanceSettingsApplied && (
                        <div className="text-[11px] text-muted-foreground">
                          Signup policy {importResult ? 'updated' : 'will be updated'}.
                        </div>
                      )}
                      <div className="flex flex-col gap-1.5">
                        {importPreview.workspaces.map((ws) => (
                          <div
                            key={`${ws.sourceSlug}-${ws.workspaceSlug}`}
                            className="rounded border border-border/70 bg-background/60 px-2.5 py-2 flex flex-col gap-1"
                          >
                            {ws.reason ? (
                              <span className="text-[11px] text-muted-foreground">{ws.reason}</span>
                            ) : (
                              <span className="text-[11px] text-muted-foreground">
                                Policy: {ws.policy.applied ? `${ws.policy.ruleCount} rules` : 'unchanged'} · Profiles: +
                                {ws.profiles.created}/~{ws.profiles.updated}/-{ws.profiles.deleted} · Firewall:{' '}
                                {ws.firewall.applied ? `${ws.firewall.hookCount} hooks` : 'unchanged'} · Vaults: +
                                {ws.memoryVaults.created}/~{ws.memoryVaults.updated} · Skills: {ws.skills.upserted}
                                {ws.memories.imported > 0 ? ` · Memories: +${ws.memories.imported}` : ''}
                              </span>
                            )}
                            {ws.policy.riskFindings.length > 0 && (
                              <div className="mt-1 flex flex-col gap-1">
                                {ws.policy.riskFindings.map((rf, idx) => (
                                  <div
                                    key={`${rf.code}-${idx}`}
                                    className="flex items-start gap-1.5 text-[11px] text-amber-600 dark:text-amber-400"
                                  >
                                    <AlertTriangle className="size-3 shrink-0 mt-0.5" />
                                    <span>{rf.message}</span>
                                  </div>
                                ))}
                              </div>
                            )}
                          </div>
                        ))}
                      </div>
                    </div>
                  )}

                  <div className="flex flex-wrap items-center gap-2">
                    <Button
                      type="button"
                      size="sm"
                      variant="outline"
                      disabled={!parsedImportBundle.bundle || previewingImport || applyingImport || !onImportBackup}
                      onClick={() => void handleRunImport(true)}
                      data-testid="preview-import-btn"
                    >
                      {previewingImport ? 'Checking...' : 'Preview (dry run)'}
                    </Button>
                    <Button
                      type="button"
                      size="sm"
                      variant={importMode === 'replace' ? 'destructive' : 'default'}
                      disabled={!parsedImportBundle.bundle || previewingImport || applyingImport || !onImportBackup}
                      onClick={() => void handleRunImport(false)}
                      data-testid="apply-import-btn"
                    >
                      <Upload className="size-3.5" />
                      {applyingImport ? 'Restoring...' : 'Apply restore'}
                    </Button>
                  </div>
                </div>
              </Card>
            </div>
          )}
        </div>
      )}

      {/* DIAGNOSTICS */}
      {activeTab === 'diagnostics' && (
        <div className="flex flex-col gap-6">
          <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
            {/* Test Notification */}
            <Card className="flex flex-col justify-between gap-4 p-5">
              <div className="flex flex-col gap-1.5">
                <div className="flex items-center gap-2">
                  <BellRing className="size-4 text-primary" />
                  <h2 className="text-sm font-semibold">Test Push Notification</h2>
                </div>
                <p className="text-xs text-muted-foreground">
                  Pings paired iPhone / Mac companions via APNs &amp; live SSE so you can verify notification delivery before real approvals fire.
                </p>
              </div>

              {pushResult && (
                <div className="rounded-lg border border-border bg-muted/30 p-3 text-xs flex flex-col gap-1.5">
                  <div className="flex items-center justify-between">
                    <span className="text-muted-foreground">Paired active devices</span>
                    <Badge variant="outline">{pushResult.activeDevicesCount}</Badge>
                  </div>
                  <div className="flex items-center justify-between">
                    <span className="text-muted-foreground">Push subscriptions</span>
                    <Badge variant={pushResult.pushSubscriptionsCount > 0 ? 'secondary' : 'outline'}>
                      {pushResult.pushSubscriptionsCount}
                    </Badge>
                  </div>
                  {(!hostedMode || isInstanceOwner) && (
                    <div className="flex items-center justify-between">
                      <span className="text-muted-foreground">iPhone push (APNs)</span>
                      <Badge variant={pushResult.apnsConfigured ? 'secondary' : 'outline'}>
                        {pushResult.apnsConfigured
                          ? pushResult.pushMode === 'relay'
                            ? `Push Relay${pushResult.relayHost ? ` (${pushResult.relayHost})` : ''}`
                            : 'Direct APNs'
                          : 'Off on this server'}
                      </Badge>
                    </div>
                  )}
                  {!hostedMode && !pushResult.apnsConfigured && (
                    <div className="flex flex-col gap-2 pt-1">
                      <p className="text-[11px] leading-relaxed text-muted-foreground">
                        iPhone notifications are off on this server. Turn on Push Relay in General Settings to get
                        lock-screen alerts with the App Store iPhone app.
                      </p>
                      {isInstanceOwner && (
                        <div>
                          <Button
                            type="button"
                            size="sm"
                            variant="outline"
                            onClick={() => setActiveTab('general')}
                          >
                            <BellRing className="size-3.5" />
                            Turn on in General Settings
                          </Button>
                        </div>
                      )}
                    </div>
                  )}
                  <div className="flex items-center justify-between">
                    <span className="text-muted-foreground">Live SSE ping</span>
                    <span className="inline-flex items-center gap-1 font-medium text-emerald-600 dark:text-emerald-400">
                      <CheckCircle2 className="size-3.5" />
                      Sent
                    </span>
                  </div>
                  {(!hostedMode || isInstanceOwner) && pushResult.lastApnsJob && (
                    <div className="flex items-center justify-between gap-2 pt-1 border-t border-border/60">
                      <span className="text-muted-foreground">Last worker APNs job</span>
                      <span className={pushResult.lastApnsJob.last_error ? 'text-destructive font-mono text-[11px] truncate max-w-[160px] sm:max-w-[220px]' : 'text-foreground font-mono text-[11px]'} title={pushResult.lastApnsJob.last_error ?? pushResult.lastApnsJob.status}>
                        {pushResult.lastApnsJob.last_error ? `Failed: ${pushResult.lastApnsJob.last_error}` : pushResult.lastApnsJob.status}
                      </span>
                    </div>
                  )}
                </div>
              )}

              <div className="flex flex-wrap items-center gap-2">
                <Button
                  type="button"
                  variant="outline"
                  size="sm"
                  className="flex-1"
                  disabled={testingPush || !onTestNotification}
                  onClick={async () => {
                    if (!onTestNotification) return;
                    setTestingPush(true);
                    setTestError(null);
                    try {
                      const res = await onTestNotification();
                      setPushResult(res);
                    } catch (err) {
                      setTestError(err instanceof Error ? err.message : 'Notification test failed');
                    } finally {
                      setTestingPush(false);
                    }
                  }}
                >
                  <BellRing className="size-3.5" />
                  {testingPush ? 'Sending ping...' : 'Send test notification'}
                </Button>
                {browserNotifPerm !== 'unsupported' && browserNotifPerm !== 'granted' && (
                  <Button
                    type="button"
                    variant="ghost"
                    size="sm"
                    onClick={async () => {
                      if (typeof window === 'undefined' || !('Notification' in window)) return;
                      const perm = await window.Notification.requestPermission();
                      setBrowserNotifPerm(perm);
                    }}
                  >
                    Enable browser alerts
                  </Button>
                )}
              </div>
            </Card>

            {/* Test Approval */}
            <Card className="flex flex-col justify-between gap-4 p-5">
              <div className="flex flex-col gap-1.5">
                <div className="flex items-center gap-2">
                  <CheckCircle2 className="size-4 text-primary" />
                  <h2 className="text-sm font-semibold">Send Test Approval</h2>
                </div>
                <p className="text-xs text-muted-foreground">
                  Creates a harmless pending approval request (<code className="font-mono">glassgate.test.approval</code>) so you can test Face ID / Touch ID on your iPhone, Mac menu bar, or Cockpit.
                </p>
              </div>

              {approvalTestResult && (
                <div className="rounded-lg border border-border bg-muted/30 p-3 text-xs flex flex-col gap-1">
                  <div className="flex items-center justify-between">
                    <span className="font-medium text-emerald-600 dark:text-emerald-400">Test approval queued</span>
                    <span className="font-mono text-[11px] text-muted-foreground">
                      {approvalTestResult.approvalId.slice(0, 8)}…
                    </span>
                  </div>
                  <span className="text-muted-foreground">
                    Check Approvals in the sidebar or your paired iPhone / Mac app to approve or deny it.
                  </span>
                </div>
              )}

              <Button
                type="button"
                size="sm"
                disabled={testingApproval || !onTestApproval}
                onClick={async () => {
                  if (!onTestApproval) return;
                  setTestingApproval(true);
                  setTestError(null);
                  try {
                    const res = await onTestApproval();
                    setApprovalTestResult(res);
                  } catch (err) {
                    setTestError(err instanceof Error ? err.message : 'Approval test failed');
                  } finally {
                    setTestingApproval(false);
                  }
                }}
              >
                <Play className="size-3.5" />
                {testingApproval ? 'Dispatching...' : 'Send test approval'}
              </Button>
            </Card>
          </div>

          {testError && <Alert variant="destructive" className="py-2 text-xs">{testError}</Alert>}

          {/* Policy Rule Inspector & Simulator */}
          <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
            <Card className="lg:col-span-7">
              <CardHeader className="pb-4">
                <CardTitle className="text-sm">{policy ? policy.name : 'Safety rules'}</CardTitle>
                <CardDescription className="text-xs">
                  Anything not explicitly allowed is blocked automatically.
                </CardDescription>
              </CardHeader>
              <CardContent className="flex flex-col gap-2">
                {!policy || policy.rules.length === 0 ? (
                  <p className="text-xs text-muted-foreground">Default safety rules are active.</p>
                ) : (
                  policy.rules.map((r) => (
                    <div
                      key={r.id}
                      className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-border bg-muted/30 px-3.5 py-2.5"
                    >
                      <div className="flex flex-col gap-0.5">
                        <span className="text-xs font-medium">{r.description || r.action}</span>
                        {r.description && <span className="font-mono text-[11px] text-muted-foreground">{r.action}</span>}
                      </div>
                      <Badge variant={r.effect === 'deny' ? 'destructive' : r.effect === 'allow' ? 'secondary' : 'outline'}>
                        {r.effect === 'require_approval' ? 'Ask me first' : r.effect === 'allow' ? 'Allowed' : 'Blocked'}
                      </Badge>
                    </div>
                  ))
                )}
              </CardContent>
            </Card>

            <Card className="lg:col-span-5">
              <CardHeader className="pb-4">
                <CardTitle className="text-sm">Simulate a policy rule</CardTitle>
                <CardDescription className="text-xs">
                  Checks your rules and safety ceiling. Profiles, per-agent overrides, and the firewall can still add
                  an approval or a block on top.
                </CardDescription>
              </CardHeader>
              <CardContent className="flex flex-col gap-3">
                <form
                  onSubmit={async (e) => {
                    e.preventDefault();
                    const targetAgent = evalAgentId || agents[0]?.id;
                    if (!targetAgent) return;
                    setEvalError(null);
                    try {
                      const res = await onEvaluatePolicy({
                        agentId: targetAgent,
                        action: evalAction,
                        destination: evalDest,
                      });
                      setEvalResult(res);
                    } catch (err) {
                      setEvalResult(null);
                      setEvalError(err instanceof Error ? err.message : 'Simulation failed.');
                    }
                  }}
                  className="flex flex-col gap-3"
                >
                  <div className="flex flex-col gap-1.5">
                    <Label>AI agent</Label>
                    <Select
                      value={evalAgentId || agents[0]?.id || ''}
                      onChange={(e) => setEvalAgentId(e.target.value)}
                    >
                      {agents.map((a) => (
                        <option key={a.id} value={a.id}>
                          {a.name} ({a.status})
                        </option>
                      ))}
                    </Select>
                  </div>
                  <div className="flex flex-col gap-1.5">
                    <Label>Action</Label>
                    <Input
                      value={evalAction}
                      onChange={(e) => setEvalAction(e.target.value)}
                      className="font-mono text-xs"
                    />
                  </div>
                  <div className="flex flex-col gap-1.5">
                    <Label>Destination</Label>
                    <Input
                      value={evalDest}
                      onChange={(e) => setEvalDest(e.target.value)}
                      className="font-mono text-xs"
                    />
                  </div>
                  <Button type="submit" disabled={agents.length === 0}>
                    <Play />
                    Test Decision
                  </Button>
                </form>

                {evalError && (
                  <p className="text-xs text-destructive" role="alert">
                    {evalError}
                  </p>
                )}
                {evalResult && (
                  <div className="rounded-lg border border-border bg-muted/40 p-3 text-xs flex flex-col gap-1">
                    <div className="flex items-center justify-between">
                      <span className="text-muted-foreground">Decision</span>
                      <Badge variant={evalResult.effect === 'deny' ? 'destructive' : 'secondary'}>
                        {POLICY_DECISION_LABELS[evalResult.effect] ?? evalResult.effect}
                      </Badge>
                    </div>
                    <span className="text-muted-foreground">
                      {POLICY_REASON_LABELS[evalResult.reasonCode] ?? evalResult.reasonCode}
                    </span>
                    <span className="font-mono text-[11px] text-muted-foreground">
                      {evalResult.reasonCode}
                      {evalResult.matchedRuleId ? ` · rule ${evalResult.matchedRuleId}` : ''}
                    </span>
                  </div>
                )}
              </CardContent>
            </Card>
          </div>
        </div>
      )}

      {/* ABOUT */}
      {activeTab === 'about' && (
        <div className="flex flex-col gap-6">
          <Card className="overflow-hidden" data-testid="oss-notices-card">
            <div className="flex flex-wrap items-center justify-between gap-3 border-b border-border px-5 py-4">
              <div className="flex items-center gap-2.5">
                <Scale className="size-4 text-muted-foreground" />
                <div>
                  <h2 className="text-sm font-semibold">
                    {hostedMode ? 'About' : 'About & Open-Source Notices'}
                  </h2>
                  <p className="text-xs text-muted-foreground">
                    {hostedMode
                      ? 'Version, copyright, and third-party software attributions.'
                      : 'Copyright, license terms, and third-party software attributions.'}
                  </p>
                </div>
              </div>
              <div className="flex items-center gap-2">
                <Badge variant="outline" className="font-mono text-[11px]" data-testid="about-version-badge">
                  v{versionInfo.version}
                </Badge>
                {!hostedMode && versionInfo.commitSha && (
                  <Badge variant="outline" className="font-mono text-[11px] text-muted-foreground">
                    {versionInfo.commitSha}
                  </Badge>
                )}
                {!hostedMode && (
                  <Badge variant="secondary" className="text-[11px]">
                    AGPL-3.0-only
                  </Badge>
                )}
              </div>
            </div>

            <div className="divide-y divide-border">
              <div className="flex flex-wrap items-center justify-between gap-3 px-5 py-3.5">
                <div>
                  <div className="text-sm font-medium">Copyright</div>
                  <div className="text-xs text-muted-foreground">
                    {hostedMode ? (
                      <>Copyright &copy; 2026 Markus Haug. All rights reserved.</>
                    ) : (
                      <>
                        Copyright &copy; 2026 Markus Haug — see <code className="font-mono">NOTICE</code> and{' '}
                        <code className="font-mono">LICENSING.md</code> for license details and third-party attributions.
                      </>
                    )}
                  </div>
                </div>
                <span className="text-xs text-muted-foreground">Glassgate</span>
              </div>

              {!hostedMode && (
                <div className="px-5 py-3.5" data-testid="agpl-license-section">
                  <div className="text-sm font-medium">License &amp; Corresponding Source (AGPL-3.0-only)</div>
                  <p className="mt-0.5 text-xs leading-relaxed text-muted-foreground">
                    Licensed under the GNU Affero General Public License v3.0 only (
                    <code className="font-mono">AGPL-3.0-only</code>). Provided on an &ldquo;AS IS&rdquo; basis with NO
                    WARRANTY of any kind. Licensees may copy, modify, and convey this software under the terms of{' '}
                    <code className="font-mono">LICENSE</code>.
                  </p>
                  <div className="mt-2 flex flex-wrap items-center gap-3 text-xs">
                    <a
                      href={getRuntimeSourceUrl()}
                      target="_blank"
                      rel="noopener noreferrer"
                      className="font-medium text-foreground underline underline-offset-2 hover:text-primary"
                    >
                      Download Corresponding Source
                    </a>
                    <a
                      href="https://www.gnu.org/licenses/agpl-3.0.en.html"
                      target="_blank"
                      rel="noopener noreferrer"
                      className="text-muted-foreground underline underline-offset-2 hover:text-foreground"
                    >
                      Read GNU AGPL-3.0 License
                    </a>
                  </div>
                </div>
              )}

              <div className="px-5 py-3.5">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div>
                    <div className="text-sm font-medium">Anonymous Usage Telemetry</div>
                    <p className="mt-0.5 text-xs leading-relaxed text-muted-foreground">
                      Measures aggregate feature usage without collecting PII, secrets, URLs, prompts, or memory contents.
                      {!hostedMode && (
                        <>
                          {' '}
                          Opt out instance-wide with <code className="font-mono">GLASSGATE_TELEMETRY=false</code> or{' '}
                          <code className="font-mono">DO_NOT_TRACK=1</code>.
                        </>
                      )}
                    </p>
                  </div>
                  <div className="flex items-center gap-2">
                    <Badge variant={telemetryCfg?.enabled && !browserTelemetryOptOut ? 'secondary' : 'outline'}>
                      {telemetryCfg?.optedOut
                        ? hostedMode
                          ? 'Opted out'
                          : 'Opted out (env)'
                        : !telemetryCfg?.enabled
                          ? 'Inactive'
                          : browserTelemetryOptOut
                            ? 'Opted out (browser)'
                            : 'Active (anonymous)'}
                    </Badge>
                    {telemetryCfg?.enabled && (
                      <Button
                        type="button"
                        size="sm"
                        variant="outline"
                        onClick={() => {
                          const next = !browserTelemetryOptOut;
                          setBrowserTelemetryOptOut(next);
                          setBrowserTelemetryOptOutState(next);
                        }}
                      >
                        {browserTelemetryOptOut ? 'Re-enable in browser' : 'Opt out in browser'}
                      </Button>
                    )}
                  </div>
                </div>
              </div>

              <div className="px-5 py-3.5">
                <button
                  type="button"
                  onClick={() => setShowOssNotices((v) => !v)}
                  aria-expanded={showOssNotices}
                  className="flex w-full items-center justify-between text-left cursor-pointer"
                >
                  <div>
                    <div className="text-sm font-medium">Third-party open-source software</div>
                    <div className="text-xs text-muted-foreground">
                      Permissive open-source packages and adapted algorithms included in Glassgate.
                    </div>
                  </div>
                  {showOssNotices ? (
                    <ChevronUp className="size-4 shrink-0 text-muted-foreground" />
                  ) : (
                    <ChevronDown className="size-4 shrink-0 text-muted-foreground" />
                  )}
                </button>

                {showOssNotices && (
                  <div className="mt-3 flex flex-col gap-2">
                    <div className="divide-y divide-border rounded-lg border border-border bg-muted/25">
                      {OSS_NOTICES.map((item) => (
                        <div
                          key={item.name}
                          className="flex flex-wrap items-start justify-between gap-2 px-3.5 py-2.5 text-xs"
                        >
                          <div className="min-w-0 flex-1">
                            <div className="font-medium text-foreground">{item.name}</div>
                            <div className="mt-0.5 text-muted-foreground">{item.note}</div>
                          </div>
                          <Badge variant="outline" className="shrink-0 font-mono text-[10px]">
                            {item.license}
                          </Badge>
                        </div>
                      ))}
                    </div>
                    <p className="text-[11px] text-muted-foreground">
                      Includes third-party software licensed under Apache-2.0, MIT, ISC, BSD-2-Clause, BSD-3-Clause,
                      MPL-2.0, LGPL-3.0-or-later, and CC-BY-4.0 licenses
                      {hostedMode ? '.' : <> — see <code className="font-mono">NOTICE</code>.</>}
                    </p>
                  </div>
                )}
              </div>
            </div>
          </Card>

          {!hostedMode && (
            <div className="flex items-center justify-between border-t border-border pt-4 text-xs text-muted-foreground">
              <span>Brand mark &amp; SVG export</span>
              <Link href="/logo-playground" className="font-medium text-foreground hover:underline">
                Open Brand Kit
              </Link>
            </div>
          )}
        </div>
      )}
    </section>
  );
}
