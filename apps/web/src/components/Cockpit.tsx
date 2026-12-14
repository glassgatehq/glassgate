'use client';

import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import type { BackupBundle, ImportBackupResponse } from '@glassgate/contracts/api';
import {
  AlertTriangle,
  Bot,
  Check,
  CheckCircle2,
  ChevronsUpDown,
  Command,
  Database,
  Download,
  Eye,
  Home,
  Laptop,
  Library,
  LogOut,
  Menu,
  Moon,
  Radio,
  Settings,
  Shield,
  ShieldAlert,
  Smartphone,
  Store,
  Sun,
  User,
  Users,
  X,
} from 'lucide-react';
import { BrandMark, BrandWordmark } from './ui/BrandIcon';
import { startAuthentication, startRegistration } from '@simplewebauthn/browser';
import {
  apiFetch,
  ApiError,
  getApiBase,
  getCachedRuntimeHostedMode,
  getCachedRuntimeVersionInfo,
  getRuntimeHostedMode,
  getRuntimeVersionInfo,
  type RuntimeVersionInfo,
} from '../lib/api';
import { formatBrowserTitle, resolveTabTitle } from '../lib/page-title';
import {
  consumeGoogleAuthErrorFromUrl,
  openGoogleOAuthPopup,
  startGoogleOAuthRedirect,
} from '../lib/google-auth';
import { trackWebEvent } from '../lib/telemetry';
import { computeOnboardingProgress, type OnboardingMode } from '../lib/onboarding-prompts';
import { formatPasskeyError } from '../lib/webauthn';
import {
  detectClientPlatform,
  prefetchDownloadsInfo,
  type DetectedPlatform,
} from '../lib/downloads';
import { BrandLoadingScreen } from './BrandLoadingScreen';
import { ClientSnippetModal, type ClientFormat } from './ClientSnippetModal';
import { CommandPalette } from './CommandPalette';
import { groupConnectionsByApp } from '../lib/connection-identity';
import { DownloadAppsModal } from './DownloadAppsModal';
import { LoginScreen, type PublicAuthConfig } from './LoginScreen';
import { OnboardingDock, QuickStartProgressRing } from './OnboardingDock';
import type {
  AgentItem,
  ApprovalItem,
  BusAgentStatusItem,
  BusEventItem,
  CockpitScope,
  ConnectionItem,
  DeviceItem,
  EventSubscriptionItem,
  FirewallConnectionBoundary,
  FlaggedToolItem,
  HandoffPermissionsPayload,
  HarnessItem,
  HeldDeliveryItem,
  InstancePushSettings,
  MemoryEntitySummary,
  MemoryItem,
  MemoryVaultItem,
  NavTab,
  PasskeySummary,
  PermissionProfileItem,
  PolicyRecord,
  PushRelayCheckResult,
  ReceiptItem,
  SecurityState,
  SkillItem,
  UserDeviceItem,
  Workspace,
  WorkspaceInvite,
  WorkspaceMember,
  WorkspaceOverviewSummary,
  WorkspaceToolItem,
} from './types';
import { Badge } from './ui/badge';
import { Button } from './ui/button';
import { Alert } from './ui/sheet';
import { ActivityView } from './views/ActivityView';
import { AgentsView } from './views/AgentsView';
import { ApprovalsView } from './views/ApprovalsView';
import { ConnectionsView, type ConnectorProvider } from './views/ConnectionsView';
import { DevicesView } from './views/DevicesView';
import { EventsBusView } from './views/EventsBusView';
import { FirewallView } from './views/FirewallView';
import { MemoryView } from './views/MemoryView';
import { OverviewView } from './views/OverviewView';
import { PeopleView } from './views/PeopleView';
import { ProfileView } from './views/ProfileView';
import { ProfilesView } from './views/ProfilesView';
import { SettingsView, type NotificationTestResult } from './views/SettingsView';
import { SkillsView } from './views/SkillsView';

const DEFAULT_WORKSPACE_ID = '20000000-0000-4000-8000-000000000001';

const VALID_TABS: NavTab[] = [
  'overview',
  'agents',
  'events',
  'profiles',
  'firewall',
  'connections',
  'activity',
  'approvals',
  'memory',
  'skills',
  'devices',
  'people',
  'profile',
  'settings',
];

function resolveInitialTab(raw?: string): NavTab {
  if (!raw) return 'overview';
  if (raw === 'privacy') return 'activity';
  if (raw === 'handoffs') return 'events';
  return VALID_TABS.includes(raw as NavTab) ? (raw as NavTab) : 'overview';
}

function buildCockpitPath(tab: NavTab): string {
  return tab === 'overview' ? '/' : `/${tab}`;
}

export function Cockpit({
  initialTab,
}: {
  initialScope?: CockpitScope;
  initialWorkspaceSlug?: string;
  initialTab?: string;
} = {}) {
  const [token, setToken] = useState<string | null>(null);
  const [user, setUser] = useState<{
    userId: string;
    email: string;
    displayName: string;
    authMethod?: string;
    hasPasskey?: boolean;
    hasGoogleAuth?: boolean;
    googleEmail?: string | null;
    passkeys?: PasskeySummary[];
    recoveryCodesRemaining?: number;
  } | null>(null);
  const [connectModalOpen, setConnectModalOpen] = useState(false);
  const [connectModalOptions, setConnectModalOptions] = useState<{
    format?: ClientFormat;
    setupTab?: 'setup' | 'prompt';
  }>({});
  const [authReady, setAuthReady] = useState(false);
  const [authError, setAuthError] = useState<string | null>(null);
  const [tab, setTab] = useState<NavTab>(() => resolveInitialTab(initialTab));
  const [mobileNavOpen, setMobileNavOpen] = useState(false);
  const [paletteOpen, setPaletteOpen] = useState(false);
  const [downloadModalOpen, setDownloadModalOpen] = useState(false);
  const [detectedPlatform, setDetectedPlatform] = useState<DetectedPlatform>('other');
  const [isDark, setIsDark] = useState(false);
  const [profileMenuOpen, setProfileMenuOpen] = useState(false);

  const [workspaces, setWorkspaces] = useState<WorkspaceOverviewSummary[]>([]);
  const [workspaceId, setWorkspaceId] = useState<string>(DEFAULT_WORKSPACE_ID);
  const [security, setSecurity] = useState<SecurityState>({ securityEpoch: 1, lockedDown: false, reason: null });
  const [harnesses, setHarnesses] = useState<HarnessItem[]>([]);
  const [globalStandaloneAgents, setGlobalStandaloneAgents] = useState<AgentItem[]>([]);
  const [globalApprovals, setGlobalApprovals] = useState<ApprovalItem[]>([]);
  const [globalFlaggedTools, setGlobalFlaggedTools] = useState<FlaggedToolItem[]>([]);
  const [agents, setAgents] = useState<AgentItem[]>([]);
  const [connections, setConnections] = useState<ConnectionItem[]>([]);
  const [approvals, setApprovals] = useState<ApprovalItem[]>([]);
  const [receipts, setReceipts] = useState<ReceiptItem[]>([]);
  const [memories, setMemories] = useState<MemoryItem[]>([]);
  const [memoryVaults, setMemoryVaults] = useState<MemoryVaultItem[]>([]);
  const [memoryEntities, setMemoryEntities] = useState<MemoryEntitySummary[]>([]);
  const [skills, setSkills] = useState<SkillItem[]>([]);
  const [devices, setDevices] = useState<DeviceItem[]>([]);
  const [userDevices, setUserDevices] = useState<UserDeviceItem[]>([]);
  const [profiles, setProfiles] = useState<PermissionProfileItem[]>([]);
  const [firewallBoundaries, setFirewallBoundaries] = useState<FirewallConnectionBoundary[]>([]);
  const [workspaceTools, setWorkspaceTools] = useState<WorkspaceToolItem[]>([]);
  const [members, setMembers] = useState<WorkspaceMember[]>([]);
  const [invites, setInvites] = useState<WorkspaceInvite[]>([]);
  const [policy, setPolicy] = useState<PolicyRecord | null>(null);
  const [eventSubscriptions, setEventSubscriptions] = useState<EventSubscriptionItem[]>([]);
  const [heldDeliveries, setHeldDeliveries] = useState<HeldDeliveryItem[]>([]);
  const [busEvents, setBusEvents] = useState<BusEventItem[]>([]);
  const [busAgents, setBusAgents] = useState<BusAgentStatusItem[]>([]);
  const [handoffPermissions, setHandoffPermissions] = useState<HandoffPermissionsPayload | null>(null);

  const [advancedReceipts, setAdvancedReceipts] = useState(false);
  const [activityAgentFilter, setActivityAgentFilter] = useState<string | null>(null);
  const [activityLimit, setActivityLimit] = useState<number | 'all'>(50);
  const activityLimitRef = React.useRef<number | 'all'>(50);
  const [activityTotalCount, setActivityTotalCount] = useState<number>(0);
  const [activityHasMore, setActivityHasMore] = useState<boolean>(false);
  const [loadingActivityLimit, setLoadingActivityLimit] = useState<boolean>(false);
  const [liveMode, setLiveMode] = useState(true);
  const [liveConnected, setLiveConnected] = useState(false);
  const [versionInfo, setVersionInfo] = useState<RuntimeVersionInfo>(() => getCachedRuntimeVersionInfo());
  const [hostedMode, setHostedMode] = useState<boolean>(() => getCachedRuntimeHostedMode());
  const [publicAuthConfig, setPublicAuthConfig] = useState<PublicAuthConfig | null>(null);
  const [settingsSubTab, setSettingsSubTab] = useState<'general' | 'backup' | 'diagnostics' | 'about'>('general');
  const [openCreateSkill, setOpenCreateSkill] = useState(false);
  const consumeCreateSkill = useCallback(() => setOpenCreateSkill(false), []);
  const [openCreateProfile, setOpenCreateProfile] = useState(false);
  const consumeCreateProfile = useCallback(() => setOpenCreateProfile(false), []);
  const [openMemoryExtract, setOpenMemoryExtract] = useState(false);
  const consumeMemoryExtract = useCallback(() => setOpenMemoryExtract(false), []);
  const [connectProvider, setConnectProvider] = useState<ConnectorProvider | null>(null);
  const consumeConnectProvider = useCallback(() => setConnectProvider(null), []);

  const [onboardingMode, setOnboardingMode] = useState<OnboardingMode>('hidden');
  const [usedDefaultProfile, setUsedDefaultProfile] = useState(false);
  const [copiedMemoryPrompt, setCopiedMemoryPrompt] = useState(false);
  const onboardingHydratedKeyRef = useRef<string | null>(null);

  const workspaceActiveHarnesses = useMemo(
    () =>
      harnesses.filter(
        (h) =>
          h.status === 'active' &&
          (h.effective_workspace_id === workspaceId ||
            h.active_workspace_id === workspaceId ||
            h.bindings.some((b) => b.workspace_id === workspaceId && b.enabled)),
      ),
    [harnesses, workspaceId],
  );
  const onboardingActiveAgentsCount = useMemo(() => {
    const harnessAgentIds = new Set(harnesses.flatMap((h) => h.bindings.map((b) => b.agent_id)));
    const standaloneActive = agents.filter((a) => a.status === 'active' && !harnessAgentIds.has(a.id));
    return workspaceActiveHarnesses.length + standaloneActive.length;
  }, [harnesses, agents, workspaceActiveHarnesses.length]);
  const onboardingActiveConnections = useMemo(
    () => connections.filter((c) => c.status === 'active'),
    [connections],
  );
  const onboardingNoteMemoriesCount = useMemo(
    () => memories.filter((m) => m.scope !== 'memory-bank').length,
    [memories],
  );
  const onboardingProgress = useMemo(
    () =>
      computeOnboardingProgress({
        activeAgentsCount: onboardingActiveAgentsCount,
        activeConnectionsCount: onboardingActiveConnections.length,
        profiles,
        noteMemoriesCount: onboardingNoteMemoriesCount,
        usedDefaultProfile,
        copiedMemoryPrompt,
      }),
    [
      onboardingActiveAgentsCount,
      onboardingActiveConnections.length,
      profiles,
      onboardingNoteMemoriesCount,
      usedDefaultProfile,
      copiedMemoryPrompt,
    ],
  );

  const persistOnboardingPrefs = useCallback(
    (
      wsId: string,
      patch: Partial<{ mode: OnboardingMode; usedDefaultProfile: boolean; copiedMemoryPrompt: boolean }>,
    ) => {
      if (typeof window === 'undefined' || !wsId) return;
      const key = `glassgate_onboarding_v1:${wsId}`;
      try {
        const raw = window.localStorage.getItem(key);
        const current = raw ? (JSON.parse(raw) as Record<string, unknown>) : {};
        const next = { ...current, ...patch };
        window.localStorage.setItem(key, JSON.stringify(next));
      } catch {
        // ignore storage errors
      }
    },
    [],
  );

  const handleOnboardingModeChange = useCallback(
    (next: OnboardingMode) => {
      setOnboardingMode(next);
      persistOnboardingPrefs(workspaceId, { mode: next });
    },
    [persistOnboardingPrefs, workspaceId],
  );

  const openConnectAgentModal = useCallback(
    (options?: { format?: ClientFormat; setupTab?: 'setup' | 'prompt' }) => {
      setConnectModalOptions(options ?? {});
      setConnectModalOpen(true);
    },
    [],
  );

  useEffect(() => {
    if (!user || !workspaceId) {
      onboardingHydratedKeyRef.current = null;
      setOnboardingMode('hidden');
      return;
    }
    const hydrateKey = `${user.userId}:${workspaceId}`;
    if (onboardingHydratedKeyRef.current === hydrateKey) return;
    onboardingHydratedKeyRef.current = hydrateKey;

    let savedMode: OnboardingMode | null = null;
    let savedDefaultProfile = false;
    let savedCopiedMemory = false;

    if (typeof window !== 'undefined') {
      try {
        const raw = window.localStorage.getItem(`glassgate_onboarding_v1:${workspaceId}`);
        if (raw) {
          const parsed = JSON.parse(raw) as {
            mode?: unknown;
            usedDefaultProfile?: unknown;
            copiedMemoryPrompt?: unknown;
          };
          if (
            parsed.mode === 'dock' ||
            parsed.mode === 'pill' ||
            parsed.mode === 'modal' ||
            parsed.mode === 'hidden'
          ) {
            savedMode = parsed.mode;
          }
          savedDefaultProfile = parsed.usedDefaultProfile === true;
          savedCopiedMemory = parsed.copiedMemoryPrompt === true;
        }
      } catch {
        // ignore storage errors
      }
    }

    setUsedDefaultProfile(savedDefaultProfile);
    setCopiedMemoryPrompt(savedCopiedMemory);

    const initialProgress = computeOnboardingProgress({
      activeAgentsCount: onboardingActiveAgentsCount,
      activeConnectionsCount: onboardingActiveConnections.length,
      profiles,
      noteMemoriesCount: onboardingNoteMemoriesCount,
      usedDefaultProfile: savedDefaultProfile,
      copiedMemoryPrompt: savedCopiedMemory,
    });

    setOnboardingMode(savedMode ?? initialProgress.defaultInitialMode);
  }, [
    user,
    workspaceId,
    onboardingActiveAgentsCount,
    onboardingActiveConnections.length,
    profiles,
    onboardingNoteMemoriesCount,
  ]);

  useEffect(() => {
    void getRuntimeHostedMode().then(setHostedMode).catch(() => {});
    void getRuntimeVersionInfo().then(setVersionInfo).catch(() => {});
    setDetectedPlatform(detectClientPlatform());
  }, []);

  useEffect(() => {
    if (typeof window === 'undefined') return;
    try {
      const savedLive = window.localStorage.getItem('glassgate_live_stream');
      if (savedLive === 'false') setLiveMode(false);

      const savedTheme = window.localStorage.getItem('glassgate_theme');
      const prefersDark =
        savedTheme === 'dark' ||
        (!savedTheme && window.matchMedia && window.matchMedia('(prefers-color-scheme: dark)').matches);
      document.documentElement.classList.toggle('dark', prefersDark);
      setIsDark(prefersDark);
    } catch {
      // ignore
    }
  }, []);

  function toggleLiveMode() {
    setLiveMode((prev) => {
      const next = !prev;
      if (typeof window !== 'undefined') {
        try {
          window.localStorage.setItem('glassgate_live_stream', String(next));
        } catch {
          // ignore
        }
      }
      if (next) void refreshAll(token, workspaceId);
      return next;
    });
  }
  const [banner, setBanner] = useState<string | null>(null);

  useEffect(() => {
    if (!banner) return;
    const t = setTimeout(() => setBanner(null), 5000);
    return () => clearTimeout(t);
  }, [banner]);

  const [newAgentCreds, setNewAgentCreds] = useState<{
    name: string;
    clientId: string;
    clientSecret: string;
    accessToken: string;
  } | null>(null);
  const [pairingOutput, setPairingOutput] = useState<{
    pairingToken: string;
    expiresAt: string;
    instanceUrl: string;
    workspaceId: string;
    deviceName: string;
    platform: 'ios' | 'macos';
    createdAt: number;
    pairedAs?: string;
    tlsSpkiPins?: string[];
    pairingUri?: string;
  } | null>(null);
  const [recoveryCodes, setRecoveryCodes] = useState<string[] | null>(null);
  const [oauthCallbackUrl, setOauthCallbackUrl] = useState<string | undefined>(undefined);
  const [catalogMeta, setCatalogMeta] = useState<
    Array<{
      provider: string;
      authMode: string;
      defaultMcpUrl?: string;
      oauthConfigured?: boolean;
      oauthSource?: 'env' | 'workspace' | null;
      oauthSetupUrl?: string;
      oauthGroup?: string;
    }>
  >([]);
  const [instanceSettings, setInstanceSettings] = useState<{
    isInstanceOwner: boolean;
    allowPublicSignup?: boolean;
    allowedSignupEmails?: string[];
    envAdminEmails?: string[];
    totalUsers?: number;
  } | null>(null);
  const [pushSettings, setPushSettings] = useState<InstancePushSettings | null>(null);

  const refreshAll = useCallback(
    async (
      activeToken: string | null,
      wsId: string,
    ) => {
      try {
        const [overviewRes, fwOverviewRes] = await Promise.all([
          apiFetch<{
            activeWorkspaceId: string | null;
            security?: SecurityState;
            workspaces: WorkspaceOverviewSummary[];
            harnesses: HarnessItem[];
            userDevices?: UserDeviceItem[];
            standaloneAgents: AgentItem[];
            approvals: ApprovalItem[];
            receipts: ReceiptItem[];
          }>('/v1/account/overview', { token: activeToken }).catch(() => null),
          apiFetch<{
            flaggedTools?: FlaggedToolItem[];
          }>('/v1/firewall/overview?scope=all', { token: activeToken }).catch(() => null),
        ]);
        if (fwOverviewRes?.flaggedTools) {
          setGlobalFlaggedTools(fwOverviewRes.flaggedTools);
        }

        let resolvedList: WorkspaceOverviewSummary[] = overviewRes?.workspaces ?? [];
        let secState: SecurityState | null = overviewRes?.security ?? null;

        if (!overviewRes) {
          const [wsRes, secRes] = await Promise.all([
            apiFetch<{ workspaces: Workspace[] }>('/v1/workspaces', { token: activeToken }),
            apiFetch<SecurityState>('/v1/security/state', { token: activeToken }),
          ]);
          secState = secRes;
          resolvedList = wsRes.workspaces.map((w) => ({
            ...w,
            activeConnections: [],
            connectionsCount: 0,
            profilesCount: 0,
            pendingApprovalsCount: 0,
            memoriesCount: 0,
            skillsCount: 0,
            devicesCount: 0,
            membersCount: 1,
            standaloneAgentsCount: 0,
          }));
        }

        const resolvedWs =
          resolvedList.find((w) => w.id === wsId) ??
          resolvedList.find((w) => w.id === overviewRes?.activeWorkspaceId) ??
          resolvedList[0];

        if (secState) setSecurity(secState);
        setWorkspaces(resolvedList);
        if (overviewRes) {
          setHarnesses(overviewRes.harnesses);
          if (overviewRes.userDevices) {
            setUserDevices(overviewRes.userDevices);
          }
          setGlobalStandaloneAgents(overviewRes.standaloneAgents);
          setGlobalApprovals(overviewRes.approvals);
        }

        const targetWsId = resolvedWs?.id;
        if (!targetWsId) return;
        if (targetWsId !== wsId) {
          setWorkspaceId(targetWsId);
        }

        const [agRes, coRes, apRes, acRes, memRes, memVaultsRes, memEntRes, skRes, devRes, polRes, profRes, fwCfgRes, toolsRes, memsRes, invRes, catRes, instRes, pushSettingsRes, evSubsRes, heldDelivRes, busEvRes, handoffPermRes] = await Promise.all([
          apiFetch<{ agents: AgentItem[] }>(`/v1/agents?workspaceId=${targetWsId}`, { token: activeToken }),
          apiFetch<{ connections: ConnectionItem[] }>(`/v1/connections?workspaceId=${targetWsId}`, { token: activeToken }),
          apiFetch<{ approvals: ApprovalItem[] }>(`/v1/approvals?workspaceId=${targetWsId}`, { token: activeToken }),
          apiFetch<{ receipts: ReceiptItem[]; totalCount?: number; hasMore?: boolean }>(
            `/v1/activity?workspaceId=${targetWsId}&limit=${activityLimitRef.current === 'all' ? 2000 : activityLimitRef.current}`,
            { token: activeToken },
          ),
          apiFetch<{ memories: MemoryItem[] }>(`/v1/memory?workspaceId=${targetWsId}`, { token: activeToken }),
          apiFetch<{ vaults: MemoryVaultItem[] }>(`/v1/memory/vaults?workspaceId=${targetWsId}`, {
            token: activeToken,
          }).catch(() => ({ vaults: [] })),
          apiFetch<{ entities: MemoryEntitySummary[] }>(`/v1/memory/entities?workspaceId=${targetWsId}`, {
            token: activeToken,
          }).catch(() => ({ entities: [] })),
          apiFetch<{ skills: SkillItem[] }>(`/v1/skills?workspaceId=${targetWsId}`, { token: activeToken }),
          apiFetch<{ devices: DeviceItem[] }>(`/v1/devices?workspaceId=${targetWsId}`, { token: activeToken }),
          apiFetch<{ policy: PolicyRecord | null }>(`/v1/policies?workspaceId=${targetWsId}`, {
            token: activeToken,
          }).catch(() => ({ policy: null })),
          apiFetch<{ profiles: PermissionProfileItem[] }>(`/v1/profiles?workspaceId=${targetWsId}`, {
            token: activeToken,
          }).catch(() => ({ profiles: [] })),
          apiFetch<{ connections?: FirewallConnectionBoundary[] }>(`/v1/firewall/config?workspaceId=${targetWsId}`, {
            token: activeToken,
          }).catch(() => ({ connections: [] })),
          apiFetch<{ tools: WorkspaceToolItem[] }>(`/v1/tools?workspaceId=${targetWsId}`, {
            token: activeToken,
          }).catch(() => ({ tools: [] })),
          apiFetch<{ members: WorkspaceMember[] }>(`/v1/workspaces/${targetWsId}/members`, {
            token: activeToken,
          }).catch(() => ({ members: [] })),
          apiFetch<{ invites: WorkspaceInvite[] }>(`/v1/workspaces/${targetWsId}/invites`, {
            token: activeToken,
          }).catch(() => ({ invites: [] })),
          apiFetch<{
            callbackUrl?: string;
            catalog?: Array<{
              provider: string;
              authMode: string;
              defaultMcpUrl?: string;
              oauthConfigured?: boolean;
              oauthSource?: 'env' | 'workspace' | null;
              oauthSetupUrl?: string;
              oauthGroup?: string;
            }>;
          }>(`/v1/connections/catalog?workspaceId=${targetWsId}`, { token: activeToken }).catch(() => ({})),
          apiFetch<{
            isInstanceOwner: boolean;
            allowPublicSignup?: boolean;
            allowedSignupEmails?: string[];
            envAdminEmails?: string[];
            totalUsers?: number;
          }>('/v1/instance/settings', { token: activeToken }).catch(() => null),
          apiFetch<InstancePushSettings>('/v1/instance/push-settings', { token: activeToken }).catch(() => null),
          apiFetch<{ subscriptions: EventSubscriptionItem[] }>(`/v1/events/subscriptions?workspaceId=${targetWsId}`, {
            token: activeToken,
          }).catch(() => ({ subscriptions: [] })),
          apiFetch<{ deliveries: HeldDeliveryItem[] }>(`/v1/events/deliveries/held?workspaceId=${targetWsId}`, {
            token: activeToken,
          }).catch(() => ({ deliveries: [] })),
          apiFetch<{ events: BusEventItem[]; agents?: BusAgentStatusItem[] }>(`/v1/events/bus?workspaceId=${targetWsId}&limit=50`, {
            token: activeToken,
          }).catch(() => ({ events: [], agents: [] })),
          apiFetch<HandoffPermissionsPayload>(`/v1/events/handoff-permissions?workspaceId=${targetWsId}`, {
            token: activeToken,
          }).catch(() => null),
        ]);

        setAgents(agRes.agents);
        setConnections(coRes.connections);
        setApprovals(apRes.approvals);
        setReceipts(acRes.receipts);
        setActivityTotalCount(acRes.totalCount ?? acRes.receipts.length);
        setActivityHasMore(Boolean(acRes.hasMore));
        setMemories(memRes.memories);
        setMemoryVaults(memVaultsRes.vaults);
        setMemoryEntities(memEntRes.entities);
        setSkills(skRes.skills);
        setDevices(devRes.devices);
        setPolicy(polRes.policy);
        setProfiles(profRes.profiles);
        setFirewallBoundaries(fwCfgRes.connections ?? []);
        setWorkspaceTools(toolsRes.tools);
        setMembers(memsRes.members);
        setInvites(invRes.invites);
        setEventSubscriptions(evSubsRes.subscriptions ?? []);
        setHeldDeliveries(heldDelivRes.deliveries ?? []);
        setBusEvents(busEvRes.events ?? []);
        setBusAgents(busEvRes.agents ?? []);
        setHandoffPermissions(handoffPermRes);
        if (catRes && 'callbackUrl' in catRes && catRes.callbackUrl) {
          setOauthCallbackUrl(catRes.callbackUrl);
        }
        if (catRes && 'catalog' in catRes && Array.isArray(catRes.catalog)) {
          setCatalogMeta(catRes.catalog);
        }
        if (instRes) {
          setInstanceSettings(instRes);
        }
        if (pushSettingsRes) {
          setPushSettings(pushSettingsRes);
        }
      } catch (err) {
        setBanner(err instanceof Error ? err.message : 'Refresh failed');
      }
    },
    [],
  );

  function pushUrlPath(nextPath: string) {
    if (typeof window === 'undefined') return;
    if (window.location.pathname !== nextPath || window.location.search) {
      window.history.pushState({}, '', nextPath);
    }
  }

  function navigateTab(nextTab: NavTab) {
    setTab(nextTab);
    if (nextTab !== 'activity') setActivityAgentFilter(null);
    setMobileNavOpen(false);
    pushUrlPath(buildCockpitPath(nextTab));
    void trackWebEvent('cockpit_tab_viewed', { tab: nextTab });
  }

  useEffect(() => {
    if (typeof window === 'undefined' || !user) return;
    const googleErr = consumeGoogleAuthErrorFromUrl();
    if (googleErr) {
      setBanner(googleErr);
    }
    const nextPath = buildCockpitPath(tab);
    if (window.location.pathname !== nextPath || window.location.search) {
      window.history.replaceState({}, '', nextPath);
    }
  }, [tab, user]);

  useEffect(() => {
    if (typeof window === 'undefined') return;
    const onPopState = () => {
      const path = window.location.pathname;
      const wsMatch = path.match(/^\/w\/([^/]+)(?:\/([^/]+))?\/?$/);
      if (wsMatch) {
        setTab(resolveInitialTab(wsMatch[2]));
        return;
      }
      const trimmed = path.replace(/^\/+|\/+$/g, '');
      setTab(resolveInitialTab(trimmed || 'overview'));
    };
    window.addEventListener('popstate', onPopState);
    return () => window.removeEventListener('popstate', onPopState);
  }, []);

  useEffect(() => {
    if (typeof document === 'undefined' || !user) return;
    document.title = formatBrowserTitle(resolveTabTitle(tab));
  }, [tab, user]);

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        setPaletteOpen((v) => !v);
      } else if (e.key === 'Escape') {
        setProfileMenuOpen(false);
      }
    };
    const onPointerDown = (e: MouseEvent) => {
      const target = e.target;
      if (!(target instanceof Element)) return;
      if (!target.closest('[data-profile-menu="true"]')) {
        setProfileMenuOpen(false);
      }
    };
    window.addEventListener('keydown', onKeyDown);
    window.addEventListener('mousedown', onPointerDown);
    return () => {
      window.removeEventListener('keydown', onKeyDown);
      window.removeEventListener('mousedown', onPointerDown);
    };
  }, []);

  function toggleTheme() {
    setIsDark((prev) => {
      const next = !prev;
      if (typeof document !== 'undefined') {
        document.documentElement.classList.toggle('dark', next);
      }
      if (typeof window !== 'undefined') {
        try {
          window.localStorage.setItem('glassgate_theme', next ? 'dark' : 'light');
        } catch {
          // ignore
        }
      }
      return next;
    });
  }

  useEffect(() => {
    if (typeof window === 'undefined') return;
    const onMsg = (ev: MessageEvent) => {
      if (ev.data && typeof ev.data === 'object' && (ev.data as { type?: string }).type === 'glassgate:oauth_connected') {
        const d = ev.data as { message?: string };
        if (d.message) setBanner(d.message);
        void refreshAll(token, workspaceId);
      }
    };
    window.addEventListener('message', onMsg);
    return () => window.removeEventListener('message', onMsg);
  }, [token, workspaceId, refreshAll]);

  useEffect(() => {
    let active = true;
    // Purge any legacy localStorage session token; web sessions authenticate solely via HttpOnly cookies.
    if (typeof window !== 'undefined') {
      try {
        window.localStorage.removeItem('glassgate_session_token');
      } catch {
        // ignore storage errors
      }
    }
    const publicConfigPromise = apiFetch<PublicAuthConfig>('/v1/auth/public-config')
      .then((cfg) => {
        if (active) setPublicAuthConfig(cfg);
        return cfg;
      })
      .catch(() => null);
    apiFetch<{
      user: {
        userId: string;
        email: string;
        displayName: string;
        authMethod?: string;
        hasPasskey?: boolean;
        hasGoogleAuth?: boolean;
        googleEmail?: string | null;
        passkeys?: PasskeySummary[];
        recoveryCodesRemaining?: number;
      };
    }>('/v1/auth/me')
      .then(async (res) => {
        if (!active) return;
        await refreshAll(null, DEFAULT_WORKSPACE_ID);
        if (!active) return;
        setUser(res.user);
        void trackWebEvent('cockpit_opened', { tab });
      })
      .catch(async () => {
        await publicConfigPromise;
        if (!active) return;
        setUser(null);
      })
      .finally(() => {
        if (active) setAuthReady(true);
      });
    return () => {
      active = false;
    };
  }, [refreshAll]);

  useEffect(() => {
    if (!user || publicAuthConfig) return;
    let active = true;
    void apiFetch<PublicAuthConfig>('/v1/auth/public-config')
      .then((cfg) => {
        if (active) setPublicAuthConfig(cfg);
      })
      .catch(() => {});
    return () => {
      active = false;
    };
  }, [user, publicAuthConfig]);

  useEffect(() => {
    if (!user || !liveMode) {
      setLiveConnected(false);
      return;
    }
    const url = new URL(`${getApiBase()}/v1/events`);
    url.searchParams.set('workspaceId', workspaceId);
    const es = new EventSource(url.toString(), { withCredentials: true });
    let refreshTimer: ReturnType<typeof setTimeout> | null = null;
    es.onopen = () => setLiveConnected(true);
    es.onerror = () => setLiveConnected(false);
    const onUpdate = () => {
      if (refreshTimer) clearTimeout(refreshTimer);
      refreshTimer = setTimeout(() => {
        void refreshAll(token, workspaceId);
      }, 150);
    };
    const onDeviceEnrolled = (ev: MessageEvent) => {
      try {
        const data = JSON.parse(String(ev.data)) as { deviceName?: string };
        setPairingOutput((prev) => (prev ? { ...prev, pairedAs: data.deviceName ?? prev.deviceName } : prev));
      } catch {
        // ignore
      }
      onUpdate();
    };
    const onApprovalCreated = (ev: MessageEvent) => {
      try {
        const data = JSON.parse(String(ev.data)) as { resourceSummary?: string };
        if (
          typeof window !== 'undefined' &&
          'Notification' in window &&
          window.Notification.permission === 'granted' &&
          document.hidden
        ) {
          new window.Notification('Glassgate Approval Requested', {
            body: data.resourceSummary ?? 'Open Glassgate to review and approve.',
          });
        }
      } catch {
        // ignore
      }
      onUpdate();
    };
    const onMemorySuggested = (ev: MessageEvent) => {
      try {
        const data = JSON.parse(String(ev.data)) as { count?: number };
        const count = typeof data.count === 'number' && data.count > 1 ? data.count : 1;
        if (
          typeof window !== 'undefined' &&
          'Notification' in window &&
          window.Notification.permission === 'granted' &&
          document.hidden
        ) {
          new window.Notification(
            count > 1 ? 'Glassgate Memory Suggestions' : 'Glassgate Memory Suggestion',
            {
              body:
                count > 1
                  ? `Open Glassgate to review ${count} new memory suggestions.`
                  : 'Open Glassgate to review a new memory suggestion.',
            },
          );
        }
      } catch {
        // ignore
      }
      onUpdate();
    };
    const onNotificationTest = () => {
      setBanner('Live notification ping received.');
      try {
        if (typeof window !== 'undefined' && 'Notification' in window && window.Notification.permission === 'granted') {
          new window.Notification('Glassgate Test Notification', {
            body: 'Browser alerts and live SSE notifications are working.',
          });
        }
      } catch {
        // ignore
      }
    };
    es.addEventListener('approval.created', onApprovalCreated);
    es.addEventListener('approval.approved', onUpdate);
    es.addEventListener('approval.denied', onUpdate);
    es.addEventListener('memory.suggested', onMemorySuggested);
    es.addEventListener('memory.updated', onUpdate);
    es.addEventListener('security.lockdown', onUpdate);
    es.addEventListener('security.restored', onUpdate);
    es.addEventListener('workspace.lockdown', onUpdate);
    es.addEventListener('workspace.restored', onUpdate);
    es.addEventListener('agent.revoked', onUpdate);
    es.addEventListener('device.enrolled', onDeviceEnrolled);
    es.addEventListener('device.revoked', onUpdate);
    es.addEventListener('node.status', onUpdate);
    es.addEventListener('connection.updated', onUpdate);
    es.addEventListener('receipt.created', onUpdate);
    es.addEventListener('bus.event.published', onUpdate);
    es.addEventListener('bus.handoff.approval_required', onUpdate);
    es.addEventListener('bus.thread.deleted', onUpdate);
    es.addEventListener('events.subscription.updated', onUpdate);
    es.addEventListener('agent_permission_rule.created', onUpdate);
    es.addEventListener('agent_permission_rule.revoked', onUpdate);
    es.addEventListener('notification.test', onNotificationTest);
    return () => {
      if (refreshTimer) clearTimeout(refreshTimer);
      setLiveConnected(false);
      es.close();
    };
  }, [user, workspaceId, token, liveMode, refreshAll]);

  // Fast live polling fallback while waiting for a QR pairing scan
  useEffect(() => {
    if (!user || !pairingOutput || pairingOutput.pairedAs) return;
    const prevWsCount = devices.length;
    const prevUserCount = userDevices.length;
    const timer = setInterval(async () => {
      try {
        const [devRes, udRes] = await Promise.all([
          apiFetch<{ devices: DeviceItem[] }>(`/v1/devices?workspaceId=${workspaceId}`, { token }).catch(() => null),
          apiFetch<{ devices: UserDeviceItem[] }>('/v1/user-devices', { token }).catch(() => null),
        ]);
        if (devRes) {
          setDevices(devRes.devices);
        }
        if (udRes) {
          setUserDevices(udRes.devices);
        }
        if (udRes && udRes.devices.length > prevUserCount) {
          const newest = udRes.devices[0];
          setPairingOutput((prev) => (prev ? { ...prev, pairedAs: newest?.name ?? prev.deviceName } : prev));
        } else if (devRes && devRes.devices.length > prevWsCount) {
          const newest = devRes.devices[0];
          setPairingOutput((prev) => (prev ? { ...prev, pairedAs: newest?.name ?? prev.deviceName } : prev));
        }
      } catch {
        // ignore transient poll
      }
    }, 1500);
    return () => clearInterval(timer);
  }, [user, pairingOutput, devices.length, userDevices.length, workspaceId, token]);

  async function performPasskeyStepUp(): Promise<void> {
    const { challengeKey, options } = await apiFetch<{
      challengeKey: string;
      options: Parameters<typeof startAuthentication>[0]['optionsJSON'];
    }>('/v1/auth/step-up/options', {
      method: 'POST',
      token,
      body: JSON.stringify({}),
    });
    const assertion = await startAuthentication({ optionsJSON: options });
    await apiFetch('/v1/auth/step-up/verify', {
      method: 'POST',
      token,
      body: JSON.stringify({ challengeKey, response: assertion }),
    });
  }

  async function performGoogleStepUp(): Promise<void> {
    await openGoogleOAuthPopup({
      mode: 'step_up',
      expectedEventType: 'glassgate:google_step_up',
    });
  }

  async function withStepUpRetry<T>(fn: () => Promise<T>): Promise<T> {
    try {
      return await fn();
    } catch (err) {
      if (
        err instanceof ApiError &&
        (err.code === 'STEP_UP_REQUIRED' || err.code === 'PROOF_REQUIRED')
      ) {
        if (user?.hasPasskey) {
          await performPasskeyStepUp();
          return fn();
        }
        if (user?.hasGoogleAuth) {
          await performGoogleStepUp();
          return fn();
        }
        if (user?.authMethod === 'dev') {
          await apiFetch('/v1/auth/dev-session', {
            method: 'POST',
            body: JSON.stringify({ email: user.email }),
          });
          return fn();
        }
      }
      throw err;
    }
  }

  async function handleGoogleAuth(mode: 'signin' | 'signup', turnstileToken?: string) {
    setAuthError(null);
    await startGoogleOAuthRedirect({
      mode,
      returnTo:
        typeof window !== 'undefined' ? `${window.location.pathname}${window.location.search}` : '/',
      ...(turnstileToken ? { turnstileToken } : {}),
    });
  }

  async function handleDevSignIn(email = 'founder@glassgate.local') {
    setAuthError(null);
    try {
      const res = await apiFetch<{ user: { id: string; email: string; display_name: string } }>(
        '/v1/auth/dev-session',
        { method: 'POST', body: JSON.stringify({ email }) },
      );
      setToken(null);
      await refreshAll(null, workspaceId);
      setUser({
        userId: res.user.id,
        email: res.user.email,
        displayName: res.user.display_name,
        authMethod: 'dev',
      });
      void trackWebEvent('cockpit_login_completed', { auth_method: 'dev' });
    } catch (err) {
      setAuthError(err instanceof Error ? err.message : 'Sign-in failed');
    }
  }

  async function handlePasskeyLogin(email?: string) {
    setAuthError(null);
    try {
      const { challengeKey, options } = await apiFetch<{
        challengeKey: string;
        options: Parameters<typeof startAuthentication>[0]['optionsJSON'];
      }>('/v1/auth/passkey/login/options', {
        method: 'POST',
        body: JSON.stringify(email ? { email } : {}),
      });
      const assertion = await startAuthentication({ optionsJSON: options });
      await apiFetch<{ verified: boolean }>('/v1/auth/passkey/login/verify', {
        method: 'POST',
        body: JSON.stringify({ challengeKey, response: assertion }),
      });
      setToken(null);
      const me = await apiFetch<{
        user: {
          userId: string;
          email: string;
          displayName: string;
          hasPasskey?: boolean;
          passkeys?: PasskeySummary[];
          recoveryCodesRemaining?: number;
        };
      }>('/v1/auth/me');
      await refreshAll(null, workspaceId);
      setUser(me.user);
      void trackWebEvent('cockpit_login_completed', { auth_method: 'passkey' });
    } catch (err) {
      setAuthError(formatPasskeyError(err));
    }
  }

  async function handlePasskeySignup(input: {
    displayName: string;
    email: string;
    turnstileToken?: string;
  }) {
    setAuthError(null);
    try {
      const { challengeKey, options } = await apiFetch<{
        challengeKey: string;
        options: Parameters<typeof startRegistration>[0]['optionsJSON'];
      }>('/v1/auth/passkey/signup/options', {
        method: 'POST',
        body: JSON.stringify(input),
      });
      const attestation = await startRegistration({ optionsJSON: options });
      const res = await apiFetch<{
        verified: boolean;
        user: { userId: string; email: string; displayName: string };
        workspace: { id: string; slug: string; name: string };
      }>('/v1/auth/passkey/signup/verify', {
        method: 'POST',
        body: JSON.stringify({
          challengeKey,
          response: attestation,
          label: 'Browser Passkey',
        }),
      });
      setToken(null);
      setUser({ ...res.user, hasPasskey: true });
      setWorkspaceId(res.workspace.id);
      await refreshAll(null, res.workspace.id);
      void trackWebEvent('cockpit_signup_completed', { auth_method: 'passkey' });
    } catch (err) {
      setAuthError(formatPasskeyError(err));
    }
  }

  async function handleRecoveryLogin(input: { email: string; code: string; turnstileToken?: string }) {
    setAuthError(null);
    try {
      await apiFetch<{ verified: boolean }>('/v1/auth/recovery', {
        method: 'POST',
        body: JSON.stringify(input),
      });
      setToken(null);
      const me = await apiFetch<{
        user: {
          userId: string;
          email: string;
          displayName: string;
          hasPasskey?: boolean;
          passkeys?: PasskeySummary[];
          recoveryCodesRemaining?: number;
        };
      }>('/v1/auth/me');
      await refreshAll(null, workspaceId);
      setUser(me.user);
      void trackWebEvent('cockpit_login_completed', { auth_method: 'recovery' });
    } catch (err) {
      setAuthError(err instanceof Error ? err.message : 'Recovery code sign-in failed');
    }
  }

  async function handleLogout() {
    await apiFetch('/v1/auth/logout', { method: 'POST', token }).catch(() => {});
    try {
      window.localStorage.removeItem('glassgate_session_token');
    } catch {
      // ignore
    }
    setPublicAuthConfig(null);
    setToken(null);
    setUser(null);
    setTab('overview');
  }

  async function triggerLockdown() {
    const state = await apiFetch<SecurityState>('/v1/security/lockdown', {
      method: 'POST',
      token,
      body: JSON.stringify({ reason: 'Cockpit emergency pause' }),
    });
    setSecurity(state);
    await refreshAll(token, workspaceId);
    void trackWebEvent('cockpit_lockdown_toggled', { locked_down: true, scope: 'instance' });
  }

  async function restoreAccess() {
    const state = await withStepUpRetry(() =>
      apiFetch<SecurityState>('/v1/security/restore', { method: 'POST', token, body: JSON.stringify({}) }),
    );
    setSecurity(state);
    await refreshAll(token, workspaceId);
    void trackWebEvent('cockpit_lockdown_toggled', { locked_down: false, scope: 'instance' });
  }

  async function triggerSpaceLockdown() {
    if (!workspaceId) return;
    await apiFetch(`/v1/workspaces/${workspaceId}/lockdown`, {
      method: 'POST',
      token,
      body: JSON.stringify({ reason: 'Cockpit emergency pause' }),
    });
    setWorkspaces((prev) =>
      prev.map((w) => (w.id === workspaceId ? { ...w, suspended: true } : w)),
    );
    await refreshAll(token, workspaceId);
    void trackWebEvent('cockpit_lockdown_toggled', { locked_down: true, scope: 'workspace' });
  }

  async function restoreSpaceLockdown() {
    if (!workspaceId) return;
    await withStepUpRetry(() =>
      apiFetch(`/v1/workspaces/${workspaceId}/restore`, {
        method: 'POST',
        token,
        body: JSON.stringify({}),
      }),
    );
    setWorkspaces((prev) =>
      prev.map((w) => (w.id === workspaceId ? { ...w, suspended: false } : w)),
    );
    await refreshAll(token, workspaceId);
    void trackWebEvent('cockpit_lockdown_toggled', { locked_down: false, scope: 'workspace' });
  }

  if (!authReady) {
    return <BrandLoadingScreen />;
  }

  if (!user) {
    return (
      <LoginScreen
        authError={authError}
        initialPublicConfig={publicAuthConfig}
        onPasskeyLogin={handlePasskeyLogin}
        onPasskeySignup={handlePasskeySignup}
        onGoogleAuth={handleGoogleAuth}
        onRecoveryLogin={handleRecoveryLogin}
        onDevSignIn={handleDevSignIn}
      />
    );
  }

  const nowMs = Date.now();
  const pendingApprovals = approvals.filter(
    (a) => a.status === 'pending' && new Date(a.expires_at).getTime() > nowMs,
  );
  const globalPendingApprovals = globalApprovals.filter(
    (a) => a.status === 'pending' && new Date(a.expires_at).getTime() > nowMs,
  );
  const globalCoveredToolIds = new Set(
    globalPendingApprovals
      .filter((a) => a.action === 'mcp.tool.trust')
      .map((a) => (typeof a.trusted_facts?.toolId === 'string' ? a.trusted_facts.toolId : ''))
      .filter(Boolean),
  );
  const globalUnlinkedToolReviews = globalFlaggedTools.filter(
    (t) => t.firewall_status !== 'blocked' && !globalCoveredToolIds.has(t.id),
  );
  const spaceUnlinkedToolReviews = globalUnlinkedToolReviews.filter((t) => t.workspace_id === workspaceId);
  const activeWorkspace = workspaces.find((w) => w.id === workspaceId);
  const activeHarnesses = harnesses.filter((h) => h.status === 'active');
  const isInstanceOwner = Boolean(instanceSettings?.isInstanceOwner);
  const isWorkspaceOwner = activeWorkspace?.role === 'owner' || activeWorkspace?.role === undefined;
  const canReviewWorkspaceTools = isWorkspaceOwner || activeWorkspace?.role === 'approver';
  const spaceFlaggedTools = globalFlaggedTools.filter((t) => t.workspace_id === workspaceId);

  const handleReviewFlaggedTool = async (
    toolId: string,
    targetWsId: string,
    decision: 'approve' | 'block',
  ) => {
    await apiFetch(`/v1/firewall/tools/${toolId}/review`, {
      method: 'POST',
      token,
      body: JSON.stringify({ workspaceId: targetWsId, decision }),
    });
    await refreshAll(token, workspaceId);
    setBanner(decision === 'approve' ? 'Tool allowed.' : 'Tool kept blocked.');
  };

  const handleReviewConnectionTools = async (
    connectionId: string,
    targetWsId: string,
    decision: 'approve' | 'block',
    opts?: { includeBlocked?: boolean; appName?: string },
  ) => {
    const res = await apiFetch<{ reviewedCount: number; connectionName?: string }>(
      `/v1/firewall/connections/${connectionId}/tools/review`,
      {
        method: 'POST',
        token,
        body: JSON.stringify({
          workspaceId: targetWsId,
          decision,
          ...(opts?.includeBlocked ? { includeBlocked: true } : {}),
        }),
      },
    );
    await refreshAll(token, workspaceId);
    const label = opts?.appName ?? res.connectionName ?? 'app';
    const count = res.reviewedCount ?? 0;
    if (count > 0) {
      setBanner(
        decision === 'approve'
          ? `Allowed ${count} ${count === 1 ? 'tool' : 'tools'} for ${label}.`
          : `Kept ${count} ${count === 1 ? 'tool' : 'tools'} blocked for ${label}.`,
      );
    } else {
      setBanner(decision === 'approve' ? `Allowed tools for ${label}.` : `Updated tool reviews for ${label}.`);
    }
  };
  const spaceLockedDown = Boolean(activeWorkspace?.suspended);
  const effectiveLockedDown = security.lockedDown || spaceLockedDown;
  const canControlPrimaryLockdown = security.lockedDown ? isInstanceOwner : isWorkspaceOwner;

  const navGroups: Array<{
    label: string;
    items: Array<{ id: NavTab; activeTabs?: NavTab[]; label: string; icon: React.ReactNode; badge?: number }>;
  }> = [
    {
      label: 'Control',
      items: [
        { id: 'overview', label: 'Overview', icon: <Home className="size-4" /> },
        {
          id: 'approvals',
          label: 'Approvals',
          icon: <CheckCircle2 className="size-4" />,
          badge: pendingApprovals.length + spaceUnlinkedToolReviews.length,
        },
        { id: 'activity', label: 'Activity Log', icon: <Eye className="size-4" /> },
      ],
    },
    {
      label: 'Glassgate Connect',
      items: [
        {
          id: 'agents',
          label: 'Agents',
          icon: <Bot className="size-4" />,
          badge: activeHarnesses.length || agents.filter((a) => a.status === 'active').length || undefined,
        },
        {
          id: 'events',
          label: 'Handoffs',
          icon: <Radio className="size-4" />,
          badge: heldDeliveries.length || undefined,
        },
        {
          id: 'connections',
          label: 'Connected Apps',
          icon: <Store className="size-4" />,
          badge: groupConnectionsByApp(connections.filter((c) => c.status === 'active')).length || undefined,
        },
        {
          id: 'memory',
          label: 'Memory',
          icon: <Database className="size-4" />,
          badge: memoryVaults.length > 1 ? memoryVaults.length : undefined,
        },
        {
          id: 'skills',
          label: 'Skills',
          icon: <Library className="size-4" />,
          badge: skills.length || undefined,
        },
        {
          id: 'profiles',
          label: 'Profiles',
          icon: <Shield className="size-4" />,
        },
        {
          id: 'firewall',
          label: 'Firewall',
          icon: <ShieldAlert className="size-4" />,
          badge: spaceFlaggedTools.filter((t) => t.firewall_status !== 'blocked').length || undefined,
        },
      ],
    },
    {
      label: 'Trust',
      items: [
        {
          id: 'devices',
          label: 'Devices',
          icon: <Laptop className="size-4" />,
          badge: userDevices.filter((d) => d.status === 'active').length || undefined,
        },
        { id: 'people', label: 'People', icon: <Users className="size-4" /> },
        { id: 'settings', label: 'Settings', icon: <Settings className="size-4" /> },
      ],
    },
  ];

  const userInitial = (user.displayName || user.email || 'U').trim().charAt(0).toUpperCase();

  const sidebarContent = (
    <div className="flex h-full flex-col justify-between p-4">
      <div className="flex flex-col gap-5">
        <div className="flex items-center justify-between gap-2 px-1">
          <button
            type="button"
            onClick={() => navigateTab('overview')}
            aria-label="Go to Overview"
            title="Glassgate Overview"
            data-testid="sidebar-logo-btn"
            className="flex items-center gap-2 rounded-lg py-0.5 pr-1 text-left transition-opacity hover:opacity-80 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring cursor-pointer"
          >
            <BrandMark className="size-7 shrink-0" />
            <BrandWordmark size="sm" />
          </button>
          <button
            type="button"
            onClick={() => setPaletteOpen(true)}
            title="Quick search (⌘K)"
            className="inline-flex items-center gap-1 rounded-md border border-border/80 bg-background/80 px-1.5 py-1 text-[10px] font-mono text-muted-foreground hover:bg-background hover:text-foreground cursor-pointer transition-colors"
          >
            <Command className="size-3" />
            <span>K</span>
          </button>
        </div>

        <nav aria-label="Main navigation" className="flex flex-col gap-3">
          {navGroups.map((group, gi) => (
            <div
              key={group.label}
              className={`flex flex-col gap-0.5 ${gi > 0 ? 'border-t border-border/60 pt-3' : ''}`}
            >
              {group.items.map((item) => {
                const active = item.activeTabs ? item.activeTabs.includes(tab) : tab === item.id;
                return (
                  <button
                    key={item.id}
                    type="button"
                    onClick={() => navigateTab(item.id)}
                    data-testid={`nav-${item.id}`}
                    className={`w-full flex items-center justify-between rounded-lg px-3 py-1.5 text-[13px] transition-colors cursor-pointer ${
                      active
                        ? 'bg-primary/10 text-primary font-medium'
                        : 'text-muted-foreground hover:bg-muted/60 hover:text-foreground font-normal'
                    }`}
                  >
                    <span className="flex items-center gap-2.5">
                      {item.icon}
                      {item.label}
                    </span>
                    {item.badge !== undefined && item.badge > 0 && (
                      <Badge variant={item.id === 'approvals' ? 'default' : 'secondary'} className="h-5 px-1.5 text-[11px]">
                        {item.badge}
                      </Badge>
                    )}
                  </button>
                );
              })}
            </div>
          ))}
        </nav>
      </div>

      {/* Bottom Quick Start (shown in sidebar when dismissed) + Download Apps CTA + Profile Dropup Switcher */}
      <div className="flex flex-col gap-2.5">
        {!onboardingProgress.allDone && onboardingMode === 'hidden' && (
          <button
            type="button"
            data-testid="sidebar-quickstart-btn"
            onClick={() => {
              setMobileNavOpen(false);
              handleOnboardingModeChange('dock');
            }}
            className="group flex flex-col gap-2 rounded-xl border border-border/80 bg-card/70 px-3 py-2.5 text-left transition-colors hover:border-primary/40 hover:bg-card cursor-pointer"
          >
            <div className="flex items-center justify-between gap-2">
              <span className="flex items-center gap-2 min-w-0">
                <QuickStartProgressRing
                  completed={onboardingProgress.completedCount}
                  total={onboardingProgress.totalSteps}
                  size={20}
                  strokeWidth={2.5}
                />
                <span className="text-xs font-semibold text-foreground truncate">Quick Start</span>
              </span>
              <span className="text-[10.5px] font-medium tabular-nums text-muted-foreground">
                {onboardingProgress.completedCount}/{onboardingProgress.totalSteps}
              </span>
            </div>
            <div className="h-1 w-full overflow-hidden rounded-full bg-muted">
              <div
                className="h-full rounded-full bg-primary transition-[width] duration-500 ease-out motion-reduce:transition-none"
                style={{
                  width: `${Math.round((onboardingProgress.completedCount / onboardingProgress.totalSteps) * 100)}%`,
                }}
              />
            </div>
          </button>
        )}

        <button
          type="button"
          data-testid="sidebar-download-apps-btn"
          onMouseEnter={prefetchDownloadsInfo}
          onFocus={prefetchDownloadsInfo}
          onClick={() => {
            setMobileNavOpen(false);
            setDownloadModalOpen(true);
            void trackWebEvent('cockpit_download_apps_opened', { kind: detectedPlatform });
          }}
          className="group flex w-full items-center justify-between gap-2.5 rounded-xl border border-primary/30 bg-gradient-to-br from-primary/[0.11] via-primary/[0.06] to-background px-2.5 py-2.5 text-left text-foreground shadow-[0_1px_10px_-3px_rgba(109,40,217,0.22)] transition-all hover:border-primary/50 hover:from-primary/[0.16] hover:via-primary/[0.10] hover:to-primary/[0.04] dark:border-primary/45 dark:from-[#261a44] dark:via-[#1c1530] dark:to-[#151220] dark:text-white dark:shadow-[0_1px_12px_-3px_rgba(139,92,246,0.35)] dark:hover:border-primary/70 dark:hover:from-[#302157] dark:hover:via-[#231a3d] dark:hover:to-[#1a152a] cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
        >
          <span className="flex min-w-0 items-center gap-2.5">
            <span className="flex size-7 shrink-0 items-center justify-center rounded-lg bg-primary text-primary-foreground shadow-xs ring-1 ring-primary/20 dark:ring-white/15 transition-transform group-hover:scale-105">
              {detectedPlatform === 'ios' ? (
                <Smartphone className="size-3.5" />
              ) : detectedPlatform === 'macos' ? (
                <Laptop className="size-3.5" />
              ) : (
                <Download className="size-3.5" />
              )}
            </span>
            <span className="min-w-0 flex flex-col">
              <span className="truncate text-xs font-semibold leading-tight text-foreground dark:text-white">
                {detectedPlatform === 'macos'
                  ? 'Get Mac app'
                  : detectedPlatform === 'ios'
                    ? 'Get iPhone app'
                    : 'Download apps'}
              </span>
              <span className="truncate text-[10.5px] leading-tight text-primary/80 dark:text-violet-200/75">
                {detectedPlatform === 'macos'
                  ? 'macOS & iPhone'
                  : detectedPlatform === 'ios'
                    ? 'App Store & Mac'
                    : detectedPlatform === 'windows'
                      ? 'iPhone · Mac · Win'
                      : 'Mac & iPhone'}
              </span>
            </span>
          </span>
          <Download className="size-3.5 shrink-0 text-primary/75 transition-transform group-hover:translate-y-0.5 group-hover:text-primary dark:text-violet-200/80 dark:group-hover:text-white" />
        </button>

      <div data-profile-menu="true" className="relative border-t border-border/60 pt-3">
        {profileMenuOpen && (
          <div
            role="menu"
            aria-label="Account menu"
            className="absolute bottom-full left-0 right-0 z-40 mb-2 overflow-hidden rounded-xl border border-border bg-popover p-1.5 shadow-lg"
          >
            <div className="px-2.5 py-2 border-b border-border/60 mb-1">
              <div className="truncate text-xs font-semibold text-foreground">
                {user.displayName || user.email}
              </div>
              <div className="truncate text-[11px] text-muted-foreground">{user.email}</div>
            </div>

            <button
              type="button"
              role="menuitem"
              data-testid="nav-profile"
              onClick={() => {
                setProfileMenuOpen(false);
                navigateTab('profile');
              }}
              className={`flex w-full items-center justify-between gap-2 rounded-lg px-2.5 py-2 text-left text-xs transition-colors cursor-pointer ${
                tab === 'profile'
                  ? 'bg-accent text-accent-foreground font-medium'
                  : 'text-foreground hover:bg-muted/70'
              }`}
            >
              <span className="flex items-center gap-2.5">
                <User className="size-3.5 text-muted-foreground" />
                <span>Profile &amp; passkeys</span>
              </span>
              {tab === 'profile' && <Check className="size-3.5 text-primary" />}
            </button>

            <button
              type="button"
              role="menuitem"
              data-testid="theme-toggle-btn"
              onClick={toggleTheme}
              className="flex w-full items-center justify-between gap-2 rounded-lg px-2.5 py-2 text-left text-xs text-foreground hover:bg-muted/70 transition-colors cursor-pointer"
            >
              <span className="flex items-center gap-2.5">
                {isDark ? (
                  <Sun className="size-3.5 text-muted-foreground" />
                ) : (
                  <Moon className="size-3.5 text-muted-foreground" />
                )}
                <span>Appearance</span>
              </span>
              <span className="rounded-md bg-muted px-1.5 py-0.5 text-[10px] font-medium text-muted-foreground">
                {isDark ? 'Dark' : 'Light'}
              </span>
            </button>

            <div className="my-1 border-t border-border/60" />

            <button
              type="button"
              role="menuitem"
              data-testid="sign-out-btn"
              onClick={() => {
                setProfileMenuOpen(false);
                void handleLogout();
              }}
              className="flex w-full items-center gap-2.5 rounded-lg px-2.5 py-2 text-left text-xs text-muted-foreground hover:bg-destructive/10 hover:text-destructive transition-colors cursor-pointer"
            >
              <LogOut className="size-3.5" />
              <span>Sign out</span>
            </button>
          </div>
        )}

        <button
          type="button"
          data-testid="profile-menu-btn"
          aria-haspopup="menu"
          aria-expanded={profileMenuOpen}
          onClick={() => setProfileMenuOpen((v) => !v)}
          className={`flex w-full items-center justify-between gap-2 rounded-xl px-2.5 py-2 text-left transition-colors cursor-pointer ${
            profileMenuOpen || tab === 'profile'
              ? 'bg-muted/80 text-foreground'
              : 'hover:bg-muted/60 text-foreground'
          }`}
        >
          <span className="flex min-w-0 items-center gap-2.5">
            <span className="flex size-7 shrink-0 items-center justify-center rounded-full bg-primary/12 text-xs font-semibold text-primary">
              {userInitial}
            </span>
            <span className="min-w-0 flex flex-col">
              <span className="truncate text-xs font-medium leading-tight">
                {user.displayName || user.email}
              </span>
              <span className="truncate text-[10px] text-muted-foreground leading-tight">{user.email}</span>
            </span>
          </span>
          <ChevronsUpDown className="size-3.5 shrink-0 text-muted-foreground" />
        </button>

        <div className="mt-1.5 flex items-center justify-between px-2.5 text-[10px] text-muted-foreground">
          <button
            type="button"
            data-testid="sidebar-version-btn"
            onClick={() => {
              setSettingsSubTab('about');
              navigateTab('settings');
            }}
            title={
              hostedMode
                ? `Glassgate v${versionInfo.version} — About`
                : `Glassgate ${versionInfo.displayVersion} — View About & Notices`
            }
            className="font-mono hover:text-foreground transition-colors cursor-pointer truncate"
          >
            {hostedMode ? `v${versionInfo.version}` : versionInfo.displayVersion}
          </button>
          {!hostedMode && <span className="text-[10px] text-muted-foreground/70">AGPL-3.0</span>}
        </div>
      </div>
      </div>
    </div>
  );

  return (
    <div className="min-h-screen flex bg-background text-foreground">
      {/* Desktop Sidebar */}
      <aside className="hidden md:block w-60 shrink-0 border-r border-border bg-sidebar">
        <div className="sticky top-0 h-screen overflow-y-auto">{sidebarContent}</div>
      </aside>

      {/* Mobile Drawer */}
      {mobileNavOpen && (
        <div className="fixed inset-0 z-50 flex md:hidden">
          <div className="fixed inset-0 bg-black/40" onClick={() => setMobileNavOpen(false)} />
          <aside className="relative z-10 h-full w-64 border-r border-border bg-sidebar overflow-y-auto">
            <button
              type="button"
              onClick={() => setMobileNavOpen(false)}
              className="absolute right-3 top-3 rounded-md p-1 text-muted-foreground"
            >
              <X className="size-4" />
            </button>
            {sidebarContent}
          </aside>
        </div>
      )}

      {/* Main Column */}
      <div className="flex min-w-0 flex-1 flex-col bg-background">
        {/* Compact mobile-only header; desktop stays completely clean without a top bar */}
        <header className="sticky top-0 z-30 flex items-center justify-between gap-3 border-b border-border bg-background/85 px-4 py-3 backdrop-blur-md md:hidden">
          <div className="flex min-w-0 items-center gap-2.5">
            <button
              type="button"
              onClick={() => setMobileNavOpen(true)}
              aria-label="Open navigation"
              className="shrink-0 rounded-md border border-border p-1.5"
            >
              <Menu className="size-4" />
            </button>
            <span className="text-sm font-semibold truncate">
              glassgate
            </span>
          </div>

          <Button
            variant="outline"
            size="sm"
            onClick={() => setPaletteOpen(true)}
            className="h-8 shrink-0 gap-1.5 text-xs text-muted-foreground"
          >
            <Command className="size-3.5" />
            <span>Search</span>
          </Button>
        </header>

        <main className="flex-1 min-w-0">
          <div className="mx-auto max-w-5xl px-4 py-5 sm:px-8 sm:py-8 flex flex-col gap-6">
            {security.lockedDown ? (
              <Alert
                variant="destructive"
                data-testid="lockdown-banner"
                className="flex flex-col sm:flex-row sm:items-center justify-between gap-3"
              >
                <div className="flex items-center gap-3">
                  <AlertTriangle className="size-5 shrink-0" />
                  <div className="flex flex-col gap-0.5">
                    <span className="font-semibold text-sm">
                      {isInstanceOwner ? 'Instance-wide lockdown is on' : 'AI access is paused by your administrator'}
                    </span>
                    <span className="text-xs opacity-90">
                      {isInstanceOwner
                        ? 'All AI access on this server is paused: AI apps were signed out and pending approvals and signing requests were cancelled.'
                        : hostedMode
                          ? 'All AI access on this service is temporarily paused. Access resumes automatically when restored.'
                          : 'The owner of this Glassgate server paused all AI access. Ask them to restore access.'}
                    </span>
                  </div>
                </div>
                {isInstanceOwner && (
                  <Button
                    size="sm"
                    variant="destructive"
                    data-testid="banner-restore-btn"
                    onClick={restoreAccess}
                  >
                    Restore Access
                  </Button>
                )}
              </Alert>
            ) : spaceLockedDown ? (
              <Alert
                variant="destructive"
                data-testid="lockdown-banner"
                className="flex flex-col sm:flex-row sm:items-center justify-between gap-3"
              >
                <div className="flex items-center gap-3">
                  <AlertTriangle className="size-5 shrink-0" />
                  <div className="flex flex-col gap-0.5">
                    <span className="font-semibold text-sm">AI access is paused</span>
                    <span className="text-xs opacity-90">
                      {isWorkspaceOwner
                        ? 'AI apps are blocked while paused. Pending approvals were cancelled and temporary read access was revoked.'
                        : 'AI apps are blocked while paused. Ask an owner to resume AI access.'}
                    </span>
                  </div>
                </div>
                {isWorkspaceOwner && (
                  <Button
                    size="sm"
                    variant="destructive"
                    data-testid="banner-restore-btn"
                    onClick={restoreSpaceLockdown}
                  >
                    Resume AI
                  </Button>
                )}
              </Alert>
            ) : null}

            {tab === 'overview' && (
              <OverviewView
                workspaceId={workspaceId}
                currentUserRole={activeWorkspace?.role}
                harnesses={harnesses}
                agents={agents}
                standaloneAgents={globalStandaloneAgents}
                connections={connections}
                profiles={profiles}
                memoryVaults={memoryVaults}
                skills={skills}
                devices={devices}
                members={members}
                approvals={approvals}
                flaggedTools={spaceFlaggedTools}
                receipts={receipts}
                security={security}
                lockedDown={effectiveLockedDown}
                canControlLockdown={canControlPrimaryLockdown}
                liveMode={liveMode}
                liveConnected={liveConnected}
                onToggleLiveMode={toggleLiveMode}
                onNavigate={navigateTab}
                onAddAgent={() => openConnectAgentModal()}
                onAddConnection={() => navigateTab('connections')}
                onAddSkill={() => {
                  setOpenCreateSkill(true);
                  navigateTab('skills');
                }}
                showQuickStartResume={onboardingMode === 'hidden' && !onboardingProgress.allDone}
                quickStartCompleted={onboardingProgress.completedCount}
                quickStartTotal={onboardingProgress.totalSteps}
                onOpenQuickStart={() => handleOnboardingModeChange('dock')}
                onRefresh={() => refreshAll(token, workspaceId)}
                onLockdown={triggerSpaceLockdown}
                onRestore={security.lockedDown ? restoreAccess : restoreSpaceLockdown}
                onApprove={async (id, targetWsId, elicitationChoice, grantMode, grantTarget) => {
                  try {
                    const res = await withStepUpRetry(() =>
                      apiFetch<{
                        status: string;
                        grantMode?: string;
                        execution?: { dispatched?: boolean; status?: string; isError?: boolean; message?: string };
                      }>(`/v1/approvals/${id}/approve`, {
                        method: 'POST',
                        token,
                        body: JSON.stringify({
                          workspaceId: targetWsId ?? workspaceId,
                          ownerSessionConfirm: true,
                          ...(elicitationChoice ? { elicitationChoice } : {}),
                          ...(grantMode ? { grantMode } : {}),
                          ...(grantTarget ? { grantTarget } : {}),
                        }),
                      }),
                    );
                    await refreshAll(token, workspaceId);
                    if (res.execution?.status === 'failed' || res.execution?.isError) {
                      setBanner(`Approved, but upstream execution failed: ${res.execution.message ?? 'Check Activity Log'}`);
                    } else if (res.grantMode === 'lease_calls_5') {
                      setBanner('Approved — allowed for the next 5 calls.');
                    } else if (res.grantMode === 'lease_15m') {
                      setBanner('Approved — allowed for 15 minutes.');
                    } else if (res.grantMode === 'lease_1h') {
                      setBanner('Approved — allowed for 1 hour.');
                    } else if (res.grantMode === 'agent_always') {
                      setBanner('Approved — always allowed for this agent.');
                    } else if (res.grantMode === 'profile_always') {
                      setBanner('Approved — updated Security Profile.');
                    } else if (res.grantMode === 'tool_always') {
                      setBanner('Approved — always allowed for this tool.');
                    } else if (res.grantMode === 'trust_connection') {
                      setBanner('Approved — marked Private in Firewall.');
                    } else if (res.execution?.dispatched && res.execution?.status === 'succeeded') {
                      setBanner('Approved and executed.');
                    }
                    void trackWebEvent('cockpit_approval_action', {
                      decision: 'approved',
                      grant_mode: res.grantMode ?? 'once',
                    });
                  } catch (err) {
                    if (err instanceof ApiError && err.status === 410) {
                      await refreshAll(token, workspaceId);
                    }
                    throw err;
                  }
                }}
                onDeny={async (id, targetWsId) => {
                  await apiFetch(`/v1/approvals/${id}/deny`, {
                    method: 'POST',
                    token,
                    body: JSON.stringify({ workspaceId: targetWsId ?? workspaceId }),
                  });
                  await refreshAll(token, workspaceId);
                  void trackWebEvent('cockpit_approval_action', { decision: 'denied' });
                }}
                onReviewConnectionTools={canReviewWorkspaceTools ? handleReviewConnectionTools : undefined}
              />
            )}

            {tab === 'approvals' && (
              <ApprovalsView
                currentUserRole={activeWorkspace?.role}
                approvals={approvals}
                flaggedTools={spaceFlaggedTools}
                harnesses={harnesses}
                agents={agents}
                standaloneAgents={globalStandaloneAgents}
                connections={connections}
                onReviewFlaggedTool={handleReviewFlaggedTool}
                onReviewConnectionTools={handleReviewConnectionTools}
                onTrustConnection={async (connectionId, targetWsId, appName) => {
                  await apiFetch(`/v1/firewall/connections/${connectionId}/trust`, {
                    method: 'POST',
                    token,
                    body: JSON.stringify({ workspaceId: targetWsId ?? workspaceId, boundary: 'private' }),
                  });
                  setBanner(`Marked ${appName} as Private.`);
                }}
                onApprove={async (id, targetWsId, elicitationChoice, grantMode, grantTarget) => {
                  const res = await withStepUpRetry(() =>
                    apiFetch<{
                      status: string;
                      grantMode?: string;
                      execution?: { dispatched?: boolean; status?: string; isError?: boolean; message?: string };
                    }>(`/v1/approvals/${id}/approve`, {
                      method: 'POST',
                      token,
                      body: JSON.stringify({
                        workspaceId: targetWsId ?? workspaceId,
                        ownerSessionConfirm: true,
                        ...(elicitationChoice ? { elicitationChoice } : {}),
                        ...(grantMode ? { grantMode } : {}),
                        ...(grantTarget ? { grantTarget } : {}),
                      }),
                    }),
                  );
                  await refreshAll(token, workspaceId);
                  if (res.execution?.status === 'failed' || res.execution?.isError) {
                    setBanner(`Approved, but upstream execution failed: ${res.execution.message ?? 'Check Activity Log'}`);
                  } else if (res.grantMode === 'lease_calls_5') {
                    setBanner('Approved — allowed for the next 5 calls.');
                  } else if (res.grantMode === 'lease_15m') {
                    setBanner('Approved — allowed for 15 minutes.');
                  } else if (res.grantMode === 'lease_1h') {
                    setBanner('Approved — allowed for 1 hour.');
                  } else if (res.grantMode === 'agent_always') {
                    setBanner('Approved — always allowed for this agent.');
                  } else if (res.grantMode === 'profile_always') {
                    setBanner('Approved — updated Security Profile.');
                  } else if (res.grantMode === 'tool_always') {
                    setBanner('Approved — always allowed for this tool.');
                  } else if (res.grantMode === 'trust_connection') {
                    setBanner('Approved — marked Private in Firewall.');
                  } else if (res.execution?.dispatched && res.execution?.status === 'succeeded') {
                    setBanner('Approved and executed.');
                  }
                  void trackWebEvent('cockpit_approval_action', {
                    decision: 'approved',
                    grant_mode: res.grantMode ?? 'once',
                  });
                }}
                onRecoverLease={async (id, targetWsId, grantMode) => {
                  await withStepUpRetry(() =>
                    apiFetch(`/v1/approvals/${id}/recover-lease`, {
                      method: 'POST',
                      token,
                      body: JSON.stringify({
                        workspaceId: targetWsId ?? workspaceId,
                        grantMode: grantMode ?? 'lease_15m',
                        ownerSessionConfirm: true,
                      }),
                    }),
                  );
                  await refreshAll(token, workspaceId);
                  setBanner(
                    grantMode === 'lease_1h'
                      ? 'Unlocked reads for 1 hour.'
                      : grantMode === 'agent_always'
                        ? 'Unlocked reads for this agent.'
                        : 'Unlocked reads for 15 minutes.',
                  );
                }}
                onDeny={async (id, targetWsId) => {
                  await apiFetch(`/v1/approvals/${id}/deny`, {
                    method: 'POST',
                    token,
                    body: JSON.stringify({ workspaceId: targetWsId ?? workspaceId }),
                  });
                  await refreshAll(token, workspaceId);
                  void trackWebEvent('cockpit_approval_action', { decision: 'denied' });
                }}
              />
            )}

            {tab === 'activity' && (
              <ActivityView
                workspaceId={workspaceId}
                standaloneAgents={globalStandaloneAgents}
                receipts={receipts}
                totalReceiptsCount={activityTotalCount}
                hasMoreReceipts={activityHasMore}
                activityLimit={activityLimit}
                loadingLimit={loadingActivityLimit}
                onChangeActivityLimit={async (nextLimit) => {
                  const prevLimit = activityLimitRef.current;
                  activityLimitRef.current = nextLimit;
                  setActivityLimit(nextLimit);
                  setLoadingActivityLimit(true);
                  const numericLimit = nextLimit === 'all' ? 2000 : nextLimit;
                  try {
                    const res = await apiFetch<{
                      receipts: ReceiptItem[];
                      totalCount?: number;
                      hasMore?: boolean;
                    }>(`/v1/activity?workspaceId=${workspaceId}&limit=${numericLimit}`, { token });
                    setReceipts(res.receipts);
                    setActivityTotalCount(res.totalCount ?? res.receipts.length);
                    setActivityHasMore(Boolean(res.hasMore));
                  } catch (err) {
                    activityLimitRef.current = prevLimit;
                    setActivityLimit(prevLimit);
                    setBanner(err instanceof Error ? err.message : 'Unable to load activity events');
                  } finally {
                    setLoadingActivityLimit(false);
                  }
                }}
                harnesses={harnesses}
                agents={agents}
                profiles={profiles}
                tools={workspaceTools}
                connections={connections}
                memoryVaults={memoryVaults}
                skills={skills}
                approvals={approvals}
                lockedDown={effectiveLockedDown}
                advancedReceipts={advancedReceipts}
                onToggleAdvanced={() => setAdvancedReceipts((v) => !v)}
                liveMode={liveMode}
                liveConnected={liveConnected}
                onToggleLiveMode={toggleLiveMode}
                onRefresh={() => void refreshAll(token, workspaceId)}
                onNavigate={navigateTab}
                onAddAgent={() => openConnectAgentModal()}
                onAddConnection={() => navigateTab('connections')}
                onAddSkill={() => {
                  setOpenCreateSkill(true);
                  navigateTab('skills');
                }}
                initialAgentFilter={activityAgentFilter}
              />
            )}

            {tab === 'events' && (
              <EventsBusView
                workspaceId={workspaceId}
                canManage={canReviewWorkspaceTools}
                isOwner={activeWorkspace?.role === 'owner' || !activeWorkspace?.role}
                lockedDown={effectiveLockedDown}
                agents={agents}
                busAgents={busAgents}
                subscriptions={eventSubscriptions}
                heldDeliveries={heldDeliveries}
                busEvents={busEvents}
                handoffPermissions={handoffPermissions}
                onRefresh={() => refreshAll(token, workspaceId)}
                onCreateWakeTarget={async (input) => {
                  await apiFetch('/v1/events/wake-targets', {
                    method: 'POST',
                    token,
                    body: JSON.stringify({
                      workspaceId,
                      label: input.label,
                      targetKind: input.targetKind,
                      eventName: input.eventName,
                      arguments: input.topic ? { topic: input.topic } : {},
                      callbackUrl: input.callbackUrl,
                      secret: input.secret,
                      opaqueWake: input.opaqueWake,
                      maxWakesPerWindow: input.maxWakesPerWindow,
                      responseLevel: input.responseLevel,
                      debounceMs: input.debounceMs,
                      dailyBudget: input.dailyBudget,
                    }),
                  });
                  await refreshAll(token, workspaceId);
                  setBanner(`Auto-wake "${input.label}" added.`);
                }}
                onRevokeSubscription={async (id) => {
                  await apiFetch(`/v1/events/subscriptions/${id}/revoke`, {
                    method: 'POST',
                    token,
                    body: JSON.stringify({ workspaceId }),
                  });
                  await refreshAll(token, workspaceId);
                  setBanner('Auto-wake removed.');
                }}
                onReleaseHeldDelivery={async (id) => {
                  await apiFetch(`/v1/events/deliveries/${id}/release`, {
                    method: 'POST',
                    token,
                    body: JSON.stringify({ workspaceId }),
                  });
                  await refreshAll(token, workspaceId);
                  setBanner('Paused wake sent.');
                }}
                onDismissHeldDelivery={async (id) => {
                  await apiFetch(`/v1/events/deliveries/${id}/dismiss`, {
                    method: 'POST',
                    token,
                    body: JSON.stringify({ workspaceId }),
                  });
                  await refreshAll(token, workspaceId);
                  setBanner('Paused wake skipped.');
                }}
                onSendOverseerBroadcast={async (input) => {
                  await apiFetch('/v1/events/overseer', {
                    method: 'POST',
                    token,
                    body: JSON.stringify({
                      workspaceId,
                      topic: input.topic,
                      summary: input.summary,
                      message: input.message,
                      priority: input.priority,
                      targetAgentId: input.targetAgentId,
                      ...(input.threadId ? { threadId: input.threadId } : {}),
                    }),
                  });
                  await refreshAll(token, workspaceId);
                  setBanner('Message sent to your AI agents.');
                }}
                onApprovePendingHandoff={async (eventId) => {
                  await apiFetch(`/v1/events/bus/${encodeURIComponent(eventId)}/approve`, {
                    method: 'POST',
                    token,
                    body: JSON.stringify({ workspaceId }),
                  });
                  await refreshAll(token, workspaceId);
                  setBanner('Handoff approved and delivered.');
                }}
                onRejectPendingHandoff={async (eventId) => {
                  await apiFetch(`/v1/events/bus/${encodeURIComponent(eventId)}/reject`, {
                    method: 'POST',
                    token,
                    body: JSON.stringify({ workspaceId }),
                  });
                  await refreshAll(token, workspaceId);
                  setBanner('Handoff blocked.');
                }}
                onDeleteThread={async (threadId) => {
                  await apiFetch(`/v1/events/bus/threads/${encodeURIComponent(threadId)}?workspaceId=${workspaceId}`, {
                    method: 'DELETE',
                    token,
                  });
                  await refreshAll(token, workspaceId);
                  setBanner('Conversation deleted.');
                }}
                onClearAllThreads={async () => {
                  await apiFetch(`/v1/events/bus?workspaceId=${workspaceId}`, {
                    method: 'DELETE',
                    token,
                  });
                  await refreshAll(token, workspaceId);
                  setBanner('All handoff conversations cleared.');
                }}
                onUpdateProfileHandoffRouting={async (profileId, handoffRouting) => {
                  await apiFetch(`/v1/profiles/${profileId}`, {
                    method: 'PATCH',
                    token,
                    body: JSON.stringify({ workspaceId, handoffRouting }),
                  });
                  await refreshAll(token, workspaceId);
                  setBanner('Updated profile handoff access.');
                }}
                onUpsertHandoffRoute={async (input) => {
                  await apiFetch('/v1/events/handoff-routes', {
                    method: 'PUT',
                    token,
                    body: JSON.stringify({ workspaceId, ...input }),
                  });
                  await refreshAll(token, workspaceId);
                  setBanner('Saved handoff route.');
                }}
                onDeleteHandoffRoute={async (routeId) => {
                  await apiFetch(`/v1/events/handoff-routes/${routeId}?workspaceId=${workspaceId}`, {
                    method: 'DELETE',
                    token,
                  });
                  await refreshAll(token, workspaceId);
                  setBanner('Removed handoff route.');
                }}
              />
            )}

            {tab === 'agents' && (
              <AgentsView
                scope="workspace"
                workspaceId={workspaceId}
                workspaceSlug={activeWorkspace?.slug}
                workspaceName={activeWorkspace?.name}
                workspaces={workspaces}
                harnesses={harnesses}
                agents={agents}
                connections={connections}
                profiles={profiles}
                newAgentCreds={newAgentCreds}
                onManageProfiles={() => navigateTab('profiles')}
                onOpenGlobalAgents={() => navigateTab('agents')}
                onViewActivity={(agentId) => {
                  setActivityAgentFilter(agentId ?? null);
                  navigateTab('activity');
                }}
                onLoadWorkspaceProfiles={async (targetWsId) => {
                  const res = await apiFetch<{ profiles: PermissionProfileItem[] }>(
                    `/v1/profiles?workspaceId=${targetWsId}`,
                    { token },
                  );
                  return res.profiles;
                }}
                onRevokeAgentRule={async (agentId, ruleId, targetWsId) => {
                  await apiFetch(`/v1/agents/${agentId}/rules/${ruleId}?workspaceId=${encodeURIComponent(targetWsId ?? workspaceId)}`, {
                    method: 'DELETE',
                    token,
                  });
                  await refreshAll(token, workspaceId);
                  setBanner('Revoked permission rule.');
                }}
                onUpdateHarness={async (harnessId, input) => {
                  await apiFetch(`/v1/harnesses/${harnessId}`, {
                    method: 'PATCH',
                    token,
                    body: JSON.stringify(input),
                  });
                  await refreshAll(token, workspaceId);
                  if (input.expiryDisabled === true) {
                    setBanner('Disabled key expiry for agent.');
                  } else if (input.expiryDisabled === false) {
                    setBanner('Enabled 90-day key expiry for agent.');
                  } else if (input.expiresInDays !== undefined || input.expiresAt !== undefined) {
                    setBanner('Updated agent key expiry.');
                  } else if (input.name !== undefined) {
                    setBanner(`Renamed agent to "${input.name}".`);
                  } else {
                    setBanner('Updated agent.');
                  }
                }}
                onUpdateAgent={async (agentId, input, targetWsId) => {
                  await apiFetch(`/v1/agents/${agentId}`, {
                    method: 'PATCH',
                    token,
                    body: JSON.stringify({ workspaceId: targetWsId ?? workspaceId, ...input }),
                  });
                  await refreshAll(token, workspaceId);
                  if (input.expiryDisabled === true) {
                    setBanner('Disabled key expiry for agent.');
                  } else if (input.expiryDisabled === false) {
                    setBanner('Enabled 90-day key expiry for agent.');
                  } else if (input.expiresInDays !== undefined || input.expiresAt !== undefined) {
                    setBanner('Updated agent key expiry.');
                  } else if (input.name !== undefined) {
                    setBanner(`Renamed agent to "${input.name}".`);
                  } else {
                    setBanner('Updated agent.');
                  }
                }}
                onUpdateHarnessBinding={async (harnessId, targetWsId, input) => {
                  await apiFetch(`/v1/harnesses/${harnessId}/bindings/${targetWsId}`, {
                    method: 'PUT',
                    token,
                    body: JSON.stringify(input),
                  });
                  await refreshAll(token, workspaceId);
                  setBanner(
                    input.profileId === null && Array.isArray(input.allowedScopes) && input.allowedScopes.length === 0
                      ? 'Removed profile — agent now has no access.'
                      : 'Updated agent profile.',
                  );
                }}
                onRemoveHarnessBinding={async (harnessId, targetWsId) => {
                  await apiFetch(`/v1/harnesses/${harnessId}/bindings/${targetWsId}`, {
                    method: 'DELETE',
                    token,
                  });
                  await refreshAll(token, workspaceId);
                  setBanner('Removed AI agent access.');
                }}
                onRevokeHarness={async (harnessId) => {
                  await apiFetch(`/v1/harnesses/${harnessId}/revoke`, {
                    method: 'POST',
                    token,
                    body: JSON.stringify({}),
                  });
                  await refreshAll(token, workspaceId);
                  setBanner('Disconnected AI agent.');
                }}
                onDeleteHarness={async (harnessId) => {
                  await apiFetch(`/v1/harnesses/${harnessId}`, {
                    method: 'DELETE',
                    token,
                  });
                  await refreshAll(token, workspaceId);
                  setBanner('Deleted AI agent.');
                }}
                onRegister={async (input) => {
                  const targetWsId = input.workspaceId ?? workspaceId;
                  if (input.scopeMode === 'universal') {
                    const res = await apiFetch<{
                      id: string;
                      clientId: string;
                      clientSecret: string;
                      accessToken: string;
                    }>('/v1/harnesses', {
                      method: 'POST',
                      token,
                      body: JSON.stringify({
                        name: input.name,
                        clientType: input.clientType,
                        routingMode: 'pinned',
                        activeWorkspaceId: targetWsId,
                        ...(input.expiryDisabled !== undefined ? { expiryDisabled: input.expiryDisabled } : {}),
                        ...(input.expiresInDays !== undefined ? { expiresInDays: input.expiresInDays } : {}),
                        bindings: [
                          {
                            workspaceId: targetWsId,
                            profileId: input.profileId ?? null,
                            preset: input.preset,
                            ...(input.allowedScopes !== undefined ? { allowedScopes: input.allowedScopes } : {}),
                            ...(input.memoryRouting !== undefined ? { memoryRouting: input.memoryRouting } : {}),
                            ...(input.allowAccessRequests !== undefined
                              ? { allowAccessRequests: input.allowAccessRequests }
                              : {}),
                          },
                        ],
                      }),
                    });
                    const creds = { ...res, name: input.name };
                    if (!input.silentBanner) setNewAgentCreds(creds);
                    await refreshAll(token, workspaceId);
                    return creds;
                  }
                  const res = await apiFetch<{ id: string; clientId: string; clientSecret: string; accessToken: string }>(
                    '/v1/agents',
                    {
                      method: 'POST',
                      token,
                      body: JSON.stringify({
                        workspaceId: targetWsId,
                        name: input.name,
                        clientType: input.clientType,
                        preset: input.preset,
                        profileId: input.profileId,
                        ...(input.allowedScopes !== undefined ? { allowedScopes: input.allowedScopes } : {}),
                        ...(input.memoryRouting !== undefined ? { memoryRouting: input.memoryRouting } : {}),
                        ...(input.allowAccessRequests !== undefined
                          ? { allowAccessRequests: input.allowAccessRequests }
                          : {}),
                        ...(input.expiryDisabled !== undefined ? { expiryDisabled: input.expiryDisabled } : {}),
                        ...(input.expiresInDays !== undefined ? { expiresInDays: input.expiresInDays } : {}),
                      }),
                    },
                  );
                  const creds = { ...res, name: input.name };
                  if (!input.silentBanner) setNewAgentCreds(creds);
                  await refreshAll(token, workspaceId);
                  return creds;
                }}
                onRevoke={async (id, targetWsId) => {
                  await apiFetch(`/v1/agents/${id}/revoke`, {
                    method: 'POST',
                    token,
                    body: JSON.stringify({ workspaceId: targetWsId ?? workspaceId }),
                  });
                  await refreshAll(token, workspaceId);
                }}
                onDeleteAgent={async (id, targetWsId) => {
                  await apiFetch(`/v1/agents/${id}?workspaceId=${encodeURIComponent(targetWsId ?? workspaceId)}`, {
                    method: 'DELETE',
                    token,
                  });
                  await refreshAll(token, workspaceId);
                  setBanner('Deleted AI agent.');
                }}
                onUpdatePermissions={async (agentId, input, targetWsId) => {
                  await apiFetch(`/v1/agents/${agentId}`, {
                    method: 'PATCH',
                    token,
                    body: JSON.stringify({ workspaceId: targetWsId ?? workspaceId, ...input }),
                  });
                  await refreshAll(token, workspaceId);
                  setBanner(
                    input.profileId
                      ? 'Assigned profile to AI agent.'
                      : input.profileId === null && Array.isArray(input.allowedScopes) && input.allowedScopes.length === 0
                        ? 'Removed profile — agent now has no access.'
                        : 'Updated AI agent rules.',
                  );
                }}
                onCreateProfile={async (input) => {
                  const res = await apiFetch<{ profile: PermissionProfileItem }>('/v1/profiles', {
                    method: 'POST',
                    token,
                    body: JSON.stringify({ workspaceId, ...input }),
                  });
                  await refreshAll(token, workspaceId);
                  setBanner(`Saved profile "${input.name}".`);
                  return res.profile;
                }}
              />
            )}

            {tab === 'profiles' && (
                  <ProfilesView
                    workspaceId={workspaceId}
                    profiles={profiles}
                    connections={connections}
                    agents={agents}
                    harnesses={harnesses}
                    tools={workspaceTools}
                    memoryVaults={memoryVaults}
                    safetyCeiling={activeWorkspace?.safety_ceiling ?? 'none'}
                    workspacePolicyProposalsEnabled={activeWorkspace?.policy_proposals_enabled ?? true}
                    initialOpenCreate={openCreateProfile}
                    onConsumeInitialOpenCreate={consumeCreateProfile}
                    onCreateProfile={async (input) => {
                      await apiFetch('/v1/profiles', {
                        method: 'POST',
                        token,
                        body: JSON.stringify({ workspaceId, ...input }),
                      });
                      await refreshAll(token, workspaceId);
                      setBanner(`Created profile "${input.name}".`);
                    }}
                    onUpdateProfile={async (id, input) => {
                      const res = await apiFetch<{ profile: PermissionProfileItem; syncedAgentsCount?: number }>(
                        `/v1/profiles/${id}`,
                        {
                          method: 'PATCH',
                          token,
                          body: JSON.stringify({ workspaceId, ...input }),
                        },
                      );
                      await refreshAll(token, workspaceId);
                      const synced = res.syncedAgentsCount ?? 0;
                      setBanner(
                        synced > 0
                          ? `Saved profile and synced ${synced} assigned AI ${synced === 1 ? 'agent' : 'agents'}.`
                          : 'Saved profile changes.',
                      );
                    }}
                    onDeleteProfile={async (id) => {
                      await apiFetch(`/v1/profiles/${id}?workspaceId=${workspaceId}`, {
                        method: 'DELETE',
                        token,
                      });
                      await refreshAll(token, workspaceId);
                    }}
                    onApplyToAgent={async (agentId, input) => {
                      await apiFetch(`/v1/agents/${agentId}`, {
                        method: 'PATCH',
                        token,
                        body: JSON.stringify({ workspaceId, ...input }),
                      });
                      await refreshAll(token, workspaceId);
                      setBanner('Assigned profile to AI agent.');
                    }}
                    onOpenBackup={() => {
                      setSettingsSubTab('backup');
                      navigateTab('settings');
                    }}
                  />
            )}

            {tab === 'firewall' && (
                  <FirewallView
                    workspaceId={workspaceId}
                    token={token}
                    onBanner={setBanner}
                    hostedMode={hostedMode}
                    isInstanceOwner={isInstanceOwner}
                    canEdit={isWorkspaceOwner}
                    canReviewTools={canReviewWorkspaceTools}
                    onFlaggedToolsChanged={async () => {
                      await refreshAll(token, workspaceId);
                    }}
                  />
            )}

            {tab === 'connections' && (
              <ConnectionsView
                workspaceId={workspaceId}
                workspaceSlug={activeWorkspace?.slug}
                connections={connections}
                profiles={profiles}
                firewallBoundaries={firewallBoundaries}
                flaggedTools={spaceFlaggedTools}
                canReviewTools={canReviewWorkspaceTools}
                safetyCeiling={activeWorkspace?.safety_ceiling ?? 'none'}
                onOpenProfiles={() => navigateTab('profiles')}
                onReviewFlaggedTool={canReviewWorkspaceTools ? handleReviewFlaggedTool : undefined}
                onReviewConnectionTools={canReviewWorkspaceTools ? handleReviewConnectionTools : undefined}
                onSetConnectionBoundary={
                  isWorkspaceOwner
                    ? async (connectionId, boundary, name) => {
                        await apiFetch(`/v1/firewall/connections/${connectionId}/trust`, {
                          method: 'POST',
                          token,
                          body: JSON.stringify({ workspaceId, boundary }),
                        });
                        await refreshAll(token, workspaceId);
                        setBanner(
                          boundary === 'private'
                            ? `${name ?? 'App'} marked Private — routine updates run smoothly.`
                            : boundary === 'external'
                              ? `${name ?? 'App'} marked Outside — asks after external reads.`
                              : `Reset ${name ?? 'app'} to default Firewall trust.`,
                        );
                      }
                    : undefined
                }
                onUpdateProfile={async (id, input) => {
                  const res = await apiFetch<{ profile: PermissionProfileItem; syncedAgentsCount?: number }>(
                    `/v1/profiles/${id}`,
                    {
                      method: 'PATCH',
                      token,
                      body: JSON.stringify({ workspaceId, ...input }),
                    },
                  );
                  await refreshAll(token, workspaceId);
                  const synced = res.syncedAgentsCount ?? 0;
                  setBanner(
                    synced > 0
                      ? `Updated profile access and synced ${synced} assigned AI ${synced === 1 ? 'agent' : 'agents'}.`
                      : 'Updated profile access.',
                  );
                }}
                oauthCallbackUrl={oauthCallbackUrl}
                catalogMeta={catalogMeta}
                initialConnectProvider={connectProvider}
                onConsumeInitialConnectProvider={consumeConnectProvider}
                onDiscoverMcp={async (input) => {
                  const res = await apiFetch<{
                    tools: Array<{ name: string; description?: string }>;
                    resources?: Array<{ uri: string; name: string; title?: string; mimeType?: string }>;
                    prompts?: Array<{ name: string; title?: string; description?: string }>;
                    serverInfo?: { serverName?: string; title?: string; version?: string; iconUrl?: string };
                  }>(
                    '/v1/gateways/discover',
                    {
                      method: 'POST',
                      token,
                      body: JSON.stringify(input),
                    },
                  );
                  return res.tools;
                }}
                onDiscoverSnapshot={async (input) => {
                  return apiFetch<{
                    requiresAuth?: boolean;
                    authInfo?: {
                      mode: 'cimd' | 'dcr' | 'manual_required' | 'token_only';
                      ready: boolean;
                      authorizationServer?: string;
                      scopesSupported?: string[];
                      resourceDocumentation?: string;
                      message: string;
                    };
                    tools: Array<{ name: string; description?: string }>;
                    resources?: Array<{ uri: string; name: string; title?: string; mimeType?: string }>;
                    prompts?: Array<{ name: string; title?: string; description?: string }>;
                    serverInfo?: { serverName?: string; title?: string; version?: string; iconUrl?: string };
                  }>('/v1/gateways/discover', {
                    method: 'POST',
                    token,
                    body: JSON.stringify(input),
                  });
                }}
                onStartOAuth={async (input: {
                  provider: string;
                  connectionId?: string;
                  displayName?: string;
                  mcpUrl?: string;
                  allowedResources?: string[];
                  projectRef?: string | null;
                  clientId?: string;
                  clientSecret?: string;
                }) => {
                  const res = await apiFetch<{
                    requiresAuth?: boolean;
                    authorizeUrl?: string;
                    connected?: boolean;
                    reconnected?: boolean;
                    connectionId?: string;
                    toolsCount?: number;
                  }>('/v1/connections/oauth/start', {
                    method: 'POST',
                    token,
                    body: JSON.stringify({ workspaceId, ...input }),
                  });
                  if (res.connected) {
                    await refreshAll(token, workspaceId);
                    setBanner(
                      `${res.reconnected ? 'Reconnected' : 'Connected'} ${input.displayName ?? input.provider} (${res.toolsCount ?? 0} tools).`,
                    );
                  } else if (input.clientId) {
                    void refreshAll(token, workspaceId);
                  }
                  void trackWebEvent('cockpit_connection_flow_started', { provider: input.provider });
                  return res;
                }}
                onListTools={async (connectionId) => {
                  const res = await apiFetch<{
                    tools: Array<{
                      id: string;
                      name: string;
                      description: string | null;
                      access_mode: string;
                      access_mode_override?: string | null;
                      approved_by_owner?: boolean;
                      firewall_status?: string;
                      firewall_findings?: Array<{ severity?: string; code?: string; detail?: string }> | null;
                    }>;
                  }>(`/v1/connections/${connectionId}/tools?workspaceId=${workspaceId}`, { token });
                  return res.tools;
                }}
                onListCatalog={async (connectionId) => {
                  return apiFetch<{
                    tools: Array<{
                      id: string;
                      name: string;
                      description: string | null;
                      access_mode: string;
                      access_mode_override?: string | null;
                      approved_by_owner?: boolean;
                      firewall_status?: string;
                      firewall_findings?: Array<{ severity?: string; code?: string; detail?: string }> | null;
                      metadata?: Record<string, unknown>;
                    }>;
                    resources: Array<{ id: string; uri: string; name: string; title: string | null; description: string | null; mime_type: string | null }>;
                    prompts: Array<{ id: string; name: string; title: string | null; description: string | null }>;
                  }>(`/v1/connections/${connectionId}/tools?workspaceId=${workspaceId}`, { token });
                }}
                onUpdateTool={async (connectionId, toolId, input) => {
                  const res = await apiFetch<{
                    tool: { id: string; access_mode: string; access_mode_override?: string | null; approved_by_owner?: boolean };
                  }>(`/v1/connections/${connectionId}/tools/${toolId}`, {
                    method: 'PATCH',
                    token,
                    body: JSON.stringify({ workspaceId, ...input }),
                  });
                  await refreshAll(token, workspaceId);
                  return res.tool;
                }}
                onUpdateConnection={async (connectionId, input) => {
                  const res = await apiFetch<{
                    connection?: {
                      id: string;
                      display_name: string;
                      base_url?: string | null;
                      allowed_resources: string[];
                    };
                  }>(`/v1/connections/${connectionId}`, {
                    method: 'PATCH',
                    token,
                    body: JSON.stringify({ workspaceId, ...input }),
                  });
                  await refreshAll(token, workspaceId);
                  return res;
                }}
                onSyncTools={async (connectionId) => {
                  try {
                    const res = await apiFetch<{
                      toolsCount: number;
                      tools: Array<{ name: string; description?: string }>;
                    }>(`/v1/connections/${connectionId}/sync-tools`, {
                      method: 'POST',
                      token,
                      body: JSON.stringify({ workspaceId }),
                    });
                    await refreshAll(token, workspaceId);
                    return res;
                  } catch (err) {
                    await refreshAll(token, workspaceId);
                    throw err;
                  }
                }}
                onCreate={async (input) => {
                  const created = await apiFetch<{ connectionId?: string }>('/v1/connections', {
                    method: 'POST',
                    token,
                    body: JSON.stringify({
                      workspaceId,
                      provider: input.provider,
                      displayName: input.displayName,
                      credentialKind: input.secretValue ? 'encrypted_secret' : 'oauth_token',
                      baseUrl: input.baseUrl,
                      secretValue: input.secretValue,
                      allowedScopes: ['read', 'write_with_approval'],
                      allowedResources: input.allowedResources,
                      ...(input.projectRef !== undefined ? { projectRef: input.projectRef } : {}),
                    }),
                  });
                  if (created.connectionId && input.baseUrl) {
                    await apiFetch(`/v1/connections/${created.connectionId}/sync-tools`, {
                      method: 'POST',
                      token,
                      body: JSON.stringify({ workspaceId }),
                    }).catch(() => null);
                  }
                  await refreshAll(token, workspaceId);
                  setBanner(`Connected ${input.displayName}.`);
                  return created;
                }}
                onRevoke={async (id) => {
                  await apiFetch(`/v1/connections/${id}/revoke`, {
                    method: 'POST',
                    token,
                    body: JSON.stringify({ workspaceId }),
                  });
                  await refreshAll(token, workspaceId);
                }}
              />
            )}

            {tab === 'skills' && (
                  <SkillsView
                    workspaceId={workspaceId}
                    skills={skills}
                    profiles={profiles}
                    initialOpenCreate={openCreateSkill}
                    onConsumeInitialOpenCreate={consumeCreateSkill}
                    onManageProfiles={() => navigateTab('profiles')}
                    onCreate={async (input) => {
                      await apiFetch('/v1/skills', {
                        method: 'POST',
                        token,
                        body: JSON.stringify({
                          workspaceId,
                          slug: input.slug,
                          name: input.name,
                          description: input.description,
                          skillMarkdown: input.skillMarkdown,
                          referenceFiles: [],
                        }),
                      });
                      await refreshAll(token, workspaceId);
                    }}
                  />
            )}

            {tab === 'memory' && (
                  <MemoryView
                    workspaceId={workspaceId}
                    memories={memories}
                    vaults={memoryVaults}
                    entities={memoryEntities}
                    profiles={profiles}
                    agents={agents}
                    harnesses={harnesses}
                    connections={connections}
                    policy={policy}
                    safetyCeiling={activeWorkspace?.safety_ceiling ?? 'none'}
                    initialOpenExtract={openMemoryExtract}
                    onConsumeInitialOpenExtract={consumeMemoryExtract}
                    onManageProfiles={() => navigateTab('profiles')}
                    onOpenConnections={() => navigateTab('connections')}
                    onOpenSkills={() => navigateTab('skills')}
                    onCreateVault={async (input) => {
                      const res = await apiFetch<{ vault: MemoryVaultItem }>('/v1/memory/vaults', {
                        method: 'POST',
                        token,
                        body: JSON.stringify({ workspaceId, ...input }),
                      });
                      await refreshAll(token, workspaceId);
                      setBanner(`Created memory vault "${input.name}".`);
                      return res.vault;
                    }}
                    onUpdateVault={async (vaultId, input) => {
                      await apiFetch(`/v1/memory/vaults/${vaultId}`, {
                        method: 'PATCH',
                        token,
                        body: JSON.stringify({ workspaceId, ...input }),
                      });
                      await refreshAll(token, workspaceId);
                      if (input.stateless === true) {
                        setBanner('Enabled Stateless Mode for memory vault.');
                      } else if (input.stateless === false) {
                        setBanner('Resumed saving for memory vault.');
                      } else if (input.name !== undefined || input.description !== undefined) {
                        setBanner('Saved memory vault changes.');
                      }
                    }}
                    onDeleteVault={async (vaultId) => {
                      await apiFetch(`/v1/memory/vaults/${vaultId}?workspaceId=${workspaceId}`, {
                        method: 'DELETE',
                        token,
                      });
                      await refreshAll(token, workspaceId);
                      setBanner('Deleted memory vault (notes moved to General).');
                    }}
                    onCreate={async (input) => {
                      await apiFetch('/v1/memory', {
                        method: 'POST',
                        token,
                        body: JSON.stringify({
                          workspaceId,
                          vaultId: input.vaultId,
                          scope: input.scope,
                          category: input.category ?? 'fact',
                          memoryType: input.memoryType ?? (input.pinned ? 'core' : 'semantic'),
                          blockKey: input.blockKey || undefined,
                          classification: input.classification,
                          title: input.title,
                          content: input.content,
                          pinned: input.pinned ?? input.memoryType === 'core',
                          sourceOrigin: 'user',
                        }),
                      });
                      await refreshAll(token, workspaceId);
                    }}
                    onExtract={async (input) => {
                      const res = await apiFetch<{
                        extractedCount: number;
                        extractor: string;
                        hasMore?: boolean;
                        omittedCount?: number;
                        nextOffset?: number | null;
                        warning?: string | null;
                      }>('/v1/memory/extract', {
                        method: 'POST',
                        token,
                        body: JSON.stringify({ workspaceId, ...input }),
                      });
                      await refreshAll(token, workspaceId);
                      setBanner(
                        res.hasMore
                          ? `Extracted ${res.extractedCount} memory item(s) (${res.extractor}). ${res.omittedCount ?? 0} more not yet imported — extract again to continue.`
                          : `Extracted ${res.extractedCount} memory item(s) (${res.extractor}).`,
                      );
                      return res;
                    }}
                    onSearch={async (input) => {
                      return apiFetch<{
                        results: Array<{
                          id: string;
                          title: string;
                          content: string;
                          excerpt: string;
                          score: number;
                          memoryType?: string;
                          trustTier?: string;
                          hasVerbatimSource?: boolean;
                          sourceChunkId?: string | null;
                          matchedEntities: string[];
                          estimatedTokens: number;
                          fullTokens: number;
                          explain?: import('./types').RecallExplainView;
                        }>;
                        supersededWarnings?: Array<{
                          matchedSupersededId: string;
                          matchedTitle: string;
                          supersededAt: string;
                          replacedById: string | null;
                          replacedByTitle: string | null;
                          notice: string;
                        }>;
                        meta: {
                          totalMatched: number;
                          estimatedTokens: number;
                          savedTokens: number;
                          signalsUsed: string[];
                          rerankerModel?: string | null;
                        };
                      }>('/v1/memory/search', {
                        method: 'POST',
                        token,
                        body: JSON.stringify({
                          workspaceId,
                          vaultId: input.vaultId,
                          query: input.query,
                          entity: input.entity,
                          includeExplain: true,
                          mode: 'compact',
                          tokenBudget: 1800,
                          limit: 15,
                        }),
                      });
                    }}
                    onConfirm={async (id, decision) => {
                      await apiFetch(`/v1/memory/${id}/confirm`, {
                        method: 'POST',
                        token,
                        body: JSON.stringify({ workspaceId, decision }),
                      });
                      await refreshAll(token, workspaceId);
                    }}
                    onConfirmAll={async (decision) => {
                      const res = await apiFetch<{ updatedCount: number }>('/v1/memory/confirm-all', {
                        method: 'POST',
                        token,
                        body: JSON.stringify({ workspaceId, decision }),
                      });
                      await refreshAll(token, workspaceId);
                      setBanner(
                        decision === 'confirmed'
                          ? `Approved and saved ${res.updatedCount} memory suggestion(s).`
                          : `Declined ${res.updatedCount} memory suggestion(s).`,
                      );
                    }}
                    onInitMemoryBank={async (vaultId) => {
                      await apiFetch('/v1/memory/bank/init', {
                        method: 'POST',
                        token,
                        body: JSON.stringify({ workspaceId, ...(vaultId ? { vaultId } : {}) }),
                      });
                      await refreshAll(token, workspaceId);
                      setBanner('Initialized structured project docs.');
                    }}
                    onUpdateMemory={async (id, input) => {
                      await apiFetch(`/v1/memory/${id}`, {
                        method: 'PATCH',
                        token,
                        body: JSON.stringify({ workspaceId, ...input }),
                      });
                      await refreshAll(token, workspaceId);
                    }}
                    onDeleteMemory={async (id) => {
                      await apiFetch(`/v1/memory/${id}?workspaceId=${workspaceId}`, {
                        method: 'DELETE',
                        token,
                      });
                      await refreshAll(token, workspaceId);
                    }}
                    onExport={async (format, vaultId) => {
                      const params = new URLSearchParams({ workspaceId, format });
                      if (vaultId) params.set('vaultId', vaultId);
                      const raw = await apiFetch<unknown>(`/v1/memory/export?${params.toString()}`, {
                        token,
                      });
                      const text = typeof raw === 'string' ? raw : JSON.stringify(raw, null, 2);
                      const isMd = format === 'markdown' || format === 'frontmatter_markdown';
                      setBanner(`Exported ${text.length} bytes of ${isMd ? 'Markdown' : 'JSON'} memory.`);
                      try {
                        const blob = new Blob([text], {
                          type: isMd ? 'text/markdown' : 'application/json',
                        });
                        const url = URL.createObjectURL(blob);
                        const a = document.createElement('a');
                        a.href = url;
                        a.download = `glassgate-memory${format === 'frontmatter_markdown' ? '-yaml' : ''}.${isMd ? 'md' : 'json'}`;
                        a.click();
                        URL.revokeObjectURL(url);
                      } catch {
                        // ignore
                      }
                    }}
                    onLoadConflicts={async (vaultId) => {
                      const params = new URLSearchParams({ workspaceId });
                      if (vaultId) params.set('vaultId', vaultId);
                      const res = await apiFetch<{ conflicts: import('./types').MemoryConflictItem[] }>(
                        `/v1/memory/conflicts?${params.toString()}`,
                        { token },
                      );
                      return res.conflicts;
                    }}
                    onResolveConflict={async (conflictId, resolution) => {
                      const res = await apiFetch<{ resolved: boolean; cascadedCount: number }>(
                        `/v1/memory/conflicts/${conflictId}/resolve`,
                        {
                          method: 'POST',
                          token,
                          body: JSON.stringify({ workspaceId, resolution }),
                        },
                      );
                      await refreshAll(token, workspaceId);
                      setBanner(
                        resolution === 'supersede' && res.cascadedCount > 0
                          ? `Superseded old fact and flagged ${res.cascadedCount} dependent fact(s) for review.`
                          : `Conflict resolved (${resolution}).`,
                      );
                    }}
                    onLoadGraph={async (vaultId) => {
                      const params = new URLSearchParams({ workspaceId, action: 'overview' });
                      if (vaultId) params.set('vaultId', vaultId);
                      return apiFetch<import('./types').MemoryGraphData>(`/v1/memory/graph?${params.toString()}`, {
                        token,
                      });
                    }}
                    onMergeEntity={async (sourceEntityId, targetEntityId) => {
                      await apiFetch(`/v1/memory/entities/${sourceEntityId}/merge`, {
                        method: 'POST',
                        token,
                        body: JSON.stringify({ workspaceId, targetEntityId }),
                      });
                      await refreshAll(token, workspaceId);
                      setBanner('Merged duplicate graph entities.');
                    }}
                    onArchiveEntity={async (entityId) => {
                      await apiFetch(`/v1/memory/entities/${entityId}/archive`, {
                        method: 'POST',
                        token,
                        body: JSON.stringify({ workspaceId }),
                      });
                      setBanner('Archived graph entity.');
                    }}
                    onLoadBriefings={async (vaultId) => {
                      const params = new URLSearchParams({ workspaceId });
                      if (vaultId) params.set('vaultId', vaultId);
                      const res = await apiFetch<{ briefings: import('./types').MemoryBriefingItem[] }>(
                        `/v1/memory/briefings?${params.toString()}`,
                        { token },
                      );
                      return res.briefings;
                    }}
                    onRefreshBriefing={async (vaultId) => {
                      const res = await apiFetch<{ briefing: import('./types').MemoryBriefingItem }>(
                        '/v1/memory/briefings/refresh',
                        {
                          method: 'POST',
                          token,
                          body: JSON.stringify({ workspaceId, vaultId }),
                        },
                      );
                      setBanner('Compiled updated Living Vault Briefing.');
                      return res.briefing;
                    }}
                    onFeedback={async (memoryId, signal) => {
                      await apiFetch(`/v1/memory/${memoryId}/feedback`, {
                        method: 'POST',
                        token,
                        body: JSON.stringify({ workspaceId, signal }),
                      });
                      await refreshAll(token, workspaceId);
                      setBanner(signal === 'helpful' ? 'Marked memory helpful.' : `Flagged memory as ${signal}.`);
                    }}
                    onCorrect={async (memoryId, input) => {
                      const res = await apiFetch<{ status: string; cascadedConflicts?: number }>(
                        `/v1/memory/${memoryId}/correct`,
                        {
                          method: 'POST',
                          token,
                          body: JSON.stringify({ workspaceId, ...input }),
                        },
                      );
                      await refreshAll(token, workspaceId);
                      setBanner(
                        res.cascadedConflicts
                          ? `Superseded memory and flagged ${res.cascadedConflicts} dependent fact(s) for review.`
                          : 'Updated memory truth cleanly.',
                      );
                    }}
                    onExpandChunk={async (chunkId) => {
                      return apiFetch<{ rawContent: string; createdAt: string; sourceOrigin: string }>(
                        `/v1/memory/chunks/${chunkId}?workspaceId=${workspaceId}`,
                        { token },
                      );
                    }}
                    onImportUniversal={async (input) => {
                      const res = await apiFetch<{ importedCount: number }>('/v1/memory/import', {
                        method: 'POST',
                        token,
                        body: JSON.stringify({ workspaceId, ...input }),
                      });
                      await refreshAll(token, workspaceId);
                      setBanner(`Imported ${res.importedCount} memory item(s) cleanly.`);
                      return res;
                    }}
                    onLoadInferenceStatus={async () => {
                      return apiFetch<import('./types').MemoryInferenceStatus>(
                        `/v1/memory/inference/status?workspaceId=${workspaceId}`,
                        { token },
                      );
                    }}
                    onReindexEmbeddings={async () => {
                      const res = await apiFetch<{ embeddedCount: number }>('/v1/memory/embeddings/reindex', {
                        method: 'POST',
                        token,
                        body: JSON.stringify({ workspaceId, batchSize: 32 }),
                      });
                      setBanner(`Embedded ${res.embeddedCount} memory item(s) into pgvector.`);
                      return res;
                    }}
                  />
            )}

            {tab === 'devices' && (
              <DevicesView
                workspaceId={workspaceId}
                userDevices={userDevices}
                devices={devices}
                pairingOutput={pairingOutput}
                hostedMode={hostedMode}
                pushSettings={pushSettings}
                onEnrollPushRelay={async (input) => {
                  const updated = await apiFetch<InstancePushSettings>('/v1/instance/push-settings/enroll-relay', {
                    method: 'POST',
                    token,
                    body: JSON.stringify(input ?? { preset: 'official' }),
                  });
                  setPushSettings(updated);
                  setBanner('iPhone push notifications enabled via Glassgate Push Relay.');
                  return updated;
                }}
                onTestNotification={async () => {
                  return apiFetch<NotificationTestResult>('/v1/notifications/test', {
                    method: 'POST',
                    token,
                    body: JSON.stringify({ workspaceId }),
                  });
                }}
                onOpenPushSettings={() => {
                  setSettingsSubTab('general');
                  navigateTab('settings');
                }}
                onCreatePairing={async (input) => {
                  const res = await apiFetch<{
                    pairingToken: string;
                    expiresAt: string;
                    instanceUrl: string;
                    workspaceId: string | null;
                    tlsSpkiPins?: string[];
                    pairingUri?: string;
                  }>('/v1/devices/pairing-challenge', {
                    method: 'POST',
                    token,
                    body: JSON.stringify({
                      scope: 'account',
                      assignMode: 'all_spaces',
                      deviceName: input.deviceName,
                      platform: input.platform,
                    }),
                  });
                  setPairingOutput({
                    ...res,
                    workspaceId: res.workspaceId ?? workspaceId,
                    deviceName: input.deviceName,
                    platform: input.platform,
                    createdAt: Date.now(),
                  });
                }}
                onClearPairing={() => setPairingOutput(null)}
                onRevokeDevice={async (id) => {
                  await apiFetch(`/v1/devices/${id}/revoke`, {
                    method: 'POST',
                    token,
                    body: JSON.stringify({ workspaceId }),
                  });
                  await refreshAll(token, workspaceId);
                }}
                onRevokeUserDevice={async (userDeviceId) => {
                  await apiFetch(`/v1/user-devices/${userDeviceId}/revoke`, {
                    method: 'POST',
                    token,
                    body: JSON.stringify({}),
                  });
                  await refreshAll(token, workspaceId);
                  setBanner('Revoked device.');
                }}
                onUpdateUserDevice={async (userDeviceId, input) => {
                  await apiFetch(`/v1/user-devices/${userDeviceId}`, {
                    method: 'PATCH',
                    token,
                    body: JSON.stringify(input),
                  });
                  await refreshAll(token, workspaceId);
                  setBanner(input.name ? `Renamed device to "${input.name}".` : 'Updated device.');
                }}
                onOpenDownloadApps={() => setDownloadModalOpen(true)}
              />
            )}

            {tab === 'people' && (
              <PeopleView
                activeWorkspace={activeWorkspace}
                currentUserId={user.userId}
                members={members}
                invites={invites}
                onCreateInvite={async (input) => {
                  const res = await apiFetch<{
                    inviteUrl: string;
                    verificationCode: string | null;
                  }>(`/v1/workspaces/${workspaceId}/invites`, {
                    method: 'POST',
                    token,
                    body: JSON.stringify(input),
                  });
                  await refreshAll(token, workspaceId);
                  return res;
                }}
                onRevokeInvite={async (inviteId) => {
                  await apiFetch(`/v1/workspaces/${workspaceId}/invites/${inviteId}`, {
                    method: 'DELETE',
                    token,
                  });
                  await refreshAll(token, workspaceId);
                  setBanner('Invite link revoked.');
                }}
                onAddExistingMember={async (input) => {
                  await apiFetch(`/v1/workspaces/${workspaceId}/members`, {
                    method: 'POST',
                    token,
                    body: JSON.stringify(input),
                  });
                  await refreshAll(token, workspaceId);
                  setBanner(`Added ${input.email} to Glassgate.`);
                }}
                onRemoveMember={async (userId) => {
                  await apiFetch(`/v1/workspaces/${workspaceId}/members/${userId}`, {
                    method: 'DELETE',
                    token,
                  });
                  await refreshAll(token, workspaceId);
                  setBanner('Removed person.');
                }}
              />
            )}

            {tab === 'profile' && (
              <ProfileView
                user={user}
                recoveryCodes={recoveryCodes}
                googleAuthEnabled={Boolean(publicAuthConfig?.googleAuthEnabled)}
                onUpdateProfile={async (input) => {
                  const res = await withStepUpRetry(() =>
                    apiFetch<{ user: { userId: string; email: string; displayName: string } }>('/v1/auth/me', {
                      method: 'PATCH',
                      token,
                      body: JSON.stringify(input),
                    }),
                  );
                  setUser((prev) => (prev ? { ...prev, ...res.user } : prev));
                  await refreshAll(token, workspaceId);
                }}
                onEnrollPasskey={async () => {
                  try {
                    const { challengeKey, options } = await withStepUpRetry(() =>
                      apiFetch<{
                        challengeKey: string;
                        options: Parameters<typeof startRegistration>[0]['optionsJSON'];
                      }>('/v1/auth/passkey/register/options', {
                        method: 'POST',
                        token,
                        body: JSON.stringify({}),
                      }),
                    );
                    const attestation = await startRegistration({ optionsJSON: options });
                    await apiFetch('/v1/auth/passkey/register/verify', {
                      method: 'POST',
                      token,
                      body: JSON.stringify({ challengeKey, response: attestation, label: 'Browser Passkey' }),
                    });
                    const me = await apiFetch<{
                      user: {
                        userId: string;
                        email: string;
                        displayName: string;
                        hasPasskey?: boolean;
                        hasGoogleAuth?: boolean;
                        googleEmail?: string | null;
                        passkeys?: PasskeySummary[];
                        recoveryCodesRemaining?: number;
                      };
                    }>('/v1/auth/me', { token });
                    setUser(me.user);
                    setBanner('Passkey registered successfully.');
                  } catch (err) {
                    setBanner(formatPasskeyError(err));
                  }
                }}
                onRevokePasskey={async (passkeyId) => {
                  await withStepUpRetry(() =>
                    apiFetch(`/v1/auth/passkey/${passkeyId}`, {
                      method: 'DELETE',
                      token,
                    }),
                  );
                  const me = await apiFetch<{
                    user: {
                      userId: string;
                      email: string;
                      displayName: string;
                      hasPasskey?: boolean;
                      hasGoogleAuth?: boolean;
                      googleEmail?: string | null;
                      passkeys?: PasskeySummary[];
                      recoveryCodesRemaining?: number;
                    };
                  }>('/v1/auth/me', { token });
                  setUser(me.user);
                  setBanner('Passkey removed.');
                }}
                onLinkGoogle={async () => {
                  const linkRes = await withStepUpRetry(() =>
                    openGoogleOAuthPopup({
                      mode: 'link',
                      expectedEventType: 'glassgate:google_linked',
                      returnTo: '/profile',
                      allowRedirectFallback: true,
                    }),
                  );
                  if (linkRes.redirected) return;
                  const me = await apiFetch<{
                    user: {
                      userId: string;
                      email: string;
                      displayName: string;
                      hasPasskey?: boolean;
                      hasGoogleAuth?: boolean;
                      googleEmail?: string | null;
                      passkeys?: PasskeySummary[];
                      recoveryCodesRemaining?: number;
                    };
                  }>('/v1/auth/me', { token });
                  setUser(me.user);
                  setBanner('Linked Google Sign-In.');
                }}
                onUnlinkGoogle={async () => {
                  await withStepUpRetry(() =>
                    apiFetch('/v1/auth/google', {
                      method: 'DELETE',
                      token,
                    }),
                  );
                  const me = await apiFetch<{
                    user: {
                      userId: string;
                      email: string;
                      displayName: string;
                      hasPasskey?: boolean;
                      hasGoogleAuth?: boolean;
                      googleEmail?: string | null;
                      passkeys?: PasskeySummary[];
                      recoveryCodesRemaining?: number;
                    };
                  }>('/v1/auth/me', { token });
                  setUser(me.user);
                  setBanner('Disconnected Google Sign-In.');
                }}
                onGenerateRecoveryCodes={async () => {
                  const res = await withStepUpRetry(() =>
                    apiFetch<{ recoveryCodes: string[] }>('/v1/auth/recovery-codes/generate', {
                      method: 'POST',
                      token,
                      body: JSON.stringify({}),
                    }),
                  );
                  setRecoveryCodes(res.recoveryCodes);
                }}
                onRevokeOtherSessions={async () => {
                  await apiFetch('/v1/auth/sessions/revoke', {
                    method: 'POST',
                    token,
                    body: JSON.stringify({}),
                  });
                }}
              />
            )}

            {tab === 'settings' && (
              <SettingsView
                activeWorkspace={activeWorkspace}
                agents={agents}
                policy={policy}
                security={security}
                hostedMode={hostedMode}
                initialSubTab={settingsSubTab}
                instanceSettings={instanceSettings}
                onUpdateInstanceSettings={async (input) => {
                  const updated = await apiFetch<{
                    isInstanceOwner: boolean;
                    allowPublicSignup?: boolean;
                    allowedSignupEmails?: string[];
                    envAdminEmails?: string[];
                    totalUsers?: number;
                  }>('/v1/instance/settings', {
                    method: 'PATCH',
                    token,
                    body: JSON.stringify(input),
                  });
                  setInstanceSettings(updated);
                }}
                pushSettings={pushSettings}
                onUpdatePushSettings={async (input) => {
                  const updated = await apiFetch<InstancePushSettings>('/v1/instance/push-settings', {
                    method: 'PATCH',
                    token,
                    body: JSON.stringify(input),
                  });
                  setPushSettings(updated);
                  return updated;
                }}
                onEnrollPushRelay={async (input) => {
                  const updated = await apiFetch<InstancePushSettings>('/v1/instance/push-settings/enroll-relay', {
                    method: 'POST',
                    token,
                    body: JSON.stringify(input ?? { preset: 'official' }),
                  });
                  setPushSettings(updated);
                  return updated;
                }}
                onCheckPushRelay={async (input) => {
                  return apiFetch<PushRelayCheckResult>('/v1/instance/push-settings/check-relay', {
                    method: 'POST',
                    token,
                    body: JSON.stringify(input ?? { preset: 'official' }),
                  });
                }}
                onExportBackup={async ({ scope, workspaceId: targetWsId, sections }) => {
                  const params = new URLSearchParams();
                  params.set('scope', scope);
                  if (scope === 'workspace' && (targetWsId ?? workspaceId)) {
                    params.set('workspaceId', targetWsId ?? workspaceId);
                  }
                  params.set('includeInstanceSettings', String(sections.instanceSettings));
                  params.set('includeGuardrails', String(sections.guardrails));
                  params.set('includePolicy', String(sections.policy));
                  params.set('includeProfiles', String(sections.profiles));
                  params.set('includeFirewall', String(sections.firewall));
                  params.set('includeSkills', String(sections.skills));
                  params.set('includeMemoryVaults', String(sections.memoryVaults));
                  params.set('includeMemories', String(sections.memories));
                  return apiFetch<BackupBundle>(`/v1/backups/export?${params.toString()}`, {
                    token,
                  });
                }}
                onImportBackup={async (input) => {
                  const res = await apiFetch<ImportBackupResponse>('/v1/backups/import', {
                    method: 'POST',
                    token,
                    body: JSON.stringify(input),
                  });
                  if (!res.dryRun) {
                    await refreshAll(token, workspaceId);
                    setBanner('Configuration backup restored.');
                  }
                  return res;
                }}
                onUpdateGuardrails={async (input) => {
                  await apiFetch(`/v1/workspaces/${workspaceId}`, {
                    method: 'PATCH',
                    token,
                    body: JSON.stringify(input),
                  });
                  await refreshAll(token, workspaceId);
                  setBanner('Updated guardrails.');
                }}
                onEvaluatePolicy={async (input) => {
                  const res = await apiFetch<{
                    decision: { effect: string; reasonCode: string; matchedRuleId?: string };
                  }>('/v1/policies/evaluate', {
                    method: 'POST',
                    token,
                    body: JSON.stringify({ workspaceId, ...input }),
                  });
                  return res.decision;
                }}
                onTestNotification={async () => {
                  return apiFetch<NotificationTestResult>('/v1/notifications/test', {
                    method: 'POST',
                    token,
                    body: JSON.stringify({ workspaceId }),
                  });
                }}
                onTestApproval={async () => {
                  const res = await apiFetch<{ approvalId: string; expiresAt: string }>('/v1/approvals/test', {
                    method: 'POST',
                    token,
                    body: JSON.stringify({ workspaceId }),
                  });
                  await refreshAll(token, workspaceId);
                  return res;
                }}
                onLockdownSpace={isWorkspaceOwner ? triggerSpaceLockdown : undefined}
                onRestoreSpace={isWorkspaceOwner ? restoreSpaceLockdown : undefined}
                onToggleLockdown={
                  isInstanceOwner && (!hostedMode || security.lockedDown)
                    ? async () => {
                        if (security.lockedDown) {
                          await restoreAccess();
                        } else {
                          await triggerLockdown();
                        }
                      }
                    : undefined
                }
              />
            )}
          </div>
        </main>
      </div>

      <CommandPalette
        open={paletteOpen}
        onClose={() => setPaletteOpen(false)}
        onNavigateTab={navigateTab}
        onRefresh={() => void refreshAll(token, workspaceId)}
        onToggleTheme={toggleTheme}
        isDark={isDark}
        security={security}
        lockedDown={effectiveLockedDown}
        canToggleLockdown={canControlPrimaryLockdown}
        hostedMode={hostedMode}
        onOpenQuickStart={() => handleOnboardingModeChange('dock')}
        onOpenDownloadApps={() => setDownloadModalOpen(true)}
        onToggleLockdown={() =>
          void (security.lockedDown
            ? restoreAccess()
            : spaceLockedDown
              ? restoreSpaceLockdown()
              : triggerSpaceLockdown())
        }
      />

      <OnboardingDock
        mode={onboardingMode}
        onChangeMode={handleOnboardingModeChange}
        progress={onboardingProgress}
        activeAgentsCount={onboardingActiveAgentsCount}
        activeConnections={onboardingActiveConnections}
        profilesCount={profiles.length}
        noteMemoriesCount={onboardingNoteMemoriesCount}
        onOpenConnectAgent={(opts) => openConnectAgentModal(opts)}
        onConnectTool={(provider) => {
          if (provider) setConnectProvider(provider);
          navigateTab('connections');
        }}
        onCreateProfile={() => {
          setOpenCreateProfile(true);
          navigateTab('profiles');
        }}
        onUseDefaultProfiles={() => {
          setUsedDefaultProfile(true);
          persistOnboardingPrefs(workspaceId, { usedDefaultProfile: true });
        }}
        onOpenMemoryExtract={() => {
          setOpenMemoryExtract(true);
          navigateTab('memory');
        }}
        onOpenMemory={() => navigateTab('memory')}
        onCopiedMemoryPrompt={() => {
          setCopiedMemoryPrompt(true);
          persistOnboardingPrefs(workspaceId, { copiedMemoryPrompt: true });
        }}
      />

      <DownloadAppsModal
        open={downloadModalOpen}
        onClose={() => setDownloadModalOpen(false)}
        detectedPlatform={detectedPlatform}
        onOpenDevices={() => navigateTab('devices')}
      />

      <ClientSnippetModal
        open={connectModalOpen}
        onClose={() => setConnectModalOpen(false)}
        agentName="your AI agent"
        workspaceId={workspaceId}
        initialFormat={connectModalOptions.format}
        initialSetupTab={connectModalOptions.setupTab}
        profiles={profiles}
        onCreateToken={async (input) => {
          const targetWsId = input.workspaceId ?? workspaceId;
          const res = await apiFetch<{
            id: string;
            clientId: string;
            clientSecret: string;
            accessToken: string;
          }>('/v1/harnesses', {
            method: 'POST',
            token,
            body: JSON.stringify({
              name: input.name,
              clientType: input.clientType,
              routingMode: 'pinned',
              activeWorkspaceId: targetWsId,
              bindings: [
                {
                  workspaceId: targetWsId,
                  profileId: input.profileId ?? null,
                  preset: input.preset,
                  ...(input.allowedScopes !== undefined ? { allowedScopes: input.allowedScopes } : {}),
                  ...(input.memoryRouting !== undefined ? { memoryRouting: input.memoryRouting } : {}),
                  ...(input.allowAccessRequests !== undefined
                    ? { allowAccessRequests: input.allowAccessRequests }
                    : {}),
                },
              ],
            }),
          });
          await refreshAll(token, workspaceId);
          return { accessToken: res.accessToken, name: input.name };
        }}
      />
      {banner && (
        <div
          role="status"
          aria-live="polite"
          data-testid="cockpit-toast"
          className={`fixed right-5 left-5 sm:left-auto z-50 flex items-center justify-between gap-3.5 rounded-xl border border-zinc-800 bg-zinc-900 px-4 py-3 text-[13px] font-medium text-zinc-50 shadow-xl dark:border-zinc-200 dark:bg-zinc-100 dark:text-zinc-950 sm:max-w-md ${
            onboardingMode === 'dock'
              ? 'top-5'
              : onboardingMode === 'pill'
                ? 'bottom-[72px]'
                : 'bottom-5'
          }`}
        >
          <span className="flex items-center gap-2.5 min-w-0">
            <CheckCircle2 className="size-4 shrink-0 text-emerald-400 dark:text-emerald-600" />
            <span className="leading-snug">{banner}</span>
          </span>
          <button
            type="button"
            onClick={() => setBanner(null)}
            aria-label="Dismiss notification"
            className="shrink-0 rounded-md p-1 text-zinc-400 hover:bg-zinc-800 hover:text-white dark:text-zinc-500 dark:hover:bg-zinc-200 dark:hover:text-zinc-950 transition-colors cursor-pointer"
          >
            <X className="size-3.5" />
          </button>
        </div>
      )}
    </div>
  );
}
