'use client';

import React, { Suspense, useCallback, useEffect, useMemo, useState } from 'react';
import { useSearchParams } from 'next/navigation';
import { startAuthentication } from '@simplewebauthn/browser';
import {
  AlertTriangle,
  ArrowRight,
  Check,
  ExternalLink,
  KeyRound,
  Loader2,
  ShieldOff,
  Sliders,
} from 'lucide-react';
import {
  OAuthCard,
  OAuthErrorBox,
  OAuthFooter,
  OAuthGlassgateTile,
  OAuthHero,
  OAuthIconTile,
  OAuthStage,
} from '../../../components/oauth/OAuthConnectShell';
import { AgentLogo } from '../../../components/ui/AgentLogo';
import { BrandIcon, GoogleLogo, getConnectorBrand } from '../../../components/ui/BrandIcon';
import { Button } from '../../../components/ui/button';
import { Skeleton } from '../../../components/ui/skeleton';
import { Switch } from '../../../components/ui/switch';
import { apiFetch, ApiError, getRuntimeDevAuthEnabled } from '../../../lib/api';
import { consumeGoogleAuthErrorFromUrl, startGoogleOAuthRedirect } from '../../../lib/google-auth';
import { isNoAccessAssignment, NO_ACCESS_MEMORY_ROUTING } from '../../../lib/grants';
import { formatBrowserTitle } from '../../../lib/page-title';
import { formatPasskeyError, getLocalhostPasskeyUrl } from '../../../lib/webauthn';

interface ConsentMemoryRouting {
  mode: 'all' | 'selected' | 'none';
  vaults: Array<{ vaultId: string; access: 'read' | 'propose' | 'write' }>;
  defaultWriteVaultId?: string | null;
}

interface ConsentMemoryVault {
  id: string;
  slug: string;
  name: string;
  stateless: boolean;
  is_default: boolean;
}

interface ConsentProfile {
  id: string;
  name: string;
  description: string;
  base_preset: 'read-only' | 'balanced' | 'custom';
  allowed_scopes: string[];
  memory_routing?: ConsentMemoryRouting | null;
}

interface WorkspaceConsentDetails {
  workspaceName: string;
  connections: Array<{ id: string; provider: string; display_name: string; status: string }>;
  skills: Array<{ id: string; slug: string; name: string }>;
  memoryVaults?: ConsentMemoryVault[];
  profiles: ConsentProfile[];
  currentBinding: {
    profileId: string | null;
    preset: 'read-only' | 'balanced' | 'custom';
    allowedScopes: string[];
    memoryRouting?: ConsentMemoryRouting | null;
    enabled: boolean;
  } | null;
}

interface ConsentInfo {
  isHarness?: boolean;
  harnessId?: string;
  routingMode?: 'follow_user' | 'pinned' | 'hard_pinned';
  clientId: string;
  agentId: string;
  agentName: string;
  clientType: string;
  workspaceId: string;
  workspaceName: string;
  workspaces?: Array<{ id: string; name: string; slug: string; role: string }>;
  canSelectWorkspace?: boolean;
  currentHasBinding?: boolean;
  currentProfileId?: string | null;
  currentPreset?: string;
  currentAllowedScopes?: string[];
  currentMemoryRouting?: ConsentMemoryRouting | null;
  requestedScopes: string[];
  allowedScopes: string[];
  connections: Array<{ id: string; provider: string; display_name: string; status: string }>;
  skills: Array<{ id: string; slug: string; name: string }>;
  memoryVaults?: ConsentMemoryVault[];
  profiles: ConsentProfile[];
  workspaceDetails?: Record<string, WorkspaceConsentDetails>;
}

type AppMode = 'off' | 'read' | 'write' | 'ask' | 'allow';

function presetLabel(preset: string): string {
  if (preset === 'read-only' || preset === 'read_only') return 'View only';
  if (preset === 'balanced') return 'Ask first';
  return 'Custom';
}

function getAppModeFromScopes(
  scopes: string[],
  provider: string,
  basePreset: string,
  connectionId?: string,
): AppMode {
  if (connectionId) {
    if (scopes.includes(`conn:${connectionId}:off`)) return 'off';
    if (scopes.includes(`conn:${connectionId}:read`)) return 'read';
    if (scopes.includes(`conn:${connectionId}:allow`)) return basePreset === 'read-only' ? 'read' : 'allow';
    if (scopes.includes(`conn:${connectionId}:ask`)) return basePreset === 'read-only' ? 'read' : 'ask';
    if (scopes.includes(`conn:${connectionId}:write`)) return basePreset === 'read-only' ? 'read' : 'write';
  }
  if (scopes.includes(`app:${provider}:off`)) return 'off';
  if (scopes.includes(`app:${provider}:read`) || basePreset === 'read-only') return 'read';
  if (scopes.includes(`app:${provider}:allow`)) return 'allow';
  if (scopes.includes(`app:${provider}:ask`)) return 'ask';
  return 'write';
}

function isSafeOAuthErrorRedirect(raw: string): boolean {
  try {
    const u = new URL(raw);
    if (u.protocol === 'http:' && (u.hostname === 'localhost' || u.hostname === '127.0.0.1')) return true;
    if (raw === 'cursor://anysphere.cursor-mcp/oauth/callback') return true;
    if (u.protocol === 'vscode:' || u.protocol === 'vscode-insiders:') return true;
    return false;
  } catch {
    return false;
  }
}

function AgentTile({ clientType }: { clientType?: string; agentName?: string }) {
  return (
    <OAuthIconTile>
      <AgentLogo clientType={clientType} className="size-7 text-zinc-900" />
    </OAuthIconTile>
  );
}

function OAuthConsentSkeletonBody() {
  return (
    <div aria-hidden="true" className="px-6 pb-6 flex flex-col gap-3">
      <div className="rounded-xl border border-border/70 bg-muted/20 p-3.5 flex items-center justify-between gap-3">
        <div className="flex items-center gap-2.5">
          <Skeleton className="size-7 rounded-lg" />
          <div className="flex flex-col gap-1.5">
            <Skeleton className="h-3.5 w-28" />
            <Skeleton className="h-2.5 w-20" />
          </div>
        </div>
        <Skeleton className="h-6 w-16 rounded-md" />
      </div>
      <div className="rounded-xl border border-border/70 p-3.5 flex flex-col gap-2.5">
        <Skeleton className="h-3.5 w-36" />
        <Skeleton className="h-3 w-full" />
        <Skeleton className="h-3 w-4/5" />
      </div>
    </div>
  );
}

function ConsentContent() {
  const params = useSearchParams();
  const clientId = params.get('client_id') ?? '';
  const redirectUri = params.get('redirect_uri') ?? '';
  const codeChallenge = params.get('code_challenge') ?? '';
  const state = params.get('state') ?? '';
  const scope = params.get('scope') ?? '';
  const resource = params.get('resource') ?? '';
  const initialWorkspaceParam = params.get('workspace_id') ?? undefined;

  const [token, setToken] = useState<string | null>(null);
  const [user, setUser] = useState<{ email: string } | null>(null);
  const [authReady, setAuthReady] = useState(false);
  const [info, setInfo] = useState<ConsentInfo | null>(null);
  const [loadingInfo, setLoadingInfo] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [errorCode, setErrorCode] = useState<string | null>(null);
  const [canReturnToApp, setCanReturnToApp] = useState(false);
  const [submitting, setSubmitting] = useState<'allow' | 'deny' | null>(null);
  const [authBusy, setAuthBusy] = useState<'passkey' | 'google' | 'dev' | null>(null);
  const [approvedResult, setApprovedResult] = useState<{
    redirectTo: string;
    agentName: string;
    clientType: string;
    profileLabel: string;
  } | null>(null);
  const [localhostUrl, setLocalhostUrl] = useState<string | null>(null);
  const [showDevAuth, setShowDevAuth] = useState(false);
  const [googleAuthEnabled, setGoogleAuthEnabled] = useState(false);

  // Selection state: Security Profile, No profile (no access), or Custom
  const [selectionMode, setSelectionMode] = useState<'profile' | 'none' | 'custom'>('profile');
  const [selectedProfileId, setSelectedProfileId] = useState<string>('');
  const [customPreset, setCustomPreset] = useState<'read-only' | 'balanced' | 'custom'>('balanced');
  const [capMcp, setCapMcp] = useState(true);
  const [capMemRead, setCapMemRead] = useState(true);
  const [capMemPropose, setCapMemPropose] = useState(true);
  const [capMemWrite, setCapMemWrite] = useState(false);
  const [capSkills, setCapSkills] = useState(true);
  const [appModes, setAppModes] = useState<Record<string, AppMode>>({});
  const [harnessName, setHarnessName] = useState<string>('');

  useEffect(() => {
    setLocalhostUrl(getLocalhostPasskeyUrl());
    const googleErr = consumeGoogleAuthErrorFromUrl();
    if (googleErr) {
      setError(googleErr);
    }
    void getRuntimeDevAuthEnabled().then(setShowDevAuth);
    void apiFetch<{ googleAuthEnabled?: boolean }>('/v1/auth/public-config')
      .then((cfg) => {
        setGoogleAuthEnabled(cfg.googleAuthEnabled === true);
      })
      .catch(() => {
        setGoogleAuthEnabled(false);
      });
  }, []);

  useEffect(() => {
    if (typeof document === 'undefined' || !authReady) return;
    if (!user) {
      document.title = formatBrowserTitle('Sign in to Connect');
      return;
    }
    if (approvedResult) {
      document.title = formatBrowserTitle(`Connected ${approvedResult.agentName}`);
      return;
    }
    if (info) {
      document.title = formatBrowserTitle(`Connect ${info.agentName}`);
      return;
    }
    document.title = formatBrowserTitle('Connect Agent');
  }, [authReady, user, info, approvedResult]);

  const hydrateFromProfile = useCallback(
    (prof: ConsentProfile, connections: ConsentInfo['connections']) => {
      const scopes = prof.allowed_scopes ?? [];
      setCustomPreset(prof.base_preset);
      setCapMcp(scopes.includes('mcp:tools'));
      setCapMemRead(scopes.includes('memory:read'));
      setCapMemPropose(scopes.includes('memory:propose') && prof.base_preset !== 'read-only');
      setCapMemWrite(scopes.includes('memory:write') && prof.base_preset !== 'read-only');
      setCapSkills(scopes.includes('skills:read'));
      const modes: Record<string, AppMode> = {};
      for (const c of connections) {
        modes[c.id] = getAppModeFromScopes(scopes, c.provider, prof.base_preset, c.id);
      }
      setAppModes(modes);
    },
    [],
  );

  const applyNoAccessSelection = useCallback((connections: ConsentInfo['connections']) => {
    setSelectionMode('none');
    setSelectedProfileId('');
    setCustomPreset('custom');
    setCapMcp(false);
    setCapMemRead(false);
    setCapMemPropose(false);
    setCapMemWrite(false);
    setCapSkills(false);
    const modes: Record<string, AppMode> = {};
    for (const c of connections) {
      modes[c.id] = 'off';
    }
    setAppModes(modes);
  }, []);

  const loadConsentInfo = useCallback(
    async (activeToken: string | null) => {
      if (!clientId) {
        setError('Missing client_id in authorization request.');
        setErrorCode('INVALID_REQUEST');
        setLoadingInfo(false);
        return;
      }
      setLoadingInfo(true);
      setError(null);
      setErrorCode(null);
      setCanReturnToApp(false);
      try {
        const wsQuery = initialWorkspaceParam ? `&workspaceId=${encodeURIComponent(initialWorkspaceParam)}` : '';
        const res = await apiFetch<ConsentInfo>(
          `/v1/oauth/consent/info?client_id=${encodeURIComponent(clientId)}&redirect_uri=${encodeURIComponent(redirectUri)}&scope=${encodeURIComponent(scope)}${wsQuery}`,
          { token: activeToken },
        );
        setInfo(res);
        setHarnessName(res.agentName);

        const profiles = res.profiles ?? [];
        const matched =
          (res.currentProfileId && profiles.find((p) => p.id === res.currentProfileId)) ||
          profiles.find((p) => p.base_preset === 'balanced') ||
          profiles[0];

        const isExistingNoAccess =
          !res.currentProfileId &&
          (res.isHarness ? Boolean(res.currentHasBinding) : true) &&
          res.currentPreset === 'custom' &&
          isNoAccessAssignment({
            profileId: res.currentProfileId,
            allowedScopes: res.currentAllowedScopes,
            memoryRouting: res.currentMemoryRouting ?? null,
          });

        if (isExistingNoAccess) {
          applyNoAccessSelection(res.connections);
        } else if (res.currentPreset === 'custom' && !res.currentProfileId) {
          setSelectionMode('custom');
          if (matched) setSelectedProfileId(matched.id);
          const curScopes = res.currentAllowedScopes ?? res.allowedScopes ?? [];
          setCustomPreset('custom');
          setCapMcp(curScopes.includes('mcp:tools'));
          setCapMemRead(curScopes.includes('memory:read'));
          setCapMemPropose(curScopes.includes('memory:propose'));
          setCapMemWrite(curScopes.includes('memory:write'));
          setCapSkills(curScopes.includes('skills:read'));
          const initialApps: Record<string, AppMode> = {};
          for (const c of res.connections) {
            initialApps[c.id] = getAppModeFromScopes(curScopes, c.provider, 'custom', c.id);
          }
          setAppModes(initialApps);
        } else if (matched) {
          setSelectionMode('profile');
          setSelectedProfileId(matched.id);
          hydrateFromProfile(matched, res.connections);
        } else {
          applyNoAccessSelection(res.connections);
        }
      } catch (err) {
        setError(err instanceof Error ? err.message : 'Unable to load authorization request');
        if (err instanceof ApiError) {
          setErrorCode(err.code ?? null);
          setCanReturnToApp(Boolean(err.details?.canReturnToApp));
        }
      } finally {
        setLoadingInfo(false);
      }
    },
    [clientId, redirectUri, scope, initialWorkspaceParam, hydrateFromProfile, applyNoAccessSelection],
  );

  useEffect(() => {
    let active = true;
    if (typeof window !== 'undefined') {
      try {
        window.localStorage.removeItem('glassgate_session_token');
      } catch {
        // ignore
      }
    }
    apiFetch<{ user: { email: string } }>('/v1/auth/me')
      .then(async (me) => {
        if (!active) return;
        setUser(me.user);
        await loadConsentInfo(null);
      })
      .catch(() => {
        if (!active) return;
        setUser(null);
      })
      .finally(() => {
        if (active) setAuthReady(true);
      });
    return () => {
      active = false;
    };
  }, [loadConsentInfo]);

  async function handlePasskeySignIn() {
    setError(null);
    if (localhostUrl) {
      setError('Passkeys require localhost rather than 127.0.0.1. Switch to localhost to continue.');
      return;
    }
    setAuthBusy('passkey');
    try {
      const { challengeKey, options } = await apiFetch<{
        challengeKey: string;
        options: Parameters<typeof startAuthentication>[0]['optionsJSON'];
      }>('/v1/auth/passkey/login/options', { method: 'POST', body: JSON.stringify({}) });
      const assertion = await startAuthentication({ optionsJSON: options });
      await apiFetch<{ verified: boolean }>('/v1/auth/passkey/login/verify', {
        method: 'POST',
        body: JSON.stringify({ challengeKey, response: assertion }),
      });
      setToken(null);
      const me = await apiFetch<{ user: { email: string } }>('/v1/auth/me');
      setUser(me.user);
      await loadConsentInfo(null);
    } catch (err) {
      setError(formatPasskeyError(err));
    } finally {
      setAuthBusy(null);
    }
  }

  async function handleDevSignIn() {
    setError(null);
    setAuthBusy('dev');
    try {
      const res = await apiFetch<{ user: { email: string } }>('/v1/auth/dev-session', {
        method: 'POST',
        body: JSON.stringify({ email: 'founder@glassgate.local' }),
      });
      setToken(null);
      setUser(res.user);
      await loadConsentInfo(null);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Sign-in failed');
    } finally {
      setAuthBusy(null);
    }
  }

  async function handleGoogleSignIn() {
    setError(null);
    setAuthBusy('google');
    try {
      await startGoogleOAuthRedirect({
        mode: 'signin',
        returnTo:
          typeof window !== 'undefined'
            ? `${window.location.pathname}${window.location.search}`
            : '/oauth/consent',
      });
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Google sign-in failed');
      setAuthBusy(null);
    }
  }

  const profiles = info?.profiles ?? [];
  const chosenProfile = profiles.find((p) => p.id === selectedProfileId) ?? null;

  const activeAccessSummary = useMemo(() => {
    const parts: string[] = [];
    if (capMcp) {
      const enabledCount = (info?.connections ?? []).filter((c) => (appModes[c.id] ?? 'write') !== 'off').length;
      parts.push(enabledCount > 0 ? `${enabledCount} ${enabledCount === 1 ? 'app' : 'apps'}` : 'Apps');
    }
    const mr = selectionMode === 'profile' ? chosenProfile?.memory_routing : null;
    if (mr?.mode === 'none') {
      parts.push('Memory: Off (Stateless)');
    } else if (mr?.mode === 'selected') {
      if (mr.vaults.length === 0) {
        parts.push('Memory: Off');
      } else {
        const vaultMap = new Map((info?.memoryVaults ?? []).map((v) => [v.id, v.name]));
        const names = mr.vaults.slice(0, 2).map((r) => vaultMap.get(r.vaultId) ?? 'Vault');
        parts.push(`Memory: ${names.join(', ')}${mr.vaults.length > 2 ? ` +${mr.vaults.length - 2}` : ''}`);
      }
    } else if (capMemWrite && (selectionMode === 'custom' || chosenProfile?.base_preset !== 'read-only')) {
      parts.push('Memory (all vaults · write)');
    } else if (capMemPropose && (selectionMode === 'custom' || chosenProfile?.base_preset !== 'read-only')) {
      parts.push('Memory (all vaults · propose)');
    } else if (capMemRead) {
      parts.push('Memory (all vaults · read)');
    }
    if (capSkills) {
      parts.push('Skills');
    }
    return parts.length > 0 ? parts.join(' · ') : 'No sources enabled';
  }, [capMcp, capMemWrite, capMemPropose, capMemRead, capSkills, info?.connections, info?.memoryVaults, appModes, selectionMode, chosenProfile]);

  async function submitDecision(decision: 'allow' | 'deny') {
    setSubmitting(decision);
    setError(null);
    try {
      const grantedScopes: string[] = [];
      if (selectionMode === 'custom') {
        if (capMcp) {
          grantedScopes.push('mcp:tools');
          for (const [connId, mode] of Object.entries(appModes)) {
            grantedScopes.push(`conn:${connId}:${mode}`);
          }
        }
        if (capMemRead) grantedScopes.push('memory:read');
        if (capMemPropose && customPreset !== 'read-only') grantedScopes.push('memory:propose');
        if (capMemWrite && customPreset !== 'read-only') grantedScopes.push('memory:write');
        if (capSkills) grantedScopes.push('skills:read');
      }

      const customHasNoMemory = !capMemRead && !capMemPropose && !capMemWrite;
      const customHasNoAccess = grantedScopes.length === 0;

      let payload: Record<string, unknown>;
      if (info?.isHarness) {
        const primaryBinding =
          selectionMode === 'profile' && selectedProfileId
            ? { workspaceId: info.workspaceId, profileId: selectedProfileId }
            : selectionMode === 'none'
              ? {
                  workspaceId: info.workspaceId,
                  profileId: null,
                  preset: 'custom',
                  grantedScopes: [],
                  memoryRouting: NO_ACCESS_MEMORY_ROUTING,
                  allowAccessRequests: false,
                }
              : {
                  workspaceId: info.workspaceId,
                  profileId: null,
                  preset: customPreset,
                  grantedScopes,
                  ...(customHasNoMemory ? { memoryRouting: NO_ACCESS_MEMORY_ROUTING } : {}),
                  ...(customHasNoAccess ? { allowAccessRequests: false } : {}),
                };

        payload = {
          client_id: clientId,
          redirect_uri: redirectUri,
          code_challenge: codeChallenge,
          state,
          scope,
          resource,
          decision,
          harnessName: harnessName.trim() || info.agentName,
          routingMode: 'pinned',
          activeWorkspaceId: info.workspaceId,
          bindings: [primaryBinding],
        };
      } else {
        payload =
          selectionMode === 'profile' && selectedProfileId
            ? {
                client_id: clientId,
                redirect_uri: redirectUri,
                code_challenge: codeChallenge,
                state,
                scope,
                resource,
                decision,
                workspaceId: info?.workspaceId,
                profileId: selectedProfileId,
              }
            : selectionMode === 'none'
              ? {
                  client_id: clientId,
                  redirect_uri: redirectUri,
                  code_challenge: codeChallenge,
                  state,
                  scope,
                  resource,
                  decision,
                  workspaceId: info?.workspaceId,
                  profileId: null,
                  preset: 'custom',
                  grantedScopes: [],
                  memoryRouting: NO_ACCESS_MEMORY_ROUTING,
                  allowAccessRequests: false,
                }
              : {
                  client_id: clientId,
                  redirect_uri: redirectUri,
                  code_challenge: codeChallenge,
                  state,
                  scope,
                  resource,
                  decision,
                  workspaceId: info?.workspaceId,
                  profileId: null,
                  preset: customPreset,
                  grantedScopes,
                  ...(customHasNoMemory ? { memoryRouting: NO_ACCESS_MEMORY_ROUTING } : {}),
                  ...(customHasNoAccess ? { allowAccessRequests: false } : {}),
                };
      }
      if (initialWorkspaceParam) {
        payload.authorizationWorkspaceId = initialWorkspaceParam;
      }

      const res = await apiFetch<{ redirectTo: string }>('/v1/oauth/consent/decision', {
        method: 'POST',
        token,
        body: JSON.stringify(payload),
      });

      if (decision === 'allow' && info) {
        setApprovedResult({
          redirectTo: res.redirectTo,
          agentName: harnessName.trim() || info.agentName,
          clientType: info.clientType,
          profileLabel:
            selectionMode === 'none'
              ? 'No profile · No access'
              : selectionMode === 'profile' && chosenProfile
                ? chosenProfile.name
                : customHasNoAccess
                  ? 'No profile · No access'
                  : 'Custom',
        });
      }
      window.location.href = res.redirectTo;
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Authorization failed');
      setSubmitting(null);
    }
  }

  async function handleSwitchAccount() {
    setError(null);
    setErrorCode(null);
    await apiFetch('/v1/auth/logout', { method: 'POST', token }).catch(() => {});
    if (typeof window !== 'undefined') {
      window.localStorage.removeItem('glassgate_session_token');
    }
    setToken(null);
    setUser(null);
    setInfo(null);
    setApprovedResult(null);
  }

  function handleReturnToAppWithError() {
    if (!redirectUri || (!canReturnToApp && !isSafeOAuthErrorRedirect(redirectUri))) return;
    const target = new URL(redirectUri);
    target.searchParams.set('error', 'invalid_client');
    target.searchParams.set(
      'error_description',
      error ?? 'OAuth client is not available for the signed-in account.',
    );
    if (state) target.searchParams.set('state', state);
    window.location.href = target.toString();
  }

  // 1. Checking session
  if (!authReady) {
    return (
      <OAuthStage>
        <OAuthCard size="compact">
          <OAuthHero
            leftTile={<AgentTile />}
            rightTile={<OAuthGlassgateTile />}
            status="connecting"
            title="Preparing connection"
            subtitle="Checking your glassgate session..."
          />
          <OAuthConsentSkeletonBody />
          <OAuthFooter>
            <Skeleton className="h-11 w-full rounded-xl" />
          </OAuthFooter>
        </OAuthCard>
      </OAuthStage>
    );
  }

  // 2. Sign in first
  if (!user) {
    return (
      <OAuthStage>
        <OAuthCard size="compact">
          <OAuthHero
            leftTile={<AgentTile />}
            rightTile={<OAuthGlassgateTile />}
            status={authBusy ? 'connecting' : 'idle'}
            title="Sign in to connect"
            subtitle={
              googleAuthEnabled
                ? 'Verify with your passkey or Google account to review and approve this agent connection.'
                : 'Verify with your passkey to review and approve this agent connection.'
            }
          />

          <div className="px-6 pb-6 flex flex-col gap-3">
            {localhostUrl && (
              <div className="flex items-center justify-between gap-3 rounded-xl border border-primary/20 bg-accent/60 px-3.5 py-2.5 text-xs">
                <span className="text-muted-foreground">
                  Passkeys require <code className="font-mono text-foreground">localhost</code>.
                </span>
                <a
                  href={localhostUrl}
                  className="inline-flex shrink-0 items-center gap-1 rounded-lg bg-primary px-2.5 py-1 text-[11px] font-medium text-primary-foreground hover:bg-primary/90 transition-colors"
                >
                  Switch
                  <ArrowRight className="size-3" />
                </a>
              </div>
            )}
            {error && <OAuthErrorBox>{error}</OAuthErrorBox>}
          </div>

          <OAuthFooter>
            <Button
              onClick={handlePasskeySignIn}
              disabled={authBusy !== null}
              className="h-11 w-full rounded-xl font-medium"
            >
              {authBusy === 'passkey' ? <Loader2 className="animate-spin" /> : <KeyRound />}
              {authBusy === 'passkey' ? 'Waiting for passkey...' : 'Sign in with Passkey'}
            </Button>
            {googleAuthEnabled && (
              <Button
                type="button"
                variant="outline"
                onClick={() => void handleGoogleSignIn()}
                disabled={authBusy !== null}
                data-testid="oauth-google-signin-btn"
                className="h-11 w-full rounded-xl font-medium"
              >
                {authBusy === 'google' ? <Loader2 className="animate-spin" /> : <GoogleLogo className="size-4" />}
                {authBusy === 'google' ? 'Redirecting to Google...' : 'Continue with Google'}
              </Button>
            )}
            {showDevAuth && (
              <Button
                variant="outline"
                onClick={handleDevSignIn}
                disabled={authBusy !== null}
                className="h-10 w-full rounded-xl text-xs"
              >
                {authBusy === 'dev' ? <Loader2 className="animate-spin" /> : null}
                Quick dev login (Alpha Owner)
              </Button>
            )}
          </OAuthFooter>
        </OAuthCard>
      </OAuthStage>
    );
  }

  // 3. Loading authorization details
  if (!info && loadingInfo) {
    return (
      <OAuthStage>
        <OAuthCard size="compact">
          <OAuthHero
            leftTile={<AgentTile />}
            rightTile={<OAuthGlassgateTile />}
            status="connecting"
            title="Loading request"
            subtitle="Verifying client identity and security profiles..."
          />
          <OAuthConsentSkeletonBody />
          <OAuthFooter meta={`Signed in as ${user.email}`}>
            <Skeleton className="h-11 w-full rounded-xl" />
          </OAuthFooter>
        </OAuthCard>
      </OAuthStage>
    );
  }

  // 4. Error / Mismatch state
  if (!info) {
    const isMismatch = errorCode === 'CLIENT_WORKSPACE_MISMATCH';
    return (
      <OAuthStage>
        <OAuthCard size="compact">
          <OAuthHero
            leftTile={<AgentTile />}
            rightTile={<OAuthGlassgateTile />}
            status="error"
            title={isMismatch ? 'Account mismatch' : 'Failed to connect'}
            subtitle={
              isMismatch
                ? 'This client was registered under a different glassgate account.'
                : "We couldn't verify this authorization request. Please try again."
            }
          />

          <div className="px-6 pb-6 flex flex-col gap-3">
            <OAuthErrorBox>
              {isMismatch
                ? `client_id ${clientId} belongs to another account.`
                : error ?? 'The authorization request could not be loaded.'}
            </OAuthErrorBox>
            {isMismatch && (
              <p className="text-[12px] leading-relaxed text-muted-foreground text-center">
                Switch accounts below, or clear cached OAuth credentials in your client and reconnect.
              </p>
            )}
          </div>

          <OAuthFooter meta={`Signed in as ${user.email}`}>
            <Button onClick={() => void handleSwitchAccount()} className="h-11 w-full rounded-xl font-medium">
              Switch account
            </Button>
            {!isMismatch && (
              <Button
                variant="outline"
                onClick={() => void loadConsentInfo(token)}
                className="h-10 w-full rounded-xl text-xs"
              >
                Try again
              </Button>
            )}
            {redirectUri && (canReturnToApp || isSafeOAuthErrorRedirect(redirectUri)) && (
              <Button
                variant="ghost"
                onClick={handleReturnToAppWithError}
                className="h-9 w-full rounded-xl text-xs text-muted-foreground hover:text-foreground"
              >
                Cancel &amp; return to app
              </Button>
            )}
          </OAuthFooter>
        </OAuthCard>
      </OAuthStage>
    );
  }

  // 5. Approved / Connected success state (stays clean if browser keeps tab open on custom URL scheme)
  if (approvedResult) {
    return (
      <OAuthStage>
        <OAuthCard size="compact">
          <OAuthHero
            leftTile={<AgentTile clientType={approvedResult.clientType} agentName={approvedResult.agentName} />}
            rightTile={<OAuthGlassgateTile />}
            status="success"
            title={`Successfully connected ${approvedResult.agentName}`}
            subtitle="Handing you back to your app. You can close this window now."
          />

          <div className="px-6 pb-8 flex flex-col items-center">
            <div className="inline-flex items-center gap-2 rounded-full border border-border/80 bg-muted/35 px-3.5 py-1.5 text-xs text-muted-foreground">
              <span className="font-medium text-foreground">{approvedResult.profileLabel}</span>
            </div>
          </div>

          <OAuthFooter>
            <Button
              onClick={() => {
                window.location.href = approvedResult.redirectTo;
              }}
              className="h-11 w-full rounded-xl font-medium"
            >
              Open {approvedResult.agentName}
              <ExternalLink className="size-3.5" />
            </Button>
            <Button
              variant="ghost"
              onClick={() => window.close()}
              className="h-9 w-full rounded-xl text-xs text-muted-foreground hover:text-foreground"
            >
              Close window
            </Button>
          </OAuthFooter>
        </OAuthCard>
      </OAuthStage>
    );
  }

  // 6. Main Agent Consent screen
  const displayName = harnessName.trim() || info.agentName;
  const enabledApps = info.connections.filter((c) => (appModes[c.id] ?? 'write') !== 'off');
  const redirectDisplay = (() => {
    if (!redirectUri) return null;
    try {
      const u = new URL(redirectUri);
      const isLoopback = u.hostname === 'localhost' || u.hostname === '127.0.0.1';
      const isLocalAppScheme =
        u.protocol === 'cursor:' || u.protocol === 'vscode:' || u.protocol === 'vscode-insiders:';
      return {
        label: u.protocol === 'http:' || u.protocol === 'https:' ? `${u.origin}${u.pathname}` : redirectUri,
        isExternalHttps: u.protocol === 'https:' && !isLoopback,
        isLocal: isLoopback || isLocalAppScheme,
      };
    } catch {
      return { label: redirectUri, isExternalHttps: true, isLocal: false };
    }
  })();

  return (
    <OAuthStage>
      <OAuthCard size="default">
        <OAuthHero
          leftTile={<AgentTile clientType={info.clientType} agentName={displayName} />}
          rightTile={<OAuthGlassgateTile />}
          status={submitting === 'allow' ? 'connecting' : 'idle'}
          title={
            submitting === 'allow'
              ? `Connecting ${displayName}`
              : `${displayName} wants to connect`
          }
          subtitle={
            submitting === 'allow'
              ? selectionMode === 'none'
                ? 'Connecting without a security profile...'
                : 'Applying your security profile...'
              : 'Pick a security profile to control which apps and Memory Vaults this agent can access, or connect with no access for now.'
          }
        />

        <div className="px-6 pb-6 flex flex-col gap-4">
          {error && <OAuthErrorBox>{error}</OAuthErrorBox>}

          {redirectDisplay && (
            <div
              className={
                redirectDisplay.isExternalHttps
                  ? 'flex items-start gap-2.5 rounded-xl border border-amber-500/35 bg-amber-500/10 px-3.5 py-2.5 text-xs text-amber-950 dark:text-amber-200'
                  : 'flex items-center justify-between gap-2 rounded-xl border border-border/80 bg-muted/[0.18] px-3.5 py-2 text-[11.5px] text-muted-foreground'
              }
            >
              {redirectDisplay.isExternalHttps ? (
                <>
                  <AlertTriangle className="size-4 shrink-0 mt-0.5 text-amber-600 dark:text-amber-400" />
                  <div className="min-w-0">
                    <span className="font-semibold">Verify callback destination:</span> Approving sends your
                    authorization code to{' '}
                    <span className="font-mono break-all text-foreground">{redirectDisplay.label}</span>. Only approve
                    if you recognize this domain.
                  </div>
                </>
              ) : (
                <>
                  <span className="shrink-0 font-medium">Callback</span>
                  <span className="font-mono text-[11px] truncate text-foreground" title={redirectDisplay.label}>
                    {redirectDisplay.label}
                  </span>
                </>
              )}
            </div>
          )}

          {/* Security Profile assignment + No profile (no access) + Quick Custom mode */}
          <div className="flex flex-col gap-2">
            <div className="flex items-center justify-between gap-2 px-0.5">
              <span className="text-xs font-medium text-muted-foreground">Security profile</span>
              <button
                type="button"
                onClick={() => {
                  if (selectionMode === 'custom') {
                    const fallbackProf = chosenProfile ?? profiles[0];
                    if (fallbackProf) {
                      setSelectionMode('profile');
                      setSelectedProfileId(fallbackProf.id);
                      hydrateFromProfile(fallbackProf, info.connections);
                    } else {
                      applyNoAccessSelection(info.connections);
                    }
                  } else {
                    setSelectionMode('custom');
                    setCustomPreset('custom');
                  }
                }}
                className="inline-flex items-center gap-1 text-[11.5px] font-medium text-muted-foreground hover:text-foreground transition-colors cursor-pointer"
              >
                <Sliders className="size-3" />
                {selectionMode === 'custom' ? 'Use profile' : 'Customize'}
              </button>
            </div>

            {selectionMode !== 'custom' ? (
              <>
                <div className="rounded-2xl border border-border/80 bg-card overflow-hidden divide-y divide-border/70">
                  {profiles.map((prof) => {
                    const isSelected = selectionMode === 'profile' && selectedProfileId === prof.id;
                    return (
                      <button
                        key={prof.id}
                        type="button"
                        aria-pressed={isSelected}
                        onClick={() => {
                          setSelectionMode('profile');
                          setSelectedProfileId(prof.id);
                          hydrateFromProfile(prof, info.connections);
                        }}
                        className={`flex w-full items-center justify-between gap-3 px-3.5 py-2.5 text-left transition-colors cursor-pointer ${
                          isSelected
                            ? 'bg-accent/55 dark:bg-accent/45'
                            : 'hover:bg-muted/35'
                        }`}
                      >
                        <div className="flex items-start gap-2.5 min-w-0 flex-1">
                          <span
                            aria-hidden="true"
                            className={`mt-0.5 flex size-4 shrink-0 items-center justify-center rounded-full border transition-colors ${
                              isSelected
                                ? 'border-primary bg-primary text-primary-foreground'
                                : 'border-muted-foreground/35 bg-transparent'
                            }`}
                          >
                            {isSelected && <Check className="size-2.5" strokeWidth={3} />}
                          </span>
                          <div className="min-w-0 flex-1">
                            <div className="text-[13px] font-medium text-foreground leading-snug truncate">
                              {prof.name}
                            </div>
                            {prof.description && (
                              <div className="mt-0.5 text-[11.5px] text-muted-foreground line-clamp-1">
                                {prof.description}
                              </div>
                            )}
                          </div>
                        </div>
                        <span className="shrink-0 rounded-full border border-border/80 bg-background/80 px-2 py-0.5 text-[10.5px] font-medium text-muted-foreground">
                          {presetLabel(prof.base_preset)}
                        </span>
                      </button>
                    );
                  })}

                  {/* No profile — add the agent with zero access and assign a profile later */}
                  <button
                    type="button"
                    data-testid="oauth-consent-no-profile"
                    aria-pressed={selectionMode === 'none'}
                    onClick={() => applyNoAccessSelection(info.connections)}
                    className={`flex w-full items-center justify-between gap-3 px-3.5 py-2.5 text-left transition-colors cursor-pointer ${
                      selectionMode === 'none'
                        ? 'bg-accent/55 dark:bg-accent/45'
                        : 'hover:bg-muted/35'
                    }`}
                  >
                    <div className="flex items-start gap-2.5 min-w-0 flex-1">
                      <span
                        aria-hidden="true"
                        className={`mt-0.5 flex size-4 shrink-0 items-center justify-center rounded-full border transition-colors ${
                          selectionMode === 'none'
                            ? 'border-primary bg-primary text-primary-foreground'
                            : 'border-muted-foreground/35 bg-transparent'
                        }`}
                      >
                        {selectionMode === 'none' && <Check className="size-2.5" strokeWidth={3} />}
                      </span>
                      <div className="min-w-0 flex-1">
                        <div className="text-[13px] font-medium text-foreground leading-snug truncate">
                          No profile
                        </div>
                        <div className="mt-0.5 text-[11.5px] text-muted-foreground line-clamp-1">
                          Add with no access. Assign a profile later.
                        </div>
                      </div>
                    </div>
                    <span className="shrink-0 rounded-full border border-border/80 bg-background/80 px-2 py-0.5 text-[10.5px] font-medium text-muted-foreground">
                      No access
                    </span>
                  </button>
                </div>

                {/* Quiet glance summary of what this profile (or no-access mode) grants */}
                {selectionMode === 'none' ? (
                  <div className="flex items-center justify-between gap-2 px-1 pt-0.5 text-[11.5px] text-muted-foreground">
                    <div className="flex items-center gap-1.5 min-w-0">
                      <ShieldOff className="size-3.5 shrink-0 text-muted-foreground/80" />
                      <span className="truncate">No apps, memory vaults, or skills enabled</span>
                    </div>
                    <button
                      type="button"
                      onClick={() => {
                        setSelectionMode('custom');
                        setCustomPreset('custom');
                      }}
                      className="shrink-0 text-[11.5px] font-medium text-primary/90 hover:text-primary transition-colors cursor-pointer"
                    >
                      Edit
                    </button>
                  </div>
                ) : chosenProfile ? (
                  <div className="flex items-center justify-between gap-2 px-1 pt-0.5 text-[11.5px] text-muted-foreground">
                    <div className="flex items-center gap-2 min-w-0">
                      {capMcp && enabledApps.length > 0 && (
                        <div className="flex items-center -space-x-1.5 shrink-0">
                          {enabledApps.slice(0, 4).map((c) => {
                            const brand = getConnectorBrand(c.provider);
                            return (
                              <span
                                key={c.id}
                                title={`${c.display_name} (${appModes[c.id] ?? 'write'})`}
                                className="flex size-5 items-center justify-center rounded-full border border-border/80 bg-white dark:bg-[#f4f4f7] shadow-2xs"
                              >
                                <BrandIcon
                                  name={c.display_name}
                                  domain={brand.domain}
                                  simpleIconSlug={brand.simpleIconSlug}
                                  className="size-3"
                                />
                              </span>
                            );
                          })}
                          {enabledApps.length > 4 && (
                            <span className="flex size-5 items-center justify-center rounded-full border border-border bg-muted text-[9.5px] font-medium text-muted-foreground">
                              +{enabledApps.length - 4}
                            </span>
                          )}
                        </div>
                      )}
                      <span className="truncate">{activeAccessSummary}</span>
                    </div>
                    <button
                      type="button"
                      onClick={() => {
                        setSelectionMode('custom');
                        setCustomPreset('custom');
                      }}
                      className="shrink-0 text-[11.5px] font-medium text-primary/90 hover:text-primary transition-colors cursor-pointer"
                    >
                      Edit
                    </button>
                  </div>
                ) : null}
              </>
            ) : (
              /* Granular Custom sources & per-app permissions */
              <div className="flex flex-col gap-3">
                <div className="rounded-2xl border border-border/80 bg-card overflow-hidden divide-y divide-border/70">
                  {(
                    [
                      ['Connected apps', capMcp, (v: boolean) => setCapMcp(v)],
                      ['Read saved memory', capMemRead, (v: boolean) => setCapMemRead(v)],
                      ['Suggest new memory', capMemPropose, (v: boolean) => setCapMemPropose(v)],
                      ['Saved skills', capSkills, (v: boolean) => setCapSkills(v)],
                    ] as Array<[string, boolean, (v: boolean) => void]>
                  ).map(([label, checked, setter]) => (
                    <div
                      key={label}
                      className="flex items-center justify-between gap-3 px-3.5 py-2.5"
                    >
                      <span className="text-xs font-medium text-foreground">{label}</span>
                      <Switch
                        checked={checked}
                        aria-label={label}
                        onCheckedChange={(v) => {
                          setCustomPreset('custom');
                          setter(v);
                        }}
                      />
                    </div>
                  ))}
                </div>

                {capMcp && info.connections.length > 0 && (
                  <div className="flex flex-col gap-1.5">
                    <span className="px-0.5 text-[11.5px] font-medium text-muted-foreground">
                      App permissions
                    </span>
                    <div className="rounded-2xl border border-border/80 bg-card overflow-hidden divide-y divide-border/70">
                      {info.connections.map((c) => {
                        const mode = appModes[c.id] ?? 'write';
                        const brand = getConnectorBrand(c.provider);
                        return (
                          <div
                            key={c.id}
                            className="flex flex-wrap items-center justify-between gap-2 px-3.5 py-2.5"
                          >
                            <div className="flex items-center gap-2 min-w-0">
                              <div className="flex size-6 shrink-0 items-center justify-center rounded-lg border border-border/70 bg-white dark:bg-[#f4f4f7] p-1">
                                <BrandIcon
                                  name={c.display_name}
                                  domain={brand.domain}
                                  simpleIconSlug={brand.simpleIconSlug}
                                  className="size-3.5"
                                />
                              </div>
                              <span className="text-xs font-medium truncate">{c.display_name}</span>
                            </div>

                            <div className="inline-flex items-center rounded-lg bg-muted p-0.5">
                              {(
                                [
                                  ['off', 'Off'],
                                  ['read', 'View'],
                                  ['write', 'Ask writes'],
                                  ['ask', 'Ask all'],
                                  ['allow', 'All'],
                                ] as const
                              ).map(([m, label]) => (
                                <button
                                  key={m}
                                  type="button"
                                  onClick={() => {
                                    setCustomPreset('custom');
                                    setAppModes((prev) => ({ ...prev, [c.id]: m }));
                                  }}
                                  className={`rounded-md px-2 py-0.5 text-[11px] font-medium transition-all cursor-pointer ${
                                    mode === m
                                      ? 'bg-card text-foreground shadow-2xs'
                                      : 'text-muted-foreground hover:text-foreground'
                                  }`}
                                >
                                  {label}
                                </button>
                              ))}
                            </div>
                          </div>
                        );
                      })}
                    </div>
                  </div>
                )}
              </div>
            )}
          </div>
        </div>

        <OAuthFooter
          meta={
            <span>
              Signed in as <span className="text-foreground/80">{user.email}</span>
              {' · '}
              <button
                type="button"
                onClick={() => void handleSwitchAccount()}
                className="underline underline-offset-2 hover:text-foreground transition-colors cursor-pointer"
              >
                Switch account
              </button>
            </span>
          }
        >
          <Button
            onClick={() => void submitDecision('allow')}
            disabled={submitting !== null}
            data-testid="oauth-consent-submit"
            className="h-11 w-full rounded-xl font-medium"
          >
            {submitting === 'allow' ? (
              <>
                <Loader2 className="animate-spin" />
                Connecting...
              </>
            ) : selectionMode === 'none' ? (
              `Connect ${displayName} (no access)`
            ) : (
              `Allow ${displayName}`
            )}
          </Button>
          <Button
            variant="ghost"
            onClick={() => void submitDecision('deny')}
            disabled={submitting !== null}
            className="h-9 w-full rounded-xl text-xs text-muted-foreground hover:text-foreground"
          >
            {submitting === 'deny' ? 'Canceling...' : 'Cancel'}
          </Button>
        </OAuthFooter>
      </OAuthCard>
    </OAuthStage>
  );
}

export default function OAuthConsentPage() {
  return (
    <Suspense
      fallback={
        <OAuthStage>
          <OAuthCard size="compact">
            <OAuthHero
              leftTile={<AgentTile />}
              rightTile={<OAuthGlassgateTile />}
              status="connecting"
              title="Preparing connection"
              subtitle="Loading authorization request..."
            />
            <OAuthConsentSkeletonBody />
            <OAuthFooter>
              <Skeleton className="h-11 w-full rounded-xl" />
            </OAuthFooter>
          </OAuthCard>
        </OAuthStage>
      }
    >
      <ConsentContent />
    </Suspense>
  );
}
