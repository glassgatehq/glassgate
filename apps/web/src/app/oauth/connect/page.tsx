'use client';

import React, { Suspense, useCallback, useEffect, useState } from 'react';
import Link from 'next/link';
import { useSearchParams } from 'next/navigation';
import { startAuthentication } from '@simplewebauthn/browser';
import { ArrowRight, KeyRound, Loader2, Plug, ShieldCheck } from 'lucide-react';
import {
  OAuthCard,
  OAuthErrorBox,
  OAuthFooter,
  OAuthGlassgateTile,
  OAuthHero,
  OAuthIconTile,
  OAuthStage,
} from '../../../components/oauth/OAuthConnectShell';
import { BrandIcon, getConnectorBrand } from '../../../components/ui/BrandIcon';
import { Button } from '../../../components/ui/button';
import { Input } from '../../../components/ui/input';
import { Skeleton } from '../../../components/ui/skeleton';
import { sanitizeOAuthAuthorizeUrl } from '../../../lib/safe-url';
import { apiFetch, getRuntimeDevAuthEnabled } from '../../../lib/api';
import { formatBrowserTitle } from '../../../lib/page-title';
import { formatPasskeyError, getLocalhostPasskeyUrl } from '../../../lib/webauthn';

type ConnectStage = 'ready' | 'connecting' | 'success' | 'error';

interface WorkspaceOption {
  id: string;
  slug: string;
  name: string;
  role: string;
}

function ToolTile({ provider, name }: { provider: string; name: string }) {
  const brand = getConnectorBrand(provider);
  const hasBrand = Boolean(brand.domain || brand.simpleIconSlug || brand.iconUrl);
  return (
    <OAuthIconTile>
      {hasBrand ? (
        <BrandIcon
          name={name || brand.name}
          domain={brand.domain}
          simpleIconSlug={brand.simpleIconSlug}
          iconUrl={brand.iconUrl}
          fallbackIcon={<Plug className="size-6 text-zinc-700" />}
          className="size-7"
        />
      ) : (
        <Plug className="size-6 text-zinc-700" />
      )}
    </OAuthIconTile>
  );
}

function parseStage(raw: string | null): ConnectStage {
  if (raw === 'connecting' || raw === 'success' || raw === 'error') return raw;
  return 'ready';
}

function ToolConnectContent() {
  const params = useSearchParams();
  const provider = (params.get('provider') ?? 'remote_mcp').trim();
  const brand = getConnectorBrand(provider);
  const displayNameParam = (params.get('name') ?? '').trim();
  const appName = displayNameParam || brand.name || provider;
  const initialStage = parseStage(params.get('state'));
  const initialWorkspaceId = params.get('workspaceId') ?? '';
  const initialError = params.get('error') ?? null;
  const initialToolsCount = params.get('tools') ? Number(params.get('tools')) : null;
  const isReconnect = params.get('reconnected') === '1' || params.get('reconnect') === '1';
  const connectionId = params.get('connectionId') ?? undefined;

  const [stage, setStage] = useState<ConnectStage>(initialStage);
  const [errorMessage, setErrorMessage] = useState<string | null>(initialError);
  const [toolsCount, setToolsCount] = useState<number | null>(
    Number.isFinite(initialToolsCount) ? initialToolsCount : null,
  );
  const [reconnected, setReconnected] = useState(isReconnect);

  // Interactive ready-mode state
  const [token, setToken] = useState<string | null>(null);
  const [user, setUser] = useState<{ email: string } | null>(null);
  const [authReady, setAuthReady] = useState(initialStage !== 'ready');
  const [authBusy, setAuthBusy] = useState<'passkey' | 'dev' | null>(null);
  const [workspaceId, setWorkspaceId] = useState<string>(initialWorkspaceId);
  const [customMcpUrl, setCustomMcpUrl] = useState(params.get('mcpUrl') ?? '');
  const [localhostUrl, setLocalhostUrl] = useState<string | null>(null);
  const [showDevAuth, setShowDevAuth] = useState(false);

  useEffect(() => {
    setStage(initialStage);
  }, [initialStage]);

  useEffect(() => {
    setLocalhostUrl(getLocalhostPasskeyUrl());
    void getRuntimeDevAuthEnabled().then(setShowDevAuth);
  }, []);

  useEffect(() => {
    if (typeof document === 'undefined') return;
    if (stage === 'success') {
      document.title = formatBrowserTitle(`Connected ${appName}`);
    } else if (stage === 'error') {
      document.title = formatBrowserTitle(`Failed to Connect ${appName}`);
    } else if (stage === 'connecting') {
      document.title = formatBrowserTitle(`Connecting ${appName}`);
    } else {
      document.title = formatBrowserTitle(`Connect ${appName}`);
    }
  }, [stage, appName]);

  const loadWorkspaces = useCallback(
    async (activeToken: string | null) => {
      try {
        const wsRes = await apiFetch<{ workspaces: WorkspaceOption[] }>('/v1/workspaces', { token: activeToken });
        const list = wsRes.workspaces ?? [];
        setWorkspaceId((prev) => {
          if (prev && list.some((w) => w.id === prev)) return prev;
          return list[0]?.id ?? prev;
        });
      } catch {
        // leave workspace id empty if unavailable
      }
    },
    [],
  );

  useEffect(() => {
    if (stage !== 'ready') return;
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
        await loadWorkspaces(null);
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
  }, [stage, loadWorkspaces]);

  async function handlePasskeySignIn() {
    setErrorMessage(null);
    if (localhostUrl) {
      setErrorMessage('Passkeys require localhost rather than 127.0.0.1. Switch to localhost to continue.');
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
      await loadWorkspaces(null);
    } catch (err) {
      setErrorMessage(formatPasskeyError(err));
    } finally {
      setAuthBusy(null);
    }
  }

  async function handleDevSignIn() {
    setErrorMessage(null);
    setAuthBusy('dev');
    try {
      const res = await apiFetch<{ user: { email: string } }>('/v1/auth/dev-session', {
        method: 'POST',
        body: JSON.stringify({ email: 'founder@glassgate.local' }),
      });
      setToken(null);
      setUser(res.user);
      await loadWorkspaces(null);
    } catch (err) {
      setErrorMessage(err instanceof Error ? err.message : 'Sign-in failed');
    } finally {
      setAuthBusy(null);
    }
  }

  async function startToolConnect() {
    setErrorMessage(null);
    setStage('connecting');
    try {
      const res = await apiFetch<{
        requiresAuth?: boolean;
        authorizeUrl?: string;
        connected?: boolean;
        reconnected?: boolean;
        toolsCount?: number;
      }>('/v1/connections/oauth/start', {
        method: 'POST',
        token,
        body: JSON.stringify({
          ...(workspaceId ? { workspaceId } : {}),
          provider,
          connectionId,
          displayName: appName,
          mcpUrl: customMcpUrl.trim() || undefined,
        }),
      });

      if (res.requiresAuth && res.authorizeUrl) {
        const safeUrl = sanitizeOAuthAuthorizeUrl(res.authorizeUrl);
        if (!safeUrl) {
          setErrorMessage('Blocked unsafe OAuth authorization URL returned by upstream server.');
          setStage('error');
          return;
        }
        window.location.href = safeUrl;
        return;
      }
      if (res.connected) {
        setToolsCount(typeof res.toolsCount === 'number' ? res.toolsCount : null);
        setReconnected(Boolean(res.reconnected));
        setStage('success');
        try {
          if (window.opener) {
            window.opener.postMessage(
              {
                type: 'glassgate:oauth_connected',
                ok: true,
                provider,
                toolsCount: res.toolsCount ?? 0,
                message: `${appName} ${res.reconnected ? 'reconnected' : 'connected'} (${res.toolsCount ?? 0} tools discovered).`,
              },
              window.location.origin,
            );
          }
        } catch {
          // ignore cross-window errors
        }
        return;
      }
      setErrorMessage(`Unable to start ${appName} authentication.`);
      setStage('error');
    } catch (err) {
      setErrorMessage(err instanceof Error ? err.message : `Failed to connect to ${appName}.`);
      setStage('error');
    }
  }

  // 1. Connecting interstitial (opened instantly in OAuth popup or after clicking Continue)
  if (stage === 'connecting') {
    return (
      <OAuthStage>
        <OAuthCard size="compact">
          <OAuthHero
            leftTile={<OAuthGlassgateTile />}
            rightTile={<ToolTile provider={provider} name={appName} />}
            status="connecting"
            title={
              <>
                glassgate wants to connect
                <br />
                to your {appName}
              </>
            }
            subtitle={
              <>
                Taking you to {appName}
                <br />
                Please authenticate to continue
              </>
            }
          />
          <div className="h-24 sm:h-28" />
          <OAuthFooter>
            <Button disabled className="h-11 w-full rounded-xl font-medium disabled:opacity-75">
              <Loader2 className="animate-spin" />
              Connecting...
            </Button>
          </OAuthFooter>
        </OAuthCard>
      </OAuthStage>
    );
  }

  // 2. Connected success state
  if (stage === 'success') {
    return (
      <OAuthStage>
        <OAuthCard size="compact">
          <OAuthHero
            leftTile={<OAuthGlassgateTile />}
            rightTile={<ToolTile provider={provider} name={appName} />}
            status="success"
            title={
              <>
                Successfully {reconnected ? 'reconnected' : 'connected'}
                <br />
                glassgate to {appName}
              </>
            }
            subtitle="You can close this window now."
          />

          <div className="px-6 pb-10 flex flex-col items-center gap-2">
            {toolsCount !== null && (
              <span className="inline-flex items-center gap-1.5 rounded-full border border-border/80 bg-muted/35 px-3 py-1 text-xs text-muted-foreground">
                <ShieldCheck className="size-3.5 text-emerald-600 dark:text-emerald-400" />
                {toolsCount} {toolsCount === 1 ? 'action' : 'actions'} ready
              </span>
            )}
          </div>

          <OAuthFooter>
            <Button onClick={() => window.close()} className="h-11 w-full rounded-xl font-medium">
              Close window
            </Button>
          </OAuthFooter>
        </OAuthCard>
      </OAuthStage>
    );
  }

  // 3. Error state
  if (stage === 'error') {
    return (
      <OAuthStage>
        <OAuthCard size="compact">
          <OAuthHero
            leftTile={<OAuthGlassgateTile />}
            rightTile={<ToolTile provider={provider} name={appName} />}
            status="error"
            title={
              <>
                Failed to connect
                <br />
                glassgate to {appName}
              </>
            }
            subtitle={`We couldn't connect your ${appName} account to glassgate. Please try again.`}
          />

          <div className="px-6 pb-8">
            <OAuthErrorBox>
              {errorMessage || 'The provider rejected the authorization request.'}
            </OAuthErrorBox>
          </div>

          <OAuthFooter>
            {user && (
              <Button
                onClick={() => {
                  setErrorMessage(null);
                  setStage('ready');
                }}
                className="h-11 w-full rounded-xl font-medium"
              >
                Try again
              </Button>
            )}
            <Button
              variant={user ? 'ghost' : 'default'}
              onClick={() => window.close()}
              className={user ? 'h-9 w-full rounded-xl text-xs text-muted-foreground hover:text-foreground' : 'h-11 w-full rounded-xl font-medium'}
            >
              Close window
            </Button>
          </OAuthFooter>
        </OAuthCard>
      </OAuthStage>
    );
  }

  // 4. Interactive Ready State — check session first
  if (!authReady) {
    return (
      <OAuthStage>
        <OAuthCard size="compact">
          <OAuthHero
            leftTile={<OAuthGlassgateTile />}
            rightTile={<ToolTile provider={provider} name={appName} />}
            status="connecting"
            title={`Connect to ${appName}`}
            subtitle="Checking your glassgate session..."
          />
          <div aria-hidden="true" className="px-6 pb-6 flex flex-col gap-3">
            <Skeleton className="h-10 w-full rounded-xl" />
            <Skeleton className="h-10 w-full rounded-xl" />
          </div>
          <OAuthFooter>
            <Skeleton className="h-11 w-full rounded-xl" />
          </OAuthFooter>
        </OAuthCard>
      </OAuthStage>
    );
  }

  if (!user) {
    return (
      <OAuthStage>
        <OAuthCard size="compact">
          <OAuthHero
            leftTile={<OAuthGlassgateTile />}
            rightTile={<ToolTile provider={provider} name={appName} />}
            status={authBusy ? 'connecting' : 'idle'}
            title={`Sign in to connect ${appName}`}
            subtitle="Verify with your passkey before connecting this integration."
          />

          <div className="px-6 pb-6 flex flex-col gap-3">
            {localhostUrl && (
              <div className="flex items-center justify-between gap-3 rounded-xl border border-primary/20 bg-accent/60 px-3.5 py-2.5 text-xs">
                <span className="text-muted-foreground">
                  Passkeys require <code className="font-mono text-foreground">localhost</code>.
                </span>
                <a
                  href={localhostUrl}
                  className="inline-flex shrink-0 items-center gap-1 rounded-lg bg-primary px-2.5 py-1 text-[11px] font-medium text-primary-foreground"
                >
                  Switch
                  <ArrowRight className="size-3" />
                </a>
              </div>
            )}
            {errorMessage && <OAuthErrorBox>{errorMessage}</OAuthErrorBox>}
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

  const needsCustomUrl = provider === 'remote_mcp';

  return (
    <OAuthStage>
      <OAuthCard size="compact">
        <OAuthHero
          leftTile={<OAuthGlassgateTile />}
          rightTile={<ToolTile provider={provider} name={appName} />}
          status="idle"
          title={
            <>
              glassgate wants to connect
              <br />
              to your {appName}
            </>
          }
          subtitle={`Sign in once so your agents can use ${appName} under your policies and approvals.`}
        />

        <div className="px-6 pb-6 flex flex-col gap-3">
          {errorMessage && <OAuthErrorBox>{errorMessage}</OAuthErrorBox>}

          {needsCustomUrl && (
            <div className="flex flex-col gap-1.5">
              <Input
                type="url"
                value={customMcpUrl}
                onChange={(e) => setCustomMcpUrl(e.target.value)}
                placeholder="https://mcp.example.com/mcp"
                className="h-10 rounded-xl font-mono text-xs"
              />
            </div>
          )}

          <p className="text-center text-[11.5px] leading-relaxed text-muted-foreground">
            Credentials are encrypted, domain-pinned, and revocable anytime.
          </p>
        </div>

        <OAuthFooter
          meta={
            <span>
              Signed in as <span className="text-foreground/80">{user.email}</span>
              {' · '}
              <Link href="/" className="underline underline-offset-2 hover:text-foreground">
                Back to cockpit
              </Link>
            </span>
          }
        >
          <Button
            onClick={() => void startToolConnect()}
            disabled={needsCustomUrl && !customMcpUrl.trim()}
            className="h-11 w-full rounded-xl font-medium"
          >
            Continue with {appName}
          </Button>
          <Button
            variant="ghost"
            onClick={() => window.close()}
            className="h-9 w-full rounded-xl text-xs text-muted-foreground hover:text-foreground"
          >
            Cancel
          </Button>
        </OAuthFooter>
      </OAuthCard>
    </OAuthStage>
  );
}

export default function OAuthConnectPage() {
  return (
    <Suspense
      fallback={
        <OAuthStage>
          <OAuthCard size="compact">
            <OAuthHero
              leftTile={<OAuthGlassgateTile />}
              rightTile={
                <OAuthIconTile>
                  <Plug className="size-6 text-zinc-700" />
                </OAuthIconTile>
              }
              status="connecting"
              title="Connecting..."
              subtitle="Please authenticate to continue"
            />
            <div aria-hidden="true" className="px-6 pb-6 flex flex-col gap-3">
              <Skeleton className="h-10 w-full rounded-xl" />
              <Skeleton className="h-10 w-full rounded-xl" />
            </div>
            <OAuthFooter>
              <Skeleton className="h-11 w-full rounded-xl" />
            </OAuthFooter>
          </OAuthCard>
        </OAuthStage>
      }
    >
      <ToolConnectContent />
    </Suspense>
  );
}
