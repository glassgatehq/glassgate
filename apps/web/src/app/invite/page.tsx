'use client';

import React, { Suspense, useEffect, useState } from 'react';
import Link from 'next/link';
import { useRouter, useSearchParams } from 'next/navigation';
import { startAuthentication, startRegistration } from '@simplewebauthn/browser';
import { AlertCircle, CheckCircle2, KeyRound, Loader2, ShieldCheck } from 'lucide-react';
import { apiFetch, getRuntimeTurnstileSiteKey } from '../../lib/api';
import { consumeGoogleAuthErrorFromUrl, startGoogleOAuthRedirect } from '../../lib/google-auth';
import { formatBrowserTitle } from '../../lib/page-title';
import { formatPasskeyError, getLocalhostPasskeyUrl } from '../../lib/webauthn';
import { TurnstileWidget } from '../../components/TurnstileWidget';
import { BrandMark, BrandWordmark, GoogleLogo } from '../../components/ui/BrandIcon';
import { Badge } from '../../components/ui/badge';
import { Button } from '../../components/ui/button';
import { Card } from '../../components/ui/card';
import { Input } from '../../components/ui/input';
import { Label } from '../../components/ui/label';
import { Skeleton } from '../../components/ui/skeleton';

interface InvitePreview {
  valid: boolean;
  status: 'pending' | 'used' | 'expired' | 'revoked';
  workspaceName: string;
  role: string;
  label: string | null;
  requiresEmailMatch: boolean;
  requiresVerificationCode: boolean;
  expiresAt: string;
}

function InviteCardSkeleton() {
  return (
    <div role="status" aria-live="polite" aria-label="Loading invite" className="flex flex-col gap-5">
      <span className="sr-only">Loading invite...</span>
      <div className="flex flex-col gap-2 border-b border-border pb-4">
        <div className="flex items-center justify-between gap-2">
          <Skeleton className="h-3.5 w-24" />
          <Skeleton className="h-5 w-16 rounded-full" />
        </div>
        <Skeleton className="h-6 w-48" />
        <Skeleton className="h-3.5 w-full" />
        <Skeleton className="h-3.5 w-3/4" />
      </div>
      <Skeleton className="h-9 w-full rounded-xl" />
      <div className="flex flex-col gap-3.5">
        <div className="flex flex-col gap-1.5">
          <Skeleton className="h-3.5 w-20" />
          <Skeleton className="h-9 w-full rounded-md" />
        </div>
        <div className="flex flex-col gap-1.5">
          <Skeleton className="h-3.5 w-28" />
          <Skeleton className="h-9 w-full rounded-md" />
        </div>
        <Skeleton className="mt-1 h-9 w-full rounded-md" />
      </div>
    </div>
  );
}

function InviteAcceptInner() {
  const params = useSearchParams();
  const router = useRouter();
  const token = params.get('token') ?? '';

  const [invite, setInvite] = useState<InvitePreview | null>(null);
  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState<string | null>(null);

  const [mode, setMode] = useState<'new' | 'existing'>('new');
  const [displayName, setDisplayName] = useState('');
  const [email, setEmail] = useState('');
  const [verificationCode, setVerificationCode] = useState('');
  const [busy, setBusy] = useState(false);
  const [googleBusy, setGoogleBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [joinedWorkspace, setJoinedWorkspace] = useState<{ slug: string; name: string } | null>(null);
  const [localhostUrl, setLocalhostUrl] = useState<string | null>(null);
  const [googleAuthEnabled, setGoogleAuthEnabled] = useState(false);
  const [turnstileSiteKey, setTurnstileSiteKey] = useState<string | null>(null);
  const [turnstileToken, setTurnstileToken] = useState<string | null>(null);
  const [turnstileResetNonce, setTurnstileResetNonce] = useState(0);

  useEffect(() => {
    document.title = formatBrowserTitle('Glassgate Invite');
    setLocalhostUrl(getLocalhostPasskeyUrl());
    const googleErr = consumeGoogleAuthErrorFromUrl();
    if (googleErr) {
      setError(googleErr);
    }
    void getRuntimeTurnstileSiteKey().then((key) => {
      if (key) setTurnstileSiteKey((prev) => prev ?? key);
    });
    void apiFetch<{ turnstileSiteKey?: string | null; googleAuthEnabled?: boolean }>('/v1/auth/public-config')
      .then((cfg) => {
        if ('turnstileSiteKey' in cfg) {
          setTurnstileSiteKey(cfg.turnstileSiteKey ?? null);
        }
        setGoogleAuthEnabled(cfg.googleAuthEnabled === true);
      })
      .catch(() => {
        setGoogleAuthEnabled(false);
      });
  }, []);

  useEffect(() => {
    if (!token) {
      setLoadError('Missing invite token.');
      setLoading(false);
      return;
    }
    setLoading(true);
    apiFetch<InvitePreview>(`/v1/invites/${encodeURIComponent(token)}`)
      .then((res) => {
        setInvite(res);
        if (res.label) setDisplayName(res.label);
      })
      .catch((err) => {
        setLoadError(err instanceof Error ? err.message : 'Unable to load invite link.');
      })
      .finally(() => setLoading(false));
  }, [token]);

  async function handleJoinNewPasskey(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    if (!displayName.trim()) {
      setError('Please enter your name.');
      return;
    }
    const cleanEmail = email.trim().toLowerCase();
    if (!cleanEmail || !cleanEmail.includes('@')) {
      setError('Please enter a valid email address.');
      return;
    }
    if (localhostUrl) {
      setError('Passkeys require localhost rather than 127.0.0.1. Switch to localhost below.');
      return;
    }
    if (turnstileSiteKey && !turnstileToken) {
      setError('Please complete the security check before continuing.');
      return;
    }
    setBusy(true);
    try {
      const { challengeKey, options } = await apiFetch<{
        challengeKey: string;
        options: Parameters<typeof startRegistration>[0]['optionsJSON'];
      }>(`/v1/invites/${encodeURIComponent(token)}/accept/options`, {
        method: 'POST',
        body: JSON.stringify({
          displayName: displayName.trim(),
          email: cleanEmail,
          verificationCode: verificationCode.trim() || undefined,
          ...(turnstileToken ? { turnstileToken } : {}),
        }),
      });
      const attestation = await startRegistration({ optionsJSON: options });
      const res = await apiFetch<{
        verified: boolean;
        workspace: { id: string; slug: string; name: string };
      }>(`/v1/invites/${encodeURIComponent(token)}/accept/verify`, {
        method: 'POST',
        body: JSON.stringify({
          challengeKey,
          response: attestation,
          label: 'Browser Passkey',
        }),
      });
      setJoinedWorkspace({ slug: res.workspace.slug, name: res.workspace.name });
      setTimeout(() => {
        router.push('/');
      }, 600);
    } catch (err) {
      setError(formatPasskeyError(err));
    } finally {
      setBusy(false);
      if (turnstileSiteKey) {
        setTurnstileToken(null);
        setTurnstileResetNonce((n) => n + 1);
      }
    }
  }

  async function handleJoinExistingAccount(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    if (localhostUrl) {
      setError('Passkeys require localhost rather than 127.0.0.1. Switch to localhost below.');
      return;
    }
    setBusy(true);
    try {
      const alreadySignedIn = await apiFetch<{ user: { email: string } }>('/v1/auth/me')
        .then(() => true)
        .catch(() => false);
      if (!alreadySignedIn) {
        const { challengeKey, options } = await apiFetch<{
          challengeKey: string;
          options: Parameters<typeof startAuthentication>[0]['optionsJSON'];
        }>('/v1/auth/passkey/login/options', {
          method: 'POST',
          body: JSON.stringify(email.trim() ? { email: email.trim() } : {}),
        });
        const assertion = await startAuthentication({ optionsJSON: options });
        await apiFetch<{ verified: boolean }>('/v1/auth/passkey/login/verify', {
          method: 'POST',
          body: JSON.stringify({ challengeKey, response: assertion }),
        });
      }

      const acc = await apiFetch<{
        accepted: boolean;
        workspace: { id: string; slug: string; name: string };
      }>(`/v1/invites/${encodeURIComponent(token)}/accept`, {
        method: 'POST',
        body: JSON.stringify({
          verificationCode: verificationCode.trim() || undefined,
        }),
      });
      setJoinedWorkspace({ slug: acc.workspace.slug, name: acc.workspace.name });
      setTimeout(() => {
        router.push('/');
      }, 600);
    } catch (err) {
      setError(formatPasskeyError(err));
    } finally {
      setBusy(false);
    }
  }

  async function handleJoinWithGoogle() {
    if (!invite) return;
    setError(null);
    if (invite.requiresVerificationCode && !verificationCode.trim()) {
      setError('Enter the 6-character verification code from the workspace owner.');
      return;
    }
    if (turnstileSiteKey && !turnstileToken) {
      setError('Please complete the security check before continuing.');
      return;
    }
    setGoogleBusy(true);
    try {
      await startGoogleOAuthRedirect({
        mode: 'invite',
        inviteToken: token,
        verificationCode: verificationCode.trim() || undefined,
        returnTo: `/invite?token=${encodeURIComponent(token)}`,
        ...(turnstileToken ? { turnstileToken } : {}),
      });
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to continue with Google.');
      setGoogleBusy(false);
      if (turnstileSiteKey) {
        setTurnstileToken(null);
        setTurnstileResetNonce((n) => n + 1);
      }
    }
  }

  return (
    <main className="min-h-screen bg-background flex flex-col items-center justify-center px-4 py-12">
      <div className="w-full max-w-[440px] flex flex-col gap-6">
        <div className="flex flex-col items-center gap-2 text-center">
          <BrandMark className="size-10" />
          <BrandWordmark size="lg" />
        </div>

        <Card className="p-6 flex flex-col gap-5">
          {loading ? (
            <InviteCardSkeleton />
          ) : loadError || !invite ? (
            <div className="flex flex-col items-center gap-3 py-6 text-center">
              <AlertCircle className="size-8 text-destructive" />
              <div className="text-sm font-semibold">Invalid invite link</div>
              <p className="text-xs text-muted-foreground">{loadError ?? 'This invite link could not be found.'}</p>
              <Link href="/" className="text-xs font-medium text-primary hover:underline mt-1">
                Go to sign in
              </Link>
            </div>
          ) : !invite.valid ? (
            <div className="flex flex-col items-center gap-3 py-6 text-center">
              <AlertCircle className="size-8 text-destructive" />
              <div className="text-sm font-semibold">Invite {invite.status}</div>
              <p className="text-xs text-muted-foreground">
                This invite link is {invite.status}. Ask an owner for a new invite link.
              </p>
              <Link href="/" className="text-xs font-medium text-primary hover:underline mt-1">
                Go to sign in
              </Link>
            </div>
          ) : joinedWorkspace ? (
            <div className="flex flex-col items-center gap-3 py-6 text-center">
              <CheckCircle2 className="size-8 text-emerald-600 dark:text-emerald-400" />
              <div className="text-sm font-semibold">You&apos;re in</div>
              <p className="text-xs text-muted-foreground">Opening Glassgate...</p>
            </div>
          ) : (
            <>
              <div className="flex flex-col gap-1.5 border-b border-border pb-4">
                <div className="flex items-center justify-between gap-2">
                  <span className="text-xs font-medium text-muted-foreground">Glassgate invite</span>
                  <Badge variant="outline" className="text-[11px] capitalize">
                    {invite.role === 'approver' ? 'Can approve' : invite.role === 'member' ? 'Viewer' : invite.role}
                  </Badge>
                </div>
                <h1 className="text-xl font-semibold tracking-tight">Join Glassgate</h1>
              </div>

              {localhostUrl && (
                <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-border bg-accent/50 px-3 py-2.5 text-xs">
                  <span className="text-muted-foreground">Passkeys require <code className="font-mono">localhost</code>.</span>
                  <a
                    href={`${localhostUrl.replace(/\/$/, '')}/invite?token=${encodeURIComponent(token)}`}
                    className="rounded-md bg-primary px-2.5 py-1 text-[11px] font-medium text-primary-foreground"
                  >
                    Switch to localhost
                  </a>
                </div>
              )}

              <div className="grid grid-cols-2 rounded-xl bg-muted p-1 border border-border/60">
                <button
                  type="button"
                  onClick={() => {
                    setMode('new');
                    setError(null);
                  }}
                  className={`rounded-lg py-1.5 text-xs font-medium transition-colors cursor-pointer ${
                    mode === 'new' ? 'bg-card text-foreground shadow-xs' : 'text-muted-foreground'
                  }`}
                >
                  New Passkey
                </button>
                <button
                  type="button"
                  onClick={() => {
                    setMode('existing');
                    setError(null);
                  }}
                  className={`rounded-lg py-1.5 text-xs font-medium transition-colors cursor-pointer ${
                    mode === 'existing' ? 'bg-card text-foreground shadow-xs' : 'text-muted-foreground'
                  }`}
                >
                  Existing Account
                </button>
              </div>

              <form
                onSubmit={mode === 'new' ? handleJoinNewPasskey : handleJoinExistingAccount}
                className="flex flex-col gap-3.5"
              >
                {mode === 'new' && (
                  <div className="flex flex-col gap-1.5">
                    <Label htmlFor="inv-accept-name" className="text-xs">Your name</Label>
                    <Input
                      id="inv-accept-name"
                      value={displayName}
                      onChange={(e) => setDisplayName(e.target.value)}
                      placeholder="Alex Rivera"
                      required
                    />
                  </div>
                )}

                <div className="flex flex-col gap-1.5">
                  <Label htmlFor="inv-accept-email" className="text-xs">
                    {invite.requiresEmailMatch ? 'Invited email' : 'Email'}
                  </Label>
                  <Input
                    id="inv-accept-email"
                    type="email"
                    value={email}
                    onChange={(e) => setEmail(e.target.value)}
                    placeholder={invite.requiresEmailMatch ? 'Enter the email invited by owner' : 'name@example.com'}
                    required
                  />
                </div>

                {invite.requiresVerificationCode && (
                  <div className="flex flex-col gap-1.5">
                    <Label htmlFor="inv-accept-code" className="text-xs flex items-center gap-1.5">
                      <ShieldCheck className="size-3.5 text-primary" />
                      6-character verification code (required)
                    </Label>
                    <Input
                      id="inv-accept-code"
                      value={verificationCode}
                      onChange={(e) => setVerificationCode(e.target.value)}
                      placeholder="K7M-4P9"
                      className="font-mono uppercase tracking-widest"
                      required
                    />
                  </div>
                )}

                {(mode === 'new' || googleAuthEnabled) && (
                  <TurnstileWidget
                    siteKey={turnstileSiteKey}
                    action="invite_signup"
                    resetNonce={turnstileResetNonce}
                    onToken={setTurnstileToken}
                  />
                )}

                {error && (
                  <div className="rounded-lg border border-destructive/30 bg-destructive/10 px-3 py-2 text-xs text-destructive">
                    {error}
                  </div>
                )}

                <Button type="submit" disabled={busy || googleBusy} className="mt-1">
                  {busy ? <Loader2 className="size-4 animate-spin" /> : <KeyRound className="size-4" />}
                  {mode === 'new' ? 'Create Passkey & Join' : 'Sign in with Passkey & Join'}
                </Button>

                {googleAuthEnabled && (
                  <>
                    <div className="relative flex items-center py-0.5">
                      <div className="flex-grow border-t border-border/70" />
                      <span className="mx-3 shrink-0 text-[11px] uppercase tracking-wider text-muted-foreground">
                        or
                      </span>
                      <div className="flex-grow border-t border-border/70" />
                    </div>

                    <Button
                      type="button"
                      variant="outline"
                      disabled={busy || googleBusy}
                      onClick={() => void handleJoinWithGoogle()}
                      data-testid="invite-google-btn"
                    >
                      {googleBusy ? <Loader2 className="size-4 animate-spin" /> : <GoogleLogo className="size-4" />}
                      {googleBusy ? 'Redirecting to Google...' : 'Continue with Google'}
                    </Button>
                  </>
                )}
              </form>
            </>
          )}
        </Card>
      </div>
    </main>
  );
}

export default function InvitePage() {
  return (
    <Suspense
      fallback={
        <main className="min-h-screen bg-background flex flex-col items-center justify-center px-4 py-12">
          <div className="w-full max-w-[440px] flex flex-col gap-6">
            <div className="flex flex-col items-center gap-2 text-center">
              <BrandMark className="size-10" />
              <BrandWordmark size="lg" />
            </div>
            <Card className="p-6">
              <InviteCardSkeleton />
            </Card>
          </div>
        </main>
      }
    >
      <InviteAcceptInner />
    </Suspense>
  );
}
