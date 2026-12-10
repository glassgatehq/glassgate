'use client';

import React, { useEffect, useState } from 'react';
import {
  AlertCircle,
  ArrowRight,
  KeyRound,
  Loader2,
  Terminal,
} from 'lucide-react';
import { apiFetch, getRuntimeDevAuthEnabled, getRuntimeTurnstileSiteKey } from '../lib/api';
import { consumeGoogleAuthErrorFromUrl, startGoogleOAuthRedirect } from '../lib/google-auth';
import { formatBrowserTitle } from '../lib/page-title';
import { getLocalhostPasskeyUrl } from '../lib/webauthn';
import { TurnstileWidget } from './TurnstileWidget';
import { BrandMark, BrandWordmark, GoogleLogo } from './ui/BrandIcon';
import { Button } from './ui/button';
import { Input } from './ui/input';
import { Label } from './ui/label';

export interface PublicAuthConfig {
  devAuthEnabled?: boolean;
  googleAuthEnabled?: boolean;
  signupOpen?: boolean;
  requiresAllowlist?: boolean;
  turnstileSiteKey?: string | null;
}

export function LoginScreen({
  authError,
  initialPublicConfig,
  onPasskeyLogin,
  onPasskeySignup,
  onGoogleAuth,
  onRecoveryLogin,
  onDevSignIn,
}: {
  authError: string | null;
  initialPublicConfig?: PublicAuthConfig | null;
  onPasskeyLogin: (email?: string) => Promise<void> | void;
  onPasskeySignup: (input: {
    displayName: string;
    email: string;
    turnstileToken?: string;
  }) => Promise<void> | void;
  onGoogleAuth?: (mode: 'signin' | 'signup', turnstileToken?: string) => Promise<void> | void;
  onRecoveryLogin: (input: {
    email: string;
    code: string;
    turnstileToken?: string;
  }) => Promise<void> | void;
  onDevSignIn: (email?: string) => Promise<void> | void;
}) {
  const [mode, setMode] = useState<'signin' | 'signup'>('signin');
  const [useRecovery, setUseRecovery] = useState(false);

  const [signinEmail, setSigninEmail] = useState('');
  const [recoveryCode, setRecoveryCode] = useState('');

  const [signupName, setSignupName] = useState('');
  const [signupEmail, setSignupEmail] = useState('');

  const [busy, setBusy] = useState<'passkey' | 'google' | 'recovery' | 'dev' | null>(null);
  const [localError, setLocalError] = useState<string | null>(null);
  const [localhostUrl, setLocalhostUrl] = useState<string | null>(null);
  const [showDevAuth, setShowDevAuth] = useState(() => initialPublicConfig?.devAuthEnabled === true);
  const [googleAuthEnabled, setGoogleAuthEnabled] = useState(
    () => initialPublicConfig?.googleAuthEnabled === true,
  );
  // Fail closed: never show "Create account" until public-config explicitly confirms signupOpen === true.
  const [signupOpen, setSignupOpen] = useState(() => initialPublicConfig?.signupOpen === true);
  const [requiresAllowlist, setRequiresAllowlist] = useState(
    () => initialPublicConfig?.requiresAllowlist === true,
  );
  const [turnstileSiteKey, setTurnstileSiteKey] = useState<string | null>(
    () => initialPublicConfig?.turnstileSiteKey ?? null,
  );
  const [turnstileToken, setTurnstileToken] = useState<string | null>(null);
  const [turnstileResetNonce, setTurnstileResetNonce] = useState(0);

  useEffect(() => {
    setLocalhostUrl(getLocalhostPasskeyUrl());
    const googleErr = consumeGoogleAuthErrorFromUrl();
    if (googleErr) {
      setLocalError(googleErr);
    }
    void getRuntimeDevAuthEnabled().then(setShowDevAuth);
    void getRuntimeTurnstileSiteKey().then((key) => {
      if (key) setTurnstileSiteKey((prev) => prev ?? key);
    });
    void apiFetch<PublicAuthConfig>('/v1/auth/public-config')
      .then((cfg) => {
        if (typeof cfg.devAuthEnabled === 'boolean') setShowDevAuth(cfg.devAuthEnabled);
        if (typeof cfg.googleAuthEnabled === 'boolean') {
          setGoogleAuthEnabled(cfg.googleAuthEnabled);
        } else {
          setGoogleAuthEnabled(false);
        }
        if (typeof cfg.signupOpen === 'boolean') {
          setSignupOpen(cfg.signupOpen);
          if (!cfg.signupOpen) setMode('signin');
        } else {
          setSignupOpen(false);
          setMode('signin');
        }
        if (typeof cfg.requiresAllowlist === 'boolean') {
          setRequiresAllowlist(cfg.requiresAllowlist);
        }
        if ('turnstileSiteKey' in cfg) {
          setTurnstileSiteKey(cfg.turnstileSiteKey ?? null);
        }
      })
      .catch(() => {
        // Fail closed for devAuth, googleAuthEnabled, and signupOpen if API is unreachable
        setGoogleAuthEnabled(false);
        setSignupOpen(false);
        setMode('signin');
      });
  }, []);

  useEffect(() => {
    if (typeof document === 'undefined') return;
    const pageTitle =
      mode === 'signup' && signupOpen ? 'Create account' : useRecovery ? 'Recover access' : 'Sign in';
    document.title = formatBrowserTitle(pageTitle);
  }, [mode, signupOpen, useRecovery]);

  const displayedError = localError ?? authError;

  function switchMode(next: 'signin' | 'signup') {
    if (next === 'signup' && !signupOpen) return;
    setMode(next);
    setUseRecovery(false);
    setLocalError(null);
    setTurnstileToken(null);
  }

  async function submitSignIn(e: React.FormEvent) {
    e.preventDefault();
    setLocalError(null);

    if (useRecovery) {
      const cleanEmail = signinEmail.trim();
      const cleanCode = recoveryCode.trim();
      if (!cleanEmail || !cleanCode) {
        setLocalError('Enter both your email and backup recovery code.');
        return;
      }
      if (turnstileSiteKey && !turnstileToken) {
        setLocalError('Please complete the security check before continuing.');
        return;
      }
      setBusy('recovery');
      try {
        await onRecoveryLogin({
          email: cleanEmail,
          code: cleanCode,
          ...(turnstileToken ? { turnstileToken } : {}),
        });
      } finally {
        setBusy(null);
        if (turnstileSiteKey) {
          setTurnstileToken(null);
          setTurnstileResetNonce((n) => n + 1);
        }
      }
      return;
    }

    if (localhostUrl) {
      setLocalError('Passkeys require localhost rather than 127.0.0.1. Switch to localhost below to continue.');
      return;
    }

    setBusy('passkey');
    try {
      await onPasskeyLogin();
    } finally {
      setBusy(null);
    }
  }

  async function submitSignUp(e: React.FormEvent) {
    e.preventDefault();
    if (!signupOpen) return;
    setLocalError(null);

    const cleanName = signupName.trim();
    const cleanEmail = signupEmail.trim();

    if (!cleanName) {
      setLocalError('Please enter your name.');
      return;
    }
    if (!cleanEmail || !cleanEmail.includes('@')) {
      setLocalError('Please enter a valid email address.');
      return;
    }
    if (localhostUrl) {
      setLocalError('Passkeys require localhost rather than 127.0.0.1. Switch to localhost below to continue.');
      return;
    }
    if (turnstileSiteKey && !turnstileToken) {
      setLocalError('Please complete the security check before continuing.');
      return;
    }

    setBusy('passkey');
    try {
      await onPasskeySignup({
        displayName: cleanName,
        email: cleanEmail,
        ...(turnstileToken ? { turnstileToken } : {}),
      });
    } finally {
      setBusy(null);
      if (turnstileSiteKey) {
        setTurnstileToken(null);
        setTurnstileResetNonce((n) => n + 1);
      }
    }
  }

  async function triggerDevSignIn() {
    setLocalError(null);
    setBusy('dev');
    try {
      await onDevSignIn();
    } finally {
      setBusy(null);
    }
  }

  async function triggerGoogleAuth(targetMode: 'signin' | 'signup') {
    setLocalError(null);
    if (targetMode === 'signup') {
      if (!signupOpen) return;
      if (turnstileSiteKey && !turnstileToken) {
        setLocalError('Please complete the security check before continuing.');
        return;
      }
    }
    setBusy('google');
    try {
      const tokenForStart = targetMode === 'signup' ? (turnstileToken ?? undefined) : undefined;
      if (onGoogleAuth) {
        await onGoogleAuth(targetMode, tokenForStart);
      } else {
        await startGoogleOAuthRedirect({
          mode: targetMode,
          returnTo:
            typeof window !== 'undefined' ? `${window.location.pathname}${window.location.search}` : '/',
          ...(tokenForStart ? { turnstileToken: tokenForStart } : {}),
        });
      }
    } catch (err) {
      setLocalError(err instanceof Error ? err.message : 'Unable to start Google sign-in.');
      setBusy(null);
      if (targetMode === 'signup' && turnstileSiteKey) {
        setTurnstileToken(null);
        setTurnstileResetNonce((n) => n + 1);
      }
    }
  }

  return (
    <main className="relative min-h-screen bg-background flex flex-col items-center justify-center px-4 py-12 overflow-hidden">
      {/* Subtle ambient violet glow */}
      <div
        aria-hidden="true"
        className="pointer-events-none absolute inset-x-0 -top-44 h-96 bg-[radial-gradient(ellipse_55%_55%_at_50%_0%,rgba(109,40,217,0.12),transparent)] dark:bg-[radial-gradient(ellipse_55%_55%_at_50%_0%,rgba(139,92,246,0.18),transparent)]"
      />

      <div className="relative z-10 w-full max-w-[420px] flex flex-col gap-6">
        {/* Brand lockup */}
        <div className="flex flex-col items-center gap-2.5 text-center">
          <BrandMark className="size-11" />
          <h1 className="sr-only">glassgate</h1>
          <BrandWordmark size="lg" />
        </div>

        {/* Main auth surface */}
        <div className="rounded-2xl border border-border bg-card text-card-foreground shadow-[0_12px_36px_-12px_rgba(15,13,21,0.08)] dark:shadow-none overflow-hidden">
          <div className="p-6 pb-5">
            {/* Segmented mode switcher (hide Create account tab when signups are disabled) */}
            {signupOpen && (
              <div
                role="tablist"
                aria-label="Authentication mode"
                className="grid grid-cols-2 rounded-xl bg-muted p-1 border border-border/60 mb-5"
              >
                <button
                  type="button"
                  role="tab"
                  aria-selected={mode === 'signin'}
                  onClick={() => switchMode('signin')}
                  className={`h-8 rounded-lg text-xs font-medium transition-all cursor-pointer ${
                    mode === 'signin'
                      ? 'bg-card text-foreground shadow-xs ring-1 ring-border/60'
                      : 'text-muted-foreground hover:text-foreground'
                  }`}
                >
                  Sign in
                </button>
                <button
                  type="button"
                  role="tab"
                  aria-selected={mode === 'signup'}
                  onClick={() => switchMode('signup')}
                  className={`h-8 rounded-lg text-xs font-medium transition-all cursor-pointer ${
                    mode === 'signup'
                      ? 'bg-card text-foreground shadow-xs ring-1 ring-border/60'
                      : 'text-muted-foreground hover:text-foreground'
                  }`}
                >
                  Create account
                </button>
              </div>
            )}

            <div className="mb-5">
              <h2 className="text-lg font-semibold tracking-tight">
                {mode === 'signin' || !signupOpen
                  ? useRecovery
                    ? 'Recover access'
                    : 'Welcome back'
                  : 'Create your account'}
              </h2>
              <p className="mt-1 text-xs leading-relaxed text-muted-foreground">
                {mode === 'signin' || !signupOpen
                  ? useRecovery
                    ? 'Use one of your single-use offline recovery codes to sign in.'
                    : googleAuthEnabled
                      ? 'Sign in with your passkey or Google account to open Glassgate.'
                      : 'Authenticate with your device passkey to open Glassgate.'
                  : requiresAllowlist
                    ? 'Signups are restricted to approved emails on this Glassgate instance.'
                    : googleAuthEnabled
                      ? 'Create your Glassgate account with a passkey or Google.'
                      : 'Set up your Glassgate account protected by a device passkey.'}
              </p>
            </div>

            {localhostUrl && !useRecovery && (
              <div className="mb-4 flex items-center justify-between gap-3 rounded-xl border border-primary/25 bg-accent/70 px-3.5 py-2.5 text-xs">
                <div className="min-w-0">
                  <div className="font-medium text-accent-foreground">Passkeys require localhost</div>
                  <div className="text-[11px] text-muted-foreground">
                    Browsers block WebAuthn on <code className="font-mono">127.0.0.1</code>.
                  </div>
                </div>
                <a
                  href={localhostUrl}
                  className="inline-flex shrink-0 items-center gap-1 rounded-lg bg-primary px-2.5 py-1.5 text-[11px] font-medium text-primary-foreground shadow-xs hover:bg-primary/90 transition-colors"
                >
                  Use localhost
                  <ArrowRight className="size-3" />
                </a>
              </div>
            )}

            {displayedError && (
              <div
                role="alert"
                className="mb-4 flex items-start gap-2.5 rounded-xl border border-destructive/30 bg-destructive/5 px-3.5 py-2.5 text-xs text-destructive"
              >
                <AlertCircle className="size-4 shrink-0 mt-0.5" />
                <span className="leading-relaxed">{displayedError}</span>
              </div>
            )}

            {mode === 'signin' || !signupOpen ? (
              <form onSubmit={submitSignIn} className="flex flex-col gap-4">
                {useRecovery && (
                  <>
                    <div className="flex flex-col gap-1.5">
                      <Label htmlFor="signin-email" className="text-xs font-medium">
                        Email
                      </Label>
                      <Input
                        id="signin-email"
                        type="email"
                        autoComplete="email"
                        value={signinEmail}
                        onChange={(e) => setSigninEmail(e.target.value)}
                        placeholder="you@example.com"
                        className="h-10 rounded-xl"
                        required
                      />
                    </div>

                    <div className="flex flex-col gap-1.5">
                      <Label htmlFor="recovery-code" className="text-xs font-medium">
                        Backup recovery code
                      </Label>
                      <Input
                        id="recovery-code"
                        value={recoveryCode}
                        onChange={(e) => setRecoveryCode(e.target.value)}
                        placeholder="XXXX-XXXX"
                        className="h-10 rounded-xl font-mono uppercase tracking-wider"
                        required
                      />
                    </div>

                    <TurnstileWidget
                      siteKey={turnstileSiteKey}
                      action="recovery"
                      resetNonce={turnstileResetNonce}
                      onToken={setTurnstileToken}
                    />
                  </>
                )}

                <Button
                  type="submit"
                  disabled={busy !== null}
                  className="h-10 w-full rounded-xl font-medium shadow-xs"
                >
                  {busy === 'passkey' || busy === 'recovery' ? (
                    <Loader2 className="size-4 animate-spin" />
                  ) : (
                    <KeyRound className="size-4" />
                  )}
                  {useRecovery
                    ? busy === 'recovery'
                      ? 'Verifying code...'
                      : 'Sign in with Recovery Code'
                    : busy === 'passkey'
                      ? 'Waiting for passkey...'
                      : 'Sign in with Passkey'}
                </Button>

                {googleAuthEnabled && !useRecovery && (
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
                      disabled={busy !== null}
                      onClick={() => void triggerGoogleAuth('signin')}
                      data-testid="google-signin-btn"
                      className="h-10 w-full rounded-xl font-medium"
                    >
                      {busy === 'google' ? (
                        <Loader2 className="size-4 animate-spin" />
                      ) : (
                        <GoogleLogo className="size-4" />
                      )}
                      {busy === 'google' ? 'Redirecting to Google...' : 'Continue with Google'}
                    </Button>
                  </>
                )}

                <div className="flex justify-center">
                  <button
                    type="button"
                    onClick={() => {
                      setUseRecovery((v) => !v);
                      setLocalError(null);
                      setTurnstileToken(null);
                    }}
                    className="text-xs text-muted-foreground hover:text-foreground transition-colors cursor-pointer"
                  >
                    {useRecovery ? '← Back to passkey sign in' : 'Use an offline recovery code instead'}
                  </button>
                </div>
              </form>
            ) : (
              <form onSubmit={submitSignUp} className="flex flex-col gap-3.5">
                <div className="flex flex-col gap-1.5">
                  <Label htmlFor="signup-name" className="text-xs font-medium">
                    Full name
                  </Label>
                  <Input
                    id="signup-name"
                    autoComplete="name"
                    value={signupName}
                    onChange={(e) => setSignupName(e.target.value)}
                    placeholder="Alex Rivera"
                    className="h-10 rounded-xl"
                    required
                  />
                </div>

                <div className="flex flex-col gap-1.5">
                  <Label htmlFor="signup-email" className="text-xs font-medium">
                    Email
                  </Label>
                  <Input
                    id="signup-email"
                    type="email"
                    autoComplete="email"
                    aria-describedby="signup-email-note"
                    value={signupEmail}
                    onChange={(e) => setSignupEmail(e.target.value)}
                    placeholder="alex@company.com"
                    className="h-10 rounded-xl"
                    required
                  />
                  <p id="signup-email-note" className="text-[11px] text-muted-foreground">
                    Used for account recovery and sharing.
                  </p>
                </div>

                <TurnstileWidget
                  siteKey={turnstileSiteKey}
                  action="signup"
                  resetNonce={turnstileResetNonce}
                  onToken={setTurnstileToken}
                />

                <Button
                  type="submit"
                  disabled={busy !== null}
                  className="mt-1 h-10 w-full rounded-xl font-medium shadow-xs"
                >
                  {busy === 'passkey' ? (
                    <Loader2 className="size-4 animate-spin" />
                  ) : (
                    <KeyRound className="size-4" />
                  )}
                  {busy === 'passkey' ? 'Creating account...' : 'Create account with Passkey'}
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
                      disabled={busy !== null}
                      onClick={() => void triggerGoogleAuth('signup')}
                      data-testid="google-signup-btn"
                      className="h-10 w-full rounded-xl font-medium"
                    >
                      {busy === 'google' ? (
                        <Loader2 className="size-4 animate-spin" />
                      ) : (
                        <GoogleLogo className="size-4" />
                      )}
                      {busy === 'google' ? 'Redirecting to Google...' : 'Sign up with Google'}
                    </Button>
                  </>
                )}
              </form>
            )}
          </div>

          {/* Compact Dev Quick-Access Footer (dev only) */}
          {showDevAuth && (
            <div className="flex items-center justify-between gap-3 border-t border-border/70 bg-muted/40 px-6 py-3.5">
              <span className="inline-flex items-center gap-1.5 text-[11px] font-medium text-muted-foreground">
                <Terminal className="size-3.5" />
                Local dev
              </span>
              <Button
                variant="outline"
                size="sm"
                disabled={busy !== null}
                onClick={triggerDevSignIn}
                data-testid="dev-signin-btn"
                className="h-8 rounded-lg bg-card text-xs font-medium"
              >
                {busy === 'dev' ? <Loader2 className="size-3.5 animate-spin" /> : null}
                Quick dev login (Alpha Owner)
              </Button>
            </div>
          )}
        </div>
      </div>
    </main>
  );
}
