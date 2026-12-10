'use client';

import React, { useEffect, useState } from 'react';
import { KeyRound, Loader2, LogOut, ShieldCheck, Trash2, User } from 'lucide-react';
import { getLocalhostPasskeyUrl } from '../../lib/webauthn';
import type { PasskeySummary } from '../types';
import { Badge } from '../ui/badge';
import { GoogleLogo } from '../ui/BrandIcon';
import { Button } from '../ui/button';
import { Card } from '../ui/card';
import { Input } from '../ui/input';
import { Label } from '../ui/label';
import { CopyButton } from '../ui/primitives-extra';
import { Alert } from '../ui/sheet';

export function ProfileView({
  user,
  recoveryCodes,
  googleAuthEnabled = false,
  onUpdateProfile,
  onEnrollPasskey,
  onRevokePasskey,
  onLinkGoogle,
  onUnlinkGoogle,
  onGenerateRecoveryCodes,
  onRevokeOtherSessions,
}: {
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
  recoveryCodes: string[] | null;
  googleAuthEnabled?: boolean;
  onUpdateProfile?: (input: { displayName?: string; email?: string }) => Promise<void>;
  onEnrollPasskey: () => Promise<void>;
  onRevokePasskey?: (passkeyId: string) => Promise<void>;
  onLinkGoogle?: () => Promise<void>;
  onUnlinkGoogle?: () => Promise<void>;
  onGenerateRecoveryCodes: () => Promise<void>;
  onRevokeOtherSessions?: () => Promise<void>;
}) {
  const [displayName, setDisplayName] = useState(user.displayName);
  const [email, setEmail] = useState(user.email);
  const [saving, setSaving] = useState(false);
  const [googleBusy, setGoogleBusy] = useState(false);
  const [msg, setMsg] = useState<string | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const [localhostUrl, setLocalhostUrl] = useState<string | null>(null);

  useEffect(() => {
    setDisplayName(user.displayName);
    setEmail(user.email);
  }, [user.displayName, user.email]);

  useEffect(() => {
    setLocalhostUrl(getLocalhostPasskeyUrl());
  }, []);

  const passkeys = user.passkeys ?? [];
  const recoveryRemaining = recoveryCodes ? recoveryCodes.length : (user.recoveryCodesRemaining ?? 0);

  return (
    <section className="flex flex-col gap-6">
      <div className="flex flex-col gap-1">
        <h1 className="text-2xl font-semibold tracking-tight">Your Profile</h1>
        <p className="text-sm text-muted-foreground">
          Manage your identity, passkeys, recovery codes, and active browser sessions.
        </p>
      </div>

      {/* Identity */}
      <Card className="overflow-hidden">
        <div className="flex items-center gap-2.5 border-b border-border px-5 py-4">
          <User className="size-4 text-muted-foreground" />
          <div>
            <h2 className="text-sm font-semibold">Identity</h2>
            <p className="text-xs text-muted-foreground">
              Used for team access and approval audit receipts.
            </p>
          </div>
        </div>

        <form
          onSubmit={async (e) => {
            e.preventDefault();
            if (!onUpdateProfile) return;
            setSaving(true);
            setMsg(null);
            setErr(null);
            try {
              await onUpdateProfile({
                displayName: displayName.trim() || undefined,
                email: email.trim() || undefined,
              });
              setMsg('Profile updated.');
            } catch (error) {
              setErr(error instanceof Error ? error.message : 'Unable to update profile');
            } finally {
              setSaving(false);
            }
          }}
          className="flex flex-col gap-4 p-5"
        >
          <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
            <div className="flex flex-col gap-1.5">
              <Label htmlFor="prof-name" className="text-xs">Display name</Label>
              <Input
                id="prof-name"
                value={displayName}
                onChange={(e) => setDisplayName(e.target.value)}
                required
              />
            </div>
            <div className="flex flex-col gap-1.5">
              <Label htmlFor="prof-email" className="text-xs">Account handle / email</Label>
              <Input
                id="prof-email"
                type="email"
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                required
              />
            </div>
          </div>

          {err && <Alert variant="destructive" className="py-2 text-xs">{err}</Alert>}
          {msg && <p className="text-xs text-emerald-600 dark:text-emerald-400">{msg}</p>}

          <div className="flex justify-end">
            <Button type="submit" size="sm" disabled={saving}>
              {saving ? 'Saving...' : 'Save profile'}
            </Button>
          </div>
        </form>
      </Card>

      {/* Passkeys */}
      <Card className="overflow-hidden">
        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-border px-5 py-4">
          <div className="flex items-center gap-2.5">
            <KeyRound className="size-4 text-muted-foreground" />
            <div>
              <h2 className="text-sm font-semibold">Passkeys ({passkeys.length})</h2>
              <p className="text-xs text-muted-foreground">
                Phishing-resistant WebAuthn sign-in with Touch ID, Face ID, or a hardware security key.
              </p>
            </div>
          </div>
          <Button size="sm" variant="outline" onClick={onEnrollPasskey} disabled={Boolean(localhostUrl)}>
            <KeyRound className="size-3.5" />
            Add passkey
          </Button>
        </div>

        {localhostUrl && (
          <div className="flex flex-wrap items-center justify-between gap-3 border-b border-border bg-accent/50 px-5 py-3 text-xs">
            <span className="text-muted-foreground">
              Passkeys require <code className="font-mono">localhost</code> instead of <code className="font-mono">127.0.0.1</code>.
            </span>
            <a
              href={localhostUrl}
              className="rounded-md bg-primary px-2.5 py-1 text-[11px] font-medium text-primary-foreground"
            >
              Open on localhost
            </a>
          </div>
        )}

        <div className="divide-y divide-border">
          {passkeys.length === 0 ? (
            <div className="px-5 py-4 text-xs text-muted-foreground">
              {user.hasGoogleAuth
                ? 'No passkey enrolled yet. You sign in with Google, and can optionally add a passkey for Touch ID / Face ID approvals or generate backup recovery codes.'
                : 'No passkey enrolled yet. Add a passkey or generate backup recovery codes so you can sign in anywhere.'}
            </div>
          ) : (
            passkeys.map((pk) => (
              <div key={pk.id} className="flex items-center justify-between gap-3 px-5 py-3">
                <div className="min-w-0">
                  <div className="flex items-center gap-2">
                    <span className="text-sm font-medium">{pk.label}</span>
                    {pk.transports.length > 0 && (
                      <Badge variant="outline" className="text-[10px] font-mono">
                        {pk.transports.join(', ')}
                      </Badge>
                    )}
                  </div>
                  <div className="text-xs text-muted-foreground">
                    Added {new Date(pk.createdAt).toLocaleDateString()}
                  </div>
                </div>
                {onRevokePasskey && (
                  <Button
                    type="button"
                    variant="ghost"
                    size="sm"
                    className="h-7 px-2 text-muted-foreground hover:text-destructive"
                    onClick={async () => {
                      setErr(null);
                      try {
                        await onRevokePasskey(pk.id);
                      } catch (error) {
                        setErr(error instanceof Error ? error.message : 'Unable to remove passkey');
                      }
                    }}
                    title="Remove passkey"
                  >
                    <Trash2 className="size-3.5" />
                  </Button>
                )}
              </div>
            ))
          )}
        </div>
      </Card>

      {/* Google Sign-In */}
      {(googleAuthEnabled || user.hasGoogleAuth) && (
        <Card className="flex flex-wrap items-center justify-between gap-3 px-5 py-4" data-testid="profile-google-card">
          <div className="flex items-center gap-3 min-w-0">
            <span className="flex size-8 shrink-0 items-center justify-center rounded-lg border border-border bg-background">
              <GoogleLogo className="size-4" />
            </span>
            <div className="min-w-0">
              <div className="flex flex-wrap items-center gap-2">
                <h2 className="text-sm font-semibold">Google Sign-In</h2>
                <Badge variant={user.hasGoogleAuth ? 'secondary' : 'outline'} className="text-[10px]">
                  {user.hasGoogleAuth ? 'Connected' : 'Not linked'}
                </Badge>
              </div>
              <p className="truncate text-xs text-muted-foreground">
                {user.hasGoogleAuth
                  ? `Sign in with ${user.googleEmail ?? user.email}.`
                  : 'Link a Google account to sign in across devices.'}
              </p>
            </div>
          </div>

          {user.hasGoogleAuth
            ? onUnlinkGoogle && (
                <Button
                  type="button"
                  size="sm"
                  variant="outline"
                  disabled={googleBusy || (passkeys.length === 0 && recoveryRemaining === 0)}
                  title={
                    passkeys.length === 0 && recoveryRemaining === 0
                      ? 'Add a passkey or recovery codes before disconnecting Google Sign-In.'
                      : 'Disconnect Google Sign-In'
                  }
                  onClick={async () => {
                    setErr(null);
                    setMsg(null);
                    setGoogleBusy(true);
                    try {
                      await onUnlinkGoogle();
                      setMsg('Disconnected Google Sign-In.');
                    } catch (error) {
                      setErr(error instanceof Error ? error.message : 'Unable to disconnect Google Sign-In');
                    } finally {
                      setGoogleBusy(false);
                    }
                  }}
                >
                  {googleBusy ? <Loader2 className="size-3.5 animate-spin" /> : null}
                  Disconnect
                </Button>
              )
            : onLinkGoogle && (
                <Button
                  type="button"
                  size="sm"
                  variant="outline"
                  disabled={googleBusy}
                  onClick={async () => {
                    setErr(null);
                    setMsg(null);
                    setGoogleBusy(true);
                    try {
                      await onLinkGoogle();
                      setMsg('Linked Google Sign-In.');
                    } catch (error) {
                      setErr(error instanceof Error ? error.message : 'Unable to link Google account');
                    } finally {
                      setGoogleBusy(false);
                    }
                  }}
                >
                  {googleBusy ? <Loader2 className="size-3.5 animate-spin" /> : <GoogleLogo className="size-3.5" />}
                  Link Google account
                </Button>
              )}
        </Card>
      )}

      {/* Recovery Codes */}
      <Card className="overflow-hidden">
        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-border px-5 py-4">
          <div className="flex items-center gap-2.5">
            <ShieldCheck className="size-4 text-muted-foreground" />
            <div>
              <div className="flex items-center gap-2">
                <h2 className="text-sm font-semibold">Backup recovery keys</h2>
                <Badge variant={recoveryRemaining > 0 ? 'secondary' : 'outline'} className="text-[10px]">
                  {recoveryRemaining} unused
                </Badge>
              </div>
              <p className="text-xs text-muted-foreground">
                Single-use offline codes if you lose your Passkey device. Rotating replaces any previous unused codes.
              </p>
            </div>
          </div>
          <Button size="sm" variant="outline" onClick={onGenerateRecoveryCodes}>
            {recoveryRemaining > 0 ? 'Rotate codes' : 'Generate codes'}
          </Button>
        </div>

        {recoveryCodes && (
          <div className="flex flex-col gap-2.5 bg-muted/30 p-5">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className="text-xs font-medium">Save these offline (shown once)</span>
              <CopyButton value={recoveryCodes.join('\n')} label="Copy all" />
            </div>
            <div className="grid grid-cols-2 gap-2 font-mono text-xs sm:grid-cols-4">
              {recoveryCodes.map((c) => (
                <div key={c} className="rounded border border-border bg-background px-2 py-1.5 text-center">
                  {c}
                </div>
              ))}
            </div>
          </div>
        )}
      </Card>

      {/* Active Sessions */}
      {onRevokeOtherSessions && (
        <Card className="flex flex-wrap items-center justify-between gap-3 px-5 py-4">
          <div>
            <div className="text-sm font-semibold">Other browser sessions</div>
            <div className="text-xs text-muted-foreground">
              Immediately sign out all other browsers and devices except this session.
            </div>
          </div>
          <Button
            type="button"
            variant="outline"
            size="sm"
            onClick={async () => {
              await onRevokeOtherSessions();
              setMsg('Signed out all other sessions.');
            }}
          >
            <LogOut className="size-3.5" />
            Sign out other sessions
          </Button>
        </Card>
      )}
    </section>
  );
}
