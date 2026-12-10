'use client';

import React, { useMemo, useState } from 'react';
import {
  CheckCircle2,
  KeyRound,
  Link2,
  Search,
  ShieldCheck,
  Trash2,
  UserPlus,
  Users,
  XCircle,
} from 'lucide-react';
import type { Workspace, WorkspaceInvite, WorkspaceMember } from '../types';
import { Button } from '../ui/button';
import { Card } from '../ui/card';
import { Dialog, DialogDescription, DialogHeader, DialogTitle } from '../ui/dialog';
import { Input } from '../ui/input';
import { Label } from '../ui/label';
import { CopyButton, Empty } from '../ui/primitives-extra';
import {
  CountPill,
  FilterChip,
  FilterDropdown,
  HeaderActionMenu,
  LastSeenIndicator,
  ResourceSearchInput,
  RowTag,
} from '../ui/resource-list';
import { RowMenu } from '../ui/row-menu';
import { Select } from '../ui/select';
import { Alert } from '../ui/sheet';

function roleLabel(role: string): string {
  if (role === 'owner') return 'Owner';
  if (role === 'approver') return 'Can approve';
  return 'Viewer';
}

function inviteStatus(inv: WorkspaceInvite): {
  label: string;
  state: 'connected' | 'muted' | 'danger';
  isPending: boolean;
} {
  if (inv.revoked_at) return { label: 'Revoked', state: 'danger', isPending: false };
  if (inv.consumed_at) return { label: 'Accepted', state: 'muted', isPending: false };
  if (new Date(inv.expires_at).getTime() <= Date.now()) return { label: 'Expired', state: 'muted', isPending: false };
  return { label: 'Active link', state: 'connected', isPending: true };
}

export function PeopleView({
  activeWorkspace,
  currentUserId,
  members = [],
  invites = [],
  onCreateInvite,
  onRevokeInvite,
  onAddExistingMember,
  onRemoveMember,
}: {
  activeWorkspace: Workspace | undefined;
  currentUserId?: string;
  members?: WorkspaceMember[];
  invites?: WorkspaceInvite[];
  onCreateInvite?: (input: {
    email: string;
    label?: string;
    role: 'owner' | 'approver' | 'member';
    requireEmailMatch: boolean;
    requireVerificationCode: boolean;
    expiresInHours?: number;
  }) => Promise<{
    inviteUrl: string;
    verificationCode: string | null;
  }>;
  onRevokeInvite?: (inviteId: string) => Promise<void>;
  onAddExistingMember?: (input: {
    email: string;
    role: 'owner' | 'approver' | 'member';
  }) => Promise<void>;
  onRemoveMember?: (userId: string) => Promise<void>;
}) {
  const [inviteDialogOpen, setInviteDialogOpen] = useState(false);
  const [inviteLabel, setInviteLabel] = useState('');
  const [inviteEmail, setInviteEmail] = useState('');
  const [inviteRole, setInviteRole] = useState<'owner' | 'approver' | 'member'>('approver');
  const [requireCode, setRequireCode] = useState(true);
  const [expiresHours, setExpiresHours] = useState(72);
  const [creatingInvite, setCreatingInvite] = useState(false);
  const [inviteError, setInviteError] = useState<string | null>(null);
  const [createdInvite, setCreatedInvite] = useState<{
    inviteUrl: string;
    verificationCode: string | null;
    label?: string;
    role: string;
  } | null>(null);

  const [directDialogOpen, setDirectDialogOpen] = useState(false);
  const [directEmail, setDirectEmail] = useState('');
  const [directRole, setDirectRole] = useState<'owner' | 'approver' | 'member'>('approver');
  const [addingDirect, setAddingDirect] = useState(false);
  const [directError, setDirectError] = useState<string | null>(null);

  const [searchQuery, setSearchQuery] = useState('');
  const [roleFilter, setRoleFilter] = useState<'all' | 'owner' | 'approver' | 'member'>('all');

  const isOwner =
    activeWorkspace?.role === 'owner' || members.find((m) => m.user_id === currentUserId)?.role === 'owner';

  const normalizedSearch = searchQuery.trim().toLowerCase();
  const activeFilterCount = roleFilter !== 'all' ? 1 : 0;
  const hasAnyFilter = normalizedSearch.length > 0 || activeFilterCount > 0;

  const filteredMembers = useMemo(() => {
    return members.filter((m) => {
      if (normalizedSearch) {
        const hay = `${m.display_name ?? ''} ${m.email} ${roleLabel(m.role)}`.toLowerCase();
        if (!hay.includes(normalizedSearch)) return false;
      }
      if (roleFilter !== 'all' && m.role !== roleFilter) return false;
      return true;
    });
  }, [members, normalizedSearch, roleFilter]);

  return (
    <section className="flex flex-col gap-5">
      {/* Header */}
      <div className="flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between">
        <div className="min-w-0 flex-1">
          <h1 className="text-2xl font-semibold tracking-tight text-foreground">People</h1>
          <p className="mt-1 text-sm text-muted-foreground">
            Invite teammates and manage who has access to Glassgate.
          </p>
        </div>

        {isOwner && (onCreateInvite || onAddExistingMember) && (
          <HeaderActionMenu
            label="Add person"
            items={[
              ...(onCreateInvite
                ? [
                    {
                      label: 'Create invite link',
                      description: 'Single-use cryptographic link tied to their email',
                      icon: <Link2 />,
                      onSelect: () => {
                        setInviteError(null);
                        setInviteDialogOpen(true);
                      },
                    },
                  ]
                : []),
              ...(onAddExistingMember
                ? [
                    {
                      label: 'Add existing account',
                      description: 'Grant access by account email',
                      icon: <UserPlus />,
                      onSelect: () => {
                        setDirectError(null);
                        setDirectDialogOpen(true);
                      },
                    },
                  ]
                : []),
            ]}
          />
        )}
      </div>

      {/* Generated Invite Link Banner (shown once) */}
      {createdInvite && (
        <Card className="border-primary/40 bg-primary/5 p-4 sm:p-5 flex flex-col gap-3.5">
          <div className="flex items-start justify-between gap-3">
            <div className="flex items-start gap-2 min-w-0">
              <CheckCircle2 className="mt-0.5 size-4 text-primary shrink-0" />
              <div className="min-w-0">
                <div className="text-sm font-semibold">
                  One-time invite link ready{createdInvite.label ? ` for ${createdInvite.label}` : ''}
                </div>
                <p className="text-xs text-muted-foreground">
                  Share the link and verification code over separate channels.
                </p>
              </div>
            </div>
            <Button variant="ghost" size="sm" className="h-7 shrink-0 text-xs" onClick={() => setCreatedInvite(null)}>
              Done
            </Button>
          </div>

          <div className="flex flex-col gap-2 rounded-lg border border-border bg-background p-3">
            <div className="flex items-center justify-between gap-2">
              <span className="text-[11px] font-medium text-muted-foreground">Invite link (single-use)</span>
              <CopyButton value={createdInvite.inviteUrl} label="Copy link" />
            </div>
            <code className="break-all font-mono text-xs text-foreground">{createdInvite.inviteUrl}</code>
          </div>

          {createdInvite.verificationCode && (
            <div className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-border bg-background px-3.5 py-2.5">
              <div className="flex items-center gap-2.5 min-w-0">
                <KeyRound className="size-4 text-primary shrink-0" />
                <div className="min-w-0">
                  <div className="text-xs font-medium">Verification code (shown once)</div>
                  <div className="text-[11px] text-muted-foreground">
                    Required when registering their Passkey.
                  </div>
                </div>
              </div>
              <div className="flex items-center gap-2">
                <code className="rounded-md border border-border bg-muted px-2.5 py-1 font-mono text-sm font-bold tracking-widest">
                  {createdInvite.verificationCode}
                </code>
                <CopyButton value={createdInvite.verificationCode} label="Copy code" />
              </div>
            </div>
          )}
        </Card>
      )}

      {/* Search, Filters & Count Pill */}
      <div className="flex flex-col gap-3">
        <div className="flex flex-wrap items-center gap-2">
          <ResourceSearchInput
            value={searchQuery}
            onChange={setSearchQuery}
            placeholder="Search people by name, email, or role..."
            ariaLabel="Search people"
          />

          <FilterDropdown activeCount={activeFilterCount} onReset={() => setRoleFilter('all')}>
            <div className="flex flex-col gap-1.5">
              <span className="text-[11px] font-medium uppercase tracking-wider text-muted-foreground">Role</span>
              <div className="flex flex-wrap gap-1.5">
                {(
                  [
                    ['all', 'All'],
                    ['owner', 'Owner'],
                    ['approver', 'Can approve'],
                    ['member', 'Viewer'],
                  ] as const
                ).map(([val, label]) => (
                  <button
                    key={val}
                    type="button"
                    onClick={() => setRoleFilter(val)}
                    className={`rounded-md border px-2.5 py-1 text-xs font-medium transition-colors cursor-pointer ${
                      roleFilter === val
                        ? 'border-primary bg-primary/10 text-primary'
                        : 'border-border bg-background text-muted-foreground hover:text-foreground'
                    }`}
                  >
                    {label}
                  </button>
                ))}
              </div>
            </div>
          </FilterDropdown>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <CountPill
            filtered={filteredMembers.length}
            total={members.length}
            singular="member"
            plural="members"
            isFiltered={hasAnyFilter}
          />
          {roleFilter !== 'all' && (
            <FilterChip label={`Role: ${roleLabel(roleFilter)}`} onRemove={() => setRoleFilter('all')} />
          )}
          {hasAnyFilter && (
            <button
              type="button"
              onClick={() => {
                setSearchQuery('');
                setRoleFilter('all');
              }}
              className="text-xs font-medium text-muted-foreground hover:text-foreground cursor-pointer"
            >
              Clear all
            </button>
          )}
        </div>
      </div>

      {/* Members Table */}
      {members.length === 0 ? (
        <Empty
          icon={<Users className="size-5" />}
          title="Only you right now"
          description="Create a single-use invite link to bring teammates into Glassgate."
        />
      ) : filteredMembers.length === 0 ? (
        <Empty
          icon={<Search className="size-5" />}
          title="No matching people"
          description="Try adjusting your search or role filter."
          action={
            <Button
              size="sm"
              variant="outline"
              onClick={() => {
                setSearchQuery('');
                setRoleFilter('all');
              }}
            >
              Clear filters
            </Button>
          }
        />
      ) : (
        <div className="w-full">
          <div className="hidden md:grid md:grid-cols-[minmax(200px,1.8fr)_140px_40px] items-center gap-4 border-b border-border py-2.5 text-[11px] font-medium uppercase tracking-wider text-muted-foreground">
            <div>Person</div>
            <div>Role</div>
            <div className="text-right">
              <span className="sr-only">Actions</span>
            </div>
          </div>

          <div className="divide-y divide-border/70 border-t border-border md:border-t-0">
            {filteredMembers.map((m) => {
              const initial = (m.display_name || m.email || 'U').trim().charAt(0).toUpperCase();
              const canRemove = Boolean(
                isOwner && onRemoveMember && members.length > 1 && m.user_id !== currentUserId,
              );
              return (
                <div
                  key={m.user_id}
                  className="relative grid grid-cols-1 gap-2 py-3.5 transition-colors hover:bg-muted/35 md:grid-cols-[minmax(200px,1.8fr)_140px_40px] md:items-center md:gap-4"
                >
                  <div className="flex items-center gap-3 min-w-0 pr-10 md:pr-0">
                    <div className="flex size-8 shrink-0 items-center justify-center rounded-full border border-border/70 bg-muted text-xs font-semibold text-foreground">
                      {initial}
                    </div>
                    <div className="min-w-0 flex-1">
                      <div className="flex flex-wrap items-center gap-1.5">
                        <span className="text-sm font-semibold text-foreground truncate">
                          {m.display_name || m.email}
                        </span>
                        {m.user_id === currentUserId && <RowTag tone="neutral">You</RowTag>}
                      </div>
                      <div className="text-xs text-muted-foreground truncate">{m.email}</div>
                    </div>
                  </div>

                  <div className="pl-11 md:pl-0">
                    <RowTag tone={m.role === 'owner' ? 'accent' : 'neutral'}>{roleLabel(m.role)}</RowTag>
                  </div>

                  <div className="absolute right-0 top-3.5 md:static md:flex md:justify-end">
                    {canRemove && (
                      <RowMenu
                        ariaLabel={`Actions for ${m.display_name || m.email}`}
                        className="border-transparent bg-transparent hover:border-border hover:bg-muted"
                        items={[
                          {
                            label: 'Remove person',
                            icon: <Trash2 />,
                            destructive: true,
                            onSelect: () => void onRemoveMember?.(m.user_id),
                          },
                        ]}
                      />
                    )}
                  </div>
                </div>
              );
            })}
          </div>
        </div>
      )}

      {/* Invite Links Table */}
      {invites.length > 0 && (
        <div className="flex flex-col gap-2 pt-2">
          <div className="text-[11px] font-medium uppercase tracking-wider text-muted-foreground">
            Invite links ({invites.length})
          </div>

          <div className="divide-y divide-border/70 border-t border-b border-border/70">
            {invites.map((inv) => {
              const st = inviteStatus(inv);
              return (
                <div
                  key={inv.id}
                  className="relative grid grid-cols-1 gap-2 py-3 transition-colors hover:bg-muted/35 md:grid-cols-[minmax(180px,1.6fr)_110px_120px_110px_40px] md:items-center md:gap-4"
                >
                  <div className="min-w-0 pr-10 md:pr-0">
                    <div className="text-sm font-medium text-foreground truncate">
                      {inv.label || inv.invited_email || 'Single-use invite link'}
                    </div>
                    <div className="mt-1 flex flex-wrap items-center gap-1.5">
                      {inv.has_verification_code && (
                        <RowTag tone="neutral">
                          <ShieldCheck className="size-3 text-emerald-600 dark:text-emerald-400" />
                          2FA code
                        </RowTag>
                      )}
                      {inv.require_email_match && inv.invited_email && (
                        <RowTag tone="neutral">Email: {inv.invited_email}</RowTag>
                      )}
                    </div>
                  </div>

                  <div>
                    <RowTag tone="neutral">{roleLabel(inv.role)}</RowTag>
                  </div>

                  <div>
                    <LastSeenIndicator state={st.state} label={st.label} />
                  </div>

                  <div className="text-xs text-muted-foreground tabular-nums">
                    Expires {new Date(inv.expires_at).toLocaleDateString()}
                  </div>

                  <div className="absolute right-0 top-3 md:static md:flex md:justify-end">
                    {st.isPending && isOwner && onRevokeInvite && (
                      <RowMenu
                        ariaLabel="Invite link actions"
                        className="border-transparent bg-transparent hover:border-border hover:bg-muted"
                        items={[
                          {
                            label: 'Revoke link',
                            icon: <XCircle />,
                            destructive: true,
                            onSelect: () => void onRevokeInvite(inv.id),
                          },
                        ]}
                      />
                    )}
                  </div>
                </div>
              );
            })}
          </div>
        </div>
      )}

      {/* Create Invite Link Dialog */}
      <Dialog open={inviteDialogOpen} onOpenChange={setInviteDialogOpen} className="max-w-lg">
        {onCreateInvite && (
          <form
            onSubmit={async (e) => {
              e.preventDefault();
              const cleanEmail = inviteEmail.trim().toLowerCase();
              if (!cleanEmail || !cleanEmail.includes('@')) {
                setInviteError('Please enter a valid email address.');
                return;
              }
              if (members.some((m) => m.email.trim().toLowerCase() === cleanEmail)) {
                setInviteError('A person with this email already exists.');
                return;
              }
              if (
                invites.some(
                  (inv) =>
                    inviteStatus(inv).isPending &&
                    inv.invited_email?.trim().toLowerCase() === cleanEmail,
                )
              ) {
                setInviteError('An active invite already exists for this email.');
                return;
              }
              setCreatingInvite(true);
              setInviteError(null);
              try {
                const res = await onCreateInvite({
                  label: inviteLabel.trim() || undefined,
                  email: cleanEmail,
                  role: inviteRole,
                  requireEmailMatch: true,
                  requireVerificationCode: requireCode,
                  expiresInHours: expiresHours,
                });
                setCreatedInvite({
                  inviteUrl: res.inviteUrl,
                  verificationCode: res.verificationCode,
                  label: inviteLabel.trim() || cleanEmail,
                  role: inviteRole,
                });
                setInviteLabel('');
                setInviteEmail('');
                setInviteDialogOpen(false);
              } catch (err) {
                setInviteError(err instanceof Error ? err.message : 'Unable to create invite link');
              } finally {
                setCreatingInvite(false);
              }
            }}
            className="flex flex-col gap-4"
          >
            <DialogHeader>
              <DialogTitle>Create invite link</DialogTitle>
              <DialogDescription>
                Generate a single-use cryptographic link for a teammate (share the link directly; no automated email is sent).
              </DialogDescription>
            </DialogHeader>

            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
              <div className="flex flex-col gap-1.5 sm:col-span-2">
                <Label htmlFor="inv-email" className="text-xs">Email</Label>
                <Input
                  id="inv-email"
                  type="email"
                  value={inviteEmail}
                  onChange={(e) => setInviteEmail(e.target.value)}
                  placeholder="alex@company.com"
                  required
                />
              </div>

              <div className="flex flex-col gap-1.5 sm:col-span-2">
                <Label htmlFor="inv-label" className="text-xs">Name / label (optional)</Label>
                <Input
                  id="inv-label"
                  value={inviteLabel}
                  onChange={(e) => setInviteLabel(e.target.value)}
                  placeholder="e.g. Alex"
                />
              </div>

              <div className="flex flex-col gap-1.5">
                <Label htmlFor="inv-role" className="text-xs">Role</Label>
                <Select
                  id="inv-role"
                  value={inviteRole}
                  onChange={(e) => setInviteRole(e.target.value as typeof inviteRole)}
                >
                  <option value="approver">Can approve</option>
                  <option value="member">Viewer (read-only)</option>
                  <option value="owner">Owner (full control)</option>
                </Select>
              </div>

              <div className="flex flex-col gap-1.5">
                <Label htmlFor="inv-expires" className="text-xs">Expires after</Label>
                <Select
                  id="inv-expires"
                  value={String(expiresHours)}
                  onChange={(e) => setExpiresHours(Number(e.target.value))}
                >
                  <option value="24">24 hours</option>
                  <option value="72">3 days</option>
                  <option value="168">7 days</option>
                </Select>
              </div>
            </div>

            <div className="flex flex-col gap-3 rounded-xl border border-border bg-muted/25 p-3.5">
              <label className="flex items-start gap-2.5 cursor-pointer text-xs">
                <input
                  type="checkbox"
                  checked={requireCode}
                  onChange={(e) => setRequireCode(e.target.checked)}
                  className="mt-0.5 size-4 accent-primary"
                />
                <span>
                  <span className="font-medium block">Require 6-character verification code</span>
                  <span className="text-muted-foreground">
                    Adds an out-of-band 2nd factor so a leaked URL alone cannot be claimed.
                  </span>
                </span>
              </label>
            </div>

            {inviteError && <Alert variant="destructive" className="py-2 text-xs">{inviteError}</Alert>}

            <div className="flex justify-end gap-2">
              <Button type="button" variant="outline" size="sm" onClick={() => setInviteDialogOpen(false)}>
                Cancel
              </Button>
              <Button type="submit" size="sm" disabled={creatingInvite}>
                {creatingInvite ? 'Generating…' : 'Generate invite link'}
              </Button>
            </div>
          </form>
        )}
      </Dialog>

      {/* Add Existing Account Dialog */}
      <Dialog open={directDialogOpen} onOpenChange={setDirectDialogOpen} className="max-w-md">
        {onAddExistingMember && (
          <form
            onSubmit={async (e) => {
              e.preventDefault();
              const cleanEmail = directEmail.trim().toLowerCase();
              if (!cleanEmail || !cleanEmail.includes('@')) {
                setDirectError('Please enter a valid email address.');
                return;
              }
              if (members.some((m) => m.email.trim().toLowerCase() === cleanEmail)) {
                setDirectError('A person with this email already exists.');
                return;
              }
              setAddingDirect(true);
              setDirectError(null);
              try {
                await onAddExistingMember({ email: cleanEmail, role: directRole });
                setDirectEmail('');
                setDirectDialogOpen(false);
              } catch (err) {
                setDirectError(err instanceof Error ? err.message : 'Unable to add member');
              } finally {
                setAddingDirect(false);
              }
            }}
            className="flex flex-col gap-4"
          >
            <DialogHeader>
              <DialogTitle>Add existing account</DialogTitle>
              <DialogDescription>
                Grant an existing Glassgate user access to this instance.
              </DialogDescription>
            </DialogHeader>

            <div className="flex flex-col gap-3">
              <div className="flex flex-col gap-1.5">
                <Label htmlFor="direct-member-email" className="text-xs">Account email</Label>
                <Input
                  id="direct-member-email"
                  type="email"
                  value={directEmail}
                  onChange={(e) => setDirectEmail(e.target.value)}
                  placeholder="teammate@example.com"
                  required
                />
              </div>
              <div className="flex flex-col gap-1.5">
                <Label htmlFor="direct-member-role" className="text-xs">Role</Label>
                <Select
                  id="direct-member-role"
                  value={directRole}
                  onChange={(e) => setDirectRole(e.target.value as typeof directRole)}
                >
                  <option value="approver">Can approve</option>
                  <option value="member">Viewer (read-only)</option>
                  <option value="owner">Owner (full control)</option>
                </Select>
              </div>
            </div>

            {directError && <Alert variant="destructive" className="py-2 text-xs">{directError}</Alert>}

            <div className="flex justify-end gap-2">
              <Button type="button" variant="outline" size="sm" onClick={() => setDirectDialogOpen(false)}>
                Cancel
              </Button>
              <Button type="submit" size="sm" disabled={addingDirect}>
                {addingDirect ? 'Adding…' : 'Add person'}
              </Button>
            </div>
          </form>
        )}
      </Dialog>
    </section>
  );
}
