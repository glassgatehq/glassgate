'use client';

import React, { useEffect, useMemo, useState } from 'react';
import {
  BellRing,
  CheckCircle2,
  Copy,
  Download,
  ExternalLink,
  Laptop,
  Pencil,
  Plus,
  QrCode as QrIcon,
  Search,
  Settings,
  ShieldCheck,
  Smartphone,
  Unplug,
  X,
} from 'lucide-react';
import type { DeviceItem, InstancePushSettings, UserDeviceItem } from '../types';
import { Button } from '../ui/button';
import { ConfirmDialog } from '../ui/confirm-dialog';
import { MonoRef } from '../ui/data-list';
import { Dialog, DialogDescription, DialogHeader, DialogTitle } from '../ui/dialog';
import { Input } from '../ui/input';
import { Label } from '../ui/label';
import { CopyButton, Empty, TabsList, TabsTrigger } from '../ui/primitives-extra';
import { QrCode } from '../ui/qr-code';
import {
  CountPill,
  FilterChip,
  FilterDropdown,
  HeaderActionMenu,
  LastSeenIndicator,
  ResourceSearchInput,
  RowTag,
  formatLastSeenShort,
  isRecentlySeen,
} from '../ui/resource-list';
import { RowMenu, type RowMenuItem } from '../ui/row-menu';

function formatCountdown(expiresAt: string): string {
  const sec = Math.max(0, Math.floor((new Date(expiresAt).getTime() - Date.now()) / 1000));
  if (sec === 0) return 'Expired';
  const m = Math.floor(sec / 60);
  const s = sec % 60;
  return `${m}:${String(s).padStart(2, '0')}`;
}

function platformLabel(platform: string): string {
  if (platform === 'ios') return 'iPhone';
  if (platform === 'macos') return 'Mac';
  return platform;
}

function platformOsLabel(platform: string): string {
  if (platform === 'ios') return 'iOS';
  if (platform === 'macos') return 'macOS';
  return platform;
}

function shortFingerprint(fp: string | null | undefined): string {
  if (!fp) return '';
  if (fp.length <= 22) return fp;
  return `${fp.slice(0, 14)}…${fp.slice(-6)}`;
}

function PlatformIcon({ platform, className = 'size-4' }: { platform: string; className?: string }) {
  if (platform === 'ios') return <Smartphone className={className} />;
  return <Laptop className={className} />;
}

export function DevicesView({
  userDevices = [],
  devices,
  pairingOutput,
  hostedMode = false,
  pushSettings,
  onEnrollPushRelay,
  onTestNotification,
  onOpenPushSettings,
  onCreatePairing,
  onClearPairing,
  onRevokeDevice,
  onRevokeUserDevice,
  onUpdateUserDevice,
  onOpenDownloadApps,
}: {
  workspaceId?: string;
  userDevices?: UserDeviceItem[];
  devices: DeviceItem[];
  hostedMode?: boolean;
  pushSettings?: InstancePushSettings | null;
  onEnrollPushRelay?: (input?: { preset?: 'official' | 'custom'; relayUrl?: string }) => Promise<InstancePushSettings>;
  onTestNotification?: () => Promise<{ ok: boolean }>;
  onOpenPushSettings?: () => void;
  pairingOutput: {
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
  } | null;
  onCreatePairing: (input: {
    deviceName: string;
    platform: 'ios' | 'macos';
    assignMode?: 'all_spaces' | 'selected';
  }) => Promise<void>;
  onClearPairing: () => void;
  onRevokeDevice: (id: string) => Promise<void>;
  onRevokeUserDevice?: (userDeviceId: string) => Promise<void>;
  onUpdateUserDevice?: (userDeviceId: string, input: { name?: string }) => Promise<void>;
  onOpenDownloadApps?: () => void;
}) {
  const [pairDialogOpen, setPairDialogOpen] = useState(false);
  const [pairName, setPairName] = useState('');
  const [pairPlatform, setPairPlatform] = useState<'ios' | 'macos'>('ios');
  const [creatingPair, setCreatingPair] = useState(false);
  const [countdown, setCountdown] = useState('');
  const [showManualPair, setShowManualPair] = useState(false);
  const [enablingPush, setEnablingPush] = useState(false);
  const [pushEnableSuccess, setPushEnableSuccess] = useState(false);
  const [pushEnableError, setPushEnableError] = useState<string | null>(null);
  const [sendingTestPush, setSendingTestPush] = useState(false);
  const [testPushSent, setTestPushSent] = useState(false);
  const [pushBannerDismissed, setPushBannerDismissed] = useState(false);

  const [confirmRevokeDevice, setConfirmRevokeDevice] = useState<DeviceItem | null>(null);
  const [confirmRevokeUserDevice, setConfirmRevokeUserDevice] = useState<UserDeviceItem | null>(null);
  const [renameDevice, setRenameDevice] = useState<UserDeviceItem | null>(null);
  const [renameValue, setRenameValue] = useState('');
  const [savingRename, setSavingRename] = useState(false);

  const [searchQuery, setSearchQuery] = useState('');
  const [statusFilter, setStatusFilter] = useState<'all' | 'active' | 'revoked'>('all');
  const [platformFilter, setPlatformFilter] = useState<'all' | 'ios' | 'macos'>('all');
  const [pushFilter, setPushFilter] = useState<'all' | 'push' | 'no_push'>('all');

  const [isIosBrowser, setIsIosBrowser] = useState(false);

  useEffect(() => {
    if (typeof navigator !== 'undefined') {
      setIsIosBrowser(/iPhone|iPad|iPod/i.test(navigator.userAgent));
    }
  }, []);

  useEffect(() => {
    if (!pairingOutput || pairingOutput.pairedAs) return;
    setCountdown(formatCountdown(pairingOutput.expiresAt));
    const t = setInterval(() => setCountdown(formatCountdown(pairingOutput.expiresAt)), 1000);
    return () => clearInterval(t);
  }, [pairingOutput]);

  function openPairModal(platform: 'ios' | 'macos') {
    onClearPairing();
    setPairPlatform(platform);
    setPairName('');
    setShowManualPair(false);
    setPairDialogOpen(true);
  }

  function closePairModal() {
    setPairDialogOpen(false);
    setShowManualPair(false);
    setPushEnableSuccess(false);
    setPushEnableError(null);
    setTestPushSent(false);
    onClearPairing();
  }

  async function handleEnableOfficialPush() {
    if (!onEnrollPushRelay) return;
    setEnablingPush(true);
    setPushEnableError(null);
    try {
      await onEnrollPushRelay({ preset: 'official' });
      setPushEnableSuccess(true);
      setPushBannerDismissed(false);
    } catch (err) {
      setPushEnableError(err instanceof Error ? err.message : 'Could not connect to push relay.');
    } finally {
      setEnablingPush(false);
    }
  }

  async function handleSendTestPush() {
    if (!onTestNotification) return;
    setSendingTestPush(true);
    setPushEnableError(null);
    try {
      await onTestNotification();
      setTestPushSent(true);
    } catch (err) {
      setPushEnableError(err instanceof Error ? err.message : 'Could not send test push.');
    } finally {
      setSendingTestPush(false);
    }
  }

  const hasActiveIphone = useMemo(() => {
    const activeIosUserDevice = userDevices.some((ud) => ud.status === 'active' && ud.platform === 'ios');
    const activeIosLegacy = devices.some((d) => d.status === 'active' && d.platform === 'ios');
    return activeIosUserDevice || activeIosLegacy;
  }, [userDevices, devices]);

  const showSelfHostedPushBanner = Boolean(
    !hostedMode &&
      !pushBannerDismissed &&
      hasActiveIphone &&
      pushSettings &&
      !pushSettings.pushConfigured &&
      pushSettings.canConfigure,
  );

  const pairDeepLink = pairingOutput
    ? pairingOutput.pairingUri ??
      `glassgate://pair?url=${encodeURIComponent(pairingOutput.instanceUrl)}&ws=${encodeURIComponent(pairingOutput.workspaceId)}&token=${encodeURIComponent(pairingOutput.pairingToken)}${
        pairingOutput.tlsSpkiPins && pairingOutput.tlsSpkiPins.length > 0
          ? `&pins=${encodeURIComponent(pairingOutput.tlsSpkiPins.join(','))}`
          : ''
      }`
    : null;

  const defaultNameFor = (p: 'ios' | 'macos') => (p === 'ios' ? 'iPhone' : 'Mac');

  const submitLabel = pairPlatform === 'ios' ? 'Show QR Code' : 'Link this Mac';

  const normalizedSearch = searchQuery.trim().toLowerCase();
  const activeFilterCount =
    (statusFilter !== 'all' ? 1 : 0) +
    (platformFilter !== 'all' ? 1 : 0) +
    (pushFilter !== 'all' ? 1 : 0);
  const hasAnyFilter = normalizedSearch.length > 0 || activeFilterCount > 0;

  function resetFilters() {
    setStatusFilter('all');
    setPlatformFilter('all');
    setPushFilter('all');
  }

  function clearAllFilters() {
    setSearchQuery('');
    resetFilters();
  }

  const filteredUserDevices = useMemo(() => {
    const list = userDevices.filter((ud) => {
      if (normalizedSearch) {
        const haystack =
          `${ud.name} ${ud.platform} ${platformLabel(ud.platform)} ${platformOsLabel(ud.platform)} ${ud.fingerprint}`.toLowerCase();
        if (!haystack.includes(normalizedSearch)) return false;
      }
      if (statusFilter === 'active' && ud.status !== 'active') return false;
      if (statusFilter === 'revoked' && ud.status === 'active') return false;
      if (platformFilter !== 'all' && ud.platform !== platformFilter) return false;
      if (pushFilter === 'push' && !ud.has_push) return false;
      if (pushFilter === 'no_push' && ud.has_push) return false;
      return true;
    });

    return [...list].sort((a, b) => {
      const rankA = a.status === 'active' ? 0 : 1;
      const rankB = b.status === 'active' ? 0 : 1;
      if (rankA !== rankB) return rankA - rankB;
      const tA = new Date(a.last_seen_at ?? a.created_at).getTime() || 0;
      const tB = new Date(b.last_seen_at ?? b.created_at).getTime() || 0;
      return tB - tA;
    });
  }, [userDevices, normalizedSearch, statusFilter, platformFilter, pushFilter]);

  const filteredLegacyDevices = useMemo(() => {
    const list = devices.filter((d) => {
      if (normalizedSearch) {
        const haystack =
          `${d.name} ${d.platform} ${platformLabel(d.platform)} ${platformOsLabel(d.platform)} ${d.fingerprint ?? ''} ${d.purpose ?? ''}`.toLowerCase();
        if (!haystack.includes(normalizedSearch)) return false;
      }
      if (statusFilter === 'active' && d.status !== 'active') return false;
      if (statusFilter === 'revoked' && d.status === 'active') return false;
      if (platformFilter !== 'all' && d.platform !== platformFilter) return false;
      if (pushFilter === 'push' && !d.has_push) return false;
      if (pushFilter === 'no_push' && d.has_push) return false;
      return true;
    });

    return [...list].sort((a, b) => {
      const rankA = a.status === 'active' ? 0 : 1;
      const rankB = b.status === 'active' ? 0 : 1;
      if (rankA !== rankB) return rankA - rankB;
      const tA = a.last_seen_at ? new Date(a.last_seen_at).getTime() : 0;
      const tB = b.last_seen_at ? new Date(b.last_seen_at).getTime() : 0;
      return tB - tA;
    });
  }, [devices, normalizedSearch, statusFilter, platformFilter, pushFilter]);

  const useAccountDevices = userDevices.length > 0 || devices.length === 0;
  const totalCount = useAccountDevices ? userDevices.length : devices.length;
  const filteredCount = useAccountDevices ? filteredUserDevices.length : filteredLegacyDevices.length;

  async function copyText(val: string) {
    try {
      await navigator.clipboard.writeText(val);
    } catch {
      // ignore
    }
  }

  return (
    <section className="flex flex-col gap-5">
      {/* Header — Tailscale Machines simplicity */}
      <div className="flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between">
        <div className="min-w-0 flex-1">
          <h1 className="text-2xl font-semibold tracking-tight text-foreground">Devices</h1>
          <p className="mt-1 text-sm text-muted-foreground">
            Pair and manage the iPhone and Mac devices you use to approve AI actions.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          {onOpenDownloadApps && (
            <Button
              type="button"
              variant="outline"
              size="sm"
              data-testid="devices-download-apps-btn"
              onClick={onOpenDownloadApps}
            >
              <Download />
              Download apps
            </Button>
          )}
          <HeaderActionMenu
            label="Add device"
            items={[
              {
                label: 'Pair iPhone',
                description: 'Scan QR code for Face ID approvals',
                icon: <Smartphone />,
                onSelect: () => openPairModal('ios'),
              },
              {
                label: 'Pair Mac',
                description: 'Link menu bar companion for Touch ID approvals',
                icon: <Laptop />,
                onSelect: () => openPairModal('macos'),
              },
            ]}
          />
        </div>
      </div>

      {/* Self-Hosted iPhone Push Prompt Banner */}
      {showSelfHostedPushBanner && (
        <div
          data-testid="devices-enable-push-banner"
          className="flex flex-col gap-3 rounded-xl border border-primary/25 bg-primary/5 px-4 py-3.5 sm:flex-row sm:items-center sm:justify-between"
        >
          <div className="flex items-start gap-3 min-w-0">
            <div className="mt-0.5 flex size-8 shrink-0 items-center justify-center rounded-lg bg-primary/10 text-primary">
              <BellRing className="size-4" />
            </div>
            <div className="min-w-0 flex-1">
              <div className="text-sm font-semibold text-foreground">
                Get iPhone notifications
              </div>
              <p className="mt-0.5 text-xs leading-relaxed text-muted-foreground">
                Your iPhone is paired. Turn on push notifications to get alerted when an AI asks for approval — even
                when the app is closed. Your data and secrets stay on your server.
              </p>
              {pushEnableError && (
                <p className="mt-1.5 text-xs text-destructive" role="alert">
                  {pushEnableError}
                </p>
              )}
            </div>
          </div>
          <div className="flex shrink-0 flex-wrap items-center gap-2 pl-11 sm:pl-0">
            {onEnrollPushRelay && (
              <Button
                type="button"
                size="sm"
                data-testid="devices-enable-push-btn"
                disabled={enablingPush}
                onClick={() => void handleEnableOfficialPush()}
              >
                <BellRing className="size-3.5" />
                {enablingPush ? 'Turning on…' : 'Turn on notifications'}
              </Button>
            )}
            {onOpenPushSettings && (
              <Button
                type="button"
                size="sm"
                variant="outline"
                onClick={onOpenPushSettings}
              >
                <Settings className="size-3.5" />
                Settings
              </Button>
            )}
            <button
              type="button"
              aria-label="Dismiss push notification prompt"
              onClick={() => setPushBannerDismissed(true)}
              className="rounded-md p-1 text-muted-foreground hover:bg-muted hover:text-foreground transition-colors cursor-pointer"
            >
              <X className="size-4" />
            </button>
          </div>
        </div>
      )}

      {/* Search & Filters Toolbar + Count Pill */}
      <div className="flex flex-col gap-3">
        <div className="flex flex-wrap items-center gap-2">
          <ResourceSearchInput
            value={searchQuery}
            onChange={setSearchQuery}
            placeholder="Search by name, platform, or fingerprint..."
            ariaLabel="Search devices"
          />

          <FilterDropdown activeCount={activeFilterCount} onReset={resetFilters}>
            <div className="flex flex-col gap-1.5">
              <span className="text-[11px] font-medium uppercase tracking-wider text-muted-foreground">Status</span>
              <div className="flex flex-wrap gap-1.5">
                {(
                  [
                    ['all', 'All'],
                    ['active', 'Connected'],
                    ['revoked', 'Revoked'],
                  ] as const
                ).map(([val, label]) => (
                  <button
                    key={val}
                    type="button"
                    onClick={() => setStatusFilter(val)}
                    className={`rounded-md border px-2.5 py-1 text-xs font-medium transition-colors cursor-pointer ${
                      statusFilter === val
                        ? 'border-primary bg-primary/10 text-primary'
                        : 'border-border bg-background text-muted-foreground hover:text-foreground'
                    }`}
                  >
                    {label}
                  </button>
                ))}
              </div>
            </div>

            <div className="flex flex-col gap-1.5">
              <span className="text-[11px] font-medium uppercase tracking-wider text-muted-foreground">Platform</span>
              <div className="flex flex-wrap gap-1.5">
                {(
                  [
                    ['all', 'All'],
                    ['ios', 'iPhone'],
                    ['macos', 'Mac'],
                  ] as const
                ).map(([val, label]) => (
                  <button
                    key={val}
                    type="button"
                    onClick={() => setPlatformFilter(val)}
                    className={`rounded-md border px-2.5 py-1 text-xs font-medium transition-colors cursor-pointer ${
                      platformFilter === val
                        ? 'border-primary bg-primary/10 text-primary'
                        : 'border-border bg-background text-muted-foreground hover:text-foreground'
                    }`}
                  >
                    {label}
                  </button>
                ))}
              </div>
            </div>

            <div className="flex flex-col gap-1.5">
              <span className="text-[11px] font-medium uppercase tracking-wider text-muted-foreground">
                Push approvals
              </span>
              <div className="flex flex-wrap gap-1.5">
                {(
                  [
                    ['all', 'All'],
                    ['push', 'Push active'],
                    ['no_push', 'No push'],
                  ] as const
                ).map(([val, label]) => (
                  <button
                    key={val}
                    type="button"
                    onClick={() => setPushFilter(val)}
                    className={`rounded-md border px-2.5 py-1 text-xs font-medium transition-colors cursor-pointer ${
                      pushFilter === val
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

        {/* Count Pill + Active Filter Chips */}
        <div className="flex flex-wrap items-center gap-2">
          <CountPill
            filtered={filteredCount}
            total={totalCount}
            singular="device"
            plural="devices"
            isFiltered={hasAnyFilter}
          />

          {statusFilter !== 'all' && (
            <FilterChip
              label={`Status: ${statusFilter === 'active' ? 'Connected' : 'Revoked'}`}
              onRemove={() => setStatusFilter('all')}
            />
          )}
          {platformFilter !== 'all' && (
            <FilterChip
              label={`Platform: ${platformLabel(platformFilter)}`}
              onRemove={() => setPlatformFilter('all')}
            />
          )}
          {pushFilter !== 'all' && (
            <FilterChip
              label={pushFilter === 'push' ? 'Push active' : 'No push'}
              onRemove={() => setPushFilter('all')}
            />
          )}
          {hasAnyFilter && (
            <button
              type="button"
              onClick={clearAllFilters}
              className="text-xs font-medium text-muted-foreground hover:text-foreground cursor-pointer"
            >
              Clear all
            </button>
          )}
        </div>
      </div>

      {/* Devices Table */}
      {totalCount === 0 ? (
        <Empty
          icon={<Laptop className="size-5" />}
          title="No devices paired yet"
          description="Pair your iPhone or Mac for Face ID / Touch ID approvals and push notifications."
          action={
            <div className="flex flex-wrap items-center justify-center gap-2">
              <Button size="sm" onClick={() => openPairModal('ios')}>
                <Plus />
                Add device
              </Button>
              {onOpenDownloadApps && (
                <Button size="sm" variant="outline" onClick={onOpenDownloadApps}>
                  <Download />
                  Download apps
                </Button>
              )}
            </div>
          }
        />
      ) : filteredCount === 0 ? (
        <Empty
          icon={<Search className="size-5" />}
          title="No matching devices"
          description="Try adjusting your search query or filters."
          action={
            <Button size="sm" variant="outline" onClick={clearAllFilters}>
              Clear filters
            </Button>
          }
        />
      ) : useAccountDevices ? (
        <div className="w-full">
          <div className="hidden md:grid md:grid-cols-[minmax(220px,1.9fr)_minmax(140px,1.1fr)_116px_40px] items-center gap-4 border-b border-border py-2.5 text-[11px] font-medium uppercase tracking-wider text-muted-foreground">
            <div>Device</div>
            <div>Platform</div>
            <div>Last seen</div>
            <div className="text-right">
              <span className="sr-only">Actions</span>
            </div>
          </div>

          <div className="divide-y divide-border/70 border-t border-border md:border-t-0">
            {filteredUserDevices.map((ud) => {
              const isActive = ud.status === 'active';

              const lastSeenState: 'connected' | 'muted' | 'danger' = !isActive
                ? 'danger'
                : isRecentlySeen(ud.last_seen_at)
                  ? 'connected'
                  : ud.last_seen_at
                    ? 'muted'
                    : ud.has_push
                      ? 'connected'
                      : 'muted';
              const lastSeenLabel = !isActive
                ? 'Revoked'
                : isRecentlySeen(ud.last_seen_at)
                  ? 'Connected'
                  : ud.last_seen_at
                    ? formatLastSeenShort(ud.last_seen_at)
                    : 'Ready';
              const lastSeenTitle = ud.last_seen_at
                ? `Last seen ${new Date(ud.last_seen_at).toLocaleString()}`
                : isActive
                  ? 'Paired and ready for approvals'
                  : 'Device revoked';

              const menuItems: RowMenuItem[] = [];
              if (isActive && onUpdateUserDevice) {
                menuItems.push({
                  label: 'Rename device',
                  icon: <Pencil />,
                  onSelect: () => {
                    setRenameDevice(ud);
                    setRenameValue(ud.name);
                  },
                });
              }
              if (ud.fingerprint) {
                menuItems.push({
                  label: 'Copy fingerprint',
                  icon: <Copy />,
                  onSelect: () => void copyText(ud.fingerprint),
                });
              }
              if (isActive && onRevokeUserDevice) {
                menuItems.push({
                  label: 'Revoke device',
                  icon: <Unplug />,
                  destructive: true,
                  separatorBefore: true,
                  onSelect: () => setConfirmRevokeUserDevice(ud),
                });
              }

              return (
                <div
                  key={ud.id}
                  className="relative grid grid-cols-1 gap-2.5 py-3.5 transition-colors hover:bg-muted/35 md:grid-cols-[minmax(220px,1.9fr)_minmax(140px,1.1fr)_116px_40px] md:items-start md:gap-4"
                >
                  <div className="flex items-start gap-3 min-w-0 pr-10 md:pr-0">
                    <div className="mt-0.5 flex size-8 shrink-0 items-center justify-center rounded-lg border border-border/70 bg-background text-muted-foreground">
                      <PlatformIcon platform={ud.platform} className="size-4" />
                    </div>
                    <div className="min-w-0 flex-1">
                      <div className="truncate text-sm font-semibold text-foreground">{ud.name}</div>
                      <div className="truncate font-mono text-xs text-muted-foreground" title={ud.fingerprint}>
                        {shortFingerprint(ud.fingerprint)}
                      </div>
                      <div className="mt-1.5 flex flex-wrap items-center gap-1.5">
                        {!isActive && <RowTag tone="danger">Revoked</RowTag>}
                        {isActive && ud.has_push && <RowTag tone="neutral">Push active</RowTag>}
                      </div>
                    </div>
                  </div>

                  <div className="flex flex-wrap items-center gap-x-4 gap-y-2 pl-11 md:contents">
                    <div className="min-w-0">
                      <div className="text-xs font-medium text-foreground">{platformLabel(ud.platform)}</div>
                      <div className="mt-0.5 text-xs text-muted-foreground">
                        {platformOsLabel(ud.platform)}
                        {ud.algorithm ? ` · ${ud.algorithm}` : ''}
                      </div>
                    </div>

                    <div className="flex items-center">
                      <LastSeenIndicator state={lastSeenState} label={lastSeenLabel} title={lastSeenTitle} />
                    </div>
                  </div>

                  <div className="absolute right-0 top-3.5 md:static md:flex md:justify-end">
                    {menuItems.length > 0 && (
                      <RowMenu
                        items={menuItems}
                        ariaLabel={`Actions for ${ud.name}`}
                        className="border-transparent bg-transparent hover:border-border hover:bg-muted"
                      />
                    )}
                  </div>
                </div>
              );
            })}
          </div>
        </div>
      ) : (
        <div className="w-full">
          <div className="hidden md:grid md:grid-cols-[minmax(200px,1.6fr)_minmax(120px,1fr)_minmax(160px,1.2fr)_116px_40px] items-center gap-4 border-b border-border py-2.5 text-[11px] font-medium uppercase tracking-wider text-muted-foreground">
            <div>Device</div>
            <div>Platform</div>
            <div>Fingerprint</div>
            <div>Last seen</div>
            <div className="text-right">
              <span className="sr-only">Actions</span>
            </div>
          </div>

          <div className="divide-y divide-border/70 border-t border-border md:border-t-0">
            {filteredLegacyDevices.map((d) => {
              const isActive = d.status === 'active';

              const lastSeenState: 'connected' | 'muted' | 'danger' = !isActive
                ? 'danger'
                : isRecentlySeen(d.last_seen_at)
                  ? 'connected'
                  : d.last_seen_at
                    ? 'muted'
                    : d.has_push
                      ? 'connected'
                      : 'muted';
              const lastSeenLabel = !isActive
                ? 'Removed'
                : isRecentlySeen(d.last_seen_at)
                  ? 'Connected'
                  : d.last_seen_at
                    ? formatLastSeenShort(d.last_seen_at)
                    : 'Ready';
              const lastSeenTitle = d.last_seen_at
                ? `Last active ${new Date(d.last_seen_at).toLocaleString()}`
                : isActive
                  ? 'Ready for approvals'
                  : 'Removed';

              const menuItems: RowMenuItem[] = [];
              if (d.fingerprint) {
                menuItems.push({
                  label: 'Copy fingerprint',
                  icon: <Copy />,
                  onSelect: () => void copyText(d.fingerprint!),
                });
              }
              if (isActive) {
                menuItems.push({
                  label: 'Remove device',
                  icon: <Unplug />,
                  destructive: true,
                  separatorBefore: menuItems.length > 0,
                  onSelect: () => setConfirmRevokeDevice(d),
                });
              }

              return (
                <div
                  key={d.id}
                  className="relative grid grid-cols-1 gap-2.5 py-3.5 transition-colors hover:bg-muted/35 md:grid-cols-[minmax(200px,1.6fr)_minmax(120px,1fr)_minmax(160px,1.2fr)_116px_40px] md:items-start md:gap-4"
                >
                  <div className="flex items-start gap-3 min-w-0 pr-10 md:pr-0">
                    <div className="mt-0.5 flex size-8 shrink-0 items-center justify-center rounded-lg border border-border/70 bg-background text-muted-foreground">
                      <PlatformIcon platform={d.platform} className="size-4" />
                    </div>
                    <div className="min-w-0 flex-1">
                      <div className="truncate text-sm font-semibold text-foreground">{d.name}</div>
                      <div className="truncate text-xs text-muted-foreground">
                        {d.purpose ?? 'Approvals'}
                      </div>
                      <div className="mt-1.5 flex flex-wrap items-center gap-1.5">
                        {!isActive && <RowTag tone="danger">Removed</RowTag>}
                        {isActive && d.has_push && <RowTag tone="neutral">Push active</RowTag>}
                      </div>
                    </div>
                  </div>

                  <div className="flex flex-wrap items-center gap-x-4 gap-y-2 pl-11 md:contents">
                    <div className="min-w-0">
                      <div className="text-xs font-medium text-foreground">{platformLabel(d.platform)}</div>
                      <div className="mt-0.5 text-xs text-muted-foreground">
                        {platformOsLabel(d.platform)}
                        {d.algorithm ? ` · ${d.algorithm}` : ''}
                      </div>
                    </div>

                    <div className="min-w-0">
                      {d.fingerprint ? (
                        <MonoRef value={d.fingerprint} className="max-w-[200px]" />
                      ) : (
                        <span className="text-xs text-muted-foreground">—</span>
                      )}
                    </div>

                    <div className="flex items-center">
                      <LastSeenIndicator state={lastSeenState} label={lastSeenLabel} title={lastSeenTitle} />
                    </div>
                  </div>

                  <div className="absolute right-0 top-3.5 md:static md:flex md:justify-end">
                    {menuItems.length > 0 && (
                      <RowMenu
                        items={menuItems}
                        ariaLabel={`Actions for ${d.name}`}
                        className="border-transparent bg-transparent hover:border-border hover:bg-muted"
                      />
                    )}
                  </div>
                </div>
              );
            })}
          </div>
        </div>
      )}

      {/* Pair Device Dialog */}
      <Dialog
        open={pairDialogOpen || Boolean(pairingOutput)}
        onOpenChange={(v) => {
          if (!v) closePairModal();
        }}
        className="max-w-2xl"
      >
        {!pairingOutput ? (
          <form
            onSubmit={async (e) => {
              e.preventDefault();
              setShowManualPair(false);
              setCreatingPair(true);
              try {
                const resolvedName = pairName.trim() || defaultNameFor(pairPlatform);
                await onCreatePairing({
                  deviceName: resolvedName,
                  platform: pairPlatform,
                  assignMode: 'all_spaces',
                });
                setPairName('');
              } finally {
                setCreatingPair(false);
              }
            }}
            className="flex flex-col gap-5"
          >
            <DialogHeader>
              <DialogTitle>Pair a device</DialogTitle>
              <DialogDescription>
                Choose your device to generate a one-time Glassgate pairing link or QR code.
              </DialogDescription>
            </DialogHeader>

            <div className="flex flex-col gap-4">
              <div className="flex flex-col gap-1.5">
                <Label>Device type</Label>
                <TabsList>
                  <TabsTrigger active={pairPlatform === 'ios'} onClick={() => setPairPlatform('ios')} className="gap-1.5">
                    <Smartphone className="size-3.5" />
                    iPhone
                  </TabsTrigger>
                  <TabsTrigger active={pairPlatform === 'macos'} onClick={() => setPairPlatform('macos')} className="gap-1.5">
                    <Laptop className="size-3.5" />
                    Mac
                  </TabsTrigger>
                </TabsList>
              </div>

              <div className="flex flex-col gap-1.5">
                <Label htmlFor="pair-device-name">Name (optional)</Label>
                <Input
                  id="pair-device-name"
                  value={pairName}
                  onChange={(e) => setPairName(e.target.value)}
                  placeholder={pairPlatform === 'ios' ? 'e.g., Personal iPhone' : 'e.g., MacBook Pro'}
                />
              </div>
            </div>

            <div className="flex flex-wrap items-center justify-between gap-2">
              {onOpenDownloadApps ? (
                <button
                  type="button"
                  onClick={() => {
                    closePairModal();
                    onOpenDownloadApps();
                  }}
                  className="inline-flex items-center gap-1.5 text-xs text-muted-foreground hover:text-foreground underline underline-offset-2 transition-colors cursor-pointer"
                >
                  <Download className="size-3.5" />
                  <span>Need the app? Download</span>
                </button>
              ) : (
                <span />
              )}
              <div className="flex items-center gap-2">
                <Button type="button" variant="outline" size="sm" onClick={closePairModal}>
                  Cancel
                </Button>
                <Button type="submit" size="sm" disabled={creatingPair}>
                  {pairPlatform === 'ios' ? <QrIcon /> : <Laptop />}
                  {creatingPair ? 'Generating…' : submitLabel}
                </Button>
              </div>
            </div>
          </form>
        ) : pairingOutput.pairedAs ? (
          <div className="flex flex-col gap-4" data-testid="device-paired-success">
            <div className="flex items-center gap-3">
              <CheckCircle2 className="size-6 shrink-0 text-emerald-600 dark:text-emerald-400" />
              <div className="flex flex-col gap-0.5">
                <span className="text-base font-semibold">{pairingOutput.pairedAs} paired</span>
                <span className="text-xs text-muted-foreground">
                  Connected and ready for Glassgate approvals.
                </span>
              </div>
            </div>

            {pairingOutput.platform === 'ios' &&
              !hostedMode &&
              pushSettings &&
              (!pushSettings.pushConfigured || pushEnableSuccess) && (
                <div
                  data-testid="post-pair-push-prompt"
                  className="rounded-xl border border-border bg-muted/30 p-4 flex flex-col gap-3"
                >
                  {pushEnableSuccess || pushSettings.pushConfigured ? (
                    <>
                      <div className="flex items-start gap-2.5">
                        <ShieldCheck className="mt-0.5 size-4 shrink-0 text-emerald-600 dark:text-emerald-400" />
                        <div className="flex flex-col gap-0.5">
                          <span className="text-sm font-semibold text-foreground">
                            iPhone notifications are on
                          </span>
                          <span className="text-xs text-muted-foreground">
                            Approvals will now alert your lock screen even when the app is closed.
                          </span>
                        </div>
                      </div>
                      {testPushSent && (
                        <p className="text-xs font-medium text-emerald-600 dark:text-emerald-400">
                          Test notification sent — check your iPhone!
                        </p>
                      )}
                      {pushEnableError && (
                        <p className="text-xs text-destructive" role="alert">
                          {pushEnableError}
                        </p>
                      )}
                      <div className="flex flex-wrap items-center gap-2">
                        {onTestNotification && (
                          <Button
                            type="button"
                            size="sm"
                            variant="outline"
                            disabled={sendingTestPush}
                            onClick={() => void handleSendTestPush()}
                          >
                            <BellRing className="size-3.5" />
                            {sendingTestPush ? 'Sending…' : testPushSent ? 'Send again' : 'Send test notification'}
                          </Button>
                        )}
                      </div>
                    </>
                  ) : pushSettings.canConfigure ? (
                    <>
                      <div className="flex items-start gap-2.5">
                        <div className="mt-0.5 flex size-7 shrink-0 items-center justify-center rounded-lg bg-primary/10 text-primary">
                          <BellRing className="size-3.5" />
                        </div>
                        <div className="flex flex-col gap-1">
                          <span className="text-sm font-semibold text-foreground">
                            Turn on iPhone notifications?
                          </span>
                          <span className="text-xs leading-relaxed text-muted-foreground">
                            Get alerted on your lock screen when an AI asks for approval, even when the app is closed.
                            Only a generic &ldquo;Open Glassgate&rdquo; alert goes through our relay — your data never
                            leaves your server.
                          </span>
                        </div>
                      </div>
                      {pushEnableError && (
                        <p className="text-xs text-destructive" role="alert">
                          {pushEnableError}
                        </p>
                      )}
                      <div className="flex flex-wrap items-center gap-2 pt-0.5">
                        {onEnrollPushRelay && (
                          <Button
                            type="button"
                            size="sm"
                            data-testid="post-pair-enable-push-btn"
                            disabled={enablingPush}
                            onClick={() => void handleEnableOfficialPush()}
                          >
                            <BellRing className="size-3.5" />
                            {enablingPush ? 'Turning on…' : 'Turn on notifications'}
                          </Button>
                        )}
                        {onOpenPushSettings && (
                          <Button
                            type="button"
                            size="sm"
                            variant="ghost"
                            onClick={() => {
                              closePairModal();
                              onOpenPushSettings();
                            }}
                          >
                            More options in Settings
                          </Button>
                        )}
                      </div>
                    </>
                  ) : (
                    <div className="flex items-start gap-2.5">
                      <BellRing className="mt-0.5 size-4 shrink-0 text-muted-foreground" />
                      <span className="text-xs leading-relaxed text-muted-foreground">
                        iPhone notifications are off on this server. Ask the server owner to turn them on in Settings
                        so approvals reach your lock screen.
                      </span>
                    </div>
                  )}
                </div>
              )}

            <div className="flex justify-end gap-2">
              <Button size="sm" variant={pairingOutput.platform === 'ios' && !hostedMode && pushSettings?.canConfigure && !pushSettings.pushConfigured && !pushEnableSuccess ? 'outline' : 'default'} onClick={closePairModal}>
                {pairingOutput.platform === 'ios' && !hostedMode && pushSettings?.canConfigure && !pushSettings.pushConfigured && !pushEnableSuccess ? 'Not now' : 'Done'}
              </Button>
            </div>
          </div>
        ) : (
          pairDeepLink && (
            <div className="flex flex-col gap-5">
              <DialogHeader>
                <DialogTitle>Pair {pairingOutput.deviceName}</DialogTitle>
                <DialogDescription>
                  {pairingOutput.platform === 'ios'
                    ? 'Open Glassgate on your iPhone and choose Scan QR Code, or point your iPhone Camera at this code.'
                    : 'Click Open in Glassgate Mac below to link this Mac automatically.'}
                </DialogDescription>
              </DialogHeader>

              <div
                className={
                  pairingOutput.platform === 'ios'
                    ? 'grid grid-cols-1 gap-6 sm:grid-cols-[auto_1fr] items-center'
                    : 'flex flex-col gap-4'
                }
              >
                {pairingOutput.platform === 'ios' && (
                  <div className="flex flex-col items-center gap-2">
                    <QrCode value={pairDeepLink} size={184} />
                    <span className="text-xs text-muted-foreground tabular-nums">
                      Expires in {countdown}
                    </span>
                  </div>
                )}

                <div className="flex flex-col gap-3 min-w-0">
                  {pairingOutput.platform !== 'ios' && (
                    <span className="text-xs text-muted-foreground tabular-nums">
                      Expires in {countdown}
                    </span>
                  )}

                  {pairingOutput.platform === 'ios' ? (
                    <div className="flex flex-col gap-2.5">
                      <div className="flex flex-wrap items-center gap-2 text-xs text-muted-foreground">
                        <span>Server:</span>
                        <code className="rounded bg-muted px-1.5 py-0.5 font-mono text-foreground">
                          {pairingOutput.instanceUrl}
                        </code>
                      </div>
                      <div className="flex flex-wrap items-center gap-2">
                        {isIosBrowser && (
                          <a
                            href={pairDeepLink}
                            className="inline-flex h-8 items-center justify-center gap-1.5 rounded-lg bg-primary px-3.5 text-xs font-medium text-primary-foreground hover:bg-primary/90"
                          >
                            <ExternalLink className="size-3.5" />
                            Open in Glassgate iPhone
                          </a>
                        )}
                        <CopyButton value={pairDeepLink} label="Copy pairing link" />
                        <Button
                          type="button"
                          variant="ghost"
                          size="sm"
                          onClick={() => setShowManualPair((v) => !v)}
                          className="text-xs text-muted-foreground"
                        >
                          {showManualPair ? 'Hide options' : 'Manual options'}
                        </Button>
                      </div>
                      {!isIosBrowser && (
                        <p className="text-[11px] text-muted-foreground">
                          Scan the QR code with Glassgate on your iPhone, or copy the pairing link.
                        </p>
                      )}
                    </div>
                  ) : (
                    <div className="flex flex-col gap-2.5">
                      <div className="flex flex-wrap items-center gap-2">
                        <a
                          href={pairDeepLink}
                          className="inline-flex h-8 items-center justify-center gap-1.5 rounded-lg bg-primary px-3.5 text-xs font-medium text-primary-foreground hover:bg-primary/90"
                        >
                          <ExternalLink className="size-3.5" />
                          Open in Glassgate Mac
                        </a>
                        <CopyButton value={pairDeepLink} label="Copy link" />
                        <Button
                          type="button"
                          variant="ghost"
                          size="sm"
                          onClick={() => setShowManualPair((v) => !v)}
                          className="text-xs text-muted-foreground"
                        >
                          {showManualPair ? 'Hide options' : 'Manual / QR options'}
                        </Button>
                      </div>
                    </div>
                  )}

                  {showManualPair && (
                    <div className="flex flex-col gap-3 border-t border-border pt-3">
                      {pairingOutput.platform === 'ios' && !isIosBrowser && (
                        <div className="flex flex-wrap items-center gap-2">
                          <a
                            href={pairDeepLink}
                            className="inline-flex h-8 items-center justify-center gap-1.5 rounded-lg border border-border bg-background px-3 text-xs font-medium hover:bg-muted"
                          >
                            <ExternalLink className="size-3.5" />
                            Open glassgate:// link (iOS Safari only)
                          </a>
                        </div>
                      )}
                      {pairingOutput.platform === 'macos' && (
                        <div className="flex flex-wrap items-center gap-4">
                          <QrCode value={pairDeepLink} size={128} />
                          <div className="flex flex-col gap-2 min-w-0 flex-1">
                            <span className="text-xs text-muted-foreground">
                              Linking a different Mac? Paste this pairing link into the Glassgate Mac app:
                            </span>
                            <div className="flex items-center justify-between gap-2 rounded-lg border border-border bg-muted/40 px-3 py-2 font-mono text-xs">
                              <span className="truncate">{pairDeepLink}</span>
                              <CopyButton value={pairDeepLink} label="Copy" />
                            </div>
                          </div>
                        </div>
                      )}
                      <div className="flex flex-wrap items-center gap-2 text-xs text-muted-foreground">
                        <span>
                          Server: <code className="font-mono text-foreground">{pairingOutput.instanceUrl}</code>
                        </span>
                        <CopyButton value={pairingOutput.pairingToken} label="Copy pairing code" />
                      </div>
                    </div>
                  )}
                </div>
              </div>

              <div className="flex justify-end">
                <Button type="button" variant="outline" size="sm" onClick={closePairModal}>
                  Cancel
                </Button>
              </div>
            </div>
          )
        )}
      </Dialog>

      {/* Rename Device Dialog */}
      <Dialog
        open={Boolean(renameDevice)}
        onOpenChange={(v) => {
          if (!v && !savingRename) setRenameDevice(null);
        }}
        className="max-w-md"
      >
        {renameDevice && (
          <form
            onSubmit={async (e) => {
              e.preventDefault();
              const trimmed = renameValue.trim();
              if (!trimmed || trimmed === renameDevice.name || !onUpdateUserDevice) {
                setRenameDevice(null);
                return;
              }
              setSavingRename(true);
              try {
                await onUpdateUserDevice(renameDevice.id, { name: trimmed });
                setRenameDevice(null);
              } finally {
                setSavingRename(false);
              }
            }}
            className="flex flex-col gap-4"
          >
            <DialogHeader>
              <DialogTitle>Rename device</DialogTitle>
              <DialogDescription>
                Update the display name for this device.
              </DialogDescription>
            </DialogHeader>
            <div className="flex flex-col gap-1.5">
              <Label htmlFor="rename-device-input">Device name</Label>
              <Input
                id="rename-device-input"
                value={renameValue}
                onChange={(e) => setRenameValue(e.target.value)}
                autoFocus
                maxLength={100}
                required
              />
            </div>
            <div className="flex items-center justify-end gap-2">
              <Button type="button" variant="outline" size="sm" disabled={savingRename} onClick={() => setRenameDevice(null)}>
                Cancel
              </Button>
              <Button type="submit" size="sm" disabled={savingRename || !renameValue.trim()}>
                {savingRename ? 'Saving…' : 'Save name'}
              </Button>
            </div>
          </form>
        )}
      </Dialog>

      <ConfirmDialog
        open={Boolean(confirmRevokeDevice)}
        onOpenChange={(v) => {
          if (!v) setConfirmRevokeDevice(null);
        }}
        title={confirmRevokeDevice ? `Remove ${confirmRevokeDevice.name}?` : 'Remove device?'}
        description="This device will no longer be able to approve actions or sign commits until paired again."
        confirmLabel="Remove device"
        busyLabel="Removing..."
        onConfirm={async () => {
          if (!confirmRevokeDevice) return;
          await onRevokeDevice(confirmRevokeDevice.id);
        }}
      />

      <ConfirmDialog
        open={Boolean(confirmRevokeUserDevice)}
        onOpenChange={(v) => {
          if (!v) setConfirmRevokeUserDevice(null);
        }}
        title={confirmRevokeUserDevice ? `Revoke ${confirmRevokeUserDevice.name}?` : 'Revoke device?'}
        description="This device will be disconnected and can no longer approve actions or receive push alerts until paired again."
        confirmLabel="Revoke device"
        busyLabel="Revoking..."
        onConfirm={async () => {
          if (!confirmRevokeUserDevice || !onRevokeUserDevice) return;
          await onRevokeUserDevice(confirmRevokeUserDevice.id);
        }}
      />
    </section>
  );
}
