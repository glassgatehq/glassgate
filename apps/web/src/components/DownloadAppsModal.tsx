'use client';

import React, { useEffect, useMemo, useState } from 'react';
import {
  ArrowRight,
  Download,
  ExternalLink,
  Laptop,
  Monitor,
  QrCode as QrCodeIcon,
  Smartphone,
} from 'lucide-react';
import {
  formatAssetSize,
  getCachedDownloadsInfo,
  getDefaultDownloadsInfo,
  getDownloadsInfo,
  type DetectedPlatform,
  type DownloadsInfo,
} from '../lib/downloads';
import { trackWebEvent } from '../lib/telemetry';
import { Badge } from './ui/badge';
import { Button } from './ui/button';
import { Dialog, DialogDescription, DialogHeader, DialogTitle } from './ui/dialog';
import { QrCode } from './ui/qr-code';

type PlatformCardId = 'macos' | 'ios' | 'windows';

function resolveCardOrder(detected: DetectedPlatform): PlatformCardId[] {
  if (detected === 'ios') return ['ios', 'macos', 'windows'];
  if (detected === 'windows') return ['windows', 'ios', 'macos'];
  return ['macos', 'ios', 'windows'];
}

function fileExtensionTag(filename: string | null | undefined): string | null {
  if (!filename) return null;
  const m = filename.match(/\.([a-z0-9]+)$/i);
  return m ? `.${m[1]!.toLowerCase()}` : null;
}

export function DownloadAppsModal({
  open,
  onClose,
  detectedPlatform,
  onOpenDevices,
}: {
  open: boolean;
  onClose: () => void;
  detectedPlatform: DetectedPlatform;
  onOpenDevices?: () => void;
}) {
  const [info, setInfo] = useState<DownloadsInfo>(() => getCachedDownloadsInfo() ?? getDefaultDownloadsInfo());
  const [loading, setLoading] = useState(false);
  const [showIosQr, setShowIosQr] = useState(false);

  useEffect(() => {
    if (!open) {
      setShowIosQr(false);
      return;
    }
    let cancelled = false;
    const cached = getCachedDownloadsInfo();
    if (cached) {
      setInfo(cached);
      return;
    }
    setLoading(true);
    void getDownloadsInfo()
      .then((resolved) => {
        if (!cancelled) setInfo(resolved);
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [open]);

  const cardOrder = useMemo(() => resolveCardOrder(detectedPlatform), [detectedPlatform]);
  const latest = info.latestRelease;

  function handleTrackDownload(kind: 'macos' | 'ios' | 'windows' | 'releases') {
    void trackWebEvent('cockpit_app_download_clicked', { kind });
  }

  function renderMacCard() {
    const isCurrentDevice = detectedPlatform === 'macos';
    const primary = info.macos.primary;
    const downloadUrl = primary?.url ?? info.macos.fallbackUrl;
    const ext = fileExtensionTag(primary?.name);
    const sizeLabel = formatAssetSize(primary?.sizeBytes);
    const primaryButtonClass = isCurrentDevice
      ? 'bg-primary text-primary-foreground shadow-xs hover:bg-primary/90'
      : 'border border-input bg-background text-foreground shadow-xs hover:bg-accent hover:text-accent-foreground';

    return (
      <div
        key="macos"
        data-testid="download-card-macos"
        className={`flex flex-col gap-2.5 sm:gap-3 rounded-xl border p-3.5 sm:p-4 transition-colors ${
          isCurrentDevice
            ? 'border-primary/40 bg-primary/[0.03]'
            : 'border-border bg-background/60'
        }`}
      >
        <div className="flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between">
          <div className="flex items-start gap-3 min-w-0">
            <div
              className={`mt-0.5 flex size-9 shrink-0 items-center justify-center rounded-lg border ${
                isCurrentDevice
                  ? 'border-primary/30 bg-primary/10 text-primary'
                  : 'border-border/80 bg-muted/40 text-foreground'
              }`}
            >
              <Laptop className="size-4" />
            </div>
            <div className="min-w-0 flex-1">
              <div className="flex flex-wrap items-center gap-1.5">
                <span className="text-sm font-semibold text-foreground">Glassgate for Mac</span>
                {isCurrentDevice && (
                  <Badge variant="default" className="h-5 px-1.5 text-[10px]">
                    This device
                  </Badge>
                )}
                {latest && (
                  <Badge variant="outline" className="h-5 px-1.5 font-mono text-[10px] text-muted-foreground">
                    v{latest.version}
                  </Badge>
                )}
              </div>
              <p className="mt-1 text-xs leading-relaxed text-muted-foreground">
                Menu bar companion with Touch ID approvals, floating alerts, and automatic updates.
              </p>
            </div>
          </div>

          <a
            href={downloadUrl}
            target="_blank"
            rel="noopener noreferrer"
            data-testid="download-macos-link"
            onClick={() => handleTrackDownload('macos')}
            className={`inline-flex h-8 shrink-0 items-center justify-center gap-1.5 self-start rounded-md px-3 text-xs font-medium transition-colors whitespace-nowrap focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring ${primaryButtonClass}`}
          >
            <Download className="size-3.5" />
            <span>
              {primary
                ? `Download${ext ? ` (${ext})` : ''}`
                : loading
                  ? 'Latest release'
                  : 'Get from GitHub'}
            </span>
          </a>
        </div>

        <div className="flex flex-wrap items-center justify-between gap-x-3 gap-y-1 border-t border-border/60 pt-2.5 text-[11px] text-muted-foreground">
          <span>
            macOS 14+ · Apple Silicon &amp; Intel
            {sizeLabel ? ` · ${sizeLabel}` : ''}
          </span>
          <div className="flex flex-wrap items-center gap-3">
            {info.macos.zip && info.macos.zip.url !== primary?.url && (
              <a
                href={info.macos.zip.url}
                target="_blank"
                rel="noopener noreferrer"
                onClick={() => handleTrackDownload('macos')}
                className="hover:text-foreground underline underline-offset-2 transition-colors"
              >
                .zip archive
              </a>
            )}
            {latest?.checksumsUrl && (
              <a
                href={latest.checksumsUrl}
                target="_blank"
                rel="noopener noreferrer"
                className="hover:text-foreground underline underline-offset-2 transition-colors"
              >
                SHA-256
              </a>
            )}
            {latest?.url && (
              <a
                href={latest.url}
                target="_blank"
                rel="noopener noreferrer"
                className="hover:text-foreground underline underline-offset-2 transition-colors"
              >
                Release notes
              </a>
            )}
          </div>
        </div>
      </div>
    );
  }

  function renderIosCard() {
    const isCurrentDevice = detectedPlatform === 'ios';
    const appStoreUrl = info.ios.appStoreUrl;
    const primaryButtonClass = isCurrentDevice
      ? 'bg-primary text-primary-foreground shadow-xs hover:bg-primary/90'
      : 'border border-input bg-background text-foreground shadow-xs hover:bg-accent hover:text-accent-foreground';

    return (
      <div
        key="ios"
        data-testid="download-card-ios"
        className={`flex flex-col gap-2.5 sm:gap-3 rounded-xl border p-3.5 sm:p-4 transition-colors ${
          isCurrentDevice
            ? 'border-primary/40 bg-primary/[0.03]'
            : 'border-border bg-background/60'
        }`}
      >
        <div className="flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between">
          <div className="flex items-start gap-3 min-w-0">
            <div
              className={`mt-0.5 flex size-9 shrink-0 items-center justify-center rounded-lg border ${
                isCurrentDevice
                  ? 'border-primary/30 bg-primary/10 text-primary'
                  : 'border-border/80 bg-muted/40 text-foreground'
              }`}
            >
              <Smartphone className="size-4" />
            </div>
            <div className="min-w-0 flex-1">
              <div className="flex flex-wrap items-center gap-1.5">
                <span className="text-sm font-semibold text-foreground">Glassgate for iPhone</span>
                {isCurrentDevice && (
                  <Badge variant="default" className="h-5 px-1.5 text-[10px]">
                    This device
                  </Badge>
                )}
                <Badge variant="outline" className="h-5 px-1.5 text-[10px] text-muted-foreground">
                  iOS 17+
                </Badge>
              </div>
              <p className="mt-1 text-xs leading-relaxed text-muted-foreground">
                Native iOS companion with Face ID approvals, QR pairing, and push notifications.
              </p>
            </div>
          </div>

          <div className="flex items-center gap-1.5 self-start shrink-0">
            {info.ios.available && appStoreUrl ? (
              <>
                {!isCurrentDevice && (
                  <Button
                    type="button"
                    variant="ghost"
                    size="sm"
                    onClick={() => setShowIosQr((v) => !v)}
                    aria-expanded={showIosQr}
                    title="Scan QR code on your iPhone"
                    className="h-8 px-2 text-xs text-muted-foreground"
                  >
                    <QrCodeIcon className="size-3.5" />
                    <span className="sr-only sm:not-sr-only">QR</span>
                  </Button>
                )}
                <a
                  href={appStoreUrl}
                  target="_blank"
                  rel="noopener noreferrer"
                  data-testid="download-ios-link"
                  onClick={() => handleTrackDownload('ios')}
                  className={`inline-flex h-8 shrink-0 items-center justify-center gap-1.5 rounded-md px-3 text-xs font-medium transition-colors whitespace-nowrap focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring ${primaryButtonClass}`}
                >
                  <span>App Store</span>
                  <ExternalLink className="size-3" />
                </a>
              </>
            ) : (
              <Badge variant="secondary" className="h-6 px-2 text-[11px] text-muted-foreground">
                Coming soon
              </Badge>
            )}
          </div>
        </div>

        {showIosQr && appStoreUrl && (
          <div className="flex flex-wrap items-center gap-4 border-t border-border/60 pt-3">
            <QrCode value={appStoreUrl} size={112} ariaLabel="Glassgate iOS App Store QR Code" />
            <div className="flex min-w-0 flex-1 flex-col gap-1">
              <span className="text-xs font-medium text-foreground">Scan with your iPhone</span>
              <span className="text-[11px] leading-relaxed text-muted-foreground">
                Point your iPhone Camera at this QR code to open Glassgate Companion on the App Store.
              </span>
            </div>
          </div>
        )}
      </div>
    );
  }

  function renderWindowsCard() {
    const isCurrentDevice = detectedPlatform === 'windows';
    const primary = info.windows.primary;
    const isAvailable = info.windows.available && Boolean(primary);
    const ext = fileExtensionTag(primary?.name);
    const sizeLabel = formatAssetSize(primary?.sizeBytes);
    const primaryButtonClass = isCurrentDevice
      ? 'bg-primary text-primary-foreground shadow-xs hover:bg-primary/90'
      : 'border border-input bg-background text-foreground shadow-xs hover:bg-accent hover:text-accent-foreground';

    return (
      <div
        key="windows"
        data-testid="download-card-windows"
        className={`flex flex-col gap-2 sm:gap-2.5 rounded-xl border p-3.5 sm:p-4 transition-colors ${
          isCurrentDevice
            ? 'border-primary/40 bg-primary/[0.03]'
            : isAvailable
              ? 'border-border bg-background/60'
              : 'border-border/70 bg-muted/20'
        }`}
      >
        <div className="flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between">
          <div className="flex items-start gap-3 min-w-0">
            <div
              className={`mt-0.5 flex size-9 shrink-0 items-center justify-center rounded-lg border ${
                isCurrentDevice
                  ? 'border-primary/30 bg-primary/10 text-primary'
                  : 'border-border/80 bg-muted/40 text-muted-foreground'
              }`}
            >
              <Monitor className="size-4" />
            </div>
            <div className="min-w-0 flex-1">
              <div className="flex flex-wrap items-center gap-1.5">
                <span className={`text-sm font-semibold ${isAvailable ? 'text-foreground' : 'text-foreground/85'}`}>
                  Glassgate for Windows
                </span>
                {isCurrentDevice && (
                  <Badge variant="default" className="h-5 px-1.5 text-[10px]">
                    This device
                  </Badge>
                )}
                {isAvailable && latest && (
                  <Badge variant="outline" className="h-5 px-1.5 font-mono text-[10px] text-muted-foreground">
                    v{latest.version}
                  </Badge>
                )}
              </div>
              <p className="mt-1 text-xs leading-relaxed text-muted-foreground">
                {isAvailable
                  ? `Desktop companion for Windows approvals and notifications.${sizeLabel ? ` (${sizeLabel})` : ''}`
                  : 'Windows companion app is not available yet. Approve actions right here in the Web Cockpit or on iPhone in the meantime.'}
              </p>
            </div>
          </div>

          {isAvailable && primary ? (
            <a
              href={primary.url}
              target="_blank"
              rel="noopener noreferrer"
              data-testid="download-windows-link"
              onClick={() => handleTrackDownload('windows')}
              className={`inline-flex h-8 shrink-0 items-center justify-center gap-1.5 self-start rounded-md px-3 text-xs font-medium transition-colors whitespace-nowrap focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring ${primaryButtonClass}`}
            >
              <Download className="size-3.5" />
              <span>Download{ext ? ` (${ext})` : ''}</span>
            </a>
          ) : (
            <Badge
              variant="outline"
              data-testid="windows-coming-soon-badge"
              className="h-6 shrink-0 self-start px-2 text-[11px] text-muted-foreground"
            >
              Coming soon
            </Badge>
          )}
        </div>
      </div>
    );
  }

  return (
    <Dialog
      open={open}
      onOpenChange={(v) => {
        if (!v) onClose();
      }}
      className="max-w-xl"
    >
      <div className="flex flex-col gap-3.5 sm:gap-5" data-testid="download-apps-modal">
        <DialogHeader className="pb-0 pr-6">
          <DialogTitle>Download Glassgate apps</DialogTitle>
          <DialogDescription>
            Approve sensitive AI actions with Touch ID or Face ID and get instant alerts on your devices.
          </DialogDescription>
        </DialogHeader>

        <div className="flex flex-col gap-2.5 sm:gap-3">
          {cardOrder.map((cardId) => {
            if (cardId === 'macos') return renderMacCard();
            if (cardId === 'ios') return renderIosCard();
            return renderWindowsCard();
          })}
        </div>

        <div className="flex flex-wrap items-center justify-between gap-2 border-t border-border/70 pt-3 text-xs">
          <a
            href={info.releasesPageUrl}
            target="_blank"
            rel="noopener noreferrer"
            data-testid="download-github-releases-link"
            onClick={() => handleTrackDownload('releases')}
            className="inline-flex items-center gap-1.5 text-muted-foreground hover:text-foreground transition-colors"
          >
            <span>
              {latest ? `GitHub Releases (${latest.tag})` : 'All GitHub Releases'}
            </span>
            <ExternalLink className="size-3" />
          </a>

          {onOpenDevices && (
            <Button
              type="button"
              variant="ghost"
              size="sm"
              data-testid="download-pair-device-btn"
              onClick={() => {
                onClose();
                onOpenDevices();
              }}
              className="h-7 gap-1 px-2 text-xs text-muted-foreground hover:text-foreground"
            >
              <span>Already installed? Pair a device</span>
              <ArrowRight className="size-3" />
            </Button>
          )}
        </div>
      </div>
    </Dialog>
  );
}
