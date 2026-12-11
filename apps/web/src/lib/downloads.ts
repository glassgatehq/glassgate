export type DetectedPlatform = 'macos' | 'ios' | 'windows' | 'linux' | 'android' | 'other';

export interface ReleaseAssetDownload {
  name: string;
  url: string;
  sizeBytes: number | null;
}

export interface DownloadsInfo {
  repo: string;
  releasesPageUrl: string;
  latestRelease: {
    tag: string;
    version: string;
    name: string;
    url: string;
    publishedAt: string | null;
    prerelease: boolean;
    checksumsUrl: string | null;
  } | null;
  macos: {
    available: boolean;
    primary: ReleaseAssetDownload | null;
    zip: ReleaseAssetDownload | null;
    fallbackUrl: string;
  };
  windows: {
    available: boolean;
    primary: ReleaseAssetDownload | null;
    fallbackUrl: string;
  };
  ios: {
    available: boolean;
    appStoreUrl: string | null;
  };
  resolvedAt: string;
  source: 'github' | 'fallback';
}

export const DEFAULT_GITHUB_REPO = 'glassgatehq/glassgate';
export const DEFAULT_RELEASES_PAGE_URL = `https://github.com/${DEFAULT_GITHUB_REPO}/releases`;
export const DEFAULT_LATEST_RELEASE_URL = `https://github.com/${DEFAULT_GITHUB_REPO}/releases/latest`;
export const DEFAULT_IOS_APP_URL = 'https://apps.apple.com/us/app/glassgate-companion/id6843949859';

export function getDefaultDownloadsInfo(): DownloadsInfo {
  return {
    repo: DEFAULT_GITHUB_REPO,
    releasesPageUrl: DEFAULT_RELEASES_PAGE_URL,
    latestRelease: null,
    macos: {
      available: true,
      primary: null,
      zip: null,
      fallbackUrl: DEFAULT_LATEST_RELEASE_URL,
    },
    windows: {
      available: false,
      primary: null,
      fallbackUrl: DEFAULT_LATEST_RELEASE_URL,
    },
    ios: {
      available: true,
      appStoreUrl: DEFAULT_IOS_APP_URL,
    },
    resolvedAt: new Date(0).toISOString(),
    source: 'fallback',
  };
}

export function detectClientPlatform(): DetectedPlatform {
  if (typeof navigator === 'undefined') return 'other';

  const nav = navigator as Navigator & {
    userAgentData?: { platform?: string; mobile?: boolean };
  };
  const ua = nav.userAgent ?? '';
  const platform = (nav.userAgentData?.platform || nav.platform || '').toLowerCase();

  if (/iphone|ipad|ipod/i.test(ua)) return 'ios';
  // iPadOS 13+ Safari reports MacIntel with touch points > 1
  if (platform.includes('mac') && typeof nav.maxTouchPoints === 'number' && nav.maxTouchPoints > 1) {
    return 'ios';
  }
  if (/android/i.test(ua) || platform.includes('android')) return 'android';
  if (platform.includes('mac') || /macintosh|mac os x/i.test(ua)) return 'macos';
  if (platform.includes('win') || /windows/i.test(ua)) return 'windows';
  if (platform.includes('linux') || /linux/i.test(ua)) return 'linux';
  return 'other';
}

export function formatAssetSize(bytes: number | null | undefined): string | null {
  if (typeof bytes !== 'number' || !Number.isFinite(bytes) || bytes <= 0) return null;
  if (bytes < 1024) return `${bytes} B`;
  const kb = bytes / 1024;
  if (kb < 1024) return `${kb.toFixed(0)} KB`;
  const mb = kb / 1024;
  return `${mb.toFixed(1)} MB`;
}

let cachedDownloads: { data: DownloadsInfo; fetchedAt: number } | null = null;
let inFlightDownloads: Promise<DownloadsInfo> | null = null;
const CLIENT_CACHE_TTL_MS = 10 * 60 * 1000;

export function getCachedDownloadsInfo(): DownloadsInfo | null {
  if (!cachedDownloads) return null;
  if (Date.now() - cachedDownloads.fetchedAt > CLIENT_CACHE_TTL_MS) return null;
  return cachedDownloads.data;
}

export async function getDownloadsInfo(force = false): Promise<DownloadsInfo> {
  if (!force) {
    const cached = getCachedDownloadsInfo();
    if (cached) return cached;
  }
  if (inFlightDownloads && !force) {
    return inFlightDownloads;
  }

  const req = fetch('/api/downloads', { cache: 'no-store' })
    .then(async (res) => {
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const data = (await res.json()) as DownloadsInfo;
      cachedDownloads = { data, fetchedAt: Date.now() };
      return data;
    })
    .catch(() => {
      return cachedDownloads?.data ?? getDefaultDownloadsInfo();
    })
    .finally(() => {
      if (inFlightDownloads === req) {
        inFlightDownloads = null;
      }
    });

  inFlightDownloads = req;
  return req;
}

export function prefetchDownloadsInfo(): void {
  if (typeof window === 'undefined') return;
  if (getCachedDownloadsInfo() || inFlightDownloads) return;
  void getDownloadsInfo();
}
