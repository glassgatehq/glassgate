import { NextResponse } from 'next/server';
import {
  DEFAULT_GITHUB_REPO,
  DEFAULT_IOS_APP_URL,
  type DownloadsInfo,
  type ReleaseAssetDownload,
} from '@/lib/downloads';

export const dynamic = 'force-dynamic';

const GITHUB_REPO_PATTERN = /^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/;
const SUCCESS_CACHE_TTL_MS = 15 * 60 * 1000;
const FALLBACK_CACHE_TTL_MS = 2 * 60 * 1000;
const GITHUB_TIMEOUT_MS = 4000;

interface GitHubAsset {
  name?: unknown;
  browser_download_url?: unknown;
  size?: unknown;
}

interface GitHubRelease {
  tag_name?: unknown;
  name?: unknown;
  html_url?: unknown;
  draft?: unknown;
  prerelease?: unknown;
  published_at?: unknown;
  assets?: unknown;
}

interface CacheEntry {
  data: DownloadsInfo;
  expiresAt: number;
  lastGood: DownloadsInfo | null;
}

const releaseCache = new Map<string, CacheEntry>();
const inFlightFetches = new Map<string, Promise<DownloadsInfo>>();

function resolveRepo(): string {
  const configured = process.env.GLASSGATE_GITHUB_REPO?.trim();
  if (configured && GITHUB_REPO_PATTERN.test(configured)) {
    return configured;
  }
  return DEFAULT_GITHUB_REPO;
}

function resolveIosAppUrl(): string | null {
  const raw = process.env.GLASSGATE_IOS_APP_URL;
  if (raw === undefined) {
    return DEFAULT_IOS_APP_URL;
  }
  const trimmed = raw.trim();
  if (!trimmed) {
    return DEFAULT_IOS_APP_URL;
  }
  const lowered = trimmed.toLowerCase();
  if (lowered === 'none' || lowered === 'false' || lowered === 'off' || lowered === 'disabled') {
    return null;
  }
  try {
    const parsed = new URL(trimmed);
    if (parsed.protocol === 'https:') {
      return parsed.toString();
    }
  } catch {
    // fall through to default on malformed override
  }
  return DEFAULT_IOS_APP_URL;
}

function isAllowedGitHubUrl(raw: unknown): raw is string {
  if (typeof raw !== 'string' || !raw.trim()) return false;
  try {
    const parsed = new URL(raw.trim());
    if (parsed.protocol !== 'https:') return false;
    const host = parsed.hostname.toLowerCase();
    return host === 'github.com' || host.endsWith('.githubusercontent.com');
  } catch {
    return false;
  }
}

function normalizeAssets(rawAssets: unknown): ReleaseAssetDownload[] {
  if (!Array.isArray(rawAssets)) return [];
  const results: ReleaseAssetDownload[] = [];
  for (const item of rawAssets) {
    if (!item || typeof item !== 'object') continue;
    const asset = item as GitHubAsset;
    const name = typeof asset.name === 'string' ? asset.name.trim() : '';
    if (!name || !isAllowedGitHubUrl(asset.browser_download_url)) continue;
    const sizeBytes =
      typeof asset.size === 'number' && Number.isFinite(asset.size) && asset.size > 0
        ? asset.size
        : null;
    results.push({
      name,
      url: asset.browser_download_url,
      sizeBytes,
    });
  }
  return results;
}

function pickMacAssets(assets: ReleaseAssetDownload[]): {
  primary: ReleaseAssetDownload | null;
  zip: ReleaseAssetDownload | null;
} {
  const dmg =
    assets.find((a) => /macos.*universal.*\.dmg$/i.test(a.name)) ??
    assets.find((a) => /\.dmg$/i.test(a.name)) ??
    null;
  const pkg = assets.find((a) => /(macos|darwin|osx).*\.pkg$/i.test(a.name)) ?? null;
  const zip =
    assets.find((a) => /macos.*universal.*\.zip$/i.test(a.name)) ??
    assets.find((a) => /(macos|darwin|osx).*\.zip$/i.test(a.name)) ??
    null;

  return {
    primary: dmg ?? pkg ?? zip,
    zip,
  };
}

function pickWindowsAsset(assets: ReleaseAssetDownload[]): ReleaseAssetDownload | null {
  return (
    assets.find((a) => /(windows|win64|win32|win[-_.]).*\.(msi|exe|msix|appx)$/i.test(a.name)) ??
    assets.find((a) => /\.(msi|exe|msix|appx)$/i.test(a.name)) ??
    assets.find((a) => /(windows|win64|win32|win[-_.]).*\.zip$/i.test(a.name)) ??
    null
  );
}

function buildFallbackDownloads(repo: string, iosAppUrl: string | null): DownloadsInfo {
  const releasesPageUrl = `https://github.com/${repo}/releases`;
  const latestUrl = `https://github.com/${repo}/releases/latest`;
  return {
    repo,
    releasesPageUrl,
    latestRelease: null,
    macos: {
      available: true,
      primary: null,
      zip: null,
      fallbackUrl: latestUrl,
    },
    windows: {
      available: false,
      primary: null,
      fallbackUrl: latestUrl,
    },
    ios: {
      available: Boolean(iosAppUrl),
      appStoreUrl: iosAppUrl,
    },
    resolvedAt: new Date().toISOString(),
    source: 'fallback',
  };
}

function parseReleaseToDownloads(
  repo: string,
  release: GitHubRelease,
  iosAppUrl: string | null,
): DownloadsInfo | null {
  const tag = typeof release.tag_name === 'string' ? release.tag_name.trim() : '';
  if (!tag) return null;

  const releasesPageUrl = `https://github.com/${repo}/releases`;
  const fallbackUrl = `https://github.com/${repo}/releases/latest`;
  const releaseUrl = isAllowedGitHubUrl(release.html_url)
    ? release.html_url
    : `https://github.com/${repo}/releases/tag/${encodeURIComponent(tag)}`;

  const assets = normalizeAssets(release.assets);
  const checksums = assets.find((a) => a.name.toLowerCase() === 'sha256sums.txt') ?? null;
  const mac = pickMacAssets(assets);
  const win = pickWindowsAsset(assets);

  return {
    repo,
    releasesPageUrl,
    latestRelease: {
      tag,
      version: tag.replace(/^v/i, ''),
      name: typeof release.name === 'string' && release.name.trim() ? release.name.trim() : tag,
      url: releaseUrl,
      publishedAt: typeof release.published_at === 'string' ? release.published_at : null,
      prerelease: release.prerelease === true,
      checksumsUrl: checksums?.url ?? null,
    },
    macos: {
      available: true,
      primary: mac.primary,
      zip: mac.zip,
      fallbackUrl: releaseUrl || fallbackUrl,
    },
    windows: {
      available: Boolean(win),
      primary: win,
      fallbackUrl: releaseUrl || fallbackUrl,
    },
    ios: {
      available: Boolean(iosAppUrl),
      appStoreUrl: iosAppUrl,
    },
    resolvedAt: new Date().toISOString(),
    source: 'github',
  };
}

async function fetchGitHubJson(url: string): Promise<{ status: number; data: unknown } | null> {
  const headers: Record<string, string> = {
    Accept: 'application/vnd.github+json',
    'User-Agent': 'glassgate-web',
    'X-GitHub-Api-Version': '2022-11-28',
  };
  const ghToken = process.env.GITHUB_TOKEN?.trim();
  if (ghToken) {
    headers.Authorization = `Bearer ${ghToken}`;
  }

  try {
    const res = await fetch(url, {
      headers,
      cache: 'no-store',
      signal: AbortSignal.timeout(GITHUB_TIMEOUT_MS),
    });
    if (!res.ok) {
      return { status: res.status, data: null };
    }
    const data = (await res.json()) as unknown;
    return { status: res.status, data };
  } catch {
    return null;
  }
}

async function resolveDownloadsFromGitHub(
  repo: string,
  iosAppUrl: string | null,
  previousGood: DownloadsInfo | null,
): Promise<{ data: DownloadsInfo; ok: boolean }> {
  // Prefer official latest stable release
  const latestRes = await fetchGitHubJson(`https://api.github.com/repos/${repo}/releases/latest`);
  if (latestRes?.status === 200 && latestRes.data && typeof latestRes.data === 'object') {
    const parsed = parseReleaseToDownloads(repo, latestRes.data as GitHubRelease, iosAppUrl);
    if (parsed) {
      return { data: parsed, ok: true };
    }
  }

  // If no stable release exists yet (404), fall back to the newest published pre-release (skipping nightly)
  if (latestRes?.status === 404) {
    const listRes = await fetchGitHubJson(`https://api.github.com/repos/${repo}/releases?per_page=10`);
    if (listRes?.status === 200 && Array.isArray(listRes.data)) {
      const releases = listRes.data.filter(
        (r): r is GitHubRelease =>
          Boolean(r) && typeof r === 'object' && (r as GitHubRelease).draft !== true,
      );
      const nonNightly =
        releases.find((r) => typeof r.tag_name === 'string' && !/^nightly/i.test(r.tag_name.trim())) ??
        releases[0];
      if (nonNightly) {
        const parsed = parseReleaseToDownloads(repo, nonNightly, iosAppUrl);
        if (parsed) {
          return { data: parsed, ok: true };
        }
      }
    }
  }

  if (previousGood) {
    return {
      data: {
        ...previousGood,
        ios: {
          available: Boolean(iosAppUrl),
          appStoreUrl: iosAppUrl,
        },
      },
      ok: false,
    };
  }

  return {
    data: buildFallbackDownloads(repo, iosAppUrl),
    ok: false,
  };
}

async function getDownloadsPayload(repo: string, iosAppUrl: string | null): Promise<DownloadsInfo> {
  const cacheKey = `${repo}|${iosAppUrl ?? ''}`;
  const now = Date.now();
  const cached = releaseCache.get(cacheKey);
  if (cached && cached.expiresAt > now) {
    return cached.data;
  }

  const existingFlight = inFlightFetches.get(cacheKey);
  if (existingFlight) {
    return existingFlight;
  }

  const promise = resolveDownloadsFromGitHub(repo, iosAppUrl, cached?.lastGood ?? null)
    .then(({ data, ok }) => {
      releaseCache.set(cacheKey, {
        data,
        expiresAt: Date.now() + (ok ? SUCCESS_CACHE_TTL_MS : FALLBACK_CACHE_TTL_MS),
        lastGood: ok ? data : (cached?.lastGood ?? null),
      });
      return data;
    })
    .finally(() => {
      if (inFlightFetches.get(cacheKey) === promise) {
        inFlightFetches.delete(cacheKey);
      }
    });

  inFlightFetches.set(cacheKey, promise);
  return promise;
}

export async function GET() {
  const repo = resolveRepo();
  const iosAppUrl = resolveIosAppUrl();
  const payload = await getDownloadsPayload(repo, iosAppUrl);

  return NextResponse.json(payload, {
    headers: {
      'Cache-Control': 'private, max-age=300, stale-while-revalidate=900',
    },
  });
}
