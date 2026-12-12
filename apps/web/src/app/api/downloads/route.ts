import { NextResponse } from 'next/server';
import {
  DEFAULT_GITHUB_REPO,
  DEFAULT_IOS_APP_URL,
  type DownloadsInfo,
} from '@/lib/downloads';
import {
  resolveReleasesToDownloads,
  type GitHubRelease,
} from '@/lib/downloads-resolver';

export const dynamic = 'force-dynamic';

const GITHUB_REPO_PATTERN = /^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/;
const SUCCESS_CACHE_TTL_MS = 15 * 60 * 1000;
const FALLBACK_CACHE_TTL_MS = 2 * 60 * 1000;
const GITHUB_TIMEOUT_MS = 4000;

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
  // Query recent releases so independent companion tracks (`macos-v*`) and legacy
  // monorepo releases (`v*` with macOS assets) are resolved cleanly even when newer
  // server-only `v*` releases do not include desktop binaries.
  const listRes = await fetchGitHubJson(`https://api.github.com/repos/${repo}/releases?per_page=30`);
  if (listRes?.status === 200 && Array.isArray(listRes.data)) {
    const parsed = resolveReleasesToDownloads(repo, listRes.data as GitHubRelease[], iosAppUrl);
    if (parsed) {
      return { data: parsed, ok: true };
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

  const inFlight = inFlightFetches.get(cacheKey);
  if (inFlight) {
    return inFlight;
  }

  const promise = resolveDownloadsFromGitHub(repo, iosAppUrl, cached?.lastGood ?? null)
    .then(({ data, ok }) => {
      const ttl = ok ? SUCCESS_CACHE_TTL_MS : FALLBACK_CACHE_TTL_MS;
      releaseCache.set(cacheKey, {
        data,
        expiresAt: Date.now() + ttl,
        lastGood: ok ? data : (cached?.lastGood ?? null),
      });
      return data;
    })
    .finally(() => {
      inFlightFetches.delete(cacheKey);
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
      'Cache-Control': 'public, max-age=300, stale-while-revalidate=600',
    },
  });
}
