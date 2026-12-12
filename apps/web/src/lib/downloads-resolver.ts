import type { DownloadsInfo, ReleaseAssetDownload } from './downloads';

export interface GitHubAsset {
  name?: unknown;
  browser_download_url?: unknown;
  size?: unknown;
}

export interface GitHubRelease {
  tag_name?: unknown;
  name?: unknown;
  html_url?: unknown;
  draft?: unknown;
  prerelease?: unknown;
  published_at?: unknown;
  assets?: unknown;
}

interface ParsedSemVer {
  major: number;
  minor: number;
  patch: number;
  prerelease: Array<number | string>;
  display: string;
}

const SEMVER_RE =
  /^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?(?:\+[0-9A-Za-z.-]+)?$/;

export function parseSemVer(raw: string): ParsedSemVer | null {
  const trimmed = raw.trim();
  const match = trimmed.match(SEMVER_RE);
  if (!match) return null;
  const major = Number(match[1]);
  const minor = Number(match[2]);
  const patch = Number(match[3]);
  const preRaw = match[4];
  const prerelease: Array<number | string> = preRaw
    ? preRaw.split('.').map((part) => (/^\d+$/.test(part) ? Number(part) : part))
    : [];
  const display = preRaw ? `${major}.${minor}.${patch}-${preRaw}` : `${major}.${minor}.${patch}`;
  return { major, minor, patch, prerelease, display };
}

export function compareSemVer(a: ParsedSemVer, b: ParsedSemVer): number {
  if (a.major !== b.major) return a.major - b.major;
  if (a.minor !== b.minor) return a.minor - b.minor;
  if (a.patch !== b.patch) return a.patch - b.patch;

  if (a.prerelease.length === 0 && b.prerelease.length === 0) return 0;
  if (a.prerelease.length === 0) return 1;
  if (b.prerelease.length === 0) return -1;

  const len = Math.min(a.prerelease.length, b.prerelease.length);
  for (let i = 0; i < len; i++) {
    const left = a.prerelease[i]!;
    const right = b.prerelease[i]!;
    if (left === right) continue;
    if (typeof left === 'number' && typeof right === 'number') {
      return left - right;
    }
    if (typeof left === 'number') return -1;
    if (typeof right === 'number') return 1;
    return left < right ? -1 : 1;
  }
  return a.prerelease.length - b.prerelease.length;
}

export function parseReleaseTagForTrack(
  tag: string,
  track: 'macos' | 'windows',
): { semver: ParsedSemVer; dedicatedTrack: boolean } | null {
  const trimmed = tag.trim();
  const lower = trimmed.toLowerCase();
  const prefix = `${track}-v`;
  if (lower.startsWith(prefix)) {
    const parsed = parseSemVer(trimmed.slice(prefix.length));
    return parsed ? { semver: parsed, dedicatedTrack: true } : null;
  }
  // Legacy monorepo release tags (`vX.Y.Z`) are accepted as fallback; other dedicated
  // track tags (`ios-v*`, `macos-v*` for windows, `nightly`, etc.) are rejected.
  if (lower.startsWith('v')) {
    const parsed = parseSemVer(trimmed.slice(1));
    return parsed ? { semver: parsed, dedicatedTrack: false } : null;
  }
  return null;
}

export function isAllowedGitHubUrl(raw: unknown): raw is string {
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

export function normalizeAssets(rawAssets: unknown): ReleaseAssetDownload[] {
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

export function pickMacAssets(assets: ReleaseAssetDownload[]): {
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

export function pickWindowsAsset(assets: ReleaseAssetDownload[]): ReleaseAssetDownload | null {
  return (
    assets.find((a) => /(windows|win64|win32|win[-_.]).*\.(msi|exe|msix|appx)$/i.test(a.name)) ??
    assets.find((a) => /\.(msi|exe|msix|appx)$/i.test(a.name)) ??
    assets.find((a) => /(windows|win64|win32|win[-_.]).*\.zip$/i.test(a.name)) ??
    null
  );
}

interface CandidateRelease {
  release: GitHubRelease;
  tag: string;
  semver: ParsedSemVer;
  dedicatedTrack: boolean;
  isPrerelease: boolean;
  releaseUrl: string;
  assets: ReleaseAssetDownload[];
  checksumsUrl: string | null;
}

function buildCandidates(
  repo: string,
  releases: GitHubRelease[],
  track: 'macos' | 'windows',
): CandidateRelease[] {
  const out: CandidateRelease[] = [];
  for (const release of releases) {
    if (!release || typeof release !== 'object' || release.draft === true) continue;
    const tag = typeof release.tag_name === 'string' ? release.tag_name.trim() : '';
    if (!tag || /^nightly/i.test(tag)) continue;

    const parsedTag = parseReleaseTagForTrack(tag, track);
    if (!parsedTag) continue;

    const assets = normalizeAssets(release.assets);
    const checksums = assets.find((a) => a.name.toLowerCase() === 'sha256sums.txt') ?? null;
    const releaseUrl = isAllowedGitHubUrl(release.html_url)
      ? release.html_url
      : `https://github.com/${repo}/releases/tag/${encodeURIComponent(tag)}`;

    out.push({
      release,
      tag,
      semver: parsedTag.semver,
      dedicatedTrack: parsedTag.dedicatedTrack,
      isPrerelease: release.prerelease === true || parsedTag.semver.prerelease.length > 0,
      releaseUrl,
      assets,
      checksumsUrl: checksums?.url ?? null,
    });
  }
  return out;
}

function pickBestCandidate(candidates: CandidateRelease[]): CandidateRelease | null {
  if (candidates.length === 0) return null;
  const stable = candidates.filter((c) => !c.isPrerelease);
  const pool = stable.length > 0 ? stable : candidates;
  const sorted = [...pool].sort((a, b) => {
    const cmp = compareSemVer(b.semver, a.semver);
    if (cmp !== 0) return cmp;
    if (a.dedicatedTrack !== b.dedicatedTrack) {
      return a.dedicatedTrack ? -1 : 1;
    }
    return 0;
  });
  return sorted[0] ?? null;
}

export function resolveReleasesToDownloads(
  repo: string,
  releases: GitHubRelease[],
  iosAppUrl: string | null,
  nowIso: string = new Date().toISOString(),
): DownloadsInfo | null {
  const published = releases.filter(
    (r): r is GitHubRelease => Boolean(r) && typeof r === 'object' && r.draft !== true,
  );
  if (published.length === 0) return null;

  const releasesPageUrl = `https://github.com/${repo}/releases`;
  const defaultFallbackUrl = `https://github.com/${repo}/releases/latest`;

  const macCandidates = buildCandidates(repo, published, 'macos').filter(
    (c) => pickMacAssets(c.assets).primary !== null,
  );
  const bestMac = pickBestCandidate(macCandidates);

  const winCandidates = buildCandidates(repo, published, 'windows').filter(
    (c) => pickWindowsAsset(c.assets) !== null,
  );
  const bestWin = pickBestCandidate(winCandidates);

  // Fall back to the newest non-nightly server/legacy release if no release has desktop assets yet
  const fallbackRelease =
    bestMac ??
    pickBestCandidate(buildCandidates(repo, published, 'macos')) ??
    null;

  if (!bestMac && !bestWin && !fallbackRelease) {
    return null;
  }

  const macAssets = bestMac ? pickMacAssets(bestMac.assets) : { primary: null, zip: null };
  const winAsset = bestWin ? pickWindowsAsset(bestWin.assets) : null;
  const displayRelease = bestMac ?? fallbackRelease ?? bestWin;

  return {
    repo,
    releasesPageUrl,
    latestRelease: displayRelease
      ? {
          tag: displayRelease.tag,
          version: displayRelease.semver.display,
          name:
            typeof displayRelease.release.name === 'string' && displayRelease.release.name.trim()
              ? displayRelease.release.name.trim()
              : displayRelease.tag,
          url: displayRelease.releaseUrl,
          publishedAt:
            typeof displayRelease.release.published_at === 'string'
              ? displayRelease.release.published_at
              : null,
          prerelease: displayRelease.isPrerelease,
          checksumsUrl: displayRelease.checksumsUrl,
        }
      : null,
    macos: {
      available: true,
      primary: macAssets.primary,
      zip: macAssets.zip,
      fallbackUrl: bestMac?.releaseUrl ?? fallbackRelease?.releaseUrl ?? defaultFallbackUrl,
    },
    windows: {
      available: Boolean(winAsset),
      primary: winAsset,
      fallbackUrl: bestWin?.releaseUrl ?? fallbackRelease?.releaseUrl ?? defaultFallbackUrl,
    },
    ios: {
      available: Boolean(iosAppUrl),
      appStoreUrl: iosAppUrl,
    },
    resolvedAt: nowIso,
    source: 'github',
  };
}
