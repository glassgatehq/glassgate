import { describe, expect, it } from 'vitest';
import {
  compareSemVer,
  parseReleaseTagForTrack,
  parseSemVer,
  resolveReleasesToDownloads,
  type GitHubRelease,
} from '../../apps/web/src/lib/downloads-resolver';

const REPO = 'glassgatehq/glassgate';
const IOS_URL = 'https://apps.apple.com/us/app/glassgate-companion/id6843949859';
const FIXED_NOW = '2026-12-12T18:00:00.000Z';

describe('downloads-resolver (independent release tracks)', () => {
  it('parses SemVer and track-scoped tags correctly', () => {
    const macStable = parseReleaseTagForTrack('macos-v0.4.0', 'macos');
    expect(macStable).toEqual({
      semver: parseSemVer('0.4.0'),
      dedicatedTrack: true,
    });

    const macBeta = parseReleaseTagForTrack('macos-v0.4.1-beta.2', 'macos');
    expect(macBeta?.semver.display).toBe('0.4.1-beta.2');
    expect(macBeta?.dedicatedTrack).toBe(true);

    const legacy = parseReleaseTagForTrack('v0.3.0', 'macos');
    expect(legacy?.semver.display).toBe('0.3.0');
    expect(legacy?.dedicatedTrack).toBe(false);

    expect(parseReleaseTagForTrack('ios-v0.9.0', 'macos')).toBeNull();
    expect(parseReleaseTagForTrack('nightly', 'macos')).toBeNull();
    expect(parseReleaseTagForTrack('macos-nightly', 'macos')).toBeNull();

    expect(compareSemVer(parseSemVer('0.4.0-beta.2')!, parseSemVer('0.4.0-beta.10')!)).toBeLessThan(0);
    expect(compareSemVer(parseSemVer('0.4.0-rc.1')!, parseSemVer('0.4.0')!)).toBeLessThan(0);
  });

  it('keeps working macOS downloads when newer server-only v* releases have no desktop assets', () => {
    const releases: GitHubRelease[] = [
      {
        tag_name: 'v0.3.1',
        name: 'Glassgate v0.3.1',
        html_url: `https://github.com/${REPO}/releases/tag/v0.3.1`,
        draft: false,
        prerelease: false,
        published_at: '2026-12-14T10:00:00Z',
        assets: [],
      },
      {
        tag_name: 'v0.3.0',
        name: 'Glassgate v0.3.0',
        html_url: `https://github.com/${REPO}/releases/tag/v0.3.0`,
        draft: false,
        prerelease: false,
        published_at: '2026-12-12T05:00:00Z',
        assets: [
          {
            name: 'Glassgate-0.3.0-macos-universal.dmg',
            browser_download_url: `https://github.com/${REPO}/releases/download/v0.3.0/Glassgate-0.3.0-macos-universal.dmg`,
            size: 14_000_000,
          },
          {
            name: 'Glassgate-0.3.0-macos-universal.zip',
            browser_download_url: `https://github.com/${REPO}/releases/download/v0.3.0/Glassgate-0.3.0-macos-universal.zip`,
            size: 13_500_000,
          },
          {
            name: 'SHA256SUMS.txt',
            browser_download_url: `https://github.com/${REPO}/releases/download/v0.3.0/SHA256SUMS.txt`,
            size: 256,
          },
        ],
      },
    ];

    const resolved = resolveReleasesToDownloads(REPO, releases, IOS_URL, FIXED_NOW);
    expect(resolved).not.toBeNull();
    expect(resolved?.latestRelease?.tag).toBe('v0.3.0');
    expect(resolved?.latestRelease?.version).toBe('0.3.0');
    expect(resolved?.macos.primary?.name).toBe('Glassgate-0.3.0-macos-universal.dmg');
    expect(resolved?.macos.zip?.name).toBe('Glassgate-0.3.0-macos-universal.zip');
    expect(resolved?.latestRelease?.checksumsUrl).toBe(
      `https://github.com/${REPO}/releases/download/v0.3.0/SHA256SUMS.txt`,
    );
  });

  it('prefers dedicated macos-v* stable releases and ignores prereleases, nightly, ios-v*, and untrusted hosts', () => {
    const releases: GitHubRelease[] = [
      {
        tag_name: 'nightly',
        name: 'Glassgate Nightly',
        html_url: `https://github.com/${REPO}/releases/tag/nightly`,
        draft: false,
        prerelease: true,
        assets: [
          {
            name: 'Glassgate-nightly-macos-universal.dmg',
            browser_download_url: `https://github.com/${REPO}/releases/download/nightly/Glassgate-nightly-macos-universal.dmg`,
            size: 10_000_000,
          },
        ],
      },
      {
        tag_name: 'ios-v1.0.0',
        name: 'Glassgate iOS v1.0.0',
        html_url: `https://github.com/${REPO}/releases/tag/ios-v1.0.0`,
        draft: false,
        prerelease: false,
        assets: [
          {
            name: 'Glassgate-1.0.0-macos-universal.dmg',
            browser_download_url: `https://github.com/${REPO}/releases/download/ios-v1.0.0/Glassgate-1.0.0-macos-universal.dmg`,
            size: 10_000_000,
          },
        ],
      },
      {
        tag_name: 'macos-v0.5.0',
        name: 'Untrusted host release',
        html_url: `https://github.com/${REPO}/releases/tag/macos-v0.5.0`,
        draft: false,
        prerelease: false,
        assets: [
          {
            name: 'Glassgate-0.5.0-macos-universal.dmg',
            browser_download_url: 'https://evil.example.invalid/Glassgate-0.5.0-macos-universal.dmg',
            size: 10_000_000,
          },
        ],
      },
      {
        tag_name: 'macos-v0.4.0-beta.1',
        name: 'Glassgate for Mac v0.4.0-beta.1',
        html_url: `https://github.com/${REPO}/releases/tag/macos-v0.4.0-beta.1`,
        draft: false,
        prerelease: true,
        assets: [
          {
            name: 'Glassgate-0.4.0-beta.1-macos-universal.dmg',
            browser_download_url: `https://github.com/${REPO}/releases/download/macos-v0.4.0-beta.1/Glassgate-0.4.0-beta.1-macos-universal.dmg`,
            size: 15_000_000,
          },
        ],
      },
      {
        tag_name: 'macos-v0.3.1',
        name: 'Glassgate for Mac v0.3.1',
        html_url: `https://github.com/${REPO}/releases/tag/macos-v0.3.1`,
        draft: false,
        prerelease: false,
        published_at: '2026-12-15T12:00:00Z',
        assets: [
          {
            name: 'Glassgate-0.3.1-macos-universal.dmg',
            browser_download_url: `https://github.com/${REPO}/releases/download/macos-v0.3.1/Glassgate-0.3.1-macos-universal.dmg`,
            size: 14_500_000,
          },
          {
            name: 'Glassgate-0.3.1-macos-universal.zip',
            browser_download_url: `https://github.com/${REPO}/releases/download/macos-v0.3.1/Glassgate-0.3.1-macos-universal.zip`,
            size: 13_900_000,
          },
          {
            name: 'SHA256SUMS.txt',
            browser_download_url: `https://github.com/${REPO}/releases/download/macos-v0.3.1/SHA256SUMS.txt`,
            size: 256,
          },
        ],
      },
      {
        tag_name: 'v0.3.0',
        name: 'Glassgate v0.3.0',
        html_url: `https://github.com/${REPO}/releases/tag/v0.3.0`,
        draft: false,
        prerelease: false,
        assets: [
          {
            name: 'Glassgate-0.3.0-macos-universal.dmg',
            browser_download_url: `https://github.com/${REPO}/releases/download/v0.3.0/Glassgate-0.3.0-macos-universal.dmg`,
            size: 14_000_000,
          },
        ],
      },
    ];

    const resolved = resolveReleasesToDownloads(REPO, releases, IOS_URL, FIXED_NOW);
    expect(resolved?.latestRelease?.tag).toBe('macos-v0.3.1');
    expect(resolved?.latestRelease?.version).toBe('0.3.1');
    expect(resolved?.macos.primary?.name).toBe('Glassgate-0.3.1-macos-universal.dmg');
    expect(resolved?.macos.zip?.name).toBe('Glassgate-0.3.1-macos-universal.zip');
    expect(resolved?.ios.available).toBe(true);
  });
});
