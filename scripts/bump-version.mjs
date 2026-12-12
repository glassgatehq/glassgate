#!/usr/bin/env node
import fs from 'node:fs';
import path from 'node:path';

const ROOT = process.cwd();
const args = process.argv.slice(2);
const isCheck = args.includes('--check');

const SEMVER_RE =
  /^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?(?:\+([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?$/;
const IOS_MARKETING_RE = /^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$/;

const VALID_TRACKS = new Set(['server', 'macos', 'ios']);

function parseArgs(argv) {
  let track = null;
  let explicitBuild = null;
  let versionArg = null;

  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--check') continue;
    if (a === '--server' || a === '--macos' || a === '--ios') {
      track = a.slice(2);
      continue;
    }
    if (a === '--track') {
      track = argv[++i] ?? '';
      continue;
    }
    if (a.startsWith('--track=')) {
      track = a.slice('--track='.length);
      continue;
    }
    if (a === '--build') {
      explicitBuild = argv[++i] ?? '';
      continue;
    }
    if (a.startsWith('--build=')) {
      explicitBuild = a.slice('--build='.length);
      continue;
    }
    if (!a.startsWith('-') && !versionArg) {
      versionArg = a;
      continue;
    }
    console.error(`Unknown argument: ${a}`);
    process.exit(1);
  }

  if (track !== null && !VALID_TRACKS.has(track)) {
    console.error(`Invalid --track "${track}". Expected one of: server, macos, ios.`);
    process.exit(1);
  }

  return { track, explicitBuild, versionArg };
}

const { track: requestedTrack, explicitBuild, versionArg } = parseArgs(args);

const serverSyncTargets = [
  {
    file: 'packages/contracts/src/version.ts',
    pattern: /(export const GLASSGATE_VERSION = ')([^']+)(';)/,
  },
  {
    file: 'packages/contracts/src/api-contracts.ts',
    pattern: /(version: options\.version \?\? ')([^']+)(')/,
  },
  {
    file: 'packages/telemetry/src/sanitize.ts',
    pattern: /(export const TELEMETRY_LIB_VERSION = ')([^']+)(';)/,
  },
  {
    file: 'packages/telemetry/src/index.ts',
    pattern: /(version: options\.version \?\? ')([^']+)(')/,
  },
  {
    file: 'packages/telemetry/src/index.ts',
    pattern: /(\n\s*version: ')([^']+)(')/,
  },
  {
    file: 'infra/docker/Dockerfile.node',
    pattern: /(ARG GLASSGATE_VERSION=)([^\s\n]+)/g,
  },
  {
    file: 'infra/docker/Dockerfile.web',
    pattern: /(ARG GLASSGATE_VERSION=)([^\s\n]+)/,
  },
  {
    file: 'CITATION.cff',
    pattern: /(^version:\s*")([^"]+)(")/m,
  },
  {
    file: 'README.md',
    pattern: /(> \*\*Status:\*\* `v)([^`]+)(`)/,
  },
  {
    file: 'apps/firewall/telemetry.py',
    pattern: /("\$lib_version":\s*")([^"]+)(")/,
  },
  {
    file: 'apps/firewall/telemetry.py',
    pattern: /("version":\s*")([^"]+)(")/,
  },
];

const serverExtraTestTargets = [
  { file: 'tests/integration/telemetry.test.ts', pattern: /(version: ')([^']+)(')/g },
  { file: 'packages/telemetry/test/telemetry.test.ts', pattern: /(version: ')([^']+)(')/g },
  { file: 'packages/contracts/test/api-contracts.test.ts', pattern: /(version: ')([^']+)(')/g },
];

const macosSyncTargets = [
  {
    file: 'apps/macos/Sources/Core/Models.swift',
    pattern: /(public let glassgateVersion = ")([^"]+)(")/,
  },
];

const iosSyncTargets = [
  {
    file: 'apps/ios/Glassgate/GlassgateClient.swift',
    pattern: /(public let glassgateIOSFallbackVersion = ")([^"]+)(")/,
  },
];

function readServerVersion() {
  const pkgPath = path.join(ROOT, 'package.json');
  const pkg = JSON.parse(fs.readFileSync(pkgPath, 'utf8'));
  const ver = String(pkg.version ?? '').trim();
  if (!SEMVER_RE.test(ver)) {
    throw new Error(`Invalid server version in package.json: "${ver}"`);
  }
  return { ver, pkg, pkgPath };
}

function readMacosVersion() {
  const versionPath = path.join(ROOT, 'apps/macos/VERSION');
  if (!fs.existsSync(versionPath)) {
    throw new Error('Missing apps/macos/VERSION');
  }
  const ver = fs.readFileSync(versionPath, 'utf8').trim();
  if (!SEMVER_RE.test(ver)) {
    throw new Error(`Invalid macOS version in apps/macos/VERSION: "${ver}"`);
  }
  return { ver, versionPath };
}

function readIosVersion() {
  const ymlPath = path.join(ROOT, 'apps/ios/project.yml');
  if (!fs.existsSync(ymlPath)) {
    throw new Error('Missing apps/ios/project.yml');
  }
  const content = fs.readFileSync(ymlPath, 'utf8');
  const mVer = content.match(/^(\s*MARKETING_VERSION:\s*")([^"]+)(")/m);
  const mBuild = content.match(/^(\s*CURRENT_PROJECT_VERSION:\s*")([^"]+)(")/m);
  if (!mVer) {
    throw new Error('MARKETING_VERSION not found in apps/ios/project.yml');
  }
  if (!mBuild) {
    throw new Error('CURRENT_PROJECT_VERSION not found in apps/ios/project.yml');
  }
  const ver = mVer[2].trim();
  const build = mBuild[2].trim();
  if (!IOS_MARKETING_RE.test(ver)) {
    throw new Error(`Invalid iOS MARKETING_VERSION in apps/ios/project.yml: "${ver}" (expected MAJOR.MINOR.PATCH)`);
  }
  if (!/^\d+$/.test(build)) {
    throw new Error(`Invalid iOS CURRENT_PROJECT_VERSION in apps/ios/project.yml: "${build}"`);
  }
  return { ver, build, ymlPath, content };
}

function checkTargets(trackName, expectedVersion, targets) {
  const mismatches = [];
  for (const target of targets) {
    const abs = path.join(ROOT, target.file);
    if (!fs.existsSync(abs)) {
      mismatches.push(`[${trackName}] ${target.file}: file missing`);
      continue;
    }
    const content = fs.readFileSync(abs, 'utf8');
    if (target.pattern.flags.includes('g')) {
      const rx = new RegExp(target.pattern.source, target.pattern.flags);
      const matches = [...content.matchAll(rx)];
      if (matches.length === 0) {
        mismatches.push(`[${trackName}] ${target.file}: version pattern not found`);
      } else {
        for (const match of matches) {
          if (match[2] !== expectedVersion) {
            mismatches.push(`[${trackName}] ${target.file}: expected "${expectedVersion}", found "${match[2]}"`);
          }
        }
      }
    } else {
      const rx = new RegExp(target.pattern.source, target.pattern.flags);
      const match = content.match(rx);
      if (!match) {
        mismatches.push(`[${trackName}] ${target.file}: version pattern not found`);
      } else if (match[2] !== expectedVersion) {
        mismatches.push(`[${trackName}] ${target.file}: expected "${expectedVersion}", found "${match[2]}"`);
      }
    }
  }
  return mismatches;
}

function applyReplacements(targets, nextVersion) {
  for (const target of targets) {
    const abs = path.join(ROOT, target.file);
    if (!fs.existsSync(abs)) continue;
    const content = fs.readFileSync(abs, 'utf8');
    const updated = content.replace(target.pattern, (...cbArgs) => {
      const p1 = cbArgs[1];
      const p3 = typeof cbArgs[3] === 'string' ? cbArgs[3] : '';
      return `${p1}${nextVersion}${p3}`;
    });
    if (updated !== content) {
      fs.writeFileSync(abs, updated);
    }
  }
}

function scaffoldChangelog(headingKey) {
  const today = new Date().toISOString().slice(0, 10);
  const changelogPath = path.join(ROOT, 'CHANGELOG.md');
  if (!fs.existsSync(changelogPath)) return;
  const changelog = fs.readFileSync(changelogPath, 'utf8');
  if (changelog.includes('## [Unreleased]') && !changelog.includes(`## [${headingKey}]`)) {
    const updatedChangelog = changelog.replace(
      '## [Unreleased]',
      `## [Unreleased]\n\n## [${headingKey}] - ${today}`,
    );
    fs.writeFileSync(changelogPath, updatedChangelog);
  }
}

if (isCheck) {
  const tracksToCheck = requestedTrack ? [requestedTrack] : ['server', 'macos', 'ios'];
  const mismatches = [];
  const summary = [];

  for (const t of tracksToCheck) {
    try {
      if (t === 'server') {
        const { ver } = readServerVersion();
        mismatches.push(...checkTargets('server', ver, serverSyncTargets));
        summary.push(`  server: ${ver} (package.json)`);
      } else if (t === 'macos') {
        const { ver } = readMacosVersion();
        mismatches.push(...checkTargets('macos', ver, macosSyncTargets));
        summary.push(`  macos:  ${ver} (apps/macos/VERSION)`);
      } else if (t === 'ios') {
        const { ver, build } = readIosVersion();
        mismatches.push(...checkTargets('ios', ver, iosSyncTargets));
        summary.push(`  ios:    ${ver} (apps/ios/project.yml, build ${build})`);
      }
    } catch (err) {
      mismatches.push(`[${t}] ${err instanceof Error ? err.message : String(err)}`);
    }
  }

  if (mismatches.length > 0) {
    console.error(`Version consistency check failed (${mismatches.length} issue(s)):`);
    for (const m of mismatches) console.error(`  - ${m}`);
    process.exit(1);
  }
  console.log('Version consistency check passed:');
  for (const line of summary) console.log(line);
  process.exit(0);
}

const track = requestedTrack ?? 'server';
const rawVersion = (versionArg ?? '').trim();
const cleanedVersion = rawVersion.replace(/^(?:macos-|ios-)?v/i, '');

if (!cleanedVersion || !SEMVER_RE.test(cleanedVersion)) {
  console.error('Usage: node scripts/bump-version.mjs [--track server|macos|ios] <semver> [--build <N>] | --check');
  console.error('Examples:');
  console.error('  pnpm release:bump 0.3.1                 # Server & Web track (tag v0.3.1)');
  console.error('  pnpm release:bump:macos 0.3.1           # macOS Companion track (tag macos-v0.3.1)');
  console.error('  pnpm release:bump:ios 0.4.0             # iOS Companion track (tag ios-v0.4.0)');
  console.error('  pnpm release:check                      # Verify all 3 release tracks');
  process.exit(1);
}

if (track === 'server') {
  const { ver: currentVersion, pkg, pkgPath } = readServerVersion();
  pkg.version = cleanedVersion;
  fs.writeFileSync(pkgPath, `${JSON.stringify(pkg, null, 2)}\n`);
  applyReplacements([...serverSyncTargets, ...serverExtraTestTargets], cleanedVersion);

  const today = new Date().toISOString().slice(0, 10);
  const citationPath = path.join(ROOT, 'CITATION.cff');
  if (fs.existsSync(citationPath)) {
    const citation = fs.readFileSync(citationPath, 'utf8');
    const updatedCitation = citation.replace(/(^date-released:\s*")([^"]+)(")/m, `$1${today}$3`);
    if (updatedCitation !== citation) {
      fs.writeFileSync(citationPath, updatedCitation);
    }
  }

  scaffoldChangelog(cleanedVersion);
  console.log(`Bumped Glassgate server version: ${currentVersion} -> ${cleanedVersion}`);
  console.log('Review CHANGELOG.md, commit changes, and tag on main with:');
  console.log(`  git tag -s v${cleanedVersion} -m "Glassgate v${cleanedVersion}" && git push origin v${cleanedVersion}`);
} else if (track === 'macos') {
  const { ver: currentVersion, versionPath } = readMacosVersion();
  fs.writeFileSync(versionPath, `${cleanedVersion}\n`);
  applyReplacements(macosSyncTargets, cleanedVersion);
  scaffoldChangelog(`macos-${cleanedVersion}`);

  console.log(`Bumped Glassgate macOS Companion version: ${currentVersion} -> ${cleanedVersion}`);
  console.log('Review CHANGELOG.md, commit changes, and tag on main with:');
  console.log(
    `  git tag -s macos-v${cleanedVersion} -m "Glassgate for Mac v${cleanedVersion}" && git push origin macos-v${cleanedVersion}`,
  );
} else if (track === 'ios') {
  if (!IOS_MARKETING_RE.test(cleanedVersion)) {
    console.error(
      `Invalid iOS marketing version "${cleanedVersion}". App Store Connect requires strict MAJOR.MINOR.PATCH (e.g. 0.4.0). For TestFlight betas, keep MARKETING_VERSION as MAJOR.MINOR.PATCH and increment the build number or tag ios-v0.4.0-beta.1.`,
    );
    process.exit(1);
  }
  const { ver: currentVersion, build: currentBuild, ymlPath, content } = readIosVersion();
  let nextBuild;
  if (explicitBuild !== null) {
    if (!/^[1-9]\d*$/.test(explicitBuild)) {
      console.error(`Invalid --build "${explicitBuild}". Expected a positive integer.`);
      process.exit(1);
    }
    nextBuild = explicitBuild;
  } else {
    nextBuild = String(Number(currentBuild) + 1);
  }

  let updatedYml = content.replace(/^(\s*MARKETING_VERSION:\s*")([^"]+)(")/m, `$1${cleanedVersion}$3`);
  updatedYml = updatedYml.replace(/^(\s*CURRENT_PROJECT_VERSION:\s*")([^"]+)(")/m, `$1${nextBuild}$3`);
  fs.writeFileSync(ymlPath, updatedYml);
  applyReplacements(iosSyncTargets, cleanedVersion);
  scaffoldChangelog(`ios-${cleanedVersion}`);

  console.log(`Bumped Glassgate iOS Companion version: ${currentVersion} (build ${currentBuild}) -> ${cleanedVersion} (build ${nextBuild})`);
  console.log('If developing locally in Xcode, regenerate the project: cd apps/ios && xcodegen generate');
  console.log('Review CHANGELOG.md, commit changes, and tag on main with:');
  console.log(
    `  git tag -s ios-v${cleanedVersion} -m "Glassgate for iOS v${cleanedVersion}" && git push origin ios-v${cleanedVersion}`,
  );
}
