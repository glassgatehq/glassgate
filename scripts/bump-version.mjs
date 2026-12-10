#!/usr/bin/env node
import fs from 'node:fs';
import path from 'node:path';

const ROOT = process.cwd();
const args = process.argv.slice(2);
const isCheck = args.includes('--check');
const targetVersion = args.find((a) => !a.startsWith('-'));

const SEMVER_RE = /^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?(?:\+([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?$/;

const rootPkgPath = path.join(ROOT, 'package.json');
const rootPkg = JSON.parse(fs.readFileSync(rootPkgPath, 'utf8'));
const currentVersion = String(rootPkg.version ?? '').trim();

if (!SEMVER_RE.test(currentVersion)) {
  console.error(`Invalid current version in package.json: "${currentVersion}"`);
  process.exit(1);
}

const syncTargets = [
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
  {
    file: 'apps/ios/Glassgate/GlassgateClient.swift',
    pattern: /(public static let appVersion = ")([^"]+)(")/,
  },
  {
    file: 'apps/ios/Glassgate/GlassgateTelemetry.swift',
    pattern: /("\$lib_version":\s*")([^"]+)(")/,
  },
  {
    file: 'apps/ios/Glassgate/GlassgateTelemetry.swift',
    pattern: /("version":\s*")([^"]+)(")/,
  },
  {
    file: 'apps/macos/Sources/Core/Models.swift',
    pattern: /(public let glassgateVersion = ")([^"]+)(")/,
  },
  {
    file: 'apps/macos/Sources/Core/MacAppUpdater.swift',
    pattern: /(GlassgateSemVer\(currentVersionString\) \?\? GlassgateSemVer\(")([^"]+)("\)!)/,
  },
  {
    file: 'apps/macos/bundle.sh',
    pattern: /(PKG_VERSION=")([^"]+)(")/,
  },
  {
    file: 'apps/macos/Sources/Core/MacTelemetry.swift',
    pattern: /("\$lib_version":\s*")([^"]+)(")/,
  },
  {
    file: 'apps/macos/Sources/Core/MacTelemetry.swift',
    pattern: /("version":\s*")([^"]+)(")/,
  },
];

if (isCheck) {
  const mismatches = [];
  for (const target of syncTargets) {
    const abs = path.join(ROOT, target.file);
    if (!fs.existsSync(abs)) {
      mismatches.push(`${target.file}: file missing`);
      continue;
    }
    const content = fs.readFileSync(abs, 'utf8');
    if (target.pattern.flags.includes('g')) {
      const rx = new RegExp(target.pattern.source, target.pattern.flags);
      const matches = [...content.matchAll(rx)];
      if (matches.length === 0) {
        mismatches.push(`${target.file}: version pattern not found`);
      } else {
        for (const match of matches) {
          if (match[2] !== currentVersion) {
            mismatches.push(`${target.file}: expected "${currentVersion}", found "${match[2]}"`);
          }
        }
      }
    } else {
      const rx = new RegExp(target.pattern.source, target.pattern.flags);
      const match = content.match(rx);
      if (!match) {
        mismatches.push(`${target.file}: version pattern not found`);
      } else if (match[2] !== currentVersion) {
        mismatches.push(`${target.file}: expected "${currentVersion}", found "${match[2]}"`);
      }
    }
  }
  if (mismatches.length > 0) {
    console.error(`Version consistency check failed (${mismatches.length} issue(s)):`);
    for (const m of mismatches) console.error(`  - ${m}`);
    process.exit(1);
  }
  console.log(`Version consistency check passed (all targets at ${currentVersion}).`);
  process.exit(0);
}

if (!targetVersion || !SEMVER_RE.test(targetVersion)) {
  console.error('Usage: node scripts/bump-version.mjs <semver> | --check');
  console.error('Example: node scripts/bump-version.mjs 0.1.0');
  process.exit(1);
}

const nextVersion = targetVersion.replace(/^v/i, '');

rootPkg.version = nextVersion;
fs.writeFileSync(rootPkgPath, `${JSON.stringify(rootPkg, null, 2)}\n`);

const extraTestTargets = [
  { file: 'tests/integration/telemetry.test.ts', pattern: /(version: ')([^']+)(')/g },
  { file: 'packages/telemetry/test/telemetry.test.ts', pattern: /(version: ')([^']+)(')/g },
  { file: 'packages/contracts/test/api-contracts.test.ts', pattern: /(version: ')([^']+)(')/g },
  { file: 'apps/ios/GlassgateTests/GlassgateTests.swift', pattern: /(XCTAssertEqual\(GlassgateClient\.appVersion,\s*")([^"]+)("\))/g },
];

for (const target of [...syncTargets, ...extraTestTargets]) {
  const abs = path.join(ROOT, target.file);
  if (!fs.existsSync(abs)) continue;
  const content = fs.readFileSync(abs, 'utf8');
  const updated = content.replace(target.pattern, (...args) => {
    const p1 = args[1];
    const p3 = typeof args[3] === 'string' ? args[3] : '';
    return `${p1}${nextVersion}${p3}`;
  });
  if (updated !== content) {
    fs.writeFileSync(abs, updated);
  }
}

const today = new Date().toISOString().slice(0, 10);

const citationPath = path.join(ROOT, 'CITATION.cff');
if (fs.existsSync(citationPath)) {
  const citation = fs.readFileSync(citationPath, 'utf8');
  const updatedCitation = citation.replace(/(^date-released:\s*")([^"]+)(")/m, `$1${today}$3`);
  if (updatedCitation !== citation) {
    fs.writeFileSync(citationPath, updatedCitation);
  }
}

const changelogPath = path.join(ROOT, 'CHANGELOG.md');
if (fs.existsSync(changelogPath)) {
  const changelog = fs.readFileSync(changelogPath, 'utf8');
  if (changelog.includes('## [Unreleased]') && !changelog.includes(`## [${nextVersion}]`)) {
    const updatedChangelog = changelog.replace(
      '## [Unreleased]',
      `## [Unreleased]\n\n## [${nextVersion}] - ${today}`,
    );
    fs.writeFileSync(changelogPath, updatedChangelog);
  }
}

console.log(`Bumped Glassgate version: ${currentVersion} -> ${nextVersion}`);
console.log('Review CHANGELOG.md, commit changes, and tag with:');
console.log(`  git tag v${nextVersion} && git push origin main v${nextVersion}`);
