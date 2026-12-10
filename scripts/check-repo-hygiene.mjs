#!/usr/bin/env node
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';

const ROOT = process.cwd();
const errors = [];

// 1. Verify LICENSE and NOTICE at repository root
const licensePath = path.join(ROOT, 'LICENSE');
if (!fs.existsSync(licensePath)) {
  errors.push('Missing LICENSE file at repository root.');
} else {
  const licText = fs.readFileSync(licensePath, 'utf8');
  if (
    !licText.includes('GNU AFFERO GENERAL PUBLIC LICENSE') ||
    !licText.includes('Version 3, 19 November 2007')
  ) {
    errors.push('LICENSE does not contain the official GNU AGPL v3 header.');
  }
}

if (!fs.existsSync(path.join(ROOT, 'NOTICE'))) {
  errors.push('Missing NOTICE file at repository root.');
}

// 2. Verify SPDX license consistency across root and all workspace package.json manifests
const manifests = [
  'package.json',
  ...fs.readdirSync(path.join(ROOT, 'apps')).map((d) => path.join('apps', d, 'package.json')),
  ...fs.readdirSync(path.join(ROOT, 'packages')).map((d) => path.join('packages', d, 'package.json')),
].filter((rel) => fs.existsSync(path.join(ROOT, rel)));

for (const rel of manifests) {
  const pkg = JSON.parse(fs.readFileSync(path.join(ROOT, rel), 'utf8'));
  if (pkg.license !== 'AGPL-3.0-only') {
    errors.push(`${rel}: expected "license": "AGPL-3.0-only", got "${pkg.license ?? '(missing)'}"`);
  }
}

// 3. Scan tracked and untracked non-ignored files for prohibited files, local paths,
//    privilege-separation leaks, hardcoded credentials, and real secrets.
const tracked = execFileSync('git', ['ls-files', '--cached', '--others', '--exclude-standard'], {
  cwd: ROOT,
  encoding: 'utf8',
})
  .split(/\r?\n/)
  .filter(Boolean);

const forbiddenFilePatterns = [
  /(^|\/)\.env(?:\.(?!example$).+)?$/,
  /\.p8$/i,
  /\.p12$/i,
  /\.pem$/i,
  /\.key$/i,
  /\.mobileprovision$/i,
  /(^|\/)\.DS_Store$/,
];

const binaryExtensionRe = /\.(png|jpg|jpeg|gif|ico|icns|woff2?|ttf|otf|eot|pdf|svg|dmg|zip|gz|tar|wasm)$/i;

const syntheticFixturePaths = new Set([
  'apps/web/src/components/views/FirewallView.tsx',
  'packages/firewall/test/firewall.test.ts',
  'packages/integrations/test/gateway.test.ts',
  'packages/memory/test/memory.test.ts',
  'tests/integration/firewall-gateway.test.ts',
  'tests/security/release-hardening.test.ts',
]);

const secretRegexes = [
  ['private_key', /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/],
  ['github_pat', /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b/],
  ['openai_anthropic_key', /\b(?:sk-ant-[A-Za-z0-9_-]{20,}|sk-(?:proj-)?[A-Za-z0-9_-]{20,})\b/],
  ['stripe_live_key', /\b[sr]k_live_[A-Za-z0-9]{16,}\b/],
  ['slack_token', /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/],
  ['aws_access_key', /\bAKIA[0-9A-Z]{16}\b/],
  ['google_api_key', /\bAIza[0-9A-Za-z_-]{35}\b/],
  ['service_account_token', /\bops_eyJ[A-Za-z0-9_-]{20,}\b/],
];

// Reject developer-specific local Postgres URIs while permitting neutral/service role names and templates
const localNonNeutralPgUserRe =
  /postgresql:\/\/(?!(?:postgres|glassgate(?:_[a-z0-9]+)*|user|app|test)\b|\$|\{|<)[A-Za-z0-9._-]+(?::[^@\s]*)?@(?:localhost|127\.0\.0\.1)/;

// Reject concrete local user home paths while allowing placeholder docs like /Users/.../
const personalLocalPathRe = /(?:\/Users\/(?!\.\.\.)[A-Za-z0-9._-]+\/|[A-Za-z]:\\Users\\(?!\.\.\.)[A-Za-z0-9._-]+\\)/;

const fallbackSecretRe =
  /process\.env\.[A-Z0-9_]*(?:SECRET|PASSWORD|TOKEN|WRAPPING_KEY)[A-Z0-9_]*\s*(?:\?\?|\|\|)\s*['"][^'"]{4,}['"]/;

for (const rel of tracked) {
  for (const rx of forbiddenFilePatterns) {
    if (rx.test(rel)) {
      errors.push(`Tracked forbidden file: ${rel}`);
    }
  }
  if (rel === 'pnpm-lock.yaml' || binaryExtensionRe.test(rel)) {
    continue;
  }
  const full = path.join(ROOT, rel);
  if (!fs.existsSync(full) || fs.statSync(full).isDirectory()) continue;

  const rawBuffer = fs.readFileSync(full);
  if (rawBuffer.includes(0)) continue;
  const content = rawBuffer.toString('utf8');

  // Hard security boundary: api, web, and worker must NEVER read GLASSGATE_ROOT_WRAPPING_KEY*
  if (
    (rel.startsWith('apps/api/src/') ||
      rel.startsWith('apps/web/src/') ||
      rel.startsWith('apps/worker/src/')) &&
    /process\.env\.GLASSGATE_ROOT_WRAPPING_KEY/.test(content)
  ) {
    errors.push(
      `Security boundary violation: ${rel} references process.env.GLASSGATE_ROOT_WRAPPING_KEY*`,
    );
  }

  if (personalLocalPathRe.test(content)) {
    errors.push(`Personal local path found in ${rel}`);
  }

  if (localNonNeutralPgUserRe.test(content)) {
    errors.push(`Hardcoded developer Postgres username found in ${rel}`);
  }

  if (/DEVELOPMENT_TEAM\s*[:=]\s*[A-Z0-9]{10}/.test(content)) {
    errors.push(`Hardcoded Apple DEVELOPMENT_TEAM found in ${rel}`);
  }

  if (
    rel !== 'scripts/check-repo-hygiene.mjs' &&
    !rel.includes('/test/') &&
    !rel.startsWith('tests/') &&
    fallbackSecretRe.test(content)
  ) {
    errors.push(`Hardcoded fallback secret/token/password found in ${rel}`);
  }

  if (!syntheticFixturePaths.has(rel) && rel !== 'scripts/check-repo-hygiene.mjs') {
    for (const [label, rx] of secretRegexes) {
      if (rx.test(content)) {
        errors.push(`Potential secret pattern (${label}) detected in ${rel} (value redacted)`);
      }
    }
  }
}

if (errors.length > 0) {
  console.error(`Repository hygiene check failed (${errors.length} issue(s)):`);
  for (const err of errors) console.error(`  - ${err}`);
  process.exit(1);
}

console.log(
  `Repository hygiene check passed (${manifests.length} manifests, ${tracked.length} tracked files verified).`,
);
