#!/usr/bin/env node
import fs from 'node:fs';
import path from 'node:path';

const ROOT = process.cwd();
const IGNORE_DIRS = new Set(['node_modules', '.git', '.next', '.turbo', 'dist', 'build', 'coverage']);

function walkMarkdown(dir, out = []) {
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    if (IGNORE_DIRS.has(entry.name)) continue;
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      walkMarkdown(full, out);
    } else if (entry.isFile() && entry.name.endsWith('.md')) {
      out.push(full);
    }
  }
  return out;
}

const files = [
  ...fs
    .readdirSync(ROOT, { withFileTypes: true })
    .filter((e) => e.isFile() && e.name.endsWith('.md'))
    .map((e) => path.join(ROOT, e.name)),
  ...(fs.existsSync(path.join(ROOT, 'docs')) ? walkMarkdown(path.join(ROOT, 'docs')) : []),
  ...(fs.existsSync(path.join(ROOT, '.agents')) ? walkMarkdown(path.join(ROOT, '.agents')) : []),
  ...(fs.existsSync(path.join(ROOT, 'skills')) ? walkMarkdown(path.join(ROOT, 'skills')) : []),
];

// Include scoped AGENTS.md files
for (const scoped of ['apps/web/AGENTS.md', 'apps/ios/AGENTS.md']) {
  const full = path.join(ROOT, scoped);
  if (fs.existsSync(full)) files.push(full);
}

const linkRe = /!?\[[^\]]*\]\(([^)\s]+)(?:\s+"[^"]*")?\)/g;
const errors = [];
let checkedLinks = 0;

for (const file of files) {
  const raw = fs.readFileSync(file, 'utf8');
  // Strip fenced code blocks so code examples don't false-positive
  const cleaned = raw.replace(/```[\s\S]*?```/g, '');
  let match;
  while ((match = linkRe.exec(cleaned)) !== null) {
    const target = match[1];
    if (
      !target ||
      target.startsWith('http://') ||
      target.startsWith('https://') ||
      target.startsWith('mailto:') ||
      target.startsWith('#')
    ) {
      continue;
    }
    checkedLinks++;
    const withoutAnchor = target.split('#')[0];
    if (!withoutAnchor) continue;
    const resolved = path.resolve(path.dirname(file), withoutAnchor);
    if (!fs.existsSync(resolved)) {
      errors.push(`${path.relative(ROOT, file)} -> broken link "${target}"`);
    }
  }
}

if (errors.length > 0) {
  console.error(`Docs link check failed (${errors.length} broken link(s)):`);
  for (const err of errors) console.error(`  - ${err}`);
  process.exit(1);
}

console.log(`Docs link check passed (${files.length} files, ${checkedLinks} local links verified).`);
