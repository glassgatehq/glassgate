import crypto from 'node:crypto';
import type { Pool } from 'pg';
import { canonicalJson } from '@glassgate/contracts';
import { withWorkspaceTransaction } from '@glassgate/database';

export class SkillValidationError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'SkillValidationError';
  }
}

const EXECUTABLE_EXT_RE = /\.(sh|bash|zsh|ps1|bat|cmd|py|rb|pl|exe|dll|so|dylib|bin)$/i;

export function validateSkillAssetPath(filePath: string): void {
  if (!filePath || filePath.length > 255) {
    throw new SkillValidationError('Invalid asset path length');
  }
  if (filePath.startsWith('/') || filePath.startsWith('\\') || /^[A-Za-z]:/.test(filePath)) {
    throw new SkillValidationError(`Absolute asset path rejected: ${filePath}`);
  }
  if (filePath.includes('\\') || filePath.includes('\0')) {
    throw new SkillValidationError(`Illegal character in asset path: ${filePath}`);
  }
  const segments = filePath.split('/');
  if (segments.some((s) => s === '' || s === '.' || s === '..')) {
    throw new SkillValidationError(`Path traversal rejected: ${filePath}`);
  }
  if (segments[0] === 'scripts' || EXECUTABLE_EXT_RE.test(filePath)) {
    throw new SkillValidationError(
      `Executable scripts are blocked in Glassgate v0.1 skills: ${filePath}`,
    );
  }
}

export function computeSkillVersionHash(
  slug: string,
  skillMarkdown: string,
  referenceFiles: Array<{ path: string; content: string }>,
): string {
  const sorted = [...referenceFiles].sort((a, b) => (a.path < b.path ? -1 : a.path > b.path ? 1 : 0));
  const payload = canonicalJson({ slug, skillMarkdown, referenceFiles: sorted });
  return crypto.createHash('sha256').update(payload).digest('hex');
}

export async function upsertSkill(
  pool: Pool,
  input: {
    workspaceId: string;
    slug: string;
    name: string;
    description: string;
    skillMarkdown: string;
    referenceFiles: Array<{ path: string; content: string }>;
  },
) {
  for (const f of input.referenceFiles) {
    validateSkillAssetPath(f.path);
  }
  const versionHash = computeSkillVersionHash(
    input.slug,
    input.skillMarkdown,
    input.referenceFiles,
  );

  return withWorkspaceTransaction(pool, input.workspaceId, async (client) => {
    const skillRes = await client.query<{ id: string }>(
      `INSERT INTO skills (workspace_id, slug, name, description, current_version_hash)
       VALUES ($1,$2,$3,$4,$5)
       ON CONFLICT (workspace_id, slug) DO UPDATE SET
         name = EXCLUDED.name,
         description = EXCLUDED.description,
         current_version_hash = EXCLUDED.current_version_hash,
         updated_at = now()
       RETURNING id`,
      [input.workspaceId, input.slug, input.name, input.description, versionHash],
    );
    const skillId = skillRes.rows[0]!.id;

    await client.query(
      `INSERT INTO skill_versions (workspace_id, skill_id, version_hash, skill_markdown)
       VALUES ($1,$2,$3,$4)
       ON CONFLICT (skill_id, version_hash) DO NOTHING`,
      [input.workspaceId, skillId, versionHash, input.skillMarkdown],
    );

    for (const f of input.referenceFiles) {
      await client.query(
        `INSERT INTO skill_assets (workspace_id, skill_id, version_hash, file_path, content, executable_blocked)
         VALUES ($1,$2,$3,$4,$5,false)`,
        [input.workspaceId, skillId, versionHash, f.path, f.content],
      );
    }

    return { id: skillId, slug: input.slug, versionHash };
  }, { role: 'glassgate_app' });
}
