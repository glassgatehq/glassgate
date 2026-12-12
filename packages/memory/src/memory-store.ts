import type { Pool, PoolClient } from 'pg';
import { withWorkspaceTransaction } from '@glassgate/database';
import { BM25Scorer, getBm25Params, normalizeBm25 } from './bm25.js';
import { generateOptionalEmbedding } from './embeddings.js';
import { computeEntityMatch, extractEntities } from './entity-extraction.js';
import {
  classifyMemoryCategory,
  detectTemporalIntent,
  extractEventDate,
  extractFactsSmart,
} from './fact-extractor.js';
import { lemmatizeTokens } from './lemmatization.js';
import {
  DECAY_STRENGTH_WEIGHT,
  ENTITY_BOOST_WEIGHT,
  PINNED_BOOST_WEIGHT,
  TEMPORAL_BOOST_WEIGHT,
  buildFocusedExcerpt,
  computeMemorySimilarity,
  computeMemoryStrength,
  computeTemporalScore,
  cosineSimilarity,
  estimateTokens,
} from './scoring.js';

const SECRET_PATTERNS: RegExp[] = [
  /-----BEGIN (?:OPENSSH|RSA|EC|PGP) PRIVATE KEY-----/,
  /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{20,}\b/,
  /\bsk-[A-Za-z0-9_-]{20,}\b/,
  /\bAKIA[0-9A-Z]{16}\b/,
];

export class VaultStatelessError extends Error {
  public readonly code = 'VAULT_STATELESS_MODE';
  public readonly vaultId: string;

  constructor(vaultId: string, vaultName?: string) {
    super(`Memory vault "${vaultName ?? vaultId}" is in Stateless Mode (saving paused).`);
    this.name = 'VaultStatelessError';
    this.vaultId = vaultId;
  }
}

export interface MemoryVaultRecord {
  id: string;
  workspace_id: string;
  slug: string;
  name: string;
  description: string;
  stateless: boolean;
  is_default: boolean;
  memory_count: number;
  pending_count: number;
  created_at: string;
  updated_at: string;
}

function slugifyVaultName(name: string): string {
  const base = name
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 48);
  return base || 'vault';
}

export async function ensureDefaultMemoryVaultInTx(
  client: PoolClient,
  workspaceId: string,
): Promise<{ id: string; slug: string; name: string; stateless: boolean }> {
  const existing = await client.query<{ id: string; slug: string; name: string; stateless: boolean }>(
    `SELECT id, slug, name, stateless
     FROM memory_vaults
     WHERE workspace_id = $1 AND is_default = true
     ORDER BY created_at ASC
     LIMIT 1`,
    [workspaceId],
  );
  if (existing.rows[0]) return existing.rows[0];

  const anyVault = await client.query<{ id: string; slug: string; name: string; stateless: boolean }>(
    `SELECT id, slug, name, stateless
     FROM memory_vaults
     WHERE workspace_id = $1
     ORDER BY created_at ASC
     LIMIT 1`,
    [workspaceId],
  );
  if (anyVault.rows[0]) return anyVault.rows[0];

  const created = await client.query<{ id: string; slug: string; name: string; stateless: boolean }>(
    `INSERT INTO memory_vaults (workspace_id, slug, name, description, stateless, is_default)
     VALUES ($1, 'default', 'General', 'Default shared memory vault.', false, true)
     ON CONFLICT (workspace_id, slug) DO UPDATE SET is_default = true
     RETURNING id, slug, name, stateless`,
    [workspaceId],
  );
  return created.rows[0]!;
}

export async function listMemoryVaults(pool: Pool, workspaceId: string): Promise<MemoryVaultRecord[]> {
  return withWorkspaceTransaction(pool, workspaceId, async (client) => {
    await ensureDefaultMemoryVaultInTx(client, workspaceId);
    const res = await client.query<{
      id: string;
      workspace_id: string;
      slug: string;
      name: string;
      description: string;
      stateless: boolean;
      is_default: boolean;
      memory_count: number;
      pending_count: number;
      created_at: Date;
      updated_at: Date;
    }>(
      `SELECT v.id, v.workspace_id, v.slug, v.name, v.description, v.stateless, v.is_default,
              COALESCE((SELECT count(*)::int FROM memories m WHERE m.workspace_id = v.workspace_id AND m.vault_id = v.id AND m.deleted_at IS NULL AND m.scope <> 'memory-bank'), 0) AS memory_count,
              COALESCE((SELECT count(*)::int FROM memories m WHERE m.workspace_id = v.workspace_id AND m.vault_id = v.id AND m.deleted_at IS NULL AND m.trust_status = 'proposed'), 0) AS pending_count,
              v.created_at, v.updated_at
       FROM memory_vaults v
       WHERE v.workspace_id = $1
       ORDER BY v.is_default DESC, v.created_at ASC`,
      [workspaceId],
    );
    return res.rows.map((r) => ({
      ...r,
      created_at: r.created_at.toISOString(),
      updated_at: r.updated_at.toISOString(),
    }));
  }, { role: 'glassgate_app' });
}

export async function createMemoryVault(
  pool: Pool,
  input: {
    workspaceId: string;
    name: string;
    slug?: string;
    description?: string;
    stateless?: boolean;
  },
): Promise<MemoryVaultRecord> {
  return withWorkspaceTransaction(pool, input.workspaceId, async (client) => {
    await ensureDefaultMemoryVaultInTx(client, input.workspaceId);
    const desiredBase = input.slug?.trim() || slugifyVaultName(input.name);
    let candidate = desiredBase;
    for (let attempt = 0; attempt < 10; attempt++) {
      const dup = await client.query('SELECT 1 FROM memory_vaults WHERE workspace_id = $1 AND slug = $2', [
        input.workspaceId,
        candidate,
      ]);
      if ((dup.rowCount ?? 0) === 0) break;
      candidate = `${desiredBase}-${attempt + 2}`;
    }
    const res = await client.query<{
      id: string;
      workspace_id: string;
      slug: string;
      name: string;
      description: string;
      stateless: boolean;
      is_default: boolean;
      created_at: Date;
      updated_at: Date;
    }>(
      `INSERT INTO memory_vaults (workspace_id, slug, name, description, stateless, is_default)
       VALUES ($1, $2, $3, $4, $5, false)
       RETURNING id, workspace_id, slug, name, description, stateless, is_default, created_at, updated_at`,
      [
        input.workspaceId,
        candidate,
        input.name.trim(),
        (input.description ?? '').trim(),
        Boolean(input.stateless),
      ],
    );
    const r = res.rows[0]!;
    return {
      ...r,
      memory_count: 0,
      pending_count: 0,
      created_at: r.created_at.toISOString(),
      updated_at: r.updated_at.toISOString(),
    };
  }, { role: 'glassgate_app' });
}

export async function updateMemoryVault(
  pool: Pool,
  input: {
    workspaceId: string;
    vaultId: string;
    name?: string;
    description?: string;
    stateless?: boolean;
  },
): Promise<MemoryVaultRecord | null> {
  return withWorkspaceTransaction(pool, input.workspaceId, async (client) => {
    const res = await client.query<{
      id: string;
      workspace_id: string;
      slug: string;
      name: string;
      description: string;
      stateless: boolean;
      is_default: boolean;
      created_at: Date;
      updated_at: Date;
    }>(
      `UPDATE memory_vaults
       SET name = COALESCE($3, name),
           description = COALESCE($4, description),
           stateless = COALESCE($5, stateless),
           updated_at = now()
       WHERE id = $1 AND workspace_id = $2
       RETURNING id, workspace_id, slug, name, description, stateless, is_default, created_at, updated_at`,
      [
        input.vaultId,
        input.workspaceId,
        input.name?.trim() ?? null,
        input.description !== undefined ? input.description.trim() : null,
        input.stateless !== undefined ? input.stateless : null,
      ],
    );
    const r = res.rows[0];
    if (!r) return null;
    const counts = await client.query<{ memory_count: number; pending_count: number }>(
      `SELECT
         COALESCE(count(*) FILTER (WHERE scope <> 'memory-bank'), 0)::int AS memory_count,
         COALESCE(count(*) FILTER (WHERE trust_status = 'proposed'), 0)::int AS pending_count
       FROM memories
       WHERE workspace_id = $1 AND vault_id = $2 AND deleted_at IS NULL`,
      [input.workspaceId, r.id],
    );
    return {
      ...r,
      memory_count: counts.rows[0]?.memory_count ?? 0,
      pending_count: counts.rows[0]?.pending_count ?? 0,
      created_at: r.created_at.toISOString(),
      updated_at: r.updated_at.toISOString(),
    };
  }, { role: 'glassgate_app' });
}

export async function deleteMemoryVault(
  pool: Pool,
  workspaceId: string,
  vaultId: string,
): Promise<{ deleted: boolean; reason?: 'NOT_FOUND' | 'CANNOT_DELETE_DEFAULT' }> {
  return withWorkspaceTransaction(pool, workspaceId, async (client) => {
    const target = await client.query<{ id: string; is_default: boolean }>(
      'SELECT id, is_default FROM memory_vaults WHERE id = $1 AND workspace_id = $2',
      [vaultId, workspaceId],
    );
    const row = target.rows[0];
    if (!row) return { deleted: false, reason: 'NOT_FOUND' };
    if (row.is_default) return { deleted: false, reason: 'CANNOT_DELETE_DEFAULT' };

    const defVault = await ensureDefaultMemoryVaultInTx(client, workspaceId);
    // Re-home existing memories in this vault to the default vault before deleting
    await client.query(
      'UPDATE memories SET vault_id = $3, updated_at = now() WHERE workspace_id = $1 AND vault_id = $2',
      [workspaceId, vaultId, defVault.id],
    );
    await client.query(
      'UPDATE skills SET vault_id = NULL, updated_at = now() WHERE workspace_id = $1 AND vault_id = $2',
      [workspaceId, vaultId],
    );
    await client.query('DELETE FROM memory_vaults WHERE id = $1 AND workspace_id = $2', [vaultId, workspaceId]);
    return { deleted: true };
  }, { role: 'glassgate_app' });
}

export function detectLikelySecretWarning(text: string): boolean {
  return SECRET_PATTERNS.some((re) => re.test(text));
}

export type MemoryClassification = 'general' | 'sensitive' | 'restricted';

function allowedClassifications(max: MemoryClassification): MemoryClassification[] {
  if (max === 'restricted') return ['general', 'sensitive', 'restricted'];
  if (max === 'sensitive') return ['general', 'sensitive'];
  return ['general'];
}

function buildSearchTokens(title: string, content: string): string[] {
  const titleTokens = lemmatizeTokens(title);
  const contentTokens = lemmatizeTokens(content);
  return [...titleTokens, ...titleTokens, ...contentTokens];
}

async function upsertOptionalEmbedding(
  client: PoolClient,
  workspaceId: string,
  memoryId: string,
  text: string,
) {
  const emb = await generateOptionalEmbedding(text);
  if (!emb) return;
  try {
    await client.query(
      `INSERT INTO memory_embeddings (workspace_id, memory_id, model, dimensions, embedding)
       VALUES ($1, $2, $3, $4, $5::jsonb)
       ON CONFLICT (memory_id) DO UPDATE
       SET model = EXCLUDED.model, dimensions = EXCLUDED.dimensions, embedding = EXCLUDED.embedding`,
      [workspaceId, memoryId, emb.model, emb.vector.length, JSON.stringify(emb.vector)],
    );
  } catch {
    // Non-fatal: BM25 + entity retrieval always remains available
  }
}

export async function createOrProposeMemory(
  pool: Pool,
  input: {
    workspaceId: string;
    vaultId?: string | null;
    scope: string;
    category: string;
    classification: MemoryClassification;
    title: string;
    content: string;
    sourceOrigin: 'user' | 'agent' | 'import';
    sourceRef?: string;
    expiresAt?: string;
    actorId: string;
    pinned?: boolean;
    supersedesId?: string;
    eventDate?: string | null;
    entities?: string[];
    metadata?: Record<string, unknown>;
    autoConfirm?: boolean;
    forceSecretWarning?: boolean;
  },
) {
  const fullText = `${input.title}\n${input.content}`;
  const containsSecretWarning = Boolean(input.forceSecretWarning) || detectLikelySecretWarning(fullText);
  // Agent proposals land as 'proposed' unless the agent's profile explicitly grants memory:write (autoConfirm) and no secret warning is detected.
  const trustStatus =
    input.sourceOrigin === 'user' || (input.autoConfirm && !containsSecretWarning)
      ? 'confirmed'
      : 'proposed';
  const extractedEntities =
    input.entities && input.entities.length > 0
      ? input.entities
      : extractEntities(fullText).map((e) => e.text);
  const resolvedCategory =
    input.category && input.category !== 'fact' ? input.category : classifyMemoryCategory(fullText);
  const resolvedEventDate =
    input.eventDate !== undefined ? input.eventDate : extractEventDate(fullText);

  return withWorkspaceTransaction(pool, input.workspaceId, async (client) => {
    let resolvedVault: { id: string; slug: string; name: string; stateless: boolean };
    if (input.vaultId) {
      const vRes = await client.query<{ id: string; slug: string; name: string; stateless: boolean }>(
        'SELECT id, slug, name, stateless FROM memory_vaults WHERE id = $1 AND workspace_id = $2',
        [input.vaultId, input.workspaceId],
      );
      if (!vRes.rows[0]) {
        throw new Error('MEMORY_VAULT_NOT_FOUND');
      }
      resolvedVault = vRes.rows[0];
    } else {
      resolvedVault = await ensureDefaultMemoryVaultInTx(client, input.workspaceId);
    }

    if (input.sourceOrigin === 'agent' && resolvedVault.stateless) {
      throw new VaultStatelessError(resolvedVault.id, resolvedVault.name);
    }

    // ADD-only history check: surface near-duplicates or related facts without silently overwriting
    const existingRes = await client.query<{ id: string; title: string; content: string }>(
      `SELECT id, title, content
       FROM memories
       WHERE workspace_id = $1
         AND vault_id = $2
         AND scope = $3
         AND trust_status = 'confirmed'
         AND deleted_at IS NULL
         AND (expires_at IS NULL OR expires_at > now())
       ORDER BY updated_at DESC
       LIMIT 100`,
      [input.workspaceId, resolvedVault.id, input.scope],
    );

    const similarExisting = existingRes.rows
      .map((row) => ({
        id: row.id,
        title: row.title,
        similarity: Number(computeMemorySimilarity(fullText, `${row.title}\n${row.content}`).toFixed(2)),
      }))
      .filter((item) => item.similarity >= 0.45)
      .sort((a, b) => b.similarity - a.similarity)
      .slice(0, 3);

    // Direct confirmed updates to an existing Memory Bank doc merge in place (bumping revision
    // and preserving history in memory_versions) instead of inserting duplicate confirmed rows.
    if (input.scope === 'memory-bank' && trustStatus === 'confirmed') {
      const existingDoc = await client.query<{ id: string; revision: number }>(
        `SELECT id, revision
         FROM memories
         WHERE workspace_id = $1
           AND vault_id = $2
           AND scope = 'memory-bank'
           AND title = $3
           AND trust_status = 'confirmed'
           AND deleted_at IS NULL
         ORDER BY updated_at DESC
         LIMIT 1`,
        [input.workspaceId, resolvedVault.id, input.title],
      );
      const curDoc = existingDoc.rows[0];
      if (curDoc) {
        const nextRev = curDoc.revision + 1;
        const updRes = await client.query<{
          id: string;
          trust_status: string;
          contains_secret_warning: boolean;
          revision: number;
          updated_at: Date;
        }>(
          `UPDATE memories
           SET content = $3,
               entities = $4::jsonb,
               contains_secret_warning = $5,
               revision = $6,
               updated_at = now()
           WHERE id = $1 AND workspace_id = $2
           RETURNING id, trust_status, contains_secret_warning, revision, updated_at`,
          [
            curDoc.id,
            input.workspaceId,
            input.content,
            JSON.stringify(extractedEntities),
            containsSecretWarning,
            nextRev,
          ],
        );
        const updatedRow = updRes.rows[0]!;
        await client.query(
          `INSERT INTO memory_versions (workspace_id, memory_id, revision, title, content, changed_by)
           VALUES ($1,$2,$3,$4,$5,$6)`,
          [input.workspaceId, updatedRow.id, nextRev, input.title, input.content, input.actorId],
        );
        await upsertOptionalEmbedding(client, input.workspaceId, updatedRow.id, fullText);
        return {
          id: updatedRow.id,
          vaultId: resolvedVault.id,
          vaultName: resolvedVault.name,
          trustStatus: updatedRow.trust_status,
          containsSecretWarning: updatedRow.contains_secret_warning,
          revision: updatedRow.revision,
          category: resolvedCategory,
          createdAt: updatedRow.updated_at.toISOString(),
          extractedEntities,
          similarExisting,
        };
      }
    }

    const res = await client.query<{
      id: string;
      trust_status: string;
      contains_secret_warning: boolean;
      revision: number;
      created_at: Date;
    }>(
      `INSERT INTO memories (
         workspace_id, vault_id, scope, category, classification, trust_status,
         source_origin, source_ref, title, content, contains_secret_warning, expires_at,
         entities, pinned, supersedes_id, event_date, metadata
       ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13::jsonb,$14,$15,$16,$17::jsonb)
       RETURNING id, trust_status, contains_secret_warning, revision, created_at`,
      [
        input.workspaceId,
        resolvedVault.id,
        input.scope,
        resolvedCategory,
        input.classification,
        trustStatus,
        input.sourceOrigin,
        input.sourceRef ?? null,
        input.title,
        input.content,
        containsSecretWarning,
        input.expiresAt ?? null,
        JSON.stringify(extractedEntities),
        input.sourceOrigin === 'user' ? Boolean(input.pinned) : false,
        input.supersedesId ?? null,
        resolvedEventDate,
        JSON.stringify(input.metadata ?? {}),
      ],
    );
    const row = res.rows[0]!;
    await client.query(
      `INSERT INTO memory_versions (workspace_id, memory_id, revision, title, content, changed_by)
       VALUES ($1,$2,1,$3,$4,$5)`,
      [input.workspaceId, row.id, input.title, input.content, input.actorId],
    );

    await upsertOptionalEmbedding(client, input.workspaceId, row.id, fullText);

    return {
      id: row.id,
      vaultId: resolvedVault.id,
      vaultName: resolvedVault.name,
      trustStatus: row.trust_status,
      containsSecretWarning: row.contains_secret_warning,
      revision: row.revision,
      category: resolvedCategory,
      createdAt: row.created_at.toISOString(),
      extractedEntities,
      similarExisting,
    };
  }, { role: 'glassgate_app' });
}

export async function ingestTextAsMemories(
  pool: Pool,
  input: {
    workspaceId: string;
    vaultId?: string | null;
    rawText: string;
    scope?: string;
    classification?: MemoryClassification;
    sourceOrigin: 'user' | 'agent' | 'import';
    sourceRef?: string;
    actorId: string;
    maxFacts?: number;
    offset?: number;
    autoConfirm?: boolean;
    /**
     * When true, agent-sourced facts always land as 'proposed' for human approval even if
     * the profile grants direct memory:write. Bulk extraction is higher-risk than a single
     * targeted memory_propose, so callers queue the whole batch for review.
     */
    forceProposal?: boolean;
  },
) {
  const { facts, extractor, coverage } = await extractFactsSmart(input.rawText, {
    maxFacts: input.maxFacts,
    offset: input.offset,
  });
  const scope = input.scope?.trim() || 'default';
  const classification = input.classification ?? 'general';
  // User-initiated extraction (Paste & Extract) stays confirmed; agent extraction is gated.
  const effectiveAutoConfirm =
    input.forceProposal && input.sourceOrigin === 'agent' ? false : input.autoConfirm;

  const created: Array<{
    id: string;
    vaultId: string;
    title: string;
    section: string | null;
    category: string;
    trustStatus: string;
    entities: string[];
    skippedDuplicate?: boolean;
  }> = [];

  for (const fact of facts) {
    const res = await createOrProposeMemory(pool, {
      workspaceId: input.workspaceId,
      vaultId: input.vaultId,
      scope,
      category: fact.category,
      classification,
      title: fact.title,
      content: fact.content,
      sourceOrigin: input.sourceOrigin,
      sourceRef: input.sourceRef,
      actorId: input.actorId,
      pinned: input.sourceOrigin === 'user' || effectiveAutoConfirm ? fact.pinnedSuggestion : false,
      eventDate: fact.eventDate,
      entities: fact.entities,
      metadata: { extractor, ...(fact.section ? { section: fact.section } : {}) },
      autoConfirm: effectiveAutoConfirm,
    });
    created.push({
      id: res.id,
      vaultId: res.vaultId,
      title: fact.title,
      section: fact.section ?? null,
      category: res.category,
      trustStatus: res.trustStatus,
      entities: res.extractedEntities,
    });
  }

  // `extractedCount` counts imported memories; coverage exposes omitted content and
  // pagination so callers never silently drop part of a large submission.
  return {
    extractor,
    extractedCount: created.length,
    memories: created,
    coverage,
    hasMore: coverage.hasMore,
    nextOffset: coverage.nextOffset,
    omittedCount: coverage.omittedCount,
    totalCandidates: coverage.totalCandidates,
    warning: coverage.warning,
  };
}

export async function confirmMemoryProposal(
  pool: Pool,
  workspaceId: string,
  memoryId: string,
  decision: 'confirmed' | 'rejected',
): Promise<boolean> {
  return withWorkspaceTransaction(pool, workspaceId, async (client) => {
    if (decision === 'confirmed') {
      const target = await client.query<{
        id: string;
        vault_id: string | null;
        scope: string;
        title: string;
        content: string;
        trust_status: string;
      }>(
        `SELECT id, vault_id, scope, title, content, trust_status FROM memories
         WHERE id = $1 AND workspace_id = $2 AND deleted_at IS NULL`,
        [memoryId, workspaceId],
      );
      const row = target.rows[0];
      if (!row) return false;

      if (row.scope === 'memory-bank' && row.trust_status === 'proposed') {
        const existing = await client.query<{ id: string; revision: number }>(
          `SELECT id, revision FROM memories
           WHERE workspace_id = $1 AND scope = 'memory-bank' AND title = $2
             AND (vault_id = $4 OR ($4::uuid IS NULL AND vault_id IS NULL))
             AND trust_status = 'confirmed' AND deleted_at IS NULL AND id <> $3
           ORDER BY updated_at DESC LIMIT 1`,
          [workspaceId, row.title, row.id, row.vault_id],
        );
        const cur = existing.rows[0];
        if (cur) {
          const nextRev = cur.revision + 1;
          await client.query(
            `UPDATE memories SET content = $3, revision = $4, updated_at = now()
             WHERE id = $1 AND workspace_id = $2`,
            [cur.id, workspaceId, row.content, nextRev],
          );
          await client.query(
            `INSERT INTO memory_versions (workspace_id, memory_id, revision, title, content, changed_by)
             VALUES ($1,$2,$3,$4,$5,'memory-bank-merge')`,
            [workspaceId, cur.id, nextRev, row.title, row.content],
          );
          await client.query(
            `UPDATE memories SET deleted_at = now(), trust_status = 'confirmed', updated_at = now()
             WHERE id = $1 AND workspace_id = $2`,
            [row.id, workspaceId],
          );
          return true;
        }
      }
    }

    const res = await client.query(
      `UPDATE memories
       SET trust_status = $3, updated_at = now()
       WHERE id = $1 AND workspace_id = $2 AND deleted_at IS NULL`,
      [memoryId, workspaceId, decision],
    );
    return (res.rowCount ?? 0) > 0;
  }, { role: 'glassgate_app' });
}

export async function confirmAllMemoryProposals(
  pool: Pool,
  workspaceId: string,
  decision: 'confirmed' | 'rejected',
): Promise<{ updatedCount: number }> {
  return withWorkspaceTransaction(pool, workspaceId, async (client) => {
    const proposedRes = await client.query<{
      id: string;
      vault_id: string | null;
      scope: string;
      title: string;
      content: string;
    }>(
      `SELECT id, vault_id, scope, title, content
       FROM memories
       WHERE workspace_id = $1 AND trust_status = 'proposed' AND deleted_at IS NULL
       ORDER BY created_at ASC`,
      [workspaceId],
    );
    if (proposedRes.rows.length === 0) {
      return { updatedCount: 0 };
    }

    let updatedCount = 0;
    if (decision === 'confirmed') {
      for (const row of proposedRes.rows) {
        if (row.scope === 'memory-bank') {
          const existing = await client.query<{ id: string; revision: number }>(
            `SELECT id, revision FROM memories
             WHERE workspace_id = $1 AND scope = 'memory-bank' AND title = $2
               AND (vault_id = $4 OR ($4::uuid IS NULL AND vault_id IS NULL))
               AND trust_status = 'confirmed' AND deleted_at IS NULL AND id <> $3
             ORDER BY updated_at DESC LIMIT 1`,
            [workspaceId, row.title, row.id, row.vault_id],
          );
          const cur = existing.rows[0];
          if (cur) {
            const nextRev = cur.revision + 1;
            await client.query(
              `UPDATE memories SET content = $3, revision = $4, updated_at = now()
               WHERE id = $1 AND workspace_id = $2`,
              [cur.id, workspaceId, row.content, nextRev],
            );
            await client.query(
              `INSERT INTO memory_versions (workspace_id, memory_id, revision, title, content, changed_by)
               VALUES ($1,$2,$3,$4,$5,'memory-bank-merge')`,
              [workspaceId, cur.id, nextRev, row.title, row.content],
            );
            await client.query(
              `UPDATE memories SET deleted_at = now(), trust_status = 'confirmed', updated_at = now()
               WHERE id = $1 AND workspace_id = $2`,
              [row.id, workspaceId],
            );
            updatedCount += 1;
            continue;
          }
        }
        const upd = await client.query(
          `UPDATE memories SET trust_status = 'confirmed', updated_at = now()
           WHERE id = $1 AND workspace_id = $2 AND deleted_at IS NULL`,
          [row.id, workspaceId],
        );
        if ((upd.rowCount ?? 0) > 0) updatedCount += 1;
      }
      return { updatedCount };
    }

    const rej = await client.query(
      `UPDATE memories
       SET trust_status = 'rejected', updated_at = now()
       WHERE workspace_id = $1 AND trust_status = 'proposed' AND deleted_at IS NULL`,
      [workspaceId],
    );
    return { updatedCount: rej.rowCount ?? 0 };
  }, { role: 'glassgate_app' });
}

export interface MemorySearchHit {
  id: string;
  vaultId: string | null;
  scope: string;
  category: string;
  classification: string;
  sourceOrigin: string;
  title: string;
  content: string;
  excerpt: string;
  entities: string[];
  pinned: boolean;
  recallCount: number;
  supersedesId: string | null;
  isSuperseded: boolean;
  eventDate: string | null;
  revision: number;
  updatedAt: string;
  score: number;
  matchedEntities: string[];
  estimatedTokens: number;
  fullTokens: number;
  truncated: boolean;
}

export interface MemorySearchResponse {
  memories: MemorySearchHit[];
  meta: {
    mode: 'compact' | 'full';
    temporalIntent: string;
    totalMatched: number;
    returnedCount: number;
    estimatedTokens: number;
    fullMatchedTokens: number;
    savedTokens: number;
    signalsUsed: string[];
  };
}

export async function searchAuthorizedMemoriesDetailed(
  pool: Pool,
  input: {
    workspaceId: string;
    query: string;
    scope?: string;
    vaultId?: string;
    allowedVaultIds?: string[];
    entity?: string;
    maxClassification: MemoryClassification;
    limit?: number;
    mode?: 'compact' | 'full';
    tokenBudget?: number;
    recordRecall?: boolean;
  },
): Promise<MemorySearchResponse> {
  const allowedClasses = allowedClassifications(input.maxClassification);
  const limit = Math.min(Math.max(input.limit ?? 10, 1), 50);
  const mode = input.mode ?? 'full';
  const tokenBudget = Math.min(
    Math.max(input.tokenBudget ?? (mode === 'compact' ? 1500 : 12000), 150),
    30000,
  );
  const temporalIntent = detectTemporalIntent(input.query);

  // Fail closed when profile memory routing allows zero vaults or requested vault is unauthorized
  if (
    input.allowedVaultIds !== undefined &&
    (input.allowedVaultIds.length === 0 ||
      (input.vaultId && !input.allowedVaultIds.includes(input.vaultId)))
  ) {
    return {
      memories: [],
      meta: {
        mode,
        temporalIntent,
        totalMatched: 0,
        returnedCount: 0,
        estimatedTokens: 0,
        fullMatchedTokens: 0,
        savedTokens: 0,
        signalsUsed: ['bm25', 'entity', 'decay', 'temporal'],
      },
    };
  }

  const queryTerms = lemmatizeTokens(input.query);
  const queryEntities = extractEntities(input.query);
  if (input.entity?.trim()) {
    const ent = input.entity.trim();
    if (!queryEntities.some((e) => e.normalized === ent.toLowerCase())) {
      queryEntities.push({ type: 'PROPER', text: ent, normalized: ent.toLowerCase() });
    }
  }
  const queryEmbeddingResult = await generateOptionalEmbedding(input.query);

  return withWorkspaceTransaction(pool, input.workspaceId, async (client) => {
    const res = await client.query<{
      id: string;
      vault_id: string | null;
      scope: string;
      category: string;
      classification: string;
      source_origin: string;
      title: string;
      content: string;
      entities: string[] | null;
      pinned: boolean;
      recall_count: number;
      last_recalled_at: Date | null;
      supersedes_id: string | null;
      event_date: Date | null;
      revision: number;
      updated_at: Date;
      embedding: number[] | null;
    }>(
      `SELECT m.id, m.vault_id, m.scope, m.category, m.classification, m.source_origin,
              m.title, m.content, m.entities, m.pinned, m.recall_count, m.last_recalled_at,
              m.supersedes_id, m.event_date, m.revision, m.updated_at,
              me.embedding AS embedding
       FROM memories m
       LEFT JOIN memory_embeddings me
         ON me.memory_id = m.id AND me.workspace_id = m.workspace_id
       WHERE m.workspace_id = $1
         AND m.deleted_at IS NULL
         AND m.trust_status = 'confirmed'
         AND m.classification = ANY($2::text[])
         AND ($3::text IS NULL OR m.scope = $3)
         AND ($4::uuid IS NULL OR m.vault_id = $4)
         AND ($5::uuid[] IS NULL OR m.vault_id = ANY($5::uuid[]))
         AND (m.expires_at IS NULL OR m.expires_at > now())
       ORDER BY m.pinned DESC, m.updated_at DESC
       LIMIT 500`,
      [
        input.workspaceId,
        allowedClasses,
        input.scope ?? null,
        input.vaultId ?? null,
        input.allowedVaultIds ?? null,
      ],
    );

    const rows = res.rows;
    if (rows.length === 0) {
      return {
        memories: [],
        meta: {
          mode,
          temporalIntent,
          totalMatched: 0,
          returnedCount: 0,
          estimatedTokens: 0,
          fullMatchedTokens: 0,
          savedTokens: 0,
          signalsUsed: ['bm25', 'entity', 'decay', 'temporal'],
        },
      };
    }

    const supersededSet = new Set<string>();
    for (const r of rows) {
      if (r.supersedes_id) supersededSet.add(r.supersedes_id);
    }

    const tokenizedDocs = rows.map((r) => buildSearchTokens(r.title, r.content));
    const bm25 = new BM25Scorer(tokenizedDocs);
    const [midpoint, steepness] = getBm25Params(queryTerms.length);
    const rawQueryLower = input.query.trim().toLowerCase();
    const entityFilterLower = input.entity?.trim().toLowerCase();
    const hasSemantic = Boolean(
      queryEmbeddingResult && rows.some((r) => Array.isArray(r.embedding) && r.embedding.length > 0),
    );
    const signalsUsed = hasSemantic
      ? ['semantic', 'bm25', 'entity', 'decay', 'temporal']
      : ['bm25', 'entity', 'decay', 'temporal'];
    const nowMs = Date.now();

    const scoredCandidates: Array<MemorySearchHit & { _rawRank: number }> = [];

    for (let i = 0; i < rows.length; i++) {
      const r = rows[i]!;
      const storedEntities = Array.isArray(r.entities) ? r.entities.map(String) : [];
      const docEntities =
        storedEntities.length > 0
          ? storedEntities.map((t) => ({ type: 'PROPER' as const, text: t, normalized: t.toLowerCase() }))
          : extractEntities(`${r.title}\n${r.content}`);

      if (entityFilterLower && !docEntities.some((de) => de.normalized.includes(entityFilterLower))) {
        continue;
      }

      const rawBm25 = bm25.scoreDocument(queryTerms, i);
      const bm25Norm = normalizeBm25(rawBm25, midpoint, steepness);

      const haystackLower = `${r.title}\n${r.content}`.toLowerCase();
      const exactSubstrHit = rawQueryLower.length >= 3 && haystackLower.includes(rawQueryLower);

      const entityMatch = computeEntityMatch(queryEntities, docEntities);
      const entityBoost = entityMatch.overlapScore * ENTITY_BOOST_WEIGHT;

      const semanticScore =
        hasSemantic && queryEmbeddingResult && Array.isArray(r.embedding)
          ? cosineSimilarity(queryEmbeddingResult.vector, r.embedding)
          : 0;

      const hasRelevance =
        bm25Norm > 0 ||
        entityMatch.overlapScore > 0 ||
        exactSubstrHit ||
        semanticScore >= 0.45 ||
        Boolean(entityFilterLower);
      if (!hasRelevance) continue;

      const isSuperseded = supersededSet.has(r.id);
      const strengthScore =
        computeMemoryStrength({
          updatedAt: r.updated_at,
          lastRecalledAt: r.last_recalled_at,
          recallCount: r.recall_count,
          pinned: r.pinned,
          nowMs,
        }) * DECAY_STRENGTH_WEIGHT;
      const temporalScore =
        computeTemporalScore({
          intent: temporalIntent,
          isSuperseded,
          updatedAt: r.updated_at,
          eventDate: r.event_date,
          nowMs,
        }) * TEMPORAL_BOOST_WEIGHT;
      const pinnedBoost = r.pinned ? PINNED_BOOST_WEIGHT : 0;

      const maxPossible =
        1.0 +
        (hasSemantic ? 1.0 : 0) +
        (queryEntities.length > 0 ? ENTITY_BOOST_WEIGHT : 0) +
        DECAY_STRENGTH_WEIGHT +
        TEMPORAL_BOOST_WEIGHT +
        PINNED_BOOST_WEIGHT;

      const rawCombined =
        bm25Norm +
        (exactSubstrHit ? 0.35 : 0) +
        entityBoost +
        (hasSemantic ? semanticScore : 0) +
        strengthScore +
        temporalScore +
        pinnedBoost;
      const finalScore = Math.min(1, Number((rawCombined / maxPossible).toFixed(4)));

      const fullTokens = estimateTokens(`${r.title}\n${r.content}`);
      const excerpt = buildFocusedExcerpt(r.content, queryTerms, entityMatch.matched, 360);
      const outContent = mode === 'compact' ? excerpt : r.content;
      const outTokens = estimateTokens(`${r.title}\n${outContent}`);

      scoredCandidates.push({
        id: r.id,
        vaultId: r.vault_id,
        scope: r.scope,
        category: r.category,
        classification: r.classification,
        sourceOrigin: r.source_origin,
        title: r.title,
        content: outContent,
        excerpt,
        entities: docEntities.map((e) => e.text),
        pinned: r.pinned,
        recallCount: r.recall_count,
        supersedesId: r.supersedes_id,
        isSuperseded,
        eventDate: r.event_date ? r.event_date.toISOString() : null,
        revision: r.revision,
        updatedAt: r.updated_at.toISOString(),
        score: finalScore,
        matchedEntities: entityMatch.matched,
        estimatedTokens: outTokens,
        fullTokens,
        truncated: outContent.length < r.content.length,
        _rawRank: finalScore,
      });
    }

    scoredCandidates.sort((a, b) => b._rawRank - a._rawRank || b.updatedAt.localeCompare(a.updatedAt));
    const topCandidates = scoredCandidates.slice(0, limit);

    const packed: MemorySearchHit[] = [];
    let usedTokens = 0;
    for (const hit of topCandidates) {
      if (packed.length > 0 && usedTokens + hit.estimatedTokens > tokenBudget) {
        break;
      }
      usedTokens += hit.estimatedTokens;
      const { _rawRank: _ignored, ...cleanHit } = hit;
      packed.push(cleanHit);
    }

    // Reinforce recall_count for returned memories so frequently useful facts stay high-strength
    if (input.recordRecall !== false && packed.length > 0) {
      const hitIds = packed.map((m) => m.id);
      await client.query(
        `UPDATE memories
         SET recall_count = recall_count + 1,
             last_recalled_at = now()
         WHERE workspace_id = $1 AND id = ANY($2::uuid[])`,
        [input.workspaceId, hitIds],
      );
      for (const m of packed) {
        m.recallCount += 1;
      }
    }

    const fullMatchedTokens = packed.reduce((acc, m) => acc + m.fullTokens, 0);

    return {
      memories: packed,
      meta: {
        mode,
        temporalIntent,
        totalMatched: scoredCandidates.length,
        returnedCount: packed.length,
        estimatedTokens: usedTokens,
        fullMatchedTokens,
        savedTokens: Math.max(0, fullMatchedTokens - usedTokens),
        signalsUsed,
      },
    };
  }, { role: 'glassgate_app' });
}

export async function searchAuthorizedMemories(
  pool: Pool,
  input: {
    workspaceId: string;
    query: string;
    scope?: string;
    vaultId?: string;
    allowedVaultIds?: string[];
    entity?: string;
    maxClassification: MemoryClassification;
    limit?: number;
    mode?: 'compact' | 'full';
    tokenBudget?: number;
    recordRecall?: boolean;
  },
): Promise<MemorySearchHit[]> {
  const res = await searchAuthorizedMemoriesDetailed(pool, input);
  return res.memories;
}

export async function getCoreMemories(
  pool: Pool,
  input: {
    workspaceId: string;
    vaultId?: string;
    allowedVaultIds?: string[];
    maxClassification: MemoryClassification;
    tokenBudget?: number;
  },
) {
  if (
    input.allowedVaultIds !== undefined &&
    (input.allowedVaultIds.length === 0 ||
      (input.vaultId && !input.allowedVaultIds.includes(input.vaultId)))
  ) {
    return { coreMemories: [], estimatedTokens: 0 };
  }

  const allowedClasses = allowedClassifications(input.maxClassification);
  const budget = Math.min(Math.max(input.tokenBudget ?? 1200, 100), 8000);

  return withWorkspaceTransaction(pool, input.workspaceId, async (client) => {
    const res = await client.query<{
      id: string;
      vault_id: string | null;
      scope: string;
      category: string;
      classification: string;
      title: string;
      content: string;
      entities: string[] | null;
      recall_count: number;
      updated_at: Date;
    }>(
      `SELECT id, vault_id, scope, category, classification, title, content, entities, recall_count, updated_at
       FROM memories
       WHERE workspace_id = $1
         AND deleted_at IS NULL
         AND trust_status = 'confirmed'
         AND pinned = true
         AND classification = ANY($2::text[])
         AND ($3::uuid IS NULL OR vault_id = $3)
         AND ($4::uuid[] IS NULL OR vault_id = ANY($4::uuid[]))
         AND (expires_at IS NULL OR expires_at > now())
       ORDER BY recall_count DESC, updated_at DESC
       LIMIT 30`,
      [input.workspaceId, allowedClasses, input.vaultId ?? null, input.allowedVaultIds ?? null],
    );

    const out: Array<{
      id: string;
      vaultId: string | null;
      scope: string;
      category: string;
      title: string;
      content: string;
      entities: string[];
      estimatedTokens: number;
    }> = [];
    let usedTokens = 0;

    for (const r of res.rows) {
      const tok = estimateTokens(`${r.title}\n${r.content}`);
      if (out.length > 0 && usedTokens + tok > budget) break;
      usedTokens += tok;
      out.push({
        id: r.id,
        vaultId: r.vault_id,
        scope: r.scope,
        category: r.category,
        title: r.title,
        content: r.content,
        entities: Array.isArray(r.entities) ? r.entities.map(String) : [],
        estimatedTokens: tok,
      });
    }

    return { coreMemories: out, estimatedTokens: usedTokens };
  }, { role: 'glassgate_app' });
}

export async function listWorkspaceEntities(
  pool: Pool,
  input: {
    workspaceId: string;
    vaultId?: string;
    allowedVaultIds?: string[];
    maxClassification: MemoryClassification;
    limit?: number;
  },
) {
  if (
    input.allowedVaultIds !== undefined &&
    (input.allowedVaultIds.length === 0 ||
      (input.vaultId && !input.allowedVaultIds.includes(input.vaultId)))
  ) {
    return [];
  }

  const allowedClasses = allowedClassifications(input.maxClassification);
  const limit = Math.min(Math.max(input.limit ?? 25, 1), 100);

  return withWorkspaceTransaction(pool, input.workspaceId, async (client) => {
    const res = await client.query<{
      id: string;
      title: string;
      content: string;
      category: string;
      entities: string[] | null;
    }>(
      `SELECT id, title, content, category, entities
       FROM memories
       WHERE workspace_id = $1
         AND deleted_at IS NULL
         AND trust_status = 'confirmed'
         AND scope <> 'memory-bank'
         AND classification = ANY($2::text[])
         AND ($3::uuid IS NULL OR vault_id = $3)
         AND ($4::uuid[] IS NULL OR vault_id = ANY($4::uuid[]))
         AND (expires_at IS NULL OR expires_at > now())
       ORDER BY updated_at DESC
       LIMIT 300`,
      [input.workspaceId, allowedClasses, input.vaultId ?? null, input.allowedVaultIds ?? null],
    );

    const counts = new Map<
      string,
      { name: string; count: number; categories: Set<string>; memoryIds: string[] }
    >();

    for (const row of res.rows) {
      const ents =
        Array.isArray(row.entities) && row.entities.length > 0
          ? row.entities.map(String)
          : extractEntities(`${row.title}\n${row.content}`).map((e) => e.text);
      for (const e of ents) {
        const key = e.trim().toLowerCase();
        if (!key) continue;
        const entry = counts.get(key) ?? {
          name: e,
          count: 0,
          categories: new Set<string>(),
          memoryIds: [],
        };
        entry.count += 1;
        entry.categories.add(row.category);
        entry.memoryIds.push(row.id);
        counts.set(key, entry);
      }
    }

    return Array.from(counts.values())
      .sort((a, b) => b.count - a.count || a.name.localeCompare(b.name))
      .slice(0, limit)
      .map((item) => ({
        entity: item.name,
        count: item.count,
        categories: Array.from(item.categories),
        memoryIds: item.memoryIds.slice(0, 10),
      }));
  }, { role: 'glassgate_app' });
}

export async function getAuthorizedMemoriesByIds(
  pool: Pool,
  input: {
    workspaceId: string;
    ids: string[];
    allowedVaultIds?: string[];
    maxClassification: MemoryClassification;
  },
) {
  if (input.ids.length === 0) return [];
  if (input.allowedVaultIds !== undefined && input.allowedVaultIds.length === 0) return [];
  const allowedClasses = allowedClassifications(input.maxClassification);
  const cleanIds = input.ids.slice(0, 20);

  return withWorkspaceTransaction(pool, input.workspaceId, async (client) => {
    const res = await client.query<{
      id: string;
      vault_id: string | null;
      scope: string;
      category: string;
      classification: string;
      source_origin: string;
      title: string;
      content: string;
      entities: string[] | null;
      pinned: boolean;
      recall_count: number;
      supersedes_id: string | null;
      event_date: Date | null;
      revision: number;
      updated_at: Date;
    }>(
      `SELECT id, vault_id, scope, category, classification, source_origin, title, content,
              entities, pinned, recall_count, supersedes_id, event_date, revision, updated_at
       FROM memories
       WHERE workspace_id = $1
         AND id = ANY($2::uuid[])
         AND deleted_at IS NULL
         AND trust_status = 'confirmed'
         AND classification = ANY($3::text[])
         AND ($4::uuid[] IS NULL OR vault_id = ANY($4::uuid[]))
         AND (expires_at IS NULL OR expires_at > now())`,
      [input.workspaceId, cleanIds, allowedClasses, input.allowedVaultIds ?? null],
    );

    if (res.rows.length > 0) {
      await client.query(
        `UPDATE memories
         SET recall_count = recall_count + 1,
             last_recalled_at = now()
         WHERE workspace_id = $1 AND id = ANY($2::uuid[])`,
        [input.workspaceId, res.rows.map((r) => r.id)],
      );
    }

    return res.rows.map((r) => ({
      id: r.id,
      vaultId: r.vault_id,
      scope: r.scope,
      category: r.category,
      classification: r.classification,
      sourceOrigin: r.source_origin,
      title: r.title,
      content: r.content,
      entities: Array.isArray(r.entities) ? r.entities.map(String) : [],
      pinned: r.pinned,
      recallCount: r.recall_count + 1,
      supersedesId: r.supersedes_id,
      eventDate: r.event_date ? r.event_date.toISOString() : null,
      revision: r.revision,
      estimatedTokens: estimateTokens(`${r.title}\n${r.content}`),
      updatedAt: r.updated_at.toISOString(),
    }));
  }, { role: 'glassgate_app' });
}

export async function exportWorkspaceMemories(
  pool: Pool,
  workspaceId: string,
  format: 'json' | 'markdown',
  vaultId?: string,
): Promise<string> {
  return withWorkspaceTransaction(pool, workspaceId, async (client) => {
    const res = await client.query<{
      id: string;
      vault_id: string | null;
      vault_name: string | null;
      scope: string;
      category: string;
      classification: string;
      trust_status: string;
      source_origin: string;
      title: string;
      content: string;
      entities: string[] | null;
      pinned: boolean;
      recall_count: number;
      revision: number;
      created_at: Date;
    }>(
      `SELECT m.id, m.vault_id, v.name AS vault_name, m.scope, m.category, m.classification, m.trust_status, m.source_origin,
              m.title, m.content, m.entities, m.pinned, m.recall_count, m.revision, m.created_at
       FROM memories m
       LEFT JOIN memory_vaults v ON v.id = m.vault_id AND v.workspace_id = m.workspace_id
       WHERE m.workspace_id = $1
         AND m.deleted_at IS NULL
         AND ($2::uuid IS NULL OR m.vault_id = $2)
       ORDER BY m.pinned DESC, m.created_at ASC`,
      [workspaceId, vaultId ?? null],
    );
    if (format === 'json') {
      return JSON.stringify(
        res.rows.map((r) => ({ ...r, created_at: r.created_at.toISOString() })),
        null,
        2,
      );
    }
    if (format === 'markdown') {
      return res.rows
        .map(
          (r) =>
            `## ${r.pinned ? '[Pinned] ' : ''}${r.title}\n- **Vault:** ${r.vault_name ?? 'General'} | **Scope:** ${r.scope} | **Category:** ${r.category} | **Classification:** ${r.classification} | **Status:** ${r.trust_status}\n\n${r.content}\n`,
        )
        .join('\n---\n\n');
    }
    return '';
  }, { role: 'glassgate_app' });
}

export const MEMORY_BANK_FILES: Array<{
  filename: string;
  label: string;
  description: string;
  template: string;
}> = [
  {
    filename: 'projectbrief.md',
    label: 'Project Brief',
    description: 'Core goals, scope, and high-level requirements.',
    template: '# Project Brief\n\n## Goals\n- Describe what this project or workspace is trying to achieve.\n\n## Scope\n- Key deliverables and boundaries.\n',
  },
  {
    filename: 'productContext.md',
    label: 'Product Context',
    description: 'Why this exists, who uses it, and UX goals.',
    template: '# Product Context\n\n## Problem\n- What problem are we solving?\n\n## User Experience Goals\n- How should this feel for users?\n',
  },
  {
    filename: 'activeContext.md',
    label: 'Active Context',
    description: 'Current focus, recent changes, and immediate next steps.',
    template: '# Active Context\n\n## Current Focus\n- What is actively being worked on right now?\n\n## Next Steps\n- Immediate follow-up tasks.\n',
  },
  {
    filename: 'systemPatterns.md',
    label: 'System Patterns',
    description: 'Architecture, key technical decisions, and conventions.',
    template: '# System Patterns\n\n## Architecture\n- Core components and how they connect.\n\n## Decisions\n- Key conventions and patterns to follow.\n',
  },
  {
    filename: 'techContext.md',
    label: 'Tech Context',
    description: 'Stack, dependencies, environments, and constraints.',
    template: '# Tech Context\n\n## Stack\n- Languages, frameworks, databases, and tools.\n\n## Constraints\n- Environment setup or technical limits.\n',
  },
  {
    filename: 'progress.md',
    label: 'Progress',
    description: 'What works, what is left to build, and known issues.',
    template: '# Progress\n\n## Completed\n- What is already working.\n\n## Remaining\n- Open items and known issues.\n',
  },
];

export async function updateMemory(
  pool: Pool,
  input: {
    workspaceId: string;
    memoryId: string;
    vaultId?: string;
    title?: string;
    content?: string;
    scope?: string;
    category?: string;
    classification?: MemoryClassification;
    pinned?: boolean;
    actorId: string;
  },
) {
  return withWorkspaceTransaction(pool, input.workspaceId, async (client) => {
    const existing = await client.query<{
      id: string;
      vault_id: string | null;
      title: string;
      content: string;
      scope: string;
      category: string;
      classification: MemoryClassification;
      pinned: boolean;
      revision: number;
    }>(
      `SELECT id, vault_id, title, content, scope, category, classification, pinned, revision
       FROM memories
       WHERE id = $1 AND workspace_id = $2 AND deleted_at IS NULL`,
      [input.memoryId, input.workspaceId],
    );
    const cur = existing.rows[0];
    if (!cur) return null;

    let nextVaultId = cur.vault_id;
    if (input.vaultId !== undefined) {
      const vRes = await client.query<{ id: string }>(
        'SELECT id FROM memory_vaults WHERE id = $1 AND workspace_id = $2',
        [input.vaultId, input.workspaceId],
      );
      if (!vRes.rows[0]) throw new Error('MEMORY_VAULT_NOT_FOUND');
      nextVaultId = vRes.rows[0].id;
    }

    const nextTitle = input.title ?? cur.title;
    const nextContent = input.content ?? cur.content;
    const nextScope = input.scope ?? cur.scope;
    const nextCategory = input.category ?? cur.category;
    const nextClass = input.classification ?? cur.classification;
    const nextPinned = input.pinned !== undefined ? input.pinned : cur.pinned;
    const nextRev = cur.revision + 1;
    const fullText = `${nextTitle}\n${nextContent}`;
    const containsSecretWarning = detectLikelySecretWarning(fullText);
    const nextEntities = extractEntities(fullText).map((e) => e.text);

    await client.query(
      `UPDATE memories
       SET vault_id = $3, title = $4, content = $5, scope = $6, category = $7, classification = $8,
           pinned = $9, entities = $10::jsonb, revision = $11, contains_secret_warning = $12, updated_at = now()
       WHERE id = $1 AND workspace_id = $2`,
      [
        input.memoryId,
        input.workspaceId,
        nextVaultId,
        nextTitle,
        nextContent,
        nextScope,
        nextCategory,
        nextClass,
        nextPinned,
        JSON.stringify(nextEntities),
        nextRev,
        containsSecretWarning,
      ],
    );
    await client.query(
      `INSERT INTO memory_versions (workspace_id, memory_id, revision, title, content, changed_by)
       VALUES ($1,$2,$3,$4,$5,$6)`,
      [input.workspaceId, input.memoryId, nextRev, nextTitle, nextContent, input.actorId],
    );

    await upsertOptionalEmbedding(client, input.workspaceId, input.memoryId, fullText);

    return {
      id: input.memoryId,
      vaultId: nextVaultId,
      revision: nextRev,
      pinned: nextPinned,
      entities: nextEntities,
      containsSecretWarning,
    };
  }, { role: 'glassgate_app' });
}

export async function deleteMemory(pool: Pool, workspaceId: string, memoryId: string): Promise<boolean> {
  return withWorkspaceTransaction(pool, workspaceId, async (client) => {
    const res = await client.query(
      `UPDATE memories SET deleted_at = now(), updated_at = now()
       WHERE id = $1 AND workspace_id = $2 AND deleted_at IS NULL`,
      [memoryId, workspaceId],
    );
    return (res.rowCount ?? 0) > 0;
  }, { role: 'glassgate_app' });
}

export async function initMemoryBank(
  pool: Pool,
  workspaceId: string,
  actorId: string,
  vaultId?: string | null,
) {
  return withWorkspaceTransaction(pool, workspaceId, async (client) => {
    const resolvedVault = vaultId
      ? (await client.query<{ id: string }>('SELECT id FROM memory_vaults WHERE id = $1 AND workspace_id = $2', [vaultId, workspaceId])).rows[0]
      : await ensureDefaultMemoryVaultInTx(client, workspaceId);
    if (!resolvedVault) throw new Error('MEMORY_VAULT_NOT_FOUND');

    const existing = await client.query<{ title: string }>(
      `SELECT title FROM memories
       WHERE workspace_id = $1 AND vault_id = $2 AND scope = 'memory-bank' AND deleted_at IS NULL`,
      [workspaceId, resolvedVault.id],
    );
    const existingSet = new Set(existing.rows.map((r) => r.title));
    let createdCount = 0;

    for (const file of MEMORY_BANK_FILES) {
      if (existingSet.has(file.filename)) continue;
      const ins = await client.query<{ id: string }>(
        `INSERT INTO memories (
           workspace_id, vault_id, scope, category, classification, trust_status,
           source_origin, source_ref, title, content, contains_secret_warning
         ) VALUES ($1,$2,'memory-bank','memory_bank_doc','general','confirmed','user','memory-bank',$3,$4,false)
         RETURNING id`,
        [workspaceId, resolvedVault.id, file.filename, file.template],
      );
      const id = ins.rows[0]!.id;
      await client.query(
        `INSERT INTO memory_versions (workspace_id, memory_id, revision, title, content, changed_by)
         VALUES ($1,$2,1,$3,$4,$5)`,
        [workspaceId, id, file.filename, file.template, actorId],
      );
      createdCount += 1;
    }

    return { createdCount, vaultId: resolvedVault.id };
  }, { role: 'glassgate_app' });
}

function extractMarkdownHeadings(md: string): string[] {
  const out: string[] = [];
  for (const line of md.split('\n')) {
    const m = line.match(/^#{1,3}\s+(.+)$/);
    if (m?.[1]) out.push(m[1].trim());
  }
  return out;
}

function extractMarkdownSection(md: string, sectionQuery: string): string | null {
  const lines = md.split('\n');
  const needle = sectionQuery.trim().toLowerCase();
  let capturing = false;
  let capturedLevel = 0;
  const buf: string[] = [];

  for (const line of lines) {
    const m = line.match(/^(#{1,3})\s+(.+)$/);
    if (m) {
      const level = m[1]!.length;
      const heading = m[2]!.trim().toLowerCase();
      if (capturing && level <= capturedLevel) {
        break;
      }
      if (!capturing && (heading === needle || heading.includes(needle))) {
        capturing = true;
        capturedLevel = level;
      }
    }
    if (capturing) buf.push(line);
  }
  return buf.length > 0 ? buf.join('\n').trim() : null;
}

export async function readMemoryBank(
  pool: Pool,
  input: {
    workspaceId: string;
    vaultId?: string;
    allowedVaultIds?: string[];
    file?: string;
    section?: string;
    query?: string;
    mode?: 'index' | 'full';
    maxClassification: MemoryClassification;
  },
) {
  if (
    input.allowedVaultIds !== undefined &&
    (input.allowedVaultIds.length === 0 ||
      (input.vaultId && !input.allowedVaultIds.includes(input.vaultId)))
  ) {
    return [];
  }
  const allowedClasses = allowedClassifications(input.maxClassification);
  const effectiveMode = input.mode ?? (input.file ? 'full' : 'index');

  return withWorkspaceTransaction(pool, input.workspaceId, async (client) => {
    const res = await client.query<{
      id: string;
      vault_id: string | null;
      title: string;
      content: string;
      classification: string;
      revision: number;
      updated_at: Date;
    }>(
      `SELECT id, vault_id, title, content, classification, revision, updated_at
       FROM memories
       WHERE workspace_id = $1
         AND deleted_at IS NULL
         AND scope = 'memory-bank'
         AND trust_status = 'confirmed'
         AND classification = ANY($2::text[])
         AND ($3::text IS NULL OR title = $3)
         AND ($4::uuid IS NULL OR vault_id = $4)
         AND ($5::uuid[] IS NULL OR vault_id = ANY($5::uuid[]))
       ORDER BY created_at ASC`,
      [input.workspaceId, allowedClasses, input.file ?? null, input.vaultId ?? null, input.allowedVaultIds ?? null],
    );

    const q = input.query?.trim();
    const queryTerms = q ? lemmatizeTokens(q) : [];
    const queryEntities = q ? extractEntities(q) : [];
    const tokenizedDocs = res.rows.map((r) => buildSearchTokens(r.title, r.content));
    const bm25 = new BM25Scorer(tokenizedDocs);

    const mapped = res.rows.map((r, idx) => {
      const headings = extractMarkdownHeadings(r.content);
      const estimatedTokens = estimateTokens(r.content);
      let score = 0;
      if (q) {
        score += bm25.scoreDocument(queryTerms, idx);
        const docEntities = extractEntities(`${r.title}\n${r.content}`);
        score += computeEntityMatch(queryEntities, docEntities).overlapScore * 2.5;
        const lowerQ = q.toLowerCase();
        if (r.title.toLowerCase().includes(lowerQ)) score += 3;
        if (headings.some((h) => h.toLowerCase().includes(lowerQ))) score += 2;
      }
      return { r, headings, estimatedTokens, score };
    });

    const filtered = q
      ? mapped.filter((m) => m.score > 0).sort((a, b) => b.score - a.score)
      : mapped;

    return filtered.map(({ r, headings, estimatedTokens }) => {
      if (effectiveMode === 'index' && !input.file && !input.section) {
        const preview = r.content
          .split('\n')
          .filter((l) => l.trim() && !l.startsWith('#'))
          .slice(0, 2)
          .join(' ')
          .slice(0, 140);
        return {
          id: r.id,
          file: r.title,
          headings,
          preview,
          estimatedTokens,
          classification: r.classification,
          revision: r.revision,
          updatedAt: r.updated_at.toISOString(),
        };
      }

      const selectedContent = input.section
        ? extractMarkdownSection(r.content, input.section) ?? r.content
        : r.content;

      return {
        id: r.id,
        file: r.title,
        section: input.section,
        headings,
        content: selectedContent,
        estimatedTokens: estimateTokens(selectedContent),
        fullDocTokens: estimatedTokens,
        classification: r.classification,
        revision: r.revision,
        updatedAt: r.updated_at.toISOString(),
      };
    });
  }, { role: 'glassgate_app' });
}
