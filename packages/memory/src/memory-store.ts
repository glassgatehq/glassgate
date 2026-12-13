import crypto from 'node:crypto';
import type { Pool, PoolClient } from 'pg';
import type {
  MemoryProvenance,
  MemoryRelationInput,
  MemoryTrustTier,
  MemoryType,
  MemoryVaultArchetype,
  MemoryVaultPolicyConfig,
  MemoryVaultVisibility,
} from '@glassgate/contracts';
import { withWorkspaceTransaction } from '@glassgate/database';
import { BM25Scorer, getBm25Params, normalizeBm25 } from './bm25.js';
import {
  detectHeuristicContradiction,
  enqueueCascadeConflictsInTx,
  type MemoryBriefingRecord,
} from './consolidation.js';
import {
  formatPgVectorLiteral,
  generateOptionalEmbedding,
} from './embeddings.js';
import { computeEntityMatch, extractEntities } from './entity-extraction.js';
import {
  classifyMemoryCategory,
  detectTemporalIntent,
  extractEventDate,
  extractFactsSmart,
} from './fact-extractor.js';
import {
  defaultMemoryGraphBackend,
  syncMemoryGraphInTx,
  type GraphHopStep,
} from './graph-store.js';
import {
  formatMemoryAsFrontmatterMarkdown,
  parseUniversalMemoryImport,
} from './importers.js';
import { lemmatizeTokens } from './lemmatization.js';
import {
  matchesStructuredTermConstraints,
  parseStructuredMemoryQuery,
} from './query-parser.js';
import { rerankOptionalCandidates } from './reranker.js';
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

export const DEFAULT_VAULT_POLICY_CONFIG: MemoryVaultPolicyConfig = {
  enabledTypes: ['working', 'core', 'semantic', 'episodic', 'graph'],
  defaultTtlDays: { working: 7, episodic: null, semantic: null, core: null, sourceChunks: 180 },
  consolidationMode: 'heuristic',
  taintedWritePolicy: 'quarantine_working',
  autoCompileBriefings: true,
  coreTokenCap: 1500,
};

export function policyConfigForArchetype(
  archetype: MemoryVaultArchetype,
  overrides?: Partial<MemoryVaultPolicyConfig>,
): MemoryVaultPolicyConfig {
  const base: MemoryVaultPolicyConfig =
    archetype === 'personal'
      ? {
          ...DEFAULT_VAULT_POLICY_CONFIG,
          enabledTypes: ['working', 'core', 'semantic', 'episodic', 'graph'],
          taintedWritePolicy: 'propose_flagged',
        }
      : archetype === 'scratchpad'
        ? {
            ...DEFAULT_VAULT_POLICY_CONFIG,
            enabledTypes: ['working', 'episodic'],
            defaultTtlDays: { working: 3, episodic: 30, semantic: null, core: null, sourceChunks: 30 },
            autoCompileBriefings: false,
          }
        : archetype === 'reference'
          ? {
              ...DEFAULT_VAULT_POLICY_CONFIG,
              enabledTypes: ['core', 'semantic', 'graph'],
              consolidationMode: 'off',
              taintedWritePolicy: 'block',
            }
          : { ...DEFAULT_VAULT_POLICY_CONFIG };

  if (!overrides) return base;
  return {
    ...base,
    ...overrides,
    defaultTtlDays: {
      ...base.defaultTtlDays,
      ...(overrides.defaultTtlDays ?? {}),
    },
  };
}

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
  visibility_scope: MemoryVaultVisibility;
  owner_user_id: string | null;
  owner_agent_id: string | null;
  archetype: MemoryVaultArchetype;
  policy_config: MemoryVaultPolicyConfig;
  memory_count: number;
  pending_count: number;
  open_conflicts_count: number;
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

function mergePolicyConfig(raw: unknown): MemoryVaultPolicyConfig {
  if (!raw || typeof raw !== 'object') return { ...DEFAULT_VAULT_POLICY_CONFIG };
  const rec = raw as Partial<MemoryVaultPolicyConfig>;
  return {
    ...DEFAULT_VAULT_POLICY_CONFIG,
    ...rec,
    defaultTtlDays: {
      ...DEFAULT_VAULT_POLICY_CONFIG.defaultTtlDays,
      ...(rec.defaultTtlDays ?? {}),
    },
  };
}

// Per-pool cache checking whether pgvector halfvec column is installed
const pgvectorCapabilityCache = new WeakMap<Pool, boolean>();

async function checkHasPgvectorHalfvec(pool: Pool, client: PoolClient): Promise<boolean> {
  const cached = pgvectorCapabilityCache.get(pool);
  if (cached !== undefined) return cached;
  try {
    const res = await client.query<{ has_hv: boolean }>(
      `SELECT EXISTS (
         SELECT 1 FROM information_schema.columns
         WHERE table_name = 'memory_embeddings' AND column_name = 'embedding_halfvec'
       ) AS has_hv`,
    );
    const hasHv = Boolean(res.rows[0]?.has_hv);
    pgvectorCapabilityCache.set(pool, hasHv);
    return hasHv;
  } catch {
    return false;
  }
}

interface ResolvedVaultRow {
  id: string;
  slug: string;
  name: string;
  stateless: boolean;
  archetype: MemoryVaultArchetype;
  policy_config: MemoryVaultPolicyConfig;
}

export async function ensureDefaultMemoryVaultInTx(
  client: PoolClient,
  workspaceId: string,
): Promise<ResolvedVaultRow> {
  const existing = await client.query<{
    id: string;
    slug: string;
    name: string;
    stateless: boolean;
    archetype: MemoryVaultArchetype;
    policy_config: unknown;
  }>(
    `SELECT id, slug, name, stateless, archetype, policy_config
     FROM memory_vaults
     WHERE workspace_id = $1 AND is_default = true
     ORDER BY created_at ASC
     LIMIT 1`,
    [workspaceId],
  );
  if (existing.rows[0]) {
    return {
      ...existing.rows[0],
      policy_config: mergePolicyConfig(existing.rows[0].policy_config),
    };
  }

  const anyVault = await client.query<{
    id: string;
    slug: string;
    name: string;
    stateless: boolean;
    archetype: MemoryVaultArchetype;
    policy_config: unknown;
  }>(
    `SELECT id, slug, name, stateless, archetype, policy_config
     FROM memory_vaults
     WHERE workspace_id = $1
     ORDER BY created_at ASC
     LIMIT 1`,
    [workspaceId],
  );
  if (anyVault.rows[0]) {
    return {
      ...anyVault.rows[0],
      policy_config: mergePolicyConfig(anyVault.rows[0].policy_config),
    };
  }

  const created = await client.query<{
    id: string;
    slug: string;
    name: string;
    stateless: boolean;
    archetype: MemoryVaultArchetype;
    policy_config: unknown;
  }>(
    `INSERT INTO memory_vaults (workspace_id, slug, name, description, stateless, is_default)
     VALUES ($1, 'default', 'General', 'Default shared memory vault.', false, true)
     ON CONFLICT (workspace_id, slug) DO UPDATE SET is_default = true
     RETURNING id, slug, name, stateless, archetype, policy_config`,
    [workspaceId],
  );
  const row = created.rows[0]!;
  return {
    ...row,
    policy_config: mergePolicyConfig(row.policy_config),
  };
}

export async function listMemoryVaults(
  pool: Pool,
  workspaceId: string,
  options?: { userId?: string | null },
): Promise<MemoryVaultRecord[]> {
  return withWorkspaceTransaction(
    pool,
    workspaceId,
    async (client) => {
      await ensureDefaultMemoryVaultInTx(client, workspaceId);
      const res = await client.query<{
        id: string;
        workspace_id: string;
        slug: string;
        name: string;
        description: string;
        stateless: boolean;
        is_default: boolean;
        visibility_scope: MemoryVaultVisibility;
        owner_user_id: string | null;
        owner_agent_id: string | null;
        archetype: MemoryVaultArchetype;
        policy_config: unknown;
        memory_count: number;
        pending_count: number;
        open_conflicts_count: number;
        created_at: Date;
        updated_at: Date;
      }>(
        `SELECT v.id, v.workspace_id, v.slug, v.name, v.description, v.stateless, v.is_default,
                v.visibility_scope, v.owner_user_id, v.owner_agent_id, v.archetype, v.policy_config,
                COALESCE((SELECT count(*)::int FROM memories m WHERE m.workspace_id = v.workspace_id AND m.vault_id = v.id AND m.deleted_at IS NULL AND m.quarantined_at IS NULL AND m.scope <> 'memory-bank'), 0) AS memory_count,
                COALESCE((SELECT count(*)::int FROM memories m WHERE m.workspace_id = v.workspace_id AND m.vault_id = v.id AND m.deleted_at IS NULL AND m.quarantined_at IS NULL AND m.trust_status = 'proposed'), 0) AS pending_count,
                COALESCE((SELECT count(*)::int FROM memory_conflicts c WHERE c.workspace_id = v.workspace_id AND c.vault_id = v.id AND c.status = 'open'), 0) AS open_conflicts_count,
                v.created_at, v.updated_at
         FROM memory_vaults v
         WHERE v.workspace_id = $1
         ORDER BY v.is_default DESC, v.created_at ASC`,
        [workspaceId],
      );
      return res.rows.map((r) => ({
        ...r,
        policy_config: mergePolicyConfig(r.policy_config),
        created_at: r.created_at.toISOString(),
        updated_at: r.updated_at.toISOString(),
      }));
    },
    { role: 'glassgate_app', userId: options?.userId },
  );
}

export async function createMemoryVault(
  pool: Pool,
  input: {
    workspaceId: string;
    name: string;
    slug?: string;
    description?: string;
    stateless?: boolean;
    archetype?: MemoryVaultArchetype;
    visibilityScope?: MemoryVaultVisibility;
    ownerUserId?: string | null;
    ownerAgentId?: string | null;
    policyConfig?: Partial<MemoryVaultPolicyConfig>;
    userId?: string | null;
  },
): Promise<MemoryVaultRecord> {
  const archetype: MemoryVaultArchetype = input.archetype ?? (input.stateless ? 'reference' : 'general');
  const stateless = input.stateless ?? archetype === 'reference';
  const visibilityScope: MemoryVaultVisibility = input.visibilityScope ?? 'workspace_shared';
  const ownerUserId =
    visibilityScope === 'personal_private' ? (input.ownerUserId ?? input.userId ?? null) : (input.ownerUserId ?? null);
  const policyConfig = policyConfigForArchetype(archetype, input.policyConfig);

  return withWorkspaceTransaction(
    pool,
    input.workspaceId,
    async (client) => {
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
        visibility_scope: MemoryVaultVisibility;
        owner_user_id: string | null;
        owner_agent_id: string | null;
        archetype: MemoryVaultArchetype;
        policy_config: unknown;
        created_at: Date;
        updated_at: Date;
      }>(
        `INSERT INTO memory_vaults (
           workspace_id, slug, name, description, stateless, is_default,
           visibility_scope, owner_user_id, owner_agent_id, archetype, policy_config
         ) VALUES ($1, $2, $3, $4, $5, false, $6, $7, $8, $9, $10::jsonb)
         RETURNING id, workspace_id, slug, name, description, stateless, is_default,
                   visibility_scope, owner_user_id, owner_agent_id, archetype, policy_config, created_at, updated_at`,
        [
          input.workspaceId,
          candidate,
          input.name.trim(),
          (input.description ?? '').trim(),
          Boolean(stateless),
          visibilityScope,
          ownerUserId,
          input.ownerAgentId ?? null,
          archetype,
          JSON.stringify(policyConfig),
        ],
      );
      const r = res.rows[0]!;
      return {
        ...r,
        policy_config: mergePolicyConfig(r.policy_config),
        memory_count: 0,
        pending_count: 0,
        open_conflicts_count: 0,
        created_at: r.created_at.toISOString(),
        updated_at: r.updated_at.toISOString(),
      };
    },
    { role: 'glassgate_app', userId: input.userId ?? ownerUserId },
  );
}

export async function updateMemoryVault(
  pool: Pool,
  input: {
    workspaceId: string;
    vaultId: string;
    name?: string;
    description?: string;
    stateless?: boolean;
    archetype?: MemoryVaultArchetype;
    visibilityScope?: MemoryVaultVisibility;
    policyConfig?: Partial<MemoryVaultPolicyConfig>;
    userId?: string | null;
  },
): Promise<MemoryVaultRecord | null> {
  return withWorkspaceTransaction(
    pool,
    input.workspaceId,
    async (client) => {
      const existing = await client.query<{ policy_config: unknown; archetype: MemoryVaultArchetype }>(
        'SELECT policy_config, archetype FROM memory_vaults WHERE id = $1 AND workspace_id = $2',
        [input.vaultId, input.workspaceId],
      );
      if (!existing.rows[0]) return null;

      const mergedPolicy =
        input.policyConfig || input.archetype
          ? policyConfigForArchetype(input.archetype ?? existing.rows[0].archetype, {
              ...mergePolicyConfig(existing.rows[0].policy_config),
              ...(input.policyConfig ?? {}),
            })
          : null;

      const res = await client.query<{
        id: string;
        workspace_id: string;
        slug: string;
        name: string;
        description: string;
        stateless: boolean;
        is_default: boolean;
        visibility_scope: MemoryVaultVisibility;
        owner_user_id: string | null;
        owner_agent_id: string | null;
        archetype: MemoryVaultArchetype;
        policy_config: unknown;
        created_at: Date;
        updated_at: Date;
      }>(
        `UPDATE memory_vaults
         SET name = COALESCE($3, name),
             description = COALESCE($4, description),
             stateless = COALESCE($5, stateless),
             archetype = COALESCE($6, archetype),
             visibility_scope = COALESCE($7, visibility_scope),
             policy_config = COALESCE($8::jsonb, policy_config),
             updated_at = now()
         WHERE id = $1 AND workspace_id = $2
         RETURNING id, workspace_id, slug, name, description, stateless, is_default,
                   visibility_scope, owner_user_id, owner_agent_id, archetype, policy_config, created_at, updated_at`,
        [
          input.vaultId,
          input.workspaceId,
          input.name?.trim() ?? null,
          input.description !== undefined ? input.description.trim() : null,
          input.stateless !== undefined ? input.stateless : null,
          input.archetype ?? null,
          input.visibilityScope ?? null,
          mergedPolicy ? JSON.stringify(mergedPolicy) : null,
        ],
      );
      const r = res.rows[0];
      if (!r) return null;
      const counts = await client.query<{
        memory_count: number;
        pending_count: number;
        open_conflicts_count: number;
      }>(
        `SELECT
           COALESCE(count(*) FILTER (WHERE scope <> 'memory-bank' AND quarantined_at IS NULL), 0)::int AS memory_count,
           COALESCE(count(*) FILTER (WHERE trust_status = 'proposed' AND quarantined_at IS NULL), 0)::int AS pending_count,
           COALESCE((SELECT count(*)::int FROM memory_conflicts c WHERE c.workspace_id = $1 AND c.vault_id = $2 AND c.status = 'open'), 0) AS open_conflicts_count
         FROM memories
         WHERE workspace_id = $1 AND vault_id = $2 AND deleted_at IS NULL`,
        [input.workspaceId, r.id],
      );
      return {
        ...r,
        policy_config: mergePolicyConfig(r.policy_config),
        memory_count: counts.rows[0]?.memory_count ?? 0,
        pending_count: counts.rows[0]?.pending_count ?? 0,
        open_conflicts_count: counts.rows[0]?.open_conflicts_count ?? 0,
        created_at: r.created_at.toISOString(),
        updated_at: r.updated_at.toISOString(),
      };
    },
    { role: 'glassgate_app', userId: input.userId },
  );
}

export async function getVaultPolicyById(
  pool: Pool,
  workspaceId: string,
  vaultId?: string | null,
  userId?: string | null,
): Promise<ResolvedVaultRow> {
  return withWorkspaceTransaction(
    pool,
    workspaceId,
    async (client) => {
      if (vaultId) {
        const res = await client.query<{
          id: string;
          slug: string;
          name: string;
          stateless: boolean;
          archetype: MemoryVaultArchetype;
          policy_config: unknown;
        }>(
          'SELECT id, slug, name, stateless, archetype, policy_config FROM memory_vaults WHERE id = $1 AND workspace_id = $2',
          [vaultId, workspaceId],
        );
        if (res.rows[0]) {
          return {
            ...res.rows[0],
            policy_config: mergePolicyConfig(res.rows[0].policy_config),
          };
        }
      }
      return ensureDefaultMemoryVaultInTx(client, workspaceId);
    },
    { role: 'glassgate_app', userId },
  );
}

export async function deleteMemoryVault(
  pool: Pool,
  workspaceId: string,
  vaultId: string,
  userId?: string | null,
): Promise<{ deleted: boolean; reason?: 'NOT_FOUND' | 'CANNOT_DELETE_DEFAULT' }> {
  return withWorkspaceTransaction(
    pool,
    workspaceId,
    async (client) => {
      const target = await client.query<{ id: string; is_default: boolean }>(
        'SELECT id, is_default FROM memory_vaults WHERE id = $1 AND workspace_id = $2',
        [vaultId, workspaceId],
      );
      const row = target.rows[0];
      if (!row) return { deleted: false, reason: 'NOT_FOUND' };
      if (row.is_default) return { deleted: false, reason: 'CANNOT_DELETE_DEFAULT' };

      const defVault = await ensureDefaultMemoryVaultInTx(client, workspaceId);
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
    },
    { role: 'glassgate_app', userId },
  );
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

function computeTrustTier(row: {
  source_origin: string;
  memory_type: string;
  taint_flags: unknown;
}): MemoryTrustTier {
  const flags = Array.isArray(row.taint_flags) ? row.taint_flags : [];
  if (row.memory_type === 'working' && flags.length > 0) return 'working_tainted';
  if (flags.length > 0) return 'working_tainted';
  if (row.source_origin === 'user') return 'human_verified';
  return 'agent_confirmed';
}

function computeUtilityMultiplier(helpfulCount: number, unhelpfulCount: number): number {
  const total = helpfulCount + unhelpfulCount;
  if (total === 0) return 1.0;
  const ratio = (helpfulCount + 1) / (total + 2);
  // Bounded smoothly in [0.72, 1.22]
  return Number((0.72 + ratio * 0.5).toFixed(4));
}

async function storeVerbatimChunkInTx(
  client: PoolClient,
  input: {
    workspaceId: string;
    vaultId: string;
    rawContent: string;
    sessionKey?: string | null;
    sourceOrigin: 'user' | 'agent' | 'import' | 'hook';
    sourceRef?: string | null;
    taintFlags?: string[];
    provenance?: Record<string, unknown>;
    ttlDays?: number | null;
  },
): Promise<string> {
  const clean = input.rawContent.slice(0, 50_000);
  const sha = crypto.createHash('sha256').update(clean).digest('hex');

  const dup = await client.query<{ id: string }>(
    `SELECT id FROM memory_source_chunks
     WHERE workspace_id = $1 AND vault_id = $2 AND content_sha256 = $3 AND deleted_at IS NULL
     ORDER BY created_at DESC
     LIMIT 1`,
    [input.workspaceId, input.vaultId, sha],
  );
  if (dup.rows[0]) return dup.rows[0].id;

  const expiresAt =
    typeof input.ttlDays === 'number' && input.ttlDays > 0
      ? new Date(Date.now() + input.ttlDays * 86_400_000).toISOString()
      : null;

  const ins = await client.query<{ id: string }>(
    `INSERT INTO memory_source_chunks (
       workspace_id, vault_id, session_key, source_origin, source_ref,
       raw_content, content_sha256, taint_flags, provenance, expires_at
     ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8::jsonb,$9::jsonb,$10)
     RETURNING id`,
    [
      input.workspaceId,
      input.vaultId,
      input.sessionKey ?? null,
      input.sourceOrigin,
      input.sourceRef ?? null,
      clean,
      sha,
      JSON.stringify(input.taintFlags ?? []),
      JSON.stringify(input.provenance ?? {}),
      expiresAt,
    ],
  );
  return ins.rows[0]!.id;
}

async function upsertOptionalEmbedding(
  pool: Pool,
  client: PoolClient,
  workspaceId: string,
  vaultId: string,
  memoryId: string,
  text: string,
) {
  const emb = await generateOptionalEmbedding(text, { role: 'document' });
  if (!emb) return;
  try {
    const hasHalfvec = await checkHasPgvectorHalfvec(pool, client);
    if (hasHalfvec) {
      await client.query(
        `INSERT INTO memory_embeddings (workspace_id, vault_id, memory_id, model, dimensions, embedding, embedding_halfvec, updated_at)
         VALUES ($1, $2, $3, $4, $5, $6::jsonb, $7::halfvec, now())
         ON CONFLICT (memory_id) DO UPDATE
         SET vault_id = EXCLUDED.vault_id,
             model = EXCLUDED.model,
             dimensions = EXCLUDED.dimensions,
             embedding = EXCLUDED.embedding,
             embedding_halfvec = EXCLUDED.embedding_halfvec,
             updated_at = now()`,
        [
          workspaceId,
          vaultId,
          memoryId,
          emb.model,
          emb.vector.length,
          JSON.stringify(emb.vector),
          formatPgVectorLiteral(emb.vector),
        ],
      );
    } else {
      await client.query(
        `INSERT INTO memory_embeddings (workspace_id, vault_id, memory_id, model, dimensions, embedding, updated_at)
         VALUES ($1, $2, $3, $4, $5, $6::jsonb, now())
         ON CONFLICT (memory_id) DO UPDATE
         SET vault_id = EXCLUDED.vault_id,
             model = EXCLUDED.model,
             dimensions = EXCLUDED.dimensions,
             embedding = EXCLUDED.embedding,
             updated_at = now()`,
        [workspaceId, vaultId, memoryId, emb.model, emb.vector.length, JSON.stringify(emb.vector)],
      );
    }
  } catch {
    // Non-fatal: FTS + Graph retrieval always remains available
  }
}

export async function createOrProposeMemory(
  pool: Pool,
  input: {
    workspaceId: string;
    vaultId?: string | null;
    scope: string;
    category: string;
    memoryType?: MemoryType;
    blockKey?: string | null;
    sessionKey?: string | null;
    classification: MemoryClassification;
    title: string;
    content: string;
    verbatimSource?: string | null;
    sourceOrigin: 'user' | 'agent' | 'import';
    sourceRef?: string;
    expiresAt?: string;
    validFrom?: string | null;
    confidence?: number;
    taintFlags?: string[];
    provenance?: MemoryProvenance | Record<string, unknown>;
    relations?: MemoryRelationInput[];
    actorId: string;
    pinned?: boolean;
    supersedesId?: string;
    eventDate?: string | null;
    entities?: string[];
    metadata?: Record<string, unknown>;
    autoConfirm?: boolean;
    forceSecretWarning?: boolean;
    userId?: string | null;
  },
) {
  const fullText = `${input.title}\n${input.content}`;
  const containsSecretWarning = Boolean(input.forceSecretWarning) || detectLikelySecretWarning(fullText);
  const taintFlags = Array.isArray(input.taintFlags) ? input.taintFlags.filter(Boolean) : [];
  const isTainted = taintFlags.length > 0;

  // Determine effective memory type (preserving pinned -> 'core' coherence)
  const memoryType: MemoryType =
    input.memoryType ?? (input.pinned ? 'core' : 'semantic');
  const effectivePinned =
    memoryType === 'core'
      ? true
      : input.sourceOrigin === 'user'
        ? Boolean(input.pinned)
        : false;

  // Agent proposals land as 'proposed' unless profile grants write AND no secret warning AND untainted.
  // Explicit working scratchpad notes (when autoConfirm is passed by memory_working) confirm into the ephemeral working sandbox.
  const trustStatus =
    input.sourceOrigin === 'user' ||
    (input.autoConfirm && !containsSecretWarning && (!isTainted || memoryType === 'working'))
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
  const resolvedConfidence =
    typeof input.confidence === 'number' && Number.isFinite(input.confidence)
      ? Math.max(0.05, Math.min(1.0, input.confidence))
      : input.sourceOrigin === 'user'
        ? 0.95
        : isTainted
          ? 0.55
          : 0.85;

  return withWorkspaceTransaction(
    pool,
    input.workspaceId,
    async (client) => {
      let resolvedVault: ResolvedVaultRow;
      if (input.vaultId) {
        const vRes = await client.query<{
          id: string;
          slug: string;
          name: string;
          stateless: boolean;
          archetype: MemoryVaultArchetype;
          policy_config: unknown;
        }>(
          'SELECT id, slug, name, stateless, archetype, policy_config FROM memory_vaults WHERE id = $1 AND workspace_id = $2',
          [input.vaultId, input.workspaceId],
        );
        if (!vRes.rows[0]) {
          throw new Error('MEMORY_VAULT_NOT_FOUND');
        }
        resolvedVault = {
          ...vRes.rows[0],
          policy_config: mergePolicyConfig(vRes.rows[0].policy_config),
        };
      } else {
        resolvedVault = await ensureDefaultMemoryVaultInTx(client, input.workspaceId);
      }

      if (input.sourceOrigin === 'agent' && resolvedVault.stateless) {
        throw new VaultStatelessError(resolvedVault.id, resolvedVault.name);
      }

      // Compute default TTL when not explicitly supplied
      let effectiveExpiresAt = input.expiresAt ?? null;
      if (!effectiveExpiresAt) {
        const ttlDays = resolvedVault.policy_config.defaultTtlDays[memoryType];
        if (memoryType === 'working') {
          const days = Math.min(Math.max(ttlDays ?? 7, 1), 30);
          effectiveExpiresAt = new Date(Date.now() + days * 86_400_000).toISOString();
        } else if (typeof ttlDays === 'number' && ttlDays > 0) {
          effectiveExpiresAt = new Date(Date.now() + ttlDays * 86_400_000).toISOString();
        }
      }

      // Optional lossless verbatim anchor
      let sourceChunkId: string | null = null;
      if (input.verbatimSource && input.verbatimSource.trim().length > 0) {
        sourceChunkId = await storeVerbatimChunkInTx(client, {
          workspaceId: input.workspaceId,
          vaultId: resolvedVault.id,
          rawContent: input.verbatimSource,
          sessionKey: input.sessionKey,
          sourceOrigin: input.sourceOrigin,
          sourceRef: input.sourceRef,
          taintFlags,
          provenance: input.provenance ?? {},
          ttlDays: resolvedVault.policy_config.defaultTtlDays.sourceChunks ?? 180,
        });
      }

      // Fast SQL FTS-assisted candidate check for near-duplicates & Type-I contradictions (no 100-row blind spot)
      const ftsQueryText = `${input.title} ${input.content}`.slice(0, 300);
      const existingRes = await client.query<{ id: string; title: string; content: string }>(
        `SELECT id, title, content
         FROM memories
         WHERE workspace_id = $1
           AND vault_id = $2
           AND scope = $3
           AND trust_status = 'confirmed'
           AND deleted_at IS NULL
           AND quarantined_at IS NULL
           AND valid_until IS NULL
           AND memory_type IN ('core', 'semantic')
           AND (expires_at IS NULL OR expires_at > now())
           AND (
             search_vector @@ websearch_to_tsquery('english', $4)
             OR updated_at >= now() - interval '30 days'
           )
         ORDER BY ts_rank_cd(search_vector, websearch_to_tsquery('english', $4)) DESC, updated_at DESC
         LIMIT 60`,
        [input.workspaceId, resolvedVault.id, input.scope, ftsQueryText],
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

      const conflictsDetected: Array<{ existingMemoryId: string; existingTitle: string; reason: string; score: number }> = [];
      if (memoryType !== 'working' && input.scope !== 'memory-bank' && !input.supersedesId) {
        for (const row of existingRes.rows) {
          const check = detectHeuristicContradiction(`${row.title}\n${row.content}`, fullText);
          if (check.isConflict) {
            conflictsDetected.push({
              existingMemoryId: row.id,
              existingTitle: row.title,
              reason: check.reason,
              score: check.score,
            });
            if (conflictsDetected.length >= 2) break;
          }
        }
      }

      // Direct confirmed updates to an existing Memory Bank doc OR named Core Block merge in place
      const isNamedBlockMerge =
        trustStatus === 'confirmed' &&
        ((input.scope === 'memory-bank') || (memoryType === 'core' && Boolean(input.blockKey?.trim())));

      if (isNamedBlockMerge) {
        const existingDoc =
          input.scope === 'memory-bank'
            ? await client.query<{ id: string; revision: number }>(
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
              )
            : await client.query<{ id: string; revision: number }>(
                `SELECT id, revision
                 FROM memories
                 WHERE workspace_id = $1
                   AND vault_id = $2
                   AND memory_type = 'core'
                   AND block_key = $3
                   AND trust_status = 'confirmed'
                   AND deleted_at IS NULL
                   AND quarantined_at IS NULL
                 LIMIT 1`,
                [input.workspaceId, resolvedVault.id, input.blockKey!.trim()],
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
             SET title = $3,
                 content = $4,
                 entities = $5::jsonb,
                 contains_secret_warning = $6,
                 source_chunk_id = COALESCE($7, source_chunk_id),
                 confidence = $8,
                 revision = $9,
                 updated_at = now()
             WHERE id = $1 AND workspace_id = $2
             RETURNING id, trust_status, contains_secret_warning, revision, updated_at`,
            [
              curDoc.id,
              input.workspaceId,
              input.title,
              input.content,
              JSON.stringify(extractedEntities),
              containsSecretWarning,
              sourceChunkId,
              resolvedConfidence,
              nextRev,
            ],
          );
          const updatedRow = updRes.rows[0]!;
          await client.query(
            `INSERT INTO memory_versions (workspace_id, memory_id, revision, title, content, changed_by)
             VALUES ($1,$2,$3,$4,$5,$6)`,
            [input.workspaceId, updatedRow.id, nextRev, input.title, input.content, input.actorId],
          );
          await upsertOptionalEmbedding(pool, client, input.workspaceId, resolvedVault.id, updatedRow.id, fullText);
          if (input.scope !== 'memory-bank') {
            await syncMemoryGraphInTx(client, {
              workspaceId: input.workspaceId,
              vaultId: resolvedVault.id,
              memoryId: updatedRow.id,
              title: input.title,
              content: input.content,
              entities: extractedEntities,
              relations: input.relations,
              trustStatus: 'confirmed',
              validFrom: input.validFrom ?? null,
              provenance: input.provenance ?? {},
            });
          }
          return {
            id: updatedRow.id,
            vaultId: resolvedVault.id,
            vaultName: resolvedVault.name,
            memoryType,
            blockKey: input.blockKey ?? null,
            sourceChunkId,
            trustStatus: updatedRow.trust_status,
            containsSecretWarning: updatedRow.contains_secret_warning,
            revision: updatedRow.revision,
            category: resolvedCategory,
            createdAt: updatedRow.updated_at.toISOString(),
            extractedEntities,
            similarExisting,
            conflictsDetected,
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
           workspace_id, vault_id, scope, category, memory_type, block_key, session_key,
           source_chunk_id, classification, trust_status, source_origin, source_ref,
           title, content, contains_secret_warning, expires_at,
           entities, pinned, supersedes_id, event_date, valid_from, confidence,
           taint_flags, provenance, metadata
         ) VALUES (
           $1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17::jsonb,$18,$19,$20,
           COALESCE($21::timestamptz, now()),$22,$23::jsonb,$24::jsonb,$25::jsonb
         )
         RETURNING id, trust_status, contains_secret_warning, revision, created_at`,
        [
          input.workspaceId,
          resolvedVault.id,
          input.scope,
          resolvedCategory,
          memoryType,
          input.blockKey?.trim() || null,
          input.sessionKey?.trim() || null,
          sourceChunkId,
          input.classification,
          trustStatus,
          input.sourceOrigin,
          input.sourceRef ?? null,
          input.title,
          input.content,
          containsSecretWarning,
          effectiveExpiresAt,
          JSON.stringify(extractedEntities),
          effectivePinned,
          input.supersedesId ?? null,
          resolvedEventDate,
          input.validFrom ?? null,
          resolvedConfidence,
          JSON.stringify(taintFlags),
          JSON.stringify(input.provenance ?? {}),
          JSON.stringify(input.metadata ?? {}),
        ],
      );
      const row = res.rows[0]!;
      await client.query(
        `INSERT INTO memory_versions (workspace_id, memory_id, revision, title, content, changed_by)
         VALUES ($1,$2,1,$3,$4,$5)`,
        [input.workspaceId, row.id, input.title, input.content, input.actorId],
      );

      // Bi-temporal supersession + Type II graph cascade when confirmed
      let cascadedConflicts = 0;
      if (input.supersedesId && trustStatus === 'confirmed') {
        await client.query(
          `UPDATE memories
           SET valid_until = COALESCE(valid_until, now()),
               superseded_by_id = $3,
               updated_at = now()
           WHERE id = $1 AND workspace_id = $2`,
          [input.supersedesId, input.workspaceId, row.id],
        );
        await client.query(
          `UPDATE memory_relations
           SET valid_until = COALESCE(valid_until, now()), updated_at = now()
           WHERE workspace_id = $1 AND source_memory_id = $2 AND valid_until IS NULL`,
          [input.workspaceId, input.supersedesId],
        );
        cascadedConflicts = await enqueueCascadeConflictsInTx(client, {
          workspaceId: input.workspaceId,
          vaultId: resolvedVault.id,
          supersededMemoryId: input.supersedesId,
          replacementMemoryId: row.id,
          replacementTitle: input.title,
        });
      }

      // Open human-reviewable Type-I contradiction conflicts when detected on write
      for (const c of conflictsDetected) {
        await client.query(
          `INSERT INTO memory_conflicts (
             workspace_id, vault_id, conflict_kind, existing_memory_id, candidate_memory_id,
             similarity_score, explanation, suggested_action
           ) VALUES ($1,$2,'contradiction',$3,$4,$5,$6,'supersede')`,
          [
            input.workspaceId,
            resolvedVault.id,
            c.existingMemoryId,
            row.id,
            c.score,
            c.reason,
          ],
        );
      }

      if (trustStatus === 'confirmed' && memoryType !== 'working' && input.scope !== 'memory-bank') {
        await syncMemoryGraphInTx(client, {
          workspaceId: input.workspaceId,
          vaultId: resolvedVault.id,
          memoryId: row.id,
          title: input.title,
          content: input.content,
          entities: extractedEntities,
          relations: input.relations,
          trustStatus: 'confirmed',
          validFrom: input.validFrom ?? null,
          provenance: input.provenance ?? {},
        });
      }

      await upsertOptionalEmbedding(pool, client, input.workspaceId, resolvedVault.id, row.id, fullText);

      return {
        id: row.id,
        vaultId: resolvedVault.id,
        vaultName: resolvedVault.name,
        memoryType,
        blockKey: input.blockKey ?? null,
        sourceChunkId,
        trustStatus: row.trust_status,
        containsSecretWarning: row.contains_secret_warning,
        revision: row.revision,
        category: resolvedCategory,
        createdAt: row.created_at.toISOString(),
        extractedEntities,
        similarExisting,
        conflictsDetected,
        cascadedConflicts,
      };
    },
    { role: 'glassgate_app', userId: input.userId },
  );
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
    forceProposal?: boolean;
    taintFlags?: string[];
    provenance?: MemoryProvenance | Record<string, unknown>;
    userId?: string | null;
  },
) {
  const { facts, extractor, coverage } = await extractFactsSmart(input.rawText, {
    maxFacts: input.maxFacts,
    offset: input.offset,
  });
  const scope = input.scope?.trim() || 'default';
  const classification = input.classification ?? 'general';
  const effectiveAutoConfirm =
    input.forceProposal && input.sourceOrigin === 'agent' ? false : input.autoConfirm;

  const created: Array<{
    id: string;
    vaultId: string;
    title: string;
    section: string | null;
    category: string;
    memoryType: MemoryType;
    trustStatus: string;
    entities: string[];
    sourceChunkId: string | null;
    skippedDuplicate?: boolean;
  }> = [];

  for (const fact of facts) {
    const res = await createOrProposeMemory(pool, {
      workspaceId: input.workspaceId,
      vaultId: input.vaultId,
      scope,
      category: fact.category,
      memoryType: fact.pinnedSuggestion && (input.sourceOrigin === 'user' || effectiveAutoConfirm) ? 'core' : 'semantic',
      classification,
      title: fact.title,
      content: fact.content,
      verbatimSource: input.rawText,
      sourceOrigin: input.sourceOrigin,
      sourceRef: input.sourceRef,
      actorId: input.actorId,
      pinned: input.sourceOrigin === 'user' || effectiveAutoConfirm ? fact.pinnedSuggestion : false,
      eventDate: fact.eventDate,
      entities: fact.entities,
      taintFlags: input.taintFlags,
      provenance: input.provenance,
      metadata: { extractor, ...(fact.section ? { section: fact.section } : {}) },
      autoConfirm: effectiveAutoConfirm,
      userId: input.userId,
    });
    created.push({
      id: res.id,
      vaultId: res.vaultId,
      title: fact.title,
      section: fact.section ?? null,
      category: res.category,
      memoryType: res.memoryType,
      trustStatus: res.trustStatus,
      entities: res.extractedEntities,
      sourceChunkId: res.sourceChunkId,
    });
  }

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

export async function importUniversalMemories(
  pool: Pool,
  input: {
    workspaceId: string;
    vaultId?: string | null;
    format: 'auto' | 'mem0_json' | 'chatgpt_claude' | 'obsidian_markdown' | 'markdown';
    payload: string;
    filename?: string;
    scope?: string;
    classification?: MemoryClassification;
    actorId: string;
    userId?: string | null;
  },
) {
  const parsed = parseUniversalMemoryImport({
    format: input.format,
    payload: input.payload,
    filename: input.filename,
    scope: input.scope,
  });

  const imported: Array<{
    id: string;
    vaultId: string;
    title: string;
    memoryType: MemoryType;
    category: string;
    relationsCount: number;
  }> = [];

  for (const item of parsed) {
    const res = await createOrProposeMemory(pool, {
      workspaceId: input.workspaceId,
      vaultId: input.vaultId,
      scope: item.scope,
      category: item.category,
      memoryType: item.memoryType,
      classification: input.classification ?? 'general',
      title: item.title,
      content: item.content,
      verbatimSource: item.verbatimSource,
      sourceOrigin: 'user',
      sourceRef: `import:${input.format}`,
      actorId: input.actorId,
      pinned: item.pinned,
      validFrom: item.validFrom ?? null,
      entities: item.entities,
      relations: item.relations,
      provenance: item.provenance,
      userId: input.userId,
    });
    imported.push({
      id: res.id,
      vaultId: res.vaultId,
      title: item.title,
      memoryType: res.memoryType,
      category: res.category,
      relationsCount: item.relations.length,
    });
  }

  return {
    importedCount: imported.length,
    memories: imported,
  };
}

export async function confirmMemoryProposal(
  pool: Pool,
  workspaceId: string,
  memoryId: string,
  decision: 'confirmed' | 'rejected',
  userId?: string | null,
): Promise<boolean> {
  return withWorkspaceTransaction(
    pool,
    workspaceId,
    async (client) => {
      if (decision === 'confirmed') {
        const target = await client.query<{
          id: string;
          vault_id: string | null;
          scope: string;
          memory_type: MemoryType;
          title: string;
          content: string;
          entities: string[] | null;
          supersedes_id: string | null;
          valid_from: Date | null;
          provenance: Record<string, unknown> | null;
          trust_status: string;
        }>(
          `SELECT id, vault_id, scope, memory_type, title, content, entities, supersedes_id, valid_from, provenance, trust_status
           FROM memories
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

        const upd = await client.query(
          `UPDATE memories
           SET trust_status = 'confirmed', updated_at = now()
           WHERE id = $1 AND workspace_id = $2 AND deleted_at IS NULL`,
          [memoryId, workspaceId],
        );
        if ((upd.rowCount ?? 0) === 0) return false;

        if (row.supersedes_id && row.vault_id) {
          await client.query(
            `UPDATE memories
             SET valid_until = COALESCE(valid_until, now()),
                 superseded_by_id = $3,
                 updated_at = now()
             WHERE id = $1 AND workspace_id = $2`,
            [row.supersedes_id, workspaceId, row.id],
          );
          await enqueueCascadeConflictsInTx(client, {
            workspaceId,
            vaultId: row.vault_id,
            supersededMemoryId: row.supersedes_id,
            replacementMemoryId: row.id,
            replacementTitle: row.title,
          });
        }

        if (row.vault_id && row.memory_type !== 'working' && row.scope !== 'memory-bank') {
          await syncMemoryGraphInTx(client, {
            workspaceId,
            vaultId: row.vault_id,
            memoryId: row.id,
            title: row.title,
            content: row.content,
            entities: Array.isArray(row.entities) ? row.entities.map(String) : undefined,
            trustStatus: 'confirmed',
            validFrom: row.valid_from?.toISOString() ?? null,
            provenance: row.provenance ?? {},
          });
        }
        return true;
      }

      const res = await client.query(
        `UPDATE memories
         SET trust_status = $3, updated_at = now()
         WHERE id = $1 AND workspace_id = $2 AND deleted_at IS NULL`,
        [memoryId, workspaceId, decision],
      );
      return (res.rowCount ?? 0) > 0;
    },
    { role: 'glassgate_app', userId },
  );
}

export async function confirmAllMemoryProposals(
  pool: Pool,
  workspaceId: string,
  decision: 'confirmed' | 'rejected',
  userId?: string | null,
): Promise<{ updatedCount: number }> {
  return withWorkspaceTransaction(
    pool,
    workspaceId,
    async (client) => {
      const proposedRes = await client.query<{
        id: string;
        vault_id: string | null;
        scope: string;
        memory_type: MemoryType;
        title: string;
        content: string;
        entities: string[] | null;
        valid_from: Date | null;
        provenance: Record<string, unknown> | null;
      }>(
        `SELECT id, vault_id, scope, memory_type, title, content, entities, valid_from, provenance
         FROM memories
         WHERE workspace_id = $1 AND trust_status = 'proposed' AND deleted_at IS NULL AND quarantined_at IS NULL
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
          if ((upd.rowCount ?? 0) > 0) {
            updatedCount += 1;
            if (row.vault_id && row.memory_type !== 'working' && row.scope !== 'memory-bank') {
              await syncMemoryGraphInTx(client, {
                workspaceId,
                vaultId: row.vault_id,
                memoryId: row.id,
                title: row.title,
                content: row.content,
                entities: Array.isArray(row.entities) ? row.entities.map(String) : undefined,
                trustStatus: 'confirmed',
                validFrom: row.valid_from?.toISOString() ?? null,
                provenance: row.provenance ?? {},
              });
            }
          }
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
    },
    { role: 'glassgate_app', userId },
  );
}

// ─── Retrieval Engine v2 (SQL-First 4-Way Parallel + RRF + Rerank + Recall X-Ray) ─

export interface RecallExplain {
  matchedTiers: Array<'fts' | 'vector' | 'graph' | 'entity' | 'temporal' | 'core' | 'rerank'>;
  signals: {
    rrfScore: number;
    ftsRank: number | null;
    bm25Score: number;
    vectorSimilarity: number | null;
    rerankScore: number | null;
    graphHops: number | null;
    entityMatches: string[];
    freshnessStrength: number;
    temporalFit: number;
    utilityMultiplier: number;
    confidence: number;
  };
  graphPath?: GraphHopStep[];
  validity: {
    validFrom: string;
    validUntil: string | null;
    isCurrent: boolean;
    supersededById: string | null;
  };
  provenance: {
    sourceOrigin: string;
    sourceRef: string | null;
    commitSha?: string;
    prUrl?: string;
    sessionId?: string;
    agentId?: string;
  };
}

export interface SupersededWarning {
  matchedSupersededId: string;
  matchedTitle: string;
  supersededAt: string;
  replacedById: string | null;
  replacedByTitle: string | null;
  notice: string;
}

export interface MemorySearchHit {
  id: string;
  vaultId: string | null;
  scope: string;
  memoryType: MemoryType;
  blockKey: string | null;
  category: string;
  classification: string;
  sourceOrigin: string;
  trustTier: MemoryTrustTier;
  title: string;
  content: string;
  excerpt: string;
  entities: string[];
  pinned: boolean;
  recallCount: number;
  helpfulCount: number;
  unhelpfulCount: number;
  confidence: number;
  hasVerbatimSource: boolean;
  sourceChunkId: string | null;
  supersedesId: string | null;
  supersededById: string | null;
  isSuperseded: boolean;
  validFrom: string;
  validUntil: string | null;
  eventDate: string | null;
  revision: number;
  updatedAt: string;
  score: number;
  matchedEntities: string[];
  estimatedTokens: number;
  fullTokens: number;
  truncated: boolean;
  explain?: RecallExplain;
}

export interface MemorySearchResponse {
  memories: MemorySearchHit[];
  supersededWarnings: SupersededWarning[];
  meta: {
    mode: 'compact' | 'full';
    temporalIntent: string;
    totalMatched: number;
    returnedCount: number;
    estimatedTokens: number;
    fullMatchedTokens: number;
    savedTokens: number;
    signalsUsed: string[];
    rerankerModel: string | null;
  };
}

interface CandidateMemoryRow {
  id: string;
  vault_id: string | null;
  scope: string;
  memory_type: MemoryType;
  block_key: string | null;
  session_key: string | null;
  source_chunk_id: string | null;
  category: string;
  classification: string;
  source_origin: string;
  source_ref: string | null;
  title: string;
  content: string;
  entities: string[] | null;
  pinned: boolean;
  recall_count: number;
  last_recalled_at: Date | null;
  helpful_count: number;
  unhelpful_count: number;
  confidence: number;
  supersedes_id: string | null;
  superseded_by_id: string | null;
  valid_from: Date;
  valid_until: Date | null;
  event_date: Date | null;
  taint_flags: string[] | null;
  provenance: Record<string, unknown> | null;
  revision: number;
  updated_at: Date;
  embedding: number[] | null;
}

export async function searchAuthorizedMemoriesDetailed(
  pool: Pool,
  input: {
    workspaceId: string;
    query: string;
    scope?: string;
    vaultId?: string;
    allowedVaultIds?: string[];
    types?: MemoryType[];
    entity?: string;
    asOf?: string | null;
    includeSuperseded?: boolean;
    includeExplain?: boolean;
    sessionKey?: string | null;
    maxClassification: MemoryClassification;
    limit?: number;
    mode?: 'compact' | 'full';
    tokenBudget?: number;
    recordRecall?: boolean;
    userId?: string | null;
  },
): Promise<MemorySearchResponse> {
  const allowedClasses = allowedClassifications(input.maxClassification);
  const limit = Math.min(Math.max(input.limit ?? 10, 1), 50);
  const mode = input.mode ?? 'full';
  const tokenBudget = Math.min(
    Math.max(input.tokenBudget ?? (mode === 'compact' ? 1500 : 12000), 150),
    30000,
  );

  const parsedQuery = parseStructuredMemoryQuery(input.query);
  const effectiveFreeQuery = parsedQuery.freeText || input.query.trim();
  const effectiveAsOf = input.asOf ?? parsedQuery.asOfIso ?? null;
  const temporalIntent = effectiveAsOf ? 'point_in_time' : detectTemporalIntent(effectiveFreeQuery);

  // Merge explicit types with inline type: operators; exclude 'working' by default unless requested or sessionKey matches
  const mergedTypes: MemoryType[] = Array.from(
    new Set([...(input.types ?? []), ...parsedQuery.types]),
  );
  const effectiveTypes: MemoryType[] =
    mergedTypes.length > 0
      ? mergedTypes
      : input.sessionKey
        ? ['core', 'semantic', 'episodic', 'working']
        : ['core', 'semantic', 'episodic'];

  // Fail closed when profile memory routing allows zero vaults or requested vault is unauthorized
  if (
    input.allowedVaultIds !== undefined &&
    (input.allowedVaultIds.length === 0 ||
      (input.vaultId && !input.allowedVaultIds.includes(input.vaultId)))
  ) {
    return {
      memories: [],
      supersededWarnings: [],
      meta: {
        mode,
        temporalIntent,
        totalMatched: 0,
        returnedCount: 0,
        estimatedTokens: 0,
        fullMatchedTokens: 0,
        savedTokens: 0,
        signalsUsed: ['fts', 'bm25', 'entity', 'graph', 'decay', 'temporal'],
        rerankerModel: null,
      },
    };
  }

  const queryTerms = lemmatizeTokens(effectiveFreeQuery);
  const queryEntities = extractEntities(effectiveFreeQuery);
  const explicitEntities = [
    ...(input.entity?.trim() ? [input.entity.trim()] : []),
    ...parsedQuery.entities,
  ];
  for (const ent of explicitEntities) {
    if (!queryEntities.some((e) => e.normalized === ent.toLowerCase())) {
      queryEntities.push({ type: 'PROPER', text: ent, normalized: ent.toLowerCase() });
    }
  }

  const queryEmbeddingResult = await generateOptionalEmbedding(effectiveFreeQuery, {
    role: 'query',
    timeoutMs: 3000,
  });

  return withWorkspaceTransaction(
    pool,
    input.workspaceId,
    async (client) => {
      const hasHalfvec = await checkHasPgvectorHalfvec(pool, client);
      const includeSuperseded = Boolean(
        input.includeSuperseded || temporalIntent === 'past' || Boolean(effectiveAsOf),
      );

      // ─── Stage 1: 4-Way SQL-First Parallel Candidate Retrieval (Zero 500-Row Cliff) ───
      // Every retriever runs strictly inside the FORCE RLS workspace transaction with
      // vault, classification, confirmed, quarantine, and temporal pre-filters in SQL.
      const ftsRankById = new Map<string, number>();
      const vectorSimById = new Map<string, number>();
      const graphHitById = new Map<
        string,
        { minHops: number; graphScore: number; matchedEntities: string[]; graphPath: GraphHopStep[] }
      >();
      const structuredHitIds = new Set<string>();

      // 1a. Lexical FTS Retriever (GIN index on memories.search_vector)
      if (effectiveFreeQuery.length >= 2) {
        const ftsRes = await client.query<{ id: string; rank: number }>(
          `SELECT m.id, ts_rank_cd(m.search_vector, websearch_to_tsquery('english', $6)) AS rank
           FROM memories m
           WHERE m.workspace_id = $1
             AND m.deleted_at IS NULL
             AND m.quarantined_at IS NULL
             AND m.trust_status = 'confirmed'
             AND m.classification = ANY($2::text[])
             AND m.memory_type = ANY($3::text[])
             AND ($4::text IS NULL OR m.scope = $4)
             AND ($5::uuid IS NULL OR m.vault_id = $5)
             AND ($7::uuid[] IS NULL OR m.vault_id = ANY($7::uuid[]))
             AND (m.expires_at IS NULL OR m.expires_at > now())
             AND ($8::boolean OR m.valid_until IS NULL)
             AND ($9::timestamptz IS NULL OR (m.valid_from <= $9::timestamptz AND (m.valid_until IS NULL OR m.valid_until > $9::timestamptz)))
             AND ($10::text IS NULL OR m.memory_type <> 'working' OR m.session_key = $10)
             AND m.search_vector @@ websearch_to_tsquery('english', $6)
           ORDER BY rank DESC, m.updated_at DESC
           LIMIT 60`,
          [
            input.workspaceId,
            allowedClasses,
            effectiveTypes,
            input.scope ?? null,
            input.vaultId ?? null,
            effectiveFreeQuery,
            input.allowedVaultIds ?? null,
            includeSuperseded,
            effectiveAsOf,
            input.sessionKey ?? null,
          ],
        );
        for (const r of ftsRes.rows) {
          ftsRankById.set(r.id, Number(r.rank));
        }
      }

      // 1b. Semantic Vector Retriever (pgvector 0.8+ halfvec HNSW + iterative_scan)
      let usedPgvector = false;
      if (queryEmbeddingResult && hasHalfvec) {
        const qDims = queryEmbeddingResult.vector.length;
        const vecLiteral = formatPgVectorLiteral(queryEmbeddingResult.vector);
        try {
          await client.query('SET LOCAL hnsw.iterative_scan = relaxed_order');
          await client.query('SET LOCAL hnsw.max_scan_tuples = 20000');
          const castExpr =
            qDims === 768
              ? 'me.embedding_halfvec::halfvec(768)'
              : qDims === 512
                ? 'me.embedding_halfvec::halfvec(512)'
                : qDims === 1024
                  ? 'me.embedding_halfvec::halfvec(1024)'
                  : qDims === 1536
                    ? 'me.embedding_halfvec::halfvec(1536)'
                    : null;

          const vecSql = castExpr
            ? `SELECT m.id, (1 - (${castExpr} <=> $6::halfvec(${qDims}))) AS sim
               FROM memory_embeddings me
               JOIN memories m ON m.id = me.memory_id AND m.workspace_id = me.workspace_id
               WHERE me.workspace_id = $1
                 AND me.dimensions = $11
                 AND me.embedding_halfvec IS NOT NULL
                 AND m.deleted_at IS NULL
                 AND m.quarantined_at IS NULL
                 AND m.trust_status = 'confirmed'
                 AND m.classification = ANY($2::text[])
                 AND m.memory_type = ANY($3::text[])
                 AND ($4::text IS NULL OR m.scope = $4)
                 AND ($5::uuid IS NULL OR m.vault_id = $5)
                 AND ($7::uuid[] IS NULL OR m.vault_id = ANY($7::uuid[]))
                 AND (m.expires_at IS NULL OR m.expires_at > now())
                 AND ($8::boolean OR m.valid_until IS NULL)
                 AND ($9::timestamptz IS NULL OR (m.valid_from <= $9::timestamptz AND (m.valid_until IS NULL OR m.valid_until > $9::timestamptz)))
                 AND ($10::text IS NULL OR m.memory_type <> 'working' OR m.session_key = $10)
               ORDER BY ${castExpr} <=> $6::halfvec(${qDims}) ASC
               LIMIT 60`
            : `SELECT m.id, (1 - (me.embedding_halfvec <=> $6::halfvec)) AS sim
               FROM memory_embeddings me
               JOIN memories m ON m.id = me.memory_id AND m.workspace_id = me.workspace_id
               WHERE me.workspace_id = $1
                 AND me.dimensions = $11
                 AND me.embedding_halfvec IS NOT NULL
                 AND m.deleted_at IS NULL
                 AND m.quarantined_at IS NULL
                 AND m.trust_status = 'confirmed'
                 AND m.classification = ANY($2::text[])
                 AND m.memory_type = ANY($3::text[])
                 AND ($4::text IS NULL OR m.scope = $4)
                 AND ($5::uuid IS NULL OR m.vault_id = $5)
                 AND ($7::uuid[] IS NULL OR m.vault_id = ANY($7::uuid[]))
                 AND (m.expires_at IS NULL OR m.expires_at > now())
                 AND ($8::boolean OR m.valid_until IS NULL)
                 AND ($9::timestamptz IS NULL OR (m.valid_from <= $9::timestamptz AND (m.valid_until IS NULL OR m.valid_until > $9::timestamptz)))
                 AND ($10::text IS NULL OR m.memory_type <> 'working' OR m.session_key = $10)
               ORDER BY me.embedding_halfvec <=> $6::halfvec ASC
               LIMIT 60`;

          const vecRes = await client.query<{ id: string; sim: number }>(vecSql, [
            input.workspaceId,
            allowedClasses,
            effectiveTypes,
            input.scope ?? null,
            input.vaultId ?? null,
            vecLiteral,
            input.allowedVaultIds ?? null,
            includeSuperseded,
            effectiveAsOf,
            input.sessionKey ?? null,
            qDims,
          ]);
          for (const r of vecRes.rows) {
            // Asymmetric bi-encoders (e.g. Snowflake Arctic v2 with `query:` prefix) produce
            // cross-lingual positive hits starting around 0.15-0.25 while negatives sit <0.10;
            // Stage 3 cross-encoder reranking (hs-rerank-1) then applies precision separation.
            if (Number.isFinite(r.sim) && r.sim >= 0.15) {
              vectorSimById.set(r.id, Math.max(0, Math.min(1, Number(r.sim))));
            }
          }
          usedPgvector = vecRes.rows.length > 0;
        } catch {
          // Graceful fallback if pgvector index cast or runtime setting isn't available
        }
      }

      // 1c. Knowledge Graph Retriever (1-2 hop bounded WITH RECURSIVE CTE)
      const seedEntityNames = [
        ...queryEntities.map((e) => e.text),
        ...queryTerms.filter((t) => t.length >= 3).slice(0, 4),
      ];
      if (seedEntityNames.length > 0) {
        const graphHits = await defaultMemoryGraphBackend.expandFromEntitiesInTx(client, {
          workspaceId: input.workspaceId,
          entityNames: seedEntityNames,
          allowedVaultIds: input.allowedVaultIds,
          vaultId: input.vaultId,
          maxHops: 2,
          asOf: effectiveAsOf,
          limit: 40,
        });
        for (const gh of graphHits) {
          graphHitById.set(gh.memoryId, gh);
        }
      }

      // 1d. Structured / Substring / Entity / Recency Retriever (catches exact symbols, non-English, or tiny vaults)
      const likeNeedle =
        effectiveFreeQuery.length >= 3
          ? `%${effectiveFreeQuery.slice(0, 80).replace(/[%_\\]/g, '\\$&')}%`
          : null;
      const termNeedles = queryTerms
        .filter((t) => t.length >= 3)
        .slice(0, 4)
        .map((t) => `%${t.replace(/[%_\\]/g, '\\$&')}%`);

      const structRes = await client.query<{ id: string }>(
        `SELECT m.id
         FROM memories m
         WHERE m.workspace_id = $1
           AND m.deleted_at IS NULL
           AND m.quarantined_at IS NULL
           AND m.trust_status = 'confirmed'
           AND m.classification = ANY($2::text[])
           AND m.memory_type = ANY($3::text[])
           AND ($4::text IS NULL OR m.scope = $4)
           AND ($5::uuid IS NULL OR m.vault_id = $5)
           AND ($6::uuid[] IS NULL OR m.vault_id = ANY($6::uuid[]))
           AND (m.expires_at IS NULL OR m.expires_at > now())
           AND ($7::boolean OR m.valid_until IS NULL)
           AND ($8::timestamptz IS NULL OR (m.valid_from <= $8::timestamptz AND (m.valid_until IS NULL OR m.valid_until > $8::timestamptz)))
           AND ($9::text IS NULL OR m.memory_type <> 'working' OR m.session_key = $9)
           AND ($10::timestamptz IS NULL OR COALESCE(m.event_date, m.updated_at) <= $10::timestamptz)
           AND ($11::timestamptz IS NULL OR COALESCE(m.event_date, m.updated_at) >= $11::timestamptz)
           AND (
             ($12::text IS NOT NULL AND (m.title ILIKE $12 OR m.content ILIKE $12))
             OR (cardinality($13::text[]) > 0 AND (m.title ILIKE ANY($13::text[]) OR m.content ILIKE ANY($13::text[])))
             OR $14::boolean
           )
         ORDER BY m.pinned DESC, m.updated_at DESC
         LIMIT 60`,
        [
          input.workspaceId,
          allowedClasses,
          effectiveTypes,
          input.scope ?? null,
          input.vaultId ?? null,
          input.allowedVaultIds ?? null,
          includeSuperseded,
          effectiveAsOf,
          input.sessionKey ?? null,
          parsedQuery.beforeIso,
          parsedQuery.afterIso,
          likeNeedle,
          termNeedles,
          Boolean(explicitEntities.length > 0 || parsedQuery.beforeIso || parsedQuery.afterIso),
        ],
      );
      for (const r of structRes.rows) {
        structuredHitIds.add(r.id);
      }

      // 1e. Premise-Resistance Probe (STALE pattern): detect strongly matching SUPERSEDED memories
      // so the agent gets an explicit `supersededWarnings[]` when a query assumes stale state.
      const supersededWarnings: SupersededWarning[] = [];
      if (!includeSuperseded && effectiveFreeQuery.length >= 3) {
        const supRes = await client.query<{
          id: string;
          title: string;
          valid_until: Date;
          superseded_by_id: string | null;
          replacement_title: string | null;
        }>(
          `SELECT m.id, m.title, m.valid_until, m.superseded_by_id,
                  rep.title AS replacement_title
           FROM memories m
           LEFT JOIN memories rep ON rep.id = m.superseded_by_id AND rep.workspace_id = m.workspace_id AND rep.deleted_at IS NULL
           WHERE m.workspace_id = $1
             AND m.deleted_at IS NULL
             AND m.quarantined_at IS NULL
             AND m.trust_status = 'confirmed'
             AND m.valid_until IS NOT NULL
             AND m.classification = ANY($2::text[])
             AND ($3::uuid IS NULL OR m.vault_id = $3)
             AND ($4::uuid[] IS NULL OR m.vault_id = ANY($4::uuid[]))
             AND (
               m.search_vector @@ websearch_to_tsquery('english', $5)
               OR ($6::text IS NOT NULL AND (m.title ILIKE $6 OR m.content ILIKE $6))
             )
           ORDER BY ts_rank_cd(m.search_vector, websearch_to_tsquery('english', $5)) DESC, m.valid_until DESC
           LIMIT 3`,
          [
            input.workspaceId,
            allowedClasses,
            input.vaultId ?? null,
            input.allowedVaultIds ?? null,
            effectiveFreeQuery,
            likeNeedle,
          ],
        );
        for (const s of supRes.rows) {
          supersededWarnings.push({
            matchedSupersededId: s.id,
            matchedTitle: s.title,
            supersededAt: s.valid_until.toISOString(),
            replacedById: s.superseded_by_id,
            replacedByTitle: s.replacement_title,
            notice: s.replacement_title
              ? `Superseded fact matched ("${s.title}") — replaced on ${s.valid_until.toISOString().slice(0, 10)} by "${s.replacement_title}". Verify current state before acting.`
              : `Superseded fact matched ("${s.title}", ended ${s.valid_until.toISOString().slice(0, 10)}). Verify current state before acting.`,
          });
        }
      }

      // Union all candidate IDs (bounded to max ~160 candidates across all 4 retrievers)
      const candidateIdSet = new Set<string>([
        ...ftsRankById.keys(),
        ...vectorSimById.keys(),
        ...graphHitById.keys(),
        ...structuredHitIds,
      ]);

      if (candidateIdSet.size === 0) {
        return {
          memories: [],
          supersededWarnings,
          meta: {
            mode,
            temporalIntent,
            totalMatched: 0,
            returnedCount: 0,
            estimatedTokens: 0,
            fullMatchedTokens: 0,
            savedTokens: 0,
            signalsUsed: ['fts', 'bm25', 'entity', 'graph', 'decay', 'temporal'],
            rerankerModel: null,
          },
        };
      }

      // Hydrate candidate rows strictly re-applying RLS + vault + classification filters
      const hydratedRes = await client.query<CandidateMemoryRow>(
        `SELECT m.id, m.vault_id, m.scope, m.memory_type, m.block_key, m.session_key,
                m.source_chunk_id, m.category, m.classification, m.source_origin, m.source_ref,
                m.title, m.content, m.entities, m.pinned, m.recall_count, m.last_recalled_at,
                m.helpful_count, m.unhelpful_count, m.confidence,
                m.supersedes_id, m.superseded_by_id, m.valid_from, m.valid_until, m.event_date,
                m.taint_flags, m.provenance, m.revision, m.updated_at,
                me.embedding AS embedding
         FROM memories m
         LEFT JOIN memory_embeddings me
           ON me.memory_id = m.id AND me.workspace_id = m.workspace_id
         WHERE m.workspace_id = $1
           AND m.id = ANY($2::uuid[])
           AND m.deleted_at IS NULL
           AND m.quarantined_at IS NULL
           AND m.trust_status = 'confirmed'
           AND m.classification = ANY($3::text[])
           AND m.memory_type = ANY($4::text[])
           AND ($5::text IS NULL OR m.scope = $5)
           AND ($6::uuid IS NULL OR m.vault_id = $6)
           AND ($7::uuid[] IS NULL OR m.vault_id = ANY($7::uuid[]))
           AND (m.expires_at IS NULL OR m.expires_at > now())
           AND ($8::boolean OR m.valid_until IS NULL)
           AND ($9::timestamptz IS NULL OR (m.valid_from <= $9::timestamptz AND (m.valid_until IS NULL OR m.valid_until > $9::timestamptz)))`,
        [
          input.workspaceId,
          Array.from(candidateIdSet),
          allowedClasses,
          effectiveTypes,
          input.scope ?? null,
          input.vaultId ?? null,
          input.allowedVaultIds ?? null,
          includeSuperseded,
          effectiveAsOf,
        ],
      );

      const rows = hydratedRes.rows;
      if (rows.length === 0) {
        return {
          memories: [],
          supersededWarnings,
          meta: {
            mode,
            temporalIntent,
            totalMatched: 0,
            returnedCount: 0,
            estimatedTokens: 0,
            fullMatchedTokens: 0,
            savedTokens: 0,
            signalsUsed: ['fts', 'bm25', 'entity', 'graph', 'decay', 'temporal'],
            rerankerModel: null,
          },
        };
      }

      // ─── Stage 2: Reciprocal Rank Fusion (k=60) + Type-Aware Scoring ───
      const RRF_K = 60;
      const ftsOrder = [...ftsRankById.entries()].sort((a, b) => b[1] - a[1]);
      const ftsRankPos = new Map(ftsOrder.map(([id], idx) => [id, idx + 1]));

      // Fallback JS cosine similarity when pgvector isn't installed but JSONB embeddings exist
      if (queryEmbeddingResult && !usedPgvector) {
        for (const r of rows) {
          if (Array.isArray(r.embedding) && r.embedding.length === queryEmbeddingResult.vector.length) {
            const sim = cosineSimilarity(queryEmbeddingResult.vector, r.embedding);
            if (sim >= 0.15) vectorSimById.set(r.id, sim);
          }
        }
      }
      const vecOrder = [...vectorSimById.entries()].sort((a, b) => b[1] - a[1]);
      const vecRankPos = new Map(vecOrder.map(([id], idx) => [id, idx + 1]));

      const graphOrder = [...graphHitById.entries()].sort((a, b) => b[1].graphScore - a[1].graphScore);
      const graphRankPos = new Map(graphOrder.map(([id], idx) => [id, idx + 1]));

      const tokenizedDocs = rows.map((r) => buildSearchTokens(r.title, r.content));
      const bm25 = new BM25Scorer(tokenizedDocs);
      const [midpoint, steepness] = getBm25Params(queryTerms.length);
      const rawQueryLower = effectiveFreeQuery.toLowerCase();
      const explicitEntitiesLower = explicitEntities.map((e) => e.toLowerCase());
      const nowMs = Date.now();

      const hasSemantic = vecRankPos.size > 0;
      const hasGraph = graphRankPos.size > 0;

      interface ScoredCandidate {
        row: CandidateMemoryRow;
        hit: MemorySearchHit;
        rrfScore: number;
        baseScore: number;
      }

      const scoredCandidates: ScoredCandidate[] = [];

      for (let i = 0; i < rows.length; i++) {
        const r = rows[i]!;
        const haystackLower = `${r.title}\n${r.content}`.toLowerCase();

        // Enforce inline +required / -excluded structured operators
        if (!matchesStructuredTermConstraints(haystackLower, parsedQuery)) {
          continue;
        }

        const storedEntities = Array.isArray(r.entities) ? r.entities.map(String) : [];
        const docEntities =
          storedEntities.length > 0
            ? storedEntities.map((t) => ({ type: 'PROPER' as const, text: t, normalized: t.toLowerCase() }))
            : extractEntities(`${r.title}\n${r.content}`);

        if (
          explicitEntitiesLower.length > 0 &&
          !explicitEntitiesLower.every(
            (ef) =>
              docEntities.some((de) => de.normalized.includes(ef)) ||
              haystackLower.includes(ef) ||
              graphHitById.has(r.id),
          )
        ) {
          continue;
        }

        const rawBm25 = bm25.scoreDocument(queryTerms, i);
        const bm25Norm = normalizeBm25(rawBm25, midpoint, steepness);
        const ftsRankVal = ftsRankById.get(r.id) ?? null;
        const vecSimVal = vectorSimById.get(r.id) ?? null;
        const graphHit = graphHitById.get(r.id) ?? null;
        const exactSubstrHit = rawQueryLower.length >= 3 && haystackLower.includes(rawQueryLower);
        const entityMatch = computeEntityMatch(queryEntities, docEntities);

        const hasRelevance =
          bm25Norm > 0 ||
          ftsRankVal !== null ||
          (vecSimVal !== null && vecSimVal >= 0.15) ||
          graphHit !== null ||
          entityMatch.overlapScore > 0 ||
          exactSubstrHit ||
          explicitEntitiesLower.length > 0 ||
          Boolean(parsedQuery.beforeIso || parsedQuery.afterIso);
        if (!hasRelevance) continue;

        // Compute multi-retriever RRF score
        let rrf = 0;
        const matchedTiers: RecallExplain['matchedTiers'] = [];
        if (ftsRankPos.has(r.id)) {
          rrf += 1.0 / (RRF_K + ftsRankPos.get(r.id)!);
          matchedTiers.push('fts');
        }
        if (vecRankPos.has(r.id)) {
          rrf += 1.25 / (RRF_K + vecRankPos.get(r.id)!);
          matchedTiers.push('vector');
        }
        if (graphRankPos.has(r.id)) {
          rrf += 1.1 / (RRF_K + graphRankPos.get(r.id)!);
          matchedTiers.push('graph');
        }
        if (entityMatch.overlapScore > 0) {
          matchedTiers.push('entity');
        }
        if (r.memory_type === 'core' || r.pinned) {
          matchedTiers.push('core');
        }

        const isSuperseded = Boolean(r.valid_until || r.superseded_by_id);
        const strengthRaw =
          r.memory_type === 'core' || r.pinned
            ? 1.0
            : computeMemoryStrength({
                updatedAt: r.updated_at,
                lastRecalledAt: r.last_recalled_at,
                recallCount: r.recall_count,
                pinned: r.pinned,
                nowMs,
              });
        const temporalFit = computeTemporalScore({
          intent: temporalIntent === 'point_in_time' ? 'neutral' : temporalIntent,
          isSuperseded,
          updatedAt: r.updated_at,
          eventDate: r.event_date,
          nowMs,
        });
        if (temporalIntent !== 'neutral') matchedTiers.push('temporal');

        const utilityMult = computeUtilityMultiplier(r.helpful_count ?? 0, r.unhelpful_count ?? 0);
        const confidenceVal = typeof r.confidence === 'number' ? r.confidence : 0.85;

        // Combine normalized RRF with BM25, vector, entity, graph, decay, temporal, and pinned signals
        const rrfNorm = Math.min(1, rrf * 28);
        const rawCombined =
          rrfNorm * 0.95 +
          bm25Norm * 0.75 +
          (exactSubstrHit ? 0.35 : 0) +
          entityMatch.overlapScore * ENTITY_BOOST_WEIGHT +
          (vecSimVal ?? 0) * 0.9 +
          (graphHit ? graphHit.graphScore * 0.65 : 0) +
          strengthRaw * DECAY_STRENGTH_WEIGHT +
          temporalFit * TEMPORAL_BOOST_WEIGHT +
          (r.pinned || r.memory_type === 'core' ? PINNED_BOOST_WEIGHT : 0);

        const maxPossible =
          0.95 +
          0.75 +
          (hasSemantic ? 0.9 : 0) +
          (hasGraph ? 0.65 : 0) +
          (queryEntities.length > 0 ? ENTITY_BOOST_WEIGHT : 0) +
          DECAY_STRENGTH_WEIGHT +
          TEMPORAL_BOOST_WEIGHT +
          PINNED_BOOST_WEIGHT;

        const baseScore = Math.min(
          1,
          Number(((rawCombined / maxPossible) * utilityMult * (0.75 + 0.25 * confidenceVal)).toFixed(4)),
        );

        const fullTokens = estimateTokens(`${r.title}\n${r.content}`);
        const mergedEntityMatches = Array.from(
          new Set([...entityMatch.matched, ...(graphHit?.matchedEntities ?? [])]),
        );
        const excerpt = buildFocusedExcerpt(r.content, queryTerms, mergedEntityMatches, 360);
        const outContent = mode === 'compact' ? excerpt : r.content;
        const outTokens = estimateTokens(`${r.title}\n${outContent}`);
        const prov = r.provenance ?? {};

        const explain: RecallExplain = {
          matchedTiers: Array.from(new Set(matchedTiers)),
          signals: {
            rrfScore: Number(rrf.toFixed(5)),
            ftsRank: ftsRankVal !== null ? Number(ftsRankVal.toFixed(4)) : null,
            bm25Score: Number(bm25Norm.toFixed(4)),
            vectorSimilarity: vecSimVal !== null ? Number(vecSimVal.toFixed(4)) : null,
            rerankScore: null,
            graphHops: graphHit ? graphHit.minHops : null,
            entityMatches: mergedEntityMatches,
            freshnessStrength: Number(strengthRaw.toFixed(4)),
            temporalFit: Number(temporalFit.toFixed(4)),
            utilityMultiplier: utilityMult,
            confidence: Number(confidenceVal.toFixed(3)),
          },
          ...(graphHit && graphHit.graphPath.length > 0 ? { graphPath: graphHit.graphPath } : {}),
          validity: {
            validFrom: r.valid_from.toISOString(),
            validUntil: r.valid_until ? r.valid_until.toISOString() : null,
            isCurrent: !isSuperseded,
            supersededById: r.superseded_by_id,
          },
          provenance: {
            sourceOrigin: r.source_origin,
            sourceRef: r.source_ref,
            ...(typeof prov.commitSha === 'string' ? { commitSha: prov.commitSha } : {}),
            ...(typeof prov.prUrl === 'string' ? { prUrl: prov.prUrl } : {}),
            ...(typeof prov.sessionId === 'string' ? { sessionId: prov.sessionId } : {}),
            ...(typeof prov.agentId === 'string' ? { agentId: prov.agentId } : {}),
          },
        };

        scoredCandidates.push({
          row: r,
          rrfScore: rrf,
          baseScore,
          hit: {
            id: r.id,
            vaultId: r.vault_id,
            scope: r.scope,
            memoryType: r.memory_type,
            blockKey: r.block_key,
            category: r.category,
            classification: r.classification,
            sourceOrigin: r.source_origin,
            trustTier: computeTrustTier(r),
            title: r.title,
            content: outContent,
            excerpt,
            entities: docEntities.map((e) => e.text),
            pinned: r.pinned,
            recallCount: r.recall_count,
            helpfulCount: r.helpful_count ?? 0,
            unhelpfulCount: r.unhelpful_count ?? 0,
            confidence: Number(confidenceVal.toFixed(3)),
            hasVerbatimSource: Boolean(r.source_chunk_id),
            sourceChunkId: r.source_chunk_id,
            supersedesId: r.supersedes_id,
            supersededById: r.superseded_by_id,
            isSuperseded,
            validFrom: r.valid_from.toISOString(),
            validUntil: r.valid_until ? r.valid_until.toISOString() : null,
            eventDate: r.event_date ? r.event_date.toISOString() : null,
            revision: r.revision,
            updatedAt: r.updated_at.toISOString(),
            score: baseScore,
            matchedEntities: mergedEntityMatches,
            estimatedTokens: outTokens,
            fullTokens,
            truncated: outContent.length < r.content.length,
            ...(input.includeExplain ? { explain } : {}),
          },
        });
      }

      scoredCandidates.sort(
        (a, b) => b.baseScore - a.baseScore || b.hit.updatedAt.localeCompare(a.hit.updatedAt),
      );

      // ─── Stage 3: Local/External Cross-Encoder Reranking on Top 25 RRF Candidates ───
      const rerankPool = scoredCandidates.slice(0, 25);
      let rerankerModel: string | null = null;
      if (rerankPool.length >= 2) {
        const rerankRes = await rerankOptionalCandidates(
          effectiveFreeQuery,
          rerankPool.map((c) => ({
            memoryType: c.hit.memoryType,
            title: c.hit.title,
            content: c.row.content,
            validFrom: c.hit.validFrom,
            isSuperseded: c.hit.isSuperseded,
          })),
        );
        if (rerankRes) {
          rerankerModel = rerankRes.model;
          for (let idx = 0; idx < rerankPool.length; idx++) {
            const ceScore = rerankRes.scoresByIndex.get(idx);
            if (typeof ceScore === 'number') {
              const cand = rerankPool[idx]!;
              // Blend cross-encoder precision (65%) with hybrid base score (35%)
              const blended = Math.min(1, Number((ceScore * 0.65 + cand.baseScore * 0.35).toFixed(4)));
              cand.baseScore = blended;
              cand.hit.score = blended;
              if (cand.hit.explain) {
                cand.hit.explain.signals.rerankScore = Number(ceScore.toFixed(4));
                if (!cand.hit.explain.matchedTiers.includes('rerank')) {
                  cand.hit.explain.matchedTiers.push('rerank');
                }
              }
            }
          }
          rerankPool.sort(
            (a, b) => b.baseScore - a.baseScore || b.hit.updatedAt.localeCompare(a.hit.updatedAt),
          );
        }
      }

      // ─── Stage 4: Lightweight MMR Diversity Pass + Token-Budget Packing ───
      const diverseSelected: ScoredCandidate[] = [];
      for (const cand of rerankPool) {
        if (diverseSelected.length >= limit) break;
        const isNearDup = diverseSelected.some(
          (picked) =>
            computeMemorySimilarity(
              `${picked.hit.title}\n${picked.hit.excerpt}`,
              `${cand.hit.title}\n${cand.hit.excerpt}`,
            ) >= 0.85,
        );
        if (isNearDup) continue;
        diverseSelected.push(cand);
      }
      // Fill remaining slots from tail if needed
      if (diverseSelected.length < limit) {
        for (const cand of scoredCandidates.slice(25)) {
          if (diverseSelected.length >= limit) break;
          diverseSelected.push(cand);
        }
      }

      const packed: MemorySearchHit[] = [];
      let usedTokens = 0;
      for (const cand of diverseSelected) {
        if (packed.length > 0 && usedTokens + cand.hit.estimatedTokens > tokenBudget) {
          break;
        }
        usedTokens += cand.hit.estimatedTokens;
        packed.push(cand.hit);
      }

      // Reinforce recall_count for returned memories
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

      const signalsUsed = [
        ...(ftsRankPos.size > 0 ? ['fts'] : []),
        'bm25',
        ...(usedPgvector ? ['pgvector'] : hasSemantic ? ['semantic'] : []),
        ...(hasGraph ? ['graph'] : []),
        ...(rerankerModel ? ['rerank'] : []),
        'entity',
        'decay',
        'utility',
        'temporal',
      ];
      const fullMatchedTokens = packed.reduce((acc, m) => acc + m.fullTokens, 0);

      return {
        memories: packed,
        supersededWarnings,
        meta: {
          mode,
          temporalIntent,
          totalMatched: scoredCandidates.length,
          returnedCount: packed.length,
          estimatedTokens: usedTokens,
          fullMatchedTokens,
          savedTokens: Math.max(0, fullMatchedTokens - usedTokens),
          signalsUsed,
          rerankerModel,
        },
      };
    },
    { role: 'glassgate_app', userId: input.userId },
  );
}

export async function searchAuthorizedMemories(
  pool: Pool,
  input: {
    workspaceId: string;
    query: string;
    scope?: string;
    vaultId?: string;
    allowedVaultIds?: string[];
    types?: MemoryType[];
    entity?: string;
    asOf?: string | null;
    includeSuperseded?: boolean;
    includeExplain?: boolean;
    sessionKey?: string | null;
    maxClassification: MemoryClassification;
    limit?: number;
    mode?: 'compact' | 'full';
    tokenBudget?: number;
    recordRecall?: boolean;
    userId?: string | null;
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
    sessionKey?: string | null;
    includeBriefing?: boolean;
    maxClassification: MemoryClassification;
    tokenBudget?: number;
    userId?: string | null;
  },
) {
  if (
    input.allowedVaultIds !== undefined &&
    (input.allowedVaultIds.length === 0 ||
      (input.vaultId && !input.allowedVaultIds.includes(input.vaultId)))
  ) {
    return { coreMemories: [], briefings: [] as MemoryBriefingRecord[], workingMemories: [], estimatedTokens: 0 };
  }

  const allowedClasses = allowedClassifications(input.maxClassification);
  const budget = Math.min(Math.max(input.tokenBudget ?? 1200, 100), 8000);

  return withWorkspaceTransaction(
    pool,
    input.workspaceId,
    async (client) => {
      const res = await client.query<{
        id: string;
        vault_id: string | null;
        scope: string;
        memory_type: MemoryType;
        block_key: string | null;
        category: string;
        classification: string;
        source_origin: string;
        taint_flags: string[] | null;
        title: string;
        content: string;
        entities: string[] | null;
        recall_count: number;
        updated_at: Date;
      }>(
        `SELECT id, vault_id, scope, memory_type, block_key, category, classification,
                source_origin, taint_flags, title, content, entities, recall_count, updated_at
         FROM memories
         WHERE workspace_id = $1
           AND deleted_at IS NULL
           AND quarantined_at IS NULL
           AND trust_status = 'confirmed'
           AND valid_until IS NULL
           AND (pinned = true OR memory_type = 'core')
           AND classification = ANY($2::text[])
           AND ($3::uuid IS NULL OR vault_id = $3)
           AND ($4::uuid[] IS NULL OR vault_id = ANY($4::uuid[]))
           AND (expires_at IS NULL OR expires_at > now())
         ORDER BY (block_key IS NOT NULL) DESC, recall_count DESC, updated_at DESC
         LIMIT 30`,
        [input.workspaceId, allowedClasses, input.vaultId ?? null, input.allowedVaultIds ?? null],
      );

      const out: Array<{
        id: string;
        vaultId: string | null;
        scope: string;
        memoryType: MemoryType;
        blockKey: string | null;
        category: string;
        trustTier: MemoryTrustTier;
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
          memoryType: r.memory_type,
          blockKey: r.block_key,
          category: r.category,
          trustTier: computeTrustTier(r),
          title: r.title,
          content: r.content,
          entities: Array.isArray(r.entities) ? r.entities.map(String) : [],
          estimatedTokens: tok,
        });
      }

      const briefings: MemoryBriefingRecord[] = [];
      if (input.includeBriefing !== false && usedTokens < budget - 120) {
        const bRes = await client.query<{
          id: string;
          vault_id: string;
          briefing_kind: 'vault_briefing' | 'entity_dossier' | 'memory_bank_compiled';
          subject_key: string;
          title: string;
          content_markdown: string;
          cited_memory_ids: string[];
          token_count: number;
          trust_status: string;
          revision: number;
          compiled_at: Date;
          updated_at: Date;
        }>(
          `SELECT id, vault_id, briefing_kind, subject_key, title, content_markdown,
                  cited_memory_ids, token_count, trust_status, revision, compiled_at, updated_at
           FROM memory_briefings
           WHERE workspace_id = $1
             AND trust_status = 'confirmed'
             AND briefing_kind = 'vault_briefing'
             AND ($2::uuid IS NULL OR vault_id = $2)
             AND ($3::uuid[] IS NULL OR vault_id = ANY($3::uuid[]))
           ORDER BY updated_at DESC
           LIMIT 3`,
          [input.workspaceId, input.vaultId ?? null, input.allowedVaultIds ?? null],
        );
        for (const r of bRes.rows) {
          if (usedTokens + r.token_count > budget) break;
          usedTokens += r.token_count;
          briefings.push({
            id: r.id,
            vaultId: r.vault_id,
            briefingKind: r.briefing_kind,
            subjectKey: r.subject_key,
            title: r.title,
            contentMarkdown: r.content_markdown,
            citedMemoryIds: Array.isArray(r.cited_memory_ids) ? r.cited_memory_ids : [],
            tokenCount: r.token_count,
            trustStatus: r.trust_status,
            revision: r.revision,
            compiledAt: r.compiled_at.toISOString(),
            updatedAt: r.updated_at.toISOString(),
          });
        }
      }

      const workingMemories: Array<{
        id: string;
        vaultId: string | null;
        title: string;
        content: string;
        tainted: boolean;
        expiresAt: string | null;
      }> = [];
      if (input.sessionKey?.trim() && usedTokens < budget - 80) {
        const wRes = await client.query<{
          id: string;
          vault_id: string | null;
          title: string;
          content: string;
          taint_flags: string[] | null;
          expires_at: Date | null;
        }>(
          `SELECT id, vault_id, title, content, taint_flags, expires_at
           FROM memories
           WHERE workspace_id = $1
             AND deleted_at IS NULL
             AND quarantined_at IS NULL
             AND memory_type = 'working'
             AND session_key = $2
             AND (expires_at IS NULL OR expires_at > now())
             AND ($3::uuid IS NULL OR vault_id = $3)
             AND ($4::uuid[] IS NULL OR vault_id = ANY($4::uuid[]))
           ORDER BY updated_at DESC
           LIMIT 5`,
          [
            input.workspaceId,
            input.sessionKey.trim(),
            input.vaultId ?? null,
            input.allowedVaultIds ?? null,
          ],
        );
        for (const w of wRes.rows) {
          const tok = estimateTokens(`${w.title}\n${w.content}`);
          if (usedTokens + tok > budget) break;
          usedTokens += tok;
          workingMemories.push({
            id: w.id,
            vaultId: w.vault_id,
            title: w.title,
            content: w.content,
            tainted: Array.isArray(w.taint_flags) && w.taint_flags.length > 0,
            expiresAt: w.expires_at ? w.expires_at.toISOString() : null,
          });
        }
      }

      return { coreMemories: out, briefings, workingMemories, estimatedTokens: usedTokens };
    },
    { role: 'glassgate_app', userId: input.userId },
  );
}

// ─── Working Memory Scratchpad (`memory_working`) ────────────────────────────

export async function readWorkingMemory(
  pool: Pool,
  input: {
    workspaceId: string;
    sessionKey: string;
    vaultId?: string;
    allowedVaultIds?: string[];
    limit?: number;
    userId?: string | null;
  },
) {
  if (
    input.allowedVaultIds !== undefined &&
    (input.allowedVaultIds.length === 0 ||
      (input.vaultId && !input.allowedVaultIds.includes(input.vaultId)))
  ) {
    return [];
  }
  return withWorkspaceTransaction(
    pool,
    input.workspaceId,
    async (client) => {
      const res = await client.query<{
        id: string;
        vault_id: string | null;
        session_key: string | null;
        title: string;
        content: string;
        taint_flags: string[] | null;
        expires_at: Date | null;
        updated_at: Date;
      }>(
        `SELECT id, vault_id, session_key, title, content, taint_flags, expires_at, updated_at
         FROM memories
         WHERE workspace_id = $1
           AND deleted_at IS NULL
           AND quarantined_at IS NULL
           AND memory_type = 'working'
           AND session_key = $2
           AND (expires_at IS NULL OR expires_at > now())
           AND ($3::uuid IS NULL OR vault_id = $3)
           AND ($4::uuid[] IS NULL OR vault_id = ANY($4::uuid[]))
         ORDER BY updated_at DESC
         LIMIT $5`,
        [
          input.workspaceId,
          input.sessionKey.trim(),
          input.vaultId ?? null,
          input.allowedVaultIds ?? null,
          Math.min(Math.max(input.limit ?? 20, 1), 50),
        ],
      );
      return res.rows.map((r) => ({
        id: r.id,
        vaultId: r.vault_id,
        sessionKey: r.session_key,
        title: r.title,
        content: r.content,
        taintFlags: Array.isArray(r.taint_flags) ? r.taint_flags : [],
        trustTier: computeTrustTier({
          source_origin: 'agent',
          memory_type: 'working',
          taint_flags: r.taint_flags,
        }),
        expiresAt: r.expires_at ? r.expires_at.toISOString() : null,
        updatedAt: r.updated_at.toISOString(),
      }));
    },
    { role: 'glassgate_app', userId: input.userId },
  );
}

export async function clearWorkingMemory(
  pool: Pool,
  input: {
    workspaceId: string;
    sessionKey: string;
    vaultId?: string;
    allowedVaultIds?: string[];
    userId?: string | null;
  },
): Promise<{ clearedCount: number }> {
  return withWorkspaceTransaction(
    pool,
    input.workspaceId,
    async (client) => {
      const res = await client.query(
        `UPDATE memories
         SET deleted_at = now(), updated_at = now()
         WHERE workspace_id = $1
           AND deleted_at IS NULL
           AND memory_type = 'working'
           AND session_key = $2
           AND ($3::uuid IS NULL OR vault_id = $3)
           AND ($4::uuid[] IS NULL OR vault_id = ANY($4::uuid[]))`,
        [
          input.workspaceId,
          input.sessionKey.trim(),
          input.vaultId ?? null,
          input.allowedVaultIds ?? null,
        ],
      );
      return { clearedCount: res.rowCount ?? 0 };
    },
    { role: 'glassgate_app', userId: input.userId },
  );
}

// ─── Timeline (`memory_timeline`) & Lossless Verbatim Expansion (`memory_expand`) ─

export async function getMemoryTimeline(
  pool: Pool,
  input: {
    workspaceId: string;
    vaultId?: string;
    allowedVaultIds?: string[];
    anchorMemoryId?: string;
    entity?: string;
    fromIso?: string | null;
    toIso?: string | null;
    maxClassification: MemoryClassification;
    limit?: number;
    userId?: string | null;
  },
) {
  if (
    input.allowedVaultIds !== undefined &&
    (input.allowedVaultIds.length === 0 ||
      (input.vaultId && !input.allowedVaultIds.includes(input.vaultId)))
  ) {
    return { anchor: null, entries: [] };
  }
  const allowedClasses = allowedClassifications(input.maxClassification);
  const limit = Math.min(Math.max(input.limit ?? 20, 1), 50);

  return withWorkspaceTransaction(
    pool,
    input.workspaceId,
    async (client) => {
      let anchorTime: Date | null = null;
      let anchorVaultId: string | null = input.vaultId ?? null;
      let anchorRow: { id: string; title: string; timestamp: string } | null = null;

      if (input.anchorMemoryId) {
        const aRes = await client.query<{
          id: string;
          vault_id: string | null;
          title: string;
          ts: Date;
        }>(
          `SELECT id, vault_id, title, COALESCE(event_date, valid_from, created_at) AS ts
           FROM memories
           WHERE workspace_id = $1
             AND id = $2
             AND deleted_at IS NULL
             AND quarantined_at IS NULL
             AND trust_status = 'confirmed'
             AND classification = ANY($3::text[])
             AND ($4::uuid[] IS NULL OR vault_id = ANY($4::uuid[]))`,
          [input.workspaceId, input.anchorMemoryId, allowedClasses, input.allowedVaultIds ?? null],
        );
        if (aRes.rows[0]) {
          anchorTime = aRes.rows[0].ts;
          anchorVaultId = anchorVaultId ?? aRes.rows[0].vault_id;
          anchorRow = {
            id: aRes.rows[0].id,
            title: aRes.rows[0].title,
            timestamp: aRes.rows[0].ts.toISOString(),
          };
        }
      }

      const entityNeedle = input.entity?.trim()
        ? `%${input.entity.trim().replace(/[%_\\]/g, '\\$&')}%`
        : null;

      const res = await client.query<{
        id: string;
        vault_id: string | null;
        memory_type: MemoryType;
        category: string;
        title: string;
        content: string;
        entities: string[] | null;
        valid_from: Date;
        valid_until: Date | null;
        event_date: Date | null;
        superseded_by_id: string | null;
        source_chunk_id: string | null;
        provenance: Record<string, unknown> | null;
        ts: Date;
      }>(
        `SELECT id, vault_id, memory_type, category, title, content, entities,
                valid_from, valid_until, event_date, superseded_by_id, source_chunk_id, provenance,
                COALESCE(event_date, valid_from, created_at) AS ts
         FROM memories
         WHERE workspace_id = $1
           AND deleted_at IS NULL
           AND quarantined_at IS NULL
           AND trust_status = 'confirmed'
           AND scope <> 'memory-bank'
           AND memory_type IN ('episodic', 'semantic', 'core')
           AND classification = ANY($2::text[])
           AND ($3::uuid IS NULL OR vault_id = $3)
           AND ($4::uuid[] IS NULL OR vault_id = ANY($4::uuid[]))
           AND ($5::timestamptz IS NULL OR COALESCE(event_date, valid_from, created_at) >= $5::timestamptz)
           AND ($6::timestamptz IS NULL OR COALESCE(event_date, valid_from, created_at) <= $6::timestamptz)
           AND ($7::text IS NULL OR title ILIKE $7 OR content ILIKE $7 OR entities::text ILIKE $7)
         ORDER BY ${anchorTime ? 'ABS(EXTRACT(EPOCH FROM (COALESCE(event_date, valid_from, created_at) - $9::timestamptz))) ASC' : 'COALESCE(event_date, valid_from, created_at) DESC'}
         LIMIT $8`,
        anchorTime
          ? [
              input.workspaceId,
              allowedClasses,
              anchorVaultId,
              input.allowedVaultIds ?? null,
              input.fromIso ?? null,
              input.toIso ?? null,
              entityNeedle,
              limit,
              anchorTime.toISOString(),
            ]
          : [
              input.workspaceId,
              allowedClasses,
              anchorVaultId,
              input.allowedVaultIds ?? null,
              input.fromIso ?? null,
              input.toIso ?? null,
              entityNeedle,
              limit,
            ],
      );

      const entries = res.rows
        .map((r) => ({
          id: r.id,
          vaultId: r.vault_id,
          memoryType: r.memory_type,
          category: r.category,
          title: r.title,
          excerpt: r.content.slice(0, 280),
          entities: Array.isArray(r.entities) ? r.entities.map(String) : [],
          timestamp: r.ts.toISOString(),
          validFrom: r.valid_from.toISOString(),
          validUntil: r.valid_until ? r.valid_until.toISOString() : null,
          isSuperseded: Boolean(r.valid_until || r.superseded_by_id),
          supersededById: r.superseded_by_id,
          hasVerbatimSource: Boolean(r.source_chunk_id),
          sourceChunkId: r.source_chunk_id,
          provenance: r.provenance ?? {},
        }))
        .sort((a, b) => a.timestamp.localeCompare(b.timestamp));

      return { anchor: anchorRow, entries };
    },
    { role: 'glassgate_app', userId: input.userId },
  );
}

export async function expandSourceChunkOrSummary(
  pool: Pool,
  input: {
    workspaceId: string;
    chunkId?: string;
    summaryNodeId?: string;
    allowedVaultIds?: string[];
    userId?: string | null;
  },
) {
  if (input.allowedVaultIds !== undefined && input.allowedVaultIds.length === 0) {
    return null;
  }
  return withWorkspaceTransaction(
    pool,
    input.workspaceId,
    async (client) => {
      if (input.chunkId) {
        const res = await client.query<{
          id: string;
          vault_id: string;
          session_key: string | null;
          source_origin: string;
          source_ref: string | null;
          raw_content: string;
          taint_flags: string[] | null;
          provenance: Record<string, unknown> | null;
          created_at: Date;
        }>(
          `SELECT id, vault_id, session_key, source_origin, source_ref, raw_content, taint_flags, provenance, created_at
           FROM memory_source_chunks
           WHERE workspace_id = $1
             AND id = $2
             AND deleted_at IS NULL
             AND (expires_at IS NULL OR expires_at > now())
             AND ($3::uuid[] IS NULL OR vault_id = ANY($3::uuid[]))`,
          [input.workspaceId, input.chunkId, input.allowedVaultIds ?? null],
        );
        const r = res.rows[0];
        if (!r) return null;
        return {
          kind: 'source_chunk' as const,
          id: r.id,
          vaultId: r.vault_id,
          sessionKey: r.session_key,
          sourceOrigin: r.source_origin,
          sourceRef: r.source_ref,
          rawContent: r.raw_content,
          taintFlags: Array.isArray(r.taint_flags) ? r.taint_flags : [],
          provenance: r.provenance ?? {},
          estimatedTokens: estimateTokens(r.raw_content),
          createdAt: r.created_at.toISOString(),
        };
      }

      if (input.summaryNodeId) {
        const res = await client.query<{
          id: string;
          vault_id: string;
          session_key: string;
          depth: number;
          summary_text: string;
          source_chunk_ids: string[];
          covered_from: Date;
          covered_until: Date;
        }>(
          `SELECT id, vault_id, session_key, depth, summary_text, source_chunk_ids, covered_from, covered_until
           FROM memory_summary_nodes
           WHERE workspace_id = $1
             AND id = $2
             AND ($3::uuid[] IS NULL OR vault_id = ANY($3::uuid[]))`,
          [input.workspaceId, input.summaryNodeId, input.allowedVaultIds ?? null],
        );
        const r = res.rows[0];
        if (!r) return null;
        const childRes = await client.query<{ id: string; summary_text: string; depth: number }>(
          `SELECT id, summary_text, depth
           FROM memory_summary_nodes
           WHERE workspace_id = $1 AND parent_summary_id = $2
           ORDER BY covered_from ASC`,
          [input.workspaceId, r.id],
        );
        return {
          kind: 'summary_node' as const,
          id: r.id,
          vaultId: r.vault_id,
          sessionKey: r.session_key,
          depth: r.depth,
          summaryText: r.summary_text,
          sourceChunkIds: Array.isArray(r.source_chunk_ids) ? r.source_chunk_ids : [],
          childSummaries: childRes.rows,
          coveredFrom: r.covered_from.toISOString(),
          coveredUntil: r.covered_until.toISOString(),
        };
      }

      return null;
    },
    { role: 'glassgate_app', userId: input.userId },
  );
}

// ─── Structured Correction Contract (`memory_correct`) ───────────────────────

export async function correctMemory(
  pool: Pool,
  input: {
    workspaceId: string;
    targetMemoryId: string;
    action: 'supersede' | 'mark_stale' | 'dispute';
    replacementTitle?: string;
    replacementContent?: string;
    reason: string;
    actorId: string;
    sourceOrigin: 'user' | 'agent';
    autoConfirm?: boolean;
    taintFlags?: string[];
    provenance?: MemoryProvenance | Record<string, unknown>;
    allowedVaultIds?: string[];
    userId?: string | null;
  },
) {
  const isTainted = Array.isArray(input.taintFlags) && input.taintFlags.length > 0;
  const canApplyDirect =
    input.sourceOrigin === 'user' || (Boolean(input.autoConfirm) && !isTainted);

  return withWorkspaceTransaction(
    pool,
    input.workspaceId,
    async (client) => {
      const targetRes = await client.query<{
        id: string;
        vault_id: string | null;
        scope: string;
        category: string;
        memory_type: MemoryType;
        classification: MemoryClassification;
        title: string;
        content: string;
      }>(
        `SELECT id, vault_id, scope, category, memory_type, classification, title, content
         FROM memories
         WHERE workspace_id = $1
           AND id = $2
           AND deleted_at IS NULL
           AND quarantined_at IS NULL
           AND ($3::uuid[] IS NULL OR vault_id = ANY($3::uuid[]))`,
        [input.workspaceId, input.targetMemoryId, input.allowedVaultIds ?? null],
      );
      const target = targetRes.rows[0];
      if (!target) {
        return { ok: false as const, error: 'MEMORY_NOT_FOUND' };
      }
      const vaultId = target.vault_id ?? (await ensureDefaultMemoryVaultInTx(client, input.workspaceId)).id;

      if (input.sourceOrigin === 'agent') {
        const vCheck = await client.query<{ stateless: boolean; name: string }>(
          'SELECT stateless, name FROM memory_vaults WHERE id = $1 AND workspace_id = $2',
          [vaultId, input.workspaceId],
        );
        if (vCheck.rows[0]?.stateless) {
          throw new VaultStatelessError(vaultId, vCheck.rows[0].name);
        }
      }

      let replacementId: string | null = null;
      if (input.action === 'supersede' && input.replacementContent?.trim()) {
        const repTitle = (input.replacementTitle?.trim() || target.title).slice(0, 200);
        const repContent = input.replacementContent.trim();
        const hasSecret = detectLikelySecretWarning(`${repTitle}\n${repContent}`);
        const repTrust = canApplyDirect && !hasSecret ? 'confirmed' : 'proposed';
        const ents = extractEntities(`${repTitle}\n${repContent}`).map((e) => e.text);

        const ins = await client.query<{ id: string }>(
          `INSERT INTO memories (
             workspace_id, vault_id, scope, category, memory_type, classification, trust_status,
             source_origin, source_ref, title, content, contains_secret_warning,
             entities, pinned, supersedes_id, valid_from, confidence, taint_flags, provenance
           ) VALUES (
             $1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13::jsonb,$14,$15,now(),$16,$17::jsonb,$18::jsonb
           )
           RETURNING id`,
          [
            input.workspaceId,
            vaultId,
            target.scope,
            target.category,
            target.memory_type,
            target.classification,
            repTrust,
            input.sourceOrigin,
            input.sourceOrigin === 'agent' ? `agent:${input.actorId}` : 'correction',
            repTitle,
            repContent,
            hasSecret,
            JSON.stringify(ents),
            target.memory_type === 'core',
            target.id,
            repTrust === 'confirmed' ? 0.92 : 0.75,
            JSON.stringify(input.taintFlags ?? []),
            JSON.stringify({ ...(input.provenance ?? {}), correctionReason: input.reason }),
          ],
        );
        replacementId = ins.rows[0]!.id;

        if (repTrust === 'confirmed') {
          await client.query(
            `UPDATE memories
             SET valid_until = COALESCE(valid_until, now()),
                 superseded_by_id = $3,
                 updated_at = now()
             WHERE id = $1 AND workspace_id = $2`,
            [target.id, input.workspaceId, replacementId],
          );
          await client.query(
            `UPDATE memory_relations
             SET valid_until = COALESCE(valid_until, now()), updated_at = now()
             WHERE workspace_id = $1 AND source_memory_id = $2 AND valid_until IS NULL`,
            [input.workspaceId, target.id],
          );
          const cascadedCount = await enqueueCascadeConflictsInTx(client, {
            workspaceId: input.workspaceId,
            vaultId,
            supersededMemoryId: target.id,
            replacementMemoryId: replacementId,
            replacementTitle: repTitle,
          });
          await syncMemoryGraphInTx(client, {
            workspaceId: input.workspaceId,
            vaultId,
            memoryId: replacementId,
            title: repTitle,
            content: repContent,
            entities: ents,
            trustStatus: 'confirmed',
            provenance: input.provenance ?? {},
          });
          return {
            ok: true as const,
            status: 'applied' as const,
            targetMemoryId: target.id,
            replacementMemoryId: replacementId,
            cascadedConflicts: cascadedCount,
          };
        }
      }

      // Direct mark_stale when authorized cleanly
      if (input.action === 'mark_stale' && canApplyDirect) {
        await client.query(
          `UPDATE memories
           SET valid_until = COALESCE(valid_until, now()), updated_at = now()
           WHERE id = $1 AND workspace_id = $2`,
          [target.id, input.workspaceId],
        );
        const cascadedCount = await enqueueCascadeConflictsInTx(client, {
          workspaceId: input.workspaceId,
          vaultId,
          supersededMemoryId: target.id,
        });
        return {
          ok: true as const,
          status: 'applied' as const,
          targetMemoryId: target.id,
          replacementMemoryId: null,
          cascadedConflicts: cascadedCount,
        };
      }

      // Otherwise queue a human-approved before/after diff in memory_conflicts
      const conflictIns = await client.query<{ id: string }>(
        `INSERT INTO memory_conflicts (
           workspace_id, vault_id, conflict_kind, existing_memory_id, candidate_memory_id,
           similarity_score, explanation, suggested_action, suggested_payload
         ) VALUES ($1,$2,'contradiction',$3,$4,1.0,$5,$6,$7::jsonb)
         RETURNING id`,
        [
          input.workspaceId,
          vaultId,
          target.id,
          replacementId,
          `${input.action.toUpperCase()}: ${input.reason.slice(0, 300)}`,
          input.action === 'supersede' ? 'supersede' : 'archive',
          JSON.stringify({
            requestedAction: input.action,
            actorId: input.actorId,
            taintFlags: input.taintFlags ?? [],
          }),
        ],
      );

      return {
        ok: true as const,
        status: 'queued_for_review' as const,
        conflictId: conflictIns.rows[0]!.id,
        targetMemoryId: target.id,
        replacementMemoryId: replacementId,
      };
    },
    { role: 'glassgate_app', userId: input.userId },
  );
}

export async function listWorkspaceEntities(
  pool: Pool,
  input: {
    workspaceId: string;
    vaultId?: string;
    allowedVaultIds?: string[];
    maxClassification: MemoryClassification;
    limit?: number;
    userId?: string | null;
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

  return withWorkspaceTransaction(
    pool,
    input.workspaceId,
    async (client) => {
      // Prefer indexed canonical graph entities first, supplemented by memory entity mentions
      const graphEnts = await client.query<{
        id: string;
        canonical_name: string;
        entity_type: string;
        mention_count: number;
        aliases: string[];
      }>(
        `SELECT id, canonical_name, entity_type, mention_count, aliases
         FROM memory_entities
         WHERE workspace_id = $1
           AND archived_at IS NULL
           AND merged_into_id IS NULL
           AND ($2::uuid IS NULL OR vault_id = $2)
           AND ($3::uuid[] IS NULL OR vault_id = ANY($3::uuid[]))
         ORDER BY mention_count DESC, canonical_name ASC
         LIMIT $4`,
        [input.workspaceId, input.vaultId ?? null, input.allowedVaultIds ?? null, limit],
      );

      if (graphEnts.rows.length > 0) {
        return graphEnts.rows.map((r) => ({
          id: r.id,
          entity: r.canonical_name,
          entityType: r.entity_type,
          aliases: Array.isArray(r.aliases) ? r.aliases.map(String) : [],
          count: r.mention_count,
          categories: [r.entity_type],
          memoryIds: [] as string[],
        }));
      }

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
           AND quarantined_at IS NULL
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
    },
    { role: 'glassgate_app', userId: input.userId },
  );
}

export async function getAuthorizedMemoriesByIds(
  pool: Pool,
  input: {
    workspaceId: string;
    ids: string[];
    allowedVaultIds?: string[];
    includeVerbatim?: boolean;
    maxClassification: MemoryClassification;
    userId?: string | null;
  },
) {
  if (input.ids.length === 0) return [];
  if (input.allowedVaultIds !== undefined && input.allowedVaultIds.length === 0) return [];
  const allowedClasses = allowedClassifications(input.maxClassification);
  const cleanIds = input.ids.slice(0, 20);

  return withWorkspaceTransaction(
    pool,
    input.workspaceId,
    async (client) => {
      const res = await client.query<{
        id: string;
        vault_id: string | null;
        scope: string;
        memory_type: MemoryType;
        block_key: string | null;
        category: string;
        classification: string;
        source_origin: string;
        taint_flags: string[] | null;
        title: string;
        content: string;
        entities: string[] | null;
        pinned: boolean;
        recall_count: number;
        helpful_count: number;
        unhelpful_count: number;
        confidence: number;
        source_chunk_id: string | null;
        verbatim_source: string | null;
        supersedes_id: string | null;
        superseded_by_id: string | null;
        valid_from: Date;
        valid_until: Date | null;
        event_date: Date | null;
        provenance: Record<string, unknown> | null;
        revision: number;
        updated_at: Date;
      }>(
        `SELECT m.id, m.vault_id, m.scope, m.memory_type, m.block_key, m.category, m.classification,
                m.source_origin, m.taint_flags, m.title, m.content, m.entities, m.pinned,
                m.recall_count, m.helpful_count, m.unhelpful_count, m.confidence,
                m.source_chunk_id,
                CASE WHEN $5::boolean THEN sc.raw_content ELSE NULL END AS verbatim_source,
                m.supersedes_id, m.superseded_by_id, m.valid_from, m.valid_until, m.event_date,
                m.provenance, m.revision, m.updated_at
         FROM memories m
         LEFT JOIN memory_source_chunks sc
           ON sc.id = m.source_chunk_id AND sc.workspace_id = m.workspace_id AND sc.deleted_at IS NULL
         WHERE m.workspace_id = $1
           AND m.id = ANY($2::uuid[])
           AND m.deleted_at IS NULL
           AND m.quarantined_at IS NULL
           AND m.trust_status = 'confirmed'
           AND m.classification = ANY($3::text[])
           AND ($4::uuid[] IS NULL OR m.vault_id = ANY($4::uuid[]))
           AND (m.expires_at IS NULL OR m.expires_at > now())`,
        [
          input.workspaceId,
          cleanIds,
          allowedClasses,
          input.allowedVaultIds ?? null,
          Boolean(input.includeVerbatim),
        ],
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
        memoryType: r.memory_type,
        blockKey: r.block_key,
        category: r.category,
        classification: r.classification,
        sourceOrigin: r.source_origin,
        trustTier: computeTrustTier(r),
        title: r.title,
        content: r.content,
        entities: Array.isArray(r.entities) ? r.entities.map(String) : [],
        pinned: r.pinned,
        recallCount: r.recall_count + 1,
        helpfulCount: r.helpful_count ?? 0,
        unhelpfulCount: r.unhelpful_count ?? 0,
        confidence: r.confidence ?? 0.85,
        hasVerbatimSource: Boolean(r.source_chunk_id),
        sourceChunkId: r.source_chunk_id,
        ...(input.includeVerbatim && r.verbatim_source ? { verbatimSource: r.verbatim_source } : {}),
        supersedesId: r.supersedes_id,
        supersededById: r.superseded_by_id,
        isSuperseded: Boolean(r.valid_until || r.superseded_by_id),
        validFrom: r.valid_from.toISOString(),
        validUntil: r.valid_until ? r.valid_until.toISOString() : null,
        eventDate: r.event_date ? r.event_date.toISOString() : null,
        provenance: r.provenance ?? {},
        revision: r.revision,
        estimatedTokens: estimateTokens(`${r.title}\n${r.content}`),
        updatedAt: r.updated_at.toISOString(),
      }));
    },
    { role: 'glassgate_app', userId: input.userId },
  );
}

export async function exportWorkspaceMemories(
  pool: Pool,
  workspaceId: string,
  format: 'json' | 'markdown' | 'frontmatter_markdown',
  vaultId?: string,
  userId?: string | null,
): Promise<string> {
  return withWorkspaceTransaction(
    pool,
    workspaceId,
    async (client) => {
      const res = await client.query<{
        id: string;
        vault_id: string | null;
        vault_name: string | null;
        scope: string;
        memory_type: MemoryType;
        category: string;
        classification: string;
        trust_status: string;
        source_origin: string;
        title: string;
        content: string;
        entities: string[] | null;
        confidence: number;
        valid_from: Date;
        valid_until: Date | null;
        pinned: boolean;
        recall_count: number;
        revision: number;
        created_at: Date;
      }>(
        `SELECT m.id, m.vault_id, v.name AS vault_name, m.scope, m.memory_type, m.category,
                m.classification, m.trust_status, m.source_origin,
                m.title, m.content, m.entities, m.confidence, m.valid_from, m.valid_until,
                m.pinned, m.recall_count, m.revision, m.created_at
         FROM memories m
         LEFT JOIN memory_vaults v ON v.id = m.vault_id AND v.workspace_id = m.workspace_id
         WHERE m.workspace_id = $1
           AND m.deleted_at IS NULL
           AND m.quarantined_at IS NULL
           AND ($2::uuid IS NULL OR m.vault_id = $2)
         ORDER BY m.pinned DESC, m.created_at ASC`,
        [workspaceId, vaultId ?? null],
      );
      if (format === 'json') {
        return JSON.stringify(
          res.rows.map((r) => ({
            ...r,
            valid_from: r.valid_from.toISOString(),
            valid_until: r.valid_until ? r.valid_until.toISOString() : null,
            created_at: r.created_at.toISOString(),
          })),
          null,
          2,
        );
      }
      if (format === 'frontmatter_markdown') {
        return res.rows
          .map((r) =>
            formatMemoryAsFrontmatterMarkdown({
              ...r,
              valid_from: r.valid_from.toISOString(),
              valid_until: r.valid_until ? r.valid_until.toISOString() : null,
            }),
          )
          .join('\n<!-- glassgate-memory-separator -->\n\n');
      }
      if (format === 'markdown') {
        return res.rows
          .map(
            (r) =>
              `## ${r.pinned ? '[Pinned] ' : ''}${r.title}\n- **Vault:** ${r.vault_name ?? 'General'} | **Type:** ${r.memory_type} | **Scope:** ${r.scope} | **Category:** ${r.category} | **Classification:** ${r.classification} | **Status:** ${r.trust_status}\n\n${r.content}\n`,
          )
          .join('\n---\n\n');
      }
      return '';
    },
    { role: 'glassgate_app', userId },
  );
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
    memoryType?: MemoryType;
    blockKey?: string | null;
    classification?: MemoryClassification;
    pinned?: boolean;
    actorId: string;
    userId?: string | null;
  },
) {
  return withWorkspaceTransaction(
    pool,
    input.workspaceId,
    async (client) => {
      const existing = await client.query<{
        id: string;
        vault_id: string | null;
        title: string;
        content: string;
        scope: string;
        category: string;
        memory_type: MemoryType;
        block_key: string | null;
        classification: MemoryClassification;
        pinned: boolean;
        revision: number;
      }>(
        `SELECT id, vault_id, title, content, scope, category, memory_type, block_key, classification, pinned, revision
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
      const nextType: MemoryType =
        input.memoryType ?? (input.pinned === true ? 'core' : cur.memory_type);
      const nextBlockKey = input.blockKey !== undefined ? input.blockKey : cur.block_key;
      const nextRev = cur.revision + 1;
      const fullText = `${nextTitle}\n${nextContent}`;
      const containsSecretWarning = detectLikelySecretWarning(fullText);
      const nextEntities = extractEntities(fullText).map((e) => e.text);

      await client.query(
        `UPDATE memories
         SET vault_id = $3, title = $4, content = $5, scope = $6, category = $7,
             memory_type = $8, block_key = $9, classification = $10,
             pinned = $11, entities = $12::jsonb, revision = $13, contains_secret_warning = $14, updated_at = now()
         WHERE id = $1 AND workspace_id = $2`,
        [
          input.memoryId,
          input.workspaceId,
          nextVaultId,
          nextTitle,
          nextContent,
          nextScope,
          nextCategory,
          nextType,
          nextBlockKey,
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

      if (nextVaultId) {
        await upsertOptionalEmbedding(pool, client, input.workspaceId, nextVaultId, input.memoryId, fullText);
        if (nextType !== 'working' && nextScope !== 'memory-bank') {
          await syncMemoryGraphInTx(client, {
            workspaceId: input.workspaceId,
            vaultId: nextVaultId,
            memoryId: input.memoryId,
            title: nextTitle,
            content: nextContent,
            entities: nextEntities,
            trustStatus: 'confirmed',
          });
        }
      }

      return {
        id: input.memoryId,
        vaultId: nextVaultId,
        memoryType: nextType,
        blockKey: nextBlockKey,
        revision: nextRev,
        pinned: nextPinned,
        entities: nextEntities,
        containsSecretWarning,
      };
    },
    { role: 'glassgate_app', userId: input.userId },
  );
}

export async function deleteMemory(
  pool: Pool,
  workspaceId: string,
  memoryId: string,
  userId?: string | null,
): Promise<boolean> {
  return withWorkspaceTransaction(
    pool,
    workspaceId,
    async (client) => {
      const res = await client.query(
        `UPDATE memories SET deleted_at = now(), updated_at = now()
         WHERE id = $1 AND workspace_id = $2 AND deleted_at IS NULL`,
        [memoryId, workspaceId],
      );
      return (res.rowCount ?? 0) > 0;
    },
    { role: 'glassgate_app', userId },
  );
}

export async function initMemoryBank(
  pool: Pool,
  workspaceId: string,
  actorId: string,
  vaultId?: string | null,
  userId?: string | null,
) {
  return withWorkspaceTransaction(
    pool,
    workspaceId,
    async (client) => {
      const resolvedVault = vaultId
        ? (
            await client.query<{ id: string }>(
              'SELECT id FROM memory_vaults WHERE id = $1 AND workspace_id = $2',
              [vaultId, workspaceId],
            )
          ).rows[0]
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
             workspace_id, vault_id, scope, category, memory_type, classification, trust_status,
             source_origin, source_ref, title, content, contains_secret_warning
           ) VALUES ($1,$2,'memory-bank','memory_bank_doc','semantic','general','confirmed','user','memory-bank',$3,$4,false)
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
    },
    { role: 'glassgate_app', userId },
  );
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
    userId?: string | null;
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

  return withWorkspaceTransaction(
    pool,
    input.workspaceId,
    async (client) => {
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
           AND quarantined_at IS NULL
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
    },
    { role: 'glassgate_app', userId: input.userId },
  );
}
