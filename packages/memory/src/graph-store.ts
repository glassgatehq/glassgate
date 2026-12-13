/**
 * PostgreSQL-native Knowledge Graph layer for Glassgate Memory Vaults v2.
 *
 * Implements the pluggable `MemoryGraphBackend` seam with a zero-extra-infra
 * `PostgresCteGraphBackend` (bounded WITH RECURSIVE CTEs + FORCE ROW LEVEL SECURITY).
 * Enterprise deployments can attach Apache AGE or Amazon Neptune Analytics backends
 * against the same interface without altering RLS or MCP contracts.
 */

import type { Pool, PoolClient } from 'pg';
import type { MemoryEntityType, MemoryRelationInput } from '@glassgate/contracts';
import { withWorkspaceTransaction } from '@glassgate/database';
import { extractEntities } from './entity-extraction.js';

export interface GraphEntityRecord {
  id: string;
  vaultId: string;
  canonicalName: string;
  normalizedName: string;
  entityType: MemoryEntityType;
  aliases: string[];
  summary: string;
  mentionCount: number;
  archivedAt: string | null;
  mergedIntoId: string | null;
  updatedAt: string;
}

export interface GraphRelationRecord {
  id: string;
  vaultId: string;
  sourceEntityId: string;
  sourceName: string;
  targetEntityId: string;
  targetName: string;
  relationType: string;
  factSummary: string;
  confidence: number;
  trustStatus: string;
  validFrom: string;
  validUntil: string | null;
  sourceMemoryId: string | null;
}

export interface GraphHopStep {
  from: string;
  relation: string;
  to: string;
}

export interface ExpandedGraphMemoryHit {
  memoryId: string;
  minHops: number;
  graphScore: number;
  matchedEntities: string[];
  graphPath: GraphHopStep[];
}

export interface CascadeDependentMemory {
  memoryId: string;
  vaultId: string;
  title: string;
  triggerRelationId: string;
  viaEntity: string;
  relationType: string;
}

export interface MemoryGraphBackend {
  readonly kind: 'postgres_cte' | 'postgres_age' | 'neptune_analytics';
  expandFromEntitiesInTx(
    client: PoolClient,
    input: {
      workspaceId: string;
      entityNames: string[];
      allowedVaultIds?: string[];
      vaultId?: string;
      maxHops?: number;
      asOf?: string | null;
      limit?: number;
    },
  ): Promise<ExpandedGraphMemoryHit[]>;
  findDependentMemoriesInTx(
    client: PoolClient,
    input: {
      workspaceId: string;
      vaultId: string;
      supersededMemoryId: string;
      maxHops?: number;
    },
  ): Promise<CascadeDependentMemory[]>;
}

const RELATION_PATTERNS: Array<{ re: RegExp; predicate: string }> = [
  { re: /\b([A-Z][\w./-]{1,36}(?:\s+[A-Z][\w./-]{1,24})?)\s+(?:owns?|maintains?|leads?)\s+([A-Z`"][\w./-]{1,36}(?:\s+[A-Z0-9][\w./-]{1,24})?)/g, predicate: 'owns' },
  { re: /\b([A-Z][\w./-]{1,36}(?:\s+[A-Z][\w./-]{1,24})?)\s+(?:uses?|runs?\s+on|powered\s+by)\s+([A-Z`"][\w./-]{1,36}(?:\s+[A-Z0-9][\w./-]{1,24})?)/g, predicate: 'uses' },
  { re: /\b([A-Z][\w./-]{1,36}(?:\s+[A-Z][\w./-]{1,24})?)\s+(?:depends?\s+on|requires?|relies?\s+on)\s+([A-Z`"][\w./-]{1,36}(?:\s+[A-Z0-9][\w./-]{1,24})?)/g, predicate: 'depends_on' },
  { re: /\b([A-Z][\w./-]{1,36}(?:\s+[A-Z][\w./-]{1,24})?)\s+(?:deployed?\s+(?:on|to)|hosted?\s+on)\s+([A-Z`"][\w./-]{1,36}(?:\s+[A-Z0-9][\w./-]{1,24})?)/g, predicate: 'deployed_on' },
  { re: /\b([A-Z][\w./-]{1,36}(?:\s+[A-Z][\w./-]{1,24})?)\s+(?:deploys?|operates?)\s+([A-Z`"][\w./-]{1,36}(?:\s+[A-Z0-9][\w./-]{1,24})?)/g, predicate: 'deploys' },
  { re: /\b([A-Z][\w./-]{1,36}(?:\s+[A-Z][\w./-]{1,24})?)\s+(?:works?\s+at|founded|joined)\s+([A-Z`"][\w./-]{1,36}(?:\s+[A-Z0-9][\w./-]{1,24})?)/g, predicate: 'works_at' },
  { re: /\b([A-Z][\w./-]{1,36}(?:\s+[A-Z][\w./-]{1,24})?)\s+(?:replaced|superseded|migrated\s+from)\s+([A-Z`"][\w./-]{1,36}(?:\s+[A-Z0-9][\w./-]{1,24})?)/g, predicate: 'replaced_by' },
  { re: /\b([A-Z][\w./-]{1,36}(?:\s+[A-Z][\w./-]{1,24})?)\s+(?:blocks?|blocked\s+by)\s+([A-Z`"][\w./-]{1,36}(?:\s+[A-Z0-9][\w./-]{1,24})?)/g, predicate: 'blocks' },
];

export function normalizeEntityName(raw: string): string {
  return raw
    .replace(/^[`"'[\]]+|[`"'[\].,;:!?]+$/g, '')
    .replace(/\s+/g, ' ')
    .trim()
    .toLowerCase();
}

export function normalizeRelationPredicate(raw: string): string {
  const clean = raw
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '_')
    .replace(/^_+|_+$/g, '')
    .slice(0, 64);
  return clean || 'relates_to';
}

export function inferEntityType(name: string, contextText = ''): MemoryEntityType {
  const lower = name.toLowerCase();
  const ctx = contextText.toLowerCase();
  if (/^(?:apps|packages|services)\//.test(lower) || /service|worker|api|executor|gateway/.test(lower)) {
    return 'service';
  }
  if (/^[a-z0-9_.-]+\/[a-z0-9_.-]+$/i.test(name.trim())) return 'repo';
  if (/postgres|pgvector|docker|redis|neptune|ollama|fastify|next\.js|typescript|swift|onnx|caddy|stripe|github|linear|notion|cloudflare|aws|hetzner/.test(lower)) {
    return 'tool';
  }
  if (/\b(?:inc|llc|gmbh|corp|labs|org|acme)\b/.test(lower)) return 'org';
  if (/\b(?:colleague|owner|engineer|founder|manager|teammate|lead|works at)\b/.test(ctx) && /^[A-Z][a-z]+(?:\s+[A-Z][a-z]+)?$/.test(name.trim())) {
    return 'person';
  }
  if (/\.md$|\.sql$|\.ts$|\.py$|\.yaml$/.test(lower)) return 'document';
  return 'concept';
}

/**
 * Zero-LLM deterministic relation extraction for Subject-Predicate-Object triples.
 * Also supports backticked identifiers like `apps/executor` and Obsidian [[wikilinks]].
 */
export function extractRelationsLocally(text: string): MemoryRelationInput[] {
  const out: MemoryRelationInput[] = [];
  const seen = new Set<string>();

  const push = (subject: string, predicate: string, object: string, summary: string) => {
    const cleanSubj = subject.replace(/^[`"']|[`"']$/g, '').trim();
    const cleanObj = object.replace(/^[`"']|[`"']$/g, '').replace(/[.,;:!?]+$/, '').trim();
    const normS = normalizeEntityName(cleanSubj);
    const normO = normalizeEntityName(cleanObj);
    if (!normS || !normO || normS === normO || normS.length < 2 || normO.length < 2) return;
    if (cleanSubj.length > 80 || cleanObj.length > 80) return;
    const key = `${normS}|${predicate}|${normO}`;
    if (seen.has(key)) return;
    seen.add(key);
    out.push({
      subject: cleanSubj,
      subjectType: inferEntityType(cleanSubj, text),
      predicate,
      object: cleanObj,
      objectType: inferEntityType(cleanObj, text),
      factSummary: summary.slice(0, 240),
      confidence: 0.78,
    });
  };

  // Handle backticked or capitalized patterns across sentences
  const normalized = text.replace(/`([^`]+)`/g, '$1');
  for (const { re, predicate } of RELATION_PATTERNS) {
    re.lastIndex = 0;
    let m: RegExpExecArray | null;
    while ((m = re.exec(normalized)) !== null) {
      if (m[1] && m[2]) {
        push(m[1], predicate, m[2], m[0]);
      }
    }
  }

  // Handle explicit backtick service mentions like "Alice owns `apps/executor`"
  const explicitServiceRe = /\b([A-Z][A-Za-z0-9_-]{1,30})\s+(owns?|deploys?|uses?|maintains?|depends?\s+on)\s+`([A-Za-z0-9_./-]{2,60})`/g;
  let sm: RegExpExecArray | null;
  while ((sm = explicitServiceRe.exec(text)) !== null) {
    if (sm[1] && sm[2] && sm[3]) {
      const verb = sm[2].toLowerCase();
      const pred = verb.startsWith('own') || verb.startsWith('maintain')
        ? 'owns'
        : verb.startsWith('deploy')
          ? 'deploys'
          : verb.startsWith('depend')
            ? 'depends_on'
            : 'uses';
      push(sm[1], pred, sm[3], sm[0]);
    }
  }

  return out.slice(0, 15);
}

/**
 * Resolves or upserts a canonical entity inside a workspace transaction,
 * respecting alias matching and entity merge redirects.
 */
export async function upsertCanonicalEntityInTx(
  client: PoolClient,
  input: {
    workspaceId: string;
    vaultId: string;
    name: string;
    entityType?: MemoryEntityType;
    aliases?: string[];
  },
): Promise<{ id: string; canonicalName: string; normalizedName: string }> {
  const cleanName = input.name.replace(/^[`"']|[`"']$/g, '').trim().slice(0, 120);
  const norm = normalizeEntityName(cleanName);
  if (!norm) {
    throw new Error('EMPTY_ENTITY_NAME');
  }

  // 1. Check exact normalized match OR alias match in the same vault
  const existing = await client.query<{
    id: string;
    canonical_name: string;
    normalized_name: string;
    merged_into_id: string | null;
  }>(
    `SELECT id, canonical_name, normalized_name, merged_into_id
     FROM memory_entities
     WHERE workspace_id = $1
       AND vault_id = $2
       AND archived_at IS NULL
       AND (normalized_name = $3 OR aliases ? $3)
     ORDER BY (normalized_name = $3) DESC, mention_count DESC
     LIMIT 1`,
    [input.workspaceId, input.vaultId, norm],
  );

  if (existing.rows[0]) {
    let target = existing.rows[0];
    // Follow merge redirect if this entity was merged into another canonical entity
    if (target.merged_into_id) {
      const redirect = await client.query<{
        id: string;
        canonical_name: string;
        normalized_name: string;
      }>(
        `SELECT id, canonical_name, normalized_name
         FROM memory_entities
         WHERE workspace_id = $1 AND id = $2 AND archived_at IS NULL`,
        [input.workspaceId, target.merged_into_id],
      );
      if (redirect.rows[0]) {
        target = { ...redirect.rows[0], merged_into_id: null };
      }
    }
    await client.query(
      `UPDATE memory_entities
       SET mention_count = mention_count + 1, updated_at = now()
       WHERE workspace_id = $1 AND id = $2`,
      [input.workspaceId, target.id],
    );
    return {
      id: target.id,
      canonicalName: target.canonical_name,
      normalizedName: target.normalized_name,
    };
  }

  const normalizedAliases = Array.from(
    new Set((input.aliases ?? []).map(normalizeEntityName).filter((a) => a && a !== norm)),
  );
  const entityType = input.entityType ?? inferEntityType(cleanName);

  const inserted = await client.query<{
    id: string;
    canonical_name: string;
    normalized_name: string;
  }>(
    `INSERT INTO memory_entities (
       workspace_id, vault_id, canonical_name, normalized_name, entity_type, aliases, mention_count
     ) VALUES ($1, $2, $3, $4, $5, $6::jsonb, 1)
     ON CONFLICT (workspace_id, vault_id, normalized_name) DO UPDATE
     SET mention_count = memory_entities.mention_count + 1,
         archived_at = NULL,
         updated_at = now()
     RETURNING id, canonical_name, normalized_name`,
    [
      input.workspaceId,
      input.vaultId,
      cleanName,
      norm,
      entityType,
      JSON.stringify(normalizedAliases),
    ],
  );
  const row = inserted.rows[0]!;
  return {
    id: row.id,
    canonicalName: row.canonical_name,
    normalizedName: row.normalized_name,
  };
}

/**
 * Syncs entities, mentions, and directed relations for a memory inside an active workspace tx.
 */
export async function syncMemoryGraphInTx(
  client: PoolClient,
  input: {
    workspaceId: string;
    vaultId: string;
    memoryId: string;
    title: string;
    content: string;
    entities?: string[];
    relations?: MemoryRelationInput[];
    trustStatus?: 'proposed' | 'confirmed' | 'rejected';
    validFrom?: string | null;
    provenance?: Record<string, unknown>;
  },
): Promise<{ entityCount: number; relationCount: number }> {
  const fullText = `${input.title}\n${input.content}`;
  const rawEntities =
    input.entities && input.entities.length > 0
      ? input.entities
      : extractEntities(fullText).map((e) => e.text);

  const entityMap = new Map<string, { id: string; canonicalName: string }>();
  for (const name of rawEntities.slice(0, 20)) {
    const norm = normalizeEntityName(name);
    if (!norm || norm.length < 2) continue;
    try {
      const ent = await upsertCanonicalEntityInTx(client, {
        workspaceId: input.workspaceId,
        vaultId: input.vaultId,
        name,
        entityType: inferEntityType(name, fullText),
      });
      entityMap.set(norm, ent);
      await client.query(
        `INSERT INTO memory_entity_mentions (workspace_id, vault_id, memory_id, entity_id, role)
         VALUES ($1, $2, $3, $4, 'mentioned')
         ON CONFLICT (workspace_id, memory_id, entity_id) DO NOTHING`,
        [input.workspaceId, input.vaultId, input.memoryId, ent.id],
      );
    } catch {
      // Skip malformed entity tokens safely
    }
  }

  const allRelations: MemoryRelationInput[] = [
    ...(input.relations ?? []),
    ...extractRelationsLocally(fullText),
  ];

  const dedupRel = new Set<string>();
  let relationCount = 0;
  const relTrust = input.trustStatus ?? 'confirmed';

  for (const rel of allRelations.slice(0, 20)) {
    const normS = normalizeEntityName(rel.subject);
    const normO = normalizeEntityName(rel.object);
    const predicate = normalizeRelationPredicate(rel.predicate);
    if (!normS || !normO || normS === normO) continue;
    const key = `${normS}|${predicate}|${normO}`;
    if (dedupRel.has(key)) continue;
    dedupRel.add(key);

    const srcEnt =
      entityMap.get(normS) ??
      (await upsertCanonicalEntityInTx(client, {
        workspaceId: input.workspaceId,
        vaultId: input.vaultId,
        name: rel.subject,
        entityType: rel.subjectType ?? inferEntityType(rel.subject, fullText),
      }));
    entityMap.set(normS, srcEnt);

    const dstEnt =
      entityMap.get(normO) ??
      (await upsertCanonicalEntityInTx(client, {
        workspaceId: input.workspaceId,
        vaultId: input.vaultId,
        name: rel.object,
        entityType: rel.objectType ?? inferEntityType(rel.object, fullText),
      }));
    entityMap.set(normO, dstEnt);

    // Ensure subject/object mention roles are recorded
    await client.query(
      `INSERT INTO memory_entity_mentions (workspace_id, vault_id, memory_id, entity_id, role)
       VALUES ($1, $2, $3, $4, 'subject')
       ON CONFLICT (workspace_id, memory_id, entity_id) DO UPDATE SET role = 'subject'`,
      [input.workspaceId, input.vaultId, input.memoryId, srcEnt.id],
    );
    await client.query(
      `INSERT INTO memory_entity_mentions (workspace_id, vault_id, memory_id, entity_id, role)
       VALUES ($1, $2, $3, $4, 'object')
       ON CONFLICT (workspace_id, memory_id, entity_id) DO UPDATE SET role = 'object'`,
      [input.workspaceId, input.vaultId, input.memoryId, dstEnt.id],
    );

    // Avoid duplicating identical currently-active edges in the same vault
    const existingEdge = await client.query<{ id: string }>(
      `SELECT id FROM memory_relations
       WHERE workspace_id = $1
         AND vault_id = $2
         AND source_entity_id = $3
         AND target_entity_id = $4
         AND relation_type = $5
         AND valid_until IS NULL
         AND quarantined_at IS NULL
       LIMIT 1`,
      [input.workspaceId, input.vaultId, srcEnt.id, dstEnt.id, predicate],
    );
    if (existingEdge.rows[0]) {
      relationCount += 1;
      continue;
    }

    await client.query(
      `INSERT INTO memory_relations (
         workspace_id, vault_id, source_entity_id, target_entity_id, relation_type,
         fact_summary, confidence, trust_status, valid_from, source_memory_id, provenance
       ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,COALESCE($9::timestamptz, now()),$10,$11::jsonb)`,
      [
        input.workspaceId,
        input.vaultId,
        srcEnt.id,
        dstEnt.id,
        predicate,
        (rel.factSummary ?? `${srcEnt.canonicalName} ${predicate.replace(/_/g, ' ')} ${dstEnt.canonicalName}`).slice(0, 500),
        rel.confidence ?? 0.82,
        relTrust,
        input.validFrom ?? null,
        input.memoryId,
        JSON.stringify(input.provenance ?? {}),
      ],
    );
    relationCount += 1;
  }

  return { entityCount: entityMap.size, relationCount };
}

export class PostgresCteGraphBackend implements MemoryGraphBackend {
  public readonly kind = 'postgres_cte' as const;

  async expandFromEntitiesInTx(
    client: PoolClient,
    input: {
      workspaceId: string;
      entityNames: string[];
      allowedVaultIds?: string[];
      vaultId?: string;
      maxHops?: number;
      asOf?: string | null;
      limit?: number;
    },
  ): Promise<ExpandedGraphMemoryHit[]> {
    const norms = Array.from(
      new Set(input.entityNames.map(normalizeEntityName).filter((n) => n.length >= 2)),
    ).slice(0, 12);
    if (norms.length === 0) return [];
    if (input.allowedVaultIds !== undefined && input.allowedVaultIds.length === 0) return [];

    const maxHops = Math.min(Math.max(input.maxHops ?? 2, 1), 3);
    const limit = Math.min(Math.max(input.limit ?? 40, 1), 100);

    // Bounded undirected recursive traversal over bi-temporal confirmed edges,
    // enforcing workspace_id and allowedVaultIds on EVERY hop (zero cross-vault bridging).
    const res = await client.query<{
      entity_id: string;
      canonical_name: string;
      depth: number;
      steps: GraphHopStep[];
      memory_id: string;
    }>(
      `WITH RECURSIVE seed_entities AS (
         SELECT id, canonical_name, vault_id
         FROM memory_entities
         WHERE workspace_id = $1
           AND archived_at IS NULL
           AND merged_into_id IS NULL
           AND ($2::uuid IS NULL OR vault_id = $2)
           AND ($3::uuid[] IS NULL OR vault_id = ANY($3::uuid[]))
           AND (
             normalized_name = ANY($4::text[])
             OR EXISTS (
               SELECT 1 FROM jsonb_array_elements_text(aliases) AS a
               WHERE a = ANY($4::text[])
             )
           )
       ),
       walk AS (
         SELECT
           s.id AS entity_id,
           s.canonical_name,
           s.vault_id,
           0 AS depth,
           ARRAY[s.id] AS visited,
           '[]'::jsonb AS steps
         FROM seed_entities s

         UNION ALL

         SELECT
           next_e.id AS entity_id,
           next_e.canonical_name,
           next_e.vault_id,
           w.depth + 1 AS depth,
           w.visited || next_e.id,
           w.steps || jsonb_build_array(
             jsonb_build_object(
               'from', w.canonical_name,
               'relation', r.relation_type,
               'to', next_e.canonical_name
             )
           )
         FROM walk w
         JOIN memory_relations r
           ON r.workspace_id = $1
          AND r.trust_status = 'confirmed'
          AND r.quarantined_at IS NULL
          AND ($2::uuid IS NULL OR r.vault_id = $2)
          AND ($3::uuid[] IS NULL OR r.vault_id = ANY($3::uuid[]))
          AND (
            ($6::timestamptz IS NULL AND r.valid_until IS NULL)
            OR (
              $6::timestamptz IS NOT NULL
              AND r.valid_from <= $6::timestamptz
              AND (r.valid_until IS NULL OR r.valid_until > $6::timestamptz)
            )
          )
          AND (r.source_entity_id = w.entity_id OR r.target_entity_id = w.entity_id)
         JOIN memory_entities next_e
           ON next_e.workspace_id = $1
          AND next_e.id = CASE
                WHEN r.source_entity_id = w.entity_id THEN r.target_entity_id
                ELSE r.source_entity_id
              END
          AND next_e.archived_at IS NULL
          AND next_e.merged_into_id IS NULL
          AND ($2::uuid IS NULL OR next_e.vault_id = $2)
          AND ($3::uuid[] IS NULL OR next_e.vault_id = ANY($3::uuid[]))
         WHERE w.depth < $5
           AND NOT (next_e.id = ANY(w.visited))
       ),
       linked_memories AS (
         SELECT
           w.entity_id,
           w.canonical_name,
           w.depth,
           w.steps,
           mem_link.memory_id
         FROM walk w
         JOIN (
           SELECT memory_id, entity_id, vault_id
           FROM memory_entity_mentions
           WHERE workspace_id = $1
           UNION
           SELECT source_memory_id AS memory_id, source_entity_id AS entity_id, vault_id
           FROM memory_relations
           WHERE workspace_id = $1 AND source_memory_id IS NOT NULL AND trust_status = 'confirmed' AND quarantined_at IS NULL
           UNION
           SELECT source_memory_id AS memory_id, target_entity_id AS entity_id, vault_id
           FROM memory_relations
           WHERE workspace_id = $1 AND source_memory_id IS NOT NULL AND trust_status = 'confirmed' AND quarantined_at IS NULL
         ) mem_link
           ON mem_link.entity_id = w.entity_id
          AND ($2::uuid IS NULL OR mem_link.vault_id = $2)
          AND ($3::uuid[] IS NULL OR mem_link.vault_id = ANY($3::uuid[]))
       )
       SELECT DISTINCT ON (memory_id)
         entity_id,
         canonical_name,
         depth,
         steps,
         memory_id
       FROM linked_memories
       ORDER BY memory_id, depth ASC
       LIMIT $7`,
      [
        input.workspaceId,
        input.vaultId ?? null,
        input.allowedVaultIds ?? null,
        norms,
        maxHops,
        input.asOf ?? null,
        limit,
      ],
    );

    const byMemory = new Map<string, ExpandedGraphMemoryHit>();
    for (const row of res.rows) {
      const hopScore = row.depth === 0 ? 1.0 : row.depth === 1 ? 0.72 : row.depth === 2 ? 0.48 : 0.3;
      const steps = Array.isArray(row.steps) ? row.steps : [];
      const existing = byMemory.get(row.memory_id);
      if (!existing || row.depth < existing.minHops) {
        byMemory.set(row.memory_id, {
          memoryId: row.memory_id,
          minHops: row.depth,
          graphScore: hopScore,
          matchedEntities: [row.canonical_name],
          graphPath: steps,
        });
      }
    }

    return Array.from(byMemory.values()).sort((a, b) => b.graphScore - a.graphScore);
  }

  async findDependentMemoriesInTx(
    client: PoolClient,
    input: {
      workspaceId: string;
      vaultId: string;
      supersededMemoryId: string;
      maxHops?: number;
    },
  ): Promise<CascadeDependentMemory[]> {
    const maxHops = Math.min(Math.max(input.maxHops ?? 2, 1), 2);
    const res = await client.query<{
      memory_id: string;
      vault_id: string;
      title: string;
      trigger_relation_id: string;
      via_entity: string;
      relation_type: string;
    }>(
      `WITH RECURSIVE seed AS (
         SELECT DISTINCT entity_id
         FROM memory_entity_mentions
         WHERE workspace_id = $1 AND vault_id = $2 AND memory_id = $3
       ),
       dep_walk AS (
         SELECT
           r.id AS trigger_relation_id,
           CASE WHEN r.source_entity_id = s.entity_id THEN r.target_entity_id ELSE r.source_entity_id END AS entity_id,
           r.relation_type,
           1 AS depth,
           ARRAY[s.entity_id, CASE WHEN r.source_entity_id = s.entity_id THEN r.target_entity_id ELSE r.source_entity_id END] AS visited
         FROM seed s
         JOIN memory_relations r
           ON r.workspace_id = $1
          AND r.vault_id = $2
          AND r.trust_status = 'confirmed'
          AND r.quarantined_at IS NULL
          AND r.valid_until IS NULL
          AND r.relation_type IN ('depends_on', 'deployed_on', 'uses', 'deploys', 'part_of', 'configured_for')
          AND (r.source_entity_id = s.entity_id OR r.target_entity_id = s.entity_id)

         UNION ALL

         SELECT
           dw.trigger_relation_id,
           CASE WHEN r.source_entity_id = dw.entity_id THEN r.target_entity_id ELSE r.source_entity_id END AS entity_id,
           r.relation_type,
           dw.depth + 1 AS depth,
           dw.visited || CASE WHEN r.source_entity_id = dw.entity_id THEN r.target_entity_id ELSE r.source_entity_id END
         FROM dep_walk dw
         JOIN memory_relations r
           ON r.workspace_id = $1
          AND r.vault_id = $2
          AND r.trust_status = 'confirmed'
          AND r.quarantined_at IS NULL
          AND r.valid_until IS NULL
          AND r.relation_type IN ('depends_on', 'deployed_on', 'uses', 'deploys', 'part_of', 'configured_for')
          AND (r.source_entity_id = dw.entity_id OR r.target_entity_id = dw.entity_id)
         WHERE dw.depth < $4
           AND NOT (
             (CASE WHEN r.source_entity_id = dw.entity_id THEN r.target_entity_id ELSE r.source_entity_id END) = ANY(dw.visited)
           )
       )
       SELECT DISTINCT ON (m.id)
         m.id AS memory_id,
         m.vault_id,
         m.title,
         dw.trigger_relation_id,
         e.canonical_name AS via_entity,
         dw.relation_type
       FROM dep_walk dw
       JOIN memory_entities e ON e.workspace_id = $1 AND e.id = dw.entity_id
       JOIN memory_entity_mentions mem ON mem.workspace_id = $1 AND mem.vault_id = $2 AND mem.entity_id = dw.entity_id
       JOIN memories m
         ON m.workspace_id = $1
        AND m.id = mem.memory_id
        AND m.id <> $3
        AND m.deleted_at IS NULL
        AND m.quarantined_at IS NULL
        AND m.trust_status = 'confirmed'
        AND m.valid_until IS NULL
        AND m.memory_type IN ('semantic', 'core')
       ORDER BY m.id, dw.depth ASC
       LIMIT 15`,
      [input.workspaceId, input.vaultId, input.supersededMemoryId, maxHops],
    );

    return res.rows.map((r) => ({
      memoryId: r.memory_id,
      vaultId: r.vault_id,
      title: r.title,
      triggerRelationId: r.trigger_relation_id,
      viaEntity: r.via_entity,
      relationType: r.relation_type,
    }));
  }
}

export const defaultMemoryGraphBackend: MemoryGraphBackend = new PostgresCteGraphBackend();

/**
 * Queries neighbors, shortest path, subgraph, or full vault graph overview with strict RLS & vault scoping.
 */
export async function queryMemoryGraph(
  pool: Pool,
  input: {
    workspaceId: string;
    action: 'neighbors' | 'path' | 'subgraph' | 'overview';
    entity?: string;
    targetEntity?: string;
    relationType?: string;
    vaultId?: string;
    allowedVaultIds?: string[];
    maxHops?: number;
    includeHistorical?: boolean;
    limit?: number;
    userId?: string | null;
  },
): Promise<{
  entities: GraphEntityRecord[];
  relations: GraphRelationRecord[];
  path?: GraphHopStep[] | null;
}> {
  if (
    input.allowedVaultIds !== undefined &&
    (input.allowedVaultIds.length === 0 ||
      (input.vaultId && !input.allowedVaultIds.includes(input.vaultId)))
  ) {
    return { entities: [], relations: [], path: null };
  }

  return withWorkspaceTransaction(
    pool,
    input.workspaceId,
    async (client) => {
      const includeHist = Boolean(input.includeHistorical);
      const limit = Math.min(Math.max(input.limit ?? 40, 1), 100);

      if (input.action === 'overview' || !input.entity?.trim()) {
        const entRes = await client.query<{
          id: string;
          vault_id: string;
          canonical_name: string;
          normalized_name: string;
          entity_type: MemoryEntityType;
          aliases: string[];
          summary: string;
          mention_count: number;
          archived_at: Date | null;
          merged_into_id: string | null;
          updated_at: Date;
        }>(
          `SELECT id, vault_id, canonical_name, normalized_name, entity_type, aliases, summary,
                  mention_count, archived_at, merged_into_id, updated_at
           FROM memory_entities
           WHERE workspace_id = $1
             AND archived_at IS NULL
             AND merged_into_id IS NULL
             AND ($2::uuid IS NULL OR vault_id = $2)
             AND ($3::uuid[] IS NULL OR vault_id = ANY($3::uuid[]))
           ORDER BY mention_count DESC, updated_at DESC
           LIMIT $4`,
          [input.workspaceId, input.vaultId ?? null, input.allowedVaultIds ?? null, limit],
        );

        const entityIds = entRes.rows.map((e) => e.id);
        const relRes =
          entityIds.length > 0
            ? await client.query<{
                id: string;
                vault_id: string;
                source_entity_id: string;
                source_name: string;
                target_entity_id: string;
                target_name: string;
                relation_type: string;
                fact_summary: string;
                confidence: number;
                trust_status: string;
                valid_from: Date;
                valid_until: Date | null;
                source_memory_id: string | null;
              }>(
                `SELECT r.id, r.vault_id, r.source_entity_id, es.canonical_name AS source_name,
                        r.target_entity_id, et.canonical_name AS target_name,
                        r.relation_type, r.fact_summary, r.confidence, r.trust_status,
                        r.valid_from, r.valid_until, r.source_memory_id
                 FROM memory_relations r
                 JOIN memory_entities es ON es.workspace_id = $1 AND es.id = r.source_entity_id
                 JOIN memory_entities et ON et.workspace_id = $1 AND et.id = r.target_entity_id
                 WHERE r.workspace_id = $1
                   AND r.trust_status = 'confirmed'
                   AND r.quarantined_at IS NULL
                   AND ($2::boolean OR r.valid_until IS NULL)
                   AND ($3::text IS NULL OR r.relation_type = $3)
                   AND ($4::uuid IS NULL OR r.vault_id = $4)
                   AND ($5::uuid[] IS NULL OR r.vault_id = ANY($5::uuid[]))
                   AND (r.source_entity_id = ANY($6::uuid[]) OR r.target_entity_id = ANY($6::uuid[]))
                 ORDER BY r.confidence DESC, r.updated_at DESC
                 LIMIT 80`,
                [
                  input.workspaceId,
                  includeHist,
                  input.relationType ? normalizeRelationPredicate(input.relationType) : null,
                  input.vaultId ?? null,
                  input.allowedVaultIds ?? null,
                  entityIds,
                ],
              )
            : { rows: [] };

        return {
          entities: entRes.rows.map(mapEntityRow),
          relations: relRes.rows.map(mapRelationRow),
        };
      }

      const normStart = normalizeEntityName(input.entity);
      const startRes = await client.query<{ id: string; canonical_name: string }>(
        `SELECT id, canonical_name
         FROM memory_entities
         WHERE workspace_id = $1
           AND archived_at IS NULL
           AND merged_into_id IS NULL
           AND ($2::uuid IS NULL OR vault_id = $2)
           AND ($3::uuid[] IS NULL OR vault_id = ANY($3::uuid[]))
           AND (normalized_name = $4 OR aliases ? $4 OR normalized_name LIKE $5)
         ORDER BY (normalized_name = $4) DESC, mention_count DESC
         LIMIT 1`,
        [
          input.workspaceId,
          input.vaultId ?? null,
          input.allowedVaultIds ?? null,
          normStart,
          `%${normStart}%`,
        ],
      );
      const start = startRes.rows[0];
      if (!start) {
        return { entities: [], relations: [], path: null };
      }

      if (input.action === 'path' && input.targetEntity?.trim()) {
        const normEnd = normalizeEntityName(input.targetEntity);
        const endRes = await client.query<{ id: string; canonical_name: string }>(
          `SELECT id, canonical_name
           FROM memory_entities
           WHERE workspace_id = $1
             AND archived_at IS NULL
             AND merged_into_id IS NULL
             AND ($2::uuid IS NULL OR vault_id = $2)
             AND ($3::uuid[] IS NULL OR vault_id = ANY($3::uuid[]))
             AND (normalized_name = $4 OR aliases ? $4 OR normalized_name LIKE $5)
           ORDER BY (normalized_name = $4) DESC, mention_count DESC
           LIMIT 1`,
          [
            input.workspaceId,
            input.vaultId ?? null,
            input.allowedVaultIds ?? null,
            normEnd,
            `%${normEnd}%`,
          ],
        );
        const end = endRes.rows[0];
        if (!end) return { entities: [], relations: [], path: null };

        const maxHops = Math.min(Math.max(input.maxHops ?? 3, 1), 3);
        const pathRes = await client.query<{ steps: GraphHopStep[]; visited: string[] }>(
          `WITH RECURSIVE p AS (
             SELECT $2::uuid AS cur_id, $3::text AS cur_name, 0 AS depth, ARRAY[$2::uuid] AS visited, '[]'::jsonb AS steps
             UNION ALL
             SELECT
               next_e.id,
               next_e.canonical_name,
               p.depth + 1,
               p.visited || next_e.id,
               p.steps || jsonb_build_array(
                 jsonb_build_object('from', p.cur_name, 'relation', r.relation_type, 'to', next_e.canonical_name)
               )
             FROM p
             JOIN memory_relations r
               ON r.workspace_id = $1
              AND r.trust_status = 'confirmed'
              AND r.quarantined_at IS NULL
              AND ($6::boolean OR r.valid_until IS NULL)
              AND ($7::uuid IS NULL OR r.vault_id = $7)
              AND ($8::uuid[] IS NULL OR r.vault_id = ANY($8::uuid[]))
              AND (r.source_entity_id = p.cur_id OR r.target_entity_id = p.cur_id)
             JOIN memory_entities next_e
               ON next_e.workspace_id = $1
              AND next_e.id = CASE WHEN r.source_entity_id = p.cur_id THEN r.target_entity_id ELSE r.source_entity_id END
              AND next_e.archived_at IS NULL
              AND next_e.merged_into_id IS NULL
              AND ($7::uuid IS NULL OR next_e.vault_id = $7)
              AND ($8::uuid[] IS NULL OR next_e.vault_id = ANY($8::uuid[]))
             WHERE p.depth < $5
               AND NOT (next_e.id = ANY(p.visited))
           )
           SELECT steps, visited
           FROM p
           WHERE cur_id = $4
           ORDER BY depth ASC
           LIMIT 1`,
          [
            input.workspaceId,
            start.id,
            start.canonical_name,
            end.id,
            maxHops,
            includeHist,
            input.vaultId ?? null,
            input.allowedVaultIds ?? null,
          ],
        );

        const found = pathRes.rows[0];
        if (!found) return { entities: [], relations: [], path: null };

        const ents = await client.query<{
          id: string;
          vault_id: string;
          canonical_name: string;
          normalized_name: string;
          entity_type: MemoryEntityType;
          aliases: string[];
          summary: string;
          mention_count: number;
          archived_at: Date | null;
          merged_into_id: string | null;
          updated_at: Date;
        }>(
          `SELECT id, vault_id, canonical_name, normalized_name, entity_type, aliases, summary,
                  mention_count, archived_at, merged_into_id, updated_at
           FROM memory_entities
           WHERE workspace_id = $1 AND id = ANY($2::uuid[])`,
          [input.workspaceId, found.visited],
        );
        return {
          entities: ents.rows.map(mapEntityRow),
          relations: [],
          path: Array.isArray(found.steps) ? found.steps : [],
        };
      }

      // neighbors (1-hop) or subgraph (up to 2-3 hops, capped at 25 nodes / 40 edges)
      const maxHops = input.action === 'neighbors' ? 1 : Math.min(Math.max(input.maxHops ?? 2, 1), 3);
      const subRes = await client.query<{ entity_id: string }>(
        `WITH RECURSIVE sg AS (
           SELECT $2::uuid AS entity_id, 0 AS depth, ARRAY[$2::uuid] AS visited
           UNION ALL
           SELECT
             next_e.id,
             sg.depth + 1,
             sg.visited || next_e.id
           FROM sg
           JOIN memory_relations r
             ON r.workspace_id = $1
            AND r.trust_status = 'confirmed'
            AND r.quarantined_at IS NULL
            AND ($4::boolean OR r.valid_until IS NULL)
            AND ($5::text IS NULL OR r.relation_type = $5)
            AND ($6::uuid IS NULL OR r.vault_id = $6)
            AND ($7::uuid[] IS NULL OR r.vault_id = ANY($7::uuid[]))
            AND (r.source_entity_id = sg.entity_id OR r.target_entity_id = sg.entity_id)
           JOIN memory_entities next_e
             ON next_e.workspace_id = $1
            AND next_e.id = CASE WHEN r.source_entity_id = sg.entity_id THEN r.target_entity_id ELSE r.source_entity_id END
            AND next_e.archived_at IS NULL
            AND next_e.merged_into_id IS NULL
            AND ($6::uuid IS NULL OR next_e.vault_id = $6)
            AND ($7::uuid[] IS NULL OR next_e.vault_id = ANY($7::uuid[]))
           WHERE sg.depth < $3
             AND NOT (next_e.id = ANY(sg.visited))
         )
         SELECT DISTINCT entity_id FROM sg LIMIT 25`,
        [
          input.workspaceId,
          start.id,
          maxHops,
          includeHist,
          input.relationType ? normalizeRelationPredicate(input.relationType) : null,
          input.vaultId ?? null,
          input.allowedVaultIds ?? null,
        ],
      );

      const nodeIds = subRes.rows.map((r) => r.entity_id);
      if (nodeIds.length === 0) return { entities: [], relations: [] };

      const [ents, rels] = await Promise.all([
        client.query<{
          id: string;
          vault_id: string;
          canonical_name: string;
          normalized_name: string;
          entity_type: MemoryEntityType;
          aliases: string[];
          summary: string;
          mention_count: number;
          archived_at: Date | null;
          merged_into_id: string | null;
          updated_at: Date;
        }>(
          `SELECT id, vault_id, canonical_name, normalized_name, entity_type, aliases, summary,
                  mention_count, archived_at, merged_into_id, updated_at
           FROM memory_entities
           WHERE workspace_id = $1 AND id = ANY($2::uuid[])`,
          [input.workspaceId, nodeIds],
        ),
        client.query<{
          id: string;
          vault_id: string;
          source_entity_id: string;
          source_name: string;
          target_entity_id: string;
          target_name: string;
          relation_type: string;
          fact_summary: string;
          confidence: number;
          trust_status: string;
          valid_from: Date;
          valid_until: Date | null;
          source_memory_id: string | null;
        }>(
          `SELECT r.id, r.vault_id, r.source_entity_id, es.canonical_name AS source_name,
                  r.target_entity_id, et.canonical_name AS target_name,
                  r.relation_type, r.fact_summary, r.confidence, r.trust_status,
                  r.valid_from, r.valid_until, r.source_memory_id
           FROM memory_relations r
           JOIN memory_entities es ON es.workspace_id = $1 AND es.id = r.source_entity_id
           JOIN memory_entities et ON et.workspace_id = $1 AND et.id = r.target_entity_id
           WHERE r.workspace_id = $1
             AND r.trust_status = 'confirmed'
             AND r.quarantined_at IS NULL
             AND ($2::boolean OR r.valid_until IS NULL)
             AND ($3::text IS NULL OR r.relation_type = $3)
             AND ($4::uuid IS NULL OR r.vault_id = $4)
             AND ($5::uuid[] IS NULL OR r.vault_id = ANY($5::uuid[]))
             AND r.source_entity_id = ANY($6::uuid[])
             AND r.target_entity_id = ANY($6::uuid[])
           ORDER BY r.confidence DESC, r.updated_at DESC
           LIMIT 40`,
          [
            input.workspaceId,
            includeHist,
            input.relationType ? normalizeRelationPredicate(input.relationType) : null,
            input.vaultId ?? null,
            input.allowedVaultIds ?? null,
            nodeIds,
          ],
        ),
      ]);

      return {
        entities: ents.rows.map(mapEntityRow),
        relations: rels.rows.map(mapRelationRow),
      };
    },
    { role: 'glassgate_app', userId: input.userId },
  );
}

/**
 * Merges a duplicate entity into a canonical target entity within the same vault,
 * moving all aliases, mentions, and relations cleanly without breaking provenance.
 */
export async function mergeMemoryEntities(
  pool: Pool,
  input: {
    workspaceId: string;
    sourceEntityId: string;
    targetEntityId: string;
    userId?: string | null;
  },
): Promise<{ merged: boolean; targetEntityId?: string }> {
  if (input.sourceEntityId === input.targetEntityId) {
    return { merged: false };
  }
  return withWorkspaceTransaction(
    pool,
    input.workspaceId,
    async (client) => {
      const res = await client.query<{
        id: string;
        vault_id: string;
        normalized_name: string;
        aliases: string[];
        mention_count: number;
      }>(
        `SELECT id, vault_id, normalized_name, aliases, mention_count
         FROM memory_entities
         WHERE workspace_id = $1 AND id = ANY($2::uuid[])`,
        [input.workspaceId, [input.sourceEntityId, input.targetEntityId]],
      );
      const src = res.rows.find((r) => r.id === input.sourceEntityId);
      const dst = res.rows.find((r) => r.id === input.targetEntityId);
      if (!src || !dst || src.vault_id !== dst.vault_id) {
        return { merged: false };
      }

      const mergedAliases = Array.from(
        new Set([
          ...(Array.isArray(dst.aliases) ? dst.aliases : []),
          ...(Array.isArray(src.aliases) ? src.aliases : []),
          src.normalized_name,
        ]),
      ).filter((a) => a !== dst.normalized_name);

      await client.query(
        `UPDATE memory_entities
         SET aliases = $3::jsonb,
             mention_count = mention_count + $4,
             updated_at = now()
         WHERE workspace_id = $1 AND id = $2`,
        [input.workspaceId, dst.id, JSON.stringify(mergedAliases), src.mention_count],
      );

      // Re-point mentions avoiding PK conflicts
      await client.query(
        `INSERT INTO memory_entity_mentions (workspace_id, vault_id, memory_id, entity_id, role)
         SELECT workspace_id, vault_id, memory_id, $3, role
         FROM memory_entity_mentions
         WHERE workspace_id = $1 AND entity_id = $2
         ON CONFLICT (workspace_id, memory_id, entity_id) DO NOTHING`,
        [input.workspaceId, src.id, dst.id],
      );
      await client.query(
        'DELETE FROM memory_entity_mentions WHERE workspace_id = $1 AND entity_id = $2',
        [input.workspaceId, src.id],
      );

      // Re-point relations (excluding self-loops)
      await client.query(
        `UPDATE memory_relations
         SET source_entity_id = $3, updated_at = now()
         WHERE workspace_id = $1 AND source_entity_id = $2 AND target_entity_id <> $3`,
        [input.workspaceId, src.id, dst.id],
      );
      await client.query(
        `UPDATE memory_relations
         SET target_entity_id = $3, updated_at = now()
         WHERE workspace_id = $1 AND target_entity_id = $2 AND source_entity_id <> $3`,
        [input.workspaceId, src.id, dst.id],
      );

      await client.query(
        `UPDATE memory_entities
         SET merged_into_id = $3, archived_at = now(), updated_at = now()
         WHERE workspace_id = $1 AND id = $2`,
        [input.workspaceId, src.id, dst.id],
      );

      return { merged: true, targetEntityId: dst.id };
    },
    { role: 'glassgate_app', userId: input.userId },
  );
}

export async function archiveMemoryEntity(
  pool: Pool,
  workspaceId: string,
  entityId: string,
  userId?: string | null,
): Promise<boolean> {
  return withWorkspaceTransaction(
    pool,
    workspaceId,
    async (client) => {
      const res = await client.query(
        `UPDATE memory_entities
         SET archived_at = now(), updated_at = now()
         WHERE workspace_id = $1 AND id = $2 AND archived_at IS NULL`,
        [workspaceId, entityId],
      );
      return (res.rowCount ?? 0) > 0;
    },
    { role: 'glassgate_app', userId },
  );
}

function mapEntityRow(r: {
  id: string;
  vault_id: string;
  canonical_name: string;
  normalized_name: string;
  entity_type: MemoryEntityType;
  aliases: string[];
  summary: string;
  mention_count: number;
  archived_at: Date | null;
  merged_into_id: string | null;
  updated_at: Date;
}): GraphEntityRecord {
  return {
    id: r.id,
    vaultId: r.vault_id,
    canonicalName: r.canonical_name,
    normalizedName: r.normalized_name,
    entityType: r.entity_type,
    aliases: Array.isArray(r.aliases) ? r.aliases.map(String) : [],
    summary: r.summary,
    mentionCount: r.mention_count,
    archivedAt: r.archived_at ? r.archived_at.toISOString() : null,
    mergedIntoId: r.merged_into_id,
    updatedAt: r.updated_at.toISOString(),
  };
}

function mapRelationRow(r: {
  id: string;
  vault_id: string;
  source_entity_id: string;
  source_name: string;
  target_entity_id: string;
  target_name: string;
  relation_type: string;
  fact_summary: string;
  confidence: number;
  trust_status: string;
  valid_from: Date;
  valid_until: Date | null;
  source_memory_id: string | null;
}): GraphRelationRecord {
  return {
    id: r.id,
    vaultId: r.vault_id,
    sourceEntityId: r.source_entity_id,
    sourceName: r.source_name,
    targetEntityId: r.target_entity_id,
    targetName: r.target_name,
    relationType: r.relation_type,
    factSummary: r.fact_summary,
    confidence: r.confidence,
    trustStatus: r.trust_status,
    validFrom: r.valid_from.toISOString(),
    validUntil: r.valid_until ? r.valid_until.toISOString() : null,
    sourceMemoryId: r.source_memory_id,
  };
}
