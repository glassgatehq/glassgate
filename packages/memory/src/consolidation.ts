/**
 * Sleep-time Consolidation, Type I & II Contradiction Resolution, Living Briefings,
 * Utility Feedback, and 1-Click Agent Poisoning Quarantine for Memory Vaults v2.
 *
 * Works 100% locally without an LLM API key; every mutation respects FORCE RLS
 * and never silently overwrites human-confirmed Core/Semantic facts or SKILL.md files.
 */

import type { Pool, PoolClient } from 'pg';
import type {
  MemoryConflictKind,
  MemoryConflictResolution,
  MemoryFeedbackSignal,
} from '@glassgate/contracts';
import { withWorkspaceTransaction } from '@glassgate/database';
import { formatPgVectorLiteral, generateOptionalEmbeddingsBatch } from './embeddings.js';
import { defaultMemoryGraphBackend, syncMemoryGraphInTx } from './graph-store.js';
import { computeMemorySimilarity, estimateTokens } from './scoring.js';

export interface MemoryConflictRecord {
  id: string;
  vaultId: string;
  conflictKind: MemoryConflictKind;
  existingMemoryId: string;
  existingTitle: string;
  existingContent: string;
  existingUpdatedAt: string;
  candidateMemoryId: string | null;
  candidateTitle: string | null;
  candidateContent: string | null;
  candidateUpdatedAt: string | null;
  triggerRelationId: string | null;
  similarityScore: number;
  explanation: string;
  suggestedAction: 'supersede' | 'merge' | 'coexist' | 'archive' | 'promote_skill';
  suggestedPayload: Record<string, unknown>;
  status: string;
  resolvedBy: string | null;
  resolvedAt: string | null;
  createdAt: string;
}

export interface MemoryBriefingRecord {
  id: string;
  vaultId: string;
  briefingKind: 'vault_briefing' | 'entity_dossier' | 'memory_bank_compiled';
  subjectKey: string;
  title: string;
  contentMarkdown: string;
  citedMemoryIds: string[];
  tokenCount: number;
  trustStatus: string;
  revision: number;
  compiledAt: string;
  updatedAt: string;
}

const POSITIVE_POLARITY_RE = /\b(always|must|enable|enabled|use|prefer|allow|required|keep|sync|synchronously)\b/i;
const NEGATIVE_POLARITY_RE = /\b(never|must not|disable|disabled|avoid|forbidden|stop|dropped|removed|no longer|instead of|async|asynchronously)\b/i;
const TRANSITION_RE = /\b(switched|migrated|moved from|replaced|changed from|raised to|updated to|now uses?|from now on)\b/i;

function extractNumericTokens(text: string): string[] {
  return Array.from(new Set((text.match(/\$?\b\d+(?:[.,]\d+)?%?\b/g) ?? []).map((n) => n.trim())));
}

/**
 * Heuristic Type-I contradiction detector: spots opposing polarity, divergent numbers/limits
 * (e.g. "$500" vs "$800", "500" vs "5000"), or explicit state-transition phrasing across
 * topically overlapping memories.
 */
export function detectHeuristicContradiction(
  existingText: string,
  candidateText: string,
  vectorSimilarity?: number | null,
): { isConflict: boolean; score: number; reason: string } {
  const lexicalSim = computeMemorySimilarity(existingText, candidateText);
  const effectiveSim =
    typeof vectorSimilarity === 'number' && vectorSimilarity > 0
      ? Math.max(lexicalSim, vectorSimilarity)
      : lexicalSim;

  if (effectiveSim < 0.42) {
    return { isConflict: false, score: effectiveSim, reason: '' };
  }

  // Exact or near-exact duplicate without divergence is a duplicate, not a contradiction
  if (lexicalSim >= 0.88) {
    return { isConflict: false, score: effectiveSim, reason: '' };
  }

  const numsA = extractNumericTokens(existingText);
  const numsB = extractNumericTokens(candidateText);
  if (numsA.length > 0 && numsB.length > 0) {
    const overlap = numsA.some((n) => numsB.includes(n));
    if (!overlap) {
      return {
        isConflict: true,
        score: Number(effectiveSim.toFixed(3)),
        reason: `Conflicting numeric value detected (${numsA.slice(0, 2).join(', ')} vs ${numsB.slice(0, 2).join(', ')}).`,
      };
    }
  }

  const posA = POSITIVE_POLARITY_RE.test(existingText);
  const negA = NEGATIVE_POLARITY_RE.test(existingText);
  const posB = POSITIVE_POLARITY_RE.test(candidateText);
  const negB = NEGATIVE_POLARITY_RE.test(candidateText);
  if ((posA && !negA && negB) || (negA && !posA && posB && !negB)) {
    return {
      isConflict: true,
      score: Number(effectiveSim.toFixed(3)),
      reason: 'Opposing directive or polarity detected on overlapping topic.',
    };
  }

  if (TRANSITION_RE.test(candidateText) && effectiveSim >= 0.48) {
    return {
      isConflict: true,
      score: Number(effectiveSim.toFixed(3)),
      reason: 'Candidate describes a state change or migration affecting an existing active fact.',
    };
  }

  return { isConflict: false, score: effectiveSim, reason: '' };
}

/**
 * Propagates Type-II implicit invalidation (STALE benchmark pattern):
 * when `supersededMemoryId` is superseded, walks 1-2 hops along dependency graph edges
 * and opens `stale_cascade` review conflicts for structurally dependent active memories.
 */
export async function enqueueCascadeConflictsInTx(
  client: PoolClient,
  input: {
    workspaceId: string;
    vaultId: string;
    supersededMemoryId: string;
    replacementMemoryId?: string | null;
    replacementTitle?: string | null;
  },
): Promise<number> {
  const dependents = await defaultMemoryGraphBackend.findDependentMemoriesInTx(client, {
    workspaceId: input.workspaceId,
    vaultId: input.vaultId,
    supersededMemoryId: input.supersededMemoryId,
    maxHops: 2,
  });

  let created = 0;
  for (const dep of dependents) {
    if (dep.memoryId === input.replacementMemoryId) continue;

    // Skip if an identical open conflict already exists
    const dup = await client.query(
      `SELECT 1 FROM memory_conflicts
       WHERE workspace_id = $1
         AND existing_memory_id = $2
         AND conflict_kind = 'stale_cascade'
         AND status = 'open'
       LIMIT 1`,
      [input.workspaceId, dep.memoryId],
    );
    if ((dup.rowCount ?? 0) > 0) continue;

    const explanation =
      `Dependent fact linked via "${dep.viaEntity}" (${dep.relationType.replace(/_/g, ' ')}) ` +
      `may be implicitly invalidated after supersession` +
      (input.replacementTitle ? ` by "${input.replacementTitle.slice(0, 80)}".` : '.');

    await client.query(
      `INSERT INTO memory_conflicts (
         workspace_id, vault_id, conflict_kind, existing_memory_id, candidate_memory_id,
         trigger_relation_id, similarity_score, explanation, suggested_action, suggested_payload
       ) VALUES ($1,$2,'stale_cascade',$3,$4,$5,0.75,$6,'archive',$7::jsonb)`,
      [
        input.workspaceId,
        input.vaultId,
        dep.memoryId,
        input.replacementMemoryId ?? null,
        dep.triggerRelationId,
        explanation,
        JSON.stringify({
          supersededMemoryId: input.supersededMemoryId,
          viaEntity: dep.viaEntity,
          relationType: dep.relationType,
        }),
      ],
    );
    created += 1;
  }

  return created;
}

export async function listMemoryConflicts(
  pool: Pool,
  input: {
    workspaceId: string;
    vaultId?: string;
    status?: 'open' | 'all';
    limit?: number;
    userId?: string | null;
  },
): Promise<MemoryConflictRecord[]> {
  const limit = Math.min(Math.max(input.limit ?? 50, 1), 100);
  return withWorkspaceTransaction(
    pool,
    input.workspaceId,
    async (client) => {
      const res = await client.query<{
        id: string;
        vault_id: string;
        conflict_kind: MemoryConflictKind;
        existing_memory_id: string;
        existing_title: string;
        existing_content: string;
        existing_updated_at: Date;
        candidate_memory_id: string | null;
        candidate_title: string | null;
        candidate_content: string | null;
        candidate_updated_at: Date | null;
        trigger_relation_id: string | null;
        similarity_score: number;
        explanation: string;
        suggested_action: 'supersede' | 'merge' | 'coexist' | 'archive' | 'promote_skill';
        suggested_payload: Record<string, unknown>;
        status: string;
        resolved_by: string | null;
        resolved_at: Date | null;
        created_at: Date;
      }>(
        `SELECT c.id, c.vault_id, c.conflict_kind,
                c.existing_memory_id, em.title AS existing_title, em.content AS existing_content, em.updated_at AS existing_updated_at,
                c.candidate_memory_id, cm.title AS candidate_title, cm.content AS candidate_content, cm.updated_at AS candidate_updated_at,
                c.trigger_relation_id, c.similarity_score, c.explanation, c.suggested_action, c.suggested_payload,
                c.status, c.resolved_by, c.resolved_at, c.created_at
         FROM memory_conflicts c
         JOIN memories em ON em.workspace_id = c.workspace_id AND em.id = c.existing_memory_id
         LEFT JOIN memories cm ON cm.workspace_id = c.workspace_id AND cm.id = c.candidate_memory_id
         WHERE c.workspace_id = $1
           AND ($2::uuid IS NULL OR c.vault_id = $2)
           AND ($3::boolean OR c.status = 'open')
         ORDER BY c.created_at DESC
         LIMIT $4`,
        [input.workspaceId, input.vaultId ?? null, input.status === 'all', limit],
      );

      return res.rows.map((r) => ({
        id: r.id,
        vaultId: r.vault_id,
        conflictKind: r.conflict_kind,
        existingMemoryId: r.existing_memory_id,
        existingTitle: r.existing_title,
        existingContent: r.existing_content,
        existingUpdatedAt: r.existing_updated_at.toISOString(),
        candidateMemoryId: r.candidate_memory_id,
        candidateTitle: r.candidate_title,
        candidateContent: r.candidate_content,
        candidateUpdatedAt: r.candidate_updated_at ? r.candidate_updated_at.toISOString() : null,
        triggerRelationId: r.trigger_relation_id,
        similarityScore: r.similarity_score,
        explanation: r.explanation,
        suggestedAction: r.suggested_action,
        suggestedPayload: r.suggested_payload ?? {},
        status: r.status,
        resolvedBy: r.resolved_by,
        resolvedAt: r.resolved_at ? r.resolved_at.toISOString() : null,
        createdAt: r.created_at.toISOString(),
      }));
    },
    { role: 'glassgate_app', userId: input.userId },
  );
}

export async function resolveMemoryConflict(
  pool: Pool,
  input: {
    workspaceId: string;
    conflictId: string;
    resolution: MemoryConflictResolution;
    actorId: string;
    mergedTitle?: string;
    mergedContent?: string;
    userId?: string | null;
  },
): Promise<{ resolved: boolean; cascadedCount: number }> {
  return withWorkspaceTransaction(
    pool,
    input.workspaceId,
    async (client) => {
      const cRes = await client.query<{
        id: string;
        vault_id: string;
        conflict_kind: MemoryConflictKind;
        existing_memory_id: string;
        candidate_memory_id: string | null;
        status: string;
      }>(
        `SELECT id, vault_id, conflict_kind, existing_memory_id, candidate_memory_id, status
         FROM memory_conflicts
         WHERE id = $1 AND workspace_id = $2
         FOR UPDATE`,
        [input.conflictId, input.workspaceId],
      );
      const conflict = cRes.rows[0];
      if (!conflict || conflict.status !== 'open') {
        return { resolved: false, cascadedCount: 0 };
      }

      let cascadedCount = 0;
      let nextStatus = 'dismissed';

      if (input.resolution === 'supersede') {
        nextStatus = 'resolved_supersede';
        let replacementTitle: string | null = null;
        if (conflict.candidate_memory_id) {
          const candRes = await client.query<{ title: string }>(
            `UPDATE memories
             SET trust_status = 'confirmed',
                 supersedes_id = COALESCE(supersedes_id, $3),
                 updated_at = now()
             WHERE id = $1 AND workspace_id = $2 AND deleted_at IS NULL
             RETURNING title`,
            [conflict.candidate_memory_id, input.workspaceId, conflict.existing_memory_id],
          );
          replacementTitle = candRes.rows[0]?.title ?? null;
        }
        await client.query(
          `UPDATE memories
           SET valid_until = COALESCE(valid_until, now()),
               superseded_by_id = COALESCE($3, superseded_by_id),
               updated_at = now()
           WHERE id = $1 AND workspace_id = $2`,
          [conflict.existing_memory_id, input.workspaceId, conflict.candidate_memory_id],
        );
        // Close graph edges sourced exclusively from the superseded memory
        await client.query(
          `UPDATE memory_relations
           SET valid_until = COALESCE(valid_until, now()), updated_at = now()
           WHERE workspace_id = $1 AND source_memory_id = $2 AND valid_until IS NULL`,
          [input.workspaceId, conflict.existing_memory_id],
        );
        cascadedCount = await enqueueCascadeConflictsInTx(client, {
          workspaceId: input.workspaceId,
          vaultId: conflict.vault_id,
          supersededMemoryId: conflict.existing_memory_id,
          replacementMemoryId: conflict.candidate_memory_id,
          replacementTitle,
        });
      } else if (input.resolution === 'merge') {
        nextStatus = 'resolved_merge';
        const curRes = await client.query<{ title: string; content: string; revision: number }>(
          'SELECT title, content, revision FROM memories WHERE id = $1 AND workspace_id = $2',
          [conflict.existing_memory_id, input.workspaceId],
        );
        const cur = curRes.rows[0];
        if (cur) {
          const nextRev = cur.revision + 1;
          const nextTitle = input.mergedTitle?.trim() || cur.title;
          const nextContent = input.mergedContent?.trim() || cur.content;
          await client.query(
            `UPDATE memories
             SET title = $3, content = $4, revision = $5, updated_at = now()
             WHERE id = $1 AND workspace_id = $2`,
            [conflict.existing_memory_id, input.workspaceId, nextTitle, nextContent, nextRev],
          );
          await client.query(
            `INSERT INTO memory_versions (workspace_id, memory_id, revision, title, content, changed_by)
             VALUES ($1,$2,$3,$4,$5,$6)`,
            [input.workspaceId, conflict.existing_memory_id, nextRev, nextTitle, nextContent, input.actorId],
          );
        }
        if (conflict.candidate_memory_id) {
          await client.query(
            `UPDATE memories
             SET deleted_at = now(), updated_at = now()
             WHERE id = $1 AND workspace_id = $2`,
            [conflict.candidate_memory_id, input.workspaceId],
          );
        }
      } else if (input.resolution === 'coexist') {
        nextStatus = 'resolved_coexist';
        if (conflict.candidate_memory_id) {
          await client.query(
            `UPDATE memories
             SET trust_status = 'confirmed', updated_at = now()
             WHERE id = $1 AND workspace_id = $2 AND trust_status = 'proposed' AND deleted_at IS NULL`,
            [conflict.candidate_memory_id, input.workspaceId],
          );
        }
      } else {
        // dismiss
        nextStatus = 'dismissed';
        if (conflict.conflict_kind === 'contradiction' && conflict.candidate_memory_id) {
          await client.query(
            `UPDATE memories
             SET trust_status = 'rejected', updated_at = now()
             WHERE id = $1 AND workspace_id = $2 AND trust_status = 'proposed'`,
            [conflict.candidate_memory_id, input.workspaceId],
          );
        }
      }

      await client.query(
        `UPDATE memory_conflicts
         SET status = $3, resolved_by = $4, resolved_at = now()
         WHERE id = $1 AND workspace_id = $2`,
        [conflict.id, input.workspaceId, nextStatus, input.actorId],
      );

      return { resolved: true, cascadedCount };
    },
    { role: 'glassgate_app', userId: input.userId },
  );
}

/**
 * Records closed-loop relevance feedback from agents or humans (`memory_feedback`)
 * to tune recall utility and surface stale/wrong memories for review.
 */
export async function recordMemoryFeedback(
  pool: Pool,
  input: {
    workspaceId: string;
    memoryId: string;
    signal: MemoryFeedbackSignal;
    note?: string;
    actorId: string;
    allowedVaultIds?: string[];
    userId?: string | null;
  },
): Promise<{ updated: boolean; helpfulCount: number; unhelpfulCount: number; conflictId?: string }> {
  return withWorkspaceTransaction(
    pool,
    input.workspaceId,
    async (client) => {
      const target = await client.query<{
        id: string;
        vault_id: string | null;
        title: string;
        helpful_count: number;
        unhelpful_count: number;
      }>(
        `SELECT id, vault_id, title, helpful_count, unhelpful_count
         FROM memories
         WHERE id = $1 AND workspace_id = $2 AND deleted_at IS NULL
           AND ($3::uuid[] IS NULL OR vault_id = ANY($3::uuid[]))`,
        [input.memoryId, input.workspaceId, input.allowedVaultIds ?? null],
      );
      const row = target.rows[0];
      if (!row) {
        return { updated: false, helpfulCount: 0, unhelpfulCount: 0 };
      }

      const incHelpful = input.signal === 'helpful' ? 1 : 0;
      const incUnhelpful = input.signal === 'helpful' ? 0 : 1;
      const confDelta = input.signal === 'helpful' ? 0.03 : input.signal === 'unhelpful' ? -0.05 : -0.15;

      const upd = await client.query<{ helpful_count: number; unhelpful_count: number }>(
        `UPDATE memories
         SET helpful_count = helpful_count + $3,
             unhelpful_count = unhelpful_count + $4,
             confidence = GREATEST(0.1, LEAST(1.0, confidence + $5)),
             updated_at = now()
         WHERE id = $1 AND workspace_id = $2
         RETURNING helpful_count, unhelpful_count`,
        [row.id, input.workspaceId, incHelpful, incUnhelpful, confDelta],
      );

      let conflictId: string | undefined;
      if ((input.signal === 'outdated' || input.signal === 'wrong') && row.vault_id) {
        const cIns = await client.query<{ id: string }>(
          `INSERT INTO memory_conflicts (
             workspace_id, vault_id, conflict_kind, existing_memory_id,
             similarity_score, explanation, suggested_action, suggested_payload
           ) VALUES ($1,$2,'low_utility_prune',$3,1.0,$4,'archive',$5::jsonb)
           RETURNING id`,
          [
            input.workspaceId,
            row.vault_id,
            row.id,
            `Flagged as ${input.signal}${input.note ? `: ${input.note.slice(0, 240)}` : '.'}`,
            JSON.stringify({ signal: input.signal, actorId: input.actorId }),
          ],
        );
        conflictId = cIns.rows[0]?.id;
      }

      return {
        updated: true,
        helpfulCount: upd.rows[0]?.helpful_count ?? row.helpful_count + incHelpful,
        unhelpfulCount: upd.rows[0]?.unhelpful_count ?? row.unhelpful_count + incUnhelpful,
        conflictId,
      };
    },
    { role: 'glassgate_app', userId: input.userId },
  );
}

/**
 * One-click Poisoning Containment: bulk-quarantines every memory and knowledge-graph edge
 * authored by a specific agentId or sessionId so compromised writes disappear immediately
 * from all agent recall without destroying audit evidence.
 */
export async function quarantineMemoriesByProvenance(
  pool: Pool,
  input: {
    workspaceId: string;
    agentId?: string;
    sessionId?: string;
    sinceIso?: string;
    reason: string;
    userId?: string | null;
  },
): Promise<{ quarantinedMemories: number; quarantinedRelations: number }> {
  if (!input.agentId?.trim() && !input.sessionId?.trim()) {
    throw new Error('QUARANTINE_FILTER_REQUIRED');
  }
  return withWorkspaceTransaction(
    pool,
    input.workspaceId,
    async (client) => {
      const memRes = await client.query<{ id: string }>(
        `UPDATE memories
         SET quarantined_at = now(),
             quarantine_reason = $4,
             updated_at = now()
         WHERE workspace_id = $1
           AND deleted_at IS NULL
           AND quarantined_at IS NULL
           AND ($2::text IS NULL OR provenance->>'agentId' = $2 OR source_ref = ('agent:' || $2))
           AND ($3::text IS NULL OR provenance->>'sessionId' = $3 OR session_key = $3)
           AND ($5::timestamptz IS NULL OR created_at >= $5::timestamptz)
         RETURNING id`,
        [
          input.workspaceId,
          input.agentId?.trim() ?? null,
          input.sessionId?.trim() ?? null,
          input.reason.slice(0, 300),
          input.sinceIso ?? null,
        ],
      );
      const memIds = memRes.rows.map((r) => r.id);

      const relRes = await client.query(
        `UPDATE memory_relations
         SET quarantined_at = now(), updated_at = now()
         WHERE workspace_id = $1
           AND quarantined_at IS NULL
           AND (
             (cardinality($2::uuid[]) > 0 AND source_memory_id = ANY($2::uuid[]))
             OR ($3::text IS NOT NULL AND provenance->>'agentId' = $3)
             OR ($4::text IS NOT NULL AND provenance->>'sessionId' = $4)
           )`,
        [
          input.workspaceId,
          memIds,
          input.agentId?.trim() ?? null,
          input.sessionId?.trim() ?? null,
        ],
      );

      return {
        quarantinedMemories: memIds.length,
        quarantinedRelations: relRes.rowCount ?? 0,
      };
    },
    { role: 'glassgate_app', userId: input.userId },
  );
}

/**
 * Compiles a concise, citation-backed Living Briefing for a Memory Vault
 * (zero-LLM deterministic baseline referencing `[mem:<id>]` for every bullet).
 */
export async function compileVaultBriefing(
  pool: Pool,
  input: {
    workspaceId: string;
    vaultId: string;
    role?: 'glassgate_app' | 'glassgate_worker';
    userId?: string | null;
  },
): Promise<MemoryBriefingRecord | null> {
  return withWorkspaceTransaction(
    pool,
    input.workspaceId,
    async (client) => {
      const vRes = await client.query<{ id: string; name: string; stateless: boolean }>(
        'SELECT id, name, stateless FROM memory_vaults WHERE id = $1 AND workspace_id = $2',
        [input.vaultId, input.workspaceId],
      );
      const vault = vRes.rows[0];
      if (!vault) return null;

      const memsRes = await client.query<{
        id: string;
        memory_type: string;
        category: string;
        title: string;
        content: string;
        pinned: boolean;
        recall_count: number;
        updated_at: Date;
      }>(
        `SELECT id, memory_type, category, title, content, pinned, recall_count, updated_at
         FROM memories
         WHERE workspace_id = $1
           AND vault_id = $2
           AND deleted_at IS NULL
           AND quarantined_at IS NULL
           AND trust_status = 'confirmed'
           AND valid_until IS NULL
           AND scope <> 'memory-bank'
           AND memory_type IN ('core', 'semantic', 'episodic')
           AND (expires_at IS NULL OR expires_at > now())
         ORDER BY (memory_type = 'core' OR pinned) DESC, recall_count DESC, updated_at DESC
         LIMIT 25`,
        [input.workspaceId, vault.id],
      );

      const coreItems = memsRes.rows.filter((m) => m.memory_type === 'core' || m.pinned).slice(0, 6);
      const semanticItems = memsRes.rows
        .filter((m) => m.memory_type === 'semantic' && !m.pinned)
        .slice(0, 8);
      const episodicItems = memsRes.rows.filter((m) => m.memory_type === 'episodic').slice(0, 4);

      const citedIds: string[] = [];
      const lines: string[] = [`# ${vault.name} — Living Vault Briefing`];

      const fmtBullet = (m: (typeof memsRes.rows)[number]) => {
        citedIds.push(m.id);
        const snippet = m.content.replace(/\s+/g, ' ').trim().slice(0, 140);
        return `- **${m.title}**: ${snippet}${m.content.length > 140 ? '…' : ''} [mem:${m.id.slice(0, 8)}]`;
      };

      if (coreItems.length > 0) {
        lines.push('', '## Core Directives & Profile');
        for (const m of coreItems) lines.push(fmtBullet(m));
      }
      if (semanticItems.length > 0) {
        lines.push('', '## Key Active Facts & Decisions');
        for (const m of semanticItems) lines.push(fmtBullet(m));
      }
      if (episodicItems.length > 0) {
        lines.push('', '## Recent Lessons & Episodes');
        for (const m of episodicItems) lines.push(fmtBullet(m));
      }
      if (citedIds.length === 0) {
        lines.push('', '_No confirmed memories in this vault yet._');
      }

      const contentMarkdown = lines.join('\n');
      const tokenCount = estimateTokens(contentMarkdown);

      const up = await client.query<{
        id: string;
        vault_id: string;
        briefing_kind: 'vault_briefing';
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
        `INSERT INTO memory_briefings (
           workspace_id, vault_id, briefing_kind, subject_key, title,
           content_markdown, cited_memory_ids, token_count, trust_status, revision, compiled_at, updated_at
         ) VALUES ($1,$2,'vault_briefing','default',$3,$4,$5::jsonb,$6,'confirmed',1,now(),now())
         ON CONFLICT (workspace_id, vault_id, briefing_kind, subject_key) DO UPDATE
         SET title = EXCLUDED.title,
             content_markdown = EXCLUDED.content_markdown,
             cited_memory_ids = EXCLUDED.cited_memory_ids,
             token_count = EXCLUDED.token_count,
             revision = memory_briefings.revision + 1,
             compiled_at = now(),
             updated_at = now()
         RETURNING id, vault_id, briefing_kind, subject_key, title, content_markdown,
                   cited_memory_ids, token_count, trust_status, revision, compiled_at, updated_at`,
        [
          input.workspaceId,
          vault.id,
          `${vault.name} Briefing`,
          contentMarkdown,
          JSON.stringify(citedIds),
          tokenCount,
        ],
      );
      const r = up.rows[0]!;
      return {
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
      };
    },
    { role: input.role ?? 'glassgate_app', userId: input.userId },
  );
}

export async function listVaultBriefings(
  pool: Pool,
  input: {
    workspaceId: string;
    vaultId?: string;
    allowedVaultIds?: string[];
    userId?: string | null;
  },
): Promise<MemoryBriefingRecord[]> {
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
           AND ($2::uuid IS NULL OR vault_id = $2)
           AND ($3::uuid[] IS NULL OR vault_id = ANY($3::uuid[]))
         ORDER BY updated_at DESC
         LIMIT 20`,
        [input.workspaceId, input.vaultId ?? null, input.allowedVaultIds ?? null],
      );
      return res.rows.map((r) => ({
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
      }));
    },
    { role: 'glassgate_app', userId: input.userId },
  );
}

// ─── Background Sleep-Time Worker Operations (glassgate_worker role) ─────────

export async function backfillMissingEmbeddingsBatch(
  pool: Pool,
  workspaceId: string,
  batchSize = 32,
): Promise<{ embeddedCount: number }> {
  const limit = Math.min(Math.max(batchSize, 1), 64);

  const pending = await withWorkspaceTransaction(
    pool,
    workspaceId,
    async (client) => {
      const colCheck = await client.query<{ has_hv: boolean }>(
        `SELECT EXISTS (
           SELECT 1 FROM information_schema.columns
           WHERE table_name = 'memory_embeddings' AND column_name = 'embedding_halfvec'
         ) AS has_hv`,
      );
      const hasHalfvec = Boolean(colCheck.rows[0]?.has_hv);

      const res = await client.query<{
        id: string;
        vault_id: string | null;
        title: string;
        content: string;
      }>(
        `SELECT m.id, m.vault_id, m.title, m.content
         FROM memories m
         LEFT JOIN memory_embeddings me ON me.memory_id = m.id AND me.workspace_id = m.workspace_id
         WHERE m.workspace_id = $1
           AND m.deleted_at IS NULL
           AND m.quarantined_at IS NULL
           AND m.trust_status = 'confirmed'
           AND (me.id IS NULL ${hasHalfvec ? 'OR me.embedding_halfvec IS NULL' : ''})
         ORDER BY m.updated_at DESC
         LIMIT $2`,
        [workspaceId, limit],
      );
      return { rows: res.rows, hasHalfvec };
    },
    { role: 'glassgate_worker' },
  );

  if (pending.rows.length === 0) return { embeddedCount: 0 };

  const texts = pending.rows.map((r) => `${r.title}\n${r.content}`);
  const batch = await generateOptionalEmbeddingsBatch(texts, { role: 'document', timeoutMs: 12_000 });
  if (!batch) return { embeddedCount: 0 };

  await withWorkspaceTransaction(
    pool,
    workspaceId,
    async (client) => {
      for (let i = 0; i < pending.rows.length; i++) {
        const row = pending.rows[i]!;
        const vec = batch.vectors[i];
        if (!vec) continue;
        if (pending.hasHalfvec) {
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
              row.vault_id,
              row.id,
              batch.model,
              vec.length,
              JSON.stringify(vec),
              formatPgVectorLiteral(vec),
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
            [workspaceId, row.vault_id, row.id, batch.model, vec.length, JSON.stringify(vec)],
          );
        }
      }
    },
    { role: 'glassgate_worker' },
  );

  return { embeddedCount: pending.rows.length };
}

export async function syncUnindexedMemoryGraphsBatch(
  pool: Pool,
  workspaceId: string,
  batchSize = 25,
): Promise<{ syncedMemories: number; relationsCreated: number }> {
  return withWorkspaceTransaction(
    pool,
    workspaceId,
    async (client) => {
      const res = await client.query<{
        id: string;
        vault_id: string | null;
        title: string;
        content: string;
        entities: string[] | null;
        valid_from: Date | null;
        provenance: Record<string, unknown> | null;
      }>(
        `SELECT m.id, m.vault_id, m.title, m.content, m.entities, m.valid_from, m.provenance
         FROM memories m
         JOIN memory_vaults v ON v.id = m.vault_id AND v.workspace_id = m.workspace_id
         WHERE m.workspace_id = $1
           AND v.stateless = false
           AND m.deleted_at IS NULL
           AND m.quarantined_at IS NULL
           AND m.trust_status = 'confirmed'
           AND m.valid_until IS NULL
           AND m.scope <> 'memory-bank'
           AND NOT EXISTS (
             SELECT 1 FROM memory_entity_mentions mem
             WHERE mem.workspace_id = m.workspace_id AND mem.memory_id = m.id
           )
         ORDER BY m.updated_at DESC
         LIMIT $2`,
        [workspaceId, Math.min(Math.max(batchSize, 1), 50)],
      );

      let relationsCreated = 0;
      for (const row of res.rows) {
        if (!row.vault_id) continue;
        const synced = await syncMemoryGraphInTx(client, {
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
        relationsCreated += synced.relationCount;
      }

      return { syncedMemories: res.rows.length, relationsCreated };
    },
    { role: 'glassgate_worker' },
  );
}

export async function scanWorkspaceContradictions(
  pool: Pool,
  workspaceId: string,
): Promise<{ conflictsOpened: number }> {
  return withWorkspaceTransaction(
    pool,
    workspaceId,
    async (client) => {
      const res = await client.query<{
        id: string;
        vault_id: string | null;
        title: string;
        content: string;
        created_at: Date;
      }>(
        `SELECT m.id, m.vault_id, m.title, m.content, m.created_at
         FROM memories m
         JOIN memory_vaults v ON v.id = m.vault_id AND v.workspace_id = m.workspace_id
         WHERE m.workspace_id = $1
           AND v.stateless = false
           AND m.deleted_at IS NULL
           AND m.quarantined_at IS NULL
           AND m.trust_status = 'confirmed'
           AND m.valid_until IS NULL
           AND m.memory_type IN ('semantic', 'core')
           AND m.scope <> 'memory-bank'
         ORDER BY m.created_at DESC
         LIMIT 80`,
        [workspaceId],
      );

      let conflictsOpened = 0;
      const rows = res.rows;
      for (let i = 0; i < rows.length; i++) {
        const newer = rows[i]!;
        if (!newer.vault_id) continue;
        for (let j = i + 1; j < rows.length; j++) {
          const older = rows[j]!;
          if (older.vault_id !== newer.vault_id) continue;
          const check = detectHeuristicContradiction(
            `${older.title}\n${older.content}`,
            `${newer.title}\n${newer.content}`,
          );
          if (!check.isConflict) continue;

          const exists = await client.query(
            `SELECT 1 FROM memory_conflicts
             WHERE workspace_id = $1
               AND existing_memory_id = $2
               AND candidate_memory_id = $3
               AND status = 'open'
             LIMIT 1`,
            [workspaceId, older.id, newer.id],
          );
          if ((exists.rowCount ?? 0) > 0) continue;

          await client.query(
            `INSERT INTO memory_conflicts (
               workspace_id, vault_id, conflict_kind, existing_memory_id, candidate_memory_id,
               similarity_score, explanation, suggested_action
             ) VALUES ($1,$2,'contradiction',$3,$4,$5,$6,'supersede')`,
            [workspaceId, newer.vault_id, older.id, newer.id, check.score, check.reason],
          );
          conflictsOpened += 1;
          if (conflictsOpened >= 10) return { conflictsOpened };
        }
      }

      return { conflictsOpened };
    },
    { role: 'glassgate_worker' },
  );
}

/**
 * Distills recurring confirmed episodic lessons (>=3 sharing an entity) into
 * human-reviewable `skill_promotion` drafts and flags frequently ignored/unhelpful
 * memories for `low_utility_prune`.
 */
export async function distillWorkspaceEpisodes(
  pool: Pool,
  workspaceId: string,
): Promise<{ skillPromotionsQueued: number; lowUtilityFlagged: number }> {
  return withWorkspaceTransaction(
    pool,
    workspaceId,
    async (client) => {
      let skillPromotionsQueued = 0;
      let lowUtilityFlagged = 0;

      // 1. Find entities recurring across >= 3 confirmed episodic lessons in non-stateless vaults
      const clusters = await client.query<{
        vault_id: string;
        entity_name: string;
        memory_ids: string[];
        titles: string[];
      }>(
        `SELECT m.vault_id, e.canonical_name AS entity_name,
                array_agg(m.id ORDER BY m.created_at DESC) AS memory_ids,
                array_agg(m.title ORDER BY m.created_at DESC) AS titles
         FROM memory_entity_mentions mem
         JOIN memory_entities e ON e.workspace_id = mem.workspace_id AND e.id = mem.entity_id
         JOIN memories m ON m.workspace_id = mem.workspace_id AND m.id = mem.memory_id
         JOIN memory_vaults v ON v.workspace_id = m.workspace_id AND v.id = m.vault_id
         WHERE m.workspace_id = $1
           AND v.stateless = false
           AND m.deleted_at IS NULL
           AND m.quarantined_at IS NULL
           AND m.trust_status = 'confirmed'
           AND m.valid_until IS NULL
           AND m.memory_type = 'episodic'
         GROUP BY m.vault_id, e.canonical_name
         HAVING count(DISTINCT m.id) >= 3
         LIMIT 5`,
        [workspaceId],
      );

      for (const cl of clusters.rows) {
        const anchorId = cl.memory_ids[0];
        if (!anchorId) continue;
        const dup = await client.query(
          `SELECT 1 FROM memory_conflicts
           WHERE workspace_id = $1
             AND existing_memory_id = $2
             AND conflict_kind = 'skill_promotion'
             AND status = 'open'
           LIMIT 1`,
          [workspaceId, anchorId],
        );
        if ((dup.rowCount ?? 0) > 0) continue;

        const slug = `${cl.entity_name.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 40) || 'workflow'}-playbook`;
        const draftMarkdown = [
          '---',
          `name: ${cl.entity_name} Playbook`,
          `description: Recurring lessons observed across ${cl.memory_ids.length} episodic sessions for ${cl.entity_name}.`,
          '---',
          '',
          `# ${cl.entity_name} Workflow`,
          '',
          ...cl.titles.slice(0, 6).map((t) => `- ${t}`),
          '',
        ].join('\n');

        await client.query(
          `INSERT INTO memory_conflicts (
             workspace_id, vault_id, conflict_kind, existing_memory_id,
             similarity_score, explanation, suggested_action, suggested_payload
           ) VALUES ($1,$2,'skill_promotion',$3,0.9,$4,'promote_skill',$5::jsonb)`,
          [
            workspaceId,
            cl.vault_id,
            anchorId,
            `${cl.memory_ids.length} recurring episodic notes mention "${cl.entity_name}". Consider promoting them into an inert SKILL.md playbook.`,
            JSON.stringify({
              suggestedSlug: slug,
              suggestedName: `${cl.entity_name} Playbook`,
              draftMarkdown,
              episodeIds: cl.memory_ids.slice(0, 10),
            }),
          ],
        );
        skillPromotionsQueued += 1;
      }

      // 2. Flag low-utility memories (recalled >= 5 times with unhelpful_count >= 3 and unhelpful > helpful)
      const lowUtil = await client.query<{ id: string; vault_id: string; unhelpful_count: number; helpful_count: number }>(
        `SELECT m.id, m.vault_id, m.unhelpful_count, m.helpful_count
         FROM memories m
         JOIN memory_vaults v ON v.workspace_id = m.workspace_id AND v.id = m.vault_id
         WHERE m.workspace_id = $1
           AND v.stateless = false
           AND m.deleted_at IS NULL
           AND m.quarantined_at IS NULL
           AND m.trust_status = 'confirmed'
           AND m.valid_until IS NULL
           AND m.memory_type <> 'core'
           AND m.unhelpful_count >= 3
           AND m.unhelpful_count > m.helpful_count
         LIMIT 5`,
        [workspaceId],
      );
      for (const row of lowUtil.rows) {
        const dup = await client.query(
          `SELECT 1 FROM memory_conflicts
           WHERE workspace_id = $1 AND existing_memory_id = $2 AND conflict_kind = 'low_utility_prune' AND status = 'open'
           LIMIT 1`,
          [workspaceId, row.id],
        );
        if ((dup.rowCount ?? 0) > 0) continue;
        await client.query(
          `INSERT INTO memory_conflicts (
             workspace_id, vault_id, conflict_kind, existing_memory_id,
             similarity_score, explanation, suggested_action
           ) VALUES ($1,$2,'low_utility_prune',$3,0.5,$4,'archive')`,
          [
            workspaceId,
            row.vault_id,
            row.id,
            `Marked unhelpful ${row.unhelpful_count} time(s) vs ${row.helpful_count} helpful — candidate to archive or rewrite.`,
          ],
        );
        lowUtilityFlagged += 1;
      }

      return { skillPromotionsQueued, lowUtilityFlagged };
    },
    { role: 'glassgate_worker' },
  );
}

export async function sweepExpiredWorkspaceMemories(
  pool: Pool,
  workspaceId: string,
): Promise<{ expiredMemories: number; expiredChunks: number }> {
  return withWorkspaceTransaction(
    pool,
    workspaceId,
    async (client) => {
      const mRes = await client.query(
        `UPDATE memories
         SET deleted_at = now(), updated_at = now()
         WHERE workspace_id = $1
           AND deleted_at IS NULL
           AND expires_at IS NOT NULL
           AND expires_at <= now()`,
        [workspaceId],
      );
      const cRes = await client.query(
        `UPDATE memory_source_chunks
         SET deleted_at = now()
         WHERE workspace_id = $1
           AND deleted_at IS NULL
           AND expires_at IS NOT NULL
           AND expires_at <= now()`,
        [workspaceId],
      );
      return {
        expiredMemories: mRes.rowCount ?? 0,
        expiredChunks: cRes.rowCount ?? 0,
      };
    },
    { role: 'glassgate_worker' },
  );
}
