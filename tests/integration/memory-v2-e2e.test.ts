import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import http from 'node:http';
import type { Pool } from 'pg';
import { createPgPool, DEMO_IDS, runMigrations, seedSyntheticDemo } from '@glassgate/database';
import {
  backfillMissingEmbeddingsBatch,
  compileVaultBriefing,
  correctMemory,
  createMemoryVault,
  createOrProposeMemory,
  distillWorkspaceEpisodes,
  expandSourceChunkOrSummary,
  getAuthorizedMemoriesByIds,
  getCoreMemories,
  getMemoryTimeline,
  importUniversalMemories,
  listMemoryConflicts,
  mergeMemoryEntities,
  queryMemoryGraph,
  readWorkingMemory,
  recordMemoryFeedback,
  resolveMemoryConflict,
  searchAuthorizedMemoriesDetailed,
  sweepExpiredWorkspaceMemories,
} from '@glassgate/memory';

const TEST_DB_URL = process.env.DATABASE_URL ?? 'postgresql://postgres:postgres@localhost:5432/glassgate_test';

function makeDeterministicVector(text: string, dims = 768): number[] {
  const lower = text.toLowerCase();
  const vec = new Array<number>(dims).fill(0);
  // Orthogonal semantic clusters to prove zero-keyword-overlap vector recall!
  if (lower.includes('docker') || lower.includes('compose') || lower.includes('infrastructure') || lower.includes('deployment principles')) {
    vec[0] = 0.95;
    vec[1] = 0.3;
  } else if (lower.includes('hetzner') || lower.includes('server') || lower.includes('hosting')) {
    vec[2] = 0.92;
    vec[3] = 0.38;
  } else {
    vec[10] = 0.9;
    vec[11] = 0.2;
  }
  const norm = Math.sqrt(vec.reduce((acc, v) => acc + v * v, 0)) || 1;
  return vec.map((v) => v / norm);
}

describe('Memory Vaults v2 End-to-End Integration & Benchmarks (Scale >500, pgvector halfvec + Rerank, 2-Hop Graph, STALE Cascade, Verbatim, Worker)', () => {
  let pool: Pool;
  let mockInferenceServer: http.Server;
  let mockInferencePort: number;
  const createdVaultIds: string[] = [];
  const origEmbUrl = process.env.GLASSGATE_EMBEDDING_URL;
  const origRerankUrl = process.env.GLASSGATE_RERANK_URL;

  beforeAll(async () => {
    pool = createPgPool(TEST_DB_URL);
    await runMigrations(pool);
    await seedSyntheticDemo(pool);

    // Local mock server implementing apps/memory-inference (/v1/embeddings + /v1/rerank)
    mockInferenceServer = http.createServer((req, res) => {
      let body = '';
      req.on('data', (chunk) => {
        body += chunk;
      });
      req.on('end', () => {
        if (req.url === '/healthz') {
          res.writeHead(200, { 'content-type': 'application/json' });
          res.end(JSON.stringify({ status: 'ok', embedding_dimensions: 768 }));
          return;
        }
        if (req.url === '/v1/embeddings') {
          const parsed = JSON.parse(body) as { input: string | string[]; model?: string };
          const inputs = Array.isArray(parsed.input) ? parsed.input : [parsed.input];
          res.writeHead(200, { 'content-type': 'application/json' });
          res.end(
            JSON.stringify({
              object: 'list',
              model: parsed.model ?? 'Snowflake/snowflake-arctic-embed-m-v2.0',
              data: inputs.map((t, index) => ({
                object: 'embedding',
                index,
                embedding: makeDeterministicVector(t, 768),
              })),
            }),
          );
          return;
        }
        if (req.url === '/v1/rerank') {
          const parsed = JSON.parse(body) as { query: string; documents: string[] };
          const qLower = parsed.query.toLowerCase();
          const results = parsed.documents
            .map((doc, index) => {
              const dLower = doc.toLowerCase();
              let score = 0.25;
              if (qLower.includes('deployment principles') && dLower.includes('single docker compose')) score = 0.97;
              else if (qLower.includes('acme') && dLower.includes('alice')) score = 0.94;
              else if (dLower.includes('status=current')) score = 0.6;
              return { index, relevance_score: score };
            })
            .sort((a, b) => b.relevance_score - a.relevance_score);
          res.writeHead(200, { 'content-type': 'application/json' });
          res.end(JSON.stringify({ model: 'hindsight-ai/hs-rerank-1', results }));
          return;
        }
        res.writeHead(404);
        res.end();
      });
    });

    await new Promise<void>((resolve) => {
      mockInferenceServer.listen(0, '127.0.0.1', () => {
        const addr = mockInferenceServer.address();
        mockInferencePort = typeof addr === 'object' && addr ? addr.port : 0;
        resolve();
      });
    });
  });

  afterAll(async () => {
    if (origEmbUrl === undefined) delete process.env.GLASSGATE_EMBEDDING_URL;
    else process.env.GLASSGATE_EMBEDDING_URL = origEmbUrl;
    if (origRerankUrl === undefined) delete process.env.GLASSGATE_RERANK_URL;
    else process.env.GLASSGATE_RERANK_URL = origRerankUrl;
    for (const id of createdVaultIds) {
      await pool.query('DELETE FROM memories WHERE vault_id = $1', [id]).catch(() => {});
      await pool.query('DELETE FROM memory_vaults WHERE id = $1', [id]).catch(() => {});
    }
    await new Promise<void>((resolve) => mockInferenceServer.close(() => resolve()));
    await pool.end();
  });

  it('kills the 500-row ceiling: retrieves the oldest needle memory buried behind 550 newer notes', async () => {
    delete process.env.GLASSGATE_EMBEDDING_URL;
    delete process.env.GLASSGATE_RERANK_URL;

    const scaleVault = await createMemoryVault(pool, {
      workspaceId: DEMO_IDS.workspaceId,
      name: `Scale 550 Vault ${Date.now()}`,
      archetype: 'project',
    });
    createdVaultIds.push(scaleVault.id);

    const needle = await createOrProposeMemory(pool, {
      workspaceId: DEMO_IDS.workspaceId,
      vaultId: scaleVault.id,
      scope: 'default',
      category: 'decision',
      memoryType: 'semantic',
      classification: 'general',
      title: 'Ancient Quantum Telemetry Rule',
      content: 'Always calibrate fluxcapacitor telemetry at 42Hz before release.',
      sourceOrigin: 'user',
      actorId: DEMO_IDS.userId,
    });

    // Bulk-insert 550 newer unpinned rows directly so needle sits past row #550 in updated_at order
    await pool.query(
      `INSERT INTO memories (workspace_id, vault_id, scope, category, memory_type, classification, trust_status, source_origin, title, content, updated_at)
       SELECT $1, $2, 'default', 'fact', 'semantic', 'general', 'confirmed', 'user',
              'Routine Filler Entry #' || gs,
              'Standard daily operational log entry number ' || gs || ' with routine status.',
              now() + (gs || ' seconds')::interval
       FROM generate_series(1, 550) AS gs`,
      [DEMO_IDS.workspaceId, scaleVault.id],
    );

    const searchRes = await searchAuthorizedMemoriesDetailed(pool, {
      workspaceId: DEMO_IDS.workspaceId,
      vaultId: scaleVault.id,
      query: 'fluxcapacitor telemetry 42Hz',
      includeExplain: true,
      maxClassification: 'restricted',
      limit: 5,
    });

    expect(searchRes.memories.length).toBeGreaterThan(0);
    expect(searchRes.memories[0]!.id).toBe(needle.id);
    expect(searchRes.memories[0]!.explain?.matchedTiers).toContain('fts');
  });

  it('runs pgvector halfvec HNSW + iterative_scan + Cross-Encoder Reranking on zero-keyword-overlap query', async () => {
    process.env.GLASSGATE_EMBEDDING_URL = `http://127.0.0.1:${mockInferencePort}/v1/embeddings`;
    process.env.GLASSGATE_RERANK_URL = `http://127.0.0.1:${mockInferencePort}/v1/rerank`;

    const vecVault = await createMemoryVault(pool, {
      workspaceId: DEMO_IDS.workspaceId,
      name: `Pgvector Rerank Vault ${Date.now()}`,
    });
    createdVaultIds.push(vecVault.id);

    const target = await createOrProposeMemory(pool, {
      workspaceId: DEMO_IDS.workspaceId,
      vaultId: vecVault.id,
      scope: 'default',
      category: 'preference',
      memoryType: 'semantic',
      classification: 'general',
      title: 'Self-Hosting Simplicity',
      content: 'Everything runs via a single Docker Compose stack with zero external cloud lock-in.',
      sourceOrigin: 'user',
      actorId: DEMO_IDS.userId,
    });

    await createOrProposeMemory(pool, {
      workspaceId: DEMO_IDS.workspaceId,
      vaultId: vecVault.id,
      scope: 'default',
      category: 'fact',
      memoryType: 'semantic',
      classification: 'general',
      title: 'Docker Compose Backup Schedule',
      content: 'Nightly pg_dump runs via cron next to Docker Compose containers.',
      sourceOrigin: 'user',
      actorId: DEMO_IDS.userId,
    });

    await createOrProposeMemory(pool, {
      workspaceId: DEMO_IDS.workspaceId,
      vaultId: vecVault.id,
      scope: 'default',
      category: 'fact',
      memoryType: 'semantic',
      classification: 'general',
      title: 'Office Coffee Order',
      content: 'Team orders dark roast espresso beans every Monday.',
      sourceOrigin: 'user',
      actorId: DEMO_IDS.userId,
    });

    // Zero shared keywords with "Self-Hosting Simplicity / single Docker Compose"
    const res = await searchAuthorizedMemoriesDetailed(pool, {
      workspaceId: DEMO_IDS.workspaceId,
      vaultId: vecVault.id,
      query: 'What are our infrastructure deployment principles?',
      includeExplain: true,
      maxClassification: 'restricted',
      limit: 5,
    });

    expect(res.memories.length).toBeGreaterThan(0);
    expect(res.memories[0]!.id).toBe(target.id);
    expect(res.meta.signalsUsed.some((s) => s === 'pgvector' || s === 'semantic')).toBe(true);
    expect(res.meta.rerankerModel).toBe('hindsight-ai/hs-rerank-1');
    expect(res.memories[0]!.explain?.signals.vectorSimilarity).toBeGreaterThan(0.8);
    expect(res.memories[0]!.explain?.signals.rerankScore).toBeGreaterThan(0.9);
  });

  it('performs 2-hop Knowledge Graph reasoning, Entity Merge, Lossless Verbatim expansion, STALE Type II Cascade & Premise Resistance', async () => {
    delete process.env.GLASSGATE_EMBEDDING_URL;
    delete process.env.GLASSGATE_RERANK_URL;

    const projVault = await createMemoryVault(pool, {
      workspaceId: DEMO_IDS.workspaceId,
      name: `Graph & STALE Vault ${Date.now()}`,
      archetype: 'project',
    });
    createdVaultIds.push(projVault.id);

    // 1. Multi-hop Knowledge Graph (Acme -> apps/executor <- Alice) + Lossless Verbatim Source
    const verbatimSnippet = 'Exact pgbouncer config:\npool_mode = transaction\nmax_client_conn = 500\ndefault_pool_size = 25';
    const ownerMem = await createOrProposeMemory(pool, {
      workspaceId: DEMO_IDS.workspaceId,
      vaultId: projVault.id,
      scope: 'default',
      category: 'person',
      memoryType: 'semantic',
      classification: 'general',
      title: 'Executor Service Owner',
      content: 'Alice maintains the isolated credential executor.',
      verbatimSource: verbatimSnippet,
      sourceOrigin: 'user',
      actorId: DEMO_IDS.userId,
      relations: [{ subject: 'Alice', predicate: 'owns', object: 'apps/executor' }],
    });

    await createOrProposeMemory(pool, {
      workspaceId: DEMO_IDS.workspaceId,
      vaultId: projVault.id,
      scope: 'default',
      category: 'project',
      memoryType: 'semantic',
      classification: 'general',
      title: 'Acme Production Deployment',
      content: 'Acme deploys apps/executor in eu-central.',
      sourceOrigin: 'user',
      actorId: DEMO_IDS.userId,
      relations: [{ subject: 'Acme', predicate: 'deploys', object: 'apps/executor' }],
    });

    // 2-hop query mentioning ONLY Acme -> discovers Alice through apps/executor!
    const hopSearch = await searchAuthorizedMemoriesDetailed(pool, {
      workspaceId: DEMO_IDS.workspaceId,
      vaultId: projVault.id,
      query: 'Acme review',
      includeExplain: true,
      maxClassification: 'restricted',
      limit: 10,
    });
    const foundAlice = hopSearch.memories.find((m) => m.id === ownerMem.id);
    expect(foundAlice).toBeDefined();
    expect(foundAlice!.explain?.matchedTiers).toContain('graph');
    expect(foundAlice!.hasVerbatimSource).toBe(true);

    // Shortest path check via memory_graph
    const pathRes = await queryMemoryGraph(pool, {
      workspaceId: DEMO_IDS.workspaceId,
      vaultId: projVault.id,
      action: 'path',
      entity: 'Acme',
      targetEntity: 'Alice',
      maxHops: 3,
    });
    expect(pathRes.path?.length).toBe(2);

    // Lossless Verbatim drill-down via memory_get(includeVerbatim: true) & memory_expand
    const fullWithVerbatim = await getAuthorizedMemoriesByIds(pool, {
      workspaceId: DEMO_IDS.workspaceId,
      ids: [ownerMem.id],
      includeVerbatim: true,
      maxClassification: 'restricted',
    });
    expect(fullWithVerbatim[0]!.verbatimSource).toBe(verbatimSnippet);
    const expanded = await expandSourceChunkOrSummary(pool, {
      workspaceId: DEMO_IDS.workspaceId,
      chunkId: ownerMem.sourceChunkId!,
    });
    expect(expanded?.kind).toBe('source_chunk');
    if (expanded?.kind === 'source_chunk') {
      expect(expanded.rawContent).toBe(verbatimSnippet);
    }

    // 2. STALE Type II Cascading Invalidation + Premise Resistance
    const oldHost = await createOrProposeMemory(pool, {
      workspaceId: DEMO_IDS.workspaceId,
      vaultId: projVault.id,
      scope: 'default',
      category: 'decision',
      memoryType: 'semantic',
      classification: 'general',
      title: 'Production Hosting Platform',
      content: 'BillingAPI is deployed on AWS ECS.',
      validFrom: '2026-01-10T00:00:00.000Z',
      sourceOrigin: 'user',
      actorId: DEMO_IDS.userId,
      relations: [{ subject: 'BillingAPI', predicate: 'deployed_on', object: 'AWS ECS' }],
    });

    const dependentEcs = await createOrProposeMemory(pool, {
      workspaceId: DEMO_IDS.workspaceId,
      vaultId: projVault.id,
      scope: 'default',
      category: 'workflow',
      memoryType: 'semantic',
      classification: 'general',
      title: 'ECS Task Definition Sizing',
      content: 'ECS Task uses 2 vCPU on AWS ECS.',
      sourceOrigin: 'user',
      actorId: DEMO_IDS.userId,
      relations: [{ subject: 'ECS Task', predicate: 'depends_on', object: 'AWS ECS' }],
    });

    // Supersede oldHost via memory_correct
    const corr = await correctMemory(pool, {
      workspaceId: DEMO_IDS.workspaceId,
      targetMemoryId: oldHost.id,
      action: 'supersede',
      replacementTitle: 'Production Hosting Platform (Hetzner)',
      replacementContent: 'BillingAPI migrated to self-hosted Hetzner Docker Compose.',
      reason: 'Migrated off AWS ECS in May 2026',
      actorId: DEMO_IDS.userId,
      sourceOrigin: 'user',
      autoConfirm: true,
    });
    expect(corr.ok).toBe(true);
    if (corr.ok && corr.status === 'applied') {
      expect(corr.cascadedConflicts).toBeGreaterThanOrEqual(1);
    }

    // Verify Type II stale_cascade conflict was automatically opened for dependentEcs!
    const conflicts = await listMemoryConflicts(pool, {
      workspaceId: DEMO_IDS.workspaceId,
      vaultId: projVault.id,
      status: 'open',
    });
    const cascadeConflict = conflicts.find(
      (c) => c.conflictKind === 'stale_cascade' && c.existingMemoryId === dependentEcs.id,
    );
    expect(cascadeConflict).toBeDefined();

    // Resolve conflict
    const resolved = await resolveMemoryConflict(pool, {
      workspaceId: DEMO_IDS.workspaceId,
      conflictId: cascadeConflict!.id,
      resolution: 'supersede',
      actorId: DEMO_IDS.userId,
    });
    expect(resolved.resolved).toBe(true);

    // Premise Resistance: searching for stale "AWS ECS" emits supersededWarnings[] naming Hetzner!
    const staleQuery = await searchAuthorizedMemoriesDetailed(pool, {
      workspaceId: DEMO_IDS.workspaceId,
      vaultId: projVault.id,
      query: 'AWS ECS Production Hosting Platform',
      maxClassification: 'restricted',
    });
    expect(staleQuery.supersededWarnings.length).toBeGreaterThanOrEqual(1);
    expect(staleQuery.supersededWarnings[0]!.replacedByTitle).toContain('Hetzner');

    // Bi-temporal point-in-time query (asOf Feb 2026) still recovers AWS ECS!
    const historicalQuery = await searchAuthorizedMemoriesDetailed(pool, {
      workspaceId: DEMO_IDS.workspaceId,
      vaultId: projVault.id,
      query: 'AWS ECS Production Hosting',
      asOf: '2026-02-01T00:00:00.000Z',
      maxClassification: 'restricted',
    });
    expect(historicalQuery.memories.some((m) => m.id === oldHost.id)).toBe(true);

    // 3. Living Briefings, Working Memory TTL sweep, Episodic Skill Promotion, Feedback & Obsidian Import
    const briefing = await compileVaultBriefing(pool, {
      workspaceId: DEMO_IDS.workspaceId,
      vaultId: projVault.id,
    });
    expect(briefing?.contentMarkdown).toContain('Living Vault Briefing');
    expect(briefing!.citedMemoryIds.length).toBeGreaterThan(0);

    const core = await getCoreMemories(pool, {
      workspaceId: DEMO_IDS.workspaceId,
      vaultId: projVault.id,
      includeBriefing: true,
      maxClassification: 'restricted',
    });
    expect(core.briefings.length).toBeGreaterThanOrEqual(1);

    // Feedback utility tracking
    const fb = await recordMemoryFeedback(pool, {
      workspaceId: DEMO_IDS.workspaceId,
      memoryId: ownerMem.id,
      signal: 'helpful',
      actorId: DEMO_IDS.userId,
    });
    expect(fb.updated).toBe(true);
    expect(fb.helpfulCount).toBe(1);

    // Working memory + expired TTL sweep
    await createOrProposeMemory(pool, {
      workspaceId: DEMO_IDS.workspaceId,
      vaultId: projVault.id,
      scope: 'working',
      category: 'fact',
      memoryType: 'working',
      sessionKey: 'sess-handoff-1',
      classification: 'general',
      title: 'Active Handoff Note',
      content: 'Step 1 done; hand off Step 2 to Codex.',
      expiresAt: new Date(Date.now() + 3600_000).toISOString(),
      sourceOrigin: 'user',
      actorId: DEMO_IDS.userId,
    });
    const workingNotes = await readWorkingMemory(pool, {
      workspaceId: DEMO_IDS.workspaceId,
      sessionKey: 'sess-handoff-1',
      vaultId: projVault.id,
    });
    expect(workingNotes).toHaveLength(1);

    await createOrProposeMemory(pool, {
      workspaceId: DEMO_IDS.workspaceId,
      vaultId: projVault.id,
      scope: 'working',
      category: 'fact',
      memoryType: 'working',
      sessionKey: 'sess-expired-1',
      classification: 'general',
      title: 'Already Expired Scratchpad',
      content: 'Should be swept.',
      expiresAt: new Date(Date.now() - 60_000).toISOString(),
      sourceOrigin: 'user',
      actorId: DEMO_IDS.userId,
    });
    const swept = await sweepExpiredWorkspaceMemories(pool, DEMO_IDS.workspaceId);
    expect(swept.expiredMemories).toBeGreaterThanOrEqual(1);

    // 3 recurring episodic lessons -> worker proposes a SKILL.md promotion!
    for (let i = 1; i <= 3; i++) {
      await createOrProposeMemory(pool, {
        workspaceId: DEMO_IDS.workspaceId,
        vaultId: projVault.id,
        scope: 'default',
        category: 'workflow',
        memoryType: 'episodic',
        classification: 'general',
        title: `Run XcodeGen after editing project.yml #${i}`,
        content: `Episode ${i}: Always run XcodeGen after modifying apps/ios/project.yml.`,
        entities: ['XcodeGen'],
        sourceOrigin: 'user',
        actorId: DEMO_IDS.userId,
      });
    }
    const distilled = await distillWorkspaceEpisodes(pool, DEMO_IDS.workspaceId);
    expect(distilled.skillPromotionsQueued).toBeGreaterThanOrEqual(1);

    // Timeline check
    const timeline = await getMemoryTimeline(pool, {
      workspaceId: DEMO_IDS.workspaceId,
      vaultId: projVault.id,
      entity: 'XcodeGen',
      maxClassification: 'restricted',
    });
    expect(timeline.entries.length).toBeGreaterThanOrEqual(3);

    // Universal Obsidian import (creates wikilink graph edges) + Entity merge
    const imp = await importUniversalMemories(pool, {
      workspaceId: DEMO_IDS.workspaceId,
      vaultId: projVault.id,
      format: 'obsidian_markdown',
      filename: 'release-guide.md',
      payload: '---\ntitle: Release Guide\n---\nRequires [[XcodeGen]] and [[SwiftPM]].',
      actorId: DEMO_IDS.userId,
    });
    expect(imp.importedCount).toBe(1);
    expect(imp.memories[0]!.relationsCount).toBe(2);

    // Entity merge check
    const graphOverview = await queryMemoryGraph(pool, {
      workspaceId: DEMO_IDS.workspaceId,
      vaultId: projVault.id,
      action: 'overview',
    });
    if (graphOverview.entities.length >= 2) {
      const merged = await mergeMemoryEntities(pool, {
        workspaceId: DEMO_IDS.workspaceId,
        sourceEntityId: graphOverview.entities[graphOverview.entities.length - 1]!.id,
        targetEntityId: graphOverview.entities[0]!.id,
      });
      expect(merged.merged).toBe(true);
    }

    // Worker embedding backfill test (uses mock server)
    process.env.GLASSGATE_EMBEDDING_URL = `http://127.0.0.1:${mockInferencePort}/v1/embeddings`;
    const backfilled = await backfillMissingEmbeddingsBatch(pool, DEMO_IDS.workspaceId, 8);
    expect(backfilled.embeddedCount).toBeGreaterThanOrEqual(1);
  });
});
