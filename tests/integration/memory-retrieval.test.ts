import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import type { Pool } from 'pg';
import { createPgPool, DEMO_IDS, runMigrations, seedSyntheticDemo } from '@glassgate/database';
import {
  confirmMemoryProposal,
  createOrProposeMemory,
  deleteMemory,
  getAuthorizedMemoriesByIds,
  getCoreMemories,
  ingestTextAsMemories,
  listWorkspaceEntities,
  searchAuthorizedMemoriesDetailed,
} from '@glassgate/memory';
import { buildApp } from '../../apps/api/src/app.js';

const TEST_DB_URL = process.env.DATABASE_URL ?? 'postgresql://postgres:postgres@localhost:5432/glassgate_test';

describe('Token-efficient multi-signal Memory retrieval & ADD-only proposals', () => {
  let pool: Pool;
  let baseUrl: string;
  let closeApp: () => Promise<void>;
  const createdIds: string[] = [];

  beforeAll(async () => {
    pool = createPgPool(TEST_DB_URL);
    await runMigrations(pool);
    await seedSyntheticDemo(pool);
    const { app } = await buildApp({ pool, allowDevAuth: true });
    baseUrl = await app.listen({ port: 0, host: '127.0.0.1' });
    closeApp = async () => {
      await app.close();
    };
  });

  afterAll(async () => {
    for (const id of createdIds) {
      await deleteMemory(pool, DEMO_IDS.workspaceId, id).catch(() => {});
    }
    await closeApp();
    await pool.end();
  });

  it('retrieves partial/lemmatized/entity matches, packs within tokenBudget, and detects near-duplicates', async () => {
    const longContent = [
      'Project setup background and general notes.',
      'We evaluated multiple hosting regions for data residency.',
      'Final architecture decision: Alex deployed Glassgate on Hetzner Nuremberg using Coolify and PostgreSQL 17.',
      'Extra details: ' + 'padding context words '.repeat(45),
    ].join('\n');

    const m1 = await createOrProposeMemory(pool, {
      workspaceId: DEMO_IDS.workspaceId,
      scope: 'infra',
      category: 'architecture',
      classification: 'general',
      title: 'Hetzner Deployment Architecture',
      content: longContent,
      sourceOrigin: 'user',
      actorId: DEMO_IDS.userId,
    });
    createdIds.push(m1.id);
    expect(m1.extractedEntities).toContain('Hetzner Nuremberg');
    expect(m1.extractedEntities).toContain('Glassgate');

    const m2 = await createOrProposeMemory(pool, {
      workspaceId: DEMO_IDS.workspaceId,
      scope: 'infra',
      category: 'preference',
      classification: 'general',
      title: 'Weekly Team Sync',
      content: 'Alex attended the Tuesday architecture meeting with the infrastructure team.',
      sourceOrigin: 'user',
      actorId: DEMO_IDS.userId,
    });
    createdIds.push(m2.id);

    // 1. Natural language query with partial terms + entity + verb conjugation ("deploying" vs "deployed")
    const compactRes = await searchAuthorizedMemoriesDetailed(pool, {
      workspaceId: DEMO_IDS.workspaceId,
      query: 'Which hosting provider is Alex deploying Glassgate on?',
      scope: 'infra',
      maxClassification: 'general',
      mode: 'compact',
      tokenBudget: 250,
    });
    expect(compactRes.memories.length).toBeGreaterThanOrEqual(1);
    expect(compactRes.memories[0]!.id).toBe(m1.id);
    expect(compactRes.memories[0]!.truncated).toBe(true);
    expect(compactRes.memories[0]!.content).toContain('Hetzner Nuremberg');
    expect(compactRes.meta.savedTokens).toBeGreaterThan(150);

    // 2. Verb lemmatization query ("attending meetings" -> "attended ... meeting")
    const lemmaRes = await searchAuthorizedMemoriesDetailed(pool, {
      workspaceId: DEMO_IDS.workspaceId,
      query: 'attending architecture meetings',
      scope: 'infra',
      maxClassification: 'general',
      mode: 'compact',
    });
    expect(lemmaRes.memories.some((m) => m.id === m2.id)).toBe(true);

    // 3. Progressive disclosure full fetch by ID
    const fullFetched = await getAuthorizedMemoriesByIds(pool, {
      workspaceId: DEMO_IDS.workspaceId,
      ids: [m1.id],
      maxClassification: 'general',
    });
    expect(fullFetched).toHaveLength(1);
    expect(fullFetched[0]!.content.length).toBe(longContent.length);

    // 4. ADD-only near-duplicate detection on proposal (never overwrites confirmed memory!)
    const dupProposal = await createOrProposeMemory(pool, {
      workspaceId: DEMO_IDS.workspaceId,
      scope: 'infra',
      category: 'architecture',
      classification: 'general',
      title: 'Hetzner Deployment Architecture Update',
      content: 'Alex deployed Glassgate on Hetzner Nuremberg with Coolify and PostgreSQL 17.',
      sourceOrigin: 'agent',
      sourceRef: 'agent:claude',
      actorId: DEMO_IDS.claudeAgentId,
    });
    createdIds.push(dupProposal.id);
    expect(dupProposal.trustStatus).toBe('proposed');
    expect(dupProposal.similarExisting.some((s) => s.id === m1.id)).toBe(true);

    // Rejecting proposal keeps confirmed m1 untouched
    const rejected = await confirmMemoryProposal(pool, DEMO_IDS.workspaceId, dupProposal.id, 'rejected');
    expect(rejected).toBe(true);

    // 5. Verify HTTP /v1/memory/search returns ranked results + meta
    const loginRes = await fetch(`${baseUrl}/v1/auth/dev-session`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email: 'founder@glassgate.local' }),
    });
    const { token } = (await loginRes.json()) as { token: string };
    const httpSearch = await fetch(`${baseUrl}/v1/memory/search`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${token}` },
      body: JSON.stringify({
        workspaceId: DEMO_IDS.workspaceId,
        query: 'Hetzner Glassgate PostgreSQL',
        scope: 'infra',
        mode: 'compact',
        tokenBudget: 250,
      }),
    });
    expect(httpSearch.status).toBe(200);
    const httpJson = (await httpSearch.json()) as {
      results: Array<{ id: string }>;
      meta: { mode: string; savedTokens: number; signalsUsed: string[] };
    };
    expect(httpJson.results[0]?.id).toBe(m1.id);
    expect(httpJson.meta.mode).toBe('compact');
    expect(httpJson.meta.signalsUsed).toContain('bm25');
    expect(httpJson.meta.signalsUsed).toContain('entity');
    expect(httpJson.meta.signalsUsed).toContain('decay');

    // 6. Paste & Extract -> Core Pinning -> Entity Graph -> Recall count -> Supersession
    const extracted = await ingestTextAsMemories(pool, {
      workspaceId: DEMO_IDS.workspaceId,
      rawText: [
        'Alex prefers PostgreSQL 17 and Fastify for backend services.',
        'Alex previously lived in Munich before moving to Berlin in December 2026.',
      ].join('\n'),
      scope: 'profile',
      sourceOrigin: 'user',
      actorId: DEMO_IDS.userId,
    });
    for (const mem of extracted.memories) createdIds.push(mem.id);
    expect(extracted.extractedCount).toBe(2);

    const core = await getCoreMemories(pool, {
      workspaceId: DEMO_IDS.workspaceId,
      maxClassification: 'general',
    });
    expect(core.coreMemories.some((c) => c.title.length > 0)).toBe(true);

    const entitiesRes = await fetch(`${baseUrl}/v1/memory/entities?workspaceId=${DEMO_IDS.workspaceId}`, {
      headers: { Authorization: `Bearer ${token}` },
    });
    expect(entitiesRes.status).toBe(200);
    const { entities } = (await entitiesRes.json()) as { entities: Array<{ entity: string; count: number }> };
    expect(entities.some((e) => e.entity.includes('PostgreSQL') || e.entity.includes('Berlin'))).toBe(true);

    // Supersede an older fact (ADD-only) and verify "current" intent ranks the new fact higher
    const oldCity = await createOrProposeMemory(pool, {
      workspaceId: DEMO_IDS.workspaceId,
      scope: 'location',
      category: 'person',
      classification: 'general',
      title: 'City Residence',
      content: 'Alex lives in Munich.',
      sourceOrigin: 'user',
      actorId: DEMO_IDS.userId,
    });
    createdIds.push(oldCity.id);
    const newCity = await createOrProposeMemory(pool, {
      workspaceId: DEMO_IDS.workspaceId,
      scope: 'location',
      category: 'person',
      classification: 'general',
      title: 'Moved City Residence',
      content: 'Alex currently lives in Berlin.',
      supersedesId: oldCity.id,
      sourceOrigin: 'user',
      actorId: DEMO_IDS.userId,
    });
    createdIds.push(newCity.id);

    const currentCityRes = await searchAuthorizedMemoriesDetailed(pool, {
      workspaceId: DEMO_IDS.workspaceId,
      query: 'Where does Alex currently live?',
      scope: 'location',
      maxClassification: 'general',
    });
    expect(currentCityRes.memories[0]?.id).toBe(newCity.id);
    expect(currentCityRes.memories[0]?.recallCount).toBe(1);
  });
});
