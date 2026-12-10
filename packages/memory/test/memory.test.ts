import { describe, it, expect } from 'vitest';
import {
  BM25Scorer,
  buildFocusedExcerpt,
  computeEntityMatch,
  computeMemoryStrength,
  computeTemporalScore,
  computeTokenJaccard,
  detectLikelySecretWarning,
  detectTemporalIntent,
  extractEntities,
  extractFactsLocally,
  extractFactsLocallyDetailed,
  getBm25Params,
  lemmatizeForBm25,
  lemmatizeTokens,
  normalizeBm25,
} from '../src/index.js';

describe('Memory secret warning detector', () => {
  it('flags obvious token patterns while leaving ordinary notes clean', () => {
    expect(detectLikelySecretWarning('Project uses TypeScript and PostgreSQL 17.')).toBe(false);
    expect(detectLikelySecretWarning('ghp_1234567890abcdefghijklmnopqrstuv')).toBe(true);
    expect(detectLikelySecretWarning('AKIAIOSFODNN7EXAMPLE')).toBe(true);
    expect(detectLikelySecretWarning('-----BEGIN OPENSSH PRIVATE KEY-----')).toBe(true);
  });
});

describe('Token-efficient BM25, lemmatization, and entity linking', () => {
  it('normalizes verb conjugations and removes stopwords', () => {
    const doc = lemmatizeForBm25('Alex is attending the weekly architecture meetings with Claude.');
    const query = lemmatizeForBm25('what meetings did Alex attend');
    expect(doc).toContain('attend');
    expect(doc).toContain('meeting');
    expect(query).toContain('attend');
    expect(query).toContain('meeting');
  });

  it('extracts proper names, dotted identifiers, quoted phrases, and tech entities', () => {
    const entities = extractEntities(
      'Alex deployed Glassgate on Hetzner using api.github.com and "Memory Bank" with PostgreSQL.',
    );
    const texts = entities.map((e) => e.text);
    expect(texts).toContain('Hetzner');
    expect(texts).toContain('api.github.com');
    expect(texts).toContain('Memory Bank');
    expect(texts).toContain('PostgreSQL');
    expect(texts).toContain('Glassgate');

    const queryEntities = extractEntities('Which Postgres setup does Glassgate use on Hetzner?');
    const match = computeEntityMatch(queryEntities, entities);
    expect(match.overlapScore).toBeGreaterThan(0.5);
    expect(match.matched).toContain('Glassgate');
    expect(match.matched).toContain('Hetzner');
  });

  it('ranks partially matching documents accurately with BM25 + adaptive normalization', () => {
    const docs = [
      lemmatizeTokens('Database Preference Alex uses PostgreSQL 17 with Fastify for backend APIs'),
      lemmatizeTokens('Lunch Plan Friday Thai food at Pad Thai Place'),
      lemmatizeTokens('Deployment Hetzner server with Coolify and Caddy TLS proxy'),
    ];
    const scorer = new BM25Scorer(docs);
    const qTerms = lemmatizeTokens('What database framework does Alex prefer?');
    const [mid, steep] = getBm25Params(qTerms.length);

    const dbScore = normalizeBm25(scorer.scoreDocument(qTerms, 0), mid, steep);
    const lunchScore = normalizeBm25(scorer.scoreDocument(qTerms, 1), mid, steep);
    const deployScore = normalizeBm25(scorer.scoreDocument(qTerms, 2), mid, steep);

    expect(dbScore).toBeGreaterThan(0.1);
    expect(dbScore).toBeGreaterThan(lunchScore);
    expect(dbScore).toBeGreaterThan(deployScore);
  });

  it('builds focused excerpts around matched lines and detects near-duplicates', () => {
    const longDoc = [
      'Line 1: Background project overview and general context about the workspace.',
      'Line 2: Unrelated notes about CSS spacing and UI theme polish.',
      'Line 3: Additional filler paragraph about deployment pipelines.',
      'Line 4: Critical decision: Alex selected PostgreSQL 17 with FORCE ROW LEVEL SECURITY.',
      'Line 5: All tenant queries run inside SET LOCAL app.workspace_id transactions.',
      'Line 6: More trailing notes at the bottom of a long document.',
      'Line 7: Extra padding to exceed 360 characters comfortably for excerpt testing.',
    ].join('\n');

    const excerpt = buildFocusedExcerpt(longDoc, ['postgresql', 'rls'], ['Alex', 'PostgreSQL'], 180);
    expect(excerpt).toContain('PostgreSQL 17');
    expect(excerpt.length).toBeLessThanOrEqual(185);

    const sim = computeTokenJaccard(
      'User prefers PostgreSQL 17 for Glassgate storage',
      'Alex prefers PostgreSQL 17 for Glassgate database storage',
    );
    expect(sim).toBeGreaterThan(0.55);
  });

  it('extracts categorized atomic facts locally and models decay + temporal intent', () => {
    const { length } = extractFactsLocally('Hi! Can you help me?');
    expect(length).toBe(0);

    const facts = extractFactsLocally(
      [
        'User: Alex prefers concise answers and TypeScript over Python.',
        'We decided on 2026-12-01 to host Glassgate on Hetzner Nuremberg.',
        'Never store raw API keys in memory notes.',
      ].join('\n'),
    );
    expect(facts.length).toBe(3);
    expect(facts[0]!.category).toBe('preference');
    expect(facts[0]!.pinnedSuggestion).toBe(true);
    expect(facts[1]!.category).toBe('decision');
    expect(facts[1]!.eventDate).toContain('2026-12-01');
    expect(facts[2]!.category).toBe('constraint');

    const now = Date.now();
    const oldDate = new Date(now - 60 * 86_400_000);
    const pinnedStrength = computeMemoryStrength({ updatedAt: oldDate, pinned: true, nowMs: now });
    const recalledStrength = computeMemoryStrength({ updatedAt: oldDate, recallCount: 6, pinned: false, nowMs: now });
    const coldStrength = computeMemoryStrength({ updatedAt: oldDate, recallCount: 0, pinned: false, nowMs: now });
    expect(pinnedStrength).toBe(1);
    expect(recalledStrength).toBeGreaterThan(coldStrength);

    expect(detectTemporalIntent('Where does Alex currently live?')).toBe('current');
    expect(detectTemporalIntent('Where did Alex previously live?')).toBe('past');
    expect(
      computeTemporalScore({ intent: 'current', isSuperseded: true, updatedAt: new Date(now), nowMs: now }),
    ).toBe(0);
    expect(
      computeTemporalScore({ intent: 'past', isSuperseded: true, updatedAt: oldDate, nowMs: now }),
    ).toBe(1);
  });
});

describe('Memory extraction coverage, pagination, structural filtering & descriptive titles', () => {
  const MIGRATION = [
    '# Preferences',
    '- Alex prefers concise answers and TypeScript over Python.',
    '- He likes espresso and reads science fiction.',
    '',
    'Decisions:',
    '- We decided to host Glassgate on Hetzner in Nuremberg for data sovereignty.',
    '- Chose AGPL open-source licensing for the control plane.',
    '',
    'Projects',
    '- Project Atlas is a developer documentation portal.',
    '- Northstar Labs focuses on sovereign AI deployments.',
    '',
    'Rules:',
    '- Never store raw API keys or secrets in memory notes.',
  ].join('\n');

  it('does not store section headings or category buckets as facts', () => {
    const { facts, coverage } = extractFactsLocallyDetailed(MIGRATION, { maxFacts: 50 });
    const titles = facts.map((f) => f.title.toLowerCase());
    const contents = facts.map((f) => f.content.toLowerCase());

    // Bare bucket labels must never become standalone facts.
    for (const bucket of ['preferences', 'decisions', 'projects', 'rules']) {
      expect(contents).not.toContain(bucket);
      expect(titles).not.toContain(bucket);
    }
    expect(coverage.filteredHeadingsCount).toBeGreaterThanOrEqual(4);
    expect(coverage.sectionsDetected).toEqual(
      expect.arrayContaining(['Preferences', 'Decisions', 'Projects', 'Rules']),
    );
  });

  it('extracts all substantive facts (not capped at 12) and reports coverage', () => {
    const { facts, coverage } = extractFactsLocallyDetailed(MIGRATION, { maxFacts: 50 });
    expect(facts.length).toBe(7);
    expect(coverage.totalCandidates).toBe(7);
    expect(coverage.extractedCount).toBe(7);
    expect(coverage.hasMore).toBe(false);
    expect(coverage.nextOffset).toBeNull();
    expect(coverage.omittedCount).toBe(0);
    expect(coverage.warning).toBeNull();
  });

  it('paginates via offset and surfaces omitted content + a warning', () => {
    const first = extractFactsLocallyDetailed(MIGRATION, { maxFacts: 4, offset: 0 });
    expect(first.facts.length).toBe(4);
    expect(first.coverage.hasMore).toBe(true);
    expect(first.coverage.nextOffset).toBe(4);
    expect(first.coverage.omittedCount).toBe(3);
    expect(first.coverage.warning).toMatch(/offset=4/);
    expect(first.coverage.omittedPreview.length).toBeGreaterThan(0);

    const second = extractFactsLocallyDetailed(MIGRATION, {
      maxFacts: 4,
      offset: first.coverage.nextOffset!,
    });
    expect(second.facts.length).toBe(3);
    expect(second.coverage.hasMore).toBe(false);

    // Together the two batches cover every unique fact exactly once.
    const all = [...first.facts, ...second.facts].map((f) => f.content);
    expect(new Set(all).size).toBe(7);
  });

  it('builds descriptive, standalone titles instead of generic category tags', () => {
    const { facts } = extractFactsLocallyDetailed(
      'Northstar Labs focuses on sovereign AI deployments across European infrastructure for enterprise customers.',
      { maxFacts: 5 },
    );
    expect(facts.length).toBe(1);
    const title = facts[0]!.title;
    expect(title.toLowerCase()).toContain('northstar labs');
    // Must not be a bare "AI (fact)"-style placeholder.
    expect(title).not.toMatch(/^[A-Za-z ]+\((?:fact|project|person|preference)\)$/);
    expect(title.length).toBeGreaterThan(8);
  });

  it('respects the maxFacts cap and legacy numeric arg without silent truncation surprises', () => {
    const detailed = extractFactsLocallyDetailed(MIGRATION, { maxFacts: 2 });
    expect(detailed.facts.length).toBe(2);
    expect(detailed.coverage.truncated).toBe(true);
    expect(detailed.coverage.omittedCount).toBe(5);

    // Legacy helper still returns a plain array.
    const legacy = extractFactsLocally(MIGRATION, 50);
    expect(Array.isArray(legacy)).toBe(true);
    expect(legacy.length).toBe(7);
  });
});
