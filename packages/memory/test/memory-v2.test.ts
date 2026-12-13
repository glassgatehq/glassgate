import { describe, it, expect, afterEach } from 'vitest';
import {
  applyEmbeddingRolePrefix,
  detectHeuristicContradiction,
  extractRelationsLocally,
  formatMemoryAsFrontmatterMarkdown,
  formatPgVectorLiteral,
  formatRerankDocument,
  getOptionalEmbeddingConfig,
  matchesStructuredTermConstraints,
  parseMarkdownNoteImport,
  parseStructuredMemoryQuery,
  parseUniversalMemoryImport,
} from '../src/index.js';

describe('Memory Vaults v2 — Query Parser, Relations, Contradictions, Embeddings & Importers', () => {
  const prevEmbUrl = process.env.GLASSGATE_EMBEDDING_URL;

  afterEach(() => {
    if (prevEmbUrl === undefined) delete process.env.GLASSGATE_EMBEDDING_URL;
    else process.env.GLASSGATE_EMBEDDING_URL = prevEmbUrl;
  });

  it('parses inline structured query operators (+must, -exclude, type:, entity:, before:, after:, asof:)', () => {
    const parsed = parseStructuredMemoryQuery(
      'billing webhooks +outbox -"sync handler" type:episodic entity:"Billing Worker" after:2026-01-01 asof:2026-06-15',
    );
    expect(parsed.requiredTerms).toEqual(['outbox']);
    expect(parsed.excludedTerms).toEqual(['sync handler']);
    expect(parsed.types).toEqual(['episodic']);
    expect(parsed.entities).toEqual(['Billing Worker']);
    expect(parsed.afterIso).toBe('2026-01-01T00:00:00.000Z');
    expect(parsed.asOfIso).toBe('2026-06-15T23:59:59.999Z');
    expect(parsed.freeText).toContain('billing webhooks');
    expect(parsed.freeText).toContain('outbox');

    expect(
      matchesStructuredTermConstraints('billing webhooks use postgres outbox queue', parsed),
    ).toBe(true);
    expect(
      matchesStructuredTermConstraints('billing webhooks use sync handler and outbox', parsed),
    ).toBe(false);
    expect(
      matchesStructuredTermConstraints('billing webhooks without queue', parsed),
    ).toBe(false);
  });

  it('applies asymmetric embedding role prefixes and honors explicit disabled opt-out', () => {
    expect(
      applyEmbeddingRolePrefix('deployment architecture', 'Snowflake/snowflake-arctic-embed-m-v2.0', 'query'),
    ).toBe('query: deployment architecture');
    expect(
      applyEmbeddingRolePrefix('deployment architecture', 'Snowflake/snowflake-arctic-embed-m-v2.0', 'document'),
    ).toBe('deployment architecture');
    expect(
      applyEmbeddingRolePrefix('hello', 'nomic-embed-text', 'query'),
    ).toBe('search_query: hello');
    expect(
      applyEmbeddingRolePrefix('hello', 'nomic-embed-text', 'document'),
    ).toBe('search_document: hello');
    expect(
      applyEmbeddingRolePrefix('find decision', 'qwen3-embedding:0.6b', 'query'),
    ).toContain('Instruct:');

    expect(formatPgVectorLiteral([0.1234567, -0.5, 1])).toBe('[0.123457,-0.5,1]');

    process.env.GLASSGATE_EMBEDDING_URL = 'disabled';
    expect(getOptionalEmbeddingConfig()).toBeNull();
  });

  it('formats temporal and type cues for neural cross-encoder reranking', () => {
    const formatted = formatRerankDocument({
      memoryType: 'semantic',
      title: 'Hosting Choice',
      content: 'Migrated production stack to Hetzner.',
      validFrom: '2026-05-12T10:00:00.000Z',
      isSuperseded: false,
    });
    expect(formatted).toContain('[type=semantic | valid_from=2026-05-12 | status=current]');
    expect(formatted).toContain('Hosting Choice');
  });

  it('extracts deterministic Subject-Predicate-Object relations locally', () => {
    const rels = extractRelationsLocally(
      'Alice owns `apps/executor`. Acme deploys `apps/executor`. Glassgate uses PostgreSQL.',
    );
    expect(rels.some((r) => r.subject === 'Alice' && r.predicate === 'owns' && r.object === 'apps/executor')).toBe(true);
    expect(rels.some((r) => r.subject === 'Acme' && r.predicate === 'deploys' && r.object === 'apps/executor')).toBe(true);
    expect(rels.some((r) => r.subject === 'Glassgate' && r.predicate === 'uses' && r.object === 'PostgreSQL')).toBe(true);
  });

  it('detects Type-I heuristic contradictions across numeric divergence, polarity flips, and migrations', () => {
    const numConflict = detectHeuristicContradiction(
      'Monthly cloud spending budget limit is $500.',
      'Monthly cloud spending budget limit raised to $800.',
    );
    expect(numConflict.isConflict).toBe(true);

    const polarityConflict = detectHeuristicContradiction(
      'Always handle Stripe billing webhooks synchronously in API requests.',
      'Never handle Stripe billing webhooks synchronously in API requests.',
    );
    expect(polarityConflict.isConflict).toBe(true);

    const unrelated = detectHeuristicContradiction(
      'Alice prefers TypeScript strict mode.',
      'Friday team standup meets at 10am CET.',
    );
    expect(unrelated.isConflict).toBe(false);
  });

  it('parses Obsidian Markdown + YAML frontmatter + [[wikilinks]] into graph relations and supports Mem0 JSON import', () => {
    const obsidianMd = [
      '---',
      'title: Billing Architecture',
      'memory_type: core',
      'tags: [Payments, Infrastructure]',
      'valid_from: 2026-04-01',
      '---',
      '',
      '# Billing Architecture',
      '',
      'All webhooks route through [[Outbox Worker]] backed by [[PostgreSQL 17|PG17]].',
    ].join('\n');

    const parsed = parseMarkdownNoteImport({
      filename: 'billing-architecture.md',
      markdown: obsidianMd,
      importSource: 'obsidian',
    });
    expect(parsed.title).toBe('Billing Architecture');
    expect(parsed.memoryType).toBe('core');
    expect(parsed.pinned).toBe(true);
    expect(parsed.relations).toHaveLength(2);
    expect(parsed.relations.map((r) => r.object)).toEqual(['Outbox Worker', 'PostgreSQL 17']);

    const mem0Json = JSON.stringify([
      { id: 'm1', memory: 'Prefers pnpm over npm across all monorepos.', categories: ['preference'] },
      { id: 'm2', memory: 'Production database runs PostgreSQL 17 with pgvector.', categories: ['fact'] },
    ]);
    const imported = parseUniversalMemoryImport({ format: 'mem0_json', payload: mem0Json });
    expect(imported).toHaveLength(2);
    expect(imported[0]!.category).toBe('preference');
    expect(imported[1]!.content).toContain('pgvector');

    const exportedMd = formatMemoryAsFrontmatterMarkdown({
      id: '11111111-1111-4111-8111-111111111111',
      vault_name: 'Engineering',
      scope: 'default',
      memory_type: 'core',
      category: 'decision',
      classification: 'general',
      trust_status: 'confirmed',
      confidence: 0.95,
      valid_from: '2026-05-01T00:00:00.000Z',
      entities: ['PostgreSQL', 'pgvector'],
      pinned: true,
      title: 'Vector Store Choice',
      content: 'Use PostgreSQL 17 with pgvector halfvec.',
    });
    expect(exportedMd).toContain('memory_type: core');
    expect(exportedMd).toContain('valid_from: "2026-05-01T00:00:00.000Z"');
    expect(exportedMd).toContain('# Vector Store Choice');
  });
});
