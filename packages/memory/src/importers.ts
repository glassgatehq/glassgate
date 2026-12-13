/**
 * Zero-Lock-In Universal Memory Importers & Portable Markdown+YAML Exporter.
 * Supports:
 *   - Obsidian / Remnic / Markdown folders (YAML frontmatter + [[wikilinks]] -> graph relations)
 *   - Mem0 JSON exports
 *   - ChatGPT / Claude / generic JSON or plain-text memory dumps
 *   - Portable Markdown + YAML frontmatter vault bundle export
 */

import type { MemoryRelationInput, MemoryType } from '@glassgate/contracts';
import { classifyMemoryCategory, extractEventDate, extractFactsLocallyDetailed } from './fact-extractor.js';
import { extractEntities } from './entity-extraction.js';

export interface ParsedImportMemory {
  title: string;
  content: string;
  verbatimSource?: string;
  memoryType: MemoryType;
  category: string;
  scope: string;
  pinned?: boolean;
  validFrom?: string | null;
  entities: string[];
  relations: MemoryRelationInput[];
  provenance: Record<string, unknown>;
}

const VALID_MEMORY_TYPES = new Set<MemoryType>(['working', 'core', 'semantic', 'episodic']);

function parseSimpleYamlFrontmatter(raw: string): {
  frontmatter: Record<string, string | string[]>;
  body: string;
} {
  const normalized = raw.replace(/\r\n/g, '\n');
  if (!normalized.startsWith('---\n')) {
    return { frontmatter: {}, body: normalized };
  }
  const endIdx = normalized.indexOf('\n---\n', 4);
  if (endIdx < 0) {
    return { frontmatter: {}, body: normalized };
  }
  const fmBlock = normalized.slice(4, endIdx);
  const body = normalized.slice(endIdx + 5).trim();
  const frontmatter: Record<string, string | string[]> = {};

  for (const line of fmBlock.split('\n')) {
    const m = line.match(/^([a-zA-Z0-9_-]+):\s*(.*)$/);
    if (!m?.[1]) continue;
    const key = m[1].trim().toLowerCase();
    const rawVal = (m[2] ?? '').trim();
    if (rawVal.startsWith('[') && rawVal.endsWith(']')) {
      frontmatter[key] = rawVal
        .slice(1, -1)
        .split(',')
        .map((s) => s.trim().replace(/^["']|["']$/g, ''))
        .filter(Boolean);
    } else {
      frontmatter[key] = rawVal.replace(/^["']|["']$/g, '');
    }
  }

  return { frontmatter, body };
}

/**
 * Parses Obsidian / Remnic / Markdown notes (preserving YAML frontmatter and converting
 * `[[Target]]` / `[[Target|Alias]]` wikilinks into explicit knowledge-graph edges).
 */
export function parseMarkdownNoteImport(input: {
  filename?: string;
  markdown: string;
  importSource?: 'obsidian' | 'remnic' | 'markdown';
}): ParsedImportMemory {
  const { frontmatter, body } = parseSimpleYamlFrontmatter(input.markdown);
  const headingMatch = body.match(/^#\s+(.+)$/m);
  const fallbackTitle = (input.filename ?? 'Imported Note')
    .replace(/\.md$/i, '')
    .replace(/[-_]+/g, ' ')
    .trim();
  const title =
    (typeof frontmatter.title === 'string' && frontmatter.title.trim()) ||
    headingMatch?.[1]?.trim() ||
    fallbackTitle ||
    'Imported Note';

  const rawType = typeof frontmatter.memory_type === 'string'
    ? frontmatter.memory_type.toLowerCase()
    : typeof frontmatter.type === 'string'
      ? frontmatter.type.toLowerCase()
      : 'semantic';
  const memoryType: MemoryType = VALID_MEMORY_TYPES.has(rawType as MemoryType)
    ? (rawType as MemoryType)
    : 'semantic';

  const category =
    (typeof frontmatter.category === 'string' && frontmatter.category.trim()) ||
    classifyMemoryCategory(`${title}\n${body}`);

  const scope =
    (typeof frontmatter.scope === 'string' && frontmatter.scope.trim()) || 'default';

  const validFrom =
    (typeof frontmatter.valid_from === 'string' && frontmatter.valid_from.trim()) ||
    extractEventDate(body);

  // Extract [[wikilinks]] as explicit graph relations from this note's title -> linked entity
  const relations: MemoryRelationInput[] = [];
  const wikiRe = /\[\[([^\]|#]+)(?:#[^\]|]+)?(?:\|([^\]]+))?\]\]/g;
  const linkedTargets = new Set<string>();
  let wm: RegExpExecArray | null;
  while ((wm = wikiRe.exec(body)) !== null) {
    const target = wm[1]?.trim();
    if (!target || target.toLowerCase() === title.toLowerCase() || linkedTargets.has(target.toLowerCase())) {
      continue;
    }
    linkedTargets.add(target.toLowerCase());
    relations.push({
      subject: title,
      predicate: 'relates_to',
      object: target,
      factSummary: `${title} links to ${target}`,
      confidence: 0.9,
    });
  }

  const tagEntities = Array.isArray(frontmatter.tags)
    ? frontmatter.tags
    : Array.isArray(frontmatter.entities)
      ? frontmatter.entities
      : [];
  const extractedEntities = extractEntities(`${title}\n${body}`).map((e) => e.text);
  const entities = Array.from(
    new Set([...tagEntities, ...Array.from(linkedTargets), ...extractedEntities]),
  ).slice(0, 20);

  return {
    title: title.slice(0, 200),
    content: body.slice(0, 20_000),
    verbatimSource: input.markdown.slice(0, 50_000),
    memoryType,
    category,
    scope,
    pinned: memoryType === 'core' || frontmatter.pinned === 'true',
    validFrom,
    entities,
    relations: relations.slice(0, 20),
    provenance: {
      importSource: input.importSource ?? 'markdown',
      ...(input.filename ? { sourceFile: input.filename } : {}),
    },
  };
}

/**
 * Parses Mem0 JSON exports, ChatGPT/Claude JSON exports, or plain-text memory lists
 * into structured Glassgate Memory v2 items with lossless verbatim anchors.
 */
export function parseUniversalMemoryImport(input: {
  format: 'auto' | 'mem0_json' | 'chatgpt_claude' | 'obsidian_markdown' | 'markdown';
  payload: string;
  filename?: string;
  scope?: string;
}): ParsedImportMemory[] {
  const scope = input.scope?.trim() || 'default';
  const raw = input.payload.trim();
  if (!raw) return [];

  if (input.format === 'obsidian_markdown' || input.format === 'markdown') {
    return [
      parseMarkdownNoteImport({
        filename: input.filename,
        markdown: raw,
        importSource: input.format === 'obsidian_markdown' ? 'obsidian' : 'markdown',
      }),
    ];
  }

  // Try structured JSON formats first (Mem0 export, ChatGPT/Claude JSON arrays)
  if (raw.startsWith('[') || raw.startsWith('{')) {
    try {
      const parsed = JSON.parse(raw) as unknown;
      const list: unknown[] = Array.isArray(parsed)
        ? parsed
        : parsed && typeof parsed === 'object'
          ? ((parsed as { memories?: unknown[]; results?: unknown[]; items?: unknown[] }).memories ??
            (parsed as { results?: unknown[] }).results ??
            (parsed as { items?: unknown[] }).items ??
            [parsed])
          : [];

      const out: ParsedImportMemory[] = [];
      for (const item of list.slice(0, 200)) {
        if (typeof item === 'string' && item.trim().length >= 4) {
          const text = item.trim();
          out.push({
            title: text.slice(0, 120),
            content: text,
            verbatimSource: text,
            memoryType: 'semantic',
            category: classifyMemoryCategory(text),
            scope,
            validFrom: extractEventDate(text),
            entities: extractEntities(text).map((e) => e.text),
            relations: [],
            provenance: { importSource: input.format === 'mem0_json' ? 'mem0' : 'json' },
          });
          continue;
        }
        if (!item || typeof item !== 'object') continue;
        const rec = item as Record<string, unknown>;
        const content = String(rec.memory ?? rec.content ?? rec.text ?? '').trim();
        if (!content) continue;
        const title = String(rec.title ?? content.slice(0, 110)).trim();
        const rawCats = Array.isArray(rec.categories) ? rec.categories.map(String) : [];
        const category = String(rec.category ?? rawCats[0] ?? classifyMemoryCategory(content));
        const rawType = String(rec.memoryType ?? rec.memory_type ?? 'semantic').toLowerCase();
        const memoryType: MemoryType = VALID_MEMORY_TYPES.has(rawType as MemoryType)
          ? (rawType as MemoryType)
          : 'semantic';
        const validFrom =
          typeof rec.valid_from === 'string'
            ? rec.valid_from
            : typeof rec.created_at === 'string'
              ? rec.created_at
              : extractEventDate(content);
        const entities = Array.isArray(rec.entities)
          ? rec.entities.map(String)
          : extractEntities(`${title}\n${content}`).map((e) => e.text);

        out.push({
          title: title.slice(0, 200),
          content: content.slice(0, 20_000),
          verbatimSource: JSON.stringify(rec),
          memoryType,
          category,
          scope: typeof rec.scope === 'string' && rec.scope.trim() ? rec.scope.trim() : scope,
          pinned: Boolean(rec.pinned) || memoryType === 'core',
          validFrom,
          entities,
          relations: [],
          provenance: {
            importSource: input.format === 'mem0_json' ? 'mem0' : 'chatgpt_claude_json',
            ...(typeof rec.id === 'string' ? { externalId: rec.id } : {}),
          },
        });
      }
      if (out.length > 0) return out;
    } catch {
      // Fall through to markdown / plain-text extraction
    }
  }

  // Frontmatter Markdown auto-detection
  if (raw.startsWith('---\n') || /\[\[[^\]]+\]\]/.test(raw)) {
    return [
      parseMarkdownNoteImport({
        filename: input.filename,
        markdown: raw,
        importSource: /\[\[[^\]]+\]\]/.test(raw) ? 'obsidian' : 'markdown',
      }),
    ];
  }

  // Plain-text ChatGPT/Claude paste extraction with verbatim source attached
  const { facts } = extractFactsLocallyDetailed(raw, { maxFacts: 100 });
  return facts.map((f) => ({
    title: f.title,
    content: f.content,
    verbatimSource: raw.slice(0, 50_000),
    memoryType: f.pinnedSuggestion ? 'core' : 'semantic',
    category: f.category,
    scope,
    pinned: f.pinnedSuggestion,
    validFrom: f.eventDate,
    entities: f.entities,
    relations: [],
    provenance: {
      importSource: input.format === 'chatgpt_claude' ? 'chatgpt_claude' : 'text_import',
      ...(f.section ? { section: f.section } : {}),
    },
  }));
}

/**
 * Formats a memory row as a portable Git-friendly Markdown document with YAML frontmatter.
 */
export function formatMemoryAsFrontmatterMarkdown(r: {
  id: string;
  vault_name?: string | null;
  scope: string;
  memory_type?: string | null;
  category: string;
  classification: string;
  trust_status: string;
  confidence?: number | null;
  valid_from?: string | null;
  valid_until?: string | null;
  entities?: string[] | null;
  pinned: boolean;
  title: string;
  content: string;
}): string {
  const entitiesList = Array.isArray(r.entities) ? r.entities.map((e) => `"${String(e).replace(/"/g, '\\"')}"`).join(', ') : '';
  return [
    '---',
    `id: "${r.id}"`,
    `title: "${r.title.replace(/"/g, '\\"')}"`,
    `vault: "${(r.vault_name ?? 'General').replace(/"/g, '\\"')}"`,
    `memory_type: ${r.memory_type ?? (r.pinned ? 'core' : 'semantic')}`,
    `category: ${r.category}`,
    `scope: ${r.scope}`,
    `classification: ${r.classification}`,
    `trust_status: ${r.trust_status}`,
    `pinned: ${r.pinned ? 'true' : 'false'}`,
    ...(typeof r.confidence === 'number' ? [`confidence: ${Number(r.confidence.toFixed(2))}`] : []),
    ...(r.valid_from ? [`valid_from: "${r.valid_from}"`] : []),
    ...(r.valid_until ? [`valid_until: "${r.valid_until}"`] : []),
    ...(entitiesList ? [`entities: [${entitiesList}]`] : []),
    '---',
    '',
    `# ${r.title}`,
    '',
    r.content,
    '',
  ].join('\n');
}
