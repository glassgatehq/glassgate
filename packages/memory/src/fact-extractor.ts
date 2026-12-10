/**
 * Smart atomic fact, category, entity, and temporal anchor extraction.
 * Works 100% locally without an LLM API key, with optional BYOK LLM enhancement
 * when GLASSGATE_LLM_URL or OPENAI_API_KEY is explicitly configured.
 */

import { extractEntities } from './entity-extraction.js';
import { computeMemorySimilarity } from './scoring.js';

export type MemoryCategory =
  | 'preference'
  | 'decision'
  | 'person'
  | 'project'
  | 'workflow'
  | 'constraint'
  | 'fact';

export interface ExtractedFact {
  title: string;
  content: string;
  category: MemoryCategory;
  entities: string[];
  eventDate: string | null;
  pinnedSuggestion: boolean;
  section?: string | null;
}

export interface FactExtractionOptions {
  maxFacts?: number;
  offset?: number;
}

export interface FactExtractionCoverage {
  totalCandidates: number;
  extractedCount: number;
  offset: number;
  maxFacts: number;
  omittedCount: number;
  hasMore: boolean;
  nextOffset: number | null;
  truncated: boolean;
  filteredHeadingsCount: number;
  filteredFillerCount: number;
  skippedDuplicatesCount: number;
  sectionsDetected: string[];
  sectionsIncluded: string[];
  sectionsOmitted: string[];
  categoryCounts: Record<string, number>;
  omittedPreview: string[];
  warning: string | null;
}

export interface DetailedFactExtractionResult {
  facts: ExtractedFact[];
  coverage: FactExtractionCoverage;
}

export const DEFAULT_MAX_EXTRACTED_FACTS = 50;
const MAX_EXTRACTED_FACTS_CAP = 200;

const GENERIC_BUCKET_HEADING_RE =
  /^(?:(?:my|user|personal|professional|work|active|key|core|main|general|other|additional|strategic|daily|recurring|shared|important|primary|current)\s+)*(?:preferences?|decisions?|projects?|people|persons?|contacts?|workflows?|routines?|rules?|constraints?|guardrails?|facts?|notes?|context|background|overview|summary|details?|information|categories|items?|memories|memory|profile|about(?:\s+me)?|ventures?|collaborators?|tools?|interests?)(?:\s*(?:&|and|\/|,)\s*(?:preferences?|decisions?|projects?|people|persons?|workflows?|routines?|rules?|constraints?|guardrails?|facts?|notes?|context|background|collaborators?|tools?|interests?|style|habits?|principles?|requirements?|tasks?))*$/i;

const STATEMENT_VERB_RE =
  /\b(?:is|are|was|were|be|been|has|have|had|uses?|prefers?|likes?|loves?|dislikes?|hates?|enjoys?|works?|lives?|built|builds?|building|decided|chose|chosen|selected|switched|migrated|moved|agreed|avoids?|never|always|must|should|requires?|runs?|hosts?|deployed|deploys?|targets?|manages?|speaks?|reads?|writes?|collaborates?|focuses?|operates?|prioritizes?|commits?|committed|maintains?|follows?|reviews?|meets?|uses|wants?|needs?)\b/i;

const STRUCTURAL_LEAD_IN_RE =
  /^(?:here(?:'s|\s+is|\s+are)|below(?:\s+is|\s+are)|the\s+following|summary\s+of|notes?\s+from|extracted\s+from|categories\s+included|included\s+sections?|information\s+submitted)\b/i;

const TRAILING_TITLE_STOPWORDS = new Set([
  'a', 'an', 'the', 'and', 'or', 'but', 'nor', 'for', 'so', 'yet',
  'in', 'on', 'at', 'to', 'of', 'by', 'as', 'from', 'with', 'into',
  'onto', 'upon', 'about', 'over', 'under', 'through', 'during', 'before',
  'after', 'between', 'among', 'via', 'using', 'that', 'which', 'who',
  'whom', 'whose', 'when', 'while', 'where', 'if', 'whether', 'than',
]);

const CATEGORY_SINGULAR_LABEL: Record<MemoryCategory, string> = {
  preference: 'Preference',
  decision: 'Decision',
  person: 'Person',
  project: 'Project',
  workflow: 'Workflow',
  constraint: 'Rule',
  fact: 'Fact',
};

const CODE_FENCE_DATA_LANGS = new Set(['', 'text', 'txt', 'plain', 'plaintext', 'md', 'markdown']);

const ABBREVIATIONS_RE =
  /\b(?:Dr|Mr|Mrs|Ms|Prof|Sr|Jr|St|Inc|Ltd|GmbH|Corp|Co|vs|etc|No|Fig|Vol|Jan|Feb|Mar|Apr|Jun|Jul|Aug|Sep|Sept|Oct|Nov|Dec|e\.g|i\.e)\.$/i;

export type TemporalIntent = 'current' | 'past' | 'recent' | 'neutral';

export function detectTemporalIntent(query: string): TemporalIntent {
  const q = query.toLowerCase();
  if (/\b(current|currently|now|today|active|latest|at the moment)\b/.test(q)) {
    return 'current';
  }
  if (/\b(recent|recently|this week|this month|yesterday|just)\b/.test(q)) {
    return 'recent';
  }
  if (/\b(used to|previously|before|earlier|former|old|last year|history)\b/.test(q)) {
    return 'past';
  }
  return 'neutral';
}

export function extractEventDate(text: string, referenceDate = new Date()): string | null {
  // 1. Explicit ISO date YYYY-MM-DD
  const isoMatch = text.match(/\b(20\d{2}-\d{2}-\d{2})\b/);
  if (isoMatch?.[1]) {
    const parsed = new Date(`${isoMatch[1]}T12:00:00Z`);
    if (!Number.isNaN(parsed.getTime())) return parsed.toISOString();
  }

  // 2. Month + Year (e.g. "December 2026", "Jan 2026")
  const monthNames: Record<string, number> = {
    jan: 0, january: 0, feb: 1, february: 1, mar: 2, march: 2, apr: 3, april: 3,
    may: 4, jun: 5, june: 5, jul: 6, july: 6, aug: 7, august: 7,
    sep: 8, sept: 8, september: 8, oct: 9, october: 9, nov: 10, november: 10, dec: 11, december: 11,
  };
  const mYear = text.match(
    /\b(jan(?:uary)?|feb(?:ruary)?|mar(?:ch)?|apr(?:il)?|may|june?|july?|aug(?:ust)?|sep(?:t(?:ember)?)?|oct(?:ober)?|nov(?:ember)?|dec(?:ember)?)\s+(20\d{2})\b/i,
  );
  if (mYear?.[1] && mYear[2]) {
    const monthIdx = monthNames[mYear[1].toLowerCase()];
    if (monthIdx !== undefined) {
      return new Date(Date.UTC(Number(mYear[2]), monthIdx, 15)).toISOString();
    }
  }

  // 3. Relative cues
  const lower = text.toLowerCase();
  if (/\byesterday\b/.test(lower)) {
    return new Date(referenceDate.getTime() - 86_400_000).toISOString();
  }
  if (/\btoday\b/.test(lower)) {
    return referenceDate.toISOString();
  }
  if (/\blast week\b/.test(lower)) {
    return new Date(referenceDate.getTime() - 7 * 86_400_000).toISOString();
  }
  if (/\blast month\b/.test(lower)) {
    return new Date(referenceDate.getTime() - 30 * 86_400_000).toISOString();
  }
  return null;
}

export function classifyMemoryCategory(text: string): MemoryCategory {
  const lower = text.toLowerCase();
  if (/\b(prefer|prefers|like|likes|love|loves|dislike|hate|favorite|always use|never use|style)\b/.test(lower)) {
    return 'preference';
  }
  if (/\b(decided|decision|chose|chosen|selected|switched|migrated|moved from|moved to|agreed)\b/.test(lower)) {
    return 'decision';
  }
  if (/\b(must not|never|avoid|cannot|forbidden|require|constraint|limit|rule)\b/.test(lower)) {
    return 'constraint';
  }
  if (/\b(workflow|every morning|every friday|routine|process|step|checklist|habit)\b/.test(lower)) {
    return 'workflow';
  }
  if (/\b(project|repo|repository|workspace|product|app|roadmap|milestone)\b/.test(lower)) {
    return 'project';
  }
  if (/\b(colleague|founder|teammate|friend|wife|husband|partner|manager|works at|lives in|email)\b/.test(lower)) {
    return 'person';
  }
  return 'fact';
}

/**
 * Builds a descriptive, standalone memory title that reads on its own instead of a
 * generic "AI (fact)"-style label. Prefers the salient entity plus a short predicate,
 * never ends on a dangling stopword, and only falls back to a category tag when the
 * statement carries no usable words.
 */
function buildConciseTitle(
  statement: string,
  entities: string[],
  category: MemoryCategory,
  section?: string | null,
): string {
  const cleaned = statement
    .replace(/^(user|assistant|i|we|note|fact|remember)[:\s]+/i, '')
    .replace(/\s+/g, ' ')
    .replace(/[.!?;,]+$/, '')
    .trim();

  const words = cleaned.split(/\s+/).filter(Boolean);
  if (words.length === 0) {
    const base = section?.trim() || CATEGORY_SINGULAR_LABEL[category];
    return base.charAt(0).toUpperCase() + base.slice(1);
  }

  if (words.length <= 8) {
    return capitalizeTitle(words.join(' '));
  }

  // Keep the leading clause up to a natural boundary (comma, dash, conjunction),
  // then trim any trailing connective word so the title stays self-contained.
  let head = words.slice(0, 9);
  const boundaryIdx = head.findIndex(
    (w, i) => i >= 3 && /^(?:[-–—]|because|so|which|that|when|while|and|but|using|with|via)$/i.test(w),
  );
  if (boundaryIdx >= 3) {
    head = head.slice(0, boundaryIdx);
  }
  while (head.length > 3 && TRAILING_TITLE_STOPWORDS.has(head[head.length - 1]!.toLowerCase())) {
    head.pop();
  }

  let title = capitalizeTitle(head.join(' '));

  // Anchor on the most salient entity when the head omits it, so lists like
  // "Projects" resolve to "Project Atlas is …" rather than a bare "(project)".
  const leadEntity = entities.find((e) => e.length >= 2);
  if (leadEntity && !title.toLowerCase().includes(leadEntity.toLowerCase())) {
    const anchored = `${leadEntity}: ${title}`;
    if (anchored.length <= 160) title = anchored;
  }

  if (head.length < words.length) title = `${title}…`;
  return title.slice(0, 160);
}

function capitalizeTitle(text: string): string {
  const t = text.trim();
  if (!t) return t;
  return t.charAt(0).toUpperCase() + t.slice(1);
}

/**
 * Detects structural scaffolding (section headings, bucket labels, lead-ins) that
 * should seed a `section` context rather than be stored as a standalone fact.
 */
function detectStructuralHeading(line: string): string | null {
  let t = line.trim();
  const mdHeading = t.match(/^#{1,6}\s+(.+?)\s*#*$/);
  if (mdHeading?.[1]) t = mdHeading[1].trim();

  const trailingColon = t.endsWith(':');
  const core = t.replace(/[:：]\s*$/, '').replace(/\*+/g, '').trim();
  if (!core) return null;

  const wordCount = core.split(/\s+/).filter(Boolean).length;
  const looksLikeBucket = GENERIC_BUCKET_HEADING_RE.test(core);
  const looksLikeLeadIn = STRUCTURAL_LEAD_IN_RE.test(core);

  // A short label that is a markdown heading, ends in a colon, or matches the
  // known category buckets — and carries no statement verb — is structural.
  const isShortLabel =
    (Boolean(mdHeading) || trailingColon || looksLikeBucket) &&
    wordCount <= 6 &&
    !STATEMENT_VERB_RE.test(core);

  if (looksLikeLeadIn || isShortLabel || (looksLikeBucket && wordCount <= 4)) {
    return core.replace(/[.!?]+$/, '').trim();
  }
  return null;
}

function isFillerOrQuestion(line: string): boolean {
  const t = line.trim();
  if (t.length < 12) return true;
  if (t.endsWith('?')) return true;
  if (/^(hi|hello|hey|thanks|thank you|ok|okay|sure|got it|sounds good)[!.\s]*$/i.test(t)) {
    return true;
  }
  // Pure enumerations of category names ("Preferences, Decisions, Projects") are scaffolding.
  if (GENERIC_BUCKET_HEADING_RE.test(t.replace(/[.!?]+$/, '').trim()) && !STATEMENT_VERB_RE.test(t)) {
    return true;
  }
  return false;
}

interface SplitChunk {
  text: string;
  section: string | null;
}

/**
 * Splits raw notes into candidate statements, tracking the nearest section heading
 * (markdown or trailing-colon bucket) for each chunk and ignoring code-fenced blocks'
 * fence markers. Structural headings are returned separately so callers can report
 * how much scaffolding was filtered.
 */
function splitIntoCandidateChunks(normalized: string): {
  chunks: SplitChunk[];
  headings: string[];
  filteredFillerCount: number;
} {
  const chunks: SplitChunk[] = [];
  const headings: string[] = [];
  let filteredFillerCount = 0;
  let currentSection: string | null = null;
  let inFence = false;
  // While inside a non-data code fence (e.g. ```ts), raw source lines are skipped so
  // program text is never mined as "facts"; plain/data fences still yield candidates.
  let skipFenceBody = false;

  const lines = normalized.split('\n');
  for (const rawLine of lines) {
    const line = rawLine.replace(/\t/g, ' ');
    const fenceMatch = line.trim().match(/^```+\s*([A-Za-z0-9_+-]*)\s*$/);
    if (fenceMatch) {
      const lang = (fenceMatch[1] ?? '').toLowerCase();
      if (!inFence) {
        inFence = true;
        skipFenceBody = !CODE_FENCE_DATA_LANGS.has(lang);
      } else {
        inFence = false;
        skipFenceBody = false;
      }
      continue;
    }
    if (inFence && skipFenceBody) continue;

    const heading = detectStructuralHeading(line);
    if (heading) {
      currentSection = heading;
      headings.push(heading);
      continue;
    }

    const stripped = line.replace(/^[-*•·▪◦\d.)\]\s]+/, '').trim();
    if (!stripped) continue;

    const sentences =
      stripped.length <= 200
        ? [stripped]
        : splitSentences(stripped);

    for (const sentence of sentences) {
      const s = sentence.trim();
      if (!s) continue;
      if (isFillerOrQuestion(s)) {
        filteredFillerCount += 1;
        continue;
      }
      chunks.push({ text: s, section: currentSection });
    }
  }

  return { chunks, headings, filteredFillerCount };
}

function splitSentences(text: string): string[] {
  const out: string[] = [];
  let buffer = '';
  const parts = text.split(/(?<=[.!?])\s+(?=[A-Z0-9"'])/);
  for (const part of parts) {
    buffer = buffer ? `${buffer} ${part}` : part;
    // Keep accumulating across known abbreviations (e.g. "Dr.", "i.e.").
    if (ABBREVIATIONS_RE.test(buffer.trim())) continue;
    out.push(buffer.trim());
    buffer = '';
  }
  if (buffer.trim()) out.push(buffer.trim());
  return out.filter(Boolean);
}

function clampMaxFacts(maxFacts: number): number {
  if (!Number.isFinite(maxFacts) || maxFacts <= 0) return DEFAULT_MAX_EXTRACTED_FACTS;
  return Math.min(Math.floor(maxFacts), MAX_EXTRACTED_FACTS_CAP);
}

/**
 * Deterministically extracts clean atomic facts from unstructured notes or chat logs,
 * reporting coverage so callers can surface omitted content, structural filtering, and
 * whether a follow-up batch is needed (pagination via `offset`).
 */
export function extractFactsLocallyDetailed(
  rawText: string,
  options: FactExtractionOptions = {},
): DetailedFactExtractionResult {
  const maxFacts = clampMaxFacts(options.maxFacts ?? DEFAULT_MAX_EXTRACTED_FACTS);
  const offset = Math.max(0, Math.floor(options.offset ?? 0));

  const emptyCoverage: FactExtractionCoverage = {
    totalCandidates: 0,
    extractedCount: 0,
    offset,
    maxFacts,
    omittedCount: 0,
    hasMore: false,
    nextOffset: null,
    truncated: false,
    filteredHeadingsCount: 0,
    filteredFillerCount: 0,
    skippedDuplicatesCount: 0,
    sectionsDetected: [],
    sectionsIncluded: [],
    sectionsOmitted: [],
    categoryCounts: {},
    omittedPreview: [],
    warning: null,
  };

  const normalized = rawText
    .replace(/\r\n/g, '\n')
    .replace(/^(User|Human|Assistant|AI|Claude|ChatGPT|Gemini):\s*/gim, '')
    .trim();

  if (!normalized) {
    return { facts: [], coverage: emptyCoverage };
  }

  const { chunks, headings, filteredFillerCount } = splitIntoCandidateChunks(normalized);

  // Deduplicate across the full candidate set first (independent of pagination),
  // so near-duplicates don't consume batch slots differently per offset.
  const uniqueCandidates: SplitChunk[] = [];
  let skippedDuplicates = 0;
  for (const chunk of chunks) {
    if (uniqueCandidates.some((prev) => computeMemorySimilarity(prev.text, chunk.text) >= 0.75)) {
      skippedDuplicates += 1;
      continue;
    }
    uniqueCandidates.push(chunk);
  }

  const totalCandidates = uniqueCandidates.length;
  const window = uniqueCandidates.slice(offset, offset + maxFacts);

  const facts: ExtractedFact[] = window.map((chunk) => {
    const entities = extractEntities(chunk.text).map((e) => e.text);
    const category = classifyMemoryCategory(
      chunk.section ? `${chunk.section}\n${chunk.text}` : chunk.text,
    );
    const eventDate = extractEventDate(chunk.text);
    const title = buildConciseTitle(chunk.text, entities, category, chunk.section);
    const pinnedSuggestion = category === 'preference' || category === 'constraint';
    return {
      title,
      content: chunk.text,
      category,
      entities,
      eventDate,
      pinnedSuggestion,
      section: chunk.section,
    };
  });

  const includedSections = new Set<string>();
  const categoryCounts: Record<string, number> = {};
  for (const f of facts) {
    if (f.section) includedSections.add(f.section);
    categoryCounts[f.category] = (categoryCounts[f.category] ?? 0) + 1;
  }

  const omittedChunks = [
    ...uniqueCandidates.slice(0, offset),
    ...uniqueCandidates.slice(offset + maxFacts),
  ];
  const allSections = Array.from(
    new Set(uniqueCandidates.map((c) => c.section).filter((s): s is string => Boolean(s))),
  );
  const omittedSections = Array.from(
    new Set(omittedChunks.map((c) => c.section).filter((s): s is string => Boolean(s))),
  ).filter((s) => !includedSections.has(s));

  const omittedCount = Math.max(0, totalCandidates - offset - facts.length);
  const hasMore = offset + facts.length < totalCandidates;

  let warning: string | null = null;
  if (hasMore) {
    warning =
      `Extracted ${facts.length} of ${totalCandidates} candidate fact(s) ` +
      `(offset ${offset}). ${omittedCount} not yet imported — ` +
      `call again with offset=${offset + facts.length} to continue.`;
  } else if (offset > 0 && facts.length === 0) {
    warning = `Offset ${offset} is past the ${totalCandidates} available fact(s); nothing to extract.`;
  }

  return {
    facts,
    coverage: {
      totalCandidates,
      extractedCount: facts.length,
      offset,
      maxFacts,
      omittedCount,
      hasMore,
      nextOffset: hasMore ? offset + facts.length : null,
      truncated: hasMore,
      filteredHeadingsCount: headings.length,
      filteredFillerCount,
      skippedDuplicatesCount: skippedDuplicates,
      sectionsDetected: allSections,
      sectionsIncluded: Array.from(includedSections),
      sectionsOmitted: omittedSections,
      categoryCounts,
      omittedPreview: omittedChunks.slice(0, 8).map((c) => c.text.slice(0, 120)),
      warning,
    },
  };
}

/**
 * Deterministically extracts clean atomic facts from unstructured notes or chat logs.
 */
export function extractFactsLocally(
  rawText: string,
  maxFacts: number = DEFAULT_MAX_EXTRACTED_FACTS,
): ExtractedFact[] {
  return extractFactsLocallyDetailed(rawText, { maxFacts }).facts;
}

/**
 * Optionally uses a configured BYOK / local OpenAI-compatible LLM for fact extraction,
 * falling back cleanly to local deterministic extraction when unconfigured or offline.
 *
 * Accepts either a numeric `maxFacts` (legacy) or a `FactExtractionOptions` object
 * carrying `offset` for batch/pagination. Always returns coverage metadata so callers
 * can report omitted content and whether a follow-up batch is required.
 */
export async function extractFactsSmart(
  rawText: string,
  optionsOrMax: number | FactExtractionOptions = {},
): Promise<{
  facts: ExtractedFact[];
  extractor: 'llm' | 'local';
  coverage: FactExtractionCoverage;
}> {
  const options: FactExtractionOptions =
    typeof optionsOrMax === 'number' ? { maxFacts: optionsOrMax } : optionsOrMax;
  const maxFacts = clampMaxFacts(options.maxFacts ?? DEFAULT_MAX_EXTRACTED_FACTS);
  const offset = Math.max(0, Math.floor(options.offset ?? 0));

  const llmUrl = process.env.GLASSGATE_LLM_URL?.trim();
  const apiKey = (process.env.GLASSGATE_LLM_API_KEY ?? process.env.OPENAI_API_KEY)?.trim();

  if ((llmUrl || apiKey) && offset === 0) {
    try {
      const url = llmUrl || 'https://api.openai.com/v1/chat/completions';
      const model = process.env.GLASSGATE_LLM_MODEL?.trim() || 'gpt-4o-mini';
      const headers: Record<string, string> = { 'Content-Type': 'application/json' };
      if (apiKey) headers.Authorization = `Bearer ${apiKey}`;

      const res = await fetch(url, {
        method: 'POST',
        headers,
        body: JSON.stringify({
          model,
          temperature: 0,
          response_format: { type: 'json_object' },
          messages: [
            {
              role: 'system',
              content:
                'Extract durable atomic user/project facts (preferences, decisions, people, workflows, constraints). ' +
                'Ignore greetings, filler, and secrets. Return JSON: {"facts":[{"title":"...","content":"...","category":"preference|decision|person|project|workflow|constraint|fact","pinned":false}]}',
            },
            { role: 'user', content: rawText.slice(0, 12000) },
          ],
        }),
        signal: AbortSignal.timeout(6000),
      });

      if (res.ok) {
        const json = (await res.json()) as { choices?: Array<{ message?: { content?: string } }> };
        const raw = json.choices?.[0]?.message?.content;
        if (raw) {
          const parsed = JSON.parse(raw) as {
            facts?: Array<{ title?: string; content?: string; category?: string; pinned?: boolean }>;
          };
          if (Array.isArray(parsed.facts) && parsed.facts.length > 0) {
            const validCats = new Set<MemoryCategory>([
              'preference', 'decision', 'person', 'project', 'workflow', 'constraint', 'fact',
            ]);
            const allValid = parsed.facts.filter(
              (f) => typeof f.content === 'string' && f.content.trim().length > 0,
            );
            const facts: ExtractedFact[] = allValid
              .slice(0, maxFacts)
              .map((f) => {
                const content = f.content!.trim();
                const entities = extractEntities(content).map((e) => e.text);
                const category = validCats.has(f.category as MemoryCategory)
                  ? (f.category as MemoryCategory)
                  : classifyMemoryCategory(content);
                return {
                  title: (f.title?.trim() || buildConciseTitle(content, entities, category)).slice(0, 160),
                  content,
                  category,
                  entities,
                  eventDate: extractEventDate(content),
                  pinnedSuggestion: Boolean(f.pinned),
                  section: null,
                };
              });
            if (facts.length > 0) {
              const categoryCounts: Record<string, number> = {};
              for (const f of facts) {
                categoryCounts[f.category] = (categoryCounts[f.category] ?? 0) + 1;
              }
              const omittedCount = Math.max(0, allValid.length - facts.length);
              const hasMore = omittedCount > 0;
              return {
                facts,
                extractor: 'llm',
                coverage: {
                  totalCandidates: allValid.length,
                  extractedCount: facts.length,
                  offset: 0,
                  maxFacts,
                  omittedCount,
                  hasMore,
                  nextOffset: hasMore ? facts.length : null,
                  truncated: hasMore,
                  filteredHeadingsCount: 0,
                  filteredFillerCount: 0,
                  skippedDuplicatesCount: 0,
                  sectionsDetected: [],
                  sectionsIncluded: [],
                  sectionsOmitted: [],
                  categoryCounts,
                  omittedPreview: allValid
                    .slice(facts.length, facts.length + 8)
                    .map((f) => (f.content ?? '').trim().slice(0, 120)),
                  warning: hasMore
                    ? `Extracted ${facts.length} of ${allValid.length} LLM-proposed fact(s); ` +
                      `raise maxFacts to import the remaining ${omittedCount}.`
                    : null,
                },
              };
            }
          }
        }
      }
    } catch {
      // Fall back safely to zero-key local extraction
    }
  }

  const detailed = extractFactsLocallyDetailed(rawText, { maxFacts, offset });
  return { facts: detailed.facts, extractor: 'local', coverage: detailed.coverage };
}
