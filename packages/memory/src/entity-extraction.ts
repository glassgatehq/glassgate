/**
 * Zero-LLM heuristic entity extraction for entity-aware retrieval boosting and deduplication.
 * Adapted from Mem0 OSS (Apache-2.0, github.com/mem0ai/mem0).
 */

export interface ExtractedEntity {
  type: 'PROPER' | 'QUOTED' | 'IDENTIFIER' | 'TECH';
  text: string;
  normalized: string;
}

const GENERIC_SINGLE_TERMS = new Set([
  'user', 'assistant', 'agent', 'customer', 'client', 'person', 'people',
  'human', 'memory', 'message', 'conversation', 'chat', 'session', 'system',
  'top', 'works', 'items', 'things', 'stuff', 'resources', 'options', 'tips',
  'ideas', 'steps', 'ways', 'methods', 'tools', 'features', 'examples',
  'details', 'notes', 'instructions', 'guidelines', 'overview', 'summary',
  'project', 'workspace', 'default', 'general', 'fact', 'true', 'false',
]);

function isCapitalized(token: string): boolean {
  return /^[A-Z][A-Za-z0-9_-]*$/.test(token);
}

function hasInternalCapOrDigit(token: string): boolean {
  return /\d/.test(token) || /[A-Z]/.test(token.slice(1)) || /^[A-Z]{2,}$/.test(token);
}

export function extractEntities(text: string): ExtractedEntity[] {
  const seen = new Map<string, ExtractedEntity>();

  const pushEntity = (type: ExtractedEntity['type'], raw: string) => {
    const clean = raw.replace(/\s+/g, ' ').trim();
    if (clean.length < 2 || clean.length > 80) return;
    const normalized = clean.toLowerCase();
    if (GENERIC_SINGLE_TERMS.has(normalized)) return;
    if (!seen.has(normalized)) {
      seen.set(normalized, { type, text: clean, normalized });
    }
  };

  // 1. Quoted phrases
  const doubleRe = /"([^"]+)"/g;
  let m: RegExpExecArray | null;
  while ((m = doubleRe.exec(text)) !== null) {
    if (m[1]) pushEntity('QUOTED', m[1]);
  }
  const singleRe = /(?:^|[\s([{,;])'([^']+)'(?=[\s.,;:!?)\]]|$)/g;
  while ((m = singleRe.exec(text)) !== null) {
    if (m[1]) pushEntity('QUOTED', m[1]);
  }

  // 2. Dotted or slashed identifiers (api.github.com, owner/repo, foo.bar)
  const identRe = /\b[A-Za-z_][\w-]*(?:[./][A-Za-z0-9_][\w-]*)+/g;
  while ((m = identRe.exec(text)) !== null) {
    pushEntity('IDENTIFIER', m[0]);
  }

  // 3. CamelCase / PascalCase / ALLCAPS / alphanumeric tech tokens (PostgreSQL, Fastify, OAuth2, v17)
  const techRe = /\b(?:[A-Z][a-z]+[A-Z][A-Za-z0-9]*|[A-Z]{2,}[0-9]*|[a-z]+_[a-z0-9_]+)\b/g;
  while ((m = techRe.exec(text)) !== null) {
    pushEntity('TECH', m[0]);
  }

  // 4. Proper nouns & capitalized multi-word names (ignoring sentence-initial plain words)
  const tokens = text.match(/[A-Za-z_][\w-]*|[.,!?;:\n]/g) ?? [];
  let i = 0;
  while (i < tokens.length) {
    const tok = tokens[i]!;
    const atSentenceStart = i === 0 || ['.', '!', '?', ':', '\n'].includes(tokens[i - 1]!);
    if (isCapitalized(tok) && (!atSentenceStart || hasInternalCapOrDigit(tok))) {
      const span = [tok];
      let j = i + 1;
      while (j < tokens.length && isCapitalized(tokens[j]!)) {
        span.push(tokens[j]!);
        j += 1;
      }
      pushEntity('PROPER', span.join(' '));
      i = j;
      continue;
    }
    i += 1;
  }

  return Array.from(seen.values());
}

/**
 * Computes normalized entity overlap between query entities and candidate memory entities.
 * Returns a score in [0, 1] and the matched entity labels.
 */
export function computeEntityMatch(
  queryEntities: ExtractedEntity[],
  docEntities: ExtractedEntity[],
): { overlapScore: number; matched: string[] } {
  if (queryEntities.length === 0 || docEntities.length === 0) {
    return { overlapScore: 0, matched: [] };
  }

  const docNorms = docEntities.map((e) => e.normalized);
  const matched: string[] = [];
  let weightedHits = 0;

  for (const qe of queryEntities) {
    if (docNorms.includes(qe.normalized)) {
      weightedHits += 1.0;
      matched.push(qe.text);
      continue;
    }
    const partial = docNorms.some(
      (de) =>
        (de.length >= 4 && qe.normalized.includes(de)) ||
        (qe.normalized.length >= 4 && de.includes(qe.normalized)),
    );
    if (partial) {
      weightedHits += 0.6;
      matched.push(qe.text);
    }
  }

  const overlapScore = Math.min(1, weightedHits / Math.max(1, queryEntities.length));
  return { overlapScore, matched };
}
