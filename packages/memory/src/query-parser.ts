/**
 * Structured query operator parser for Memory Vaults v2 (inspired by better-memory-mcp).
 * Supports inline operators without breaking natural-language queries:
 *   +required / +"exact phrase"
 *   -excluded / -"excluded phrase"
 *   type:working | type:core | type:semantic | type:episodic
 *   entity:PostgreSQL | entity:"Billing Worker"
 *   before:2026-05-01 | after:2026-01-01 | asof:2026-03-15
 */

import type { MemoryType } from '@glassgate/contracts';

export interface ParsedMemoryQuery {
  rawQuery: string;
  freeText: string;
  requiredTerms: string[];
  excludedTerms: string[];
  types: MemoryType[];
  entities: string[];
  beforeIso: string | null;
  afterIso: string | null;
  asOfIso: string | null;
}

const VALID_TYPES = new Set<MemoryType>(['working', 'core', 'semantic', 'episodic']);

function parseIsoDateBound(raw: string, endOfDay = false): string | null {
  const trimmed = raw.trim();
  if (/^\d{4}-\d{2}-\d{2}$/.test(trimmed)) {
    const d = new Date(`${trimmed}T${endOfDay ? '23:59:59.999' : '00:00:00.000'}Z`);
    return Number.isNaN(d.getTime()) ? null : d.toISOString();
  }
  const d = new Date(trimmed);
  return Number.isNaN(d.getTime()) ? null : d.toISOString();
}

export function parseStructuredMemoryQuery(rawQuery: string): ParsedMemoryQuery {
  const requiredTerms: string[] = [];
  const excludedTerms: string[] = [];
  const types: MemoryType[] = [];
  const entities: string[] = [];
  let beforeIso: string | null = null;
  let afterIso: string | null = null;
  let asOfIso: string | null = null;

  // Tokenize preserving quoted spans and prefixed operators
  const tokenRe = /([+-]?(?:[a-zA-Z]+:)?(?:"[^"]+"|\S+))/g;
  const freeParts: string[] = [];
  let match: RegExpExecArray | null;

  while ((match = tokenRe.exec(rawQuery)) !== null) {
    const token = match[1]!;

    // Field prefixes: type:, entity:, before:, after:, asof:
    const fieldMatch = token.match(/^(type|entity|before|after|asof):(?:"([^"]+)"|(\S+))$/i);
    if (fieldMatch) {
      const key = fieldMatch[1]!.toLowerCase();
      const val = (fieldMatch[2] ?? fieldMatch[3] ?? '').trim();
      if (!val) continue;

      if (key === 'type') {
        const lowerType = val.toLowerCase() as MemoryType;
        if (VALID_TYPES.has(lowerType) && !types.includes(lowerType)) {
          types.push(lowerType);
        }
        continue;
      }
      if (key === 'entity') {
        entities.push(val);
        continue;
      }
      if (key === 'before') {
        beforeIso = parseIsoDateBound(val, true);
        continue;
      }
      if (key === 'after') {
        afterIso = parseIsoDateBound(val, false);
        continue;
      }
      if (key === 'asof') {
        asOfIso = parseIsoDateBound(val, true);
        continue;
      }
    }

    // +required / +"exact phrase"
    const reqMatch = token.match(/^\+(?:"([^"]+)"|(\S+))$/);
    if (reqMatch) {
      const val = (reqMatch[1] ?? reqMatch[2] ?? '').trim();
      if (val.length >= 2) {
        requiredTerms.push(val.toLowerCase());
        freeParts.push(val);
      }
      continue;
    }

    // -excluded / -"excluded phrase"
    const exclMatch = token.match(/^-(?:"([^"]+)"|(\S+))$/);
    if (exclMatch) {
      const val = (exclMatch[1] ?? exclMatch[2] ?? '').trim();
      if (val.length >= 2) {
        excludedTerms.push(val.toLowerCase());
      }
      continue;
    }

    freeParts.push(token);
  }

  const freeText = freeParts.join(' ').trim();
  return {
    rawQuery,
    freeText,
    requiredTerms,
    excludedTerms,
    types,
    entities,
    beforeIso,
    afterIso,
    asOfIso,
  };
}

export function matchesStructuredTermConstraints(
  haystackLower: string,
  parsed: Pick<ParsedMemoryQuery, 'requiredTerms' | 'excludedTerms'>,
): boolean {
  for (const req of parsed.requiredTerms) {
    if (!haystackLower.includes(req)) return false;
  }
  for (const excl of parsed.excludedTerms) {
    if (haystackLower.includes(excl)) return false;
  }
  return true;
}
