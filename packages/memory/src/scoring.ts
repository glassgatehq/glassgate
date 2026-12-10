/**
 * Multi-signal score fusion, focused excerpt builder, and token-budget packing.
 * Adapted from Mem0 OSS (Apache-2.0, github.com/mem0ai/mem0).
 */

import { lemmatizeTokens } from './lemmatization.js';

export const ENTITY_BOOST_WEIGHT = 0.5;
export const RECENCY_BOOST_WEIGHT = 0.15;
export const DECAY_STRENGTH_WEIGHT = 0.2;
export const TEMPORAL_BOOST_WEIGHT = 0.25;
export const PINNED_BOOST_WEIGHT = 0.15;

export function estimateTokens(text: string): number {
  return Math.max(1, Math.ceil(text.length / 4));
}

export function cosineSimilarity(a: number[], b: number[]): number {
  if (a.length === 0 || a.length !== b.length) return 0;
  let dot = 0;
  let normA = 0;
  let normB = 0;
  for (let i = 0; i < a.length; i++) {
    const av = a[i]!;
    const bv = b[i]!;
    dot += av * bv;
    normA += av * av;
    normB += bv * bv;
  }
  const denom = Math.sqrt(normA) * Math.sqrt(normB);
  if (denom === 0) return 0;
  return Math.max(0, Math.min(1, dot / denom));
}

/**
 * Extracts a focused excerpt around the highest-density query term / entity match
 * so compact retrieval returns only the most relevant window of a long memory.
 */
export function buildFocusedExcerpt(
  content: string,
  queryTerms: string[],
  matchedEntities: string[],
  maxChars = 360,
): string {
  const clean = content.trim();
  if (clean.length <= maxChars) return clean;

  const lines = clean.split('\n').filter((l) => l.trim().length > 0);
  if (lines.length === 0) return clean.slice(0, maxChars);

  const needles = [
    ...matchedEntities.map((e) => e.toLowerCase()),
    ...queryTerms.map((t) => t.toLowerCase()),
  ].filter(Boolean);

  let bestLineIdx = 0;
  let bestScore = -1;

  for (let i = 0; i < lines.length; i++) {
    const lower = lines[i]!.toLowerCase();
    let score = 0;
    for (const needle of needles) {
      if (lower.includes(needle)) score += needle.length > 4 ? 2 : 1;
    }
    if (score > bestScore) {
      bestScore = score;
      bestLineIdx = i;
    }
  }

  // Gather a tight window around the best matching line
  let excerpt = lines[bestLineIdx]!;
  let offset = 1;
  while (excerpt.length < maxChars && (bestLineIdx - offset >= 0 || bestLineIdx + offset < lines.length)) {
    if (bestLineIdx + offset < lines.length) {
      const nextLine = lines[bestLineIdx + offset]!;
      if (excerpt.length + nextLine.length + 1 <= maxChars) {
        excerpt = `${excerpt}\n${nextLine}`;
      } else {
        break;
      }
    }
    if (bestLineIdx - offset >= 0) {
      const prevLine = lines[bestLineIdx - offset]!;
      if (excerpt.length + prevLine.length + 1 <= maxChars) {
        excerpt = `${prevLine}\n${excerpt}`;
      } else {
        break;
      }
    }
    offset += 1;
  }

  if (excerpt.length <= maxChars) return excerpt;
  return `${excerpt.slice(0, maxChars - 3).trimEnd()}...`;
}

/**
 * Computes Jaccard similarity over lemmatized token sets for fast near-duplicate detection.
 */
export function computeTokenJaccard(textA: string, textB: string): number {
  const setA = new Set(lemmatizeTokens(textA));
  const setB = new Set(lemmatizeTokens(textB));
  if (setA.size === 0 || setB.size === 0) return 0;

  let intersection = 0;
  for (const t of setA) {
    if (setB.has(t)) intersection += 1;
  }
  const union = setA.size + setB.size - intersection;
  return union === 0 ? 0 : intersection / union;
}

/**
 * Combines Jaccard similarity with subset containment so a concise new fact
 * contained inside a longer existing memory is still recognized as related/duplicate.
 */
export function computeMemorySimilarity(textA: string, textB: string): number {
  const setA = new Set(lemmatizeTokens(textA));
  const setB = new Set(lemmatizeTokens(textB));
  if (setA.size === 0 || setB.size === 0) return 0;

  let intersection = 0;
  for (const t of setA) {
    if (setB.has(t)) intersection += 1;
  }
  const union = setA.size + setB.size - intersection;
  const jaccard = union === 0 ? 0 : intersection / union;
  const minSize = Math.min(setA.size, setB.size);
  const containment = minSize >= 3 ? intersection / minSize : 0;
  return Math.max(jaccard, containment * 0.8);
}

/**
 * Computes a gentle recency factor in [0, 1] with a 30-day half-life.
 */
export function computeRecencyScore(updatedAt: Date, nowMs = Date.now()): number {
  const ageDays = Math.max(0, (nowMs - updatedAt.getTime()) / 86_400_000);
  return 1 / (1 + ageDays / 30);
}

/**
 * Ebbinghaus-inspired memory decay + recall reinforcement (Mem0 v3 pattern):
 * Pinned core memories never decay (1.0). Frequently recalled memories retain
 * high strength longer (half-life scales with recall_count).
 */
export function computeMemoryStrength(input: {
  updatedAt: Date;
  lastRecalledAt?: Date | null;
  recallCount?: number;
  pinned?: boolean;
  nowMs?: number;
}): number {
  if (input.pinned) return 1;
  const nowMs = input.nowMs ?? Date.now();
  const anchorDate =
    input.lastRecalledAt && input.lastRecalledAt.getTime() > input.updatedAt.getTime()
      ? input.lastRecalledAt
      : input.updatedAt;
  const ageDays = Math.max(0, (nowMs - anchorDate.getTime()) / 86_400_000);
  const recalls = Math.max(0, input.recallCount ?? 0);
  const halfLifeDays = 30 + recalls * 15;
  return Math.exp(-ageDays / halfLifeDays);
}

/**
 * Scores how well a memory matches the query's temporal intent ("current" vs "past" vs "recent").
 */
export function computeTemporalScore(input: {
  intent: 'current' | 'past' | 'recent' | 'neutral';
  isSuperseded: boolean;
  updatedAt: Date;
  eventDate?: Date | null;
  nowMs?: number;
}): number {
  if (input.intent === 'neutral') return input.isSuperseded ? 0.2 : 0.6;
  const nowMs = input.nowMs ?? Date.now();
  const refDate = input.eventDate ?? input.updatedAt;
  const ageDays = Math.max(0, (nowMs - refDate.getTime()) / 86_400_000);

  if (input.intent === 'current') {
    if (input.isSuperseded) return 0;
    return 1 / (1 + ageDays / 60);
  }
  if (input.intent === 'recent') {
    if (input.isSuperseded) return 0.1;
    return Math.exp(-ageDays / 14);
  }
  // 'past' intent: superseded or older historical facts get elevated rather than hidden
  return input.isSuperseded ? 1 : Math.min(1, 0.35 + ageDays / 120);
}
