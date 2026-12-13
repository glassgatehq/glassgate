/**
 * Optional local/external Cross-Encoder Reranker client for Glassgate Memory Vaults v2.
 * Speaks POST /v1/rerank (compatible with apps/memory-inference hs-rerank-1, Cohere, Jina, Voyage, TEI).
 * Always fails open to RRF ranking when disabled, unconfigured, or unreachable.
 */

import { getOptionalEmbeddingConfig, isExplicitlyDisabled } from './embeddings.js';

export interface RerankerConfig {
  url: string;
  apiKey?: string;
  model: string;
}

export function getOptionalRerankerConfig(): RerankerConfig | null {
  const rawUrl = process.env.GLASSGATE_RERANK_URL?.trim();
  if (isExplicitlyDisabled(rawUrl)) return null;
  if (!rawUrl) return null;

  return {
    url: rawUrl,
    apiKey: process.env.GLASSGATE_RERANK_API_KEY?.trim() || undefined,
    model: process.env.GLASSGATE_RERANK_MODEL?.trim() || 'hindsight-ai/hs-rerank-1',
  };
}

export interface RerankCandidateInput {
  memoryType: string;
  title: string;
  content: string;
  validFrom?: string | null;
  isSuperseded?: boolean;
}

/**
 * Formats temporal and memory-type metadata directly into the cross-encoder input
 * (Hindsight TEMPR pattern) so the reranker can weigh recency, validity, and negation cues.
 */
export function formatRerankDocument(item: RerankCandidateInput): string {
  const datePart = item.validFrom ? item.validFrom.slice(0, 10) : 'unknown';
  const statusPart = item.isSuperseded ? 'superseded' : 'current';
  const body = item.content.slice(0, 1500);
  return `[type=${item.memoryType} | valid_from=${datePart} | status=${statusPart}] ${item.title}\n${body}`;
}

export async function rerankOptionalCandidates(
  query: string,
  candidates: RerankCandidateInput[],
  options?: { timeoutMs?: number },
): Promise<{
  model: string;
  scoresByIndex: Map<number, number>;
} | null> {
  const cfg = getOptionalRerankerConfig();
  if (!cfg || candidates.length === 0) return null;

  try {
    const headers: Record<string, string> = { 'Content-Type': 'application/json' };
    if (cfg.apiKey) headers.Authorization = `Bearer ${cfg.apiKey}`;

    const documents = candidates.map(formatRerankDocument);
    const res = await fetch(cfg.url, {
      method: 'POST',
      headers,
      body: JSON.stringify({
        model: cfg.model,
        query: query.slice(0, 2000),
        documents,
        top_n: documents.length,
      }),
      signal: AbortSignal.timeout(options?.timeoutMs ?? 4000),
    });
    if (!res.ok) return null;

    const json = (await res.json()) as {
      model?: string;
      results?: Array<{ index?: number; relevance_score?: number; score?: number }>;
    };
    if (!Array.isArray(json.results) || json.results.length === 0) return null;

    const scoresByIndex = new Map<number, number>();
    for (const r of json.results) {
      if (typeof r.index !== 'number') continue;
      const raw = typeof r.relevance_score === 'number' ? r.relevance_score : r.score;
      if (typeof raw === 'number' && Number.isFinite(raw)) {
        scoresByIndex.set(r.index, Math.max(0, Math.min(1, raw)));
      }
    }
    if (scoresByIndex.size === 0) return null;

    return {
      model: json.model || cfg.model,
      scoresByIndex,
    };
  } catch {
    return null;
  }
}

export async function probeMemoryInferenceHealth(): Promise<{
  embeddings: {
    configured: boolean;
    disabled: boolean;
    url: string | null;
    model: string | null;
    healthy: boolean;
    dimensions: number | null;
  };
  reranker: {
    configured: boolean;
    disabled: boolean;
    url: string | null;
    model: string | null;
    healthy: boolean;
  };
}> {
  const rawEmb = process.env.GLASSGATE_EMBEDDING_URL?.trim();
  const rawRerank = process.env.GLASSGATE_RERANK_URL?.trim();
  const embCfg = getOptionalEmbeddingConfig();
  const rerankCfg = getOptionalRerankerConfig();

  const probeHealthUrl = async (endpointUrl: string): Promise<{ ok: boolean; dimensions?: number }> => {
    try {
      const u = new URL(endpointUrl);
      const healthUrl = `${u.origin}/healthz`;
      const res = await fetch(healthUrl, { signal: AbortSignal.timeout(2000) });
      if (!res.ok) return { ok: false };
      const data = (await res.json().catch(() => ({}))) as { embedding_dimensions?: number };
      return { ok: true, dimensions: data.embedding_dimensions };
    } catch {
      return { ok: false };
    }
  };

  let embHealthy = false;
  let embDims: number | null = embCfg?.dimensions ?? null;
  if (embCfg) {
    if (embCfg.url.includes('api.openai.com')) {
      embHealthy = Boolean(embCfg.apiKey);
      embDims = embDims ?? 1536;
    } else {
      const p = await probeHealthUrl(embCfg.url);
      embHealthy = p.ok;
      if (p.dimensions) embDims = p.dimensions;
    }
  }

  let rerankHealthy = false;
  if (rerankCfg) {
    const p = await probeHealthUrl(rerankCfg.url);
    rerankHealthy = p.ok;
  }

  return {
    embeddings: {
      configured: Boolean(embCfg),
      disabled: isExplicitlyDisabled(rawEmb),
      url: embCfg?.url ?? null,
      model: embCfg?.model ?? null,
      healthy: embHealthy,
      dimensions: embDims,
    },
    reranker: {
      configured: Boolean(rerankCfg),
      disabled: isExplicitlyDisabled(rawRerank),
      url: rerankCfg?.url ?? null,
      model: rerankCfg?.model ?? null,
      healthy: rerankHealthy,
    },
  };
}
