/**
 * Optional, privacy-safe embedding provider for Glassgate Memory Vaults v2.
 * Speaks standard OpenAI-compatible POST /v1/embeddings — works identically with:
 *   1. Built-in local CPU sidecar (apps/memory-inference -> http://memory-inference:8091/v1/embeddings)
 *   2. Local Ollama (http://127.0.0.1:11434/v1/embeddings, e.g. qwen3-embedding:0.6b or nomic-embed-text)
 *   3. Cloud BYOK APIs (OpenAI text-embedding-3-small, Voyage, etc.)
 *
 * Set GLASSGATE_EMBEDDING_URL=disabled to run strictly in FTS + Knowledge Graph mode.
 * Defaults to disabled when neither GLASSGATE_EMBEDDING_URL nor an API key is configured
 * so native unit tests and air-gapped local setups make zero unintended external calls.
 */

export interface EmbeddingConfig {
  url: string;
  apiKey?: string;
  model: string;
  dimensions?: number;
}

export type EmbeddingRole = 'query' | 'document';

export function isExplicitlyDisabled(raw: string | undefined): boolean {
  if (!raw) return false;
  const v = raw.trim().toLowerCase();
  return v === 'disabled' || v === 'off' || v === 'none' || v === 'false' || v === '0';
}

export function getOptionalEmbeddingConfig(): EmbeddingConfig | null {
  const rawUrl = process.env.GLASSGATE_EMBEDDING_URL?.trim();
  if (isExplicitlyDisabled(rawUrl)) return null;

  const apiKey = (process.env.GLASSGATE_EMBEDDING_API_KEY ?? process.env.OPENAI_API_KEY)?.trim();
  if (!rawUrl && !apiKey) return null;

  const defaultModel = rawUrl
    ? 'Snowflake/snowflake-arctic-embed-m-v2.0'
    : 'text-embedding-3-small';
  const model = process.env.GLASSGATE_EMBEDDING_MODEL?.trim() || defaultModel;

  const rawDims = process.env.GLASSGATE_EMBEDDING_DIMENSIONS?.trim();
  const parsedDims = rawDims ? Number.parseInt(rawDims, 10) : NaN;
  const dimensions =
    Number.isFinite(parsedDims) && parsedDims >= 32 && parsedDims <= 4096
      ? parsedDims
      : undefined;

  return {
    url: rawUrl || 'https://api.openai.com/v1/embeddings',
    apiKey: apiKey || undefined,
    model,
    dimensions,
  };
}

/**
 * Applies model-family asymmetric query/document prefixes to improve retrieval recall
 * for Snowflake Arctic v2, Nomic Embed, Qwen3-Embedding, and E5 model families.
 */
export function applyEmbeddingRolePrefix(
  text: string,
  model: string,
  role: EmbeddingRole,
): string {
  const m = model.toLowerCase();
  const trimmed = text.trim();
  if (!trimmed) return trimmed;

  if (m.includes('arctic-embed')) {
    return role === 'query' && !trimmed.startsWith('query:')
      ? `query: ${trimmed}`
      : trimmed;
  }
  if (m.includes('nomic-embed')) {
    const prefix = role === 'query' ? 'search_query: ' : 'search_document: ';
    return trimmed.startsWith(prefix) ? trimmed : `${prefix}${trimmed}`;
  }
  if (m.includes('qwen3-embedding')) {
    return role === 'query'
      ? `Instruct: Given a memory query, retrieve relevant memories\nQuery: ${trimmed}`
      : trimmed;
  }
  if (m.includes('e5-')) {
    const prefix = role === 'query' ? 'query: ' : 'passage: ';
    return trimmed.startsWith(prefix) ? trimmed : `${prefix}${trimmed}`;
  }
  return trimmed;
}

export function formatPgVectorLiteral(vector: number[]): string {
  return `[${vector.map((n) => (Number.isFinite(n) ? Number(n.toFixed(6)) : 0)).join(',')}]`;
}

export async function generateOptionalEmbeddingsBatch(
  texts: string[],
  options?: { role?: EmbeddingRole; timeoutMs?: number },
): Promise<{
  model: string;
  vectors: number[][];
} | null> {
  const cfg = getOptionalEmbeddingConfig();
  if (!cfg || texts.length === 0) return null;

  const role = options?.role ?? 'document';
  const prepared = texts.map((t) => applyEmbeddingRolePrefix(t.slice(0, 8000), cfg.model, role));

  try {
    const headers: Record<string, string> = { 'Content-Type': 'application/json' };
    if (cfg.apiKey) headers.Authorization = `Bearer ${cfg.apiKey}`;

    const body: Record<string, unknown> = {
      model: cfg.model,
      input: prepared.length === 1 ? prepared[0] : prepared,
    };
    if (cfg.dimensions) {
      body.dimensions = cfg.dimensions;
    }

    const res = await fetch(cfg.url, {
      method: 'POST',
      headers,
      body: JSON.stringify(body),
      signal: AbortSignal.timeout(options?.timeoutMs ?? 6000),
    });
    if (!res.ok) return null;

    const json = (await res.json()) as {
      model?: string;
      data?: Array<{ index?: number; embedding?: number[] }>;
    };
    if (!Array.isArray(json.data) || json.data.length !== prepared.length) {
      return null;
    }

    const sorted = [...json.data].sort((a, b) => (a.index ?? 0) - (b.index ?? 0));
    const vectors: number[][] = [];
    for (const item of sorted) {
      if (!Array.isArray(item.embedding) || item.embedding.length === 0) return null;
      vectors.push(item.embedding);
    }

    return {
      model: json.model || cfg.model,
      vectors,
    };
  } catch {
    return null;
  }
}

export async function generateOptionalEmbedding(
  text: string,
  options?: { role?: EmbeddingRole; timeoutMs?: number },
): Promise<{
  model: string;
  vector: number[];
} | null> {
  const batch = await generateOptionalEmbeddingsBatch([text], options);
  if (!batch || !batch.vectors[0]) return null;
  return { model: batch.model, vector: batch.vectors[0] };
}
