/**
 * Optional, privacy-safe embedding provider for Glassgate Memory.
 * Only executes outbound embedding requests when explicitly configured via env:
 *   GLASSGATE_EMBEDDING_URL (e.g. local Ollama http://127.0.0.1:11434/v1/embeddings)
 *   or GLASSGATE_EMBEDDING_API_KEY / OPENAI_API_KEY
 * Defaults to disabled so local / air-gapped instances make zero external requests.
 */

export interface EmbeddingConfig {
  url: string;
  apiKey?: string;
  model: string;
}

export function getOptionalEmbeddingConfig(): EmbeddingConfig | null {
  const customUrl = process.env.GLASSGATE_EMBEDDING_URL?.trim();
  const apiKey = (process.env.GLASSGATE_EMBEDDING_API_KEY ?? process.env.OPENAI_API_KEY)?.trim();
  if (!customUrl && !apiKey) return null;

  return {
    url: customUrl || 'https://api.openai.com/v1/embeddings',
    apiKey: apiKey || undefined,
    model: process.env.GLASSGATE_EMBEDDING_MODEL?.trim() || 'text-embedding-3-small',
  };
}

export async function generateOptionalEmbedding(text: string): Promise<{
  model: string;
  vector: number[];
} | null> {
  const cfg = getOptionalEmbeddingConfig();
  if (!cfg) return null;

  try {
    const headers: Record<string, string> = { 'Content-Type': 'application/json' };
    if (cfg.apiKey) headers.Authorization = `Bearer ${cfg.apiKey}`;

    const res = await fetch(cfg.url, {
      method: 'POST',
      headers,
      body: JSON.stringify({ model: cfg.model, input: text.slice(0, 8000) }),
      signal: AbortSignal.timeout(3000),
    });
    if (!res.ok) return null;
    const json = (await res.json()) as { data?: Array<{ embedding?: number[] }> };
    const vec = json.data?.[0]?.embedding;
    if (!Array.isArray(vec) || vec.length === 0) return null;
    return { model: cfg.model, vector: vec };
  } catch {
    return null;
  }
}
