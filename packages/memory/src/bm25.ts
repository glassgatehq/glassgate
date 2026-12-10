/**
 * BM25 ranking & query-length-adaptive sigmoid normalization.
 * Adapted from Mem0 OSS (Apache-2.0, github.com/mem0ai/mem0).
 */

export class BM25Scorer {
  private readonly documents: string[][];
  private readonly k1: number;
  private readonly b: number;
  private readonly avgDocLength: number;
  private readonly docLengths: number[];
  private readonly idf: Map<string, number>;

  constructor(documents: string[][], k1 = 1.5, b = 0.75) {
    this.documents = documents;
    this.k1 = k1;
    this.b = b;
    this.docLengths = documents.map((d) => d.length);
    const totalLen = this.docLengths.reduce((acc, n) => acc + n, 0);
    this.avgDocLength = documents.length > 0 ? Math.max(1, totalLen / documents.length) : 1;
    this.idf = new Map();
    this.computeIdf();
  }

  private computeIdf() {
    const nDocs = this.documents.length;
    if (nDocs === 0) return;

    const docFreq = new Map<string, number>();
    for (const doc of this.documents) {
      const unique = new Set(doc);
      for (const term of unique) {
        docFreq.set(term, (docFreq.get(term) ?? 0) + 1);
      }
    }

    for (const [term, freq] of docFreq) {
      this.idf.set(term, Math.log((nDocs - freq + 0.5) / (freq + 0.5) + 1));
    }
  }

  scoreDocument(queryTerms: string[], docIndex: number): number {
    const doc = this.documents[docIndex];
    if (!doc || doc.length === 0 || queryTerms.length === 0) return 0;

    const tfMap = new Map<string, number>();
    for (const t of doc) {
      tfMap.set(t, (tfMap.get(t) ?? 0) + 1);
    }

    const docLen = this.docLengths[docIndex] ?? 0;
    let total = 0;

    for (const term of queryTerms) {
      const tf = tfMap.get(term) ?? 0;
      if (tf === 0) continue;
      const idf = this.idf.get(term) ?? 0;
      total +=
        (idf * tf * (this.k1 + 1)) /
        (tf + this.k1 * (1 - this.b + (this.b * docLen) / this.avgDocLength));
    }
    return total;
  }
}

export function getBm25Params(queryTermsCount: number): [number, number] {
  const n = Math.max(1, queryTermsCount);
  if (n <= 3) return [3.2, 0.75];
  if (n <= 6) return [4.8, 0.65];
  if (n <= 9) return [6.5, 0.55];
  if (n <= 15) return [8.5, 0.5];
  return [10.5, 0.5];
}

export function normalizeBm25(rawScore: number, midpoint: number, steepness: number): number {
  if (rawScore <= 0) return 0;
  return 1 / (1 + Math.exp(-steepness * (rawScore - midpoint)));
}
