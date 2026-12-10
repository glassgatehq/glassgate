/**
 * Tokenization, stop-word filtering, and English lemmatization for BM25 retrieval.
 * Adapted from Mem0 OSS (Apache-2.0, github.com/mem0ai/mem0) with zero external runtime deps.
 */

const STOP_WORDS: Set<string> = new Set([
  'a', 'about', 'above', 'after', 'again', 'against', 'all', 'am', 'an', 'and',
  'any', 'are', 'aren', 'as', 'at', 'be', 'because', 'been', 'before', 'being',
  'below', 'between', 'both', 'but', 'by', 'can', 'could', 'did', 'do', 'does',
  'doing', 'don', 'down', 'during', 'each', 'few', 'for', 'from', 'further',
  'get', 'got', 'had', 'has', 'have', 'having', 'he', 'her', 'here', 'hers',
  'herself', 'him', 'himself', 'his', 'how', 'i', 'if', 'in', 'into', 'is',
  'it', 'its', 'itself', 'just', 'me', 'might', 'more', 'most', 'must', 'my',
  'myself', 'no', 'nor', 'not', 'of', 'off', 'on', 'once', 'only', 'or',
  'other', 'ought', 'our', 'ours', 'ourselves', 'out', 'over', 'own', 'same',
  'shall', 'she', 'should', 'so', 'some', 'such', 'than', 'that', 'the',
  'their', 'theirs', 'them', 'themselves', 'then', 'there', 'these', 'they',
  'this', 'those', 'through', 'to', 'too', 'under', 'until', 'up', 'very',
  'was', 'we', 'were', 'what', 'when', 'where', 'which', 'while', 'who',
  'whom', 'why', 'will', 'with', 'would', 'you', 'your', 'yours', 'yourself',
  'yourselves',
]);

export function simpleStem(word: string): string {
  if (word.length <= 3) return word;
  let w = word;

  if (w.endsWith('ies') && w.length > 4) {
    w = w.slice(0, -3) + 'i';
  } else if (w.endsWith('sses')) {
    w = w.slice(0, -2);
  } else if (w.endsWith('ness') && w.length > 5) {
    w = w.slice(0, -4);
  } else if (w.endsWith('ment') && w.length > 5) {
    w = w.slice(0, -4);
  } else if (w.endsWith('ation') && w.length > 6) {
    w = w.slice(0, -5) + 'e';
  } else if (w.endsWith('ting') && w.length > 5) {
    w = w.slice(0, -3);
  } else if (w.endsWith('ing') && w.length > 5) {
    w = w.slice(0, -3);
  } else if (w.endsWith('ed') && w.length > 4) {
    w = w.slice(0, -2);
  } else if (w.endsWith('ly') && w.length > 4) {
    w = w.slice(0, -2);
  } else if (w.endsWith('er') && w.length > 4) {
    w = w.slice(0, -2);
  } else if (w.endsWith('est') && w.length > 4) {
    w = w.slice(0, -3);
  } else if (w.endsWith('es') && w.length > 4 && !w.endsWith('ses')) {
    w = w.slice(0, -2);
  } else if (w.endsWith('s') && !w.endsWith('ss') && !w.endsWith('us') && w.length > 3) {
    w = w.slice(0, -1);
  }

  return w;
}

/**
 * Tokenize and stem text into normalized tokens for BM25 scoring.
 * Keeps both original and stemmed forms for -ing words to resolve noun/verb ambiguity.
 */
export function lemmatizeTokens(text: string): string[] {
  const lower = text.toLowerCase();
  const words = lower.match(/[a-z0-9]+/g);
  if (!words) return [];

  const tokens: string[] = [];
  for (const word of words) {
    if (STOP_WORDS.has(word)) continue;
    const stemmed = simpleStem(word);
    if (stemmed && /^[a-z0-9]+$/.test(stemmed)) {
      tokens.push(stemmed);
    }
    if (word.endsWith('ing') && word !== stemmed && /^[a-z0-9]+$/.test(word)) {
      tokens.push(word);
    }
  }
  return tokens;
}

export function lemmatizeForBm25(text: string): string {
  return lemmatizeTokens(text).join(' ');
}
