/**
 * Validates an external OAuth authorization URL before browser navigation or
 * rendering in an anchor `href`. Rejects `javascript:`, `data:`, `vbscript:`,
 * embedded URL credentials, and plaintext `http:` (except loopback during local
 * development on localhost / 127.0.0.1).
 */
export function sanitizeOAuthAuthorizeUrl(rawUrl: string | null | undefined): string | null {
  if (!rawUrl || typeof rawUrl !== 'string') return null;
  const trimmed = rawUrl.trim();
  if (!trimmed) return null;
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    return null;
  }
  if (parsed.username || parsed.password) {
    return null;
  }
  if (parsed.protocol === 'https:') {
    return parsed.toString();
  }
  if (parsed.protocol === 'http:') {
    const targetHost = parsed.hostname.toLowerCase();
    const isTargetLoopback = targetHost === 'localhost' || targetHost === '127.0.0.1';
    const pageHost = typeof window !== 'undefined' ? window.location.hostname.toLowerCase() : '';
    const isPageLoopback = pageHost === 'localhost' || pageHost === '127.0.0.1';
    if (isTargetLoopback && isPageLoopback) {
      return parsed.toString();
    }
  }
  return null;
}
