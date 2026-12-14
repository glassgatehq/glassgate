/**
 * OAuth 2.1 / RFC 8252 §7.3 Redirect URI validation and matching helpers.
 *
 * Per RFC 8252 §7.3 (Loopback Interface Redirection) and MCP 2025-11-25 / 2026-07-28
 * Authorization, authorization servers MUST allow any valid port for loopback HTTP
 * redirect URIs (`127.0.0.1`, `[::1]`, `localhost`) so native CLI/desktop clients
 * using static Client ID Metadata Documents (CIMD) can bind ephemeral ports.
 *
 * Non-loopback redirect URIs always require exact byte-for-byte equality.
 * Token endpoint verification (`/oauth/token`) MUST still compare exact strings
 * against the `redirect_uri` recorded on the authorization code (RFC 6749 §4.1.3).
 */

const MAX_REDIRECT_URI_LENGTH = 2048;

function canonicalLoopbackHost(hostname: string): '127.0.0.1' | '[::1]' | 'localhost' | null {
  const lower = hostname.toLowerCase();
  if (lower === '127.0.0.1') return '127.0.0.1';
  if (lower === 'localhost') return 'localhost';
  if (lower === '::1' || lower === '[::1]') return '[::1]';
  return null;
}

function hasPathDotSegments(rawUrl: string, parsed: URL): boolean {
  const afterOrigin = rawUrl.slice(parsed.origin.length).split(/[?#]/)[0] ?? '';
  for (const seg of afterOrigin.split('/')) {
    const lower = seg.toLowerCase();
    if (lower === '.' || lower === '..' || lower === '%2e' || lower === '%2e%2e') {
      return true;
    }
  }
  return false;
}

function isValidPortString(port: string): boolean {
  if (port === '') return true;
  if (!/^\d{1,5}$/.test(port)) return false;
  const num = Number(port);
  return Number.isInteger(num) && num >= 1 && num <= 65535;
}

export function isAllowedOAuthRedirectUri(raw: string): boolean {
  if (!raw || raw.length > MAX_REDIRECT_URI_LENGTH || /\s/.test(raw)) return false;
  let u: URL;
  try {
    u = new URL(raw);
  } catch {
    return false;
  }
  if (u.username || u.password || u.hash) return false;
  if (u.protocol === 'https:') return true;
  if (u.protocol === 'http:' && canonicalLoopbackHost(u.hostname) !== null) {
    return isValidPortString(u.port);
  }
  if (raw === 'cursor://anysphere.cursor-mcp/oauth/callback') return true;
  if (u.protocol === 'vscode:' || u.protocol === 'vscode-insiders:') return true;
  return false;
}

/**
 * Matches a requested `redirect_uri` against a client's registered `redirect_uris`.
 *
 * - Exact string match always succeeds (provided the candidate has no fragment/credentials).
 * - For HTTP loopback URIs (`127.0.0.1`, `[::1]`, `localhost`), allows any valid port
 *   per RFC 8252 §7.3 while requiring exact scheme, identical loopback host (never
 *   cross-matching `localhost` with `127.0.0.1`), exact pathname (no dot-segments),
 *   and exact query string.
 * - For all non-loopback URIs (`https:`, custom IDE schemes), requires exact match.
 */
export function matchesRegisteredRedirectUri(
  registeredUris: readonly string[],
  candidate: string,
): boolean {
  if (!candidate || candidate.length > MAX_REDIRECT_URI_LENGTH || /\s/.test(candidate)) {
    return false;
  }

  let candidateUrl: URL;
  try {
    candidateUrl = new URL(candidate);
  } catch {
    return false;
  }
  if (candidateUrl.username || candidateUrl.password || candidateUrl.hash) {
    return false;
  }

  // 1. Exact string match (works for https:, custom schemes, and exact loopback URIs)
  if (registeredUris.includes(candidate)) {
    return true;
  }

  // 2. RFC 8252 §7.3 loopback dynamic-port match (HTTP loopback only)
  if (candidateUrl.protocol !== 'http:') return false;
  const candidateHost = canonicalLoopbackHost(candidateUrl.hostname);
  if (!candidateHost) return false;
  if (!isValidPortString(candidateUrl.port)) return false;
  if (hasPathDotSegments(candidate, candidateUrl)) return false;

  for (const registered of registeredUris) {
    if (!registered || registered.length > MAX_REDIRECT_URI_LENGTH) continue;
    let regUrl: URL;
    try {
      regUrl = new URL(registered);
    } catch {
      continue;
    }
    if (regUrl.protocol !== 'http:') continue;
    if (regUrl.username || regUrl.password || regUrl.hash) continue;
    if (canonicalLoopbackHost(regUrl.hostname) !== candidateHost) continue;
    if (hasPathDotSegments(registered, regUrl)) continue;
    if (regUrl.pathname !== candidateUrl.pathname) continue;
    if (regUrl.search !== candidateUrl.search) continue;
    return true;
  }

  return false;
}
