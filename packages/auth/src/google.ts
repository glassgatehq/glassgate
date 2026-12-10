import crypto from 'node:crypto';
import { createLocalJWKSet, decodeProtectedHeader, jwtVerify, type JSONWebKeySet } from 'jose';
import { z } from 'zod';
import { constantTimeEqualHex } from './tokens.js';

export const GOOGLE_OAUTH_AUTHORIZE_URL = 'https://accounts.google.com/o/oauth2/v2/auth';
export const GOOGLE_OAUTH_TOKEN_URL = 'https://oauth2.googleapis.com/token';
export const GOOGLE_OIDC_JWKS_URL = 'https://www.googleapis.com/oauth2/v3/certs';

const EmailSchema = z.string().trim().toLowerCase().email().max(254);

export type GoogleAuthErrorCode =
  | 'GOOGLE_TOKEN_EXCHANGE_FAILED'
  | 'GOOGLE_ID_TOKEN_INVALID'
  | 'GOOGLE_EMAIL_UNVERIFIED';

export class GoogleAuthError extends Error {
  readonly code: GoogleAuthErrorCode;

  constructor(code: GoogleAuthErrorCode, message: string) {
    super(message);
    this.name = 'GoogleAuthError';
    this.code = code;
  }
}

export interface VerifiedGoogleIdentity {
  sub: string;
  email: string;
  displayName: string;
  hostedDomain?: string;
}

export function createPkceChallenge(verifier: string): string {
  return crypto.createHash('sha256').update(verifier, 'ascii').digest('base64url');
}

export function createGoogleAuthUrl(params: {
  clientId: string;
  redirectUri: string;
  state: string;
  nonce: string;
  codeChallenge: string;
  prompt?: 'select_account' | 'login' | 'consent';
  loginHint?: string;
  maxAge?: number;
}): string {
  const url = new URL(GOOGLE_OAUTH_AUTHORIZE_URL);
  url.searchParams.set('response_type', 'code');
  url.searchParams.set('client_id', params.clientId);
  url.searchParams.set('redirect_uri', params.redirectUri);
  url.searchParams.set('scope', 'openid email profile');
  url.searchParams.set('state', params.state);
  url.searchParams.set('nonce', params.nonce);
  url.searchParams.set('code_challenge', params.codeChallenge);
  url.searchParams.set('code_challenge_method', 'S256');
  if (params.prompt) {
    url.searchParams.set('prompt', params.prompt);
  }
  if (params.loginHint) {
    url.searchParams.set('login_hint', params.loginHint);
  }
  if (typeof params.maxAge === 'number' && Number.isFinite(params.maxAge)) {
    url.searchParams.set('max_age', String(Math.max(0, Math.floor(params.maxAge))));
  }
  return url.toString();
}

const jwksCacheByFetch = new WeakMap<typeof fetch, { jwks: JSONWebKeySet; expiresAt: number }>();

function parseMaxAgeSeconds(cacheControl: string | null): number {
  if (!cacheControl) return 300;
  const match = /max-age=(\d+)/i.exec(cacheControl);
  if (!match?.[1]) return 300;
  const parsed = Number(match[1]);
  if (!Number.isFinite(parsed)) return 300;
  return Math.max(60, Math.min(3600, parsed));
}

async function fetchGoogleJwks(fetchFn: typeof fetch, forceRefresh = false): Promise<JSONWebKeySet> {
  const cached = jwksCacheByFetch.get(fetchFn);
  if (!forceRefresh && cached && cached.expiresAt > Date.now()) {
    return cached.jwks;
  }

  const res = await fetchFn(GOOGLE_OIDC_JWKS_URL, {
    method: 'GET',
    headers: { Accept: 'application/json' },
    redirect: 'manual',
    signal: AbortSignal.timeout(10_000),
  });
  if (res.status >= 300 && res.status < 400) {
    throw new GoogleAuthError('GOOGLE_ID_TOKEN_INVALID', 'Unexpected redirect fetching Google signing keys.');
  }
  if (!res.ok) {
    throw new GoogleAuthError('GOOGLE_ID_TOKEN_INVALID', `Failed to fetch Google signing keys (HTTP ${res.status}).`);
  }
  const body = (await res.json()) as Partial<JSONWebKeySet>;
  if (!body || !Array.isArray(body.keys) || body.keys.length === 0) {
    throw new GoogleAuthError('GOOGLE_ID_TOKEN_INVALID', 'Google signing key set is empty.');
  }
  const jwks: JSONWebKeySet = { keys: body.keys };
  const ttlSec = parseMaxAgeSeconds(res.headers.get('cache-control'));
  jwksCacheByFetch.set(fetchFn, {
    jwks,
    expiresAt: Date.now() + ttlSec * 1000,
  });
  return jwks;
}

export async function verifyGoogleIdToken(params: {
  idToken: string;
  clientId: string;
  expectedNonce: string;
  fetchImpl?: typeof fetch;
}): Promise<VerifiedGoogleIdentity> {
  const fetchFn = params.fetchImpl ?? fetch;

  let header: ReturnType<typeof decodeProtectedHeader>;
  try {
    header = decodeProtectedHeader(params.idToken);
  } catch {
    throw new GoogleAuthError('GOOGLE_ID_TOKEN_INVALID', 'Malformed Google ID token header.');
  }

  if (header.alg !== 'RS256' && header.alg !== 'ES256') {
    throw new GoogleAuthError('GOOGLE_ID_TOKEN_INVALID', 'Unsupported Google ID token signature algorithm.');
  }

  let jwks = await fetchGoogleJwks(fetchFn, false);
  if (header.kid && !jwks.keys.some((k) => k.kid === header.kid)) {
    jwks = await fetchGoogleJwks(fetchFn, true);
  }

  let payload: Record<string, unknown>;
  try {
    const verified = await jwtVerify(params.idToken, createLocalJWKSet(jwks), {
      issuer: ['https://accounts.google.com', 'accounts.google.com'],
      audience: params.clientId,
      algorithms: ['RS256', 'ES256'],
      clockTolerance: 30,
    });
    payload = verified.payload as Record<string, unknown>;
  } catch (err) {
    throw new GoogleAuthError(
      'GOOGLE_ID_TOKEN_INVALID',
      err instanceof Error ? `Invalid Google ID token: ${err.message}` : 'Invalid Google ID token.',
    );
  }

  if (payload.azp !== undefined && payload.azp !== params.clientId) {
    throw new GoogleAuthError('GOOGLE_ID_TOKEN_INVALID', 'Google ID token authorized party mismatch.');
  }

  if (typeof payload.nonce !== 'string' || !constantTimeEqualHex(payload.nonce, params.expectedNonce)) {
    throw new GoogleAuthError('GOOGLE_ID_TOKEN_INVALID', 'Google ID token nonce mismatch.');
  }

  if (typeof payload.sub !== 'string' || payload.sub.trim().length === 0 || payload.sub.length > 255) {
    throw new GoogleAuthError('GOOGLE_ID_TOKEN_INVALID', 'Google ID token is missing a valid subject.');
  }

  if (payload.email_verified !== true) {
    throw new GoogleAuthError(
      'GOOGLE_EMAIL_UNVERIFIED',
      'Your Google account email address must be verified before signing in.',
    );
  }

  const parsedEmail = EmailSchema.safeParse(payload.email);
  if (!parsedEmail.success) {
    throw new GoogleAuthError('GOOGLE_ID_TOKEN_INVALID', 'Google ID token did not contain a valid email address.');
  }

  const email = parsedEmail.data;
  const rawName =
    typeof payload.name === 'string' && payload.name.trim()
      ? payload.name.trim()
      : typeof payload.given_name === 'string' && payload.given_name.trim()
        ? payload.given_name.trim()
        : email.split('@')[0]!;
  const displayName = rawName.slice(0, 100);
  const hostedDomain =
    typeof payload.hd === 'string' && payload.hd.trim() ? payload.hd.trim().toLowerCase() : undefined;

  return {
    sub: payload.sub.trim(),
    email,
    displayName,
    ...(hostedDomain ? { hostedDomain } : {}),
  };
}

export async function exchangeAndVerifyGoogleCode(params: {
  code: string;
  codeVerifier: string;
  redirectUri: string;
  clientId: string;
  clientSecret: string;
  expectedNonce: string;
  fetchImpl?: typeof fetch;
}): Promise<VerifiedGoogleIdentity> {
  const fetchFn = params.fetchImpl ?? fetch;

  const form = new URLSearchParams({
    grant_type: 'authorization_code',
    code: params.code,
    client_id: params.clientId,
    client_secret: params.clientSecret,
    redirect_uri: params.redirectUri,
    code_verifier: params.codeVerifier,
  });

  const tokenRes = await fetchFn(GOOGLE_OAUTH_TOKEN_URL, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/x-www-form-urlencoded',
      Accept: 'application/json',
    },
    body: form.toString(),
    redirect: 'manual',
    signal: AbortSignal.timeout(10_000),
  });

  if (tokenRes.status >= 300 && tokenRes.status < 400) {
    throw new GoogleAuthError('GOOGLE_TOKEN_EXCHANGE_FAILED', 'Unexpected redirect from Google token endpoint.');
  }
  if (!tokenRes.ok) {
    throw new GoogleAuthError(
      'GOOGLE_TOKEN_EXCHANGE_FAILED',
      `Google token exchange failed (HTTP ${tokenRes.status}).`,
    );
  }

  const tokenJson = (await tokenRes.json().catch(() => ({}))) as {
    id_token?: unknown;
    error?: unknown;
  };
  if (typeof tokenJson.id_token !== 'string' || !tokenJson.id_token) {
    throw new GoogleAuthError(
      'GOOGLE_TOKEN_EXCHANGE_FAILED',
      typeof tokenJson.error === 'string'
        ? `Google did not return an ID token (${tokenJson.error}).`
        : 'Google did not return an ID token.',
    );
  }

  return verifyGoogleIdToken({
    idToken: tokenJson.id_token,
    clientId: params.clientId,
    expectedNonce: params.expectedNonce,
    fetchImpl: fetchFn,
  });
}
