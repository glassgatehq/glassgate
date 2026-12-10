import crypto from 'node:crypto';
import fs from 'node:fs';

export const EXECUTOR_AUTH_TS_HEADER = 'x-glassgate-executor-timestamp';
export const EXECUTOR_AUTH_SIG_HEADER = 'x-glassgate-executor-signature';
export const EXECUTOR_AUTH_MAX_SKEW_MS = 60_000;
export const EXECUTOR_AUTH_MIN_TOKEN_LEN = 32;

function isDegenerateString(value: string): boolean {
  if (!value) return true;
  const first = value[0];
  for (let i = 1; i < value.length; i++) {
    if (value[i] !== first) return false;
  }
  return true;
}

export function validateExecutorAuthToken(token: string): string {
  const trimmed = token.trim();
  if (trimmed.length < EXECUTOR_AUTH_MIN_TOKEN_LEN) {
    throw new Error(
      `GLASSGATE_EXECUTOR_AUTH_TOKEN must be at least ${EXECUTOR_AUTH_MIN_TOKEN_LEN} characters (use openssl rand -hex 32)`,
    );
  }
  if (isDegenerateString(trimmed)) {
    throw new Error('GLASSGATE_EXECUTOR_AUTH_TOKEN must not be a degenerate repeated-character string');
  }
  return trimmed;
}

export function loadExecutorAuthTokenFromEnv(env: NodeJS.ProcessEnv = process.env): string | undefined {
  const filePath = env.GLASSGATE_EXECUTOR_AUTH_TOKEN_FILE?.trim();
  if (filePath) {
    const content = fs.readFileSync(filePath, 'utf8').trim();
    return validateExecutorAuthToken(content);
  }
  const raw = env.GLASSGATE_EXECUTOR_AUTH_TOKEN?.trim();
  if (raw) {
    return validateExecutorAuthToken(raw);
  }
  return undefined;
}

function normalizePathForSignature(urlOrPath: string): string {
  if (urlOrPath.startsWith('http://') || urlOrPath.startsWith('https://')) {
    const parsed = new URL(urlOrPath);
    return `${parsed.pathname}${parsed.search}`;
  }
  return urlOrPath.startsWith('/') ? urlOrPath : `/${urlOrPath}`;
}

function computeBodySha256Hex(body: string | Buffer | undefined): string {
  const hash = crypto.createHash('sha256');
  if (typeof body === 'string') {
    hash.update(body, 'utf8');
  } else if (Buffer.isBuffer(body)) {
    hash.update(body);
  }
  return hash.digest('hex');
}

function computeCanonicalMac(params: {
  token: string;
  timestampMs: number;
  method: string;
  path: string;
  body: string | Buffer | undefined;
}): string {
  const bodyHash = computeBodySha256Hex(params.body);
  const canonical = `${params.timestampMs}.${params.method.toUpperCase()}.${normalizePathForSignature(params.path)}.${bodyHash}`;
  return crypto.createHmac('sha256', params.token).update(canonical, 'utf8').digest('hex');
}

/**
 * Produces HMAC-SHA256 authentication headers binding timestamp, HTTP method, path, and exact body.
 * Never transmits the shared GLASSGATE_EXECUTOR_AUTH_TOKEN over the wire.
 */
export function signExecutorRequest(params: {
  token: string;
  method: string;
  path: string;
  body?: string | Buffer;
  timestampMs?: number;
}): Record<string, string> {
  const validToken = validateExecutorAuthToken(params.token);
  const timestampMs = params.timestampMs ?? Date.now();
  const macHex = computeCanonicalMac({
    token: validToken,
    timestampMs,
    method: params.method,
    path: params.path,
    body: params.body,
  });
  return {
    [EXECUTOR_AUTH_TS_HEADER]: String(timestampMs),
    [EXECUTOR_AUTH_SIG_HEADER]: `v1=${macHex}`,
  };
}

/**
 * Verifies an incoming executor request's HMAC-SHA256 signature and timestamp freshness window
 * using constant-time comparison.
 */
export function verifyExecutorRequest(params: {
  token: string;
  method: string;
  path: string;
  body?: string | Buffer;
  headers: Record<string, string | string[] | undefined>;
  nowMs?: number;
  maxSkewMs?: number;
}): { ok: true } | { ok: false; reason: string } {
  const validToken = validateExecutorAuthToken(params.token);
  const rawTs = params.headers[EXECUTOR_AUTH_TS_HEADER];
  const rawSig = params.headers[EXECUTOR_AUTH_SIG_HEADER];
  const tsStr = Array.isArray(rawTs) ? rawTs[0] : rawTs;
  const sigStr = Array.isArray(rawSig) ? rawSig[0] : rawSig;

  if (!tsStr || !sigStr) {
    return { ok: false, reason: 'Missing executor authentication headers' };
  }
  if (!/^\d{10,16}$/.test(tsStr)) {
    return { ok: false, reason: 'Malformed executor authentication timestamp' };
  }
  const timestampMs = Number(tsStr);
  const nowMs = params.nowMs ?? Date.now();
  const maxSkewMs = params.maxSkewMs ?? EXECUTOR_AUTH_MAX_SKEW_MS;
  if (!Number.isFinite(timestampMs) || Math.abs(nowMs - timestampMs) > maxSkewMs) {
    return { ok: false, reason: 'Executor authentication timestamp outside allowed skew window' };
  }

  if (!/^v1=[0-9a-f]{64}$/.test(sigStr)) {
    return { ok: false, reason: 'Malformed executor authentication signature' };
  }

  const providedHex = sigStr.slice(3);
  const expectedHex = computeCanonicalMac({
    token: validToken,
    timestampMs,
    method: params.method,
    path: params.path,
    body: params.body,
  });

  const providedBuf = Buffer.from(providedHex, 'hex');
  const expectedBuf = Buffer.from(expectedHex, 'hex');
  if (providedBuf.length !== expectedBuf.length || !crypto.timingSafeEqual(providedBuf, expectedBuf)) {
    return { ok: false, reason: 'Invalid executor authentication signature' };
  }

  return { ok: true };
}
