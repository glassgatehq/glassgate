import crypto from 'node:crypto';
import dns from 'node:dns/promises';
import http from 'node:http';
import https from 'node:https';
import net from 'node:net';
import { isBlockedIp, SsrfBlockedError, validateOutboundUrl } from './ssrf.js';

export const OFFICIAL_PUSH_RELAY_BASE_URL = 'https://push.glassgate.org';
export const OFFICIAL_PUSH_RELAY_PUSH_URL = `${OFFICIAL_PUSH_RELAY_BASE_URL}/v1/push`;
export const PUSH_RELAY_PROTOCOL_VERSION = 1;
export const MAX_RELAY_POW_DIFFICULTY = 22;
export const MAX_RELAY_POW_TIME_MS = 3_000;
export const MAX_RELAY_RESPONSE_BYTES = 16_384;

export type PushDeliveryMode = 'off' | 'relay' | 'direct_apns';
export type PushRelayPreset = 'official' | 'custom';
export type PushRelayAuthMode = 'ed25519_pop' | 'static_bearer';

export interface InstancePushDbRow {
  mode: PushDeliveryMode;
  relay_preset: PushRelayPreset;
  relay_url: string | null;
  relay_auth_mode: PushRelayAuthMode;
  relay_instance_id: string | null;
  relay_public_key_spki: string | null;
  relay_certificate: string | null;
  relay_cert_expires_at: Date | string | null;
  relay_cert_renew_after: Date | string | null;
  relay_private_key_pem?: string | null;
  relay_bearer_token?: string | null;
  has_relay_credentials: boolean;
  updated_by: string | null;
  updated_at: Date | string | null;
}

export interface PushEnvConfig {
  hostedMode: boolean;
  pushModeEnv?: string;
  pushRelayUrlEnv?: string;
  pushRelayTokenEnv?: string;
  apnsKeyId?: string;
  apnsTeamId?: string;
  apnsBundleId?: string;
  apnsPrivateKeyPath?: string;
  apnsPrivateKey?: string;
  apnsSandboxDefault?: boolean;
}

export interface ResolvedPushConfig {
  effectiveMode: PushDeliveryMode;
  savedMode: PushDeliveryMode;
  managedByEnv: boolean;
  hostedMode: boolean;
  pushConfigured: boolean;
  directApnsEnvReady: boolean;
  relayPreset: PushRelayPreset;
  relayBaseUrl: string;
  relayHost: string | null;
  relayAuthMode: PushRelayAuthMode;
  relayInstanceId: string | null;
  hasRelayCredentials: boolean;
  relayCertificate: string | null;
  relayPrivateKeyPem: string | null;
  relayBearerToken: string | null;
  relayCertExpiresAt: string | null;
  relayCertRenewAfter: string | null;
  apnsBundleId: string;
  apnsSandboxDefault: boolean;
}

export interface RelayHttpResponse {
  status: number;
  headers: Record<string, string>;
  bodyText: string;
}

export type RelayHttpRequester = (params: {
  url: string;
  method: 'GET' | 'POST';
  headers?: Record<string, string>;
  body?: string;
  timeoutMs?: number;
}) => Promise<RelayHttpResponse>;

function toIsoStringOrNull(val: Date | string | null | undefined): string | null {
  if (!val) return null;
  if (val instanceof Date) return Number.isNaN(val.getTime()) ? null : val.toISOString();
  const parsed = new Date(val);
  return Number.isNaN(parsed.getTime()) ? null : parsed.toISOString();
}

function parsePushModeEnv(raw: string | undefined): PushDeliveryMode | null {
  if (!raw) return null;
  const lower = raw.trim().toLowerCase();
  if (lower === 'off' || lower === 'disabled' || lower === 'none') return 'off';
  if (lower === 'relay') return 'relay';
  if (lower === 'direct_apns' || lower === 'apns' || lower === 'direct') return 'direct_apns';
  return null;
}

export function extractRelayHost(rawUrl: string | null | undefined): string | null {
  if (!rawUrl) return null;
  try {
    return new URL(rawUrl).hostname.toLowerCase();
  } catch {
    return null;
  }
}

/**
 * Normalizes a relay URL to its clean origin + optional non-push base prefix (never with query/hash/userinfo).
 * Accepts either `https://push.glassgate.org` or `https://push.glassgate.org/v1/push`.
 */
export async function normalizeAndValidateRelayBaseUrl(
  rawUrl: string,
  options?: { allowInsecureLocalForTest?: boolean; resolveFn?: (host: string) => Promise<Array<{ address: string }>> },
): Promise<string> {
  const trimmed = rawUrl.trim();
  if (!trimmed) {
    throw new SsrfBlockedError('Relay URL is required');
  }
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new SsrfBlockedError('Invalid push relay URL');
  }
  if (parsed.username || parsed.password) {
    throw new SsrfBlockedError('Relay URL must not include embedded credentials');
  }
  if (parsed.search || parsed.hash) {
    throw new SsrfBlockedError('Relay URL must not include query parameters or fragments');
  }

  let pathname = parsed.pathname.replace(/\/+$/, '');
  if (pathname.endsWith('/v1/push')) {
    pathname = pathname.slice(0, -'/v1/push'.length);
  }
  const normalized = `${parsed.origin}${pathname}`;

  if (options?.allowInsecureLocalForTest) {
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
      throw new SsrfBlockedError('Relay URL must be HTTP(S)');
    }
    return normalized;
  }

  await validateOutboundUrl(normalized, { resolveFn: options?.resolveFn });
  return normalized;
}

/**
 * Resolves the effective push delivery configuration deterministically across
 * Hosted Mode, Environment Variables, Legacy Direct APNs, and Web Settings (DB).
 */
export function resolveEffectivePushConfig(params: {
  env: PushEnvConfig;
  dbRow?: InstancePushDbRow | null;
  requireApnsPrivateKey?: boolean;
}): ResolvedPushConfig {
  const { env, dbRow } = params;
  const apnsBundleId = env.apnsBundleId?.trim() || 'com.glassgate.companion';
  const apnsSandboxDefault = env.apnsSandboxDefault ?? true;
  const hasApnsIds = Boolean(env.apnsKeyId?.trim() && env.apnsTeamId?.trim() && apnsBundleId);
  const hasApnsKey = Boolean(env.apnsPrivateKey?.trim() || env.apnsPrivateKeyPath?.trim());
  const directApnsEnvReady = params.requireApnsPrivateKey ? hasApnsIds && hasApnsKey : hasApnsIds;

  const savedMode: PushDeliveryMode = dbRow?.mode ?? 'off';
  const savedPreset: PushRelayPreset = dbRow?.relay_preset ?? 'official';
  const savedAuthMode: PushRelayAuthMode = dbRow?.relay_auth_mode ?? 'ed25519_pop';

  // 1. Hosted mode always uses Direct APNs managed by the service operator
  if (env.hostedMode) {
    return {
      effectiveMode: directApnsEnvReady ? 'direct_apns' : 'off',
      savedMode: 'direct_apns',
      managedByEnv: true,
      hostedMode: true,
      pushConfigured: directApnsEnvReady,
      directApnsEnvReady,
      relayPreset: 'official',
      relayBaseUrl: OFFICIAL_PUSH_RELAY_BASE_URL,
      relayHost: null,
      relayAuthMode: 'ed25519_pop',
      relayInstanceId: null,
      hasRelayCredentials: false,
      relayCertificate: null,
      relayPrivateKeyPem: null,
      relayBearerToken: null,
      relayCertExpiresAt: null,
      relayCertRenewAfter: null,
      apnsBundleId,
      apnsSandboxDefault,
    };
  }

  // 2. Explicit GLASSGATE_PUSH_MODE env override locks configuration for GitOps / immutable deploys
  const envOverrideMode = parsePushModeEnv(env.pushModeEnv);
  if (envOverrideMode !== null) {
    const envRelayBase = (env.pushRelayUrlEnv?.trim() || OFFICIAL_PUSH_RELAY_BASE_URL).replace(/\/v1\/push\/?$/, '').replace(/\/+$/, '');
    const envBearer = env.pushRelayTokenEnv?.trim() || null;
    const isOfficialEnv = envRelayBase === OFFICIAL_PUSH_RELAY_BASE_URL;
    const usingDbPopForEnvRelay =
      !envBearer &&
      Boolean(dbRow?.has_relay_credentials && dbRow?.relay_certificate) &&
      (dbRow?.relay_url?.replace(/\/v1\/push\/?$/, '').replace(/\/+$/, '') || OFFICIAL_PUSH_RELAY_BASE_URL) === envRelayBase;

    const relayReady =
      envOverrideMode === 'relay' &&
      Boolean(envRelayBase) &&
      (Boolean(envBearer) || usingDbPopForEnvRelay || !isOfficialEnv);

    return {
      effectiveMode: envOverrideMode,
      savedMode,
      managedByEnv: true,
      hostedMode: false,
      pushConfigured: envOverrideMode === 'direct_apns' ? directApnsEnvReady : relayReady,
      directApnsEnvReady,
      relayPreset: isOfficialEnv ? 'official' : 'custom',
      relayBaseUrl: envRelayBase,
      relayHost: envOverrideMode === 'relay' ? extractRelayHost(envRelayBase) : null,
      relayAuthMode: envBearer ? 'static_bearer' : 'ed25519_pop',
      relayInstanceId: usingDbPopForEnvRelay ? dbRow?.relay_instance_id ?? null : null,
      hasRelayCredentials: Boolean(envBearer) || usingDbPopForEnvRelay,
      relayCertificate: usingDbPopForEnvRelay ? dbRow?.relay_certificate ?? null : null,
      relayPrivateKeyPem: usingDbPopForEnvRelay ? dbRow?.relay_private_key_pem ?? null : null,
      relayBearerToken: envBearer,
      relayCertExpiresAt: usingDbPopForEnvRelay ? toIsoStringOrNull(dbRow?.relay_cert_expires_at) : null,
      relayCertRenewAfter: usingDbPopForEnvRelay ? toIsoStringOrNull(dbRow?.relay_cert_renew_after) : null,
      apnsBundleId,
      apnsSandboxDefault,
    };
  }

  // 3. Backwards-compatibility: untouched self-hosted installs with APNS_* env vars keep working seamlessly
  const untouchedDb = !dbRow || (dbRow.mode === 'off' && !dbRow.updated_by);
  if (untouchedDb && hasApnsIds) {
    return {
      effectiveMode: 'direct_apns',
      savedMode: 'direct_apns',
      managedByEnv: false,
      hostedMode: false,
      pushConfigured: directApnsEnvReady,
      directApnsEnvReady,
      relayPreset: 'official',
      relayBaseUrl: OFFICIAL_PUSH_RELAY_BASE_URL,
      relayHost: null,
      relayAuthMode: 'ed25519_pop',
      relayInstanceId: null,
      hasRelayCredentials: false,
      relayCertificate: null,
      relayPrivateKeyPem: null,
      relayBearerToken: null,
      relayCertExpiresAt: null,
      relayCertRenewAfter: null,
      apnsBundleId,
      apnsSandboxDefault,
    };
  }

  // 4. Web Settings (DB) is authoritative
  const relayBaseUrl =
    savedPreset === 'official'
      ? OFFICIAL_PUSH_RELAY_BASE_URL
      : (dbRow?.relay_url?.trim() || OFFICIAL_PUSH_RELAY_BASE_URL)
          .replace(/\/v1\/push\/?$/, '')
          .replace(/\/+$/, '');

  const hasPopCreds = Boolean(dbRow?.has_relay_credentials && dbRow?.relay_certificate);
  const hasBearerCreds = Boolean(dbRow?.has_relay_credentials);
  const relayReady =
    savedMode === 'relay' &&
    (savedAuthMode === 'ed25519_pop'
      ? hasPopCreds
      : savedPreset === 'custom' && (hasBearerCreds || Boolean(dbRow?.relay_url)));

  return {
    effectiveMode: savedMode,
    savedMode,
    managedByEnv: false,
    hostedMode: false,
    pushConfigured: savedMode === 'direct_apns' ? directApnsEnvReady : relayReady,
    directApnsEnvReady,
    relayPreset: savedPreset,
    relayBaseUrl,
    relayHost: savedMode === 'relay' ? extractRelayHost(relayBaseUrl) : null,
    relayAuthMode: savedAuthMode,
    relayInstanceId: dbRow?.relay_instance_id ?? null,
    hasRelayCredentials: Boolean(dbRow?.has_relay_credentials),
    relayCertificate: dbRow?.relay_certificate ?? null,
    relayPrivateKeyPem: dbRow?.relay_private_key_pem ?? null,
    relayBearerToken: dbRow?.relay_bearer_token ?? null,
    relayCertExpiresAt: toIsoStringOrNull(dbRow?.relay_cert_expires_at),
    relayCertRenewAfter: toIsoStringOrNull(dbRow?.relay_cert_renew_after),
    apnsBundleId,
    apnsSandboxDefault,
  };
}

/**
 * IP-pinned SSRF-hardened HTTPS requester: resolves DNS once, checks EVERY returned IP
 * against `isBlockedIp`, pins the validated IP directly into Node's TLS socket lookup
 * (eliminating DNS rebinding TOCTOU while keeping TLS SNI + cert verification intact),
 * blocks 3xx redirects, and enforces a strict 16 KB response body limit + timeout.
 */
export async function safePinnedRelayRequest(
  params: {
    url: string;
    method: 'GET' | 'POST';
    headers?: Record<string, string>;
    body?: string;
    timeoutMs?: number;
  },
  options?: {
    allowInsecureLocalForTest?: boolean;
    customRequester?: RelayHttpRequester;
    resolveFn?: (host: string) => Promise<Array<{ address: string; family?: number }>>;
  },
): Promise<RelayHttpResponse> {
  if (options?.customRequester) {
    return options.customRequester(params);
  }

  let parsed: URL;
  try {
    parsed = new URL(params.url);
  } catch {
    throw new SsrfBlockedError('Invalid relay request URL');
  }

  const timeoutMs = params.timeoutMs ?? 10_000;

  if (options?.allowInsecureLocalForTest && parsed.protocol === 'http:') {
    return executeNodeHttpRequest({
      parsed,
      useHttps: false,
      method: params.method,
      headers: params.headers ?? {},
      body: params.body,
      timeoutMs,
    });
  }

  // Validate scheme, hostname, and DNS resolution via shared SSRF guard
  await validateOutboundUrl(params.url, { resolveFn: options?.resolveFn });

  const hostname = parsed.hostname.replace(/^\[|\]$/g, '').replace(/\.+$/, '').toLowerCase();
  let pinnedAddress: string;
  let pinnedFamily: 4 | 6;

  if (net.isIP(hostname)) {
    if (isBlockedIp(hostname)) {
      throw new SsrfBlockedError(`Blocked IP literal: ${hostname}`);
    }
    pinnedAddress = hostname;
    pinnedFamily = net.isIPv6(hostname) ? 6 : 4;
  } else {
    const records = options?.resolveFn
      ? await options.resolveFn(hostname)
      : await dns.lookup(hostname, { all: true });
    if (records.length === 0) {
      throw new SsrfBlockedError(`DNS resolution returned no addresses for ${hostname}`);
    }
    for (const rec of records) {
      if (isBlockedIp(rec.address)) {
        throw new SsrfBlockedError(`DNS resolved to blocked IP ${rec.address} for ${hostname}`);
      }
    }
    const chosen = records.find((r) => net.isIPv4(r.address)) ?? records[0]!;
    pinnedAddress = chosen.address;
    pinnedFamily = net.isIPv6(chosen.address) ? 6 : 4;
  }

  return executeNodeHttpRequest({
    parsed,
    useHttps: true,
    pinnedAddress,
    pinnedFamily,
    method: params.method,
    headers: params.headers ?? {},
    body: params.body,
    timeoutMs,
  });
}

function executeNodeHttpRequest(params: {
  parsed: URL;
  useHttps: boolean;
  pinnedAddress?: string;
  pinnedFamily?: 4 | 6;
  method: 'GET' | 'POST';
  headers: Record<string, string>;
  body?: string;
  timeoutMs: number;
}): Promise<RelayHttpResponse> {
  return new Promise((resolve, reject) => {
    const bodyBuf = params.body !== undefined ? Buffer.from(params.body, 'utf8') : undefined;
    const headers: Record<string, string> = {
      ...params.headers,
      ...(bodyBuf !== undefined ? { 'content-length': String(bodyBuf.byteLength) } : {}),
    };

    const reqOptions: https.RequestOptions = {
      protocol: params.parsed.protocol,
      hostname: params.parsed.hostname,
      port: params.parsed.port ? Number(params.parsed.port) : params.useHttps ? 443 : 80,
      path: `${params.parsed.pathname}${params.parsed.search}`,
      method: params.method,
      headers,
      timeout: params.timeoutMs,
      ...(params.useHttps ? { servername: params.parsed.hostname, minVersion: 'TLSv1.2' as const } : {}),
      ...(params.pinnedAddress
        ? {
            lookup: ((_host: string, optsOrCb: unknown, maybeCb?: unknown) => {
              const cb = (typeof optsOrCb === 'function' ? optsOrCb : maybeCb) as (
                err: NodeJS.ErrnoException | null,
                address: string | Array<{ address: string; family: number }>,
                family?: number,
              ) => void;
              const opts = typeof optsOrCb === 'object' && optsOrCb !== null ? (optsOrCb as { all?: boolean }) : {};
              if (opts.all) {
                cb(null, [{ address: params.pinnedAddress!, family: params.pinnedFamily ?? 4 }]);
              } else {
                cb(null, params.pinnedAddress!, params.pinnedFamily ?? 4);
              }
            }) as https.RequestOptions['lookup'],
          }
        : {}),
    };

    const transport = params.useHttps ? https : http;
    const req = transport.request(reqOptions, (res) => {
      const status = res.statusCode ?? 0;
      if (status >= 300 && status < 400) {
        res.destroy();
        reject(new SsrfBlockedError(`Outbound HTTP redirect (${status}) blocked`));
        return;
      }

      const chunks: Buffer[] = [];
      let totalBytes = 0;
      res.on('data', (chunk: Buffer) => {
        totalBytes += chunk.byteLength;
        if (totalBytes > MAX_RELAY_RESPONSE_BYTES) {
          res.destroy();
          reject(new Error(`Push relay response exceeded ${MAX_RELAY_RESPONSE_BYTES} byte limit`));
          return;
        }
        chunks.push(chunk);
      });
      res.on('end', () => {
        const flatHeaders: Record<string, string> = {};
        for (const [k, v] of Object.entries(res.headers)) {
          if (typeof v === 'string') flatHeaders[k.toLowerCase()] = v;
          else if (Array.isArray(v) && v[0]) flatHeaders[k.toLowerCase()] = v[0];
        }
        resolve({
          status,
          headers: flatHeaders,
          bodyText: Buffer.concat(chunks).toString('utf8'),
        });
      });
      res.on('error', reject);
    });

    req.on('timeout', () => {
      req.destroy(new Error('Push relay request timed out'));
    });
    req.on('error', reject);

    if (bodyBuf !== undefined) {
      req.end(bodyBuf);
    } else {
      req.end();
    }
  });
}

// --- Ed25519 Proof-of-Possession & SHA-256 Proof-of-Work ---

export function generatePushRelayKeypair(): {
  privateKeyPem: string;
  publicKeySpkiBase64: string;
} {
  const { privateKey, publicKey } = crypto.generateKeyPairSync('ed25519');
  return {
    privateKeyPem: privateKey.export({ type: 'pkcs8', format: 'pem' }).toString(),
    publicKeySpkiBase64: publicKey.export({ type: 'spki', format: 'der' }).toString('base64'),
  };
}

export function countLeadingZeroBits(buf: Buffer): number {
  let bits = 0;
  for (const byte of buf) {
    if (byte === 0) {
      bits += 8;
      continue;
    }
    bits += Math.clz32(byte) - 24;
    break;
  }
  return bits;
}

/**
 * Solves a SHA-256 Proof-of-Work challenge with strict CPU/difficulty bounds
 * so a malicious custom relay cannot freeze the Fastify event loop.
 */
export async function solvePushPowChallenge(
  salt: string,
  difficulty: number,
  publicKeySpkiBase64: string,
  options?: { maxDifficulty?: number; maxTimeMs?: number },
): Promise<string> {
  const maxDifficulty = options?.maxDifficulty ?? MAX_RELAY_POW_DIFFICULTY;
  const maxTimeMs = options?.maxTimeMs ?? MAX_RELAY_POW_TIME_MS;

  if (!Number.isInteger(difficulty) || difficulty < 1 || difficulty > maxDifficulty) {
    throw new Error(`Push relay PoW difficulty (${difficulty}) exceeds safe ceiling (${maxDifficulty})`);
  }
  if (!/^[0-9a-f]{16,128}$/i.test(salt)) {
    throw new Error('Push relay returned invalid PoW salt');
  }

  const deadline = Date.now() + maxTimeMs;
  for (let i = 0; i < 8_000_000; i++) {
    if (i > 0 && (i & 4095) === 0) {
      if (Date.now() > deadline) {
        throw new Error('Push relay PoW challenge exceeded compute budget');
      }
      await new Promise<void>((r) => setImmediate(r));
    }
    const nonce = i.toString(36);
    const digest = crypto.createHash('sha256').update(`${salt}:${nonce}:${publicKeySpkiBase64}`).digest();
    if (countLeadingZeroBits(digest) >= difficulty) {
      return nonce;
    }
  }
  throw new Error('Push relay PoW challenge exceeded iteration budget');
}

export function buildCanonicalPushPopString(params: {
  method: string;
  path: string;
  timestamp: string;
  nonce: string;
  rawBody: Buffer;
}): string {
  const bodyHash = crypto.createHash('sha256').update(params.rawBody).digest('hex');
  return [
    'glassgate-push-v1',
    params.method.toUpperCase(),
    params.path,
    params.timestamp,
    params.nonce,
    bodyHash,
  ].join('\n');
}

export function signPushPopHeaders(params: {
  certificate: string;
  privateKeyPem: string;
  method: 'POST';
  path: string;
  rawBody: string;
  nowSec?: number;
}): Record<string, string> {
  const privateKey = crypto.createPrivateKey(params.privateKeyPem);
  const timestamp = String(params.nowSec ?? Math.floor(Date.now() / 1000));
  const nonce = crypto.randomBytes(16).toString('hex');
  const canonical = buildCanonicalPushPopString({
    method: params.method,
    path: params.path,
    timestamp,
    nonce,
    rawBody: Buffer.from(params.rawBody, 'utf8'),
  });
  const sig = crypto.sign(null, Buffer.from(canonical, 'utf8'), privateKey).toString('base64url');
  return {
    'content-type': 'application/json',
    'x-glassgate-push-protocol': String(PUSH_RELAY_PROTOCOL_VERSION),
    'x-glassgate-cert': params.certificate,
    'x-glassgate-timestamp': timestamp,
    'x-glassgate-nonce': nonce,
    'x-glassgate-signature': sig,
  };
}

export interface RelayHealthCheckResult {
  reachable: boolean;
  latencyMs: number;
  protocolVersion?: number;
  authMode?: string;
  bundleId?: string;
  environments?: string[];
  version?: string;
  commitSha?: string;
  registrationPaused?: boolean;
  forwardingPaused?: boolean;
  error?: string;
}

export async function checkPushRelayHealth(
  baseUrl: string,
  options?: { allowInsecureLocalForTest?: boolean; customRequester?: RelayHttpRequester },
): Promise<RelayHealthCheckResult> {
  const start = Date.now();
  try {
    const cleanBase = await normalizeAndValidateRelayBaseUrl(baseUrl, options);
    const res = await safePinnedRelayRequest(
      { url: `${cleanBase}/healthz`, method: 'GET', timeoutMs: 8_000 },
      options,
    );
    const latencyMs = Date.now() - start;
    if (res.status !== 200) {
      return { reachable: false, latencyMs, error: `Relay returned HTTP ${res.status}` };
    }
    const data = JSON.parse(res.bodyText) as Record<string, unknown>;
    if (data.ok !== true || data.protocolVersion !== PUSH_RELAY_PROTOCOL_VERSION) {
      return {
        reachable: false,
        latencyMs,
        error: 'Endpoint does not appear to be a Glassgate Push Relay (v1)',
      };
    }
    return {
      reachable: true,
      latencyMs,
      protocolVersion: Number(data.protocolVersion),
      authMode: typeof data.authMode === 'string' ? data.authMode : undefined,
      bundleId: typeof data.bundleId === 'string' ? data.bundleId : undefined,
      environments: Array.isArray(data.environments)
        ? data.environments.filter((e): e is string => typeof e === 'string')
        : undefined,
      version: typeof data.version === 'string' ? data.version : undefined,
      commitSha: typeof data.commitSha === 'string' ? data.commitSha : undefined,
      registrationPaused: Boolean(data.registrationPaused),
      forwardingPaused: Boolean(data.forwardingPaused),
    };
  } catch (err) {
    return {
      reachable: false,
      latencyMs: Date.now() - start,
      error: err instanceof Error ? err.message : 'Unable to reach push relay',
    };
  }
}

export interface RelayEnrollmentResult {
  baseUrl: string;
  instanceId: string;
  certificate: string;
  expiresAt: string;
  renewAfter: string;
  privateKeyPem: string;
  publicKeySpkiBase64: string;
  limits?: {
    instancePerMinute?: number;
    instancePerDay?: number;
    devicePerMinute?: number;
    devicePerDay?: number;
  };
}

export async function enrollWithPushRelay(
  rawBaseUrl: string,
  options?: { allowInsecureLocalForTest?: boolean; customRequester?: RelayHttpRequester },
): Promise<RelayEnrollmentResult> {
  const cleanBase = await normalizeAndValidateRelayBaseUrl(rawBaseUrl, options);

  // 1. Fetch signed SHA-256 PoW challenge
  const chalRes = await safePinnedRelayRequest(
    { url: `${cleanBase}/v1/instances/challenge`, method: 'GET', timeoutMs: 8_000 },
    options,
  );
  if (chalRes.status !== 200) {
    let errMsg = `Relay challenge failed (HTTP ${chalRes.status})`;
    try {
      const parsed = JSON.parse(chalRes.bodyText) as { message?: string; error?: string };
      if (parsed.message) errMsg = parsed.message;
      else if (parsed.error) errMsg = parsed.error;
    } catch {
      // ignore
    }
    throw new Error(errMsg);
  }
  const challenge = JSON.parse(chalRes.bodyText) as {
    challengeToken?: string;
    salt?: string;
    difficulty?: number;
  };
  if (!challenge.challengeToken || !challenge.salt || typeof challenge.difficulty !== 'number') {
    throw new Error('Push relay returned malformed PoW challenge');
  }

  // 2. Generate local Ed25519 keypair and solve public-key-bound PoW
  const { privateKeyPem, publicKeySpkiBase64 } = generatePushRelayKeypair();
  const nonce = await solvePushPowChallenge(challenge.salt, challenge.difficulty, publicKeySpkiBase64);

  // 3. Register public key with relay (private key never leaves this server)
  const regBody = JSON.stringify({
    challengeToken: challenge.challengeToken,
    nonce,
    publicKeySpkiBase64,
  });
  const regRes = await safePinnedRelayRequest(
    {
      url: `${cleanBase}/v1/instances/register`,
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        'x-glassgate-push-protocol': String(PUSH_RELAY_PROTOCOL_VERSION),
      },
      body: regBody,
      timeoutMs: 10_000,
    },
    options,
  );
  if (regRes.status !== 201 && regRes.status !== 200) {
    let errMsg = `Relay registration failed (HTTP ${regRes.status})`;
    try {
      const parsed = JSON.parse(regRes.bodyText) as { message?: string; error?: string };
      if (parsed.message) errMsg = parsed.message;
      else if (parsed.error) errMsg = parsed.error;
    } catch {
      // ignore
    }
    throw new Error(errMsg);
  }

  const reg = JSON.parse(regRes.bodyText) as {
    instanceId?: string;
    certificate?: string;
    expiresAt?: string;
    renewAfter?: string;
    limits?: RelayEnrollmentResult['limits'];
  };
  if (!reg.instanceId || !reg.certificate || !reg.expiresAt) {
    throw new Error('Push relay returned incomplete enrollment response');
  }

  return {
    baseUrl: cleanBase,
    instanceId: reg.instanceId,
    certificate: reg.certificate,
    expiresAt: reg.expiresAt,
    renewAfter: reg.renewAfter ?? reg.expiresAt,
    privateKeyPem,
    publicKeySpkiBase64,
    limits: reg.limits,
  };
}

export async function renewPushRelayCertificate(
  params: {
    baseUrl: string;
    certificate: string;
    privateKeyPem: string;
  },
  options?: { allowInsecureLocalForTest?: boolean; customRequester?: RelayHttpRequester },
): Promise<{ instanceId: string; certificate: string; expiresAt: string; renewAfter: string }> {
  const cleanBase = await normalizeAndValidateRelayBaseUrl(params.baseUrl, options);
  const renewUrl = `${cleanBase}/v1/instances/renew`;
  const pathname = new URL(renewUrl).pathname;
  const rawBody = '{}';
  const headers = signPushPopHeaders({
    certificate: params.certificate,
    privateKeyPem: params.privateKeyPem,
    method: 'POST',
    path: pathname,
    rawBody,
  });

  const res = await safePinnedRelayRequest(
    { url: renewUrl, method: 'POST', headers, body: rawBody, timeoutMs: 10_000 },
    options,
  );
  if (res.status !== 200) {
    throw new Error(`Relay certificate renewal failed (HTTP ${res.status})`);
  }
  const data = JSON.parse(res.bodyText) as {
    instanceId?: string;
    certificate?: string;
    expiresAt?: string;
    renewAfter?: string;
  };
  if (!data.instanceId || !data.certificate || !data.expiresAt) {
    throw new Error('Relay returned incomplete certificate renewal response');
  }
  return {
    instanceId: data.instanceId,
    certificate: data.certificate,
    expiresAt: data.expiresAt,
    renewAfter: data.renewAfter ?? data.expiresAt,
  };
}

export interface RelayPushDispatchResult {
  delivered: boolean;
  status: string;
  removeToken?: boolean;
  retryable?: boolean;
  retryAfterSeconds?: number;
  authError?: boolean;
}

export async function sendViaPushRelay(
  params: {
    baseUrl: string;
    authMode: PushRelayAuthMode;
    certificate?: string | null;
    privateKeyPem?: string | null;
    bearerToken?: string | null;
    deviceToken: string;
    environment: 'production' | 'sandbox';
    kind: 'approval' | 'memory_suggestion' | 'test';
    count?: number;
  },
  options?: { allowInsecureLocalForTest?: boolean; customRequester?: RelayHttpRequester },
): Promise<RelayPushDispatchResult> {
  let cleanBase: string;
  try {
    cleanBase = await normalizeAndValidateRelayBaseUrl(params.baseUrl, options);
  } catch (err) {
    return {
      delivered: false,
      status: `relay_url_blocked:${err instanceof Error ? err.message : 'ssrf'}`,
      retryable: false,
    };
  }

  const pushUrl = `${cleanBase}/v1/push`;
  const pathname = new URL(pushUrl).pathname;

  // Strictly minimal opaque wake-up payload (omits DB UUIDs for zero correlation across the relay)
  const payloadObj: Record<string, unknown> = {
    deviceToken: params.deviceToken,
    environment: params.environment,
    kind: params.kind,
    ...(params.kind === 'memory_suggestion' && typeof params.count === 'number'
      ? { count: Math.min(99, Math.max(1, Math.floor(params.count))) }
      : {}),
  };
  const rawBody = JSON.stringify(payloadObj);

  let headers: Record<string, string>;
  if (params.authMode === 'ed25519_pop') {
    if (!params.certificate || !params.privateKeyPem) {
      return { delivered: false, status: 'relay_credentials_missing', authError: true, retryable: false };
    }
    headers = signPushPopHeaders({
      certificate: params.certificate,
      privateKeyPem: params.privateKeyPem,
      method: 'POST',
      path: pathname,
      rawBody,
    });
  } else {
    headers = {
      'content-type': 'application/json',
      'x-glassgate-push-protocol': String(PUSH_RELAY_PROTOCOL_VERSION),
      ...(params.bearerToken ? { authorization: `Bearer ${params.bearerToken}` } : {}),
    };
  }

  let res: RelayHttpResponse;
  try {
    res = await safePinnedRelayRequest(
      { url: pushUrl, method: 'POST', headers, body: rawBody, timeoutMs: 10_000 },
      options,
    );
  } catch (err) {
    const msg = err instanceof Error ? err.message : 'network_error';
    return {
      delivered: false,
      status: `relay_error:${msg.slice(0, 120)}`,
      retryable: !(err instanceof SsrfBlockedError),
    };
  }

  let parsed: {
    delivered?: boolean;
    code?: string;
    error?: string;
    reason?: string;
    removeToken?: boolean;
    retryable?: boolean;
    retryAfterSeconds?: number;
  } = {};
  try {
    parsed = JSON.parse(res.bodyText);
  } catch {
    // ignore non-JSON
  }

  if (res.status === 200 && parsed.delivered !== false) {
    return { delivered: true, status: 'relay_http_200' };
  }

  const code = parsed.code ?? parsed.error ?? `http_${res.status}`;
  const retryAfterHdr = Number(res.headers['retry-after'] ?? 0);
  const retryAfterSeconds =
    typeof parsed.retryAfterSeconds === 'number'
      ? parsed.retryAfterSeconds
      : Number.isFinite(retryAfterHdr) && retryAfterHdr > 0
        ? retryAfterHdr
        : undefined;

  if (res.status === 410 || parsed.removeToken === true) {
    return {
      delivered: false,
      status: `relay_${res.status}:${code}`,
      removeToken: true,
      retryable: false,
    };
  }

  if (res.status === 401 || res.status === 403) {
    return {
      delivered: false,
      status: `relay_${res.status}:${code}`,
      authError: true,
      retryable: false,
    };
  }

  if (res.status === 429 || res.status >= 500) {
    return {
      delivered: false,
      status: `relay_${res.status}:${code}`,
      retryable: parsed.retryable ?? true,
      retryAfterSeconds,
    };
  }

  return {
    delivered: false,
    status: `relay_${res.status}:${code}`,
    retryable: false,
  };
}
