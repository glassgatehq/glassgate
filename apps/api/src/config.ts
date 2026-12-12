import net from 'node:net';
import type { TelemetryClient } from '@glassgate/telemetry';
import { loadExecutorAuthTokenFromEnv, validateExecutorAuthToken } from '@glassgate/credentials';
import { isBlockedIp, isValidCimdClientIdUrl, parseMcpToolTimeoutMs, type RelayHttpRequester } from '@glassgate/integrations';

export interface ApiConfig {
  port: number;
  host: string;
  publicUrl: string;
  mcpUrl: string;
  webOrigin: string;
  oauthClientMetadataUrl?: string;
  executorUrl: string;
  executorAuthToken?: string;
  instanceId: string;
  rpId: string;
  rpName: string;
  databaseUrl: string;
  allowDevAuth: boolean;
  allowLocalMcp: boolean;
  mcpToolTimeoutMs: number;
  hostedMode: boolean;
  diagnosticsEnabled: boolean;
  githubMode: 'synthetic' | 'live';
  adminEmails: string[];
  firewallSidecarUrl?: string;
  cloudflareAccountId?: string;
  cloudflareApiToken?: string;
  cloudflareClefModel?: string;
  typesafeApiKey?: string;
  typesafeBaseUrl?: string;
  firewallFetchImpl?: typeof fetch;
  turnstileSiteKey?: string;
  turnstileSecretKey?: string;
  turnstileFetchImpl?: typeof fetch;
  googleAuthClientId?: string;
  googleAuthClientSecret?: string;
  googleAuthFetchImpl?: typeof fetch;
  pushRelayRequester?: RelayHttpRequester;
  allowLocalPushRelayForTest?: boolean;
  tlsSpkiPins: string[];
  trustProxy: boolean | string | string[] | ((address: string, hop: number) => boolean);
  trustCfConnectingIp: boolean;
  telemetry?: TelemetryClient;
  telemetryDisabled?: boolean;
}

/**
 * Resolves the effective client IP for rate limiting and Turnstile verification.
 * Only honors `CF-Connecting-IP` when `GLASSGATE_TRUST_CF_CONNECTING_IP=true`
 * (must only be enabled when origin ingress is strictly restricted to Cloudflare
 * via Cloudflare Tunnel, Cloudflare IP allowlists, or Authenticated Origin Pulls).
 */
export function resolveClientIp(
  req: { ip: string; headers: Record<string, string | string[] | undefined> },
  config: Pick<ApiConfig, 'trustCfConnectingIp'>,
): string {
  if (config.trustCfConnectingIp) {
    const rawHeader = req.headers['cf-connecting-ip'];
    if (typeof rawHeader === 'string') {
      const candidate = rawHeader.trim().replace(/^\[|\]$/g, '');
      if (candidate && net.isIP(candidate) !== 0) {
        return candidate;
      }
    }
  }
  return req.ip;
}

export function parseTrustProxy(
  raw: string | undefined,
): boolean | string | string[] | ((address: string, hop: number) => boolean) {
  if (!raw || raw.trim() === '') {
    return ['loopback', 'linklocal', 'uniquelocal'];
  }
  const trimmed = raw.trim();
  const lower = trimmed.toLowerCase();
  if (lower === 'false' || lower === '0' || lower === 'off') return false;
  if (lower === 'true' || lower === 'on') return true;
  if (/^\d+$/.test(trimmed)) {
    const maxHops = Number(trimmed);
    return (_address: string, hop: number) => hop < maxHops;
  }
  const parts = trimmed
    .split(',')
    .map((p) => p.trim())
    .filter(Boolean);
  return parts.length === 1 ? parts[0]! : parts;
}

export function isTruthyEnvFlag(raw: string | undefined): boolean {
  if (!raw) return false;
  const lower = raw.trim().toLowerCase();
  return lower === 'true' || lower === '1' || lower === 'yes' || lower === 'on';
}

export function isIpHostname(hostname: string): boolean {
  const clean = hostname.trim().replace(/^\[|\]$/g, '');
  if (!clean) return false;
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(clean)) return true;
  if (clean.includes(':')) return true;
  return false;
}

export function normalizeRpId(candidate: string): string {
  const trimmed = candidate.trim().toLowerCase();
  if (isIpHostname(trimmed)) {
    return 'localhost';
  }
  return trimmed;
}

export function normalizeDomain(raw: string | undefined): string | undefined {
  if (!raw) return undefined;
  const cleaned = raw
    .trim()
    .replace(/^https?:\/\//i, '')
    .replace(/\/.*$/, '')
    .toLowerCase();
  return cleaned || undefined;
}

export function loadConfig(overrides: Partial<ApiConfig> = {}): ApiConfig {
  const domain = normalizeDomain(process.env.GLASSGATE_DOMAIN);
  const domainOrigin =
    domain && domain !== 'localhost' && domain !== '127.0.0.1' ? `https://${domain}` : undefined;
  const publicUrl = (
    overrides.publicUrl ??
    (process.env.GLASSGATE_PUBLIC_URL?.trim() || undefined) ??
    domainOrigin ??
    'http://localhost:4000'
  ).replace(/\/+$/, '');
  const rawMcpUrl = (overrides.mcpUrl ?? process.env.GLASSGATE_MCP_URL ?? '').trim().replace(/\/+$/, '');
  const mcpUrl = rawMcpUrl || `${publicUrl}/mcp`;
  const webOrigin = (
    overrides.webOrigin ??
    (process.env.GLASSGATE_WEB_ORIGIN?.trim() || undefined) ??
    domainOrigin ??
    'http://localhost:3000'
  ).replace(/\/+$/, '');
  const executorUrl = overrides.executorUrl ?? process.env.GLASSGATE_EXECUTOR_URL ?? 'http://127.0.0.1:4002';
  const parsedWeb = new URL(webOrigin);
  const rawRpId = overrides.rpId ?? (process.env.GLASSGATE_RP_ID?.trim() || undefined) ?? parsedWeb.hostname;
  const rawAdminEmails = (process.env.GLASSGATE_ADMIN_EMAILS ?? '')
    .split(',')
    .map((e) => e.trim().toLowerCase())
    .filter(Boolean);
  const rawTlsSpkiPins = (process.env.GLASSGATE_TLS_SPKI_PINS ?? '')
    .split(',')
    .map((p) => p.trim())
    .filter(Boolean)
    .map((p) => (p.startsWith('sha256/') ? p : `sha256/${p}`));

  const isProduction = process.env.NODE_ENV === 'production';

  // Hard security invariant (ADR-001): apps/api must NEVER receive the root wrapping key.
  const leakedRootKeyVars = Object.keys(process.env).filter(
    (k) => k.startsWith('GLASSGATE_ROOT_WRAPPING_KEY') && Boolean(process.env[k]?.trim()),
  );
  if (isProduction && leakedRootKeyVars.length > 0) {
    throw new Error(
      `Security boundary violation: apps/api received root wrapping key environment variable(s) (${leakedRootKeyVars.join(', ')}). Pass root wrapping keys ONLY to apps/executor.`,
    );
  }

  const executorAuthToken = overrides.executorAuthToken
    ? validateExecutorAuthToken(overrides.executorAuthToken)
    : loadExecutorAuthTokenFromEnv();
  if (isProduction && !executorAuthToken) {
    throw new Error(
      'GLASSGATE_EXECUTOR_AUTH_TOKEN (or GLASSGATE_EXECUTOR_AUTH_TOKEN_FILE) is required in apps/api when NODE_ENV=production.',
    );
  }

  const hostedMode =
    overrides.hostedMode ?? isTruthyEnvFlag(process.env.GLASSGATE_HOSTED_MODE);

  const allowDevAuth =
    overrides.allowDevAuth ?? (!isProduction && !hostedMode && process.env.GLASSGATE_DEV_AUTH === 'true');
  if (allowDevAuth && overrides.allowDevAuth === undefined) {
    const pubHost = new URL(publicUrl).hostname.toLowerCase();
    const isLoopback = pubHost === 'localhost' || pubHost === '127.0.0.1' || pubHost === '::1' || pubHost === '[::1]';
    if (!isLoopback) {
      throw new Error(
        `GLASSGATE_DEV_AUTH=true is only allowed for loopback GLASSGATE_PUBLIC_URL (got "${publicUrl}")`,
      );
    }
  }

  const turnstileSiteKey =
    (
      overrides.turnstileSiteKey ??
      process.env.GLASSGATE_TURNSTILE_SITE_KEY ??
      process.env.TURNSTILE_SITE_KEY ??
      process.env.NEXT_PUBLIC_TURNSTILE_SITE_KEY ??
      ''
    ).trim() || undefined;
  const turnstileSecretKey =
    (
      overrides.turnstileSecretKey ??
      process.env.GLASSGATE_TURNSTILE_SECRET_KEY ??
      process.env.TURNSTILE_SECRET_KEY ??
      ''
    ).trim() || undefined;
  if (turnstileSiteKey && !turnstileSecretKey) {
    throw new Error(
      'GLASSGATE_TURNSTILE_SECRET_KEY (or TURNSTILE_SECRET_KEY) is required when Turnstile site key is configured.',
    );
  }

  const googleAuthClientId =
    (
      overrides.googleAuthClientId ??
      process.env.GLASSGATE_GOOGLE_AUTH_CLIENT_ID ??
      process.env.GOOGLE_AUTH_CLIENT_ID ??
      ''
    ).trim() || undefined;
  const googleAuthClientSecret =
    (
      overrides.googleAuthClientSecret ??
      process.env.GLASSGATE_GOOGLE_AUTH_CLIENT_SECRET ??
      process.env.GOOGLE_AUTH_CLIENT_SECRET ??
      ''
    ).trim() || undefined;
  const oauthClientMetadataUrl =
    (
      overrides.oauthClientMetadataUrl ??
      process.env.GLASSGATE_OAUTH_CLIENT_METADATA_URL ??
      ''
    ).trim() || undefined;
  if (googleAuthClientId && !googleAuthClientSecret) {
    throw new Error(
      'GLASSGATE_GOOGLE_AUTH_CLIENT_SECRET (or GOOGLE_AUTH_CLIENT_SECRET) is required when Google Auth client ID is configured.',
    );
  }
  if (googleAuthClientSecret && !googleAuthClientId) {
    throw new Error(
      'GLASSGATE_GOOGLE_AUTH_CLIENT_ID (or GOOGLE_AUTH_CLIENT_ID) is required when Google Auth client secret is configured.',
    );
  }

  return {
    port: overrides.port ?? Number(process.env.API_PORT ?? 4000),
    host: overrides.host ?? process.env.API_HOST ?? '0.0.0.0',
    publicUrl,
    mcpUrl,
    webOrigin,
    oauthClientMetadataUrl,
    executorUrl,
    executorAuthToken,
    instanceId: overrides.instanceId ?? process.env.GLASSGATE_INSTANCE_ID ?? 'glassgate-local-alpha',
    rpId: normalizeRpId(rawRpId),
    rpName: overrides.rpName ?? process.env.GLASSGATE_RP_NAME ?? 'Glassgate',
    databaseUrl:
      overrides.databaseUrl ??
      process.env.DATABASE_URL ??
      'postgresql://postgres:postgres@localhost:5432/glassgate_dev',
    allowDevAuth,
    allowLocalMcp:
      overrides.allowLocalMcp ??
      (!hostedMode && (process.env.GLASSGATE_ALLOW_LOCAL_MCP === 'true' || process.env.NODE_ENV !== 'production')),
    mcpToolTimeoutMs:
      overrides.mcpToolTimeoutMs !== undefined
        ? parseMcpToolTimeoutMs(overrides.mcpToolTimeoutMs)
        : parseMcpToolTimeoutMs(process.env.GLASSGATE_MCP_TOOL_TIMEOUT_MS),
    hostedMode,
    diagnosticsEnabled:
      overrides.diagnosticsEnabled ?? isTruthyEnvFlag(process.env.GLASSGATE_FEATURE_DIAGNOSTICS),
    githubMode: overrides.githubMode ?? (process.env.GLASSGATE_GITHUB_MODE === 'live' ? 'live' : 'synthetic'),
    adminEmails: overrides.adminEmails ?? rawAdminEmails,
    firewallSidecarUrl:
      overrides.firewallSidecarUrl ?? (process.env.GLASSGATE_FIREWALL_SIDECAR_URL || undefined),
    cloudflareAccountId:
      overrides.cloudflareAccountId ?? (process.env.CLOUDFLARE_ACCOUNT_ID || undefined),
    cloudflareApiToken:
      overrides.cloudflareApiToken ?? (process.env.CLOUDFLARE_AI_TOKEN || undefined),
    cloudflareClefModel:
      overrides.cloudflareClefModel ?? (process.env.CLOUDFLARE_CLEF_MODEL || '@cf/cloudflare/clef-flash'),
    typesafeApiKey: overrides.typesafeApiKey ?? (process.env.TYPESAFE_API_KEY || undefined),
    typesafeBaseUrl:
      overrides.typesafeBaseUrl ?? (process.env.TYPESAFE_BASE_URL || 'https://api.typesafe.ai'),
    firewallFetchImpl: overrides.firewallFetchImpl,
    turnstileSiteKey,
    turnstileSecretKey,
    turnstileFetchImpl: overrides.turnstileFetchImpl,
    googleAuthClientId,
    googleAuthClientSecret,
    googleAuthFetchImpl: overrides.googleAuthFetchImpl,
    pushRelayRequester: overrides.pushRelayRequester,
    allowLocalPushRelayForTest: overrides.allowLocalPushRelayForTest,
    tlsSpkiPins: overrides.tlsSpkiPins ?? rawTlsSpkiPins,
    trustProxy: overrides.trustProxy ?? parseTrustProxy(process.env.GLASSGATE_TRUST_PROXY),
    trustCfConnectingIp:
      overrides.trustCfConnectingIp ?? isTruthyEnvFlag(process.env.GLASSGATE_TRUST_CF_CONNECTING_IP),
    telemetry: overrides.telemetry,
    telemetryDisabled: overrides.telemetryDisabled,
  };
}

export const DEFAULT_LOCAL_CIMD_URL = 'https://api.glassgate.org/.well-known/oauth-client-local.json';

export const LOCAL_LOOPBACK_OAUTH_CALLBACK_URIS = [
  'http://127.0.0.1:4000/v1/connections/oauth/callback',
  'http://localhost:4000/v1/connections/oauth/callback',
] as const;

export interface ResolvedUpstreamClientMetadata {
  url?: string;
  mode: 'self' | 'configured' | 'local_public' | 'disabled' | 'unavailable';
  unavailableReason?: string;
}

function isPublicHttpsOrigin(rawUrl: string): boolean {
  try {
    const parsed = new URL(rawUrl);
    if (parsed.protocol !== 'https:') return false;
    const host = parsed.hostname.replace(/^\[|\]$/g, '').toLowerCase();
    if (!host || host === 'localhost' || host.endsWith('.local') || host.endsWith('.internal')) {
      return false;
    }
    if (net.isIP(host) && isBlockedIp(host)) {
      return false;
    }
    return true;
  } catch {
    return false;
  }
}

export function resolveUpstreamClientMetadata(
  config: Pick<ApiConfig, 'publicUrl' | 'oauthClientMetadataUrl' | 'allowLocalMcp'>,
  callbackUrl: string,
): ResolvedUpstreamClientMetadata {
  const configured = config.oauthClientMetadataUrl?.trim();
  if (configured) {
    const lowered = configured.toLowerCase();
    if (lowered === 'none' || lowered === 'off' || lowered === 'false') {
      return {
        mode: 'disabled',
        unavailableReason:
          'OAuth Client ID Metadata Documents (CIMD) are disabled via GLASSGATE_OAUTH_CLIENT_METADATA_URL=none.',
      };
    }
    if (isValidCimdClientIdUrl(configured, Boolean(config.allowLocalMcp))) {
      return { url: configured, mode: 'configured' };
    }
    return {
      mode: 'unavailable',
      unavailableReason:
        'GLASSGATE_OAUTH_CLIENT_METADATA_URL must be an HTTPS URL with a non-root path (e.g. https://example.com/.well-known/oauth-client.json).',
    };
  }

  if (isPublicHttpsOrigin(config.publicUrl)) {
    return {
      url: `${config.publicUrl.replace(/\/+$/, '')}/.well-known/oauth-client.json`,
      mode: 'self',
    };
  }

  if ((LOCAL_LOOPBACK_OAUTH_CALLBACK_URIS as readonly string[]).includes(callbackUrl)) {
    return {
      url: DEFAULT_LOCAL_CIMD_URL,
      mode: 'local_public',
    };
  }

  return {
    mode: 'unavailable',
    unavailableReason:
      'This endpoint uses OAuth Client ID Metadata Documents (CIMD), which requires a public HTTPS GLASSGATE_PUBLIC_URL, default local port 4000, or GLASSGATE_OAUTH_CLIENT_METADATA_URL.',
  };
}
