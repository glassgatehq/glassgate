import util from 'node:util';

const SECRET_SYMBOL = Symbol('glassgate.secret_value');

export class CredentialEndpointMismatchError extends Error {
  public readonly code = 'CREDENTIAL_ENDPOINT_MISMATCH';
  public readonly provider: string;
  public readonly targetHost: string;

  constructor(message: string, details: { provider: string; targetHost: string }) {
    super(message);
    this.name = 'CredentialEndpointMismatchError';
    this.provider = details.provider;
    this.targetHost = details.targetHost;
  }
}

/**
 * Canonicalizes, validates, deduplicates, and sorts allowed hostnames for credential pinning.
 * Rejects wildcard hosts (`*`), empty entries, URLs with paths/schemes, or control characters.
 */
export function normalizeAllowedHosts(hosts?: readonly string[] | null): string[] {
  if (!hosts || hosts.length === 0) return [];
  const normalized = new Set<string>();
  for (const raw of hosts) {
    const trimmed = String(raw).trim().toLowerCase();
    if (!trimmed) continue;
    if (trimmed.includes('*')) {
      throw new Error(`Wildcard host patterns are not permitted in credential bindings: ${raw}`);
    }
    if (trimmed.includes('://') || trimmed.includes('/') || trimmed.includes('@') || /\s/.test(trimmed)) {
      throw new Error(`Credential allowed host must be a bare hostname (no scheme or path): ${raw}`);
    }
    // Strip optional :port only if numeric, keeping bare hostname
    const hostOnly = trimmed.replace(/:\d+$/, '');
    if (!hostOnly || !/^[a-z0-9.-]+$/.test(hostOnly)) {
      throw new Error(`Invalid credential allowed hostname: ${raw}`);
    }
    normalized.add(hostOnly);
  }
  return Array.from(normalized).sort();
}

export interface SecretExposureRequest {
  url: string;
  headerName?: string;
  allowInsecureLocal?: boolean;
}

/**
 * Opaque non-serializable credential wrapper with optional endpoint & header slot pinning.
 * Prevents accidental disclosure in JSON.stringify, logger serialization,
 * error formatting, API DTO responses, or cross-host token exfiltration.
 */
export class SecretHandle {
  private readonly [SECRET_SYMBOL]: string;
  public readonly provider: string;
  public readonly alias: string;
  public readonly allowedHosts: readonly string[];
  public readonly allowedHeaders: readonly string[];

  constructor(
    value: string,
    meta: {
      provider: string;
      alias: string;
      allowedHosts?: readonly string[];
      allowedHeaders?: readonly string[];
    },
  ) {
    this[SECRET_SYMBOL] = value;
    this.provider = meta.provider;
    this.alias = meta.alias;
    this.allowedHosts = Object.freeze(normalizeAllowedHosts(meta.allowedHosts));
    this.allowedHeaders = Object.freeze(
      (meta.allowedHeaders && meta.allowedHeaders.length > 0
        ? meta.allowedHeaders
        : ['authorization']
      ).map((h) => h.trim().toLowerCase()),
    );
  }

  /**
   * Resolves the underlying secret immediately before an outbound request,
   * failing closed if protocol, destination host, or header slot violates the profile.
   */
  exposeForRequest(req: SecretExposureRequest): string {
    let parsed: URL;
    try {
      parsed = new URL(req.url);
    } catch {
      throw new CredentialEndpointMismatchError('Invalid outbound request URL for credential exposure', {
        provider: this.provider,
        targetHost: 'invalid-url',
      });
    }

    const host = parsed.hostname.toLowerCase();
    const isLocalLoopback =
      Boolean(req.allowInsecureLocal) &&
      parsed.protocol === 'http:' &&
      (host === '127.0.0.1' || host === 'localhost');

    if (parsed.protocol !== 'https:' && !isLocalLoopback) {
      throw new CredentialEndpointMismatchError(
        `Credential for ${this.provider} requires HTTPS transport (refused ${parsed.protocol}//${host})`,
        { provider: this.provider, targetHost: host },
      );
    }

    const header = (req.headerName ?? 'Authorization').trim().toLowerCase();
    if (!this.allowedHeaders.includes(header)) {
      throw new CredentialEndpointMismatchError(
        `Credential for ${this.provider} is not permitted in header "${req.headerName ?? header}"`,
        { provider: this.provider, targetHost: host },
      );
    }

    if (this.allowedHosts.length > 0 && !this.allowedHosts.includes(host)) {
      throw new CredentialEndpointMismatchError(
        `Credential for ${this.provider} is locked to [${this.allowedHosts.join(', ')}] and cannot be sent to ${host}`,
        { provider: this.provider, targetHost: host },
      );
    }

    return this[SECRET_SYMBOL];
  }

  /**
   * Legacy unpinned adapter escape hatch.
   * Fails closed if this SecretHandle was sealed with endpoint host restrictions.
   */
  unsafeExposeForAdapter(): string {
    if (this.allowedHosts.length > 0) {
      throw new CredentialEndpointMismatchError(
        `Endpoint-pinned SecretHandle for ${this.provider} requires exposeForRequest({ url })`,
        { provider: this.provider, targetHost: 'unspecified' },
      );
    }
    return this[SECRET_SYMBOL];
  }

  /**
   * Scrubs exact occurrences of the underlying secret (when >= 8 chars) from
   * upstream tool output or error strings before returning to the model/logs.
   */
  redactOutput(text: string): string {
    const val = this[SECRET_SYMBOL];
    if (!val || val.length < 8) return text;
    return text.split(val).join('[REDACTED]');
  }

  toJSON(): string {
    return `[REDACTED:${this.provider}:${this.alias}]`;
  }

  toString(): string {
    return `[REDACTED:${this.provider}:${this.alias}]`;
  }

  [util.inspect.custom](): string {
    return `SecretHandle([REDACTED:${this.provider}:${this.alias}])`;
  }
}

export interface CredentialRef {
  id: string;
  workspaceId: string;
  kind: 'encrypted_secret' | 'oauth_token';
  alias: string;
  allowedHosts?: string[];
}

export interface ValidatedExecutionGrant {
  grantId: string;
  workspaceId: string;
  invocationId: string;
  securityEpoch: number;
}

export interface ProviderStatus {
  provider: string;
  available: boolean;
  state: 'ready' | 'locked' | 'unavailable' | 'unconfigured' | 'error';
  message: string;
}

export interface CredentialProvider {
  health(): Promise<ProviderStatus>;
  resolveForOperation(ref: CredentialRef, grant: ValidatedExecutionGrant): Promise<SecretHandle>;
}
