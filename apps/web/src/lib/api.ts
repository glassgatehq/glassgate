import { GLASSGATE_VERSION, type GlassgateBuildInfo } from '@glassgate/contracts';

export interface RuntimeTelemetryConfig {
  enabled: boolean;
  optedOut: boolean;
  posthogKey: string | null;
  posthogHost: string | null;
}

export type RuntimeVersionInfo = GlassgateBuildInfo;

const DEFAULT_SOURCE_URL = 'https://github.com/glassgatehq/glassgate';

let runtimeApiBase: string | null = null;
let runtimeMcpUrl: string | null = null;
let runtimeDevAuthEnabled: boolean | null = null;
let runtimeHostedMode: boolean | null = null;
let runtimeSourceUrl: string | null = null;
let runtimeTelemetryConfig: RuntimeTelemetryConfig | null = null;
let runtimeVersionInfo: RuntimeVersionInfo | null = null;
let runtimeTurnstileSiteKey: string | null | undefined = undefined;

export class ApiError extends Error {
  status: number;
  code?: string;
  details?: Record<string, unknown>;

  constructor(message: string, status: number, code?: string, details?: Record<string, unknown>) {
    super(message);
    this.name = 'ApiError';
    this.status = status;
    this.code = code;
    this.details = details;
  }
}

function alignLoopbackHost(urlStr: string): string {
  if (typeof window === 'undefined') return urlStr;
  const pageHost = window.location.hostname;
  if (pageHost !== 'localhost' && pageHost !== '127.0.0.1') return urlStr;
  try {
    const parsed = new URL(urlStr);
    if (
      (parsed.hostname === 'localhost' || parsed.hostname === '127.0.0.1') &&
      parsed.hostname !== pageHost
    ) {
      parsed.hostname = pageHost;
      return parsed.toString().replace(/\/$/, '');
    }
  } catch {
    // ignore invalid URL
  }
  return urlStr;
}

export async function initRuntimeApiBase(): Promise<string> {
  if (runtimeApiBase) return runtimeApiBase;
  try {
    const res = await fetch('/api/runtime-config', { cache: 'no-store' });
    if (res.ok) {
      const data = (await res.json()) as {
        apiUrl?: string;
        mcpUrl?: string;
        devAuthEnabled?: boolean;
        hostedMode?: boolean;
        sourceUrl?: string;
        version?: string;
        commitSha?: string | null;
        displayVersion?: string;
        turnstileSiteKey?: string | null;
        telemetry?: RuntimeTelemetryConfig;
      };
      if (typeof data.devAuthEnabled === 'boolean') {
        runtimeDevAuthEnabled = data.devAuthEnabled;
      }
      if (typeof data.hostedMode === 'boolean') {
        runtimeHostedMode = data.hostedMode;
      }
      if ('turnstileSiteKey' in data) {
        runtimeTurnstileSiteKey =
          typeof data.turnstileSiteKey === 'string' && data.turnstileSiteKey.trim()
            ? data.turnstileSiteKey.trim()
            : null;
      }
      if (typeof data.sourceUrl === 'string' && data.sourceUrl.trim()) {
        runtimeSourceUrl = data.sourceUrl.trim();
      }
      if (typeof data.version === 'string' && data.version.trim()) {
        const version = data.version.trim();
        const commitSha = typeof data.commitSha === 'string' && data.commitSha.trim() ? data.commitSha.trim() : null;
        runtimeVersionInfo = {
          version,
          commitSha,
          displayVersion:
            typeof data.displayVersion === 'string' && data.displayVersion.trim()
              ? data.displayVersion.trim()
              : commitSha
                ? `v${version} (${commitSha})`
                : `v${version}`,
        };
      }
      if (data.telemetry && typeof data.telemetry.enabled === 'boolean') {
        runtimeTelemetryConfig = data.telemetry;
      }
      if (typeof data.mcpUrl === 'string' && data.mcpUrl.trim()) {
        runtimeMcpUrl = alignLoopbackHost(data.mcpUrl.trim().replace(/\/+$/, ''));
      }
      if (data.apiUrl) {
        runtimeApiBase = alignLoopbackHost(data.apiUrl);
        return runtimeApiBase;
      }
    }
  } catch {
    // ignore
  }
  return getApiBase();
}

export async function getRuntimeDevAuthEnabled(): Promise<boolean> {
  if (runtimeDevAuthEnabled !== null) return runtimeDevAuthEnabled;
  await initRuntimeApiBase();
  return runtimeDevAuthEnabled === true;
}

export function getCachedRuntimeHostedMode(): boolean {
  return runtimeHostedMode === true;
}

export async function getRuntimeHostedMode(): Promise<boolean> {
  if (runtimeHostedMode !== null) return runtimeHostedMode;
  await initRuntimeApiBase();
  return runtimeHostedMode === true;
}

export function getRuntimeSourceUrl(): string {
  return runtimeSourceUrl ?? process.env.NEXT_PUBLIC_SOURCE_URL ?? DEFAULT_SOURCE_URL;
}

export async function getRuntimeTelemetryConfig(): Promise<RuntimeTelemetryConfig> {
  if (runtimeTelemetryConfig) return runtimeTelemetryConfig;
  await initRuntimeApiBase();
  return (
    runtimeTelemetryConfig ?? {
      enabled: false,
      optedOut: true,
      posthogKey: null,
      posthogHost: null,
    }
  );
}

export async function getRuntimeTurnstileSiteKey(): Promise<string | null> {
  if (runtimeTurnstileSiteKey !== undefined) return runtimeTurnstileSiteKey;
  await initRuntimeApiBase();
  return runtimeTurnstileSiteKey ?? null;
}

export function getCachedRuntimeVersionInfo(): RuntimeVersionInfo {
  return (
    runtimeVersionInfo ?? {
      version: GLASSGATE_VERSION,
      commitSha: null,
      displayVersion: `v${GLASSGATE_VERSION}`,
    }
  );
}

export async function getRuntimeVersionInfo(): Promise<RuntimeVersionInfo> {
  if (runtimeVersionInfo) return runtimeVersionInfo;
  await initRuntimeApiBase();
  return getCachedRuntimeVersionInfo();
}

export function getApiBase(): string {
  if (runtimeApiBase) return runtimeApiBase;
  if (process.env.NEXT_PUBLIC_API_URL) return alignLoopbackHost(process.env.NEXT_PUBLIC_API_URL);
  if (
    typeof window !== 'undefined' &&
    (window.location.hostname === 'localhost' || window.location.hostname === '127.0.0.1')
  ) {
    return `http://${window.location.hostname}:4000`;
  }
  return 'http://localhost:4000';
}

export function getMcpUrl(): string {
  if (runtimeMcpUrl) return runtimeMcpUrl;
  const envMcp = process.env.NEXT_PUBLIC_MCP_URL?.trim();
  if (envMcp) return alignLoopbackHost(envMcp.replace(/\/+$/, ''));
  return `${getApiBase().replace(/\/+$/, '')}/mcp`;
}

export async function apiFetch<T>(
  path: string,
  options: RequestInit & { token?: string | null } = {},
): Promise<T> {
  const base = await initRuntimeApiBase();
  const { token, ...init } = options;
  const headers = new Headers(init.headers);
  headers.set('X-Glassgate-Client', 'web');
  const method = (init.method ?? 'GET').toUpperCase();
  if (method !== 'GET' && method !== 'HEAD' && method !== 'OPTIONS') {
    headers.set('X-Glassgate-CSRF', '1');
  }
  if (init.body && !headers.has('Content-Type')) {
    headers.set('Content-Type', 'application/json');
  }
  if (token) {
    headers.set('Authorization', `Bearer ${token}`);
  }
  const res = await fetch(`${base}${path}`, {
    ...init,
    headers,
    credentials: 'include',
  });
  if (!res.ok) {
    const err = (await res.json().catch(() => ({ message: res.statusText }))) as {
      message?: string;
      code?: string;
      details?: Record<string, unknown>;
    };
    let message = err.message ?? err.code ?? `HTTP ${res.status}`;
    if (err.code === 'VALIDATION_ERROR' && Array.isArray(err.details?.issues) && err.details.issues.length > 0) {
      const first = err.details.issues[0] as { path?: unknown[]; message?: string } | undefined;
      if (first && typeof first.message === 'string') {
        const field = Array.isArray(first.path) && first.path.length > 0 ? first.path.join('.') : '';
        message = field ? `${message}: ${field} (${first.message})` : `${message}: ${first.message}`;
      }
    }
    throw new ApiError(
      message,
      res.status,
      err.code,
      err.details,
    );
  }
  const contentType = res.headers.get('content-type') ?? '';
  if (contentType.includes('application/json')) {
    return (await res.json()) as T;
  }
  return (await res.text()) as unknown as T;
}
