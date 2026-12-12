/**
 * Privacy-first telemetry sanitizer & strict property allowlist.
 *
 * Security invariant: Glassgate NEVER transmits secrets, PII, emails, names,
 * URLs, file paths, prompts, tool arguments, tool outputs, memory contents,
 * commit payloads, or Space/workspace names. Any property key outside
 * ALLOWED_TELEMETRY_KEYS or any value matching a sensitive pattern is dropped.
 */

export const TELEMETRY_LIB_NAME = 'glassgate-telemetry';
export const TELEMETRY_LIB_VERSION = '0.3.1';
export const DEFAULT_POSTHOG_HOST = 'https://eu.i.posthog.com';

/**
 * Optional built-in OSS PostHog public project ingestion key (write-only `phc_...`).
 * Leave empty to require `GLASSGATE_POSTHOG_KEY` / `POSTHOG_API_KEY` in environment,
 * or set to the official public Glassgate OSS PostHog project key.
 * Operators can always opt out via `GLASSGATE_TELEMETRY_DISABLED=true` or `DO_NOT_TRACK=1`.
 */
export const DEFAULT_POSTHOG_API_KEY = 'phc_p9hJHicr42C9pogXgPAYwVPP8TzTVGpCDSJA2oKqDsUJ';

export const ALLOWED_TELEMETRY_KEYS = new Set<string>([
  'service',
  'version',
  'platform',
  'arch',
  'provider',
  'client_type',
  'routing_mode',
  'preset',
  'access_mode',
  'grant_type',
  'grant_mode',
  'decision',
  'outcome',
  'stage',
  'category',
  'auth_method',
  'registration_source',
  'tool_mode',
  'tool_category',
  'firewall_outcome',
  'firewall_provider',
  'classification',
  'trust_status',
  'format',
  'tab',
  'command',
  'namespace',
  'role',
  'kind',
  'latency_ms',
  'count',
  'tool_count',
  'expired_approvals',
  'expired_leases',
  'purged_receipts',
  'processed_jobs',
  'had_findings',
  'flagged',
  'tls_pinned',
  'sidecar_enabled',
  'apns_configured',
  'push_mode',
  'sandbox',
  'dev_auth',
  'locked_down',
  'has_grant',
  'is_reconnect',
]);

const SENSITIVE_VALUE_PATTERNS: RegExp[] = [
  /https?:\/\//i,
  /\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b/i,
  /(?:^|\s)\/(?:Users|home|var|etc|tmp|private)\//i,
  /[A-Za-z]:\\/,
  /-----BEGIN\s+[A-Z0-9 ]*PRIVATE KEY-----/,
  /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{12,}\b/,
  /\b(?:sk-ant-|sk-(?:proj-)?)[A-Za-z0-9_-]{12,}\b/,
  /\bxox[baprs]-[A-Za-z0-9-]{8,}\b/,
  /\bAKIA[0-9A-Z]{16}\b/,
  /\bAIza[0-9A-Za-z_-]{20,}\b/,
  /\bgg_(?:ag|ar|hs|cid|csec|code|pair|inv)_[A-Za-z0-9_-]{6,}\b/,
  /\bBearer\s+[A-Za-z0-9._-]{8,}\b/i,
];

const KNOWN_CONNECTOR_PROVIDERS = new Set<string>([
  'github',
  'google',
  'google_workspace',
  'slack',
  'linear',
  'notion',
  'figma',
  'vercel',
  'microsoft',
  'dropbox',
  'spotify',
  'posthog',
  'cloudflare',
  'sentry',
  'jira',
  'confluence',
  'asana',
  'gitlab',
  'stripe',
  'twilio',
  'supabase',
  'neon',
  'upstash',
  'planetscale',
  'airtable',
  'hubspot',
  'salesforce',
  'zendesk',
  'intercom',
  'datadog',
  'pagerduty',
  'aws',
  'gcp',
  'azure',
  'anthropic',
  'openai',
  'cloudflare_clef',
  'typesafe_jev',
  'local_onnx',
  'heuristics',
  'glassgate_builtin',
  'custom_mcp',
  'remote_mcp',
]);

export function sanitizeProviderLabel(rawProvider: string | null | undefined): string {
  if (!rawProvider) return 'unknown';
  const normalized = rawProvider.trim().toLowerCase();
  if (KNOWN_CONNECTOR_PROVIDERS.has(normalized)) {
    return normalized;
  }
  return 'custom_mcp';
}

export function isSensitiveValueString(value: string): boolean {
  for (const rx of SENSITIVE_VALUE_PATTERNS) {
    if (rx.test(value)) return true;
  }
  return false;
}

export type TelemetryPropertyValue = string | number | boolean;
export type TelemetryProperties = Record<string, TelemetryPropertyValue | null | undefined>;

export function sanitizeTelemetryProperties(
  rawProps: Record<string, unknown> | undefined,
): Record<string, TelemetryPropertyValue> {
  const sanitized: Record<string, TelemetryPropertyValue> = {
    $process_person_profile: false,
    $geoip_disable: true,
    $lib: TELEMETRY_LIB_NAME,
    $lib_version: TELEMETRY_LIB_VERSION,
  };

  if (!rawProps) return sanitized;

  for (const [key, rawVal] of Object.entries(rawProps)) {
    if (!ALLOWED_TELEMETRY_KEYS.has(key)) continue;
    if (rawVal === null || rawVal === undefined) continue;

    if (typeof rawVal === 'boolean') {
      sanitized[key] = rawVal;
      continue;
    }

    if (typeof rawVal === 'number') {
      if (Number.isFinite(rawVal)) {
        sanitized[key] = rawVal;
      }
      continue;
    }

    if (typeof rawVal === 'string') {
      const trimmed = rawVal.trim().slice(0, 64);
      if (!trimmed) continue;
      if (isSensitiveValueString(trimmed)) continue;
      if (key === 'provider') {
        sanitized[key] = sanitizeProviderLabel(trimmed);
      } else {
        sanitized[key] = trimmed;
      }
    }
  }

  return sanitized;
}

export function isTruthyEnvFlag(value: string | undefined): boolean {
  if (!value) return false;
  const norm = value.trim().toLowerCase();
  return norm === '1' || norm === 'true' || norm === 'yes' || norm === 'on';
}

export function isFalsyEnvFlag(value: string | undefined): boolean {
  if (!value) return false;
  const norm = value.trim().toLowerCase();
  return norm === '0' || norm === 'false' || norm === 'no' || norm === 'off';
}

export function resolvePosthogApiKey(...candidates: Array<string | undefined>): string {
  for (const candidate of candidates) {
    const trimmed = (candidate ?? '').trim();
    if (trimmed.length > 0) {
      return trimmed;
    }
  }
  return DEFAULT_POSTHOG_API_KEY;
}

export function normalizePosthogHost(rawHost: string | undefined): string {
  const candidate = (rawHost ?? '').trim() || DEFAULT_POSTHOG_HOST;
  try {
    const parsed = new URL(candidate);
    if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
      return DEFAULT_POSTHOG_HOST;
    }
    return parsed.origin + parsed.pathname.replace(/\/+$/, '');
  } catch {
    return DEFAULT_POSTHOG_HOST;
  }
}
