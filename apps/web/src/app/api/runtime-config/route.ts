import { NextResponse } from 'next/server';
import { getGlassgateBuildInfo } from '@glassgate/contracts';
import {
  DEFAULT_POSTHOG_API_KEY,
  isFalsyEnvFlag,
  isTruthyEnvFlag,
  normalizePosthogHost,
} from '@glassgate/telemetry/sanitize';

export const dynamic = 'force-dynamic';

const DEFAULT_SOURCE_URL = 'https://github.com/glassgatehq/glassgate';

export function GET() {
  const devAuthEnabled =
    process.env.NODE_ENV !== 'production' && process.env.GLASSGATE_DEV_AUTH === 'true';

  const optedOut =
    isFalsyEnvFlag(process.env.GLASSGATE_TELEMETRY) ||
    isFalsyEnvFlag(process.env.GLASSGATE_TELEMETRY_ENABLED) ||
    isTruthyEnvFlag(process.env.GLASSGATE_TELEMETRY_DISABLED) ||
    isTruthyEnvFlag(process.env.DO_NOT_TRACK) ||
    process.env.NODE_ENV === 'test';

  const posthogKey = (
    process.env.GLASSGATE_POSTHOG_KEY ??
    process.env.POSTHOG_API_KEY ??
    process.env.NEXT_PUBLIC_POSTHOG_KEY ??
    DEFAULT_POSTHOG_API_KEY
  ).trim();

  const posthogHost = normalizePosthogHost(
    process.env.GLASSGATE_POSTHOG_HOST ??
      process.env.POSTHOG_HOST ??
      process.env.NEXT_PUBLIC_POSTHOG_HOST,
  );

  const telemetryEnabled = !optedOut && posthogKey.length > 0;
  const hostedMode =
    isTruthyEnvFlag(process.env.GLASSGATE_HOSTED_MODE) ||
    isTruthyEnvFlag(process.env.NEXT_PUBLIC_HOSTED_MODE);
  const turnstileSiteKey =
    (
      process.env.GLASSGATE_TURNSTILE_SITE_KEY ??
      process.env.TURNSTILE_SITE_KEY ??
      process.env.NEXT_PUBLIC_TURNSTILE_SITE_KEY ??
      ''
    ).trim() || null;
  const buildInfo = getGlassgateBuildInfo();

  const rawDomain = (process.env.GLASSGATE_DOMAIN ?? '')
    .trim()
    .replace(/^https?:\/\//i, '')
    .replace(/\/.*$/, '')
    .toLowerCase();
  const domainOrigin =
    rawDomain && rawDomain !== 'localhost' && rawDomain !== '127.0.0.1' ? `https://${rawDomain}` : '';

  const resolvedApiUrl =
    process.env.GLASSGATE_API_URL?.trim() ||
    process.env.GLASSGATE_PUBLIC_URL?.trim() ||
    domainOrigin ||
    process.env.NEXT_PUBLIC_API_URL?.trim() ||
    '';

  return NextResponse.json({
    apiUrl: resolvedApiUrl,
    mcpUrl: process.env.GLASSGATE_MCP_URL?.trim() || process.env.NEXT_PUBLIC_MCP_URL?.trim() || '',
    devAuthEnabled: hostedMode ? false : devAuthEnabled,
    hostedMode,
    sourceUrl: process.env.GLASSGATE_SOURCE_URL ?? process.env.NEXT_PUBLIC_SOURCE_URL ?? DEFAULT_SOURCE_URL,
    version: buildInfo.version,
    commitSha: buildInfo.commitSha,
    displayVersion: buildInfo.displayVersion,
    turnstileSiteKey,
    telemetry: {
      enabled: telemetryEnabled,
      optedOut,
      posthogKey: telemetryEnabled ? posthogKey : null,
      posthogHost: telemetryEnabled ? posthogHost : null,
    },
  });
}
