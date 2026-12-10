'use client';

import {
  sanitizeTelemetryProperties,
  type TelemetryProperties,
} from '@glassgate/telemetry/sanitize';
import { getCachedRuntimeVersionInfo, getRuntimeTelemetryConfig } from './api';

const BROWSER_OPT_OUT_KEY = 'glassgate_telemetry_opt_out';
const ANON_INSTALL_ID_KEY = 'glassgate_anon_telemetry_id';

function getBrowserDoNotTrack(): boolean {
  if (typeof navigator === 'undefined') return false;
  return navigator.doNotTrack === '1' || navigator.doNotTrack === 'yes';
}

export function getBrowserTelemetryOptOut(): boolean {
  if (typeof window === 'undefined') return false;
  try {
    return window.localStorage.getItem(BROWSER_OPT_OUT_KEY) === '1';
  } catch {
    return false;
  }
}

export function setBrowserTelemetryOptOut(optOut: boolean): void {
  if (typeof window === 'undefined') return;
  try {
    if (optOut) {
      window.localStorage.setItem(BROWSER_OPT_OUT_KEY, '1');
    } else {
      window.localStorage.removeItem(BROWSER_OPT_OUT_KEY);
    }
  } catch {
    // ignore storage errors
  }
}

function getOpaqueBrowserDistinctId(): string {
  if (typeof window === 'undefined') return 'gg_web_ssr';
  try {
    const existing = window.localStorage.getItem(ANON_INSTALL_ID_KEY);
    if (existing && /^gg_web_[0-9a-f-]+$/i.test(existing)) {
      return existing;
    }
    const fresh =
      typeof crypto !== 'undefined' && typeof crypto.randomUUID === 'function'
        ? `gg_web_${crypto.randomUUID().replace(/-/g, '').slice(0, 24)}`
        : `gg_web_${Math.random().toString(16).slice(2, 14)}`;
    window.localStorage.setItem(ANON_INSTALL_ID_KEY, fresh);
    return fresh;
  } catch {
    return 'gg_web_ephemeral';
  }
}

export async function trackWebEvent(event: string, properties?: TelemetryProperties): Promise<void> {
  if (typeof window === 'undefined') return;
  if (getBrowserDoNotTrack() || getBrowserTelemetryOptOut()) return;

  const cfg = await getRuntimeTelemetryConfig().catch(() => null);
  if (!cfg || !cfg.enabled || cfg.optedOut || !cfg.posthogKey || !cfg.posthogHost) {
    return;
  }

  const cleanEvent = event.trim().slice(0, 80);
  if (!cleanEvent) return;

  // Strictly non-sensitive properties only: NO URLs, NO DOM scraping, NO emails, NO Space names.
  const sanitized = sanitizeTelemetryProperties({
    service: 'glassgate-web',
    version: getCachedRuntimeVersionInfo().version,
    platform: 'web',
    ...(properties ?? {}),
  });

  try {
    await fetch(`${cfg.posthogHost}/capture/`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      keepalive: true,
      body: JSON.stringify({
        api_key: cfg.posthogKey,
        event: cleanEvent,
        distinct_id: getOpaqueBrowserDistinctId(),
        properties: sanitized,
        timestamp: new Date().toISOString(),
      }),
    });
  } catch {
    // Telemetry must fail silently and never interrupt the Cockpit UI.
  }
}
