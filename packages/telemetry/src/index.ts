import crypto from 'node:crypto';
import {
  DEFAULT_POSTHOG_API_KEY,
  isFalsyEnvFlag,
  isTruthyEnvFlag,
  normalizePosthogHost,
  sanitizeTelemetryProperties,
  type TelemetryProperties,
} from './sanitize.js';

export * from './sanitize.js';

export interface TelemetryConfig {
  enabled: boolean;
  optedOut: boolean;
  apiKey: string;
  host: string;
  distinctId: string;
  service: string;
  version: string;
}

export interface ResolveTelemetryOptions {
  env?: Record<string, string | undefined>;
  service?: string;
  version?: string;
  instanceSeed?: string;
  allowInTest?: boolean;
}

export function deriveOpaqueDistinctId(seed: string, prefix = 'gg'): string {
  const hash = crypto.createHash('sha256').update(`glassgate:telemetry:${seed}`).digest('hex');
  return `${prefix}_${hash.slice(0, 24)}`;
}

export function resolveTelemetryConfig(options: ResolveTelemetryOptions = {}): TelemetryConfig {
  const env = options.env ?? process.env;
  const isTestEnv = !options.allowInTest && (env.NODE_ENV === 'test' || Boolean(env.VITEST));

  const optedOut =
    isFalsyEnvFlag(env.GLASSGATE_TELEMETRY) ||
    isFalsyEnvFlag(env.GLASSGATE_TELEMETRY_ENABLED) ||
    isTruthyEnvFlag(env.GLASSGATE_TELEMETRY_DISABLED) ||
    isTruthyEnvFlag(env.DO_NOT_TRACK) ||
    isTestEnv;

  const apiKey = (
    env.GLASSGATE_POSTHOG_KEY ??
    env.POSTHOG_API_KEY ??
    env.NEXT_PUBLIC_POSTHOG_KEY ??
    DEFAULT_POSTHOG_API_KEY
  ).trim();

  const host = normalizePosthogHost(
    env.GLASSGATE_POSTHOG_HOST ?? env.POSTHOG_HOST ?? env.NEXT_PUBLIC_POSTHOG_HOST,
  );

  const rawSeed = options.instanceSeed ?? env.GLASSGATE_INSTANCE_ID ?? 'glassgate-oss';
  const distinctId = deriveOpaqueDistinctId(rawSeed, 'gg_inst');
  const enabled = !optedOut && apiKey.length > 0;

  return {
    enabled,
    optedOut,
    apiKey,
    host,
    distinctId,
    service: options.service ?? 'glassgate',
    version: options.version ?? '0.1.3',
  };
}

interface QueuedTelemetryEvent {
  event: string;
  distinct_id: string;
  properties: Record<string, string | number | boolean>;
  timestamp: string;
}

export interface TelemetryClientOptions {
  config?: TelemetryConfig;
  fetchImpl?: typeof fetch;
  flushAt?: number;
  flushIntervalMs?: number;
}

export class TelemetryClient {
  readonly config: TelemetryConfig;
  private readonly fetchImpl: typeof fetch;
  private readonly flushAt: number;
  private readonly flushIntervalMs: number;
  private queue: QueuedTelemetryEvent[] = [];
  private timer: ReturnType<typeof setInterval> | null = null;
  private flushing: Promise<void> | null = null;
  private closed = false;

  constructor(options: TelemetryClientOptions = {}) {
    this.config = options.config ?? resolveTelemetryConfig();
    this.fetchImpl = options.fetchImpl ?? fetch;
    this.flushAt = Math.max(1, options.flushAt ?? 20);
    this.flushIntervalMs = Math.max(1000, options.flushIntervalMs ?? 10_000);

    if (this.config.enabled && this.flushIntervalMs > 0) {
      this.timer = setInterval(() => {
        void this.flush();
      }, this.flushIntervalMs);
      this.timer.unref?.();
    }
  }

  get isEnabled(): boolean {
    return this.config.enabled;
  }

  capture(event: string, properties?: TelemetryProperties): void {
    if (this.closed || !this.config.enabled) return;
    const cleanEvent = event.trim().slice(0, 80);
    if (!cleanEvent) return;

    const sanitized = sanitizeTelemetryProperties({
      service: this.config.service,
      version: this.config.version,
      platform: process.platform,
      arch: process.arch,
      ...(properties ?? {}),
    });

    if (this.queue.length >= 500) {
      this.queue.shift();
    }

    this.queue.push({
      event: cleanEvent,
      distinct_id: this.config.distinctId,
      properties: sanitized,
      timestamp: new Date().toISOString(),
    });

    if (this.queue.length >= this.flushAt) {
      void this.flush();
    }
  }

  async flush(): Promise<void> {
    if (!this.config.enabled || this.queue.length === 0) return;
    if (this.flushing) {
      await this.flushing;
      return;
    }

    const batch = this.queue.splice(0, 100);
    if (batch.length === 0) return;

    const run = (async () => {
      try {
        await this.fetchImpl(`${this.config.host}/batch/`, {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
          },
          body: JSON.stringify({
            api_key: this.config.apiKey,
            batch,
          }),
          signal: AbortSignal.timeout(4000),
        });
      } catch {
        // Telemetry must fail silently and never impact control-plane reliability.
      }
    })();

    this.flushing = run;
    try {
      await run;
    } finally {
      this.flushing = null;
    }
  }

  async shutdown(): Promise<void> {
    this.closed = true;
    if (this.timer) {
      clearInterval(this.timer);
      this.timer = null;
    }
    await this.flush();
  }
}

export function createNoopTelemetryClient(service = 'glassgate'): TelemetryClient {
  return new TelemetryClient({
    config: {
      enabled: false,
      optedOut: true,
      apiKey: '',
      host: 'https://eu.i.posthog.com',
      distinctId: 'gg_inst_noop',
      service,
      version: '0.1.3',
    },
  });
}
