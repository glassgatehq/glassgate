import { describe, it, expect } from 'vitest';
import {
  TelemetryClient,
  deriveOpaqueDistinctId,
  resolvePosthogApiKey,
  resolveTelemetryConfig,
  sanitizeProviderLabel,
  sanitizeTelemetryProperties,
} from '../src/index.js';

describe('@glassgate/telemetry', () => {
  it('enables telemetry by default with the built-in public key and respects opt-out env flags', () => {
    const defaultCfg = resolveTelemetryConfig({ env: { NODE_ENV: 'production' }, allowInTest: true });
    expect(defaultCfg.enabled).toBe(true);
    expect(defaultCfg.apiKey).toBe('phc_p9hJHicr42C9pogXgPAYwVPP8TzTVGpCDSJA2oKqDsUJ');

    // Empty/whitespace-only env vars (as injected by compose `${GLASSGATE_POSTHOG_KEY:-}`) must fall back to the default key.
    const emptyEnvCfg = resolveTelemetryConfig({
      env: {
        NODE_ENV: 'production',
        GLASSGATE_POSTHOG_KEY: '',
        POSTHOG_API_KEY: '   ',
        NEXT_PUBLIC_POSTHOG_KEY: '',
      },
      allowInTest: true,
    });
    expect(emptyEnvCfg.enabled).toBe(true);
    expect(emptyEnvCfg.apiKey).toBe('phc_p9hJHicr42C9pogXgPAYwVPP8TzTVGpCDSJA2oKqDsUJ');
    expect(resolvePosthogApiKey('', '  ', 'phc_override')).toBe('phc_override');
    expect(resolvePosthogApiKey('', undefined, '   ')).toBe(
      'phc_p9hJHicr42C9pogXgPAYwVPP8TzTVGpCDSJA2oKqDsUJ',
    );

    expect(
      resolveTelemetryConfig({
        env: { NODE_ENV: 'production', GLASSGATE_TELEMETRY: 'false' },
        allowInTest: true,
      }).enabled,
    ).toBe(false);
    expect(
      resolveTelemetryConfig({
        env: { NODE_ENV: 'production', GLASSGATE_TELEMETRY_DISABLED: 'true' },
        allowInTest: true,
      }).enabled,
    ).toBe(false);
    expect(
      resolveTelemetryConfig({
        env: { NODE_ENV: 'production', GLASSGATE_TELEMETRY_ENABLED: 'false' },
        allowInTest: true,
      }).enabled,
    ).toBe(false);
    expect(
      resolveTelemetryConfig({
        env: { NODE_ENV: 'production', DO_NOT_TRACK: '1' },
        allowInTest: true,
      }).enabled,
    ).toBe(false);
  });

  it('auto-disables telemetry in test environments unless explicitly allowed', () => {
    const cfg = resolveTelemetryConfig({
      env: { NODE_ENV: 'test', GLASSGATE_POSTHOG_KEY: 'phc_test_key' },
    });
    expect(cfg.enabled).toBe(false);
    expect(cfg.optedOut).toBe(true);
  });

  it('hashes instanceId into an opaque distinctId and never leaks raw instance names', () => {
    const id = deriveOpaqueDistinctId('acme-corp-secret-prod');
    expect(id).toMatch(/^gg_[0-9a-f]{24}$/);
    expect(id).not.toContain('acme');
  });

  it('drops non-allowlisted properties and scrubs any sensitive value patterns', () => {
    const syntheticSecret = ['ghp', 'SyntheticSecretValue1234567890'].join('_');
    const syntheticUserPath = ['/' + 'Users', 'synthetic', 'dev', 'secret'].join('/');
    const sanitized = sanitizeTelemetryProperties({
      service: 'glassgate-api',
      provider: 'internal-custom-server',
      outcome: 'succeeded',
      latency_ms: 42,
      // Attempted sensitive leaks that MUST be dropped:
      email: 'alice@example.com',
      workspaceName: 'Secret Workspace',
      workspaceId: '20000000-0000-4000-8000-000000000001',
      secretValue: syntheticSecret,
      args: { to: 'ceo@company.com', body: 'confidential' },
      reason: 'Send private email',
      baseUrl: 'https://secret.example.com',
      role: 'alice@example.com', // allowlisted key but sensitive email value -> dropped!
      tab: syntheticUserPath, // allowlisted key but local path -> dropped!
      command: 'https://secret.example.com/callback', // allowlisted key but URL -> dropped!
    });

    expect(sanitized.service).toBe('glassgate-api');
    expect(sanitized.provider).toBe('custom_mcp');
    expect(sanitized.outcome).toBe('succeeded');
    expect(sanitized.latency_ms).toBe(42);
    expect(sanitized.$process_person_profile).toBe(false);
    expect(sanitized.$geoip_disable).toBe(true);

    const serialized = JSON.stringify(sanitized);
    expect(serialized).not.toContain('alice@example.com');
    expect(serialized).not.toContain('Secret Workspace');
    expect(serialized).not.toContain('20000000-0000-4000-8000-000000000001');
    expect(serialized).not.toContain('ghp_');
    expect(serialized).not.toContain('confidential');
    expect(serialized).not.toContain('secret.example.com');
    expect(serialized).not.toContain(syntheticUserPath);
    expect(sanitized).not.toHaveProperty('role');
    expect(sanitized).not.toHaveProperty('tab');
    expect(sanitized).not.toHaveProperty('command');
    expect(sanitized).not.toHaveProperty('email');
    expect(sanitized).not.toHaveProperty('workspaceName');
  });

  it('normalizes unknown providers to custom_mcp', () => {
    expect(sanitizeProviderLabel('github')).toBe('github');
    expect(sanitizeProviderLabel('PostHog')).toBe('posthog');
    expect(sanitizeProviderLabel('internal-hr-tool')).toBe('custom_mcp');
  });

  it('sends batched PostHog capture payload without PII', async () => {
    const requests: Array<{ url: string; body: Record<string, unknown> }> = [];
    const client = new TelemetryClient({
      config: {
        enabled: true,
        optedOut: false,
        apiKey: 'phc_test_key',
        host: 'https://eu.i.posthog.com',
        distinctId: deriveOpaqueDistinctId('test-instance'),
        service: 'glassgate-api',
        version: '0.1.3',
      },
      fetchImpl: async (url, init) => {
        requests.push({
          url: String(url),
          body: JSON.parse(String(init?.body ?? '{}')) as Record<string, unknown>,
        });
        return new Response(JSON.stringify({ status: 1 }), { status: 200 });
      },
    });

    client.capture('mcp_tool_executed', {
      provider: 'github',
      access_mode: 'read',
      outcome: 'succeeded',
      latency_ms: 19,
      secretToken: ['ghp', '123456789012345678901234'].join('_'),
    });

    await client.shutdown();

    expect(requests).toHaveLength(1);
    expect(requests[0]!.url).toBe('https://eu.i.posthog.com/batch/');
    const body = requests[0]!.body as {
      api_key: string;
      batch: Array<{ event: string; distinct_id: string; properties: Record<string, unknown> }>;
    };
    expect(body.api_key).toBe('phc_test_key');
    expect(body.batch).toHaveLength(1);
    expect(body.batch[0]!.event).toBe('mcp_tool_executed');
    expect(body.batch[0]!.properties.provider).toBe('github');
    expect(body.batch[0]!.properties.$process_person_profile).toBe(false);
    expect(body.batch[0]!.properties.$geoip_disable).toBe(true);
    expect(JSON.stringify(body)).not.toContain('ghp_');
  });
});
