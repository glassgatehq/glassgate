import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import crypto from 'node:crypto';
import type { Pool } from 'pg';
import { createPgPool, DEMO_IDS, runMigrations, seedSyntheticDemo } from '@glassgate/database';
import { TelemetryClient, deriveOpaqueDistinctId } from '@glassgate/telemetry';
import { buildApp } from '../../apps/api/src/app.js';

const TEST_DB_URL = process.env.DATABASE_URL ?? 'postgresql://postgres:postgres@localhost:5432/glassgate_test';

describe('PostHog Telemetry Touchpoints & Zero-Sensitive-Data Invariant', () => {
  let pool: Pool;

  beforeAll(async () => {
    pool = createPgPool(TEST_DB_URL);
    await runMigrations(pool);
    await seedSyntheticDemo(pool);
  });

  afterAll(async () => {
    await pool.end();
  });

  it('exposes /v1/telemetry/config reflecting opt-out state without leaking keys when opted out', async () => {
    const { app } = await buildApp({ pool, allowDevAuth: true, telemetryDisabled: true });
    try {
      const res = await app.inject({ method: 'GET', url: '/v1/telemetry/config' });
      expect(res.statusCode).toBe(200);
      const body = res.json() as {
        enabled: boolean;
        optedOut: boolean;
        posthogKey: string | null;
        posthogHost: string | null;
      };
      expect(body.enabled).toBe(false);
      expect(body.optedOut).toBe(true);
      expect(body.posthogKey).toBeNull();
      expect(body.posthogHost).toBeNull();
    } finally {
      await app.close();
    }
  });

  it('captures core control-plane events with zero PII, secrets, payloads, or Space names', async () => {
    const capturedBatches: Array<{
      url: string;
      api_key: string;
      batch: Array<{ event: string; distinct_id: string; properties: Record<string, unknown> }>;
    }> = [];

    const telemetry = new TelemetryClient({
      config: {
        enabled: true,
        optedOut: false,
        apiKey: 'phc_integration_test_key',
        host: 'https://eu.i.posthog.com',
        distinctId: deriveOpaqueDistinctId('acme-secret-instance'),
        service: 'glassgate-api',
        version: '0.1.2',
      },
      flushAt: 100,
      fetchImpl: async (url, init) => {
        const parsed = JSON.parse(String(init?.body ?? '{}')) as {
          api_key: string;
          batch: Array<{ event: string; distinct_id: string; properties: Record<string, unknown> }>;
        };
        capturedBatches.push({ url: String(url), ...parsed });
        return new Response(JSON.stringify({ status: 1 }), { status: 200 });
      },
    });

    const { app } = await buildApp({ pool, allowDevAuth: true, telemetry });
    try {
      const cfgRes = await app.inject({ method: 'GET', url: '/v1/telemetry/config' });
      expect(cfgRes.statusCode).toBe(200);
      const cfgBody = cfgRes.json() as { enabled: boolean; posthogHost: string | null };
      expect(cfgBody.enabled).toBe(true);
      expect(cfgBody.posthogHost).toBe('https://eu.i.posthog.com');

      const loginRes = await app.inject({
        method: 'POST',
        url: '/v1/auth/dev-session',
        payload: { email: 'founder@glassgate.local' },
      });
      expect(loginRes.statusCode).toBe(200);
      const { token } = loginRes.json() as { token: string };

      const agentRes = await app.inject({
        method: 'POST',
        url: '/v1/agents',
        headers: { authorization: `Bearer ${token}` },
        payload: {
          workspaceId: DEMO_IDS.workspaceId,
          name: `Secret Agent ${crypto.randomBytes(3).toString('hex')}`,
          clientType: 'cursor',
          preset: 'balanced',
          allowedScopes: ['mcp:tools', 'memory:read', 'memory:propose'],
        },
      });
      expect(agentRes.statusCode).toBe(201);

      const secretMemoryMarker = 'TOP_SECRET_SALARY_999999';
      const memRes = await app.inject({
        method: 'POST',
        url: '/v1/memory',
        headers: { authorization: `Bearer ${token}` },
        payload: {
          workspaceId: DEMO_IDS.workspaceId,
          title: 'Private Compensation Note',
          content: `Confidential note ${secretMemoryMarker}`,
          scope: 'hr-private',
          category: 'fact',
          classification: 'sensitive',
        },
      });
      expect(memRes.statusCode).toBe(201);

      const searchRes = await app.inject({
        method: 'POST',
        url: '/v1/memory/search',
        headers: { authorization: `Bearer ${token}` },
        payload: {
          workspaceId: DEMO_IDS.workspaceId,
          query: secretMemoryMarker,
        },
      });
      expect(searchRes.statusCode).toBe(200);

      const regRes = await app.inject({
        method: 'POST',
        url: '/oauth/register',
        payload: {
          client_name: 'Confidential Claude Client',
          redirect_uris: ['http://127.0.0.1:49999/callback'],
        },
      });
      expect(regRes.statusCode).toBe(201);
    } finally {
      await app.close();
    }

    const events = capturedBatches.flatMap((b) => b.batch);
    const eventNames = events.map((e) => e.event);
    expect(eventNames).toContain('user_logged_in');
    expect(eventNames).toContain('agent_created');
    expect(eventNames).toContain('memory_created');
    expect(eventNames).toContain('memory_searched');
    expect(eventNames).toContain('oauth_client_registered');

    const serialized = JSON.stringify(capturedBatches);
    expect(serialized).not.toContain('founder@glassgate.local');
    expect(serialized).not.toContain('TOP_SECRET_SALARY_999999');
    expect(serialized).not.toContain('Private Compensation Note');
    expect(serialized).not.toContain('Confidential Claude Client');
    expect(serialized).not.toContain('acme-secret-instance');
    expect(serialized).not.toContain(DEMO_IDS.workspaceId);
    expect(serialized).not.toContain('gg_ag_');
    expect(serialized).not.toContain('gg_csec_');

    for (const ev of events) {
      expect(ev.properties.$process_person_profile).toBe(false);
      expect(ev.properties.$geoip_disable).toBe(true);
    }
  });
});
