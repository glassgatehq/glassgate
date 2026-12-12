import crypto from 'node:crypto';
import http from 'node:http';
import type { Pool } from 'pg';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { createPgPool, DEMO_IDS, runMigrations, seedSyntheticDemo } from '@glassgate/database';
import { buildCanonicalPushPopString } from '@glassgate/integrations';
import { buildApp } from '../../apps/api/src/app.js';
import { runWorkerSweep } from '../../apps/worker/src/index.js';

const TEST_DB_URL = process.env.DATABASE_URL ?? 'postgresql://postgres:postgres@localhost:5432/glassgate_test';

async function startMockPushRelay() {
  const rootPair = crypto.generateKeyPairSync('ed25519');
  let pushMode: '200' | '410' = '200';
  const receivedPushes: Array<{ body: Record<string, unknown>; cert: string; verifiedSig: boolean }> = [];
  const enrolledKeys = new Map<string, crypto.KeyObject>();

  const server = http.createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on('data', (c: Buffer) => chunks.push(c));
    req.on('end', () => {
      const rawBody = Buffer.concat(chunks);
      const urlPath = (req.url ?? '/').split('?')[0]!;

      if (req.method === 'GET' && urlPath === '/healthz') {
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(
          JSON.stringify({
            ok: true,
            service: 'glassgate-push-relay',
            version: '0.1.0',
            protocolVersion: 1,
            authMode: 'ed25519_pop',
            bundleId: 'com.glassgate.companion',
            environments: ['production'],
          }),
        );
        return;
      }

      if (req.method === 'GET' && urlPath === '/v1/instances/challenge') {
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(
          JSON.stringify({
            protocolVersion: 1,
            challengeToken: 'mock.challenge.token.0123456789abcdef',
            salt: '0123456789abcdef0123456789abcdef',
            difficulty: 8,
            expiresAt: new Date(Date.now() + 60_000).toISOString(),
          }),
        );
        return;
      }

      if (req.method === 'POST' && urlPath === '/v1/instances/register') {
        const parsed = JSON.parse(rawBody.toString('utf8')) as {
          publicKeySpkiBase64: string;
        };
        const instanceId = `inst_${crypto.randomBytes(16).toString('hex')}`;
        const pubKey = crypto.createPublicKey({
          key: Buffer.from(parsed.publicKeySpkiBase64, 'base64'),
          format: 'der',
          type: 'spki',
        });
        const certPayload = Buffer.from(JSON.stringify({ sub: instanceId, pk: parsed.publicKeySpkiBase64 })).toString(
          'base64url',
        );
        const certSig = crypto.sign(null, Buffer.from(certPayload), rootPair.privateKey).toString('base64url');
        const cert = `${certPayload}.${certSig}`;
        enrolledKeys.set(cert, pubKey);
        res.writeHead(201, { 'content-type': 'application/json' });
        res.end(
          JSON.stringify({
            protocolVersion: 1,
            instanceId,
            certificate: cert,
            expiresAt: new Date(Date.now() + 30 * 86_400_000).toISOString(),
            renewAfter: new Date(Date.now() + 21 * 86_400_000).toISOString(),
            limits: { instancePerMinute: 30, instancePerDay: 1000, devicePerMinute: 10, devicePerDay: 200 },
          }),
        );
        return;
      }

      if (req.method === 'POST' && urlPath === '/v1/push') {
        const cert = String(req.headers['x-glassgate-cert'] ?? '');
        const ts = String(req.headers['x-glassgate-timestamp'] ?? '');
        const nonce = String(req.headers['x-glassgate-nonce'] ?? '');
        const sig = String(req.headers['x-glassgate-signature'] ?? '');
        const pubKey = enrolledKeys.get(cert);
        let verifiedSig = false;
        if (pubKey && ts && nonce && sig) {
          const canonical = buildCanonicalPushPopString({
            method: 'POST',
            path: '/v1/push',
            timestamp: ts,
            nonce,
            rawBody,
          });
          verifiedSig = crypto.verify(null, Buffer.from(canonical, 'utf8'), pubKey, Buffer.from(sig, 'base64url'));
        }
        const body = JSON.parse(rawBody.toString('utf8')) as Record<string, unknown>;
        receivedPushes.push({ body, cert, verifiedSig });

        if (!verifiedSig) {
          res.writeHead(401, { 'content-type': 'application/json' });
          res.end(JSON.stringify({ error: 'INVALID_SIGNATURE' }));
          return;
        }
        if (pushMode === '410') {
          res.writeHead(410, { 'content-type': 'application/json' });
          res.end(
            JSON.stringify({
              delivered: false,
              code: 'APNS_UNREGISTERED',
              reason: 'Unregistered',
              removeToken: true,
              permanent: true,
            }),
          );
          return;
        }
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ delivered: true, status: 'http_200', apnsId: crypto.randomUUID() }));
        return;
      }

      res.writeHead(404);
      res.end();
    });
  });

  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', () => resolve()));
  const addr = server.address();
  const port = typeof addr === 'object' && addr ? addr.port : 0;

  return {
    baseUrl: `http://127.0.0.1:${port}`,
    receivedPushes,
    setPushMode(m: '200' | '410') {
      pushMode = m;
    },
    async close() {
      await new Promise<void>((resolve) => server.close(() => resolve()));
    },
  };
}

describe('Self-Hosted Push Relay End-to-End (API Enrollment -> Status -> Worker Ed25519 Push -> 410 Prune)', () => {
  let pool: Pool;
  let relay: Awaited<ReturnType<typeof startMockPushRelay>>;

  beforeAll(async () => {
    pool = createPgPool(TEST_DB_URL);
    await runMigrations(pool);
    await seedSyntheticDemo(pool);
    await pool.query("UPDATE jobs SET status = 'completed' WHERE status = 'queued'");
    relay = await startMockPushRelay();
  });

  afterAll(async () => {
    await pool.query("UPDATE instance_push_settings SET mode = 'off', relay_preset = 'official', relay_url = NULL, has_relay_credentials = false, relay_private_key_pem = NULL, relay_certificate = NULL, updated_by = NULL WHERE id = 1").catch(() => {});
    await relay.close();
    await pool.end();
  });

  it('enrolls via PoW + Ed25519, flips /v1/push/status apnsConfigured=true for existing iOS app, dispatches opaque wake-ups, and prunes 410 tokens', async () => {
    const built = await buildApp({
      pool,
      allowDevAuth: true,
      hostedMode: false,
      allowLocalPushRelayForTest: true,
      telemetryDisabled: true,
    });

    try {
      // Authenticate as instance owner
      const loginRes = await built.app.inject({
        method: 'POST',
        url: '/v1/auth/dev-session',
        payload: { email: 'founder@glassgate.local' },
      });
      expect(loginRes.statusCode).toBe(200);
      const token = loginRes.json<{ token: string }>().token;
      const authHeaders = { authorization: `Bearer ${token}` };

      // 1. Verify relay health check endpoint
      const checkRes = await built.app.inject({
        method: 'POST',
        url: '/v1/instance/push-settings/check-relay',
        headers: authHeaders,
        payload: { preset: 'custom', relayUrl: relay.baseUrl },
      });
      expect(checkRes.statusCode).toBe(200);
      expect(checkRes.json()).toMatchObject({ reachable: true, protocolVersion: 1 });

      // 2. Enroll with mock relay (Ed25519 keypair stays on server; never returned to client!)
      const enrollRes = await built.app.inject({
        method: 'POST',
        url: '/v1/instance/push-settings/enroll-relay',
        headers: authHeaders,
        payload: { preset: 'custom', relayUrl: relay.baseUrl },
      });
      expect(enrollRes.statusCode).toBe(200);
      const enrolled = enrollRes.json();
      expect(enrolled.effectiveMode).toBe('relay');
      expect(enrolled.pushConfigured).toBe(true);
      expect(enrolled.hasRelayCredentials).toBe(true);
      expect(enrolled.relayInstanceId).toMatch(/^inst_/);
      expect(JSON.stringify(enrolled)).not.toContain('BEGIN PRIVATE KEY');

      // 3. Existing iOS app checks GET /v1/push/status -> immediately sees apnsConfigured: true!
      const statusRes = await built.app.inject({
        method: 'GET',
        url: `/v1/push/status?workspaceId=${DEMO_IDS.workspaceId}`,
        headers: authHeaders,
      });
      expect(statusRes.statusCode).toBe(200);
      expect(statusRes.json()).toMatchObject({
        apnsConfigured: true,
        pushMode: 'relay',
      });

      // 4. Register an iPhone push token on a synthetic device and send a test push
      const fakeApnsHex = 'cafebabe'.repeat(8);
      const devId = crypto.randomUUID();
      await pool.query(
        `INSERT INTO devices (id, workspace_id, user_id, name, platform, status, capabilities)
         VALUES ($1, $2, $3, 'Test iPhone', 'ios', 'active', '["approval"]'::jsonb)`,
        [devId, DEMO_IDS.workspaceId, DEMO_IDS.userId],
      );
      await pool.query(
        `INSERT INTO push_subscriptions (workspace_id, device_id, apns_token_enc, opaque_handle, environment)
         VALUES ($1, $2, $3, $4, 'production')`,
        [DEMO_IDS.workspaceId, devId, Buffer.from(fakeApnsHex, 'utf8'), crypto.randomBytes(16).toString('hex')],
      );

      const testPushRes = await built.app.inject({
        method: 'POST',
        url: '/v1/notifications/test',
        headers: authHeaders,
        payload: { workspaceId: DEMO_IDS.workspaceId },
      });
      expect(testPushRes.statusCode).toBe(200);
      expect(testPushRes.json()).toMatchObject({
        ok: true,
        apnsConfigured: true,
        pushMode: 'relay',
        queuedApnsPush: true,
      });

      // 5. Run worker sweep -> delivers valid Ed25519 PoP-signed opaque push to relay
      await runWorkerSweep(pool, {}, undefined, {
        hostedMode: false,
        allowLocalRelayForTest: true,
        disableCoalescing: true,
      });

      const matchingPush = relay.receivedPushes.find((p) => p.body.deviceToken === fakeApnsHex);
      expect(matchingPush).toBeDefined();
      expect(matchingPush!.verifiedSig).toBe(true);
      expect(matchingPush!.body).toEqual({
        deviceToken: fakeApnsHex,
        environment: 'production',
        kind: 'test',
      });

      // 6. Simulate Apple 410 Unregistered -> worker automatically prunes dead subscription
      relay.setPushMode('410');
      await pool.query(
        `INSERT INTO jobs (workspace_id, job_type, payload) VALUES ($1, 'apns.notify_test', '{"requestedBy":"test"}'::jsonb)`,
        [DEMO_IDS.workspaceId],
      );
      await runWorkerSweep(pool, {}, undefined, {
        hostedMode: false,
        allowLocalRelayForTest: true,
        disableCoalescing: true,
      });

      const remainingSubs = await pool.query(
        'SELECT id FROM push_subscriptions WHERE workspace_id = $1 AND device_id = $2',
        [DEMO_IDS.workspaceId, devId],
      );
      expect(remainingSubs.rowCount).toBe(0);

      await pool.query('DELETE FROM devices WHERE id = $1', [devId]);
    } finally {
      await built.app.close();
    }
  });
});
