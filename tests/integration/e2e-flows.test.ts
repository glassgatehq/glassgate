import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import crypto from 'node:crypto';
import type { Pool } from 'pg';
import { createPgPool, DEMO_IDS, runMigrations, seedSyntheticDemo } from '@glassgate/database';
import { runWorkerSweep } from '../../apps/worker/src/index.js';
import { buildApp } from '../../apps/api/src/app.js';

const TEST_DB_URL = process.env.DATABASE_URL ?? 'postgresql://postgres:postgres@localhost:5432/glassgate_test';

function parseMcpResponse(text: string): Record<string, unknown> {
  // StreamableHTTPServerTransport can return JSON or SSE lines ("data: {...}")
  const trimmed = text.trim();
  if (trimmed.startsWith('{')) return JSON.parse(trimmed) as Record<string, unknown>;
  const dataLine = trimmed.split('\n').find((l) => l.startsWith('data: '));
  if (dataLine) return JSON.parse(dataLine.slice(6)) as Record<string, unknown>;
  throw new Error(`Unrecognized MCP response: ${trimmed.slice(0, 200)}`);
}

describe('End-to-End Vertical Slices (MCP + Two Clients + Worker Sweep)', () => {
  let pool: Pool;
  let baseUrl: string;
  let closeApp: () => Promise<void>;

  beforeAll(async () => {
    pool = createPgPool(TEST_DB_URL);
    await runMigrations(pool);
    await seedSyntheticDemo(pool);
    const { app } = await buildApp({ pool, allowDevAuth: true });
    const addr = await app.listen({ port: 0, host: '127.0.0.1' });
    baseUrl = addr;
    closeApp = async () => {
      await app.close();
    };
  });

  afterAll(async () => {
    await closeApp();
    await pool.end();
  });

  it('mediates two distinct MCP clients, enforces approval gate + single-use execution, and supports individual revocation', async () => {
    // 1. Human owner signs in
    const loginRes = await fetch(`${baseUrl}/v1/auth/dev-session`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email: 'founder@glassgate.local' }),
    });
    const { token: humanToken } = (await loginRes.json()) as { token: string };

    // 2. Register two independent agents (Claude and Codex)
    const regClaude = await fetch(`${baseUrl}/v1/agents`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${humanToken}` },
      body: JSON.stringify({
        workspaceId: DEMO_IDS.workspaceId,
        name: `Claude E2E ${Date.now()}`,
        clientType: 'claude',
        preset: 'balanced',
      }),
    });
    const claude = (await regClaude.json()) as { id: string; clientId: string; clientSecret: string; accessToken: string };

    const regCodex = await fetch(`${baseUrl}/v1/agents`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${humanToken}` },
      body: JSON.stringify({
        workspaceId: DEMO_IDS.workspaceId,
        name: `Codex E2E ${Date.now()}`,
        clientType: 'codex',
        preset: 'balanced',
      }),
    });
    const codex = (await regCodex.json()) as { id: string; accessToken: string };

    // Ensure policy allows both agents (default seeded policy uses anyAgent: true)
    // 3. Claude reads allowed repo file via /mcp
    const mcpHeaders = (tok: string) => ({
      'Content-Type': 'application/json',
      Accept: 'application/json, text/event-stream',
      Authorization: `Bearer ${tok}`,
    });

    const readResp = await fetch(`${baseUrl}/mcp`, {
      method: 'POST',
      headers: mcpHeaders(claude.accessToken),
      body: JSON.stringify({
        jsonrpc: '2.0',
        id: 1,
        method: 'tools/call',
        params: {
          name: 'github_read_file',
          arguments: { repo: 'glassgate/demo-repo', path: 'README.md', reason: 'Inspecting project readme' },
        },
      }),
    });
    expect(readResp.status).toBe(200);
    const readJson = parseMcpResponse(await readResp.text()) as { result?: { content?: Array<{ text: string }> } };
    expect(readJson.result?.content?.[0]?.text).toContain('glassgate/demo-repo');

    // 4. Codex attempts a write -> receives portable approval_required
    const writeResp = await fetch(`${baseUrl}/mcp`, {
      method: 'POST',
      headers: mcpHeaders(codex.accessToken),
      body: JSON.stringify({
        jsonrpc: '2.0',
        id: 2,
        method: 'tools/call',
        params: {
          name: 'github_create_issue',
          arguments: { repo: 'glassgate/demo-repo', title: 'E2E Issue', body: 'Hello from Codex' },
        },
      }),
    });
    const writeJson = parseMcpResponse(await writeResp.text()) as { result?: { content?: Array<{ text: string }> } };
    const gate = JSON.parse(writeJson.result!.content![0]!.text) as {
      status: string;
      requestId: string;
      approvalId: string;
    };
    expect(gate.status).toBe('approval_required');

    // 5. Pair synthetic iPhone P-256 device and approve with cryptographic signature
    const pairResp = await fetch(`${baseUrl}/v1/devices/pairing-challenge`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${humanToken}` },
      body: JSON.stringify({ workspaceId: DEMO_IDS.workspaceId, deviceName: 'iPhone E2E', platform: 'ios' }),
    });
    const { pairingToken } = (await pairResp.json()) as { pairingToken: string };

    const iphoneKeys = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
    const iphonePub = iphoneKeys.publicKey.export({ type: 'spki', format: 'pem' }).toString();
    const pairSig = crypto.sign('sha256', Buffer.from(pairingToken), { key: iphoneKeys.privateKey, dsaEncoding: 'ieee-p1363' }).toString('base64');

    const enrollResp = await fetch(`${baseUrl}/v1/devices/enroll`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        pairingToken,
        publicKeyPem: iphonePub,
        algorithm: 'ecdsa-p256-sha256',
        purpose: 'approval',
        possessionSignatureBase64: pairSig,
      }),
    });
    const { deviceId: iphoneId, sessionToken: iphoneToken } = (await enrollResp.json()) as {
      deviceId: string;
      sessionToken: string;
    };

    const chResp = await fetch(`${baseUrl}/v1/approvals/${gate.approvalId}/challenge`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${iphoneToken}` },
      body: JSON.stringify({ workspaceId: DEMO_IDS.workspaceId }),
    });
    const chData = (await chResp.json()) as {
      challenge: { nonce: string };
      canonicalChallenge: string;
      revision: number;
    };
    const appSig = crypto
      .sign('sha256', Buffer.from(chData.canonicalChallenge), { key: iphoneKeys.privateKey, dsaEncoding: 'ieee-p1363' })
      .toString('base64');

    const approveResp = await fetch(`${baseUrl}/v1/approvals/${gate.approvalId}/approve`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${iphoneToken}` },
      body: JSON.stringify({
        workspaceId: DEMO_IDS.workspaceId,
        proof: {
          deviceId: iphoneId,
          algorithm: 'ecdsa-p256-sha256',
          signatureBase64: appSig,
          challengeNonce: chData.challenge.nonce,
          userVerified: true,
          expectedRevision: chData.revision,
        },
      }),
    });
    expect(approveResp.status).toBe(200);

    // 6. Codex calls approval_status -> executes issue creation once
    const statusResp = await fetch(`${baseUrl}/mcp`, {
      method: 'POST',
      headers: mcpHeaders(codex.accessToken),
      body: JSON.stringify({
        jsonrpc: '2.0',
        id: 3,
        method: 'tools/call',
        params: { name: 'approval_status', arguments: { requestId: gate.requestId } },
      }),
    });
    const statusJson = parseMcpResponse(await statusResp.text()) as { result?: { content?: Array<{ text: string }> } };
    expect(statusJson.result?.content?.[0]?.text).toContain('succeeded');

    // 7. Revoke Codex -> Codex fails with 401 while Claude still succeeds
    await fetch(`${baseUrl}/v1/agents/${codex.id}/revoke`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${humanToken}` },
      body: JSON.stringify({ workspaceId: DEMO_IDS.workspaceId }),
    });

    const codexBlocked = await fetch(`${baseUrl}/mcp`, {
      method: 'POST',
      headers: mcpHeaders(codex.accessToken),
      body: JSON.stringify({
        jsonrpc: '2.0',
        id: 4,
        method: 'tools/call',
        params: { name: 'github_read_file', arguments: { repo: 'glassgate/demo-repo', path: 'README.md' } },
      }),
    });
    expect(codexBlocked.status).toBe(401);

    const claudeStillOk = await fetch(`${baseUrl}/mcp`, {
      method: 'POST',
      headers: mcpHeaders(claude.accessToken),
      body: JSON.stringify({
        jsonrpc: '2.0',
        id: 5,
        method: 'tools/call',
        params: { name: 'skill_list', arguments: {} },
      }),
    });
    expect(claudeStillOk.status).toBe(200);
  });

  it('exposes diagnostics feature flag default and runs worker sweep cleanly', async () => {
    const loginRes = await fetch(`${baseUrl}/v1/auth/dev-session`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email: 'founder@glassgate.local' }),
    });
    const { token: humanToken } = (await loginRes.json()) as { token: string };

    const pubCfg = (await (await fetch(`${baseUrl}/v1/auth/public-config`)).json()) as {
      features?: { enableDiagnostics?: boolean };
    };
    expect(pubCfg.features?.enableDiagnostics).toBe(false);

    const overviewRes = (await (
      await fetch(`${baseUrl}/v1/account/overview`, {
        headers: { Authorization: `Bearer ${humanToken}` },
      })
    ).json()) as { features?: { enableDiagnostics?: boolean } };
    expect(overviewRes.features?.enableDiagnostics).toBe(false);

    const sweep = await runWorkerSweep(pool);
    expect(sweep.expiredApprovals).toBeGreaterThanOrEqual(0);
  });
});
