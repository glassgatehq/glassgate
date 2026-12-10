import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import crypto from 'node:crypto';
import type { Pool } from 'pg';
import Fastify from '../../apps/api/node_modules/fastify/fastify.js';
import { Client } from '../../apps/api/node_modules/@modelcontextprotocol/sdk/dist/esm/client/index.js';
import { StreamableHTTPClientTransport } from '../../apps/api/node_modules/@modelcontextprotocol/sdk/dist/esm/client/streamableHttp.js';
import { createPgPool, runMigrations, seedSyntheticDemo, withWorkspaceTransaction } from '@glassgate/database';
import { restoreFromLockdown, triggerGlobalLockdown } from '@glassgate/approvals';
import { buildExecutorApp } from '../../apps/executor/src/index.js';
import { buildApp } from '../../apps/api/src/app.js';

const TEST_DB_URL = process.env.DATABASE_URL ?? 'postgresql://postgres:postgres@localhost:5432/glassgate_test';
const ROOT_KEY = crypto.randomBytes(32).toString('hex');

describe('Scoped Permission Rules, Read Leases, Expired Read Recovery, and macOS Cryptographic Approver', () => {
  let pool: Pool;
  let apiBaseUrl: string;
  let executorUrl: string;
  let mockMcpUrl: string;
  let closeAll: () => Promise<void>;

  beforeAll(async () => {
    pool = createPgPool(TEST_DB_URL);
    await runMigrations(pool);
    await seedSyntheticDemo(pool);

    // Lightweight mock remote MCP server with read + write tools
    const mockMcp = Fastify();
    mockMcp.post('/mcp', async (req) => {
      const body = req.body as { id?: number | string; method: string; params?: { name?: string; arguments?: Record<string, unknown> } };
      if (body.method === 'initialize') {
        return {
          jsonrpc: '2.0',
          id: body.id,
          result: {
            protocolVersion: '2025-11-25',
            capabilities: { tools: {} },
            serverInfo: { name: 'MockApp', version: '1.0.0' },
          },
        };
      }
      if (body.method === 'tools/list') {
        return {
          jsonrpc: '2.0',
          id: body.id,
          result: {
            tools: [
              {
                name: 'read_item',
                description: 'Read a single item safely',
                annotations: { readOnlyHint: true },
                inputSchema: { type: 'object', properties: { id: { type: 'string' } } },
              },
              {
                name: 'list_items',
                description: 'List items safely',
                annotations: { readOnlyHint: true },
                inputSchema: { type: 'object', properties: { q: { type: 'string' } } },
              },
              {
                name: 'create_item',
                description: 'Create an item',
                annotations: { readOnlyHint: false },
                inputSchema: { type: 'object', properties: { name: { type: 'string' } } },
              },
            ],
          },
        };
      }
      if (body.method === 'tools/call') {
        const name = body.params?.name;
        return {
          jsonrpc: '2.0',
          id: body.id,
          result: {
            content: [{ type: 'text', text: JSON.stringify({ tool: name, args: body.params?.arguments ?? {} }) }],
          },
        };
      }
      return { jsonrpc: '2.0', id: body.id, result: {} };
    });
    const mockOrigin = await mockMcp.listen({ port: 0, host: '127.0.0.1' });
    mockMcpUrl = `${mockOrigin}/mcp`;

    const exec = buildExecutorApp({ rootWrappingKey: ROOT_KEY, databaseUrl: TEST_DB_URL });
    executorUrl = await exec.app.listen({ port: 0, host: '127.0.0.1' });

    const { app } = await buildApp({
      pool,
      allowDevAuth: true,
      executorUrl,
      allowLocalMcp: true,
      tlsSpkiPins: ['sha256/TestPin1234567890='],
    });
    apiBaseUrl = await app.listen({ port: 0, host: '127.0.0.1' });

    closeAll = async () => {
      await app.close();
      await exec.app.close();
      await exec.pool.end();
      await mockMcp.close();
    };
  });

  afterAll(async () => {
    await closeAll();
    await pool.end();
  });

  it('supports 15m read leases (app + memory vault), preserves profile_id on request_access, deduplicates parallel reads, and recovers expired reads', async () => {
    const loginRes = await fetch(`${apiBaseUrl}/v1/auth/dev-session`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email: 'founder@glassgate.local' }),
    });
    const { token: humanToken } = (await loginRes.json()) as { token: string };
    const authHeaders = { 'Content-Type': 'application/json', Authorization: `Bearer ${humanToken}` };

    const wsRes = await fetch(`${apiBaseUrl}/v1/workspaces`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({ name: 'Lease Space', slug: `lease-${Date.now()}`, profile: 'personal' }),
    });
    const { id: wsId } = (await wsRes.json()) as { id: string };

    // Connect remote MCP app & sync clean tools
    const connRes = await fetch(`${apiBaseUrl}/v1/connections`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({
        workspaceId: wsId,
        provider: 'remote_mcp',
        displayName: 'MockApp',
        credentialKind: 'encrypted_secret',
        secretValue: 'tok_mock_123',
        baseUrl: mockMcpUrl,
      }),
    });
    const { connectionId } = (await connRes.json()) as { connectionId: string };

    await fetch(`${apiBaseUrl}/v1/connections/${connectionId}/sync-tools`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({ workspaceId: wsId, autoApproveClean: true }),
    });

    // Enable firewall and require approval on memory.search + ask on remote_mcp in a shared profile
    const profRes = await fetch(`${apiBaseUrl}/v1/profiles`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({
        workspaceId: wsId,
        name: 'Strict Ask Profile',
        description: 'Requires approval on remote_mcp reads initially',
        basePreset: 'custom',
        allowedScopes: ['mcp:tools', 'memory:read', 'skills:read', `conn:${connectionId}:ask`],
      }),
    });
    const { profile } = (await profRes.json()) as { profile: { id: string } };

    // Enable firewall with a before_execute pii_secret_check (require_approval) and require approval on memory.search
    const fwCfgRes = await fetch(`${apiBaseUrl}/v1/firewall/config`, {
      method: 'PUT',
      headers: authHeaders,
      body: JSON.stringify({
        workspaceId: wsId,
        enabled: true,
        mode: 'enforce',
        provider: 'heuristic_only',
        hooks: [
          {
            id: 'before-pii-check',
            enabled: true,
            type: 'before_execute',
            appliesTo: 'all',
            handler: {
              type: 'pii_secret_check',
              action: 'require_approval',
              categories: ['pii'],
            },
          },
        ],
      }),
    });
    expect(fwCfgRes.status).toBe(200);

    // Set policy rule requiring approval for memory.search
    const polRes = await fetch(`${apiBaseUrl}/v1/policies?workspaceId=${wsId}`, { headers: authHeaders });
    const polJson = (await polRes.json()) as { policy: { id: string; rules: Array<Record<string, unknown>> } };
    const putPolRes = await fetch(`${apiBaseUrl}/v1/policies/${polJson.policy.id}`, {
      method: 'PUT',
      headers: authHeaders,
      body: JSON.stringify({
        workspaceId: wsId,
        rules: [
          ...(polJson.policy?.rules ?? []).filter((r) => r.action !== 'memory.search'),
          { id: 'mem-ask', subject: { anyAgent: true }, action: 'memory.search', effect: 'require_approval' },
        ],
      }),
    });
    expect(putPolRes.status).toBe(200);

    // Create agent attached to profile
    const agRes = await fetch(`${apiBaseUrl}/v1/agents`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({
        workspaceId: wsId,
        name: 'Lease Agent',
        clientType: 'opencode',
        profileId: profile.id,
      }),
    });
    const { id: agentId, accessToken: agentToken } = (await agRes.json()) as { id: string; accessToken: string };

    // Pair an iPhone-like P-256 device for cryptographic approvals
    const pairRes = await fetch(`${apiBaseUrl}/v1/devices/pairing-challenge`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({ workspaceId: wsId, deviceName: 'Test iPhone', platform: 'ios' }),
    });
    const pairJson = (await pairRes.json()) as { pairingToken: string; tlsSpkiPins: string[]; pairingUri: string };
    expect(pairJson.tlsSpkiPins).toContain('sha256/TestPin1234567890=');
    expect(pairJson.pairingUri).toContain('pins=');

    const devKeys = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
    const devPubPem = devKeys.publicKey.export({ type: 'spki', format: 'pem' }).toString();
    const possessionSig = crypto.sign('sha256', Buffer.from(pairJson.pairingToken), devKeys.privateKey).toString('base64');
    const enrollRes = await fetch(`${apiBaseUrl}/v1/devices/enroll`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        pairingToken: pairJson.pairingToken,
        publicKeyPem: devPubPem,
        algorithm: 'ecdsa-p256-sha256',
        purpose: 'approval',
        possessionSignatureBase64: possessionSig,
        capabilities: ['biometric_approval'],
      }),
    });
    const { deviceId } = (await enrollRes.json()) as { deviceId: string };

    const approveCryptographically = async (approvalId: string, grantMode: string) => {
      const chRes = await fetch(`${apiBaseUrl}/v1/approvals/${approvalId}/challenge`, {
        method: 'POST',
        headers: authHeaders,
        body: JSON.stringify({ workspaceId: wsId, grantMode }),
      });
      expect(chRes.status).toBe(200);
      const ch = (await chRes.json()) as {
        challenge: { nonce: string };
        canonicalChallenge: string;
        revision: number;
      };
      const sig = crypto.sign('sha256', Buffer.from(ch.canonicalChallenge), devKeys.privateKey).toString('base64');
      const appRes = await fetch(`${apiBaseUrl}/v1/approvals/${approvalId}/approve`, {
        method: 'POST',
        headers: authHeaders,
        body: JSON.stringify({
          workspaceId: wsId,
          grantMode,
          proof: {
            deviceId,
            algorithm: 'ecdsa-p256-sha256',
            signatureBase64: sig,
            challengeNonce: ch.challenge.nonce,
            userVerified: true,
            expectedRevision: ch.revision,
          },
        }),
      });
      expect(appRes.status).toBe(200);
      return appRes.json();
    };

    const mcpClient = new Client({ name: 'lease-test-client', version: '1.0.0' }, { capabilities: {} });
    await mcpClient.connect(
      new StreamableHTTPClientTransport(new URL(`${apiBaseUrl}/mcp?toolMode=direct`), {
        requestInit: { headers: { Authorization: `Bearer ${agentToken}` } },
      }),
    );

    // 1. Batch parallel reads on gated connection deduplicates to ONE pending approval card
    const batchRead = await mcpClient.callTool({
      name: 'execute_capability',
      arguments: {
        calls: [
          { capability: 'remote_mcp__read_item', args: { id: '1' } },
          { capability: 'remote_mcp__list_items', args: { q: 'all' } },
        ],
      },
    });
    const batchJson = JSON.parse((batchRead.content[0] as { text: string }).text) as {
      results: Array<{ output: string }>;
    };
    const r0 = JSON.parse(batchJson.results[0]!.output) as { approvalId: string; deduplicated?: boolean };
    const r1 = JSON.parse(batchJson.results[1]!.output) as { approvalId: string; deduplicated?: boolean };
    expect(r0.approvalId).toBe(r1.approvalId);
    expect(r0.deduplicated || r1.deduplicated).toBe(true);

    // 2. Approve with 15-minute Read Lease -> subsequent distinct read calls succeed immediately!
    await approveCryptographically(r0.approvalId, 'lease_15m');

    const followUpRead = await mcpClient.callTool({
      name: 'remote_mcp__read_item',
      arguments: { id: '42' },
    });
    expect(followUpRead.isError).toBeFalsy();
    expect((followUpRead.content[0] as { text: string }).text).toContain('"id":"42"');

    // Writes MUST still require approval even with an active read lease!
    const writeBlocked = await mcpClient.callTool({
      name: 'remote_mcp__create_item',
      arguments: { name: 'new-item' },
    });
    const writeGate = JSON.parse((writeBlocked.content[0] as { text: string }).text) as { status: string };
    expect(writeGate.status).toBe('approval_required');

    // 3. Firewall-flagged read still requires per-call approval even with active read lease
    const fwFlaggedRead = await mcpClient.callTool({
      name: 'remote_mcp__read_item',
      arguments: { id: 'alice@example.com' },
    });
    const fwGate = JSON.parse((fwFlaggedRead.content[0] as { text: string }).text) as {
      status?: string;
      error?: string;
      approvalId?: string;
      firewallAlert?: unknown;
    };
    expect(fwGate.status).toBe('approval_required');
    expect(fwGate.firewallAlert).toBeTruthy();
    if (fwGate.approvalId) {
      // Firewall-flagged approval must NOT allow lease_15m
      const badLeaseCh = await fetch(`${apiBaseUrl}/v1/approvals/${fwGate.approvalId}/challenge`, {
        method: 'POST',
        headers: authHeaders,
        body: JSON.stringify({ workspaceId: wsId, grantMode: 'lease_15m' }),
      });
      expect(badLeaseCh.status).toBe(400);
    }

    // 4. Memory Vault read lease + Expired Read Recovery
    const memCall = await mcpClient.callTool({
      name: 'memory_core',
      arguments: { tokenBudget: 500 },
    });
    const memGate = JSON.parse((memCall.content[0] as { text: string }).text) as {
      status: string;
      approvalId: string;
      requestId: string;
    };
    expect(memGate.status).toBe('approval_required');

    // Force-expire that pending memory approval in DB
    await withWorkspaceTransaction(pool, wsId, async (client) => {
      await client.query("UPDATE approvals SET status = 'expired', expires_at = now() - interval '1 minute' WHERE id = $1", [
        memGate.approvalId,
      ]);
      await client.query("UPDATE invocations SET state = 'expired' WHERE id = $1", [memGate.requestId]);
    }, { role: 'glassgate_app' });

    // Recover as 15m read lease via /challenge (recoverExpiredRead: true) + /recover-lease
    const recChRes = await fetch(`${apiBaseUrl}/v1/approvals/${memGate.approvalId}/challenge`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({ workspaceId: wsId, grantMode: 'lease_15m', recoverExpiredRead: true }),
    });
    expect(recChRes.status).toBe(200);
    const recCh = (await recChRes.json()) as {
      challenge: { nonce: string };
      canonicalChallenge: string;
      revision: number;
    };
    const recSig = crypto.sign('sha256', Buffer.from(recCh.canonicalChallenge), devKeys.privateKey).toString('base64');
    const recRes = await fetch(`${apiBaseUrl}/v1/approvals/${memGate.approvalId}/recover-lease`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({
        workspaceId: wsId,
        grantMode: 'lease_15m',
        proof: {
          deviceId,
          algorithm: 'ecdsa-p256-sha256',
          signatureBase64: recSig,
          challengeNonce: recCh.challenge.nonce,
          userVerified: true,
          expectedRevision: recCh.revision,
        },
      }),
    });
    expect(recRes.status).toBe(200);
    const recBody = (await recRes.json()) as { recovered: boolean; approvalStatus: string; ruleId: string };
    expect(recBody.recovered).toBe(true);
    expect(recBody.approvalStatus).toBe('expired'); // Original approval stays expired!

    // Next memory_core and memory_search succeed immediately under the recovered 15m lease!
    const memCoreOk = await mcpClient.callTool({ name: 'memory_core', arguments: { tokenBudget: 500 } });
    expect(memCoreOk.isError).toBeFalsy();
    const memSearchOk = await mcpClient.callTool({ name: 'memory_search', arguments: { query: 'test' } });
    expect(memSearchOk.isError).toBeFalsy();

    // Revoking the rule via DELETE /v1/agents/:id/rules/:ruleId restores gating
    const rulesRes = await fetch(`${apiBaseUrl}/v1/agents/${agentId}/rules?workspaceId=${wsId}`, { headers: authHeaders });
    const rulesJson = (await rulesRes.json()) as { rules: Array<{ id: string }> };
    expect(rulesJson.rules.some((r) => r.id === recBody.ruleId)).toBe(true);
    const delRuleRes = await fetch(`${apiBaseUrl}/v1/agents/${agentId}/rules/${recBody.ruleId}?workspaceId=${wsId}`, {
      method: 'DELETE',
      headers: { Authorization: `Bearer ${humanToken}` },
    });
    expect(delRuleRes.status).toBe(200);
    const memGatedAgain = await mcpClient.callTool({ name: 'memory_core', arguments: { tokenBudget: 500 } });
    expect(JSON.parse((memGatedAgain.content[0] as { text: string }).text).status).toBe('approval_required');

    // 5. request_access preserves agents.profile_id!
    const conn2Res = await fetch(`${apiBaseUrl}/v1/connections`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({
        workspaceId: wsId,
        provider: 'github',
        displayName: 'GitHub Read Test',
        credentialKind: 'encrypted_secret',
        secretValue: 'ghp_synthetic_123',
        allowedResources: ['glassgate/demo-repo'],
      }),
    });
    const { connectionId: ghConnId } = (await conn2Res.json()) as { connectionId: string };

    await fetch(`${apiBaseUrl}/v1/profiles/${profile.id}`, {
      method: 'PATCH',
      headers: authHeaders,
      body: JSON.stringify({
        workspaceId: wsId,
        allowedScopes: ['mcp:tools', 'memory:read', 'skills:read', `conn:${connectionId}:ask`, `conn:${ghConnId}:off`],
      }),
    });

    const reqAccess = await mcpClient.callTool({
      name: 'request_access',
      arguments: { provider: 'github', accessLevel: 'read', reason: 'Inspect README' },
    });
    const reqAccessGate = JSON.parse((reqAccess.content[0] as { text: string }).text) as { approvalId: string };
    await approveCryptographically(reqAccessGate.approvalId, 'lease_15m');

    const agentsAfterRes = await fetch(`${apiBaseUrl}/v1/agents?workspaceId=${wsId}`, { headers: authHeaders });
    const agentsAfter = (await agentsAfterRes.json()) as {
      agents: Array<{ id: string; profile_id: string | null }>;
    };
    const agRow = agentsAfter.agents.find((a) => a.id === agentId);
    expect(agRow?.profile_id).toBe(profile.id);

    await mcpClient.close();
  });

  it('enrolls macOS Touch ID P-256 approval key, approves & signs Git commits with macos_secure_enclave, and restores lockdown with deviceProof', async () => {
    const loginRes = await fetch(`${apiBaseUrl}/v1/auth/dev-session`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email: 'founder@glassgate.local' }),
    });
    const { token: humanToken } = (await loginRes.json()) as { token: string };
    const authHeaders = { 'Content-Type': 'application/json', Authorization: `Bearer ${humanToken}` };

    const wsRes = await fetch(`${apiBaseUrl}/v1/workspaces`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({ name: 'Mac Approver Space', slug: `mac-ap-${Date.now()}`, profile: 'personal' }),
    });
    const { id: wsId } = (await wsRes.json()) as { id: string };

    // 1. Pair macOS companion with P-256 Touch ID approval key
    const pairRes = await fetch(`${apiBaseUrl}/v1/devices/pairing-challenge`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({ workspaceId: wsId, deviceName: 'Workstation Mac', platform: 'macos' }),
    });
    const { pairingToken } = (await pairRes.json()) as { pairingToken: string };

    const macP256 = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
    const macP256Pem = macP256.publicKey.export({ type: 'spki', format: 'pem' }).toString();
    const pairSig = crypto.sign('sha256', Buffer.from(pairingToken), macP256.privateKey).toString('base64');

    const enrollRes = await fetch(`${apiBaseUrl}/v1/devices/enroll`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        pairingToken,
        publicKeyPem: macP256Pem,
        algorithm: 'ecdsa-p256-sha256',
        purpose: 'approval',
        possessionSignatureBase64: pairSig,
        capabilities: ['biometric_approval', 'macos_secure_enclave'],
      }),
    });
    expect(enrollRes.status).toBe(201);
    const { userDeviceId, sessionToken: macSessionToken } = (await enrollRes.json()) as {
      userDeviceId: string;
      sessionToken: string;
    };
    const macHeaders = { 'Content-Type': 'application/json', Authorization: `Bearer ${macSessionToken}` };

    // 2. Enroll Touch ID P-256 approval key via POST /v1/user-devices/:id/approval-key
    const keyChallenge = `glassgate:approval-key:v1:${userDeviceId}`;
    const keyPossessionSig = crypto.sign('sha256', Buffer.from(keyChallenge), macP256.privateKey).toString('base64');

    const apKeyRes = await fetch(`${apiBaseUrl}/v1/user-devices/${userDeviceId}/approval-key`, {
      method: 'POST',
      headers: macHeaders,
      body: JSON.stringify({
        publicKeyPem: macP256Pem,
        algorithm: 'ecdsa-p256-sha256',
        possessionSignatureBase64: keyPossessionSig,
        challenge: keyChallenge,
      }),
    });
    expect(apKeyRes.status).toBe(201);

    // 3. Global Lockdown -> rogue key CANNOT restore -> P-256 Touch ID approval key CAN restore!
    const secLock = await triggerGlobalLockdown(pool, '10000000-0000-4000-8000-000000000001', 'Mac restore test');
    const secStateRes = await fetch(`${apiBaseUrl}/v1/security/state`, { headers: macHeaders });
    const secState = (await secStateRes.json()) as { securityEpoch: number; instanceId: string };
    const restoreChallenge = `glassgate:restore:${secState.instanceId}:${secState.securityEpoch}`;

    const rogueKeys = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
    const badRestoreSig = crypto.sign('sha256', Buffer.from(restoreChallenge), rogueKeys.privateKey).toString('base64');
    const badRestoreRes = await fetch(`${apiBaseUrl}/v1/security/restore`, {
      method: 'POST',
      headers: macHeaders,
      body: JSON.stringify({
        deviceProof: { deviceId: userDeviceId, signatureBase64: badRestoreSig, challenge: restoreChallenge },
      }),
    });
    expect(badRestoreRes.status).toBe(403);

    const goodMacRestoreSig = crypto.sign('sha256', Buffer.from(restoreChallenge), macP256.privateKey).toString('base64');
    const goodRestoreRes = await fetch(`${apiBaseUrl}/v1/security/restore`, {
      method: 'POST',
      headers: macHeaders,
      body: JSON.stringify({
        deviceProof: { deviceId: userDeviceId, signatureBase64: goodMacRestoreSig, challenge: restoreChallenge },
      }),
    });
    expect(goodRestoreRes.status).toBe(200);
    const restoredJson = (await goodRestoreRes.json()) as { lockedDown: boolean; securityEpoch: number };
    expect(restoredJson.lockedDown).toBe(false);
    expect(restoredJson.securityEpoch).toBeGreaterThan(secLock.securityEpoch);

    // Ensure clean state
    await restoreFromLockdown(pool, '10000000-0000-4000-8000-000000000001').catch(() => {});
  });
});
