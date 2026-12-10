import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import {
  API_CONTRACTS,
  type EndpointContract,
} from '@glassgate/contracts';
import {
  createGlassgateHarness,
  generateEd25519KeyPair,
  type GlassgateTestHarness,
} from '../harness/index.js';

describe('API Contracts Conformance, OpenAPI Spec, and Test Harness End-to-End', () => {
  let harness: GlassgateTestHarness;

  beforeAll(async () => {
    harness = await createGlassgateHarness({
      apiOverrides: {
        tlsSpkiPins: ['sha256/TestContractPin123456='],
      },
    });
  });

  afterAll(async () => {
    await harness.close();
  });

  it('registers every API_CONTRACTS route on Fastify and publishes matching OpenAPI 3.1 spec', async () => {
    for (const [key, raw] of Object.entries(API_CONTRACTS)) {
      const contract = raw as EndpointContract;
      expect(
        harness.app.hasRoute({ method: contract.method, url: contract.path }),
        `Missing Fastify route for contract "${key}": ${contract.method} ${contract.path}`,
      ).toBe(true);
    }

    const specRes = await harness.api.rawFetch('/v1/openapi.json');
    expect(specRes.status).toBe(200);
    const spec = specRes.data as {
      openapi: string;
      paths: Record<string, Record<string, { operationId: string }>>;
    };
    expect(spec.openapi).toBe('3.1.0');

    for (const [key, raw] of Object.entries(API_CONTRACTS)) {
      const contract = raw as EndpointContract;
      const openApiPath = contract.path.replace(/:([A-Za-z0-9_]+)/g, '{$1}');
      expect(
        spec.paths[openApiPath]?.[contract.method.toLowerCase()]?.operationId,
        `OpenAPI spec missing operation "${key}" at ${contract.method} ${openApiPath}`,
      ).toBe(key);
    }
  });

  it('validates live system, auth, workspace, profile, agent, and security contracts', async () => {
    const health = await harness.api.call('healthz');
    expect(health.status).toBe(200);
    expect(health.data.status).toBe('ok');

    const ready = await harness.api.call('readyz');
    expect(ready.status).toBe(200);
    expect(ready.data).toEqual({ status: 'ready', postgres: 'connected' });

    const pubCfg = await harness.api.call('publicAuthConfig');
    expect(pubCfg.status).toBe(200);
    expect(pubCfg.data.devAuthEnabled).toBe(true);
    expect(pubCfg.data.features).toEqual({ enableDiagnostics: false });

    // Unauthenticated call must fail closed matching ApiErrorSchema
    const unauth = await harness.api.call('listWorkspaces');
    expect(unauth.status).toBe(401);

    const session = await harness.loginDevSession();
    const me = await session.api.call('authMe');
    expect(me.status).toBe(200);
    expect(me.data.user.email).toBe('founder@glassgate.local');

    const ws = await harness.createWorkspace(session, {
      name: 'Contract Space',
      profile: 'personal',
    });

    const listedWs = await session.api.call('listWorkspaces');
    expect(listedWs.status).toBe(200);
    expect(listedWs.data.workspaces.some((w) => w.id === ws.id)).toBe(true);

    const patchedWs = await session.api.call('updateWorkspace', {
      params: { id: ws.id },
      body: { name: 'Contract Space Updated' },
    });
    expect(patchedWs.status).toBe(200);

    // Invalid body must return 400 VALIDATION_ERROR matching ApiErrorSchema
    const invalidAgent = await session.api.call('createAgent', {
      rawBody: { workspaceId: 'not-a-uuid', name: '' },
    });
    expect(invalidAgent.status).toBe(400);
    expect((invalidAgent.data as { code: string }).code).toBe('VALIDATION_ERROR');

    const profiles = await session.api.call('listProfiles', {
      query: { workspaceId: ws.id },
    });
    expect(profiles.status).toBe(200);
    expect(profiles.data.profiles.length).toBeGreaterThan(0);

    const createdProfile = await session.api.call('createProfile', {
      body: {
        workspaceId: ws.id,
        name: 'Contract Reviewer',
        description: 'Custom profile for contract tests',
        basePreset: 'balanced',
        allowedScopes: ['mcp:tools', 'memory:read', 'skills:read'],
      },
    });
    expect(createdProfile.status).toBe(201);

    const agent = await harness.createAgent(session, {
      workspaceId: ws.id,
      name: 'Contract Agent',
      clientType: 'opencode',
      preset: 'balanced',
    });
    expect(agent.accessToken.startsWith('gg_ag_')).toBe(true);

    const listedAgents = await session.api.call('listAgents', {
      query: { workspaceId: ws.id },
    });
    expect(listedAgents.status).toBe(200);
    expect(listedAgents.data.agents.some((a) => a.id === agent.id)).toBe(true);

    const rules = await session.api.call('listAgentRules', {
      params: { id: agent.id },
      query: { workspaceId: ws.id },
    });
    expect(rules.status).toBe(200);
    expect(Array.isArray(rules.data.rules)).toBe(true);

    const secState = await session.api.call('getSecurityState');
    expect(secState.status).toBe(200);
    expect(secState.data.lockedDown).toBe(false);

    const revoked = await session.api.call('revokeAgent', {
      params: { id: agent.id },
      body: { workspaceId: ws.id },
    });
    expect(revoked.status).toBe(200);
    expect(revoked.data).toEqual({ agentId: agent.id, status: 'revoked' });
  });

  it('drives mock upstream MCP + gateway discovery + P-256 device approval via the test harness', async () => {
    const session = await harness.loginDevSession();
    const ws = await harness.createWorkspace(session, { name: 'Harness MCP Space' });

    const mockMcp = await harness.startMockMcpServer({
      serverInfo: { name: 'HarnessMockApp', version: '1.0.0' },
      tools: [
        {
          name: 'ping_item',
          description: 'Read-only ping',
          annotations: { readOnlyHint: true },
          inputSchema: { type: 'object', properties: { id: { type: 'string' } } },
        },
        {
          name: 'write_item',
          description: 'Mutating write',
          annotations: { destructiveHint: true },
          inputSchema: { type: 'object', properties: { title: { type: 'string' } }, required: ['title'] },
        },
      ],
    });

    const discovery = await session.api.call('discoverGateway', {
      body: {
        id: 'harness-mock',
        name: 'HarnessMockApp',
        url: mockMcp.url,
      },
    });
    expect(discovery.status).toBe(200);
    expect(discovery.data.firewallScan.clean).toBe(true);
    expect(discovery.data.tools).toHaveLength(2);

    const conn = await harness.createConnection(session, {
      workspaceId: ws.id,
      provider: 'remote_mcp',
      displayName: 'HarnessMockApp',
      credentialKind: 'encrypted_secret',
      secretValue: 'tok_harness_never_leak_987',
      baseUrl: mockMcp.url,
    });
    await harness.syncConnectionTools(session, conn.connectionId, ws.id, true);

    const conns = await session.api.call('listConnections', {
      query: { workspaceId: ws.id },
    });
    expect(conns.status).toBe(200);
    expect(JSON.stringify(conns.data)).not.toContain('tok_harness_never_leak_987');

    const agent = await harness.createAgent(session, {
      workspaceId: ws.id,
      name: 'Harness MCP Agent',
      preset: 'balanced',
    });

    const device = await harness.enrollDevice(session, {
      workspaceId: ws.id,
      platform: 'ios',
      deviceName: 'Harness iPhone',
    });
    expect(device.enrollment.deviceName).toBe('Harness iPhone');

    const mcp = await harness.connectMcpClient(agent.accessToken, {
      toolMode: 'direct',
    });

    // Write tool should pause for approval
    const writeRes = await mcp.callToolJson<{
      status: string;
      approvalId?: string;
    }>('execute_capability', {
      capability: 'remote_mcp__write_item',
      args: { title: 'Approved via harness' },
      reason: 'Testing contract + harness approval flow',
    });
    expect(writeRes.data.status).toBe('approval_required');
    expect(writeRes.data.approvalId).toBeTruthy();

    // Cryptographic P-256 approval + execution via contract-validated endpoints
    const approved = await device.approveWithProof(session, writeRes.data.approvalId!, {
      workspaceId: ws.id,
      grantMode: 'once',
    });
    expect(approved.status).toBe('approved');
    expect(
      mockMcp.calls.some(
        (c) =>
          c.method === 'tools/call' &&
          c.name === 'write_item' &&
          c.arguments?.title === 'Approved via harness',
      ),
    ).toBe(true);

    const metrics = await session.api.call('toolMetrics');
    expect(metrics.status).toBe(200);
    expect(metrics.data.metrics).toBeDefined();
  });
});
