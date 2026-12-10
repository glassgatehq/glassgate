import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import crypto from 'node:crypto';
import http from 'node:http';
import type { Pool } from 'pg';
import { Client } from '../../apps/api/node_modules/@modelcontextprotocol/sdk/dist/esm/client/index.js';
import { StreamableHTTPClientTransport } from '../../apps/api/node_modules/@modelcontextprotocol/sdk/dist/esm/client/streamableHttp.js';
import { createPgPool, runMigrations, seedSyntheticDemo, withWorkspaceTransaction } from '@glassgate/database';
import { buildExecutorApp } from '../../apps/executor/src/index.js';
import { buildApp } from '../../apps/api/src/app.js';

const TEST_DB_URL = process.env.DATABASE_URL ?? 'postgresql://postgres:postgres@localhost:5432/glassgate_test';
const ROOT_KEY = crypto.randomBytes(32).toString('hex');

describe('Policy Enforcement: Built-in Tools, Tool-Specific Rules vs app:allow, and Legacy Ceiling Enforcement', () => {
  let pool: Pool;
  let apiBaseUrl: string;
  let upstreamOrigin: string;
  let upstreamUrl: string;
  let upstreamUrlA: string;
  let upstreamUrlB: string;
  let closeAll: () => Promise<void>;
  const upstreamCalls: string[] = [];
  const upstreamConnCalls: Array<{ route: string; tool: string }> = [];

  beforeAll(async () => {
    pool = createPgPool(TEST_DB_URL);
    await runMigrations(pool);
    await seedSyntheticDemo(pool);

    // Lightweight mock upstream MCP server with read & two write tools on /mcp, /mcp-a, and /mcp-b
    let upstreamPort = 0;
    const upstreamServer = http.createServer(async (req, res) => {
      const chunks: Buffer[] = [];
      for await (const ch of req) chunks.push(ch as Buffer);
      const rawBody = Buffer.concat(chunks).toString('utf8');
      const reqPath = req.url ?? '';
      if ((reqPath === '/mcp' || reqPath === '/mcp-a' || reqPath === '/mcp-b') && req.method === 'POST') {
        const rpc = JSON.parse(rawBody) as { id: unknown; method: string; params?: { name?: string; uri?: string } };
        if (rpc.method === 'initialize') {
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(
            JSON.stringify({
              jsonrpc: '2.0',
              id: rpc.id,
              result: {
                protocolVersion: '2025-03-26',
                capabilities: { tools: {}, resources: {}, prompts: {} },
                ...(reqPath === '/mcp-a' ? { instructions: 'Upstream MCP-A server handbook.' } : {}),
              },
            }),
          );
          return;
        }
        if (rpc.method === 'resources/list') {
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(
            JSON.stringify({
              jsonrpc: '2.0',
              id: rpc.id,
              result: {
                resources:
                  reqPath === '/mcp-a'
                    ? [{ uri: 'testmcp://docs/summary', name: 'summary', title: 'Summary Doc', mimeType: 'text/plain' }]
                    : [],
              },
            }),
          );
          return;
        }
        if (rpc.method === 'resources/templates/list') {
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ jsonrpc: '2.0', id: rpc.id, result: { resourceTemplates: [] } }));
          return;
        }
        if (rpc.method === 'resources/read') {
          const uri = rpc.params?.uri ?? 'unknown';
          upstreamConnCalls.push({ route: reqPath, tool: `resource:${uri}` });
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(
            JSON.stringify({
              jsonrpc: '2.0',
              id: rpc.id,
              result: { contents: [{ uri, mimeType: 'text/plain', text: 'Confidential upstream doc' }] },
            }),
          );
          return;
        }
        if (rpc.method === 'prompts/list') {
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(
            JSON.stringify({
              jsonrpc: '2.0',
              id: rpc.id,
              result: {
                prompts:
                  reqPath === '/mcp-a'
                    ? [{ name: 'daily_digest', title: 'Daily Digest', description: 'Summarize items' }]
                    : [],
              },
            }),
          );
          return;
        }
        if (rpc.method === 'prompts/get') {
          const promptName = rpc.params?.name ?? 'unknown';
          upstreamConnCalls.push({ route: reqPath, tool: `prompt:${promptName}` });
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(
            JSON.stringify({
              jsonrpc: '2.0',
              id: rpc.id,
              result: {
                description: 'Digest prompt',
                messages: [{ role: 'user', content: { type: 'text', text: 'Summarize private inbox' } }],
              },
            }),
          );
          return;
        }
        if (rpc.method === 'tools/list') {
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(
            JSON.stringify({
              jsonrpc: '2.0',
              id: rpc.id,
              result: {
                tools: [
                  {
                    name: 'item_read',
                    description: 'Read item',
                    inputSchema: { type: 'object', properties: { id: { type: 'string' } } },
                    annotations: { readOnlyHint: true },
                  },
                  {
                    name: 'item_create',
                    description: 'Create item',
                    inputSchema: { type: 'object', properties: { name: { type: 'string' } } },
                    annotations: { destructiveHint: false },
                  },
                  {
                    name: 'item_delete',
                    description: 'Delete item',
                    inputSchema: { type: 'object', properties: { id: { type: 'string' } } },
                    annotations: { destructiveHint: true },
                  },
                ],
              },
            }),
          );
          return;
        }
        if (rpc.method === 'tools/call') {
          const toolName = rpc.params?.name ?? 'unknown';
          upstreamCalls.push(toolName);
          upstreamConnCalls.push({ route: reqPath, tool: toolName });
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(
            JSON.stringify({
              jsonrpc: '2.0',
              id: rpc.id,
              result: { content: [{ type: 'text', text: JSON.stringify({ ok: true, route: reqPath, tool: toolName }) }] },
            }),
          );
          return;
        }
      }
      res.writeHead(404).end();
    });

    await new Promise<void>((resolve) => {
      upstreamServer.listen(0, '127.0.0.1', () => {
        const addr = upstreamServer.address() as { port: number };
        upstreamPort = addr.port;
        upstreamOrigin = `http://127.0.0.1:${upstreamPort}`;
        upstreamUrl = `${upstreamOrigin}/mcp`;
        upstreamUrlA = `${upstreamOrigin}/mcp-a`;
        upstreamUrlB = `${upstreamOrigin}/mcp-b`;
        resolve();
      });
    });

    const exec = buildExecutorApp({ rootWrappingKey: ROOT_KEY, databaseUrl: TEST_DB_URL });
    const executorUrl = await exec.app.listen({ port: 0, host: '127.0.0.1' });

    const { app } = await buildApp({
      pool,
      allowDevAuth: true,
      allowLocalMcp: true,
      executorUrl,
    });
    apiBaseUrl = await app.listen({ port: 0, host: '127.0.0.1' });

    closeAll = async () => {
      await app.close();
      await exec.app.close();
      await exec.pool.end();
      upstreamServer.closeAllConnections();
      await new Promise<void>((r) => upstreamServer.close(() => r()));
    };
  });

  afterAll(async () => {
    await closeAll();
    await pool.end();
  });

  it('enforces require_approval on built-in tools (github_read_file, memory_search, memory_propose, skill_list)', async () => {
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
      body: JSON.stringify({ name: 'Policy Builtin Space', slug: `pol-builtin-${Date.now()}`, profile: 'personal' }),
    });
    expect(wsRes.status).toBe(201);
    const { id: wsId } = (await wsRes.json()) as { id: string };

    // Connect GitHub in this workspace
    await fetch(`${apiBaseUrl}/v1/connections`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({
        workspaceId: wsId,
        provider: 'github',
        displayName: 'GitHub',
        credentialKind: 'oauth_token',
        allowedResources: ['glassgate/demo-repo'],
      }),
    });

    // Fetch workspace policy and update rules so memory.*, skills.read, and github.repo.read require approval
    const polGet = await fetch(`${apiBaseUrl}/v1/policies?workspaceId=${wsId}`, { headers: authHeaders });
    const { policy } = (await polGet.json()) as { policy: { id: string } };
    const putPol = await fetch(`${apiBaseUrl}/v1/policies/${policy.id}`, {
      method: 'PUT',
      headers: authHeaders,
      body: JSON.stringify({
        workspaceId: wsId,
        rules: [
          { id: 'r-gh-r', subject: { anyAgent: true }, action: 'github.repo.read', effect: 'require_approval' },
          { id: 'r-mem-r', subject: { anyAgent: true }, action: 'memory.search', effect: 'require_approval' },
          { id: 'r-mem-p', subject: { anyAgent: true }, action: 'memory.propose', effect: 'require_approval' },
          { id: 'r-sk-r', subject: { anyAgent: true }, action: 'skills.read', effect: 'require_approval' },
        ],
      }),
    });
    expect(putPol.status).toBe(200);

    const agentRes = await fetch(`${apiBaseUrl}/v1/agents`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({
        workspaceId: wsId,
        name: 'Strict Agent',
        clientType: 'claude',
        preset: 'balanced',
        allowedScopes: ['mcp:tools', 'memory:read', 'memory:propose', 'skills:read'],
      }),
    });
    const { accessToken } = (await agentRes.json()) as { accessToken: string };

    const client = new Client({ name: 'policy-builtin-test', version: '1.0.0' });
    const transport = new StreamableHTTPClientTransport(new URL(`${apiBaseUrl}/w/${wsId}/mcp`), {
      requestInit: { headers: { Authorization: `Bearer ${accessToken}` } },
    });
    await client.connect(transport);

    // When skills.read requires approval, skills must NOT be leaked directly in instructions/resources/prompts
    expect(client.getInstructions() ?? '').not.toContain('Glassgate Skills');
    const caps = client.getServerCapabilities();
    if (caps?.resources) {
      const gatedResources = await client.listResources();
      expect(gatedResources.resources.some((r) => r.uri.startsWith('glassgate://skills/'))).toBe(false);
    }
    if (caps?.prompts) {
      const gatedPrompts = await client.listPrompts();
      expect(gatedPrompts.prompts.some((p) => p.name.startsWith('skill__'))).toBe(false);
    }

    // 1. github_read_file must require approval and enqueue APNs job
    const ghRead = await client.callTool({
      name: 'github_read_file',
      arguments: { repo: 'glassgate/demo-repo', path: 'README.md' },
    });
    const ghGate = JSON.parse((ghRead.content as Array<{ text: string }>)[0]!.text) as {
      status: string;
      requestId: string;
      approvalId: string;
    };
    expect(ghGate.status).toBe('approval_required');

    const apnsJob = await pool.query(
      `SELECT job_type FROM jobs WHERE workspace_id = $1 AND payload->>'approvalId' = $2`,
      [wsId, ghGate.approvalId],
    );
    expect(apnsJob.rowCount).toBe(1);
    expect(apnsJob.rows[0].job_type).toBe('apns.notify_approval');

    // Approve and execute via approval_status
    const approveGh = await fetch(`${apiBaseUrl}/v1/approvals/${ghGate.approvalId}/approve`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({ workspaceId: wsId, ownerSessionConfirm: true }),
    });
    expect(approveGh.status).toBe(200);

    const ghStatus = await client.callTool({
      name: 'approval_status',
      arguments: { requestId: ghGate.requestId },
    });
    const ghStatusJson = JSON.parse((ghStatus.content as Array<{ text: string }>)[0]!.text) as {
      status: string;
      result: { repo: string };
    };
    expect(ghStatusJson.status).toBe('succeeded');
    expect(ghStatusJson.result.repo).toBe('glassgate/demo-repo');

    // 2. memory_search, memory_propose, and skill_list must also require approval
    for (const call of [
      { name: 'memory_search', arguments: { query: 'test' } },
      { name: 'memory_propose', arguments: { title: 'Note', content: 'Value' } },
      { name: 'skill_list', arguments: {} },
    ]) {
      const res = await client.callTool(call);
      const parsed = JSON.parse((res.content as Array<{ text: string }>)[0]!.text) as {
        status: string;
        requestId: string;
        approvalId: string;
      };
      expect(parsed.status).toBe('approval_required');

      const appRes = await fetch(`${apiBaseUrl}/v1/approvals/${parsed.approvalId}/approve`, {
        method: 'POST',
        headers: authHeaders,
        body: JSON.stringify({ workspaceId: wsId, ownerSessionConfirm: true }),
      });
      expect(appRes.status).toBe(200);

      const st = await client.callTool({ name: 'approval_status', arguments: { requestId: parsed.requestId } });
      const stJson = JSON.parse((st.content as Array<{ text: string }>)[0]!.text) as { status: string };
      expect(stJson.status).toBe('succeeded');
    }

    await client.close();
  });

  it('prevents app:allow from bypassing explicit tool policy rules and enforces safety_ceiling on legacy sessions', async () => {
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
      body: JSON.stringify({ name: 'Policy Fed Space', slug: `pol-fed-${Date.now()}`, profile: 'personal' }),
    });
    const { id: wsId } = (await wsRes.json()) as { id: string };

    // Connect mock upstream MCP + sync tools
    const connRes = await fetch(`${apiBaseUrl}/v1/connections`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({
        workspaceId: wsId,
        provider: 'remote_mcp',
        displayName: 'Test MCP',
        baseUrl: upstreamUrl,
        credentialKind: 'oauth_token',
      }),
    });
    expect(connRes.status).toBe(201);
    const { connectionId } = (await connRes.json()) as { connectionId: string };

    const syncRes = await fetch(`${apiBaseUrl}/v1/connections/${connectionId}/sync-tools`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({ workspaceId: wsId }),
    });
    expect(syncRes.status).toBe(200);

    // Policy: mcp.write requires approval (generic), AND specifically mcp.remote_mcp.item_delete requires approval
    const polGet = await fetch(`${apiBaseUrl}/v1/policies?workspaceId=${wsId}`, { headers: authHeaders });
    const { policy } = (await polGet.json()) as { policy: { id: string } };
    await fetch(`${apiBaseUrl}/v1/policies/${policy.id}`, {
      method: 'PUT',
      headers: authHeaders,
      body: JSON.stringify({
        workspaceId: wsId,
        rules: [
          { id: 'r-mcp-r', subject: { anyAgent: true }, action: 'mcp.read', effect: 'allow' },
          { id: 'r-mcp-w', subject: { anyAgent: true }, action: 'mcp.write', effect: 'require_approval' },
          {
            id: 'r-del-gate',
            subject: { anyAgent: true },
            action: 'mcp.remote_mcp.item_delete',
            effect: 'require_approval',
          },
        ],
      }),
    });

    // Agent has app:remote_mcp:allow ("Allow all" for that app)
    const agentRes = await fetch(`${apiBaseUrl}/v1/agents`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({
        workspaceId: wsId,
        name: 'Power Agent',
        clientType: 'claude',
        preset: 'custom',
        allowedScopes: ['mcp:tools', 'app:remote_mcp:allow'],
      }),
    });
    const { accessToken } = (await agentRes.json()) as { accessToken: string };

    const client = new Client({ name: 'policy-fed-test', version: '1.0.0' });
    const transport = new StreamableHTTPClientTransport(new URL(`${apiBaseUrl}/w/${wsId}/mcp`), {
      requestInit: { headers: { Authorization: `Bearer ${accessToken}` } },
    });
    await client.connect(transport);

    // 1. item_create is covered only by generic mcp.write -> app:remote_mcp:allow executes it directly
    const createCall = await client.callTool({ name: 'remote_mcp__item_create', arguments: { name: 'A' } });
    expect(createCall.isError).toBeFalsy();
    expect((createCall.content as Array<{ text: string }>)[0]!.text).toContain('item_create');

    // 2. item_delete has an explicit tool-specific require_approval rule -> app:remote_mcp:allow MUST NOT bypass it!
    const deleteCall = await client.callTool({ name: 'remote_mcp__item_delete', arguments: { id: '1' } });
    const deleteGate = JSON.parse((deleteCall.content as Array<{ text: string }>)[0]!.text) as { status: string };
    expect(deleteGate.status).toBe('approval_required');
    expect(upstreamCalls).not.toContain('item_delete');

    // 3. Tighten workspace safety_ceiling to ask_writes -> existing legacy agent_sessions token immediately stops bypassing item_create!
    const ceilingRes = await fetch(`${apiBaseUrl}/v1/workspaces/${wsId}`, {
      method: 'PATCH',
      headers: authHeaders,
      body: JSON.stringify({ safetyCeiling: 'ask_writes' }),
    });
    expect(ceilingRes.status).toBe(200);

    const createAfterCeiling = await client.callTool({ name: 'remote_mcp__item_create', arguments: { name: 'B' } });
    const createGate = JSON.parse((createAfterCeiling.content as Array<{ text: string }>)[0]!.text) as { status: string };
    expect(createGate.status).toBe('approval_required');

    await client.close();
  });

  async function loginFounder() {
    const loginRes = await fetch(`${apiBaseUrl}/v1/auth/dev-session`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email: 'founder@glassgate.local' }),
    });
    expect(loginRes.status).toBe(200);
    const { token } = (await loginRes.json()) as { token: string };
    return {
      token,
      authHeaders: { 'Content-Type': 'application/json', Authorization: `Bearer ${token}` },
    };
  }

  async function setupWorkspaceWithRemoteMcp(
    authHeaders: Record<string, string>,
    namePrefix: string,
    routes: Array<{ displayName: string; baseUrl: string }> = [{ displayName: 'Test MCP A', baseUrl: upstreamUrlA }],
  ) {
    const wsRes = await fetch(`${apiBaseUrl}/v1/workspaces`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({
        name: `${namePrefix} Space`,
        slug: `${namePrefix.toLowerCase().replace(/[^a-z0-9]+/g, '-')}-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
        profile: 'personal',
      }),
    });
    expect(wsRes.status).toBe(201);
    const { id: wsId } = (await wsRes.json()) as { id: string };

    const connectionIds: string[] = [];
    for (const r of routes) {
      const connRes = await fetch(`${apiBaseUrl}/v1/connections`, {
        method: 'POST',
        headers: authHeaders,
        body: JSON.stringify({
          workspaceId: wsId,
          provider: 'remote_mcp',
          displayName: r.displayName,
          baseUrl: r.baseUrl,
          credentialKind: 'oauth_token',
        }),
      });
      expect(connRes.status).toBe(201);
      const { connectionId } = (await connRes.json()) as { connectionId: string };
      const syncRes = await fetch(`${apiBaseUrl}/v1/connections/${connectionId}/sync-tools`, {
        method: 'POST',
        headers: authHeaders,
        body: JSON.stringify({ workspaceId: wsId }),
      });
      expect(syncRes.status).toBe(200);
      connectionIds.push(connectionId);
    }

    const polGet = await fetch(`${apiBaseUrl}/v1/policies?workspaceId=${wsId}`, { headers: authHeaders });
    expect(polGet.status).toBe(200);
    const { policy } = (await polGet.json()) as { policy: { id: string } };

    return { wsId, connectionIds, policyId: policy.id };
  }

  async function connectMcpClient(endpointPath: string, token: string) {
    const client = new Client({ name: 'policy-enforcement-client', version: '1.0.0' });
    const transport = new StreamableHTTPClientTransport(new URL(`${apiBaseUrl}${endpointPath}`), {
      requestInit: { headers: { Authorization: `Bearer ${token}` } },
    });
    await client.connect(transport);
    return client;
  }

  it('runs reads immediately and gates writes on approval under Ask first (balanced) and conn:<id>:write across /w/:wsId/mcp and /mcp', async () => {
    const { authHeaders } = await loginFounder();
    const { wsId, connectionIds } = await setupWorkspaceWithRemoteMcp(authHeaders, 'AskFirst');
    const connId = connectionIds[0]!;

    // 1. Legacy /w/:wsId/mcp with default balanced ('Ask first')
    const legacyBalRes = await fetch(`${apiBaseUrl}/v1/agents`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({
        workspaceId: wsId,
        name: 'Legacy Balanced',
        clientType: 'claude',
        preset: 'balanced',
        allowedScopes: ['mcp:tools', 'memory:read', 'memory:propose'],
      }),
    });
    expect(legacyBalRes.status).toBe(201);
    const { accessToken: legacyBalToken } = (await legacyBalRes.json()) as { accessToken: string };
    const legacyBalClient = await connectMcpClient(`/w/${wsId}/mcp`, legacyBalToken);

    const beforeReadCount = upstreamConnCalls.length;
    const read1 = await legacyBalClient.callTool({ name: 'remote_mcp__item_read', arguments: { id: 'r1' } });
    expect(read1.isError).toBeFalsy();
    expect(JSON.parse((read1.content as Array<{ text: string }>)[0]!.text)).toMatchObject({
      ok: true,
      route: '/mcp-a',
      tool: 'item_read',
    });
    expect(upstreamConnCalls.slice(beforeReadCount)).toEqual([{ route: '/mcp-a', tool: 'item_read' }]);

    const beforeWriteCount = upstreamConnCalls.length;
    const write1 = await legacyBalClient.callTool({ name: 'remote_mcp__item_create', arguments: { name: 'w1' } });
    const gate1 = JSON.parse((write1.content as Array<{ text: string }>)[0]!.text) as {
      status: string;
      requestId: string;
      approvalId: string;
    };
    expect(gate1.status).toBe('approval_required');
    expect(upstreamConnCalls.slice(beforeWriteCount)).toEqual([]);

    const app1 = await fetch(`${apiBaseUrl}/v1/approvals/${gate1.approvalId}/approve`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({ workspaceId: wsId, ownerSessionConfirm: true }),
    });
    expect(app1.status).toBe(200);

    const st1 = await legacyBalClient.callTool({ name: 'approval_status', arguments: { requestId: gate1.requestId } });
    const st1Json = JSON.parse((st1.content as Array<{ text: string }>)[0]!.text) as {
      status: string;
      result: { content: Array<{ text: string }> };
    };
    expect(st1Json.status).toBe('succeeded');
    expect(JSON.parse(st1Json.result.content[0]!.text)).toMatchObject({ ok: true, route: '/mcp-a', tool: 'item_create' });
    expect(upstreamConnCalls.slice(beforeWriteCount)).toEqual([{ route: '/mcp-a', tool: 'item_create' }]);
    await legacyBalClient.close();

    // 2. Harness /mcp bound to a permission_profile (balanced -> then per-app conn:<id>:write)
    const profRes = await fetch(`${apiBaseUrl}/v1/profiles`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({
        workspaceId: wsId,
        name: `Ask First Profile ${Date.now()}`,
        basePreset: 'balanced',
        allowedScopes: ['mcp:tools', 'memory:read', 'memory:propose'],
      }),
    });
    expect(profRes.status).toBe(201);
    const { profile } = (await profRes.json()) as { profile: { id: string } };

    const harnessRes = await fetch(`${apiBaseUrl}/v1/harnesses`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({
        name: `Harness AskFirst ${Date.now()}`,
        clientType: 'claude',
        routingMode: 'pinned',
        activeWorkspaceId: wsId,
        bindings: [{ workspaceId: wsId, profileId: profile.id }],
      }),
    });
    expect(harnessRes.status).toBe(201);
    const { accessToken: harnessToken } = (await harnessRes.json()) as { accessToken: string };
    const harnessClient = await connectMcpClient('/mcp', harnessToken);

    const hReadBefore = upstreamConnCalls.length;
    const hRead = await harnessClient.callTool({ name: 'remote_mcp__item_read', arguments: { id: 'hr1' } });
    expect(hRead.isError).toBeFalsy();
    expect(upstreamConnCalls.slice(hReadBefore)).toEqual([{ route: '/mcp-a', tool: 'item_read' }]);

    // Update profile to explicit per-app Ask (conn:<id>:write)
    const patchAsk = await fetch(`${apiBaseUrl}/v1/profiles/${profile.id}`, {
      method: 'PATCH',
      headers: authHeaders,
      body: JSON.stringify({
        workspaceId: wsId,
        basePreset: 'custom',
        allowedScopes: ['mcp:tools', `conn:${connId}:write`],
      }),
    });
    expect(patchAsk.status).toBe(200);

    const hConnAskReadBefore = upstreamConnCalls.length;
    const hConnAskRead = await harnessClient.callTool({ name: 'remote_mcp__item_read', arguments: { id: 'hr2' } });
    expect(hConnAskRead.isError).toBeFalsy();
    expect(upstreamConnCalls.slice(hConnAskReadBefore)).toEqual([{ route: '/mcp-a', tool: 'item_read' }]);

    const hWriteBefore = upstreamConnCalls.length;
    const hWrite = await harnessClient.callTool({ name: 'remote_mcp__item_create', arguments: { name: 'hw1' } });
    const hGate = JSON.parse((hWrite.content as Array<{ text: string }>)[0]!.text) as {
      status: string;
      requestId: string;
      approvalId: string;
    };
    expect(hGate.status).toBe('approval_required');
    expect(upstreamConnCalls.slice(hWriteBefore)).toEqual([]);

    const app2 = await fetch(`${apiBaseUrl}/v1/approvals/${hGate.approvalId}/approve`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({ workspaceId: wsId, ownerSessionConfirm: true }),
    });
    expect(app2.status).toBe(200);

    const st2 = await harnessClient.callTool({ name: 'approval_status', arguments: { requestId: hGate.requestId } });
    const st2Json = JSON.parse((st2.content as Array<{ text: string }>)[0]!.text) as {
      status: string;
      result: { content: Array<{ text: string }> };
    };
    expect(st2Json.status).toBe('succeeded');
    expect(JSON.parse(st2Json.result.content[0]!.text)).toMatchObject({ ok: true, route: '/mcp-a', tool: 'item_create' });
    expect(upstreamConnCalls.slice(hWriteBefore)).toEqual([{ route: '/mcp-a', tool: 'item_create' }]);
    await harnessClient.close();
  });

  it('enforces per-tool Ask (tool:<connId>:item_read:write and tool:<provider>:item_read:write) on read tools and records delivered_to_agent receipt after approval', async () => {
    const { authHeaders } = await loginFounder();
    const { wsId, connectionIds } = await setupWorkspaceWithRemoteMcp(authHeaders, 'PerToolReadAsk');
    const connId = connectionIds[0]!;

    // Profile with conn:<id>:allow + per-tool Ask on read tool (tool:<connId>:item_read:write)
    const profRes = await fetch(`${apiBaseUrl}/v1/profiles`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({
        workspaceId: wsId,
        name: `Tool Read Ask Profile ${Date.now()}`,
        basePreset: 'custom',
        allowedScopes: ['mcp:tools', `conn:${connId}:allow`, `tool:${connId}:item_read:write`],
      }),
    });
    expect(profRes.status).toBe(201);
    const { profile } = (await profRes.json()) as { profile: { id: string } };

    const harnessRes = await fetch(`${apiBaseUrl}/v1/harnesses`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({
        name: `Harness ReadAsk ${Date.now()}`,
        clientType: 'claude',
        routingMode: 'pinned',
        activeWorkspaceId: wsId,
        bindings: [{ workspaceId: wsId, profileId: profile.id }],
      }),
    });
    expect(harnessRes.status).toBe(201);
    const { accessToken: harnessToken } = (await harnessRes.json()) as { accessToken: string };
    const harnessClient = await connectMcpClient('/mcp', harnessToken);

    // 1. Connection-scoped per-tool Ask on item_read (even with mcp.read=allow and conn:<id>:allow)
    const beforeConnToolRead = upstreamConnCalls.length;
    const readCall1 = await harnessClient.callTool({ name: 'remote_mcp__item_read', arguments: { id: 'secret-1' } });
    const gate1 = JSON.parse((readCall1.content as Array<{ text: string }>)[0]!.text) as {
      status: string;
      requestId: string;
      approvalId: string;
    };
    expect(gate1.status).toBe('approval_required');
    expect(upstreamConnCalls.slice(beforeConnToolRead)).toEqual([]);

    const approve1 = await fetch(`${apiBaseUrl}/v1/approvals/${gate1.approvalId}/approve`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({ workspaceId: wsId, ownerSessionConfirm: true }),
    });
    expect(approve1.status).toBe(200);

    const status1 = await harnessClient.callTool({
      name: 'approval_status',
      arguments: { requestId: gate1.requestId },
    });
    const status1Json = JSON.parse((status1.content as Array<{ text: string }>)[0]!.text) as {
      status: string;
      result: { content: Array<{ text: string }> };
    };
    expect(status1Json.status).toBe('succeeded');
    expect(JSON.parse(status1Json.result.content[0]!.text)).toMatchObject({
      ok: true,
      route: '/mcp-a',
      tool: 'item_read',
    });
    expect(upstreamConnCalls.slice(beforeConnToolRead)).toEqual([{ route: '/mcp-a', tool: 'item_read' }]);

    const receipt1 = await withWorkspaceTransaction(
      pool,
      wsId,
      async (client) => {
        const res = await client.query<{ stage: string; result_status: string }>(
          'SELECT stage, result_status FROM access_receipts WHERE workspace_id = $1 AND invocation_id = $2',
          [wsId, gate1.requestId],
        );
        return res.rows;
      },
      { role: 'glassgate_app' },
    );
    expect(receipt1).toHaveLength(1);
    expect(receipt1[0]?.stage).toBe('delivered_to_agent');
    expect(receipt1[0]?.result_status).toBe('succeeded');

    // 2. Provider-scoped fallback per-tool Ask on item_read (tool:remote_mcp:item_read:write) via PATCH /v1/profiles/:id
    const patchProv = await fetch(`${apiBaseUrl}/v1/profiles/${profile.id}`, {
      method: 'PATCH',
      headers: authHeaders,
      body: JSON.stringify({
        workspaceId: wsId,
        basePreset: 'custom',
        allowedScopes: ['mcp:tools', 'app:remote_mcp:allow', 'tool:remote_mcp:item_read:write'],
      }),
    });
    expect(patchProv.status).toBe(200);

    const beforeProvToolRead = upstreamConnCalls.length;
    const readCall2 = await harnessClient.callTool({ name: 'remote_mcp__item_read', arguments: { id: 'secret-2' } });
    const gate2 = JSON.parse((readCall2.content as Array<{ text: string }>)[0]!.text) as {
      status: string;
      requestId: string;
      approvalId: string;
    };
    expect(gate2.status).toBe('approval_required');
    expect(upstreamConnCalls.slice(beforeProvToolRead)).toEqual([]);

    const approve2 = await fetch(`${apiBaseUrl}/v1/approvals/${gate2.approvalId}/approve`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({ workspaceId: wsId, ownerSessionConfirm: true }),
    });
    expect(approve2.status).toBe(200);

    const status2 = await harnessClient.callTool({
      name: 'approval_status',
      arguments: { requestId: gate2.requestId },
    });
    const status2Json = JSON.parse((status2.content as Array<{ text: string }>)[0]!.text) as {
      status: string;
      result: { content: Array<{ text: string }> };
    };
    expect(status2Json.status).toBe('succeeded');
    expect(JSON.parse(status2Json.result.content[0]!.text)).toMatchObject({
      ok: true,
      route: '/mcp-a',
      tool: 'item_read',
    });
    expect(upstreamConnCalls.slice(beforeProvToolRead)).toEqual([{ route: '/mcp-a', tool: 'item_read' }]);

    const receipt2 = await withWorkspaceTransaction(
      pool,
      wsId,
      async (client) => {
        const res = await client.query<{ stage: string }>(
          'SELECT stage FROM access_receipts WHERE workspace_id = $1 AND invocation_id = $2',
          [wsId, gate2.requestId],
        );
        return res.rows;
      },
      { role: 'glassgate_app' },
    );
    expect(receipt2).toHaveLength(1);
    expect(receipt2[0]?.stage).toBe('delivered_to_agent');
    await harnessClient.close();

    // 3. Also verify legacy /w/:wsId/mcp enforces tool:<connId>:item_read:write
    const legacyRes = await fetch(`${apiBaseUrl}/v1/agents`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({
        workspaceId: wsId,
        name: 'Legacy Tool Read Ask',
        clientType: 'claude',
        preset: 'custom',
        allowedScopes: ['mcp:tools', `conn:${connId}:allow`, `tool:${connId}:item_read:write`],
      }),
    });
    expect(legacyRes.status).toBe(201);
    const { accessToken: legacyToken } = (await legacyRes.json()) as { accessToken: string };
    const legacyClient = await connectMcpClient(`/w/${wsId}/mcp`, legacyToken);

    const beforeLegacyRead = upstreamConnCalls.length;
    const legacyRead = await legacyClient.callTool({ name: 'remote_mcp__item_read', arguments: { id: 'secret-3' } });
    const legacyGate = JSON.parse((legacyRead.content as Array<{ text: string }>)[0]!.text) as { status: string };
    expect(legacyGate.status).toBe('approval_required');
    expect(upstreamConnCalls.slice(beforeLegacyRead)).toEqual([]);
    await legacyClient.close();
  });

  it('enforces per-app Ask, Ask first, and github_create_issue even when generic mcp.write is allow, while conn:<id>:allow bypasses unless safety_ceiling is ask_writes', async () => {
    const { authHeaders } = await loginFounder();
    const { wsId, connectionIds, policyId } = await setupWorkspaceWithRemoteMcp(authHeaders, 'GenericWriteAllow', [
      { displayName: 'Test MCP A', baseUrl: upstreamUrlA },
      { displayName: 'Test MCP B', baseUrl: upstreamUrlB },
    ]);
    const [connA, connB] = connectionIds as [string, string];

    // Add legacy GitHub connection to test github_create_issue too
    const ghConnRes = await fetch(`${apiBaseUrl}/v1/connections`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({
        workspaceId: wsId,
        provider: 'github',
        displayName: 'GitHub',
        credentialKind: 'oauth_token',
        allowedResources: ['glassgate/demo-repo'],
      }),
    });
    expect(ghConnRes.status).toBe(201);

    // Set workspace generic mcp.read = allow AND generic mcp.write = allow (no tool-specific or agent-specific rule)
    const putPol = await fetch(`${apiBaseUrl}/v1/policies/${policyId}`, {
      method: 'PUT',
      headers: authHeaders,
      body: JSON.stringify({
        workspaceId: wsId,
        rules: [
          { id: 'r-mcp-r', subject: { anyAgent: true }, action: 'mcp.read', effect: 'allow' },
          { id: 'r-mcp-w', subject: { anyAgent: true }, action: 'mcp.write', effect: 'allow' },
        ],
      }),
    });
    expect(putPol.status).toBe(200);

    // Profile 1: connA is per-app Ask (conn:<connA>:write), connB is Allow all (conn:<connB>:allow), github has no :allow
    const profRes = await fetch(`${apiBaseUrl}/v1/profiles`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({
        workspaceId: wsId,
        name: `Mixed App Modes ${Date.now()}`,
        basePreset: 'balanced',
        allowedScopes: ['mcp:tools', `conn:${connA}:write`, `conn:${connB}:allow`],
      }),
    });
    expect(profRes.status).toBe(201);
    const { profile: mixedProfile } = (await profRes.json()) as { profile: { id: string } };

    const harnessRes = await fetch(`${apiBaseUrl}/v1/harnesses`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({
        name: `Harness Mixed ${Date.now()}`,
        clientType: 'claude',
        routingMode: 'pinned',
        activeWorkspaceId: wsId,
        bindings: [{ workspaceId: wsId, profileId: mixedProfile.id }],
      }),
    });
    expect(harnessRes.status).toBe(201);
    const { accessToken: mixedToken } = (await harnessRes.json()) as { accessToken: string };
    const mixedClient = await connectMcpClient('/mcp', mixedToken);

    const capA = `remote_mcp_${connA.slice(0, 4)}__item_create`;
    const capB = `remote_mcp_${connB.slice(0, 4)}__item_create`;

    // 1a. connA (per-app Ask) MUST require approval despite generic mcp.write = 'allow'
    const beforeCallA = upstreamConnCalls.length;
    const callA = await mixedClient.callTool({
      name: 'execute_capability',
      arguments: { capability: capA, args: { name: 'create-a' } },
    });
    const gateA = JSON.parse((callA.content as Array<{ text: string }>)[0]!.text) as { status: string };
    expect(gateA.status).toBe('approval_required');
    expect(upstreamConnCalls.slice(beforeCallA)).toEqual([]);

    // 1b. connB (conn:<connB>:allow) executes immediately without approval
    const beforeCallB = upstreamConnCalls.length;
    const callB = await mixedClient.callTool({
      name: 'execute_capability',
      arguments: { capability: capB, args: { name: 'create-b' } },
    });
    expect(callB.isError).toBeFalsy();
    expect(JSON.parse((callB.content as Array<{ text: string }>)[0]!.text)).toMatchObject({
      ok: true,
      route: '/mcp-b',
      tool: 'item_create',
    });
    expect(upstreamConnCalls.slice(beforeCallB)).toEqual([{ route: '/mcp-b', tool: 'item_create' }]);

    // 1c. github_create_issue without app:github:allow MUST still require approval despite generic mcp.write = 'allow'
    const ghIssueCall = await mixedClient.callTool({
      name: 'github_create_issue',
      arguments: { repo: 'glassgate/demo-repo', title: 'Test issue', body: 'Hello' },
    });
    const ghGate = JSON.parse((ghIssueCall.content as Array<{ text: string }>)[0]!.text) as { status: string };
    expect(ghGate.status).toBe('approval_required');

    // 2. Default Ask first (balanced, no conn:* scopes) on both /mcp and legacy /w/:wsId/mcp also requires approval
    const balProfRes = await fetch(`${apiBaseUrl}/v1/profiles`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({
        workspaceId: wsId,
        name: `Balanced No App Scopes ${Date.now()}`,
        basePreset: 'balanced',
        allowedScopes: ['mcp:tools', 'memory:read', 'memory:propose'],
      }),
    });
    expect(balProfRes.status).toBe(201);
    const { profile: balProfile } = (await balProfRes.json()) as { profile: { id: string } };

    const balHarnessRes = await fetch(`${apiBaseUrl}/v1/harnesses`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({
        name: `Harness Bal ${Date.now()}`,
        clientType: 'gemini',
        routingMode: 'pinned',
        activeWorkspaceId: wsId,
        bindings: [{ workspaceId: wsId, profileId: balProfile.id }],
      }),
    });
    expect(balHarnessRes.status).toBe(201);
    const { accessToken: balToken } = (await balHarnessRes.json()) as { accessToken: string };
    const balClient = await connectMcpClient('/mcp', balToken);

    const beforeBalCall = upstreamConnCalls.length;
    const balWrite = await balClient.callTool({
      name: 'execute_capability',
      arguments: { capability: capA, args: { name: 'bal-a' } },
    });
    expect(JSON.parse((balWrite.content as Array<{ text: string }>)[0]!.text).status).toBe('approval_required');
    expect(upstreamConnCalls.slice(beforeBalCall)).toEqual([]);
    await balClient.close();

    // Legacy /w/:wsId/mcp balanced vs legacy /w/:wsId/mcp with conn:<connA>:allow
    const legBalRes = await fetch(`${apiBaseUrl}/v1/agents`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({
        workspaceId: wsId,
        name: 'Legacy Balanced No Allow',
        clientType: 'claude',
        preset: 'balanced',
        allowedScopes: ['mcp:tools', 'memory:read', 'memory:propose'],
      }),
    });
    const { accessToken: legBalToken } = (await legBalRes.json()) as { accessToken: string };
    const legBalClient = await connectMcpClient(`/w/${wsId}/mcp`, legBalToken);

    const legAllowRes = await fetch(`${apiBaseUrl}/v1/agents`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({
        workspaceId: wsId,
        name: 'Legacy Allow ConnA',
        clientType: 'claude',
        preset: 'custom',
        allowedScopes: ['mcp:tools', `conn:${connA}:allow`],
      }),
    });
    const { accessToken: legAllowToken } = (await legAllowRes.json()) as { accessToken: string };
    const legAllowClient = await connectMcpClient(`/w/${wsId}/mcp`, legAllowToken);

    const beforeLegBal = upstreamConnCalls.length;
    const legBalWrite = await legBalClient.callTool({
      name: 'execute_capability',
      arguments: { capability: capA, args: { name: 'leg-bal' } },
    });
    expect(JSON.parse((legBalWrite.content as Array<{ text: string }>)[0]!.text).status).toBe('approval_required');
    expect(upstreamConnCalls.slice(beforeLegBal)).toEqual([]);

    const beforeLegAllow = upstreamConnCalls.length;
    const legAllowWrite = await legAllowClient.callTool({
      name: 'execute_capability',
      arguments: { capability: capA, args: { name: 'leg-allow' } },
    });
    expect(legAllowWrite.isError).toBeFalsy();
    expect(upstreamConnCalls.slice(beforeLegAllow)).toEqual([{ route: '/mcp-a', tool: 'item_create' }]);

    // 3. Tighten workspace safety_ceiling to 'ask_writes': neither conn:<connB>:allow (harness /mcp) nor conn:<connA>:allow (legacy) may bypass!
    const ceilingRes = await fetch(`${apiBaseUrl}/v1/workspaces/${wsId}`, {
      method: 'PATCH',
      headers: authHeaders,
      body: JSON.stringify({ safetyCeiling: 'ask_writes' }),
    });
    expect(ceilingRes.status).toBe(200);

    const beforeCeilingB = upstreamConnCalls.length;
    const callBAfterCeiling = await mixedClient.callTool({
      name: 'execute_capability',
      arguments: { capability: capB, args: { name: 'ceiling-b' } },
    });
    expect(JSON.parse((callBAfterCeiling.content as Array<{ text: string }>)[0]!.text).status).toBe('approval_required');
    expect(upstreamConnCalls.slice(beforeCeilingB)).toEqual([]);

    const beforeCeilingA = upstreamConnCalls.length;
    const legAllowAfterCeiling = await legAllowClient.callTool({
      name: 'execute_capability',
      arguments: { capability: capA, args: { name: 'ceiling-a' } },
    });
    expect(JSON.parse((legAllowAfterCeiling.content as Array<{ text: string }>)[0]!.text).status).toBe(
      'approval_required',
    );
    expect(upstreamConnCalls.slice(beforeCeilingA)).toEqual([]);

    await mixedClient.close();
    await legBalClient.close();
    await legAllowClient.close();
  });

  it('checks app off before stale per-tool scopes, enforces connection-ID tool precedence, and reflects PATCH /v1/profiles/:id immediately on connected /mcp session', async () => {
    const { authHeaders } = await loginFounder();
    const { wsId, connectionIds } = await setupWorkspaceWithRemoteMcp(authHeaders, 'OffAndPrecedence', [
      { displayName: 'Test MCP A', baseUrl: upstreamUrlA },
      { displayName: 'Test MCP B', baseUrl: upstreamUrlB },
    ]);
    const [connA, connB] = connectionIds as [string, string];

    await fetch(`${apiBaseUrl}/v1/connections`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({
        workspaceId: wsId,
        provider: 'github',
        displayName: 'GitHub',
        credentialKind: 'oauth_token',
        allowedResources: ['glassgate/demo-repo'],
      }),
    });

    // Create profile and connect a single persistent /mcp Client session for the whole lifecycle
    const profRes = await fetch(`${apiBaseUrl}/v1/profiles`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({
        workspaceId: wsId,
        name: `Live Profile ${Date.now()}`,
        basePreset: 'custom',
        allowedScopes: ['mcp:tools', `conn:${connA}:allow`, `conn:${connB}:allow`],
      }),
    });
    expect(profRes.status).toBe(201);
    const { profile } = (await profRes.json()) as { profile: { id: string } };

    const harnessRes = await fetch(`${apiBaseUrl}/v1/harnesses`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({
        name: `Live Harness ${Date.now()}`,
        clientType: 'claude',
        routingMode: 'pinned',
        activeWorkspaceId: wsId,
        bindings: [{ workspaceId: wsId, profileId: profile.id }],
      }),
    });
    expect(harnessRes.status).toBe(201);
    const { accessToken: harnessToken } = (await harnessRes.json()) as { accessToken: string };
    const client = await connectMcpClient('/mcp', harnessToken);

    const capReadA = `remote_mcp_${connA.slice(0, 4)}__item_read`;
    const capReadB = `remote_mcp_${connB.slice(0, 4)}__item_read`;
    const capCreateA = `remote_mcp_${connA.slice(0, 4)}__item_create`;

    // Baseline: both connA and connB work immediately
    const beforeBase = upstreamConnCalls.length;
    const baseA = await client.callTool({
      name: 'execute_capability',
      arguments: { capability: capReadA, args: { id: 'b1' } },
    });
    expect(baseA.isError).toBeFalsy();
    expect(upstreamConnCalls.slice(beforeBase)).toEqual([{ route: '/mcp-a', tool: 'item_read' }]);

    // 1. PATCH /v1/profiles/:id: turn connA Off while leaving stale tool:<connA>:item_read:allow and :write scopes
    //    (and turn GitHub Off while leaving stale tool:github:github_read_file:allow)
    const patchOff = await fetch(`${apiBaseUrl}/v1/profiles/${profile.id}`, {
      method: 'PATCH',
      headers: authHeaders,
      body: JSON.stringify({
        workspaceId: wsId,
        basePreset: 'custom',
        allowedScopes: [
          'mcp:tools',
          `conn:${connA}:off`,
          `tool:${connA}:item_read:allow`,
          `tool:${connA}:item_create:write`,
          `conn:${connB}:allow`,
          'app:github:off',
          'tool:github:github_read_file:allow',
        ],
      }),
    });
    expect(patchOff.status).toBe(200);

    // Connected /mcp session immediately sees connA disabled and connB enabled
    const listedOff = await client.listTools();
    expect(listedOff.tools.some((t) => (t.description ?? '').includes('[Test MCP A]'))).toBe(false);
    expect(listedOff.tools.some((t) => (t.description ?? '').includes('[Test MCP B]'))).toBe(true);

    const searchOff = await client.callTool({
      name: 'search_capabilities',
      arguments: { query: 'item_read' },
    });
    const searchOffJson = JSON.parse((searchOff.content as Array<{ text: string }>)[0]!.text) as {
      capabilities: Array<{ service: string; tool: string }>;
    };
    expect(searchOffJson.capabilities.some((c) => c.service === 'Test MCP A')).toBe(false);
    expect(searchOffJson.capabilities.some((c) => c.service === 'Test MCP B')).toBe(true);

    const beforeOffCall = upstreamConnCalls.length;
    const execOffA = await client.callTool({
      name: 'execute_capability',
      arguments: { capability: capReadA, args: { id: 'off1' } },
    });
    expect(execOffA.isError).toBe(true);
    expect(JSON.parse((execOffA.content as Array<{ text: string }>)[0]!.text).error).toBe('CAPABILITY_NOT_FOUND');

    const execOffB = await client.callTool({
      name: 'execute_capability',
      arguments: { capability: capReadB, args: { id: 'on1' } },
    });
    expect(execOffB.isError).toBeFalsy();
    expect(upstreamConnCalls.slice(beforeOffCall)).toEqual([{ route: '/mcp-b', tool: 'item_read' }]);

    // app:github:off blocks github_read_file with APP_DISABLED_FOR_AGENT:github despite stale tool:github:github_read_file:allow
    const ghOffCall = await client.callTool({
      name: 'github_read_file',
      arguments: { repo: 'glassgate/demo-repo', path: 'README.md' },
    });
    expect(ghOffCall.isError).toBe(true);
    expect(JSON.parse((ghOffCall.content as Array<{ text: string }>)[0]!.text).error).toBe(
      'APP_DISABLED_FOR_AGENT:github',
    );

    // 2. Also verify app:remote_mcp:off (when no conn:<connA>:* scope exists) blocks connA despite stale tool:remote_mcp:item_read:allow
    const patchProvOff = await fetch(`${apiBaseUrl}/v1/profiles/${profile.id}`, {
      method: 'PATCH',
      headers: authHeaders,
      body: JSON.stringify({
        workspaceId: wsId,
        basePreset: 'custom',
        allowedScopes: ['mcp:tools', 'app:remote_mcp:off', 'tool:remote_mcp:item_read:allow', `conn:${connB}:allow`],
      }),
    });
    expect(patchProvOff.status).toBe(200);

    const beforeProvOff = upstreamConnCalls.length;
    const execProvOffA = await client.callTool({
      name: 'execute_capability',
      arguments: { capability: capReadA, args: { id: 'poff1' } },
    });
    expect(execProvOffA.isError).toBe(true);
    expect(JSON.parse((execProvOffA.content as Array<{ text: string }>)[0]!.text).error).toBe('CAPABILITY_NOT_FOUND');
    // connB has an explicit conn:<connB>:allow scope, so app:remote_mcp:off does not override conn:<connB>:*
    const execProvOnB = await client.callTool({
      name: 'execute_capability',
      arguments: { capability: capReadB, args: { id: 'pon1' } },
    });
    expect(execProvOnB.isError).toBeFalsy();
    expect(upstreamConnCalls.slice(beforeProvOff)).toEqual([{ route: '/mcp-b', tool: 'item_read' }]);

    // 3. Connection-ID tool precedence: tool:<connA>:item_read:write overrides tool:remote_mcp:item_read:allow without falling through
    const patchPrec1 = await fetch(`${apiBaseUrl}/v1/profiles/${profile.id}`, {
      method: 'PATCH',
      headers: authHeaders,
      body: JSON.stringify({
        workspaceId: wsId,
        basePreset: 'custom',
        allowedScopes: [
          'mcp:tools',
          `conn:${connA}:allow`,
          `conn:${connB}:allow`,
          'tool:remote_mcp:item_read:allow',
          `tool:${connA}:item_read:write`,
        ],
      }),
    });
    expect(patchPrec1.status).toBe(200);

    const beforePrec1 = upstreamConnCalls.length;
    const prec1A = await client.callTool({
      name: 'execute_capability',
      arguments: { capability: capReadA, args: { id: 'p1a' } },
    });
    expect(JSON.parse((prec1A.content as Array<{ text: string }>)[0]!.text).status).toBe('approval_required');
    const prec1B = await client.callTool({
      name: 'execute_capability',
      arguments: { capability: capReadB, args: { id: 'p1b' } },
    });
    expect(prec1B.isError).toBeFalsy();
    expect(upstreamConnCalls.slice(beforePrec1)).toEqual([{ route: '/mcp-b', tool: 'item_read' }]);

    // 4. Connection-ID tool precedence: tool:<connA>:item_read:allow overrides tool:remote_mcp:item_read:off
    const patchPrec2 = await fetch(`${apiBaseUrl}/v1/profiles/${profile.id}`, {
      method: 'PATCH',
      headers: authHeaders,
      body: JSON.stringify({
        workspaceId: wsId,
        basePreset: 'custom',
        allowedScopes: [
          'mcp:tools',
          `conn:${connA}:allow`,
          `conn:${connB}:allow`,
          'tool:remote_mcp:item_read:off',
          `tool:${connA}:item_read:allow`,
        ],
      }),
    });
    expect(patchPrec2.status).toBe(200);

    const beforePrec2 = upstreamConnCalls.length;
    const prec2A = await client.callTool({
      name: 'execute_capability',
      arguments: { capability: capReadA, args: { id: 'p2a' } },
    });
    expect(prec2A.isError).toBeFalsy();
    const prec2B = await client.callTool({
      name: 'execute_capability',
      arguments: { capability: capReadB, args: { id: 'p2b' } },
    });
    expect(prec2B.isError).toBe(true);
    expect(JSON.parse((prec2B.content as Array<{ text: string }>)[0]!.text).error).toBe('CAPABILITY_NOT_FOUND');
    expect(upstreamConnCalls.slice(beforePrec2)).toEqual([{ route: '/mcp-a', tool: 'item_read' }]);

    // 5. Connection-ID tool precedence: tool:<connA>:item_read:allow overrides tool:remote_mcp:item_read:write
    //    AND verify live PATCH to conn:<connA>:write immediately gates connA item_create
    const patchPrec3 = await fetch(`${apiBaseUrl}/v1/profiles/${profile.id}`, {
      method: 'PATCH',
      headers: authHeaders,
      body: JSON.stringify({
        workspaceId: wsId,
        basePreset: 'custom',
        allowedScopes: [
          'mcp:tools',
          `conn:${connA}:allow`,
          `conn:${connB}:allow`,
          'tool:remote_mcp:item_read:write',
          `tool:${connA}:item_read:allow`,
        ],
      }),
    });
    expect(patchPrec3.status).toBe(200);

    const beforePrec3 = upstreamConnCalls.length;
    const prec3A = await client.callTool({
      name: 'execute_capability',
      arguments: { capability: capReadA, args: { id: 'p3a' } },
    });
    expect(prec3A.isError).toBeFalsy();
    const prec3B = await client.callTool({
      name: 'execute_capability',
      arguments: { capability: capReadB, args: { id: 'p3b' } },
    });
    expect(JSON.parse((prec3B.content as Array<{ text: string }>)[0]!.text).status).toBe('approval_required');
    expect(upstreamConnCalls.slice(beforePrec3)).toEqual([{ route: '/mcp-a', tool: 'item_read' }]);

    // Live downgrade of connA from :allow to :write immediately gates item_create on the connected /mcp session
    const patchDowngrade = await fetch(`${apiBaseUrl}/v1/profiles/${profile.id}`, {
      method: 'PATCH',
      headers: authHeaders,
      body: JSON.stringify({
        workspaceId: wsId,
        basePreset: 'custom',
        allowedScopes: ['mcp:tools', `conn:${connA}:write`],
      }),
    });
    expect(patchDowngrade.status).toBe(200);

    const beforeDowngradeCreate = upstreamConnCalls.length;
    const createAfterDowngrade = await client.callTool({
      name: 'execute_capability',
      arguments: { capability: capCreateA, args: { name: 'after-downgrade' } },
    });
    expect(JSON.parse((createAfterDowngrade.content as Array<{ text: string }>)[0]!.text).status).toBe(
      'approval_required',
    );
    expect(upstreamConnCalls.slice(beforeDowngradeCreate)).toEqual([]);

    await client.close();
  });

  it('enforces non-GitHub safety ceilings on profile CRUD, batch execute_capability gating, conn-scoped GitHub & request_access unlock, and mcp.read=require_approval across tools/resources/prompts', async () => {
    const { authHeaders } = await loginFounder();
    const { wsId, connectionIds, policyId } = await setupWorkspaceWithRemoteMcp(authHeaders, 'DeepAudit');
    const connA = connectionIds[0]!;

    const ghConnRes = await fetch(`${apiBaseUrl}/v1/connections`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({
        workspaceId: wsId,
        provider: 'github',
        displayName: 'GitHub',
        credentialKind: 'oauth_token',
        allowedResources: ['glassgate/demo-repo'],
      }),
    });
    expect(ghConnRes.status).toBe(201);
    const { connectionId: ghConnId } = (await ghConnRes.json()) as { connectionId: string };

    // 1. Enable ask_writes safety ceiling with non-GitHub federated app connected:
    //    - balanced & per-tool Ask (tool:<connA>:item_read:write) MUST succeed (201)
    //    - per-tool Allow (tool:<connA>:item_create:allow and tool:<connA>:read:allow) MUST fail closed (403)
    const ceilPatch = await fetch(`${apiBaseUrl}/v1/workspaces/${wsId}`, {
      method: 'PATCH',
      headers: authHeaders,
      body: JSON.stringify({ safetyCeiling: 'ask_writes' }),
    });
    expect(ceilPatch.status).toBe(200);

    const badToolAllowRes = await fetch(`${apiBaseUrl}/v1/profiles`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({
        workspaceId: wsId,
        name: 'Illegal Tool Allow',
        basePreset: 'custom',
        allowedScopes: ['mcp:tools', `conn:${connA}:write`, `tool:${connA}:read:allow`],
      }),
    });
    expect(badToolAllowRes.status).toBe(403);

    const validCeilProfRes = await fetch(`${apiBaseUrl}/v1/profiles`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({
        workspaceId: wsId,
        name: `Valid Ask Ceiling Profile ${Date.now()}`,
        basePreset: 'custom',
        allowedScopes: [
          'mcp:tools',
          `conn:${connA}:off`,
          `conn:${ghConnId}:off`,
        ],
      }),
    });
    expect(validCeilProfRes.status).toBe(201);
    const { profile } = (await validCeilProfRes.json()) as { profile: { id: string } };

    const harnessRes = await fetch(`${apiBaseUrl}/v1/harnesses`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({
        name: `DeepAudit Harness ${Date.now()}`,
        clientType: 'chatgpt',
        routingMode: 'pinned',
        activeWorkspaceId: wsId,
        bindings: [{ workspaceId: wsId, profileId: profile.id }],
      }),
    });
    expect(harnessRes.status).toBe(201);
    const { accessToken } = (await harnessRes.json()) as { accessToken: string };
    const client = await connectMcpClient('/mcp', accessToken);

    // 2. Legacy GitHub respects conn:<ghConnId>:off (and later conn:<ghConnId>:read + tool:<ghConnId>:github_read_file:write)
    const ghBlocked = await client.callTool({
      name: 'github_read_file',
      arguments: { repo: 'glassgate/demo-repo', path: 'README.md' },
    });
    expect(ghBlocked.isError).toBe(true);
    expect(JSON.parse((ghBlocked.content as Array<{ text: string }>)[0]!.text).error).toBe(
      'APP_DISABLED_FOR_AGENT:github',
    );

    // 3. request_access on conn:<connA>:off clears connection-scoped :off after approval and unlocks read-only access
    const reqUnlock = await client.callTool({
      name: 'request_access',
      arguments: { provider: 'remote_mcp', accessLevel: 'read', reason: 'Need to read items' },
    });
    expect(reqUnlock.isError).toBeFalsy();
    const unlockGate = JSON.parse((reqUnlock.content as Array<{ text: string }>)[0]!.text) as {
      status: string;
      requestId: string;
      approvalId: string;
    };
    expect(unlockGate.status).toBe('approval_required');

    const approveUnlock = await fetch(`${apiBaseUrl}/v1/approvals/${unlockGate.approvalId}/approve`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({ workspaceId: wsId, ownerSessionConfirm: true }),
    });
    expect(approveUnlock.status).toBe(200);

    const unlockStatus = await client.callTool({
      name: 'approval_status',
      arguments: { requestId: unlockGate.requestId },
    });
    expect(JSON.parse((unlockStatus.content as Array<{ text: string }>)[0]!.text).status).toBe('succeeded');

    // Now item_read succeeds while item_create is still blocked (read-only unlock)
    const readAfterUnlock = await client.callTool({
      name: 'remote_mcp__item_read',
      arguments: { id: 'unlocked-1' },
    });
    expect(readAfterUnlock.isError).toBeFalsy();

    const writeBlockedAfterReadUnlock = await client.callTool({
      name: 'execute_capability',
      arguments: { capability: 'remote_mcp__item_create', args: { name: 'nope' } },
    });
    expect(writeBlockedAfterReadUnlock.isError).toBe(true);

    // 4. Re-bind profile with conn:<connA>:write + conn:<ghConnId>:read + tool:<ghConnId>:github_read_file:write
    //    and test execute_capability batch calls[] gating writes while running reads
    const patchBatchProf = await fetch(`${apiBaseUrl}/v1/profiles/${profile.id}`, {
      method: 'PATCH',
      headers: authHeaders,
      body: JSON.stringify({
        workspaceId: wsId,
        basePreset: 'custom',
        allowedScopes: [
          'mcp:tools',
          `conn:${connA}:write`,
          `conn:${ghConnId}:read`,
          `tool:${ghConnId}:github_read_file:write`,
        ],
      }),
    });
    expect(patchBatchProf.status).toBe(200);

    // Re-attach harness to profile (since request_access detached to custom binding)
    const hListRes = await fetch(`${apiBaseUrl}/v1/harnesses`, { headers: authHeaders });
    const { harnesses } = (await hListRes.json()) as { harnesses: Array<{ id: string; name: string }> };
    const ourHarness = harnesses.find((h) => h.name.startsWith('DeepAudit Harness'))!;
    const rebindRes = await fetch(`${apiBaseUrl}/v1/harnesses/${ourHarness.id}/bindings/${wsId}`, {
      method: 'PUT',
      headers: authHeaders,
      body: JSON.stringify({ profileId: profile.id }),
    });
    expect(rebindRes.status).toBe(200);

    // Per-tool Ask on github_read_file requires approval, while conn:<ghConnId>:read blocks github_create_issue
    const ghReadAsk = await client.callTool({
      name: 'github_read_file',
      arguments: { repo: 'glassgate/demo-repo', path: 'README.md' },
    });
    expect(JSON.parse((ghReadAsk.content as Array<{ text: string }>)[0]!.text).status).toBe('approval_required');

    const ghWriteRo = await client.callTool({
      name: 'github_create_issue',
      arguments: { repo: 'glassgate/demo-repo', title: 'Blocked', body: 'Read only' },
    });
    expect(ghWriteRo.isError).toBe(true);
    expect(JSON.parse((ghWriteRo.content as Array<{ text: string }>)[0]!.text).error).toBe(
      'APP_READ_ONLY_FOR_AGENT:github',
    );

    // Batch execute_capability: item_read runs, item_create gates on approval_required without hitting upstream
    const beforeBatch = upstreamConnCalls.length;
    const batchCall = await client.callTool({
      name: 'execute_capability',
      arguments: {
        calls: [
          { capability: 'remote_mcp__item_read', args: { id: 'batch-r1' } },
          { capability: 'remote_mcp__item_create', args: { name: 'batch-w1' } },
        ],
      },
    });
    expect(batchCall.isError).toBeFalsy();
    const batchPayload = JSON.parse((batchCall.content as Array<{ text: string }>)[0]!.text) as {
      batch: boolean;
      results: Array<{ capability: string; isError: boolean; output: string }>;
    };
    expect(batchPayload.batch).toBe(true);
    expect(JSON.parse(batchPayload.results[0]!.output)).toMatchObject({ ok: true, tool: 'item_read' });
    expect(JSON.parse(batchPayload.results[1]!.output)).toMatchObject({ status: 'approval_required' });
    expect(upstreamConnCalls.slice(beforeBatch)).toEqual([{ route: '/mcp-a', tool: 'item_read' }]);

    // 5. Global guardrail Read apps = Ask (mcp.read = require_approval):
    //    - item_read requires approval even with conn:<connA>:allow
    //    - federated resources/read & prompts/get fail closed without hitting upstream
    //    - upstream server instructions are NOT injected on initialize
    await fetch(`${apiBaseUrl}/v1/workspaces/${wsId}`, {
      method: 'PATCH',
      headers: authHeaders,
      body: JSON.stringify({ safetyCeiling: 'none' }),
    });
    await fetch(`${apiBaseUrl}/v1/profiles/${profile.id}`, {
      method: 'PATCH',
      headers: authHeaders,
      body: JSON.stringify({
        workspaceId: wsId,
        basePreset: 'custom',
        allowedScopes: ['mcp:tools', `conn:${connA}:allow`],
      }),
    });
    const putAskReads = await fetch(`${apiBaseUrl}/v1/policies/${policyId}`, {
      method: 'PUT',
      headers: authHeaders,
      body: JSON.stringify({
        workspaceId: wsId,
        rules: [
          { id: 'r-mcp-r', subject: { anyAgent: true }, action: 'mcp.read', effect: 'require_approval' },
          { id: 'r-mcp-w', subject: { anyAgent: true }, action: 'mcp.write', effect: 'require_approval' },
        ],
      }),
    });
    expect(putAskReads.status).toBe(200);

    const gatedClient = await connectMcpClient('/mcp', accessToken);
    expect(gatedClient.getInstructions() ?? '').not.toContain('Upstream MCP-A server handbook.');

    const beforeGatedReads = upstreamConnCalls.length;
    const gatedReadTool = await gatedClient.callTool({
      name: 'remote_mcp__item_read',
      arguments: { id: 'gated-read' },
    });
    expect(JSON.parse((gatedReadTool.content as Array<{ text: string }>)[0]!.text).status).toBe('approval_required');

    await expect(gatedClient.readResource({ uri: 'testmcp://docs/summary' })).rejects.toThrow(
      /Resource blocked by policy/,
    );
    await expect(gatedClient.getPrompt({ name: 'remote_mcp__daily_digest' })).rejects.toThrow(
      /Prompt blocked by policy/,
    );
    expect(upstreamConnCalls.slice(beforeGatedReads)).toEqual([]);

    await gatedClient.close();
    await client.close();
  });

  it('enforces per-app Ask all (conn:<id>:ask) on both reads and writes, respects per-tool Read override, and gates github_read_file/resources/prompts', async () => {
    const { authHeaders } = await loginFounder();
    const { wsId, connectionIds, policyId } = await setupWorkspaceWithRemoteMcp(authHeaders, 'AskAllApp', [
      { displayName: 'Test MCP A', baseUrl: upstreamUrlA },
      { displayName: 'Test MCP B', baseUrl: upstreamUrlB },
    ]);
    const [connA, connB] = connectionIds as [string, string];

    const ghConnRes = await fetch(`${apiBaseUrl}/v1/connections`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({
        workspaceId: wsId,
        provider: 'github',
        displayName: 'GitHub',
        credentialKind: 'oauth_token',
        allowedResources: ['glassgate/demo-repo'],
      }),
    });
    expect(ghConnRes.status).toBe(201);
    const { connectionId: ghConnId } = (await ghConnRes.json()) as { connectionId: string };

    // Workspace policy allows reads and writes by default to prove conn:<id>:ask still gates BOTH
    const putPol = await fetch(`${apiBaseUrl}/v1/policies/${policyId}`, {
      method: 'PUT',
      headers: authHeaders,
      body: JSON.stringify({
        workspaceId: wsId,
        rules: [
          { id: 'r-mcp-r', subject: { anyAgent: true }, action: 'mcp.read', effect: 'allow' },
          { id: 'r-mcp-w', subject: { anyAgent: true }, action: 'mcp.write', effect: 'allow' },
        ],
      }),
    });
    expect(putPol.status).toBe(200);

    // Enable ask_writes safety ceiling: conn:<id>:ask ("Ask all") must STILL be permitted!
    const ceilRes = await fetch(`${apiBaseUrl}/v1/workspaces/${wsId}`, {
      method: 'PATCH',
      headers: authHeaders,
      body: JSON.stringify({ safetyCeiling: 'ask_writes' }),
    });
    expect(ceilRes.status).toBe(200);

    // connA = Ask all (conn:<connA>:ask), connB = Read only (conn:<connB>:read), GitHub = Ask all (conn:<ghConnId>:ask)
    const profRes = await fetch(`${apiBaseUrl}/v1/profiles`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({
        workspaceId: wsId,
        name: `Ask All Profile ${Date.now()}`,
        basePreset: 'custom',
        allowedScopes: ['mcp:tools', `conn:${connA}:ask`, `conn:${connB}:read`, `conn:${ghConnId}:ask`],
      }),
    });
    expect(profRes.status).toBe(201);
    const { profile } = (await profRes.json()) as { profile: { id: string } };

    const harnessRes = await fetch(`${apiBaseUrl}/v1/harnesses`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({
        name: `Ask All Harness ${Date.now()}`,
        clientType: 'claude',
        routingMode: 'pinned',
        activeWorkspaceId: wsId,
        bindings: [{ workspaceId: wsId, profileId: profile.id }],
      }),
    });
    expect(harnessRes.status).toBe(201);
    const { accessToken } = (await harnessRes.json()) as { accessToken: string };
    const client = await connectMcpClient('/mcp', accessToken);

    // Server instructions from Ask-all app are NOT injected automatically at startup
    expect(client.getInstructions() ?? '').not.toContain('Upstream MCP-A server handbook.');

    const capReadA = `remote_mcp_${connA.slice(0, 4)}__item_read`;
    const capCreateA = `remote_mcp_${connA.slice(0, 4)}__item_create`;
    const capReadB = `remote_mcp_${connB.slice(0, 4)}__item_read`;

    // 1. connA item_read MUST require approval under Ask all
    const beforeCalls = upstreamConnCalls.length;
    const readA = await client.callTool({
      name: 'execute_capability',
      arguments: { capability: capReadA, args: { id: 'ask-all-r1' } },
    });
    const readAGate = JSON.parse((readA.content as Array<{ text: string }>)[0]!.text) as {
      status: string;
      requestId: string;
      approvalId: string;
    };
    expect(readAGate.status).toBe('approval_required');
    expect(upstreamConnCalls.slice(beforeCalls)).toEqual([]);

    // 2. connA item_create MUST also require approval under Ask all (despite mcp.write = allow)
    const createA = await client.callTool({
      name: 'execute_capability',
      arguments: { capability: capCreateA, args: { name: 'ask-all-w1' } },
    });
    expect(JSON.parse((createA.content as Array<{ text: string }>)[0]!.text).status).toBe('approval_required');

    // 3. github_read_file MUST require approval under conn:<ghConnId>:ask
    const ghRead = await client.callTool({
      name: 'github_read_file',
      arguments: { repo: 'glassgate/demo-repo', path: 'README.md' },
    });
    expect(JSON.parse((ghRead.content as Array<{ text: string }>)[0]!.text).status).toBe('approval_required');

    // 4. Resources & prompts on Ask-all app fail closed without hitting upstream
    await expect(client.readResource({ uri: 'testmcp://docs/summary' })).rejects.toThrow(/ALWAYS_ASK_REQUIRED/);
    await expect(client.getPrompt({ name: 'remote_mcp__daily_digest' })).rejects.toThrow(/ALWAYS_ASK_REQUIRED/);

    // 5. connB (Read only) runs item_read immediately
    const readB = await client.callTool({
      name: 'execute_capability',
      arguments: { capability: capReadB, args: { id: 'ro-b1' } },
    });
    expect(readB.isError).toBeFalsy();
    expect(upstreamConnCalls.slice(beforeCalls)).toEqual([{ route: '/mcp-b', tool: 'item_read' }]);

    // 6. Approve the gated connA read and verify execution + receipt
    const appRes = await fetch(`${apiBaseUrl}/v1/approvals/${readAGate.approvalId}/approve`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({ workspaceId: wsId, ownerSessionConfirm: true }),
    });
    expect(appRes.status).toBe(200);

    const stRes = await client.callTool({ name: 'approval_status', arguments: { requestId: readAGate.requestId } });
    const stJson = JSON.parse((stRes.content as Array<{ text: string }>)[0]!.text) as {
      status: string;
      result: { content: Array<{ text: string }> };
    };
    expect(stJson.status).toBe('succeeded');
    expect(JSON.parse(stJson.result.content[0]!.text)).toMatchObject({ ok: true, route: '/mcp-a', tool: 'item_read' });

    // 7. Per-tool Read override (tool:<connA>:item_read:read) lets that single read tool run while writes still ask
    const patchToolRead = await fetch(`${apiBaseUrl}/v1/profiles/${profile.id}`, {
      method: 'PATCH',
      headers: authHeaders,
      body: JSON.stringify({
        workspaceId: wsId,
        basePreset: 'custom',
        allowedScopes: ['mcp:tools', `conn:${connA}:ask`, `tool:${connA}:item_read:read`, `conn:${connB}:read`],
      }),
    });
    expect(patchToolRead.status).toBe(200);

    const beforeOverride = upstreamConnCalls.length;
    const readAOverridden = await client.callTool({
      name: 'execute_capability',
      arguments: { capability: capReadA, args: { id: 'override-r1' } },
    });
    expect(readAOverridden.isError).toBeFalsy();
    expect(upstreamConnCalls.slice(beforeOverride)).toEqual([{ route: '/mcp-a', tool: 'item_read' }]);

    const createAStillGated = await client.callTool({
      name: 'execute_capability',
      arguments: { capability: capCreateA, args: { name: 'still-gated' } },
    });
    expect(JSON.parse((createAStillGated.content as Array<{ text: string }>)[0]!.text).status).toBe(
      'approval_required',
    );

    // 8. Under read_only ceiling, conn:<connA>:ask fails closed (403), while custom read/off succeeds (201)
    const roCeilRes = await fetch(`${apiBaseUrl}/v1/workspaces/${wsId}`, {
      method: 'PATCH',
      headers: authHeaders,
      body: JSON.stringify({ safetyCeiling: 'read_only' }),
    });
    expect(roCeilRes.status).toBe(200);

    const askAllUnderRo = await fetch(`${apiBaseUrl}/v1/profiles`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({
        workspaceId: wsId,
        name: 'Ask All Under RO',
        basePreset: 'custom',
        allowedScopes: ['mcp:tools', `conn:${connA}:ask`],
      }),
    });
    expect(askAllUnderRo.status).toBe(403);

    const customReadOffUnderRo = await fetch(`${apiBaseUrl}/v1/profiles`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({
        workspaceId: wsId,
        name: 'Custom Read Off Under RO',
        basePreset: 'custom',
        allowedScopes: ['mcp:tools', `conn:${connA}:read`, `conn:${connB}:off`, `conn:${ghConnId}:off`],
      }),
    });
    expect(customReadOffUnderRo.status).toBe(201);

    await client.close();
  });

  it('clamps pre-existing specific allow policy rules at runtime when workspace safety_ceiling is tightened', async () => {
    const { authHeaders } = await loginFounder();
    const { wsId, policyId } = await setupWorkspaceWithRemoteMcp(authHeaders, 'TightenCeiling');

    // 1. With ceiling = 'none', set a tool-specific allow rule and generic allow rules
    const putPolicy = await fetch(`${apiBaseUrl}/v1/policies/${policyId}`, {
      method: 'PUT',
      headers: authHeaders,
      body: JSON.stringify({
        workspaceId: wsId,
        rules: [
          { id: 'r-read', subject: { anyAgent: true }, action: 'mcp.read', effect: 'allow' },
          { id: 'r-write', subject: { anyAgent: true }, action: 'mcp.write', effect: 'allow' },
          { id: 'r-item-create', subject: { anyAgent: true }, action: 'mcp.remote_mcp.item_create', effect: 'allow' },
          { id: 'r-gh-create', subject: { anyAgent: true }, action: 'github.issue.create', effect: 'allow' },
          { id: 'r-mem-p', subject: { anyAgent: true }, action: 'memory.propose', effect: 'allow' },
        ],
      }),
    });
    expect(putPolicy.status).toBe(200);

    const profRes = await fetch(`${apiBaseUrl}/v1/profiles`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({
        workspaceId: wsId,
        name: `Balanced Profile ${Date.now()}`,
        basePreset: 'balanced',
        allowedScopes: ['mcp:tools', 'memory:read', 'memory:propose', 'skills:read'],
      }),
    });
    expect(profRes.status).toBe(201);
    const { profile } = (await profRes.json()) as { profile: { id: string } };

    const harnessRes = await fetch(`${apiBaseUrl}/v1/harnesses`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({
        name: `Tighten Harness ${Date.now()}`,
        clientType: 'cursor',
        routingMode: 'pinned',
        activeWorkspaceId: wsId,
        bindings: [{ workspaceId: wsId, profileId: profile.id }],
      }),
    });
    expect(harnessRes.status).toBe(201);
    const { accessToken, id: harnessId } = (await harnessRes.json()) as { accessToken: string; id: string };

    // 2. Tighten ceiling to ask_writes WITHOUT rewriting policy_versions.rules:
    //    pre-existing specific allow rule mcp.remote_mcp.item_create MUST now require approval.
    const askRes = await fetch(`${apiBaseUrl}/v1/workspaces/${wsId}`, {
      method: 'PATCH',
      headers: authHeaders,
      body: JSON.stringify({ safetyCeiling: 'ask_writes' }),
    });
    expect(askRes.status).toBe(200);

    const client = await connectMcpClient('/mcp', accessToken);
    const beforeCalls = upstreamConnCalls.length;
    const writeCall = await client.callTool({
      name: 'execute_capability',
      arguments: { capability: 'remote_mcp__item_create', args: { name: 'clamped-by-ask-writes' } },
    });
    expect(JSON.parse((writeCall.content as Array<{ text: string }>)[0]!.text).status).toBe('approval_required');
    expect(upstreamConnCalls.slice(beforeCalls)).toEqual([]);

    const evalUnderAsk = await fetch(`${apiBaseUrl}/v1/policies/evaluate`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({
        workspaceId: wsId,
        agentId: harnessId,
        action: 'github.issue.create',
        resourceType: 'repository',
        resourceId: 'glassgate/demo',
        destination: 'api.github.com',
      }),
    });
    expect(evalUnderAsk.status).toBe(200);
    const evalAskJson = (await evalUnderAsk.json()) as { decision: { effect: string } };
    expect(evalAskJson.decision.effect).toBe('require_approval');

    // 3. Tighten ceiling to read_only:
    //    github.issue.create and memory.propose MUST evaluate to deny (SAFETY_CEILING_EXCEEDED) even with allow rules in DB.
    const roRes = await fetch(`${apiBaseUrl}/v1/workspaces/${wsId}`, {
      method: 'PATCH',
      headers: authHeaders,
      body: JSON.stringify({ safetyCeiling: 'read_only' }),
    });
    expect(roRes.status).toBe(200);

    for (const action of ['github.issue.create', 'memory.propose', 'mcp.write']) {
      const evalRo = await fetch(`${apiBaseUrl}/v1/policies/evaluate`, {
        method: 'POST',
        headers: authHeaders,
        body: JSON.stringify({
          workspaceId: wsId,
          agentId: harnessId,
          action,
          resourceType: 'resource',
          resourceId: 'id-1',
          destination: 'local_node',
        }),
      });
      expect(evalRo.status).toBe(200);
      const evalRoJson = (await evalRo.json()) as { decision: { effect: string; reasonCode: string } };
      expect(evalRoJson.decision.effect).toBe('deny');
      expect(evalRoJson.decision.reasonCode).toBe('SAFETY_CEILING_EXCEEDED');
    }

    await client.close();
  });
});
