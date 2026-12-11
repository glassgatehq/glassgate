import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import crypto from 'node:crypto';
import http from 'node:http';
import type { Pool } from 'pg';
import { Client } from '../../apps/api/node_modules/@modelcontextprotocol/sdk/dist/esm/client/index.js';
import { StreamableHTTPClientTransport } from '../../apps/api/node_modules/@modelcontextprotocol/sdk/dist/esm/client/streamableHttp.js';
import { createPgPool, DEMO_IDS, runMigrations, seedSyntheticDemo } from '@glassgate/database';
import { buildExecutorApp } from '../../apps/executor/src/index.js';
import { buildApp } from '../../apps/api/src/app.js';

const TEST_DB_URL = process.env.DATABASE_URL ?? 'postgresql://postgres:postgres@localhost:5432/glassgate_test';
const ROOT_KEY = crypto.randomBytes(32).toString('hex');

function createPkce() {
  const verifier = crypto.randomBytes(32).toString('base64url');
  const challenge = crypto.createHash('sha256').update(verifier).digest('base64url');
  return { verifier, challenge };
}

describe('Central MCP Gateway (Upstream OAuth Custody + Downstream OAuth 2.1 PKCE + MCP SDK)', () => {
  let pool: Pool;
  let apiBaseUrl: string;
  let executorUrl: string;
  let upstreamUrl: string;
  let closeAll: () => Promise<void>;
  const upstreamToolCalls: Array<{ name: string; args: unknown; traceId: string | undefined }> = [];

  beforeAll(async () => {
    pool = createPgPool(TEST_DB_URL);
    await runMigrations(pool);
    await seedSyntheticDemo(pool);
    await pool.query("DELETE FROM connections WHERE workspace_id = $1 AND provider = 'remote_mcp'", [
      DEMO_IDS.workspaceId,
    ]);

    // 1. Spin up mock upstream OAuth-protected MCP server (simulating Linear/Notion/etc.)
    const upstreamCodes = new Map<string, { codeChallenge: string; clientId: string }>();
    const upstreamAccessToken = `up_tok_${crypto.randomBytes(12).toString('hex')}`;
    let upstreamPort = 0;

    const upstreamServer = http.createServer(async (req, res) => {
      const reqUrl = new URL(req.url ?? '/', `http://127.0.0.1:${upstreamPort}`);
      const chunks: Buffer[] = [];
      for await (const ch of req) chunks.push(ch as Buffer);
      const rawBody = Buffer.concat(chunks).toString('utf8');

      if (reqUrl.pathname === '/.well-known/oauth-protected-resource' || reqUrl.pathname === '/.well-known/oauth-protected-resource/mcp') {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(
          JSON.stringify({
            resource: `http://127.0.0.1:${upstreamPort}/mcp`,
            authorization_servers: [`http://127.0.0.1:${upstreamPort}`],
            scopes_supported: ['notes:read', 'notes:write'],
          }),
        );
        return;
      }

      if (reqUrl.pathname === '/.well-known/oauth-authorization-server') {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(
          JSON.stringify({
            issuer: `http://127.0.0.1:${upstreamPort}`,
            authorization_endpoint: `http://127.0.0.1:${upstreamPort}/authorize`,
            token_endpoint: `http://127.0.0.1:${upstreamPort}/token`,
            registration_endpoint: `http://127.0.0.1:${upstreamPort}/register`,
            code_challenge_methods_supported: ['S256'],
          }),
        );
        return;
      }

      if (reqUrl.pathname === '/register' && req.method === 'POST') {
        res.writeHead(201, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ client_id: 'upstream_dcr_client_1' }));
        return;
      }

      if (reqUrl.pathname === '/authorize' && req.method === 'GET') {
        const redirectUri = reqUrl.searchParams.get('redirect_uri')!;
        const state = reqUrl.searchParams.get('state')!;
        const codeChallenge = reqUrl.searchParams.get('code_challenge')!;
        const clientId = reqUrl.searchParams.get('client_id')!;
        const code = `up_code_${crypto.randomBytes(8).toString('hex')}`;
        upstreamCodes.set(code, { codeChallenge, clientId });
        const cb = new URL(redirectUri);
        cb.searchParams.set('code', code);
        cb.searchParams.set('state', state);
        res.writeHead(302, { Location: cb.toString() });
        res.end();
        return;
      }

      if (reqUrl.pathname === '/token' && req.method === 'POST') {
        const form = new URLSearchParams(rawBody);
        const code = form.get('code') ?? '';
        const verifier = form.get('code_verifier') ?? '';
        const entry = upstreamCodes.get(code);
        upstreamCodes.delete(code);
        const expected = crypto.createHash('sha256').update(verifier).digest('base64url');
        if (!entry || entry.codeChallenge !== expected) {
          res.writeHead(400, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ error: 'invalid_grant' }));
          return;
        }
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(
          JSON.stringify({
            access_token: upstreamAccessToken,
            refresh_token: 'up_ref_123',
            token_type: 'Bearer',
            expires_in: 3600,
          }),
        );
        return;
      }

      if (reqUrl.pathname === '/mcp' && req.method === 'POST') {
        if (req.headers.authorization !== `Bearer ${upstreamAccessToken}`) {
          res.writeHead(401, {
            'Content-Type': 'application/json',
            'WWW-Authenticate': `Bearer resource_metadata="http://127.0.0.1:${upstreamPort}/.well-known/oauth-protected-resource"`,
          });
          res.end(JSON.stringify({ error: 'unauthorized' }));
          return;
        }

        const rpc = JSON.parse(rawBody) as { id: unknown; method: string; params?: Record<string, unknown> };
        if (rpc.method === 'initialize') {
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ jsonrpc: '2.0', id: rpc.id, result: { protocolVersion: '2025-03-26', capabilities: { tools: {} } } }));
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
                    name: 'notes_search',
                    description: 'Search workspace notes',
                    inputSchema: { type: 'object', properties: { query: { type: 'string' } }, required: ['query'] },
                    annotations: { readOnlyHint: true },
                  },
                  {
                    name: 'notes_create',
                    description: 'Create a workspace note',
                    inputSchema: { type: 'object', properties: { title: { type: 'string' } }, required: ['title'] },
                    annotations: { destructiveHint: true },
                  },
                ],
              },
            }),
          );
          return;
        }
        if (rpc.method === 'tools/call') {
          const p = (rpc.params ?? {}) as { name: string; arguments?: Record<string, unknown> };
          upstreamToolCalls.push({
            name: p.name,
            args: p.arguments,
            traceId: req.headers['x-glassgate-trace-id'] as string | undefined,
          });
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(
            JSON.stringify({
              jsonrpc: '2.0',
              id: rpc.id,
              result: {
                content: [{ type: 'text', text: JSON.stringify({ ok: true, tool: p.name, args: p.arguments }) }],
              },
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
        upstreamUrl = `http://127.0.0.1:${upstreamPort}/mcp`;
        resolve();
      });
    });

    // 2. Start isolated executor (holds ROOT_KEY) + API (no ROOT_KEY)
    const { app: execApp, pool: execPool } = buildExecutorApp({ rootWrappingKey: ROOT_KEY, databaseUrl: TEST_DB_URL });
    executorUrl = await execApp.listen({ port: 0, host: '127.0.0.1' });

    const { app: apiApp, config: apiConfig } = await buildApp({
      pool,
      allowDevAuth: true,
      allowLocalMcp: true,
      executorUrl,
    });
    apiBaseUrl = await apiApp.listen({ port: 0, host: '127.0.0.1' });
    apiConfig.publicUrl = apiBaseUrl;

    closeAll = async () => {
      await apiApp.close();
      await execApp.close();
      await execPool.end();
      upstreamServer.closeAllConnections();
      await new Promise<void>((r) => upstreamServer.close(() => r()));
    };
  });

  afterAll(async () => {
    await closeAll();
    await pool.end();
  });

  it('connects upstream MCP via OAuth PKCE + Executor sealing, authenticates consumer via OAuth 2.1 Consent, and governs tool calls via MCP SDK', async () => {
    // 1. Human owner signs in
    const loginRes = await fetch(`${apiBaseUrl}/v1/auth/dev-session`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email: 'founder@glassgate.local' }),
    });
    const { token: humanToken } = (await loginRes.json()) as { token: string };

    // 2. Upstream 1-click OAuth start against Mock Upstream MCP
    // Override publicUrl via dynamic callback URL test: hit /v1/connections/oauth/start
    const startRes = await fetch(`${apiBaseUrl}/v1/connections/oauth/start`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${humanToken}` },
      body: JSON.stringify({
        workspaceId: DEMO_IDS.workspaceId,
        provider: 'remote_mcp',
        displayName: 'Notes OAuth MCP',
        mcpUrl: upstreamUrl,
        allowInsecureLocal: true,
      }),
    });
    expect(startRes.status).toBe(200);
    const txCookie = (startRes.headers.get('set-cookie') ?? '').split(';')[0] ?? '';
    expect(txCookie).toContain('glassgate_conn_oauth_tx=');
    const startData = (await startRes.json()) as { requiresAuth: boolean; authorizeUrl: string };
    expect(startData.requiresAuth).toBe(true);
    expect(startData.authorizeUrl).toContain('code_challenge_method=S256');

    // Simulate browser completing upstream login -> redirects back with code & state
    const upstreamAuthResp = await fetch(startData.authorizeUrl, { redirect: 'manual' });
    expect(upstreamAuthResp.status).toBe(302);
    const callbackLoc = new URL(upstreamAuthResp.headers.get('location')!);
    const cbRes = await fetch(
      `${apiBaseUrl}/v1/connections/oauth/callback?code=${encodeURIComponent(callbackLoc.searchParams.get('code')!)}&state=${encodeURIComponent(callbackLoc.searchParams.get('state')!)}`,
      { headers: { Cookie: txCookie } },
    );
    expect(cbRes.status).toBe(200);
    const cbHtml = await cbRes.text();
    expect(cbHtml).toContain('Notes OAuth MCP connected (2 tools discovered)');

    // Verify connections API never exposes upstream token
    const connsRes = await fetch(`${apiBaseUrl}/v1/connections?workspaceId=${DEMO_IDS.workspaceId}`, {
      headers: { Authorization: `Bearer ${humanToken}` },
    });
    const connsText = await connsRes.text();
    expect(connsText).not.toContain('up_tok_');

    // 3. Downstream MCP consumer OAuth 2.1 + PKCE + Consent Flow
    const unauthMcp = await fetch(`${apiBaseUrl}/mcp`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'initialize' }),
    });
    expect(unauthMcp.status).toBe(401);
    expect(unauthMcp.headers.get('www-authenticate')).toContain('/.well-known/oauth-protected-resource');

    // Unauthenticated Dynamic Client Registration (like Cursor / Claude / MCP Inspector)
    const dcrRes = await fetch(`${apiBaseUrl}/oauth/register`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        client_name: 'MCP Inspector E2E',
        client_type: 'custom',
        redirect_uris: ['http://127.0.0.1:9999/oauth/callback'],
        token_endpoint_auth_method: 'none',
      }),
    });
    expect(dcrRes.status).toBe(201);
    const { client_id: clientId, agent_id: agentId } = (await dcrRes.json()) as {
      client_id: string;
      agent_id: string;
    };

    const pkce = createPkce();
    // /oauth/authorize redirects to Consent UI
    const authzRes = await fetch(
      `${apiBaseUrl}/oauth/authorize?client_id=${clientId}&redirect_uri=${encodeURIComponent('http://127.0.0.1:9999/oauth/callback')}&code_challenge=${pkce.challenge}&code_challenge_method=S256&state=xyz123`,
      { redirect: 'manual' },
    );
    expect(authzRes.status).toBe(302);
    expect(authzRes.headers.get('location')).toContain('/oauth/consent');

    // Human approves on Consent UI with balanced role
    const decisionRes = await fetch(`${apiBaseUrl}/v1/oauth/consent/decision`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${humanToken}` },
      body: JSON.stringify({
        client_id: clientId,
        redirect_uri: 'http://127.0.0.1:9999/oauth/callback',
        code_challenge: pkce.challenge,
        state: 'xyz123',
        decision: 'allow',
        preset: 'balanced',
        grantedScopes: ['mcp:tools', 'memory:read', 'skills:read'],
      }),
    });
    expect(decisionRes.status).toBe(200);
    const { redirectTo } = (await decisionRes.json()) as { redirectTo: string };
    const authCode = new URL(redirectTo).searchParams.get('code')!;
    expect(authCode).toMatch(/^gg_code_/);

    // Exchange code + verifier for short-lived access token + refresh token
    const tokRes = await fetch(`${apiBaseUrl}/oauth/token`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        grant_type: 'authorization_code',
        code: authCode,
        client_id: clientId,
        redirect_uri: 'http://127.0.0.1:9999/oauth/callback',
        code_verifier: pkce.verifier,
      }),
    });
    expect(tokRes.status).toBe(200);
    const tokJson = (await tokRes.json()) as {
      access_token: string;
      refresh_token: string;
      expires_in: number;
    };
    expect(tokJson.expires_in).toBe(900);

    // 4. Connect real @modelcontextprotocol/sdk Client over StreamableHTTPClientTransport
    const client = new Client({ name: 'mcp-inspector-e2e', version: '1.0.0' });
    const transport = new StreamableHTTPClientTransport(new URL(`${apiBaseUrl}/mcp`), {
      requestInit: {
        headers: { Authorization: `Bearer ${tokJson.access_token}` },
      },
    });
    await client.connect(transport);

    const listed = await client.listTools();
    const names = listed.tools.map((t) => t.name);
    expect(names).toContain('search_capabilities');
    expect(names).toContain('execute_capability');
    expect(names).toContain('remote_mcp__notes_search');
    expect(names).toContain('remote_mcp__notes_create');

    // Call read-only upstream tool through Central MCP Gateway -> Executor -> Upstream
    const readCall = await client.callTool({
      name: 'remote_mcp__notes_search',
      arguments: { query: 'security' },
    });
    const readText = (readCall.content as Array<{ text: string }>)[0]!.text;
    expect(readText).toContain('notes_search');
    expect(upstreamToolCalls.some((c) => c.name === 'notes_search' && Boolean(c.traceId))).toBe(true);

    // Call mutating upstream tool -> requires human approval!
    const writeCall = await client.callTool({
      name: 'remote_mcp__notes_create',
      arguments: { title: 'Audit Plan' },
    });
    const writeJson = JSON.parse((writeCall.content as Array<{ text: string }>)[0]!.text) as {
      status: string;
      requestId: string;
      approvalId: string;
    };
    expect(writeJson.status).toBe('approval_required');

    // Approve once on Control API
    const appRes = await fetch(`${apiBaseUrl}/v1/approvals/${writeJson.approvalId}/approve`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${humanToken}` },
      body: JSON.stringify({ workspaceId: DEMO_IDS.workspaceId, ownerSessionConfirm: true }),
    });
    expect(appRes.status).toBe(200);

    // Check approval_status -> executes upstream write via Executor single-use grant!
    const statusCall = await client.callTool({
      name: 'approval_status',
      arguments: { requestId: writeJson.requestId },
    });
    const statusJson = JSON.parse((statusCall.content as Array<{ text: string }>)[0]!.text) as {
      status: string;
    };
    expect(statusJson.status).toBe('succeeded');
    expect(upstreamToolCalls.some((c) => c.name === 'notes_create')).toBe(true);

    // 5. Switch consumer role to read-only -> write call is now blocked!
    const patchRes = await fetch(`${apiBaseUrl}/v1/agents/${agentId}`, {
      method: 'PATCH',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${humanToken}` },
      body: JSON.stringify({
        workspaceId: DEMO_IDS.workspaceId,
        preset: 'read-only',
        allowedScopes: ['mcp:tools', 'memory:read', 'skills:read'],
      }),
    });
    expect(patchRes.status).toBe(200);

    const listedReadOnly = await client.listTools();
    expect(listedReadOnly.tools.map((t) => t.name)).not.toContain('remote_mcp__notes_create');

    const blockedCall = await client.callTool({
      name: 'execute_capability',
      arguments: { capability: 'remote_mcp__notes_create', args: { title: 'Should Fail' } },
    });
    expect(blockedCall.isError).toBe(true);
    expect((blockedCall.content as Array<{ text: string }>)[0]!.text).toContain('CAPABILITY_NOT_FOUND');

    const blockedGithubWrite = await client.callTool({
      name: 'github_create_issue',
      arguments: { repo: 'glassgate/demo-repo', title: 'Should Fail' },
    });
    expect(blockedGithubWrite.isError).toBe(true);
    expect((blockedGithubWrite.content as Array<{ text: string }>)[0]!.text).toContain('READ_ONLY_PRESET');

    // 6. Test Refresh Token Rotation (single-use)
    const refRes = await fetch(`${apiBaseUrl}/oauth/token`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ grant_type: 'refresh_token', client_id: clientId, refresh_token: tokJson.refresh_token }),
    });
    expect(refRes.status).toBe(200);
    const refJson = (await refRes.json()) as { access_token: string; refresh_token: string };
    expect(refJson.access_token).not.toBe(tokJson.access_token);

    // 7. Token-efficient Router mode (?toolMode=router): prunes direct federated + write tools,
    // supports progressive schema disclosure + context co-discovery + batch execute_capability
    const routerClient = new Client({ name: 'mcp-router-e2e', version: '1.0.0' });
    const routerTransport = new StreamableHTTPClientTransport(new URL(`${apiBaseUrl}/mcp?toolMode=router`), {
      requestInit: {
        headers: { Authorization: `Bearer ${refJson.access_token}` },
      },
    });
    await routerClient.connect(routerTransport);
    expect(routerClient.getInstructions()).toContain('search_capabilities');
    expect(routerClient.getInstructions()).toContain('execute_capability');
    const routerListed = await routerClient.listTools();
    const routerNames = routerListed.tools.map((t) => t.name);
    expect(routerNames).toContain('glassgate_context');
    expect(routerNames).toContain('search_capabilities');
    expect(routerNames).toContain('execute_capability');
    expect(routerNames).toContain('skill_list');
    expect(routerNames).toContain('skill_get');
    expect(routerNames).not.toContain('remote_mcp__notes_search');
    expect(routerNames).not.toContain('github_create_issue');
    expect(routerNames).not.toContain('memory_propose');

    const skillListRes = await routerClient.callTool({ name: 'skill_list', arguments: {} });
    const skillListText = (skillListRes.content as Array<{ text: string }>)[0]!.text;
    expect(skillListText).toContain('glassgate-mcp');

    const skillGetRes = await routerClient.callTool({ name: 'skill_get', arguments: { slug: 'glassgate-mcp' } });
    const skillGetText = (skillGetRes.content as Array<{ text: string }>)[0]!.text;
    expect(skillGetText).toContain('# Glassgate Control Plane MCP');

    const discRes = await routerClient.callTool({
      name: 'search_capabilities',
      arguments: { query: 'notes', schemaLimit: 1 },
    });
    const discJson = JSON.parse((discRes.content as Array<{ text: string }>)[0]!.text) as {
      capabilities: Array<{ capability: string; hasFullSchema: boolean; inputSchema?: unknown }>;
    };
    expect(discJson.capabilities[0]?.hasFullSchema).toBe(true);
    expect(discJson.capabilities[0]?.inputSchema).toBeTruthy();

    const batchRes = await routerClient.callTool({
      name: 'execute_capability',
      arguments: {
        calls: [
          { capability: 'remote_mcp__notes_search', args: { query: 'alpha' } },
          { capability: 'remote_mcp__notes_search', args: { query: 'beta' } },
        ],
      },
    });
    const batchJson = JSON.parse((batchRes.content as Array<{ text: string }>)[0]!.text) as {
      batch: boolean;
      results: Array<{ capability: string; isError: boolean; output: string }>;
    };
    expect(batchJson.batch).toBe(true);
    expect(batchJson.results).toHaveLength(2);
    expect(batchJson.results[0]!.output).toContain('alpha');
    expect(batchJson.results[1]!.output).toContain('beta');

    await routerClient.close();
    await client.close();

    // 8. Replaying old refresh token fails closed AND revokes the rotated session family (OAuth 2.1 reuse detection)
    const replayRef = await fetch(`${apiBaseUrl}/oauth/token`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ grant_type: 'refresh_token', client_id: clientId, refresh_token: tokJson.refresh_token }),
    });
    expect(replayRef.status).toBe(400);

    const revokedAfterReplay = await fetch(`${apiBaseUrl}/mcp`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Accept: 'application/json, text/event-stream',
        Authorization: `Bearer ${refJson.access_token}`,
      },
      body: JSON.stringify({ jsonrpc: '2.0', id: 99, method: 'tools/list', params: {} }),
    });
    expect(revokedAfterReplay.status).toBe(401);
  });

  it('rejects confidential OAuth token exchange without valid client_secret and escapes callback HTML origin/XSS', async () => {
    const loginRes = await fetch(`${apiBaseUrl}/v1/auth/dev-session`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email: 'founder@glassgate.local' }),
    });
    const { token: humanToken } = (await loginRes.json()) as { token: string };

    // Confidential OAuth DCR client (client_secret_post)
    const dcrRes = await fetch(`${apiBaseUrl}/oauth/register`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        client_name: 'Confidential Client',
        redirect_uris: ['http://127.0.0.1:9998/cb'],
        token_endpoint_auth_method: 'client_secret_post',
      }),
    });
    expect(dcrRes.status).toBe(201);
    const dcr = (await dcrRes.json()) as { client_id: string; client_secret: string };
    expect(dcr.client_secret).toBeTruthy();

    const pkce = createPkce();
    const decRes = await fetch(`${apiBaseUrl}/v1/oauth/consent/decision`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${humanToken}` },
      body: JSON.stringify({
        client_id: dcr.client_id,
        redirect_uri: 'http://127.0.0.1:9998/cb',
        code_challenge: pkce.challenge,
        decision: 'allow',
        preset: 'read-only',
      }),
    });
    const { redirectTo } = (await decRes.json()) as { redirectTo: string };
    const code = new URL(redirectTo).searchParams.get('code')!;

    // Wrong client_secret must fail closed with 401
    const badTokRes = await fetch(`${apiBaseUrl}/oauth/token`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        grant_type: 'authorization_code',
        code,
        client_id: dcr.client_id,
        client_secret: 'wrong_secret',
        redirect_uri: 'http://127.0.0.1:9998/cb',
        code_verifier: pkce.verifier,
      }),
    });
    expect(badTokRes.status).toBe(401);

    // Callback error HTML must not use wildcard postMessage '*' and must escape script tags
    const xssRes = await fetch(
      `${apiBaseUrl}/v1/connections/oauth/callback?error=access_denied&error_description=${encodeURIComponent('</script><script>alert(1)</script>')}`,
    );
    const xssHtml = await xssRes.text();
    expect(xssHtml).toContain('postMessage(');
    expect(xssHtml).not.toContain(", '*')");
    expect(xssHtml).not.toContain('<script>alert(1)</script>');
  });

  it('returns 503 HTML and cleans up orphaned connection if executor is unreachable during OAuth callback', async () => {
    const loginRes = await fetch(`${apiBaseUrl}/v1/auth/dev-session`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email: 'founder@glassgate.local' }),
    });
    const { token: humanToken } = (await loginRes.json()) as { token: string };

    // Dedicated API instance pointing to a closed executor port
    const { app: downExecApi, config: downConfig } = await buildApp({
      pool,
      allowDevAuth: true,
      allowLocalMcp: true,
      executorUrl: 'http://127.0.0.1:1',
    });
    const downApiUrl = await downExecApi.listen({ port: 0, host: '127.0.0.1' });
    downConfig.publicUrl = downApiUrl;

    try {
      const beforeConnsRes = await fetch(`${downApiUrl}/v1/connections?workspaceId=${DEMO_IDS.workspaceId}`, {
        headers: { Authorization: `Bearer ${humanToken}` },
      });
      const beforeCount = ((await beforeConnsRes.json()) as { connections: unknown[] }).connections.length;

      const startRes = await fetch(`${downApiUrl}/v1/connections/oauth/start`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${humanToken}` },
        body: JSON.stringify({
          workspaceId: DEMO_IDS.workspaceId,
          provider: 'remote_mcp',
          displayName: 'Offline Executor Test',
          mcpUrl: upstreamUrl,
          allowInsecureLocal: true,
        }),
      });
      expect(startRes.status).toBe(200);
      const txCookie = (startRes.headers.get('set-cookie') ?? '').split(';')[0] ?? '';
      const { authorizeUrl } = (await startRes.json()) as { authorizeUrl: string };
      const authResp = await fetch(authorizeUrl, { redirect: 'manual' });
      const callbackLoc = new URL(authResp.headers.get('location')!);

      const cbRes = await fetch(
        `${downApiUrl}/v1/connections/oauth/callback?code=${encodeURIComponent(callbackLoc.searchParams.get('code')!)}&state=${encodeURIComponent(callbackLoc.searchParams.get('state')!)}`,
        { headers: { Cookie: txCookie } },
      );
      expect(cbRes.status).toBe(503);
      expect(cbRes.headers.get('content-type')).toContain('text/html');
      const cbHtml = await cbRes.text();
      expect(cbHtml).toContain('Executor service is unavailable');

      const afterConnsRes = await fetch(`${downApiUrl}/v1/connections?workspaceId=${DEMO_IDS.workspaceId}`, {
        headers: { Authorization: `Bearer ${humanToken}` },
      });
      const afterCount = ((await afterConnsRes.json()) as { connections: unknown[] }).connections.length;
      expect(afterCount).toBe(beforeCount);
    } finally {
      await downExecApi.close();
    }
  });

  it('reconnects an existing OAuth connection in-place without duplicating connections', async () => {
    const loginRes = await fetch(`${apiBaseUrl}/v1/auth/dev-session`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email: 'founder@glassgate.local' }),
    });
    const { token: humanToken } = (await loginRes.json()) as { token: string };

    const connsBeforeRes = await fetch(`${apiBaseUrl}/v1/connections?workspaceId=${DEMO_IDS.workspaceId}`, {
      headers: { Authorization: `Bearer ${humanToken}` },
    });
    const connsBefore = ((await connsBeforeRes.json()) as { connections: Array<{ id: string; display_name: string; provider: string }> }).connections;
    const existing = connsBefore.find((c) => c.display_name === 'Notes OAuth MCP');
    expect(existing).toBeTruthy();

    const startRes = await fetch(`${apiBaseUrl}/v1/connections/oauth/start`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${humanToken}` },
      body: JSON.stringify({
        workspaceId: DEMO_IDS.workspaceId,
        provider: existing!.provider,
        connectionId: existing!.id,
        displayName: existing!.display_name,
        mcpUrl: upstreamUrl,
        allowInsecureLocal: true,
      }),
    });
    expect(startRes.status).toBe(200);
    const txCookie = (startRes.headers.get('set-cookie') ?? '').split(';')[0] ?? '';
    const { authorizeUrl } = (await startRes.json()) as { authorizeUrl: string };
    const authResp = await fetch(authorizeUrl, { redirect: 'manual' });
    const callbackLoc = new URL(authResp.headers.get('location')!);

    const cbRes = await fetch(
      `${apiBaseUrl}/v1/connections/oauth/callback?code=${encodeURIComponent(callbackLoc.searchParams.get('code')!)}&state=${encodeURIComponent(callbackLoc.searchParams.get('state')!)}`,
      { headers: { Cookie: txCookie } },
    );
    expect(cbRes.status).toBe(200);
    const cbHtml = await cbRes.text();
    expect(cbHtml).toContain('Notes OAuth MCP reconnected (2 tools discovered)');

    const connsAfterRes = await fetch(`${apiBaseUrl}/v1/connections?workspaceId=${DEMO_IDS.workspaceId}`, {
      headers: { Authorization: `Bearer ${humanToken}` },
    });
    const connsAfter = ((await connsAfterRes.json()) as { connections: Array<{ id: string; display_name: string }> }).connections;
    expect(connsAfter.length).toBe(connsBefore.length);
  });

  it('connects CIMD-only MCP 2025-11-25 server (like mcp.tldraw.com) with RFC 8707 resource on token exchange and OAuth-aware Check', async () => {
    const loginRes = await fetch(`${apiBaseUrl}/v1/auth/dev-session`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email: 'founder@glassgate.local' }),
    });
    const { token: humanToken } = (await loginRes.json()) as { token: string };

    // Spin up a mock CIMD-only MCP 2025-11-25 server (DCR disabled, CIMD enabled, strict RFC 8707 resource check)
    let cimdUpstreamPort = 0;
    let seenAuthClientId: string | null = null;
    let seenAuthResource: string | null = null;
    let seenTokenResource: string | null = null;
    let seenTokenClientId: string | null = null;
    let seenProtocolVersionHeader: string | undefined;
    let sawInitializedNotification = false;
    const cimdCodes = new Map<string, { codeChallenge: string; clientId: string; resource: string | null }>();
    const cimdAccessToken = `cimd_tok_${crypto.randomBytes(12).toString('hex')}`;

    const cimdUpstream = http.createServer(async (req, res) => {
      const reqUrl = new URL(req.url ?? '/', `http://127.0.0.1:${cimdUpstreamPort}`);
      const chunks: Buffer[] = [];
      for await (const ch of req) chunks.push(ch as Buffer);
      const rawBody = Buffer.concat(chunks).toString('utf8');

      if (reqUrl.pathname === '/.well-known/oauth-protected-resource/mcp') {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(
          JSON.stringify({
            resource: `http://127.0.0.1:${cimdUpstreamPort}/mcp`,
            authorization_servers: [`http://127.0.0.1:${cimdUpstreamPort}`],
            scopes_supported: ['openid', 'profile', 'email', 'offline_access'],
            resource_documentation: 'https://docs.example.com',
          }),
        );
        return;
      }

      if (reqUrl.pathname === '/.well-known/oauth-authorization-server') {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(
          JSON.stringify({
            issuer: `http://127.0.0.1:${cimdUpstreamPort}`,
            authorization_endpoint: `http://127.0.0.1:${cimdUpstreamPort}/oauth/authorize`,
            token_endpoint: `http://127.0.0.1:${cimdUpstreamPort}/oauth/token`,
            token_endpoint_auth_methods_supported: ['client_secret_basic', 'none', 'client_secret_post'],
            code_challenge_methods_supported: ['S256'],
            client_id_metadata_document_supported: true,
          }),
        );
        return;
      }

      if (reqUrl.pathname === '/oauth/authorize' && req.method === 'GET') {
        seenAuthClientId = reqUrl.searchParams.get('client_id');
        seenAuthResource = reqUrl.searchParams.get('resource');
        const redirectUri = reqUrl.searchParams.get('redirect_uri')!;
        const state = reqUrl.searchParams.get('state')!;
        const codeChallenge = reqUrl.searchParams.get('code_challenge')!;
        // Fetch and validate Glassgate's live CIMD document just like Clerk does
        const cimdDocRes = await fetch(seenAuthClientId!);
        expect(cimdDocRes.status).toBe(200);
        const cimdDoc = (await cimdDocRes.json()) as { client_id: string; redirect_uris: string[]; token_endpoint_auth_method: string };
        expect(cimdDoc.client_id).toBe(seenAuthClientId);
        expect(cimdDoc.redirect_uris).toContain(redirectUri);
        expect(cimdDoc.token_endpoint_auth_method).toBe('none');

        const code = `cimd_code_${crypto.randomBytes(8).toString('hex')}`;
        cimdCodes.set(code, { codeChallenge, clientId: seenAuthClientId!, resource: seenAuthResource });
        const cb = new URL(redirectUri);
        cb.searchParams.set('code', code);
        cb.searchParams.set('state', state);
        res.writeHead(302, { Location: cb.toString() });
        res.end();
        return;
      }

      if (reqUrl.pathname === '/oauth/token' && req.method === 'POST') {
        const form = new URLSearchParams(rawBody);
        const code = form.get('code') ?? '';
        const verifier = form.get('code_verifier') ?? '';
        seenTokenClientId = form.get('client_id');
        seenTokenResource = form.get('resource');
        const entry = cimdCodes.get(code);
        cimdCodes.delete(code);
        const expected = crypto.createHash('sha256').update(verifier).digest('base64url');
        if (!entry || entry.codeChallenge !== expected || !seenTokenResource || seenTokenResource !== entry.resource) {
          res.writeHead(400, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ error: 'invalid_grant' }));
          return;
        }
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(
          JSON.stringify({
            access_token: cimdAccessToken,
            refresh_token: 'cimd_ref_123',
            token_type: 'Bearer',
            expires_in: 3600,
          }),
        );
        return;
      }

      if (reqUrl.pathname === '/mcp' && req.method === 'POST') {
        if (req.headers.authorization !== `Bearer ${cimdAccessToken}`) {
          res.writeHead(401, {
            'Content-Type': 'application/json',
            'WWW-Authenticate': `Bearer resource_metadata="http://127.0.0.1:${cimdUpstreamPort}/.well-known/oauth-protected-resource/mcp", scope="openid profile email offline_access"`,
          });
          res.end(JSON.stringify({ error: 'unauthorized' }));
          return;
        }
        const rpc = JSON.parse(rawBody) as { id?: unknown; method: string };
        if (rpc.method === 'initialize') {
          res.writeHead(200, { 'Content-Type': 'application/json', 'Mcp-Session-Id': 'cimd-sess-1' });
          res.end(
            JSON.stringify({
              jsonrpc: '2.0',
              id: rpc.id,
              result: { protocolVersion: '2025-11-25', serverInfo: { name: 'Canvas MCP' }, capabilities: { tools: {} } },
            }),
          );
          return;
        }
        if (rpc.method === 'notifications/initialized') {
          sawInitializedNotification = true;
          res.writeHead(202).end();
          return;
        }
        if (rpc.method === 'tools/list') {
          seenProtocolVersionHeader = req.headers['mcp-protocol-version'] as string | undefined;
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(
            JSON.stringify({
              jsonrpc: '2.0',
              id: rpc.id,
              result: {
                tools: [
                  { name: 'canvas_read', description: 'Read canvas', annotations: { readOnlyHint: true } },
                ],
              },
            }),
          );
          return;
        }
      }

      res.writeHead(404).end();
    });

    await new Promise<void>((resolve) => {
      cimdUpstream.listen(0, '127.0.0.1', () => {
        cimdUpstreamPort = (cimdUpstream.address() as { port: number }).port;
        resolve();
      });
    });

    // Dedicated API instance serving its own CIMD document at /.well-known/oauth-client.json
    const { app: cimdApi, config: cimdConfig } = await buildApp({
      pool,
      allowDevAuth: true,
      allowLocalMcp: true,
      executorUrl,
    });
    const cimdApiUrl = await cimdApi.listen({ port: 0, host: '127.0.0.1' });
    cimdConfig.publicUrl = cimdApiUrl;
    cimdConfig.oauthClientMetadataUrl = `${cimdApiUrl}/.well-known/oauth-client.json`;

    try {
      // 1. Verify both CIMD endpoints serve spec-valid documents
      const selfDocRes = await fetch(`${cimdApiUrl}/.well-known/oauth-client.json`);
      expect(selfDocRes.status).toBe(200);
      const selfDoc = (await selfDocRes.json()) as {
        client_id: string;
        redirect_uris: string[];
        token_endpoint_auth_method: string;
      };
      expect(selfDoc.client_id).toBe(`${cimdApiUrl}/.well-known/oauth-client.json`);
      expect(selfDoc.redirect_uris).toEqual([`${cimdApiUrl}/v1/connections/oauth/callback`]);
      expect(selfDoc.token_endpoint_auth_method).toBe('none');

      const localDocRes = await fetch(`${cimdApiUrl}/.well-known/oauth-client-local.json`);
      expect(localDocRes.status).toBe(200);
      const localDoc = (await localDocRes.json()) as { client_id: string; redirect_uris: string[] };
      expect(localDoc.client_id).toBe(`${cimdApiUrl}/.well-known/oauth-client-local.json`);
      expect(localDoc.redirect_uris).toContain('http://127.0.0.1:4000/v1/connections/oauth/callback');
      expect(localDoc.redirect_uris).toContain('http://localhost:4000/v1/connections/oauth/callback');

      // 2. OAuth-aware Check (/v1/gateways/discover) returns 200 with CIMD readiness instead of raw 401 failure
      const checkRes = await fetch(`${cimdApiUrl}/v1/gateways/discover`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${humanToken}` },
        body: JSON.stringify({
          id: 'canvas-app',
          name: 'Custom App',
          url: `http://127.0.0.1:${cimdUpstreamPort}/mcp`,
        }),
      });
      expect(checkRes.status).toBe(200);
      const checkData = (await checkRes.json()) as {
        requiresAuth: boolean;
        authInfo?: { mode: string; ready: boolean };
      };
      expect(checkData.requiresAuth).toBe(true);
      expect(checkData.authInfo?.mode).toBe('cimd');
      expect(checkData.authInfo?.ready).toBe(true);

      // 3. 1-click OAuth start succeeds via CIMD without manual Client ID
      const startRes = await fetch(`${cimdApiUrl}/v1/connections/oauth/start`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${humanToken}` },
        body: JSON.stringify({
          workspaceId: DEMO_IDS.workspaceId,
          provider: 'remote_mcp',
          displayName: 'Canvas CIMD MCP',
          mcpUrl: `http://127.0.0.1:${cimdUpstreamPort}/mcp`,
          allowInsecureLocal: true,
        }),
      });
      expect(startRes.status).toBe(200);
      const txCookie = (startRes.headers.get('set-cookie') ?? '').split(';')[0] ?? '';
      const startData = (await startRes.json()) as {
        requiresAuth: boolean;
        authorizeUrl: string;
        clientAuthMode: string;
      };
      expect(startData.clientAuthMode).toBe('cimd');
      const authResp = await fetch(startData.authorizeUrl, { redirect: 'manual' });
      expect(authResp.status).toBe(302);
      const callbackLoc = new URL(authResp.headers.get('location')!);

      // 4. Callback exchanges code with RFC 8707 resource + discovers tools over MCP 2025-11-25
      const cbRes = await fetch(
        `${cimdApiUrl}/v1/connections/oauth/callback?code=${encodeURIComponent(callbackLoc.searchParams.get('code')!)}&state=${encodeURIComponent(callbackLoc.searchParams.get('state')!)}`,
        { headers: { Cookie: txCookie } },
      );
      expect(cbRes.status).toBe(200);
      const cbHtml = await cbRes.text();
      expect(cbHtml).toContain('Canvas CIMD MCP connected (1 tools discovered)');
      expect(seenAuthClientId).toBe(`${cimdApiUrl}/.well-known/oauth-client.json`);
      expect(seenTokenClientId).toBe(`${cimdApiUrl}/.well-known/oauth-client.json`);
      expect(seenAuthResource).toBe(`http://127.0.0.1:${cimdUpstreamPort}/mcp`);
      expect(seenTokenResource).toBe(`http://127.0.0.1:${cimdUpstreamPort}/mcp`);
      expect(sawInitializedNotification).toBe(true);
      expect(seenProtocolVersionHeader).toBe('2025-11-25');
    } finally {
      await cimdApi.close();
      cimdUpstream.closeAllConnections();
      await new Promise<void>((r) => cimdUpstream.close(() => r()));
    }
  });

  it('scopes manual remote_mcp OAuth credentials per origin and pins client_secret to discovered token_endpoint host', async () => {
    const loginRes = await fetch(`${apiBaseUrl}/v1/auth/dev-session`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email: 'founder@glassgate.local' }),
    });
    const { token: humanToken } = (await loginRes.json()) as { token: string };

    // Split hosts: MCP server on 127.0.0.1, Authorization Server on localhost
    let mcpPort = 0;
    let asPort = 0;
    let seenSecretOnTokenHost = false;
    const splitCodes = new Map<string, string>();

    const asServer = http.createServer(async (req, res) => {
      const reqUrl = new URL(req.url ?? '/', `http://localhost:${asPort}`);
      const chunks: Buffer[] = [];
      for await (const ch of req) chunks.push(ch as Buffer);
      const rawBody = Buffer.concat(chunks).toString('utf8');

      if (reqUrl.pathname === '/.well-known/oauth-authorization-server') {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(
          JSON.stringify({
            issuer: `http://localhost:${asPort}`,
            authorization_endpoint: `http://localhost:${asPort}/oauth/authorize`,
            token_endpoint: `http://localhost:${asPort}/oauth/token`,
            token_endpoint_auth_methods_supported: ['client_secret_post'],
          }),
        );
        return;
      }
      if (reqUrl.pathname === '/oauth/authorize') {
        const redirectUri = reqUrl.searchParams.get('redirect_uri')!;
        const state = reqUrl.searchParams.get('state')!;
        const codeChallenge = reqUrl.searchParams.get('code_challenge')!;
        const code = `split_code_${crypto.randomBytes(6).toString('hex')}`;
        splitCodes.set(code, codeChallenge);
        const cb = new URL(redirectUri);
        cb.searchParams.set('code', code);
        cb.searchParams.set('state', state);
        res.writeHead(302, { Location: cb.toString() });
        res.end();
        return;
      }
      if (reqUrl.pathname === '/oauth/token' && req.method === 'POST') {
        const form = new URLSearchParams(rawBody);
        const code = form.get('code') ?? '';
        const secret = form.get('client_secret');
        const expected = splitCodes.get(code);
        splitCodes.delete(code);
        const verifier = form.get('code_verifier') ?? '';
        const challenge = crypto.createHash('sha256').update(verifier).digest('base64url');
        if (!expected || expected !== challenge || secret !== 'split_secret_xyz') {
          res.writeHead(401, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ error: 'invalid_client' }));
          return;
        }
        seenSecretOnTokenHost = true;
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ access_token: 'split_tok_ok', token_type: 'Bearer', expires_in: 3600 }));
        return;
      }
      res.writeHead(404).end();
    });

    const mcpServer = http.createServer(async (req, res) => {
      const reqUrl = new URL(req.url ?? '/', `http://127.0.0.1:${mcpPort}`);
      const chunks: Buffer[] = [];
      for await (const ch of req) chunks.push(ch as Buffer);
      const rawBody = Buffer.concat(chunks).toString('utf8');

      if (reqUrl.pathname === '/.well-known/oauth-protected-resource/mcp') {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(
          JSON.stringify({
            resource: `http://127.0.0.1:${mcpPort}/mcp`,
            authorization_servers: [`http://localhost:${asPort}`],
          }),
        );
        return;
      }
      if (reqUrl.pathname === '/mcp' && req.method === 'POST') {
        if (req.headers.authorization !== 'Bearer split_tok_ok') {
          res.writeHead(401, {
            'Content-Type': 'application/json',
            'WWW-Authenticate': `Bearer resource_metadata="http://127.0.0.1:${mcpPort}/.well-known/oauth-protected-resource/mcp"`,
          });
          res.end(JSON.stringify({ error: 'unauthorized' }));
          return;
        }
        const rpc = JSON.parse(rawBody) as { id?: unknown; method: string };
        if (rpc.method === 'initialize') {
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ jsonrpc: '2.0', id: rpc.id, result: { protocolVersion: '2025-11-25', capabilities: { tools: {} } } }));
          return;
        }
        if (rpc.method === 'notifications/initialized') {
          res.writeHead(202).end();
          return;
        }
        if (rpc.method === 'tools/list') {
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ jsonrpc: '2.0', id: rpc.id, result: { tools: [] } }));
          return;
        }
      }
      res.writeHead(404).end();
    });

    await new Promise<void>((resolve) => {
      asServer.listen(0, '127.0.0.1', () => {
        asPort = (asServer.address() as { port: number }).port;
        resolve();
      });
    });
    await new Promise<void>((resolve) => {
      mcpServer.listen(0, '127.0.0.1', () => {
        mcpPort = (mcpServer.address() as { port: number }).port;
        resolve();
      });
    });

    const splitClientId = `split_client_id_${mcpPort}`;
    try {
      const startRes = await fetch(`${apiBaseUrl}/v1/connections/oauth/start`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${humanToken}` },
        body: JSON.stringify({
          workspaceId: DEMO_IDS.workspaceId,
          provider: 'remote_mcp',
          displayName: 'Split Host MCP',
          mcpUrl: `http://127.0.0.1:${mcpPort}/mcp`,
          clientId: splitClientId,
          clientSecret: 'split_secret_xyz',
          allowInsecureLocal: true,
        }),
      });
      expect(startRes.status).toBe(200);
      const txCookie = (startRes.headers.get('set-cookie') ?? '').split(';')[0] ?? '';
      const { authorizeUrl } = (await startRes.json()) as { authorizeUrl: string };
      const authResp = await fetch(authorizeUrl, { redirect: 'manual' });
      expect(authResp.status).toBe(302);
      const cbLoc = new URL(authResp.headers.get('location')!);

      // Callback exchanges code against http://localhost:<asPort>/oauth/token using sealed client_secret
      // Previously this failed with CREDENTIAL_ENDPOINT_MISMATCH because allowedHosts was pinned to 127.0.0.1
      const cbRes = await fetch(
        `${apiBaseUrl}/v1/connections/oauth/callback?code=${encodeURIComponent(cbLoc.searchParams.get('code')!)}&state=${encodeURIComponent(cbLoc.searchParams.get('state')!)}`,
        { headers: { Cookie: txCookie } },
      );
      expect(cbRes.status).toBe(200);
      expect(seenSecretOnTokenHost).toBe(true);

      // Verify saved workspace_oauth_apps row is scoped by origin, not bare 'remote_mcp'
      const savedRows = await pool.query<{ provider_key: string }>(
        `SELECT provider_key FROM workspace_oauth_apps WHERE workspace_id = $1 AND client_id = $2`,
        [DEMO_IDS.workspaceId, splitClientId],
      );
      expect(savedRows.rows[0]?.provider_key).toBe(`remote_mcp:http://127.0.0.1:${mcpPort}`);
    } finally {
      await pool.query(
        `DELETE FROM workspace_oauth_apps WHERE workspace_id = $1 AND provider_key LIKE 'remote_mcp:%'`,
        [DEMO_IDS.workspaceId],
      );
      asServer.closeAllConnections();
      mcpServer.closeAllConnections();
      await new Promise<void>((r) => asServer.close(() => r()));
      await new Promise<void>((r) => mcpServer.close(() => r()));
    }
  });

  it('rejects OAuth Connect CSRF when /v1/connections/oauth/callback lacks the initiating browser tx cookie', async () => {
    const loginRes = await fetch(`${apiBaseUrl}/v1/auth/dev-session`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email: 'founder@glassgate.local' }),
    });
    const { token: humanToken } = (await loginRes.json()) as { token: string };

    const beforeRes = await fetch(`${apiBaseUrl}/v1/connections?workspaceId=${DEMO_IDS.workspaceId}`, {
      headers: { Authorization: `Bearer ${humanToken}` },
    });
    const beforeCount = ((await beforeRes.json()) as { connections: unknown[] }).connections.length;

    const startRes = await fetch(`${apiBaseUrl}/v1/connections/oauth/start`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${humanToken}` },
      body: JSON.stringify({
        workspaceId: DEMO_IDS.workspaceId,
        provider: 'remote_mcp',
        displayName: 'CSRF Victim Connection',
        mcpUrl: upstreamUrl,
        allowInsecureLocal: true,
      }),
    });
    expect(startRes.status).toBe(200);
    const { authorizeUrl } = (await startRes.json()) as { authorizeUrl: string };
    const authResp = await fetch(authorizeUrl, { redirect: 'manual' });
    const cbLoc = new URL(authResp.headers.get('location')!);

    // Victim browser completing attacker's authorizeUrl has NO glassgate_conn_oauth_tx cookie -> MUST fail closed
    const csrfCbRes = await fetch(
      `${apiBaseUrl}/v1/connections/oauth/callback?code=${encodeURIComponent(cbLoc.searchParams.get('code')!)}&state=${encodeURIComponent(cbLoc.searchParams.get('state')!)}`,
    );
    expect(csrfCbRes.status).toBe(400);
    const csrfHtml = await csrfCbRes.text();
    expect(csrfHtml).toContain('did not match this browser');

    const afterRes = await fetch(`${apiBaseUrl}/v1/connections?workspaceId=${DEMO_IDS.workspaceId}`, {
      headers: { Authorization: `Bearer ${humanToken}` },
    });
    const afterCount = ((await afterRes.json()) as { connections: unknown[] }).connections.length;
    expect(afterCount).toBe(beforeCount);
  });
});
