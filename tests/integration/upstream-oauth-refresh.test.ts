import http from 'node:http';
import crypto from 'node:crypto';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import type { Pool } from 'pg';
import { Client } from '../../apps/api/node_modules/@modelcontextprotocol/sdk/dist/esm/client/index.js';
import { StreamableHTTPClientTransport } from '../../apps/api/node_modules/@modelcontextprotocol/sdk/dist/esm/client/streamableHttp.js';
import { createPgPool, runMigrations, seedSyntheticDemo, withWorkspaceTransaction } from '@glassgate/database';
import { encryptEnvelopeSecret } from '@glassgate/credentials';
import { buildExecutorApp } from '../../apps/executor/src/index.js';
import { buildApp } from '../../apps/api/src/app.js';

const TEST_DB_URL = process.env.DATABASE_URL ?? 'postgresql://postgres:postgres@localhost:5432/glassgate_test';
const ROOT_KEY = crypto.randomBytes(32).toString('hex');
const DEFAULT_WS_ID = '20000000-0000-4000-8000-000000000001';

describe('Upstream OAuth Token Refresh, Single-Flight Rotation & Reauth-Required Handling', () => {
  let pool: Pool;
  let apiBaseUrl: string;
  let upstreamBaseUrl: string;
  let ownerCookie: string;
  let closeAll: () => Promise<void>;

  let validToken = 'access_v1';
  let expectedRefreshToken = 'refresh_v1';
  let rejectRefresh = false;
  let refreshCallsCount = 0;

  beforeAll(async () => {
    pool = createPgPool(TEST_DB_URL);
    await runMigrations(pool);
    await seedSyntheticDemo(pool);
    await withWorkspaceTransaction(pool, DEFAULT_WS_ID, async (client) => {
      await client.query("DELETE FROM connections WHERE workspace_id = $1 AND display_name = 'Todoist Test'", [DEFAULT_WS_ID]);
    });

    const upstreamServer = http.createServer(async (req, res) => {
      const chunks: Buffer[] = [];
      for await (const c of req) chunks.push(c as Buffer);
      const rawBody = Buffer.concat(chunks).toString('utf8');

      if (req.url === '/oauth/token' && req.method === 'POST') {
        refreshCallsCount += 1;
        const form = new URLSearchParams(rawBody);
        const rt = form.get('refresh_token');
        res.setHeader('Content-Type', 'application/json');
        if (rejectRefresh || rt !== expectedRefreshToken) {
          res.statusCode = 400;
          res.end(JSON.stringify({ error: 'invalid_grant' }));
          return;
        }
        // Simulate rotating single-use refresh token
        expectedRefreshToken = 'refresh_v2';
        validToken = 'access_v2';
        res.end(
          JSON.stringify({
            access_token: 'access_v2',
            refresh_token: 'refresh_v2',
            expires_in: 3600,
          }),
        );
        return;
      }

      if (req.url === '/mcp' && req.method === 'POST') {
        const auth = String(req.headers.authorization ?? '');
        if (auth !== `Bearer ${validToken}`) {
          res.statusCode = 401;
          res.setHeader('Content-Type', 'application/json');
          res.end(JSON.stringify({ error: 'invalid_token' }));
          return;
        }
        const rpc = JSON.parse(rawBody) as { id: unknown; method: string; params?: Record<string, unknown> };
        res.setHeader('Content-Type', 'application/json');
        if (rpc.method === 'initialize') {
          res.end(
            JSON.stringify({
              jsonrpc: '2.0',
              id: rpc.id,
              result: {
                protocolVersion: '2025-03-26',
                serverInfo: { name: 'todoist-mock' },
                capabilities: { tools: {} },
              },
            }),
          );
          return;
        }
        if (rpc.method === 'tools/list') {
          res.end(
            JSON.stringify({
              jsonrpc: '2.0',
              id: rpc.id,
              result: {
                tools: [
                  {
                    name: 'get_tasks',
                    description: 'List Todoist tasks',
                    inputSchema: { type: 'object', properties: { filter: { type: 'string' } } },
                    annotations: { readOnlyHint: true },
                  },
                ],
              },
            }),
          );
          return;
        }
        if (rpc.method === 'tools/call') {
          res.end(
            JSON.stringify({
              jsonrpc: '2.0',
              id: rpc.id,
              result: {
                content: [{ type: 'text', text: JSON.stringify({ tasks: ['Buy milk'], filter: rpc.params?.arguments }) }],
                isError: false,
              },
            }),
          );
          return;
        }
      }

      res.statusCode = 404;
      res.end('{}');
    });

    await new Promise<void>((resolve) => upstreamServer.listen(0, '127.0.0.1', resolve));
    const uAddr = upstreamServer.address() as { port: number };
    upstreamBaseUrl = `http://127.0.0.1:${uAddr.port}`;

    const { app: execApp, pool: execPool } = buildExecutorApp({
      rootWrappingKey: ROOT_KEY,
      databaseUrl: TEST_DB_URL,
    });
    const executorBaseUrl = await execApp.listen({ port: 0, host: '127.0.0.1' });

    const { app } = await buildApp({
      pool,
      allowDevAuth: true,
      allowLocalMcp: true,
      executorUrl: executorBaseUrl,
    });
    apiBaseUrl = await app.listen({ port: 0, host: '127.0.0.1' });

    const loginRes = await fetch(`${apiBaseUrl}/v1/auth/dev-session`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ email: 'founder@glassgate.local' }),
    });
    expect(loginRes.status).toBe(200);
    ownerCookie = (loginRes.headers.get('set-cookie') ?? '').split(';')[0] ?? '';

    closeAll = async () => {
      await app.close();
      await execApp.close();
      await execPool.end();
      await new Promise<void>((resolve) => upstreamServer.close(() => resolve()));
    };
  });

  afterAll(async () => {
    await withWorkspaceTransaction(pool, DEFAULT_WS_ID, async (client) => {
      await client.query("DELETE FROM connections WHERE workspace_id = $1 AND display_name = 'Todoist Test'", [DEFAULT_WS_ID]);
    }).catch(() => {});
    await closeAll();
    await pool.end();
  });

  it('refreshes rotating OAuth token once across concurrent calls, and marks connection reauth_required on permanent 401', async () => {
    const connectionId = crypto.randomUUID();
    const credentialRefId = crypto.randomUUID();
    const toolId = crypto.randomUUID();

    // Seed connection + expired access_v1 + valid refresh_v1
    await withWorkspaceTransaction(pool, DEFAULT_WS_ID, async (client) => {
      await client.query(
        `INSERT INTO connections (id, workspace_id, provider, display_name, status, base_url, allowed_scopes, allowed_resources)
         VALUES ($1,$2,'todoist','Todoist Test','active',$3,'["mcp:read"]'::jsonb,'[]'::jsonb)`,
        [connectionId, DEFAULT_WS_ID, `${upstreamBaseUrl}/mcp`],
      );
      await client.query(
        `INSERT INTO credential_refs (id, workspace_id, connection_id, kind, alias, allowed_hosts)
         VALUES ($1,$2,$3,'oauth_token','todoist_test','["127.0.0.1","localhost"]'::jsonb)`,
        [credentialRefId, DEFAULT_WS_ID, connectionId],
      );
      await client.query(
        `INSERT INTO tools (id, workspace_id, connection_id, name, description, access_mode, schema_hash, schema_json, approved_by_owner)
         VALUES ($1,$2,$3,$4,'List Todoist tasks','read','sha256_test','{"type":"object","properties":{"filter":{"type":"string"}}}'::jsonb,true)`,
        [toolId, DEFAULT_WS_ID, connectionId, `${connectionId.slice(0, 8)}:get_tasks`],
      );
    });

    const sealedPayload = JSON.stringify({
      access_token: 'access_v1',
      refresh_token: 'refresh_v1',
      token_endpoint: `${upstreamBaseUrl}/oauth/token`,
      client_id: 'todoist_client_1',
      expires_at: Date.now() + 3600_000, // looks valid locally, but upstream already invalidated access_v1!
    });
    const env = encryptEnvelopeSecret({
      keyring: (await import('@glassgate/credentials')).parseRootKeyring({ singleKey: ROOT_KEY }),
      workspaceId: DEFAULT_WS_ID,
      credentialRefId,
      plaintext: sealedPayload,
      allowedHosts: ['127.0.0.1', 'localhost'],
    });
    await withWorkspaceTransaction(
      pool,
      DEFAULT_WS_ID,
      async (client) => {
        await client.query(
          `INSERT INTO encrypted_credentials (
             workspace_id, credential_ref_id, key_version, wrapped_dek, dek_nonce, ciphertext, data_nonce, auth_tag, allowed_hosts
           ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9::jsonb)`,
          [
            DEFAULT_WS_ID,
            credentialRefId,
            env.keyVersion,
            env.wrappedDek,
            env.dekNonce,
            env.ciphertext,
            env.dataNonce,
            env.authTag,
            JSON.stringify(['127.0.0.1', 'localhost']),
          ],
        );
      },
      { role: 'glassgate_executor' },
    );

    const agRes = await fetch(`${apiBaseUrl}/v1/agents`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', cookie: ownerCookie },
      body: JSON.stringify({
        workspaceId: DEFAULT_WS_ID,
        name: `Todoist Test Agent ${Date.now()}`,
        clientType: 'chatgpt',
        preset: 'balanced',
      }),
    });
    expect(agRes.status).toBe(201);
    const { accessToken } = (await agRes.json()) as { accessToken: string };

    const client = new Client({ name: 'chatgpt-test', version: '1.0.0' }, { capabilities: {} });
    const transport = new StreamableHTTPClientTransport(new URL(`${apiBaseUrl}/mcp?toolMode=router`), {
      requestInit: { headers: { Authorization: `Bearer ${accessToken}` } },
    });
    await client.connect(transport);

    // 1. Upstream rejects access_v1 with 401; batch of 2 concurrent calls should trigger ONLY ONE refresh
    validToken = 'access_v2_not_yet';
    // Reset validToken only after refresh runs: above /oauth/token sets validToken = 'access_v2'
    const batchRes = await client.callTool({
      name: 'execute_capability',
      arguments: {
        calls: [
          { capability: 'todoist__get_tasks', args: { filter: 'today' } },
          { capability: 'todoist__get_tasks', args: { filter: 'inbox' } },
        ],
      },
    });
    expect(batchRes.isError).toBe(false);
    expect(refreshCallsCount).toBe(1);
    const batchParsed = JSON.parse((batchRes.content[0] as { text: string }).text) as {
      batch: boolean;
      results: Array<{ isError: boolean; output: string }>;
    };
    expect(batchParsed.results).toHaveLength(2);
    expect(batchParsed.results.every((r) => !r.isError && r.output.includes('Buy milk'))).toBe(true);

    // 2. Now expire access_v2 on upstream AND reject refresh_v2 -> must mark connection reauth_required & return UPSTREAM_REAUTH_REQUIRED
    validToken = 'revoked_on_upstream';
    rejectRefresh = true;
    const failedRes = await client.callTool({
      name: 'execute_capability',
      arguments: {
        capability: 'todoist__get_tasks',
        args: { filter: 'today' },
      },
    });
    expect(failedRes.isError).toBe(true);
    const failedPayload = JSON.parse((failedRes.content[0] as { text: string }).text) as {
      error: string;
      message: string;
    };
    expect(failedPayload.error).toBe('UPSTREAM_REAUTH_REQUIRED');
    expect(failedPayload.message).toContain('Reconnect');

    const connListRes = await fetch(`${apiBaseUrl}/v1/connections?workspaceId=${DEFAULT_WS_ID}`, {
      headers: { cookie: ownerCookie },
    });
    expect(connListRes.status).toBe(200);
    const { connections } = (await connListRes.json()) as {
      connections: Array<{ id: string; upstream_revocation_status: string }>;
    };
    const updatedConn = connections.find((c) => c.id === connectionId);
    expect(updatedConn?.upstream_revocation_status).toBe('reauth_required');

    await client.close();
  });
});
