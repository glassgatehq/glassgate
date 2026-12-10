import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import crypto from 'node:crypto';
import http from 'node:http';
import type { Pool } from 'pg';
import { Client } from '../../apps/api/node_modules/@modelcontextprotocol/sdk/dist/esm/client/index.js';
import { StreamableHTTPClientTransport } from '../../apps/api/node_modules/@modelcontextprotocol/sdk/dist/esm/client/streamableHttp.js';
import { createPgPool, runMigrations, seedSyntheticDemo } from '@glassgate/database';
import { generateOpaqueToken, hashToken } from '@glassgate/auth';
import { buildApp } from '../../apps/api/src/app.js';
import { buildExecutorApp } from '../../apps/executor/src/index.js';

const TEST_DB_URL = process.env.DATABASE_URL ?? 'postgresql://postgres:postgres@localhost:5432/glassgate_test';

describe('Dashboard & Gateway Improvements (Profile Sync, Write Memory, Confirm All, Immediate Approval Dispatch, Push)', () => {
  let pool: Pool;
  let apiBaseUrl: string;
  let upstreamUrl: string;
  const upstreamToolCalls: Array<{ name: string; args: Record<string, unknown> }> = [];
  let closeAll: () => Promise<void>;

  beforeAll(async () => {
    pool = createPgPool(TEST_DB_URL);
    await runMigrations(pool);
    await seedSyntheticDemo(pool);

    const upstreamServer = http.createServer((req, res) => {
      const chunks: Buffer[] = [];
      req.on('data', (c) => chunks.push(c as Buffer));
      req.on('end', () => {
        const body = JSON.parse(Buffer.concat(chunks).toString('utf8')) as {
          id?: string | number;
          method: string;
          params?: { name?: string; arguments?: Record<string, unknown> };
        };
        res.setHeader('Content-Type', 'application/json');
        if (body.method === 'initialize') {
          res.end(
            JSON.stringify({
              jsonrpc: '2.0',
              id: body.id,
              result: {
                protocolVersion: '2025-03-26',
                serverInfo: { name: 'todoist-mock', title: 'Todoist', version: '1.0.0' },
                capabilities: { tools: {} },
              },
            }),
          );
          return;
        }
        if (body.method === 'tools/list') {
          res.end(
            JSON.stringify({
              jsonrpc: '2.0',
              id: body.id,
              result: {
                tools: [
                  {
                    name: 'find_tasks',
                    description: 'List Todoist tasks (read)',
                    inputSchema: { type: 'object', properties: {} },
                    annotations: { readOnlyHint: true },
                  },
                  {
                    name: 'add_tasks',
                    description: 'Create a Todoist task (write)',
                    inputSchema: {
                      type: 'object',
                      properties: { content: { type: 'string' } },
                      required: ['content'],
                    },
                    annotations: { destructiveHint: true },
                  },
                ],
              },
            }),
          );
          return;
        }
        if (body.method === 'tools/call') {
          const toolName = body.params?.name ?? '';
          const args = body.params?.arguments ?? {};
          upstreamToolCalls.push({ name: toolName, args });
          res.end(
            JSON.stringify({
              jsonrpc: '2.0',
              id: body.id,
              result: {
                content: [{ type: 'text', text: JSON.stringify({ created: true, toolName, args }) }],
              },
            }),
          );
          return;
        }
        res.statusCode = 404;
        res.end('{}');
      });
    });

    await new Promise<void>((resolve) => upstreamServer.listen(0, '127.0.0.1', resolve));
    const uAddr = upstreamServer.address() as { port: number };
    upstreamUrl = `http://127.0.0.1:${uAddr.port}/mcp`;

    const rootWrappingKey = crypto.randomBytes(32).toString('hex');
    const { app: execApp, pool: execPool } = buildExecutorApp({
      rootWrappingKey,
      databaseUrl: TEST_DB_URL,
    });
    const execBaseUrl = await execApp.listen({ port: 0, host: '127.0.0.1' });

    const { app: apiApp } = await buildApp({
      pool,
      allowDevAuth: true,
      allowLocalMcp: true,
      executorUrl: execBaseUrl,
    });
    apiBaseUrl = await apiApp.listen({ port: 0, host: '127.0.0.1' });

    closeAll = async () => {
      await apiApp.close();
      await execApp.close();
      await execPool.end();
      await new Promise<void>((resolve) => upstreamServer.close(() => resolve()));
    };
  });

  afterAll(async () => {
    await closeAll();
    await pool.end();
  });

  it('syncs new profile assignment to harness bindings, supports memory:write & approve-all, and executes approved MCP writes immediately', async () => {
    const suffix = Date.now();
    const userRes = await pool.query<{ id: string }>(
      `INSERT INTO users (email, display_name) VALUES ($1, 'Dashboard Test User') RETURNING id`,
      [`dash-${suffix}@example.com`],
    );
    const userId = userRes.rows[0]!.id;
    const sessionToken = generateOpaqueToken('gg_hs');
    await pool.query(
      `INSERT INTO human_sessions (user_id, token_hash, step_up_verified_at, expires_at)
       VALUES ($1, $2, now(), now() + interval '1 day')`,
      [userId, hashToken(sessionToken)],
    );
    const authHeaders = {
      'Content-Type': 'application/json',
      Authorization: `Bearer ${sessionToken}`,
    };

    // Create a fresh workspace
    const wsRes = await fetch(`${apiBaseUrl}/v1/workspaces`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({ name: 'Todoist Space', slug: `todoist-${suffix}`, profile: 'personal' }),
    });
    expect(wsRes.status).toBe(201);
    const ws = (await wsRes.json()) as { id: string };

    // Connect upstream Todoist-like MCP server and sync tools
    const connRes = await fetch(`${apiBaseUrl}/v1/connections`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({
        workspaceId: ws.id,
        provider: 'todoist',
        displayName: 'Todoist',
        credentialKind: 'encrypted_secret',
        secretValue: 'todoist-token',
        baseUrl: upstreamUrl,
        allowedScopes: ['read', 'write_with_approval'],
        allowedResources: [],
      }),
    });
    expect(connRes.status).toBe(201);
    const { connectionId } = (await connRes.json()) as { connectionId: string };

    const syncRes = await fetch(`${apiBaseUrl}/v1/connections/${connectionId}/sync-tools`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({ workspaceId: ws.id }),
    });
    expect(syncRes.status).toBe(200);

    // Register a Harness (ChatGPT) initially on read-only
    const hRes = await fetch(`${apiBaseUrl}/v1/harnesses`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({
        name: 'ChatGPT',
        clientType: 'chatgpt',
        routingMode: 'pinned',
        activeWorkspaceId: ws.id,
        bindings: [{ workspaceId: ws.id, preset: 'read-only', allowedScopes: ['mcp:tools', 'memory:read', 'skills:read'] }],
      }),
    });
    expect(hRes.status).toBe(201);
    const harness = (await hRes.json()) as { id: string; accessToken: string };

    // Fetch workspace agent ID for ChatGPT
    const agListRes = await fetch(`${apiBaseUrl}/v1/agents?workspaceId=${ws.id}`, { headers: authHeaders });
    const { agents } = (await agListRes.json()) as { agents: Array<{ id: string }> };
    const chatGptAgentId = agents[0]!.id;

    // 1. Create a NEW profile with `memory:write` and `agentIds: [chatGptAgentId]` -> MUST sync harness_workspace_bindings!
    const profRes = await fetch(`${apiBaseUrl}/v1/profiles`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({
        workspaceId: ws.id,
        name: 'Writer + Ask Apps',
        description: 'Can write memory directly and ask before app writes',
        basePreset: 'custom',
        allowedScopes: ['mcp:tools', 'memory:read', 'memory:propose', 'memory:write', 'skills:read'],
        agentIds: [chatGptAgentId],
      }),
    });
    expect(profRes.status).toBe(201);
    const { profile } = (await profRes.json()) as { profile: { id: string; name: string } };

    const harnessesRes = await fetch(`${apiBaseUrl}/v1/harnesses`, { headers: authHeaders });
    const { harnesses } = (await harnessesRes.json()) as {
      harnesses: Array<{
        id: string;
        effective_binding: { profile_id: string | null; profile_name: string | null; allowed_scopes: string[] } | null;
      }>;
    };
    const updatedHarness = harnesses.find((h) => h.id === harness.id);
    expect(updatedHarness?.effective_binding?.profile_id).toBe(profile.id);
    expect(updatedHarness?.effective_binding?.profile_name).toBe('Writer + Ask Apps');
    expect(updatedHarness?.effective_binding?.allowed_scopes).toContain('memory:write');

    // 2. Connect via MCP as ChatGPT
    const client = new Client({ name: 'chatgpt-test', version: '1.0.0' });
    const transport = new StreamableHTTPClientTransport(new URL(`${apiBaseUrl}/mcp?toolMode=direct`), {
      requestInit: { headers: { Authorization: `Bearer ${harness.accessToken}` } },
    });
    await client.connect(transport);

    // Direct memory write via memory_propose lands immediately as confirmed!
    const memWriteRes = await client.callTool({
      name: 'memory_propose',
      arguments: { title: 'Preferred editor', content: 'User uses Neovim and Ghostty' },
    });
    const memWriteJson = JSON.parse((memWriteRes.content as Array<{ text: string }>)[0]!.text) as {
      trustStatus: string;
    };
    expect(memWriteJson.trustStatus).toBe('confirmed');

    // Bulk memory_extract ALWAYS queues for review even under memory:write (never auto-confirmed),
    // returns descriptive output, filters headings, and reports pagination coverage.
    const extractRes = await client.callTool({
      name: 'memory_extract',
      arguments: {
        text: [
          'Preferences:',
          '- Alex prefers concise answers and TypeScript over Python.',
          '- He drinks espresso and reads science fiction.',
          'Projects',
          '- Project Atlas is a developer documentation portal.',
        ].join('\n'),
        maxFacts: 2,
      },
    });
    const extractJson = JSON.parse((extractRes.content as Array<{ text: string }>)[0]!.text) as {
      extractedCount: number;
      memories: Array<{ trustStatus: string; title: string }>;
      hasMore: boolean;
      nextOffset: number | null;
      omittedCount: number;
      totalCandidates: number;
    };
    // Every extracted item is 'proposed', NOT 'confirmed', despite the memory:write grant.
    expect(extractJson.memories.every((m) => m.trustStatus === 'proposed')).toBe(true);
    // The "Preferences:"/"Projects" bucket headings must not surface as facts.
    expect(extractJson.memories.some((m) => /^(preferences|projects)$/i.test(m.title.trim()))).toBe(
      false,
    );
    // maxFacts=2 over 3 candidates reports omitted content + a follow-up offset (no silent drop).
    expect(extractJson.extractedCount).toBe(2);
    expect(extractJson.totalCandidates).toBe(3);
    expect(extractJson.hasMore).toBe(true);
    expect(extractJson.nextOffset).toBe(2);
    expect(extractJson.omittedCount).toBe(1);

    // The remaining batch imports the rest and reports completion.
    const extractRest = await client.callTool({
      name: 'memory_extract',
      arguments: {
        text: [
          'Preferences:',
          '- Alex prefers concise answers and TypeScript over Python.',
          '- He drinks espresso and reads science fiction.',
          'Projects',
          '- Project Atlas is a developer documentation portal.',
        ].join('\n'),
        maxFacts: 2,
        offset: extractJson.nextOffset!,
      },
    });
    const extractRestJson = JSON.parse((extractRest.content as Array<{ text: string }>)[0]!.text) as {
      extractedCount: number;
      hasMore: boolean;
    };
    expect(extractRestJson.extractedCount).toBe(1);
    expect(extractRestJson.hasMore).toBe(false);

    // Clean up the extracted proposals so the confirm-all count below stays deterministic.
    await pool.query(
      `DELETE FROM memories WHERE workspace_id = $1 AND source_origin = 'agent' AND trust_status = 'proposed'`,
      [ws.id],
    );

    // Also test memory confirm-all endpoint for proposed memories
    await pool.query(
      `INSERT INTO memories (workspace_id, scope, category, classification, trust_status, source_origin, title, content)
       VALUES ($1, 'default', 'fact', 'general', 'proposed', 'agent', 'Fact A', 'Alpha'),
              ($1, 'default', 'fact', 'general', 'proposed', 'agent', 'Fact B', 'Beta')`,
      [ws.id],
    );
    const confirmAllRes = await fetch(`${apiBaseUrl}/v1/memory/confirm-all`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({ workspaceId: ws.id, decision: 'confirmed' }),
    });
    expect(confirmAllRes.status).toBe(200);
    const confirmAllJson = (await confirmAllRes.json()) as { updatedCount: number };
    expect(confirmAllJson.updatedCount).toBe(2);

    // 3. ChatGPT calls todoist__add_tasks -> asks for approval
    const addCall = await client.callTool({
      name: 'todoist__add_tasks',
      arguments: { content: 'Buy milk' },
    });
    const addGate = JSON.parse((addCall.content as Array<{ text: string }>)[0]!.text) as {
      status: string;
      requestId: string;
      approvalId: string;
    };
    expect(addGate.status).toBe('approval_required');
    expect(upstreamToolCalls.some((c) => c.name === 'add_tasks')).toBe(false);

    // Human approves in Cockpit -> Todoist task MUST be created IMMEDIATELY without waiting for approval_status!
    const appRes = await fetch(`${apiBaseUrl}/v1/approvals/${addGate.approvalId}/approve`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({ workspaceId: ws.id, ownerSessionConfirm: true }),
    });
    expect(appRes.status).toBe(200);
    const appJson = (await appRes.json()) as { status: string; execution?: { dispatched: boolean; status: string } };
    expect(appJson.status).toBe('approved');
    expect(appJson.execution?.dispatched).toBe(true);
    expect(appJson.execution?.status).toBe('succeeded');
    expect(upstreamToolCalls.some((c) => c.name === 'add_tasks' && c.args.content === 'Buy milk')).toBe(true);

    // If ChatGPT later checks approval_status, it still gets succeeded cleanly
    const statusCall = await client.callTool({
      name: 'approval_status',
      arguments: { requestId: addGate.requestId },
    });
    const statusJson = JSON.parse((statusCall.content as Array<{ text: string }>)[0]!.text) as { status: string };
    expect(statusJson.status).toBe('succeeded');

    // 4. Test request_access also updates harness_workspace_bindings immediately on approval
    await fetch(`${apiBaseUrl}/v1/harnesses/${harness.id}/bindings/${ws.id}`, {
      method: 'PUT',
      headers: authHeaders,
      body: JSON.stringify({
        profileId: null,
        preset: 'custom',
        allowedScopes: ['mcp:tools', 'memory:read', 'skills:read', 'app:todoist:off'],
      }),
    });

    const reqAccessCall = await client.callTool({
      name: 'request_access',
      arguments: { provider: 'todoist', accessLevel: 'ask_writes', reason: 'Need to add task' },
    });
    const reqAccessGate = JSON.parse((reqAccessCall.content as Array<{ text: string }>)[0]!.text) as {
      status: string;
      approvalId: string;
    };
    expect(reqAccessGate.status).toBe('approval_required');

    const approveAccessRes = await fetch(`${apiBaseUrl}/v1/approvals/${reqAccessGate.approvalId}/approve`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({ workspaceId: ws.id, ownerSessionConfirm: true }),
    });
    expect(approveAccessRes.status).toBe(200);

    const harnessesAfterUnlock = await fetch(`${apiBaseUrl}/v1/harnesses`, { headers: authHeaders });
    const { harnesses: hListAfter } = (await harnessesAfterUnlock.json()) as {
      harnesses: Array<{ id: string; effective_binding: { allowed_scopes: string[] } | null }>;
    };
    const unlockedHarness = hListAfter.find((h) => h.id === harness.id);
    expect(unlockedHarness?.effective_binding?.allowed_scopes).not.toContain('app:todoist:off');

    await client.close();
  });
});
