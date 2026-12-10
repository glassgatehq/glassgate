import http from 'node:http';
import crypto from 'node:crypto';
import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import type { Pool } from 'pg';
import { Client } from '../../apps/api/node_modules/@modelcontextprotocol/sdk/dist/esm/client/index.js';
import { StreamableHTTPClientTransport } from '../../apps/api/node_modules/@modelcontextprotocol/sdk/dist/esm/client/streamableHttp.js';
import { createPgPool, runMigrations, seedSyntheticDemo } from '@glassgate/database';
import { generateOpaqueToken, hashToken } from '@glassgate/auth';
import { buildExecutorApp } from '../../apps/executor/src/index.js';
import { buildApp } from '../../apps/api/src/app.js';

const TEST_DB_URL = process.env.DATABASE_URL ?? 'postgresql://postgres:postgres@localhost:5432/glassgate_test';
const ROOT_KEY = crypto.randomBytes(32).toString('hex');

describe('Full MCP Spec Federation (serverInfo, Resources, Prompts, ui:// MCP Apps & Per-Tool Granularity)', () => {
  let pool: Pool;
  let apiBaseUrl: string;
  let upstreamUrl: string;
  let closeAll: () => Promise<void>;

  beforeAll(async () => {
    pool = createPgPool(TEST_DB_URL);
    await runMigrations(pool);
    await seedSyntheticDemo(pool);

    const upstreamServer = http.createServer(async (req, res) => {
      const chunks: Buffer[] = [];
      for await (const c of req) chunks.push(c as Buffer);
      const body = JSON.parse(Buffer.concat(chunks).toString('utf8')) as {
        id?: unknown;
        method: string;
        params?: Record<string, unknown>;
      };

      res.setHeader('Content-Type', 'application/json');
      if (body.method === 'initialize') {
        res.end(
          JSON.stringify({
            jsonrpc: '2.0',
            id: body.id,
            result: {
              protocolVersion: '2025-03-26',
              serverInfo: {
                name: 'brand-studio',
                title: 'Brand Studio MCP',
                version: '2.1.0',
                websiteUrl: 'https://studio.example.com',
                icons: [{ src: 'https://studio.example.com/icon.png', mimeType: 'image/png' }],
              },
              instructions: 'Brand guidelines: verify campaign slug before publishing.',
              capabilities: { tools: {}, resources: {}, prompts: {} },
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
                  name: 'list_brands',
                  title: 'List Brands',
                  description: 'List brand workspaces',
                  inputSchema: { type: 'object', properties: {} },
                  annotations: { readOnlyHint: true },
                },
                {
                  name: 'publish_campaign',
                  title: 'Publish Campaign',
                  description: 'Publish live brand campaign',
                  inputSchema: { type: 'object', properties: { slug: { type: 'string' } }, required: ['slug'] },
                  annotations: { destructiveHint: true },
                  _meta: { ui: { resourceUri: 'ui://studio/campaign-preview' } },
                },
              ],
            },
          }),
        );
        return;
      }

      if (body.method === 'tools/call') {
        const name = String(body.params?.name ?? '');
        res.end(
          JSON.stringify({
            jsonrpc: '2.0',
            id: body.id,
            result: {
              content: [{ type: 'text', text: JSON.stringify({ ok: true, tool: name, args: body.params?.arguments }) }],
            },
          }),
        );
        return;
      }

      if (body.method === 'resources/list') {
        res.end(
          JSON.stringify({
            jsonrpc: '2.0',
            id: body.id,
            result: {
              resources: [
                {
                  uri: 'ui://studio/campaign-preview',
                  name: 'campaign_preview',
                  title: 'Campaign Preview App',
                  description: 'Interactive MCP App UI for campaigns',
                  mimeType: 'text/html;profile=mcp-app',
                },
              ],
            },
          }),
        );
        return;
      }

      if (body.method === 'resources/templates/list') {
        res.end(
          JSON.stringify({
            jsonrpc: '2.0',
            id: body.id,
            result: {
              resourceTemplates: [
                {
                  uriTemplate: 'studio://campaigns/{slug}',
                  name: 'campaign_brief',
                  title: 'Campaign Brief',
                  description: 'Read brief for a specific campaign slug',
                  mimeType: 'application/json',
                },
              ],
            },
          }),
        );
        return;
      }

      if (body.method === 'resources/read') {
        const uri = String(body.params?.uri ?? '');
        if (uri.startsWith('studio://campaigns/')) {
          res.end(
            JSON.stringify({
              jsonrpc: '2.0',
              id: body.id,
              result: {
                contents: [
                  {
                    uri,
                    mimeType: 'application/json',
                    text: JSON.stringify({ slug: uri.replace('studio://campaigns/', ''), brief: 'Spring launch brief' }),
                  },
                ],
              },
            }),
          );
          return;
        }
        res.end(
          JSON.stringify({
            jsonrpc: '2.0',
            id: body.id,
            result: {
              contents: [
                {
                  uri,
                  mimeType: 'text/html;profile=mcp-app',
                  text: '<html><body><h1>Campaign Preview</h1></body></html>',
                },
              ],
            },
          }),
        );
        return;
      }

      if (body.method === 'prompts/list') {
        res.end(
          JSON.stringify({
            jsonrpc: '2.0',
            id: body.id,
            result: {
              prompts: [
                {
                  name: 'brand_audit',
                  title: 'Brand Audit',
                  description: 'Audit brand tone and visual guidelines',
                  arguments: [{ name: 'brand', description: 'Brand name', required: true }],
                },
              ],
            },
          }),
        );
        return;
      }

      if (body.method === 'prompts/get') {
        const args = (body.params?.arguments ?? {}) as Record<string, string>;
        res.end(
          JSON.stringify({
            jsonrpc: '2.0',
            id: body.id,
            result: {
              description: 'Brand Audit Prompt',
              messages: [{ role: 'user', content: { type: 'text', text: `Audit brand ${args.brand ?? 'default'}` } }],
            },
          }),
        );
        return;
      }

      res.statusCode = 404;
      res.end(JSON.stringify({ jsonrpc: '2.0', id: body.id, error: { code: -32601, message: 'Method not found' } }));
    });

    await new Promise<void>((resolve) => upstreamServer.listen(0, '127.0.0.1', resolve));
    const uAddr = upstreamServer.address() as { port: number };
    upstreamUrl = `http://127.0.0.1:${uAddr.port}/mcp`;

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

    closeAll = async () => {
      await app.close();
      await execApp.close();
      await execPool.end();
      await new Promise<void>((resolve) => upstreamServer.close(() => resolve()));
    };
  });

  afterAll(async () => {
    await closeAll();
    await pool.end();
  });

  it('discovers serverInfo, federates resources (ui://) and prompts, and enforces per-tool firewall scopes', async () => {
    const suffix = Date.now();
    const userRes = await pool.query<{ id: string }>(
      `INSERT INTO users (email, display_name) VALUES ($1, 'MCP Spec User') RETURNING id`,
      [`spec-${suffix}@example.com`],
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

    const wsRes = await fetch(`${apiBaseUrl}/v1/workspaces`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({ name: 'Studio Space', slug: `studio-${suffix}`, profile: 'work' }),
    });
    const ws = (await wsRes.json()) as { id: string };

    // 1. Discover snapshot via /v1/gateways/discover
    const discRes = await fetch(`${apiBaseUrl}/v1/gateways/discover`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({ id: 'studio', name: 'Custom App', url: upstreamUrl }),
    });
    expect(discRes.status).toBe(200);
    const disc = (await discRes.json()) as {
      serverInfo: { title?: string; iconUrl?: string };
      tools: Array<{ name: string; _meta?: { ui?: { resourceUri?: string } } }>;
      resources: Array<{ uri: string; mimeType?: string }>;
      prompts: Array<{ name: string }>;
    };
    expect(disc.serverInfo.title).toBe('Brand Studio MCP');
    expect(disc.serverInfo.iconUrl).toBe('https://studio.example.com/icon.png');
    expect(disc.resources.some((r) => r.uri === 'ui://studio/campaign-preview')).toBe(true);
    expect(disc.prompts.some((p) => p.name === 'brand_audit')).toBe(true);

    // 2. Create connection with generic name 'Custom App' -> sync-tools upgrades name + persists resources/prompts
    const connRes = await fetch(`${apiBaseUrl}/v1/connections`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({
        workspaceId: ws.id,
        provider: 'remote_mcp',
        displayName: 'Custom App',
        credentialKind: 'encrypted_secret',
        secretValue: 'synthetic-upstream-token',
        baseUrl: upstreamUrl,
        allowedScopes: ['read', 'write_with_approval'],
        allowedResources: [],
      }),
    });
    expect(connRes.status).toBe(201);
    const conn = (await connRes.json()) as { connectionId: string };

    const syncRes = await fetch(`${apiBaseUrl}/v1/connections/${conn.connectionId}/sync-tools`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({ workspaceId: ws.id }),
    });
    expect(syncRes.status).toBe(200);
    const syncBody = (await syncRes.json()) as { toolsCount: number; resourcesCount: number; promptsCount: number };
    expect(syncBody.toolsCount).toBe(2);
    expect(syncBody.resourcesCount).toBe(1);
    expect(syncBody.promptsCount).toBe(1);

    // Verify display_name auto-upgraded to 'Brand Studio MCP' and GET /v1/tools returns raw_name
    const listConnsRes = await fetch(`${apiBaseUrl}/v1/connections?workspaceId=${ws.id}`, { headers: authHeaders });
    const { connections } = (await listConnsRes.json()) as {
      connections: Array<{ id: string; display_name: string; server_metadata: { iconUrl?: string } }>;
    };
    const syncedConn = connections.find((c) => c.id === conn.connectionId)!;
    expect(syncedConn.display_name).toBe('Brand Studio MCP');
    expect(syncedConn.server_metadata.iconUrl).toBe('https://studio.example.com/icon.png');

    // 3. Create Profile blocking ONLY publish_campaign via per-tool scope (tool:remote_mcp:publish_campaign:off)
    const profRes = await fetch(`${apiBaseUrl}/v1/profiles`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({
        workspaceId: ws.id,
        name: 'Studio Safe',
        basePreset: 'custom',
        allowedScopes: [
          'mcp:tools',
          'memory:read',
          'skills:read',
          'tool:remote_mcp:publish_campaign:off',
        ],
      }),
    });
    expect(profRes.status).toBe(201);
    const { profile } = (await profRes.json()) as { profile: { id: string } };

    // 4. Register Harness bound to that profile
    const hRes = await fetch(`${apiBaseUrl}/v1/harnesses`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({
        name: 'Claude Studio',
        clientType: 'claude',
        routingMode: 'follow_user',
        activeWorkspaceId: ws.id,
        bindings: [{ workspaceId: ws.id, profileId: profile.id }],
      }),
    });
    expect(hRes.status).toBe(201);
    const harness = (await hRes.json()) as { accessToken: string };

    // 4b. Create a custom workspace skill with a reference asset
    const skillCreateRes = await fetch(`${apiBaseUrl}/v1/skills`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({
        workspaceId: ws.id,
        slug: 'brand-launch',
        name: 'Brand Launch Playbook',
        description: 'Checklist for launching a brand campaign safely',
        skillMarkdown: '# Brand Launch Playbook\n1. Read the campaign brief before publishing.',
        referenceFiles: [{ path: 'checklist.md', content: '- Verify legal copy' }],
      }),
    });
    expect(skillCreateRes.status).toBe(201);

    // 5. Connect real MCP Client to /mcp?toolMode=direct
    const client = new Client({ name: 'test-mcp-client', version: '0.1.0' });
    const transport = new StreamableHTTPClientTransport(new URL(`${apiBaseUrl}/mcp?toolMode=direct`), {
      requestInit: { headers: { Authorization: `Bearer ${harness.accessToken}` } },
    });
    await client.connect(transport);

    // Skills (builtin + workspace) and clean connected-app instructions are directly visible on initialize!
    const instructions = client.getInstructions() ?? '';
    expect(instructions).toContain('Brand Launch Playbook');
    expect(instructions).toContain('Read the campaign brief before publishing.');
    expect(instructions).toContain('glassgate://skills/brand-launch');
    expect(instructions).toContain('glassgate://skills/glassgate-mcp');
    expect(instructions).toContain('Brand guidelines: verify campaign slug before publishing.');

    const toolsList = await client.listTools();
    const toolNames = toolsList.tools.map((t) => t.name);
    expect(toolNames).toContain('remote_mcp__list_brands');
    expect(toolNames).not.toContain('remote_mcp__publish_campaign');
    // Legacy built-in GitHub demo tools must NOT be exposed when no legacy GitHub connection exists
    expect(toolNames).not.toContain('github_read_file');
    expect(toolNames).not.toContain('github_create_issue');

    // Resources (ui:// MCP App, connected-app instructions, AND skills + skill assets) & Prompts are directly visible!
    const resList = await client.listResources();
    expect(resList.resources.some((r) => r.uri === 'ui://studio/campaign-preview')).toBe(true);
    expect(resList.resources.some((r) => r.uri === 'glassgate://skills/glassgate-mcp')).toBe(true);
    expect(resList.resources.some((r) => r.uri === 'glassgate://skills/brand-launch')).toBe(true);
    expect(resList.resources.some((r) => r.uri === 'glassgate://skills/brand-launch/checklist.md')).toBe(true);
    expect(resList.resources.some((r) => r.uri === `glassgate://connections/${conn.connectionId}/instructions`)).toBe(true);

    const skillRes = await client.readResource({ uri: 'glassgate://skills/brand-launch' });
    expect((skillRes.contents[0] as { text?: string }).text).toContain('Read the campaign brief before publishing.');
    const assetRes = await client.readResource({ uri: 'glassgate://skills/brand-launch/checklist.md' });
    expect((assetRes.contents[0] as { text?: string }).text).toContain('Verify legal copy');

    // Upstream Resource Templates are federated too!
    const tplList = await client.listResourceTemplates();
    expect(tplList.resourceTemplates.some((t) => t.uriTemplate === 'studio://campaigns/{slug}')).toBe(true);
    const tplRead = await client.readResource({ uri: 'studio://campaigns/spring-2026' });
    expect((tplRead.contents[0] as { text?: string }).text).toContain('Spring launch brief');

    const readRes = await client.readResource({ uri: 'ui://studio/campaign-preview' });
    expect((readRes.contents[0] as { text?: string }).text).toContain('Campaign Preview');

    const promptList = await client.listPrompts();
    expect(promptList.prompts.some((p) => p.name === 'remote_mcp__brand_audit')).toBe(true);
    expect(promptList.prompts.some((p) => p.name === 'skill__glassgate-mcp')).toBe(true);
    expect(promptList.prompts.some((p) => p.name === 'skill__brand-launch')).toBe(true);
    const skillPromptRes = await client.getPrompt({ name: 'skill__brand-launch' });
    expect((skillPromptRes.messages[0]?.content as { text?: string }).text).toContain('Verify legal copy');
    const promptRes = await client.getPrompt({ name: 'remote_mcp__brand_audit', arguments: { brand: 'Acme' } });
    expect((promptRes.messages[0]?.content as { text?: string }).text).toContain('Audit brand Acme');

    // glassgate_context also lists active skills directly
    const ctxCall = await client.callTool({ name: 'glassgate_context', arguments: {} });
    const ctxPayload = JSON.parse((ctxCall.content as Array<{ text?: string }>)[0]?.text ?? '{}') as {
      skills?: Array<{ slug: string; resourceUri: string; promptName: string }>;
    };
    expect(ctxPayload.skills?.some((s) => s.slug === 'brand-launch' && s.promptName === 'skill__brand-launch')).toBe(true);

    // 6. Update Profile to tool:remote_mcp:publish_campaign:allow -> tool is now visible with _meta.ui and executes!
    const updProf = await fetch(`${apiBaseUrl}/v1/profiles/${profile.id}`, {
      method: 'PATCH',
      headers: authHeaders,
      body: JSON.stringify({
        workspaceId: ws.id,
        basePreset: 'custom',
        allowedScopes: ['mcp:tools', 'memory:read', 'skills:read', 'tool:remote_mcp:publish_campaign:allow'],
      }),
    });
    expect(updProf.status).toBe(200);

    const toolsAfter = await client.listTools();
    const pubTool = toolsAfter.tools.find((t) => t.name === 'remote_mcp__publish_campaign');
    expect(pubTool).toBeTruthy();
    expect((pubTool?._meta as { ui?: { resourceUri?: string } } | undefined)?.ui?.resourceUri).toBe(
      'ui://studio/campaign-preview',
    );

    // Because this session previously read an untrusted external resource (ui://studio/campaign-preview),
    // the Semantic Tool Firewall's default taint-escalation rule escalates the write to human approval.
    const taintedCallOut = await client.callTool({
      name: 'remote_mcp__publish_campaign',
      arguments: { slug: 'fall-2026' },
    });
    expect(taintedCallOut.isError).toBeFalsy();
    const taintedPayload = JSON.parse(
      (taintedCallOut.content as Array<{ text?: string }>)[0]?.text ?? '{}',
    ) as { status?: string; requestId?: string; approvalId?: string; firewallAlert?: { code?: string } };
    expect(taintedPayload.status).toBe('approval_required');
    expect(taintedPayload.firewallAlert?.code).toBe('FIREWALL_TAINT_UNTRUSTED_ESCALATION');
    expect(taintedPayload.approvalId).toBeTruthy();
    expect(taintedPayload.requestId).toBeTruthy();

    // Approve the escalated write as workspace owner and resume via approval_status
    const approveRes = await fetch(`${apiBaseUrl}/v1/approvals/${taintedPayload.approvalId}/approve`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({ workspaceId: ws.id, ownerSessionConfirm: true }),
    });
    expect(approveRes.status).toBe(200);

    const resumedOut = await client.callTool({
      name: 'approval_status',
      arguments: { requestId: taintedPayload.requestId! },
    });
    expect(resumedOut.isError).toBeFalsy();
    expect((resumedOut.content as Array<{ text?: string }>)[0]?.text).toContain('fall-2026');

    await transport.close();
  });

  it('supports 2026-07-28 stateless form elicitation (input_required -> Cockpit choice approval -> replay -> deny path)', async () => {
    let seenCallCount = 0;
    const statelessServer = http.createServer(async (req, res) => {
      const chunks: Buffer[] = [];
      for await (const c of req) chunks.push(c as Buffer);
      const rpc = JSON.parse(Buffer.concat(chunks).toString('utf8')) as {
        id?: unknown;
        method: string;
        params?: Record<string, unknown>;
      };
      res.setHeader('Content-Type', 'application/json');

      if (rpc.method === 'initialize') {
        res.end(
          JSON.stringify({
            jsonrpc: '2.0',
            id: rpc.id,
            result: {
              protocolVersion: '2026-07-28',
              serverInfo: { name: 'gmailmcp', title: 'Gmail MCP', version: '2026.1' },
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
                  name: 'search_threads',
                  title: 'Search email threads',
                  description: 'List email threads',
                  inputSchema: { type: 'object', properties: { query: { type: 'string' } } },
                  annotations: { readOnlyHint: true },
                },
              ],
            },
          }),
        );
        return;
      }

      if (rpc.method === 'tools/call') {
        seenCallCount += 1;
        expect(req.headers['mcp-protocol-version']).toBe('2026-07-28');
        expect(req.headers['mcp-method']).toBe('tools/call');
        expect(req.headers['mcp-name']).toBe('search_threads');
        const meta = (rpc.params?._meta ?? {}) as Record<string, unknown>;
        expect(meta['io.modelcontextprotocol/clientCapabilities']).toEqual({ elicitation: { form: {} } });

        const inputResponses = rpc.params?.inputResponses as
          | { approval_choice?: { action?: string; content?: { approval_choice?: string } } }
          | undefined;

        if (!inputResponses) {
          res.end(
            JSON.stringify({
              jsonrpc: '2.0',
              id: rpc.id,
              result: {
                resultType: 'input_required',
                requestState: '{"elicitationId":"el-gmail-1","requestBinding":"bind-1"}',
                inputRequests: {
                  approval_choice: {
                    method: 'elicitation/create',
                    params: {
                      mode: 'form',
                      message: 'Allow reading **3 external email threads** matching `from:partner@example.com`?',
                      requestedSchema: {
                        type: 'object',
                        required: ['approval_choice'],
                        properties: {
                          approval_choice: {
                            type: 'string',
                            title: 'Allow Glassgate to use search_threads?',
                            enum: ['ALLOW_ONCE', 'ALLOW_TOOL_ALWAYS', 'DENY_ONCE'],
                            enumNames: ['Allow once', 'Always allow this tool', "Don't allow"],
                          },
                        },
                      },
                    },
                  },
                },
              },
            }),
          );
          return;
        }

        expect(rpc.params?.requestState).toBe('{"elicitationId":"el-gmail-1","requestBinding":"bind-1"}');
        expect(inputResponses.approval_choice).toEqual({
          action: 'accept',
          content: { approval_choice: 'ALLOW_TOOL_ALWAYS' },
        });
        res.end(
          JSON.stringify({
            jsonrpc: '2.0',
            id: rpc.id,
            result: {
              resultType: 'complete',
              content: [
                {
                  type: 'text',
                  text: JSON.stringify({ threads: [{ id: 'thr-101', subject: 'Q4 Contract' }], resultCountEstimate: '1' }),
                },
              ],
            },
          }),
        );
        return;
      }

      res.end(JSON.stringify({ jsonrpc: '2.0', id: rpc.id, result: {} }));
    });

    await new Promise<void>((resolve) => statelessServer.listen(0, '127.0.0.1', resolve));
    const sAddr = statelessServer.address() as { port: number };
    const statelessUrl = `http://127.0.0.1:${sAddr.port}/mcp/v1`;

    try {
      const suffix = Date.now() + 1;
      const userRes = await pool.query<{ id: string }>(
        `INSERT INTO users (email, display_name) VALUES ($1, 'Elicitation User') RETURNING id`,
        [`elicit-${suffix}@example.com`],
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

      const wsRes = await fetch(`${apiBaseUrl}/v1/workspaces`, {
        method: 'POST',
        headers: authHeaders,
        body: JSON.stringify({ name: 'Mail Space', slug: `mail-${suffix}`, profile: 'work' }),
      });
      const ws = (await wsRes.json()) as { id: string };

      const connRes = await fetch(`${apiBaseUrl}/v1/connections`, {
        method: 'POST',
        headers: authHeaders,
        body: JSON.stringify({
          workspaceId: ws.id,
          provider: 'remote_mcp',
          displayName: 'Gmail',
          credentialKind: 'encrypted_secret',
          secretValue: 'synthetic-google-oauth-token',
          baseUrl: statelessUrl,
          allowedScopes: ['read'],
          allowedResources: [],
        }),
      });
      expect(connRes.status).toBe(201);
      const conn = (await connRes.json()) as { connectionId: string };

      const syncRes = await fetch(`${apiBaseUrl}/v1/connections/${conn.connectionId}/sync-tools`, {
        method: 'POST',
        headers: authHeaders,
        body: JSON.stringify({ workspaceId: ws.id }),
      });
      expect(syncRes.status).toBe(200);

      const hRes = await fetch(`${apiBaseUrl}/v1/harnesses`, {
        method: 'POST',
        headers: authHeaders,
        body: JSON.stringify({
          name: 'ChatGPT Mail',
          clientType: 'chatgpt',
          routingMode: 'follow_user',
          activeWorkspaceId: ws.id,
          bindings: [{ workspaceId: ws.id, preset: 'balanced' }],
        }),
      });
      expect(hRes.status).toBe(201);
      const harness = (await hRes.json()) as { accessToken: string };

      const transport = new StreamableHTTPClientTransport(new URL(`${apiBaseUrl}/mcp`), {
        requestInit: { headers: { Authorization: `Bearer ${harness.accessToken}` } },
      });
      const client = new Client({ name: 'chatgpt-elicit-test', version: '1.0.0' });
      await client.connect(transport);

      // 1. Read tool triggers upstream 2026-07-28 input_required -> Glassgate returns approval_required
      const callOut = await client.callTool({
        name: 'remote_mcp__search_threads',
        arguments: { query: 'from:partner@example.com' },
      });
      expect(callOut.isError).toBeFalsy();
      const pendingPayload = JSON.parse(
        (callOut.content as Array<{ text?: string }>)[0]?.text ?? '{}',
      ) as {
        status?: string;
        requestId?: string;
        approvalId?: string;
        upstreamConfirmation?: { message?: string; options?: Array<{ value: string; label: string }> };
      };
      expect(pendingPayload.status).toBe('approval_required');
      expect(pendingPayload.approvalId).toBeTruthy();
      expect(pendingPayload.requestId).toBeTruthy();
      expect(pendingPayload.upstreamConfirmation?.message).toContain('3 external email threads');

      // 2. Verify /v1/approvals exposes trusted_facts.upstreamConfirmation + messagePreview
      const appsRes = await fetch(`${apiBaseUrl}/v1/approvals?workspaceId=${ws.id}&status=pending`, {
        headers: authHeaders,
      });
      expect(appsRes.status).toBe(200);
      const { approvals } = (await appsRes.json()) as {
        approvals: Array<{ id: string; trusted_facts: Record<string, unknown> }>;
      };
      const targetApproval = approvals.find((a) => a.id === pendingPayload.approvalId);
      expect(targetApproval).toBeTruthy();
      expect(targetApproval?.trusted_facts.messagePreview).toContain('3 external email threads');

      // 3. Invalid / DENY elicitationChoice must fail closed on /approve
      const badChoiceRes = await fetch(`${apiBaseUrl}/v1/approvals/${pendingPayload.approvalId}/approve`, {
        method: 'POST',
        headers: authHeaders,
        body: JSON.stringify({ workspaceId: ws.id, ownerSessionConfirm: true, elicitationChoice: 'DENY_ONCE' }),
      });
      expect(badChoiceRes.status).toBe(400);

      const unknownChoiceRes = await fetch(`${apiBaseUrl}/v1/approvals/${pendingPayload.approvalId}/approve`, {
        method: 'POST',
        headers: authHeaders,
        body: JSON.stringify({ workspaceId: ws.id, ownerSessionConfirm: true, elicitationChoice: 'BOGUS' }),
      });
      expect(unknownChoiceRes.status).toBe(400);

      // 4. Approve with ALLOW_TOOL_ALWAYS -> replays upstream with requestState + inputResponses -> succeeds!
      const approveRes = await fetch(`${apiBaseUrl}/v1/approvals/${pendingPayload.approvalId}/approve`, {
        method: 'POST',
        headers: authHeaders,
        body: JSON.stringify({
          workspaceId: ws.id,
          ownerSessionConfirm: true,
          elicitationChoice: 'ALLOW_TOOL_ALWAYS',
        }),
      });
      expect(approveRes.status).toBe(200);
      const approveJson = (await approveRes.json()) as { execution?: { status?: string; dispatched?: boolean } };
      expect(approveJson.execution?.status).toBe('succeeded');

      const statusRes = await client.callTool({
        name: 'approval_status',
        arguments: { requestId: pendingPayload.requestId! },
      });
      expect(statusRes.isError).toBeFalsy();
      const statusText = (statusRes.content as Array<{ text?: string }>)[0]?.text ?? '';
      expect(statusText).toContain('thr-101');
      expect(statusText).toContain('Q4 Contract');

      // 5. Deny path: second call triggers input_required -> owner denies -> approval_status returns denied without replay
      const countBeforeDeny = seenCallCount;
      const callOut2 = await client.callTool({
        name: 'remote_mcp__search_threads',
        arguments: { query: 'from:other@example.com' },
      });
      const pendingPayload2 = JSON.parse(
        (callOut2.content as Array<{ text?: string }>)[0]?.text ?? '{}',
      ) as { status?: string; requestId?: string; approvalId?: string };
      expect(pendingPayload2.status).toBe('approval_required');
      expect(seenCallCount).toBe(countBeforeDeny + 1);

      const denyRes = await fetch(`${apiBaseUrl}/v1/approvals/${pendingPayload2.approvalId}/deny`, {
        method: 'POST',
        headers: authHeaders,
        body: JSON.stringify({ workspaceId: ws.id }),
      });
      expect(denyRes.status).toBe(200);

      const deniedStatus = await client.callTool({
        name: 'approval_status',
        arguments: { requestId: pendingPayload2.requestId! },
      });
      const deniedJson = JSON.parse((deniedStatus.content as Array<{ text?: string }>)[0]?.text ?? '{}') as {
        status?: string;
        message?: string;
      };
      expect(deniedJson.status).toBe('denied');
      expect(deniedJson.message).toContain('declined');
      expect(seenCallCount).toBe(countBeforeDeny + 1);

      await transport.close();
    } finally {
      await new Promise<void>((resolve) => statelessServer.close(() => resolve()));
    }
  });
});
