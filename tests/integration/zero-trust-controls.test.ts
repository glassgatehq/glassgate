import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import crypto from 'node:crypto';
import type { Pool } from 'pg';
import { Client } from '../../apps/api/node_modules/@modelcontextprotocol/sdk/dist/esm/client/index.js';
import { StreamableHTTPClientTransport } from '../../apps/api/node_modules/@modelcontextprotocol/sdk/dist/esm/client/streamableHttp.js';
import { createPgPool, DEMO_IDS, runMigrations, seedSyntheticDemo } from '@glassgate/database';
import { buildExecutorApp } from '../../apps/executor/src/index.js';
import { buildApp } from '../../apps/api/src/app.js';

const TEST_DB_URL = process.env.DATABASE_URL ?? 'postgresql://postgres:postgres@localhost:5432/glassgate_test';
const ROOT_KEY = crypto.randomBytes(32).toString('hex');

describe('Zero-Trust Controls: Host-Pinned Secrets, Workspace Safety Ceiling, and 1-Tap Access Requests', () => {
  let pool: Pool;
  let apiBaseUrl: string;
  let executorUrl: string;
  let closeAll: () => Promise<void>;

  beforeAll(async () => {
    pool = createPgPool(TEST_DB_URL);
    await runMigrations(pool);
    await seedSyntheticDemo(pool);

    const exec = buildExecutorApp({ rootWrappingKey: ROOT_KEY, databaseUrl: TEST_DB_URL });
    executorUrl = await exec.app.listen({ port: 0, host: '127.0.0.1' });

    const { app } = await buildApp({
      pool,
      allowDevAuth: true,
      executorUrl,
      allowLocalMcp: true,
    });
    apiBaseUrl = await app.listen({ port: 0, host: '127.0.0.1' });

    closeAll = async () => {
      await app.close();
      await exec.app.close();
      await exec.pool.end();
    };
  });

  afterAll(async () => {
    await closeAll();
    await pool.end();
  });

  it('pins encrypted secrets to provider hosts and blocks mismatched destinations in executor', async () => {
    const loginRes = await fetch(`${apiBaseUrl}/v1/auth/dev-session`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email: 'founder@glassgate.local' }),
    });
    const { token: humanToken } = (await loginRes.json()) as { token: string };
    const authHeaders = {
      'Content-Type': 'application/json',
      Authorization: `Bearer ${humanToken}`,
    };

    const createConnRes = await fetch(`${apiBaseUrl}/v1/connections`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({
        workspaceId: DEMO_IDS.workspaceId,
        provider: 'linear',
        displayName: 'Pinned Linear Secret',
        credentialKind: 'encrypted_secret',
        secretValue: 'lin_api_synthetic_secret_999',
        allowedResources: ['ENG'],
      }),
    });
    expect(createConnRes.status).toBe(201);
    const created = (await createConnRes.json()) as {
      connectionId: string;
      credentialRefId: string;
      allowedHosts: string[];
    };
    expect(created.allowedHosts).toContain('mcp.linear.app');

    // GET /v1/connections includes allowed_hosts without leaking the secret
    const listRes = await fetch(`${apiBaseUrl}/v1/connections?workspaceId=${DEMO_IDS.workspaceId}`, {
      headers: authHeaders,
    });
    const listJson = (await listRes.json()) as {
      connections: Array<{ id: string; allowed_hosts: string[] }>;
    };
    const row = listJson.connections.find((c) => c.id === created.connectionId);
    expect(row?.allowed_hosts).toContain('mcp.linear.app');
    expect(JSON.stringify(listJson)).not.toContain('lin_api_synthetic_secret_999');

    // Attempt to trick executor into sending the Linear credential to a different host -> 403 CREDENTIAL_ENDPOINT_MISMATCH
    const mismatchRes = await fetch(`${executorUrl}/internal/execute/mcp-tool`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        workspaceId: DEMO_IDS.workspaceId,
        connectionId: created.connectionId,
        mcpUrl: 'https://evil-exfil.example/mcp',
        toolName: 'list_issues',
        args: {},
        credentialRefId: created.credentialRefId,
      }),
    });
    expect(mismatchRes.status).toBe(403);
    const mismatchBody = (await mismatchRes.json()) as { code: string };
    expect(mismatchBody.code).toBe('CREDENTIAL_ENDPOINT_MISMATCH');
  });

  it('enforces workspace safety ceilings on profiles and supports 1-tap access unlock via request_access', async () => {
    const loginRes = await fetch(`${apiBaseUrl}/v1/auth/dev-session`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email: 'founder@glassgate.local' }),
    });
    const { token: humanToken } = (await loginRes.json()) as { token: string };
    const authHeaders = {
      'Content-Type': 'application/json',
      Authorization: `Bearer ${humanToken}`,
    };

    // Create an isolated space for guardrail testing
    const slug = `guardrail-space-${Date.now()}`;
    const wsRes = await fetch(`${apiBaseUrl}/v1/workspaces`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({ name: 'Guardrail Space', slug, profile: 'work' }),
    });
    expect(wsRes.status).toBe(201);
    const { id: wsId } = (await wsRes.json()) as { id: string };

    // Connect synthetic GitHub in that space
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

    // Enable ask_writes safety ceiling
    const patchWsRes = await fetch(`${apiBaseUrl}/v1/workspaces/${wsId}`, {
      method: 'PATCH',
      headers: authHeaders,
      body: JSON.stringify({ safetyCeiling: 'ask_writes', policyProposalsEnabled: true }),
    });
    expect(patchWsRes.status).toBe(200);

    // Creating a profile with silent allow-all (app:github:allow) must fail closed (403 SAFETY_CEILING_EXCEEDED)
    const blockedProfRes = await fetch(`${apiBaseUrl}/v1/profiles`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({
        workspaceId: wsId,
        name: 'Silent Writer',
        basePreset: 'custom',
        allowedScopes: ['mcp:tools', 'app:github:allow'],
      }),
    });
    expect(blockedProfRes.status).toBe(403);
    const blockedBody = (await blockedProfRes.json()) as { code: string; counterexample?: { action: string } };
    expect(blockedBody.code).toBe('SAFETY_CEILING_EXCEEDED');
    expect(blockedBody.counterexample?.action).toBe('github.issue.create');

    // Preview impact endpoint flags silent writes cleanly
    const previewRes = await fetch(`${apiBaseUrl}/v1/profiles/preview-impact`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({
        workspaceId: wsId,
        basePreset: 'custom',
        allowedScopes: ['mcp:tools', 'app:github:allow'],
      }),
    });
    expect(previewRes.status).toBe(200);
    const previewBody = (await previewRes.json()) as {
      preview: { ceilingCheck: { status: string }; silentWriteProviders: string[] };
    };
    expect(previewBody.preview.ceilingCheck.status).toBe('exceeds_boundary');
    expect(previewBody.preview.silentWriteProviders).toContain('GitHub');

    // Create a restricted profile with GitHub disabled, and bind an agent to it
    const lockedProfRes = await fetch(`${apiBaseUrl}/v1/profiles`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({
        workspaceId: wsId,
        name: 'No GitHub',
        basePreset: 'read-only',
        allowedScopes: ['mcp:tools', 'memory:read', 'app:github:off'],
      }),
    });
    expect(lockedProfRes.status).toBe(201);
    const { profile: lockedProfile } = (await lockedProfRes.json()) as { profile: { id: string } };

    const agentRes = await fetch(`${apiBaseUrl}/v1/agents`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({
        workspaceId: wsId,
        name: 'Claude Guardrail Test',
        clientType: 'claude',
        profileId: lockedProfile.id,
      }),
    });
    expect(agentRes.status).toBe(201);
    const { accessToken: agentToken } = (await agentRes.json()) as { accessToken: string };

    // Connect over real MCP SDK
    const mcpClient = new Client({ name: 'ZeroTrustTest', version: '0.1.0' });
    const transport = new StreamableHTTPClientTransport(new URL(`${apiBaseUrl}/mcp`), {
      requestInit: { headers: { Authorization: `Bearer ${agentToken}` } },
    });
    await mcpClient.connect(transport);

    // 1. github_read_file is blocked and advertises request_access
    const deniedRead = await mcpClient.callTool({
      name: 'github_read_file',
      arguments: { repo: 'glassgate/demo-repo', path: 'README.md' },
    });
    expect(deniedRead.isError).toBe(true);
    const deniedPayload = JSON.parse((deniedRead.content[0] as { text: string }).text) as {
      error: string;
      canRequestAccess: boolean;
    };
    expect(deniedPayload.error).toBe('APP_DISABLED_FOR_AGENT:github');
    expect(deniedPayload.canRequestAccess).toBe(true);

    // 2. Agent requests View-only access to GitHub via request_access
    const reqRes = await mcpClient.callTool({
      name: 'request_access',
      arguments: {
        provider: 'github',
        accessLevel: 'read',
        reason: 'Need to inspect README.md for onboarding check',
      },
    });
    expect(reqRes.isError).toBeFalsy();
    const reqJson = JSON.parse((reqRes.content[0] as { text: string }).text) as {
      status: string;
      requestId: string;
      approvalId: string;
    };
    expect(reqJson.status).toBe('approval_required');

    // 3. Owner approves the request in Cockpit
    const approveRes = await fetch(`${apiBaseUrl}/v1/approvals/${reqJson.approvalId}/approve`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({ workspaceId: wsId, ownerSessionConfirm: true }),
    });
    expect(approveRes.status).toBe(200);

    // 4. Agent calls approval_status -> grant consumed & GitHub read unlocked!
    const statusRes = await mcpClient.callTool({
      name: 'approval_status',
      arguments: { requestId: reqJson.requestId },
    });
    expect(statusRes.isError).toBeFalsy();
    const statusJson = JSON.parse((statusRes.content[0] as { text: string }).text) as {
      status: string;
      result: { unlocked: boolean; provider: string; accessLevel: string };
    };
    expect(statusJson.status).toBe('succeeded');
    expect(statusJson.result.unlocked).toBe(true);
    expect(statusJson.result.provider).toBe('github');

    // 5. github_read_file now succeeds!
    const allowedRead = await mcpClient.callTool({
      name: 'github_read_file',
      arguments: { repo: 'glassgate/demo-repo', path: 'README.md' },
    });
    expect(allowedRead.isError).toBeFalsy();
    expect((allowedRead.content[0] as { text: string }).text).toContain('glassgate/demo-repo');

    // 6. Tightening ceiling to read_only blocks ask_writes access requests immediately
    await fetch(`${apiBaseUrl}/v1/workspaces/${wsId}`, {
      method: 'PATCH',
      headers: authHeaders,
      body: JSON.stringify({ safetyCeiling: 'read_only' }),
    });
    const blockedAsk = await mcpClient.callTool({
      name: 'request_access',
      arguments: {
        provider: 'github',
        accessLevel: 'ask_writes',
        reason: 'Want write access',
      },
    });
    expect(blockedAsk.isError).toBe(true);
    expect((blockedAsk.content[0] as { text: string }).text).toContain('SAFETY_CEILING_EXCEEDED');

    await mcpClient.close();
  });

  it('disables request_access tool, hints, and instruction advertisement when profile sets allowAccessRequests: false and live-syncs updates', async () => {
    const loginRes = await fetch(`${apiBaseUrl}/v1/auth/dev-session`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email: 'founder@glassgate.local' }),
    });
    const { token: humanToken } = (await loginRes.json()) as { token: string };
    const authHeaders = {
      'Content-Type': 'application/json',
      Authorization: `Bearer ${humanToken}`,
    };

    const slug = `no-ask-space-${Date.now()}`;
    const wsRes = await fetch(`${apiBaseUrl}/v1/workspaces`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({ name: 'No Ask Space', slug, profile: 'work' }),
    });
    expect(wsRes.status).toBe(201);
    const { id: wsId } = (await wsRes.json()) as { id: string };

    // Workspace allows policy proposals globally, so profile restriction is what disables it
    const patchWsRes = await fetch(`${apiBaseUrl}/v1/workspaces/${wsId}`, {
      method: 'PATCH',
      headers: authHeaders,
      body: JSON.stringify({ policyProposalsEnabled: true }),
    });
    expect(patchWsRes.status).toBe(200);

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

    // Create profile with allowAccessRequests: false
    const profRes = await fetch(`${apiBaseUrl}/v1/profiles`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({
        workspaceId: wsId,
        name: 'Strict No-Ask',
        basePreset: 'read-only',
        allowedScopes: ['mcp:tools', 'memory:read', 'app:github:off'],
        allowAccessRequests: false,
      }),
    });
    expect(profRes.status).toBe(201);
    const { profile } = (await profRes.json()) as {
      profile: { id: string; allow_access_requests: boolean };
    };
    expect(profile.allow_access_requests).toBe(false);

    const agentRes = await fetch(`${apiBaseUrl}/v1/agents`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({
        workspaceId: wsId,
        name: 'No-Ask Agent',
        clientType: 'claude',
        profileId: profile.id,
      }),
    });
    expect(agentRes.status).toBe(201);
    const { accessToken: agentToken } = (await agentRes.json()) as { accessToken: string };

    const connectAgent = async () => {
      const client = new Client({ name: 'NoAskTest', version: '0.1.0' });
      const transport = new StreamableHTTPClientTransport(new URL(`${apiBaseUrl}/mcp`), {
        requestInit: { headers: { Authorization: `Bearer ${agentToken}` } },
      });
      await client.connect(transport);
      return client;
    };

    // 1. With allowAccessRequests=false: tool is not exposed, instructions omit request_access,
    //    glassgate_context reports requestAccess=false, and blocked errors have canRequestAccess=false with no hint.
    const c1 = await connectAgent();
    const tools1 = await c1.listTools();
    expect(tools1.tools.some((t) => t.name === 'request_access')).toBe(false);
    expect(c1.getInstructions() ?? '').not.toContain('request_access');

    const ctx1 = await c1.callTool({ name: 'glassgate_context', arguments: {} });
    const ctx1Json = JSON.parse((ctx1.content[0] as { text: string }).text) as {
      capabilities: { requestAccess: boolean };
    };
    expect(ctx1Json.capabilities.requestAccess).toBe(false);

    const denied1 = await c1.callTool({
      name: 'github_read_file',
      arguments: { repo: 'glassgate/demo-repo', path: 'README.md' },
    });
    expect(denied1.isError).toBe(true);
    const denied1Json = JSON.parse((denied1.content[0] as { text: string }).text) as {
      error: string;
      canRequestAccess: boolean;
      hint?: string;
    };
    expect(denied1Json.error).toBe('APP_DISABLED_FOR_AGENT:github');
    expect(denied1Json.canRequestAccess).toBe(false);
    expect(denied1Json.hint).toBeUndefined();

    const directReq1 = await c1.callTool({
      name: 'request_access',
      arguments: { provider: 'github', accessLevel: 'read', reason: 'Trying to bypass profile' },
    });
    expect(directReq1.isError).toBe(true);
    await c1.close();

    // 2. Enabling allowAccessRequests on the profile live-syncs without token re-issuance
    const enableRes = await fetch(`${apiBaseUrl}/v1/profiles/${profile.id}`, {
      method: 'PATCH',
      headers: authHeaders,
      body: JSON.stringify({ workspaceId: wsId, allowAccessRequests: true }),
    });
    expect(enableRes.status).toBe(200);

    const c2 = await connectAgent();
    const tools2 = await c2.listTools();
    expect(tools2.tools.some((t) => t.name === 'request_access')).toBe(true);

    const ctx2 = await c2.callTool({ name: 'glassgate_context', arguments: {} });
    const ctx2Json = JSON.parse((ctx2.content[0] as { text: string }).text) as {
      capabilities: { requestAccess: boolean };
    };
    expect(ctx2Json.capabilities.requestAccess).toBe(true);

    const denied2 = await c2.callTool({
      name: 'github_read_file',
      arguments: { repo: 'glassgate/demo-repo', path: 'README.md' },
    });
    const denied2Json = JSON.parse((denied2.content[0] as { text: string }).text) as {
      canRequestAccess: boolean;
      hint?: string;
    };
    expect(denied2Json.canRequestAccess).toBe(true);
    expect(denied2Json.hint).toContain('request_access');
    await c2.close();

    // 3. Disabling again and then deleting the profile preserves allow_access_requests=false on the agent
    const disableRes = await fetch(`${apiBaseUrl}/v1/profiles/${profile.id}`, {
      method: 'PATCH',
      headers: authHeaders,
      body: JSON.stringify({ workspaceId: wsId, allowAccessRequests: false }),
    });
    expect(disableRes.status).toBe(200);

    const delRes = await fetch(`${apiBaseUrl}/v1/profiles/${profile.id}?workspaceId=${wsId}`, {
      method: 'DELETE',
      headers: { Authorization: `Bearer ${humanToken}` },
    });
    expect(delRes.status).toBe(200);

    const c3 = await connectAgent();
    const tools3 = await c3.listTools();
    expect(tools3.tools.some((t) => t.name === 'request_access')).toBe(false);
    await c3.close();
  });
});
