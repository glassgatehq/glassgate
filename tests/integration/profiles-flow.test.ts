import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import crypto from 'node:crypto';
import type { Pool } from 'pg';
import { Client } from '../../apps/api/node_modules/@modelcontextprotocol/sdk/dist/esm/client/index.js';
import { StreamableHTTPClientTransport } from '../../apps/api/node_modules/@modelcontextprotocol/sdk/dist/esm/client/streamableHttp.js';
import { createPgPool, DEMO_IDS, runMigrations, seedSyntheticDemo } from '@glassgate/database';
import { buildApp } from '../../apps/api/src/app.js';

const TEST_DB_URL = process.env.DATABASE_URL ?? 'postgresql://postgres:postgres@localhost:5432/glassgate_test';

function createPkce() {
  const verifier = crypto.randomBytes(32).toString('base64url');
  const challenge = crypto.createHash('sha256').update(verifier).digest('base64url');
  return { verifier, challenge };
}

describe('Security Profiles -> Agents -> OAuth Consent Flow', () => {
  let pool: Pool;
  let baseUrl: string;
  let closeApp: () => Promise<void>;

  beforeAll(async () => {
    pool = createPgPool(TEST_DB_URL);
    await runMigrations(pool);
    await seedSyntheticDemo(pool);
    const { app } = await buildApp({ pool, allowDevAuth: true });
    baseUrl = await app.listen({ port: 0, host: '127.0.0.1' });
    closeApp = async () => {
      await app.close();
    };
  });

  afterAll(async () => {
    await closeApp();
    await pool.end();
  });

  it('links agents to security profiles, syncs profile updates, and supports profile assignment on OAuth consent', async () => {
    // 1. Human login
    const loginRes = await fetch(`${baseUrl}/v1/auth/dev-session`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email: 'founder@glassgate.local' }),
    });
    const { token: humanToken } = (await loginRes.json()) as { token: string };
    const authHeaders = {
      'Content-Type': 'application/json',
      Authorization: `Bearer ${humanToken}`,
    };

    // 2. Starter profiles exist on GET /v1/profiles
    const listProfRes = await fetch(`${baseUrl}/v1/profiles?workspaceId=${DEMO_IDS.workspaceId}`, {
      headers: authHeaders,
    });
    expect(listProfRes.status).toBe(200);
    const { profiles: initialProfiles } = (await listProfRes.json()) as {
      profiles: Array<{ id: string; name: string; base_preset: string }>;
    };
    expect(initialProfiles.length).toBeGreaterThanOrEqual(2);

    // 3. Create a custom Security Profile
    const profName = `Data Reviewer ${Date.now()}`;
    const createProfRes = await fetch(`${baseUrl}/v1/profiles`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({
        workspaceId: DEMO_IDS.workspaceId,
        name: profName,
        description: 'Read-only GitHub & Memory',
        basePreset: 'read-only',
        allowedScopes: ['mcp:tools', 'memory:read', 'skills:read', 'app:github:read'],
      }),
    });
    expect(createProfRes.status).toBe(201);
    const { profile: createdProfile } = (await createProfRes.json()) as {
      profile: { id: string; name: string; base_preset: string; allowed_scopes: string[] };
    };

    // 4. Register an agent bound to that Security Profile
    const agentName = `Gemini Analyst ${Date.now()}`;
    const createAgentRes = await fetch(`${baseUrl}/v1/agents`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({
        workspaceId: DEMO_IDS.workspaceId,
        name: agentName,
        clientType: 'gemini',
        profileId: createdProfile.id,
      }),
    });
    expect(createAgentRes.status).toBe(201);
    const createdAgent = (await createAgentRes.json()) as {
      id: string;
      profileId: string;
      preset: string;
      allowedScopes: string[];
    };
    expect(createdAgent.profileId).toBe(createdProfile.id);
    expect(createdAgent.preset).toBe('read-only');
    expect(createdAgent.allowedScopes).toContain('app:github:read');

    // Verify GET /v1/agents includes profile_id and profile_name
    const listAgentsRes = await fetch(`${baseUrl}/v1/agents?workspaceId=${DEMO_IDS.workspaceId}`, {
      headers: authHeaders,
    });
    const { agents } = (await listAgentsRes.json()) as {
      agents: Array<{ id: string; profile_id: string | null; profile_name: string | null; allowed_scopes: string[] }>;
    };
    const foundAgent = agents.find((a) => a.id === createdAgent.id);
    expect(foundAgent?.profile_id).toBe(createdProfile.id);
    expect(foundAgent?.profile_name).toBe(profName);

    // 5. Update the Security Profile -> linked agent automatically syncs
    const patchProfRes = await fetch(`${baseUrl}/v1/profiles/${createdProfile.id}`, {
      method: 'PATCH',
      headers: authHeaders,
      body: JSON.stringify({
        workspaceId: DEMO_IDS.workspaceId,
        basePreset: 'balanced',
        allowedScopes: ['mcp:tools', 'memory:read', 'memory:propose', 'skills:read'],
      }),
    });
    expect(patchProfRes.status).toBe(200);
    const patchProfJson = (await patchProfRes.json()) as { syncedAgentsCount: number };
    expect(patchProfJson.syncedAgentsCount).toBe(1);

    const listAgentsAfterSync = await fetch(`${baseUrl}/v1/agents?workspaceId=${DEMO_IDS.workspaceId}`, {
      headers: authHeaders,
    });
    const { agents: syncedAgents } = (await listAgentsAfterSync.json()) as {
      agents: Array<{ id: string; preset: string; allowed_scopes: string[] }>;
    };
    const synced = syncedAgents.find((a) => a.id === createdAgent.id);
    expect(synced?.preset).toBe('balanced');
    expect(synced?.allowed_scopes).toContain('memory:propose');

    // 6. Switch agent to Custom (profileId: null) -> detaches profile
    const customPatchRes = await fetch(`${baseUrl}/v1/agents/${createdAgent.id}`, {
      method: 'PATCH',
      headers: authHeaders,
      body: JSON.stringify({
        workspaceId: DEMO_IDS.workspaceId,
        profileId: null,
        preset: 'custom',
        allowedScopes: ['mcp:tools', 'app:github:off'],
      }),
    });
    expect(customPatchRes.status).toBe(200);
    const customPatchJson = (await customPatchRes.json()) as {
      agent: { profile_id: string | null; preset: string; allowed_scopes: string[] };
    };
    expect(customPatchJson.agent.profile_id).toBeNull();
    expect(customPatchJson.agent.allowed_scopes).toContain('app:github:off');

    // 7. Dynamic Client Registration -> OAuth Consent info returns profiles -> Decision assigns profileId
    const redirectUri = 'http://127.0.0.1:43210/callback';
    const dcrRes = await fetch(`${baseUrl}/oauth/register`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        client_name: `OAuth App ${Date.now()}`,
        redirect_uris: [redirectUri],
      }),
    });
    expect(dcrRes.status).toBe(201);
    const dcr = (await dcrRes.json()) as { client_id: string };

    const infoRes = await fetch(
      `${baseUrl}/v1/oauth/consent/info?client_id=${encodeURIComponent(dcr.client_id)}&redirect_uri=${encodeURIComponent(redirectUri)}&workspaceId=${encodeURIComponent(DEMO_IDS.workspaceId)}`,
      { headers: authHeaders },
    );
    expect(infoRes.status).toBe(200);
    const consentInfo = (await infoRes.json()) as {
      agentId: string;
      profiles: Array<{ id: string; name: string }>;
    };
    expect(consentInfo.profiles.some((p) => p.id === createdProfile.id)).toBe(true);

    const { challenge } = createPkce();
    const decisionRes = await fetch(`${baseUrl}/v1/oauth/consent/decision`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({
        client_id: dcr.client_id,
        redirect_uri: redirectUri,
        code_challenge: challenge,
        state: 'xyz',
        decision: 'allow',
        workspaceId: DEMO_IDS.workspaceId,
        profileId: createdProfile.id,
      }),
    });
    expect(decisionRes.status).toBe(200);
    const decisionJson = (await decisionRes.json()) as { redirectTo: string };
    expect(decisionJson.redirectTo).toContain('code=');

    const agentsAfterOAuth = await fetch(`${baseUrl}/v1/agents?workspaceId=${DEMO_IDS.workspaceId}`, {
      headers: authHeaders,
    });
    const { agents: oauthAgents } = (await agentsAfterOAuth.json()) as {
      agents: Array<{ id: string; profile_id: string | null; status: string }>;
    };
    const oauthAgent = oauthAgents.find((a) => a.id === consentInfo.agentId);
    expect(oauthAgent?.status).toBe('active');
    expect(oauthAgent?.profile_id).toBe(createdProfile.id);

    // 8. Profile-side agentIds binding: re-attach createdAgent directly via PATCH /v1/profiles/:id
    const bindAgentsRes = await fetch(`${baseUrl}/v1/profiles/${createdProfile.id}`, {
      method: 'PATCH',
      headers: authHeaders,
      body: JSON.stringify({
        workspaceId: DEMO_IDS.workspaceId,
        agentIds: [createdAgent.id, consentInfo.agentId],
      }),
    });
    expect(bindAgentsRes.status).toBe(200);
    const bindJson = (await bindAgentsRes.json()) as { syncedAgentsCount: number };
    expect(bindJson.syncedAgentsCount).toBe(2);

    // 9. Workspace People / Members: add an approver, verify listing, and remove
    const memberEmail = `approver-${Date.now()}@example.com`;
    const addMemberRes = await fetch(`${baseUrl}/v1/workspaces/${DEMO_IDS.workspaceId}/members`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({
        email: memberEmail,
        displayName: 'Alex Approver',
        role: 'approver',
      }),
    });
    expect(addMemberRes.status).toBe(201);
    const { member } = (await addMemberRes.json()) as { member: { user_id: string; email: string; role: string } };
    expect(member.email).toBe(memberEmail);
    expect(member.role).toBe('approver');

    const listMembersRes = await fetch(`${baseUrl}/v1/workspaces/${DEMO_IDS.workspaceId}/members`, {
      headers: authHeaders,
    });
    expect(listMembersRes.status).toBe(200);
    const { members } = (await listMembersRes.json()) as { members: Array<{ user_id: string; email: string }> };
    expect(members.some((m) => m.user_id === member.user_id)).toBe(true);

    const removeMemberRes = await fetch(
      `${baseUrl}/v1/workspaces/${DEMO_IDS.workspaceId}/members/${member.user_id}`,
      {
        method: 'DELETE',
        headers: { Authorization: `Bearer ${humanToken}` },
      },
    );
    expect(removeMemberRes.status).toBe(200);

    // Cleanup test profile & agents
    const delRes = await fetch(`${baseUrl}/v1/profiles/${createdProfile.id}?workspaceId=${DEMO_IDS.workspaceId}`, {
      method: 'DELETE',
      headers: { Authorization: `Bearer ${humanToken}` },
    });
    expect(delRes.status).toBe(200);
  });

  it('seeds starter profiles once on workspace creation and keeps the list empty when all profiles are deleted', async () => {
    const loginRes = await fetch(`${baseUrl}/v1/auth/dev-session`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email: 'founder@glassgate.local' }),
    });
    const { token: humanToken } = (await loginRes.json()) as { token: string };
    const authHeaders = {
      'Content-Type': 'application/json',
      Authorization: `Bearer ${humanToken}`,
    };

    // Create a fresh workspace
    const wsRes = await fetch(`${baseUrl}/v1/workspaces`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({
        name: `Profile Delete Test ${Date.now()}`,
        slug: `profile-delete-${Date.now()}`,
        profile: 'personal',
      }),
    });
    expect(wsRes.status).toBe(201);
    const ws = (await wsRes.json()) as { id: string };

    // Starter profiles exist immediately after creation
    const listBefore = await fetch(`${baseUrl}/v1/profiles?workspaceId=${ws.id}`, {
      headers: authHeaders,
    });
    expect(listBefore.status).toBe(200);
    const { profiles: initial } = (await listBefore.json()) as {
      profiles: Array<{ id: string; name: string }>;
    };
    expect(initial.length).toBe(2);

    // Delete all profiles in the workspace
    for (const p of initial) {
      const delRes = await fetch(`${baseUrl}/v1/profiles/${p.id}?workspaceId=${ws.id}`, {
        method: 'DELETE',
        headers: { Authorization: `Bearer ${humanToken}` },
      });
      expect(delRes.status).toBe(200);
    }

    // Subsequent GET /v1/profiles and GET /v1/account/overview must NOT re-create starter profiles
    const listAfter = await fetch(`${baseUrl}/v1/profiles?workspaceId=${ws.id}`, {
      headers: authHeaders,
    });
    expect(listAfter.status).toBe(200);
    const { profiles: afterProfiles } = (await listAfter.json()) as {
      profiles: Array<{ id: string }>;
    };
    expect(afterProfiles).toEqual([]);

    const overviewAfter = await fetch(`${baseUrl}/v1/account/overview`, {
      headers: authHeaders,
    });
    expect(overviewAfter.status).toBe(200);
    const overview = (await overviewAfter.json()) as {
      workspaces: Array<{ id: string; profilesCount: number }>;
    };
    const targetSummary = overview.workspaces.find((w) => w.id === ws.id);
    expect(targetSummary?.profilesCount).toBe(0);
  });

  it('defaults newly connected apps to Off across existing profiles and active agents until explicitly granted', async () => {
    const loginRes = await fetch(`${baseUrl}/v1/auth/dev-session`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email: 'founder@glassgate.local' }),
    });
    const { token: humanToken } = (await loginRes.json()) as { token: string };
    const authHeaders = {
      'Content-Type': 'application/json',
      Authorization: `Bearer ${humanToken}`,
    };

    // 1. Create a fresh workspace (starter profiles View Only + Ask First are seeded)
    const wsRes = await fetch(`${baseUrl}/v1/workspaces`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({
        name: `Default Off App Test ${Date.now()}`,
        slug: `default-off-${Date.now()}`,
        profile: 'personal',
      }),
    });
    expect(wsRes.status).toBe(201);
    const ws = (await wsRes.json()) as { id: string };

    const profListRes = await fetch(`${baseUrl}/v1/profiles?workspaceId=${ws.id}`, {
      headers: authHeaders,
    });
    expect(profListRes.status).toBe(200);
    const { profiles: initialProfiles } = (await profListRes.json()) as {
      profiles: Array<{ id: string; name: string; base_preset: string; allowed_scopes: string[] }>;
    };
    const viewOnlyProfile = initialProfiles.find((p) => p.base_preset === 'read-only')!;
    const askFirstProfile = initialProfiles.find((p) => p.base_preset === 'balanced')!;
    expect(viewOnlyProfile).toBeTruthy();
    expect(askFirstProfile).toBeTruthy();

    // 2. Bind an active agent to Ask First BEFORE connecting the new app
    const agentRes = await fetch(`${baseUrl}/v1/agents`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({
        workspaceId: ws.id,
        name: `Pre-existing Agent ${Date.now()}`,
        clientType: 'claude',
        profileId: askFirstProfile.id,
      }),
    });
    expect(agentRes.status).toBe(201);
    const agent = (await agentRes.json()) as { id: string; accessToken: string };

    const mcpClient = new Client({ name: 'DefaultOffTestClient', version: '1.0.0' });
    const transport = new StreamableHTTPClientTransport(new URL(`${baseUrl}/mcp`), {
      requestInit: { headers: { Authorization: `Bearer ${agent.accessToken}` } },
    });
    await mcpClient.connect(transport);

    // 3. Connect a new app (GitHub) AFTER profiles & agents already exist
    const connRes = await fetch(`${baseUrl}/v1/connections`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({
        workspaceId: ws.id,
        provider: 'github',
        displayName: 'GitHub',
        credentialKind: 'oauth_token',
        allowedResources: ['glassgate/demo-repo'],
      }),
    });
    expect(connRes.status).toBe(201);
    const { connectionId: newConnId } = (await connRes.json()) as { connectionId: string };

    // 4. Both existing profiles must now explicitly include conn:<newConnId>:off
    const profAfterConnRes = await fetch(`${baseUrl}/v1/profiles?workspaceId=${ws.id}`, {
      headers: authHeaders,
    });
    const { profiles: afterProfiles } = (await profAfterConnRes.json()) as {
      profiles: Array<{ id: string; allowed_scopes: string[] }>;
    };
    for (const p of afterProfiles) {
      expect(p.allowed_scopes).toContain(`conn:${newConnId}:off`);
    }

    // 5. The existing agent MUST NOT be able to read from the newly connected app by default!
    const deniedRead = await mcpClient.callTool({
      name: 'github_read_file',
      arguments: { repo: 'glassgate/demo-repo', path: 'README.md' },
    });
    expect(deniedRead.isError).toBe(true);
    const deniedPayload = JSON.parse((deniedRead.content[0] as { text: string }).text) as { error: string };
    expect(deniedPayload.error).toBe('APP_DISABLED_FOR_AGENT:github');

    // 6. Owner explicitly grants Read access on Ask First profile
    const updatedAskFirst = afterProfiles.find((p) => p.id === askFirstProfile.id)!;
    const nextScopes = [
      ...updatedAskFirst.allowed_scopes.filter((s) => !s.startsWith(`conn:${newConnId}:`)),
      `conn:${newConnId}:read`,
    ];
    const grantRes = await fetch(`${baseUrl}/v1/profiles/${askFirstProfile.id}`, {
      method: 'PATCH',
      headers: authHeaders,
      body: JSON.stringify({
        workspaceId: ws.id,
        basePreset: 'custom',
        allowedScopes: nextScopes,
      }),
    });
    expect(grantRes.status).toBe(200);

    // 7. Now the agent can read GitHub, while View Only profile still has conn:<newConnId>:off
    const allowedRead = await mcpClient.callTool({
      name: 'github_read_file',
      arguments: { repo: 'glassgate/demo-repo', path: 'README.md' },
    });
    expect(allowedRead.isError).toBeFalsy();
    expect((allowedRead.content[0] as { text: string }).text).toContain('glassgate/demo-repo');

    const profFinalRes = await fetch(`${baseUrl}/v1/profiles?workspaceId=${ws.id}`, {
      headers: authHeaders,
    });
    const { profiles: finalProfiles } = (await profFinalRes.json()) as {
      profiles: Array<{ id: string; allowed_scopes: string[] }>;
    };
    const finalViewOnly = finalProfiles.find((p) => p.id === viewOnlyProfile.id)!;
    expect(finalViewOnly.allowed_scopes).toContain(`conn:${newConnId}:off`);

    await mcpClient.close();
  });

  it('connects an agent via OAuth consent without a profile (no access) and enforces zero access until a profile is assigned', async () => {
    const loginRes = await fetch(`${baseUrl}/v1/auth/dev-session`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email: 'founder@glassgate.local' }),
    });
    const { token: humanToken } = (await loginRes.json()) as { token: string };
    const authHeaders = {
      'Content-Type': 'application/json',
      Authorization: `Bearer ${humanToken}`,
    };

    // Create an isolated workspace with starter profiles and a connected app
    const wsRes = await fetch(`${baseUrl}/v1/workspaces`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({
        name: `No Profile Consent Test ${Date.now()}`,
        slug: `no-profile-consent-${Date.now()}`,
        profile: 'personal',
      }),
    });
    expect(wsRes.status).toBe(201);
    const ws = (await wsRes.json()) as { id: string };

    const profRes = await fetch(`${baseUrl}/v1/profiles?workspaceId=${ws.id}`, { headers: authHeaders });
    expect(profRes.status).toBe(200);
    const { profiles: wsProfiles } = (await profRes.json()) as {
      profiles: Array<{ id: string; name: string; base_preset: string }>;
    };
    const viewOnlyProfile = wsProfiles.find((p) => p.base_preset === 'read-only')!;
    expect(viewOnlyProfile).toBeTruthy();

    // 1. Account-level Harness DCR (/oauth/register) -> OAuth Consent with No profile (no access)
    const redirectUri = 'http://127.0.0.1:43219/callback';
    const dcrRes = await fetch(`${baseUrl}/oauth/register`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        client_name: `Zero Access Agent ${Date.now()}`,
        redirect_uris: [redirectUri],
        token_endpoint_auth_method: 'none',
      }),
    });
    expect(dcrRes.status).toBe(201);
    const dcr = (await dcrRes.json()) as { client_id: string };

    const infoBeforeRes = await fetch(
      `${baseUrl}/v1/oauth/consent/info?client_id=${encodeURIComponent(dcr.client_id)}&redirect_uri=${encodeURIComponent(redirectUri)}&workspaceId=${encodeURIComponent(ws.id)}`,
      { headers: authHeaders },
    );
    expect(infoBeforeRes.status).toBe(200);
    const infoBefore = (await infoBeforeRes.json()) as {
      isHarness: boolean;
      harnessId: string;
      currentHasBinding: boolean;
      profiles: Array<{ id: string }>;
    };
    expect(infoBefore.isHarness).toBe(true);
    expect(infoBefore.currentHasBinding).toBe(false);

    const { verifier, challenge } = createPkce();
    const decRes = await fetch(`${baseUrl}/v1/oauth/consent/decision`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({
        client_id: dcr.client_id,
        redirect_uri: redirectUri,
        code_challenge: challenge,
        state: 'no-prof-1',
        decision: 'allow',
        routingMode: 'pinned',
        activeWorkspaceId: ws.id,
        bindings: [
          {
            workspaceId: ws.id,
            profileId: null,
            preset: 'custom',
            grantedScopes: [],
            memoryRouting: { mode: 'none', vaults: [], defaultWriteVaultId: null },
            allowAccessRequests: false,
          },
        ],
      }),
    });
    expect(decRes.status).toBe(200);
    const decJson = (await decRes.json()) as { redirectTo: string };
    const code = new URL(decJson.redirectTo).searchParams.get('code');
    expect(code).toBeTruthy();

    // 2. Exchange authorization code for OAuth token
    const tokRes = await fetch(`${baseUrl}/oauth/token`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        grant_type: 'authorization_code',
        client_id: dcr.client_id,
        redirect_uri: redirectUri,
        code,
        code_verifier: verifier,
      }),
    });
    expect(tokRes.status).toBe(200);
    const tok = (await tokRes.json()) as { access_token: string; scope?: string };
    expect(tok.access_token).toBeTruthy();
    expect(tok.scope).toBeUndefined();

    // 3. Re-querying consent info reflects the no-profile / no-access state
    const infoAfterRes = await fetch(
      `${baseUrl}/v1/oauth/consent/info?client_id=${encodeURIComponent(dcr.client_id)}&redirect_uri=${encodeURIComponent(redirectUri)}&workspaceId=${encodeURIComponent(ws.id)}`,
      { headers: authHeaders },
    );
    expect(infoAfterRes.status).toBe(200);
    const infoAfter = (await infoAfterRes.json()) as {
      currentHasBinding: boolean;
      currentProfileId: string | null;
      currentPreset: string;
      currentAllowedScopes: string[];
      currentMemoryRouting: { mode: string } | null;
    };
    expect(infoAfter.currentHasBinding).toBe(true);
    expect(infoAfter.currentProfileId).toBeNull();
    expect(infoAfter.currentPreset).toBe('custom');
    expect(infoAfter.currentAllowedScopes).toEqual([]);
    expect(infoAfter.currentMemoryRouting?.mode).toBe('none');

    // 4. Connect over MCP — handshake succeeds, but agent has ZERO access (no apps, memory, skills, or request_access)
    const mcpClient = new Client({ name: 'NoProfileMcpTest', version: '1.0.0' });
    const transport = new StreamableHTTPClientTransport(new URL(`${baseUrl}/mcp`), {
      requestInit: { headers: { Authorization: `Bearer ${tok.access_token}` } },
    });
    await mcpClient.connect(transport);

    const listed = await mcpClient.listTools();
    const toolNames = listed.tools.map((t) => t.name);
    expect(toolNames).not.toContain('request_access');

    const ctxRes = await mcpClient.callTool({ name: 'glassgate_context', arguments: {} });
    expect(ctxRes.isError).toBeFalsy();
    const ctxData = JSON.parse((ctxRes.content[0] as { text: string }).text) as {
      profile: { id: string | null; name: string | null; preset: string };
      capabilities: {
        mcpTools: boolean;
        memoryRead: boolean;
        memoryPropose: boolean;
        memoryWrite: boolean;
        skillsRead: boolean;
        requestAccess: boolean;
      };
      memoryRouting: { mode: string; vaults: unknown[] };
      connectedServices: unknown[];
      availableFederatedToolsCount: number;
    };
    expect(ctxData.profile).toEqual({ id: null, name: null, preset: 'custom' });
    expect(ctxData.capabilities).toEqual({
      mcpTools: false,
      memoryRead: false,
      memoryPropose: false,
      memoryWrite: false,
      skillsRead: false,
      handoffsEnabled: false,
      handoffMode: 'off',
      requestAccess: false,
    });
    expect(ctxData.memoryRouting.mode).toBe('none');
    expect(ctxData.memoryRouting.vaults).toEqual([]);
    expect(ctxData.connectedServices).toEqual([]);
    expect(ctxData.availableFederatedToolsCount).toBe(0);

    const memDenied = await mcpClient.callTool({
      name: 'memory_search',
      arguments: { query: 'anything' },
    });
    expect(memDenied.isError).toBe(true);
    expect((memDenied.content[0] as { text: string }).text).toContain('MEMORY_ROUTING_DENIED');

    const skillDenied = await mcpClient.callTool({ name: 'skill_list', arguments: {} });
    expect(skillDenied.isError).toBe(true);
    expect((skillDenied.content[0] as { text: string }).text).toContain('MISSING_SCOPE:skills:read');

    const searchCap = await mcpClient.callTool({ name: 'search_capabilities', arguments: { query: '' } });
    expect(searchCap.isError).toBeFalsy();
    const searchData = JSON.parse((searchCap.content[0] as { text: string }).text) as {
      capabilities: unknown[];
      totalAvailableTools: number;
    };
    expect(searchData.capabilities).toEqual([]);
    expect(searchData.totalAvailableTools).toBe(0);

    // 5. Assign a profile later via PUT /v1/harnesses/:id/bindings/:workspaceId -> access turns on immediately
    const assignRes = await fetch(`${baseUrl}/v1/harnesses/${infoBefore.harnessId}/bindings/${ws.id}`, {
      method: 'PUT',
      headers: authHeaders,
      body: JSON.stringify({
        profileId: viewOnlyProfile.id,
        preset: 'read-only',
        enabled: true,
      }),
    });
    expect(assignRes.status).toBe(200);

    const ctxAfterAssign = await mcpClient.callTool({ name: 'glassgate_context', arguments: {} });
    const ctxAfterAssignData = JSON.parse((ctxAfterAssign.content[0] as { text: string }).text) as {
      profile: { id: string | null; name: string | null };
      capabilities: { mcpTools: boolean; memoryRead: boolean; skillsRead: boolean };
    };
    expect(ctxAfterAssignData.profile.id).toBe(viewOnlyProfile.id);
    expect(ctxAfterAssignData.capabilities.mcpTools).toBe(true);
    expect(ctxAfterAssignData.capabilities.memoryRead).toBe(true);
    expect(ctxAfterAssignData.capabilities.skillsRead).toBe(true);

    // 6. Remove profile back to no access via PUT /v1/harnesses/:id/bindings/:workspaceId -> fails closed immediately
    const unassignRes = await fetch(`${baseUrl}/v1/harnesses/${infoBefore.harnessId}/bindings/${ws.id}`, {
      method: 'PUT',
      headers: authHeaders,
      body: JSON.stringify({
        profileId: null,
        preset: 'custom',
        allowedScopes: [],
        enabled: true,
      }),
    });
    expect(unassignRes.status).toBe(200);

    const ctxAfterUnassign = await mcpClient.callTool({ name: 'glassgate_context', arguments: {} });
    const ctxAfterUnassignData = JSON.parse((ctxAfterUnassign.content[0] as { text: string }).text) as {
      profile: { id: string | null };
      capabilities: { mcpTools: boolean; memoryRead: boolean; skillsRead: boolean; requestAccess: boolean };
      memoryRouting: { mode: string };
    };
    expect(ctxAfterUnassignData.profile.id).toBeNull();
    expect(ctxAfterUnassignData.capabilities.mcpTools).toBe(false);
    expect(ctxAfterUnassignData.capabilities.memoryRead).toBe(false);
    expect(ctxAfterUnassignData.capabilities.skillsRead).toBe(false);
    expect(ctxAfterUnassignData.capabilities.requestAccess).toBe(false);
    expect(ctxAfterUnassignData.memoryRouting.mode).toBe('none');

    await mcpClient.close();

    // 7. Legacy workspace-pinned DCR (/w/:workspaceId/oauth/register) with grantedScopes: [] must NOT fall back to default scopes
    const legacyDcrRes = await fetch(`${baseUrl}/w/${ws.id}/oauth/register`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        client_name: `Legacy Zero Access ${Date.now()}`,
        redirect_uris: [redirectUri],
        token_endpoint_auth_method: 'none',
      }),
    });
    expect(legacyDcrRes.status).toBe(201);
    const legacyDcr = (await legacyDcrRes.json()) as { client_id: string };
    const legacyPkce = createPkce();

    const legacyDecRes = await fetch(`${baseUrl}/v1/oauth/consent/decision`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({
        client_id: legacyDcr.client_id,
        redirect_uri: redirectUri,
        code_challenge: legacyPkce.challenge,
        state: 'legacy-no-prof',
        decision: 'allow',
        workspaceId: ws.id,
        profileId: null,
        preset: 'custom',
        grantedScopes: [],
      }),
    });
    expect(legacyDecRes.status).toBe(200);
    const legacyCode = new URL(((await legacyDecRes.json()) as { redirectTo: string }).redirectTo).searchParams.get(
      'code',
    );
    expect(legacyCode).toBeTruthy();

    const legacyTokRes = await fetch(`${baseUrl}/oauth/token`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        grant_type: 'authorization_code',
        client_id: legacyDcr.client_id,
        redirect_uri: redirectUri,
        code: legacyCode,
        code_verifier: legacyPkce.verifier,
      }),
    });
    expect(legacyTokRes.status).toBe(200);
    const legacyTok = (await legacyTokRes.json()) as { access_token: string; scope?: string };
    expect(legacyTok.scope).toBeUndefined();

    const legacyMcp = new Client({ name: 'LegacyNoProfileTest', version: '1.0.0' });
    const legacyTransport = new StreamableHTTPClientTransport(new URL(`${baseUrl}/w/${ws.id}/mcp`), {
      requestInit: { headers: { Authorization: `Bearer ${legacyTok.access_token}` } },
    });
    await legacyMcp.connect(legacyTransport);
    const legacyCtx = await legacyMcp.callTool({ name: 'glassgate_context', arguments: {} });
    const legacyCtxData = JSON.parse((legacyCtx.content[0] as { text: string }).text) as {
      profile: { id: string | null };
      capabilities: { mcpTools: boolean; memoryRead: boolean; skillsRead: boolean; requestAccess: boolean };
      memoryRouting: { mode: string };
    };
    expect(legacyCtxData.profile.id).toBeNull();
    expect(legacyCtxData.capabilities).toMatchObject({
      mcpTools: false,
      memoryRead: false,
      skillsRead: false,
      requestAccess: false,
    });
    expect(legacyCtxData.memoryRouting.mode).toBe('none');
    await legacyMcp.close();
  });
});
