import crypto from 'node:crypto';
import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import type { Pool } from 'pg';
import { createPgPool, runMigrations, seedSyntheticDemo, withWorkspaceTransaction } from '@glassgate/database';
import { generateOpaqueToken, hashToken } from '@glassgate/auth';
import { buildApp } from '../../apps/api/src/app.js';

const TEST_DB_URL = process.env.DATABASE_URL ?? 'postgresql://postgres:postgres@localhost:5432/glassgate_test';

function createPkce() {
  const verifier = crypto.randomBytes(32).toString('base64url');
  const challenge = crypto.createHash('sha256').update(verifier).digest('base64url');
  return { verifier, challenge };
}

function parseMcpToolJson(rawText: string): Record<string, unknown> {
  // StreamableHTTP may return JSON or SSE `data: {...}` lines
  const lines = rawText
    .split('\n')
    .map((l) => l.trim())
    .filter((l) => l.startsWith('data:'));
  const payload = lines.length > 0 ? lines[lines.length - 1]!.slice(5).trim() : rawText;
  const rpc = JSON.parse(payload) as {
    result?: { content?: Array<{ text?: string }>; isError?: boolean };
  };
  const text = rpc.result?.content?.[0]?.text ?? '{}';
  return JSON.parse(text) as Record<string, unknown>;
}

describe('Account-Level Harnesses (Claude / Gemini / Grok), Multi-Space Context Switching & Per-Space Firewalls', () => {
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

  async function oauthConnectHarness(opts: {
    clientName: string;
    sessionToken: string;
    activeWorkspaceId: string;
    routingMode: 'follow_user' | 'pinned';
    bindings: Array<{ workspaceId: string; profileId: string }>;
  }) {
    const redirectUri = 'http://127.0.0.1:9876/callback';
    const dcrRes = await fetch(`${baseUrl}/oauth/register`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        client_name: opts.clientName,
        redirect_uris: [redirectUri],
        token_endpoint_auth_method: 'none',
      }),
    });
    expect(dcrRes.status).toBe(201);
    const dcr = (await dcrRes.json()) as { client_id: string; harness_id: string };
    expect(dcr.harness_id).toBeTruthy();

    const infoRes = await fetch(
      `${baseUrl}/v1/oauth/consent/info?client_id=${encodeURIComponent(dcr.client_id)}&redirect_uri=${encodeURIComponent(redirectUri)}`,
      { headers: { Authorization: `Bearer ${opts.sessionToken}` } },
    );
    expect(infoRes.status).toBe(200);
    const info = (await infoRes.json()) as {
      isHarness: boolean;
      workspaceDetails: Record<string, unknown>;
    };
    expect(info.isHarness).toBe(true);
    expect(info.workspaceDetails[opts.activeWorkspaceId]).toBeTruthy();

    const pkce = createPkce();
    const decRes = await fetch(`${baseUrl}/v1/oauth/consent/decision`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${opts.sessionToken}`,
      },
      body: JSON.stringify({
        client_id: dcr.client_id,
        redirect_uri: redirectUri,
        code_challenge: pkce.challenge,
        state: 's1',
        decision: 'allow',
        harnessName: opts.clientName,
        routingMode: opts.routingMode,
        activeWorkspaceId: opts.activeWorkspaceId,
        bindings: opts.bindings,
      }),
    });
    expect(decRes.status).toBe(200);
    const dec = (await decRes.json()) as { redirectTo: string };
    const code = new URL(dec.redirectTo).searchParams.get('code')!;

    const tokRes = await fetch(`${baseUrl}/oauth/token`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        grant_type: 'authorization_code',
        code,
        redirect_uri: redirectUri,
        client_id: dcr.client_id,
        code_verifier: pkce.verifier,
      }).toString(),
    });
    expect(tokRes.status).toBe(200);
    const tok = (await tokRes.json()) as { access_token: string };
    return { harnessId: dcr.harness_id, accessToken: tok.access_token };
  }

  async function callMcp(token: string, toolName: string, args: Record<string, unknown> = {}, endpoint = '/mcp') {
    return fetch(`${baseUrl}${endpoint}`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Accept: 'application/json, text/event-stream',
        Authorization: `Bearer ${token}`,
      },
      body: JSON.stringify({
        jsonrpc: '2.0',
        id: Math.floor(Math.random() * 10000),
        method: 'tools/call',
        params: { name: toolName, arguments: args },
      }),
    });
  }

  it('connects Claude, Gemini, and Grok once via /mcp, switches Spaces dynamically, and fails closed on unadmitted Spaces', async () => {
    // 1. Create a fresh user with two Spaces: Work & Personal
    const suffix = Date.now();
    const userRes = await pool.query<{ id: string }>(
      `INSERT INTO users (email, display_name) VALUES ($1, 'Multi-Model User') RETURNING id`,
      [`multi-${suffix}@example.com`],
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

    const workRes = await fetch(`${baseUrl}/v1/workspaces`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({ name: 'Work Space', slug: `work-${suffix}`, profile: 'work' }),
    });
    expect(workRes.status).toBe(201);
    const workWs = (await workRes.json()) as { id: string };

    const personalRes = await fetch(`${baseUrl}/v1/workspaces`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({ name: 'Personal Space', slug: `personal-${suffix}`, profile: 'personal' }),
    });
    expect(personalRes.status).toBe(201);
    const personalWs = (await personalRes.json()) as { id: string };

    // Load starter profiles & add a distinct skill in each Space
    const [workProfsRes, personalProfsRes] = await Promise.all([
      fetch(`${baseUrl}/v1/profiles?workspaceId=${workWs.id}`, { headers: authHeaders }),
      fetch(`${baseUrl}/v1/profiles?workspaceId=${personalWs.id}`, { headers: authHeaders }),
    ]);
    const workProfs = ((await workProfsRes.json()) as { profiles: Array<{ id: string; base_preset: string }> }).profiles;
    const personalProfs = ((await personalProfsRes.json()) as { profiles: Array<{ id: string; base_preset: string }> }).profiles;

    const workReadOnlyId = workProfs.find((p) => p.base_preset === 'read-only')!.id;
    const personalBalancedId = personalProfs.find((p) => p.base_preset === 'balanced')!.id;

    await fetch(`${baseUrl}/v1/skills`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({
        workspaceId: workWs.id,
        slug: 'work-playbook',
        name: 'Work Playbook',
        description: 'Work-only deployment checklist',
        skillMarkdown: '# Work Playbook\nFollow enterprise review steps.',
      }),
    });
    await fetch(`${baseUrl}/v1/skills`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({
        workspaceId: personalWs.id,
        slug: 'personal-playbook',
        name: 'Personal Playbook',
        description: 'Personal notes workflow',
        skillMarkdown: '# Personal Playbook\nOrganize personal tasks.',
      }),
    });

    // 2. Connect Claude, Grok (admitted to Work + Personal) and Gemini (admitted ONLY to Work)
    const claude = await oauthConnectHarness({
      clientName: 'Claude Desktop',
      sessionToken,
      activeWorkspaceId: workWs.id,
      routingMode: 'follow_user',
      bindings: [
        { workspaceId: workWs.id, profileId: workReadOnlyId },
        { workspaceId: personalWs.id, profileId: personalBalancedId },
      ],
    });
    const grok = await oauthConnectHarness({
      clientName: 'Grok',
      sessionToken,
      activeWorkspaceId: workWs.id,
      routingMode: 'follow_user',
      bindings: [
        { workspaceId: workWs.id, profileId: workReadOnlyId },
        { workspaceId: personalWs.id, profileId: personalBalancedId },
      ],
    });
    const gemini = await oauthConnectHarness({
      clientName: 'Gemini CLI',
      sessionToken,
      activeWorkspaceId: workWs.id,
      routingMode: 'follow_user',
      bindings: [{ workspaceId: workWs.id, profileId: workReadOnlyId }],
    });

    // 3. While active Space is Work: all 3 see Work Space + View Only + work-playbook
    for (const app of [claude, grok, gemini]) {
      const ctxRes = await callMcp(app.accessToken, 'glassgate_context');
      expect(ctxRes.status).toBe(200);
      const ctx = parseMcpToolJson(await ctxRes.text()) as {
        workspace: { id: string; name: string };
        profile: { preset: string };
        capabilities: { memoryPropose: boolean };
      };
      expect(ctx.workspace.id).toBe(workWs.id);
      expect(ctx.profile.preset).toBe('read-only');
      expect(ctx.capabilities.memoryPropose).toBe(false);

      const skRes = await callMcp(app.accessToken, 'skill_list');
      const skText = await skRes.text();
      expect(skText).toContain('work-playbook');
      expect(skText).not.toContain('personal-playbook');
    }

    // Also verify follow_user token cannot be used on pinned /w/:workspaceId/mcp endpoint
    const pinnedReject = await callMcp(claude.accessToken, 'glassgate_context', {}, `/w/${workWs.id}/mcp`);
    expect(pinnedReject.status).toBe(403);

    // 4. Switch user's active Space to Personal (zero token re-issuance!)
    const switchRes = await fetch(`${baseUrl}/v1/users/me/active-workspace`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({ workspaceId: personalWs.id }),
    });
    expect(switchRes.status).toBe(200);
    const switchJson = (await switchRes.json()) as { affectedHarnessesCount: number };
    expect(switchJson.affectedHarnessesCount).toBe(3);

    // Claude & Grok immediately operate in Personal Space with Ask First (balanced) profile
    for (const app of [claude, grok]) {
      const ctxRes = await callMcp(app.accessToken, 'glassgate_context');
      expect(ctxRes.status).toBe(200);
      const ctx = parseMcpToolJson(await ctxRes.text()) as {
        workspace: { id: string };
        profile: { preset: string };
        capabilities: { memoryPropose: boolean };
      };
      expect(ctx.workspace.id).toBe(personalWs.id);
      expect(ctx.profile.preset).toBe('balanced');
      expect(ctx.capabilities.memoryPropose).toBe(true);

      const skRes = await callMcp(app.accessToken, 'skill_list');
      const skText = await skRes.text();
      expect(skText).toContain('personal-playbook');
      expect(skText).not.toContain('work-playbook');
    }

    // Gemini was NEVER admitted to Personal Space -> must fail closed with 403 NO_WORKSPACE_BINDING
    const geminiPersonalRes = await callMcp(gemini.accessToken, 'glassgate_context');
    expect(geminiPersonalRes.status).toBe(403);
    const geminiErr = (await geminiPersonalRes.json()) as { code: string };
    expect(geminiErr.code).toBe('NO_WORKSPACE_BINDING');

    // 5. Pin Grok back to Work Space while Claude stays in Personal Space
    const pinGrokRes = await fetch(`${baseUrl}/v1/harnesses/${grok.harnessId}`, {
      method: 'PATCH',
      headers: authHeaders,
      body: JSON.stringify({ routingMode: 'pinned', activeWorkspaceId: workWs.id }),
    });
    expect(pinGrokRes.status).toBe(200);

    const grokPinnedCtx = parseMcpToolJson(await (await callMcp(grok.accessToken, 'glassgate_context')).text()) as {
      workspace: { id: string };
    };
    expect(grokPinnedCtx.workspace.id).toBe(workWs.id);

    const claudeStillPersonalCtx = parseMcpToolJson(
      await (await callMcp(claude.accessToken, 'glassgate_context')).text(),
    ) as { workspace: { id: string } };
    expect(claudeStillPersonalCtx.workspace.id).toBe(personalWs.id);

    // 6. Verify PostgreSQL FORCE RLS on harness_workspace_bindings isolates Work vs Personal
    const crossWsBindingsCount = await withWorkspaceTransaction(
      pool,
      personalWs.id,
      async (client) => {
        const r = await client.query('SELECT id FROM harness_workspace_bindings WHERE workspace_id = $1', [
          workWs.id,
        ]);
        return r.rowCount ?? 0;
      },
      { role: 'glassgate_app' },
    );
    expect(crossWsBindingsCount).toBe(0);

    // 7. Revoking Grok globally blocks it everywhere immediately
    const revokeRes = await fetch(`${baseUrl}/v1/harnesses/${grok.harnessId}/revoke`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({}),
    });
    expect(revokeRes.status).toBe(200);

    const grokAfterRevoke = await callMcp(grok.accessToken, 'glassgate_context');
    expect(grokAfterRevoke.status).toBe(401);
  });
});
