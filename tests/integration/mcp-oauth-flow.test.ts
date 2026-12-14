import crypto from 'node:crypto';
import http from 'node:http';
import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import type { Pool } from 'pg';
import { createPgPool, runMigrations, seedSyntheticDemo } from '@glassgate/database';
import { generateOpaqueToken, hashToken } from '@glassgate/auth';
import { buildApp } from '../../apps/api/src/app.js';

const TEST_DB_URL = process.env.DATABASE_URL ?? 'postgresql://postgres:postgres@localhost:5432/glassgate_test';

function sha256Base64Url(input: string): string {
  return crypto.createHash('sha256').update(input).digest('base64url');
}

describe('MCP OAuth 2.1 Discovery, Form-Encoded Token Exchange & Space Scoping', () => {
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

  it('completes OAuth 2.1 + PKCE with form-urlencoded token exchange and binds to user space', async () => {
    // Create a distinct non-demo user with their own Space (not a member of 20000000-...0001)
    const email = `mcp-user-${Date.now()}@example.com`;
    const userRes = await pool.query<{ id: string }>(
      `INSERT INTO users (email, display_name) VALUES ($1, 'MCP User') RETURNING id`,
      [email],
    );
    const userId = userRes.rows[0]!.id;
    const wsRes = await pool.query<{ id: string }>(
      `INSERT INTO workspaces (slug, name) VALUES ($1, 'My Private Space') RETURNING id`,
      [`private-space-${Date.now()}`],
    );
    const spaceId = wsRes.rows[0]!.id;
    await pool.query(`INSERT INTO workspace_members (workspace_id, user_id, role) VALUES ($1, $2, 'owner')`, [
      spaceId,
      userId,
    ]);
    const sessionToken = generateOpaqueToken('gg_hs');
    await pool.query(
      `INSERT INTO human_sessions (user_id, token_hash, step_up_verified_at, expires_at)
       VALUES ($1, $2, now(), now() + interval '1 day')`,
      [userId, hashToken(sessionToken)],
    );

    // 1. Unauthenticated /w/:spaceId/mcp returns 401 with space-scoped resource_metadata
    const unauthMcp = await fetch(`${baseUrl}/w/${spaceId}/mcp`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'initialize' }),
    });
    expect(unauthMcp.status).toBe(401);
    const wwwAuth = unauthMcp.headers.get('www-authenticate') ?? '';
    expect(wwwAuth).toContain(`/.well-known/oauth-protected-resource/w/${spaceId}/mcp`);

    // 2. Protected Resource & Authorization Server Metadata
    const prmRes = await fetch(`${baseUrl}/.well-known/oauth-protected-resource/w/${spaceId}/mcp`);
    expect(prmRes.status).toBe(200);
    const prm = (await prmRes.json()) as { resource: string; authorization_servers: string[] };
    expect(prm.resource).toContain(`/w/${spaceId}/mcp`);

    // 3. Dynamic Client Registration at root /oauth/register (unauthenticated, no workspace_id)
    const regRes = await fetch(`${baseUrl}/oauth/register`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        client_name: 'Claude Test Client',
        client_type: 'claude',
        redirect_uris: ['http://127.0.0.1:9999/callback'],
        token_endpoint_auth_method: 'none',
      }),
    });
    expect(regRes.status).toBe(201);
    const reg = (await regRes.json()) as { client_id: string };
    expect(reg.client_id).toMatch(/^gg_cid_/);

    // 4. Consent info works for non-demo user and offers their own Space
    const codeVerifier = 'test-pkce-code-verifier-with-enough-entropy-123456';
    const codeChallenge = sha256Base64Url(codeVerifier);
    const infoRes = await fetch(
      `${baseUrl}/v1/oauth/consent/info?client_id=${encodeURIComponent(reg.client_id)}&redirect_uri=${encodeURIComponent('http://127.0.0.1:9999/callback')}`,
      { headers: { Authorization: `Bearer ${sessionToken}` } },
    );
    expect(infoRes.status).toBe(200);
    const info = (await infoRes.json()) as {
      workspaceId: string;
      canSelectWorkspace: boolean;
      profiles: Array<{ id: string; base_preset: string }>;
    };
    expect(info.workspaceId).toBe(spaceId);
    expect(info.canSelectWorkspace).toBe(true);
    const balancedProfile = info.profiles.find((p) => p.base_preset === 'balanced') ?? info.profiles[0]!;

    // 5. Consent decision moves pending client into user's Space and returns auth code
    const decRes = await fetch(`${baseUrl}/v1/oauth/consent/decision`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${sessionToken}` },
      body: JSON.stringify({
        client_id: reg.client_id,
        redirect_uri: 'http://127.0.0.1:9999/callback',
        code_challenge: codeChallenge,
        state: 'xyz',
        decision: 'allow',
        workspaceId: spaceId,
        profileId: balancedProfile.id,
      }),
    });
    expect(decRes.status).toBe(200);
    const dec = (await decRes.json()) as { redirectTo: string };
    const authCode = new URL(dec.redirectTo).searchParams.get('code');
    expect(authCode).toMatch(/^gg_code_/);

    // 6. Token exchange via standard application/x-www-form-urlencoded
    const formBody = new URLSearchParams({
      grant_type: 'authorization_code',
      code: authCode!,
      redirect_uri: 'http://127.0.0.1:9999/callback',
      client_id: reg.client_id,
      code_verifier: codeVerifier,
    });
    const tokRes = await fetch(`${baseUrl}/oauth/token`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: formBody.toString(),
    });
    expect(tokRes.status).toBe(200);
    const tok = (await tokRes.json()) as { access_token: string; token_type: string; scope: string };
    expect(tok.access_token).toMatch(/^gg_ag_/);
    expect(tok.scope).toContain('memory:propose');

    // 7. Call /w/:spaceId/mcp tools/list succeeds
    const mcpRes = await fetch(`${baseUrl}/w/${spaceId}/mcp`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Accept: 'application/json, text/event-stream',
        Authorization: `Bearer ${tok.access_token}`,
      },
      body: JSON.stringify({ jsonrpc: '2.0', id: 2, method: 'tools/list', params: {} }),
    });
    expect(mcpRes.status).toBe(200);
    const mcpText = await mcpRes.text();
    expect(mcpText).toContain('memory_core');
    expect(mcpText).toContain('memory_extract');

    // 8. Cross-space MCP call fails closed with 403
    const wrongSpaceRes = await fetch(`${baseUrl}/w/20000000-0000-4000-8000-000000000001/mcp`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Accept: 'application/json, text/event-stream',
        Authorization: `Bearer ${tok.access_token}`,
      },
      body: JSON.stringify({ jsonrpc: '2.0', id: 3, method: 'tools/list', params: {} }),
    });
    expect(wrongSpaceRes.status).toBe(403);

    // 9. Another user requesting consent info for this now-active client receives CLIENT_WORKSPACE_MISMATCH (403)
    const otherEmail = `other-user-${Date.now()}@example.com`;
    const otherUserRes = await pool.query<{ id: string }>(
      `INSERT INTO users (email, display_name) VALUES ($1, 'Other User') RETURNING id`,
      [otherEmail],
    );
    const otherSessionToken = generateOpaqueToken('gg_hs');
    await pool.query(
      `INSERT INTO human_sessions (user_id, token_hash, step_up_verified_at, expires_at)
       VALUES ($1, $2, now(), now() + interval '1 day')`,
      [otherUserRes.rows[0]!.id, hashToken(otherSessionToken)],
    );
    const mismatchRes = await fetch(
      `${baseUrl}/v1/oauth/consent/info?client_id=${encodeURIComponent(reg.client_id)}&redirect_uri=${encodeURIComponent('http://127.0.0.1:9999/callback')}`,
      { headers: { Authorization: `Bearer ${otherSessionToken}` } },
    );
    expect(mismatchRes.status).toBe(403);
    const mismatchBody = (await mismatchRes.json()) as { code: string; details?: { canReturnToApp?: boolean } };
    expect(mismatchBody.code).toBe('CLIENT_WORKSPACE_MISMATCH');
    expect(mismatchBody.details?.canReturnToApp).toBe(true);

    const missingRes = await fetch(
      `${baseUrl}/v1/oauth/consent/info?client_id=gg_cid_does_not_exist`,
      { headers: { Authorization: `Bearer ${otherSessionToken}` } },
    );
    expect(missingRes.status).toBe(404);
  });

  it('allows non-credentialed CORS for browser-based MCP clients (e.g. MCP Inspector) on public OAuth and MCP endpoints', async () => {
    const inspectorOrigin = 'http://127.0.0.1:6274';

    const tokenPreflight = await fetch(`${baseUrl}/oauth/token`, {
      method: 'OPTIONS',
      headers: {
        Origin: inspectorOrigin,
        'Access-Control-Request-Method': 'POST',
        'Access-Control-Request-Headers': 'content-type,mcp-protocol-version',
      },
    });
    expect(tokenPreflight.status).toBe(204);
    expect(tokenPreflight.headers.get('access-control-allow-origin')).toBe(inspectorOrigin);
    expect(tokenPreflight.headers.get('access-control-allow-credentials')).toBeNull();
    expect(tokenPreflight.headers.get('access-control-expose-headers')).toContain('WWW-Authenticate');

    const unauthMcp = await fetch(`${baseUrl}/mcp`, {
      method: 'POST',
      headers: {
        Origin: inspectorOrigin,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'initialize' }),
    });
    expect(unauthMcp.status).toBe(401);
    expect(unauthMcp.headers.get('access-control-allow-origin')).toBe(inspectorOrigin);
    expect(unauthMcp.headers.get('access-control-expose-headers')).toContain('WWW-Authenticate');

    const privateRoute = await fetch(`${baseUrl}/v1/auth/me`, {
      method: 'GET',
      headers: { Origin: inspectorOrigin },
    });
    expect(privateRoute.headers.get('access-control-allow-origin')).toBeNull();
  });

  it('supports server-side CIMD clients across multiple workspaces without client_id collision and enforces redirect_uri + revocation', async () => {
    // 1. Authorization server metadata advertises CIMD support
    const asMetaRes = await fetch(`${baseUrl}/.well-known/oauth-authorization-server`);
    expect(asMetaRes.status).toBe(200);
    const asMeta = (await asMetaRes.json()) as { client_id_metadata_document_supported?: boolean };
    expect(asMeta.client_id_metadata_document_supported).toBe(true);

    // 2. Host a mock CIMD metadata document representing a shared MCP client (e.g. Claude / Cursor)
    let cimdPort = 0;
    const cimdRedirectUri = 'http://127.0.0.1:9876/callback';
    const cimdServer = http.createServer((req, res) => {
      if (req.url === '/oauth/client.json') {
        res.writeHead(200, {
          'Content-Type': 'application/json',
          'Cache-Control': 'public, max-age=120',
        });
        res.end(
          JSON.stringify({
            client_id: `http://127.0.0.1:${cimdPort}/oauth/client.json`,
            client_name: 'CIMD Desktop Client',
            redirect_uris: [cimdRedirectUri],
            grant_types: ['authorization_code', 'refresh_token'],
            response_types: ['code'],
            token_endpoint_auth_method: 'none',
          }),
        );
        return;
      }
      res.writeHead(404).end();
    });
    await new Promise<void>((resolve) => {
      cimdServer.listen(0, '127.0.0.1', () => {
        cimdPort = (cimdServer.address() as { port: number }).port;
        resolve();
      });
    });

    const cimdClientId = `http://127.0.0.1:${cimdPort}/oauth/client.json`;

    async function createUserWithSpace(tag: string) {
      const uRes = await pool.query<{ id: string }>(
        `INSERT INTO users (email, display_name) VALUES ($1, $2) RETURNING id`,
        [`cimd-${tag}-${Date.now()}@example.com`, `CIMD User ${tag}`],
      );
      const userId = uRes.rows[0]!.id;
      const wRes = await pool.query<{ id: string }>(
        `INSERT INTO workspaces (slug, name) VALUES ($1, $2) RETURNING id`,
        [`cimd-space-${tag}-${Date.now()}`, `CIMD Space ${tag}`],
      );
      const workspaceId = wRes.rows[0]!.id;
      await pool.query(
        `INSERT INTO workspace_members (workspace_id, user_id, role) VALUES ($1, $2, 'owner')`,
        [workspaceId, userId],
      );
      const sessionToken = generateOpaqueToken('gg_hs');
      await pool.query(
        `INSERT INTO human_sessions (user_id, token_hash, step_up_verified_at, expires_at)
         VALUES ($1, $2, now(), now() + interval '1 day')`,
        [userId, hashToken(sessionToken)],
      );
      return { userId, workspaceId, sessionToken };
    }

    try {
      const userA = await createUserWithSpace('a');
      const userB = await createUserWithSpace('b');

      // Deny path: mismatched redirect_uri fails closed at /oauth/authorize
      const badRedirectRes = await fetch(
        `${baseUrl}/oauth/authorize?response_type=code&client_id=${encodeURIComponent(cimdClientId)}&redirect_uri=${encodeURIComponent('http://127.0.0.1:9999/evil')}&code_challenge=abc123&code_challenge_method=S256`,
        { redirect: 'manual' },
      );
      expect(badRedirectRes.status).toBe(400);

      // Authorize the exact same CIMD client_id in both Workspace A and Workspace B
      async function completeCimdFlow(user: { workspaceId: string; sessionToken: string }) {
        const verifier = `cimd-pkce-verifier-${crypto.randomBytes(16).toString('hex')}`;
        const challenge = sha256Base64Url(verifier);

        const authRes = await fetch(
          `${baseUrl}/oauth/authorize?response_type=code&client_id=${encodeURIComponent(cimdClientId)}&redirect_uri=${encodeURIComponent(cimdRedirectUri)}&code_challenge=${encodeURIComponent(challenge)}&code_challenge_method=S256&state=st1`,
          { redirect: 'manual' },
        );
        expect(authRes.status).toBe(302);
        expect(authRes.headers.get('location')).toContain('/oauth/consent');

        const infoRes = await fetch(
          `${baseUrl}/v1/oauth/consent/info?client_id=${encodeURIComponent(cimdClientId)}&redirect_uri=${encodeURIComponent(cimdRedirectUri)}`,
          { headers: { Authorization: `Bearer ${user.sessionToken}` } },
        );
        expect(infoRes.status).toBe(200);
        const info = (await infoRes.json()) as {
          agentName: string;
          workspaceId: string;
          profiles: Array<{ id: string; base_preset: string }>;
        };
        expect(info.agentName).toBe('CIMD Desktop Client');
        expect(info.workspaceId).toBe(user.workspaceId);

        const decRes = await fetch(`${baseUrl}/v1/oauth/consent/decision`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${user.sessionToken}` },
          body: JSON.stringify({
            client_id: cimdClientId,
            redirect_uri: cimdRedirectUri,
            code_challenge: challenge,
            state: 'st1',
            decision: 'allow',
            workspaceId: user.workspaceId,
            profileId: info.profiles[0]!.id,
          }),
        });
        expect(decRes.status).toBe(200);
        const dec = (await decRes.json()) as { redirectTo: string };
        const code = new URL(dec.redirectTo).searchParams.get('code')!;
        expect(code).toMatch(/^gg_code_/);

        const tokRes = await fetch(`${baseUrl}/oauth/token`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
          body: new URLSearchParams({
            grant_type: 'authorization_code',
            code,
            redirect_uri: cimdRedirectUri,
            client_id: cimdClientId,
            code_verifier: verifier,
          }).toString(),
        });
        expect(tokRes.status).toBe(200);
        return (await tokRes.json()) as { access_token: string; refresh_token: string };
      }

      const tokA = await completeCimdFlow(userA);
      const tokB = await completeCimdFlow(userB);
      expect(tokA.access_token).toMatch(/^gg_ag_/);
      expect(tokB.access_token).toMatch(/^gg_ag_/);

      // Token A can access Space A and is denied Space B
      const mcpA = await fetch(`${baseUrl}/w/${userA.workspaceId}/mcp`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Accept: 'application/json, text/event-stream',
          Authorization: `Bearer ${tokA.access_token}`,
        },
        body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list', params: {} }),
      });
      expect(mcpA.status).toBe(200);

      const crossSpace = await fetch(`${baseUrl}/w/${userB.workspaceId}/mcp`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Accept: 'application/json, text/event-stream',
          Authorization: `Bearer ${tokA.access_token}`,
        },
        body: JSON.stringify({ jsonrpc: '2.0', id: 2, method: 'tools/list', params: {} }),
      });
      expect(crossSpace.status).toBe(403);

      // Refresh token rotation works for CIMD client_id
      const refRes = await fetch(`${baseUrl}/oauth/token`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({
          grant_type: 'refresh_token',
          refresh_token: tokA.refresh_token,
          client_id: cimdClientId,
        }).toString(),
      });
      expect(refRes.status).toBe(200);
      const refTok = (await refRes.json()) as { access_token: string; refresh_token: string };
      expect(refTok.access_token).toMatch(/^gg_ag_/);

      // Revoking the CIMD agent blocks subsequent refresh attempts
      await pool.query(
        `UPDATE agents SET status = 'revoked', revoked_at = now() WHERE workspace_id = $1`,
        [userA.workspaceId],
      );
      const revokedRefRes = await fetch(`${baseUrl}/oauth/token`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({
          grant_type: 'refresh_token',
          refresh_token: refTok.refresh_token,
          client_id: cimdClientId,
        }).toString(),
      });
      expect(revokedRefRes.status).toBe(400);
    } finally {
      cimdServer.closeAllConnections();
      await new Promise<void>((r) => cimdServer.close(() => r()));
    }
  });

  it('supports RFC 8252 §7.3 dynamic loopback ports for CIMD, RFC 9207 iss, and dual-era MCP 2026-07-28 + legacy clients', async () => {
    function parseRpcEnvelope(text: string): { result?: Record<string, unknown>; error?: { code?: number; message?: string; data?: Record<string, unknown> } } {
      const trimmed = text.trim();
      if (trimmed.startsWith('{')) {
        return JSON.parse(trimmed) as { result?: Record<string, unknown>; error?: { code?: number; message?: string; data?: Record<string, unknown> } };
      }
      const dataLines = trimmed
        .split('\n')
        .map((l) => l.trim())
        .filter((l) => l.startsWith('data:'))
        .map((l) => l.slice(5).trim())
        .filter((l) => l.length > 0);
      return JSON.parse(dataLines[dataLines.length - 1]!) as {
        result?: Record<string, unknown>;
        error?: { code?: number; message?: string; data?: Record<string, unknown> };
      };
    }

    // 1. Metadata advertises both CIMD and RFC 9207 authorization_response_iss_parameter_supported
    const metaRes = await fetch(`${baseUrl}/.well-known/oauth-authorization-server`);
    expect(metaRes.status).toBe(200);
    const meta = (await metaRes.json()) as {
      issuer: string;
      client_id_metadata_document_supported?: boolean;
      authorization_response_iss_parameter_supported?: boolean;
    };
    expect(meta.client_id_metadata_document_supported).toBe(true);
    expect(meta.authorization_response_iss_parameter_supported).toBe(true);

    // 2. Host a static native-app CIMD document with portless loopback URIs (just like OpenCode V2)
    let cimdPort = 0;
    const cimdServer = http.createServer((req, res) => {
      if (req.url === '/oauth/opencode/client.json') {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(
          JSON.stringify({
            client_id: `http://127.0.0.1:${cimdPort}/oauth/opencode/client.json`,
            client_name: 'opencode',
            application_type: 'native',
            redirect_uris: ['http://127.0.0.1/callback', 'http://localhost/callback'],
            grant_types: ['authorization_code', 'refresh_token'],
            response_types: ['code'],
            token_endpoint_auth_method: 'none',
          }),
        );
        return;
      }
      res.writeHead(404);
      res.end();
    });
    await new Promise<void>((resolve) => {
      cimdServer.listen(0, '127.0.0.1', () => {
        cimdPort = (cimdServer.address() as { port: number }).port;
        resolve();
      });
    });

    const cimdClientId = `http://127.0.0.1:${cimdPort}/oauth/opencode/client.json`;
    const ephemeralRedirectUri = 'http://127.0.0.1:62263/callback';

    try {
      const userRes = await pool.query<{ id: string }>(
        `INSERT INTO users (email, display_name) VALUES ($1, 'MCP 2026 User') RETURNING id`,
        [`mcp2026-${Date.now()}@example.com`],
      );
      const userId = userRes.rows[0]!.id;
      const hs = generateOpaqueToken('gg_hs');
      await pool.query(
        `INSERT INTO human_sessions (user_id, token_hash, step_up_verified_at, expires_at)
         VALUES ($1, $2, now(), now() + interval '1 day')`,
        [userId, hashToken(hs)],
      );
      const wsCreateRes = await fetch(`${baseUrl}/v1/workspaces`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${hs}` },
        body: JSON.stringify({
          slug: `mcp2026-space-${Date.now()}`,
          name: 'MCP 2026 Space',
          profile: 'personal',
        }),
      });
      expect(wsCreateRes.status).toBe(201);
      const wsBody = (await wsCreateRes.json()) as { id?: string; workspace?: { id: string } };
      const wsId = wsBody.id ?? wsBody.workspace!.id;

      // Deny paths: wrong path and wrong loopback host fail closed
      const badPathAuth = await fetch(
        `${baseUrl}/oauth/authorize?response_type=code&client_id=${encodeURIComponent(cimdClientId)}&redirect_uri=${encodeURIComponent('http://127.0.0.1:62263/evil')}&code_challenge=abc123&code_challenge_method=S256`,
        { redirect: 'manual' },
      );
      expect(badPathAuth.status).toBe(400);

      const badHostAuth = await fetch(
        `${baseUrl}/oauth/authorize?response_type=code&client_id=${encodeURIComponent(cimdClientId)}&redirect_uri=${encodeURIComponent('http://[::1]:62263/callback')}&code_challenge=abc123&code_challenge_method=S256`,
        { redirect: 'manual' },
      );
      expect(badHostAuth.status).toBe(400);

      // Ephemeral loopback port succeeds through authorize -> consent/info -> consent/decision
      const verifier = `mcp2026-pkce-verifier-${crypto.randomBytes(16).toString('hex')}`;
      const challenge = sha256Base64Url(verifier);

      const authRes = await fetch(
        `${baseUrl}/oauth/authorize?response_type=code&client_id=${encodeURIComponent(cimdClientId)}&redirect_uri=${encodeURIComponent(ephemeralRedirectUri)}&code_challenge=${encodeURIComponent(challenge)}&code_challenge_method=S256&state=st2026`,
        { redirect: 'manual' },
      );
      expect(authRes.status).toBe(302);

      const infoRes = await fetch(
        `${baseUrl}/v1/oauth/consent/info?client_id=${encodeURIComponent(cimdClientId)}&redirect_uri=${encodeURIComponent(ephemeralRedirectUri)}`,
        { headers: { Authorization: `Bearer ${hs}` } },
      );
      expect(infoRes.status).toBe(200);

      // Deny decision also carries RFC 9207 `iss`
      const denyDecRes = await fetch(`${baseUrl}/v1/oauth/consent/decision`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${hs}` },
        body: JSON.stringify({
          client_id: cimdClientId,
          redirect_uri: ephemeralRedirectUri,
          code_challenge: challenge,
          state: 'st2026',
          decision: 'deny',
          workspaceId: wsId,
        }),
      });
      expect(denyDecRes.status).toBe(200);
      const denyUrl = new URL(((await denyDecRes.json()) as { redirectTo: string }).redirectTo);
      expect(denyUrl.searchParams.get('error')).toBe('access_denied');
      expect(denyUrl.searchParams.get('iss')).toBe(meta.issuer);

      // Allow decision returns code + exact RFC 9207 `iss`
      const allowDecRes = await fetch(`${baseUrl}/v1/oauth/consent/decision`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${hs}` },
        body: JSON.stringify({
          client_id: cimdClientId,
          redirect_uri: ephemeralRedirectUri,
          code_challenge: challenge,
          state: 'st2026',
          decision: 'allow',
          workspaceId: wsId,
          preset: 'balanced',
        }),
      });
      expect(allowDecRes.status).toBe(200);
      const allowUrl = new URL(((await allowDecRes.json()) as { redirectTo: string }).redirectTo);
      expect(allowUrl.searchParams.get('iss')).toBe(meta.issuer);
      const code = allowUrl.searchParams.get('code')!;
      expect(code).toMatch(/^gg_code_/);

      // Deny path at /oauth/token: redeeming with a DIFFERENT port MUST fail closed (RFC 6749 §4.1.3)
      const wrongPortTok = await fetch(`${baseUrl}/oauth/token`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({
          grant_type: 'authorization_code',
          code,
          redirect_uri: 'http://127.0.0.1:62264/callback',
          client_id: cimdClientId,
          code_verifier: verifier,
        }).toString(),
      });
      expect(wrongPortTok.status).toBe(400);

      // Issue a fresh code (previous code was atomically consumed on the failed attempt) and redeem with exact port
      const allowDecRes2 = await fetch(`${baseUrl}/v1/oauth/consent/decision`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${hs}` },
        body: JSON.stringify({
          client_id: cimdClientId,
          redirect_uri: ephemeralRedirectUri,
          code_challenge: challenge,
          state: 'st2026-2',
          decision: 'allow',
          workspaceId: wsId,
          preset: 'balanced',
        }),
      });
      const code2 = new URL(((await allowDecRes2.json()) as { redirectTo: string }).redirectTo).searchParams.get('code')!;

      const tokRes = await fetch(`${baseUrl}/oauth/token`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({
          grant_type: 'authorization_code',
          code: code2,
          redirect_uri: ephemeralRedirectUri,
          client_id: cimdClientId,
          code_verifier: verifier,
        }).toString(),
      });
      expect(tokRes.status).toBe(200);
      const { access_token: accessToken } = (await tokRes.json()) as { access_token: string };

      const postMcp2026 = async (
        id: number,
        method: string,
        params: Record<string, unknown> = {},
        extraHeaders: Record<string, string> = {},
      ) => {
        const res = await fetch(`${baseUrl}/w/${wsId}/mcp`, {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            Accept: 'application/json, text/event-stream',
            Authorization: `Bearer ${accessToken}`,
            'MCP-Protocol-Version': '2026-07-28',
            'Mcp-Method': method,
            ...extraHeaders,
          },
          body: JSON.stringify({
            jsonrpc: '2.0',
            id,
            method,
            params: {
              ...params,
              _meta: {
                'io.modelcontextprotocol/protocolVersion': '2026-07-28',
                'io.modelcontextprotocol/clientInfo': { name: 'opencode', version: '2.0.0' },
                'io.modelcontextprotocol/clientCapabilities': {},
              },
            },
          }),
        });
        expect(res.status).toBe(200);
        return parseRpcEnvelope(await res.text());
      };

      // 3. MCP 2026-07-28 server/discover returns resultType, private caching hints, instructions, and serverInfo
      const disc = await postMcp2026(1, 'server/discover');
      expect(disc.result?.resultType).toBe('complete');
      expect(disc.result?.cacheScope).toBe('private');
      expect(typeof disc.result?.ttlMs).toBe('number');
      expect(disc.result?.supportedVersions).toContain('2026-07-28');
      expect(disc.result?.supportedVersions).toContain('2025-11-25');
      expect(typeof disc.result?.instructions).toBe('string');
      expect((disc.result?.instructions as string).length).toBeGreaterThan(20);
      expect((disc.result?._meta as Record<string, unknown>)?.['io.modelcontextprotocol/serverInfo']).toBeDefined();

      // 4. MCP 2026-07-28 tools/list, prompts/list, resources/list, resources/templates/list, resources/read, tools/call
      const tools2026 = await postMcp2026(2, 'tools/list');
      expect(tools2026.result?.resultType).toBe('complete');
      expect(tools2026.result?.cacheScope).toBe('private');
      expect(tools2026.result?.ttlMs).toBe(30_000);
      expect((tools2026.result?._meta as Record<string, unknown>)?.['io.modelcontextprotocol/serverInfo']).toBeDefined();
      const toolNames = ((tools2026.result?.tools as Array<{ name: string }>) ?? []).map((t) => t.name);
      expect(toolNames.length).toBeGreaterThan(0);
      expect(toolNames).toEqual([...toolNames].sort((a, b) => a.localeCompare(b)));

      const prompts2026 = await postMcp2026(3, 'prompts/list');
      expect(prompts2026.result?.resultType).toBe('complete');
      expect(prompts2026.result?.cacheScope).toBe('private');
      expect(typeof prompts2026.result?.ttlMs).toBe('number');

      const resources2026 = await postMcp2026(4, 'resources/list');
      expect(resources2026.result?.resultType).toBe('complete');
      expect(resources2026.result?.cacheScope).toBe('private');
      expect(typeof resources2026.result?.ttlMs).toBe('number');

      const templates2026 = await postMcp2026(5, 'resources/templates/list');
      expect(templates2026.result?.resultType).toBe('complete');
      expect(templates2026.result?.cacheScope).toBe('private');
      expect(typeof templates2026.result?.ttlMs).toBe('number');

      const read2026 = await postMcp2026(
        6,
        'resources/read',
        { uri: 'glassgate://skills/glassgate-mcp' },
        { 'Mcp-Name': 'glassgate://skills/glassgate-mcp' },
      );
      expect(read2026.result?.resultType).toBe('complete');
      expect(read2026.result?.cacheScope).toBe('private');
      expect(read2026.result?.ttlMs).toBe(0);

      // SEP-2164: missing resource returns -32602 (Invalid Params) in 2026-07-28
      const missingRead2026 = await postMcp2026(
        61,
        'resources/read',
        { uri: 'glassgate://skills/nonexistent-skill-xyz' },
        { 'Mcp-Name': 'glassgate://skills/nonexistent-skill-xyz' },
      );
      expect(missingRead2026.error?.code).toBe(-32602);

      const call2026 = await postMcp2026(
        7,
        'tools/call',
        { name: 'glassgate_context', arguments: {} },
        { 'Mcp-Name': 'glassgate_context' },
      );
      expect(call2026.result?.resultType).toBe('complete');
      expect(call2026.result?.ttlMs).toBeUndefined();
      expect((call2026.result?._meta as Record<string, unknown>)?.['io.modelcontextprotocol/serverInfo']).toBeDefined();

      // Deny path: Mcp-Name mismatch fails closed with -32020
      const badNameCall = await postMcp2026(
        8,
        'tools/call',
        { name: 'glassgate_context', arguments: {} },
        { 'Mcp-Name': 'wrong_tool_name' },
      );
      expect(badNameCall.error?.code).toBe(-32020);

      // 5. Legacy clients (2025-11-25 and 2025-06-18) keep receiving classic responses without 2026-only fields
      for (const legacyVersion of ['2025-11-25', '2025-06-18'] as const) {
        const initRes = await fetch(`${baseUrl}/w/${wsId}/mcp`, {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            Accept: 'application/json, text/event-stream',
            Authorization: `Bearer ${accessToken}`,
          },
          body: JSON.stringify({
            jsonrpc: '2.0',
            id: 10,
            method: 'initialize',
            params: {
              protocolVersion: legacyVersion,
              capabilities: {},
              clientInfo: { name: 'legacy-client', version: '1.0.0' },
            },
          }),
        });
        expect(initRes.status).toBe(200);
        const initEnv = parseRpcEnvelope(await initRes.text());
        expect(initEnv.result?.protocolVersion).toBe(legacyVersion);
        expect(initEnv.result?.resultType).toBeUndefined();

        const legacyToolsRes = await fetch(`${baseUrl}/w/${wsId}/mcp`, {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            Accept: 'application/json, text/event-stream',
            Authorization: `Bearer ${accessToken}`,
            'MCP-Protocol-Version': legacyVersion,
          },
          body: JSON.stringify({ jsonrpc: '2.0', id: 11, method: 'tools/list', params: {} }),
        });
        expect(legacyToolsRes.status).toBe(200);
        const legacyToolsEnv = parseRpcEnvelope(await legacyToolsRes.text());
        expect(Array.isArray(legacyToolsEnv.result?.tools)).toBe(true);
        expect(legacyToolsEnv.result?.resultType).toBeUndefined();
        expect(legacyToolsEnv.result?.ttlMs).toBeUndefined();
        expect(legacyToolsEnv.result?.cacheScope).toBeUndefined();
      }
    } finally {
      cimdServer.closeAllConnections();
      await new Promise<void>((r) => cimdServer.close(() => r()));
    }
  });
});
