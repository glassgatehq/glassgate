import crypto from 'node:crypto';
import http from 'node:http';
import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import type { Pool } from 'pg';
import { createPgPool, DEMO_IDS, runMigrations, seedSyntheticDemo } from '@glassgate/database';
import { buildExecutorApp } from '../../apps/executor/src/index.js';
import { buildApp } from '../../apps/api/src/app.js';

const TEST_DB_URL = process.env.DATABASE_URL ?? 'postgresql://postgres:postgres@localhost:5432/glassgate_test';
const ROOT_KEY = crypto.randomBytes(32).toString('hex');

describe('Extended Connector Catalog, Workspace OAuth Apps & Gmail/Spotify Tool Sync', () => {
  let pool: Pool;
  let apiBaseUrl: string;
  let closeAll: () => Promise<void>;

  beforeAll(async () => {
    pool = createPgPool(TEST_DB_URL);
    await runMigrations(pool);
    await seedSyntheticDemo(pool);

    const { app: execApp, pool: execPool } = buildExecutorApp({ rootWrappingKey: ROOT_KEY, databaseUrl: TEST_DB_URL });
    const executorUrl = await execApp.listen({ port: 0, host: '127.0.0.1' });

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
    };
  });

  afterAll(async () => {
    await closeAll();
    await pool.end();
  });

  it('serves extended catalog, saves workspace Google OAuth app for 1-click reuse, and syncs Gmail/Spotify tools', async () => {
    const loginRes = await fetch(`${apiBaseUrl}/v1/auth/dev-session`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email: 'founder@glassgate.local' }),
    });
    const { token: humanToken } = (await loginRes.json()) as { token: string };

    // Clean any prior google workspace_oauth_apps entry
    await fetch(`${apiBaseUrl}/v1/connections/oauth-apps/google?workspaceId=${DEMO_IDS.workspaceId}`, {
      method: 'DELETE',
      headers: { Authorization: `Bearer ${humanToken}` },
    });

    // 1. Verify extended catalog has all requested providers
    const catRes = await fetch(`${apiBaseUrl}/v1/connections/catalog?workspaceId=${DEMO_IDS.workspaceId}`, {
      headers: { Authorization: `Bearer ${humanToken}` },
    });
    expect(catRes.status).toBe(200);
    const catJson = (await catRes.json()) as {
      catalog: Array<{
        provider: string;
        authMode: string;
        defaultMcpUrl?: string;
        oauthConfigured?: boolean;
        oauthSource?: string | null;
      }>;
    };

    const byProvider = new Map(catJson.catalog.map((c) => [c.provider, c]));
    for (const p of [
      'slack',
      'notion',
      'figma',
      'supabase',
      'canva',
      'gmail',
      'dropbox',
      'spotify',
      'higgsfield',
      'miro',
      'todoist',
      'n8n',
      'huggingface',
      'wordpress',
      'outlook',
      'outlook_calendar',
      'onedrive',
      'gitlab',
      'neon',
      'asana',
      'monday',
      'clickup',
      'airtable',
      'calendly',
      'zapier',
      'paypal',
      'webflow',
      'attio',
    ]) {
      expect(byProvider.has(p), `Catalog missing ${p}`).toBe(true);
    }

    expect(byProvider.get('slack')?.defaultMcpUrl).toBe('https://mcp.slack.com/mcp');
    expect(byProvider.get('canva')?.defaultMcpUrl).toBe('https://mcp.canva.com/mcp');
    expect(byProvider.get('dropbox')?.defaultMcpUrl).toBe('https://mcp.dropbox.com/mcp');
    expect(byProvider.get('higgsfield')?.defaultMcpUrl).toBe('https://mcp.higgsfield.ai/mcp');
    expect(byProvider.get('miro')?.defaultMcpUrl).toBe('https://mcp.miro.com/');
    expect(byProvider.get('todoist')?.defaultMcpUrl).toBe('https://ai.todoist.net/mcp');
    expect(byProvider.get('huggingface')?.defaultMcpUrl).toBe('https://huggingface.co/mcp');
    expect(byProvider.get('wordpress')?.defaultMcpUrl).toBe('https://public-api.wordpress.com/wpcom/v2/mcp/v1');
    expect(byProvider.get('gmail')?.defaultMcpUrl).toBe('https://gmailmcp.googleapis.com/mcp/v1');
    expect(byProvider.get('posthog')?.defaultMcpUrl).toBe('https://mcp.posthog.com/mcp?mode=tools');

    // 2. First Gmail OAuth start saves workspace Google OAuth client ID and builds offline consent URL
    const gmailStart1 = await fetch(`${apiBaseUrl}/v1/connections/oauth/start`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${humanToken}` },
      body: JSON.stringify({
        workspaceId: DEMO_IDS.workspaceId,
        provider: 'gmail',
        clientId: 'test-google-client-id.apps.googleusercontent.com',
        clientSecret: 'test-google-client-secret',
      }),
    });
    expect(gmailStart1.status).toBe(200);
    const start1Json = (await gmailStart1.json()) as { requiresAuth: boolean; authorizeUrl: string };
    expect(start1Json.requiresAuth).toBe(true);
    const authUrl1 = new URL(start1Json.authorizeUrl);
    expect(authUrl1.origin).toBe('https://accounts.google.com');
    expect(authUrl1.searchParams.get('access_type')).toBe('offline');
    expect(authUrl1.searchParams.get('prompt')).toBe('consent');
    expect(authUrl1.searchParams.get('code_challenge_method')).toBe('S256');
    expect(authUrl1.searchParams.get('client_id')).toBe('test-google-client-id.apps.googleusercontent.com');

    // 3. Catalog now shows Google suite (gmail, google_calendar, google_drive, google_docs) as oauthConfigured=true without leaking secret
    const catRes2 = await fetch(`${apiBaseUrl}/v1/connections/catalog?workspaceId=${DEMO_IDS.workspaceId}`, {
      headers: { Authorization: `Bearer ${humanToken}` },
    });
    const catText2 = await catRes2.text();
    expect(catText2).not.toContain('test-google-client-secret');
    const catJson2 = JSON.parse(catText2) as typeof catJson;
    const byProvider2 = new Map(catJson2.catalog.map((c) => [c.provider, c]));
    expect(byProvider2.get('gmail')?.oauthConfigured).toBe(true);
    expect(byProvider2.get('gmail')?.oauthSource).toBe('workspace');
    expect(byProvider2.get('google_calendar')?.oauthConfigured).toBe(true);
    expect(byProvider2.get('google_drive')?.oauthConfigured).toBe(true);

    // 4. Subsequent Gmail & Google Calendar OAuth start works 1-click without passing clientId
    const gmailStart2 = await fetch(`${apiBaseUrl}/v1/connections/oauth/start`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${humanToken}` },
      body: JSON.stringify({
        workspaceId: DEMO_IDS.workspaceId,
        provider: 'gmail',
      }),
    });
    expect(gmailStart2.status).toBe(200);
    const start2Json = (await gmailStart2.json()) as { authorizeUrl: string };
    expect(new URL(start2Json.authorizeUrl).searchParams.get('client_id')).toBe(
      'test-google-client-id.apps.googleusercontent.com',
    );

    const calStart = await fetch(`${apiBaseUrl}/v1/connections/oauth/start`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${humanToken}` },
      body: JSON.stringify({
        workspaceId: DEMO_IDS.workspaceId,
        provider: 'google_calendar',
      }),
    });
    expect(calStart.status).toBe(200);

    // 5. Creating Gmail & Spotify connections with a token and syncing tools populates built-in REST tools
    const createGmailRes = await fetch(`${apiBaseUrl}/v1/connections`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${humanToken}` },
      body: JSON.stringify({
        workspaceId: DEMO_IDS.workspaceId,
        provider: 'gmail',
        displayName: 'Gmail Test',
        credentialKind: 'encrypted_secret',
        secretValue: 'ya29.synthetic_gmail_token',
        baseUrl: 'https://gmail.googleapis.com/gmail/v1',
        allowedScopes: ['read', 'write_with_approval'],
        allowedResources: ['inbox:read'],
      }),
    });
    expect(createGmailRes.status).toBe(201);
    const createdGmail = (await createGmailRes.json()) as { connectionId: string };

    const syncGmailRes = await fetch(`${apiBaseUrl}/v1/connections/${createdGmail.connectionId}/sync-tools`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${humanToken}` },
      body: JSON.stringify({ workspaceId: DEMO_IDS.workspaceId }),
    });
    expect(syncGmailRes.status).toBe(200);
    const syncedGmail = (await syncGmailRes.json()) as { toolsCount: number; tools: Array<{ name: string }> };
    expect(syncedGmail.toolsCount).toBeGreaterThanOrEqual(6);
    expect(syncedGmail.tools.map((t) => t.name)).toEqual(
      expect.arrayContaining(['list_messages', 'get_message', 'create_draft', 'send_message']),
    );

    const createSpotifyRes = await fetch(`${apiBaseUrl}/v1/connections`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${humanToken}` },
      body: JSON.stringify({
        workspaceId: DEMO_IDS.workspaceId,
        provider: 'spotify',
        displayName: 'Spotify Test',
        credentialKind: 'encrypted_secret',
        secretValue: 'BQA_synthetic_spotify_token',
        baseUrl: 'https://api.spotify.com/v1',
        allowedScopes: ['read', 'write_with_approval'],
        allowedResources: ['playlists'],
      }),
    });
    expect(createSpotifyRes.status).toBe(201);
    const createdSpotify = (await createSpotifyRes.json()) as { connectionId: string };

    const syncSpotifyRes = await fetch(`${apiBaseUrl}/v1/connections/${createdSpotify.connectionId}/sync-tools`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${humanToken}` },
      body: JSON.stringify({ workspaceId: DEMO_IDS.workspaceId }),
    });
    expect(syncSpotifyRes.status).toBe(200);
    const syncedSpotify = (await syncSpotifyRes.json()) as { toolsCount: number; tools: Array<{ name: string }> };
    expect(syncedSpotify.toolsCount).toBeGreaterThanOrEqual(7);
    expect(syncedSpotify.tools.map((t) => t.name)).toEqual(
      expect.arrayContaining(['get_current_playback', 'search', 'list_playlists', 'play']),
    );

    // 6. Creating Outlook connection with a token and syncing tools populates Microsoft Graph tools
    const createOutlookRes = await fetch(`${apiBaseUrl}/v1/connections`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${humanToken}` },
      body: JSON.stringify({
        workspaceId: DEMO_IDS.workspaceId,
        provider: 'outlook',
        displayName: 'Outlook Test',
        credentialKind: 'encrypted_secret',
        secretValue: 'EwB4_synthetic_outlook_token',
        baseUrl: 'https://graph.microsoft.com/v1.0/me/messages',
        allowedScopes: ['read', 'write_with_approval'],
        allowedResources: ['inbox'],
      }),
    });
    expect(createOutlookRes.status).toBe(201);
    const createdOutlook = (await createOutlookRes.json()) as { connectionId: string };

    const syncOutlookRes = await fetch(`${apiBaseUrl}/v1/connections/${createdOutlook.connectionId}/sync-tools`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${humanToken}` },
      body: JSON.stringify({ workspaceId: DEMO_IDS.workspaceId }),
    });
    expect(syncOutlookRes.status).toBe(200);
    const syncedOutlook = (await syncOutlookRes.json()) as { toolsCount: number; tools: Array<{ name: string }> };
    expect(syncedOutlook.toolsCount).toBeGreaterThanOrEqual(5);
    expect(syncedOutlook.tools.map((t) => t.name)).toEqual(
      expect.arrayContaining(['list_messages', 'search_messages', 'get_message', 'create_draft', 'send_message']),
    );

    // Cleanup saved test OAuth app & test connections
    await fetch(`${apiBaseUrl}/v1/connections/oauth-apps/google?workspaceId=${DEMO_IDS.workspaceId}`, {
      method: 'DELETE',
      headers: { Authorization: `Bearer ${humanToken}` },
    });
    await fetch(`${apiBaseUrl}/v1/connections/${createdGmail.connectionId}/revoke`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${humanToken}` },
      body: JSON.stringify({ workspaceId: DEMO_IDS.workspaceId }),
    });
    await fetch(`${apiBaseUrl}/v1/connections/${createdSpotify.connectionId}/revoke`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${humanToken}` },
      body: JSON.stringify({ workspaceId: DEMO_IDS.workspaceId }),
    });
    await fetch(`${apiBaseUrl}/v1/connections/${createdOutlook.connectionId}/revoke`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${humanToken}` },
      body: JSON.stringify({ workspaceId: DEMO_IDS.workspaceId }),
    });
  });

  it('attaches optional Supabase project_ref across general OAuth, token creation, and edit flows', async () => {
    const loginRes = await fetch(`${apiBaseUrl}/v1/auth/dev-session`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email: 'founder@glassgate.local' }),
    });
    const { token: humanToken } = (await loginRes.json()) as { token: string };

    // Synthetic Supabase-like hosted MCP + OAuth server mirroring https://mcp.supabase.com/mcp behavior
    const seenMcpRequestUrls: string[] = [];
    const seenTokenResources: Array<string | null> = [];
    const seenAuthResources: Array<string | null> = [];
    const mockServer = http.createServer(async (req, res) => {
      const addr = mockServer.address() as { port: number };
      const origin = `http://127.0.0.1:${addr.port}`;
      const u = new URL(req.url ?? '/', origin);

      if (u.pathname === '/.well-known/oauth-protected-resource/mcp') {
        const ref = u.searchParams.get('project_ref');
        const resource = ref ? `${origin}/mcp?project_ref=${encodeURIComponent(ref)}` : `${origin}/mcp`;
        res.setHeader('content-type', 'application/json');
        res.end(
          JSON.stringify({
            resource,
            bearer_methods_supported: ['header'],
            authorization_servers: [origin],
            scopes_supported: ['projects:read', 'database:read', 'database:write'],
          }),
        );
        return;
      }

      if (u.pathname === '/.well-known/oauth-authorization-server') {
        res.setHeader('content-type', 'application/json');
        res.end(
          JSON.stringify({
            issuer: origin,
            authorization_endpoint: `${origin}/v1/oauth/authorize`,
            token_endpoint: `${origin}/v1/oauth/token`,
            registration_endpoint: `${origin}/platform/oauth/apps/register`,
            response_types_supported: ['code'],
            grant_types_supported: ['authorization_code', 'refresh_token'],
            token_endpoint_auth_methods_supported: ['none'],
            code_challenge_methods_supported: ['S256'],
          }),
        );
        return;
      }

      if (u.pathname === '/platform/oauth/apps/register' && req.method === 'POST') {
        res.statusCode = 201;
        res.setHeader('content-type', 'application/json');
        res.end(JSON.stringify({ client_id: 'supa_dcr_client_1', token_endpoint_auth_method: 'none' }));
        return;
      }

      if (u.pathname === '/v1/oauth/token' && req.method === 'POST') {
        const chunks: Buffer[] = [];
        for await (const c of req) chunks.push(c as Buffer);
        const form = new URLSearchParams(Buffer.concat(chunks).toString('utf8'));
        seenTokenResources.push(form.get('resource'));
        res.setHeader('content-type', 'application/json');
        res.end(
          JSON.stringify({
            access_token: 'supa_oauth_access_token_synthetic',
            refresh_token: 'supa_oauth_refresh_token_synthetic',
            token_type: 'Bearer',
            expires_in: 3600,
          }),
        );
        return;
      }

      if (u.pathname === '/mcp' && req.method === 'POST') {
        seenMcpRequestUrls.push(`${u.pathname}${u.search}`);
        const auth = req.headers.authorization;
        if (auth !== 'Bearer supa_oauth_access_token_synthetic' && auth !== 'Bearer sbp_synthetic_pat_token_1234567890') {
          const ref = u.searchParams.get('project_ref');
          const prmUrl = ref
            ? `${origin}/.well-known/oauth-protected-resource/mcp?project_ref=${encodeURIComponent(ref)}`
            : `${origin}/.well-known/oauth-protected-resource/mcp`;
          res.statusCode = 401;
          res.setHeader('www-authenticate', `Bearer resource_metadata="${prmUrl}"`);
          res.setHeader('content-type', 'application/json');
          res.end(JSON.stringify({ message: 'No access token provided' }));
          return;
        }

        const chunks: Buffer[] = [];
        for await (const c of req) chunks.push(c as Buffer);
        const rpc = JSON.parse(Buffer.concat(chunks).toString('utf8')) as { id?: unknown; method: string };
        res.setHeader('content-type', 'application/json');
        if (rpc.method === 'initialize') {
          res.end(
            JSON.stringify({
              jsonrpc: '2.0',
              id: rpc.id,
              result: {
                protocolVersion: '2025-11-25',
                serverInfo: { name: 'supabase-mcp', version: '1.0.0' },
                capabilities: { tools: {} },
              },
            }),
          );
          return;
        }
        if (rpc.method === 'notifications/initialized') {
          res.statusCode = 202;
          res.end();
          return;
        }
        if (rpc.method === 'tools/list') {
          const projectRef = u.searchParams.get('project_ref');
          const tools = projectRef
            ? [
                {
                  name: 'list_tables',
                  description: `List tables in project ${projectRef}`,
                  inputSchema: { type: 'object', properties: { schemas: { type: 'array' } } },
                  annotations: { readOnlyHint: true },
                },
                {
                  name: 'execute_sql',
                  description: `Run SQL in project ${projectRef}`,
                  inputSchema: { type: 'object', properties: { query: { type: 'string' } }, required: ['query'] },
                },
              ]
            : [
                {
                  name: 'list_projects',
                  description: 'List all Supabase projects in the organization',
                  inputSchema: { type: 'object', properties: {} },
                  annotations: { readOnlyHint: true },
                },
                {
                  name: 'list_tables',
                  description: 'List tables in a project',
                  inputSchema: {
                    type: 'object',
                    properties: { project_id: { type: 'string' }, schemas: { type: 'array' } },
                    required: ['project_id'],
                  },
                  annotations: { readOnlyHint: true },
                },
                {
                  name: 'execute_sql',
                  description: 'Run SQL in a project',
                  inputSchema: {
                    type: 'object',
                    properties: { project_id: { type: 'string' }, query: { type: 'string' } },
                    required: ['project_id', 'query'],
                  },
                },
              ];
          res.end(JSON.stringify({ jsonrpc: '2.0', id: rpc.id, result: { tools } }));
          return;
        }
      }

      res.statusCode = 404;
      res.end();
    });

    await new Promise<void>((resolve) => mockServer.listen(0, '127.0.0.1', resolve));
    const addr = mockServer.address() as { port: number };
    const mockMcpBase = `http://127.0.0.1:${addr.port}/mcp`;
    const createdIds: string[] = [];

    try {
      // 1. General OAuth connection WITH optional project ref attaches ?project_ref= end-to-end
      const oauthStartScoped = await fetch(`${apiBaseUrl}/v1/connections/oauth/start`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${humanToken}` },
        body: JSON.stringify({
          workspaceId: DEMO_IDS.workspaceId,
          provider: 'supabase',
          displayName: 'Supabase Scoped OAuth',
          mcpUrl: mockMcpBase,
          allowedResources: ['projref1234567890abc'],
          allowInsecureLocal: true,
        }),
      });
      expect(oauthStartScoped.status).toBe(200);
      const txCookieScoped = (oauthStartScoped.headers.get('set-cookie') ?? '').split(';')[0] ?? '';
      const startScopedJson = (await oauthStartScoped.json()) as {
        requiresAuth: boolean;
        authorizeUrl: string;
        state: string;
      };
      expect(startScopedJson.requiresAuth).toBe(true);
      const authUrlScoped = new URL(startScopedJson.authorizeUrl);
      seenAuthResources.push(authUrlScoped.searchParams.get('resource'));
      expect(authUrlScoped.searchParams.get('resource')).toBe(`${mockMcpBase}?project_ref=projref1234567890abc`);

      const cbScoped = await fetch(
        `${apiBaseUrl}/v1/connections/oauth/callback?code=synthetic_code_1&state=${encodeURIComponent(startScopedJson.state)}`,
        { headers: { Cookie: txCookieScoped } },
      );
      expect(cbScoped.status).toBe(200);
      const cbScopedHtml = await cbScoped.text();
      expect(cbScopedHtml).toContain('Successfully connected');

      const listRes1 = await fetch(`${apiBaseUrl}/v1/connections?workspaceId=${DEMO_IDS.workspaceId}`, {
        headers: { Authorization: `Bearer ${humanToken}` },
      });
      const listJson1 = (await listRes1.json()) as {
        connections: Array<{
          id: string;
          provider: string;
          display_name: string;
          base_url: string | null;
          allowed_resources: string[];
        }>;
      };
      const scopedConn = listJson1.connections.find((c) => c.display_name === 'Supabase Scoped OAuth');
      expect(scopedConn).toBeDefined();
      createdIds.push(scopedConn!.id);
      expect(scopedConn!.base_url).toBe(`${mockMcpBase}?project_ref=projref1234567890abc`);
      expect(scopedConn!.allowed_resources).toEqual(['projref1234567890abc']);
      expect(seenTokenResources).toContain(`${mockMcpBase}?project_ref=projref1234567890abc`);
      expect(seenMcpRequestUrls).toContain('/mcp?project_ref=projref1234567890abc');

      const scopedToolsRes = await fetch(
        `${apiBaseUrl}/v1/connections/${scopedConn!.id}/tools?workspaceId=${DEMO_IDS.workspaceId}`,
        { headers: { Authorization: `Bearer ${humanToken}` } },
      );
      const scopedToolsJson = (await scopedToolsRes.json()) as {
        tools: Array<{ name: string; firewall_status: string }>;
      };
      const scopedRawNames = scopedToolsJson.tools.map((t) => t.name.replace(/^[^:]+:/, ''));
      expect(scopedRawNames).toEqual(['execute_sql', 'list_tables']);
      expect(scopedRawNames).not.toContain('list_projects');

      // 2. General token connection (no project ref): renaming works, while mutating project_ref post-connect is rejected
      const createGeneralRes = await fetch(`${apiBaseUrl}/v1/connections`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${humanToken}` },
        body: JSON.stringify({
          workspaceId: DEMO_IDS.workspaceId,
          provider: 'supabase',
          displayName: 'Supabase General Token',
          credentialKind: 'encrypted_secret',
          secretValue: 'sbp_synthetic_pat_token_1234567890',
          baseUrl: mockMcpBase,
          allowedScopes: ['read', 'write_with_approval'],
          allowedResources: [],
        }),
      });
      expect(createGeneralRes.status).toBe(201);
      const createdGeneral = (await createGeneralRes.json()) as { connectionId: string };
      createdIds.push(createdGeneral.connectionId);

      const syncGeneral1 = await fetch(`${apiBaseUrl}/v1/connections/${createdGeneral.connectionId}/sync-tools`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${humanToken}` },
        body: JSON.stringify({ workspaceId: DEMO_IDS.workspaceId }),
      });
      expect(syncGeneral1.status).toBe(200);
      const syncGeneral1Json = (await syncGeneral1.json()) as { tools: Array<{ name: string }> };
      expect(syncGeneral1Json.tools.map((t) => t.name)).toContain('list_projects');

      // Renaming via PATCH succeeds without altering base_url or wiping tools
      const patchRename = await fetch(`${apiBaseUrl}/v1/connections/${createdGeneral.connectionId}`, {
        method: 'PATCH',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${humanToken}` },
        body: JSON.stringify({
          workspaceId: DEMO_IDS.workspaceId,
          displayName: 'Supabase Org Account',
        }),
      });
      expect(patchRename.status).toBe(200);
      const patchRenameJson = (await patchRename.json()) as {
        connection: { display_name: string; base_url: string; allowed_resources: string[] };
      };
      expect(patchRenameJson.connection.display_name).toBe('Supabase Org Account');
      expect(patchRenameJson.connection.base_url).toBe(mockMcpBase);
      expect(patchRenameJson.connection.allowed_resources).toEqual([]);

      // Attempting to change project_ref after connection fails closed (connect-time only)
      const patchAddRef = await fetch(`${apiBaseUrl}/v1/connections/${createdGeneral.connectionId}`, {
        method: 'PATCH',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${humanToken}` },
        body: JSON.stringify({
          workspaceId: DEMO_IDS.workspaceId,
          allowedResources: ['projref_edited_999'],
        }),
      });
      expect(patchAddRef.status).toBe(400);
      expect(((await patchAddRef.json()) as { code: string }).code).toBe('SUPABASE_PROJECT_REF_IMMUTABLE');

      // Attempting to clear project_ref on a scoped connection also fails closed
      const patchClearScoped = await fetch(`${apiBaseUrl}/v1/connections/${scopedConn!.id}`, {
        method: 'PATCH',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${humanToken}` },
        body: JSON.stringify({
          workspaceId: DEMO_IDS.workspaceId,
          allowedResources: [],
        }),
      });
      expect(patchClearScoped.status).toBe(400);
      expect(((await patchClearScoped.json()) as { code: string }).code).toBe('SUPABASE_PROJECT_REF_IMMUTABLE');

      // Existing tools remain completely intact after rejected PATCH
      const toolsAfterRejectedPatchRes = await fetch(
        `${apiBaseUrl}/v1/connections/${createdGeneral.connectionId}/tools?workspaceId=${DEMO_IDS.workspaceId}`,
        { headers: { Authorization: `Bearer ${humanToken}` } },
      );
      const toolsAfterRejectedPatchJson = (await toolsAfterRejectedPatchRes.json()) as {
        tools: Array<{ name: string }>;
      };
      expect(toolsAfterRejectedPatchJson.tools.map((t) => t.name.replace(/^[^:]+:/, ''))).toContain('list_projects');

      // 3. Token connection with projectRef attaches ?project_ref= immediately
      const createScopedTokenRes = await fetch(`${apiBaseUrl}/v1/connections`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${humanToken}` },
        body: JSON.stringify({
          workspaceId: DEMO_IDS.workspaceId,
          provider: 'supabase',
          displayName: 'Supabase Scoped Token',
          credentialKind: 'encrypted_secret',
          secretValue: 'sbp_synthetic_pat_token_1234567890',
          baseUrl: `${mockMcpBase}?read_only=true`,
          allowedScopes: ['read'],
          allowedResources: ['projref_token_only'],
        }),
      });
      expect(createScopedTokenRes.status).toBe(201);
      const createdScopedToken = (await createScopedTokenRes.json()) as { connectionId: string };
      createdIds.push(createdScopedToken.connectionId);

      const listRes2 = await fetch(`${apiBaseUrl}/v1/connections?workspaceId=${DEMO_IDS.workspaceId}`, {
        headers: { Authorization: `Bearer ${humanToken}` },
      });
      const listJson2 = (await listRes2.json()) as {
        connections: Array<{ id: string; base_url: string | null; allowed_resources: string[] }>;
      };
      const scopedTokenConn = listJson2.connections.find((c) => c.id === createdScopedToken.connectionId);
      expect(scopedTokenConn?.base_url).toBe(`${mockMcpBase}?read_only=true&project_ref=projref_token_only`);
      expect(scopedTokenConn?.allowed_resources).toEqual(['projref_token_only']);

      // 3b. Custom scoped OAuth app connect ALSO attaches ?project_ref= while using custom client_id
      const customOAuthStart = await fetch(`${apiBaseUrl}/v1/connections/oauth/start`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${humanToken}` },
        body: JSON.stringify({
          workspaceId: DEMO_IDS.workspaceId,
          provider: 'supabase',
          displayName: 'Supabase Custom Scoped App',
          mcpUrl: mockMcpBase,
          projectRef: 'projref_custom_app',
          clientId: 'custom_supabase_oauth_client_id',
          clientSecret: 'custom_supabase_oauth_client_secret',
          allowInsecureLocal: true,
        }),
      });
      expect(customOAuthStart.status).toBe(200);
      const customOAuthJson = (await customOAuthStart.json()) as { authorizeUrl: string };
      const customAuthUrl = new URL(customOAuthJson.authorizeUrl);
      expect(customAuthUrl.searchParams.get('client_id')).toBe('custom_supabase_oauth_client_id');
      expect(customAuthUrl.searchParams.get('resource')).toBe(`${mockMcpBase}?project_ref=projref_custom_app`);

      await fetch(`${apiBaseUrl}/v1/connections/oauth-apps/supabase?workspaceId=${DEMO_IDS.workspaceId}`, {
        method: 'DELETE',
        headers: { Authorization: `Bearer ${humanToken}` },
      });

      // 4. Deny paths: multiple refs or injected query params rejected fail-closed with 400
      const multiRefOAuth = await fetch(`${apiBaseUrl}/v1/connections/oauth/start`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${humanToken}` },
        body: JSON.stringify({
          workspaceId: DEMO_IDS.workspaceId,
          provider: 'supabase',
          mcpUrl: mockMcpBase,
          allowedResources: ['proj-one', 'proj-two'],
          allowInsecureLocal: true,
        }),
      });
      expect(multiRefOAuth.status).toBe(400);
      expect(((await multiRefOAuth.json()) as { code: string }).code).toBe('INVALID_SUPABASE_PROJECT_REF');

      const injectedRefCreate = await fetch(`${apiBaseUrl}/v1/connections`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${humanToken}` },
        body: JSON.stringify({
          workspaceId: DEMO_IDS.workspaceId,
          provider: 'supabase',
          displayName: 'Bad Ref',
          credentialKind: 'oauth_token',
          baseUrl: mockMcpBase,
          allowedResources: ['proj1&read_only=false'],
        }),
      });
      expect(injectedRefCreate.status).toBe(400);
      expect(((await injectedRefCreate.json()) as { code: string }).code).toBe('INVALID_SUPABASE_PROJECT_REF');

      const badRefPatch = await fetch(`${apiBaseUrl}/v1/connections/${createdGeneral.connectionId}`, {
        method: 'PATCH',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${humanToken}` },
        body: JSON.stringify({
          workspaceId: DEMO_IDS.workspaceId,
          allowedResources: ['proj-a', 'proj-b'],
        }),
      });
      expect(badRefPatch.status).toBe(400);
      expect(((await badRefPatch.json()) as { code: string }).code).toBe('INVALID_SUPABASE_PROJECT_REF');
    } finally {
      mockServer.close();
      for (const id of createdIds) {
        await fetch(`${apiBaseUrl}/v1/connections/${id}/revoke`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${humanToken}` },
          body: JSON.stringify({ workspaceId: DEMO_IDS.workspaceId }),
        });
      }
    }
  });
});
