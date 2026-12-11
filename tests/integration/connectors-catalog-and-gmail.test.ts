import crypto from 'node:crypto';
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
});
