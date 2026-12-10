import { describe, expect, it } from 'vitest';
import http from 'node:http';
import type { Pool } from 'pg';
import { buildApp } from '../src/app.js';
import {
  GLASSGATE_APPLE_TOUCH_ICON_PNG,
  GLASSGATE_FAVICON_ICO,
  GLASSGATE_ICON_PNG,
  GLASSGATE_ICON_SVG,
  buildGlassgateMcpServerInfo,
} from '../src/brand-assets.js';

function createFakeMcpPool(): Pool {
  const workspaceId = '00000000-0000-4000-8000-000000000001';
  const agentId = '00000000-0000-4000-8000-000000000002';
  const harnessId = '00000000-0000-4000-8000-000000000003';
  const userId = '00000000-0000-4000-8000-000000000004';

  const runQuery = async (sql: string) => {
    if (sql.includes('FROM harness_sessions hs')) {
      return {
        rows: [
          {
            harness_id: harnessId,
            user_id: userId,
            harness_name: 'Test MCP Client',
            client_type: 'claude',
            routing_mode: 'pinned',
            active_workspace_id: workspaceId,
            user_active_workspace_id: workspaceId,
            context_epoch: '1',
            harness_status: 'active',
            harness_revoked_at: null,
            expiry_disabled: true,
            harness_expires_at: null,
            security_epoch: '1',
            current_epoch: '1',
            locked_down: false,
          },
        ],
        rowCount: 1,
      };
    }
    if (sql.includes('FROM workspaces w') && sql.includes('workspace_members')) {
      return {
        rows: [
          {
            name: 'Demo Space',
            suspended: false,
            safety_ceiling: 'none',
            policy_proposals_enabled: true,
          },
        ],
        rowCount: 1,
      };
    }
    if (sql.includes('FROM harness_workspace_bindings b')) {
      return {
        rows: [
          {
            agent_id: agentId,
            profile_id: null,
            profile_name: null,
            profile_preset: null,
            profile_scopes: null,
            profile_memory_routing: null,
            profile_allow_access_requests: null,
            preset: 'standard',
            allowed_scopes: ['mcp:tools', 'memory:read', 'skills:read'],
            binding_memory_routing: null,
            binding_allow_access_requests: true,
            enabled: true,
            agent_status: 'active',
            agent_revoked_at: null,
          },
        ],
        rowCount: 1,
      };
    }
    if (sql.includes('FROM security_state')) {
      return { rows: [{ security_epoch: 1, locked_down: false }], rowCount: 1 };
    }
    if (sql.includes('FROM workspaces WHERE id')) {
      return { rows: [{ suspended: false }], rowCount: 1 };
    }
    if (sql.includes('FROM policies p')) {
      return { rows: [{ revision: 1, rules: [], created_at: new Date(0) }], rowCount: 1 };
    }
    return { rows: [], rowCount: 0 };
  };

  return {
    query: runQuery,
    connect: async () => ({
      query: runQuery,
      release: () => undefined,
    }),
  } as unknown as Pool;
}

describe('Dedicated MCP domain & API separation', () => {
  it('routes root / MCP requests on dedicated mcp host while serving OAuth AS on api publicUrl', async () => {
    const { app } = await buildApp({
      pool: {} as Pool,
      telemetryDisabled: true,
      allowDevAuth: false,
      publicUrl: 'https://api.example.com',
      mcpUrl: 'https://mcp.example.com',
      webOrigin: 'https://app.example.com',
    });

    try {
      // 1. POST / on dedicated MCP host triggers MCP auth challenge pointing to mcp host resource_metadata
      const mcpRootPost = await app.inject({
        method: 'POST',
        url: '/',
        headers: {
          host: 'mcp.example.com',
          'content-type': 'application/json',
        },
        payload: { jsonrpc: '2.0', id: 1, method: 'initialize' },
      });
      expect(mcpRootPost.statusCode).toBe(401);
      expect(mcpRootPost.headers['www-authenticate']).toBe(
        'Bearer resource_metadata="https://mcp.example.com/.well-known/oauth-protected-resource"',
      );

      // 2. POST / on api host does not expose root MCP
      const apiRootPost = await app.inject({
        method: 'POST',
        url: '/',
        headers: {
          host: 'api.example.com',
          'content-type': 'application/json',
        },
        payload: { jsonrpc: '2.0', id: 1, method: 'initialize' },
      });
      expect(apiRootPost.statusCode).toBe(404);

      // 3. RFC 9728 Protected Resource Metadata on mcp host advertises mcp resource + api authorization server
      const prm = await app.inject({
        method: 'GET',
        url: '/.well-known/oauth-protected-resource',
        headers: { host: 'mcp.example.com' },
      });
      expect(prm.statusCode).toBe(200);
      expect(prm.json()).toMatchObject({
        resource: 'https://mcp.example.com',
        authorization_servers: ['https://api.example.com'],
      });

      // 4. Browser GET / on mcp host shows friendly endpoint info instead of raw 401
      const browserGet = await app.inject({
        method: 'GET',
        url: '/',
        headers: {
          host: 'mcp.example.com',
          accept: 'text/html,application/xhtml+xml',
        },
      });
      expect(browserGet.statusCode).toBe(200);
      expect(browserGet.json()).toMatchObject({
        service: 'glassgate-mcp',
        endpoint: 'https://mcp.example.com',
        cockpit: 'https://app.example.com',
      });

      // 5. MCP client GET / (non-HTML Accept) still returns 401 WWW-Authenticate for OAuth discovery
      const clientGet = await app.inject({
        method: 'GET',
        url: '/',
        headers: {
          host: 'mcp.example.com',
          accept: 'text/event-stream',
        },
      });
      expect(clientGet.statusCode).toBe(401);
      expect(clientGet.headers['www-authenticate']).toContain(
        'https://mcp.example.com/.well-known/oauth-protected-resource',
      );
    } finally {
      await app.close();
    }
  });

  it('serves favicon and icon assets with CORS on both API and dedicated MCP hosts', async () => {
    const { app } = await buildApp({
      pool: {} as Pool,
      telemetryDisabled: true,
      allowDevAuth: false,
      publicUrl: 'https://api.example.com',
      mcpUrl: 'https://mcp.example.com',
      webOrigin: 'https://app.example.com',
    });

    try {
      const assets = [
        { path: '/favicon.ico', contentType: 'image/x-icon', expectedBuf: GLASSGATE_FAVICON_ICO },
        { path: '/icon.svg', contentType: 'image/svg+xml', expectedText: GLASSGATE_ICON_SVG },
        { path: '/icon.png', contentType: 'image/png', expectedBuf: GLASSGATE_ICON_PNG },
        { path: '/apple-touch-icon.png', contentType: 'image/png', expectedBuf: GLASSGATE_APPLE_TOUCH_ICON_PNG },
      ] as const;

      for (const host of ['api.example.com', 'mcp.example.com']) {
        for (const asset of assets) {
          const res = await app.inject({
            method: 'GET',
            url: asset.path,
            headers: {
              host,
              origin: 'https://claude.ai',
            },
          });
          expect(res.statusCode).toBe(200);
          expect(res.headers['content-type']).toContain(asset.contentType);
          expect(res.headers['cache-control']).toBe('public, max-age=86400');
          expect(res.headers['access-control-allow-origin']).toBe('https://claude.ai');
          if ('expectedText' in asset) {
            expect(res.body).toBe(asset.expectedText);
            expect(res.body).toContain('#6d28d9');
          } else {
            expect(Buffer.compare(res.rawPayload, asset.expectedBuf)).toBe(0);
          }
        }
      }
    } finally {
      await app.close();
    }
  });

  it('advertises title, websiteUrl, description, and host-matched icons in MCP initialize serverInfo', async () => {
    expect(buildGlassgateMcpServerInfo('https://mcp.example.com/', 'https://app.example.com')).toEqual({
      name: 'glassgate-control-plane',
      title: 'Glassgate',
      version: '0.1.0',
      description:
        'Control plane for AI clients and agents: shared app connectivity, portable memory, scoped permissions, approvals, and tool firewall.',
      websiteUrl: 'https://app.example.com',
      icons: [
        { src: 'https://mcp.example.com/icon.svg', mimeType: 'image/svg+xml', sizes: ['any'] },
        { src: 'https://mcp.example.com/icon.png', mimeType: 'image/png', sizes: ['256x256'] },
        { src: 'https://mcp.example.com/favicon.ico', mimeType: 'image/x-icon', sizes: ['16x16', '32x32'] },
      ],
    });

    const { app } = await buildApp({
      pool: createFakeMcpPool(),
      telemetryDisabled: true,
      allowDevAuth: false,
      publicUrl: 'https://api.example.com',
      mcpUrl: 'https://mcp.example.com',
      webOrigin: 'https://app.example.com',
    });

    try {
      await app.listen({ port: 0, host: '127.0.0.1' });
      const addr = app.server.address();
      if (!addr || typeof addr === 'string') {
        throw new Error('Expected TCP address');
      }

      const initPayload = JSON.stringify({
        jsonrpc: '2.0',
        id: 1,
        method: 'initialize',
        params: {
          protocolVersion: '2025-11-25',
          capabilities: {},
          clientInfo: { name: 'vitest-client', version: '1.0.0' },
        },
      });

      const parseInitializeResult = (text: string) => {
        const dataLine = text
          .split(/\r?\n/)
          .find((l) => l.startsWith('data:'))
          ?.slice(5)
          .trim();
        return JSON.parse(dataLine ?? text) as {
          result?: {
            serverInfo?: {
              name: string;
              title?: string;
              version: string;
              description?: string;
              websiteUrl?: string;
              icons?: Array<{ src: string; mimeType?: string; sizes?: string[] }>;
            };
          };
        };
      };

      const postWithHost = (path: string, host: string) =>
        new Promise<{ statusCode: number; body: string }>((resolve, reject) => {
          const req = http.request(
            {
              hostname: '127.0.0.1',
              port: addr.port,
              path,
              method: 'POST',
              headers: {
                host,
                authorization: 'Bearer gg_test_mcp_token',
                'content-type': 'application/json',
                accept: 'application/json, text/event-stream',
                'content-length': Buffer.byteLength(initPayload),
              },
            },
            (res) => {
              const chunks: Buffer[] = [];
              res.on('data', (c) => chunks.push(c as Buffer));
              res.on('end', () => {
                resolve({
                  statusCode: res.statusCode ?? 0,
                  body: Buffer.concat(chunks).toString('utf8'),
                });
              });
            },
          );
          req.on('error', reject);
          req.write(initPayload);
          req.end();
        });

      const mcpRes = await postWithHost('/', 'mcp.example.com');
      expect(mcpRes.statusCode).toBe(200);
      const mcpInit = parseInitializeResult(mcpRes.body);
      expect(mcpInit.result?.serverInfo).toMatchObject({
        name: 'glassgate-control-plane',
        title: 'Glassgate',
        websiteUrl: 'https://app.example.com',
        icons: [
          { src: 'https://mcp.example.com/icon.svg', mimeType: 'image/svg+xml', sizes: ['any'] },
          { src: 'https://mcp.example.com/icon.png', mimeType: 'image/png', sizes: ['256x256'] },
          { src: 'https://mcp.example.com/favicon.ico', mimeType: 'image/x-icon', sizes: ['16x16', '32x32'] },
        ],
      });

      const apiRes = await postWithHost('/mcp', 'api.example.com');
      expect(apiRes.statusCode).toBe(200);
      const apiInit = parseInitializeResult(apiRes.body);
      expect(apiInit.result?.serverInfo).toMatchObject({
        name: 'glassgate-control-plane',
        title: 'Glassgate',
        websiteUrl: 'https://app.example.com',
        icons: [
          { src: 'https://api.example.com/icon.svg', mimeType: 'image/svg+xml', sizes: ['any'] },
          { src: 'https://api.example.com/icon.png', mimeType: 'image/png', sizes: ['256x256'] },
          { src: 'https://api.example.com/favicon.ico', mimeType: 'image/x-icon', sizes: ['16x16', '32x32'] },
        ],
      });
    } finally {
      await app.close();
    }
  });
});
