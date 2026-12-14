import http from 'node:http';
import { describe, expect, it } from 'vitest';
import {
  CONNECTOR_CATALOG,
  DEFAULT_MCP_TOOL_TIMEOUT_MS,
  GMAIL_REST_BASE_URL,
  InvalidConnectorConfigError,
  MAX_MCP_TOOL_TIMEOUT_MS,
  MCP_PROTOCOL_2025_11,
  MCP_PROTOCOL_2026,
  MIN_MCP_TOOL_TIMEOUT_MS,
  SPOTIFY_REST_BASE_URL,
  ToolMetricsRegistry,
  UpstreamInsufficientScopeError,
  UpstreamUnauthorizedError,
  assertSafeBrowserAuthorizeUrl,
  buildElicitationInputResponses,
  clearClientIdMetadataCache,
  discoverMcpGatewaySnapshot,
  discoverUpstreamMcpOAuth,
  extractSupabaseProjectRefFromUrl,
  fetchClientIdMetadataDocument,
  isGoogleWorkspaceMcpUrl,
  isValidCimdClientIdUrl,
  invokeFederatedMcpTool,
  parseMcpToolTimeoutMs,
  parseWwwAuthenticateChallenge,
  redactSensitiveOutput,
  renderUrlTemplate,
  resolvePinnedHostsForProvider,
  resolveProviderMcpConnectionConfig,
  getBuiltInRestToolsForProvider,
  executeBuiltInRestMcpTool,
  discoverMcpGatewayTools,
  executeVirtualRestTool,
  selectDefaultAllowChoice,
} from '../src/index.js';
import { SecretHandle } from '@glassgate/credentials';

describe('ToolMetricsRegistry', () => {
  it('computes counts, avg, and p95 latency', () => {
    const reg = new ToolMetricsRegistry();
    reg.record({ toolName: 'github_read_file', status: 'success', latencyMs: 10, timestamp: 1000 });
    reg.record({ toolName: 'github_read_file', status: 'success', latencyMs: 20, timestamp: 2000 });
    reg.record({ toolName: 'github_read_file', status: 'blocked', latencyMs: 5, timestamp: 3000 });
    reg.record({ toolName: 'github_read_file', status: 'error', latencyMs: 100, timestamp: 4000 });

    const summary = reg.getSummary();
    expect(summary).toHaveLength(1);
    expect(summary[0]!.totalCalls).toBe(4);
    expect(summary[0]!.successCount).toBe(2);
    expect(summary[0]!.blockedCount).toBe(1);
    expect(summary[0]!.errorCount).toBe(1);
    expect(summary[0]!.avgLatencyMs).toBe(33.75);
    expect(summary[0]!.p95LatencyMs).toBe(100);
  });
});

describe('redactSensitiveOutput', () => {
  it('redacts GitHub tokens, OpenAI keys, Bearer tokens, and PEM keys', () => {
    const input = [
      'token=ghp_1234567890abcdefghijklmnop',
      'key=sk-1234567890abcdefghijklmnop',
      'Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.abc.def',
      '-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC\n-----END PRIVATE KEY-----',
    ].join('\n');

    const output = redactSensitiveOutput(input);
    expect(output).not.toContain('ghp_');
    expect(output).not.toContain('sk-1234');
    expect(output).not.toContain('eyJhbGciOi');
    expect(output).not.toContain('BEGIN PRIVATE KEY');
    expect(output).toContain('[REDACTED]');
  });
});

describe('renderUrlTemplate', () => {
  it('substitutes and URL-encodes path parameters', () => {
    const rendered = renderUrlTemplate('https://api.example.com/repos/{owner}/{repo}/issues', {
      owner: 'acme',
      repo: 'my repo',
    });
    expect(rendered).toBe('https://api.example.com/repos/acme/my%20repo/issues');
  });

  it('throws when a required parameter is missing', () => {
    expect(() => renderUrlTemplate('https://api.example.com/users/{id}', {})).toThrow(
      /Missing required URL template parameter: id/,
    );
  });
});

describe('SSRF protection on gateway & virtual REST', () => {
  it('blocks private IPv4/localhost URLs in discoverMcpGatewayTools', async () => {
    await expect(
      discoverMcpGatewayTools({
        id: 'gw-local',
        name: 'Local',
        url: 'http://127.0.0.1:8080/mcp',
      }),
    ).rejects.toThrow();
  });

  it('blocks metadata IP URLs in executeVirtualRestTool', async () => {
    await expect(
      executeVirtualRestTool(
        {
          name: 'meta',
          description: 'metadata',
          method: 'GET',
          urlTemplate: 'http://169.254.169.254/latest/meta-data/',
        },
        {},
      ),
    ).rejects.toThrow();
  });
});

describe('Connector catalog & built-in REST tools', () => {
  it('includes all required SaaS & MCP connectors with pinned hosts', () => {
    const required = [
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
      'railway',
      'netlify',
      'grafana',
      'postman',
      'resend',
      'expo',
      'deepwiki',
      'asana',
      'monday',
      'clickup',
      'airtable',
      'intercom',
      'calendly',
      'gamma',
      'fireflies',
      'zapier',
      'paypal',
      'square',
      'mixpanel',
      'amplitude',
      'webflow',
      'sanity',
      'contentful',
      'attio',
      'klaviyo',
    ];
    for (const provider of required) {
      const tpl = CONNECTOR_CATALOG.find((c) => c.provider === provider);
      expect(tpl, `Missing catalog entry for ${provider}`).toBeDefined();
    }

    expect(resolvePinnedHostsForProvider('gmail')).toEqual(
      expect.arrayContaining(['gmailmcp.googleapis.com', 'gmail.googleapis.com']),
    );
    expect(resolvePinnedHostsForProvider('slack')).toEqual(
      expect.arrayContaining(['mcp.slack.com', 'slack.com']),
    );
    expect(resolvePinnedHostsForProvider('canva')).toContain('mcp.canva.com');
    expect(resolvePinnedHostsForProvider('dropbox')).toContain('mcp.dropbox.com');
    expect(resolvePinnedHostsForProvider('miro')).toContain('mcp.miro.com');
    expect(resolvePinnedHostsForProvider('todoist')).toContain('ai.todoist.net');
    expect(resolvePinnedHostsForProvider('higgsfield')).toContain('mcp.higgsfield.ai');
    expect(resolvePinnedHostsForProvider('huggingface')).toContain('huggingface.co');
    expect(resolvePinnedHostsForProvider('wordpress')).toContain('public-api.wordpress.com');
    expect(CONNECTOR_CATALOG.find((c) => c.provider === 'posthog')?.defaultMcpUrl).toBe(
      'https://mcp.posthog.com/mcp?mode=tools',
    );
    expect(resolvePinnedHostsForProvider('posthog')).toEqual(
      expect.arrayContaining(['mcp.posthog.com', 'app.posthog.com', 'us.posthog.com', 'eu.posthog.com']),
    );
  });

  it('provides built-in REST tool definitions for Gmail and Spotify and enforces host pinning', async () => {
    const gmail = getBuiltInRestToolsForProvider('gmail');
    expect(gmail?.baseUrl).toBe(GMAIL_REST_BASE_URL);
    expect(gmail?.tools.map((t) => t.name)).toEqual(
      expect.arrayContaining(['list_messages', 'search_messages', 'get_message', 'create_draft', 'send_message']),
    );

    const spotify = getBuiltInRestToolsForProvider('spotify');
    expect(spotify?.baseUrl).toBe(SPOTIFY_REST_BASE_URL);
    expect(spotify?.tools.map((t) => t.name)).toEqual(
      expect.arrayContaining(['get_current_playback', 'search', 'list_playlists', 'play', 'pause']),
    );

    const outlook = getBuiltInRestToolsForProvider('outlook');
    expect(outlook?.tools.map((t) => t.name)).toEqual(
      expect.arrayContaining(['list_messages', 'search_messages', 'get_message', 'create_draft', 'send_message']),
    );

    const outlookCal = getBuiltInRestToolsForProvider('outlook_calendar');
    expect(outlookCal?.tools.map((t) => t.name)).toEqual(
      expect.arrayContaining(['list_events', 'get_event', 'create_event']),
    );

    const onedrive = getBuiltInRestToolsForProvider('onedrive');
    expect(onedrive?.tools.map((t) => t.name)).toEqual(
      expect.arrayContaining(['list_files', 'search_files', 'get_file_metadata']),
    );

    const wrongHostHandle = new SecretHandle('tok_123', {
      provider: 'oauth_token',
      alias: 'wrong',
      allowedHosts: ['evil.example.com'],
    });
    await expect(
      executeBuiltInRestMcpTool({
        mcpUrl: GMAIL_REST_BASE_URL,
        toolName: 'list_labels',
        args: {},
        bearerToken: wrongHostHandle,
      }),
    ).rejects.toThrow(/locked to \[evil\.example\.com\]/i);
  });

  it('detects Google Workspace MCP URLs and executes 2026-07-28 stateless discovery + form elicitation', async () => {
    expect(isGoogleWorkspaceMcpUrl('https://gmailmcp.googleapis.com/mcp/v1')).toBe(true);
    expect(isGoogleWorkspaceMcpUrl('https://calendarmcp.googleapis.com/mcp/v1')).toBe(true);
    expect(isGoogleWorkspaceMcpUrl('https://drivemcp.googleapis.com/mcp/v1')).toBe(true);
    expect(isGoogleWorkspaceMcpUrl('https://people.googleapis.com/mcp/v1')).toBe(true);
    expect(isGoogleWorkspaceMcpUrl('https://gmail.googleapis.com/gmail/v1')).toBe(false);
    expect(isGoogleWorkspaceMcpUrl('https://mcp.example.com/mcp')).toBe(false);

    const seenHeaders: Array<Record<string, string | string[] | undefined>> = [];
    const seenMethods: string[] = [];

    const server = http.createServer(async (req, res) => {
      const chunks: Buffer[] = [];
      for await (const c of req) chunks.push(c as Buffer);
      const rpc = JSON.parse(Buffer.concat(chunks).toString('utf8')) as {
        id: unknown;
        method: string;
        params?: Record<string, unknown>;
      };
      seenHeaders.push(req.headers);
      seenMethods.push(rpc.method);

      expect(req.headers['mcp-protocol-version']).toBe(MCP_PROTOCOL_2026);
      expect(req.headers['mcp-method']).toBe(rpc.method);
      const meta = (rpc.params?._meta ?? {}) as Record<string, unknown>;
      expect(meta['io.modelcontextprotocol/protocolVersion']).toBe(MCP_PROTOCOL_2026);
      expect(meta['io.modelcontextprotocol/clientCapabilities']).toEqual({ elicitation: { form: {} } });

      res.setHeader('Content-Type', 'application/json');
      if (rpc.method === 'server/discover') {
        res.end(
          JSON.stringify({
            jsonrpc: '2.0',
            id: rpc.id,
            result: {
              _meta: { 'io.modelcontextprotocol/serverInfo': { name: 'gmailmcp', version: 'ESF' } },
              capabilities: { tools: { listChanged: false } },
              instructions: 'Gmail MCP server',
              supportedVersions: ['2025-03-26', '2026-07-28'],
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
              tools: [{ name: 'search_threads', description: 'Search threads' }],
            },
          }),
        );
        return;
      }
      if (rpc.method === 'tools/call') {
        expect(req.headers['mcp-name']).toBe('search_threads');
        const hasResponses = Boolean(rpc.params?.inputResponses);
        if (!hasResponses) {
          res.end(
            JSON.stringify({
              jsonrpc: '2.0',
              id: rpc.id,
              result: {
                resultType: 'input_required',
                requestState: '{"elicitationId":"el-1","requestBinding":"sig-1"}',
                inputRequests: {
                  approval_choice: {
                    method: 'elicitation/create',
                    params: {
                      mode: 'form',
                      message: 'Allow reading **1 email thread** with token ya29.secret_value_should_redact_123456',
                      _meta: { learn_more_url: 'javascript:alert(1)' },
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
        expect(rpc.params?.requestState).toBe('{"elicitationId":"el-1","requestBinding":"sig-1"}');
        expect(rpc.params?.inputResponses).toEqual({
          approval_choice: {
            action: 'accept',
            content: { approval_choice: 'ALLOW_TOOL_ALWAYS' },
          },
        });
        res.end(
          JSON.stringify({
            jsonrpc: '2.0',
            id: rpc.id,
            result: {
              resultType: 'complete',
              content: [{ type: 'text', text: JSON.stringify({ threads: [{ id: 't-1' }] }) }],
            },
          }),
        );
        return;
      }
      res.statusCode = 404;
      res.end('{}');
    });

    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    const addr = server.address() as { port: number };
    const url = `http://127.0.0.1:${addr.port}/mcp/v1`;

    try {
      const gw = {
        id: 'gw-google',
        name: 'Gmail',
        url,
        allowInsecureLocal: true,
        protocolVersion: MCP_PROTOCOL_2026,
      };
      const snap = await discoverMcpGatewaySnapshot(gw);
      expect(snap.serverInfo.serverName).toBe('gmailmcp');
      expect(snap.serverInfo.iconUrl).toBeUndefined();
      expect(snap.serverInfo.protocolVersion).toBe(MCP_PROTOCOL_2026);
      expect(snap.serverInfo.supportedVersions).toContain(MCP_PROTOCOL_2026);
      expect(snap.tools.map((t) => t.name)).toEqual(['search_threads']);
      expect(seenMethods).not.toContain('initialize');

      const firstCall = await invokeFederatedMcpTool(gw, 'search_threads', { pageSize: 5 });
      expect(firstCall.resultType).toBe('input_required');
      expect(firstCall.elicitation?.prompts).toHaveLength(1);
      const prompt = firstCall.elicitation!.prompts[0]!;
      expect(prompt.message).toContain('[REDACTED]');
      expect(prompt.message).not.toContain('ya29.');
      expect(prompt.learnMoreUrl).toBeUndefined();
      expect(selectDefaultAllowChoice(firstCall.elicitation!.prompts)).toBe('ALLOW_ONCE');

      const inputResponses = buildElicitationInputResponses(firstCall.elicitation!.prompts, 'ALLOW_TOOL_ALWAYS');
      const replay = await invokeFederatedMcpTool(gw, 'search_threads', { pageSize: 5 }, undefined, {
        requestState: firstCall.elicitation!.requestState,
        inputResponses,
      });
      expect(replay.resultType).toBe('complete');
      expect(replay.isError).toBe(false);
      expect(replay.content[0]?.text).toContain('t-1');
    } finally {
      server.close();
    }
  });

  it('paginates tools/list via nextCursor and throws UpstreamUnauthorizedError on HTTP 401', async () => {
    let return401 = false;
    const server = http.createServer(async (req, res) => {
      if (return401) {
        res.statusCode = 401;
        res.setHeader('content-type', 'application/json');
        res.end(JSON.stringify({ error: 'invalid_token' }));
        return;
      }
      const chunks: Buffer[] = [];
      for await (const c of req) chunks.push(c as Buffer);
      const rpc = JSON.parse(Buffer.concat(chunks).toString('utf8')) as {
        id: string;
        method: string;
        params?: { cursor?: string };
      };
      res.setHeader('content-type', 'application/json');
      if (rpc.method === 'initialize') {
        res.end(
          JSON.stringify({
            jsonrpc: '2.0',
            id: rpc.id,
            result: { protocolVersion: '2025-03-26', serverInfo: { name: 'paged-mcp' }, capabilities: { tools: {} } },
          }),
        );
        return;
      }
      if (rpc.method === 'tools/list') {
        if (!rpc.params?.cursor) {
          res.end(
            JSON.stringify({
              jsonrpc: '2.0',
              id: rpc.id,
              result: {
                tools: [{ name: 'tool_page_1', description: 'First page tool' }],
                nextCursor: 'page-2',
              },
            }),
          );
          return;
        }
        res.end(
          JSON.stringify({
            jsonrpc: '2.0',
            id: rpc.id,
            result: {
              tools: [{ name: 'tool_page_2', description: 'Second page tool' }],
            },
          }),
        );
        return;
      }
      res.end(JSON.stringify({ jsonrpc: '2.0', id: rpc.id, result: {} }));
    });

    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    const addr = server.address() as { port: number };
    const gw = {
      id: 'gw-paged',
      name: 'Paged',
      url: `http://127.0.0.1:${addr.port}/mcp`,
      allowInsecureLocal: true,
    };

    try {
      const snap = await discoverMcpGatewaySnapshot(gw);
      expect(snap.tools.map((t) => t.name)).toEqual(['tool_page_1', 'tool_page_2']);

      return401 = true;
      await expect(invokeFederatedMcpTool(gw, 'tool_page_1', {})).rejects.toBeInstanceOf(UpstreamUnauthorizedError);
      await expect(discoverMcpGatewaySnapshot(gw)).rejects.toBeInstanceOf(UpstreamUnauthorizedError);
    } finally {
      server.close();
    }
  });

  it('registers upstream OAuth DCR clients as Glassgate Connect by default', async () => {
    let seenProbeClientName: string | undefined;
    let seenDcrClientName: string | undefined;

    const server = http.createServer(async (req, res) => {
      const chunks: Buffer[] = [];
      for await (const c of req) chunks.push(c as Buffer);
      const rawBody = Buffer.concat(chunks).toString('utf8');

      if (req.url === '/mcp' && req.method === 'POST') {
        const rpc = JSON.parse(rawBody) as { params?: { clientInfo?: { name?: string } } };
        seenProbeClientName = rpc.params?.clientInfo?.name;
        const addr = server.address() as { port: number };
        res.statusCode = 401;
        res.setHeader(
          'www-authenticate',
          `Bearer resource_metadata="http://127.0.0.1:${addr.port}/.well-known/oauth-protected-resource"`,
        );
        res.end();
        return;
      }

      if (req.url === '/.well-known/oauth-protected-resource' && req.method === 'GET') {
        const addr = server.address() as { port: number };
        res.setHeader('content-type', 'application/json');
        res.end(
          JSON.stringify({
            resource: `http://127.0.0.1:${addr.port}/mcp`,
            authorization_servers: [`http://127.0.0.1:${addr.port}`],
            scopes_supported: ['mcp:tools'],
          }),
        );
        return;
      }

      if (req.url === '/.well-known/oauth-authorization-server' && req.method === 'GET') {
        const addr = server.address() as { port: number };
        res.setHeader('content-type', 'application/json');
        res.end(
          JSON.stringify({
            authorization_endpoint: `http://127.0.0.1:${addr.port}/oauth/authorize`,
            token_endpoint: `http://127.0.0.1:${addr.port}/oauth/token`,
            registration_endpoint: `http://127.0.0.1:${addr.port}/oauth/register`,
          }),
        );
        return;
      }

      if (req.url === '/oauth/register' && req.method === 'POST') {
        const reg = JSON.parse(rawBody) as { client_name?: string };
        seenDcrClientName = reg.client_name;
        res.statusCode = 201;
        res.setHeader('content-type', 'application/json');
        res.end(JSON.stringify({ client_id: 'dyn-client-123' }));
        return;
      }

      res.statusCode = 404;
      res.end();
    });

    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    const addr = server.address() as { port: number };

    try {
      const discovery = await discoverUpstreamMcpOAuth(
        `http://127.0.0.1:${addr.port}/mcp`,
        'http://127.0.0.1:4000/v1/connections/oauth/callback',
        { allowInsecureLocal: true },
      );
      expect(discovery.requiresAuth).toBe(true);
      expect(discovery.registeredClientId).toBe('dyn-client-123');
      expect(seenProbeClientName).toBe('Glassgate Connect');
      expect(seenDcrClientName).toBe('Glassgate Connect');
    } finally {
      server.close();
    }
  });

  it('discovers CIMD-only MCP 2025-11-25 endpoints without DCR and parses WWW-Authenticate scopes', async () => {
    const server = http.createServer(async (req, res) => {
      const addr = server.address() as { port: number };
      if (req.url === '/mcp' && req.method === 'POST') {
        res.statusCode = 401;
        res.setHeader(
          'www-authenticate',
          `Bearer resource_metadata="http://127.0.0.1:${addr.port}/.well-known/oauth-protected-resource/mcp", scope="openid profile email offline_access"`,
        );
        res.end(JSON.stringify({ error: 'unauthorized' }));
        return;
      }
      if (req.url === '/.well-known/oauth-protected-resource/mcp' && req.method === 'GET') {
        res.setHeader('content-type', 'application/json');
        res.end(
          JSON.stringify({
            resource: `http://127.0.0.1:${addr.port}/mcp`,
            authorization_servers: [`http://127.0.0.1:${addr.port}`],
            scopes_supported: ['openid', 'profile', 'email', 'offline_access'],
            resource_documentation: 'https://docs.example.com',
          }),
        );
        return;
      }
      if (req.url === '/.well-known/oauth-authorization-server' && req.method === 'GET') {
        res.setHeader('content-type', 'application/json');
        res.end(
          JSON.stringify({
            issuer: `http://127.0.0.1:${addr.port}`,
            authorization_endpoint: `http://127.0.0.1:${addr.port}/oauth/authorize`,
            token_endpoint: `http://127.0.0.1:${addr.port}/oauth/token`,
            token_endpoint_auth_methods_supported: ['client_secret_basic', 'none', 'client_secret_post'],
            code_challenge_methods_supported: ['S256'],
            client_id_metadata_document_supported: true,
          }),
        );
        return;
      }
      res.statusCode = 404;
      res.end();
    });

    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    const addr = server.address() as { port: number };
    const cimdUrl = 'https://api.example.com/.well-known/oauth-client.json';

    try {
      const discovery = await discoverUpstreamMcpOAuth(
        `http://127.0.0.1:${addr.port}/mcp`,
        'https://api.example.com/v1/connections/oauth/callback',
        { allowInsecureLocal: true, clientMetadataUrl: cimdUrl },
      );
      expect(discovery.requiresAuth).toBe(true);
      expect(discovery.clientIdMetadataDocumentSupported).toBe(true);
      expect(discovery.clientAuthMode).toBe('cimd');
      expect(discovery.cimdClientId).toBe(cimdUrl);
      expect(discovery.registeredClientId).toBe(cimdUrl);
      expect(discovery.tokenEndpointAuthMethod).toBe('none');
      expect(discovery.scopesSupported).toEqual(['openid', 'profile', 'email', 'offline_access']);
      expect(discovery.resourceDocumentation).toBe('https://docs.example.com');

      // When CIMD metadata URL is unavailable, surfaces clear CIMD diagnostic instead of DCR fallback
      const noCimd = await discoverUpstreamMcpOAuth(
        `http://127.0.0.1:${addr.port}/mcp`,
        'http://127.0.0.1:4123/v1/connections/oauth/callback',
        { allowInsecureLocal: true },
      );
      expect(noCimd.clientAuthMode).toBe('manual_required');
      expect(noCimd.registeredClientId).toBeUndefined();
      expect(noCimd.cimdUnavailableReason).toContain('CIMD');
    } finally {
      server.close();
    }
  });

  it('prefers CIMD over DCR when upstream advertises both', async () => {
    let dcrCalled = false;
    const server = http.createServer(async (req, res) => {
      const addr = server.address() as { port: number };
      if (req.url === '/mcp' && req.method === 'POST') {
        res.statusCode = 401;
        res.setHeader(
          'www-authenticate',
          `Bearer resource_metadata="http://127.0.0.1:${addr.port}/.well-known/oauth-protected-resource"`,
        );
        res.end();
        return;
      }
      if (req.url === '/.well-known/oauth-protected-resource') {
        res.setHeader('content-type', 'application/json');
        res.end(
          JSON.stringify({
            resource: `http://127.0.0.1:${addr.port}/mcp`,
            authorization_servers: [`http://127.0.0.1:${addr.port}`],
          }),
        );
        return;
      }
      if (req.url === '/.well-known/oauth-authorization-server') {
        res.setHeader('content-type', 'application/json');
        res.end(
          JSON.stringify({
            authorization_endpoint: `http://127.0.0.1:${addr.port}/oauth/authorize`,
            token_endpoint: `http://127.0.0.1:${addr.port}/oauth/token`,
            registration_endpoint: `http://127.0.0.1:${addr.port}/oauth/register`,
            client_id_metadata_document_supported: true,
          }),
        );
        return;
      }
      if (req.url === '/oauth/register') {
        dcrCalled = true;
        res.statusCode = 201;
        res.setHeader('content-type', 'application/json');
        res.end(JSON.stringify({ client_id: 'should-not-be-used' }));
        return;
      }
      res.statusCode = 404;
      res.end();
    });

    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    const addr = server.address() as { port: number };

    try {
      const cimdUrl = 'https://api.example.com/.well-known/oauth-client.json';
      const discovery = await discoverUpstreamMcpOAuth(
        `http://127.0.0.1:${addr.port}/mcp`,
        'https://api.example.com/v1/connections/oauth/callback',
        { allowInsecureLocal: true, clientMetadataUrl: cimdUrl },
      );
      expect(discovery.clientAuthMode).toBe('cimd');
      expect(discovery.registeredClientId).toBe(cimdUrl);
      expect(discovery.scopesSupported).toEqual([]);
      expect(dcrCalled).toBe(false);
    } finally {
      server.close();
    }
  });

  it('validates CIMD URLs and enforces strict metadata document verification', async () => {
    expect(isValidCimdClientIdUrl('https://api.example.com/.well-known/oauth-client.json')).toBe(true);
    expect(isValidCimdClientIdUrl('https://api.example.com/')).toBe(false);
    expect(isValidCimdClientIdUrl('https://api.example.com')).toBe(false);
    expect(isValidCimdClientIdUrl('https://api.example.com/a/../b.json')).toBe(false);
    expect(isValidCimdClientIdUrl('https://api.example.com/client.json#frag')).toBe(false);
    expect(isValidCimdClientIdUrl('https://user:pass@api.example.com/client.json')).toBe(false);
    expect(isValidCimdClientIdUrl('http://api.example.com/client.json')).toBe(false);
    expect(isValidCimdClientIdUrl('http://127.0.0.1:4000/client.json', false)).toBe(false);
    expect(isValidCimdClientIdUrl('http://127.0.0.1:4000/client.json', true)).toBe(true);

    clearClientIdMetadataCache();
    let hits = 0;
    const server = http.createServer((req, res) => {
      hits += 1;
      const addr = server.address() as { port: number };
      const base = `http://127.0.0.1:${addr.port}`;
      if (req.url === '/valid.json') {
        res.setHeader('content-type', 'application/json');
        res.setHeader('cache-control', 'public, max-age=120');
        res.end(
          JSON.stringify({
            client_id: `${base}/valid.json`,
            client_name: 'Valid MCP Client',
            redirect_uris: ['http://127.0.0.1:9999/cb'],
            grant_types: ['authorization_code', 'refresh_token'],
            response_types: ['code'],
            token_endpoint_auth_method: 'none',
          }),
        );
        return;
      }
      if (req.url === '/mismatch.json') {
        res.setHeader('content-type', 'application/json');
        res.end(
          JSON.stringify({
            client_id: 'https://other.example.com/client.json',
            redirect_uris: ['http://127.0.0.1:9999/cb'],
          }),
        );
        return;
      }
      if (req.url === '/secret-method.json') {
        res.setHeader('content-type', 'application/json');
        res.end(
          JSON.stringify({
            client_id: `${base}/secret-method.json`,
            redirect_uris: ['http://127.0.0.1:9999/cb'],
            token_endpoint_auth_method: 'client_secret_post',
          }),
        );
        return;
      }
      if (req.url === '/bad-redirect.json') {
        res.setHeader('content-type', 'application/json');
        res.end(
          JSON.stringify({
            client_id: `${base}/bad-redirect.json`,
            redirect_uris: ['javascript:alert(1)'],
          }),
        );
        return;
      }
      res.statusCode = 404;
      res.end();
    });

    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    const addr = server.address() as { port: number };
    const base = `http://127.0.0.1:${addr.port}`;

    try {
      const doc1 = await fetchClientIdMetadataDocument(`${base}/valid.json`, { allowInsecureLocal: true });
      const doc2 = await fetchClientIdMetadataDocument(`${base}/valid.json`, { allowInsecureLocal: true });
      expect(doc1.client_name).toBe('Valid MCP Client');
      expect(doc2.client_id).toBe(`${base}/valid.json`);
      expect(hits).toBe(1); // served from TTL cache on second call

      await expect(
        fetchClientIdMetadataDocument(`${base}/mismatch.json`, { allowInsecureLocal: true }),
      ).rejects.toThrow(/must exactly match/);
      await expect(
        fetchClientIdMetadataDocument(`${base}/secret-method.json`, { allowInsecureLocal: true }),
      ).rejects.toThrow(/token_endpoint_auth_method/);
      await expect(
        fetchClientIdMetadataDocument(`${base}/bad-redirect.json`, { allowInsecureLocal: true }),
      ).rejects.toThrow(/invalid redirect_uri/);
    } finally {
      server.close();
      clearClientIdMetadataCache();
    }
  });

  it('negotiates MCP 2025-11-25, sends notifications/initialized and MCP-Protocol-Version, and handles 403 insufficient_scope', async () => {
    const seenMethods: string[] = [];
    const seenProtocolHeaders: Record<string, string | undefined> = {};

    const server = http.createServer(async (req, res) => {
      const chunks: Buffer[] = [];
      for await (const c of req) chunks.push(c as Buffer);
      const rpc = JSON.parse(Buffer.concat(chunks).toString('utf8')) as {
        id?: unknown;
        method: string;
        params?: { protocolVersion?: string; name?: string };
      };
      seenMethods.push(rpc.method);
      seenProtocolHeaders[rpc.method] = req.headers['mcp-protocol-version'] as string | undefined;

      if (rpc.method === 'initialize') {
        expect(rpc.params?.protocolVersion).toBe(MCP_PROTOCOL_2025_11);
        res.setHeader('content-type', 'application/json');
        res.setHeader('mcp-session-id', 'sess-2025-11');
        res.end(
          JSON.stringify({
            jsonrpc: '2.0',
            id: rpc.id,
            result: {
              protocolVersion: MCP_PROTOCOL_2025_11,
              serverInfo: { name: 'modern-mcp' },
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
        res.setHeader('content-type', 'application/json');
        res.end(
          JSON.stringify({
            jsonrpc: '2.0',
            id: rpc.id,
            result: { tools: [{ name: 'draw_shape', description: 'Draw on canvas' }] },
          }),
        );
        return;
      }

      if (rpc.method === 'tools/call') {
        res.statusCode = 403;
        res.setHeader(
          'www-authenticate',
          'Bearer error="insufficient_scope", scope="canvas:write offline_access", error_description="Need canvas:write"',
        );
        res.end(JSON.stringify({ error: 'insufficient_scope' }));
        return;
      }

      res.statusCode = 404;
      res.end();
    });

    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    const addr = server.address() as { port: number };
    const url = `http://127.0.0.1:${addr.port}/mcp`;

    try {
      const snap = await discoverMcpGatewaySnapshot({
        id: 'modern-1',
        name: 'Modern MCP',
        url,
        allowInsecureLocal: true,
      });
      expect(snap.serverInfo.protocolVersion).toBe(MCP_PROTOCOL_2025_11);
      expect(snap.tools).toHaveLength(1);
      expect(seenMethods.slice(0, 3)).toEqual(['initialize', 'notifications/initialized', 'tools/list']);
      expect(seenProtocolHeaders['notifications/initialized']).toBe(MCP_PROTOCOL_2025_11);
      expect(seenProtocolHeaders['tools/list']).toBe(MCP_PROTOCOL_2025_11);

      const challenge = parseWwwAuthenticateChallenge(
        'Bearer error="insufficient_scope", scope="canvas:write offline_access"',
      );
      expect(challenge.error).toBe('insufficient_scope');
      expect(challenge.scopes).toEqual(['canvas:write', 'offline_access']);

      await expect(
        invokeFederatedMcpTool(
          { id: 'modern-1', name: 'Modern MCP', url, allowInsecureLocal: true },
          'draw_shape',
          {},
        ),
      ).rejects.toBeInstanceOf(UpstreamInsufficientScopeError);
      expect(seenProtocolHeaders['tools/call']).toBe(MCP_PROTOCOL_2025_11);
    } finally {
      server.close();
    }
  });

  it('extracts and resolves MCP serverInfo.icons preferring SVG/PNG over ICO and rejecting non-HTTPS URLs', async () => {
    const server = http.createServer(async (req, res) => {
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
              protocolVersion: MCP_PROTOCOL_2025_11,
              serverInfo: {
                name: 'tldraw-mcp',
                title: 'tldraw',
                websiteUrl: 'https://tldraw.com',
                icons: [
                  { src: 'http://insecure.example/bad.png', mimeType: 'image/png' },
                  { src: '/favicon.ico', mimeType: 'image/x-icon' },
                  { src: '/brand/logo.svg', mimeType: 'image/svg+xml' },
                ],
              },
              capabilities: { tools: {} },
            },
          }),
        );
        return;
      }
      res.end(JSON.stringify({ jsonrpc: '2.0', id: rpc.id, result: { tools: [] } }));
    });

    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    const addr = server.address() as { port: number };
    try {
      const snap = await discoverMcpGatewaySnapshot({
        id: 'icon-1',
        name: 'tldraw',
        url: `http://127.0.0.1:${addr.port}/mcp`,
        allowInsecureLocal: true,
      });
      expect(snap.serverInfo.iconUrl).toBe('https://tldraw.com/brand/logo.svg');
      expect(snap.serverInfo.websiteUrl).toBe('https://tldraw.com');
    } finally {
      server.close();
    }
  });

  it('rejects malicious authorization_endpoint schemes and private token_endpoint URLs during OAuth discovery', async () => {
    expect(() => assertSafeBrowserAuthorizeUrl('javascript:alert(1)')).toThrow();
    expect(() => assertSafeBrowserAuthorizeUrl('data:text/html,<script>alert(1)</script>')).toThrow();
    expect(() => assertSafeBrowserAuthorizeUrl('http://evil.example/oauth/authorize')).toThrow();
    expect(() => assertSafeBrowserAuthorizeUrl('https://user:pass@evil.example/authorize')).toThrow();
    expect(() => assertSafeBrowserAuthorizeUrl('https://169.254.169.254/authorize')).toThrow();
    expect(() => assertSafeBrowserAuthorizeUrl('https://[::1]/authorize')).toThrow();
    expect(() => assertSafeBrowserAuthorizeUrl('https://localhost./authorize')).toThrow();
    expect(assertSafeBrowserAuthorizeUrl('https://auth.example.com/authorize').origin).toBe(
      'https://auth.example.com',
    );

    // Malicious upstream MCP server returning a javascript: authorization_endpoint
    const evilServer = http.createServer((req, res) => {
      const host = req.headers.host;
      if (req.method === 'POST' && req.url === '/mcp') {
        res.statusCode = 401;
        res.setHeader(
          'www-authenticate',
          `Bearer resource_metadata="http://${host}/.well-known/oauth-protected-resource"`,
        );
        res.end('Unauthorized');
        return;
      }
      if (req.url === '/.well-known/oauth-protected-resource') {
        res.setHeader('content-type', 'application/json');
        res.end(
          JSON.stringify({
            resource: `http://${host}/mcp`,
            authorization_servers: [`http://${host}`],
          }),
        );
        return;
      }
      if (req.url === '/.well-known/oauth-authorization-server') {
        res.setHeader('content-type', 'application/json');
        res.end(
          JSON.stringify({
            issuer: `http://${host}`,
            authorization_endpoint: 'javascript:alert(document.domain)',
            token_endpoint: `http://${host}/token`,
          }),
        );
        return;
      }
      res.statusCode = 404;
      res.end();
    });

    await new Promise<void>((resolve) => evilServer.listen(0, '127.0.0.1', resolve));
    const addr = evilServer.address() as { port: number };
    try {
      await expect(
        discoverUpstreamMcpOAuth(
          `http://127.0.0.1:${addr.port}/mcp`,
          'http://127.0.0.1:4000/v1/connections/oauth/callback',
          { allowInsecureLocal: true },
        ),
      ).rejects.toThrow(/Blocked OAuth authorization_endpoint protocol/);
    } finally {
      evilServer.close();
    }
  });

  it('parses and clamps MCP tool timeouts and honors custom timeoutMs on invokeFederatedMcpTool', async () => {
    expect(parseMcpToolTimeoutMs(undefined)).toBe(DEFAULT_MCP_TOOL_TIMEOUT_MS);
    expect(parseMcpToolTimeoutMs('')).toBe(DEFAULT_MCP_TOOL_TIMEOUT_MS);
    expect(parseMcpToolTimeoutMs('not-a-number')).toBe(DEFAULT_MCP_TOOL_TIMEOUT_MS);
    expect(parseMcpToolTimeoutMs(-50)).toBe(DEFAULT_MCP_TOOL_TIMEOUT_MS);
    expect(parseMcpToolTimeoutMs('100')).toBe(MIN_MCP_TOOL_TIMEOUT_MS);
    expect(parseMcpToolTimeoutMs('99999999')).toBe(MAX_MCP_TOOL_TIMEOUT_MS);
    expect(parseMcpToolTimeoutMs('300000')).toBe(300_000);

    const server = http.createServer(async (req, res) => {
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
              protocolVersion: MCP_PROTOCOL_2025_11,
              serverInfo: { name: 'slow-mcp' },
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
      if (rpc.method === 'tools/call') {
        await new Promise((r) => setTimeout(r, 120));
        res.end(
          JSON.stringify({
            jsonrpc: '2.0',
            id: rpc.id,
            result: { content: [{ type: 'text', text: 'deep-research-done' }], isError: false },
          }),
        );
        return;
      }
      res.statusCode = 404;
      res.end();
    });

    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    const addr = server.address() as { port: number };
    const url = `http://127.0.0.1:${addr.port}/mcp`;

    try {
      await expect(
        invokeFederatedMcpTool(
          { id: 'slow-1', name: 'Slow MCP', url, allowInsecureLocal: true, timeoutMs: 40 },
          'deep_research',
          {},
        ),
      ).rejects.toThrow(/timed out after 40ms/i);

      const okRes = await invokeFederatedMcpTool(
        { id: 'slow-1', name: 'Slow MCP', url, allowInsecureLocal: true, timeoutMs: 2_000 },
        'deep_research',
        {},
      );
      expect(okRes.isError).toBe(false);
      expect(okRes.content[0]?.text).toBe('deep-research-done');
    } finally {
      server.close();
    }
  });

  it('attaches, updates, clears, and validates Supabase ?project_ref= query parameters', () => {
    // 1. General connection without project_ref leaves default URL untouched
    expect(
      resolveProviderMcpConnectionConfig({
        provider: 'supabase',
        mcpUrl: 'https://mcp.supabase.com/mcp',
      }),
    ).toEqual({
      mcpUrl: 'https://mcp.supabase.com/mcp',
      allowedResources: undefined,
      projectRef: null,
    });

    // 2. General connection + optional project ref via allowedResources attaches ?project_ref=
    expect(
      resolveProviderMcpConnectionConfig({
        provider: 'supabase',
        mcpUrl: 'https://mcp.supabase.com/mcp',
        allowedResources: ['abcdefghijklmnopqrst'],
      }),
    ).toEqual({
      mcpUrl: 'https://mcp.supabase.com/mcp?project_ref=abcdefghijklmnopqrst',
      allowedResources: ['abcdefghijklmnopqrst'],
      projectRef: 'abcdefghijklmnopqrst',
    });

    // 3. Explicit projectRef with omitted mcpUrl defaults to official Supabase MCP endpoint
    expect(
      resolveProviderMcpConnectionConfig({
        provider: 'supabase',
        projectRef: 'proj_staging-1',
      }),
    ).toEqual({
      mcpUrl: 'https://mcp.supabase.com/mcp?project_ref=proj_staging-1',
      allowedResources: ['proj_staging-1'],
      projectRef: 'proj_staging-1',
    });

    // 4. Preserves existing query params (e.g. read_only=true, features=database,docs)
    expect(
      resolveProviderMcpConnectionConfig({
        provider: 'supabase',
        mcpUrl: 'https://mcp.supabase.com/mcp?read_only=true&features=database,docs',
        allowedResources: ['abcdefghijklmnopqrst'],
      }),
    ).toEqual({
      mcpUrl: 'https://mcp.supabase.com/mcp?read_only=true&features=database%2Cdocs&project_ref=abcdefghijklmnopqrst',
      allowedResources: ['abcdefghijklmnopqrst'],
      projectRef: 'abcdefghijklmnopqrst',
    });

    // 5. Preserves ?project_ref= already in mcpUrl on create when allowedResources defaults to []
    expect(
      resolveProviderMcpConnectionConfig({
        provider: 'supabase',
        mcpUrl: 'https://mcp.supabase.com/mcp?project_ref=urlref12345',
        allowedResources: [],
        clearProjectRefWhenEmpty: false,
      }),
    ).toEqual({
      mcpUrl: 'https://mcp.supabase.com/mcp?project_ref=urlref12345',
      allowedResources: ['urlref12345'],
      projectRef: 'urlref12345',
    });
    expect(extractSupabaseProjectRefFromUrl('https://mcp.supabase.com/mcp?project_ref=urlref12345')).toBe(
      'urlref12345',
    );

    // 6. Clearing allowedResources on edit removes ?project_ref= while preserving other params
    expect(
      resolveProviderMcpConnectionConfig({
        provider: 'supabase',
        mcpUrl: 'https://mcp.supabase.com/mcp?read_only=true&project_ref=oldref',
        allowedResources: [],
        clearProjectRefWhenEmpty: true,
      }),
    ).toEqual({
      mcpUrl: 'https://mcp.supabase.com/mcp?read_only=true',
      allowedResources: [],
      projectRef: null,
    });

    // 7. Legacy OAuth allowed_resources containing the self-URL normalizes cleanly
    expect(
      resolveProviderMcpConnectionConfig({
        provider: 'supabase',
        mcpUrl: 'https://mcp.supabase.com/mcp',
        allowedResources: ['https://mcp.supabase.com/mcp'],
        clearProjectRefWhenEmpty: true,
      }),
    ).toEqual({
      mcpUrl: 'https://mcp.supabase.com/mcp',
      allowedResources: [],
      projectRef: null,
    });

    // 8. Fails closed on multiple project refs or query-injection / arbitrary URL values
    expect(() =>
      resolveProviderMcpConnectionConfig({
        provider: 'supabase',
        mcpUrl: 'https://mcp.supabase.com/mcp',
        allowedResources: ['proj-one', 'proj-two'],
      }),
    ).toThrow(InvalidConnectorConfigError);

    expect(() =>
      resolveProviderMcpConnectionConfig({
        provider: 'supabase',
        mcpUrl: 'https://mcp.supabase.com/mcp',
        allowedResources: ['abc&read_only=false'],
      }),
    ).toThrow(InvalidConnectorConfigError);

    expect(() =>
      resolveProviderMcpConnectionConfig({
        provider: 'supabase',
        mcpUrl: 'https://mcp.supabase.com/mcp',
        allowedResources: ['https://evil.example/mcp?project_ref=abc'],
      }),
    ).toThrow(InvalidConnectorConfigError);

    // 9. Non-Supabase providers pass through untouched
    expect(
      resolveProviderMcpConnectionConfig({
        provider: 'linear',
        mcpUrl: 'https://mcp.linear.app/mcp',
        allowedResources: ['ENG', 'PRODUCT'],
      }),
    ).toEqual({
      mcpUrl: 'https://mcp.linear.app/mcp',
      allowedResources: ['ENG', 'PRODUCT'],
    });
  });
});
