import type { FastifyInstance } from 'fastify';
import type { Pool } from 'pg';
import { DiscoverGatewaySchema } from '@glassgate/contracts';
import {
  UpstreamUnauthorizedError,
  discoverMcpGatewaySnapshot,
  discoverUpstreamMcpOAuth,
  globalToolMetrics,
} from '@glassgate/integrations';
import { scanMcpToolDefinitions } from '@glassgate/firewall';
import { createNoopTelemetryClient, type TelemetryClient } from '@glassgate/telemetry';
import type { ApiConfig } from '../config.js';
import { resolveUpstreamClientMetadata } from '../config.js';
import { requireHuman } from '../auth-middleware.js';

function inferFriendlyNameFromUrl(rawUrl: string): string | undefined {
  try {
    const host = new URL(rawUrl).hostname.toLowerCase();
    const parts = host.split('.').filter(Boolean);
    const cleaned = parts.filter((p) => !['mcp', 'api', 'www', 'app', 'com', 'org', 'io', 'dev', 'ai', 'net', 'co'].includes(p));
    const core = cleaned[0] ?? parts[0];
    if (!core || /^\d+$/.test(core)) return undefined;
    return core.charAt(0).toUpperCase() + core.slice(1);
  } catch {
    return undefined;
  }
}

export function registerGatewayRoutes(
  app: FastifyInstance,
  pool: Pool,
  config: ApiConfig,
  telemetry: TelemetryClient = createNoopTelemetryClient('glassgate-api'),
) {
  function resolveCallbackUrl(): string {
    const pub = new URL(config.publicUrl);
    const isPrivateLan = /^(10\.|172\.(1[6-9]|2\d|3[01])\.|192\.168\.)/.test(pub.hostname);
    const callbackOrigin = isPrivateLan ? `http://127.0.0.1:${pub.port || config.port}` : config.publicUrl;
    return `${callbackOrigin.replace(/\/+$/, '')}/v1/connections/oauth/callback`;
  }

  app.post('/v1/gateways/discover', async (req, reply) => {
    const human = await requireHuman(pool, req, reply);
    if (!human) return;

    const body = DiscoverGatewaySchema.parse(req.body ?? {});
    try {
      const snapshot = await discoverMcpGatewaySnapshot(
        {
          id: body.id,
          name: body.name,
          url: body.url,
          timeoutMs: body.timeoutMs,
          allowInsecureLocal: config.allowLocalMcp,
        },
        req.id,
      );
      const scan = scanMcpToolDefinitions(
        snapshot.tools.map((t) => ({
          name: t.name,
          title: t.title,
          description: t.description,
          inputSchema: t.inputSchema,
          annotations: t.annotations as Record<string, unknown> | undefined,
        })),
        snapshot.serverInfo?.instructions,
      );
      telemetry.capture('mcp_gateway_discovered', {
        tool_count: snapshot.tools.length,
        had_findings: !scan.clean,
      });
      return {
        gatewayId: body.id,
        requiresAuth: false,
        tools: snapshot.tools,
        resources: snapshot.resources,
        resourceTemplates: snapshot.resourceTemplates ?? [],
        prompts: snapshot.prompts,
        serverInfo: snapshot.serverInfo,
        firewallScan: {
          clean: scan.clean,
          findings: scan.findings,
        },
      };
    } catch (err) {
      const isUnauthorized =
        err instanceof UpstreamUnauthorizedError ||
        (err instanceof Error && /\bHTTP 401\b/.test(err.message));

      if (isUnauthorized) {
        try {
          const callbackUrl = resolveCallbackUrl();
          const cimd = resolveUpstreamClientMetadata(config, callbackUrl);
          const oauthDiscovery = await discoverUpstreamMcpOAuth(body.url, callbackUrl, {
            allowInsecureLocal: config.allowLocalMcp,
            skipDcr: true,
            clientMetadataUrl: cimd.url,
            cimdUnavailableReason: cimd.unavailableReason,
          });
          const canAutoCimd = Boolean(oauthDiscovery.clientIdMetadataDocumentSupported && cimd.url);
          const canAutoDcr = Boolean(oauthDiscovery.registrationEndpoint);
          const hasOAuthEndpoints = Boolean(oauthDiscovery.authorizationEndpoint && oauthDiscovery.tokenEndpoint);
          const mode: 'cimd' | 'dcr' | 'manual_required' | 'token_only' = !hasOAuthEndpoints
            ? 'token_only'
            : canAutoCimd
              ? 'cimd'
              : canAutoDcr
                ? 'dcr'
                : 'manual_required';
          const message =
            mode === 'cimd' || mode === 'dcr'
              ? 'Click Connect to sign in with your account.'
              : mode === 'manual_required'
                ? (oauthDiscovery.cimdUnavailableReason ??
                  'This app requires a Client ID or API key. Expand Advanced to enter credentials.')
                : 'This app requires an API key or access token. Expand Advanced to paste one.';
          const inferredTitle = inferFriendlyNameFromUrl(body.url);
          return {
            gatewayId: body.id,
            requiresAuth: true,
            authInfo: {
              mode,
              ready: mode === 'cimd' || mode === 'dcr',
              authorizationServer: oauthDiscovery.authorizationServer,
              scopesSupported: oauthDiscovery.scopesSupported,
              resourceDocumentation: oauthDiscovery.resourceDocumentation,
              message,
            },
            tools: [],
            resources: [],
            resourceTemplates: [],
            prompts: [],
            serverInfo: inferredTitle ? { title: inferredTitle } : {},
            firewallScan: {
              clean: true,
              findings: [],
            },
          };
        } catch {
          // Fall through to standard discovery failure
        }
      }

      return reply.code(400).send({
        code: 'GATEWAY_DISCOVERY_FAILED',
        message: err instanceof Error ? err.message : 'Failed to discover upstream MCP tools',
        requestId: req.id,
      });
    }
  });

  app.get('/v1/metrics/tools', async (req, reply) => {
    const human = await requireHuman(pool, req, reply);
    if (!human) return;

    return {
      metrics: globalToolMetrics.getSummary(),
    };
  });
}
