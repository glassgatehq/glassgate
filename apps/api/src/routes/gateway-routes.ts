import type { FastifyInstance } from 'fastify';
import type { Pool } from 'pg';
import { DiscoverGatewaySchema } from '@glassgate/contracts';
import {
  discoverMcpGatewaySnapshot,
  globalToolMetrics,
} from '@glassgate/integrations';
import { scanMcpToolDefinitions } from '@glassgate/firewall';
import { createNoopTelemetryClient, type TelemetryClient } from '@glassgate/telemetry';
import type { ApiConfig } from '../config.js';
import { requireHuman } from '../auth-middleware.js';

export function registerGatewayRoutes(
  app: FastifyInstance,
  pool: Pool,
  config: ApiConfig,
  telemetry: TelemetryClient = createNoopTelemetryClient('glassgate-api'),
) {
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
