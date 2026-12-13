import http from 'node:http';
import { describe, expect, it } from 'vitest';
import {
  ApprovalDeniedError,
  FirewallBlockedError,
  Glassgate,
  LockdownError,
  PolicyDeniedError,
  toAnthropicTools,
  toGoogleFunctionDeclarations,
  toOpenAITools,
  toRemoteMcpTool,
  toVercelAITools,
} from '../src/index.js';

describe('@glassgate/sdk client, event listeners, and multi-provider adapters', () => {
  it('calls MCP tools, translates typed errors, builds remoteMcpConfig, and maps all provider adapters', async () => {
    const server = http.createServer(async (req, res) => {
      const chunks: Buffer[] = [];
      for await (const c of req) chunks.push(c as Buffer);
      const rpc = JSON.parse(Buffer.concat(chunks).toString('utf8')) as {
        id: number;
        method: string;
        params?: Record<string, unknown>;
      };

      expect(req.headers.authorization).toBe('Bearer gg_at_test_token');
      expect(req.headers['mcp-protocol-version']).toBe('2026-07-28');
      res.setHeader('content-type', 'application/json');

      if (rpc.method === 'server/discover') {
        res.end(JSON.stringify({ jsonrpc: '2.0', id: rpc.id, result: { supportedVersions: ['2026-07-28'] } }));
        return;
      }

      if (rpc.method === 'tools/call') {
        const name = String(rpc.params?.name ?? '');
        const args = (rpc.params?.arguments ?? {}) as Record<string, unknown>;
        if (name === 'glassgate_context') {
          res.end(
            JSON.stringify({
              jsonrpc: '2.0',
              id: rpc.id,
              result: {
                content: [
                  {
                    type: 'text',
                    text: JSON.stringify({
                      harness: { id: 'h1', name: 'SDK Bot', clientType: 'sdk', routingMode: 'pinned' },
                      workspace: { id: 'w1', name: 'Demo Space' },
                      profile: { id: 'p1', name: 'Ask First', preset: 'balanced' },
                      capabilities: { events: true, agentBus: true },
                      unreadInboxCount: 2,
                      connectedServices: [],
                      availableFederatedToolsCount: 4,
                    }),
                  },
                ],
              },
            }),
          );
          return;
        }
        if (name === 'execute_capability' && args.capability === 'blocked_cap') {
          res.end(
            JSON.stringify({
              jsonrpc: '2.0',
              id: rpc.id,
              result: {
                isError: true,
                content: [{ type: 'text', text: JSON.stringify({ error: 'POLICY_DENIED', reasonCode: 'EXPLICIT_DENY', message: 'Nope' }) }],
              },
            }),
          );
          return;
        }
        if (name === 'execute_capability' && args.capability === 'lockdown_cap') {
          res.end(
            JSON.stringify({
              jsonrpc: '2.0',
              id: rpc.id,
              result: {
                isError: true,
                content: [{ type: 'text', text: JSON.stringify({ error: 'LOCKDOWN_ACTIVE', reasonCode: 'LOCKDOWN_ACTIVE', message: 'Locked' }) }],
              },
            }),
          );
          return;
        }
        if (name === 'execute_capability' && args.capability === 'fw_cap') {
          res.end(
            JSON.stringify({
              jsonrpc: '2.0',
              id: rpc.id,
              result: {
                isError: true,
                content: [{ type: 'text', text: JSON.stringify({ error: 'BLOCKED_BY_FIREWALL', message: 'Secret leak' }) }],
              },
            }),
          );
          return;
        }
        if (name === 'approval_status') {
          res.end(
            JSON.stringify({
              jsonrpc: '2.0',
              id: rpc.id,
              result: {
                content: [{ type: 'text', text: JSON.stringify({ status: 'denied', requestId: args.requestId }) }],
              },
            }),
          );
          return;
        }
      }

      if (rpc.method === 'events/poll') {
        res.end(
          JSON.stringify({
            jsonrpc: '2.0',
            id: rpc.id,
            result: { events: [], cursor: '10', truncated: false, hasMore: false, nextPollMs: 5000 },
          }),
        );
        return;
      }

      res.statusCode = 404;
      res.end();
    });

    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    const addr = server.address() as { port: number };
    const gg = new Glassgate({ baseUrl: `http://127.0.0.1:${addr.port}`, token: 'gg_at_test_token' });

    try {
      const ctx = await gg.context();
      expect(ctx.workspace.name).toBe('Demo Space');
      expect(ctx.unreadInboxCount).toBe(2);

      await expect(gg.execute({ capability: 'blocked_cap' })).rejects.toBeInstanceOf(PolicyDeniedError);
      await expect(gg.execute({ capability: 'lockdown_cap' })).rejects.toBeInstanceOf(LockdownError);
      await expect(gg.execute({ capability: 'fw_cap' })).rejects.toBeInstanceOf(FirewallBlockedError);
      await expect(gg.waitForApproval('req_123', { throwOnDeny: true })).rejects.toBeInstanceOf(ApprovalDeniedError);

      const specs = await gg.tools({ mode: 'router', includeBusTools: true });
      expect(specs.map((s) => s.name)).toEqual([
        'search_capabilities',
        'execute_capability',
        'bus_publish',
        'bus_inbox',
        'bus_agents',
      ]);

      expect(toOpenAITools(specs)[0]?.type).toBe('function');
      expect(toAnthropicTools(specs)[0]?.input_schema).toBeDefined();
      expect(toGoogleFunctionDeclarations(specs)[0]?.parameters).toBeDefined();
      expect(Object.keys(toVercelAITools(specs))).toContain('bus_publish');

      const remoteCfg = toRemoteMcpTool(gg, { label: 'my-gg' });
      expect(remoteCfg).toMatchObject({
        type: 'mcp',
        server_url: `http://127.0.0.1:${addr.port}/mcp`,
        server_label: 'my-gg',
        authorization: 'Bearer gg_at_test_token',
      });
    } finally {
      server.close();
    }
  });

  it('streams live events via events/stream SSE and deduplicates repeated eventIds', async () => {
    const server = http.createServer(async (req, res) => {
      const chunks: Buffer[] = [];
      for await (const c of req) chunks.push(c as Buffer);
      const rpc = JSON.parse(Buffer.concat(chunks).toString('utf8')) as { method: string };
      if (rpc.method === 'events/stream') {
        res.writeHead(200, { 'Content-Type': 'text/event-stream' });
        res.write(
          `data: ${JSON.stringify({
            jsonrpc: '2.0',
            method: 'notifications/events/active',
            params: { cursor: '1', truncated: false },
          })}\n\n`,
        );
        const evt = {
          eventId: 'evt_dup_1',
          name: 'agent.topic.published',
          timestamp: '2026-12-13T10:00:00Z',
          data: { topic: 'ci.done', summary: 'All green' },
          cursor: '2',
        };
        res.write(`data: ${JSON.stringify({ jsonrpc: '2.0', method: 'notifications/events/event', params: evt })}\n\n`);
        // Duplicate delivery with same eventId must be deduped by SDK
        res.write(`data: ${JSON.stringify({ jsonrpc: '2.0', method: 'notifications/events/event', params: evt })}\n\n`);
        res.end();
        return;
      }
      res.statusCode = 404;
      res.end();
    });

    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    const addr = server.address() as { port: number };
    const gg = new Glassgate({ baseUrl: `http://127.0.0.1:${addr.port}`, token: 'gg_at_test_token' });

    try {
      const received: string[] = [];
      const handle = gg.events.on(
        'agent.topic.published',
        { topic: 'ci.*' },
        (evt) => {
          received.push(evt.eventId);
        },
        { mode: 'stream' },
      );

      await new Promise((r) => setTimeout(r, 120));
      handle.close();
      expect(received).toEqual(['evt_dup_1']);
      expect(handle.getCursor()).toBe('2');
    } finally {
      server.close();
    }
  });
});
