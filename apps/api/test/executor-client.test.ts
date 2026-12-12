import http from 'node:http';
import { describe, expect, it } from 'vitest';
import { fetchExecutor } from '../src/executor-client.js';

describe('fetchExecutor timeout handling', () => {
  it('supports long custom timeouts via node:http and aborts cleanly when exceeded', async () => {
    const server = http.createServer(async (req, res) => {
      if (req.url === '/internal/slow') {
        await new Promise((r) => setTimeout(r, 120));
        res.statusCode = 200;
        res.setHeader('content-type', 'application/json');
        res.end(JSON.stringify({ ok: true, signed: Boolean(req.headers['x-glassgate-executor-signature']) }));
        return;
      }
      res.statusCode = 404;
      res.end();
    });

    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    const addr = server.address() as { port: number };
    const cfg = {
      executorUrl: `http://127.0.0.1:${addr.port}`,
      executorAuthToken: 'a'.repeat(16) + 'b'.repeat(16),
    };

    try {
      await expect(
        fetchExecutor(cfg, '/internal/slow', {
          method: 'POST',
          body: { ping: true },
          timeoutMs: 40,
        }),
      ).rejects.toThrow(/timed out after 40ms/i);

      const okRes = await fetchExecutor(cfg, '/internal/slow', {
        method: 'POST',
        body: { ping: true },
        timeoutMs: 2_000,
      });
      expect(okRes.ok).toBe(true);
      expect(await okRes.json()).toEqual({ ok: true, signed: true });
    } finally {
      server.close();
    }
  });
});
