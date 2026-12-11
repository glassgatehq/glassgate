import { describe, expect, it } from 'vitest';
import type { Pool } from 'pg';
import { buildApp } from '../src/app.js';

function createStubPool(): Pool {
  return {
    query: async () => ({ rows: [], rowCount: 0 }),
    end: async () => undefined,
  } as unknown as Pool;
}

describe('API Security Headers', () => {
  it('emits standard hardening headers on JSON and HTML responses and sets HSTS only on HTTPS non-loopback hosts', async () => {
    const { app } = await buildApp({
      pool: createStubPool(),
      publicUrl: 'https://api.example.com',
      webOrigin: 'https://app.example.com',
      trustProxy: true,
      telemetryDisabled: true,
    });

    try {
      const httpsRes = await app.inject({
        method: 'GET',
        url: '/healthz',
        headers: {
          host: 'api.example.com',
          'x-forwarded-proto': 'https',
        },
      });
      expect(httpsRes.statusCode).toBe(200);
      expect(httpsRes.headers['x-content-type-options']).toBe('nosniff');
      expect(httpsRes.headers['x-frame-options']).toBe('DENY');
      expect(httpsRes.headers['referrer-policy']).toBe('no-referrer');
      expect(httpsRes.headers['permissions-policy']).toContain('camera=()');
      expect(httpsRes.headers['content-security-policy']).toBe("default-src 'none'; frame-ancestors 'none'");
      expect(httpsRes.headers['strict-transport-security']).toBe('max-age=31536000; includeSubDomains');

      // Loopback HTTP must NOT emit HSTS
      const localRes = await app.inject({
        method: 'GET',
        url: '/healthz',
        headers: {
          host: 'localhost:4000',
        },
      });
      expect(localRes.statusCode).toBe(200);
      expect(localRes.headers['strict-transport-security']).toBeUndefined();
      expect(localRes.headers['x-content-type-options']).toBe('nosniff');

      // HTML OAuth callback gets tight HTML CSP
      const cbHtmlRes = await app.inject({
        method: 'GET',
        url: '/v1/connections/oauth/callback?error=access_denied',
        headers: {
          host: 'api.example.com',
          'x-forwarded-proto': 'https',
        },
      });
      expect(cbHtmlRes.statusCode).toBe(200);
      expect(String(cbHtmlRes.headers['content-type'])).toContain('text/html');
      expect(String(cbHtmlRes.headers['content-security-policy'])).toContain("frame-ancestors 'none'");
      expect(String(cbHtmlRes.headers['content-security-policy'])).toContain("base-uri 'none'");
      expect(cbHtmlRes.headers['x-frame-options']).toBe('DENY');
    } finally {
      await app.close();
    }
  });
});
