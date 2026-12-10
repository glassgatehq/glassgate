import { describe, expect, it } from 'vitest';
import type { Pool } from 'pg';
import { buildApp } from '../src/app.js';
import { parseTrustProxy } from '../src/config.js';

describe('Reverse-proxy trustProxy & per-client IP resolution', () => {
  it('parses GLASSGATE_TRUST_PROXY configurations safely', () => {
    expect(parseTrustProxy(undefined)).toEqual(['loopback', 'linklocal', 'uniquelocal']);
    expect(parseTrustProxy('')).toEqual(['loopback', 'linklocal', 'uniquelocal']);
    expect(parseTrustProxy('false')).toBe(false);
    expect(parseTrustProxy('true')).toBe(true);
    const oneHop = parseTrustProxy('1');
    expect(typeof oneHop).toBe('function');
    if (typeof oneHop === 'function') {
      expect(oneHop('172.18.0.5', 0)).toBe(true);
      expect(oneHop('198.51.100.10', 1)).toBe(false);
    }
    expect(parseTrustProxy('127.0.0.1, 172.18.0.0/16')).toEqual(['127.0.0.1', '172.18.0.0/16']);
  });

  it('extracts client IP behind trusted Docker/private proxy while rejecting public X-Forwarded-For spoofing', async () => {
    const { app } = await buildApp({
      pool: {} as Pool,
      telemetryDisabled: true,
      allowDevAuth: false,
    });

    app.get('/__test/ip', async (req) => ({ ip: req.ip }));

    try {
      // Behind Caddy/Traefik on Docker bridge network (172.18.0.5)
      const proxied = await app.inject({
        method: 'GET',
        url: '/__test/ip',
        remoteAddress: '172.18.0.5',
        headers: { 'x-forwarded-for': '198.51.100.10' },
      });
      expect(proxied.statusCode).toBe(200);
      expect(proxied.json()).toEqual({ ip: '198.51.100.10' });

      // Client tries to spoof a leftmost X-Forwarded-For entry before the proxy appends real client IP
      const spoofedBehindProxy = await app.inject({
        method: 'GET',
        url: '/__test/ip',
        remoteAddress: '172.18.0.5',
        headers: { 'x-forwarded-for': '203.0.113.99, 198.51.100.10' },
      });
      expect(spoofedBehindProxy.statusCode).toBe(200);
      expect(spoofedBehindProxy.json()).toEqual({ ip: '198.51.100.10' });

      // Direct public peer (not a private proxy) cannot spoof X-Forwarded-For
      const directSpoof = await app.inject({
        method: 'GET',
        url: '/__test/ip',
        remoteAddress: '198.51.100.20',
        headers: { 'x-forwarded-for': '203.0.113.99' },
      });
      expect(directSpoof.statusCode).toBe(200);
      expect(directSpoof.json()).toEqual({ ip: '198.51.100.20' });
    } finally {
      await app.close();
    }
  });
});
