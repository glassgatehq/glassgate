import { describe, expect, it } from 'vitest';
import type { Pool } from 'pg';
import { buildApp } from '../src/app.js';
import { parseTrustProxy, resolveClientIp } from '../src/config.js';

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

  it('ignores CF-Connecting-IP by default and only trusts valid IPs when GLASSGATE_TRUST_CF_CONNECTING_IP is enabled', async () => {
    // Default (trustCfConnectingIp: false) rejects CF-Connecting-IP spoofing
    expect(
      resolveClientIp(
        { ip: '198.51.100.20', headers: { 'cf-connecting-ip': '203.0.113.5' } },
        { trustCfConnectingIp: false },
      ),
    ).toBe('198.51.100.20');

    // Enabled: extracts valid IPv4/IPv6 CF-Connecting-IP and rejects malformed/multi-value headers
    expect(
      resolveClientIp(
        { ip: '172.68.10.5', headers: { 'cf-connecting-ip': '203.0.113.5' } },
        { trustCfConnectingIp: true },
      ),
    ).toBe('203.0.113.5');
    expect(
      resolveClientIp(
        { ip: '172.68.10.5', headers: { 'cf-connecting-ip': '2001:db8::42' } },
        { trustCfConnectingIp: true },
      ),
    ).toBe('2001:db8::42');
    expect(
      resolveClientIp(
        { ip: '172.68.10.5', headers: { 'cf-connecting-ip': '203.0.113.5, 198.51.100.1' } },
        { trustCfConnectingIp: true },
      ),
    ).toBe('172.68.10.5');

    // Verify Fastify rate-limit buckets per real CF-Connecting-IP when enabled
    const { app } = await buildApp({
      pool: {} as Pool,
      telemetryDisabled: true,
      allowDevAuth: false,
      trustCfConnectingIp: true,
    });
    app.get('/__test/rl', { config: { rateLimit: { max: 1, timeWindow: '1 minute' } } }, async () => ({ ok: true }));

    try {
      const clientA1 = await app.inject({
        method: 'GET',
        url: '/__test/rl',
        remoteAddress: '172.18.0.5',
        headers: { 'x-forwarded-for': '172.68.10.5', 'cf-connecting-ip': '203.0.113.10' },
      });
      expect(clientA1.statusCode).toBe(200);

      // Same Cloudflare PoP IP, same client -> rate limited
      const clientA2 = await app.inject({
        method: 'GET',
        url: '/__test/rl',
        remoteAddress: '172.18.0.5',
        headers: { 'x-forwarded-for': '172.68.10.5', 'cf-connecting-ip': '203.0.113.10' },
      });
      expect(clientA2.statusCode).toBe(429);

      // Same Cloudflare PoP IP, DIFFERENT client -> gets own bucket
      const clientB1 = await app.inject({
        method: 'GET',
        url: '/__test/rl',
        remoteAddress: '172.18.0.5',
        headers: { 'x-forwarded-for': '172.68.10.5', 'cf-connecting-ip': '203.0.113.11' },
      });
      expect(clientB1.statusCode).toBe(200);
    } finally {
      await app.close();
    }
  });
});
