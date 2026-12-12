import { describe, expect, it } from 'vitest';
import type { Pool } from 'pg';
import { buildApp } from '../src/app.js';
import {
  DEFAULT_LOCAL_CIMD_URL,
  loadConfig,
  normalizeDomain,
  resolveUpstreamClientMetadata,
} from '../src/config.js';

describe('GLASSGATE_DOMAIN single-variable configuration', () => {
  const savedKeys = [
    'GLASSGATE_DOMAIN',
    'GLASSGATE_PUBLIC_URL',
    'GLASSGATE_WEB_ORIGIN',
    'GLASSGATE_MCP_URL',
    'GLASSGATE_RP_ID',
    'GLASSGATE_MCP_TOOL_TIMEOUT_MS',
    'NODE_ENV',
  ] as const;

  function withEnv(vars: Partial<Record<(typeof savedKeys)[number], string | undefined>>, fn: () => void) {
    const prev: Record<string, string | undefined> = {};
    for (const k of savedKeys) {
      prev[k] = process.env[k];
      if (k in vars) {
        if (vars[k] === undefined) delete process.env[k];
        else process.env[k] = vars[k];
      }
    }
    try {
      fn();
    } finally {
      for (const k of savedKeys) {
        if (prev[k] === undefined) delete process.env[k];
        else process.env[k] = prev[k];
      }
    }
  }

  it('normalizes scheme, trailing paths, and casing', () => {
    expect(normalizeDomain('https://Glassgate.Example.com/mcp')).toBe('glassgate.example.com');
    expect(normalizeDomain('  glassgate.example.com  ')).toBe('glassgate.example.com');
    expect(normalizeDomain('')).toBeUndefined();
  });

  it('derives publicUrl, webOrigin, mcpUrl, and rpId from GLASSGATE_DOMAIN alone', () => {
    withEnv(
      {
        NODE_ENV: 'test',
        GLASSGATE_DOMAIN: 'glassgate.example.com',
        GLASSGATE_PUBLIC_URL: '',
        GLASSGATE_WEB_ORIGIN: '',
        GLASSGATE_MCP_URL: '',
        GLASSGATE_RP_ID: '',
      },
      () => {
        const cfg = loadConfig();
        expect(cfg.publicUrl).toBe('https://glassgate.example.com');
        expect(cfg.webOrigin).toBe('https://glassgate.example.com');
        expect(cfg.mcpUrl).toBe('https://glassgate.example.com/mcp');
        expect(cfg.rpId).toBe('glassgate.example.com');
      },
    );
  });

  it('lets explicit GLASSGATE_PUBLIC_URL and GLASSGATE_WEB_ORIGIN override GLASSGATE_DOMAIN', () => {
    withEnv(
      {
        NODE_ENV: 'test',
        GLASSGATE_DOMAIN: 'glassgate.example.com',
        GLASSGATE_PUBLIC_URL: 'https://api.glassgate.example.com',
        GLASSGATE_WEB_ORIGIN: 'https://app.glassgate.example.com',
        GLASSGATE_MCP_URL: 'https://mcp.glassgate.example.com',
        GLASSGATE_RP_ID: '',
      },
      () => {
        const cfg = loadConfig();
        expect(cfg.publicUrl).toBe('https://api.glassgate.example.com');
        expect(cfg.webOrigin).toBe('https://app.glassgate.example.com');
        expect(cfg.mcpUrl).toBe('https://mcp.glassgate.example.com');
        expect(cfg.rpId).toBe('app.glassgate.example.com');
      },
    );
  });

  it('resolves CIMD metadata URLs across SaaS, public self-hosted, default local, override, and disabled modes', () => {
    expect(
      resolveUpstreamClientMetadata(
        { publicUrl: 'https://api.example.com', allowLocalMcp: false },
        'https://api.example.com/v1/connections/oauth/callback',
      ),
    ).toEqual({
      url: 'https://api.example.com/.well-known/oauth-client.json',
      mode: 'self',
    });

    expect(
      resolveUpstreamClientMetadata(
        { publicUrl: 'http://localhost:4000', allowLocalMcp: true },
        'http://localhost:4000/v1/connections/oauth/callback',
      ),
    ).toEqual({
      url: DEFAULT_LOCAL_CIMD_URL,
      mode: 'local_public',
    });

    expect(
      resolveUpstreamClientMetadata(
        {
          publicUrl: 'http://localhost:4123',
          oauthClientMetadataUrl: 'https://static.example.com/oauth/client.json',
          allowLocalMcp: true,
        },
        'http://localhost:4123/v1/connections/oauth/callback',
      ),
    ).toEqual({
      url: 'https://static.example.com/oauth/client.json',
      mode: 'configured',
    });

    expect(
      resolveUpstreamClientMetadata(
        {
          publicUrl: 'https://api.example.com',
          oauthClientMetadataUrl: 'none',
          allowLocalMcp: false,
        },
        'https://api.example.com/v1/connections/oauth/callback',
      ).mode,
    ).toBe('disabled');

    expect(
      resolveUpstreamClientMetadata(
        { publicUrl: 'https://glassgate.internal', allowLocalMcp: false },
        'https://glassgate.internal/v1/connections/oauth/callback',
      ).mode,
    ).toBe('unavailable');

    expect(
      resolveUpstreamClientMetadata(
        { publicUrl: 'http://127.0.0.1:4123', allowLocalMcp: true },
        'http://127.0.0.1:4123/v1/connections/oauth/callback',
      ).mode,
    ).toBe('unavailable');
  });

  it('exposes the authoritative webOrigin in public-config and CIMD metadata for split-subdomain deployments', async () => {
    const fakePool = {
      query: async () => ({ rows: [], rowCount: 0 }),
      end: async () => undefined,
    } as unknown as Pool;

    const { app } = await buildApp({
      pool: fakePool,
      publicUrl: 'https://api.example.com',
      webOrigin: 'https://app.example.com',
      telemetryDisabled: true,
    });

    try {
      const pubRes = await app.inject({ method: 'GET', url: '/v1/auth/public-config' });
      expect(pubRes.statusCode).toBe(200);
      expect(pubRes.json()).toMatchObject({
        webOrigin: 'https://app.example.com',
      });

      const cimdRes = await app.inject({ method: 'GET', url: '/.well-known/oauth-client.json' });
      expect(cimdRes.statusCode).toBe(200);
      expect(cimdRes.json()).toMatchObject({
        client_uri: 'https://app.example.com',
      });
    } finally {
      await app.close();
    }
  });

  it('loads and clamps GLASSGATE_MCP_TOOL_TIMEOUT_MS', () => {
    withEnv({ NODE_ENV: 'test', GLASSGATE_MCP_TOOL_TIMEOUT_MS: undefined }, () => {
      expect(loadConfig().mcpToolTimeoutMs).toBe(180_000);
    });
    withEnv({ NODE_ENV: 'test', GLASSGATE_MCP_TOOL_TIMEOUT_MS: '420000' }, () => {
      expect(loadConfig().mcpToolTimeoutMs).toBe(420_000);
    });
    withEnv({ NODE_ENV: 'test', GLASSGATE_MCP_TOOL_TIMEOUT_MS: '1000' }, () => {
      expect(loadConfig().mcpToolTimeoutMs).toBe(5_000);
    });
    withEnv({ NODE_ENV: 'test', GLASSGATE_MCP_TOOL_TIMEOUT_MS: '9999999' }, () => {
      expect(loadConfig().mcpToolTimeoutMs).toBe(600_000);
    });
  });
});
