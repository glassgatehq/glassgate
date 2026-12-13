import Fastify from 'fastify';
import cors from '@fastify/cors';
import cookie from '@fastify/cookie';
import rateLimit from '@fastify/rate-limit';
import websocket from '@fastify/websocket';
import type { Pool } from 'pg';
import { createPgPool } from '@glassgate/database';
import { TelemetryClient, createNoopTelemetryClient, resolveTelemetryConfig } from '@glassgate/telemetry';
import { loadConfig, resolveClientIp, type ApiConfig } from './config.js';
import { registerAuthRoutes } from './routes/auth-routes.js';
import { registerCoreRoutes } from './routes/core-routes.js';
import { registerMcpRoutes } from './routes/mcp-route.js';
import { registerGatewayRoutes } from './routes/gateway-routes.js';
import { registerConnectionOAuthRoutes } from './routes/connection-oauth-routes.js';
import { registerFirewallRoutes } from './routes/firewall-routes.js';
import { registerBackupRoutes } from './routes/backup-routes.js';
import { registerPushSettingsRoutes } from './routes/push-settings-routes.js';
import { registerEventsRoutes } from './routes/events-routes.js';
import { closeAllActiveMcpEventStreams } from './routes/mcp-events-rpc.js';
import { closeAllActiveInboxWaiters } from './event-bus.js';
import { registerBrandAssetRoutes } from './brand-assets.js';
import { FirewallService } from './firewall-service.js';
import { buildOpenApiDocument, getGlassgateBuildInfo } from '@glassgate/contracts';
import { ZodError } from 'zod';

export async function buildApp(overrides: Partial<ApiConfig> & { pool?: Pool } = {}) {
  const config = loadConfig(overrides);
  const pool = overrides.pool ?? createPgPool(config.databaseUrl);
  const firewallService = new FirewallService(config);
  const telemetry =
    config.telemetry ??
    (config.telemetryDisabled
      ? createNoopTelemetryClient('glassgate-api')
      : new TelemetryClient({
          config: resolveTelemetryConfig({
            service: 'glassgate-api',
            instanceSeed: config.instanceId,
          }),
        }));

  const app = Fastify({
    trustProxy: config.trustProxy,
    requestTimeout: Math.max(300_000, config.mcpToolTimeoutMs + 30_000),
    logger: {
      level: process.env.LOG_LEVEL ?? 'info',
      redact: [
        'req.headers.authorization',
        'req.headers.cookie',
        '*.secretValue',
        '*.clientSecret',
        '*.apnsToken',
        '*.apnsPrivateKey',
        '*.relayToken',
        '*.relayBearerToken',
        '*.relayPrivateKeyPem',
        '*.password',
        '*.secret',
        '*.bearerToken',
        'req.body.secret',
        'req.body.params.delivery.secret',
      ],
    },
  });

  const allowedOrigins = new Set<string>([config.webOrigin]);
  if (config.allowDevAuth) {
    allowedOrigins.add('http://localhost:3000');
    allowedOrigins.add('http://127.0.0.1:3000');
    allowedOrigins.add('http://localhost:3100');
    allowedOrigins.add('http://127.0.0.1:3100');
  }
  try {
    const parsedWeb = new URL(config.webOrigin);
    if (parsedWeb.hostname === '127.0.0.1') {
      allowedOrigins.add(`${parsedWeb.protocol}//localhost${parsedWeb.port ? `:${parsedWeb.port}` : ''}`);
    } else if (parsedWeb.hostname === 'localhost') {
      allowedOrigins.add(`${parsedWeb.protocol}//127.0.0.1${parsedWeb.port ? `:${parsedWeb.port}` : ''}`);
    }
  } catch {
    // ignore invalid webOrigin
  }
  let dedicatedMcpHost: string | null = null;
  try {
    const parsedMcp = new URL(config.mcpUrl);
    const parsedPub = new URL(config.publicUrl);
    if (parsedMcp.hostname.toLowerCase() !== parsedPub.hostname.toLowerCase()) {
      dedicatedMcpHost = parsedMcp.hostname.toLowerCase();
    }
  } catch {
    // ignore invalid mcpUrl
  }

  await app.register(cors, {
    delegator: (req, cb) => {
      const reqOrigin = typeof req.headers.origin === 'string' ? req.headers.origin : undefined;
      const pathname = req.url.split('?')[0] ?? '/';
      const reqHost = String(req.headers.host ?? '')
        .split(':')[0]
        ?.trim()
        .toLowerCase();
      const isDedicatedMcpHost = Boolean(
        reqHost && (reqHost === dedicatedMcpHost || reqHost.startsWith('mcp.')),
      );
      const isCockpitOrigin = Boolean(reqOrigin && allowedOrigins.has(reqOrigin));
      const isPublicOAuthOrMcp =
        pathname.startsWith('/.well-known/') ||
        pathname === '/oauth/register' ||
        pathname === '/oauth/token' ||
        pathname === '/mcp' ||
        pathname === '/favicon.ico' ||
        pathname === '/icon.svg' ||
        pathname === '/icon.png' ||
        pathname === '/apple-touch-icon.png' ||
        (pathname === '/' && isDedicatedMcpHost) ||
        /^\/w\/[^/]+\/(?:oauth\/(?:register|token)|mcp)$/.test(pathname);

      if (isCockpitOrigin) {
        cb(null, {
          origin: true,
          methods: ['GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS'],
          exposedHeaders: ['Mcp-Session-Id', 'WWW-Authenticate'],
          credentials: true,
        });
        return;
      }

      if (isPublicOAuthOrMcp) {
        cb(null, {
          origin: true,
          methods: ['GET', 'HEAD', 'POST', 'DELETE', 'OPTIONS'],
          allowedHeaders: [
            'Content-Type',
            'Authorization',
            'Accept',
            'Mcp-Session-Id',
            'MCP-Protocol-Version',
            'Mcp-Method',
            'Mcp-Name',
            'X-Glassgate-Tool-Mode',
          ],
          exposedHeaders: ['Mcp-Session-Id', 'WWW-Authenticate', 'MCP-Protocol-Version'],
          credentials: false,
        });
        return;
      }

      cb(null, {
        origin: Array.from(allowedOrigins),
        methods: ['GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS'],
        exposedHeaders: ['Mcp-Session-Id', 'WWW-Authenticate'],
        credentials: true,
      });
    },
  });
  await app.register(cookie);
  app.addContentTypeParser(
    'application/x-www-form-urlencoded',
    { parseAs: 'string' },
    (req, body, done) => {
      const pathname = req.url.split('?')[0] ?? '/';
      const isOAuthTokenEndpoint =
        pathname === '/oauth/token' || /^\/w\/[^/]+\/oauth\/token$/.test(pathname);
      if (!isOAuthTokenEndpoint) {
        const err = new Error('Form-urlencoded requests are only accepted on OAuth token endpoints') as Error & {
          statusCode?: number;
        };
        err.statusCode = 415;
        done(err, undefined);
        return;
      }
      try {
        const params = new URLSearchParams(typeof body === 'string' ? body : String(body));
        const parsed: Record<string, string> = {};
        for (const [k, v] of params.entries()) {
          parsed[k] = v;
        }
        done(null, parsed);
      } catch (err) {
        done(err instanceof Error ? err : new Error('Invalid form body'), undefined);
      }
    },
  );
  await app.register(rateLimit, {
    max: config.allowDevAuth ? 2000 : 600,
    timeWindow: '1 minute',
    allowList: (req) => req.method === 'OPTIONS',
    keyGenerator: (req) => resolveClientIp(req, config),
  });
  await app.register(websocket);

  // CSRF defense-in-depth for cookie-authenticated mutating /v1/* requests
  app.addHook('preValidation', async (req, reply) => {
    const method = req.method.toUpperCase();
    if (method === 'GET' || method === 'HEAD' || method === 'OPTIONS') return;
    const pathname = req.url.split('?')[0] ?? '/';
    if (!pathname.startsWith('/v1/')) return;
    const hasBearer = typeof req.headers.authorization === 'string' && req.headers.authorization.startsWith('Bearer ');
    const hasSessionCookie = Boolean(req.cookies?.glassgate_session);
    if (!hasSessionCookie || hasBearer) return;

    const contentType = String(req.headers['content-type'] ?? '').toLowerCase().split(';')[0]?.trim() ?? '';
    if (
      contentType === 'application/x-www-form-urlencoded' ||
      contentType === 'multipart/form-data' ||
      contentType === 'text/plain'
    ) {
      return reply.code(415).send({
        code: 'UNSUPPORTED_MEDIA_TYPE',
        message: 'JSON content-type required for cookie-authenticated API requests',
        requestId: req.id,
      });
    }

    const secFetchSite = typeof req.headers['sec-fetch-site'] === 'string' ? req.headers['sec-fetch-site'].toLowerCase() : '';
    const originHeader = typeof req.headers.origin === 'string' ? req.headers.origin : '';
    const refererHeader = typeof req.headers.referer === 'string' ? req.headers.referer : '';

    if (secFetchSite === 'cross-site') {
      return reply.code(403).send({
        code: 'CSRF_REJECTED',
        message: 'Cross-site cookie mutation rejected',
        requestId: req.id,
      });
    }
    if (originHeader) {
      if (!allowedOrigins.has(originHeader)) {
        return reply.code(403).send({
          code: 'CSRF_REJECTED',
          message: 'Untrusted Origin header for cookie-authenticated request',
          requestId: req.id,
        });
      }
      return;
    }
    if (secFetchSite === 'same-site') {
      return reply.code(403).send({
        code: 'CSRF_REJECTED',
        message: 'Origin header required for same-site cookie-authenticated request',
        requestId: req.id,
      });
    }
    if (refererHeader) {
      try {
        const refOrigin = new URL(refererHeader).origin;
        if (!allowedOrigins.has(refOrigin)) {
          return reply.code(403).send({
            code: 'CSRF_REJECTED',
            message: 'Untrusted Referer header for cookie-authenticated request',
            requestId: req.id,
          });
        }
      } catch {
        return reply.code(403).send({
          code: 'CSRF_REJECTED',
          message: 'Malformed Referer header',
          requestId: req.id,
        });
      }
    }
  });

  app.setErrorHandler((err, req, reply) => {
    if (err instanceof ZodError) {
      return reply.code(400).send({
        code: 'VALIDATION_ERROR',
        message: 'Invalid request payload',
        requestId: req.id,
        details: { issues: err.issues },
      });
    }
    const statusCode =
      typeof (err as { statusCode?: unknown }).statusCode === 'number'
        ? (err as { statusCode: number }).statusCode
        : 500;
    if (statusCode >= 400 && statusCode < 500) {
      return reply.code(statusCode).send({
        code: statusCode === 429 ? 'RATE_LIMITED' : 'REQUEST_ERROR',
        message: err instanceof Error ? err.message : 'Request failed',
        requestId: req.id,
      });
    }
    req.log.error({ err, requestId: req.id }, 'Unhandled API error');
    return reply.code(500).send({
      code: 'INTERNAL_ERROR',
      message: 'Internal server error',
      requestId: req.id,
    });
  });

  // Liveness and readiness without secrets
  app.get('/healthz', async () => {
    const buildInfo = getGlassgateBuildInfo();
    return {
      status: 'ok',
      service: 'glassgate-api',
      version: buildInfo.version,
      ...(buildInfo.commitSha ? { commitSha: buildInfo.commitSha } : {}),
    };
  });

  app.get('/readyz', async (_req, reply) => {
    try {
      await pool.query('SELECT 1');
      return { status: 'ready', postgres: 'connected' };
    } catch {
      return reply.code(503).send({ status: 'not_ready', postgres: 'unavailable' });
    }
  });

  app.get('/v1/openapi.json', async () =>
    buildOpenApiDocument({
      serverUrl: config.publicUrl,
    }),
  );

  app.get('/v1/telemetry/config', async () => ({
    enabled: telemetry.isEnabled,
    optedOut: telemetry.config.optedOut,
    posthogKey: telemetry.isEnabled ? telemetry.config.apiKey : null,
    posthogHost: telemetry.isEnabled ? telemetry.config.host : null,
    distinctId: telemetry.config.distinctId,
  }));

  app.addHook('onSend', async (req, reply, payload) => {
    reply.header('X-Content-Type-Options', 'nosniff');
    reply.header('X-Frame-Options', 'DENY');
    reply.header('Referrer-Policy', 'no-referrer');
    reply.header('Permissions-Policy', 'camera=(), microphone=(), geolocation=(), payment=(), usb=()');

    const contentType = String(reply.getHeader('content-type') ?? '').toLowerCase();
    if (!reply.getHeader('content-security-policy')) {
      if (contentType.includes('text/html')) {
        reply.header(
          'Content-Security-Policy',
          "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src 'self' data: https:; frame-ancestors 'none'; base-uri 'none'; form-action 'none'",
        );
      } else {
        reply.header('Content-Security-Policy', "default-src 'none'; frame-ancestors 'none'");
      }
    }

    const forwardedProto = String(req.headers['x-forwarded-proto'] ?? '')
      .split(',')[0]
      ?.trim()
      .toLowerCase();
    const isHttps = req.protocol === 'https' || forwardedProto === 'https';
    const host = String(req.headers.host ?? '')
      .split(':')[0]
      ?.trim()
      .toLowerCase();
    if (isHttps && host && host !== 'localhost' && host !== '127.0.0.1') {
      reply.header('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');
    }
    return payload;
  });

  app.addHook('onClose', async () => {
    closeAllActiveMcpEventStreams();
    closeAllActiveInboxWaiters();
    await telemetry.shutdown();
  });

  registerAuthRoutes(app, pool, config, telemetry);
  registerCoreRoutes(app, pool, config, firewallService, telemetry, allowedOrigins);
  registerConnectionOAuthRoutes(app, pool, config, telemetry);
  registerMcpRoutes(app, pool, config, firewallService, telemetry);
  registerGatewayRoutes(app, pool, config, telemetry);
  registerFirewallRoutes(app, pool, firewallService, telemetry);
  registerBackupRoutes(app, pool, telemetry, config);
  registerPushSettingsRoutes(app, pool, config, telemetry);
  registerEventsRoutes(app, pool, config);
  registerBrandAssetRoutes(app);

  return { app, pool, config, firewallService, telemetry };
}
