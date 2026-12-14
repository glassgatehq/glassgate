import type { FastifyInstance, FastifyReply, FastifyRequest } from 'fastify';
import type { Pool } from 'pg';
import crypto from 'node:crypto';
import { z } from 'zod';
import {
  createGoogleAuthUrl,
  createPasskeyAuthOptions,
  createPasskeyRegistrationOptions,
  createPkceChallenge,
  exchangeAndVerifyGoogleCode,
  finishPasskeyAuth,
  finishPasskeyRegistration,
  generateOpaqueToken,
  generateRecoveryCodes,
  GoogleAuthError,
  hashToken,
  verifyPkceS256,
} from '@glassgate/auth';
import {
  DevSessionRequestSchema,
  MemoryRoutingRuleSchema,
  PolicyPresetSchema,
  UuidSchema,
  type MemoryRoutingRule,
} from '@glassgate/contracts';
import { withWorkspaceTransaction } from '@glassgate/database';
import {
  fetchClientIdMetadataDocument,
  isValidCimdClientIdUrl,
  type ClientIdMetadataDocument,
} from '@glassgate/integrations';
import { ensureDefaultMemoryVaultInTx } from '@glassgate/memory';
import { createNoopTelemetryClient, type TelemetryClient } from '@glassgate/telemetry';
import { isIpHostname, normalizeRpId, resolveClientIp, type ApiConfig } from '../config.js';
import { verifyTurnstileToken } from '../turnstile.js';
import {
  authenticateHuman,
  requireHuman,
  requireWorkspaceAccess,
  STEP_UP_MAX_AGE_MS,
  type HumanAuthContext,
  type HumanAuthMethod,
} from '../auth-middleware.js';
import { ensureStarterProfiles, rulesForWorkspaceProfile, type PermissionProfileRow } from '../profile-helpers.js';
import { isAllowedOAuthRedirectUri, matchesRegisteredRedirectUri } from '../oauth-redirect.js';

interface EphemeralChallenge {
  intent: 'signup' | 'invite_signup' | 'register' | 'login' | 'step_up' | 'delete_workspace';
  challenge: string;
  userId?: string;
  workspaceId?: string;
  inviteId?: string;
  inviteRole?: 'owner' | 'approver' | 'member';
  email?: string;
  displayName?: string;
  workspaceName?: string;
  rpId: string;
  expectedOrigins: string[];
  expiresAt: number;
}

function inferClientType(
  clientName: string,
  explicit?: string,
): string {
  if (explicit && explicit !== 'custom') return explicit;
  const lower = clientName.toLowerCase();
  if (lower.includes('claude')) return 'claude';
  if (lower.includes('gemini')) return 'gemini';
  if (lower.includes('grok')) return 'grok';
  if (lower.includes('muse')) return 'muse';
  if (lower.includes('openclaw')) return 'openclaw';
  if (lower.includes('cursor')) return 'cursor';
  if (lower.includes('jetbrains') || lower.includes('intellij') || lower.includes('datagrip') || lower.includes('pycharm')) return 'jetbrains';
  if (lower.includes('opencode')) return 'opencode';
  if (lower.includes('chatgpt')) return 'chatgpt';
  if (lower.includes('codex')) return 'codex';
  if (lower.includes('vs code') || lower.includes('vscode') || lower.includes('visual studio')) return 'vscode';
  return explicit ?? 'custom';
}

function timingSafeEqualHex(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  return crypto.timingSafeEqual(Buffer.from(a, 'utf8'), Buffer.from(b, 'utf8'));
}

export function registerAuthRoutes(
  app: FastifyInstance,
  pool: Pool,
  config: ApiConfig,
  telemetry: TelemetryClient = createNoopTelemetryClient('glassgate-api'),
) {
  const isSecureCookie = config.publicUrl.startsWith('https://');
  const REFRESH_TOKEN_TTL_MS = 30 * 86_400_000;
  const MAX_INVITE_CODE_ATTEMPTS = 5;

  function setSessionCookie(reply: import('fastify').FastifyReply, token: string) {
    reply.setCookie('glassgate_session', token, {
      httpOnly: true,
      sameSite: 'lax',
      secure: isSecureCookie,
      path: '/',
      maxAge: 7 * 86400,
    });
  }

  function isWebClientRequest(req: FastifyRequest): boolean {
    return String(req.headers['x-glassgate-client'] ?? '').toLowerCase() === 'web';
  }

  async function storeWebAuthnChallenge(challengeKey: string, ch: EphemeralChallenge): Promise<void> {
    await pool.query('DELETE FROM webauthn_challenges WHERE expires_at <= now()').catch(() => {});
    await pool.query(
      `INSERT INTO webauthn_challenges (
         id, intent, challenge, user_id, workspace_id, invite_id, invite_role,
         email, display_name, workspace_name, rp_id, expected_origins, expires_at
       ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12::jsonb,$13)`,
      [
        challengeKey,
        ch.intent,
        ch.challenge,
        ch.userId ?? null,
        ch.workspaceId ?? null,
        ch.inviteId ?? null,
        ch.inviteRole ?? null,
        ch.email ?? null,
        ch.displayName ?? null,
        ch.workspaceName ?? null,
        ch.rpId,
        JSON.stringify(ch.expectedOrigins),
        new Date(ch.expiresAt).toISOString(),
      ],
    );
  }

  async function consumeWebAuthnChallenge(challengeKey: string): Promise<EphemeralChallenge | null> {
    const parsed = UuidSchema.safeParse(challengeKey);
    if (!parsed.success) return null;
    const res = await pool.query<{
      intent: EphemeralChallenge['intent'];
      challenge: string;
      user_id: string | null;
      workspace_id: string | null;
      invite_id: string | null;
      invite_role: 'owner' | 'approver' | 'member' | null;
      email: string | null;
      display_name: string | null;
      workspace_name: string | null;
      rp_id: string;
      expected_origins: unknown;
      expires_at: Date;
    }>(
      `DELETE FROM webauthn_challenges
       WHERE id = $1 AND expires_at > now()
       RETURNING intent, challenge, user_id, workspace_id, invite_id, invite_role,
                 email, display_name, workspace_name, rp_id, expected_origins, expires_at`,
      [parsed.data],
    );
    const row = res.rows[0];
    if (!row) return null;
    return {
      intent: row.intent,
      challenge: row.challenge,
      userId: row.user_id ?? undefined,
      workspaceId: row.workspace_id ?? undefined,
      inviteId: row.invite_id ?? undefined,
      inviteRole: row.invite_role ?? undefined,
      email: row.email ?? undefined,
      displayName: row.display_name ?? undefined,
      workspaceName: row.workspace_name ?? undefined,
      rpId: row.rp_id,
      expectedOrigins: Array.isArray(row.expected_origins)
        ? row.expected_origins.map((o) => String(o))
        : [],
      expiresAt: row.expires_at.getTime(),
    };
  }

  async function issueHumanSession(
    userId: string,
    options: { stepUp?: boolean; authMethod?: HumanAuthMethod } = {},
  ): Promise<string> {
    const authMethod = options.authMethod ?? 'passkey';
    const stepUp = Boolean(options.stepUp) && authMethod !== 'recovery' && authMethod !== 'device_enroll';
    const raw = generateOpaqueToken('gg_hs');
    const tokenHash = hashToken(raw);
    const expiresAt = new Date(Date.now() + 7 * 86_400_000).toISOString();
    await pool.query(
      `INSERT INTO human_sessions (user_id, token_hash, auth_method, step_up_verified_at, expires_at)
       VALUES ($1, $2, $3, $4, $5)`,
      [userId, tokenHash, authMethod, stepUp ? new Date().toISOString() : null, expiresAt],
    );
    return raw;
  }

  async function canModifyAuthFactors(
    human: HumanAuthContext,
    opts: { allowFreshRecovery?: boolean; allowNoPasskey?: boolean } = {},
  ): Promise<boolean> {
    if (human.authMethod === 'device_enroll') return false;
    if (human.stepUpVerified) return true;
    if (
      opts.allowFreshRecovery &&
      human.authMethod === 'recovery' &&
      Date.now() - human.sessionCreatedAt.getTime() <= STEP_UP_MAX_AGE_MS
    ) {
      return true;
    }
    if (opts.allowNoPasskey) {
      const pkRes = await pool.query<{ cnt: string }>(
        'SELECT COUNT(*)::text AS cnt FROM webauthn_credentials WHERE user_id = $1 AND revoked_at IS NULL',
        [human.userId],
      );
      if (Number(pkRes.rows[0]?.cnt ?? 0) === 0) {
        return true;
      }
    }
    return false;
  }

  function matchesConfiguredBase(
    resUrl: URL,
    baseUrlStr: string,
    workspaceId?: string,
    allowRootExact = false,
  ): boolean {
    const baseUrl = new URL(baseUrlStr);
    const basePath = baseUrl.pathname.replace(/\/+$/, '');
    const resPath = resUrl.pathname.replace(/\/+$/, '');
    const sameOrigin = resUrl.origin === baseUrl.origin;
    const bothLoopback =
      (baseUrl.hostname === 'localhost' || baseUrl.hostname === '127.0.0.1') &&
      (resUrl.hostname === 'localhost' || resUrl.hostname === '127.0.0.1') &&
      resUrl.protocol === baseUrl.protocol;
    if (!sameOrigin && !bothLoopback) return false;
    if (allowRootExact && !workspaceId && basePath === '/mcp' && (resPath === '' || resPath === '/mcp')) {
      return true;
    }
    if (!resPath.startsWith(basePath)) return false;
    const suffix = resPath.slice(basePath.length);
    if (workspaceId) {
      return suffix === `/w/${workspaceId}/mcp` || suffix === `/w/${workspaceId}`;
    }
    return suffix === '' || suffix === '/mcp' || /^\/w\/[0-9a-f-]{36}(\/mcp)?$/i.test(suffix);
  }

  function isAllowedMcpResource(resource: string | undefined, workspaceId?: string): boolean {
    if (!resource) return true;
    try {
      const resUrl = new URL(resource);
      if (matchesConfiguredBase(resUrl, config.publicUrl, workspaceId)) {
        return true;
      }
      if (matchesConfiguredBase(resUrl, config.mcpUrl, workspaceId, true)) {
        return true;
      }
      // Also accept origin-level paths on dedicated MCP origin (e.g. https://mcp.example.com/mcp or /w/:id/mcp)
      const mcpOrigin = new URL(config.mcpUrl).origin;
      if (matchesConfiguredBase(resUrl, mcpOrigin, workspaceId)) {
        return true;
      }
      return false;
    } catch {
      return false;
    }
  }

  function resolveMcpResourceBase(req?: FastifyRequest): { origin: string; rootResource: string } {
    const mcpParsed = new URL(config.mcpUrl);
    const pubParsed = new URL(config.publicUrl);
    const reqHost = String(req?.headers.host ?? '')
      .split(':')[0]
      ?.trim()
      .toLowerCase();
    if (reqHost && (reqHost === mcpParsed.hostname.toLowerCase() || reqHost.startsWith('mcp.'))) {
      const origin = `${mcpParsed.protocol}//${req?.headers.host ?? mcpParsed.host}`;
      const rootResource =
        reqHost === mcpParsed.hostname.toLowerCase() ? config.mcpUrl : origin;
      return { origin, rootResource };
    }
    return {
      origin: pubParsed.origin,
      rootResource: mcpParsed.origin === pubParsed.origin ? config.mcpUrl : `${config.publicUrl}/mcp`,
    };
  }

  const CIMD_DEFAULT_SCOPES = ['mcp:tools', 'memory:read', 'memory:propose', 'skills:read'];

  async function resolveCimdClient(clientId: string): Promise<ClientIdMetadataDocument | null> {
    if (!isValidCimdClientIdUrl(clientId, config.allowLocalMcp)) {
      return null;
    }
    try {
      return await fetchClientIdMetadataDocument(clientId, {
        allowInsecureLocal: config.allowLocalMcp,
        timeoutMs: 5_000,
      });
    } catch {
      return null;
    }
  }

  // OAuth 2.1 & Protected Resource Metadata Discovery (RFC 8414 / RFC 9728 / MCP 2025-11-25)
  const authorizationServerMeta = (workspaceId?: string) => {
    const prefix = workspaceId ? `/w/${workspaceId}` : '';
    return {
      issuer: `${config.publicUrl}${prefix}`,
      authorization_endpoint: `${config.publicUrl}${prefix}/oauth/authorize`,
      token_endpoint: `${config.publicUrl}${prefix}/oauth/token`,
      registration_endpoint: `${config.publicUrl}${prefix}/oauth/register`,
      response_types_supported: ['code'],
      grant_types_supported: ['authorization_code', 'refresh_token', 'client_credentials'],
      code_challenge_methods_supported: ['S256'],
      token_endpoint_auth_methods_supported: ['none', 'client_secret_post', 'client_secret_basic'],
      scopes_supported: ['mcp:tools', 'memory:read', 'memory:propose', 'memory:write', 'skills:read', 'git:sign'],
      client_id_metadata_document_supported: true,
      authorization_response_iss_parameter_supported: true,
    };
  };

  const protectedResourceMeta = (workspaceId?: string, req?: FastifyRequest, explicitMcpSuffix = false) => {
    const { origin, rootResource } = resolveMcpResourceBase(req);
    const resource = workspaceId
      ? `${origin}/w/${workspaceId}/mcp`
      : explicitMcpSuffix
        ? `${origin}/mcp`
        : rootResource;
    return {
      resource,
      authorization_servers: [workspaceId ? `${config.publicUrl}/w/${workspaceId}` : config.publicUrl],
      scopes_supported: ['mcp:tools', 'memory:read', 'memory:propose', 'memory:write', 'skills:read'],
      bearer_methods_supported: ['header'],
    };
  };

  app.get('/.well-known/oauth-authorization-server', async () => authorizationServerMeta());
  app.get('/.well-known/oauth-authorization-server/w/:workspaceId', async (req) => {
    const { workspaceId } = req.params as { workspaceId: string };
    return authorizationServerMeta(UuidSchema.parse(workspaceId));
  });
  app.get('/.well-known/oauth-authorization-server/w/:workspaceId/mcp', async (req) => {
    const { workspaceId } = req.params as { workspaceId: string };
    return authorizationServerMeta(UuidSchema.parse(workspaceId));
  });
  app.get('/w/:workspaceId/.well-known/oauth-authorization-server', async (req) => {
    const { workspaceId } = req.params as { workspaceId: string };
    return authorizationServerMeta(UuidSchema.parse(workspaceId));
  });
  app.get('/.well-known/oauth-protected-resource', async (req) => protectedResourceMeta(undefined, req));
  app.get('/.well-known/oauth-protected-resource/mcp', async (req) => protectedResourceMeta(undefined, req, true));
  app.get('/.well-known/oauth-protected-resource/w/:workspaceId/mcp', async (req) => {
    const { workspaceId } = req.params as { workspaceId: string };
    return protectedResourceMeta(UuidSchema.parse(workspaceId), req, true);
  });

  // Dynamic Client Registration for MCP clients (RFC 7591 public/PKCE clients stay pending_consent until human approves)
  async function handleOAuthRegister(req: FastifyRequest, reply: import('fastify').FastifyReply, paramWorkspaceId?: string) {
    const body = (req.body ?? {}) as {
      client_name?: string;
      redirect_uris?: string[];
      workspace_id?: string;
      client_type?:
        | 'claude'
        | 'codex'
        | 'chatgpt'
        | 'opencode'
        | 'gemini'
        | 'grok'
        | 'muse'
        | 'openclaw'
        | 'cursor'
        | 'jetbrains'
        | 'vscode'
        | 'cli'
        | 'custom';
      token_endpoint_auth_method?: 'none' | 'client_secret_post' | 'client_secret_basic';
    };
    const q = (req.query ?? {}) as { workspace_id?: string; workspaceId?: string };
    const human = await authenticateHuman(pool, req);
    const requestedWorkspaceId = paramWorkspaceId ?? q.workspaceId ?? q.workspace_id ?? body.workspace_id;

    const clientName = (body.client_name ?? 'MCP Client').slice(0, 80);
    const inferredClientType = inferClientType(clientName, body.client_type);
    const redirectUris = Array.isArray(body.redirect_uris) && body.redirect_uris.length > 0
      ? body.redirect_uris
      : ['http://127.0.0.1:8765/callback'];

    if (!redirectUris.every(isAllowedOAuthRedirectUri)) {
      return reply.code(400).send({
        error: 'invalid_redirect_uri',
        error_description: 'Redirect URI must use HTTPS, loopback HTTP, or an allowlisted IDE callback.',
      });
    }

    const clientId = generateOpaqueToken('gg_cid', 16);
    const authMethod = body.token_endpoint_auth_method === 'none' ? 'none' : 'client_secret_post';
    const clientSecret = authMethod === 'none' ? null : generateOpaqueToken('gg_csec', 24);
    const defaultScopes = '["mcp:tools","memory:read","memory:propose","skills:read"]';

    // Root /oauth/register creates an account-level Harness (pending_consent until user claims & binds Spaces)
    if (!requestedWorkspaceId) {
      const hRes = await pool.query<{ id: string }>(
        `INSERT INTO harnesses (user_id, name, client_type, routing_mode, status)
         VALUES ($1, $2, $3, 'follow_user', 'pending_consent')
         RETURNING id`,
        [human?.userId ?? null, clientName, inferredClientType],
      );
      const harnessId = hRes.rows[0]!.id;
      await pool.query(
        `INSERT INTO harness_oauth_clients (harness_id, client_id, client_secret_hash, redirect_uris, allow_client_credentials)
         VALUES ($1, $2, $3, $4::jsonb, false)`,
        [harnessId, clientId, clientSecret ? hashToken(clientSecret) : null, JSON.stringify(redirectUris)],
      );

      telemetry.capture('oauth_client_registered', {
        client_type: inferredClientType,
        registration_source: 'dcr',
      });

      return reply.code(201).send({
        client_id: clientId,
        ...(clientSecret ? { client_secret: clientSecret } : {}),
        agent_id: harnessId,
        harness_id: harnessId,
        client_name: clientName,
        redirect_uris: redirectUris,
        grant_types: ['authorization_code', 'refresh_token'],
        response_types: ['code'],
        token_endpoint_auth_method: authMethod,
      });
    }

    const workspaceId = UuidSchema.parse(requestedWorkspaceId);
    if (human) {
      if (!(await requireWorkspaceAccess(pool, human.userId, workspaceId, reply, req.id))) return;
    }
    const wsCheck = await pool.query<{ id: string }>('SELECT id FROM workspaces WHERE id = $1', [workspaceId]);
    if ((wsCheck.rowCount ?? 0) === 0) {
      return reply.code(404).send({ error: 'invalid_request', error_description: 'Workspace not found' });
    }
    const initialStatus = human ? 'active' : 'pending_consent';

    const agentId = await withWorkspaceTransaction(
      pool,
      workspaceId,
      async (client) => {
        const uniqueName = `${clientName} (${clientId.slice(-6)})`;
        const agRes = await client.query<{ id: string }>(
          `INSERT INTO agents (workspace_id, name, client_type, attribution_confidence, preset, status, allowed_scopes)
           VALUES ($1, $2, $3, 'high', 'balanced', $4, $5::jsonb)
           RETURNING id`,
          [workspaceId, uniqueName, inferredClientType, initialStatus, defaultScopes],
        );
        const id = agRes.rows[0]!.id;
        await client.query(
          `INSERT INTO oauth_clients (workspace_id, agent_id, client_id, client_secret_hash, redirect_uris, allowed_scopes, allow_client_credentials)
           VALUES ($1, $2, $3, $4, $5::jsonb, $6::jsonb, false)`,
          [
            workspaceId,
            id,
            clientId,
            clientSecret ? hashToken(clientSecret) : null,
            JSON.stringify(redirectUris),
            defaultScopes,
          ],
        );
        return id;
      },
      { role: 'glassgate_app' },
    );

    telemetry.capture('oauth_client_registered', {
      client_type: inferredClientType,
      registration_source: 'dcr',
    });

    return reply.code(201).send({
      client_id: clientId,
      ...(clientSecret ? { client_secret: clientSecret } : {}),
      agent_id: agentId,
      client_name: clientName,
      redirect_uris: redirectUris,
      grant_types: ['authorization_code', 'refresh_token'],
      response_types: ['code'],
      token_endpoint_auth_method: authMethod,
    });
  }

  const dcrRateLimit = { config: { rateLimit: { max: config.allowDevAuth ? 200 : 20, timeWindow: '1 minute' } } };
  app.post('/oauth/register', dcrRateLimit, async (req, reply) => handleOAuthRegister(req, reply));
  app.post('/w/:workspaceId/oauth/register', dcrRateLimit, async (req, reply) => {
    const { workspaceId } = req.params as { workspaceId: string };
    return handleOAuthRegister(req, reply, workspaceId);
  });

  // OAuth 2.1 Authorization Endpoint -> redirects browser to interactive Consent UI
  async function handleOAuthAuthorize(req: FastifyRequest, reply: import('fastify').FastifyReply, paramWorkspaceId?: string) {
    const q = req.query as {
      client_id?: string;
      redirect_uri?: string;
      code_challenge?: string;
      code_challenge_method?: string;
      state?: string;
      scope?: string;
      resource?: string;
    };
    if (!q.client_id || !q.redirect_uri || !q.code_challenge || q.code_challenge_method !== 'S256') {
      return reply.code(400).send({ code: 'INVALID_REQUEST', message: 'PKCE S256 parameters required', requestId: req.id });
    }
    const parsedParamWs = paramWorkspaceId ? UuidSchema.parse(paramWorkspaceId) : undefined;
    if (q.resource && !isAllowedMcpResource(q.resource, parsedParamWs)) {
      return reply.code(400).send({
        error: 'invalid_target',
        code: 'INVALID_RESOURCE',
        message: 'Requested OAuth resource does not match this Glassgate server',
        requestId: req.id,
      });
    }

    const hocRes = await pool.query<{
      client_id: string;
      redirect_uris: string[];
      revoked_at: Date | null;
      harness_revoked_at: Date | null;
    }>(
      `SELECT hoc.client_id, hoc.redirect_uris, hoc.revoked_at, h.revoked_at AS harness_revoked_at
       FROM harness_oauth_clients hoc
       JOIN harnesses h ON h.id = hoc.harness_id
       WHERE hoc.client_id = $1`,
      [q.client_id],
    );
    const hoc = hocRes.rows[0];
    if (hoc) {
      if (hoc.revoked_at || hoc.harness_revoked_at || !matchesRegisteredRedirectUri(hoc.redirect_uris, q.redirect_uri)) {
        return reply.code(400).send({ code: 'INVALID_CLIENT', message: 'Invalid client_id or redirect_uri', requestId: req.id });
      }
    } else {
      const ocRes = await pool.query<{
        client_id: string;
        workspace_id: string;
        redirect_uris: string[];
        revoked_at: Date | null;
      }>(
        'SELECT client_id, workspace_id, redirect_uris, revoked_at FROM oauth_clients WHERE client_id = $1',
        [q.client_id],
      );
      const oc = ocRes.rows[0];
      if (oc) {
        if (oc.revoked_at || !matchesRegisteredRedirectUri(oc.redirect_uris, q.redirect_uri)) {
          return reply.code(400).send({ code: 'INVALID_CLIENT', message: 'Invalid client_id or redirect_uri', requestId: req.id });
        }
        if (paramWorkspaceId && oc.workspace_id !== UuidSchema.parse(paramWorkspaceId)) {
          return reply.code(400).send({ code: 'INVALID_CLIENT', message: 'Client does not belong to this workspace', requestId: req.id });
        }
      } else {
        const cimdDoc = await resolveCimdClient(q.client_id);
        if (!cimdDoc || !matchesRegisteredRedirectUri(cimdDoc.redirect_uris, q.redirect_uri)) {
          return reply.code(400).send({ code: 'INVALID_CLIENT', message: 'Invalid client_id or redirect_uri', requestId: req.id });
        }
      }
    }

    const consentUrl = new URL('/oauth/consent', config.webOrigin);
    consentUrl.searchParams.set('client_id', q.client_id);
    consentUrl.searchParams.set('redirect_uri', q.redirect_uri);
    consentUrl.searchParams.set('code_challenge', q.code_challenge);
    consentUrl.searchParams.set('code_challenge_method', 'S256');
    if (paramWorkspaceId) consentUrl.searchParams.set('workspace_id', paramWorkspaceId);
    if (q.state) consentUrl.searchParams.set('state', q.state);
    if (q.scope) consentUrl.searchParams.set('scope', q.scope);
    if (q.resource) consentUrl.searchParams.set('resource', q.resource);
    return reply.redirect(consentUrl.toString());
  }

  app.get('/oauth/authorize', async (req, reply) => handleOAuthAuthorize(req, reply));
  app.get('/w/:workspaceId/oauth/authorize', async (req, reply) => {
    const { workspaceId } = req.params as { workspaceId: string };
    return handleOAuthAuthorize(req, reply, workspaceId);
  });

  app.get('/v1/oauth/consent/info', async (req, reply) => {
    const human = await requireHuman(pool, req, reply);
    if (!human) return;
    const q = req.query as { client_id?: string; redirect_uri?: string; scope?: string; workspaceId?: string };
    if (!q.client_id) {
      return reply.code(400).send({ code: 'INVALID_REQUEST', message: 'client_id required', requestId: req.id });
    }

    const wsListRes = await pool.query<{ id: string; name: string; slug: string; role: string }>(
      `SELECT w.id, w.name, w.slug, wm.role
       FROM workspace_members wm
       JOIN workspaces w ON w.id = wm.workspace_id
       WHERE wm.user_id = $1
       ORDER BY w.created_at ASC`,
      [human.userId],
    );
    const userWorkspaces = wsListRes.rows;

    // 1. Account-level Harness client (/oauth/register)
    const hocRes = await pool.query<{
      client_id: string;
      harness_id: string;
      user_id: string | null;
      harness_name: string;
      client_type: string;
      routing_mode: 'follow_user' | 'pinned' | 'hard_pinned';
      active_workspace_id: string | null;
      harness_status: string;
      redirect_uris: string[];
      revoked_at: Date | null;
      harness_revoked_at: Date | null;
    }>(
      `SELECT hoc.client_id, hoc.harness_id, h.user_id, h.name AS harness_name, h.client_type,
              h.routing_mode, h.active_workspace_id, h.status AS harness_status,
              hoc.redirect_uris, hoc.revoked_at, h.revoked_at AS harness_revoked_at
       FROM harness_oauth_clients hoc
       JOIN harnesses h ON h.id = hoc.harness_id
       WHERE hoc.client_id = $1`,
      [q.client_id],
    );
    const hRow = hocRes.rows[0];
    if (hRow) {
      if (hRow.revoked_at || hRow.harness_revoked_at || hRow.harness_status === 'revoked') {
        return reply.code(404).send({
          code: 'INVALID_CLIENT',
          message: 'OAuth client not found or revoked. Reconnect from your app to register a new client.',
          requestId: req.id,
        });
      }
      if (hRow.user_id !== null && hRow.user_id !== human.userId) {
        return reply.code(403).send({
          code: 'CLIENT_WORKSPACE_MISMATCH',
          message:
            'This OAuth client belongs to a different Glassgate account. Switch accounts, or clear cached OAuth credentials in your app and reconnect.',
          requestId: req.id,
          details: {
            canReturnToApp: Boolean(q.redirect_uri && matchesRegisteredRedirectUri(hRow.redirect_uris, q.redirect_uri)),
          },
        });
      }
      if (q.redirect_uri && !matchesRegisteredRedirectUri(hRow.redirect_uris, q.redirect_uri)) {
        return reply.code(400).send({ code: 'INVALID_REDIRECT_URI', message: 'Redirect URI mismatch', requestId: req.id });
      }
      if (userWorkspaces.length === 0) {
        return reply.code(403).send({ code: 'FORBIDDEN', message: 'No workspace available', requestId: req.id });
      }

      const defaultScopes = ['mcp:tools', 'memory:read', 'memory:propose', 'skills:read'];
      const requestedScopes = q.scope ? q.scope.split(/\s+/).filter(Boolean) : defaultScopes;

      let effectiveWorkspaceId =
        (q.workspaceId && userWorkspaces.some((w) => w.id === q.workspaceId) ? q.workspaceId : null) ??
        (hRow.active_workspace_id && userWorkspaces.some((w) => w.id === hRow.active_workspace_id)
          ? hRow.active_workspace_id
          : null) ??
        (human.activeWorkspaceId && userWorkspaces.some((w) => w.id === human.activeWorkspaceId)
          ? human.activeWorkspaceId
          : null) ??
        userWorkspaces[0]!.id;

      const workspaceDetails: Record<
        string,
        {
          workspaceName: string;
          connections: Array<{ id: string; provider: string; display_name: string; status: string }>;
          skills: Array<{ id: string; slug: string; name: string }>;
          memoryVaults: Array<{ id: string; slug: string; name: string; stateless: boolean; is_default: boolean }>;
          profiles: PermissionProfileRow[];
          currentBinding: {
            profileId: string | null;
            preset: 'read-only' | 'balanced' | 'custom';
            allowedScopes: string[];
            memoryRouting?: MemoryRoutingRule | null;
            enabled: boolean;
          } | null;
        }
      > = {};

      const survivingWorkspaces: typeof userWorkspaces = [];
      await Promise.all(
        userWorkspaces.map(async (w) => {
          try {
            const wsTx = await withWorkspaceTransaction(
              pool,
              w.id,
              async (client) => {
                const existsRes = await client.query('SELECT 1 FROM workspaces WHERE id = $1', [w.id]);
                if ((existsRes.rowCount ?? 0) === 0) return null;
                const connsRes = await client.query<{ id: string; provider: string; display_name: string; status: string }>(
                  "SELECT id, provider, display_name, status FROM connections WHERE workspace_id = $1 AND status = 'active' ORDER BY created_at DESC",
                  [w.id],
                );
                const skillsRes = await client.query<{ id: string; slug: string; name: string }>(
                  'SELECT id, slug, name FROM skills WHERE workspace_id = $1 ORDER BY updated_at DESC',
                  [w.id],
                );
                await ensureDefaultMemoryVaultInTx(client, w.id);
                const vaultsRes = await client.query<{ id: string; slug: string; name: string; stateless: boolean; is_default: boolean }>(
                  'SELECT id, slug, name, stateless, is_default FROM memory_vaults WHERE workspace_id = $1 ORDER BY is_default DESC, created_at ASC',
                  [w.id],
                );
                const profiles = await ensureStarterProfiles(client, w.id);
                const bRes = await client.query<{
                  profile_id: string | null;
                  preset: 'read-only' | 'balanced' | 'custom';
                  allowed_scopes: string[];
                  memory_routing: MemoryRoutingRule | null;
                  enabled: boolean;
                }>(
                  `SELECT profile_id, preset, allowed_scopes, memory_routing, enabled
                   FROM harness_workspace_bindings
                   WHERE workspace_id = $1 AND harness_id = $2`,
                  [w.id, hRow.harness_id],
                );
                const b = bRes.rows[0];
                return {
                  connections: connsRes.rows,
                  skills: skillsRes.rows,
                  memoryVaults: vaultsRes.rows,
                  profiles,
                  currentBinding: b
                    ? {
                        profileId: b.profile_id,
                        preset: b.preset,
                        allowedScopes: Array.isArray(b.allowed_scopes) ? b.allowed_scopes : defaultScopes,
                        memoryRouting: b.memory_routing ?? null,
                        enabled: b.enabled,
                      }
                    : null,
                };
              },
              { role: 'glassgate_app' },
            );
            if (!wsTx) return;
            survivingWorkspaces.push(w);
            workspaceDetails[w.id] = {
              workspaceName: w.name,
              connections: wsTx.connections,
              skills: wsTx.skills,
              memoryVaults: wsTx.memoryVaults,
              profiles: wsTx.profiles,
              currentBinding: wsTx.currentBinding,
            };
          } catch {
            // Skip workspace if concurrently deleted
          }
        }),
      );

      if (survivingWorkspaces.length === 0) {
        return reply.code(403).send({ code: 'FORBIDDEN', message: 'No workspace available', requestId: req.id });
      }
      if (!workspaceDetails[effectiveWorkspaceId]) {
        effectiveWorkspaceId = survivingWorkspaces[0]!.id;
      }
      const effective = workspaceDetails[effectiveWorkspaceId]!;
      return {
        isHarness: true,
        clientId: hRow.client_id,
        harnessId: hRow.harness_id,
        agentId: hRow.harness_id,
        agentName: hRow.harness_name,
        clientType: hRow.client_type,
        routingMode: hRow.routing_mode,
        workspaceId: effectiveWorkspaceId,
        workspaceName: effective.workspaceName,
        workspaces: survivingWorkspaces,
        canSelectWorkspace: true,
        currentHasBinding: Boolean(effective.currentBinding),
        currentProfileId: effective.currentBinding?.profileId ?? null,
        currentPreset: effective.currentBinding?.preset ?? 'balanced',
        currentAllowedScopes: effective.currentBinding?.allowedScopes ?? defaultScopes,
        currentMemoryRouting: effective.currentBinding?.memoryRouting ?? null,
        requestedScopes: requestedScopes.filter((s) => defaultScopes.includes(s)),
        allowedScopes: defaultScopes,
        connections: effective.connections,
        skills: effective.skills,
        memoryVaults: effective.memoryVaults,
        profiles: effective.profiles,
        workspaceDetails,
      };
    }

    // 2. Legacy workspace-pinned client (/w/:workspaceId/oauth/register)
    const ocRes = await pool.query<{
      client_id: string;
      agent_id: string;
      workspace_id: string;
      agent_name: string;
      client_type: string;
      agent_status: string;
      agent_preset: string;
      agent_profile_id: string | null;
      agent_memory_routing: MemoryRoutingRule | null;
      workspace_name: string;
      redirect_uris: string[];
      allowed_scopes: string[];
      revoked_at: Date | null;
      is_member: boolean;
      has_sessions: boolean;
    }>(
      `SELECT oc.client_id, oc.agent_id, oc.workspace_id, a.name AS agent_name, a.client_type,
              a.status AS agent_status, a.preset AS agent_preset, a.profile_id AS agent_profile_id,
              a.memory_routing AS agent_memory_routing,
              w.name AS workspace_name, oc.redirect_uris, oc.allowed_scopes, oc.revoked_at,
              EXISTS(SELECT 1 FROM workspace_members wm WHERE wm.workspace_id = oc.workspace_id AND wm.user_id = $2) AS is_member,
              EXISTS(SELECT 1 FROM agent_sessions s WHERE s.agent_id = oc.agent_id) AS has_sessions
       FROM oauth_clients oc
       JOIN agents a ON a.id = oc.agent_id AND a.workspace_id = oc.workspace_id
       JOIN workspaces w ON w.id = oc.workspace_id
       WHERE oc.client_id = $1`,
      [q.client_id, human.userId],
    );
    const row = ocRes.rows[0];
    const isUnclaimedPending =
      row &&
      !row.revoked_at &&
      row.agent_status === 'pending_consent' &&
      !row.has_sessions &&
      row.workspace_id === '20000000-0000-4000-8000-000000000001' &&
      userWorkspaces.length > 0;

    if (!row || row.revoked_at) {
      if (!row) {
        const cimdDoc = await resolveCimdClient(q.client_id);
        if (cimdDoc) {
          if (q.redirect_uri && !matchesRegisteredRedirectUri(cimdDoc.redirect_uris, q.redirect_uri)) {
            return reply.code(400).send({ code: 'INVALID_REDIRECT_URI', message: 'Redirect URI mismatch', requestId: req.id });
          }
          if (userWorkspaces.length === 0) {
            return reply.code(403).send({ code: 'FORBIDDEN', message: 'No workspace available', requestId: req.id });
          }
          let effectiveWorkspaceId = userWorkspaces[0]!.id;
          if (q.workspaceId) {
            const parsedTarget = UuidSchema.safeParse(q.workspaceId);
            if (parsedTarget.success && userWorkspaces.some((w) => w.id === parsedTarget.data)) {
              effectiveWorkspaceId = parsedTarget.data;
            }
          }
          const effectiveWorkspaceName =
            userWorkspaces.find((w) => w.id === effectiveWorkspaceId)?.name ?? 'Workspace';
          const requestedScopes = q.scope ? q.scope.split(/\s+/).filter(Boolean) : CIMD_DEFAULT_SCOPES;
          const { connections, skills, memoryVaults, profiles } = await withWorkspaceTransaction(
            pool,
            effectiveWorkspaceId,
            async (client) => {
              const connsRes = await client.query<{ id: string; provider: string; display_name: string; status: string }>(
                "SELECT id, provider, display_name, status FROM connections WHERE workspace_id = $1 AND status = 'active' ORDER BY created_at DESC",
                [effectiveWorkspaceId],
              );
              const skillsRes = await client.query<{ id: string; slug: string; name: string }>(
                'SELECT id, slug, name FROM skills WHERE workspace_id = $1 ORDER BY updated_at DESC',
                [effectiveWorkspaceId],
              );
              await ensureDefaultMemoryVaultInTx(client, effectiveWorkspaceId);
              const vaultsRes = await client.query<{ id: string; slug: string; name: string; stateless: boolean; is_default: boolean }>(
                'SELECT id, slug, name, stateless, is_default FROM memory_vaults WHERE workspace_id = $1 ORDER BY is_default DESC, created_at ASC',
                [effectiveWorkspaceId],
              );
              const profs = await ensureStarterProfiles(client, effectiveWorkspaceId);
              return { connections: connsRes.rows, skills: skillsRes.rows, memoryVaults: vaultsRes.rows, profiles: profs };
            },
            { role: 'glassgate_app' },
          );
          return {
            clientId: cimdDoc.client_id,
            agentId: '',
            agentName: cimdDoc.client_name,
            clientType: inferClientType(cimdDoc.client_name),
            workspaceId: effectiveWorkspaceId,
            workspaceName: effectiveWorkspaceName,
            workspaces: userWorkspaces,
            canSelectWorkspace: userWorkspaces.length > 1,
            currentProfileId: null,
            currentPreset: 'balanced',
            currentAllowedScopes: CIMD_DEFAULT_SCOPES,
            currentMemoryRouting: null,
            requestedScopes: requestedScopes.filter((s) => CIMD_DEFAULT_SCOPES.includes(s)),
            allowedScopes: CIMD_DEFAULT_SCOPES,
            connections,
            skills,
            memoryVaults,
            profiles,
          };
        }
      }
      return reply.code(404).send({
        code: 'INVALID_CLIENT',
        message: 'OAuth client not found or revoked. Reconnect from your app to register a new client.',
        requestId: req.id,
      });
    }
    if (!row.is_member && !isUnclaimedPending) {
      return reply.code(403).send({
        code: 'CLIENT_WORKSPACE_MISMATCH',
        message:
          'This OAuth client belongs to a different Glassgate account. Switch accounts, or clear cached OAuth credentials in your app and reconnect.',
        requestId: req.id,
        details: {
          canReturnToApp: Boolean(q.redirect_uri && matchesRegisteredRedirectUri(row.redirect_uris, q.redirect_uri)),
        },
      });
    }
    if (q.redirect_uri && !matchesRegisteredRedirectUri(row.redirect_uris, q.redirect_uri)) {
      return reply.code(400).send({ code: 'INVALID_REDIRECT_URI', message: 'Redirect URI mismatch', requestId: req.id });
    }

    const canSelectWorkspace =
      (row.agent_status === 'pending_consent' && !row.has_sessions) && (userWorkspaces.length > 1 || !row.is_member);

    let effectiveWorkspaceId = row.is_member ? row.workspace_id : userWorkspaces[0]!.id;
    if (q.workspaceId && canSelectWorkspace) {
      const parsedTarget = UuidSchema.safeParse(q.workspaceId);
      if (parsedTarget.success && userWorkspaces.some((w) => w.id === parsedTarget.data)) {
        effectiveWorkspaceId = parsedTarget.data;
      }
    }
    const effectiveWorkspaceName =
      userWorkspaces.find((w) => w.id === effectiveWorkspaceId)?.name ?? row.workspace_name;

    const requestedScopes = q.scope ? q.scope.split(/\s+/).filter(Boolean) : row.allowed_scopes;
    const { connections, skills, memoryVaults, profiles } = await withWorkspaceTransaction(
      pool,
      effectiveWorkspaceId,
      async (client) => {
        const connsRes = await client.query<{ id: string; provider: string; display_name: string; status: string }>(
          "SELECT id, provider, display_name, status FROM connections WHERE workspace_id = $1 AND status = 'active' ORDER BY created_at DESC",
          [effectiveWorkspaceId],
        );
        const skillsRes = await client.query<{ id: string; slug: string; name: string }>(
          'SELECT id, slug, name FROM skills WHERE workspace_id = $1 ORDER BY updated_at DESC',
          [effectiveWorkspaceId],
        );
        await ensureDefaultMemoryVaultInTx(client, effectiveWorkspaceId);
        const vaultsRes = await client.query<{ id: string; slug: string; name: string; stateless: boolean; is_default: boolean }>(
          'SELECT id, slug, name, stateless, is_default FROM memory_vaults WHERE workspace_id = $1 ORDER BY is_default DESC, created_at ASC',
          [effectiveWorkspaceId],
        );
        const profs = await ensureStarterProfiles(client, effectiveWorkspaceId);
        return { connections: connsRes.rows, skills: skillsRes.rows, memoryVaults: vaultsRes.rows, profiles: profs };
      },
      { role: 'glassgate_app' },
    );
    return {
      clientId: row.client_id,
      agentId: row.agent_id,
      agentName: row.agent_name,
      clientType: row.client_type,
      workspaceId: effectiveWorkspaceId,
      workspaceName: effectiveWorkspaceName,
      workspaces: userWorkspaces,
      canSelectWorkspace,
      currentProfileId: effectiveWorkspaceId === row.workspace_id ? row.agent_profile_id : null,
      currentPreset: row.agent_preset,
      currentAllowedScopes: row.allowed_scopes,
      currentMemoryRouting: effectiveWorkspaceId === row.workspace_id ? row.agent_memory_routing : null,
      requestedScopes: requestedScopes.filter((s) => row.allowed_scopes.includes(s)),
      allowedScopes: row.allowed_scopes,
      connections,
      skills,
      memoryVaults,
      profiles,
    };
  });

  app.post('/v1/oauth/consent/decision', async (req, reply) => {
    const human = await requireHuman(pool, req, reply);
    if (!human) return;
    const body = (req.body ?? {}) as {
      client_id?: string;
      redirect_uri?: string;
      code_challenge?: string;
      state?: string;
      scope?: string;
      resource?: string;
      decision?: 'allow' | 'deny';
      authorizationWorkspaceId?: string;
      workspaceId?: string;
      activeWorkspaceId?: string;
      harnessName?: string;
      routingMode?: 'follow_user' | 'pinned' | 'hard_pinned';
      profileId?: string | null;
      preset?: 'read-only' | 'balanced' | 'custom';
      grantedScopes?: string[];
      memoryRouting?: MemoryRoutingRule | null;
      allowAccessRequests?: boolean;
      bindings?: Array<{
        workspaceId: string;
        profileId?: string | null;
        preset?: 'read-only' | 'balanced' | 'custom';
        grantedScopes?: string[];
        memoryRouting?: MemoryRoutingRule | null;
        allowAccessRequests?: boolean;
      }>;
    };
    if (!body.client_id || !body.redirect_uri || !body.code_challenge) {
      return reply.code(400).send({ code: 'INVALID_REQUEST', message: 'Missing OAuth consent parameters', requestId: req.id });
    }
    if (body.resource && !isAllowedMcpResource(body.resource)) {
      return reply.code(400).send({
        code: 'INVALID_RESOURCE',
        message: 'Requested OAuth resource does not match this Glassgate server',
        requestId: req.id,
      });
    }
    // RFC 9207: Authorization response `iss` MUST exactly match the authorization server metadata `issuer`
    const responseIssuer = body.authorizationWorkspaceId
      ? `${config.publicUrl}/w/${UuidSchema.parse(body.authorizationWorkspaceId)}`
      : config.publicUrl;

    // 1. Account-level Harness consent decision
    const hocRes = await pool.query<{
      harness_id: string;
      user_id: string | null;
      harness_name: string;
      client_type: string;
      harness_status: string;
      redirect_uris: string[];
      revoked_at: Date | null;
      harness_revoked_at: Date | null;
    }>(
      `SELECT hoc.harness_id, h.user_id, h.name AS harness_name, h.client_type, h.status AS harness_status,
              hoc.redirect_uris, hoc.revoked_at, h.revoked_at AS harness_revoked_at
       FROM harness_oauth_clients hoc
       JOIN harnesses h ON h.id = hoc.harness_id
       WHERE hoc.client_id = $1`,
      [body.client_id],
    );
    const hoc = hocRes.rows[0];
    if (hoc) {
      if (
        hoc.revoked_at ||
        hoc.harness_revoked_at ||
        hoc.harness_status === 'revoked' ||
        !matchesRegisteredRedirectUri(hoc.redirect_uris, body.redirect_uri) ||
        (hoc.user_id !== null && hoc.user_id !== human.userId)
      ) {
        return reply.code(400).send({ code: 'INVALID_CLIENT', message: 'Invalid client_id or redirect_uri', requestId: req.id });
      }

      const redirect = new URL(body.redirect_uri);
      if (body.decision === 'deny') {
        telemetry.capture('oauth_consent_decided', {
          decision: 'deny',
          client_type: hoc.client_type,
        });
        redirect.searchParams.set('error', 'access_denied');
        if (body.state) redirect.searchParams.set('state', body.state);
        redirect.searchParams.set('iss', responseIssuer);
        return { redirectTo: redirect.toString() };
      }

      const defaultScopes = ['mcp:tools', 'memory:read', 'memory:propose', 'skills:read'];
      const hasMultiBindings = Array.isArray(body.bindings) && body.bindings.length > 0;
      const requestedRoutingMode: 'follow_user' | 'pinned' | 'hard_pinned' =
        body.routingMode ?? (hasMultiBindings ? 'follow_user' : 'hard_pinned');

      let resolvedActiveWs = body.activeWorkspaceId ?? body.workspaceId ?? null;
      if (!resolvedActiveWs && hasMultiBindings) {
        resolvedActiveWs = body.bindings![0]!.workspaceId;
      }
      if (!resolvedActiveWs) {
        const firstWs = await pool.query<{ workspace_id: string }>(
          'SELECT workspace_id FROM workspace_members WHERE user_id = $1 ORDER BY created_at ASC LIMIT 1',
          [human.userId],
        );
        resolvedActiveWs = firstWs.rows[0]?.workspace_id ?? null;
      }
      if (!resolvedActiveWs) {
        return reply.code(403).send({ code: 'FORBIDDEN', message: 'No workspace available', requestId: req.id });
      }
      const parsedActiveWs = UuidSchema.parse(resolvedActiveWs);

      const requestedBindings = hasMultiBindings
        ? body.bindings!.map((b) => ({
            workspaceId: UuidSchema.parse(b.workspaceId),
            profileId: b.profileId,
            preset: b.preset !== undefined ? PolicyPresetSchema.parse(b.preset) : undefined,
            grantedScopes: b.grantedScopes,
            memoryRouting:
              b.memoryRouting === undefined
                ? undefined
                : b.memoryRouting === null
                  ? null
                  : MemoryRoutingRuleSchema.parse(b.memoryRouting),
            allowAccessRequests: b.allowAccessRequests,
          }))
        : [
            {
              workspaceId: parsedActiveWs,
              profileId: body.profileId,
              preset: body.preset !== undefined ? PolicyPresetSchema.parse(body.preset) : undefined,
              grantedScopes: body.grantedScopes,
              memoryRouting:
                body.memoryRouting === undefined
                  ? undefined
                  : body.memoryRouting === null
                    ? null
                    : MemoryRoutingRuleSchema.parse(body.memoryRouting),
              allowAccessRequests: body.allowAccessRequests,
            },
          ];

      const wsCheckIds = Array.from(new Set([parsedActiveWs, ...requestedBindings.map((b) => b.workspaceId)]));
      const memberRes = await pool.query<{ workspace_id: string }>(
        "SELECT workspace_id FROM workspace_members WHERE user_id = $1 AND workspace_id = ANY($2::uuid[]) AND role = 'owner'",
        [human.userId, wsCheckIds],
      );
      if (memberRes.rows.length !== wsCheckIds.length) {
        return reply.code(403).send({ code: 'FORBIDDEN', message: 'Owner role required to connect agents', requestId: req.id });
      }

      const nextHarnessName = body.harnessName?.trim() ? body.harnessName.trim().slice(0, 80) : hoc.harness_name;
      await pool.query(
        `UPDATE harnesses
         SET user_id = $2,
             name = $3,
             routing_mode = $4,
             active_workspace_id = $5,
             status = 'active',
             expires_at = CASE WHEN expiry_disabled THEN expires_at ELSE now() + interval '90 days' END,
             context_epoch = context_epoch + 1
         WHERE id = $1`,
        [hoc.harness_id, human.userId, nextHarnessName, requestedRoutingMode, parsedActiveWs],
      );
      await pool.query(
        `UPDATE users
         SET active_workspace_id = COALESCE(active_workspace_id, $2)
         WHERE id = $1`,
        [human.userId, parsedActiveWs],
      );

      let activeBindingScopes = defaultScopes;
      const harnessIdUsedRes = await pool.query('SELECT 1 FROM agents WHERE id = $1', [hoc.harness_id]);
      let canUseHarnessIdForAgent = (harnessIdUsedRes.rowCount ?? 0) === 0;
      for (const b of requestedBindings) {
        const assignHarnessId = canUseHarnessIdForAgent && b.workspaceId === parsedActiveWs;
        if (assignHarnessId) canUseHarnessIdForAgent = false;
        const bRes = await withWorkspaceTransaction(
          pool,
          b.workspaceId,
          async (client) => {
            const hasExplicitScopes = Array.isArray(b.grantedScopes);
            let finalScopes = hasExplicitScopes
              ? b.grantedScopes!.filter((s): s is string => typeof s === 'string' && s.length > 0)
              : defaultScopes;
            let finalPreset: 'read-only' | 'balanced' | 'custom' = b.preset ?? 'balanced';
            let finalProfileId: string | null = null;
            const isNoAccessGrant = !b.profileId && hasExplicitScopes && finalScopes.length === 0;
            let finalMemoryRouting: MemoryRoutingRule | null =
              b.memoryRouting !== undefined
                ? b.memoryRouting
                : isNoAccessGrant
                  ? { mode: 'none', vaults: [], defaultWriteVaultId: null }
                  : null;
            let finalAllowAccessRequests =
              typeof b.allowAccessRequests === 'boolean'
                ? b.allowAccessRequests
                : isNoAccessGrant
                  ? false
                  : true;

            if (b.profileId) {
              const profRes = await client.query<PermissionProfileRow>(
                `SELECT id, base_preset, allowed_scopes, memory_routing, allow_access_requests
                 FROM permission_profiles
                 WHERE id = $1 AND workspace_id = $2`,
                [b.profileId, b.workspaceId],
              );
              const prof = profRes.rows[0];
              if (!prof) return { error: 'PROFILE_NOT_FOUND' as const };
              finalProfileId = prof.id;
              finalPreset = prof.base_preset;
              finalScopes = Array.isArray(prof.allowed_scopes) ? prof.allowed_scopes : finalScopes;
              finalMemoryRouting = prof.memory_routing ?? null;
              finalAllowAccessRequests = prof.allow_access_requests ?? true;
            }

            const existingBinding = await client.query<{ agent_id: string }>(
              `SELECT agent_id FROM harness_workspace_bindings WHERE workspace_id = $1 AND harness_id = $2`,
              [b.workspaceId, hoc.harness_id],
            );
            let agentId = existingBinding.rows[0]?.agent_id;
            if (agentId) {
              await client.query(
                `UPDATE agents
                 SET name = $3,
                     status = 'active',
                     preset = $4,
                     profile_id = $5,
                     allowed_scopes = $6::jsonb,
                     memory_routing = $7::jsonb,
                     allow_access_requests = $8,
                     revoked_at = NULL
                 WHERE id = $1 AND workspace_id = $2`,
                [
                  agentId,
                  b.workspaceId,
                  `${nextHarnessName} (${hoc.harness_id.slice(-6)})`,
                  finalPreset,
                  finalProfileId,
                  JSON.stringify(finalScopes),
                  finalMemoryRouting ? JSON.stringify(finalMemoryRouting) : null,
                  finalAllowAccessRequests,
                ],
              );
            } else {
              const baseName = `${nextHarnessName} (${hoc.harness_id.slice(-6)})`;
              const nameExists = await client.query(
                'SELECT 1 FROM agents WHERE workspace_id = $1 AND name = $2',
                [b.workspaceId, baseName],
              );
              const uniqueAgentName =
                (nameExists.rowCount ?? 0) === 0
                  ? baseName
                  : `${nextHarnessName} (${hoc.harness_id.slice(-6)}-${crypto.randomBytes(2).toString('hex')})`;
              const candidateAgentId = assignHarnessId ? hoc.harness_id : crypto.randomUUID();
              const agIns = await client.query<{ id: string }>(
                `INSERT INTO agents (id, workspace_id, name, client_type, attribution_confidence, preset, profile_id, status, allowed_scopes, memory_routing, allow_access_requests)
                 VALUES ($1, $2, $3, $4, 'high', $5, $6, 'active', $7::jsonb, $8::jsonb, $9)
                 ON CONFLICT (id) DO UPDATE SET
                   name = EXCLUDED.name,
                   status = 'active',
                   preset = EXCLUDED.preset,
                   profile_id = EXCLUDED.profile_id,
                   allowed_scopes = EXCLUDED.allowed_scopes,
                   memory_routing = EXCLUDED.memory_routing,
                   allow_access_requests = EXCLUDED.allow_access_requests,
                   revoked_at = NULL
                 RETURNING id`,
                [
                  candidateAgentId,
                  b.workspaceId,
                  uniqueAgentName,
                  hoc.client_type,
                  finalPreset,
                  finalProfileId,
                  JSON.stringify(finalScopes),
                  finalMemoryRouting ? JSON.stringify(finalMemoryRouting) : null,
                  finalAllowAccessRequests,
                ],
              );
              agentId = agIns.rows[0]!.id;
            }

            await client.query(
              `INSERT INTO harness_workspace_bindings (
                 workspace_id, harness_id, agent_id, profile_id, preset, allowed_scopes, memory_routing, allow_access_requests, enabled
               ) VALUES ($1, $2, $3, $4, $5, $6::jsonb, $7::jsonb, $8, true)
               ON CONFLICT (workspace_id, harness_id) DO UPDATE SET
                 agent_id = EXCLUDED.agent_id,
                 profile_id = EXCLUDED.profile_id,
                 preset = EXCLUDED.preset,
                 allowed_scopes = EXCLUDED.allowed_scopes,
                 memory_routing = EXCLUDED.memory_routing,
                 allow_access_requests = EXCLUDED.allow_access_requests,
                 enabled = true,
                 updated_at = now()`,
              [
                b.workspaceId,
                hoc.harness_id,
                agentId,
                finalProfileId,
                finalPreset,
                JSON.stringify(finalScopes),
                finalMemoryRouting ? JSON.stringify(finalMemoryRouting) : null,
                finalAllowAccessRequests,
              ],
            );
            return { ok: true as const, finalScopes };
          },
          { role: 'glassgate_app' },
        );

        if ('error' in bRes) {
          return reply.code(404).send({ code: 'PROFILE_NOT_FOUND', message: 'Selected security profile not found', requestId: req.id });
        }
        if (b.workspaceId === parsedActiveWs) {
          activeBindingScopes = bRes.finalScopes;
        }
      }

      // If multi-workspace bindings were explicitly submitted, disable any previously enabled bindings omitted now
      if (hasMultiBindings) {
        const admittedSet = new Set(requestedBindings.map((b) => b.workspaceId));
        const allUserWs = await pool.query<{ workspace_id: string }>(
          'SELECT workspace_id FROM workspace_members WHERE user_id = $1',
          [human.userId],
        );
        for (const rowWs of allUserWs.rows) {
          if (!admittedSet.has(rowWs.workspace_id)) {
            await withWorkspaceTransaction(
              pool,
              rowWs.workspace_id,
              async (client) => {
                await client.query(
                  `UPDATE harness_workspace_bindings SET enabled = false, updated_at = now()
                   WHERE workspace_id = $1 AND harness_id = $2`,
                  [rowWs.workspace_id, hoc.harness_id],
                );
              },
              { role: 'glassgate_app' },
            );
          }
        }
      }

      const code = generateOpaqueToken('gg_code', 24);
      const codeHash = hashToken(code);
      const expiresAt = new Date(Date.now() + 120_000).toISOString();
      await pool.query(
        `INSERT INTO harness_auth_codes (
           code_hash, harness_id, user_id, client_id, redirect_uri,
           code_challenge, scopes, resource, expires_at
         ) VALUES ($1,$2,$3,$4,$5,$6,$7::jsonb,$8,$9)`,
        [
          codeHash,
          hoc.harness_id,
          human.userId,
          body.client_id,
          body.redirect_uri,
          body.code_challenge,
          JSON.stringify(activeBindingScopes),
          body.resource ?? null,
          expiresAt,
        ],
      );

      redirect.searchParams.set('code', code);
      if (body.state) redirect.searchParams.set('state', body.state);
      redirect.searchParams.set('iss', responseIssuer);
      telemetry.capture('oauth_consent_decided', {
        decision: 'allow',
        client_type: hoc.client_type,
        routing_mode: requestedRoutingMode,
      });
      return { redirectTo: redirect.toString() };
    }

    // 2. Legacy workspace-pinned client consent decision
    const ocRes = await pool.query<{
      agent_id: string;
      workspace_id: string;
      agent_name: string;
      client_type: string;
      agent_status: string;
      client_secret_hash: string | null;
      redirect_uris: string[];
      allowed_scopes: string[];
      revoked_at: Date | null;
      is_member: boolean;
      has_sessions: boolean;
    }>(
      `SELECT oc.agent_id, oc.workspace_id, a.name AS agent_name, a.client_type, a.status AS agent_status,
              oc.client_secret_hash, oc.redirect_uris, oc.allowed_scopes, oc.revoked_at,
              EXISTS(SELECT 1 FROM workspace_members wm WHERE wm.workspace_id = oc.workspace_id AND wm.user_id = $2) AS is_member,
              EXISTS(SELECT 1 FROM agent_sessions s WHERE s.agent_id = oc.agent_id) AS has_sessions
       FROM oauth_clients oc
       JOIN agents a ON a.id = oc.agent_id AND a.workspace_id = oc.workspace_id
       WHERE oc.client_id = $1`,
      [body.client_id, human.userId],
    );
    const oc = ocRes.rows[0];
    const isUnclaimedPending =
      oc &&
      !oc.revoked_at &&
      oc.agent_status === 'pending_consent' &&
      !oc.has_sessions &&
      oc.workspace_id === '20000000-0000-4000-8000-000000000001';

    if (!oc) {
      const cimdDoc = await resolveCimdClient(body.client_id);
      if (!cimdDoc || !matchesRegisteredRedirectUri(cimdDoc.redirect_uris, body.redirect_uri)) {
        return reply.code(400).send({ code: 'INVALID_CLIENT', message: 'Invalid client_id or redirect_uri', requestId: req.id });
      }
      let targetWorkspaceId: string;
      if (body.workspaceId) {
        const parsedWs = UuidSchema.parse(body.workspaceId);
        const memberCheck = await pool.query(
          'SELECT 1 FROM workspace_members WHERE workspace_id = $1 AND user_id = $2',
          [parsedWs, human.userId],
        );
        if ((memberCheck.rowCount ?? 0) === 0) {
          return reply.code(403).send({ code: 'FORBIDDEN', message: 'Workspace access denied', requestId: req.id });
        }
        targetWorkspaceId = parsedWs;
      } else {
        const firstWs = await pool.query<{ workspace_id: string }>(
          'SELECT workspace_id FROM workspace_members WHERE user_id = $1 ORDER BY created_at ASC LIMIT 1',
          [human.userId],
        );
        if (!firstWs.rows[0]) {
          return reply.code(403).send({ code: 'FORBIDDEN', message: 'No workspace available', requestId: req.id });
        }
        targetWorkspaceId = firstWs.rows[0].workspace_id;
      }

      const cimdClientType = inferClientType(cimdDoc.client_name);
      const redirect = new URL(body.redirect_uri);
      if (body.decision === 'deny') {
        telemetry.capture('oauth_consent_decided', {
          decision: 'deny',
          client_type: cimdClientType,
        });
        redirect.searchParams.set('error', 'access_denied');
        if (body.state) redirect.searchParams.set('state', body.state);
        redirect.searchParams.set('iss', responseIssuer);
        return { redirectTo: redirect.toString() };
      }

      const ownerCheck = await pool.query(
        "SELECT 1 FROM workspace_members WHERE workspace_id = $1 AND user_id = $2 AND role = 'owner'",
        [targetWorkspaceId, human.userId],
      );
      if ((ownerCheck.rowCount ?? 0) === 0) {
        return reply.code(403).send({ code: 'FORBIDDEN', message: 'Owner role required to connect agents', requestId: req.id });
      }

      const requestedScopes = body.scope ? body.scope.split(/\s+/).filter(Boolean) : CIMD_DEFAULT_SCOPES;
      const grantedScopes = requestedScopes.filter((s) => CIMD_DEFAULT_SCOPES.includes(s));
      const hasExplicitScopes = Array.isArray(body.grantedScopes);
      let finalScopes = hasExplicitScopes
        ? body.grantedScopes!.filter((s): s is string => typeof s === 'string' && s.length > 0)
        : grantedScopes.length
          ? grantedScopes
          : CIMD_DEFAULT_SCOPES;
      let finalPreset = body.preset !== undefined ? PolicyPresetSchema.parse(body.preset) : 'balanced';
      const parsedMemoryRouting =
        body.memoryRouting === undefined
          ? undefined
          : body.memoryRouting === null
            ? null
            : MemoryRoutingRuleSchema.parse(body.memoryRouting);
      let finalProfileId: string | null = null;

      const code = generateOpaqueToken('gg_code', 24);
      const codeHash = hashToken(code);
      const expiresAt = new Date(Date.now() + 120_000).toISOString();

      const cimdTxResult = await withWorkspaceTransaction(pool, targetWorkspaceId, async (client) => {
        const isNoAccessGrant = !body.profileId && hasExplicitScopes && finalScopes.length === 0;
        let finalMemoryRouting: MemoryRoutingRule | null =
          parsedMemoryRouting !== undefined
            ? parsedMemoryRouting
            : isNoAccessGrant
              ? { mode: 'none', vaults: [], defaultWriteVaultId: null }
              : null;
        let finalAllowAccessRequests =
          typeof body.allowAccessRequests === 'boolean'
            ? body.allowAccessRequests
            : isNoAccessGrant
              ? false
              : true;

        if (body.profileId) {
          const profRes = await client.query<PermissionProfileRow>(
            `SELECT id, base_preset, allowed_scopes, memory_routing, allow_access_requests
             FROM permission_profiles
             WHERE id = $1 AND workspace_id = $2`,
            [body.profileId, targetWorkspaceId],
          );
          const prof = profRes.rows[0];
          if (!prof) return { error: 'PROFILE_NOT_FOUND' as const };
          finalProfileId = prof.id;
          finalPreset = prof.base_preset;
          finalScopes = Array.isArray(prof.allowed_scopes) ? prof.allowed_scopes : finalScopes;
          finalMemoryRouting = prof.memory_routing ?? null;
          finalAllowAccessRequests = prof.allow_access_requests ?? true;
        }

        const baseName = cimdDoc.client_name.slice(0, 68);
        let agentName = baseName;
        const nameExists = await client.query<{ id: string }>(
          'SELECT id FROM agents WHERE workspace_id = $1 AND name = $2 LIMIT 1',
          [targetWorkspaceId, agentName],
        );
        if (nameExists.rows[0]) {
          agentName = `${baseName} (${crypto.randomBytes(3).toString('hex')})`;
        }

        const agentRes = await client.query<{ id: string }>(
          `INSERT INTO agents (
             workspace_id, name, client_type, attribution_confidence, preset, status,
             allowed_scopes, profile_id, memory_routing, allow_access_requests, expires_at
           ) VALUES ($1,$2,$3,'high',$4,'active',$5::jsonb,$6,$7::jsonb,$8, now() + interval '90 days')
           RETURNING id`,
          [
            targetWorkspaceId,
            agentName,
            cimdClientType,
            finalPreset,
            JSON.stringify(finalScopes),
            finalProfileId,
            finalMemoryRouting ? JSON.stringify(finalMemoryRouting) : null,
            finalAllowAccessRequests,
          ],
        );
        const agentId = agentRes.rows[0]!.id;

        await client.query(
          `INSERT INTO oauth_auth_codes (
             code_hash, workspace_id, agent_id, user_id, client_id, redirect_uri,
             code_challenge, scopes, resource, expires_at
           ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8::jsonb,$9,$10)`,
          [
            codeHash,
            targetWorkspaceId,
            agentId,
            human.userId,
            cimdDoc.client_id,
            body.redirect_uri,
            body.code_challenge,
            JSON.stringify(finalScopes),
            body.resource ?? null,
            expiresAt,
          ],
        );
        return { ok: true as const };
      }, { role: 'glassgate_app' });

      if ('error' in cimdTxResult) {
        return reply.code(404).send({ code: 'PROFILE_NOT_FOUND', message: 'Selected security profile not found', requestId: req.id });
      }

      redirect.searchParams.set('code', code);
      if (body.state) redirect.searchParams.set('state', body.state);
      redirect.searchParams.set('iss', responseIssuer);
      telemetry.capture('oauth_consent_decided', {
        decision: 'allow',
        client_type: cimdClientType,
        routing_mode: 'cimd',
      });
      return { redirectTo: redirect.toString() };
    }

    if (oc.revoked_at || !matchesRegisteredRedirectUri(oc.redirect_uris, body.redirect_uri) || (!oc.is_member && !isUnclaimedPending)) {
      return reply.code(400).send({ code: 'INVALID_CLIENT', message: 'Invalid client_id or redirect_uri', requestId: req.id });
    }

    let targetWorkspaceId = oc.workspace_id;
    if (body.workspaceId) {
      const parsedWs = UuidSchema.parse(body.workspaceId);
      const memberCheck = await pool.query(
        'SELECT 1 FROM workspace_members WHERE workspace_id = $1 AND user_id = $2',
        [parsedWs, human.userId],
      );
      if ((memberCheck.rowCount ?? 0) === 0) {
        return reply.code(403).send({ code: 'FORBIDDEN', message: 'Workspace access denied', requestId: req.id });
      }
      if (parsedWs !== oc.workspace_id) {
        if (oc.agent_status !== 'pending_consent' || oc.has_sessions) {
          return reply.code(400).send({ code: 'INVALID_CLIENT', message: 'Client already bound to a workspace', requestId: req.id });
        }
        targetWorkspaceId = parsedWs;
      }
    } else if (!oc.is_member) {
      const firstWs = await pool.query<{ workspace_id: string }>(
        'SELECT workspace_id FROM workspace_members WHERE user_id = $1 ORDER BY created_at ASC LIMIT 1',
        [human.userId],
      );
      if (!firstWs.rows[0]) {
        return reply.code(403).send({ code: 'FORBIDDEN', message: 'No workspace available', requestId: req.id });
      }
      targetWorkspaceId = firstWs.rows[0].workspace_id;
    }

    const redirect = new URL(body.redirect_uri);
    if (body.decision === 'deny') {
      telemetry.capture('oauth_consent_decided', {
        decision: 'deny',
        client_type: oc.client_type,
      });
      redirect.searchParams.set('error', 'access_denied');
      if (body.state) redirect.searchParams.set('state', body.state);
      redirect.searchParams.set('iss', responseIssuer);
      return { redirectTo: redirect.toString() };
    }

    const ownerCheck = await pool.query(
      "SELECT 1 FROM workspace_members WHERE workspace_id = $1 AND user_id = $2 AND role = 'owner'",
      [targetWorkspaceId, human.userId],
    );
    if ((ownerCheck.rowCount ?? 0) === 0) {
      return reply.code(403).send({ code: 'FORBIDDEN', message: 'Owner role required to connect agents', requestId: req.id });
    }

    const requestedScopes = body.scope ? body.scope.split(/\s+/).filter(Boolean) : oc.allowed_scopes;
    const grantedScopes = requestedScopes.filter((s) => oc.allowed_scopes.includes(s));
    const hasExplicitScopes = Array.isArray(body.grantedScopes);
    let finalScopes = hasExplicitScopes
      ? body.grantedScopes!.filter((s): s is string => typeof s === 'string' && s.length > 0)
      : grantedScopes.length
      ? grantedScopes
      : oc.allowed_scopes;
    let finalPreset = body.preset !== undefined ? PolicyPresetSchema.parse(body.preset) : null;
    const parsedMemoryRouting =
      body.memoryRouting === undefined
        ? undefined
        : body.memoryRouting === null
          ? null
          : MemoryRoutingRuleSchema.parse(body.memoryRouting);
    let finalProfileId: string | null = null;
    const updateProfileId =
      body.profileId !== undefined ||
      body.preset !== undefined ||
      hasExplicitScopes ||
      parsedMemoryRouting !== undefined ||
      typeof body.allowAccessRequests === 'boolean';

    const code = generateOpaqueToken('gg_code', 24);
    const codeHash = hashToken(code);
    const expiresAt = new Date(Date.now() + 120_000).toISOString();

    // If the pending_consent client came from the unauthenticated dropbox, move it into the user's chosen Space under RLS
    if (targetWorkspaceId !== oc.workspace_id) {
      const moveClient = await pool.connect();
      try {
        await moveClient.query('BEGIN');
        await moveClient.query('SET LOCAL ROLE glassgate_app');
        await moveClient.query("SELECT set_config('app.workspace_id', $1, true)", [oc.workspace_id]);
        await moveClient.query('DELETE FROM oauth_clients WHERE client_id = $1 AND workspace_id = $2', [
          body.client_id,
          oc.workspace_id,
        ]);
        await moveClient.query('DELETE FROM agents WHERE id = $1 AND workspace_id = $2', [
          oc.agent_id,
          oc.workspace_id,
        ]);
        await moveClient.query("SELECT set_config('app.workspace_id', $1, true)", [targetWorkspaceId]);
        await moveClient.query(
          `INSERT INTO agents (id, workspace_id, name, client_type, attribution_confidence, preset, status, allowed_scopes)
           VALUES ($1, $2, $3, $4, 'high', 'balanced', 'pending_consent', $5::jsonb)`,
          [oc.agent_id, targetWorkspaceId, oc.agent_name, oc.client_type, JSON.stringify(oc.allowed_scopes)],
        );
        await moveClient.query(
          `INSERT INTO oauth_clients (workspace_id, agent_id, client_id, client_secret_hash, redirect_uris, allowed_scopes, allow_client_credentials)
           VALUES ($1, $2, $3, $4, $5::jsonb, $6::jsonb, false)`,
          [
            targetWorkspaceId,
            oc.agent_id,
            body.client_id,
            oc.client_secret_hash,
            JSON.stringify(oc.redirect_uris),
            JSON.stringify(oc.allowed_scopes),
          ],
        );
        await moveClient.query('COMMIT');
      } catch (err) {
        await moveClient.query('ROLLBACK').catch(() => {});
        throw err;
      } finally {
        moveClient.release();
      }
    }

    const txResult = await withWorkspaceTransaction(pool, targetWorkspaceId, async (client) => {
      const isNoAccessGrant = !body.profileId && hasExplicitScopes && finalScopes.length === 0;
      let finalMemoryRouting: MemoryRoutingRule | null =
        parsedMemoryRouting !== undefined
          ? parsedMemoryRouting
          : isNoAccessGrant
            ? { mode: 'none', vaults: [], defaultWriteVaultId: null }
            : null;
      let finalAllowAccessRequests =
        typeof body.allowAccessRequests === 'boolean'
          ? body.allowAccessRequests
          : isNoAccessGrant
            ? false
            : true;
      if (body.profileId) {
        const profRes = await client.query<PermissionProfileRow>(
          `SELECT id, base_preset, allowed_scopes, memory_routing, allow_access_requests
           FROM permission_profiles
           WHERE id = $1 AND workspace_id = $2`,
          [body.profileId, targetWorkspaceId],
        );
        const prof = profRes.rows[0];
        if (!prof) return { error: 'PROFILE_NOT_FOUND' as const };
        finalProfileId = prof.id;
        finalPreset = prof.base_preset;
        finalScopes = Array.isArray(prof.allowed_scopes) ? prof.allowed_scopes : finalScopes;
        finalMemoryRouting = prof.memory_routing ?? null;
        finalAllowAccessRequests = prof.allow_access_requests ?? true;
      }

      await client.query(
        `UPDATE agents
         SET status = 'active',
             preset = COALESCE($3, preset),
             allowed_scopes = $4::jsonb,
             profile_id = CASE WHEN $5::boolean THEN $6::uuid ELSE profile_id END,
             memory_routing = CASE WHEN $5::boolean THEN $7::jsonb ELSE memory_routing END,
             allow_access_requests = CASE WHEN $5::boolean THEN $8::boolean ELSE allow_access_requests END,
             expires_at = CASE WHEN expiry_disabled THEN expires_at ELSE now() + interval '90 days' END
         WHERE id = $1 AND workspace_id = $2 AND revoked_at IS NULL`,
        [
          oc.agent_id,
          targetWorkspaceId,
          finalPreset,
          JSON.stringify(finalScopes),
          updateProfileId,
          finalProfileId,
          finalMemoryRouting ? JSON.stringify(finalMemoryRouting) : null,
          finalAllowAccessRequests,
        ],
      );
      await client.query(
        'UPDATE oauth_clients SET allowed_scopes = $3::jsonb WHERE agent_id = $1 AND workspace_id = $2',
        [oc.agent_id, targetWorkspaceId, JSON.stringify(finalScopes)],
      );
      await client.query(
        'UPDATE agent_sessions SET scopes = $3::jsonb WHERE agent_id = $1 AND workspace_id = $2 AND revoked_at IS NULL',
        [oc.agent_id, targetWorkspaceId, JSON.stringify(finalScopes)],
      );
      await client.query(
        `INSERT INTO oauth_auth_codes (
           code_hash, workspace_id, agent_id, user_id, client_id, redirect_uri,
           code_challenge, scopes, resource, expires_at
         ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8::jsonb,$9,$10)`,
        [
          codeHash,
          targetWorkspaceId,
          oc.agent_id,
          human.userId,
          body.client_id,
          body.redirect_uri,
          body.code_challenge,
          JSON.stringify(finalScopes),
          body.resource ?? null,
          expiresAt,
        ],
      );
      return { ok: true as const };
    }, { role: 'glassgate_app' });

    if ('error' in txResult) {
      return reply.code(404).send({ code: 'PROFILE_NOT_FOUND', message: 'Selected security profile not found', requestId: req.id });
    }

    redirect.searchParams.set('code', code);
    if (body.state) redirect.searchParams.set('state', body.state);
    redirect.searchParams.set('iss', responseIssuer);
    telemetry.capture('oauth_consent_decided', {
      decision: 'allow',
      client_type: oc.client_type,
      routing_mode: 'hard_pinned',
    });
    return { redirectTo: redirect.toString() };
  });

  async function handleOAuthToken(
    req: FastifyRequest,
    reply: import('fastify').FastifyReply,
    paramWorkspaceId?: string,
  ) {
    const body = (req.body ?? {}) as Record<string, string>;
    const grantType = body.grant_type;
    const parsedParamWs = paramWorkspaceId ? UuidSchema.parse(paramWorkspaceId) : undefined;

    if (body.resource && !isAllowedMcpResource(body.resource, parsedParamWs)) {
      return reply.code(400).send({
        error: 'invalid_target',
        error_description: 'Requested OAuth resource does not match this Glassgate server',
      });
    }

    // Support HTTP Basic client_secret_basic (RFC 6749 §2.3.1) alongside form/JSON body params
    let basicClientId: string | undefined;
    let basicClientSecret: string | undefined;
    const authHeader = req.headers.authorization;
    if (authHeader && authHeader.startsWith('Basic ')) {
      try {
        const decoded = Buffer.from(authHeader.slice(6).trim(), 'base64').toString('utf8');
        const idx = decoded.indexOf(':');
        if (idx > 0) {
          basicClientId = decodeURIComponent(decoded.slice(0, idx));
          basicClientSecret = decodeURIComponent(decoded.slice(idx + 1));
        }
      } catch {
        // ignore malformed Basic header
      }
    }
    const reqClientId = body.client_id ?? basicClientId ?? '';
    const reqClientSecret = body.client_secret ?? basicClientSecret ?? '';

    const secRes = await pool.query<{ security_epoch: string; locked_down: boolean }>(
      'SELECT security_epoch, locked_down FROM security_state WHERE id = 1',
    );
    const sec = secRes.rows[0] ?? { security_epoch: '1', locked_down: false };
    if (sec.locked_down) {
      return reply.code(403).send({ error: 'access_denied', error_description: 'Lockdown active' });
    }
    const epoch = Number(sec.security_epoch);

    if (grantType === 'authorization_code') {
      const code = body.code ?? '';
      if (!code) return reply.code(400).send({ error: 'invalid_grant' });
      const codeHash = hashToken(code);

      // 1. Account-level Harness authorization code
      const hCodeRes = await pool.query<{
        harness_id: string;
        client_id: string;
        redirect_uri: string;
        code_challenge: string;
        scopes: string[];
        resource: string | null;
        expires_at: Date;
      }>(
        `UPDATE harness_auth_codes
         SET consumed_at = now()
         WHERE code_hash = $1 AND consumed_at IS NULL
         RETURNING harness_id, client_id, redirect_uri, code_challenge, scopes, resource, expires_at`,
        [codeHash],
      );
      const hEntry = hCodeRes.rows[0];
      if (hEntry) {
        if (hEntry.resource && body.resource && hEntry.resource !== body.resource) {
          return reply.code(400).send({ error: 'invalid_target' });
        }
        const clientRes = await pool.query<{ client_secret_hash: string | null; revoked_at: Date | null }>(
          'SELECT client_secret_hash, revoked_at FROM harness_oauth_clients WHERE client_id = $1',
          [hEntry.client_id],
        );
        const hClient = clientRes.rows[0];
        if (
          !hClient ||
          hClient.revoked_at ||
          hEntry.expires_at.getTime() < Date.now() ||
          hEntry.client_id !== reqClientId ||
          hEntry.redirect_uri !== body.redirect_uri
        ) {
          return reply.code(400).send({ error: 'invalid_grant' });
        }
        if (
          hClient.client_secret_hash &&
          (!reqClientSecret || !timingSafeEqualHex(hashToken(reqClientSecret), hClient.client_secret_hash))
        ) {
          return reply.code(401).send({ error: 'invalid_client' });
        }
        if (!verifyPkceS256(body.code_verifier ?? '', hEntry.code_challenge)) {
          return reply.code(400).send({ error: 'invalid_grant', error_description: 'PKCE verification failed' });
        }
        const accessToken = generateOpaqueToken('gg_ag', 32);
        const refreshToken = generateOpaqueToken('gg_ar', 32);
        const expiresIn = 900;
        const refreshExpiresAt = new Date(Date.now() + REFRESH_TOKEN_TTL_MS).toISOString();
        await pool.query(
          `INSERT INTO harness_sessions (harness_id, client_id, access_token_hash, refresh_token_hash, security_epoch, expires_at, refresh_expires_at)
           VALUES ($1,$2,$3,$4,$5,$6,$7)`,
          [
            hEntry.harness_id,
            hEntry.client_id,
            hashToken(accessToken),
            hashToken(refreshToken),
            epoch,
            new Date(Date.now() + expiresIn * 1000).toISOString(),
            refreshExpiresAt,
          ],
        );
        telemetry.capture('oauth_token_issued', { grant_type: 'authorization_code' });
        const scopeStr = hEntry.scopes.join(' ').trim();
        return {
          access_token: accessToken,
          refresh_token: refreshToken,
          token_type: 'Bearer',
          expires_in: expiresIn,
          ...(scopeStr ? { scope: scopeStr } : {}),
        };
      }

      // 2. Legacy workspace-scoped authorization code
      const codeRes = await pool.query<{
        workspace_id: string;
        agent_id: string;
        client_id: string;
        redirect_uri: string;
        code_challenge: string;
        scopes: string[];
        resource: string | null;
        expires_at: Date;
        consumed_at: Date | null;
      }>(
        `UPDATE oauth_auth_codes
         SET consumed_at = now()
         WHERE code_hash = $1 AND consumed_at IS NULL
         RETURNING workspace_id, agent_id, client_id, redirect_uri, code_challenge, scopes, resource, expires_at, consumed_at`,
        [codeHash],
      );
      const entry = codeRes.rows[0];
      if (
        !entry ||
        entry.expires_at.getTime() < Date.now() ||
        entry.client_id !== reqClientId ||
        entry.redirect_uri !== body.redirect_uri ||
        (parsedParamWs && entry.workspace_id !== parsedParamWs)
      ) {
        return reply.code(400).send({ error: 'invalid_grant' });
      }
      if (entry.resource && body.resource && entry.resource !== body.resource) {
        return reply.code(400).send({ error: 'invalid_target' });
      }
      const ocClientRes = await pool.query<{ client_secret_hash: string | null; revoked_at: Date | null }>(
        'SELECT client_secret_hash, revoked_at FROM oauth_clients WHERE client_id = $1',
        [entry.client_id],
      );
      const ocClient = ocClientRes.rows[0];
      if (ocClient) {
        if (ocClient.revoked_at) {
          return reply.code(400).send({ error: 'invalid_grant' });
        }
        if (
          ocClient.client_secret_hash &&
          (!reqClientSecret || !timingSafeEqualHex(hashToken(reqClientSecret), ocClient.client_secret_hash))
        ) {
          return reply.code(401).send({ error: 'invalid_client' });
        }
      } else if (isValidCimdClientIdUrl(entry.client_id, config.allowLocalMcp)) {
        const cimdAgent = await withWorkspaceTransaction(
          pool,
          entry.workspace_id,
          async (client) => {
            const res = await client.query<{ status: string; revoked_at: Date | null }>(
              'SELECT status, revoked_at FROM agents WHERE id = $1 AND workspace_id = $2',
              [entry.agent_id, entry.workspace_id],
            );
            return res.rows[0];
          },
          { role: 'glassgate_app' },
        );
        if (!cimdAgent || cimdAgent.revoked_at || cimdAgent.status !== 'active') {
          return reply.code(400).send({ error: 'invalid_grant' });
        }
      } else {
        return reply.code(400).send({ error: 'invalid_grant' });
      }
      if (!verifyPkceS256(body.code_verifier ?? '', entry.code_challenge)) {
        return reply.code(400).send({ error: 'invalid_grant', error_description: 'PKCE verification failed' });
      }
      const accessToken = generateOpaqueToken('gg_ag', 32);
      const refreshToken = generateOpaqueToken('gg_ar', 32);
      const expiresIn = 900; // 15 min short-lived access token
      const refreshExpiresAt = new Date(Date.now() + REFRESH_TOKEN_TTL_MS).toISOString();
      await withWorkspaceTransaction(
        pool,
        entry.workspace_id,
        async (client) => {
          await client.query(
            `INSERT INTO agent_sessions (workspace_id, agent_id, client_id, access_token_hash, refresh_token_hash, scopes, security_epoch, expires_at, refresh_expires_at)
             VALUES ($1,$2,$3,$4,$5,$6::jsonb,$7,$8,$9)`,
            [
              entry.workspace_id,
              entry.agent_id,
              entry.client_id,
              hashToken(accessToken),
              hashToken(refreshToken),
              JSON.stringify(entry.scopes),
              epoch,
              new Date(Date.now() + expiresIn * 1000).toISOString(),
              refreshExpiresAt,
            ],
          );
        },
        { role: 'glassgate_app' },
      );
      telemetry.capture('oauth_token_issued', { grant_type: 'authorization_code' });
      const scopeStr = entry.scopes.join(' ').trim();
      return {
        access_token: accessToken,
        refresh_token: refreshToken,
        token_type: 'Bearer',
        expires_in: expiresIn,
        ...(scopeStr ? { scope: scopeStr } : {}),
      };
    }

    if (grantType === 'refresh_token') {
      const oldRefresh = body.refresh_token ?? '';
      if (!oldRefresh) return reply.code(400).send({ error: 'invalid_request' });
      const oldHash = hashToken(oldRefresh);

      // 1. Atomic single-use harness refresh token consumption + reuse detection
      const hConsumedRes = await pool.query<{
        id: string;
        harness_id: string;
        client_id: string | null;
        security_epoch: string;
        refresh_expires_at: Date | null;
      }>(
        `UPDATE harness_sessions
         SET revoked_at = now()
         WHERE refresh_token_hash = $1 AND revoked_at IS NULL
         RETURNING id, harness_id, client_id, security_epoch, refresh_expires_at`,
        [oldHash],
      );
      const hConsumed = hConsumedRes.rows[0];
      if (hConsumed) {
        const hMetaRes = await pool.query<{
          harness_status: string;
          harness_revoked: Date | null;
          expiry_disabled: boolean;
          harness_expires_at: Date | null;
          client_secret_hash: string | null;
          client_revoked_at: Date | null;
        }>(
          `SELECT h.status AS harness_status, h.revoked_at AS harness_revoked,
                  h.expiry_disabled, h.expires_at AS harness_expires_at,
                  hoc.client_secret_hash, hoc.revoked_at AS client_revoked_at
           FROM harnesses h
           LEFT JOIN harness_oauth_clients hoc ON hoc.harness_id = h.id AND ($2::text IS NULL OR hoc.client_id = $2)
           WHERE h.id = $1
           LIMIT 1`,
          [hConsumed.harness_id, hConsumed.client_id],
        );
        const hMeta = hMetaRes.rows[0];
        const harnessExpired =
          !hMeta ||
          (!hMeta.expiry_disabled && (!hMeta.harness_expires_at || hMeta.harness_expires_at.getTime() <= Date.now()));
        const refreshExpired =
          Boolean(hConsumed.refresh_expires_at && hConsumed.refresh_expires_at.getTime() <= Date.now());
        if (
          !hMeta ||
          hMeta.harness_revoked ||
          hMeta.harness_status !== 'active' ||
          hMeta.client_revoked_at ||
          harnessExpired ||
          refreshExpired ||
          Number(hConsumed.security_epoch) !== epoch
        ) {
          return reply.code(400).send({ error: 'invalid_grant' });
        }
        if (hMeta.client_secret_hash) {
          if (
            (hConsumed.client_id && reqClientId !== hConsumed.client_id) ||
            !reqClientSecret ||
            !timingSafeEqualHex(hashToken(reqClientSecret), hMeta.client_secret_hash)
          ) {
            return reply.code(401).send({ error: 'invalid_client' });
          }
        } else if (hConsumed.client_id && reqClientId && reqClientId !== hConsumed.client_id) {
          return reply.code(400).send({ error: 'invalid_grant' });
        }
        const newAccess = generateOpaqueToken('gg_ag', 32);
        const newRefresh = generateOpaqueToken('gg_ar', 32);
        const expiresIn = 900;
        const nextRefreshExpiresAt = new Date(Date.now() + REFRESH_TOKEN_TTL_MS).toISOString();
        await pool.query(
          `INSERT INTO harness_sessions (harness_id, client_id, access_token_hash, refresh_token_hash, security_epoch, expires_at, refresh_expires_at)
           VALUES ($1,$2,$3,$4,$5,$6,$7)`,
          [
            hConsumed.harness_id,
            hConsumed.client_id,
            hashToken(newAccess),
            hashToken(newRefresh),
            epoch,
            new Date(Date.now() + expiresIn * 1000).toISOString(),
            nextRefreshExpiresAt,
          ],
        );
        telemetry.capture('oauth_token_issued', { grant_type: 'refresh_token' });
        return {
          access_token: newAccess,
          refresh_token: newRefresh,
          token_type: 'Bearer',
          expires_in: expiresIn,
          scope: 'mcp:tools memory:read memory:propose skills:read',
        };
      }

      // Reuse detection for already-revoked harness refresh token: revoke entire session family
      const hReplayedRes = await pool.query<{ harness_id: string }>(
        'SELECT harness_id FROM harness_sessions WHERE refresh_token_hash = $1 AND revoked_at IS NOT NULL LIMIT 1',
        [oldHash],
      );
      if (hReplayedRes.rows[0]) {
        await pool.query('UPDATE harness_sessions SET revoked_at = now() WHERE harness_id = $1 AND revoked_at IS NULL', [
          hReplayedRes.rows[0].harness_id,
        ]);
        return reply.code(400).send({ error: 'invalid_grant' });
      }

      // 2. Atomic single-use legacy agent refresh token consumption + reuse detection
      const sessConsumedRes = await pool.query<{
        id: string;
        workspace_id: string;
        agent_id: string;
        client_id: string | null;
        scopes: string[];
        security_epoch: string;
        refresh_expires_at: Date | null;
      }>(
        `UPDATE agent_sessions
         SET revoked_at = now()
         WHERE refresh_token_hash = $1 AND revoked_at IS NULL
         RETURNING id, workspace_id, agent_id, client_id, scopes, security_epoch, refresh_expires_at`,
        [oldHash],
      );
      const sess = sessConsumedRes.rows[0];
      if (!sess) {
        const replayedRes = await pool.query<{ workspace_id: string; agent_id: string }>(
          'SELECT workspace_id, agent_id FROM agent_sessions WHERE refresh_token_hash = $1 AND revoked_at IS NOT NULL LIMIT 1',
          [oldHash],
        );
        if (replayedRes.rows[0]) {
          await withWorkspaceTransaction(
            pool,
            replayedRes.rows[0].workspace_id,
            async (client) => {
              await client.query(
                'UPDATE agent_sessions SET revoked_at = now() WHERE agent_id = $1 AND workspace_id = $2 AND revoked_at IS NULL',
                [replayedRes.rows[0]!.agent_id, replayedRes.rows[0]!.workspace_id],
              );
            },
            { role: 'glassgate_app' },
          );
        }
        return reply.code(400).send({ error: 'invalid_grant' });
      }
      if (parsedParamWs && sess.workspace_id !== parsedParamWs) {
        return reply.code(400).send({ error: 'invalid_grant' });
      }
      const agMeta = await withWorkspaceTransaction(
        pool,
        sess.workspace_id,
        async (client) => {
          const r = await client.query<{
            agent_status: string;
            agent_revoked: Date | null;
            expiry_disabled: boolean;
            agent_expires_at: Date | null;
            client_secret_hash: string | null;
            client_revoked_at: Date | null;
          }>(
            `SELECT a.status AS agent_status, a.revoked_at AS agent_revoked,
                    a.expiry_disabled, a.expires_at AS agent_expires_at,
                    oc.client_secret_hash, oc.revoked_at AS client_revoked_at
             FROM agents a
             LEFT JOIN oauth_clients oc ON oc.agent_id = a.id AND oc.workspace_id = a.workspace_id
               AND ($3::text IS NULL OR oc.client_id = $3)
             WHERE a.id = $1 AND a.workspace_id = $2
             LIMIT 1`,
            [sess.agent_id, sess.workspace_id, sess.client_id],
          );
          return r.rows[0];
        },
        { role: 'glassgate_app' },
      );
      const agentExpired =
        !agMeta ||
        (!agMeta.expiry_disabled && (!agMeta.agent_expires_at || agMeta.agent_expires_at.getTime() <= Date.now()));
      const refreshExpired = Boolean(sess.refresh_expires_at && sess.refresh_expires_at.getTime() <= Date.now());
      if (
        !agMeta ||
        agMeta.agent_revoked ||
        agMeta.agent_status !== 'active' ||
        agMeta.client_revoked_at ||
        agentExpired ||
        refreshExpired ||
        Number(sess.security_epoch) !== epoch
      ) {
        return reply.code(400).send({ error: 'invalid_grant' });
      }
      if (agMeta.client_secret_hash) {
        if (
          (sess.client_id && reqClientId !== sess.client_id) ||
          !reqClientSecret ||
          !timingSafeEqualHex(hashToken(reqClientSecret), agMeta.client_secret_hash)
        ) {
          return reply.code(401).send({ error: 'invalid_client' });
        }
      } else if (sess.client_id && reqClientId && reqClientId !== sess.client_id) {
        return reply.code(400).send({ error: 'invalid_grant' });
      }
      const newAccess = generateOpaqueToken('gg_ag', 32);
      const newRefresh = generateOpaqueToken('gg_ar', 32);
      const expiresIn = 900;
      const nextRefreshExpiresAt = new Date(Date.now() + REFRESH_TOKEN_TTL_MS).toISOString();
      await withWorkspaceTransaction(
        pool,
        sess.workspace_id,
        async (client) => {
          await client.query(
            `INSERT INTO agent_sessions (workspace_id, agent_id, client_id, access_token_hash, refresh_token_hash, scopes, security_epoch, expires_at, refresh_expires_at)
             VALUES ($1,$2,$3,$4,$5,$6::jsonb,$7,$8,$9)`,
            [
              sess.workspace_id,
              sess.agent_id,
              sess.client_id,
              hashToken(newAccess),
              hashToken(newRefresh),
              JSON.stringify(sess.scopes),
              epoch,
              new Date(Date.now() + expiresIn * 1000).toISOString(),
              nextRefreshExpiresAt,
            ],
          );
        },
        { role: 'glassgate_app' },
      );
      return {
        access_token: newAccess,
        refresh_token: newRefresh,
        token_type: 'Bearer',
        expires_in: expiresIn,
        scope: sess.scopes.join(' '),
      };
    }

    if (grantType === 'client_credentials') {
      const hocRes = await pool.query<{
        harness_id: string;
        client_secret_hash: string | null;
        allow_client_credentials: boolean;
        revoked_at: Date | null;
        harness_status: string;
        harness_revoked: Date | null;
        expiry_disabled: boolean;
        harness_expires_at: Date | null;
      }>(
        `SELECT hoc.harness_id, hoc.client_secret_hash, hoc.allow_client_credentials, hoc.revoked_at,
                h.status AS harness_status, h.revoked_at AS harness_revoked,
                h.expiry_disabled, h.expires_at AS harness_expires_at
         FROM harness_oauth_clients hoc
         JOIN harnesses h ON h.id = hoc.harness_id
         WHERE hoc.client_id = $1`,
        [reqClientId],
      );
      const hoc = hocRes.rows[0];
      if (hoc) {
        const harnessExpired =
          !hoc.expiry_disabled && (!hoc.harness_expires_at || hoc.harness_expires_at.getTime() <= Date.now());
        if (
          !hoc.allow_client_credentials ||
          hoc.revoked_at ||
          hoc.harness_revoked ||
          hoc.harness_status !== 'active' ||
          harnessExpired ||
          !hoc.client_secret_hash ||
          !reqClientSecret ||
          !timingSafeEqualHex(hashToken(reqClientSecret), hoc.client_secret_hash)
        ) {
          return reply.code(401).send({ error: 'invalid_client' });
        }
        const accessToken = generateOpaqueToken('gg_ag', 32);
        await pool.query(
          `INSERT INTO harness_sessions (harness_id, client_id, access_token_hash, security_epoch, expires_at)
           VALUES ($1,$2,$3,$4,$5)`,
          [hoc.harness_id, reqClientId, hashToken(accessToken), epoch, new Date(Date.now() + 3600_000).toISOString()],
        );
        telemetry.capture('oauth_token_issued', { grant_type: 'client_credentials' });
        return {
          access_token: accessToken,
          token_type: 'Bearer',
          expires_in: 3600,
          scope: 'mcp:tools memory:read memory:propose skills:read',
        };
      }

      const ocRes = await pool.query<{
        workspace_id: string;
        agent_id: string;
        client_secret_hash: string | null;
        allow_client_credentials: boolean;
        allowed_scopes: string[];
        revoked_at: Date | null;
        agent_status: string;
        agent_revoked: Date | null;
        expiry_disabled: boolean;
        agent_expires_at: Date | null;
      }>(
        `SELECT oc.workspace_id, oc.agent_id, oc.client_secret_hash, oc.allow_client_credentials, oc.allowed_scopes, oc.revoked_at,
                a.status AS agent_status, a.revoked_at AS agent_revoked,
                a.expiry_disabled, a.expires_at AS agent_expires_at
         FROM oauth_clients oc
         JOIN agents a ON a.id = oc.agent_id AND a.workspace_id = oc.workspace_id
         WHERE oc.client_id = $1`,
        [reqClientId],
      );
      const oc = ocRes.rows[0];
      const agentExpired =
        oc && !oc.expiry_disabled && (!oc.agent_expires_at || oc.agent_expires_at.getTime() <= Date.now());
      if (
        !oc ||
        !oc.allow_client_credentials ||
        oc.revoked_at ||
        oc.agent_revoked ||
        oc.agent_status !== 'active' ||
        agentExpired ||
        (parsedParamWs && oc.workspace_id !== parsedParamWs) ||
        !oc.client_secret_hash ||
        !reqClientSecret ||
        !timingSafeEqualHex(hashToken(reqClientSecret), oc.client_secret_hash)
      ) {
        return reply.code(401).send({ error: 'invalid_client' });
      }
      const accessToken = generateOpaqueToken('gg_ag', 32);
      await withWorkspaceTransaction(
        pool,
        oc.workspace_id,
        async (client) => {
          await client.query(
            `INSERT INTO agent_sessions (workspace_id, agent_id, client_id, access_token_hash, scopes, security_epoch, expires_at)
             VALUES ($1,$2,$3,$4,$5::jsonb,$6,$7)`,
            [
              oc.workspace_id,
              oc.agent_id,
              reqClientId,
              hashToken(accessToken),
              JSON.stringify(oc.allowed_scopes),
              epoch,
              new Date(Date.now() + 3600_000).toISOString(),
            ],
          );
        },
        { role: 'glassgate_app' },
      );
      return {
        access_token: accessToken,
        token_type: 'Bearer',
        expires_in: 3600,
        scope: oc.allowed_scopes.join(' '),
      };
    }

    return reply.code(400).send({ error: 'unsupported_grant_type' });
  }

  const tokenRateLimit = { config: { rateLimit: { max: config.allowDevAuth ? 300 : 60, timeWindow: '1 minute' } } };
  app.post('/oauth/token', tokenRateLimit, async (req, reply) => handleOAuthToken(req, reply));
  app.post('/w/:workspaceId/oauth/token', tokenRateLimit, async (req, reply) => {
    const { workspaceId } = req.params as { workspaceId: string };
    return handleOAuthToken(req, reply, workspaceId);
  });

  const passkeyRateLimit = { config: { rateLimit: { max: config.allowDevAuth ? 200 : 20, timeWindow: '1 minute' } } };
  const recoveryRateLimit = { config: { rateLimit: { max: config.allowDevAuth ? 60 : 5, timeWindow: '5 minutes' } } };
  const inviteRateLimit = { config: { rateLimit: { max: config.allowDevAuth ? 60 : 10, timeWindow: '5 minutes' } } };

  // Human Auth: Dev session (explicit opt-in GLASSGATE_DEV_AUTH=true on loopback only)
  app.post('/v1/auth/dev-session', passkeyRateLimit, async (req, reply) => {
    if (!config.allowDevAuth) {
      return reply.code(404).send({ code: 'NOT_FOUND', message: 'Not available', requestId: req.id });
    }
    const body = DevSessionRequestSchema.parse(req.body ?? {});
    const email = body.email ?? 'founder@glassgate.local';
    const uRes = await pool.query<{ id: string; email: string; display_name: string }>(
      'SELECT id, email, display_name FROM users WHERE lower(email) = lower($1)',
      [email],
    );
    const user = uRes.rows[0];
    if (!user) {
      return reply.code(404).send({ code: 'USER_NOT_FOUND', message: 'Seed user missing', requestId: req.id });
    }
    const token = await issueHumanSession(user.id, { stepUp: true, authMethod: 'dev' });
    setSessionCookie(reply, token);
    telemetry.capture('user_logged_in', { auth_method: 'dev' });
    return isWebClientRequest(req) ? { user } : { user, token };
  });

  const allowedWebOrigins = new Set<string>([config.webOrigin]);
  if (config.allowDevAuth) {
    allowedWebOrigins.add('http://localhost:3000');
    allowedWebOrigins.add('http://localhost:3100');
  }
  try {
    const parsedWeb = new URL(config.webOrigin);
    if (parsedWeb.hostname === '127.0.0.1' || parsedWeb.hostname === 'localhost') {
      allowedWebOrigins.add(
        `${parsedWeb.protocol}//localhost${parsedWeb.port ? `:${parsedWeb.port}` : ''}`,
      );
    }
  } catch {
    // ignore invalid webOrigin
  }

  function resolveWebAuthnContext(req: FastifyRequest): {
    rpID: string;
    rpName: string;
    origin: string;
    expectedOrigins: string[];
  } {
    const reqOrigin = typeof req.headers.origin === 'string' ? req.headers.origin : undefined;
    let chosenOrigin = config.webOrigin;
    if (reqOrigin) {
      try {
        const parsedReqOrigin = new URL(reqOrigin);
        if (
          allowedWebOrigins.has(reqOrigin) ||
          (config.allowDevAuth &&
            (parsedReqOrigin.protocol === 'http:' || parsedReqOrigin.protocol === 'https:') &&
            parsedReqOrigin.hostname === 'localhost')
        ) {
          chosenOrigin = reqOrigin;
        }
      } catch {
        // ignore malformed Origin header
      }
    }

    let rpID = normalizeRpId(config.rpId);
    try {
      const originHost = new URL(chosenOrigin).hostname.toLowerCase();
      if (originHost === 'localhost') {
        rpID = 'localhost';
      } else if (!isIpHostname(originHost)) {
        if (originHost === rpID || originHost.endsWith(`.${rpID}`)) {
          // keep configured rpID (supports parent-domain RP IDs)
        } else {
          rpID = originHost;
        }
      }
    } catch {
      // ignore
    }

    const expectedOrigins = Array.from(new Set([chosenOrigin, ...allowedWebOrigins]));
    return { rpID, rpName: config.rpName, origin: chosenOrigin, expectedOrigins };
  }

  function makeWorkspaceSlug(displayName: string, workspaceName?: string): string {
    const baseSource = (workspaceName && workspaceName.trim()) || `${displayName.split(/\s+/)[0] || 'personal'}-workspace`;
    const base = baseSource
      .toLowerCase()
      .replace(/[^a-z0-9]+/g, '-')
      .replace(/^-|-$/g, '')
      .slice(0, 40) || 'personal';
    const suffix = crypto.randomBytes(3).toString('hex');
    return `${base}-${suffix}`;
  }

  async function readInstanceSignupPolicy(querier: { query: Pool['query'] }) {
    const [settingsRes, countRes] = await Promise.all([
      querier
        .query<{ allow_public_signup: boolean; allowed_signup_emails: unknown }>(
          'SELECT allow_public_signup, allowed_signup_emails FROM instance_settings WHERE id = 1',
        )
        .catch(() => ({ rows: [] as Array<{ allow_public_signup: boolean; allowed_signup_emails: unknown }> })),
      querier.query<{ cnt: string }>('SELECT COUNT(*)::text AS cnt FROM users'),
    ]);
    const row = settingsRes.rows[0];
    const allowPublicSignup = row ? Boolean(row.allow_public_signup) : true;
    const dbEmails = Array.isArray(row?.allowed_signup_emails)
      ? row.allowed_signup_emails.map((e) => String(e).trim().toLowerCase()).filter(Boolean)
      : [];
    const totalUsers = Number(countRes.rows[0]?.cnt ?? 0);
    const envAdminEmails = config.adminEmails ?? [];
    const effectiveAllowlist = Array.from(new Set([...dbEmails, ...envAdminEmails]));

    let unregisteredAllowlistCount = 0;
    if (totalUsers > 0 && !allowPublicSignup && effectiveAllowlist.length > 0) {
      const existingAllowedRes = await querier
        .query<{ email: string }>(
          'SELECT lower(trim(email)) AS email FROM users WHERE lower(trim(email)) = ANY($1::text[])',
          [effectiveAllowlist],
        )
        .catch(() => ({ rows: [] as Array<{ email: string }> }));
      const registeredSet = new Set(existingAllowedRes.rows.map((r) => r.email));
      unregisteredAllowlistCount = effectiveAllowlist.filter((e) => !registeredSet.has(e)).length;
    }

    function isEmailAllowed(email: string): boolean {
      const clean = email.trim().toLowerCase();
      if (totalUsers === 0) {
        if (envAdminEmails.length > 0) return envAdminEmails.includes(clean);
        return true;
      }
      if (allowPublicSignup) return true;
      return effectiveAllowlist.includes(clean);
    }

    const requiresAllowlist = totalUsers > 0 && !allowPublicSignup && unregisteredAllowlistCount > 0;
    const signupOpen =
      totalUsers === 0 ? true : allowPublicSignup || unregisteredAllowlistCount > 0;

    return {
      allowPublicSignup,
      allowedSignupEmails: dbEmails,
      envAdminEmails,
      effectiveAllowlist,
      totalUsers,
      hasUsers: totalUsers > 0,
      requiresAllowlist,
      signupOpen,
      isEmailAllowed,
    };
  }

  const turnstileExpectedHostnames = (() => {
    const hosts = new Set<string>();
    try {
      const webHost = new URL(config.webOrigin).hostname.trim().replace(/^\[|\]$/g, '').toLowerCase();
      if (webHost) {
        hosts.add(webHost);
        if (webHost === 'localhost') hosts.add('127.0.0.1');
        else if (webHost === '127.0.0.1') hosts.add('localhost');
      }
    } catch {
      // ignore invalid webOrigin
    }
    return Array.from(hosts);
  })();

  async function enforceTurnstile(
    req: FastifyRequest,
    reply: FastifyReply,
    token: string | undefined,
    expectedAction: string,
  ): Promise<boolean> {
    if (!config.turnstileSecretKey) return true;
    const result = await verifyTurnstileToken({
      secretKey: config.turnstileSecretKey,
      token,
      remoteIp: resolveClientIp(req, config),
      expectedAction,
      expectedHostnames: turnstileExpectedHostnames,
      fetchImpl: config.turnstileFetchImpl,
    });
    if (!result.ok) {
      reply.code(result.code === 'TURNSTILE_REQUIRED' ? 400 : 403).send({
        code: result.code ?? 'TURNSTILE_FAILED',
        message: result.message ?? 'Security verification failed. Please try again.',
        requestId: req.id,
      });
      return false;
    }
    return true;
  }

  app.get('/v1/auth/public-config', async () => {
    const policy = await readInstanceSignupPolicy(pool);
    return {
      devAuthEnabled: config.allowDevAuth,
      googleAuthEnabled: Boolean(config.googleAuthClientId && config.googleAuthClientSecret),
      hasUsers: policy.hasUsers,
      allowPublicSignup: policy.allowPublicSignup,
      requiresAllowlist: policy.requiresAllowlist,
      signupOpen: policy.signupOpen,
      webOrigin: config.webOrigin,
      turnstileSiteKey:
        config.turnstileSecretKey && config.turnstileSiteKey ? config.turnstileSiteKey : null,
      features: {
        enableDiagnostics: config.diagnosticsEnabled,
      },
    };
  });

  async function initializePersonalWorkspaceDefaults(workspaceId: string, ownerUserId: string): Promise<void> {
    const { policyName, rules } = rulesForWorkspaceProfile('personal');
    await withWorkspaceTransaction(
      pool,
      workspaceId,
      async (wsClient) => {
        const pRes = await wsClient.query<{ id: string }>(
          `INSERT INTO policies (workspace_id, name, current_revision) VALUES ($1, $2, 1) RETURNING id`,
          [workspaceId, policyName],
        );
        const policyId = pRes.rows[0]!.id;
        await wsClient.query(
          `INSERT INTO policy_versions (workspace_id, policy_id, revision, rules, created_by)
           VALUES ($1, $2, 1, $3::jsonb, $4)`,
          [workspaceId, policyId, JSON.stringify(rules), ownerUserId],
        );
        await ensureStarterProfiles(wsClient, workspaceId);
        await ensureDefaultMemoryVaultInTx(wsClient, workspaceId);
      },
      { role: 'glassgate_app' },
    );
  }

  // Passkey signup, registration & authentication (WebAuthn)
  app.post('/v1/auth/passkey/signup/options', passkeyRateLimit, async (req, reply) => {
    const body = z
      .object({
        email: z.string().trim().toLowerCase().email('Please enter a valid email address'),
        displayName: z.string().trim().min(1, 'Please enter your name').max(100),
        workspaceName: z.string().trim().max(100).optional(),
        turnstileToken: z.string().max(2048).optional(),
      })
      .parse(req.body ?? {});

    if (!(await enforceTurnstile(req, reply, body.turnstileToken, 'signup'))) return;

    const signupPolicy = await readInstanceSignupPolicy(pool);
    if (!signupPolicy.isEmailAllowed(body.email)) {
      return reply.code(403).send({
        code: 'SIGNUP_DISABLED',
        message: 'New account signups are disabled on this Glassgate instance.',
        requestId: req.id,
      });
    }

    const existing = await pool.query<{ id: string }>(
      'SELECT id FROM users WHERE lower(email) = lower($1)',
      [body.email],
    );
    if ((existing.rowCount ?? 0) > 0) {
      return reply.code(409).send({
        code: 'ACCOUNT_EXISTS',
        message: 'An account with this email already exists. Please sign in instead.',
        requestId: req.id,
      });
    }

    const candidateUserId = crypto.randomUUID();
    const ctx = resolveWebAuthnContext(req);
    const options = await createPasskeyRegistrationOptions(
      { rpID: ctx.rpID, rpName: ctx.rpName, origin: ctx.origin },
      { id: candidateUserId, email: body.email, displayName: body.displayName },
      [],
    );
    const challengeKey = crypto.randomUUID();
    await storeWebAuthnChallenge(challengeKey, {
      intent: 'signup',
      challenge: options.challenge,
      userId: candidateUserId,
      email: body.email,
      displayName: body.displayName,
      workspaceName: body.workspaceName?.trim() || undefined,
      rpId: ctx.rpID,
      expectedOrigins: ctx.expectedOrigins,
      expiresAt: Date.now() + 180_000,
    });
    return { challengeKey, options };
  });

  app.post('/v1/auth/passkey/signup/verify', passkeyRateLimit, async (req, reply) => {
    const body = req.body as {
      challengeKey: string;
      response: Parameters<typeof finishPasskeyRegistration>[1];
      label?: string;
      workspaceName?: string;
    };
    const ch = await consumeWebAuthnChallenge(body.challengeKey);
    if (!ch || ch.intent !== 'signup' || !ch.userId || !ch.email || !ch.displayName || ch.expiresAt < Date.now()) {
      return reply.code(400).send({
        code: 'INVALID_CHALLENGE',
        message: 'Signup challenge invalid or expired. Please try again.',
        requestId: req.id,
      });
    }

    let verification: Awaited<ReturnType<typeof finishPasskeyRegistration>>;
    try {
      verification = await finishPasskeyRegistration(
        { rpID: ch.rpId, rpName: config.rpName, origin: ch.expectedOrigins },
        body.response,
        ch.challenge,
      );
    } catch (err) {
      return reply.code(400).send({
        code: 'WEBAUTHN_FAILED',
        message: err instanceof Error ? err.message : 'Passkey verification failed',
        requestId: req.id,
      });
    }

    if (!verification.verified || !verification.registrationInfo) {
      return reply.code(400).send({
        code: 'WEBAUTHN_FAILED',
        message: 'Passkey verification failed',
        requestId: req.id,
      });
    }

    const { credential } = verification.registrationInfo;
    const transports = Array.isArray(body.response?.response?.transports)
      ? body.response.response.transports
      : [];
    const chosenWsName =
      body.workspaceName?.trim() ||
      ch.workspaceName ||
      `${ch.displayName.split(/\s+/)[0] || 'Personal'}'s Workspace`;
    const wsName = chosenWsName.slice(0, 100);
    const wsSlug = makeWorkspaceSlug(ch.displayName, body.workspaceName ?? ch.workspaceName);

    const client = await pool.connect();
    let workspaceId: string;
    try {
      await client.query('BEGIN');
      await client.query('SELECT pg_advisory_xact_lock(741852963)');
      const signupPolicy = await readInstanceSignupPolicy(client);
      if (!signupPolicy.isEmailAllowed(ch.email)) {
        await client.query('ROLLBACK');
        return reply.code(403).send({
          code: 'SIGNUP_DISABLED',
          message: 'New account signups are disabled on this Glassgate instance.',
          requestId: req.id,
        });
      }

      const existing = await client.query<{ id: string }>(
        'SELECT id FROM users WHERE lower(email) = lower($1)',
        [ch.email],
      );
      if ((existing.rowCount ?? 0) > 0) {
        await client.query('ROLLBACK');
        return reply.code(409).send({
          code: 'ACCOUNT_EXISTS',
          message: 'An account with this email already exists. Please sign in instead.',
          requestId: req.id,
        });
      }

      const isBootstrapAdmin =
        signupPolicy.totalUsers === 0 ||
        signupPolicy.envAdminEmails.includes(ch.email.trim().toLowerCase());
      const userRole = isBootstrapAdmin ? 'owner' : 'member';

      await client.query(
        `INSERT INTO users (id, email, display_name, role)
         VALUES ($1, $2, $3, $4)`,
        [ch.userId, ch.email, ch.displayName, userRole],
      );

      await client.query(
        `INSERT INTO webauthn_credentials (user_id, credential_id, public_key, counter, transports, label)
         VALUES ($1, $2, $3, $4, $5::jsonb, $6)`,
        [
          ch.userId,
          credential.id,
          Buffer.from(credential.publicKey),
          credential.counter,
          JSON.stringify(transports),
          body.label ?? 'Passkey',
        ],
      );

      const wsRes = await client.query<{ id: string }>(
        `INSERT INTO workspaces (slug, name, profile)
         VALUES ($1, $2, 'personal')
         RETURNING id`,
        [wsSlug, wsName],
      );
      workspaceId = wsRes.rows[0]!.id;

      await client.query(
        `INSERT INTO workspace_members (workspace_id, user_id, role)
         VALUES ($1, $2, 'owner')`,
        [workspaceId, ch.userId],
      );

      await client.query('COMMIT');
    } catch (err) {
      await client.query('ROLLBACK').catch(() => {});
      throw err;
    } finally {
      client.release();
    }

    await initializePersonalWorkspaceDefaults(workspaceId, ch.userId);

    const token = await issueHumanSession(ch.userId, { stepUp: true, authMethod: 'passkey' });
    setSessionCookie(reply, token);
    telemetry.capture('user_signed_up', { auth_method: 'passkey' });
    return reply.code(201).send({
      verified: true,
      ...(isWebClientRequest(req) ? {} : { token }),
      user: {
        userId: ch.userId,
        email: ch.email,
        displayName: ch.displayName,
      },
      workspace: {
        id: workspaceId,
        slug: wsSlug,
        name: wsName,
      },
    });
  });

  app.post('/v1/auth/passkey/register/options', passkeyRateLimit, async (req, reply) => {
    const human = await requireHuman(pool, req, reply);
    if (!human) return;
    if (!(await canModifyAuthFactors(human, { allowFreshRecovery: true, allowNoPasskey: true }))) {
      return reply.code(403).send({
        code: 'STEP_UP_REQUIRED',
        message: 'Recent passkey verification is required to enroll an additional passkey.',
        requestId: req.id,
      });
    }
    const creds = await pool.query<{ credential_id: string }>(
      'SELECT credential_id FROM webauthn_credentials WHERE user_id = $1 AND revoked_at IS NULL',
      [human.userId],
    );
    const ctx = resolveWebAuthnContext(req);
    const options = await createPasskeyRegistrationOptions(
      { rpID: ctx.rpID, rpName: ctx.rpName, origin: ctx.origin },
      { id: human.userId, email: human.email, displayName: human.displayName },
      creds.rows.map((r) => r.credential_id),
    );
    const challengeKey = crypto.randomUUID();
    await storeWebAuthnChallenge(challengeKey, {
      intent: 'register',
      challenge: options.challenge,
      userId: human.userId,
      rpId: ctx.rpID,
      expectedOrigins: ctx.expectedOrigins,
      expiresAt: Date.now() + 180_000,
    });
    return { challengeKey, options };
  });

  app.post('/v1/auth/passkey/register/verify', passkeyRateLimit, async (req, reply) => {
    const human = await requireHuman(pool, req, reply);
    if (!human) return;
    if (!(await canModifyAuthFactors(human, { allowFreshRecovery: true, allowNoPasskey: true }))) {
      return reply.code(403).send({
        code: 'STEP_UP_REQUIRED',
        message: 'Recent passkey verification is required to enroll an additional passkey.',
        requestId: req.id,
      });
    }
    const body = req.body as { challengeKey: string; response: Parameters<typeof finishPasskeyRegistration>[1]; label?: string };
    const ch = await consumeWebAuthnChallenge(body.challengeKey);
    if (!ch || ch.intent !== 'register' || ch.userId !== human.userId || ch.expiresAt < Date.now()) {
      return reply.code(400).send({ code: 'INVALID_CHALLENGE', message: 'Challenge invalid or expired', requestId: req.id });
    }
    let verification: Awaited<ReturnType<typeof finishPasskeyRegistration>>;
    try {
      verification = await finishPasskeyRegistration(
        { rpID: ch.rpId, rpName: config.rpName, origin: ch.expectedOrigins },
        body.response,
        ch.challenge,
      );
    } catch (err) {
      return reply.code(400).send({
        code: 'WEBAUTHN_FAILED',
        message: err instanceof Error ? err.message : 'Passkey verification failed',
        requestId: req.id,
      });
    }
    if (!verification.verified || !verification.registrationInfo) {
      return reply.code(400).send({ code: 'WEBAUTHN_FAILED', message: 'Passkey verification failed', requestId: req.id });
    }
    const { credential } = verification.registrationInfo;
    const transports = Array.isArray(body.response?.response?.transports)
      ? body.response.response.transports
      : [];
    await pool.query(
      `INSERT INTO webauthn_credentials (user_id, credential_id, public_key, counter, transports, label)
       VALUES ($1, $2, $3, $4, $5::jsonb, $6)`,
      [
        human.userId,
        credential.id,
        Buffer.from(credential.publicKey),
        credential.counter,
        JSON.stringify(transports),
        body.label ?? 'Passkey',
      ],
    );
    await pool.query(
      `UPDATE human_sessions SET step_up_verified_at = now(), auth_method = 'passkey' WHERE id = $1 AND user_id = $2`,
      [human.sessionId, human.userId],
    );
    telemetry.capture('passkey_enrolled', { auth_method: 'passkey' });
    return { verified: true, credentialId: credential.id };
  });

  app.post('/v1/auth/passkey/login/options', passkeyRateLimit, async (req) => {
    const body = (req.body ?? {}) as { email?: string };
    const email = typeof body.email === 'string' ? body.email.trim().toLowerCase() : '';
    let allowCredentialIds: string[] = [];
    if (email) {
      const creds = await pool.query<{ credential_id: string }>(
        `SELECT wc.credential_id
         FROM webauthn_credentials wc
         JOIN users u ON u.id = wc.user_id
         WHERE lower(u.email) = lower($1) AND wc.revoked_at IS NULL`,
        [email],
      );
      allowCredentialIds = creds.rows.map((r) => r.credential_id);
      // Anti-enumeration: return a synthetic dummy credential ID when email is provided but unknown
      if (allowCredentialIds.length === 0) {
        allowCredentialIds = [crypto.randomBytes(32).toString('base64url')];
      }
    }
    const ctx = resolveWebAuthnContext(req);
    const options = await createPasskeyAuthOptions(
      { rpID: ctx.rpID, rpName: ctx.rpName, origin: ctx.origin },
      allowCredentialIds,
    );
    const challengeKey = crypto.randomUUID();
    await storeWebAuthnChallenge(challengeKey, {
      intent: 'login',
      challenge: options.challenge,
      rpId: ctx.rpID,
      expectedOrigins: ctx.expectedOrigins,
      expiresAt: Date.now() + 180_000,
    });
    return { challengeKey, options };
  });

  app.post('/v1/auth/passkey/login/verify', passkeyRateLimit, async (req, reply) => {
    const body = req.body as { challengeKey: string; response: Parameters<typeof finishPasskeyAuth>[1] };
    const ch = await consumeWebAuthnChallenge(body.challengeKey);
    if (!ch || ch.intent !== 'login' || ch.expiresAt < Date.now()) {
      return reply.code(400).send({ code: 'INVALID_CHALLENGE', message: 'Challenge expired', requestId: req.id });
    }
    const credRes = await pool.query<{
      user_id: string;
      credential_id: string;
      public_key: Buffer;
      counter: string;
    }>(
      'SELECT user_id, credential_id, public_key, counter FROM webauthn_credentials WHERE credential_id = $1 AND revoked_at IS NULL',
      [body.response.id],
    );
    const cred = credRes.rows[0];
    if (!cred) {
      return reply.code(401).send({ code: 'UNKNOWN_CREDENTIAL', message: 'Passkey not found', requestId: req.id });
    }
    let verification: Awaited<ReturnType<typeof finishPasskeyAuth>>;
    try {
      verification = await finishPasskeyAuth(
        { rpID: ch.rpId, rpName: config.rpName, origin: ch.expectedOrigins },
        body.response,
        ch.challenge,
        { id: cred.credential_id, publicKey: cred.public_key, counter: Number(cred.counter) },
      );
    } catch (err) {
      return reply.code(401).send({
        code: 'WEBAUTHN_FAILED',
        message: err instanceof Error ? err.message : 'Authentication failed',
        requestId: req.id,
      });
    }
    if (!verification.verified) {
      return reply.code(401).send({ code: 'WEBAUTHN_FAILED', message: 'Authentication failed', requestId: req.id });
    }
    await pool.query(
      'UPDATE webauthn_credentials SET counter = $1 WHERE credential_id = $2',
      [verification.authenticationInfo.newCounter, cred.credential_id],
    );
    const token = await issueHumanSession(cred.user_id, { stepUp: true, authMethod: 'passkey' });
    setSessionCookie(reply, token);
    telemetry.capture('user_logged_in', { auth_method: 'passkey' });
    return isWebClientRequest(req) ? { verified: true } : { verified: true, token };
  });

  // Authenticated, user-scoped Passkey Step-Up (refreshes step_up_verified_at on current session)
  app.post('/v1/auth/step-up/options', passkeyRateLimit, async (req, reply) => {
    const human = await requireHuman(pool, req, reply);
    if (!human) return;
    if (human.authMethod === 'device_enroll') {
      return reply.code(403).send({
        code: 'FORBIDDEN',
        message: 'Device sessions cannot perform WebAuthn step-up.',
        requestId: req.id,
      });
    }
    const creds = await pool.query<{ credential_id: string }>(
      'SELECT credential_id FROM webauthn_credentials WHERE user_id = $1 AND revoked_at IS NULL',
      [human.userId],
    );
    if (creds.rows.length === 0) {
      return reply.code(400).send({
        code: 'NO_PASSKEY_ENROLLED',
        message: 'No active passkey enrolled on this account.',
        requestId: req.id,
      });
    }
    const ctx = resolveWebAuthnContext(req);
    const options = await createPasskeyAuthOptions(
      { rpID: ctx.rpID, rpName: ctx.rpName, origin: ctx.origin },
      creds.rows.map((r) => r.credential_id),
    );
    const challengeKey = crypto.randomUUID();
    await storeWebAuthnChallenge(challengeKey, {
      intent: 'step_up',
      challenge: options.challenge,
      userId: human.userId,
      rpId: ctx.rpID,
      expectedOrigins: ctx.expectedOrigins,
      expiresAt: Date.now() + 180_000,
    });
    return { challengeKey, options };
  });

  app.post('/v1/auth/step-up/verify', passkeyRateLimit, async (req, reply) => {
    const human = await requireHuman(pool, req, reply);
    if (!human) return;
    if (human.authMethod === 'device_enroll') {
      return reply.code(403).send({
        code: 'FORBIDDEN',
        message: 'Device sessions cannot perform WebAuthn step-up.',
        requestId: req.id,
      });
    }
    const body = req.body as { challengeKey: string; response: Parameters<typeof finishPasskeyAuth>[1] };
    const ch = await consumeWebAuthnChallenge(body.challengeKey);
    if (!ch || ch.intent !== 'step_up' || ch.userId !== human.userId || ch.expiresAt < Date.now()) {
      return reply.code(400).send({ code: 'INVALID_CHALLENGE', message: 'Step-up challenge expired', requestId: req.id });
    }
    const credRes = await pool.query<{
      user_id: string;
      credential_id: string;
      public_key: Buffer;
      counter: string;
    }>(
      'SELECT user_id, credential_id, public_key, counter FROM webauthn_credentials WHERE credential_id = $1 AND user_id = $2 AND revoked_at IS NULL',
      [body.response.id, human.userId],
    );
    const cred = credRes.rows[0];
    if (!cred) {
      return reply.code(401).send({ code: 'UNKNOWN_CREDENTIAL', message: 'Passkey does not belong to current user', requestId: req.id });
    }
    let verification: Awaited<ReturnType<typeof finishPasskeyAuth>>;
    try {
      verification = await finishPasskeyAuth(
        { rpID: ch.rpId, rpName: config.rpName, origin: ch.expectedOrigins },
        body.response,
        ch.challenge,
        { id: cred.credential_id, publicKey: cred.public_key, counter: Number(cred.counter) },
      );
    } catch (err) {
      return reply.code(401).send({
        code: 'WEBAUTHN_FAILED',
        message: err instanceof Error ? err.message : 'Step-up verification failed',
        requestId: req.id,
      });
    }
    if (!verification.verified) {
      return reply.code(401).send({ code: 'WEBAUTHN_FAILED', message: 'Step-up verification failed', requestId: req.id });
    }
    await pool.query('UPDATE webauthn_credentials SET counter = $1 WHERE credential_id = $2', [
      verification.authenticationInfo.newCounter,
      cred.credential_id,
    ]);
    await pool.query(
      `UPDATE human_sessions
       SET step_up_verified_at = now(), auth_method = 'passkey'
       WHERE id = $1 AND user_id = $2`,
      [human.sessionId, human.userId],
    );
    return { verified: true, stepUpVerified: true };
  });

  app.post('/v1/auth/recovery-codes/generate', passkeyRateLimit, async (req, reply) => {
    const human = await requireHuman(pool, req, reply);
    if (!human) return;
    if (!(await canModifyAuthFactors(human, { allowNoPasskey: true }))) {
      return reply.code(403).send({
        code: 'STEP_UP_REQUIRED',
        message: 'Recent passkey verification is required to generate recovery codes.',
        requestId: req.id,
      });
    }
    const { plain, hashes } = generateRecoveryCodes(8);
    await pool.query('DELETE FROM recovery_codes WHERE user_id = $1 AND used_at IS NULL', [human.userId]);
    for (const h of hashes) {
      await pool.query('INSERT INTO recovery_codes (user_id, code_hash) VALUES ($1, $2)', [human.userId, h]);
    }
    return { recoveryCodes: plain };
  });

  app.post('/v1/auth/recovery', recoveryRateLimit, async (req, reply) => {
    const body = (req.body ?? {}) as { email?: string; code?: string; turnstileToken?: string };
    if (!body.email || !body.code) {
      return reply.code(400).send({ code: 'INVALID_REQUEST', message: 'Email and recovery code required', requestId: req.id });
    }
    if (!(await enforceTurnstile(req, reply, body.turnstileToken, 'recovery'))) return;
    const res = await pool.query<{ id: string; user_id: string }>(
      `UPDATE recovery_codes rc
       SET used_at = now()
       FROM users u
       WHERE rc.user_id = u.id
         AND lower(u.email) = lower($1)
         AND rc.code_hash = $2
         AND rc.used_at IS NULL
       RETURNING rc.id, rc.user_id`,
      [body.email.trim().toLowerCase(), hashToken(body.code.trim().toUpperCase())],
    );
    const row = res.rows[0];
    if (!row) {
      return reply.code(401).send({ code: 'INVALID_RECOVERY_CODE', message: 'Invalid or already used recovery code', requestId: req.id });
    }
    const token = await issueHumanSession(row.user_id, { stepUp: false, authMethod: 'recovery' });
    setSessionCookie(reply, token);
    telemetry.capture('user_logged_in', { auth_method: 'recovery' });
    return isWebClientRequest(req) ? { verified: true } : { verified: true, token };
  });

  app.get('/v1/auth/me', async (req, reply) => {
    const human = await requireHuman(pool, req, reply);
    if (!human) return;
    const [pkRes, rcRes, googleRes] = await Promise.all([
      pool.query<{ id: string; label: string; transports: unknown; created_at: Date }>(
        'SELECT id, label, transports, created_at FROM webauthn_credentials WHERE user_id = $1 AND revoked_at IS NULL ORDER BY created_at DESC',
        [human.userId],
      ),
      pool.query<{ cnt: string }>(
        'SELECT COUNT(*)::text AS cnt FROM recovery_codes WHERE user_id = $1 AND used_at IS NULL',
        [human.userId],
      ),
      pool
        .query<{ email: string }>(
          "SELECT email FROM user_oauth_identities WHERE user_id = $1 AND provider = 'google' LIMIT 1",
          [human.userId],
        )
        .catch(() => ({ rows: [] as Array<{ email: string }>, rowCount: 0 })),
    ]);
    const googleIdentity = googleRes.rows[0] ?? null;
    return {
      user: {
        ...human,
        hasPasskey: (pkRes.rowCount ?? 0) > 0,
        hasGoogleAuth: Boolean(googleIdentity),
        googleEmail: googleIdentity?.email ?? null,
        passkeys: pkRes.rows.map((r) => ({
          id: r.id,
          label: r.label,
          transports: Array.isArray(r.transports) ? r.transports : [],
          createdAt: r.created_at,
        })),
        recoveryCodesRemaining: Number(rcRes.rows[0]?.cnt ?? 0),
      },
    };
  });

  app.patch('/v1/auth/me', async (req, reply) => {
    const human = await requireHuman(pool, req, reply);
    if (!human) return;
    const body = z
      .object({
        displayName: z.string().trim().min(1).max(100).optional(),
        email: z.string().trim().toLowerCase().email().max(160).optional(),
      })
      .parse(req.body ?? {});

    if (body.email && body.email !== human.email.toLowerCase()) {
      if (!(await canModifyAuthFactors(human, { allowNoPasskey: true }))) {
        return reply.code(403).send({
          code: 'STEP_UP_REQUIRED',
          message: 'Recent passkey verification is required to change your email address.',
          requestId: req.id,
        });
      }
      const existing = await pool.query<{ id: string }>(
        'SELECT id FROM users WHERE lower(email) = lower($1) AND id <> $2',
        [body.email, human.userId],
      );
      if ((existing.rowCount ?? 0) > 0) {
        return reply.code(409).send({
          code: 'EMAIL_IN_USE',
          message: 'That email address is already linked to another account.',
          requestId: req.id,
        });
      }
    }

    const updated = await pool.query<{ id: string; email: string; display_name: string }>(
      `UPDATE users
       SET display_name = COALESCE($2, display_name),
           email = COALESCE($3, email)
       WHERE id = $1
       RETURNING id, email, display_name`,
      [human.userId, body.displayName ?? null, body.email ?? null],
    );
    const row = updated.rows[0]!;
    return {
      user: {
        userId: row.id,
        email: row.email,
        displayName: row.display_name,
      },
    };
  });

  app.delete('/v1/auth/passkey/:id', passkeyRateLimit, async (req, reply) => {
    const human = await requireHuman(pool, req, reply);
    if (!human) return;
    if (!(await canModifyAuthFactors(human, { allowNoPasskey: false }))) {
      return reply.code(403).send({
        code: 'STEP_UP_REQUIRED',
        message: 'Recent passkey verification is required to remove a passkey.',
        requestId: req.id,
      });
    }
    const credRowId = UuidSchema.parse((req.params as { id: string }).id);
    const [pkRes, rcRes, googleRes] = await Promise.all([
      pool.query<{ id: string }>(
        'SELECT id FROM webauthn_credentials WHERE user_id = $1 AND revoked_at IS NULL',
        [human.userId],
      ),
      pool.query<{ cnt: string }>(
        'SELECT COUNT(*)::text AS cnt FROM recovery_codes WHERE user_id = $1 AND used_at IS NULL',
        [human.userId],
      ),
      pool
        .query<{ id: string }>(
          "SELECT id FROM user_oauth_identities WHERE user_id = $1 AND provider = 'google' LIMIT 1",
          [human.userId],
        )
        .catch(() => ({ rows: [] as Array<{ id: string }>, rowCount: 0 })),
    ]);
    const target = pkRes.rows.find((r) => r.id === credRowId);
    if (!target) {
      return reply.code(404).send({ code: 'NOT_FOUND', message: 'Passkey not found', requestId: req.id });
    }
    const remainingPasskeys = pkRes.rows.length - 1;
    const remainingRecovery = Number(rcRes.rows[0]?.cnt ?? 0);
    const hasGoogleAuth = (googleRes.rowCount ?? 0) > 0;
    if (remainingPasskeys === 0 && remainingRecovery === 0 && !hasGoogleAuth) {
      return reply.code(400).send({
        code: 'LAST_AUTH_FACTOR',
        message: 'Generate backup recovery codes or add another passkey before removing your last passkey.',
        requestId: req.id,
      });
    }
    await pool.query('UPDATE webauthn_credentials SET revoked_at = now() WHERE id = $1 AND user_id = $2', [
      credRowId,
      human.userId,
    ]);
    return { revoked: true };
  });

  function normalizeVerificationCode(raw: string): string {
    return raw.trim().toUpperCase().replace(/[^A-Z0-9]/g, '');
  }

  async function loadInviteForToken(rawToken: string) {
    const tokenHash = hashToken(rawToken.trim());
    const res = await pool.query<{
      id: string;
      workspace_id: string;
      workspace_name: string;
      workspace_slug: string;
      invited_email: string | null;
      label: string | null;
      role: 'owner' | 'approver' | 'member';
      require_email_match: boolean;
      verification_code_hash: string | null;
      expires_at: Date;
      consumed_at: Date | null;
      revoked_at: Date | null;
    }>(
      `SELECT wi.id, wi.workspace_id, w.name AS workspace_name, w.slug AS workspace_slug,
              wi.invited_email, wi.label, wi.role, wi.require_email_match,
              wi.verification_code_hash, wi.expires_at, wi.consumed_at, wi.revoked_at
       FROM workspace_invites wi
       JOIN workspaces w ON w.id = wi.workspace_id
       WHERE wi.token_hash = $1`,
      [tokenHash],
    );
    return res.rows[0] ?? null;
  }

  function validateInviteSecondFactors(
    invite: NonNullable<Awaited<ReturnType<typeof loadInviteForToken>>>,
    input: { email?: string; verificationCode?: string },
  ): { ok: true } | { ok: false; code: string; message: string; status: number } {
    if (invite.revoked_at) {
      return { ok: false, code: 'INVITE_REVOKED', message: 'This invite link has been revoked.', status: 410 };
    }
    if (invite.consumed_at) {
      return { ok: false, code: 'INVITE_USED', message: 'This invite link has already been used.', status: 410 };
    }
    if (invite.expires_at.getTime() <= Date.now()) {
      return { ok: false, code: 'INVITE_EXPIRED', message: 'This invite link has expired.', status: 410 };
    }
    if (invite.verification_code_hash) {
      const provided = normalizeVerificationCode(input.verificationCode ?? '');
      if (!provided || !timingSafeEqualHex(hashToken(provided), invite.verification_code_hash)) {
        return {
          ok: false,
          code: 'INVALID_VERIFICATION_CODE',
          message: 'Verification code does not match. Ask an owner for the 6-character code.',
          status: 403,
        };
      }
    }
    if (invite.require_email_match && invite.invited_email) {
      const providedEmail = (input.email ?? '').trim().toLowerCase();
      if (!providedEmail || providedEmail !== invite.invited_email.trim().toLowerCase()) {
        return {
          ok: false,
          code: 'EMAIL_MISMATCH',
          message: 'Please enter the exact email address this invite was created for.',
          status: 403,
        };
      }
    }
    return { ok: true };
  }

  async function recordInviteCodeFailure(invite: NonNullable<Awaited<ReturnType<typeof loadInviteForToken>>>): Promise<boolean> {
    return withWorkspaceTransaction(
      pool,
      invite.workspace_id,
      async (client) => {
        const res = await client.query<{ failed_attempts: number; revoked_at: Date | null }>(
          `UPDATE workspace_invites
           SET failed_attempts = failed_attempts + 1,
               revoked_at = CASE WHEN failed_attempts + 1 >= $2 THEN now() ELSE revoked_at END
           WHERE id = $1 AND workspace_id = $3 AND consumed_at IS NULL AND revoked_at IS NULL
           RETURNING failed_attempts, revoked_at`,
          [invite.id, MAX_INVITE_CODE_ATTEMPTS, invite.workspace_id],
        );
        return Boolean(res.rows[0]?.revoked_at);
      },
      { role: 'glassgate_app' },
    );
  }

  function resolveGoogleCallbackOrigin(): string {
    const pub = new URL(config.publicUrl);
    const isPrivateLan = /^(10\.|172\.(1[6-9]|2\d|3[01])\.|192\.168\.)/.test(pub.hostname);
    return (isPrivateLan ? `http://127.0.0.1:${pub.port || config.port}` : config.publicUrl).replace(/\/+$/, '');
  }

  function resolveGoogleAuthCallbackUrl(): string {
    return `${resolveGoogleCallbackOrigin()}/v1/auth/google/callback`;
  }

  function resolveGoogleTargetWebOrigin(req: FastifyRequest, callbackUrl: string): string {
    const rawOrigin = typeof req.headers.origin === 'string' ? req.headers.origin : undefined;
    let chosen = config.webOrigin;
    if (rawOrigin) {
      try {
        const parsed = new URL(rawOrigin);
        if (
          allowedWebOrigins.has(rawOrigin) ||
          (config.allowDevAuth &&
            (parsed.protocol === 'http:' || parsed.protocol === 'https:') &&
            (parsed.hostname === 'localhost' || parsed.hostname === '127.0.0.1'))
        ) {
          chosen = parsed.origin;
        }
      } catch {
        // ignore invalid origin header
      }
    }
    try {
      const targetUrl = new URL(chosen);
      const cbUrl = new URL(callbackUrl);
      const isTargetLoopback = targetUrl.hostname === 'localhost' || targetUrl.hostname === '127.0.0.1';
      const isCbLoopback = cbUrl.hostname === 'localhost' || cbUrl.hostname === '127.0.0.1';
      if (isTargetLoopback && isCbLoopback && targetUrl.hostname !== cbUrl.hostname) {
        targetUrl.hostname = cbUrl.hostname;
      }
      return targetUrl.origin;
    } catch {
      return config.webOrigin;
    }
  }

  function sanitizeRelativeReturnPath(raw?: string): string {
    if (!raw || typeof raw !== 'string') return '/';
    const trimmed = raw.trim();
    if (!trimmed.startsWith('/') || trimmed.startsWith('//') || trimmed.includes('\\')) return '/';
    if (/[\x00-\x1f\x7f]/.test(trimmed)) return '/';
    try {
      const parsed = new URL(trimmed, 'https://glassgate.invalid');
      if (parsed.origin !== 'https://glassgate.invalid') return '/';
      parsed.searchParams.delete('googleAuthError');
      return `${parsed.pathname}${parsed.search}`;
    } catch {
      return '/';
    }
  }

  function buildSafeReturnUrl(webOrigin: string, returnTo: string, errorCode?: string): string {
    const target = new URL(sanitizeRelativeReturnPath(returnTo), webOrigin);
    if (errorCode) {
      target.searchParams.set('googleAuthError', errorCode);
    }
    return target.toString();
  }

  function escapeAuthHtml(raw: string): string {
    return raw
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  function serializeAuthScriptJson(obj: unknown): string {
    return JSON.stringify(obj)
      .replace(/</g, '\\u003c')
      .replace(/>/g, '\\u003e')
      .replace(/&/g, '\\u0026')
      .replace(/\//g, '\\u002f');
  }

  function renderGooglePopupHtml(params: {
    ok: boolean;
    eventType: 'glassgate:google_step_up' | 'glassgate:google_linked';
    message: string;
    targetOrigin: string;
    fallbackUrl: string;
    errorCode?: string;
    email?: string;
  }): string {
    const payload = serializeAuthScriptJson({
      type: params.eventType,
      ok: params.ok,
      message: params.message,
      ...(params.errorCode ? { errorCode: params.errorCode } : {}),
      ...(params.email ? { email: params.email } : {}),
    });
    const safeOrigin = serializeAuthScriptJson(params.targetOrigin);
    const safeFallback = serializeAuthScriptJson(params.fallbackUrl);
    return `<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><title>Glassgate</title></head>
<body style="font-family:system-ui,-apple-system,sans-serif;display:flex;align-items:center;justify-content:center;min-height:100vh;margin:0;background:#0a0a0c;color:#f4f4f5;">
  <div style="max-width:360px;padding:24px;text-align:center;">
    <p style="font-size:14px;line-height:1.5;margin:0 0 12px;">${escapeAuthHtml(params.message)}</p>
    <a href="${escapeAuthHtml(params.fallbackUrl)}" style="color:#a78bfa;font-size:13px;">Return to Glassgate</a>
  </div>
  <script>
    (function () {
      var payload = ${payload};
      var targetOrigin = ${safeOrigin};
      var fallbackUrl = ${safeFallback};
      if (window.opener && !window.opener.closed) {
        try { window.opener.postMessage(payload, targetOrigin); } catch (e) {}
        setTimeout(function () { window.close(); }, 150);
      } else {
        window.location.replace(fallbackUrl);
      }
    })();
  </script>
</body>
</html>`;
  }

  app.post('/v1/auth/google/start', passkeyRateLimit, async (req, reply) => {
    if (!config.googleAuthClientId || !config.googleAuthClientSecret) {
      return reply.code(404).send({
        code: 'GOOGLE_AUTH_UNCONFIGURED',
        message: 'Google Sign-In is not configured on this server.',
        requestId: req.id,
      });
    }

    const body = z
      .object({
        mode: z.enum(['signin', 'signup', 'invite', 'link', 'step_up']).default('signin'),
        returnTo: z.string().max(1024).optional(),
        turnstileToken: z.string().max(2048).optional(),
        inviteToken: z.string().min(10).max(200).optional(),
        verificationCode: z.string().trim().max(32).optional(),
      })
      .parse(req.body ?? {});

    await pool.query('DELETE FROM human_oauth_states WHERE expires_at <= now()').catch(() => {});

    let boundUserId: string | null = null;
    if (body.mode === 'signup') {
      if (!(await enforceTurnstile(req, reply, body.turnstileToken, 'signup'))) return;
      const signupPolicy = await readInstanceSignupPolicy(pool);
      if (!signupPolicy.signupOpen) {
        return reply.code(403).send({
          code: 'SIGNUP_DISABLED',
          message: 'New account signups are disabled on this Glassgate instance.',
          requestId: req.id,
        });
      }
    } else if (body.mode === 'invite') {
      if (!(await enforceTurnstile(req, reply, body.turnstileToken, 'invite_signup'))) return;
      if (!body.inviteToken) {
        return reply.code(400).send({
          code: 'INVALID_REQUEST',
          message: 'Invite token is required.',
          requestId: req.id,
        });
      }
      const invite = await loadInviteForToken(body.inviteToken);
      if (!invite) {
        return reply.code(404).send({ code: 'INVITE_NOT_FOUND', message: 'Invite link not found.', requestId: req.id });
      }
      // Check invite validity and optional verification code (email match is verified after Google returns verified email)
      const check = validateInviteSecondFactors(invite, {
        email: invite.invited_email ?? undefined,
        verificationCode: body.verificationCode,
      });
      if (!check.ok && check.code !== 'EMAIL_MISMATCH') {
        if (check.code === 'INVALID_VERIFICATION_CODE') {
          const lockedOut = await recordInviteCodeFailure(invite);
          if (lockedOut) {
            return reply.code(410).send({
              code: 'INVITE_REVOKED',
              message: 'Too many invalid verification code attempts. This invite has been revoked.',
              requestId: req.id,
            });
          }
        }
        return reply.code(check.status).send({ code: check.code, message: check.message, requestId: req.id });
      }
    } else if (body.mode === 'link') {
      const human = await requireHuman(pool, req, reply);
      if (!human) return;
      if (!(await canModifyAuthFactors(human, { allowFreshRecovery: true, allowNoPasskey: true }))) {
        return reply.code(403).send({
          code: 'STEP_UP_REQUIRED',
          message: 'Recent verification is required to link Google Sign-In.',
          requestId: req.id,
        });
      }
      const existingGoogle = await pool.query<{ id: string }>(
        "SELECT id FROM user_oauth_identities WHERE user_id = $1 AND provider = 'google' LIMIT 1",
        [human.userId],
      );
      if ((existingGoogle.rowCount ?? 0) > 0) {
        return reply.code(409).send({
          code: 'GOOGLE_ALREADY_LINKED',
          message: 'A Google account is already linked to your profile.',
          requestId: req.id,
        });
      }
      boundUserId = human.userId;
    } else if (body.mode === 'step_up') {
      const human = await requireHuman(pool, req, reply);
      if (!human) return;
      if (human.authMethod === 'device_enroll') {
        return reply.code(403).send({
          code: 'FORBIDDEN',
          message: 'Device sessions cannot perform web step-up.',
          requestId: req.id,
        });
      }
      const existingGoogle = await pool.query<{ id: string }>(
        "SELECT id FROM user_oauth_identities WHERE user_id = $1 AND provider = 'google' LIMIT 1",
        [human.userId],
      );
      if ((existingGoogle.rowCount ?? 0) === 0) {
        return reply.code(400).send({
          code: 'GOOGLE_NOT_LINKED',
          message: 'No Google account is linked to this profile.',
          requestId: req.id,
        });
      }
      boundUserId = human.userId;
    }

    const callbackUrl = resolveGoogleAuthCallbackUrl();
    const targetWebOrigin = resolveGoogleTargetWebOrigin(req, callbackUrl);
    const safeReturnTo =
      body.mode === 'invite' && body.inviteToken
        ? sanitizeRelativeReturnPath(body.returnTo ?? `/invite?token=${encodeURIComponent(body.inviteToken)}`)
        : body.mode === 'link'
          ? sanitizeRelativeReturnPath(body.returnTo ?? '/profile')
          : sanitizeRelativeReturnPath(body.returnTo);

    const launchTicket = generateOpaqueToken('gg_glnch', 24);
    const pendingStatePlaceholder = `pending:${crypto.randomUUID()}`;
    const expiresAt = new Date(Date.now() + 300_000).toISOString();

    await pool.query(
      `INSERT INTO human_oauth_states (
         state_hash, launch_ticket_hash, provider, mode, user_id,
         code_verifier, nonce, web_origin, return_to, invite_token, verification_code, expires_at
       ) VALUES ($1,$2,'google',$3,$4,'','',$5,$6,$7,$8,$9)`,
      [
        pendingStatePlaceholder,
        hashToken(launchTicket),
        body.mode,
        boundUserId,
        targetWebOrigin,
        safeReturnTo,
        body.inviteToken ?? null,
        body.verificationCode?.trim() || null,
        expiresAt,
      ],
    );

    const launchUrl = `${resolveGoogleCallbackOrigin()}/v1/auth/google/launch?ticket=${encodeURIComponent(launchTicket)}`;
    return { authorizeUrl: launchUrl };
  });

  app.get('/v1/auth/google/launch', passkeyRateLimit, async (req, reply) => {
    if (!config.googleAuthClientId || !config.googleAuthClientSecret) {
      return reply.code(404).send({
        code: 'GOOGLE_AUTH_UNCONFIGURED',
        message: 'Google Sign-In is not configured on this server.',
        requestId: req.id,
      });
    }

    const q = (req.query ?? {}) as { ticket?: string };
    const ticket = typeof q.ticket === 'string' ? q.ticket.trim() : '';
    if (!ticket) {
      return reply.redirect(buildSafeReturnUrl(config.webOrigin, '/', 'state_expired'));
    }

    const state = generateOpaqueToken('gg_gauth', 24);
    const txToken = generateOpaqueToken('gg_gtx', 24);
    const codeVerifier = crypto.randomBytes(32).toString('base64url');
    const nonce = crypto.randomBytes(24).toString('base64url');

    const res = await pool.query<{
      mode: 'signin' | 'signup' | 'invite' | 'link' | 'step_up';
      user_id: string | null;
      web_origin: string;
      return_to: string;
    }>(
      `UPDATE human_oauth_states
       SET launched_at = now(),
           state_hash = $2,
           tx_hash = $3,
           code_verifier = $4,
           nonce = $5
       WHERE launch_ticket_hash = $1
         AND launched_at IS NULL
         AND expires_at > now()
       RETURNING mode, user_id, web_origin, return_to`,
      [hashToken(ticket), hashToken(state), hashToken(txToken), codeVerifier, nonce],
    );
    const st = res.rows[0];
    if (!st) {
      return reply.redirect(buildSafeReturnUrl(config.webOrigin, '/', 'state_expired'));
    }

    let loginHint: string | undefined;
    if (st.mode === 'step_up' && st.user_id) {
      const idRes = await pool.query<{ email: string }>(
        "SELECT email FROM user_oauth_identities WHERE user_id = $1 AND provider = 'google' LIMIT 1",
        [st.user_id],
      );
      loginHint = idRes.rows[0]?.email;
    }

    reply.setCookie('glassgate_google_oauth_tx', txToken, {
      httpOnly: true,
      sameSite: 'lax',
      secure: isSecureCookie,
      path: '/v1/auth/google',
      maxAge: 300,
    });

    const authorizeUrl = createGoogleAuthUrl({
      clientId: config.googleAuthClientId,
      redirectUri: resolveGoogleAuthCallbackUrl(),
      state,
      nonce,
      codeChallenge: createPkceChallenge(codeVerifier),
      prompt: st.mode === 'step_up' ? 'login' : 'select_account',
      ...(loginHint ? { loginHint } : {}),
      ...(st.mode === 'step_up' ? { maxAge: 0 } : {}),
    });

    return reply.redirect(authorizeUrl);
  });

  app.get('/v1/auth/google/callback', passkeyRateLimit, async (req, reply) => {
    if (!config.googleAuthClientId || !config.googleAuthClientSecret) {
      return reply.code(404).send({
        code: 'GOOGLE_AUTH_UNCONFIGURED',
        message: 'Google Sign-In is not configured on this server.',
        requestId: req.id,
      });
    }

    const txCookie = req.cookies?.glassgate_google_oauth_tx;
    reply.clearCookie('glassgate_google_oauth_tx', {
      path: '/v1/auth/google',
      httpOnly: true,
      sameSite: 'lax',
      secure: isSecureCookie,
    });

    const q = (req.query ?? {}) as { code?: string; state?: string; error?: string };
    const rawState = typeof q.state === 'string' ? q.state.trim() : '';
    if (!rawState) {
      return reply.redirect(buildSafeReturnUrl(config.webOrigin, '/', 'state_expired'));
    }

    const consumedRes = await pool.query<{
      mode: 'signin' | 'signup' | 'invite' | 'link' | 'step_up';
      user_id: string | null;
      tx_hash: string | null;
      code_verifier: string;
      nonce: string;
      web_origin: string;
      return_to: string;
      invite_token: string | null;
      verification_code: string | null;
    }>(
      `DELETE FROM human_oauth_states
       WHERE state_hash = $1 AND expires_at > now()
       RETURNING mode, user_id, tx_hash, code_verifier, nonce, web_origin, return_to, invite_token, verification_code`,
      [hashToken(rawState)],
    );
    const st = consumedRes.rows[0];
    if (!st) {
      return reply.redirect(buildSafeReturnUrl(config.webOrigin, '/', 'state_expired'));
    }

    const respondError = (errorCode: string, humanMessage: string) => {
      if (st.mode === 'step_up' || st.mode === 'link') {
        return reply.type('text/html').send(
          renderGooglePopupHtml({
            ok: false,
            eventType: st.mode === 'step_up' ? 'glassgate:google_step_up' : 'glassgate:google_linked',
            message: humanMessage,
            targetOrigin: st.web_origin,
            fallbackUrl: buildSafeReturnUrl(st.web_origin, st.return_to, errorCode),
            errorCode,
          }),
        );
      }
      return reply.redirect(buildSafeReturnUrl(st.web_origin, st.return_to, errorCode));
    };

    if (!txCookie || !st.tx_hash || !timingSafeEqualHex(hashToken(txCookie), st.tx_hash)) {
      return respondError('state_expired', 'Your Google sign-in session expired or did not match this browser.');
    }

    if (q.error) {
      return respondError(
        q.error === 'access_denied' ? 'access_denied' : 'auth_failed',
        q.error === 'access_denied' ? 'Google sign-in was cancelled.' : 'Google sign-in failed. Please try again.',
      );
    }

    if (!q.code) {
      return respondError('auth_failed', 'Missing authorization code from Google.');
    }

    let verified: Awaited<ReturnType<typeof exchangeAndVerifyGoogleCode>>;
    try {
      verified = await exchangeAndVerifyGoogleCode({
        code: q.code,
        codeVerifier: st.code_verifier,
        redirectUri: resolveGoogleAuthCallbackUrl(),
        clientId: config.googleAuthClientId,
        clientSecret: config.googleAuthClientSecret,
        expectedNonce: st.nonce,
        fetchImpl: config.googleAuthFetchImpl,
      });
    } catch (err) {
      if (err instanceof GoogleAuthError && err.code === 'GOOGLE_EMAIL_UNVERIFIED') {
        return respondError('email_unverified', err.message);
      }
      return respondError('auth_failed', 'Could not verify your Google sign-in. Please try again.');
    }

    if (st.mode === 'step_up') {
      const human = await authenticateHuman(pool, req);
      if (!human || !st.user_id || human.userId !== st.user_id || human.authMethod === 'device_enroll') {
        return respondError('state_expired', 'Your Glassgate session changed. Please sign in again.');
      }
      const linkedRes = await pool.query<{ provider_subject: string }>(
        "SELECT provider_subject FROM user_oauth_identities WHERE user_id = $1 AND provider = 'google' LIMIT 1",
        [human.userId],
      );
      const linkedSub = linkedRes.rows[0]?.provider_subject;
      if (!linkedSub || linkedSub !== verified.sub) {
        return respondError('identity_conflict', 'Please verify with the same Google account linked to your profile.');
      }
      await pool.query(
        'UPDATE human_sessions SET step_up_verified_at = now() WHERE id = $1 AND user_id = $2',
        [human.sessionId, human.userId],
      );
      return reply.type('text/html').send(
        renderGooglePopupHtml({
          ok: true,
          eventType: 'glassgate:google_step_up',
          message: 'Verification complete. Returning to Glassgate...',
          targetOrigin: st.web_origin,
          fallbackUrl: buildSafeReturnUrl(st.web_origin, st.return_to),
        }),
      );
    }

    if (st.mode === 'link') {
      const human = await authenticateHuman(pool, req);
      if (!human || !st.user_id || human.userId !== st.user_id) {
        return respondError('state_expired', 'Your Glassgate session expired. Sign in and try again.');
      }
      if (!(await canModifyAuthFactors(human, { allowFreshRecovery: true, allowNoPasskey: true }))) {
        return respondError('auth_failed', 'Recent verification is required to link Google Sign-In.');
      }

      const client = await pool.connect();
      try {
        await client.query('BEGIN');
        const bySub = await client.query<{ user_id: string }>(
          "SELECT user_id FROM user_oauth_identities WHERE provider = 'google' AND provider_subject = $1 LIMIT 1",
          [verified.sub],
        );
        if (bySub.rows[0] && bySub.rows[0].user_id !== human.userId) {
          await client.query('ROLLBACK');
          return respondError('identity_conflict', 'This Google account is already linked to another Glassgate user.');
        }
        const byUser = await client.query<{ provider_subject: string }>(
          "SELECT provider_subject FROM user_oauth_identities WHERE user_id = $1 AND provider = 'google' LIMIT 1",
          [human.userId],
        );
        if (byUser.rows[0] && byUser.rows[0].provider_subject !== verified.sub) {
          await client.query('ROLLBACK');
          return respondError('identity_conflict', 'A different Google account is already linked to your profile.');
        }
        if (!byUser.rows[0]) {
          await client.query(
            `INSERT INTO user_oauth_identities (user_id, provider, provider_subject, email)
             VALUES ($1, 'google', $2, $3)`,
            [human.userId, verified.sub, verified.email],
          );
        }
        await client.query('COMMIT');
      } catch (err) {
        await client.query('ROLLBACK').catch(() => {});
        throw err;
      } finally {
        client.release();
      }

      return reply.type('text/html').send(
        renderGooglePopupHtml({
          ok: true,
          eventType: 'glassgate:google_linked',
          message: `Linked Google Sign-In (${verified.email}).`,
          targetOrigin: st.web_origin,
          fallbackUrl: buildSafeReturnUrl(st.web_origin, '/profile'),
          email: verified.email,
        }),
      );
    }

    if (st.mode === 'invite') {
      if (!st.invite_token) {
        return respondError('invite_invalid', 'Invite link is missing.');
      }
      const invite = await loadInviteForToken(st.invite_token);
      if (!invite) {
        return respondError('invite_invalid', 'Invite link not found.');
      }
      const check = validateInviteSecondFactors(invite, {
        email: verified.email,
        verificationCode: st.verification_code ?? undefined,
      });
      if (!check.ok) {
        if (check.code === 'INVALID_VERIFICATION_CODE') {
          await recordInviteCodeFailure(invite);
          return respondError('invite_code_invalid', check.message);
        }
        if (check.code === 'EMAIL_MISMATCH') {
          return respondError('invite_email_mismatch', check.message);
        }
        return respondError('invite_invalid', check.message);
      }

      const client = await pool.connect();
      let targetUserId: string;
      let isNewUser = false;
      try {
        await client.query('BEGIN');
        await client.query('SELECT pg_advisory_xact_lock(741852963)');

        const lockRes = await client.query<{
          id: string;
          consumed_at: Date | null;
          revoked_at: Date | null;
          expires_at: Date;
        }>(
          'SELECT id, consumed_at, revoked_at, expires_at FROM workspace_invites WHERE id = $1 FOR UPDATE',
          [invite.id],
        );
        const locked = lockRes.rows[0];
        if (!locked || locked.consumed_at || locked.revoked_at || locked.expires_at.getTime() <= Date.now()) {
          await client.query('ROLLBACK');
          return respondError('invite_invalid', 'Invite is no longer active.');
        }

        const bySub = await client.query<{ user_id: string }>(
          "SELECT user_id FROM user_oauth_identities WHERE provider = 'google' AND provider_subject = $1 LIMIT 1",
          [verified.sub],
        );
        if (bySub.rows[0]) {
          targetUserId = bySub.rows[0].user_id;
          await client.query(
            "UPDATE user_oauth_identities SET email = $2, updated_at = now() WHERE user_id = $1 AND provider = 'google'",
            [targetUserId, verified.email],
          );
        } else {
          const existingUser = await client.query<{ id: string }>(
            'SELECT id FROM users WHERE lower(trim(email)) = lower(trim($1)) LIMIT 1',
            [verified.email],
          );
          if (existingUser.rows[0]) {
            const candidateId = existingUser.rows[0].id;
            const otherGoogle = await client.query<{ id: string }>(
              "SELECT id FROM user_oauth_identities WHERE user_id = $1 AND provider = 'google' LIMIT 1",
              [candidateId],
            );
            if ((otherGoogle.rowCount ?? 0) > 0) {
              await client.query('ROLLBACK');
              return respondError('identity_conflict', 'That email is linked to a different Google account.');
            }
            const [pkCheck, rcCheck] = await Promise.all([
              client.query<{ id: string }>(
                'SELECT id FROM webauthn_credentials WHERE user_id = $1 AND revoked_at IS NULL LIMIT 1',
                [candidateId],
              ),
              client.query<{ id: string }>(
                'SELECT id FROM recovery_codes WHERE user_id = $1 AND used_at IS NULL LIMIT 1',
                [candidateId],
              ),
            ]);
            if ((pkCheck.rowCount ?? 0) > 0 || (rcCheck.rowCount ?? 0) > 0) {
              await client.query('ROLLBACK');
              return respondError(
                'account_exists_passkey',
                'An account with this email already exists. Sign in with your passkey to accept this invite.',
              );
            }
            targetUserId = candidateId;
            await client.query(
              `INSERT INTO user_oauth_identities (user_id, provider, provider_subject, email)
               VALUES ($1, 'google', $2, $3)`,
              [targetUserId, verified.sub, verified.email],
            );
          } else {
            targetUserId = crypto.randomUUID();
            isNewUser = true;
            await client.query(
              `INSERT INTO users (id, email, display_name, role, active_workspace_id)
               VALUES ($1, $2, $3, 'member', $4)`,
              [targetUserId, verified.email, verified.displayName, invite.workspace_id],
            );
            await client.query(
              `INSERT INTO user_oauth_identities (user_id, provider, provider_subject, email)
               VALUES ($1, 'google', $2, $3)`,
              [targetUserId, verified.sub, verified.email],
            );
          }
        }

        const alreadyMember = await client.query(
          'SELECT 1 FROM workspace_members WHERE workspace_id = $1 AND user_id = $2',
          [invite.workspace_id, targetUserId],
        );
        if ((alreadyMember.rowCount ?? 0) > 0) {
          await client.query('ROLLBACK');
          return respondError('already_member', 'This account already has access.');
        }

        await client.query(
          `INSERT INTO workspace_members (workspace_id, user_id, role)
           VALUES ($1, $2, $3)`,
          [invite.workspace_id, targetUserId, invite.role],
        );
        await client.query(
          `UPDATE workspace_invites
           SET consumed_at = now(), consumed_by = $2
           WHERE id = $1 AND consumed_at IS NULL`,
          [invite.id, targetUserId],
        );
        await client.query('COMMIT');
      } catch (err) {
        await client.query('ROLLBACK').catch(() => {});
        throw err;
      } finally {
        client.release();
      }

      const token = await issueHumanSession(targetUserId, { stepUp: true, authMethod: 'google' });
      setSessionCookie(reply, token);
      telemetry.capture(isNewUser ? 'user_signed_up' : 'user_logged_in', {
        auth_method: 'google',
        ...(isNewUser ? { role: invite.role } : {}),
      });
      return reply.redirect(buildSafeReturnUrl(st.web_origin, '/'));
    }

    // Standard signin / signup flow
    const client = await pool.connect();
    let userId: string | null = null;
    let newWorkspaceId: string | null = null;
    let isNewUser = false;

    try {
      await client.query('BEGIN');
      await client.query('SELECT pg_advisory_xact_lock(741852963)');

      const bySub = await client.query<{ user_id: string }>(
        "SELECT user_id FROM user_oauth_identities WHERE provider = 'google' AND provider_subject = $1 LIMIT 1",
        [verified.sub],
      );
      if (bySub.rows[0]) {
        userId = bySub.rows[0].user_id;
        await client.query(
          "UPDATE user_oauth_identities SET email = $2, updated_at = now() WHERE user_id = $1 AND provider = 'google'",
          [userId, verified.email],
        );
      } else {
        const existingUser = await client.query<{ id: string }>(
          'SELECT id FROM users WHERE lower(trim(email)) = lower(trim($1)) LIMIT 1',
          [verified.email],
        );
        if (existingUser.rows[0]) {
          const candidateId = existingUser.rows[0].id;
          const existingGoogle = await client.query<{ provider_subject: string }>(
            "SELECT provider_subject FROM user_oauth_identities WHERE user_id = $1 AND provider = 'google' LIMIT 1",
            [candidateId],
          );
          if (existingGoogle.rows[0]) {
            await client.query('ROLLBACK');
            return respondError('identity_conflict', 'This email is already linked to another Google account.');
          }
          // Prevent pre-hijacking: never auto-link Google onto an unverified account that already holds passkeys or recovery codes.
          const [pkCheck, rcCheck] = await Promise.all([
            client.query<{ id: string }>(
              'SELECT id FROM webauthn_credentials WHERE user_id = $1 AND revoked_at IS NULL LIMIT 1',
              [candidateId],
            ),
            client.query<{ id: string }>(
              'SELECT id FROM recovery_codes WHERE user_id = $1 AND used_at IS NULL LIMIT 1',
              [candidateId],
            ),
          ]);
          if ((pkCheck.rowCount ?? 0) > 0 || (rcCheck.rowCount ?? 0) > 0) {
            await client.query('ROLLBACK');
            return respondError(
              'account_exists_passkey',
              'An account with this email already exists. Sign in with your passkey first, then link Google from Profile.',
            );
          }

          userId = candidateId;
          await client.query(
            `INSERT INTO user_oauth_identities (user_id, provider, provider_subject, email)
             VALUES ($1, 'google', $2, $3)`,
            [userId, verified.sub, verified.email],
          );
        } else {
          const signupPolicy = await readInstanceSignupPolicy(client);
          if (!signupPolicy.isEmailAllowed(verified.email)) {
            await client.query('ROLLBACK');
            return respondError('signup_disabled', 'New account signups are disabled on this Glassgate instance.');
          }
          if (st.mode === 'signin' && config.turnstileSecretKey) {
            await client.query('ROLLBACK');
            return respondError(
              'use_signup_tab',
              'No Glassgate account exists for that Google email yet. Use the Create account tab to sign up.',
            );
          }

          userId = crypto.randomUUID();
          isNewUser = true;
          const isBootstrapAdmin =
            signupPolicy.totalUsers === 0 ||
            signupPolicy.envAdminEmails.includes(verified.email);
          const userRole = isBootstrapAdmin ? 'owner' : 'member';
          const wsName = `${verified.displayName.split(/\s+/)[0] || 'Personal'}'s Workspace`.slice(0, 100);
          const wsSlug = makeWorkspaceSlug(verified.displayName);

          await client.query(
            `INSERT INTO users (id, email, display_name, role)
             VALUES ($1, $2, $3, $4)`,
            [userId, verified.email, verified.displayName, userRole],
          );
          await client.query(
            `INSERT INTO user_oauth_identities (user_id, provider, provider_subject, email)
             VALUES ($1, 'google', $2, $3)`,
            [userId, verified.sub, verified.email],
          );

          const wsRes = await client.query<{ id: string }>(
            `INSERT INTO workspaces (slug, name, profile)
             VALUES ($1, $2, 'personal')
             RETURNING id`,
            [wsSlug, wsName],
          );
          newWorkspaceId = wsRes.rows[0]!.id;

          await client.query(
            `INSERT INTO workspace_members (workspace_id, user_id, role)
             VALUES ($1, $2, 'owner')`,
            [newWorkspaceId, userId],
          );
        }
      }

      await client.query('COMMIT');
    } catch (err) {
      await client.query('ROLLBACK').catch(() => {});
      throw err;
    } finally {
      client.release();
    }

    if (isNewUser && newWorkspaceId && userId) {
      await initializePersonalWorkspaceDefaults(newWorkspaceId, userId);
    }

    const token = await issueHumanSession(userId!, { stepUp: true, authMethod: 'google' });
    setSessionCookie(reply, token);
    telemetry.capture(isNewUser ? 'user_signed_up' : 'user_logged_in', { auth_method: 'google' });
    return reply.redirect(buildSafeReturnUrl(st.web_origin, st.return_to));
  });

  app.delete('/v1/auth/google', passkeyRateLimit, async (req, reply) => {
    const human = await requireHuman(pool, req, reply);
    if (!human) return;
    if (!(await canModifyAuthFactors(human, { allowNoPasskey: false }))) {
      return reply.code(403).send({
        code: 'STEP_UP_REQUIRED',
        message: 'Recent verification is required to disconnect Google Sign-In.',
        requestId: req.id,
      });
    }

    const [pkRes, rcRes, googleRes] = await Promise.all([
      pool.query<{ id: string }>(
        'SELECT id FROM webauthn_credentials WHERE user_id = $1 AND revoked_at IS NULL',
        [human.userId],
      ),
      pool.query<{ cnt: string }>(
        'SELECT COUNT(*)::text AS cnt FROM recovery_codes WHERE user_id = $1 AND used_at IS NULL',
        [human.userId],
      ),
      pool.query<{ id: string }>(
        "SELECT id FROM user_oauth_identities WHERE user_id = $1 AND provider = 'google' LIMIT 1",
        [human.userId],
      ),
    ]);

    if ((googleRes.rowCount ?? 0) === 0) {
      return reply.code(404).send({
        code: 'NOT_FOUND',
        message: 'Google Sign-In is not linked to this account.',
        requestId: req.id,
      });
    }

    const remainingPasskeys = pkRes.rowCount ?? 0;
    const remainingRecovery = Number(rcRes.rows[0]?.cnt ?? 0);
    if (remainingPasskeys === 0 && remainingRecovery === 0) {
      return reply.code(400).send({
        code: 'LAST_AUTH_FACTOR',
        message: 'Add a passkey or generate backup recovery codes before disconnecting Google Sign-In.',
        requestId: req.id,
      });
    }

    await pool.query(
      "DELETE FROM user_oauth_identities WHERE user_id = $1 AND provider = 'google'",
      [human.userId],
    );
    return { unlinked: true };
  });

  app.get('/v1/invites/:token', inviteRateLimit, async (req, reply) => {
    const rawToken = z.string().min(10).max(200).parse((req.params as { token: string }).token);
    const invite = await loadInviteForToken(rawToken);
    if (!invite) {
      return reply.code(404).send({ code: 'INVITE_NOT_FOUND', message: 'Invite link not found.', requestId: req.id });
    }
    const valid = !invite.revoked_at && !invite.consumed_at && invite.expires_at.getTime() > Date.now();
    return {
      valid,
      status: invite.revoked_at
        ? 'revoked'
        : invite.consumed_at
          ? 'used'
          : invite.expires_at.getTime() <= Date.now()
            ? 'expired'
            : 'pending',
      workspaceName: invite.workspace_name,
      role: invite.role,
      label: invite.label,
      requiresEmailMatch: Boolean(invite.require_email_match && invite.invited_email),
      requiresVerificationCode: Boolean(invite.verification_code_hash),
      expiresAt: invite.expires_at.toISOString(),
    };
  });

  app.post('/v1/invites/:token/accept/options', inviteRateLimit, async (req, reply) => {
    const rawToken = z.string().min(10).max(200).parse((req.params as { token: string }).token);
    const body = z
      .object({
        displayName: z.string().trim().min(1, 'Please enter your name').max(100),
        email: z.string().trim().toLowerCase().email('Please enter a valid email address').max(160),
        verificationCode: z.string().trim().max(32).optional(),
        turnstileToken: z.string().max(2048).optional(),
      })
      .parse(req.body ?? {});

    if (!(await enforceTurnstile(req, reply, body.turnstileToken, 'invite_signup'))) return;

    const invite = await loadInviteForToken(rawToken);
    if (!invite) {
      return reply.code(404).send({ code: 'INVITE_NOT_FOUND', message: 'Invite link not found.', requestId: req.id });
    }
    const check = validateInviteSecondFactors(invite, {
      email: body.email,
      verificationCode: body.verificationCode,
    });
    if (!check.ok) {
      if (check.code === 'INVALID_VERIFICATION_CODE') {
        const lockedOut = await recordInviteCodeFailure(invite);
        if (lockedOut) {
          return reply.code(410).send({
            code: 'INVITE_REVOKED',
            message: 'Too many invalid verification code attempts. This invite has been revoked.',
            requestId: req.id,
          });
        }
      }
      return reply.code(check.status).send({ code: check.code, message: check.message, requestId: req.id });
    }

    const chosenEmail = body.email.trim().toLowerCase();

    const existing = await pool.query<{ id: string }>(
      'SELECT id FROM users WHERE lower(trim(email)) = $1',
      [chosenEmail],
    );
    if ((existing.rowCount ?? 0) > 0) {
      return reply.code(409).send({
        code: 'ACCOUNT_EXISTS',
        message: 'An account with this email already exists. Sign in with your passkey to accept this invite.',
        requestId: req.id,
      });
    }

    const candidateUserId = crypto.randomUUID();
    const ctx = resolveWebAuthnContext(req);
    const options = await createPasskeyRegistrationOptions(
      { rpID: ctx.rpID, rpName: ctx.rpName, origin: ctx.origin },
      { id: candidateUserId, email: chosenEmail, displayName: body.displayName },
      [],
    );
    const challengeKey = crypto.randomUUID();
    await storeWebAuthnChallenge(challengeKey, {
      intent: 'invite_signup',
      challenge: options.challenge,
      userId: candidateUserId,
      workspaceId: invite.workspace_id,
      inviteId: invite.id,
      inviteRole: invite.role,
      email: chosenEmail,
      displayName: body.displayName,
      rpId: ctx.rpID,
      expectedOrigins: ctx.expectedOrigins,
      expiresAt: Date.now() + 180_000,
    });
    return { challengeKey, options };
  });

  app.post('/v1/invites/:token/accept/verify', inviteRateLimit, async (req, reply) => {
    const rawToken = z.string().min(10).max(200).parse((req.params as { token: string }).token);
    const body = req.body as {
      challengeKey: string;
      response: Parameters<typeof finishPasskeyRegistration>[1];
      label?: string;
    };
    const ch = await consumeWebAuthnChallenge(body.challengeKey);
    if (
      !ch ||
      ch.intent !== 'invite_signup' ||
      !ch.userId ||
      !ch.workspaceId ||
      !ch.inviteId ||
      !ch.email ||
      !ch.displayName ||
      ch.expiresAt < Date.now()
    ) {
      return reply.code(400).send({
        code: 'INVALID_CHALLENGE',
        message: 'Invite verification challenge invalid or expired. Please try again.',
        requestId: req.id,
      });
    }

    const invite = await loadInviteForToken(rawToken);
    if (!invite || invite.id !== ch.inviteId) {
      return reply.code(404).send({ code: 'INVITE_NOT_FOUND', message: 'Invite link mismatch.', requestId: req.id });
    }
    if (invite.revoked_at || invite.consumed_at || invite.expires_at.getTime() <= Date.now()) {
      return reply.code(410).send({ code: 'INVITE_UNAVAILABLE', message: 'Invite is no longer active.', requestId: req.id });
    }

    let verification: Awaited<ReturnType<typeof finishPasskeyRegistration>>;
    try {
      verification = await finishPasskeyRegistration(
        { rpID: ch.rpId, rpName: config.rpName, origin: ch.expectedOrigins },
        body.response,
        ch.challenge,
      );
    } catch (err) {
      return reply.code(400).send({
        code: 'WEBAUTHN_FAILED',
        message: err instanceof Error ? err.message : 'Passkey verification failed',
        requestId: req.id,
      });
    }
    if (!verification.verified || !verification.registrationInfo) {
      return reply.code(400).send({ code: 'WEBAUTHN_FAILED', message: 'Passkey verification failed', requestId: req.id });
    }

    const { credential } = verification.registrationInfo;
    const transports = Array.isArray(body.response?.response?.transports)
      ? body.response.response.transports
      : [];

    const client = await pool.connect();
    try {
      await client.query('BEGIN');
      const lockRes = await client.query<{
        id: string;
        consumed_at: Date | null;
        revoked_at: Date | null;
        expires_at: Date;
      }>(
        `SELECT id, consumed_at, revoked_at, expires_at
         FROM workspace_invites
         WHERE id = $1
         FOR UPDATE`,
        [invite.id],
      );
      const locked = lockRes.rows[0];
      if (!locked || locked.consumed_at || locked.revoked_at || locked.expires_at.getTime() <= Date.now()) {
        await client.query('ROLLBACK');
        return reply.code(410).send({ code: 'INVITE_USED', message: 'Invite already used or expired.', requestId: req.id });
      }

      const existingInTx = await client.query<{ id: string }>(
        'SELECT id FROM users WHERE lower(trim(email)) = lower(trim($1))',
        [ch.email],
      );
      if ((existingInTx.rowCount ?? 0) > 0) {
        await client.query('ROLLBACK');
        return reply.code(409).send({
          code: 'ACCOUNT_EXISTS',
          message: 'An account with this email already exists. Sign in with your passkey to accept this invite.',
          requestId: req.id,
        });
      }

      await client.query(
        `INSERT INTO users (id, email, display_name, role, active_workspace_id)
         VALUES ($1, $2, $3, 'member', $4)`,
        [ch.userId, ch.email.trim().toLowerCase(), ch.displayName, invite.workspace_id],
      );
      await client.query(
        `INSERT INTO webauthn_credentials (user_id, credential_id, public_key, counter, transports, label)
         VALUES ($1, $2, $3, $4, $5::jsonb, $6)`,
        [
          ch.userId,
          credential.id,
          Buffer.from(credential.publicKey),
          credential.counter,
          JSON.stringify(transports),
          body.label ?? 'Passkey',
        ],
      );
      await client.query(
        `INSERT INTO workspace_members (workspace_id, user_id, role)
         VALUES ($1, $2, $3)
         ON CONFLICT (workspace_id, user_id) DO UPDATE SET role = EXCLUDED.role`,
        [invite.workspace_id, ch.userId, invite.role],
      );
      await client.query(
        `UPDATE workspace_invites
         SET consumed_at = now(), consumed_by = $2
         WHERE id = $1 AND consumed_at IS NULL`,
        [invite.id, ch.userId],
      );
      await client.query('COMMIT');
    } catch (err) {
      await client.query('ROLLBACK').catch(() => {});
      throw err;
    } finally {
      client.release();
    }

    const token = await issueHumanSession(ch.userId, { stepUp: true, authMethod: 'passkey' });
    setSessionCookie(reply, token);
    telemetry.capture('user_signed_up', { auth_method: 'invite', role: invite.role });
    return reply.code(201).send({
      verified: true,
      ...(isWebClientRequest(req) ? {} : { token }),
      user: {
        userId: ch.userId,
        email: ch.email,
        displayName: ch.displayName,
      },
      workspace: {
        id: invite.workspace_id,
        slug: invite.workspace_slug,
        name: invite.workspace_name,
      },
    });
  });

  app.post('/v1/invites/:token/accept', inviteRateLimit, async (req, reply) => {
    const human = await requireHuman(pool, req, reply);
    if (!human) return;
    const rawToken = z.string().min(10).max(200).parse((req.params as { token: string }).token);
    const body = z
      .object({
        verificationCode: z.string().trim().max(32).optional(),
      })
      .parse(req.body ?? {});

    const invite = await loadInviteForToken(rawToken);
    if (!invite) {
      return reply.code(404).send({ code: 'INVITE_NOT_FOUND', message: 'Invite link not found.', requestId: req.id });
    }
    // Always validate require_email_match against the authenticated user's real email (never caller-supplied body.email)
    const check = validateInviteSecondFactors(invite, {
      email: human.email,
      verificationCode: body.verificationCode,
    });
    if (!check.ok) {
      if (check.code === 'INVALID_VERIFICATION_CODE') {
        const lockedOut = await recordInviteCodeFailure(invite);
        if (lockedOut) {
          return reply.code(410).send({
            code: 'INVITE_REVOKED',
            message: 'Too many invalid verification code attempts. This invite has been revoked.',
            requestId: req.id,
          });
        }
      }
      return reply.code(check.status).send({ code: check.code, message: check.message, requestId: req.id });
    }

    const alreadyMember = await pool.query(
      'SELECT 1 FROM workspace_members WHERE workspace_id = $1 AND user_id = $2',
      [invite.workspace_id, human.userId],
    );
    if ((alreadyMember.rowCount ?? 0) > 0) {
      return reply.code(409).send({
        code: 'EMAIL_ALREADY_EXISTS',
        message: 'This account already has access.',
        requestId: req.id,
      });
    }

    const client = await pool.connect();
    try {
      await client.query('BEGIN');
      const consumeRes = await client.query(
        `UPDATE workspace_invites
         SET consumed_at = now(), consumed_by = $2
         WHERE id = $1 AND consumed_at IS NULL AND revoked_at IS NULL AND expires_at > now()`,
        [invite.id, human.userId],
      );
      if ((consumeRes.rowCount ?? 0) === 0) {
        await client.query('ROLLBACK');
        return reply.code(410).send({ code: 'INVITE_USED', message: 'Invite already used or expired.', requestId: req.id });
      }
      await client.query(
        `INSERT INTO workspace_members (workspace_id, user_id, role)
         VALUES ($1, $2, $3)
         ON CONFLICT (workspace_id, user_id) DO UPDATE SET role = EXCLUDED.role`,
        [invite.workspace_id, human.userId, invite.role],
      );
      await client.query('COMMIT');
    } catch (err) {
      await client.query('ROLLBACK').catch(() => {});
      throw err;
    } finally {
      client.release();
    }

    return {
      accepted: true,
      workspace: {
        id: invite.workspace_id,
        slug: invite.workspace_slug,
        name: invite.workspace_name,
        role: invite.role,
      },
    };
  });

  app.get('/v1/instance/settings', async (req, reply) => {
    const human = await requireHuman(pool, req, reply);
    if (!human) return;
    if (human.role !== 'owner') {
      return { isInstanceOwner: false };
    }
    const policy = await readInstanceSignupPolicy(pool);
    return {
      isInstanceOwner: true,
      allowPublicSignup: policy.allowPublicSignup,
      allowedSignupEmails: policy.allowedSignupEmails,
      envAdminEmails: policy.envAdminEmails,
      totalUsers: policy.totalUsers,
    };
  });

  app.patch('/v1/instance/settings', async (req, reply) => {
    const human = await requireHuman(pool, req, reply);
    if (!human) return;
    if (human.role !== 'owner') {
      return reply.code(403).send({
        code: 'FORBIDDEN',
        message: 'Only the instance owner can update signup policy.',
        requestId: req.id,
      });
    }
    const body = z
      .object({
        allowPublicSignup: z.boolean().optional(),
        allowedSignupEmails: z.array(z.string().trim().toLowerCase().email()).max(50).optional(),
      })
      .parse(req.body ?? {});

    const current = await readInstanceSignupPolicy(pool);
    const nextAllowPublic = body.allowPublicSignup ?? current.allowPublicSignup;
    const nextEmails = body.allowedSignupEmails
      ? Array.from(new Set(body.allowedSignupEmails.map((e) => e.trim().toLowerCase()).filter(Boolean)))
      : current.allowedSignupEmails;

    await pool.query(
      `INSERT INTO instance_settings (id, allow_public_signup, allowed_signup_emails, updated_by, updated_at)
       VALUES (1, $1, $2::jsonb, $3, now())
       ON CONFLICT (id) DO UPDATE SET
         allow_public_signup = EXCLUDED.allow_public_signup,
         allowed_signup_emails = EXCLUDED.allowed_signup_emails,
         updated_by = EXCLUDED.updated_by,
         updated_at = now()`,
      [nextAllowPublic, JSON.stringify(nextEmails), human.userId],
    );

    const updated = await readInstanceSignupPolicy(pool);
    return {
      isInstanceOwner: true,
      allowPublicSignup: updated.allowPublicSignup,
      allowedSignupEmails: updated.allowedSignupEmails,
      envAdminEmails: updated.envAdminEmails,
      totalUsers: updated.totalUsers,
    };
  });

  app.post('/v1/auth/logout', async (req, reply) => {
    const human = await authenticateHuman(pool, req);
    if (human) {
      await pool.query('UPDATE human_sessions SET revoked_at = now() WHERE id = $1', [human.sessionId]);
    }
    reply.clearCookie('glassgate_session', {
      path: '/',
      httpOnly: true,
      sameSite: 'lax',
      secure: isSecureCookie,
    });
    return { loggedOut: true };
  });

  app.post('/v1/auth/sessions/revoke', async (req, reply) => {
    const human = await requireHuman(pool, req, reply);
    if (!human) return;
    await pool.query('UPDATE human_sessions SET revoked_at = now() WHERE user_id = $1 AND id <> $2', [
      human.userId,
      human.sessionId,
    ]);
    return { revokedOthers: true };
  });

  // Workspace deletion challenge & full cascading purge (with Passkey / Recovery Code verification)
  app.post('/v1/workspaces/:id/delete-challenge', async (req, reply) => {
    const human = await requireHuman(pool, req, reply);
    if (!human) return;
    const workspaceId = UuidSchema.parse((req.params as { id: string }).id);
    if (!(await requireWorkspaceAccess(pool, human.userId, workspaceId, reply, req.id))) return;

    const wsRes = await pool.query<{ id: string; name: string; role: string }>(
      `SELECT w.id, w.name, wm.role
       FROM workspaces w
       JOIN workspace_members wm ON wm.workspace_id = w.id
       WHERE w.id = $1 AND wm.user_id = $2`,
      [workspaceId, human.userId],
    );
    const ws = wsRes.rows[0];
    if (!ws) {
      return reply.code(404).send({ code: 'NOT_FOUND', message: 'Workspace not found', requestId: req.id });
    }
    if (ws.role !== 'owner') {
      return reply.code(403).send({
        code: 'FORBIDDEN',
        message: 'Only owners can delete this workspace.',
        requestId: req.id,
      });
    }

    const totalRes = await pool.query<{ cnt: string }>(
      'SELECT COUNT(*)::text AS cnt FROM workspace_members WHERE user_id = $1',
      [human.userId],
    );
    const totalSpaces = Number(totalRes.rows[0]?.cnt ?? 0);
    if (totalSpaces <= 1) {
      return {
        canDelete: false,
        reason: 'Create another workspace before deleting this one.',
        workspaceName: ws.name,
      };
    }

    const counts = await withWorkspaceTransaction(
      pool,
      workspaceId,
      async (client) => {
        const co = await client.query<{ c: string }>(
          "SELECT COUNT(*)::text AS c FROM connections WHERE workspace_id = $1 AND status = 'active'",
          [workspaceId],
        );
        const ag = await client.query<{ c: string }>(
          'SELECT COUNT(*)::text AS c FROM agents WHERE workspace_id = $1 AND revoked_at IS NULL',
          [workspaceId],
        );
        const mem = await client.query<{ c: string }>(
          'SELECT COUNT(*)::text AS c FROM memories WHERE workspace_id = $1 AND deleted_at IS NULL',
          [workspaceId],
        );
        const sk = await client.query<{ c: string }>(
          'SELECT COUNT(*)::text AS c FROM skills WHERE workspace_id = $1',
          [workspaceId],
        );
        const dv = await client.query<{ c: string }>(
          "SELECT COUNT(*)::text AS c FROM devices WHERE workspace_id = $1 AND status = 'active'",
          [workspaceId],
        );
        const ap = await client.query<{ c: string }>(
          'SELECT COUNT(*)::text AS c FROM approvals WHERE workspace_id = $1',
          [workspaceId],
        );
        const mb = await client.query<{ c: string }>(
          'SELECT COUNT(*)::text AS c FROM workspace_members WHERE workspace_id = $1',
          [workspaceId],
        );
        return {
          connections: Number(co.rows[0]?.c ?? 0),
          agents: Number(ag.rows[0]?.c ?? 0),
          memories: Number(mem.rows[0]?.c ?? 0),
          skills: Number(sk.rows[0]?.c ?? 0),
          devices: Number(dv.rows[0]?.c ?? 0),
          approvals: Number(ap.rows[0]?.c ?? 0),
          members: Number(mb.rows[0]?.c ?? 0),
        };
      },
      { role: 'glassgate_app' },
    );

    const [credsRes, recRes] = await Promise.all([
      pool.query<{ credential_id: string }>(
        'SELECT credential_id FROM webauthn_credentials WHERE user_id = $1 AND revoked_at IS NULL',
        [human.userId],
      ),
      pool.query<{ cnt: string }>(
        'SELECT COUNT(*)::text AS cnt FROM recovery_codes WHERE user_id = $1 AND used_at IS NULL',
        [human.userId],
      ),
    ]);

    const hasPasskey = (credsRes.rowCount ?? 0) > 0;
    const hasRecoveryCodes = Number(recRes.rows[0]?.cnt ?? 0) > 0;

    if (hasPasskey) {
      const ctx = resolveWebAuthnContext(req);
      const options = await createPasskeyAuthOptions(
        { rpID: ctx.rpID, rpName: ctx.rpName, origin: ctx.origin },
        credsRes.rows.map((r) => r.credential_id),
      );
      const challengeKey = crypto.randomUUID();
      await storeWebAuthnChallenge(challengeKey, {
        intent: 'delete_workspace',
        challenge: options.challenge,
        userId: human.userId,
        workspaceId,
        rpId: ctx.rpID,
        expectedOrigins: ctx.expectedOrigins,
        expiresAt: Date.now() + 180_000,
      });
      return {
        canDelete: true,
        workspaceName: ws.name,
        counts,
        hasPasskey: true,
        hasRecoveryCodes,
        canUseDevConfirm: false,
        challengeKey,
        options,
      };
    }

    return {
      canDelete: true,
      workspaceName: ws.name,
      counts,
      hasPasskey: false,
      hasRecoveryCodes,
      canUseDevConfirm: config.allowDevAuth && human.authMethod !== 'device_enroll',
    };
  });

  app.delete('/v1/workspaces/:id', async (req, reply) => {
    const human = await requireHuman(pool, req, reply);
    if (!human) return;
    const workspaceId = UuidSchema.parse((req.params as { id: string }).id);
    if (!(await requireWorkspaceAccess(pool, human.userId, workspaceId, reply, req.id))) return;

    const body = z
      .object({
        confirmName: z.string().min(1).max(120),
        passkey: z
          .object({
            challengeKey: z.string().min(1),
            response: z.unknown(),
          })
          .optional(),
        recoveryCode: z.string().min(4).max(64).optional(),
        devConfirm: z.boolean().optional(),
      })
      .parse(req.body ?? {});

    const wsRes = await pool.query<{ id: string; name: string; role: string }>(
      `SELECT w.id, w.name, wm.role
       FROM workspaces w
       JOIN workspace_members wm ON wm.workspace_id = w.id
       WHERE w.id = $1 AND wm.user_id = $2`,
      [workspaceId, human.userId],
    );
    const ws = wsRes.rows[0];
    if (!ws) {
      return reply.code(404).send({ code: 'NOT_FOUND', message: 'Workspace not found', requestId: req.id });
    }
    if (ws.role !== 'owner') {
      return reply.code(403).send({
        code: 'FORBIDDEN',
        message: 'Only owners can delete this workspace.',
        requestId: req.id,
      });
    }

    if (body.confirmName.trim() !== ws.name.trim()) {
      return reply.code(400).send({
        code: 'NAME_MISMATCH',
        message: `Type "${ws.name}" exactly to confirm deletion.`,
        requestId: req.id,
      });
    }

    const totalRes = await pool.query<{ cnt: string }>(
      'SELECT COUNT(*)::text AS cnt FROM workspace_members WHERE user_id = $1',
      [human.userId],
    );
    if (Number(totalRes.rows[0]?.cnt ?? 0) <= 1) {
      return reply.code(400).send({
        code: 'LAST_WORKSPACE',
        message: 'Create another workspace before deleting this one.',
        requestId: req.id,
      });
    }

    // Verify Passkey assertion, backup recovery code, or dev confirmation (only when 0 passkeys enrolled)
    let recoveryCodeHashToConsume: string | null = null;
    if (body.passkey) {
      const ch = await consumeWebAuthnChallenge(body.passkey.challengeKey);
      if (
        !ch ||
        ch.intent !== 'delete_workspace' ||
        ch.userId !== human.userId ||
        ch.workspaceId !== workspaceId ||
        ch.expiresAt < Date.now()
      ) {
        return reply.code(400).send({
          code: 'INVALID_CHALLENGE',
          message: 'Passkey verification expired. Please try again.',
          requestId: req.id,
        });
      }
      const authResp = body.passkey.response as Parameters<typeof finishPasskeyAuth>[1];
      const credRes = await pool.query<{
        user_id: string;
        credential_id: string;
        public_key: Buffer;
        counter: string;
      }>(
        'SELECT user_id, credential_id, public_key, counter FROM webauthn_credentials WHERE credential_id = $1 AND user_id = $2 AND revoked_at IS NULL',
        [authResp.id, human.userId],
      );
      const cred = credRes.rows[0];
      if (!cred) {
        return reply.code(401).send({ code: 'UNKNOWN_CREDENTIAL', message: 'Passkey not found', requestId: req.id });
      }
      let verification: Awaited<ReturnType<typeof finishPasskeyAuth>>;
      try {
        verification = await finishPasskeyAuth(
          { rpID: ch.rpId, rpName: config.rpName, origin: ch.expectedOrigins },
          authResp,
          ch.challenge,
          { id: cred.credential_id, publicKey: cred.public_key, counter: Number(cred.counter) },
        );
      } catch (err) {
        return reply.code(401).send({
          code: 'WEBAUTHN_FAILED',
          message: err instanceof Error ? err.message : 'Passkey verification failed',
          requestId: req.id,
        });
      }
      if (!verification.verified) {
        return reply.code(401).send({ code: 'WEBAUTHN_FAILED', message: 'Passkey verification failed', requestId: req.id });
      }
      await pool.query('UPDATE webauthn_credentials SET counter = $1 WHERE credential_id = $2', [
        verification.authenticationInfo.newCounter,
        cred.credential_id,
      ]);
    } else if (body.recoveryCode) {
      recoveryCodeHashToConsume = hashToken(body.recoveryCode.trim().toUpperCase());
    } else if (config.allowDevAuth && body.devConfirm && human.authMethod !== 'device_enroll') {
      const credsRes = await pool.query<{ id: string }>(
        'SELECT id FROM webauthn_credentials WHERE user_id = $1 AND revoked_at IS NULL LIMIT 1',
        [human.userId],
      );
      if ((credsRes.rowCount ?? 0) > 0) {
        return reply.code(403).send({
          code: 'PASSKEY_REQUIRED',
          message: 'Please verify with your passkey or a backup recovery code to delete this workspace.',
          requestId: req.id,
        });
      }
    } else {
      return reply.code(403).send({
        code: 'STEP_UP_REQUIRED',
        message: 'Passkey or backup recovery code verification is required to delete this workspace.',
        requestId: req.id,
      });
    }

    // Complete transactional purge of every row belonging to this space
    const client = await pool.connect();
    try {
      await client.query('BEGIN');
      if (recoveryCodeHashToConsume) {
        const recConsume = await client.query<{ id: string }>(
          `UPDATE recovery_codes
           SET used_at = now()
           WHERE user_id = $1 AND code_hash = $2 AND used_at IS NULL
           RETURNING id`,
          [human.userId, recoveryCodeHashToConsume],
        );
        if ((recConsume.rowCount ?? 0) === 0) {
          await client.query('ROLLBACK');
          return reply.code(401).send({
            code: 'INVALID_RECOVERY_CODE',
            message: 'Invalid or already used backup recovery code.',
            requestId: req.id,
          });
        }
      }

      const workspaceTables = [
        'receipt_resources',
        'access_receipts',
        'approval_proofs',
        'execution_grants',
        'approvals',
        'invocations',
        'outbox_events',
        'jobs',
        'audit_events',
        'revocation_events',
        'memory_embeddings',
        'memory_versions',
        'memories',
        'skill_assets',
        'skill_versions',
        'skills',
        'resources',
        'tools',
        'credential_refs',
        'upstream_oauth_states',
        'connections',
        'oauth_auth_codes',
        'oauth_clients',
        'agent_sessions',
        'agents',
        'permission_profiles',
        'policy_versions',
        'policies',
        'push_subscriptions',
        'device_workspace_bindings',
        'device_keys',
        'pairing_challenges',
        'devices',
        'workspace_members',
      ];
      for (const table of workspaceTables) {
        await client.query(`DELETE FROM ${table} WHERE workspace_id = $1`, [workspaceId]);
      }
      await client.query('DELETE FROM workspaces WHERE id = $1', [workspaceId]);
      await client.query('COMMIT');
    } catch (err) {
      await client.query('ROLLBACK').catch(() => {});
      throw err;
    } finally {
      client.release();
    }

    return { deleted: true, workspaceId };
  });
}
