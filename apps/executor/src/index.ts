import Fastify from 'fastify';
import { z } from 'zod';
import { createPgPool, withWorkspaceTransaction } from '@glassgate/database';
import {
  CredentialEndpointMismatchError,
  RootKeyring,
  SecretHandle,
  decryptEnvelopeSecret,
  encryptEnvelopeSecret,
  loadExecutorAuthTokenFromEnv,
  loadRootKeyringFromEnv,
  normalizeAllowedHosts,
  parseRootKeyring,
  rewrapEnvelopeSecret,
  validateExecutorAuthToken,
  verifyExecutorRequest,
} from '@glassgate/credentials';
import { consumeSingleUseGrant } from '@glassgate/approvals';
import {
  CONNECTOR_CATALOG,
  MAX_MCP_TOOL_TIMEOUT_MS,
  MIN_MCP_TOOL_TIMEOUT_MS,
  UpstreamInsufficientScopeError,
  UpstreamUnauthorizedError,
  WebhookCallbackError,
  discoverMcpGatewaySnapshot,
  executeBuiltInRestMcpTool,
  executeGitHubOperation,
  getBuiltInRestToolsForUrl,
  getFederatedMcpPrompt,
  httpRequest,
  invokeFederatedMcpTool,
  isBuiltInRestMcpUrl,
  parseMcpToolTimeoutMs,
  readFederatedMcpResource,
  redactSensitiveOutput,
  sendSignedWebhookVerification,
  validateOutboundUrl,
} from '@glassgate/integrations';
import {
  deleteEventSubscriptionSecret,
  runEventDeliverySweep,
  sealEventSubscriptionSecret,
} from './events-dispatcher.js';
import { TelemetryClient, resolveTelemetryConfig } from '@glassgate/telemetry';
import { CloudflareClefModelSchema, UuidSchema, getGlassgateBuildInfo } from '@glassgate/contracts';

/**
 * Hardcoded allowlist of upstream OAuth client-secret env vars mapped to their
 * permitted token-endpoint hostnames. Prevents arbitrary process.env exfiltration
 * (e.g., GLASSGATE_ROOT_WRAPPING_KEY or DATABASE_URL) via /internal/oauth/exchange.
 */
const ALLOWED_OAUTH_ENV_SECRET_HOSTS: ReadonlyMap<string, readonly string[]> = (() => {
  const byKey = new Map<string, Set<string>>();
  for (const item of CONNECTOR_CATALOG) {
    if (!item.envClientSecretKey) continue;
    const hosts = byKey.get(item.envClientSecretKey) ?? new Set<string>();
    if (item.oauthTokenUrl) {
      try {
        hosts.add(new URL(item.oauthTokenUrl).hostname.toLowerCase());
      } catch {
        // ignore invalid catalog URL
      }
    } else if (Array.isArray(item.defaultAllowedHosts)) {
      for (const h of item.defaultAllowedHosts) {
        hosts.add(h.toLowerCase());
      }
    }
    byKey.set(item.envClientSecretKey, hosts);
  }
  const extraOAuthHosts: Record<string, string[]> = {
    FIGMA_OAUTH_CLIENT_SECRET: ['www.figma.com'],
    DROPBOX_OAUTH_CLIENT_SECRET: ['www.dropbox.com'],
    VERCEL_OAUTH_CLIENT_SECRET: ['vercel.com'],
  };
  for (const [key, extras] of Object.entries(extraOAuthHosts)) {
    const hosts = byKey.get(key);
    if (hosts) {
      for (const h of extras) hosts.add(h);
    }
  }
  const frozen = new Map<string, readonly string[]>();
  for (const [key, set] of byKey.entries()) {
    frozen.set(key, Object.freeze(normalizeAllowedHosts(Array.from(set))));
  }
  return frozen;
})();

function isLoopbackHost(host: string): boolean {
  const clean = host.trim().toLowerCase().replace(/^\[|\]$/g, '');
  return clean === '127.0.0.1' || clean === 'localhost' || clean === '::1';
}

/**
 * Isolated Privileged Executor Service.
 * Only this process holds GLASSGATE_ROOT_WRAPPING_KEY (or GLASSGATE_ROOT_WRAPPING_KEYS / _FILE)
 * and runs under the glassgate_executor DB role with access to secret ciphertext tables.
 * Never exposed on public ingress; every /internal/* route requires HMAC-SHA256 authentication.
 */
export function buildExecutorApp(options?: {
  keyring?: RootKeyring;
  rootWrappingKey?: string;
  rootWrappingKeys?: string;
  executorAuthToken?: string;
  databaseUrl?: string;
  firewallFetchImpl?: typeof fetch;
  telemetry?: TelemetryClient;
  allowLocalMcp?: boolean;
}) {
  const isProduction = process.env.NODE_ENV === 'production';
  const allowLocalMcp =
    options?.allowLocalMcp ?? (process.env.GLASSGATE_ALLOW_LOCAL_MCP === 'true' || !isProduction);
  const canUseInsecureLocal = (requested?: boolean) => allowLocalMcp && Boolean(requested);
  const pool = createPgPool(options?.databaseUrl);

  let keyring: RootKeyring | undefined;
  let ownsKeyring = false;
  if (options?.keyring) {
    keyring = options.keyring;
  } else if (options?.rootWrappingKeys || options?.rootWrappingKey) {
    keyring = parseRootKeyring({
      singleKey: options.rootWrappingKey,
      versionedKeys: options.rootWrappingKeys,
    });
    ownsKeyring = true;
  } else {
    keyring = loadRootKeyringFromEnv();
    ownsKeyring = Boolean(keyring);
  }

  if (isProduction && !keyring) {
    throw new Error(
      'GLASSGATE_ROOT_WRAPPING_KEY (or GLASSGATE_ROOT_WRAPPING_KEYS / _FILE) is required in apps/executor when NODE_ENV=production.',
    );
  }

  const executorAuthToken = options?.executorAuthToken
    ? validateExecutorAuthToken(options.executorAuthToken)
    : loadExecutorAuthTokenFromEnv();

  if (isProduction && !executorAuthToken) {
    if (ownsKeyring) keyring?.dispose();
    throw new Error(
      'GLASSGATE_EXECUTOR_AUTH_TOKEN (or GLASSGATE_EXECUTOR_AUTH_TOKEN_FILE) is required in apps/executor when NODE_ENV=production.',
    );
  }

  const firewallFetch = options?.firewallFetchImpl ?? fetch;
  const telemetry =
    options?.telemetry ??
    new TelemetryClient({
      config: resolveTelemetryConfig({ service: 'glassgate-executor' }),
    });

  const defaultMcpToolTimeoutMs = parseMcpToolTimeoutMs(process.env.GLASSGATE_MCP_TOOL_TIMEOUT_MS);

  const app = Fastify({
    requestTimeout: Math.max(300_000, MAX_MCP_TOOL_TIMEOUT_MS + 30_000),
    logger: {
      level: process.env.LOG_LEVEL ?? 'info',
      redact: [
        'req.body.plaintext',
        'req.body.apiToken',
        'req.body.clientSecret',
        'req.body.secret',
        'req.body.code',
        'req.body.codeVerifier',
        'req.headers.authorization',
        'req.headers["x-glassgate-executor-signature"]',
      ],
    },
  });

  const rawBodyByRequest = new WeakMap<object, Buffer>();
  app.removeContentTypeParser('application/json');
  app.addContentTypeParser('application/json', { parseAs: 'buffer' }, (req, payload, done) => {
    const buf = Buffer.isBuffer(payload) ? payload : Buffer.from(payload);
    rawBodyByRequest.set(req, buf);
    if (buf.length === 0) {
      done(null, undefined);
      return;
    }
    try {
      done(null, JSON.parse(buf.toString('utf8')));
    } catch (err) {
      const parseErr = err instanceof Error ? err : new Error('Invalid JSON body');
      (parseErr as Error & { statusCode?: number }).statusCode = 400;
      done(parseErr, undefined);
    }
  });

  app.addHook('preValidation', async (req, reply) => {
    const pathOnly = req.url.split('?')[0] ?? req.url;
    if (!pathOnly.startsWith('/internal/')) return;
    if (!executorAuthToken) return;

    const rawBody = rawBodyByRequest.get(req) ?? Buffer.alloc(0);
    const verified = verifyExecutorRequest({
      token: executorAuthToken,
      method: req.method,
      path: req.url,
      body: rawBody,
      headers: req.headers,
    });
    if (!verified.ok) {
      return reply.code(401).send({
        code: 'EXECUTOR_UNAUTHORIZED',
        message: verified.reason,
      });
    }
  });

  app.addHook('onClose', async () => {
    if (ownsKeyring) {
      keyring?.dispose();
    }
    await telemetry.shutdown();
  });

  function parseExpiresInSeconds(raw: unknown): number | undefined {
    if (typeof raw === 'number' && Number.isFinite(raw) && raw > 0) return raw;
    if (typeof raw === 'string' && /^\d+(?:\.\d+)?$/.test(raw.trim())) {
      const n = Number(raw.trim());
      if (Number.isFinite(n) && n > 0) return n;
    }
    return undefined;
  }

  async function postOAuthTokenForm(opts: {
    tokenEndpoint: string;
    formParams: Record<string, string>;
    clientId: string;
    clientSecret?: string;
    authMethod?: string;
    timeoutMs?: number;
  }): Promise<{
    res: Awaited<ReturnType<typeof httpRequest>>;
    usedAuthMethod: string;
  }> {
    const preferred = opts.authMethod ?? 'client_secret_post';
    const send = async (method: string) => {
      const form = new URLSearchParams(opts.formParams);
      const headers: Record<string, string> = {
        'Content-Type': 'application/x-www-form-urlencoded',
        Accept: 'application/json',
      };
      if (method === 'client_secret_basic' && opts.clientSecret) {
        const basic = Buffer.from(
          `${encodeURIComponent(opts.clientId)}:${encodeURIComponent(opts.clientSecret)}`,
          'utf8',
        ).toString('base64');
        headers.Authorization = `Basic ${basic}`;
      } else {
        form.set('client_id', opts.clientId);
        if (opts.clientSecret) {
          form.set('client_secret', opts.clientSecret);
        }
      }
      return httpRequest(opts.tokenEndpoint, {
        method: 'POST',
        headers,
        body: form.toString(),
        timeoutMs: opts.timeoutMs ?? 12_000,
      });
    };

    const first = await send(preferred);
    if (
      first.status >= 400 &&
      first.status < 500 &&
      opts.clientSecret &&
      preferred !== 'client_secret_basic' &&
      /invalid_client|client_secret_basic|unauthorized/i.test(first.body)
    ) {
      const second = await send('client_secret_basic');
      if (second.status >= 200 && second.status < 300) {
        return { res: second, usedAuthMethod: 'client_secret_basic' };
      }
    }
    return { res: first, usedAuthMethod: preferred };
  }

  const inflightRefreshes = new Map<string, Promise<string>>();

  async function resolveSealedSecretHandle(params: {
    workspaceId: string;
    credentialRefId?: string;
    providerLabel: string;
    parseAccessTokenJson?: boolean;
    forceRefresh?: boolean;
    allowInsecureLocal?: boolean;
  }): Promise<SecretHandle | undefined> {
    if (!params.credentialRefId) return undefined;
    if (!keyring) {
      throw Object.assign(new Error('GLASSGATE_ROOT_WRAPPING_KEY is not configured in apps/executor.'), {
        statusCode: 503,
        code: 'ROOT_KEY_UNCONFIGURED',
      });
    }

    const row = await withWorkspaceTransaction(pool, params.workspaceId, async (client) => {
      const res = await client.query<{
        key_version: number;
        wrapped_dek: Buffer;
        dek_nonce: Buffer;
        ciphertext: Buffer;
        data_nonce: Buffer;
        auth_tag: Buffer;
        allowed_hosts: string[] | null;
      }>(
        `SELECT ec.key_version, ec.wrapped_dek, ec.dek_nonce, ec.ciphertext, ec.data_nonce, ec.auth_tag, ec.allowed_hosts
         FROM encrypted_credentials ec
         JOIN credential_refs cr
           ON cr.id = ec.credential_ref_id AND cr.workspace_id = ec.workspace_id
         JOIN connections c
           ON c.id = cr.connection_id AND c.workspace_id = cr.workspace_id
         WHERE ec.credential_ref_id = $1
           AND ec.workspace_id = $2
           AND cr.revoked_at IS NULL
           AND c.revoked_at IS NULL
           AND c.status <> 'revoked'`,
        [params.credentialRefId, params.workspaceId],
      );
      return res.rows[0];
    }, { role: 'glassgate_executor' });

    if (!row) return undefined;

    const pinnedHosts = Array.isArray(row.allowed_hosts) ? row.allowed_hosts : [];
    const plain = decryptEnvelopeSecret({
      keyring,
      workspaceId: params.workspaceId,
      credentialRefId: params.credentialRefId,
      allowedHosts: pinnedHosts,
      envelope: {
        keyVersion: row.key_version,
        wrappedDek: row.wrapped_dek,
        dekNonce: row.dek_nonce,
        ciphertext: row.ciphertext,
        dataNonce: row.data_nonce,
        authTag: row.auth_tag,
        allowedHosts: pinnedHosts,
      },
    });

    let tokenValue = plain;
    if (params.parseAccessTokenJson) {
      type ParsedOAuthSecretPayload = {
        access_token?: string;
        refresh_token?: string;
        token_endpoint?: string;
        client_id?: string;
        client_secret?: string;
        token_endpoint_auth_method?: string;
        resource?: string;
        expires_at?: number;
      };
      let parsed: ParsedOAuthSecretPayload | null = null;
      try {
        parsed = JSON.parse(plain) as ParsedOAuthSecretPayload;
      } catch {
        parsed = null;
      }
      if (parsed && typeof parsed === 'object') {
        if (typeof parsed.access_token === 'string' && parsed.access_token.length > 0) {
          tokenValue = parsed.access_token;
        }
        const isExpiring =
          typeof parsed.expires_at === 'number' && Date.now() >= parsed.expires_at - 60_000;
        const shouldRefresh = Boolean(params.forceRefresh || isExpiring);
        if (shouldRefresh) {
          if (!parsed.refresh_token || !parsed.token_endpoint || !parsed.client_id) {
            if (params.forceRefresh) {
              throw new UpstreamUnauthorizedError(
                'Upstream session expired and has no refresh token. Reconnect this app in Glassgate.',
              );
            }
          } else {
            const refreshKey = `${params.workspaceId}:${params.credentialRefId}`;
            let refreshPromise = inflightRefreshes.get(refreshKey);
            if (!refreshPromise) {
              const p = parsed;
              refreshPromise = (async () => {
                const parsedUrl = new URL(p.token_endpoint!);
                const isLocal =
                  canUseInsecureLocal(params.allowInsecureLocal) &&
                  parsedUrl.protocol === 'http:' &&
                  (parsedUrl.hostname === '127.0.0.1' || parsedUrl.hostname === 'localhost');
                if (!isLocal) {
                  await validateOutboundUrl(p.token_endpoint!);
                }
                const { res: refRes, usedAuthMethod } = await postOAuthTokenForm({
                  tokenEndpoint: p.token_endpoint!,
                  formParams: {
                    grant_type: 'refresh_token',
                    refresh_token: p.refresh_token!,
                    ...(p.resource ? { resource: p.resource } : {}),
                  },
                  clientId: p.client_id!,
                  clientSecret: p.client_secret,
                  authMethod: p.token_endpoint_auth_method,
                  timeoutMs: 12_000,
                });
                if (refRes.status < 200 || refRes.status >= 300) {
                  throw new UpstreamUnauthorizedError(
                    `Upstream OAuth token refresh failed (HTTP ${refRes.status}). Reconnect this app in Glassgate.`,
                  );
                }
                const refJson = JSON.parse(refRes.body) as {
                  access_token?: string;
                  refresh_token?: string;
                  expires_in?: unknown;
                };
                if (!refJson.access_token) {
                  throw new UpstreamUnauthorizedError(
                    'Upstream OAuth token refresh did not return an access token. Reconnect this app in Glassgate.',
                  );
                }
                const expiresInSec = parseExpiresInSeconds(refJson.expires_in);
                const updatedPayload = JSON.stringify({
                  ...p,
                  access_token: refJson.access_token,
                  refresh_token: refJson.refresh_token ?? p.refresh_token,
                  token_endpoint_auth_method: usedAuthMethod,
                  expires_at:
                    expiresInSec !== undefined
                      ? Date.now() + expiresInSec * 1000
                      : p.expires_at,
                });
                const updatedEnv = encryptEnvelopeSecret({
                  keyring,
                  workspaceId: params.workspaceId,
                  credentialRefId: params.credentialRefId!,
                  plaintext: updatedPayload,
                  allowedHosts: pinnedHosts,
                });
                await withWorkspaceTransaction(pool, params.workspaceId, async (client) => {
                  await client.query(
                    `UPDATE encrypted_credentials
                     SET key_version = $2, wrapped_dek = $3, dek_nonce = $4, ciphertext = $5, data_nonce = $6, auth_tag = $7
                     WHERE credential_ref_id = $1 AND workspace_id = $8`,
                    [
                      params.credentialRefId,
                      updatedEnv.keyVersion,
                      updatedEnv.wrappedDek,
                      updatedEnv.dekNonce,
                      updatedEnv.ciphertext,
                      updatedEnv.dataNonce,
                      updatedEnv.authTag,
                      params.workspaceId,
                    ],
                  );
                }, { role: 'glassgate_executor' });
                return refJson.access_token;
              })().finally(() => {
                inflightRefreshes.delete(refreshKey);
              });
              inflightRefreshes.set(refreshKey, refreshPromise);
            }
            try {
              tokenValue = await refreshPromise;
            } catch (refreshErr) {
              if (params.forceRefresh) {
                throw refreshErr instanceof UpstreamUnauthorizedError
                  ? refreshErr
                  : new UpstreamUnauthorizedError(
                      refreshErr instanceof Error
                        ? refreshErr.message
                        : 'Upstream OAuth token refresh failed. Reconnect this app in Glassgate.',
                    );
              }
              // On proactive pre-expiry refresh, fall back to existing token so transient issues still retry on 401
            }
          }
        }
      }
    }

    return new SecretHandle(tokenValue, {
      provider: params.providerLabel,
      alias: params.credentialRefId,
      allowedHosts: pinnedHosts,
    });
  }

  app.get('/healthz', async () => {
    const buildInfo = getGlassgateBuildInfo();
    return {
      status: 'ok',
      service: 'glassgate-executor',
      version: buildInfo.version,
      keyVersion: keyring?.activeVersion ?? null,
      keyCount: keyring?.versions().length ?? 0,
      authRequired: Boolean(executorAuthToken),
      ...(buildInfo.commitSha ? { commitSha: buildInfo.commitSha } : {}),
    };
  });

  app.post('/internal/credentials/seal', async (req, reply) => {
    if (!keyring) {
      return reply.code(503).send({
        code: 'ROOT_KEY_UNCONFIGURED',
        message: 'GLASSGATE_ROOT_WRAPPING_KEY is not configured in apps/executor.',
      });
    }
    const body = z.object({
      workspaceId: UuidSchema,
      credentialRefId: UuidSchema,
      plaintext: z.string().min(1),
      allowedHosts: z.array(z.string().min(1)).optional(),
    }).parse(req.body);

    const canonicalHosts = normalizeAllowedHosts(body.allowedHosts);
    const env = encryptEnvelopeSecret({
      keyring,
      workspaceId: body.workspaceId,
      credentialRefId: body.credentialRefId,
      plaintext: body.plaintext,
      allowedHosts: canonicalHosts,
    });

    await withWorkspaceTransaction(pool, body.workspaceId, async (client) => {
      await client.query(
        `INSERT INTO encrypted_credentials (
           workspace_id, credential_ref_id, key_version, wrapped_dek, dek_nonce, ciphertext, data_nonce, auth_tag, allowed_hosts
         ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9::jsonb)
         ON CONFLICT (credential_ref_id) DO UPDATE SET
           key_version = EXCLUDED.key_version,
           wrapped_dek = EXCLUDED.wrapped_dek,
           dek_nonce = EXCLUDED.dek_nonce,
           ciphertext = EXCLUDED.ciphertext,
           data_nonce = EXCLUDED.data_nonce,
           auth_tag = EXCLUDED.auth_tag,
           allowed_hosts = EXCLUDED.allowed_hosts`,
        [
          body.workspaceId,
          body.credentialRefId,
          env.keyVersion,
          env.wrappedDek,
          env.dekNonce,
          env.ciphertext,
          env.dataNonce,
          env.authTag,
          JSON.stringify(canonicalHosts),
        ],
      );
    }, { role: 'glassgate_executor' });

    telemetry.capture('executor_credential_sealed', { kind: 'connection' });
    return { sealed: true, keyVersion: env.keyVersion, allowedHosts: canonicalHosts };
  });

  /**
   * Zero-downtime root key rotation for a workspace: re-wraps all rows in
   * encrypted_credentials, workspace_oauth_app_secrets, and workspace_firewall_secrets
   * from older key versions to keyring.activeVersion with fresh DEKs and nonces.
   */
  app.post('/internal/credentials/rewrap', async (req, reply) => {
    if (!keyring) {
      return reply.code(503).send({
        code: 'ROOT_KEY_UNCONFIGURED',
        message: 'GLASSGATE_ROOT_WRAPPING_KEY is not configured in apps/executor.',
      });
    }
    const body = z.object({
      workspaceId: UuidSchema,
      force: z.boolean().optional(),
    }).parse(req.body);

    const activeKeyring = keyring;
    const rotated = { credentials: 0, oauthAppSecrets: 0, firewallSecrets: 0 };
    const skipped = { credentials: 0, oauthAppSecrets: 0, firewallSecrets: 0 };

    await withWorkspaceTransaction(pool, body.workspaceId, async (client) => {
      const credRows = await client.query<{
        credential_ref_id: string;
        key_version: number;
        wrapped_dek: Buffer;
        dek_nonce: Buffer;
        ciphertext: Buffer;
        data_nonce: Buffer;
        auth_tag: Buffer;
        allowed_hosts: string[] | null;
      }>(
        `SELECT credential_ref_id, key_version, wrapped_dek, dek_nonce, ciphertext, data_nonce, auth_tag, allowed_hosts
         FROM encrypted_credentials
         WHERE workspace_id = $1
         FOR UPDATE`,
        [body.workspaceId],
      );
      for (const row of credRows.rows) {
        const hosts = Array.isArray(row.allowed_hosts) ? row.allowed_hosts : [];
        const res = rewrapEnvelopeSecret({
          keyring: activeKeyring,
          workspaceId: body.workspaceId,
          credentialRefId: row.credential_ref_id,
          allowedHosts: hosts,
          force: body.force,
          envelope: {
            keyVersion: row.key_version,
            wrappedDek: row.wrapped_dek,
            dekNonce: row.dek_nonce,
            ciphertext: row.ciphertext,
            dataNonce: row.data_nonce,
            authTag: row.auth_tag,
            allowedHosts: hosts,
          },
        });
        if (!res.rotated) {
          skipped.credentials++;
          continue;
        }
        await client.query(
          `UPDATE encrypted_credentials
           SET key_version = $2, wrapped_dek = $3, dek_nonce = $4, ciphertext = $5, data_nonce = $6, auth_tag = $7
           WHERE credential_ref_id = $1 AND workspace_id = $8`,
          [
            row.credential_ref_id,
            res.envelope.keyVersion,
            res.envelope.wrappedDek,
            res.envelope.dekNonce,
            res.envelope.ciphertext,
            res.envelope.dataNonce,
            res.envelope.authTag,
            body.workspaceId,
          ],
        );
        rotated.credentials++;
      }

      const oauthRows = await client.query<{
        oauth_app_id: string;
        key_version: number;
        wrapped_dek: Buffer;
        dek_nonce: Buffer;
        ciphertext: Buffer;
        data_nonce: Buffer;
        auth_tag: Buffer;
        allowed_hosts: string[] | null;
      }>(
        `SELECT oauth_app_id, key_version, wrapped_dek, dek_nonce, ciphertext, data_nonce, auth_tag, allowed_hosts
         FROM workspace_oauth_app_secrets
         WHERE workspace_id = $1
         FOR UPDATE`,
        [body.workspaceId],
      );
      for (const row of oauthRows.rows) {
        const hosts = Array.isArray(row.allowed_hosts) ? row.allowed_hosts : [];
        const res = rewrapEnvelopeSecret({
          keyring: activeKeyring,
          workspaceId: body.workspaceId,
          credentialRefId: row.oauth_app_id,
          allowedHosts: hosts,
          force: body.force,
          envelope: {
            keyVersion: row.key_version,
            wrappedDek: row.wrapped_dek,
            dekNonce: row.dek_nonce,
            ciphertext: row.ciphertext,
            dataNonce: row.data_nonce,
            authTag: row.auth_tag,
            allowedHosts: hosts,
          },
        });
        if (!res.rotated) {
          skipped.oauthAppSecrets++;
          continue;
        }
        await client.query(
          `UPDATE workspace_oauth_app_secrets
           SET key_version = $2, wrapped_dek = $3, dek_nonce = $4, ciphertext = $5, data_nonce = $6, auth_tag = $7, updated_at = now()
           WHERE oauth_app_id = $1 AND workspace_id = $8`,
          [
            row.oauth_app_id,
            res.envelope.keyVersion,
            res.envelope.wrappedDek,
            res.envelope.dekNonce,
            res.envelope.ciphertext,
            res.envelope.dataNonce,
            res.envelope.authTag,
            body.workspaceId,
          ],
        );
        rotated.oauthAppSecrets++;
      }

      const fwRows = await client.query<{
        provider: string;
        key_version: number;
        wrapped_dek: Buffer;
        dek_nonce: Buffer;
        ciphertext: Buffer;
        data_nonce: Buffer;
        auth_tag: Buffer;
        allowed_hosts: string[] | null;
      }>(
        `SELECT provider, key_version, wrapped_dek, dek_nonce, ciphertext, data_nonce, auth_tag, allowed_hosts
         FROM workspace_firewall_secrets
         WHERE workspace_id = $1
         FOR UPDATE`,
        [body.workspaceId],
      );
      for (const row of fwRows.rows) {
        const hosts = Array.isArray(row.allowed_hosts) ? row.allowed_hosts : [];
        const res = rewrapEnvelopeSecret({
          keyring: activeKeyring,
          workspaceId: body.workspaceId,
          credentialRefId: `firewall:${row.provider}`,
          allowedHosts: hosts,
          force: body.force,
          envelope: {
            keyVersion: row.key_version,
            wrappedDek: row.wrapped_dek,
            dekNonce: row.dek_nonce,
            ciphertext: row.ciphertext,
            dataNonce: row.data_nonce,
            authTag: row.auth_tag,
            allowedHosts: hosts,
          },
        });
        if (!res.rotated) {
          skipped.firewallSecrets++;
          continue;
        }
        await client.query(
          `UPDATE workspace_firewall_secrets
           SET key_version = $2, wrapped_dek = $3, dek_nonce = $4, ciphertext = $5, data_nonce = $6, auth_tag = $7, updated_at = now()
           WHERE workspace_id = $1 AND provider = $8`,
          [
            body.workspaceId,
            res.envelope.keyVersion,
            res.envelope.wrappedDek,
            res.envelope.dekNonce,
            res.envelope.ciphertext,
            res.envelope.dataNonce,
            res.envelope.authTag,
            row.provider,
          ],
        );
        rotated.firewallSecrets++;
      }
    }, { role: 'glassgate_executor' });

    return {
      activeKeyVersion: activeKeyring.activeVersion,
      rotated,
      skipped,
    };
  });

  app.post('/internal/oauth/seal-app-secret', async (req, reply) => {
    if (!keyring) {
      return reply.code(503).send({
        code: 'ROOT_KEY_UNCONFIGURED',
        message: 'GLASSGATE_ROOT_WRAPPING_KEY is not configured in apps/executor.',
      });
    }
    const body = z.object({
      workspaceId: UuidSchema,
      oauthAppId: UuidSchema,
      clientSecret: z.string().min(1),
      allowedHosts: z.array(z.string().min(1)).min(1),
    }).parse(req.body);

    const canonicalHosts = normalizeAllowedHosts(body.allowedHosts);
    if (canonicalHosts.length === 0) {
      return reply.code(400).send({
        code: 'ALLOWED_HOSTS_REQUIRED',
        message: 'OAuth app client secrets must be pinned to at least one bare token-endpoint hostname.',
      });
    }

    const env = encryptEnvelopeSecret({
      keyring,
      workspaceId: body.workspaceId,
      credentialRefId: body.oauthAppId,
      plaintext: body.clientSecret,
      allowedHosts: canonicalHosts,
    });

    await withWorkspaceTransaction(pool, body.workspaceId, async (client) => {
      await client.query(
        `INSERT INTO workspace_oauth_app_secrets (
           workspace_id, oauth_app_id, key_version, wrapped_dek, dek_nonce, ciphertext, data_nonce, auth_tag, allowed_hosts
         ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9::jsonb)
         ON CONFLICT (oauth_app_id) DO UPDATE SET
           key_version = EXCLUDED.key_version,
           wrapped_dek = EXCLUDED.wrapped_dek,
           dek_nonce = EXCLUDED.dek_nonce,
           ciphertext = EXCLUDED.ciphertext,
           data_nonce = EXCLUDED.data_nonce,
           auth_tag = EXCLUDED.auth_tag,
           allowed_hosts = EXCLUDED.allowed_hosts,
           updated_at = now()`,
        [
          body.workspaceId,
          body.oauthAppId,
          env.keyVersion,
          env.wrappedDek,
          env.dekNonce,
          env.ciphertext,
          env.dataNonce,
          env.authTag,
          JSON.stringify(canonicalHosts),
        ],
      );
    }, { role: 'glassgate_executor' });

    telemetry.capture('executor_credential_sealed', { kind: 'oauth_app' });
    return { sealed: true, keyVersion: env.keyVersion, allowedHosts: canonicalHosts };
  });

  // ─── Sealed Per-Workspace Firewall Provider Secrets (BYOK Cloudflare Clef / Jev) ───

  app.post('/internal/firewall/seal-provider-secret', async (req, reply) => {
    if (!keyring) {
      return reply.code(503).send({
        code: 'ROOT_KEY_UNCONFIGURED',
        message: 'GLASSGATE_ROOT_WRAPPING_KEY is not configured in apps/executor.',
      });
    }
    const body = z.object({
      workspaceId: UuidSchema,
      provider: z.enum(['cloudflare_clef', 'typesafe_jev']),
      plaintext: z.string().min(4).max(4096),
    }).parse(req.body);

    const pinnedHosts =
      body.provider === 'cloudflare_clef' ? ['api.cloudflare.com'] : ['api.typesafe.ai'];
    const env = encryptEnvelopeSecret({
      keyring,
      workspaceId: body.workspaceId,
      credentialRefId: `firewall:${body.provider}`,
      plaintext: body.plaintext.trim(),
      allowedHosts: pinnedHosts,
    });

    await withWorkspaceTransaction(pool, body.workspaceId, async (client) => {
      await client.query(
        `INSERT INTO workspace_firewall_secrets (
           workspace_id, provider, key_version, wrapped_dek, dek_nonce, ciphertext, data_nonce, auth_tag, allowed_hosts
         ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9::jsonb)
         ON CONFLICT (workspace_id, provider) DO UPDATE SET
           key_version = EXCLUDED.key_version,
           wrapped_dek = EXCLUDED.wrapped_dek,
           dek_nonce = EXCLUDED.dek_nonce,
           ciphertext = EXCLUDED.ciphertext,
           data_nonce = EXCLUDED.data_nonce,
           auth_tag = EXCLUDED.auth_tag,
           allowed_hosts = EXCLUDED.allowed_hosts,
           updated_at = now()`,
        [
          body.workspaceId,
          body.provider,
          env.keyVersion,
          env.wrappedDek,
          env.dekNonce,
          env.ciphertext,
          env.dataNonce,
          env.authTag,
          JSON.stringify(pinnedHosts),
        ],
      );
    }, { role: 'glassgate_executor' });

    telemetry.capture('executor_credential_sealed', { kind: 'firewall_provider', firewall_provider: body.provider });
    return { sealed: true, keyVersion: env.keyVersion, allowedHosts: pinnedHosts };
  });

  app.post('/internal/firewall/delete-provider-secret', async (req) => {
    const body = z.object({
      workspaceId: UuidSchema,
      provider: z.enum(['cloudflare_clef', 'typesafe_jev']),
    }).parse(req.body);

    await withWorkspaceTransaction(pool, body.workspaceId, async (client) => {
      await client.query(
        `DELETE FROM workspace_firewall_secrets WHERE workspace_id = $1 AND provider = $2`,
        [body.workspaceId, body.provider],
      );
    }, { role: 'glassgate_executor' });

    return { deleted: true };
  });

  app.post('/internal/firewall/evaluate-systemone', async (req, reply) => {
    if (!keyring) {
      return reply.code(503).send({
        code: 'ROOT_KEY_UNCONFIGURED',
        message: 'GLASSGATE_ROOT_WRAPPING_KEY is not configured in apps/executor.',
      });
    }
    const body = z.object({
      workspaceId: UuidSchema,
      provider: z.enum(['cloudflare_clef', 'typesafe_jev']),
      cloudflareAccountId: z.string().min(4).max(128).optional(),
      cloudflareModel: CloudflareClefModelSchema.optional(),
      typesafeBaseUrl: z.string().url().optional(),
      state: z.string().max(100_000),
      questions: z.array(z.object({
        id: z.string().min(1).max(120),
        instructions: z.string().min(1).max(1000),
      })).min(1).max(64),
    }).parse(req.body);

    const row = await withWorkspaceTransaction(pool, body.workspaceId, async (client) => {
      const res = await client.query<{
        key_version: number;
        wrapped_dek: Buffer;
        dek_nonce: Buffer;
        ciphertext: Buffer;
        data_nonce: Buffer;
        auth_tag: Buffer;
        allowed_hosts: string[] | null;
      }>(
        `SELECT key_version, wrapped_dek, dek_nonce, ciphertext, data_nonce, auth_tag, allowed_hosts
         FROM workspace_firewall_secrets
         WHERE workspace_id = $1 AND provider = $2`,
        [body.workspaceId, body.provider],
      );
      return res.rows[0];
    }, { role: 'glassgate_executor' });

    if (!row) {
      return reply.code(404).send({
        code: 'FIREWALL_PROVIDER_SECRET_NOT_FOUND',
        message: `No sealed ${body.provider} secret configured for workspace.`,
      });
    }

    const pinnedHosts = Array.isArray(row.allowed_hosts) ? row.allowed_hosts : [];
    const plain = decryptEnvelopeSecret({
      keyring,
      workspaceId: body.workspaceId,
      credentialRefId: `firewall:${body.provider}`,
      allowedHosts: pinnedHosts,
      envelope: {
        keyVersion: row.key_version,
        wrappedDek: row.wrapped_dek,
        dekNonce: row.dek_nonce,
        ciphertext: row.ciphertext,
        dataNonce: row.data_nonce,
        authTag: row.auth_tag,
        allowedHosts: pinnedHosts,
      },
    });
    const secretHandle = new SecretHandle(plain, {
      provider: body.provider,
      alias: `firewall:${body.provider}`,
      allowedHosts: pinnedHosts,
      allowedHeaders: ['authorization'],
    });

    const t0 = Date.now();
    const bodyQuestions: Record<string, { type: 'noul'; instructions: string }> = {};
    for (const q of body.questions) {
      bodyQuestions[q.id] = { type: 'noul', instructions: q.instructions };
    }

    let targetUrl: string;
    let modelName: string;
    let payload: Record<string, unknown>;
    let usdPerMillion: number;

    if (body.provider === 'cloudflare_clef') {
      if (!body.cloudflareAccountId) {
        return reply.code(400).send({
          code: 'CLOUDFLARE_ACCOUNT_ID_REQUIRED',
          message: 'Cloudflare Account ID is required.',
        });
      }
      modelName = body.cloudflareModel ?? '@cf/cloudflare/clef-flash';
      const bodySelector = modelName.replace(/^@cf\/cloudflare\//, '').trim() || 'clef-flash';
      targetUrl = `https://api.cloudflare.com/client/v4/accounts/${encodeURIComponent(body.cloudflareAccountId)}/ai/run/${modelName}`;
      payload = { model: bodySelector, state: body.state, questions: bodyQuestions };
      usdPerMillion = bodySelector === 'clef' ? 0.24 : bodySelector === 'clef-omni' ? 0.15 : 0.038;
    } else {
      const base = (body.typesafeBaseUrl ?? 'https://api.typesafe.ai').replace(/\/+$/, '');
      modelName = 'jev-latest';
      targetUrl = `${base}/v1/systemone`;
      payload = { model: modelName, state: body.state, questions: bodyQuestions };
      usdPerMillion = 0.042;
    }

    let bearerToken: string;
    try {
      bearerToken = secretHandle.exposeForRequest({
        url: targetUrl,
        headerName: 'authorization',
      });
    } catch (err) {
      if (err instanceof CredentialEndpointMismatchError) {
        return reply.code(403).send({ code: err.code, message: err.message });
      }
      if (err instanceof UpstreamInsufficientScopeError) {
        return reply.code(403).send({
          code: 'UPSTREAM_INSUFFICIENT_SCOPE',
          message: err.message,
          requiredScopes: err.requiredScopes,
        });
      }
      throw err;
    }

    const upstream = await firewallFetch(targetUrl, {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${bearerToken}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify(payload),
      signal: AbortSignal.timeout(4000),
    });

    if (!upstream.ok) {
      const errText = secretHandle.redactOutput(await upstream.text().catch(() => ''));
      return reply.code(502).send({
        code: 'UPSTREAM_FIREWALL_MODEL_ERROR',
        message: `${body.provider} returned HTTP ${upstream.status}${errText ? `: ${errText.slice(0, 180)}` : ''}`,
      });
    }

    const json = (await upstream.json()) as {
      result?: {
        answers?: Record<string, number | { noul?: number; probability?: number }>;
        usage?: { prompt_tokens?: number; input_tokens?: number };
      };
      answers?: Record<string, number | { noul?: number; probability?: number }>;
      usage?: { prompt_tokens?: number; input_tokens?: number };
    };
    const rawAnswers = json.result?.answers ?? json.answers ?? {};
    const estTokens =
      Math.max(1, Math.ceil(body.state.length / 4)) +
      body.questions.reduce((acc, q) => acc + Math.max(1, Math.ceil(q.instructions.length / 4)), 0);
    const tokens =
      json.result?.usage?.prompt_tokens ??
      json.result?.usage?.input_tokens ??
      json.usage?.input_tokens ??
      json.usage?.prompt_tokens ??
      estTokens;

    const answers: Record<string, { id: string; probability: number; confidence: number }> = {};
    for (const q of body.questions) {
      const a = rawAnswers[q.id];
      const rawP = typeof a === 'number' ? a : (a?.noul ?? a?.probability ?? 0);
      const p = Number.isFinite(rawP) ? Math.min(1, Math.max(0, rawP)) : 0;
      answers[q.id] = { id: q.id, probability: p, confidence: Math.abs(2 * p - 1) };
    }

    const latencyMs = Date.now() - t0;
    telemetry.capture('executor_firewall_evaluated', {
      firewall_provider: body.provider,
      latency_ms: latencyMs,
      outcome: 'ok',
    });

    return {
      provider: body.provider,
      model: modelName,
      tokensEvaluated: tokens,
      latencyMs,
      costMicrocents: Math.max(0, Math.round(tokens * usdPerMillion)),
      cached: false,
      answers,
    };
  });

  app.post('/internal/oauth/exchange', async (req, reply) => {
    if (!keyring) {
      return reply.code(503).send({
        code: 'ROOT_KEY_UNCONFIGURED',
        message: 'GLASSGATE_ROOT_WRAPPING_KEY is not configured in apps/executor.',
      });
    }
    const body = z.object({
      workspaceId: UuidSchema,
      credentialRefId: UuidSchema,
      oauthAppId: UuidSchema.optional(),
      provider: z.string().min(1).optional(),
      tokenEndpoint: z.string().url(),
      code: z.string().min(1),
      redirectUri: z.string().url(),
      clientId: z.string().min(1),
      codeVerifier: z.string().min(1),
      fallbackEnvSecretKey: z.string().min(1).optional(),
      tokenEndpointAuthMethod: z.string().min(1).max(64).optional(),
      resource: z.string().url().optional(),
      allowedHosts: z.array(z.string().min(1)).default([]),
      allowInsecureLocal: z.boolean().optional(),
    }).parse(req.body);

    const allowLocal = canUseInsecureLocal(body.allowInsecureLocal);
    const parsedTokenUrl = new URL(body.tokenEndpoint);
    const isLocalLoopback =
      allowLocal &&
      parsedTokenUrl.protocol === 'http:' &&
      (parsedTokenUrl.hostname === '127.0.0.1' || parsedTokenUrl.hostname === 'localhost');
    if (!isLocalLoopback) {
      await validateOutboundUrl(body.tokenEndpoint);
    }

    let resolvedClientSecret: string | undefined;
    if (body.oauthAppId) {
      const secretRow = await withWorkspaceTransaction(pool, body.workspaceId, async (client) => {
        const res = await client.query<{
          key_version: number;
          wrapped_dek: Buffer;
          dek_nonce: Buffer;
          ciphertext: Buffer;
          data_nonce: Buffer;
          auth_tag: Buffer;
          allowed_hosts: string[] | null;
        }>(
          `SELECT key_version, wrapped_dek, dek_nonce, ciphertext, data_nonce, auth_tag, allowed_hosts
           FROM workspace_oauth_app_secrets
           WHERE oauth_app_id = $1 AND workspace_id = $2`,
          [body.oauthAppId, body.workspaceId],
        );
        return res.rows[0];
      }, { role: 'glassgate_executor' });
      if (secretRow) {
        const pinnedOAuthHosts = Array.isArray(secretRow.allowed_hosts)
          ? normalizeAllowedHosts(secretRow.allowed_hosts)
          : [];
        if (pinnedOAuthHosts.length === 0) {
          return reply.code(403).send({
            code: 'CREDENTIAL_ENDPOINT_MISMATCH',
            message: 'Sealed OAuth app secret is missing pinned token-endpoint allowedHosts; re-seal OAuth app configuration.',
          });
        }
        const plainSecret = decryptEnvelopeSecret({
          keyring,
          workspaceId: body.workspaceId,
          credentialRefId: body.oauthAppId,
          allowedHosts: pinnedOAuthHosts,
          envelope: {
            keyVersion: secretRow.key_version,
            wrappedDek: secretRow.wrapped_dek,
            dekNonce: secretRow.dek_nonce,
            ciphertext: secretRow.ciphertext,
            dataNonce: secretRow.data_nonce,
            authTag: secretRow.auth_tag,
            allowedHosts: pinnedOAuthHosts,
          },
        });
        const oauthSecretHandle = new SecretHandle(plainSecret, {
          provider: 'oauth_app_secret',
          alias: body.oauthAppId,
          allowedHosts: pinnedOAuthHosts,
          allowedHeaders: ['authorization'],
        });
        try {
          resolvedClientSecret = oauthSecretHandle.exposeForRequest({
            url: body.tokenEndpoint,
            headerName: 'authorization',
            allowInsecureLocal: canUseInsecureLocal(body.allowInsecureLocal),
          });
        } catch (err) {
          if (err instanceof CredentialEndpointMismatchError) {
            return reply.code(403).send({ code: err.code, message: err.message });
          }
          throw err;
        }
      }
    }
    if (!resolvedClientSecret && body.fallbackEnvSecretKey) {
      const allowedEnvHosts = ALLOWED_OAUTH_ENV_SECRET_HOSTS.get(body.fallbackEnvSecretKey);
      if (!allowedEnvHosts || allowedEnvHosts.length === 0) {
        return reply.code(403).send({
          code: 'FORBIDDEN_ENV_SECRET_KEY',
          message: 'Requested fallbackEnvSecretKey is not in the permitted OAuth connector allowlist.',
        });
      }
      const envVal = process.env[body.fallbackEnvSecretKey];
      if (envVal) {
        const envSecretHandle = new SecretHandle(envVal, {
          provider: body.fallbackEnvSecretKey,
          alias: body.fallbackEnvSecretKey,
          allowedHosts: allowedEnvHosts,
          allowedHeaders: ['authorization'],
        });
        try {
          resolvedClientSecret = envSecretHandle.exposeForRequest({
            url: body.tokenEndpoint,
            headerName: 'authorization',
            allowInsecureLocal: canUseInsecureLocal(body.allowInsecureLocal),
          });
        } catch (err) {
          if (err instanceof CredentialEndpointMismatchError) {
            return reply.code(403).send({ code: err.code, message: err.message });
          }
          throw err;
        }
      }
    }

    const { res: tokenRes, usedAuthMethod } = await postOAuthTokenForm({
      tokenEndpoint: body.tokenEndpoint,
      formParams: {
        grant_type: 'authorization_code',
        code: body.code,
        redirect_uri: body.redirectUri,
        code_verifier: body.codeVerifier,
        ...(body.resource ? { resource: body.resource } : {}),
      },
      clientId: body.clientId,
      clientSecret: resolvedClientSecret,
      authMethod: body.tokenEndpointAuthMethod,
      timeoutMs: 12_000,
    });
    if (tokenRes.status < 200 || tokenRes.status >= 300) {
      return reply.code(502).send({ code: 'UPSTREAM_EXCHANGE_FAILED', message: `Upstream token exchange failed (HTTP ${tokenRes.status}).` });
    }
    const tokenJson = JSON.parse(tokenRes.body) as {
      ok?: boolean;
      error?: string;
      access_token?: string;
      refresh_token?: string;
      id_token?: string;
      expires_in?: unknown;
      scope?: string;
      authed_user?: { id?: string; access_token?: string; refresh_token?: string };
      team?: { name?: string };
    };
    const resolvedAccessToken = tokenJson.access_token ?? tokenJson.authed_user?.access_token;
    const resolvedRefreshToken = tokenJson.refresh_token ?? tokenJson.authed_user?.refresh_token;
    if (!resolvedAccessToken || tokenJson.ok === false) {
      return reply.code(502).send({
        code: 'UPSTREAM_EXCHANGE_FAILED',
        message: tokenJson.error ? `Upstream error: ${tokenJson.error}` : 'Upstream did not return an access_token.',
      });
    }

    const expiresInSec = parseExpiresInSeconds(tokenJson.expires_in);
    const canonicalHosts = normalizeAllowedHosts(body.allowedHosts);

    const sanitizeText = (val: unknown, maxLen = 200): string | undefined => {
      if (typeof val !== 'string') return undefined;
      const trimmed = val.trim();
      if (!trimmed || trimmed.length > maxLen) return undefined;
      return trimmed;
    };
    const sanitizeEmail = (val: unknown): string | undefined => {
      const s = sanitizeText(val, 254);
      if (!s) return undefined;
      return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(s) ? s : undefined;
    };

    const identity: { email?: string; name?: string; handle?: string } = {};
    if (typeof tokenJson.id_token === 'string') {
      try {
        const parts = tokenJson.id_token.split('.');
        if (parts.length === 3 && parts[1]) {
          const claims = JSON.parse(Buffer.from(parts[1], 'base64url').toString('utf8')) as Record<string, unknown>;
          identity.email = sanitizeEmail(claims.email) ?? sanitizeEmail(claims.preferred_username);
          identity.name = sanitizeText(claims.name);
          if (!identity.email) {
            identity.handle = sanitizeText(claims.preferred_username);
          }
        }
      } catch {
        // ignore malformed id_token
      }
    }
    if (tokenJson.team?.name && !identity.name) {
      identity.name = sanitizeText(tokenJson.team.name);
    }

    if (!identity.email && body.provider && canonicalHosts.length > 0) {
      const identityHandle = new SecretHandle(resolvedAccessToken, {
        provider: body.provider,
        alias: body.credentialRefId,
        allowedHosts: canonicalHosts,
        allowedHeaders: ['authorization'],
      });
      const fetchIdentityJson = async (url: string, extraHeaders?: Record<string, string>): Promise<Record<string, unknown> | null> => {
        try {
          const bearer = identityHandle.exposeForRequest({
            url,
            headerName: 'authorization',
            allowInsecureLocal: canUseInsecureLocal(body.allowInsecureLocal),
          });
          const res = await httpRequest(url, {
            method: 'GET',
            headers: {
              Authorization: `Bearer ${bearer}`,
              Accept: 'application/json',
              ...extraHeaders,
            },
            timeoutMs: 2500,
          });
          if (res.status < 200 || res.status >= 300) return null;
          return JSON.parse(res.body) as Record<string, unknown>;
        } catch {
          return null;
        }
      };

      const prov = body.provider.toLowerCase();
      if (prov === 'gmail' || prov === 'google_calendar' || prov === 'google_drive' || prov === 'google_docs') {
        const userinfo = await fetchIdentityJson('https://www.googleapis.com/oauth2/v2/userinfo');
        if (userinfo) {
          identity.email = sanitizeEmail(userinfo.email) ?? identity.email;
          identity.name = sanitizeText(userinfo.name) ?? identity.name;
        }
        if (!identity.email && prov === 'gmail') {
          const profile = await fetchIdentityJson('https://gmail.googleapis.com/gmail/v1/users/me/profile');
          if (profile) {
            identity.email = sanitizeEmail(profile.emailAddress) ?? identity.email;
          }
        }
      } else if (prov === 'github') {
        const ghUser = await fetchIdentityJson('https://api.github.com/user', {
          Accept: 'application/vnd.github+json',
          'User-Agent': 'glassgate-executor',
        });
        if (ghUser) {
          identity.email = sanitizeEmail(ghUser.email) ?? identity.email;
          identity.name = sanitizeText(ghUser.name) ?? identity.name;
          identity.handle = sanitizeText(ghUser.login) ?? identity.handle;
        }
      } else if (prov === 'outlook' || prov === 'outlook_calendar' || prov === 'onedrive') {
        const me = await fetchIdentityJson('https://graph.microsoft.com/v1.0/me');
        if (me) {
          identity.email = sanitizeEmail(me.mail) ?? sanitizeEmail(me.userPrincipalName) ?? identity.email;
          identity.name = sanitizeText(me.displayName) ?? identity.name;
        }
      } else if (prov === 'slack') {
        const authTest = await fetchIdentityJson('https://slack.com/api/auth.test');
        if (authTest?.ok === true) {
          identity.handle = sanitizeText(authTest.user) ?? identity.handle;
          identity.name = sanitizeText(authTest.team) ?? identity.name;
        }
        const slackUserId = sanitizeText(tokenJson.authed_user?.id) ?? sanitizeText(authTest?.user_id);
        if (slackUserId) {
          const uInfo = await fetchIdentityJson(
            `https://slack.com/api/users.info?user=${encodeURIComponent(slackUserId)}`,
          );
          const slackUser = (uInfo?.user && typeof uInfo.user === 'object' ? uInfo.user : null) as Record<string, unknown> | null;
          const profile = (slackUser?.profile && typeof slackUser.profile === 'object' ? slackUser.profile : null) as Record<string, unknown> | null;
          if (profile) {
            identity.email = sanitizeEmail(profile.email) ?? identity.email;
            identity.name = sanitizeText(profile.real_name) ?? identity.name;
          }
        }
      } else if (prov === 'spotify') {
        const me = await fetchIdentityJson('https://api.spotify.com/v1/me');
        if (me) {
          identity.email = sanitizeEmail(me.email) ?? identity.email;
          identity.name = sanitizeText(me.display_name) ?? identity.name;
          identity.handle = sanitizeText(me.id) ?? identity.handle;
        }
      }
    }

    const accountIdentity =
      identity.email || identity.name || identity.handle ? identity : undefined;
    const sealPayload = JSON.stringify({
      access_token: resolvedAccessToken,
      refresh_token: resolvedRefreshToken,
      token_endpoint: body.tokenEndpoint,
      client_id: body.clientId,
      client_secret: resolvedClientSecret,
      token_endpoint_auth_method: usedAuthMethod,
      ...(body.resource ? { resource: body.resource } : {}),
      expires_at: expiresInSec !== undefined ? Date.now() + expiresInSec * 1000 : undefined,
    });
    const env = encryptEnvelopeSecret({
      keyring,
      workspaceId: body.workspaceId,
      credentialRefId: body.credentialRefId,
      plaintext: sealPayload,
      allowedHosts: canonicalHosts,
    });

    await withWorkspaceTransaction(pool, body.workspaceId, async (client) => {
      await client.query(
        `INSERT INTO encrypted_credentials (
           workspace_id, credential_ref_id, key_version, wrapped_dek, dek_nonce, ciphertext, data_nonce, auth_tag, allowed_hosts
         ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9::jsonb)
         ON CONFLICT (credential_ref_id) DO UPDATE SET
           key_version = EXCLUDED.key_version,
           wrapped_dek = EXCLUDED.wrapped_dek,
           dek_nonce = EXCLUDED.dek_nonce,
           ciphertext = EXCLUDED.ciphertext,
           data_nonce = EXCLUDED.data_nonce,
           auth_tag = EXCLUDED.auth_tag,
           allowed_hosts = EXCLUDED.allowed_hosts`,
        [
          body.workspaceId,
          body.credentialRefId,
          env.keyVersion,
          env.wrappedDek,
          env.dekNonce,
          env.ciphertext,
          env.dataNonce,
          env.authTag,
          JSON.stringify(canonicalHosts),
        ],
      );
    }, { role: 'glassgate_executor' });

    telemetry.capture('executor_oauth_exchanged', { outcome: 'ok' });
    return {
      sealed: true,
      expiresIn: tokenJson.expires_in ?? null,
      scope: tokenJson.scope ?? null,
      ...(accountIdentity ? { accountIdentity } : {}),
    };
  });

  app.post('/internal/execute/github', async (req, reply) => {
    const body = z.object({
      workspaceId: UuidSchema,
      grantId: UuidSchema,
      operationDigest: z.string().min(32),
      credentialRefId: UuidSchema.optional(),
      action: z.enum(['github.repo.read', 'github.issue.create']),
      repo: z.string(),
      path: z.string().optional(),
      title: z.string().optional(),
      body: z.string().optional(),
      allowedRepos: z.array(z.string()).default([]),
    }).parse(req.body);

    await consumeSingleUseGrant(pool, body.workspaceId, body.grantId, body.operationDigest);

    const handle = await resolveSealedSecretHandle({
      workspaceId: body.workspaceId,
      credentialRefId: body.credentialRefId,
      providerLabel: 'encrypted_secret',
    });

    try {
      const result = await executeGitHubOperation({
        action: body.action,
        repo: body.repo,
        path: body.path,
        title: body.title,
        body: body.body,
        allowedRepos: body.allowedRepos,
        credential: handle,
        mode: handle ? 'live' : 'synthetic',
      });
      return reply.send(result);
    } catch (err) {
      if (err instanceof CredentialEndpointMismatchError) {
        return reply.code(403).send({ code: err.code, message: err.message });
      }
      if (err instanceof UpstreamInsufficientScopeError) {
        return reply.code(403).send({
          code: 'UPSTREAM_INSUFFICIENT_SCOPE',
          message: err.message,
          requiredScopes: err.requiredScopes,
        });
      }
      throw err;
    }
  });

  app.post('/internal/execute/mcp-tool', async (req, reply) => {
    const body = z.object({
      workspaceId: UuidSchema,
      connectionId: UuidSchema,
      mcpUrl: z.string().url(),
      toolName: z.string().min(1),
      args: z.record(z.string(), z.unknown()).default({}),
      credentialRefId: UuidSchema.optional(),
      grantId: UuidSchema.optional(),
      operationDigest: z.string().min(32).optional(),
      traceId: z.string().optional(),
      allowInsecureLocal: z.boolean().optional(),
      protocolVersion: z.string().max(32).optional(),
      timeoutMs: z.number().int().min(MIN_MCP_TOOL_TIMEOUT_MS).max(MAX_MCP_TOOL_TIMEOUT_MS).optional(),
      elicitationContinuation: z
        .object({
          requestState: z.unknown().optional(),
          inputResponses: z.record(z.string(), z.unknown()).optional(),
        })
        .optional(),
    }).parse(req.body);

    if (body.grantId && body.operationDigest) {
      await consumeSingleUseGrant(pool, body.workspaceId, body.grantId, body.operationDigest);
    }

    const runMcpTool = async (forceRefresh: boolean) => {
      const handle = await resolveSealedSecretHandle({
        workspaceId: body.workspaceId,
        credentialRefId: body.credentialRefId,
        providerLabel: 'oauth_token',
        parseAccessTokenJson: true,
        forceRefresh,
        allowInsecureLocal: canUseInsecureLocal(body.allowInsecureLocal),
      });

      if (handle) {
        const serializedArgs = JSON.stringify(body.args);
        if (handle.redactOutput(serializedArgs) !== serializedArgs) {
          throw new CredentialEndpointMismatchError(
            'Blocked outbound MCP call attempting to pass sealed credential inside tool arguments',
            { provider: handle.provider, targetHost: new URL(body.mcpUrl).hostname },
          );
        }
      }

      const rawResult = isBuiltInRestMcpUrl(body.mcpUrl)
        ? await executeBuiltInRestMcpTool({
            mcpUrl: body.mcpUrl,
            toolName: body.toolName,
            args: body.args,
            bearerToken: handle,
            traceId: body.traceId,
          })
        : await invokeFederatedMcpTool(
            {
              id: body.connectionId,
              name: body.connectionId,
              url: body.mcpUrl,
              bearerToken: handle,
              allowInsecureLocal: canUseInsecureLocal(body.allowInsecureLocal),
              protocolVersion: body.protocolVersion,
              timeoutMs: body.timeoutMs ?? defaultMcpToolTimeoutMs,
            },
            body.toolName,
            body.args,
            body.traceId,
            body.elicitationContinuation,
          );

      return {
        ...rawResult,
        content: rawResult.content.map((item) =>
          typeof item.text === 'string'
            ? { ...item, text: redactSensitiveOutput(item.text, handle) }
            : item,
        ),
        ...(rawResult.elicitation
          ? {
              elicitation: {
                ...rawResult.elicitation,
                prompts: rawResult.elicitation.prompts.map((p) => ({
                  ...p,
                  message: redactSensitiveOutput(p.message, handle),
                })),
              },
            }
          : {}),
      };
    };

    const execStartedAt = Date.now();
    const execMode = isBuiltInRestMcpUrl(body.mcpUrl) ? 'builtin_rest' : 'federated';
    const hasGrant = Boolean(body.grantId && body.operationDigest);
    try {
      const result = await runMcpTool(false);
      telemetry.capture('executor_mcp_tool_executed', {
        tool_mode: execMode,
        has_grant: hasGrant,
        outcome: result.isError ? 'upstream_error' : 'ok',
        latency_ms: Date.now() - execStartedAt,
      });
      return reply.send(result);
    } catch (err) {
      if (err instanceof CredentialEndpointMismatchError) {
        telemetry.capture('executor_mcp_tool_executed', {
          tool_mode: execMode,
          has_grant: hasGrant,
          outcome: 'blocked_endpoint_mismatch',
          latency_ms: Date.now() - execStartedAt,
        });
        return reply.code(403).send({ code: err.code, message: err.message });
      }
      if (err instanceof UpstreamInsufficientScopeError) {
        telemetry.capture('executor_mcp_tool_executed', {
          tool_mode: execMode,
          has_grant: hasGrant,
          outcome: 'insufficient_scope',
          latency_ms: Date.now() - execStartedAt,
        });
        return reply.code(403).send({
          code: 'UPSTREAM_INSUFFICIENT_SCOPE',
          message: err.message,
          requiredScopes: err.requiredScopes,
        });
      }
      const isUnauthorized =
        err instanceof UpstreamUnauthorizedError ||
        (err instanceof Error && /\bHTTP 401\b/.test(err.message));
      if (isUnauthorized) {
        if (body.credentialRefId) {
          try {
            const retried = await runMcpTool(true);
            telemetry.capture('executor_mcp_tool_executed', {
              tool_mode: execMode,
              has_grant: hasGrant,
              outcome: 'unauthorized_retry_ok',
              latency_ms: Date.now() - execStartedAt,
            });
            return reply.send(retried);
          } catch (retryErr) {
            if (retryErr instanceof CredentialEndpointMismatchError) {
              telemetry.capture('executor_mcp_tool_executed', {
                tool_mode: execMode,
                has_grant: hasGrant,
                outcome: 'blocked_endpoint_mismatch',
                latency_ms: Date.now() - execStartedAt,
              });
              return reply.code(403).send({ code: retryErr.code, message: retryErr.message });
            }
            const retryUnauthorized =
              retryErr instanceof UpstreamUnauthorizedError ||
              (retryErr instanceof Error && /\bHTTP 401\b/.test(retryErr.message));
            if (retryUnauthorized) {
              telemetry.capture('executor_mcp_tool_executed', {
                tool_mode: execMode,
                has_grant: hasGrant,
                outcome: 'unauthorized',
                latency_ms: Date.now() - execStartedAt,
              });
              return reply.code(401).send({
                code: 'UPSTREAM_UNAUTHORIZED',
                message: retryErr instanceof Error ? retryErr.message : 'Upstream authorization expired or was revoked.',
              });
            }
            telemetry.capture('executor_mcp_tool_executed', {
              tool_mode: execMode,
              has_grant: hasGrant,
              outcome: 'error',
              latency_ms: Date.now() - execStartedAt,
            });
            throw retryErr;
          }
        }
        return reply.code(401).send({
          code: 'UPSTREAM_UNAUTHORIZED',
          message: err instanceof Error ? err.message : 'Upstream authorization expired or was revoked.',
        });
      }
      telemetry.capture('executor_mcp_tool_executed', {
        tool_mode: execMode,
        has_grant: hasGrant,
        outcome: 'error',
        latency_ms: Date.now() - execStartedAt,
      });
      throw err;
    }
  });

  app.post('/internal/execute/mcp-discover', async (req, reply) => {
    const body = z.object({
      workspaceId: UuidSchema,
      connectionId: UuidSchema,
      mcpUrl: z.string().url(),
      credentialRefId: UuidSchema.optional(),
      traceId: z.string().optional(),
      allowInsecureLocal: z.boolean().optional(),
    }).parse(req.body);

    const builtInTools = getBuiltInRestToolsForUrl(body.mcpUrl);
    if (builtInTools) {
      return reply.send({ tools: builtInTools });
    }

    const runDiscover = async (forceRefresh: boolean) => {
      const handle = await resolveSealedSecretHandle({
        workspaceId: body.workspaceId,
        credentialRefId: body.credentialRefId,
        providerLabel: 'oauth_token',
        parseAccessTokenJson: true,
        forceRefresh,
        allowInsecureLocal: canUseInsecureLocal(body.allowInsecureLocal),
      });
      return discoverMcpGatewaySnapshot(
        {
          id: body.connectionId,
          name: body.connectionId,
          url: body.mcpUrl,
          bearerToken: handle,
          allowInsecureLocal: canUseInsecureLocal(body.allowInsecureLocal),
        },
        body.traceId,
      );
    };

    try {
      const snapshot = await runDiscover(false);
      return reply.send(snapshot);
    } catch (err) {
      if (err instanceof CredentialEndpointMismatchError) {
        return reply.code(403).send({ code: err.code, message: err.message });
      }
      if (err instanceof UpstreamInsufficientScopeError) {
        return reply.code(403).send({
          code: 'UPSTREAM_INSUFFICIENT_SCOPE',
          message: err.message,
          requiredScopes: err.requiredScopes,
        });
      }
      const isUnauthorized =
        err instanceof UpstreamUnauthorizedError ||
        (err instanceof Error && /\bHTTP 401\b/.test(err.message));
      if (isUnauthorized) {
        if (body.credentialRefId) {
          try {
            const snapshot = await runDiscover(true);
            return reply.send(snapshot);
          } catch (retryErr) {
            if (retryErr instanceof CredentialEndpointMismatchError) {
              return reply.code(403).send({ code: retryErr.code, message: retryErr.message });
            }
            const retryUnauthorized =
              retryErr instanceof UpstreamUnauthorizedError ||
              (retryErr instanceof Error && /\bHTTP 401\b/.test(retryErr.message));
            if (retryUnauthorized) {
              return reply.code(401).send({
                code: 'UPSTREAM_UNAUTHORIZED',
                message: retryErr instanceof Error ? retryErr.message : 'Upstream authorization expired or was revoked.',
              });
            }
            throw retryErr;
          }
        }
        return reply.code(401).send({
          code: 'UPSTREAM_UNAUTHORIZED',
          message: err instanceof Error ? err.message : 'Upstream authorization expired or was revoked.',
        });
      }
      throw err;
    }
  });

  app.post('/internal/execute/mcp-resource', async (req, reply) => {
    const body = z
      .object({
        workspaceId: UuidSchema,
        connectionId: UuidSchema,
        mcpUrl: z.string().url(),
        uri: z.string().min(1),
        credentialRefId: UuidSchema.optional(),
        traceId: z.string().optional(),
        allowInsecureLocal: z.boolean().optional(),
        protocolVersion: z.string().max(32).optional(),
      })
      .parse(req.body);

    const runRead = async (forceRefresh: boolean) => {
      const handle = await resolveSealedSecretHandle({
        workspaceId: body.workspaceId,
        credentialRefId: body.credentialRefId,
        providerLabel: 'oauth_token',
        parseAccessTokenJson: true,
        forceRefresh,
        allowInsecureLocal: canUseInsecureLocal(body.allowInsecureLocal),
      });
      return readFederatedMcpResource(
        {
          id: body.connectionId,
          name: body.connectionId,
          url: body.mcpUrl,
          bearerToken: handle,
          allowInsecureLocal: canUseInsecureLocal(body.allowInsecureLocal),
          protocolVersion: body.protocolVersion,
        },
        body.uri,
        body.traceId,
      );
    };

    try {
      return reply.send(await runRead(false));
    } catch (err) {
      if (err instanceof CredentialEndpointMismatchError) {
        return reply.code(403).send({ code: err.code, message: err.message });
      }
      if (err instanceof UpstreamInsufficientScopeError) {
        return reply.code(403).send({
          code: 'UPSTREAM_INSUFFICIENT_SCOPE',
          message: err.message,
          requiredScopes: err.requiredScopes,
        });
      }
      const isUnauthorized =
        err instanceof UpstreamUnauthorizedError ||
        (err instanceof Error && /\bHTTP 401\b/.test(err.message));
      if (isUnauthorized) {
        if (body.credentialRefId) {
          try {
            return reply.send(await runRead(true));
          } catch (retryErr) {
            if (retryErr instanceof CredentialEndpointMismatchError) {
              return reply.code(403).send({ code: retryErr.code, message: retryErr.message });
            }
            const retryUnauthorized =
              retryErr instanceof UpstreamUnauthorizedError ||
              (retryErr instanceof Error && /\bHTTP 401\b/.test(retryErr.message));
            if (retryUnauthorized) {
              return reply.code(401).send({
                code: 'UPSTREAM_UNAUTHORIZED',
                message: retryErr instanceof Error ? retryErr.message : 'Upstream authorization expired or was revoked.',
              });
            }
            throw retryErr;
          }
        }
        return reply.code(401).send({
          code: 'UPSTREAM_UNAUTHORIZED',
          message: err instanceof Error ? err.message : 'Upstream authorization expired or was revoked.',
        });
      }
      throw err;
    }
  });

  app.post('/internal/execute/mcp-prompt', async (req, reply) => {
    const body = z
      .object({
        workspaceId: UuidSchema,
        connectionId: UuidSchema,
        mcpUrl: z.string().url(),
        promptName: z.string().min(1),
        args: z.record(z.string(), z.string()).default({}),
        credentialRefId: UuidSchema.optional(),
        traceId: z.string().optional(),
        allowInsecureLocal: z.boolean().optional(),
        protocolVersion: z.string().max(32).optional(),
      })
      .parse(req.body);

    const runGet = async (forceRefresh: boolean) => {
      const handle = await resolveSealedSecretHandle({
        workspaceId: body.workspaceId,
        credentialRefId: body.credentialRefId,
        providerLabel: 'oauth_token',
        parseAccessTokenJson: true,
        forceRefresh,
        allowInsecureLocal: canUseInsecureLocal(body.allowInsecureLocal),
      });
      return getFederatedMcpPrompt(
        {
          id: body.connectionId,
          name: body.connectionId,
          url: body.mcpUrl,
          bearerToken: handle,
          allowInsecureLocal: canUseInsecureLocal(body.allowInsecureLocal),
          protocolVersion: body.protocolVersion,
        },
        body.promptName,
        body.args,
        body.traceId,
      );
    };

    try {
      return reply.send(await runGet(false));
    } catch (err) {
      if (err instanceof CredentialEndpointMismatchError) {
        return reply.code(403).send({ code: err.code, message: err.message });
      }
      if (err instanceof UpstreamInsufficientScopeError) {
        return reply.code(403).send({
          code: 'UPSTREAM_INSUFFICIENT_SCOPE',
          message: err.message,
          requiredScopes: err.requiredScopes,
        });
      }
      const isUnauthorized =
        err instanceof UpstreamUnauthorizedError ||
        (err instanceof Error && /\bHTTP 401\b/.test(err.message));
      if (isUnauthorized) {
        if (body.credentialRefId) {
          try {
            return reply.send(await runGet(true));
          } catch (retryErr) {
            if (retryErr instanceof CredentialEndpointMismatchError) {
              return reply.code(403).send({ code: retryErr.code, message: retryErr.message });
            }
            const retryUnauthorized =
              retryErr instanceof UpstreamUnauthorizedError ||
              (retryErr instanceof Error && /\bHTTP 401\b/.test(retryErr.message));
            if (retryUnauthorized) {
              return reply.code(401).send({
                code: 'UPSTREAM_UNAUTHORIZED',
                message: retryErr instanceof Error ? retryErr.message : 'Upstream authorization expired or was revoked.',
              });
            }
            throw retryErr;
          }
        }
        return reply.code(401).send({
          code: 'UPSTREAM_UNAUTHORIZED',
          message: err instanceof Error ? err.message : 'Upstream authorization expired or was revoked.',
        });
      }
      throw err;
    }
  });

  app.post('/internal/events/verify-and-seal', async (req, reply) => {
    if (!keyring) {
      return reply.code(503).send({
        code: 'ROOT_KEY_UNCONFIGURED',
        message: 'GLASSGATE_ROOT_WRAPPING_KEY is not configured in apps/executor.',
      });
    }
    const body = z
      .object({
        workspaceId: UuidSchema,
        subscriptionPk: UuidSchema,
        subscriptionId: z.string().min(1).max(128),
        callbackUrl: z.string().url().max(2048),
        callbackHost: z.string().min(1).max(255),
        secretKind: z.enum(['standard_webhook', 'bearer_token']).default('standard_webhook'),
        secret: z.string().min(1).max(512),
        verifyCallback: z.boolean().default(true),
        allowInsecureLocal: z.boolean().optional(),
      })
      .parse(req.body);

    const allowLocal = canUseInsecureLocal(body.allowInsecureLocal);
    if (body.verifyCallback && body.secretKind === 'standard_webhook') {
      try {
        await sendSignedWebhookVerification(
          {
            subscriptionId: body.subscriptionId,
            callbackUrl: body.callbackUrl,
            secret: body.secret,
          },
          {
            allowedHosts: [body.callbackHost],
            allowInsecureLocalForTest: allowLocal,
          },
        );
      } catch (err) {
        const reason = err instanceof WebhookCallbackError ? err.reason : 'connection_refused';
        return reply.code(422).send({
          code: 'CALLBACK_VERIFICATION_FAILED',
          reason,
          message: err instanceof Error ? err.message : 'Callback verification failed',
        });
      }
    }

    const sealed = await sealEventSubscriptionSecret(pool, keyring, {
      workspaceId: body.workspaceId,
      subscriptionPk: body.subscriptionPk,
      callbackHost: body.callbackHost,
      secretKind: body.secretKind,
      secretPlaintext: body.secret,
    });
    return {
      verified: body.verifyCallback && body.secretKind === 'standard_webhook',
      sealed: true,
      keyVersion: sealed.keyVersion,
      rotated: sealed.rotated,
    };
  });

  app.post('/internal/events/delete-secret', async (req) => {
    const body = z
      .object({
        workspaceId: UuidSchema,
        subscriptionPk: UuidSchema,
      })
      .parse(req.body);
    await deleteEventSubscriptionSecret(pool, body.workspaceId, body.subscriptionPk);
    return { deleted: true };
  });

  app.post('/internal/events/dispatch-now', async (req) => {
    const body = z
      .object({
        workspaceId: UuidSchema.optional(),
        limitPerWorkspace: z.number().int().min(1).max(100).optional(),
        allowInsecureLocal: z.boolean().optional(),
      })
      .parse(req.body ?? {});
    return runEventDeliverySweep(pool, keyring, {
      workspaceId: body.workspaceId,
      limitPerWorkspace: body.limitPerWorkspace,
      allowInsecureLocalForTest: canUseInsecureLocal(body.allowInsecureLocal),
    });
  });

  return { app, pool, telemetry, keyring };
}

export { runEventDeliverySweep } from './events-dispatcher.js';

if (import.meta.url === `file://${process.argv[1]}`) {
  const port = Number(process.env.EXECUTOR_PORT ?? 4002);
  const host = process.env.EXECUTOR_HOST ?? '127.0.0.1';
  const nonLoopback = !isLoopbackHost(host);
  const { app, pool, telemetry, keyring } = buildExecutorApp();
  if (nonLoopback && !keyring) {
    throw new Error(
      `Refusing to listen on non-loopback host "${host}" without GLASSGATE_ROOT_WRAPPING_KEY(S) configured.`,
    );
  }
  if (nonLoopback && !loadExecutorAuthTokenFromEnv()) {
    throw new Error(
      `Refusing to listen on non-loopback host "${host}" without GLASSGATE_EXECUTOR_AUTH_TOKEN configured.`,
    );
  }
  const eventDeliveryTimer = setInterval(() => {
    runEventDeliverySweep(pool, keyring, {
      allowInsecureLocalForTest: process.env.GLASSGATE_ALLOW_LOCAL_MCP === 'true' || process.env.NODE_ENV !== 'production',
    }).catch((err) => {
      app.log.warn({ err: err instanceof Error ? err.message : 'unknown' }, 'MCP event delivery sweep failed');
    });
  }, 2_000);
  const shutdown = async () => {
    clearInterval(eventDeliveryTimer);
    await app.close();
    await pool.end();
    process.exit(0);
  };
  process.on('SIGINT', shutdown);
  process.on('SIGTERM', shutdown);
  await app.listen({ port, host });
  telemetry.capture('executor_started', {});
}
