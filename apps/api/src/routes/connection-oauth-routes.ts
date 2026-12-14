import type { FastifyInstance } from 'fastify';
import type { Pool } from 'pg';
import crypto from 'node:crypto';
import { z } from 'zod';
import { UuidSchema, computeOperationDigest } from '@glassgate/contracts';
import { withWorkspaceTransaction } from '@glassgate/database';
import { APPROVAL_TTL_DEFAULTS, createPendingApproval, getSecurityState } from '@glassgate/approvals';
import { generateOpaqueToken, hashToken } from '@glassgate/auth';
import { fetchExecutor, markConnectionReauthRequired } from '../executor-client.js';
import {
  CONNECTOR_CATALOG,
  InvalidConnectorConfigError,
  UpstreamUnauthorizedError,
  assertAllowedMcpUrl,
  assertSafeBrowserAuthorizeUrl,
  discoverMcpGatewaySnapshot,
  discoverUpstreamMcpOAuth,
  getBuiltInRestToolsForProvider,
  resolvePinnedHostsForProvider,
  resolveProviderMcpConnectionConfig,
  type FederatedMcpPrompt,
  type FederatedMcpResource,
  type FederatedMcpTool,
  type McpDiscoverySnapshot,
  type McpServerMetadata,
} from '@glassgate/integrations';
import {
  computeToolDefinitionDigest,
  scanMcpToolDefinitions,
} from '@glassgate/firewall';
import { createNoopTelemetryClient, type TelemetryClient } from '@glassgate/telemetry';
import type { ApiConfig } from '../config.js';
import { LOCAL_LOOPBACK_OAUTH_CALLBACK_URIS, resolveUpstreamClientMetadata } from '../config.js';
import { requireHuman, requireWorkspaceAccess, requireWorkspaceRole } from '../auth-middleware.js';
import { ensureConnectedAppForConnection } from '../connection-app-helpers.js';
import { lockNewConnectionInWorkspace } from '../profile-helpers.js';

function createPkcePair(): { verifier: string; challenge: string } {
  const verifier = crypto.randomBytes(32).toString('base64url');
  const challenge = crypto.createHash('sha256').update(verifier).digest('base64url');
  return { verifier, challenge };
}

function timingSafeEqualHex(a: string, b: string): boolean {
  if (a.length !== b.length || a.length === 0) return false;
  try {
    return crypto.timingSafeEqual(Buffer.from(a, 'utf8'), Buffer.from(b, 'utf8'));
  } catch {
    return false;
  }
}

function classifyAccessMode(tool: FederatedMcpTool): 'read' | 'write' {
  if (tool.annotations?.destructiveHint === true) return 'write';
  if (tool.annotations?.readOnlyHint === true) return 'read';
  const name = tool.name.toLowerCase();
  if (
    /(create|update|delete|remove|edit|write|post|send|publish|deploy|run|execute|modify|add|set|put|patch|archive|revoke|invite|merge|close|approve|cancel|upsert)/.test(
      name,
    )
  ) {
    return 'write';
  }
  if (/^(get|list|read|search|fetch|find|query|view|describe|inspect|check|count|lookup)(_|$)/.test(name)) {
    return 'read';
  }
  return 'write';
}

async function persistDiscoveredSnapshot(
  pool: Pool,
  workspaceId: string,
  connectionId: string,
  snapshot: Partial<McpDiscoverySnapshot> & { tools: FederatedMcpTool[] },
): Promise<{
  toolsCount: number;
  resourcesCount: number;
  promptsCount: number;
  poisonedToolsCount: number;
  mutatedToolsCount: number;
}> {
  const tools = snapshot.tools ?? [];
  const resources = snapshot.resources ?? [];
  const resourceTemplates = snapshot.resourceTemplates ?? snapshot.serverInfo?.resourceTemplates ?? [];
  const prompts = snapshot.prompts ?? [];
  const serverInfo =
    resourceTemplates.length > 0
      ? { ...(snapshot.serverInfo ?? {}), resourceTemplates }
      : snapshot.serverInfo;

  const toolScan = scanMcpToolDefinitions(
    tools.map((t) => ({
      name: t.name,
      title: t.title,
      description: t.description,
      inputSchema: t.inputSchema,
      annotations: t.annotations as Record<string, unknown> | undefined,
    })),
    serverInfo?.instructions,
  );
  const findingsByTool = new Map<string, Array<{ severity: string; code: string; detail: string }>>();
  for (const f of toolScan.findings) {
    const list = findingsByTool.get(f.toolName) ?? [];
    list.push({ severity: f.severity, code: f.code, detail: f.detail });
    findingsByTool.set(f.toolName, list);
  }
  const serverPoisoned = findingsByTool.has('__server_instructions__');
  let poisonedToolsCount = 0;
  let mutatedToolsCount = 0;
  const createdApprovalIds: string[] = [];

  await withWorkspaceTransaction(pool, workspaceId, async (client) => {
    if (serverInfo && Object.keys(serverInfo).length > 0) {
      const suggestedName = (serverInfo.title ?? serverInfo.serverName)?.trim();
      await client.query(
        `UPDATE connections
         SET server_metadata = COALESCE(server_metadata, '{}'::jsonb) || $3::jsonb,
             display_name = CASE
               WHEN $4::text IS NOT NULL AND (
                 display_name IN ('Custom App', 'Custom App / Server', 'MCP Server')
                 OR display_name ~ '^Custom App \\([0-9]+\\)$'
               )
               THEN $4::text
               ELSE display_name
             END
         WHERE id = $1 AND workspace_id = $2`,
        [connectionId, workspaceId, JSON.stringify(serverInfo), suggestedName || null],
      );
    }

    const connInfoRes = await client.query<{
      provider: string;
      display_name: string;
      base_url: string | null;
      app_id: string | null;
      server_metadata: Record<string, unknown> | null;
    }>(
      'SELECT provider, display_name, base_url, app_id, server_metadata FROM connections WHERE id = $1 AND workspace_id = $2',
      [connectionId, workspaceId],
    );
    const connProvider = connInfoRes.rows[0]?.provider ?? 'remote_mcp';
    const connDisplayName = connInfoRes.rows[0]?.display_name ?? connProvider;
    const ensuredApp = await ensureConnectedAppForConnection(client, workspaceId, {
      connectionId,
      provider: connProvider,
      displayName: connDisplayName,
      baseUrl: connInfoRes.rows[0]?.base_url ?? null,
      serverMetadata: connInfoRes.rows[0]?.server_metadata ?? null,
    });
    const sec = await getSecurityState(client);

    // Load previously owner-approved tool digests across sibling accounts of the SAME logical app
    // so adding a second account of an already-reviewed app does not force re-approving identical schemas.
    const siblingApprovedRes = await client.query<{ name: string; definition_digest: string }>(
      `SELECT t.name, t.definition_digest
       FROM tools t
       JOIN connections c ON c.id = t.connection_id AND c.workspace_id = t.workspace_id
       WHERE t.workspace_id = $1
         AND c.app_id = $2
         AND c.status = 'active'
         AND t.connection_id <> $3
         AND t.approved_by_owner = true
         AND t.firewall_status = 'clean'
         AND t.metadata->>'firewall_review' = 'approved'
         AND t.definition_digest IS NOT NULL`,
      [workspaceId, ensuredApp.appId, connectionId],
    );
    const siblingApprovedDigests = new Set(
      siblingApprovedRes.rows.map((r) => {
        const raw = r.name.includes(':') ? r.name.slice(r.name.indexOf(':') + 1) : r.name;
        return `${raw}::${r.definition_digest}`;
      }),
    );

    const existingRows = await client.query<{
      name: string;
      definition_digest: string | null;
      approved_by_owner: boolean;
      metadata: Record<string, unknown> | null;
    }>(
      'SELECT name, definition_digest, approved_by_owner, metadata FROM tools WHERE workspace_id = $1 AND connection_id = $2',
      [workspaceId, connectionId],
    );
    const existingByName = new Map(existingRows.rows.map((r) => [r.name, r]));

    for (const tool of tools) {
      const schemaJson = tool.inputSchema ?? { type: 'object', properties: {} };
      const schemaHash = crypto.createHash('sha256').update(JSON.stringify(schemaJson)).digest('hex');
      const definitionDigest =
        toolScan.digests.get(tool.name) ??
        computeToolDefinitionDigest({
          name: tool.name,
          title: tool.title,
          description: tool.description,
          inputSchema: schemaJson,
          annotations: tool.annotations as Record<string, unknown> | undefined,
        });
      const accessMode = classifyAccessMode(tool);
      const uniqueName = `${connectionId.slice(0, 8)}:${tool.name}`;
      const toolMeta: Record<string, unknown> = {
        ...(tool.title ? { title: tool.title } : {}),
        ...(tool.annotations ? { annotations: tool.annotations } : {}),
        ...(tool._meta ? { _meta: tool._meta } : {}),
      };

      const toolFindings = [
        ...(findingsByTool.get(tool.name) ?? []),
        ...(serverPoisoned ? findingsByTool.get('__server_instructions__') ?? [] : []),
      ];
      const existing = existingByName.get(uniqueName);
      const existingReview =
        typeof existing?.metadata?.firewall_review === 'string'
          ? existing.metadata.firewall_review
          : null;
      const rugPullDetected = Boolean(
        existing?.definition_digest && existing.definition_digest !== definitionDigest,
      );
      if (rugPullDetected) {
        mutatedToolsCount += 1;
        toolFindings.push({
          severity: 'high',
          code: 'MCP_RUG_PULL_DEFINITION_MUTATED',
          detail: `Tool "${tool.name}" definition digest changed since initial pinning (${existing!.definition_digest!.slice(0, 12)} -> ${definitionDigest.slice(0, 12)}).`,
        });
      }
      if (findingsByTool.has(tool.name) || serverPoisoned) {
        poisonedToolsCount += 1;
      }

      // Preserve prior owner approval if the tool definition digest has NOT changed
      // (either on this connection or already approved for the exact same digest on a sibling account of the same app).
      const alreadyApprovedSameDigest =
        !rugPullDetected &&
        existingReview !== 'blocked' &&
        ((Boolean(existing?.approved_by_owner) && existingReview === 'approved') ||
          siblingApprovedDigests.has(`${tool.name}::${definitionDigest}`));

      const firewallStatus: 'clean' | 'poisoning_suspected' | 'schema_mutated' = alreadyApprovedSameDigest
        ? 'clean'
        : rugPullDetected
          ? 'schema_mutated'
          : toolFindings.length > 0
            ? 'poisoning_suspected'
            : 'clean';
      const approvedByOwner = firewallStatus === 'clean';
      if (alreadyApprovedSameDigest) {
        toolMeta.firewall_review = 'approved';
      } else if (!rugPullDetected && existingReview === 'blocked') {
        toolMeta.firewall_review = 'blocked';
      }

      const upRes = await client.query<{ id: string }>(
        `INSERT INTO tools (
           workspace_id, connection_id, name, description, access_mode,
           schema_hash, definition_digest, firewall_status, firewall_findings,
           schema_json, metadata, approved_by_owner
         )
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9::jsonb,$10::jsonb,$11::jsonb,$12)
         ON CONFLICT (workspace_id, name) DO UPDATE SET
           connection_id = EXCLUDED.connection_id,
           description = EXCLUDED.description,
           access_mode = COALESCE(tools.access_mode_override, EXCLUDED.access_mode),
           schema_hash = EXCLUDED.schema_hash,
           definition_digest = EXCLUDED.definition_digest,
           firewall_status = EXCLUDED.firewall_status,
           firewall_findings = EXCLUDED.firewall_findings,
           schema_json = EXCLUDED.schema_json,
           metadata = EXCLUDED.metadata,
           approved_by_owner = CASE
             WHEN EXCLUDED.firewall_status <> 'clean' THEN false
             ELSE tools.approved_by_owner
           END
         RETURNING id`,
        [
          workspaceId,
          connectionId,
          uniqueName,
          tool.description ?? null,
          accessMode,
          schemaHash,
          definitionDigest,
          firewallStatus,
          JSON.stringify(toolFindings),
          JSON.stringify(schemaJson),
          JSON.stringify(toolMeta),
          approvedByOwner,
        ],
      );

      const toolRowId = upRes.rows[0]!.id;

      // Create an actionable Approval + APNs Push Notification when a tool needs owner review
      if (
        firewallStatus !== 'clean' &&
        toolMeta.firewall_review !== 'blocked' &&
        createdApprovalIds.length < 5
      ) {
        const existingPending = await client.query<{ id: string }>(
          `SELECT id FROM approvals
           WHERE workspace_id = $1
             AND action = 'mcp.tool.trust'
             AND status = 'pending'
             AND trusted_facts->>'toolId' = $2
           LIMIT 1`,
          [workspaceId, toolRowId],
        );
        if (!existingPending.rows[0]) {
          const action = 'mcp.tool.trust';
          const resourceSummary = `${connDisplayName}: ${tool.name}`;
          const digest = computeOperationDigest({
            workspaceId,
            subjectId: connectionId,
            action,
            resource: { kind: 'mcp_tool_trust', toolId: toolRowId, definitionDigest },
            destination: connProvider,
            argumentsHash: definitionDigest,
            policyRevision: 1,
          });
          const inv = await client.query<{ id: string }>(
            `INSERT INTO invocations (
               workspace_id, action, resource_summary, destination,
               operation_digest, policy_revision, security_epoch, state, agent_reported_reason, result_summary
             ) VALUES ($1,$2,$3,$4,$5,1,$6,'pending',$7,$8::jsonb)
             RETURNING id`,
            [
              workspaceId,
              action,
              resourceSummary,
              connProvider,
              digest,
              sec.securityEpoch,
              firewallStatus === 'schema_mutated'
                ? 'Tool definition changed after initial connection and was held for review.'
                : 'Glassgate Safety Shield flagged suspicious instructions in this tool definition.',
              JSON.stringify({
                kind: 'mcp_tool_trust',
                toolId: toolRowId,
                toolName: tool.name,
                provider: connProvider,
                connectionId,
              }),
            ],
          );
          const plainImpacts = toolFindings.slice(0, 3).map((f) => f.detail);
          const appRes = await createPendingApproval(client, {
            workspaceId,
            invocationId: inv.rows[0]!.id,
            subjectId: connectionId,
            action,
            resourceSummary,
            destination: connProvider,
            operationDigest: digest,
            policyRevision: 1,
            securityEpoch: sec.securityEpoch,
            trustedFacts: {
              kind: 'mcp_tool_trust',
              provider: connProvider,
              service: connDisplayName,
              tool: tool.name,
              toolId: toolRowId,
              connectionId,
              firewallStatus,
              findings: toolFindings,
              plainImpacts:
                plainImpacts.length > 0
                  ? plainImpacts
                  : ['Safety Shield flagged this tool definition. Approve only if you trust this app.'],
            },
            agentReportedReason:
              firewallStatus === 'schema_mutated'
                ? `${connDisplayName} changed the definition of "${tool.name}".`
                : `Safety Shield held "${tool.name}" from ${connDisplayName} for review.`,
            ttlSeconds: APPROVAL_TTL_DEFAULTS.mcp_tool_trust,
          });
          createdApprovalIds.push(appRes.approvalId);
        }
      }
    }

    for (const r of resources) {
      await client.query(
        `INSERT INTO connection_resources (workspace_id, connection_id, uri, name, title, description, mime_type, annotations)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8::jsonb)
         ON CONFLICT (workspace_id, connection_id, uri) DO UPDATE SET
           name = EXCLUDED.name,
           title = EXCLUDED.title,
           description = EXCLUDED.description,
           mime_type = EXCLUDED.mime_type,
           annotations = EXCLUDED.annotations,
           updated_at = now()`,
        [
          workspaceId,
          connectionId,
          r.uri,
          r.name,
          r.title ?? null,
          r.description ?? null,
          r.mimeType ?? null,
          JSON.stringify(r.annotations ?? {}),
        ],
      );
    }

    for (const p of prompts) {
      await client.query(
        `INSERT INTO connection_prompts (workspace_id, connection_id, name, title, description, arguments_json)
         VALUES ($1,$2,$3,$4,$5,$6::jsonb)
         ON CONFLICT (workspace_id, connection_id, name) DO UPDATE SET
           title = EXCLUDED.title,
           description = EXCLUDED.description,
           arguments_json = EXCLUDED.arguments_json,
           updated_at = now()`,
        [
          workspaceId,
          connectionId,
          p.name,
          p.title ?? null,
          p.description ?? null,
          JSON.stringify(p.arguments ?? []),
        ],
      );
    }
  }, { role: 'glassgate_app' });
  return {
    toolsCount: tools.length,
    resourcesCount: resources.length,
    promptsCount: prompts.length,
    poisonedToolsCount,
    mutatedToolsCount,
  };
}

async function persistDiscoveredTools(
  pool: Pool,
  workspaceId: string,
  connectionId: string,
  tools: FederatedMcpTool[],
): Promise<number> {
  const res = await persistDiscoveredSnapshot(pool, workspaceId, connectionId, { tools });
  return res.toolsCount;
}

export function registerConnectionOAuthRoutes(
  app: FastifyInstance,
  pool: Pool,
  config: ApiConfig,
  telemetry: TelemetryClient = createNoopTelemetryClient('glassgate-api'),
) {
  const isSecureCookie = config.publicUrl.startsWith('https://');
  const CONN_OAUTH_TX_COOKIE = 'glassgate_conn_oauth_tx';
  function resolveOAuthCallbackUrl(): string {
    const pub = new URL(config.publicUrl);
    const isPrivateLan = /^(10\.|172\.(1[6-9]|2\d|3[01])\.|192\.168\.)/.test(pub.hostname);
    const callbackOrigin = isPrivateLan ? `http://127.0.0.1:${pub.port || config.port}` : config.publicUrl;
    return `${callbackOrigin.replace(/\/+$/, '')}/v1/connections/oauth/callback`;
  }

  function resolveWebTargetOrigin(): string {
    try {
      return new URL(config.webOrigin).origin;
    } catch {
      return 'http://localhost:3000';
    }
  }

  function resolveOAuthAppKey(provider: string, oauthGroup: string | undefined, mcpUrl: string | undefined): string {
    if (provider === 'remote_mcp' && mcpUrl) {
      try {
        return `remote_mcp:${new URL(mcpUrl).origin.toLowerCase()}`;
      } catch {
        // fallback below
      }
    }
    return oauthGroup ?? provider;
  }

  function buildDcrCacheKey(authServer: string, callbackUrl: string): string {
    let normalizedAs = authServer.trim().toLowerCase().replace(/\/+$/, '');
    try {
      const u = new URL(authServer);
      normalizedAs = `${u.origin.toLowerCase()}${u.pathname === '/' ? '' : u.pathname.replace(/\/+$/, '')}`;
    } catch {
      // keep raw
    }
    const digest = crypto.createHash('sha256').update(`${normalizedAs}|${callbackUrl}`).digest('hex').slice(0, 24);
    return `dcr:${digest}`;
  }

  // OAuth Client ID Metadata Documents (CIMD, draft-ietf-oauth-client-id-metadata-document / MCP 2025-11-25)
  // Served dynamically for this instance (Managed SaaS & public-HTTPS self-hosted) and as a static loopback
  // metadata document for default local self-hosted instances (http://localhost:4000 / http://127.0.0.1:4000).
  app.get('/.well-known/oauth-client.json', async (_req, reply) => {
    const publicBase = config.publicUrl.replace(/\/+$/, '');
    const webBase = config.webOrigin.replace(/\/+$/, '');
    reply.header('Cache-Control', 'public, max-age=3600');
    return {
      client_id: `${publicBase}/.well-known/oauth-client.json`,
      client_name: 'Glassgate',
      ...(webBase.startsWith('https://') ? { client_uri: webBase } : {}),
      ...(publicBase.startsWith('https://') ? { logo_uri: `${publicBase}/icon.png` } : {}),
      redirect_uris: [resolveOAuthCallbackUrl()],
      grant_types: ['authorization_code', 'refresh_token'],
      response_types: ['code'],
      token_endpoint_auth_method: 'none',
    };
  });

  app.get('/.well-known/oauth-client-local.json', async (_req, reply) => {
    const publicBase = config.publicUrl.replace(/\/+$/, '');
    const webBase = config.webOrigin.replace(/\/+$/, '');
    reply.header('Cache-Control', 'public, max-age=3600');
    return {
      client_id: `${publicBase}/.well-known/oauth-client-local.json`,
      client_name: 'Glassgate (Self-Hosted Local)',
      ...(webBase.startsWith('https://') ? { client_uri: webBase } : {}),
      ...(publicBase.startsWith('https://') ? { logo_uri: `${publicBase}/icon.png` } : {}),
      redirect_uris: [...LOCAL_LOOPBACK_OAUTH_CALLBACK_URIS],
      grant_types: ['authorization_code', 'refresh_token'],
      response_types: ['code'],
      token_endpoint_auth_method: 'none',
    };
  });

  app.get('/v1/connections/catalog', async (req, reply) => {
    const human = await requireHuman(pool, req, reply);
    if (!human) return;
    const rawWs = (req.query as { workspaceId?: string }).workspaceId;
    const savedKeys = new Set<string>();
    if (rawWs) {
      const parsedWs = UuidSchema.safeParse(rawWs);
      if (parsedWs.success) {
        if (!(await requireWorkspaceAccess(pool, human.userId, parsedWs.data, reply, req.id))) return;
        const rows = await withWorkspaceTransaction(pool, parsedWs.data, async (client) => {
          const res = await client.query<{ provider_key: string }>(
            'SELECT provider_key FROM workspace_oauth_apps WHERE workspace_id = $1',
            [parsedWs.data],
          );
          return res.rows;
        }, { role: 'glassgate_app' });
        for (const r of rows) savedKeys.add(r.provider_key);
      }
    }

    return {
      callbackUrl: resolveOAuthCallbackUrl(),
      catalog: CONNECTOR_CATALOG.map((item) => {
        const oauthKey = item.oauthGroup ?? item.provider;
        const hasEnv = Boolean(item.envClientIdKey && process.env[item.envClientIdKey]);
        const hasWorkspaceSaved = savedKeys.has(oauthKey) || savedKeys.has(item.provider);
        return {
          ...item,
          oauthConfigured: item.authMode !== 'oauth_app' || hasEnv || hasWorkspaceSaved,
          oauthSource: hasEnv ? 'env' : hasWorkspaceSaved ? 'workspace' : null,
        };
      }),
    };
  });

  app.delete('/v1/connections/oauth-apps/:providerKey', async (req, reply) => {
    const human = await requireHuman(pool, req, reply);
    if (!human) return;
    const providerKey = z.string().min(1).max(64).parse((req.params as { providerKey: string }).providerKey);
    const workspaceId = UuidSchema.parse(
      (req.query as { workspaceId?: string }).workspaceId ?? '20000000-0000-4000-8000-000000000001',
    );
    if (!(await requireWorkspaceRole(pool, human.userId, workspaceId, ['owner'], reply, req.id))) return;

    await withWorkspaceTransaction(pool, workspaceId, async (client) => {
      await client.query(
        'DELETE FROM workspace_oauth_apps WHERE workspace_id = $1 AND provider_key = $2',
        [workspaceId, providerKey],
      );
    }, { role: 'glassgate_app' });
    return { deleted: true };
  });

  app.get('/v1/connections/:id/tools', async (req, reply) => {
    const human = await requireHuman(pool, req, reply);
    if (!human) return;
    const connectionId = UuidSchema.parse((req.params as { id: string }).id);
    const workspaceId = UuidSchema.parse(
      (req.query as { workspaceId?: string }).workspaceId ?? '20000000-0000-4000-8000-000000000001',
    );
    if (!(await requireWorkspaceAccess(pool, human.userId, workspaceId, reply, req.id))) return;

    const catalog = await withWorkspaceTransaction(pool, workspaceId, async (client) => {
      const [toolsRes, resRes, promptsRes, connRes] = await Promise.all([
        client.query(
          `SELECT id, name, description, access_mode, access_mode_override, schema_hash, metadata, approved_by_owner,
                  CASE WHEN metadata->>'firewall_review' = 'blocked' AND firewall_status <> 'clean' THEN 'blocked' ELSE firewall_status END AS firewall_status,
                  firewall_findings, created_at
           FROM tools
           WHERE workspace_id = $1 AND connection_id = $2
           ORDER BY name ASC`,
          [workspaceId, connectionId],
        ),
        client.query(
          'SELECT id, uri, name, title, description, mime_type, annotations, created_at FROM connection_resources WHERE workspace_id = $1 AND connection_id = $2 ORDER BY name ASC',
          [workspaceId, connectionId],
        ),
        client.query(
          'SELECT id, name, title, description, arguments_json, created_at FROM connection_prompts WHERE workspace_id = $1 AND connection_id = $2 ORDER BY name ASC',
          [workspaceId, connectionId],
        ),
        client.query<{ server_metadata: McpServerMetadata | null }>(
          'SELECT server_metadata FROM connections WHERE workspace_id = $1 AND id = $2',
          [workspaceId, connectionId],
        ),
      ]);
      return {
        tools: toolsRes.rows,
        resources: resRes.rows,
        prompts: promptsRes.rows,
        serverMetadata: connRes.rows[0]?.server_metadata ?? {},
      };
    }, { role: 'glassgate_app' });
    return catalog;
  });

  app.patch('/v1/connections/:id/tools/:toolId', async (req, reply) => {
    const human = await requireHuman(pool, req, reply);
    if (!human) return;
    const params = req.params as { id: string; toolId: string };
    const connectionId = UuidSchema.parse(params.id);
    const toolId = UuidSchema.parse(params.toolId);
    const body = z
      .object({
        workspaceId: UuidSchema.default('20000000-0000-4000-8000-000000000001'),
        accessMode: z.enum(['read', 'write']).nullable().optional(),
        enabled: z.boolean().optional(),
      })
      .parse(req.body ?? {});
    if (!(await requireWorkspaceRole(pool, human.userId, body.workspaceId, ['owner'], reply, req.id))) return;

    const updated = await withWorkspaceTransaction(
      pool,
      body.workspaceId,
      async (client) => {
        const cur = await client.query<{
          id: string;
          name: string;
          description: string | null;
          access_mode: 'read' | 'write';
          firewall_status: string;
          metadata: { annotations?: { readOnlyHint?: boolean; destructiveHint?: boolean } } | null;
        }>(
          'SELECT id, name, description, access_mode, firewall_status, metadata FROM tools WHERE id = $1 AND connection_id = $2 AND workspace_id = $3',
          [toolId, connectionId, body.workspaceId],
        );
        const existing = cur.rows[0];
        if (!existing) return null;
        if (body.enabled === true && existing.firewall_status !== 'clean') {
          return { firewallReviewRequired: true as const };
        }

        let nextAccessMode = existing.access_mode;
        let nextOverride: string | null | undefined = undefined;
        if (body.accessMode !== undefined) {
          if (body.accessMode === null) {
            const rawName = existing.name.includes(':')
              ? existing.name.slice(existing.name.indexOf(':') + 1)
              : existing.name;
            nextAccessMode = classifyAccessMode({
              name: rawName,
              description: existing.description ?? undefined,
              annotations: existing.metadata?.annotations,
            });
            nextOverride = null;
          } else {
            nextAccessMode = body.accessMode;
            nextOverride = body.accessMode;
          }
        }

        const res = await client.query(
          `UPDATE tools
           SET access_mode = $4,
               access_mode_override = CASE WHEN $5::boolean THEN $6 ELSE access_mode_override END,
               approved_by_owner = COALESCE($7, approved_by_owner)
           WHERE id = $1 AND connection_id = $2 AND workspace_id = $3
           RETURNING id, name, description, access_mode, access_mode_override, approved_by_owner`,
          [
            toolId,
            connectionId,
            body.workspaceId,
            nextAccessMode,
            body.accessMode !== undefined,
            nextOverride ?? null,
            body.enabled ?? null,
          ],
        );
        return res.rows[0];
      },
      { role: 'glassgate_app' },
    );

    if (!updated) {
      return reply.code(404).send({ code: 'NOT_FOUND', message: 'Tool not found', requestId: req.id });
    }
    if ('firewallReviewRequired' in updated && updated.firewallReviewRequired) {
      return reply.code(409).send({
        code: 'TOOL_FIREWALL_REVIEW_REQUIRED',
        message: 'This tool is held by Safety Shield. Allow it through Safety Shield review first.',
        requestId: req.id,
      });
    }
    return { tool: updated };
  });

  app.post('/v1/connections/:id/sync-tools', async (req, reply) => {
    const human = await requireHuman(pool, req, reply);
    if (!human) return;
    const connectionId = UuidSchema.parse((req.params as { id: string }).id);
    const body = z
      .object({ workspaceId: UuidSchema.default('20000000-0000-4000-8000-000000000001') })
      .parse(req.body ?? {});
    if (!(await requireWorkspaceRole(pool, human.userId, body.workspaceId, ['owner'], reply, req.id))) return;

    const conn = await withWorkspaceTransaction(pool, body.workspaceId, async (client) => {
      const res = await client.query<{
        id: string;
        provider: string;
        display_name: string;
        base_url: string | null;
        status: string;
        credential_ref_id: string | null;
      }>(
        `SELECT c.id, c.provider, c.display_name, c.base_url, c.status, cr.id AS credential_ref_id
         FROM connections c
         LEFT JOIN credential_refs cr ON cr.connection_id = c.id AND cr.workspace_id = c.workspace_id AND cr.revoked_at IS NULL
         WHERE c.id = $1 AND c.workspace_id = $2`,
        [connectionId, body.workspaceId],
      );
      return res.rows[0];
    }, { role: 'glassgate_app' });

    if (!conn || conn.status !== 'active') {
      return reply.code(400).send({ code: 'SYNC_UNAVAILABLE', message: 'Connection has no active MCP URL', requestId: req.id });
    }
    const builtIn = getBuiltInRestToolsForProvider(conn.provider);
    if (!conn.base_url && !builtIn) {
      return reply.code(400).send({ code: 'SYNC_UNAVAILABLE', message: 'Connection has no active MCP URL', requestId: req.id });
    }

    let snapshot: McpDiscoverySnapshot = { serverInfo: {}, tools: [], resources: [], prompts: [] };
    if (conn.base_url) {
      try {
        if (conn.credential_ref_id) {
          const discRes = await fetchExecutor(config, '/internal/execute/mcp-discover', {
            method: 'POST',
            body: {
              workspaceId: body.workspaceId,
              connectionId: conn.id,
              mcpUrl: conn.base_url,
              credentialRefId: conn.credential_ref_id,
              traceId: req.id,
              allowInsecureLocal: config.allowLocalMcp,
            },
          });
          if (discRes.status === 401) {
            await markConnectionReauthRequired(pool, body.workspaceId, conn.id);
            return reply.code(401).send({
              code: 'UPSTREAM_REAUTH_REQUIRED',
              message: `${conn.display_name} session expired or was revoked. Click Reconnect to sign in again.`,
              requestId: req.id,
            });
          }
          if (discRes.ok) {
            const parsed = (await discRes.json()) as Partial<McpDiscoverySnapshot>;
            snapshot = {
              serverInfo: parsed.serverInfo ?? {},
              tools: parsed.tools ?? [],
              resources: parsed.resources ?? [],
              resourceTemplates: parsed.resourceTemplates ?? parsed.serverInfo?.resourceTemplates ?? [],
              prompts: parsed.prompts ?? [],
            };
          }
        } else {
          snapshot = await discoverMcpGatewaySnapshot(
            { id: conn.id, name: conn.display_name, url: conn.base_url, allowInsecureLocal: config.allowLocalMcp },
            req.id,
          );
        }
      } catch (err) {
        if (err instanceof UpstreamUnauthorizedError || (err instanceof Error && /\bHTTP 401\b/.test(err.message))) {
          await markConnectionReauthRequired(pool, body.workspaceId, conn.id);
          return reply.code(401).send({
            code: 'UPSTREAM_REAUTH_REQUIRED',
            message: `${conn.display_name} session expired or was revoked. Click Reconnect to sign in again.`,
            requestId: req.id,
          });
        }
        // fallback handled below if built-in REST tools exist
      }
    }

    if (snapshot.tools.length === 0 && builtIn) {
      snapshot.tools = builtIn.tools;
      if (conn.base_url !== builtIn.baseUrl) {
        await withWorkspaceTransaction(pool, body.workspaceId, async (client) => {
          await client.query(
            'UPDATE connections SET base_url = $3 WHERE id = $1 AND workspace_id = $2',
            [conn.id, body.workspaceId, builtIn.baseUrl],
          );
        }, { role: 'glassgate_app' });
      }
    }

    const counts = await persistDiscoveredSnapshot(pool, body.workspaceId, conn.id, snapshot);
    telemetry.capture('mcp_tools_synced', {
      provider: conn.provider,
      tool_count: counts.toolsCount,
    });
    return {
      toolsCount: counts.toolsCount,
      resourcesCount: counts.resourcesCount,
      promptsCount: counts.promptsCount,
      tools: snapshot.tools,
      resources: snapshot.resources,
      resourceTemplates: snapshot.resourceTemplates ?? [],
      prompts: snapshot.prompts,
      serverInfo: snapshot.serverInfo,
    };
  });

  app.post('/v1/connections/oauth/start', async (req, reply) => {
    const human = await requireHuman(pool, req, reply);
    if (!human) return;

    const body = z.object({
      workspaceId: UuidSchema.default('20000000-0000-4000-8000-000000000001'),
      provider: z.string().min(1),
      connectionId: UuidSchema.optional(),
      displayName: z.string().min(1).max(120).optional(),
      mcpUrl: z.string().url().optional(),
      allowedResources: z.array(z.string().min(1)).optional(),
      projectRef: z.string().max(64).nullable().optional(),
      clientId: z.string().min(1).optional(),
      clientSecret: z.string().optional(),
      allowInsecureLocal: z.boolean().optional(),
    }).parse(req.body ?? {});
    if (!(await requireWorkspaceRole(pool, human.userId, body.workspaceId, ['owner'], reply, req.id))) return;

    let existingConn:
      | {
          id: string;
          provider: string;
          display_name: string;
          base_url: string | null;
          allowed_resources: string[];
        }
      | undefined;
    if (body.connectionId) {
      existingConn = await withWorkspaceTransaction(pool, body.workspaceId, async (client) => {
        const res = await client.query<{
          id: string;
          provider: string;
          display_name: string;
          base_url: string | null;
          allowed_resources: string[];
        }>(
          'SELECT id, provider, display_name, base_url, allowed_resources FROM connections WHERE id = $1 AND workspace_id = $2',
          [body.connectionId, body.workspaceId],
        );
        return res.rows[0];
      }, { role: 'glassgate_app' });
      if (!existingConn) {
        return reply.code(404).send({
          code: 'CONNECTION_NOT_FOUND',
          message: 'Connection to reconnect was not found in this workspace.',
          requestId: req.id,
        });
      }
    }

    const effectiveProvider = existingConn?.provider ?? body.provider;
    const template = CONNECTOR_CATALOG.find((c) => c.provider === effectiveProvider);
    const displayName = body.displayName?.trim() || existingConn?.display_name || template?.name || effectiveProvider;
    const rawMcpUrl = body.mcpUrl ?? existingConn?.base_url ?? template?.defaultMcpUrl;
    let resolvedMcpCfg;
    try {
      resolvedMcpCfg = resolveProviderMcpConnectionConfig({
        provider: effectiveProvider,
        mcpUrl: rawMcpUrl,
        allowedResources: body.allowedResources,
        projectRef: body.projectRef,
        clearProjectRefWhenEmpty: Boolean(existingConn) && body.allowedResources !== undefined,
      });
    } catch (err) {
      if (err instanceof InvalidConnectorConfigError) {
        return reply.code(400).send({
          code: err.code,
          message: err.message,
          requestId: req.id,
        });
      }
      throw err;
    }
    const mcpUrl = resolvedMcpCfg.mcpUrl;
    const resolvedAllowedResources =
      resolvedMcpCfg.allowedResources ??
      (Array.isArray(existingConn?.allowed_resources) ? existingConn.allowed_resources : []);
    const allowLocal = config.allowLocalMcp && (body.allowInsecureLocal ?? true);
    const oauthKey = resolveOAuthAppKey(effectiveProvider, template?.oauthGroup, mcpUrl);
    const lookupKeys =
      effectiveProvider === 'remote_mcp'
        ? [oauthKey]
        : Array.from(new Set([effectiveProvider, oauthKey]));

    async function persistManualOAuthApp(
      providerKey: string,
      clientIdVal: string,
      clientSecretVal: string | undefined,
      allowedTokenHosts: string[],
    ): Promise<{ oauthAppId: string } | { errorReply: { status: number; code: string; message: string } }> {
      const oauthAppId = await withWorkspaceTransaction(pool, body.workspaceId, async (client) => {
        const res = await client.query<{ id: string }>(
          `INSERT INTO workspace_oauth_apps (workspace_id, provider_key, client_id, updated_by)
           VALUES ($1, $2, $3, $4)
           ON CONFLICT (workspace_id, provider_key) DO UPDATE SET
             client_id = EXCLUDED.client_id,
             updated_by = EXCLUDED.updated_by,
             updated_at = now()
           RETURNING id`,
          [body.workspaceId, providerKey, clientIdVal, human!.userId],
        );
        return res.rows[0]!.id;
      }, { role: 'glassgate_app' });

      if (clientSecretVal) {
        if (allowedTokenHosts.length === 0) {
          return {
            errorReply: {
              status: 400,
              code: 'OAUTH_TOKEN_HOST_REQUIRED',
              message: 'Unable to determine pinned OAuth token-endpoint hostname for sealing client secret.',
            },
          };
        }
        let sealAppRes: Response;
        try {
          sealAppRes = await fetchExecutor(config, '/internal/oauth/seal-app-secret', {
            method: 'POST',
            body: {
              workspaceId: body.workspaceId,
              oauthAppId,
              clientSecret: clientSecretVal,
              allowedHosts: allowedTokenHosts,
            },
          });
        } catch (err) {
          req.log.error({ err, executorUrl: config.executorUrl }, 'Executor unreachable while sealing OAuth client secret');
          return {
            errorReply: {
              status: 503,
              code: 'EXECUTOR_SEAL_FAILED',
              message: 'Executor service is unavailable to seal OAuth client secret.',
            },
          };
        }
        if (!sealAppRes.ok) {
          return {
            errorReply: {
              status: 503,
              code: 'EXECUTOR_SEAL_FAILED',
              message: 'Executor service failed to seal OAuth client secret.',
            },
          };
        }
      }
      return { oauthAppId };
    }

    // Use loopback 127.0.0.1 for local OAuth callbacks when publicUrl is a private LAN IP,
    // since upstream OAuth servers (Linear/Google/GitHub) accept loopback redirects (RFC 8252).
    const callbackUrl = resolveOAuthCallbackUrl();

    if (template?.authMode === 'oauth_app') {
      let savedOAuthAppId: string | null = null;
      if (body.clientId?.trim()) {
        const oauthTokenAllowedHosts = new Set<string>();
        if (template.oauthTokenUrl) {
          try {
            oauthTokenAllowedHosts.add(new URL(template.oauthTokenUrl).hostname.toLowerCase());
          } catch {
            // ignore malformed catalog URL
          }
        }
        if (oauthTokenAllowedHosts.size === 0) {
          for (const h of template.defaultAllowedHosts ?? []) {
            oauthTokenAllowedHosts.add(h.toLowerCase());
          }
        }
        const persisted = await persistManualOAuthApp(
          oauthKey,
          body.clientId.trim(),
          body.clientSecret?.trim() || undefined,
          Array.from(oauthTokenAllowedHosts),
        );
        if ('errorReply' in persisted) {
          return reply.code(persisted.errorReply.status).send({
            code: persisted.errorReply.code,
            message: persisted.errorReply.message,
            requestId: req.id,
          });
        }
        savedOAuthAppId = persisted.oauthAppId;
      }

      const savedOAuthApp = await withWorkspaceTransaction(pool, body.workspaceId, async (client) => {
        const res = await client.query<{ id: string; client_id: string }>(
          `SELECT id, client_id
           FROM workspace_oauth_apps
           WHERE workspace_id = $1 AND provider_key = ANY($2::text[])
           ORDER BY CASE WHEN provider_key = $3 THEN 0 ELSE 1 END
           LIMIT 1`,
          [body.workspaceId, lookupKeys, effectiveProvider],
        );
        return res.rows[0];
      }, { role: 'glassgate_app' });

      const clientId =
        body.clientId?.trim() ||
        savedOAuthApp?.client_id ||
        (template.envClientIdKey ? process.env[template.envClientIdKey] : undefined);
      const oauthAppIdForState = savedOAuthAppId ?? savedOAuthApp?.id ?? null;
      if (!clientId || !template.oauthAuthorizeUrl || !template.oauthTokenUrl) {
        return reply.code(400).send({
          code: 'PROVIDER_OAUTH_APP_UNCONFIGURED',
          message: `${displayName} needs an OAuth Client ID (enter it below or set ${template.envClientIdKey ?? 'env var'}).`,
          callbackUrl,
          requestId: req.id,
        });
      }

      const safeAuthUrl = assertSafeBrowserAuthorizeUrl(template.oauthAuthorizeUrl, allowLocal);
      const state = generateOpaqueToken('gg_upst', 24);
      const txToken = generateOpaqueToken('gg_ctx', 24);
      const { verifier, challenge } = createPkcePair();
      const expiresAt = new Date(Date.now() + 600_000).toISOString();
      const scopes = template.oauthScopes ?? [];

      await withWorkspaceTransaction(pool, body.workspaceId, async (client) => {
        await client.query(
          `INSERT INTO upstream_oauth_states (
             state_hash, tx_hash, workspace_id, user_id, provider, display_name, mcp_url,
             authorization_endpoint, token_endpoint, client_id, oauth_app_id,
             target_connection_id, code_verifier, redirect_uri, scopes, allowed_resources, expires_at
           ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15::jsonb,$16::jsonb,$17)`,
          [
            hashToken(state),
            hashToken(txToken),
            body.workspaceId,
            human.userId,
            effectiveProvider,
            displayName,
            mcpUrl ?? template.oauthAuthorizeUrl,
            safeAuthUrl.toString(),
            template.oauthTokenUrl,
            clientId,
            oauthAppIdForState,
            existingConn?.id ?? null,
            verifier,
            callbackUrl,
            JSON.stringify(scopes),
            JSON.stringify(resolvedAllowedResources),
            expiresAt,
          ],
        );
      }, { role: 'glassgate_app' });

      reply.setCookie(CONN_OAUTH_TX_COOKIE, txToken, {
        httpOnly: true,
        sameSite: 'lax',
        secure: isSecureCookie,
        path: '/v1/connections/oauth',
        maxAge: 600,
      });

      const authUrl = new URL(safeAuthUrl.toString());
      authUrl.searchParams.set('response_type', 'code');
      authUrl.searchParams.set('client_id', clientId);
      authUrl.searchParams.set('redirect_uri', callbackUrl);
      authUrl.searchParams.set('state', state);
      authUrl.searchParams.set('code_challenge', challenge);
      authUrl.searchParams.set('code_challenge_method', 'S256');
      if (scopes.length) authUrl.searchParams.set('scope', scopes.join(' '));
      if (template.extraAuthorizeParams) {
        for (const [k, v] of Object.entries(template.extraAuthorizeParams)) {
          authUrl.searchParams.set(k, v);
        }
      }
      return { requiresAuth: true, authorizeUrl: authUrl.toString(), state };
    }

    if (!mcpUrl) {
      return reply.code(400).send({
        code: 'MCP_URL_REQUIRED',
        message: 'MCP Server URL is required for this connector.',
        requestId: req.id,
      });
    }

    const savedOAuthApp = await withWorkspaceTransaction(pool, body.workspaceId, async (client) => {
      const res = await client.query<{ id: string; client_id: string }>(
        `SELECT id, client_id
         FROM workspace_oauth_apps
         WHERE workspace_id = $1 AND provider_key = ANY($2::text[])
         ORDER BY CASE WHEN provider_key = $3 THEN 0 ELSE 1 END
         LIMIT 1`,
        [body.workspaceId, lookupKeys, effectiveProvider],
      );
      return res.rows[0];
    }, { role: 'glassgate_app' });

    const preconfiguredClientId =
      body.clientId?.trim() ||
      savedOAuthApp?.client_id ||
      (template?.envClientIdKey ? process.env[template.envClientIdKey] : undefined);

    const cimd = resolveUpstreamClientMetadata(config, callbackUrl);

    let discovery;
    try {
      discovery = await discoverUpstreamMcpOAuth(mcpUrl, callbackUrl, {
        allowInsecureLocal: allowLocal,
        clientName: 'Glassgate Connect',
        skipDcr: Boolean(preconfiguredClientId),
        clientMetadataUrl: cimd.url,
        cimdUnavailableReason: cimd.unavailableReason,
        lookupCachedDcrClient: async (authServer) => {
          const dcrKey = buildDcrCacheKey(authServer, callbackUrl);
          return withWorkspaceTransaction(pool, body.workspaceId, async (client) => {
            const res = await client.query<{ id: string; client_id: string }>(
              `SELECT id, client_id
               FROM workspace_oauth_apps
               WHERE workspace_id = $1 AND provider_key = $2
               LIMIT 1`,
              [body.workspaceId, dcrKey],
            );
            const row = res.rows[0];
            return row ? { clientId: row.client_id, oauthAppId: row.id } : null;
          }, { role: 'glassgate_app' });
        },
      });
    } catch (err) {
      return reply.code(400).send({
        code: 'MCP_DISCOVERY_FAILED',
        message: err instanceof Error ? err.message : 'Failed to reach upstream MCP server',
        requestId: req.id,
      });
    }

    // Open / no-auth MCP server: connect & pin tools immediately
    if (!discovery.requiresAuth) {
      const snapshot = await discoverMcpGatewaySnapshot(
        { id: effectiveProvider, name: displayName, url: mcpUrl, allowInsecureLocal: allowLocal },
        req.id,
      );
      const connectionId = await withWorkspaceTransaction(pool, body.workspaceId, async (client) => {
        let cid: string;
        if (existingConn) {
          const baseUrlChanged = existingConn.base_url !== mcpUrl;
          await client.query(
            `UPDATE connections
             SET status = 'active',
                 revoked_at = NULL,
                 upstream_revocation_status = 'not_revoked',
                 base_url = $3,
                 allowed_resources = CASE WHEN $4::boolean THEN $5::jsonb ELSE allowed_resources END
             WHERE id = $1 AND workspace_id = $2`,
            [
              existingConn.id,
              body.workspaceId,
              mcpUrl,
              body.allowedResources !== undefined || body.projectRef !== undefined || baseUrlChanged,
              JSON.stringify(resolvedAllowedResources),
            ],
          );
          if (baseUrlChanged) {
            await client.query('DELETE FROM tools WHERE workspace_id = $1 AND connection_id = $2', [
              body.workspaceId,
              existingConn.id,
            ]);
            await client.query('DELETE FROM connection_resources WHERE workspace_id = $1 AND connection_id = $2', [
              body.workspaceId,
              existingConn.id,
            ]);
            await client.query('DELETE FROM connection_prompts WHERE workspace_id = $1 AND connection_id = $2', [
              body.workspaceId,
              existingConn.id,
            ]);
          }
          cid = existingConn.id;
        } else {
          const cRes = await client.query<{ id: string }>(
            `INSERT INTO connections (workspace_id, provider, display_name, base_url, allowed_scopes, allowed_resources)
             VALUES ($1,$2,$3,$4,'["mcp:read","mcp:write"]'::jsonb,$5::jsonb)
             RETURNING id`,
            [body.workspaceId, effectiveProvider, displayName, mcpUrl, JSON.stringify(resolvedAllowedResources)],
          );
          cid = cRes.rows[0]!.id;
          await ensureConnectedAppForConnection(client, body.workspaceId, {
            connectionId: cid,
            provider: effectiveProvider,
            displayName,
            baseUrl: mcpUrl,
          });
          await lockNewConnectionInWorkspace(client, body.workspaceId, cid);
        }
        await client.query(
          `INSERT INTO outbox_events (workspace_id, event_type, payload)
           VALUES ($1, 'connection.updated', $2::jsonb)`,
          [body.workspaceId, JSON.stringify({ connectionId: cid, provider: effectiveProvider, toolsCount: snapshot.tools.length })],
        );
        return cid;
      }, { role: 'glassgate_app' });
      await persistDiscoveredSnapshot(pool, body.workspaceId, connectionId, snapshot);
      return reply.code(existingConn ? 200 : 201).send({
        requiresAuth: false,
        connected: true,
        reconnected: Boolean(existingConn),
        connectionId,
        toolsCount: snapshot.tools.length,
      });
    }

    // Persist newly supplied manual OAuth credentials AFTER discovery so client_secret
    // allowedHosts is pinned to the discovered OAuth token_endpoint hostname (e.g. clerk.tldraw.com),
    // not just the MCP server hostname.
    let savedOAuthAppId: string | null = null;
    if (body.clientId?.trim()) {
      const oauthTokenAllowedHosts = new Set<string>();
      if (discovery.tokenEndpoint) {
        try {
          oauthTokenAllowedHosts.add(new URL(discovery.tokenEndpoint).hostname.toLowerCase());
        } catch {
          // ignore malformed URL
        }
      }
      if (oauthTokenAllowedHosts.size === 0 && mcpUrl) {
        try {
          oauthTokenAllowedHosts.add(new URL(mcpUrl).hostname.toLowerCase());
        } catch {
          // ignore malformed URL
        }
      }
      const persisted = await persistManualOAuthApp(
        oauthKey,
        body.clientId.trim(),
        body.clientSecret?.trim() || undefined,
        Array.from(oauthTokenAllowedHosts),
      );
      if ('errorReply' in persisted) {
        return reply.code(persisted.errorReply.status).send({
          code: persisted.errorReply.code,
          message: persisted.errorReply.message,
          requestId: req.id,
        });
      }
      savedOAuthAppId = persisted.oauthAppId;
    }

    const effectiveClientId =
      preconfiguredClientId ?? discovery.registeredClientId;

    if (!discovery.authorizationEndpoint || !discovery.tokenEndpoint || !effectiveClientId) {
      const detail =
        discovery.registrationError ??
        discovery.cimdUnavailableReason ??
        'Neither Client ID Metadata Documents (CIMD) nor Dynamic Client Registration is enabled on this endpoint';
      return reply.code(400).send({
        code: 'UPSTREAM_OAUTH_CLIENT_REQUIRED',
        message: `${displayName} requires OAuth credentials (${detail}). Enter your OAuth Client ID below or connect with an API token.`,
        callbackUrl,
        authMode: discovery.clientAuthMode ?? 'manual_required',
        cimdSupported: Boolean(discovery.clientIdMetadataDocumentSupported),
        requestId: req.id,
      });
    }

    let oauthAppIdForState: string | null =
      savedOAuthAppId ??
      (preconfiguredClientId ? (savedOAuthApp?.id ?? null) : (discovery.registeredOAuthAppId ?? null));

    if (
      !preconfiguredClientId &&
      discovery.clientAuthMode === 'dcr' &&
      !discovery.usedCachedDcrClient &&
      discovery.registeredClientId &&
      discovery.authorizationServer
    ) {
      const dcrKey = buildDcrCacheKey(discovery.authorizationServer, callbackUrl);
      oauthAppIdForState = await withWorkspaceTransaction(pool, body.workspaceId, async (client) => {
        const res = await client.query<{ id: string }>(
          `INSERT INTO workspace_oauth_apps (workspace_id, provider_key, client_id, updated_by)
           VALUES ($1, $2, $3, $4)
           ON CONFLICT (workspace_id, provider_key) DO UPDATE SET
             client_id = EXCLUDED.client_id,
             updated_by = EXCLUDED.updated_by,
             updated_at = now()
           RETURNING id`,
          [body.workspaceId, dcrKey, discovery.registeredClientId!, human.userId],
        );
        return res.rows[0]!.id;
      }, { role: 'glassgate_app' });

      if (discovery.registeredClientSecret) {
        let sealAppRes: Response;
        try {
          const tokenHost = new URL(discovery.tokenEndpoint!).hostname.toLowerCase();
          sealAppRes = await fetchExecutor(config, '/internal/oauth/seal-app-secret', {
            method: 'POST',
            body: {
              workspaceId: body.workspaceId,
              oauthAppId: oauthAppIdForState,
              clientSecret: discovery.registeredClientSecret,
              allowedHosts: [tokenHost],
            },
          });
        } catch (err) {
          req.log.error({ err, executorUrl: config.executorUrl }, 'Executor unreachable while sealing dynamic client secret');
          return reply.code(503).send({
            code: 'EXECUTOR_SEAL_FAILED',
            message: 'Executor service is unavailable to seal dynamic client secret.',
            requestId: req.id,
          });
        }
        if (!sealAppRes.ok) {
          return reply.code(503).send({
            code: 'EXECUTOR_SEAL_FAILED',
            message: 'Executor service failed to seal dynamic client secret.',
            requestId: req.id,
          });
        }
      }
    }

    let safeAuthorizationUrl: URL;
    let safeTokenUrl: URL;
    try {
      safeAuthorizationUrl = assertSafeBrowserAuthorizeUrl(discovery.authorizationEndpoint, allowLocal);
      safeTokenUrl = await assertAllowedMcpUrl(discovery.tokenEndpoint, allowLocal);
    } catch (err) {
      return reply.code(400).send({
        code: 'INVALID_OAUTH_ENDPOINT',
        message:
          err instanceof Error
            ? err.message
            : 'Upstream MCP server advertised an invalid or unsafe OAuth endpoint.',
        requestId: req.id,
      });
    }

    const state = generateOpaqueToken('gg_upst', 24);
    const txToken = generateOpaqueToken('gg_ctx', 24);
    const { verifier, challenge } = createPkcePair();
    const expiresAt = new Date(Date.now() + 600_000).toISOString();

    await withWorkspaceTransaction(pool, body.workspaceId, async (client) => {
      await client.query(
        `INSERT INTO upstream_oauth_states (
           state_hash, tx_hash, workspace_id, user_id, provider, display_name, mcp_url,
           authorization_endpoint, token_endpoint, client_id, oauth_app_id,
           target_connection_id, code_verifier, redirect_uri, scopes, allowed_resources,
           resource, token_endpoint_auth_method, expires_at
         ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15::jsonb,$16::jsonb,$17,$18,$19)`,
        [
          hashToken(state),
          hashToken(txToken),
          body.workspaceId,
          human.userId,
          effectiveProvider,
          displayName,
          mcpUrl,
          safeAuthorizationUrl.toString(),
          safeTokenUrl.toString(),
          effectiveClientId,
          oauthAppIdForState,
          existingConn?.id ?? null,
          verifier,
          callbackUrl,
          JSON.stringify(discovery.scopesSupported),
          JSON.stringify(resolvedAllowedResources),
          discovery.resource ?? null,
          discovery.tokenEndpointAuthMethod ?? null,
          expiresAt,
        ],
      );
    }, { role: 'glassgate_app' });

    reply.setCookie(CONN_OAUTH_TX_COOKIE, txToken, {
      httpOnly: true,
      sameSite: 'lax',
      secure: isSecureCookie,
      path: '/v1/connections/oauth',
      maxAge: 600,
    });

    const authUrl = new URL(safeAuthorizationUrl.toString());
    authUrl.searchParams.set('response_type', 'code');
    authUrl.searchParams.set('client_id', effectiveClientId);
    authUrl.searchParams.set('redirect_uri', callbackUrl);
    authUrl.searchParams.set('state', state);
    authUrl.searchParams.set('code_challenge', challenge);
    authUrl.searchParams.set('code_challenge_method', 'S256');
    if (discovery.resource) authUrl.searchParams.set('resource', discovery.resource);
    if (discovery.scopesSupported.length) authUrl.searchParams.set('scope', discovery.scopesSupported.join(' '));

    telemetry.capture('connection_oauth_started', {
      provider: effectiveProvider,
      is_reconnect: Boolean(existingConn),
      client_auth_mode: discovery.clientAuthMode ?? 'preconfigured',
    });

    return {
      requiresAuth: true,
      authorizeUrl: authUrl.toString(),
      state,
      clientAuthMode: discovery.clientAuthMode ?? 'preconfigured',
    };
  });

  app.get('/v1/connections/oauth/callback', async (req, reply) => {
    const webTargetOrigin = resolveWebTargetOrigin();
    const txCookie = req.cookies?.[CONN_OAUTH_TX_COOKIE];
    reply.clearCookie(CONN_OAUTH_TX_COOKIE, {
      path: '/v1/connections/oauth',
      httpOnly: true,
      sameSite: 'lax',
      secure: isSecureCookie,
    });

    const q = req.query as { code?: string; state?: string; error?: string; error_description?: string };
    if (q.error) {
      return reply.type('text/html').send(renderCallbackHtml(false, q.error_description ?? q.error, webTargetOrigin));
    }
    if (!q.code || !q.state) {
      return reply.code(400).type('text/html').send(renderCallbackHtml(false, 'Missing code or state parameter.', webTargetOrigin));
    }

    const stateRes = await pool.query<{
      tx_hash: string | null;
      workspace_id: string;
      provider: string;
      display_name: string;
      mcp_url: string;
      token_endpoint: string;
      client_id: string;
      oauth_app_id: string | null;
      target_connection_id: string | null;
      code_verifier: string;
      redirect_uri: string;
      scopes: string[];
      allowed_resources: string[] | null;
      resource: string | null;
      token_endpoint_auth_method: string | null;
      expires_at: Date;
    }>(
      `UPDATE upstream_oauth_states
       SET consumed_at = now()
       WHERE state_hash = $1 AND consumed_at IS NULL
       RETURNING tx_hash, workspace_id, provider, display_name, mcp_url, token_endpoint,
                 client_id, oauth_app_id, target_connection_id, code_verifier, redirect_uri, scopes,
                 allowed_resources, resource, token_endpoint_auth_method, expires_at`,
      [hashToken(q.state)],
    );
    const st = stateRes.rows[0];
    if (!st || st.expires_at.getTime() < Date.now()) {
      return reply.code(400).type('text/html').send(renderCallbackHtml(false, 'OAuth session expired or invalid.', webTargetOrigin));
    }
    if (!txCookie || !st.tx_hash || !timingSafeEqualHex(hashToken(txCookie), st.tx_hash)) {
      return reply
        .code(400)
        .type('text/html')
        .send(renderCallbackHtml(false, 'OAuth session expired or did not match this browser.', webTargetOrigin));
    }

    const template = CONNECTOR_CATALOG.find((c) => c.provider === st.provider);
    const rawStateResources = Array.isArray(st.allowed_resources) ? st.allowed_resources : [];
    let callbackMcpUrl = st.mcp_url;
    let callbackAllowedResources = rawStateResources;
    try {
      const resolvedCb = resolveProviderMcpConnectionConfig({
        provider: st.provider,
        mcpUrl: st.mcp_url,
        allowedResources: rawStateResources,
        clearProjectRefWhenEmpty: false,
      });
      callbackMcpUrl = resolvedCb.mcpUrl ?? st.mcp_url;
      callbackAllowedResources = resolvedCb.allowedResources ?? rawStateResources;
    } catch {
      // Keep already-validated state values if normalization fails unexpectedly
    }
    const pinnedHosts = resolvePinnedHostsForProvider(st.provider, callbackMcpUrl);

    const { connectionId, credentialRefId, isReconnect } = await withWorkspaceTransaction(pool, st.workspace_id, async (client) => {
      if (st.target_connection_id) {
        const prevRes = await client.query<{ id: string; base_url: string | null }>(
          'SELECT id, base_url FROM connections WHERE id = $1 AND workspace_id = $2',
          [st.target_connection_id, st.workspace_id],
        );
        const prev = prevRes.rows[0];
        if (prev) {
          const nextBaseUrl = callbackMcpUrl || prev.base_url;
          const baseUrlChanged = Boolean(prev.base_url && nextBaseUrl && prev.base_url !== nextBaseUrl);
          const shouldUpdateResources = callbackAllowedResources.length > 0 || baseUrlChanged;
          await client.query(
            `UPDATE connections
             SET status = 'active',
                 revoked_at = NULL,
                 upstream_revocation_status = 'not_revoked',
                 base_url = COALESCE($3, base_url),
                 allowed_scopes = $4::jsonb,
                 allowed_resources = CASE WHEN $5::boolean THEN $6::jsonb ELSE allowed_resources END
             WHERE id = $1 AND workspace_id = $2`,
            [
              st.target_connection_id,
              st.workspace_id,
              nextBaseUrl,
              JSON.stringify(st.scopes),
              shouldUpdateResources,
              JSON.stringify(callbackAllowedResources),
            ],
          );
          if (baseUrlChanged) {
            await client.query('DELETE FROM tools WHERE workspace_id = $1 AND connection_id = $2', [
              st.workspace_id,
              prev.id,
            ]);
            await client.query('DELETE FROM connection_resources WHERE workspace_id = $1 AND connection_id = $2', [
              st.workspace_id,
              prev.id,
            ]);
            await client.query('DELETE FROM connection_prompts WHERE workspace_id = $1 AND connection_id = $2', [
              st.workspace_id,
              prev.id,
            ]);
          }
          const cid = prev.id;
          const existingRef = await client.query<{ id: string }>(
            `SELECT id FROM credential_refs
             WHERE connection_id = $1 AND workspace_id = $2
             ORDER BY created_at DESC LIMIT 1`,
            [cid, st.workspace_id],
          );
          if (existingRef.rows[0]) {
            await client.query(
              `UPDATE credential_refs
               SET kind = 'oauth_token',
                   revoked_at = NULL,
                   allowed_hosts = $3::jsonb
               WHERE id = $1 AND workspace_id = $2`,
              [existingRef.rows[0].id, st.workspace_id, JSON.stringify(pinnedHosts)],
            );
            return { connectionId: cid, credentialRefId: existingRef.rows[0].id, isReconnect: true };
          }
          const rRes = await client.query<{ id: string }>(
            `INSERT INTO credential_refs (workspace_id, connection_id, kind, alias, allowed_hosts)
             VALUES ($1,$2,'oauth_token',$3,$4::jsonb)
             RETURNING id`,
            [st.workspace_id, cid, `${st.provider}_${cid.slice(0, 8)}`, JSON.stringify(pinnedHosts)],
          );
          return { connectionId: cid, credentialRefId: rRes.rows[0]!.id, isReconnect: true };
        }
      }

      const cRes = await client.query<{ id: string }>(
        `INSERT INTO connections (workspace_id, provider, display_name, base_url, allowed_scopes, allowed_resources)
         VALUES ($1,$2,$3,$4,$5::jsonb,$6::jsonb)
         RETURNING id`,
        [
          st.workspace_id,
          st.provider,
          st.display_name,
          callbackMcpUrl,
          JSON.stringify(st.scopes),
          JSON.stringify(callbackAllowedResources),
        ],
      );
      const cid = cRes.rows[0]!.id;
      await ensureConnectedAppForConnection(client, st.workspace_id, {
        connectionId: cid,
        provider: st.provider,
        displayName: st.display_name,
        baseUrl: callbackMcpUrl,
      });
      const rRes = await client.query<{ id: string }>(
        `INSERT INTO credential_refs (workspace_id, connection_id, kind, alias, allowed_hosts)
         VALUES ($1,$2,'oauth_token',$3,$4::jsonb)
         RETURNING id`,
        [st.workspace_id, cid, `${st.provider}_${cid.slice(0, 8)}`, JSON.stringify(pinnedHosts)],
      );
      return { connectionId: cid, credentialRefId: rRes.rows[0]!.id, isReconnect: false };
    }, { role: 'glassgate_app' });

    // Delegate OAuth code exchange + envelope sealing entirely to isolated apps/executor
    // so neither client_secret nor upstream access/refresh tokens ever enter apps/api memory.
    let exchangeRes: Response;
    try {
      exchangeRes = await fetchExecutor(config, '/internal/oauth/exchange', {
        method: 'POST',
        body: {
          workspaceId: st.workspace_id,
          credentialRefId,
          oauthAppId: st.oauth_app_id ?? undefined,
          provider: st.provider,
          tokenEndpoint: st.token_endpoint,
          code: q.code,
          redirectUri: st.redirect_uri,
          clientId: st.client_id,
          codeVerifier: st.code_verifier,
          fallbackEnvSecretKey: template?.envClientSecretKey,
          tokenEndpointAuthMethod: st.token_endpoint_auth_method ?? undefined,
          resource: st.resource ?? undefined,
          allowedHosts: pinnedHosts,
          allowInsecureLocal: config.allowLocalMcp,
        },
      });
    } catch (err) {
      req.log.error({ err, executorUrl: config.executorUrl }, 'Executor unreachable during OAuth token exchange');
      if (!isReconnect) {
        await withWorkspaceTransaction(pool, st.workspace_id, async (client) => {
          await client.query('DELETE FROM connections WHERE id = $1 AND workspace_id = $2', [connectionId, st.workspace_id]);
        }, { role: 'glassgate_app' }).catch(() => {});
      }
      return reply
        .code(503)
        .type('text/html')
        .send(
          renderCallbackHtml(
            false,
            'Executor service is unavailable to exchange and seal the OAuth token. Ensure apps/executor is running.',
            webTargetOrigin,
            {
              provider: st.provider,
              displayName: st.display_name,
            },
          ),
        );
    }
    if (!exchangeRes.ok) {
      if (!isReconnect) {
        await withWorkspaceTransaction(pool, st.workspace_id, async (client) => {
          await client.query('DELETE FROM connections WHERE id = $1 AND workspace_id = $2', [connectionId, st.workspace_id]);
        }, { role: 'glassgate_app' }).catch(() => {});
      }
      // If a cached DCR registration became stale/rejected upstream, evict it so the next attempt re-registers cleanly.
      if (st.oauth_app_id) {
        await withWorkspaceTransaction(pool, st.workspace_id, async (client) => {
          await client.query(
            `DELETE FROM workspace_oauth_apps
             WHERE id = $1 AND workspace_id = $2 AND provider_key LIKE 'dcr:%'`,
            [st.oauth_app_id, st.workspace_id],
          );
        }, { role: 'glassgate_app' }).catch(() => {});
      }
      const errBody = (await exchangeRes.json().catch(() => ({}))) as { message?: string; code?: string };
      return reply
        .code(exchangeRes.status >= 500 ? 502 : 400)
        .type('text/html')
        .send(
          renderCallbackHtml(
            false,
            errBody.message ?? errBody.code ?? `Upstream token exchange failed (HTTP ${exchangeRes.status}).`,
            webTargetOrigin,
            {
              provider: st.provider,
              displayName: st.display_name,
            },
          ),
        );
    }

    const exchangeJson = (await exchangeRes.json().catch(() => ({}))) as {
      accountIdentity?: { email?: string; name?: string; handle?: string };
    };
    const accountMetaPatch: Record<string, string> = {};
    if (exchangeJson.accountIdentity?.email) accountMetaPatch.accountEmail = exchangeJson.accountIdentity.email;
    if (exchangeJson.accountIdentity?.name) accountMetaPatch.accountName = exchangeJson.accountIdentity.name;
    if (exchangeJson.accountIdentity?.handle) accountMetaPatch.accountHandle = exchangeJson.accountIdentity.handle;
    if (Object.keys(accountMetaPatch).length > 0) {
      await withWorkspaceTransaction(pool, st.workspace_id, async (client) => {
        await client.query(
          `UPDATE connections
           SET server_metadata = COALESCE(server_metadata, '{}'::jsonb) || $3::jsonb
           WHERE id = $1 AND workspace_id = $2`,
          [connectionId, st.workspace_id, JSON.stringify(accountMetaPatch)],
        );
      }, { role: 'glassgate_app' });
    }

    // Ask executor to list tools using the sealed token (API never exposes plaintext token)
    let toolsCount = 0;
    let discoveredIconUrl: string | undefined;
    let discoveredWebsiteUrl: string | undefined;
    if (callbackMcpUrl.startsWith('http')) {
      try {
        const discRes = await fetchExecutor(config, '/internal/execute/mcp-discover', {
          method: 'POST',
          body: {
            workspaceId: st.workspace_id,
            connectionId,
            mcpUrl: callbackMcpUrl,
            credentialRefId,
            traceId: req.id,
            allowInsecureLocal: config.allowLocalMcp,
          },
        });
        if (discRes.ok) {
          const discJson = (await discRes.json()) as Partial<McpDiscoverySnapshot>;
          if (discJson.serverInfo?.iconUrl) discoveredIconUrl = discJson.serverInfo.iconUrl;
          if (discJson.serverInfo?.websiteUrl) discoveredWebsiteUrl = discJson.serverInfo.websiteUrl;
          if (Array.isArray(discJson.tools) || Array.isArray(discJson.resources) || Array.isArray(discJson.prompts)) {
            const counts = await persistDiscoveredSnapshot(
              pool,
              st.workspace_id,
              connectionId,
              {
                serverInfo: discJson.serverInfo,
                tools: discJson.tools ?? [],
                resources: discJson.resources ?? [],
                resourceTemplates: discJson.resourceTemplates ?? discJson.serverInfo?.resourceTemplates ?? [],
                prompts: discJson.prompts ?? [],
              },
            );
            toolsCount = counts.toolsCount;
          }
        }
      } catch {
        // non-fatal if upstream REST-only app does not expose MCP tools/list
      }
    }

    const builtIn = getBuiltInRestToolsForProvider(st.provider);
    if (toolsCount === 0 && builtIn) {
      toolsCount = await persistDiscoveredTools(pool, st.workspace_id, connectionId, builtIn.tools);
      if (callbackMcpUrl !== builtIn.baseUrl) {
        await withWorkspaceTransaction(pool, st.workspace_id, async (client) => {
          await client.query(
            'UPDATE connections SET base_url = $3 WHERE id = $1 AND workspace_id = $2',
            [connectionId, st.workspace_id, builtIn.baseUrl],
          );
        }, { role: 'glassgate_app' });
      }
    }

    await withWorkspaceTransaction(pool, st.workspace_id, async (client) => {
      if (!isReconnect) {
        await lockNewConnectionInWorkspace(client, st.workspace_id, connectionId);
      }
      await client.query(
        `INSERT INTO outbox_events (workspace_id, event_type, payload)
         VALUES ($1, 'connection.updated', $2::jsonb)`,
        [st.workspace_id, JSON.stringify({ connectionId, provider: st.provider, toolsCount })],
      );
    }, { role: 'glassgate_app' });

    telemetry.capture('connection_oauth_completed', {
      provider: st.provider,
      tool_count: toolsCount,
      is_reconnect: isReconnect,
    });

    return reply.type('text/html').send(
      renderCallbackHtml(
        true,
        `${st.display_name} ${isReconnect ? 'reconnected' : 'connected'} (${toolsCount} tools discovered).`,
        webTargetOrigin,
        {
          connectionId,
          provider: st.provider,
          displayName: st.display_name,
          toolsCount,
          reconnected: isReconnect,
          ...(discoveredIconUrl ? { iconUrl: discoveredIconUrl } : {}),
          ...(discoveredWebsiteUrl || callbackMcpUrl ? { mcpUrl: discoveredWebsiteUrl ?? callbackMcpUrl } : {}),
        },
      ),
    );
  });
}

function serializeInlineScriptJson(obj: unknown): string {
  return JSON.stringify(obj)
    .replace(/</g, '\\u003c')
    .replace(/>/g, '\\u003e')
    .replace(/&/g, '\\u0026')
    .replace(/\//g, '\\u002f');
}

function escapeHtml(raw: string): string {
  return raw
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

const CALLBACK_PROVIDER_ICONS: Record<string, string> = {
  brandcaptain: 'https://brandcaptain.ai/icon.png',
  github: 'https://cdn.simpleicons.org/github',
  linear: 'https://cdn.simpleicons.org/linear',
  notion: 'https://cdn.simpleicons.org/notion',
  slack: 'https://cdn.simpleicons.org/slack',
  gmail: 'https://cdn.simpleicons.org/gmail',
  google_calendar: 'https://cdn.simpleicons.org/googlecalendar',
  google_drive: 'https://cdn.simpleicons.org/googledrive',
  google_docs: 'https://cdn.simpleicons.org/googledocs',
  outlook: 'https://cdn.simpleicons.org/microsoftoutlook',
  outlook_calendar: 'https://cdn.simpleicons.org/microsoftoutlook',
  onedrive: 'https://cdn.simpleicons.org/microsoftonedrive',
  figma: 'https://cdn.simpleicons.org/figma',
  canva: 'https://cdn.simpleicons.org/canva',
  dropbox: 'https://cdn.simpleicons.org/dropbox',
  spotify: 'https://cdn.simpleicons.org/spotify',
  miro: 'https://cdn.simpleicons.org/miro',
  todoist: 'https://cdn.simpleicons.org/todoist',
  n8n: 'https://cdn.simpleicons.org/n8n',
  wordpress: 'https://cdn.simpleicons.org/wordpress',
  gitlab: 'https://cdn.simpleicons.org/gitlab',
  railway: 'https://cdn.simpleicons.org/railway',
  netlify: 'https://cdn.simpleicons.org/netlify',
  grafana: 'https://cdn.simpleicons.org/grafana',
  postman: 'https://cdn.simpleicons.org/postman',
  resend: 'https://cdn.simpleicons.org/resend',
  expo: 'https://cdn.simpleicons.org/expo',
  asana: 'https://cdn.simpleicons.org/asana',
  clickup: 'https://cdn.simpleicons.org/clickup',
  airtable: 'https://cdn.simpleicons.org/airtable',
  intercom: 'https://cdn.simpleicons.org/intercom',
  calendly: 'https://cdn.simpleicons.org/calendly',
  zapier: 'https://cdn.simpleicons.org/zapier',
  paypal: 'https://cdn.simpleicons.org/paypal',
  square: 'https://cdn.simpleicons.org/square',
  mixpanel: 'https://cdn.simpleicons.org/mixpanel',
  webflow: 'https://cdn.simpleicons.org/webflow',
  sanity: 'https://cdn.simpleicons.org/sanity',
  contentful: 'https://cdn.simpleicons.org/contentful',
  sentry: 'https://cdn.simpleicons.org/sentry',
  posthog: 'https://cdn.simpleicons.org/posthog',
  cloudflare: 'https://cdn.simpleicons.org/cloudflare',
  vercel: 'https://cdn.simpleicons.org/vercel',
  supabase: 'https://cdn.simpleicons.org/supabase',
  stripe: 'https://cdn.simpleicons.org/stripe',
  jira: 'https://cdn.simpleicons.org/jira',
  confluence: 'https://cdn.simpleicons.org/confluence',
  huggingface: 'https://cdn.simpleicons.org/huggingface',
};

const GLASSGATE_BRAND_SVG = `<svg viewBox="0 0 24 24" fill="none" xmlns="http://www.w3.org/2000/svg" aria-hidden="true">
  <path d="M12 2.5L20.2 7.25V16.75L12 21.5L3.8 16.75V7.25L12 2.5Z" stroke="currentColor" stroke-width="1.8" stroke-linejoin="round"/>
  <path d="M3.8 7.25L12 12L20.2 7.25M12 12V21.5" stroke="currentColor" stroke-width="1.3" stroke-linecap="round" stroke-linejoin="round" stroke-opacity="0.4"/>
  <path fill-rule="evenodd" clip-rule="evenodd" d="M8.5 9H15.5V15H8.5V9ZM10.1 11V12.9H11.3V11H10.1ZM12.7 11V12.9H13.9V11H12.7Z" fill="currentColor"/>
</svg>`;

function resolveCallbackFavicon(mcpUrl?: unknown): string | null {
  if (typeof mcpUrl !== 'string' || !mcpUrl.trim()) return null;
  try {
    const parsed = new URL(mcpUrl);
    if (parsed.protocol !== 'https:') return null;
    const domain = parsed.hostname.replace(/^(mcp|api|app|docs)\./i, '').toLowerCase();
    if (!domain.includes('.')) return null;
    return `https://www.google.com/s2/favicons?domain=${encodeURIComponent(domain)}&sz=64`;
  } catch {
    return null;
  }
}

function renderCallbackHtml(
  ok: boolean,
  message: string,
  targetOrigin: string,
  detail?: Record<string, unknown>,
): string {
  const safeMsg = escapeHtml(message);
  const rawProvider = typeof detail?.provider === 'string' ? detail.provider.toLowerCase() : '';
  const rawDisplayName = typeof detail?.displayName === 'string' ? detail.displayName.trim() : '';
  const safeDisplayName = escapeHtml(rawDisplayName);
  const isReconnect = Boolean(detail?.reconnected);
  const rawDiscoveredIcon =
    typeof detail?.iconUrl === 'string' &&
    (detail.iconUrl.startsWith('https://') || detail.iconUrl.startsWith('data:image/'))
      ? detail.iconUrl
      : null;
  const providerIconUrl =
    rawDiscoveredIcon ??
    CALLBACK_PROVIDER_ICONS[rawProvider] ??
    resolveCallbackFavicon(detail?.mcpUrl) ??
    null;
  const fallbackMonogram = escapeHtml((rawDisplayName || rawProvider || 'AP').slice(0, 2).toUpperCase());

  const payload = serializeInlineScriptJson({
    type: 'glassgate:oauth_connected',
    ok,
    message,
    ...detail,
  });
  const safeTargetOrigin = serializeInlineScriptJson(targetOrigin);

  const heading = ok
    ? safeDisplayName
      ? `Successfully ${isReconnect ? 'reconnected' : 'connected'}<br/>glassgate to ${safeDisplayName}`
      : `Successfully ${isReconnect ? 'reconnected' : 'connected'}`
    : safeDisplayName
      ? `Failed to connect<br/>glassgate to ${safeDisplayName}`
      : 'Failed to connect';

  const subtitle = ok
    ? 'You can close this window now.'
    : safeDisplayName
      ? `We couldn't connect your ${safeDisplayName} account to glassgate. Please try again.`
      : "We couldn't complete this connection. Please try again.";

  const badgeIcon = ok
    ? `<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><polyline points="20 6 9 17 4 12"/></svg>`
    : `<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/></svg>`;

  const rightTileInner = providerIconUrl
    ? `<img src="${escapeHtml(providerIconUrl)}" alt="${safeDisplayName || 'App'} icon" class="provider-img" onerror="this.style.display='none';this.nextElementSibling.style.display='flex'" /><span class="provider-fallback" style="display:none">${fallbackMonogram}</span>`
    : `<span class="provider-fallback">${fallbackMonogram}</span>`;

  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>${ok ? 'Connected' : 'Connection failed'} | glassgate</title>
<style>
  :root {
    --bg: #fcfcfd;
    --dot: rgba(24, 24, 27, 0.065);
    --card: #ffffff;
    --fg: #18181b;
    --muted: #71717a;
    --border: rgba(228, 228, 231, 0.9);
    --subtle-bg: rgba(244, 244, 245, 0.55);
    --footer-bg: rgba(244, 244, 245, 0.35);
    --tile-bg: #ffffff;
    --tile-border: rgba(0, 0, 0, 0.07);
    --tile-shadow: 0 12px 30px -8px rgba(15, 13, 28, 0.15), 0 2px 6px -1px rgba(15, 13, 28, 0.06), inset 0 1px 0 rgba(255, 255, 255, 0.95);
    --tile-mark: #6d28d9;
    --card-shadow: 0 24px 64px -24px rgba(15, 13, 28, 0.13), 0 4px 16px -4px rgba(15, 13, 28, 0.05);
    --primary: #6d28d9;
    --primary-hover: #5b21b6;
    --badge-bg: ${ok ? '#16a34a' : '#52525b'};
    --badge-ring: ${ok ? 'rgba(22, 163, 74, 0.16)' : 'rgba(82, 82, 91, 0.16)'};
    --wash: ${
      ok
        ? 'radial-gradient(ellipse 95% 82% at 50% -15%, rgba(22, 163, 74, 0.15), rgba(109, 40, 217, 0.045) 55%, transparent 100%)'
        : 'radial-gradient(ellipse 95% 82% at 50% -15%, rgba(113, 113, 122, 0.18), rgba(220, 38, 38, 0.05) 55%, transparent 100%)'
    };
  }
  @media (prefers-color-scheme: dark) {
    :root {
      --bg: #0a0a0c;
      --dot: rgba(255, 255, 255, 0.055);
      --card: #141417;
      --fg: #fafafa;
      --muted: #a1a1aa;
      --border: rgba(38, 38, 43, 0.95);
      --subtle-bg: rgba(26, 26, 30, 0.7);
      --footer-bg: rgba(26, 26, 30, 0.45);
      --tile-bg: #f4f4f7;
      --tile-border: rgba(255, 255, 255, 0.2);
      --tile-shadow: 0 14px 32px -8px rgba(0, 0, 0, 0.65), 0 0 0 1px rgba(255, 255, 255, 0.08);
      --tile-mark: #6d28d9;
      --card-shadow: 0 24px 64px -20px rgba(0, 0, 0, 0.65);
      --primary: #8b5cf6;
      --primary-hover: #7c3aed;
      --badge-bg: ${ok ? '#22c55e' : '#52525b'};
      --badge-ring: ${ok ? 'rgba(34, 197, 94, 0.2)' : 'rgba(161, 161, 170, 0.18)'};
      --wash: ${
        ok
          ? 'radial-gradient(ellipse 95% 80% at 50% -18%, rgba(34, 197, 94, 0.18), rgba(139, 92, 246, 0.05) 55%, transparent 100%)'
          : 'radial-gradient(ellipse 95% 80% at 50% -18%, rgba(161, 161, 170, 0.16), rgba(239, 68, 68, 0.06) 55%, transparent 100%)'
      };
    }
  }
  * { box-sizing: border-box; }
  body {
    margin: 0;
    min-height: 100vh;
    display: flex;
    align-items: center;
    justify-content: center;
    padding: 24px 16px;
    background-color: var(--bg);
    background-image: radial-gradient(var(--dot) 1px, transparent 1px);
    background-size: 22px 22px;
    color: var(--fg);
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Inter, sans-serif;
    -webkit-font-smoothing: antialiased;
  }
  .card {
    position: relative;
    width: 100%;
    max-width: 424px;
    border-radius: 24px;
    border: 1px solid var(--border);
    background: var(--card);
    box-shadow: var(--card-shadow);
    overflow: hidden;
    display: flex;
    flex-direction: column;
  }
  .hero {
    position: relative;
    padding: 40px 24px 24px;
    display: flex;
    flex-direction: column;
    align-items: center;
    text-align: center;
  }
  .wash {
    position: absolute;
    inset: 0 0 auto 0;
    height: 176px;
    background: var(--wash);
    pointer-events: none;
  }
  .tiles {
    position: relative;
    z-index: 1;
    display: flex;
    align-items: center;
    justify-content: center;
    gap: 14px;
    margin-bottom: 24px;
  }
  .tile {
    width: 62px;
    height: 62px;
    border-radius: 18px;
    background: var(--tile-bg);
    border: 1px solid var(--tile-border);
    box-shadow: var(--tile-shadow);
    display: flex;
    align-items: center;
    justify-content: center;
    color: var(--tile-mark);
  }
  .tile svg { width: 28px; height: 28px; }
  .provider-img { width: 28px; height: 28px; object-fit: contain; border-radius: 4px; }
  .provider-fallback {
    display: flex;
    align-items: center;
    justify-content: center;
    font-size: 13px;
    font-weight: 600;
    letter-spacing: -0.02em;
    color: var(--muted);
  }
  .status-badge {
    width: 36px;
    height: 36px;
    border-radius: 9999px;
    background: var(--badge-bg);
    color: #ffffff;
    box-shadow: 0 0 0 5px var(--badge-ring);
    display: flex;
    align-items: center;
    justify-content: center;
    animation: pop 0.36s cubic-bezier(0.22, 1, 0.36, 1) both;
  }
  @keyframes pop {
    0% { transform: scale(0.76); opacity: 0; }
    65% { transform: scale(1.06); opacity: 1; }
    100% { transform: scale(1); opacity: 1; }
  }
  h1 {
    position: relative;
    z-index: 1;
    margin: 0;
    font-size: 21px;
    font-weight: 600;
    line-height: 1.28;
    letter-spacing: -0.025em;
  }
  .subtitle {
    position: relative;
    z-index: 1;
    margin: 10px 0 0;
    max-width: 330px;
    font-size: 13.5px;
    line-height: 1.55;
    color: var(--muted);
  }
  .body {
    padding: 4px 24px 32px;
    display: flex;
    flex-direction: column;
    align-items: center;
  }
  .detail-pill {
    display: inline-flex;
    align-items: center;
    border-radius: 9999px;
    border: 1px solid var(--border);
    background: var(--subtle-bg);
    padding: 6px 14px;
    font-size: 12px;
    color: var(--muted);
    text-align: center;
  }
  .error-box {
    width: 100%;
    border-radius: 12px;
    border: 1px solid var(--border);
    background: var(--subtle-bg);
    padding: 12px 16px;
    font-family: ui-monospace, "SF Mono", Menlo, Monaco, Consolas, monospace;
    font-size: 12.5px;
    line-height: 1.55;
    color: var(--fg);
    text-align: left;
    word-break: break-word;
  }
  .footer {
    border-top: 1px solid var(--border);
    background: var(--footer-bg);
    padding: 20px 24px;
    display: flex;
    flex-direction: column;
    align-items: center;
    gap: 14px;
  }
  .btn {
    width: 100%;
    height: 44px;
    border: 0;
    border-radius: 12px;
    background: var(--primary);
    color: #ffffff;
    font-size: 14px;
    font-weight: 500;
    cursor: pointer;
    transition: background-color 150ms ease;
  }
  .btn:hover { background: var(--primary-hover); }
  .seal {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    font-size: 11.5px;
    color: var(--muted);
  }
  .seal-brand {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    font-family: ui-monospace, "SF Mono", Menlo, monospace;
    font-weight: 700;
    font-size: 12.5px;
    letter-spacing: -0.04em;
  }
  .seal-brand svg { width: 14px; height: 14px; color: var(--primary); }
  .seal-glass { color: var(--fg); }
  .seal-gate { color: var(--primary); }
</style>
</head>
<body>
  <div class="card">
    <div class="hero">
      <div class="wash" aria-hidden="true"></div>
      <div class="tiles">
        <div class="tile">${GLASSGATE_BRAND_SVG}</div>
        <div class="status-badge" aria-hidden="true">${badgeIcon}</div>
        <div class="tile">${rightTileInner}</div>
      </div>
      <h1>${heading}</h1>
      <p class="subtitle">${subtitle}</p>
    </div>
    <div class="body">
      ${ok ? `<div class="detail-pill">${safeMsg}</div>` : `<div class="error-box">${safeMsg}</div>`}
    </div>
    <div class="footer">
      <button type="button" class="btn" onclick="window.close()">Close window</button>
      <div class="seal">
        <span>Secured by</span>
        <span class="seal-brand">${GLASSGATE_BRAND_SVG}<span><span class="seal-glass">glass</span><span class="seal-gate">gate</span></span></span>
      </div>
    </div>
  </div>
  <script>
    try { if (window.opener) { window.opener.postMessage(${payload}, ${safeTargetOrigin}); } } catch (e) {}
    if (${ok ? 'true' : 'false'}) { setTimeout(function() { window.close(); }, 1800); }
  </script>
</body>
</html>`;
}
