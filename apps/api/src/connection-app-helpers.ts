import type { PoolClient } from 'pg';
import { CONNECTOR_CATALOG } from '@glassgate/integrations';

export type ProfileAccountAccessMode = 'off' | 'read' | 'write' | 'ask' | 'allow';

export function isCustomAppProvider(provider: string | null | undefined): boolean {
  const key = (provider ?? '').trim().toLowerCase();
  return key === 'remote_mcp' || key === 'custom';
}

export function normalizeCustomAppEndpoint(baseUrl?: string | null): string | null {
  const raw = typeof baseUrl === 'string' ? baseUrl.trim() : '';
  if (!raw) return null;
  try {
    const parsed = new URL(raw);
    const origin = parsed.origin.toLowerCase();
    const pathname = parsed.pathname.replace(/\/+$/, '');
    return pathname ? `${origin}${pathname}` : origin;
  } catch {
    const cleaned = raw.replace(/[?#].*$/, '').replace(/\/+$/, '').toLowerCase();
    return cleaned || null;
  }
}

export function computeCanonicalAppKey(params: {
  connectionId: string;
  provider: string;
  baseUrl?: string | null;
}): string {
  const providerKey = params.provider.trim().toLowerCase();
  if (!isCustomAppProvider(providerKey)) {
    return providerKey;
  }
  const normalizedEndpoint = normalizeCustomAppEndpoint(params.baseUrl);
  if (normalizedEndpoint) {
    return `remote_mcp:${normalizedEndpoint}`;
  }
  return `remote_mcp:conn:${params.connectionId}`;
}

export function extractAccountLabel(
  serverMetadata?: {
    accountEmail?: unknown;
    accountHandle?: unknown;
    accountName?: unknown;
  } | null,
): string | null {
  if (!serverMetadata || typeof serverMetadata !== 'object') return null;
  const email =
    typeof serverMetadata.accountEmail === 'string' && serverMetadata.accountEmail.trim()
      ? serverMetadata.accountEmail.trim()
      : null;
  if (email) return email;
  const rawHandle =
    typeof serverMetadata.accountHandle === 'string' && serverMetadata.accountHandle.trim()
      ? serverMetadata.accountHandle.trim()
      : null;
  if (rawHandle) return `@${rawHandle.replace(/^@/, '')}`;
  const accountName =
    typeof serverMetadata.accountName === 'string' && serverMetadata.accountName.trim()
      ? serverMetadata.accountName.trim()
      : null;
  return accountName;
}

export function deriveLogicalAppDisplayName(params: {
  provider: string;
  displayName: string;
  baseUrl?: string | null;
  serverMetadata?: Record<string, unknown> | null;
}): string {
  const providerKey = params.provider.trim().toLowerCase();
  if (!isCustomAppProvider(providerKey)) {
    const template = CONNECTOR_CATALOG.find((c) => c.provider.toLowerCase() === providerKey);
    if (template?.name) return template.name;
    const stripped = params.displayName.replace(/\s*\([^)]*\)\s*$/, '').trim();
    return stripped || params.displayName || params.provider;
  }

  const title =
    typeof params.serverMetadata?.title === 'string' && params.serverMetadata.title.trim()
      ? params.serverMetadata.title.trim()
      : null;
  const serverName =
    typeof params.serverMetadata?.serverName === 'string' && params.serverMetadata.serverName.trim()
      ? params.serverMetadata.serverName.trim()
      : null;
  const stripped = params.displayName.replace(/\s*\(\d+\)\s*$/, '').trim();
  const nonGenericDisplay =
    stripped && !['Custom App', 'Custom App / Server', 'MCP Server'].includes(stripped)
      ? stripped
      : null;

  let hostFallback: string | null = null;
  if (params.baseUrl) {
    try {
      hostFallback = new URL(params.baseUrl).hostname.toLowerCase();
    } catch {
      hostFallback = null;
    }
  }
  return title || serverName || nonGenericDisplay || hostFallback || 'Custom App';
}

/**
 * Ensures the workspace has a first-class `connected_apps` row for the logical app
 * and links `connections.app_id` to it inside the active workspace transaction.
 */
export async function ensureConnectedAppForConnection(
  client: PoolClient,
  workspaceId: string,
  params: {
    connectionId: string;
    provider: string;
    displayName: string;
    baseUrl?: string | null;
    serverMetadata?: Record<string, unknown> | null;
  },
): Promise<{ appId: string; appKey: string; displayName: string }> {
  const providerKey = params.provider.trim().toLowerCase();
  const appKey = computeCanonicalAppKey(params);
  const endpointUrl = isCustomAppProvider(providerKey)
    ? normalizeCustomAppEndpoint(params.baseUrl)
    : params.baseUrl?.trim() || null;
  const appDisplayName = deriveLogicalAppDisplayName(params);
  const metaJson = JSON.stringify(params.serverMetadata ?? {});

  const res = await client.query<{ id: string; display_name: string }>(
    `INSERT INTO connected_apps (workspace_id, app_key, provider, display_name, endpoint_url, server_metadata)
     VALUES ($1, $2, $3, $4, $5, $6::jsonb)
     ON CONFLICT (workspace_id, app_key) DO UPDATE SET
       display_name = CASE
         WHEN connected_apps.display_name IN ('Custom App', 'Custom App / Server', 'MCP Server')
              AND EXCLUDED.display_name NOT IN ('Custom App', 'Custom App / Server', 'MCP Server')
         THEN EXCLUDED.display_name
         ELSE connected_apps.display_name
       END,
       endpoint_url = COALESCE(connected_apps.endpoint_url, EXCLUDED.endpoint_url),
       server_metadata = COALESCE(connected_apps.server_metadata, '{}'::jsonb) || EXCLUDED.server_metadata,
       updated_at = now()
     RETURNING id, display_name`,
    [workspaceId, appKey, providerKey, appDisplayName, endpointUrl, metaJson],
  );
  const appRow = res.rows[0]!;

  await client.query(
    `UPDATE connections
     SET app_id = $3
     WHERE workspace_id = $1 AND id = $2 AND (app_id IS DISTINCT FROM $3)`,
    [workspaceId, params.connectionId, appRow.id],
  );

  return { appId: appRow.id, appKey, displayName: appRow.display_name };
}

const CONN_SCOPE_RE = /^conn:([0-9a-fA-F-]{36}):(off|read|write|ask|allow)$/;

export function parseAccountGrantsFromScopes(
  allowedScopes: unknown,
): Map<string, ProfileAccountAccessMode> {
  const grants = new Map<string, ProfileAccountAccessMode>();
  if (!Array.isArray(allowedScopes)) return grants;
  for (const s of allowedScopes) {
    if (typeof s !== 'string') continue;
    const m = CONN_SCOPE_RE.exec(s);
    if (!m) continue;
    grants.set(m[1]!, m[2] as ProfileAccountAccessMode);
  }
  return grants;
}

/**
 * Synchronizes the structured `profile_account_grants` table for a profile from its
 * `allowed_scopes` `conn:<connectionId>:<mode>` rules inside the active RLS transaction.
 */
export async function syncProfileAccountGrants(
  client: PoolClient,
  workspaceId: string,
  profileId: string,
  allowedScopes: unknown,
): Promise<void> {
  const grants = parseAccountGrantsFromScopes(allowedScopes);
  const connIds = Array.from(grants.keys());

  if (connIds.length === 0) {
    await client.query(
      'DELETE FROM profile_account_grants WHERE workspace_id = $1 AND profile_id = $2',
      [workspaceId, profileId],
    );
    return;
  }

  const validRes = await client.query<{ id: string }>(
    'SELECT id FROM connections WHERE workspace_id = $1 AND id = ANY($2::uuid[])',
    [workspaceId, connIds],
  );
  const validIds = validRes.rows.map((r) => r.id);

  if (validIds.length === 0) {
    await client.query(
      'DELETE FROM profile_account_grants WHERE workspace_id = $1 AND profile_id = $2',
      [workspaceId, profileId],
    );
    return;
  }

  await client.query(
    `DELETE FROM profile_account_grants
     WHERE workspace_id = $1 AND profile_id = $2 AND NOT (connection_id = ANY($3::uuid[]))`,
    [workspaceId, profileId, validIds],
  );

  for (const cid of validIds) {
    const mode = grants.get(cid);
    if (!mode) continue;
    await client.query(
      `INSERT INTO profile_account_grants (workspace_id, profile_id, connection_id, access_mode, updated_at)
       VALUES ($1, $2, $3, $4, now())
       ON CONFLICT (workspace_id, profile_id, connection_id)
       DO UPDATE SET access_mode = EXCLUDED.access_mode, updated_at = now()`,
      [workspaceId, profileId, cid, mode],
    );
  }
}
