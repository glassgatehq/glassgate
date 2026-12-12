import type { ConnectionItem } from '../components/types';

export interface ConnectionAccountIdentity {
  email: string | null;
  handle: string | null;
  accountName: string | null;
  identityLabel: string | null;
  authMethodLabel: string;
}

export interface LogicalAppGroup {
  appKey: string;
  appId: string | null;
  provider: string;
  appName: string;
  hostLabel: string | null;
  isCustom: boolean;
  primary: ConnectionItem;
  accounts: ConnectionItem[];
  maxToolsCount: number;
  totalToolsCount: number;
  totalFlaggedTools: number;
  needsReconnectCount: number;
}

export function isCustomAppProvider(provider: string | null | undefined): boolean {
  const key = (provider ?? '').trim().toLowerCase();
  return key === 'remote_mcp' || key === 'custom';
}

/**
 * Normalizes a custom app's endpoint URL (origin + trimmed pathname, ignoring query/hash)
 * so two accounts pointing at the same custom MCP server match, while custom apps on
 * different domains or different server paths stay distinct.
 */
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

export function extractCustomAppHost(urlCandidate?: string | null): string | null {
  const raw = typeof urlCandidate === 'string' ? urlCandidate.trim() : '';
  if (!raw) return null;
  try {
    const parsed = new URL(raw);
    return parsed.hostname.toLowerCase() || null;
  } catch {
    return null;
  }
}

/**
 * Returns a stable logical app identifier for grouping accounts of the same app.
 * - Built-in catalog providers group by normalized `provider` slug (e.g. `gmail`, `linear`).
 * - Custom apps (`remote_mcp` / `custom`) group by normalized endpoint URL, falling back
 *   to the individual connection ID when no URL is recorded so unrelated custom apps are
 *   never lumped together.
 */
export function getLogicalAppKey(
  conn: Pick<ConnectionItem, 'id' | 'provider' | 'base_url' | 'app_key'>,
): string {
  if (typeof conn.app_key === 'string' && conn.app_key.trim()) {
    return conn.app_key.trim();
  }
  const providerKey = conn.provider.trim().toLowerCase();
  if (!isCustomAppProvider(providerKey)) {
    return providerKey;
  }
  const normalizedEndpoint = normalizeCustomAppEndpoint(conn.base_url);
  if (normalizedEndpoint) {
    return `remote_mcp:${normalizedEndpoint}`;
  }
  return `remote_mcp:conn:${conn.id}`;
}

export function isSameLogicalApp(
  a: Pick<ConnectionItem, 'id' | 'provider' | 'base_url' | 'app_key'>,
  b: Pick<ConnectionItem, 'id' | 'provider' | 'base_url' | 'app_key'>,
): boolean {
  return getLogicalAppKey(a) === getLogicalAppKey(b);
}

export function getConnectionAccountIdentity(
  conn: Pick<ConnectionItem, 'display_name' | 'credential_kind' | 'server_metadata'>,
): ConnectionAccountIdentity {
  const meta = conn.server_metadata;
  const rawEmail = typeof meta?.accountEmail === 'string' ? meta.accountEmail.trim() : '';
  const fallbackDisplayEmail =
    !rawEmail && /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(conn.display_name.trim())
      ? conn.display_name.trim()
      : '';
  const email = rawEmail || fallbackDisplayEmail || null;
  const rawHandle = typeof meta?.accountHandle === 'string' ? meta.accountHandle.trim() : '';
  const handle = rawHandle ? `@${rawHandle.replace(/^@/, '')}` : null;
  const accountName =
    typeof meta?.accountName === 'string' && meta.accountName.trim()
      ? meta.accountName.trim()
      : null;
  const identityLabel = email ?? handle ?? accountName ?? null;
  const authMethodLabel =
    conn.credential_kind === 'oauth_token'
      ? 'OAuth'
      : conn.credential_kind === 'encrypted_secret'
        ? 'API key / token'
        : 'Direct connection';
  return { email, handle, accountName, identityLabel, authMethodLabel };
}

export function getConnectionAppLabels(
  conn: Pick<ConnectionItem, 'id' | 'provider' | 'display_name' | 'base_url' | 'server_metadata' | 'app_display_name'>,
  catalogName?: string,
): {
  providerLabel: string;
  hostLabel: string | null;
  addAccountAppName: string;
  isCustom: boolean;
} {
  const isCustom = isCustomAppProvider(conn.provider);
  if (!isCustom) {
    const label = catalogName ?? conn.app_display_name ?? conn.provider;
    return {
      providerLabel: label,
      hostLabel: null,
      addAccountAppName: label,
      isCustom: false,
    };
  }

  const hostLabel =
    extractCustomAppHost(conn.base_url) ??
    extractCustomAppHost(conn.server_metadata?.websiteUrl) ??
    null;
  const serverTitle =
    (typeof conn.server_metadata?.title === 'string' && conn.server_metadata.title.trim()) ||
    (typeof conn.server_metadata?.serverName === 'string' && conn.server_metadata.serverName.trim()) ||
    null;
  const dbAppName =
    typeof conn.app_display_name === 'string' &&
    conn.app_display_name.trim() &&
    conn.app_display_name.trim() !== 'Custom App'
      ? conn.app_display_name.trim()
      : null;
  const baseDisplayName = conn.display_name.replace(/\s*\(\d+\)\s*$/, '').trim();
  const addAccountAppName =
    (serverTitle && serverTitle !== 'Custom App' ? serverTitle : null) ??
    dbAppName ??
    (baseDisplayName && baseDisplayName !== 'Custom App' ? baseDisplayName : null) ??
    hostLabel ??
    'Custom App';

  return {
    providerLabel: hostLabel ?? 'Custom App',
    hostLabel,
    addAccountAppName,
    isCustom: true,
  };
}

/**
 * Groups active connections into logical App -> Accounts buckets so Connected Apps,
 * Profiles, and Agent rules treat an app as one connected application with one or more
 * underlying accounts.
 */
export function groupConnectionsByApp(
  connections: ConnectionItem[],
  resolveCatalogName?: (provider: string) => string | undefined,
): LogicalAppGroup[] {
  const map = new Map<string, LogicalAppGroup>();

  for (const conn of connections) {
    const appKey = getLogicalAppKey(conn);
    const catalogName = resolveCatalogName?.(conn.provider);
    const labels = getConnectionAppLabels(conn, catalogName);
    const needsReconnect = Boolean(
      conn.upstream_revocation_status && conn.upstream_revocation_status !== 'not_revoked',
    );
    const toolCount = typeof conn.tool_count === 'number' ? conn.tool_count : 0;
    const flaggedCount = typeof conn.flagged_tool_count === 'number' ? conn.flagged_tool_count : 0;

    const existing = map.get(appKey);
    if (existing) {
      existing.accounts.push(conn);
      existing.maxToolsCount = Math.max(existing.maxToolsCount, toolCount);
      existing.totalToolsCount += toolCount;
      existing.totalFlaggedTools += flaggedCount;
      if (needsReconnect) existing.needsReconnectCount += 1;
      if (!existing.appId && conn.app_id) existing.appId = conn.app_id;
    } else {
      map.set(appKey, {
        appKey,
        appId: conn.app_id ?? null,
        provider: conn.provider,
        appName: labels.addAccountAppName,
        hostLabel: labels.hostLabel,
        isCustom: labels.isCustom,
        primary: conn,
        accounts: [conn],
        maxToolsCount: toolCount,
        totalToolsCount: toolCount,
        totalFlaggedTools: flaggedCount,
        needsReconnectCount: needsReconnect ? 1 : 0,
      });
    }
  }

  return Array.from(map.values());
}
