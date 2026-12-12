import type { ApprovalItem, ConnectionItem, FlaggedToolFinding, FlaggedToolItem } from '../components/types';

export interface BundledFlaggedToolItem {
  key: string;
  toolId: string | null;
  approvalId: string | null;
  workspaceId: string | null;
  connectionId: string | null;
  provider: string;
  connectionName: string;
  rawToolName: string;
  description: string | null;
  firewallStatus: string;
  findings: FlaggedToolFinding[];
  baseUrl?: string | null;
  serverMetadata?: { websiteUrl?: string; iconUrl?: string } | null;
  createdAt?: string | null;
}

export interface FlaggedToolAppBundle {
  key: string;
  connectionId: string | null;
  workspaceId: string | null;
  provider: string;
  appName: string;
  baseUrl?: string | null;
  serverMetadata?: { websiteUrl?: string; iconUrl?: string } | null;
  tools: BundledFlaggedToolItem[];
  pendingCount: number;
  blockedCount: number;
  mutatedCount: number;
}

export function isToolTrustApproval(a: Pick<ApprovalItem, 'action' | 'trusted_facts'>): boolean {
  return a.action === 'mcp.tool.trust' || a.trusted_facts?.kind === 'mcp_tool_trust';
}

export function extractRawToolDisplayName(storedName: string): string {
  const idx = storedName.indexOf(':');
  return idx > 0 ? storedName.slice(idx + 1) : storedName;
}

function normalizeFindings(raw: unknown, plainImpacts?: unknown): FlaggedToolFinding[] {
  if (Array.isArray(raw) && raw.length > 0) {
    return raw
      .filter((item): item is FlaggedToolFinding => Boolean(item && typeof item === 'object'))
      .map((item) => ({
        severity: typeof item.severity === 'string' ? item.severity : undefined,
        code: typeof item.code === 'string' ? item.code : undefined,
        detail: typeof item.detail === 'string' ? item.detail : undefined,
      }));
  }
  if (Array.isArray(plainImpacts) && plainImpacts.length > 0) {
    return plainImpacts
      .filter((x): x is string => typeof x === 'string' && x.trim().length > 0)
      .map((detail) => ({ detail }));
  }
  return [];
}

/**
 * Unifies pending `mcp.tool.trust` approval rows and flagged tools from Safety Shield
 * into per-application bundles keyed by `connectionId` (falling back to workspace+provider+name),
 * ensuring custom apps (`remote_mcp`) on different servers stay cleanly separated.
 */
export function groupFlaggedToolsByApp(params: {
  flaggedTools?: FlaggedToolItem[];
  pendingApprovals?: ApprovalItem[];
  connections?: ConnectionItem[];
  includeBlocked?: boolean;
  nowMs?: number;
}): FlaggedToolAppBundle[] {
  const {
    flaggedTools = [],
    pendingApprovals = [],
    connections = [],
    includeBlocked = false,
    nowMs = Date.now(),
  } = params;

  const connById = new Map(connections.map((c) => [c.id, c]));
  const itemsByKey = new Map<string, BundledFlaggedToolItem>();

  for (const a of pendingApprovals) {
    if (!isToolTrustApproval(a)) continue;
    if (a.status !== 'pending') continue;
    if (new Date(a.expires_at).getTime() <= nowMs) continue;

    const facts = a.trusted_facts ?? {};
    const toolId = typeof facts.toolId === 'string' && facts.toolId ? facts.toolId : null;
    const rawConnId =
      (typeof facts.connectionId === 'string' && facts.connectionId) ||
      (a.subject_id && connById.has(a.subject_id) ? a.subject_id : null) ||
      null;
    const conn = rawConnId ? connById.get(rawConnId) : undefined;
    const provider =
      conn?.provider ??
      (typeof facts.provider === 'string' && facts.provider ? facts.provider : null) ??
      a.destination;
    const connectionName =
      conn?.display_name ??
      (typeof facts.service === 'string' && facts.service ? facts.service : null) ??
      provider;
    const rawToolName =
      (typeof facts.tool === 'string' && facts.tool.trim()) ||
      (a.resource_summary.includes(':')
        ? a.resource_summary.split(':').slice(1).join(':').trim()
        : a.resource_summary);
    const firewallStatus =
      typeof facts.firewallStatus === 'string' && facts.firewallStatus
        ? facts.firewallStatus
        : 'poisoning_suspected';
    const findings = normalizeFindings(facts.findings, facts.plainImpacts);
    const itemKey = toolId ? `tool:${toolId}` : `approval:${a.id}`;

    itemsByKey.set(itemKey, {
      key: itemKey,
      toolId,
      approvalId: a.id,
      workspaceId: a.workspace_id ?? null,
      connectionId: rawConnId,
      provider,
      connectionName,
      rawToolName,
      description: null,
      firewallStatus,
      findings,
      baseUrl: conn?.base_url ?? null,
      serverMetadata: conn?.server_metadata ?? null,
      createdAt: a.created_at,
    });
  }

  for (const t of flaggedTools) {
    const isBlocked = t.firewall_status === 'blocked';
    if (!includeBlocked && isBlocked) continue;

    const itemKey = `tool:${t.id}`;
    const existing = itemsByKey.get(itemKey);
    const rawConnId = t.connection_id ?? existing?.connectionId ?? null;
    const conn = rawConnId ? connById.get(rawConnId) : undefined;
    const connectionName = conn?.display_name ?? t.connection_name ?? existing?.connectionName ?? t.provider;
    const findings = normalizeFindings(t.firewall_findings);

    if (existing) {
      itemsByKey.set(itemKey, {
        ...existing,
        workspaceId: existing.workspaceId ?? t.workspace_id ?? null,
        connectionId: rawConnId,
        provider: conn?.provider ?? t.provider ?? existing.provider,
        connectionName,
        description: t.description ?? existing.description,
        firewallStatus: t.firewall_status || existing.firewallStatus,
        findings: findings.length > 0 ? findings : existing.findings,
        baseUrl: conn?.base_url ?? t.base_url ?? existing.baseUrl ?? null,
        serverMetadata: conn?.server_metadata ?? t.server_metadata ?? existing.serverMetadata ?? null,
      });
    } else {
      itemsByKey.set(itemKey, {
        key: itemKey,
        toolId: t.id,
        approvalId: null,
        workspaceId: t.workspace_id ?? null,
        connectionId: rawConnId,
        provider: conn?.provider ?? t.provider,
        connectionName,
        rawToolName: extractRawToolDisplayName(t.name),
        description: t.description ?? null,
        firewallStatus: t.firewall_status,
        findings,
        baseUrl: conn?.base_url ?? t.base_url ?? null,
        serverMetadata: conn?.server_metadata ?? t.server_metadata ?? null,
        createdAt: null,
      });
    }
  }

  const bundlesMap = new Map<string, FlaggedToolAppBundle>();
  for (const item of itemsByKey.values()) {
    const bundleKey = item.connectionId
      ? `conn:${item.workspaceId ?? ''}:${item.connectionId}`
      : `app:${item.workspaceId ?? ''}:${item.provider.toLowerCase()}:${item.connectionName.toLowerCase()}`;
    const existing = bundlesMap.get(bundleKey);
    if (existing) {
      existing.tools.push(item);
      if (item.firewallStatus === 'blocked') existing.blockedCount += 1;
      else existing.pendingCount += 1;
      if (item.firewallStatus === 'schema_mutated') existing.mutatedCount += 1;
      if (!existing.baseUrl && item.baseUrl) existing.baseUrl = item.baseUrl;
      if (!existing.serverMetadata && item.serverMetadata) existing.serverMetadata = item.serverMetadata;
      if (!existing.workspaceId && item.workspaceId) existing.workspaceId = item.workspaceId;
    } else {
      bundlesMap.set(bundleKey, {
        key: bundleKey,
        connectionId: item.connectionId,
        workspaceId: item.workspaceId,
        provider: item.provider,
        appName: item.connectionName,
        baseUrl: item.baseUrl ?? null,
        serverMetadata: item.serverMetadata ?? null,
        tools: [item],
        pendingCount: item.firewallStatus === 'blocked' ? 0 : 1,
        blockedCount: item.firewallStatus === 'blocked' ? 1 : 0,
        mutatedCount: item.firewallStatus === 'schema_mutated' ? 1 : 0,
      });
    }
  }

  const bundles = Array.from(bundlesMap.values());
  for (const b of bundles) {
    b.tools.sort((a, c) => {
      const aBlocked = a.firewallStatus === 'blocked' ? 1 : 0;
      const cBlocked = c.firewallStatus === 'blocked' ? 1 : 0;
      if (aBlocked !== cBlocked) return aBlocked - cBlocked;
      return a.rawToolName.localeCompare(c.rawToolName);
    });
  }
  bundles.sort((a, b) => {
    if (b.pendingCount !== a.pendingCount) return b.pendingCount - a.pendingCount;
    if (b.tools.length !== a.tools.length) return b.tools.length - a.tools.length;
    return a.appName.localeCompare(b.appName);
  });

  return bundles;
}
