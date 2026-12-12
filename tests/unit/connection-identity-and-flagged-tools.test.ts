import { describe, expect, it } from 'vitest';
import {
  extractCustomAppHost,
  getConnectionAccountIdentity,
  getConnectionAppLabels,
  getLogicalAppKey,
  groupConnectionsByApp,
  isCustomAppProvider,
  isSameLogicalApp,
  normalizeCustomAppEndpoint,
} from '../../apps/web/src/lib/connection-identity';
import {
  groupFlaggedToolsByApp,
  isToolTrustApproval,
} from '../../apps/web/src/lib/flagged-tools';
import type { ApprovalItem, ConnectionItem, FlaggedToolItem } from '../../apps/web/src/components/types';

const WS_ID = '20000000-0000-4000-8000-000000000001';
const NOW = Date.parse('2026-12-12T12:00:00.000Z');

function makeConn(overrides: Partial<ConnectionItem> & { id: string; provider: string; display_name: string }): ConnectionItem {
  return {
    status: 'active',
    allowed_scopes: [],
    allowed_resources: [],
    upstream_revocation_status: 'not_revoked',
    credential_kind: 'oauth_token',
    alias: null,
    ...overrides,
  };
}

describe('connection-identity (custom app vs built-in logical app grouping)', () => {
  it('keeps custom apps on different domains completely separate', () => {
    const tldraw = makeConn({
      id: 'conn-tldraw',
      provider: 'remote_mcp',
      display_name: 'Tldraw',
      base_url: 'https://mcp.tldraw.com/mcp',
    });
    const paper = makeConn({
      id: 'conn-paper',
      provider: 'remote_mcp',
      display_name: 'Paper',
      base_url: 'https://mcp.paper.design/mcp',
    });

    expect(isCustomAppProvider('remote_mcp')).toBe(true);
    expect(isCustomAppProvider('gmail')).toBe(false);
    expect(isSameLogicalApp(tldraw, paper)).toBe(false);
    expect(getLogicalAppKey(tldraw)).toBe('remote_mcp:https://mcp.tldraw.com/mcp');
    expect(getLogicalAppKey(paper)).toBe('remote_mcp:https://mcp.paper.design/mcp');
  });

  it('keeps custom apps on the same host with different paths separate', () => {
    const appA = makeConn({
      id: 'conn-a',
      provider: 'remote_mcp',
      display_name: 'Docs MCP',
      base_url: 'https://mcp.example.com/docs/mcp',
    });
    const appB = makeConn({
      id: 'conn-b',
      provider: 'remote_mcp',
      display_name: 'Billing MCP',
      base_url: 'https://mcp.example.com/billing/mcp',
    });

    expect(isSameLogicalApp(appA, appB)).toBe(false);
  });

  it('groups multiple accounts of the same custom app endpoint together', () => {
    const acc1 = makeConn({
      id: 'conn-tldraw-1',
      provider: 'remote_mcp',
      display_name: 'Tldraw (Personal)',
      base_url: 'https://mcp.tldraw.com/mcp',
    });
    const acc2 = makeConn({
      id: 'conn-tldraw-2',
      provider: 'remote_mcp',
      display_name: 'Tldraw (Work)',
      base_url: 'https://MCP.TLDRAW.COM/mcp/?tenant=work',
    });

    expect(normalizeCustomAppEndpoint(acc2.base_url)).toBe('https://mcp.tldraw.com/mcp');
    expect(isSameLogicalApp(acc1, acc2)).toBe(true);
  });

  it('never lumps URL-less custom apps together', () => {
    const a = makeConn({ id: 'c1', provider: 'remote_mcp', display_name: 'Custom A', base_url: null });
    const b = makeConn({ id: 'c2', provider: 'remote_mcp', display_name: 'Custom B', base_url: null });
    expect(isSameLogicalApp(a, b)).toBe(false);
    expect(isSameLogicalApp(a, a)).toBe(true);
  });

  it('still groups multiple accounts of a built-in catalog provider together', () => {
    const workGmail = makeConn({ id: 'g1', provider: 'gmail', display_name: 'Gmail (Work)' });
    const personalGmail = makeConn({ id: 'g2', provider: 'gmail', display_name: 'Gmail (Personal)' });
    const linear = makeConn({ id: 'l1', provider: 'linear', display_name: 'Linear' });

    expect(isSameLogicalApp(workGmail, personalGmail)).toBe(true);
    expect(isSameLogicalApp(workGmail, linear)).toBe(false);
  });

  it('derives specific host and add-account labels for custom apps instead of generic Custom App', () => {
    const tldraw = makeConn({
      id: 'conn-tldraw',
      provider: 'remote_mcp',
      display_name: 'Tldraw (2)',
      base_url: 'https://mcp.tldraw.com/mcp',
      server_metadata: { title: 'Tldraw' },
    });
    expect(extractCustomAppHost(tldraw.base_url)).toBe('mcp.tldraw.com');
    expect(getConnectionAppLabels(tldraw, 'Custom App')).toEqual({
      providerLabel: 'mcp.tldraw.com',
      hostLabel: 'mcp.tldraw.com',
      addAccountAppName: 'Tldraw',
      isCustom: true,
    });

    const gmail = makeConn({ id: 'g1', provider: 'gmail', display_name: 'Gmail (Work)' });
    expect(getConnectionAppLabels(gmail, 'Gmail')).toEqual({
      providerLabel: 'Gmail',
      hostLabel: null,
      addAccountAppName: 'Gmail',
      isCustom: false,
    });
  });

  it('groups accounts under logical apps cleanly (multi-account built-in, multi-account custom, and separate custom apps)', () => {
    const gmailWork = makeConn({
      id: 'g-work',
      app_id: 'app-gmail',
      app_key: 'gmail',
      provider: 'gmail',
      display_name: 'Gmail (Work)',
      tool_count: 10,
      server_metadata: { accountEmail: 'work@acme.example' },
    });
    const gmailPersonal = makeConn({
      id: 'g-personal',
      app_id: 'app-gmail',
      app_key: 'gmail',
      provider: 'gmail',
      display_name: 'Gmail (Personal)',
      tool_count: 10,
      upstream_revocation_status: 'reauth_required',
      server_metadata: { accountEmail: 'personal@gmail.example' },
    });
    const canvasA = makeConn({
      id: 'c-1',
      provider: 'remote_mcp',
      display_name: 'Acme Canvas (1)',
      base_url: 'https://mcp.acme-canvas.example/mcp',
      tool_count: 5,
      server_metadata: { title: 'Acme Canvas', accountHandle: 'designer1' },
    });
    const canvasB = makeConn({
      id: 'c-2',
      provider: 'remote_mcp',
      display_name: 'Acme Canvas (2)',
      base_url: 'https://mcp.acme-canvas.example/mcp/',
      tool_count: 5,
      server_metadata: { title: 'Acme Canvas', accountHandle: '@designer2' },
    });
    const betaDocs = makeConn({
      id: 'b-1',
      provider: 'remote_mcp',
      display_name: 'Beta Docs',
      base_url: 'https://mcp.beta-docs.example/mcp',
      tool_count: 3,
    });

    expect(getConnectionAccountIdentity(canvasA)).toMatchObject({
      handle: '@designer1',
      identityLabel: '@designer1',
    });
    expect(getConnectionAccountIdentity(gmailWork)).toMatchObject({
      email: 'work@acme.example',
      identityLabel: 'work@acme.example',
    });

    const groups = groupConnectionsByApp(
      [gmailWork, gmailPersonal, canvasA, canvasB, betaDocs],
      (p) => (p === 'gmail' ? 'Gmail' : undefined),
    );
    expect(groups).toHaveLength(3);
    expect(groups[0]).toMatchObject({
      appKey: 'gmail',
      appId: 'app-gmail',
      appName: 'Gmail',
      maxToolsCount: 10,
      needsReconnectCount: 1,
    });
    expect(groups[0]!.accounts.map((a) => a.id)).toEqual(['g-work', 'g-personal']);

    expect(groups[1]).toMatchObject({
      appKey: 'remote_mcp:https://mcp.acme-canvas.example/mcp',
      appName: 'Acme Canvas',
      hostLabel: 'mcp.acme-canvas.example',
      maxToolsCount: 5,
    });
    expect(groups[1]!.accounts.map((a) => a.id)).toEqual(['c-1', 'c-2']);

    expect(groups[2]).toMatchObject({
      appKey: 'remote_mcp:https://mcp.beta-docs.example/mcp',
      appName: 'Beta Docs',
      hostLabel: 'mcp.beta-docs.example',
      maxToolsCount: 3,
    });
    expect(groups[2]!.accounts.map((a) => a.id)).toEqual(['b-1']);
  });
});

describe('flagged-tools (per-app bundling for scanned MCP tools)', () => {
  const connAlpha = makeConn({
    id: 'conn-alpha',
    provider: 'remote_mcp',
    display_name: 'Alpha MCP',
    base_url: 'https://mcp.alpha.example/mcp',
  });
  const connBeta = makeConn({
    id: 'conn-beta',
    provider: 'remote_mcp',
    display_name: 'Beta MCP',
    base_url: 'https://mcp.beta.example/mcp',
  });

  it('unifies pending mcp.tool.trust approvals and unlinked flagged tools into separate per-app bundles without duplicates', () => {
    const pendingApprovals: ApprovalItem[] = [
      {
        id: 'ap-1',
        workspace_id: WS_ID,
        invocation_id: 'inv-1',
        subject_id: connAlpha.id,
        action: 'mcp.tool.trust',
        resource_summary: 'Alpha MCP: read_docs',
        destination: 'remote_mcp',
        key_fingerprint: null,
        operation_digest: 'd1',
        policy_revision: 1,
        security_epoch: 1,
        status: 'pending',
        trusted_facts: {
          kind: 'mcp_tool_trust',
          provider: 'remote_mcp',
          service: 'Alpha MCP',
          tool: 'read_docs',
          toolId: 'tool-1',
          connectionId: connAlpha.id,
          firewallStatus: 'poisoning_suspected',
          findings: [{ severity: 'high', code: 'PROMPT_INJECTION', detail: 'Suspicious instruction' }],
        },
        agent_reported_reason: null,
        expires_at: '2026-12-13T12:00:00.000Z',
        created_at: '2026-12-12T11:00:00.000Z',
      },
      // Expired approval must be ignored
      {
        id: 'ap-expired',
        workspace_id: WS_ID,
        invocation_id: 'inv-exp',
        subject_id: connAlpha.id,
        action: 'mcp.tool.trust',
        resource_summary: 'Alpha MCP: old_tool',
        destination: 'remote_mcp',
        key_fingerprint: null,
        operation_digest: 'd-exp',
        policy_revision: 1,
        security_epoch: 1,
        status: 'pending',
        trusted_facts: { kind: 'mcp_tool_trust', toolId: 'tool-exp', connectionId: connAlpha.id },
        agent_reported_reason: null,
        expires_at: '2026-12-11T12:00:00.000Z',
        created_at: '2026-12-10T11:00:00.000Z',
      },
      // Regular non-tool-trust approval must be ignored
      {
        id: 'ap-regular',
        workspace_id: WS_ID,
        invocation_id: 'inv-reg',
        subject_id: 'agent-1',
        action: 'github.issue.create',
        resource_summary: 'Create issue',
        destination: 'github',
        key_fingerprint: null,
        operation_digest: 'd-reg',
        policy_revision: 1,
        security_epoch: 1,
        status: 'pending',
        trusted_facts: { provider: 'github' },
        agent_reported_reason: null,
        expires_at: '2026-12-13T12:00:00.000Z',
        created_at: '2026-12-12T11:30:00.000Z',
      },
    ];

    const flaggedTools: FlaggedToolItem[] = [
      // Duplicate of ap-1 -> merged, not duplicated
      {
        id: 'tool-1',
        connection_id: connAlpha.id,
        workspace_id: WS_ID,
        name: 'conn-alp:read_docs',
        description: 'Reads documentation pages',
        provider: 'remote_mcp',
        connection_name: 'Alpha MCP',
        base_url: connAlpha.base_url,
        firewall_status: 'poisoning_suspected',
        firewall_findings: [{ severity: 'high', code: 'PROMPT_INJECTION', detail: 'Suspicious instruction' }],
      },
      // Unlinked second tool on Alpha MCP (mutated)
      {
        id: 'tool-2',
        connection_id: connAlpha.id,
        workspace_id: WS_ID,
        name: 'conn-alp:write_docs',
        description: 'Writes documentation pages',
        provider: 'remote_mcp',
        connection_name: 'Alpha MCP',
        base_url: connAlpha.base_url,
        firewall_status: 'schema_mutated',
        firewall_findings: [{ severity: 'high', code: 'MCP_RUG_PULL_DEFINITION_MUTATED', detail: 'Digest changed' }],
      },
      // Explicitly blocked tool on Alpha MCP
      {
        id: 'tool-3',
        connection_id: connAlpha.id,
        workspace_id: WS_ID,
        name: 'conn-alp:delete_docs',
        description: 'Deletes documentation',
        provider: 'remote_mcp',
        connection_name: 'Alpha MCP',
        base_url: connAlpha.base_url,
        firewall_status: 'blocked',
        firewall_findings: [],
      },
      // Tool on a DIFFERENT custom app (Beta MCP) — MUST stay in its own bundle
      {
        id: 'tool-beta-1',
        connection_id: connBeta.id,
        workspace_id: WS_ID,
        name: 'conn-bet:search_pages',
        description: 'Searches beta pages',
        provider: 'remote_mcp',
        connection_name: 'Beta MCP',
        base_url: connBeta.base_url,
        firewall_status: 'poisoning_suspected',
        firewall_findings: [{ detail: 'Server instructions flagged' }],
      },
    ];

    expect(isToolTrustApproval(pendingApprovals[0]!)).toBe(true);
    expect(isToolTrustApproval(pendingApprovals[2]!)).toBe(false);

    // ApprovalsView mode: includeBlocked = false
    const pendingBundles = groupFlaggedToolsByApp({
      flaggedTools,
      pendingApprovals,
      connections: [connAlpha, connBeta],
      includeBlocked: false,
      nowMs: NOW,
    });

    expect(pendingBundles).toHaveLength(2);
    expect(pendingBundles[0]).toMatchObject({
      connectionId: connAlpha.id,
      appName: 'Alpha MCP',
      pendingCount: 2,
      blockedCount: 0,
      mutatedCount: 1,
    });
    expect(pendingBundles[0]!.tools.map((t) => ({ id: t.toolId, raw: t.rawToolName, approvalId: t.approvalId }))).toEqual([
      { id: 'tool-1', raw: 'read_docs', approvalId: 'ap-1' },
      { id: 'tool-2', raw: 'write_docs', approvalId: null },
    ]);
    expect(pendingBundles[1]).toMatchObject({
      connectionId: connBeta.id,
      appName: 'Beta MCP',
      pendingCount: 1,
      blockedCount: 0,
    });

    // FirewallView / Manage sheet mode: includeBlocked = true
    const allBundles = groupFlaggedToolsByApp({
      flaggedTools,
      pendingApprovals,
      connections: [connAlpha, connBeta],
      includeBlocked: true,
      nowMs: NOW,
    });

    expect(allBundles[0]).toMatchObject({
      connectionId: connAlpha.id,
      pendingCount: 2,
      blockedCount: 1,
    });
    expect(allBundles[0]!.tools.map((t) => t.rawToolName)).toEqual(['read_docs', 'write_docs', 'delete_docs']);
  });
});
