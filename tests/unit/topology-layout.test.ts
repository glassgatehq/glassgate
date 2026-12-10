import { describe, expect, it } from 'vitest';
import {
  reconcileSlotLayout,
  targetMatchesApproval,
  targetMatchesReceipt,
  type SlotSwapState,
  type TargetNodeItem,
} from '../../apps/web/src/components/topology-layout';
import type { ApprovalItem, ReceiptItem } from '../../apps/web/src/components/types';

function makeConn(id: string, provider: string, label: string, baseUrlHost?: string): TargetNodeItem {
  return {
    key: `conn:${id}`,
    label,
    subtitle: '3 tools',
    kind: 'connection',
    connectionId: id,
    provider,
    baseUrlHost: baseUrlHost ?? null,
  };
}

function makeVault(id: string, label: string): TargetNodeItem {
  return {
    key: `vault:${id}`,
    label: `${label} Vault`,
    subtitle: '2 notes',
    kind: 'memory',
    vaultId: id,
  };
}

function makeSkill(id: string, slug: string, label: string): TargetNodeItem {
  return {
    key: `skill:${id}`,
    label,
    subtitle: 'Skill',
    kind: 'skills',
    skillSlug: slug,
  };
}

function makeReceipt(overrides: Partial<ReceiptItem> = {}): ReceiptItem {
  return {
    id: 'rec-1',
    adapter: 'linear',
    action: 'mcp.linear.list_issues',
    stage: 'delivered_to_agent',
    plain_summary: 'Agent ran Linear (list_issues) via Glassgate Connect.',
    agent_reported_reason: null,
    coverage_mode: 'native_resource',
    policy_revision: 1,
    destination: 'mcp.linear.app',
    result_status: 'succeeded',
    trace_id: 'tr-1',
    created_at: new Date().toISOString(),
    resources: [],
    ...overrides,
  };
}

function makeApproval(overrides: Partial<ApprovalItem> = {}): ApprovalItem {
  return {
    id: 'app-1',
    invocation_id: 'inv-1',
    action: 'mcp.linear.create_issue',
    resource_summary: 'Linear: create_issue',
    destination: 'mcp.linear.app',
    key_fingerprint: null,
    operation_digest: 'digest-1',
    policy_revision: 1,
    security_epoch: 1,
    status: 'pending',
    trusted_facts: { provider: 'linear', connectionId: 'c4', service: 'Linear' },
    agent_reported_reason: null,
    expires_at: new Date(Date.now() + 60_000).toISOString(),
    created_at: new Date().toISOString(),
    ...overrides,
  };
}

describe('topology-layout', () => {
  const c1 = makeConn('c1', 'github', 'GitHub', 'api.github.com');
  const c2 = makeConn('c2', 'slack', 'Slack', 'slack.com');
  const c3 = makeConn('c3', 'jira', 'Jira', 'api.atlassian.com');
  const c4 = makeConn('c4', 'linear', 'Linear', 'mcp.linear.app');
  const c5 = makeConn('c5', 'notion', 'Notion', 'mcp.notion.com');
  const c6 = makeConn('c6', 'figma', 'Figma', 'mcp.figma.com');
  const v1 = makeVault('v1', 'General');
  const v2 = makeVault('v2', 'Work');
  const s1 = makeSkill('s1', 'code-review', 'Code Review');
  const s2 = makeSkill('s2', 'deploy-check', 'Deploy Check');

  it('brings an active hidden connection up and swaps it into the rightmost idle same-kind slot', () => {
    const allItems = [c1, c2, c3, c4, c5, c6, v1, s1];
    const baseVisible = [c1, c2, c3, v1, s1];

    // Initial idle render
    const initial = reconcileSlotLayout({
      workspaceId: 'ws-1',
      allItems,
      baseVisible,
      activeKeys: [],
      prevState: null,
    });
    expect(initial.visibleItems.map((x) => x.key)).toEqual([
      'conn:c1',
      'conn:c2',
      'conn:c3',
      'vault:v1',
      'skill:s1',
    ]);

    // c4 (Linear, hidden in More) becomes active -> swaps with c3 (idx 2)
    const step1 = reconcileSlotLayout({
      workspaceId: 'ws-1',
      allItems,
      baseVisible,
      activeKeys: ['conn:c4'],
      prevState: initial.nextState,
    });
    expect(step1.visibleItems.map((x) => x.key)).toEqual([
      'conn:c1',
      'conn:c2',
      'conn:c4',
      'vault:v1',
      'skill:s1',
    ]);

    // Re-running with identical activeKeys returns exact same state reference (no render loop)
    const step1Repeat = reconcileSlotLayout({
      workspaceId: 'ws-1',
      allItems,
      baseVisible,
      activeKeys: ['conn:c4'],
      prevState: step1.nextState,
    });
    expect(step1Repeat.nextState).toBe(step1.nextState);

    // After 8s traffic window ends (activeKeys = []), c4 stays swapped on the topology
    const step1CoolDown = reconcileSlotLayout({
      workspaceId: 'ws-1',
      allItems,
      baseVisible,
      activeKeys: [],
      prevState: step1.nextState,
    });
    expect(step1CoolDown.visibleItems.map((x) => x.key)).toEqual([
      'conn:c1',
      'conn:c2',
      'conn:c4',
      'vault:v1',
      'skill:s1',
    ]);

    // c5 (Notion, hidden in More) becomes active -> swaps into c2 (idx 1) without moving c4
    const step2 = reconcileSlotLayout({
      workspaceId: 'ws-1',
      allItems,
      baseVisible,
      activeKeys: ['conn:c5'],
      prevState: step1CoolDown.nextState,
    });
    expect(step2.visibleItems.map((x) => x.key)).toEqual([
      'conn:c1',
      'conn:c5',
      'conn:c4',
      'vault:v1',
      'skill:s1',
    ]);

    // c6 becomes active -> swaps into c1 (idx 0)
    const step3 = reconcileSlotLayout({
      workspaceId: 'ws-1',
      allItems,
      baseVisible,
      activeKeys: ['conn:c6'],
      prevState: step2.nextState,
    });
    expect(step3.visibleItems.map((x) => x.key)).toEqual([
      'conn:c6',
      'conn:c5',
      'conn:c4',
      'vault:v1',
      'skill:s1',
    ]);

    // c3 (now hidden in More) becomes active again -> evicts least-recently-active promoted conn (c4 at idx 2)
    const step4 = reconcileSlotLayout({
      workspaceId: 'ws-1',
      allItems,
      baseVisible,
      activeKeys: ['conn:c3'],
      prevState: step3.nextState,
    });
    expect(step4.visibleItems.map((x) => x.key)).toEqual([
      'conn:c6',
      'conn:c5',
      'conn:c3',
      'vault:v1',
      'skill:s1',
    ]);
  });

  it('brings up multiple simultaneously active hidden tools without evicting each other', () => {
    const allItems = [c1, c2, c3, c4, c5, v1, s1];
    const baseVisible = [c1, c2, c3, v1, s1];

    const res = reconcileSlotLayout({
      workspaceId: 'ws-1',
      allItems,
      baseVisible,
      activeKeys: ['conn:c4', 'conn:c5'],
      prevState: null,
    });
    const keys = res.visibleItems.map((x) => x.key);
    expect(keys).toContain('conn:c4');
    expect(keys).toContain('conn:c5');
    expect(keys).toContain('vault:v1');
    expect(keys).toContain('skill:s1');
    expect(keys).toHaveLength(5);
  });

  it('swaps hidden skill or hidden memory vault with the same-kind slot', () => {
    const allItems = [c1, c2, c3, v1, v2, s1, s2];
    const baseVisible = [c1, c2, c3, v1, s1];

    const res = reconcileSlotLayout({
      workspaceId: 'ws-1',
      allItems,
      baseVisible,
      activeKeys: ['skill:s2', 'vault:v2'],
      prevState: null,
    });
    expect(res.visibleItems.map((x) => x.key)).toEqual([
      'conn:c1',
      'conn:c2',
      'conn:c3',
      'vault:v2',
      'skill:s2',
    ]);
  });

  it('resets slot swaps when switching workspaceId', () => {
    const allItems = [c1, c2, c3, c4, v1, s1];
    const baseVisible = [c1, c2, c3, v1, s1];

    const ws1 = reconcileSlotLayout({
      workspaceId: 'ws-1',
      allItems,
      baseVisible,
      activeKeys: ['conn:c4'],
      prevState: null,
    });
    expect(ws1.visibleItems.map((x) => x.key)).toContain('conn:c4');

    const ws2 = reconcileSlotLayout({
      workspaceId: 'ws-2',
      allItems,
      baseVisible,
      activeKeys: [],
      prevState: ws1.nextState,
    });
    expect(ws2.visibleItems.map((x) => x.key)).toEqual([
      'conn:c1',
      'conn:c2',
      'conn:c3',
      'vault:v1',
      'skill:s1',
    ]);
  });

  it('disambiguates connections sharing the same provider and matches specific skills/vaults', () => {
    const mcpA = makeConn('m1', 'remote_mcp', 'Acme Docs', 'docs.acme.example');
    const mcpB = makeConn('m2', 'remote_mcp', 'Beta Search', 'search.beta.example');
    const allTargets = [mcpA, mcpB, v1, v2, s1, s2];

    const receiptMcpB = makeReceipt({
      adapter: 'remote_mcp',
      destination: 'search.beta.example',
      plain_summary: 'Claude Code ran Beta Search (find_pages) via Glassgate Connect.',
      resources: [{ resourceType: 'mcp_tool', resourceId: 'remote_mcp:find_pages', displayLabel: 'Beta Search · find_pages', accessKind: 'delivered' }],
    });
    expect(targetMatchesReceipt(mcpA, receiptMcpB, allTargets)).toBe(false);
    expect(targetMatchesReceipt(mcpB, receiptMcpB, allTargets)).toBe(true);

    const skill2Receipt = makeReceipt({
      adapter: 'skills',
      action: 'skills.read',
      plain_summary: 'Claude Code retrieved skill "deploy-check" (inert instructions only).',
    });
    expect(targetMatchesReceipt(s1, skill2Receipt, allTargets)).toBe(false);
    expect(targetMatchesReceipt(s2, skill2Receipt, allTargets)).toBe(true);

    const genericMemoryReceipt = makeReceipt({
      adapter: 'memory',
      action: 'memory.search',
      plain_summary: 'Claude Code searched scoped memory ("auth") and received 2 confirmed item(s).',
    });
    expect(targetMatchesReceipt(v1, genericMemoryReceipt, allTargets)).toBe(true);
    expect(targetMatchesReceipt(v2, genericMemoryReceipt, allTargets)).toBe(false);

    const approvalMcpB = makeApproval({
      action: 'mcp.remote_mcp.run',
      destination: 'search.beta.example',
      trusted_facts: { provider: 'remote_mcp', connectionId: 'm2', service: 'Beta Search' },
    });
    expect(targetMatchesApproval(mcpA, approvalMcpB, allTargets)).toBe(false);
    expect(targetMatchesApproval(mcpB, approvalMcpB, allTargets)).toBe(true);
  });

  it('handles deleted items cleanly without leaving gaps', () => {
    const allItems = [c1, c2, c3, c4, c5, v1, s1];
    const baseVisible = [c1, c2, c3, v1, s1];

    const state1: SlotSwapState = reconcileSlotLayout({
      workspaceId: 'ws-1',
      allItems,
      baseVisible,
      activeKeys: ['conn:c4'],
      prevState: null,
    }).nextState;

    // Suppose c2 was disconnected, leaving 6 total items (<= 6 fits without More)
    const remainingAll = [c1, c3, c4, c5, v1, s1];
    const remainingBase = [c1, c3, c4, v1, s1];
    const afterDelete = reconcileSlotLayout({
      workspaceId: 'ws-1',
      allItems: remainingAll,
      baseVisible: remainingBase,
      activeKeys: [],
      prevState: state1,
    });
    expect(afterDelete.visibleItems.map((x) => x.key)).toEqual([
      'conn:c1',
      'conn:c3',
      'conn:c4',
      'vault:v1',
      'skill:s1',
    ]);
  });
});
