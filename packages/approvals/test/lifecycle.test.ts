import { describe, it, expect } from 'vitest';
import {
  APPROVAL_TTL_DEFAULTS,
  ApprovalError,
  EXECUTION_GRANT_TTL_SECONDS,
  computeExecutionGrantExpiresAt,
  determineGrantPolicy,
  resolveApprovalTtlSeconds,
  resolveGrantTargetString,
} from '../src/index.js';

describe('Approval TTL resolution & grant expiry decoupling', () => {
  it('assigns 24h TTL to async writes, access requests, and tool trust reviews', () => {
    expect(
      resolveApprovalTtlSeconds({
        action: 'mcp.linear.create_issue',
        resultSummary: { kind: 'federated_mcp', accessMode: 'write', toolName: 'create_issue' },
      }),
    ).toBe(APPROVAL_TTL_DEFAULTS.write_mutation);
    expect(APPROVAL_TTL_DEFAULTS.write_mutation).toBe(86_400);

    expect(
      resolveApprovalTtlSeconds({
        action: 'github.issue.create',
      }),
    ).toBe(86_400);

    expect(
      resolveApprovalTtlSeconds({
        action: 'memory.propose',
        resultSummary: { kind: 'builtin_tool', toolName: 'memory_propose' },
      }),
    ).toBe(86_400);

    expect(
      resolveApprovalTtlSeconds({
        action: 'profile.access.request',
        resultSummary: { kind: 'access_request', accessLevel: 'ask_writes' },
      }),
    ).toBe(86_400);

    expect(
      resolveApprovalTtlSeconds({
        action: 'profile.access.request',
        resultSummary: { kind: 'access_request', accessLevel: 'read' },
      }),
    ).toBe(86_400);

    expect(
      resolveApprovalTtlSeconds({
        action: 'mcp.tool.trust',
        resultSummary: { kind: 'mcp_tool_trust' },
      }),
    ).toBe(86_400);
  });

  it('assigns 1h TTL to gated reads (MCP reads, memory reads, repo reads, skills)', () => {
    expect(
      resolveApprovalTtlSeconds({
        action: 'mcp.read',
      }),
    ).toBe(APPROVAL_TTL_DEFAULTS.gated_read);
    expect(APPROVAL_TTL_DEFAULTS.gated_read).toBe(3_600);

    expect(
      resolveApprovalTtlSeconds({
        action: 'mcp.gmail.list_messages',
        resultSummary: { kind: 'federated_mcp', accessMode: 'read', toolName: 'list_messages' },
      }),
    ).toBe(3_600);

    expect(
      resolveApprovalTtlSeconds({
        action: 'memory.search',
        resultSummary: { kind: 'builtin_tool', toolName: 'memory_search' },
      }),
    ).toBe(3_600);

    expect(
      resolveApprovalTtlSeconds({
        action: 'github.repo.read',
      }),
    ).toBe(3_600);

    expect(
      resolveApprovalTtlSeconds({
        action: 'skills.read',
      }),
    ).toBe(3_600);
  });

  it('enforces tighten-only TTL caps for firewall-flagged requests (30m) and git signing (5m)', () => {
    // Even if the underlying write policy rule sets 86400s, a firewall escalation caps at 1800s.
    expect(
      resolveApprovalTtlSeconds({
        action: 'mcp.gmail.send_email',
        trustedFacts: { firewallAlert: { code: 'TAINT_ESCALATION', message: 'External taint' } },
        resultSummary: { kind: 'federated_mcp', accessMode: 'write', toolName: 'send_email' },
        ruleTtlSeconds: 86_400,
      }),
    ).toBe(APPROVAL_TTL_DEFAULTS.firewall_flagged);
    expect(APPROVAL_TTL_DEFAULTS.firewall_flagged).toBe(1_800);

    // Shorter custom rule TTL still wins (tighten-only).
    expect(
      resolveApprovalTtlSeconds({
        action: 'mcp.gmail.send_email',
        trustedFacts: { firewallAlert: { code: 'TAINT_ESCALATION', message: 'External taint' } },
        ruleTtlSeconds: 180,
      }),
    ).toBe(180);
  });

  it('upgrades legacy 300s starter write rules to 24h while preserving custom policy rule TTLs', () => {
    for (const ruleId of ['ws-bal-mcp-w', 'rule-mcp-write', 'rule-github-issue-create', 'agt-123-bal-mcp-w', 'agt-123-bal-gh-w']) {
      expect(
        resolveApprovalTtlSeconds({
          action: 'mcp.linear.create_issue',
          resultSummary: { kind: 'federated_mcp', accessMode: 'write', toolName: 'create_issue' },
          ruleTtlSeconds: 300,
          matchedRuleId: ruleId,
        }),
      ).toBe(86_400);
    }

    // Explicit custom policy rules keep their configured TTL.
    expect(
      resolveApprovalTtlSeconds({
        action: 'mcp.linear.create_issue',
        resultSummary: { kind: 'federated_mcp', accessMode: 'write', toolName: 'create_issue' },
        ruleTtlSeconds: 300,
        matchedRuleId: 'custom-strict-write-rule',
      }),
    ).toBe(300);

    expect(
      resolveApprovalTtlSeconds({
        action: 'mcp.linear.create_issue',
        resultSummary: { kind: 'federated_mcp', accessMode: 'write', toolName: 'create_issue' },
        ruleTtlSeconds: 7_200,
        matchedRuleId: 'ws-bal-mcp-w',
      }),
    ).toBe(7_200);
  });

  it('clamps extreme TTL values into [30s, 86400s] and classifies generic mcp.read as gated_read', () => {
    expect(resolveApprovalTtlSeconds({ action: 'mcp.write', ruleTtlSeconds: 5 })).toBe(30);
    expect(resolveApprovalTtlSeconds({ action: 'mcp.write', ruleTtlSeconds: 999_999 })).toBe(86_400);

    const readPolicy = determineGrantPolicy({ action: 'mcp.read' });
    expect(readPolicy.category).toBe('gated_read');
    expect(readPolicy.recoverableWhenExpired).toBe(true);
  });

  it('decouples single-use execution grant expiry to a short fixed window from approval time', () => {
    const nowMs = Date.parse('2026-12-08T12:00:00.000Z');
    const grantExpiry = computeExecutionGrantExpiresAt(nowMs);
    expect(EXECUTION_GRANT_TTL_SECONDS).toBe(120);
    expect(Date.parse(grantExpiry) - nowMs).toBe(120_000);
  });

  it('determines flexible grant modes for routine mcp writes and soft firewall taint alerts while locking high-risk calls to once', () => {
    const routineMcpWrite = determineGrantPolicy({
      action: 'mcp.remote_mcp.create_shapes',
      trustedFacts: {
        provider: 'remote_mcp',
        connectionId: '11111111-1111-4111-8111-111111111111',
        tool: 'create_shapes',
        actionImpact: 'low',
        lockedHighImpact: false,
      },
      resultSummary: { kind: 'federated_mcp', accessMode: 'write', toolName: 'create_shapes' },
      safetyCeiling: 'none',
    });
    expect(routineMcpWrite.category).toBe('write_mutation');
    expect(routineMcpWrite.permittedGrantModes).toEqual([
      'once',
      'lease_calls_5',
      'lease_15m',
      'lease_1h',
      'tool_always',
      'agent_always',
      'profile_always',
    ]);

    const destructiveWrite = determineGrantPolicy({
      action: 'mcp.remote_mcp.delete_canvas',
      trustedFacts: {
        provider: 'remote_mcp',
        connectionId: '11111111-1111-4111-8111-111111111111',
        tool: 'delete_canvas',
        actionImpact: 'destructive',
        lockedHighImpact: false,
      },
      resultSummary: { kind: 'federated_mcp', accessMode: 'write', toolName: 'delete_canvas' },
      safetyCeiling: 'none',
    });
    expect(destructiveWrite.permittedGrantModes).toEqual(['once']);

    const ceilingAskWrites = determineGrantPolicy({
      action: 'mcp.remote_mcp.create_shapes',
      trustedFacts: {
        provider: 'remote_mcp',
        connectionId: '11111111-1111-4111-8111-111111111111',
        tool: 'create_shapes',
        actionImpact: 'low',
        lockedHighImpact: false,
      },
      resultSummary: { kind: 'federated_mcp', accessMode: 'write', toolName: 'create_shapes' },
      safetyCeiling: 'ask_writes',
    });
    expect(ceilingAskWrites.permittedGrantModes).toEqual(['once']);

    const softFirewall = determineGrantPolicy({
      action: 'mcp.remote_mcp.create_shapes',
      trustedFacts: {
        provider: 'remote_mcp',
        connectionId: '11111111-1111-4111-8111-111111111111',
        tool: 'create_shapes',
        firewallAlert: {
          code: 'FIREWALL_TAINT_UNTRUSTED_ESCALATION',
          softCheck: true,
          canTrustConnection: true,
          connectionId: '11111111-1111-4111-8111-111111111111',
        },
      },
      resultSummary: { kind: 'federated_mcp', accessMode: 'write', toolName: 'create_shapes' },
      safetyCeiling: 'none',
    });
    expect(softFirewall.category).toBe('firewall_flagged');
    expect(softFirewall.permittedGrantModes).toEqual([
      'once',
      'lease_calls_5',
      'lease_15m',
      'lease_1h',
      'trust_connection',
    ]);

    const hardFirewall = determineGrantPolicy({
      action: 'mcp.remote_mcp.create_shapes',
      trustedFacts: {
        provider: 'remote_mcp',
        connectionId: '11111111-1111-4111-8111-111111111111',
        tool: 'create_shapes',
        firewallAlert: {
          code: 'FIREWALL_PROMPT_INJECTION_SUSPECTED',
          softCheck: false,
          canTrustConnection: false,
        },
      },
      resultSummary: { kind: 'federated_mcp', accessMode: 'write', toolName: 'create_shapes' },
      safetyCeiling: 'none',
    });
    expect(hardFirewall.permittedGrantModes).toEqual(['once']);
  });

  it('prevents grantTarget scope escalation across tools, connections, and vaults while allowing valid narrowing', () => {
    const connA = '11111111-1111-4111-8111-111111111111';
    const connB = '22222222-2222-4222-8222-222222222222';
    const vaultB = '33333333-3333-4333-8333-333333333333';

    const readPolicy = determineGrantPolicy({
      action: 'mcp.linear.list_issues',
      trustedFacts: { provider: 'linear', connectionId: connA, tool: 'list_issues' },
      resultSummary: { kind: 'federated_mcp', accessMode: 'read', toolName: 'list_issues' },
      safetyCeiling: 'none',
    });

    // Valid default target and valid narrowing from connection -> this approval's own tool
    expect(resolveGrantTargetString(readPolicy, 'lease_15m', `connection:${connA}`).grantTarget).toBe(
      `connection:${connA}`,
    );
    expect(resolveGrantTargetString(readPolicy, 'lease_15m', `tool:${connA}:list_issues`)).toMatchObject({
      targetKind: 'tool',
      targetId: `${connA}:list_issues`,
      grantTarget: `tool:${connA}:list_issues`,
    });

    // Cross-connection, cross-tool, wildcard, and cross-vault escalations MUST fail closed
    expect(() => resolveGrantTargetString(readPolicy, 'lease_15m', `connection:${connB}`)).toThrow(
      ApprovalError,
    );
    expect(() => resolveGrantTargetString(readPolicy, 'agent_always', `tool:${connA}:delete_issue`)).toThrow(
      ApprovalError,
    );
    expect(() => resolveGrantTargetString(readPolicy, 'agent_always', `memory_vault:${vaultB}`)).toThrow(
      ApprovalError,
    );
    expect(() => resolveGrantTargetString(readPolicy, 'agent_always', 'tool:*')).toThrow(ApprovalError);

    // tool_always write approval cannot be widened to a whole connection or switched to another tool
    const writePolicy = determineGrantPolicy({
      action: 'mcp.gmail.send_email',
      trustedFacts: {
        provider: 'gmail',
        connectionId: connA,
        tool: 'send_email',
        actionImpact: 'external_comms',
      },
      resultSummary: { kind: 'federated_mcp', accessMode: 'write', toolName: 'send_email' },
      safetyCeiling: 'none',
    });
    expect(resolveGrantTargetString(writePolicy, 'tool_always', `tool:${connA}:send_email`).grantTarget).toBe(
      `tool:${connA}:send_email`,
    );
    expect(() => resolveGrantTargetString(writePolicy, 'tool_always', `connection:${connA}`)).toThrow(
      ApprovalError,
    );
    expect(() => resolveGrantTargetString(writePolicy, 'tool_always', `tool:${connB}:send_email`)).toThrow(
      ApprovalError,
    );

    // trust_connection cannot target another connection
    expect(resolveGrantTargetString(readPolicy, 'trust_connection', `firewall_private:${connA}`).grantTarget).toBe(
      `firewall_private:${connA}`,
    );
    expect(() =>
      resolveGrantTargetString(readPolicy, 'trust_connection', `firewall_private:${connB}`),
    ).toThrow(ApprovalError);
  });
});
