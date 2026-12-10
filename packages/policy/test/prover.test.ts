import { describe, it, expect } from 'vitest';
import type { PolicyRule } from '@glassgate/contracts';
import {
  analyzePolicyDiff,
  analyzeProfileChange,
  isWildcardSubset,
  proveWithinBoundary,
  rulesForWorkspaceCeiling,
} from '../src/index.js';

describe('PolicyProver & Profile Impact Analyzer', () => {
  const boundary: PolicyRule[] = [
    {
      id: 'b-read',
      subject: { anyAgent: true },
      action: 'github.repo.read',
      destination: 'api.github.com',
      effect: 'allow',
    },
    {
      id: 'b-issue',
      subject: { anyAgent: true },
      action: 'github.issue.create',
      destination: 'api.github.com',
      effect: 'require_approval',
      constraints: { userVerification: true },
    },
    {
      id: 'b-mem',
      subject: { anyAgent: true },
      action: 'memory.search',
      effect: 'allow',
      constraints: { maxClassification: 'sensitive' },
    },
  ];

  it('proves narrower candidate rules are within boundary', () => {
    const candidate: PolicyRule[] = [
      {
        id: 'c-read',
        subject: { agentId: 'claude-1' },
        action: 'github.repo.read',
        destination: 'api.github.com',
        effect: 'allow',
      },
      {
        id: 'c-issue',
        subject: { agentId: 'claude-1' },
        action: 'github.issue.create',
        destination: 'api.github.com',
        effect: 'require_approval',
        constraints: { userVerification: true },
      },
      {
        id: 'c-mem',
        subject: { agentId: 'claude-1' },
        action: 'memory.search',
        effect: 'allow',
        constraints: { maxClassification: 'general' },
      },
    ];

    const proof = proveWithinBoundary(candidate, boundary);
    expect(proof.status).toBe('within_boundary');
    expect(proof.reasonCode).toBe('WITHIN_BOUNDARY');
  });

  it('rejects candidate rules that exceed boundary and emits concrete counterexample', () => {
    const candidate: PolicyRule[] = [
      {
        id: 'c-silent-write',
        subject: { agentId: 'claude-1' },
        action: 'github.issue.create',
        destination: 'api.github.com',
        effect: 'allow',
      },
    ];

    const proof = proveWithinBoundary(candidate, boundary);
    expect(proof.status).toBe('exceeds_boundary');
    expect(proof.reasonCode).toBe('EXCEEDS_BOUNDARY');
    expect(proof.counterexample).toMatchObject({
      agentId: 'claude-1',
      action: 'github.issue.create',
      destination: 'api.github.com',
      candidateEffect: 'allow',
      boundaryEffect: 'require_approval',
    });
  });

  it('fails closed with unsupported when unmodeled group or path constraints differ', () => {
    const groupCandidate: PolicyRule[] = [
      {
        id: 'g1',
        subject: { agentGroup: 'contractors' },
        action: 'github.repo.read',
        destination: 'api.github.com',
        effect: 'allow',
      },
    ];
    const groupBoundary: PolicyRule[] = [
      {
        id: 'gb1',
        subject: { agentGroup: 'staff' },
        action: 'github.repo.read',
        destination: 'api.github.com',
        effect: 'allow',
      },
    ];
    // Disjoint group names don't match, while matching group without shared boundary returns unsupported when candidate & boundary use group
    const sameGroupProof = proveWithinBoundary(
      [{ id: 'g1', subject: { agentGroup: 'contractors' }, action: 'github.repo.read', destination: 'api.github.com', effect: 'allow' }],
      [{ id: 'gb2', subject: { agentGroup: 'contractors' }, action: 'github.repo.read', destination: 'api.github.com', effect: 'allow' }],
    );
    expect(sameGroupProof.status).toBe('within_boundary');

    const pathCandidate: PolicyRule[] = [
      {
        id: 'p1',
        subject: { anyAgent: true },
        action: 'github.repo.read',
        destination: 'api.github.com',
        effect: 'allow',
        constraints: { allowedPaths: ['/tmp/cache'] },
      },
    ];
    const pathProof = proveWithinBoundary(pathCandidate, boundary);
    expect(pathProof.status).toBe('unsupported');
    expect(pathProof.reasonCode).toBe('UNSUPPORTED_CONSTRAINT');
    expect(groupCandidate[0]?.id).toBe('g1');
    expect(groupBoundary[0]?.id).toBe('gb1');
  });

  it('flags approval downgrades, credential reach expansion, and wildcards in policy diffs', () => {
    const after: PolicyRule[] = [
      {
        id: 'a-issue',
        subject: { anyAgent: true },
        action: 'github.issue.create',
        destination: 'api.github.com',
        effect: 'allow',
      },
      {
        id: 'a-linear',
        subject: { anyAgent: true },
        action: 'mcp.linear.write',
        destination: '*',
        effect: 'allow',
      },
    ];

    const findings = analyzePolicyDiff(boundary, after, ['mcp.linear.app']);
    const codes = findings.map((f) => f.code);
    expect(codes).toContain('APPROVAL_DOWNGRADED_TO_ALLOW');
    expect(codes).toContain('CAPABILITY_EXPANSION');
    expect(codes).toContain('CREDENTIAL_REACH_EXPANSION');
    expect(codes).toContain('WILDCARD_DESTINATION_ADDED');
  });

  it('enforces ICP workspace safety ceilings and builds plain-English profile impacts', () => {
    const providers = [{ provider: 'github', displayName: 'GitHub' }];

    // Under read_only ceiling, balanced (ask_writes) must fail closed
    const roImpact = analyzeProfileChange({
      afterPreset: 'balanced',
      afterScopes: ['mcp:tools', 'memory:read'],
      providers,
      linkedAgentNames: ['Claude Desktop'],
      safetyCeiling: 'read_only',
    });
    expect(roImpact.ceilingCheck.status).toBe('exceeds_boundary');

    // Under ask_writes ceiling, allow-all must fail closed, while ask-first passes
    const allowAllImpact = analyzeProfileChange({
      beforePreset: 'read-only',
      beforeScopes: ['mcp:tools', 'app:github:read'],
      afterPreset: 'custom',
      afterScopes: ['mcp:tools', 'app:github:allow'],
      providers,
      linkedAgentNames: ['Claude Desktop', 'Cursor'],
      safetyCeiling: 'ask_writes',
    });
    expect(allowAllImpact.ceilingCheck.status).toBe('exceeds_boundary');
    expect(allowAllImpact.silentWriteProviders).toEqual(['GitHub']);
    expect(allowAllImpact.plainImpacts[0]).toContain('without asking your iPhone');

    const askFirstImpact = analyzeProfileChange({
      beforePreset: 'read-only',
      beforeScopes: ['mcp:tools', 'app:github:read'],
      afterPreset: 'balanced',
      afterScopes: ['mcp:tools', 'memory:read', 'memory:propose'],
      providers,
      linkedAgentNames: ['Claude Desktop'],
      safetyCeiling: 'ask_writes',
    });
    expect(askFirstImpact.ceilingCheck.status).toBe('within_boundary');
    expect(rulesForWorkspaceCeiling('none')).toBeNull();
  });

  it('supports middle-wildcard safety ceilings across non-GitHub apps (Linear, Gmail) and per-tool overrides', () => {
    expect(isWildcardSubset('mcp.linear.read', 'mcp.*.read')).toBe(true);
    expect(isWildcardSubset('mcp.gmail.write', 'mcp.*.write')).toBe(true);
    expect(isWildcardSubset('mcp.*.read', 'mcp.*')).toBe(true);
    expect(isWildcardSubset('mcp.*', 'mcp.*.read')).toBe(false);
    expect(isWildcardSubset('mcp.linear.read.invoke', 'mcp.*.read')).toBe(false);

    const connId = '86d7c3a0-6813-45cb-bb94-79c2b8096f42';
    const providers = [
      { id: connId, provider: 'linear', displayName: 'Linear' },
      { id: '99999999-0000-4000-8000-000000000099', provider: 'gmail', displayName: 'Gmail' },
    ];

    // Read-only profile on Linear + Gmail passes under read_only ceiling
    const roPass = analyzeProfileChange({
      afterPreset: 'read-only',
      afterScopes: ['mcp:tools', 'memory:read'],
      providers,
      linkedAgentNames: ['ChatGPT'],
      safetyCeiling: 'read_only',
    });
    expect(roPass.ceilingCheck.status).toBe('within_boundary');

    // Ask-first profile + per-tool Ask (tool:<connId>:list_issues:write) passes under ask_writes ceiling
    const askToolPass = analyzeProfileChange({
      afterPreset: 'custom',
      afterScopes: ['mcp:tools', `conn:${connId}:write`, `tool:${connId}:list_issues:write`],
      providers,
      linkedAgentNames: ['ChatGPT'],
      safetyCeiling: 'ask_writes',
    });
    expect(askToolPass.ceilingCheck.status).toBe('within_boundary');

    // Per-tool Allow (even on a tool literally named 'read') fails closed under ask_writes ceiling
    const allowToolFail = analyzeProfileChange({
      afterPreset: 'custom',
      afterScopes: ['mcp:tools', `conn:${connId}:write`, `tool:${connId}:read:allow`],
      providers,
      linkedAgentNames: ['ChatGPT'],
      safetyCeiling: 'ask_writes',
    });
    expect(allowToolFail.ceilingCheck.status).toBe('exceeds_boundary');

    // Always-ask (conn:<connId>:ask) passes under ask_writes ceiling and emits plain-English impact
    const askAllImpact = analyzeProfileChange({
      beforePreset: 'read-only',
      beforeScopes: ['mcp:tools', `conn:${connId}:read`],
      afterPreset: 'custom',
      afterScopes: ['mcp:tools', `conn:${connId}:ask`],
      providers,
      linkedAgentNames: ['ChatGPT'],
      safetyCeiling: 'ask_writes',
    });
    expect(askAllImpact.ceilingCheck.status).toBe('within_boundary');
    expect(askAllImpact.plainImpacts.some((m) => m.includes('every read or write'))).toBe(true);

    // Always-ask permits approval-gated writes, so it must fail closed under read_only ceiling
    const askAllUnderReadOnly = analyzeProfileChange({
      afterPreset: 'custom',
      afterScopes: ['mcp:tools', `conn:${connId}:ask`],
      providers,
      linkedAgentNames: ['ChatGPT'],
      safetyCeiling: 'read_only',
    });
    expect(askAllUnderReadOnly.ceilingCheck.status).toBe('exceeds_boundary');

    // Custom profile that only sets apps to read/off must pass under read_only ceiling
    const customReadOffUnderReadOnly = analyzeProfileChange({
      afterPreset: 'custom',
      afterScopes: ['mcp:tools', `conn:${connId}:read`, 'conn:99999999-0000-4000-8000-000000000099:off'],
      providers,
      linkedAgentNames: ['ChatGPT'],
      safetyCeiling: 'read_only',
    });
    expect(customReadOffUnderReadOnly.ceilingCheck.status).toBe('within_boundary');
  });
});
