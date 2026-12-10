import { describe, it, expect } from 'vitest';
import {
  canonicalJson,
  computeOperationDigest,
  serializeApprovalChallenge,
  CreateSkillSchema,
  MemoryRoutingRuleSchema,
} from '../src/index.js';

describe('Canonical JSON and Domain-Separated Digests', () => {
  it('sorts object keys deterministically across nesting', () => {
    const a = canonicalJson({ z: 1, a: { d: 4, c: [true, null, 'hi'] } });
    const b = canonicalJson({ a: { c: [true, null, 'hi'], d: 4 }, z: 1 });
    expect(a).toBe('{"a":{"c":[true,null,"hi"],"d":4},"z":1}');
    expect(a).toBe(b);
  });

  it('produces stable operation digests and distinguishes mutated fields', () => {
    const base = {
      workspaceId: '11111111-1111-4111-8111-111111111111',
      subjectId: '22222222-2222-4222-8222-222222222222',
      action: 'mcp.github.create_issue',
      resource: { repo: 'glassgate/demo', issue: '12' },
      destination: 'api.github.com',
      argumentsHash: 'abc123',
      keyFingerprint: 'SHA256:test',
      policyRevision: 3,
    };
    const d1 = computeOperationDigest(base);
    const d2 = computeOperationDigest({ ...base, policyRevision: 4 });
    expect(d1).toHaveLength(64);
    expect(d1).not.toBe(d2);
  });

  it('serializes approval challenges with domain separator', () => {
    const serialized = serializeApprovalChallenge({
      approvalId: '33333333-3333-4333-8333-333333333333',
      workspaceId: '11111111-1111-4111-8111-111111111111',
      instanceId: 'inst_local',
      operationDigest: 'deadbeef',
      subjectId: '22222222-2222-4222-8222-222222222222',
      action: 'mcp.github.create_issue',
      resourceSummary: 'GitHub: create_issue',
      destination: 'api.github.com',
      keyFingerprint: 'SHA256:test',
      policyRevision: 1,
      securityEpoch: 1,
      nonce: 'nonce_1234567890abcdef',
      expiresAt: '2026-12-03T12:00:00Z',
      purpose: 'execution_approval',
    });
    expect(serialized.startsWith('glassgate:approval:v1:{')).toBe(true);
  });

  it('includes grantMode & grantTarget in ApprovalChallengePayload only when non-once', () => {
    const base = {
      approvalId: '33333333-3333-4333-8333-333333333333',
      workspaceId: '11111111-1111-4111-8111-111111111111',
      instanceId: 'inst_local',
      operationDigest: 'deadbeef',
      subjectId: '22222222-2222-4222-8222-222222222222',
      action: 'mcp.gmail.list_messages',
      resourceSummary: 'Gmail: list_messages',
      destination: 'gmail.example.com',
      keyFingerprint: null,
      policyRevision: 1,
      securityEpoch: 1,
      nonce: 'nonce_1234567890abcdef',
      expiresAt: '2026-12-03T12:00:00Z',
      purpose: 'execution_approval' as const,
    };
    const onceStr = serializeApprovalChallenge({ ...base, grantMode: 'once', grantTarget: 'connection:c1' });
    const omittedStr = serializeApprovalChallenge(base);
    expect(onceStr).toBe(omittedStr);
    expect(onceStr).not.toContain('grantMode');

    const leaseStr = serializeApprovalChallenge({
      ...base,
      grantMode: 'lease_15m',
      grantTarget: 'connection:c1',
    });
    expect(leaseStr).toContain('"grantMode":"lease_15m"');
    expect(leaseStr).toContain('"grantTarget":"connection:c1"');
    expect(leaseStr).not.toBe(onceStr);
  });

  it('validates MemoryRoutingRuleSchema modes and vault routes strictly', () => {
    expect(
      MemoryRoutingRuleSchema.safeParse({
        mode: 'selected',
        vaults: [{ vaultId: '70000000-0000-4000-8000-000000000001', access: 'propose' }],
        defaultWriteVaultId: '70000000-0000-4000-8000-000000000001',
      }).success,
    ).toBe(true);
    expect(MemoryRoutingRuleSchema.safeParse({ mode: 'none', vaults: [] }).success).toBe(true);
    expect(
      MemoryRoutingRuleSchema.safeParse({
        mode: 'selected',
        vaults: [{ vaultId: 'not-a-uuid', access: 'read' }],
      }).success,
    ).toBe(false);
  });

  it('allows optional or empty description in CreateSkillSchema while validating slug and markdown', () => {
    const emptyDesc = CreateSkillSchema.safeParse({
      workspaceId: '20000000-0000-4000-8000-000000000001',
      slug: 'clean-commits',
      name: 'Clean Commits',
      description: '',
      skillMarkdown: '# Skill\n\nFollow conventional commits.',
    });
    expect(emptyDesc.success).toBe(true);

    const omittedDesc = CreateSkillSchema.safeParse({
      workspaceId: '20000000-0000-4000-8000-000000000001',
      slug: 'clean-commits',
      name: 'Clean Commits',
      skillMarkdown: '# Skill',
    });
    expect(omittedDesc.success).toBe(true);
    if (omittedDesc.success) {
      expect(omittedDesc.data.description).toBe('');
    }

    expect(
      CreateSkillSchema.safeParse({
        workspaceId: '20000000-0000-4000-8000-000000000001',
        slug: 'ai',
        name: 'AI',
        description: '',
        skillMarkdown: '# Skill',
      }).success,
    ).toBe(false);
  });
});
