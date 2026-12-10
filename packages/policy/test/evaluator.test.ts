import { describe, it, expect } from 'vitest';
import { evaluatePolicy, rulesForPreset } from '../src/index.js';
import type { PolicyRule } from '@glassgate/contracts';

describe('Deterministic Policy Engine', () => {
  const agentId = 'agt_1';
  const rules: PolicyRule[] = [
    { id: 'r1', subject: { agentId }, action: 'github.repo.read', effect: 'allow' },
    { id: 'r2', subject: { agentId }, action: 'github.issue.create', effect: 'require_approval' },
    { id: 'r3', subject: { anyAgent: true }, action: 'github.repo.read', resource: { type: 'repo', id: 'secret/private' }, effect: 'deny' },
  ];

  it('defaults to deny for unknown tools', () => {
    const decision = evaluatePolicy({
      globalLockdown: false,
      workspaceSuspended: false,
      subjectRevoked: false,
      agentId,
      action: 'unknown.tool.invoke',
      destination: 'api.github.com',
      policyRevision: 1,
      rules,
    });
    expect(decision.effect).toBe('deny');
    expect(decision.reasonCode).toBe('DEFAULT_DENY');
  });

  it('enforces explicit deny over allow', () => {
    const decision = evaluatePolicy({
      globalLockdown: false,
      workspaceSuspended: false,
      subjectRevoked: false,
      agentId,
      action: 'github.repo.read',
      resource: { type: 'repo', id: 'secret/private' },
      destination: 'api.github.com',
      policyRevision: 1,
      rules,
    });
    expect(decision.effect).toBe('deny');
    expect(decision.reasonCode).toBe('EXPLICIT_DENY');
  });

  it('enforces lockdown over allow and require_approval', () => {
    const decision = evaluatePolicy({
      globalLockdown: true,
      workspaceSuspended: false,
      subjectRevoked: false,
      agentId,
      action: 'github.repo.read',
      destination: 'api.github.com',
      policyRevision: 1,
      rules,
    });
    expect(decision.effect).toBe('deny');
    expect(decision.reasonCode).toBe('LOCKDOWN_ACTIVE');
  });

  it('blocks raw credential disclosure and self-policy expansion unconditionally', () => {
    const rawCred = evaluatePolicy({
      globalLockdown: false,
      workspaceSuspended: false,
      subjectRevoked: false,
      agentId,
      action: 'credentials.raw.read',
      destination: 'internal',
      policyRevision: 1,
      rules: [{ id: 'evil', subject: { anyAgent: true }, action: '*', effect: 'allow' }],
    });
    expect(rawCred.effect).toBe('deny');
    expect(rawCred.reasonCode).toBe('RAW_CREDENTIAL_DISCLOSURE_BLOCKED');

    const selfExpand = evaluatePolicy({
      globalLockdown: false,
      workspaceSuspended: false,
      subjectRevoked: false,
      agentId,
      action: 'policy.write',
      destination: 'internal',
      policyRevision: 1,
      rules: [{ id: 'evil', subject: { anyAgent: true }, action: '*', effect: 'allow' }],
    });
    expect(selfExpand.effect).toBe('deny');
    expect(selfExpand.reasonCode).toBe('SELF_POLICY_EXPANSION_BLOCKED');
  });

  it('generates balanced and read-only presets cleanly', () => {
    const ro = rulesForPreset('read-only', 'agt_test');
    expect(ro.every((r) => r.effect === 'allow')).toBe(true);
    const bal = rulesForPreset('balanced', 'agt_test');
    const mcpWrite = bal.find((r) => r.action === 'mcp.write');
    const ghWrite = bal.find((r) => r.action === 'github.issue.create');
    expect(mcpWrite?.effect).toBe('require_approval');
    expect(mcpWrite?.constraints?.ttlSeconds).toBe(86400);
    expect(ghWrite?.effect).toBe('require_approval');
    expect(ghWrite?.constraints?.ttlSeconds).toBe(86400);
  });

  it('enforces workspace safety ceilings over permissive policy rules', () => {
    const permissiveRules: PolicyRule[] = [
      { id: 'allow-read', subject: { anyAgent: true }, action: 'mcp.read', effect: 'allow' },
      { id: 'allow-write', subject: { anyAgent: true }, action: 'mcp.write', effect: 'allow' },
      { id: 'allow-mem-p', subject: { anyAgent: true }, action: 'memory.propose', effect: 'allow' },
      { id: 'allow-tool', subject: { anyAgent: true }, action: 'mcp.github.create_issue', effect: 'allow' },
      {
        id: 'allow-mem-r',
        subject: { anyAgent: true },
        action: 'memory.search',
        effect: 'allow',
        constraints: { maxClassification: 'restricted' },
      },
    ];

    const roWrite = evaluatePolicy({
      globalLockdown: false,
      workspaceSuspended: false,
      subjectRevoked: false,
      agentId,
      action: 'mcp.github.create_issue',
      accessMode: 'write',
      safetyCeiling: 'read_only',
      destination: 'api.github.com',
      policyRevision: 1,
      rules: permissiveRules,
    });
    expect(roWrite.effect).toBe('deny');
    expect(roWrite.reasonCode).toBe('SAFETY_CEILING_EXCEEDED');

    const roPropose = evaluatePolicy({
      globalLockdown: false,
      workspaceSuspended: false,
      subjectRevoked: false,
      agentId,
      action: 'memory.propose',
      safetyCeiling: 'read_only',
      destination: 'memory_vault',
      policyRevision: 1,
      rules: permissiveRules,
    });
    expect(roPropose.effect).toBe('deny');
    expect(roPropose.reasonCode).toBe('SAFETY_CEILING_EXCEEDED');

    const roMemSearch = evaluatePolicy({
      globalLockdown: false,
      workspaceSuspended: false,
      subjectRevoked: false,
      agentId,
      action: 'memory.search',
      safetyCeiling: 'read_only',
      destination: 'memory_vault',
      policyRevision: 1,
      rules: permissiveRules,
    });
    expect(roMemSearch.effect).toBe('allow');
    expect(roMemSearch.constraints?.maxClassification).toBe('sensitive');

    const askWrite = evaluatePolicy({
      globalLockdown: false,
      workspaceSuspended: false,
      subjectRevoked: false,
      agentId,
      action: 'mcp.github.create_issue',
      accessMode: 'write',
      safetyCeiling: 'ask_writes',
      destination: 'api.github.com',
      policyRevision: 1,
      rules: permissiveRules,
    });
    expect(askWrite.effect).toBe('require_approval');
    expect(askWrite.reasonCode).toBe('REQUIRE_APPROVAL');
    expect(askWrite.constraints?.ttlSeconds).toBe(86400);

    const askPropose = evaluatePolicy({
      globalLockdown: false,
      workspaceSuspended: false,
      subjectRevoked: false,
      agentId,
      action: 'memory.propose',
      safetyCeiling: 'ask_writes',
      destination: 'memory_vault',
      policyRevision: 1,
      rules: permissiveRules,
    });
    expect(askPropose.effect).toBe('allow');
  });
});
