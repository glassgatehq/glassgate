import type { PolicyEffect, PolicyPreset, PolicyRule } from '@glassgate/contracts';

export type EvaluatorSafetyCeiling = 'none' | 'ask_writes' | 'read_only';

export interface PolicyEvaluationContext {
  globalLockdown: boolean;
  workspaceSuspended: boolean;
  subjectRevoked: boolean;
  agentId: string;
  agentGroup?: string;
  action: string;
  accessMode?: 'read' | 'write';
  safetyCeiling?: EvaluatorSafetyCeiling;
  resource?: {
    type?: string;
    id?: string;
  };
  destination: string;
  policyRevision: number;
  rules: PolicyRule[];
  isSelfPolicyMutation?: boolean;
}

export interface PolicyEvaluationDecision {
  effect: PolicyEffect;
  reasonCode:
    | 'LOCKDOWN_ACTIVE'
    | 'WORKSPACE_SUSPENDED'
    | 'IDENTITY_REVOKED'
    | 'RAW_CREDENTIAL_DISCLOSURE_BLOCKED'
    | 'SELF_POLICY_EXPANSION_BLOCKED'
    | 'SAFETY_CEILING_EXCEEDED'
    | 'EXPLICIT_DENY'
    | 'REQUIRE_APPROVAL'
    | 'ALLOW'
    | 'CONSTRAINT_VIOLATION'
    | 'DEFAULT_DENY';
  matchedRuleId?: string;
  constraints?: PolicyRule['constraints'];
  policyRevision: number;
}

const BLOCKED_RAW_CREDENTIAL_ACTIONS = new Set([
  'credentials.raw.read',
  'credentials.export',
  'vault.export',
  'vault.search_all',
  'ssh.agent.forward',
]);

export function matchesWildcard(pattern: string | undefined, actual: string | undefined): boolean {
  if (!pattern) return true;
  if (!actual) return false;
  if (pattern === '*') return true;
  if (!pattern.includes('*')) return pattern === actual;
  const escaped = pattern.replace(/[.+?^${}()|[\]\\]/g, '\\$&').replace(/\*+/g, '.*');
  return new RegExp(`^${escaped}$`).test(actual);
}

function ruleMatches(rule: PolicyRule, ctx: PolicyEvaluationContext): boolean {
  // Subject match
  const sub = rule.subject;
  const subjectMatched =
    sub.anyAgent === true ||
    (sub.agentId !== undefined && sub.agentId === ctx.agentId) ||
    (sub.agentGroup !== undefined && sub.agentGroup === ctx.agentGroup);
  if (!subjectMatched) return false;

  // Action match
  if (!matchesWildcard(rule.action, ctx.action)) return false;

  // Resource match
  if (rule.resource) {
    if (rule.resource.type && rule.resource.type !== ctx.resource?.type) return false;
    if (rule.resource.id && rule.resource.id !== ctx.resource?.id) return false;
    if (rule.resource.pattern && !matchesWildcard(rule.resource.pattern, ctx.resource?.id)) {
      return false;
    }
  }

  // Destination match
  if (rule.destination && !matchesWildcard(rule.destination, ctx.destination)) {
    return false;
  }

  return true;
}

function constraintsSatisfied(rule: PolicyRule, ctx: PolicyEvaluationContext): boolean {
  const c = rule.constraints;
  if (!c) return true;
  if (c.allowedDestinations && c.allowedDestinations.length > 0) {
    if (!c.allowedDestinations.some((d) => matchesWildcard(d, ctx.destination))) {
      return false;
    }
  }
  if (c.allowedRepositories && c.allowedRepositories.length > 0 && ctx.resource?.id) {
    if (!c.allowedRepositories.some((r) => matchesWildcard(r, ctx.resource?.id))) {
      return false;
    }
  }
  return true;
}

const WRITE_ACTIONS = new Set([
  'mcp.write',
  'github.issue.create',
  'memory.write',
]);

function isWriteAction(ctx: PolicyEvaluationContext): boolean {
  if (ctx.accessMode === 'write') return true;
  if (WRITE_ACTIONS.has(ctx.action)) return true;
  if (ctx.action.startsWith('mcp.') && (ctx.action.endsWith('.write') || ctx.action.endsWith('.invoke'))) {
    return true;
  }
  return false;
}

function isMutatingUnderReadOnly(ctx: PolicyEvaluationContext): boolean {
  return isWriteAction(ctx) || ctx.action === 'memory.propose' || ctx.action === 'bus.publish';
}

/**
 * Deterministic policy evaluator.
 * Precedence:
 * global lockdown > workspace suspend > revoked identity > hard blocks > workspace safety ceiling > explicit deny > require_approval > allow > default deny.
 */
export function evaluatePolicy(ctx: PolicyEvaluationContext): PolicyEvaluationDecision {
  if (ctx.globalLockdown) {
    return {
      effect: 'deny',
      reasonCode: 'LOCKDOWN_ACTIVE',
      policyRevision: ctx.policyRevision,
    };
  }
  if (ctx.workspaceSuspended) {
    return {
      effect: 'deny',
      reasonCode: 'WORKSPACE_SUSPENDED',
      policyRevision: ctx.policyRevision,
    };
  }
  if (ctx.subjectRevoked) {
    return {
      effect: 'deny',
      reasonCode: 'IDENTITY_REVOKED',
      policyRevision: ctx.policyRevision,
    };
  }
  if (BLOCKED_RAW_CREDENTIAL_ACTIONS.has(ctx.action)) {
    return {
      effect: 'deny',
      reasonCode: 'RAW_CREDENTIAL_DISCLOSURE_BLOCKED',
      policyRevision: ctx.policyRevision,
    };
  }
  if (ctx.isSelfPolicyMutation || ctx.action.startsWith('policy.write') || ctx.action.startsWith('security.')) {
    return {
      effect: 'deny',
      reasonCode: 'SELF_POLICY_EXPANSION_BLOCKED',
      policyRevision: ctx.policyRevision,
    };
  }
  if (ctx.safetyCeiling === 'read_only' && isMutatingUnderReadOnly(ctx)) {
    return {
      effect: 'deny',
      reasonCode: 'SAFETY_CEILING_EXCEEDED',
      policyRevision: ctx.policyRevision,
    };
  }

  const matchingRules = ctx.rules.filter((r) => ruleMatches(r, ctx));

  const explicitDeny = matchingRules.find((r) => r.effect === 'deny');
  if (explicitDeny) {
    return {
      effect: 'deny',
      reasonCode: 'EXPLICIT_DENY',
      matchedRuleId: explicitDeny.id,
      policyRevision: ctx.policyRevision,
    };
  }

  const requireApproval = matchingRules.find((r) => r.effect === 'require_approval');
  if (requireApproval) {
    if (!constraintsSatisfied(requireApproval, ctx)) {
      return {
        effect: 'deny',
        reasonCode: 'CONSTRAINT_VIOLATION',
        matchedRuleId: requireApproval.id,
        policyRevision: ctx.policyRevision,
      };
    }
    return {
      effect: 'require_approval',
      reasonCode: 'REQUIRE_APPROVAL',
      matchedRuleId: requireApproval.id,
      constraints: requireApproval.constraints,
      policyRevision: ctx.policyRevision,
    };
  }

  const allowRule = matchingRules.find((r) => r.effect === 'allow');
  if (allowRule) {
    if (!constraintsSatisfied(allowRule, ctx)) {
      return {
        effect: 'deny',
        reasonCode: 'CONSTRAINT_VIOLATION',
        matchedRuleId: allowRule.id,
        policyRevision: ctx.policyRevision,
      };
    }
    if (ctx.safetyCeiling === 'ask_writes' && isWriteAction(ctx)) {
      return {
        effect: 'require_approval',
        reasonCode: 'REQUIRE_APPROVAL',
        matchedRuleId: allowRule.id,
        constraints: {
          ttlSeconds: 86400,
          maxUses: 1,
          userVerification: true,
          ...allowRule.constraints,
        },
        policyRevision: ctx.policyRevision,
      };
    }
    const clampedConstraints =
      ctx.safetyCeiling === 'read_only' &&
      ctx.action === 'memory.search' &&
      allowRule.constraints?.maxClassification === 'restricted'
        ? { ...allowRule.constraints, maxClassification: 'sensitive' as const }
        : allowRule.constraints;
    return {
      effect: 'allow',
      reasonCode: 'ALLOW',
      matchedRuleId: allowRule.id,
      constraints: clampedConstraints,
      policyRevision: ctx.policyRevision,
    };
  }

  return {
    effect: 'deny',
    reasonCode: 'DEFAULT_DENY',
    policyRevision: ctx.policyRevision,
  };
}

export function rulesForPreset(preset: PolicyPreset, agentId: string): PolicyRule[] {
  if (preset === 'read-only') {
    return [
      { id: `${agentId}-ro-gh`, subject: { agentId }, action: 'github.repo.read', effect: 'allow' },
      { id: `${agentId}-ro-mcp-r`, subject: { agentId }, action: 'mcp.read', effect: 'allow' },
      { id: `${agentId}-ro-mem`, subject: { agentId }, action: 'memory.search', effect: 'allow', constraints: { maxClassification: 'general' } },
      { id: `${agentId}-ro-sk`, subject: { agentId }, action: 'skills.read', effect: 'allow' },
    ];
  }
  if (preset === 'balanced') {
    return [
      { id: `${agentId}-bal-gh-r`, subject: { agentId }, action: 'github.repo.read', effect: 'allow' },
      { id: `${agentId}-bal-gh-w`, subject: { agentId }, action: 'github.issue.create', effect: 'require_approval', constraints: { ttlSeconds: 86400, maxUses: 1, userVerification: true } },
      { id: `${agentId}-bal-mcp-r`, subject: { agentId }, action: 'mcp.read', effect: 'allow' },
      { id: `${agentId}-bal-mcp-w`, subject: { agentId }, action: 'mcp.write', effect: 'require_approval', constraints: { ttlSeconds: 86400, maxUses: 1, userVerification: true } },
      { id: `${agentId}-bal-mem-r`, subject: { agentId }, action: 'memory.search', effect: 'allow', constraints: { maxClassification: 'sensitive' } },
      { id: `${agentId}-bal-mem-p`, subject: { agentId }, action: 'memory.propose', effect: 'allow' },
      { id: `${agentId}-bal-sk`, subject: { agentId }, action: 'skills.read', effect: 'allow' },
    ];
  }
  return [];
}
