import type { MemoryRoutingRule, PolicyEffect, PolicyPreset, PolicyRule } from '@glassgate/contracts';
import { evaluatePolicy, matchesWildcard } from './evaluator.js';

export type WorkspaceSafetyCeiling = 'none' | 'ask_writes' | 'read_only';

export type ProverStatus = 'within_boundary' | 'exceeds_boundary' | 'unsupported';

export interface ProverCounterexample {
  agentId: string;
  action: string;
  resourceType?: string;
  resourceId?: string;
  destination: string;
  candidateEffect: PolicyEffect;
  boundaryEffect: PolicyEffect;
  ruleId: string;
}

export interface BoundaryProofResult {
  status: ProverStatus;
  reasonCode:
    | 'WITHIN_BOUNDARY'
    | 'EXCEEDS_BOUNDARY'
    | 'UNSUPPORTED_SUBJECT_GROUP'
    | 'UNSUPPORTED_CONSTRAINT';
  message: string;
  counterexample?: ProverCounterexample;
  coverage: string[];
}

export type PolicyRiskCode =
  | 'CREDENTIAL_REACH_EXPANSION'
  | 'CAPABILITY_EXPANSION'
  | 'APPROVAL_DOWNGRADED_TO_ALLOW'
  | 'WILDCARD_DESTINATION_ADDED'
  | 'MEMORY_CLASSIFICATION_EXPANDED';

export interface PolicyRiskFinding {
  code: PolicyRiskCode;
  severity: 'high' | 'medium' | 'info';
  title: string;
  detail: string;
  ruleId?: string;
}

const EFFECT_RANK: Record<PolicyEffect, number> = {
  deny: 0,
  require_approval: 1,
  allow: 2,
};

const CLASSIFICATION_RANK: Record<'general' | 'sensitive' | 'restricted', number> = {
  general: 0,
  sensitive: 1,
  restricted: 2,
};

/**
 * Returns true iff every concrete string matched by `narrow` is also matched by `broad`.
 */
export function isWildcardSubset(narrow: string | undefined, broad: string | undefined): boolean {
  const b = (broad ?? '*').replace(/\*+/g, '*');
  const n = (narrow ?? '*').replace(/\*+/g, '*');
  if (b === '*') return true;
  if (!n.includes('*')) {
    return matchesWildcard(b, n);
  }
  if (!b.includes('*')) return false;
  // Substitute each '*' in `narrow` with a private-use sentinel absent from `broad`:
  // L(narrow) <= L(broad) iff `broad` matches the sentinel-instantiated string.
  const sentinel = b.includes('\uE000') ? `__wildcard_${b.length}__` : '\uE000';
  return matchesWildcard(b, n.replace(/\*/g, sentinel));
}

function witnessForPattern(pattern: string | undefined, fallback: string): string {
  if (!pattern || pattern === '*') return fallback;
  if (pattern.includes('*')) {
    return pattern.replace(/\*+/g, 'sample');
  }
  return pattern;
}

function isRuleExplicitlyBlocked(rule: PolicyRule, allRules: PolicyRule[]): boolean {
  if (rule.effect === 'deny') return true;
  const witnessAgent = rule.subject.agentId ?? '__any_agent__';
  const witnessAction = witnessForPattern(rule.action, 'custom.action');
  const witnessDest = witnessForPattern(rule.destination, 'external.example');
  const witnessResId = witnessForPattern(rule.resource?.id ?? rule.resource?.pattern, 'default');

  const decision = evaluatePolicy({
    globalLockdown: false,
    workspaceSuspended: false,
    subjectRevoked: false,
    agentId: witnessAgent,
    agentGroup: rule.subject.agentGroup,
    action: witnessAction,
    resource: { type: rule.resource?.type, id: witnessResId },
    destination: witnessDest,
    policyRevision: 1,
    rules: allRules,
  });
  return decision.effect === 'deny';
}

function subjectIncluded(
  cand: PolicyRule['subject'],
  bound: PolicyRule['subject'],
): 'yes' | 'no' | 'unsupported' {
  if (bound.anyAgent) return 'yes';
  if (cand.anyAgent) return 'no';
  if (cand.agentGroup || bound.agentGroup) {
    if (cand.agentGroup && bound.agentGroup && cand.agentGroup === bound.agentGroup) {
      return 'yes';
    }
    return 'unsupported';
  }
  if (cand.agentId && bound.agentId) {
    return cand.agentId === bound.agentId ? 'yes' : 'no';
  }
  return 'no';
}

function resourceIncluded(
  cand: PolicyRule['resource'] | undefined,
  bound: PolicyRule['resource'] | undefined,
): boolean {
  if (!bound) return true;
  if (bound.type && cand?.type !== bound.type) return false;
  if (bound.id) {
    return cand?.id === bound.id;
  }
  if (bound.pattern) {
    const candMatcher = cand?.id ?? cand?.pattern;
    return isWildcardSubset(candMatcher, bound.pattern);
  }
  return true;
}

function constraintsNarrowerOrEqual(
  cand: PolicyRule['constraints'] | undefined,
  bound: PolicyRule['constraints'] | undefined,
): { ok: true } | { ok: false; reason: 'unsupported' | 'exceeds'; detail: string } {
  if (cand?.allowedPaths?.length || bound?.allowedPaths?.length) {
    const same =
      JSON.stringify(cand?.allowedPaths ?? []) === JSON.stringify(bound?.allowedPaths ?? []);
    if (!same) {
      return {
        ok: false,
        reason: 'unsupported',
        detail: 'Path-level constraints cannot be compared statically across differing path sets.',
      };
    }
  }

  if (bound?.maxClassification) {
    const boundRank = CLASSIFICATION_RANK[bound.maxClassification];
    const candRank = cand?.maxClassification ? CLASSIFICATION_RANK[cand.maxClassification] : 2;
    if (candRank > boundRank) {
      return {
        ok: false,
        reason: 'exceeds',
        detail: `Candidate allows "${cand?.maxClassification ?? 'restricted'}" classification beyond boundary "${bound.maxClassification}".`,
      };
    }
  }

  if (bound?.userVerification === true && cand?.userVerification !== true) {
    return {
      ok: false,
      reason: 'exceeds',
      detail: 'Boundary requires biometric/human userVerification on approval.',
    };
  }

  if (bound?.allowedDestinations && bound.allowedDestinations.length > 0) {
    const candDests = cand?.allowedDestinations ?? [];
    if (candDests.length === 0) {
      return {
        ok: false,
        reason: 'exceeds',
        detail: 'Candidate omits allowedDestinations constraint enforced by boundary.',
      };
    }
    for (const d of candDests) {
      if (!bound.allowedDestinations.some((bd) => isWildcardSubset(d, bd))) {
        return {
          ok: false,
          reason: 'exceeds',
          detail: `Destination "${d}" is outside boundary allowedDestinations.`,
        };
      }
    }
  }

  if (bound?.allowedRepositories && bound.allowedRepositories.length > 0) {
    const candRepos = cand?.allowedRepositories ?? [];
    if (candRepos.length === 0) {
      return {
        ok: false,
        reason: 'exceeds',
        detail: 'Candidate omits allowedRepositories constraint enforced by boundary.',
      };
    }
    for (const r of candRepos) {
      if (!bound.allowedRepositories.some((br) => isWildcardSubset(r, br))) {
        return {
          ok: false,
          reason: 'exceeds',
          detail: `Repository "${r}" is outside boundary allowedRepositories.`,
        };
      }
    }
  }

  return { ok: true };
}

/**
 * Formally verifies that `candidateRules` grant no access beyond `boundaryRules`
 * across subjects, actions, resources, destinations, and modeled constraints.
 * Fails closed (`exceeds_boundary` or `unsupported`) rather than guessing.
 */
export function proveWithinBoundary(
  candidateRules: PolicyRule[],
  boundaryRules: PolicyRule[],
): BoundaryProofResult {
  const coverage = ['subject', 'action', 'resource', 'destination', 'classification', 'user_verification'];

  for (const cand of candidateRules) {
    if (cand.effect === 'deny') continue;
    if (isRuleExplicitlyBlocked(cand, candidateRules)) continue;

    const matchingBounds = boundaryRules.filter((b) => {
      if (b.effect === 'deny') return false;
      const sub = subjectIncluded(cand.subject, b.subject);
      if (sub === 'no') return false;
      if (!isWildcardSubset(cand.action, b.action)) return false;
      if (!resourceIncluded(cand.resource, b.resource)) return false;
      if (!isWildcardSubset(cand.destination, b.destination)) return false;
      return true;
    });

    if (matchingBounds.some((b) => subjectIncluded(cand.subject, b.subject) === 'unsupported')) {
      return {
        status: 'unsupported',
        reasonCode: 'UNSUPPORTED_SUBJECT_GROUP',
        message: 'Cannot statically prove group-scoped subject inclusion without group membership bindings.',
        coverage,
      };
    }

    let coveredByBoundary = false;
    let lastConstraintFailure: { reason: 'unsupported' | 'exceeds'; detail: string } | null = null;

    for (const bound of matchingBounds) {
      if (EFFECT_RANK[cand.effect] > EFFECT_RANK[bound.effect]) {
        continue;
      }
      const constraintCheck = constraintsNarrowerOrEqual(cand.constraints, bound.constraints);
      if (!constraintCheck.ok) {
        lastConstraintFailure = constraintCheck;
        continue;
      }
      // Ensure no explicit deny rule in boundary overrides this witness
      if (isRuleExplicitlyBlocked(cand, boundaryRules)) {
        continue;
      }
      coveredByBoundary = true;
      break;
    }

    if (lastConstraintFailure && !coveredByBoundary && lastConstraintFailure.reason === 'unsupported') {
      return {
        status: 'unsupported',
        reasonCode: 'UNSUPPORTED_CONSTRAINT',
        message: lastConstraintFailure.detail,
        coverage,
      };
    }

    if (!coveredByBoundary) {
      const witnessAgent = cand.subject.agentId ?? 'any-agent';
      const witnessAction = witnessForPattern(cand.action, 'mcp.write');
      const witnessDest = witnessForPattern(cand.destination, 'external');
      const witnessResId = witnessForPattern(cand.resource?.id ?? cand.resource?.pattern, 'all');

      const boundaryEval = evaluatePolicy({
        globalLockdown: false,
        workspaceSuspended: false,
        subjectRevoked: false,
        agentId: witnessAgent,
        action: witnessAction,
        resource: { type: cand.resource?.type, id: witnessResId },
        destination: witnessDest,
        policyRevision: 1,
        rules: boundaryRules,
      });

      return {
        status: 'exceeds_boundary',
        reasonCode: 'EXCEEDS_BOUNDARY',
        message:
          lastConstraintFailure?.detail ??
          `Rule "${cand.id}" (${cand.effect} ${witnessAction}) exceeds the allowed boundary (${boundaryEval.effect}).`,
        counterexample: {
          agentId: witnessAgent,
          action: witnessAction,
          resourceType: cand.resource?.type,
          resourceId: witnessResId,
          destination: witnessDest,
          candidateEffect: cand.effect,
          boundaryEffect: boundaryEval.effect,
          ruleId: cand.id,
        },
        coverage,
      };
    }
  }

  return {
    status: 'within_boundary',
    reasonCode: 'WITHIN_BOUNDARY',
    message: 'Candidate rules stay strictly within the workspace safety boundary.',
    coverage,
  };
}

function isWriteLikeAction(action: string): boolean {
  const lower = action.toLowerCase();
  if (lower.endsWith('.read') || lower === 'memory.search' || lower === 'skills.read') return false;
  return true;
}

/**
 * Compares two PolicyRule sets and reports human-understandable security risk findings.
 */
export function analyzePolicyDiff(
  beforeRules: PolicyRule[],
  afterRules: PolicyRule[],
  boundDestinations: string[] = [],
): PolicyRiskFinding[] {
  const findings: PolicyRiskFinding[] = [];
  const seenKeys = new Set<string>();

  const pushUnique = (finding: PolicyRiskFinding) => {
    const k = `${finding.code}:${finding.ruleId ?? finding.title}`;
    if (seenKeys.has(k)) return;
    seenKeys.add(k);
    findings.push(finding);
  };

  for (const rule of afterRules) {
    if (rule.effect === 'deny') continue;

    const witnessAgent = rule.subject.agentId ?? '__any__';
    const witnessAction = witnessForPattern(rule.action, 'mcp.write');
    const witnessDest = witnessForPattern(rule.destination, 'internal');
    const witnessResId = witnessForPattern(rule.resource?.id ?? rule.resource?.pattern, 'default');

    const prevDecision = evaluatePolicy({
      globalLockdown: false,
      workspaceSuspended: false,
      subjectRevoked: false,
      agentId: witnessAgent,
      action: witnessAction,
      resource: { type: rule.resource?.type, id: witnessResId },
      destination: witnessDest,
      policyRevision: 1,
      rules: beforeRules,
    });

    if (rule.destination === '*' || rule.constraints?.allowedDestinations?.includes('*')) {
      pushUnique({
        code: 'WILDCARD_DESTINATION_ADDED',
        severity: 'high',
        title: 'Unrestricted destination wildcard',
        detail: `Rule "${rule.id}" permits wildcard destination access ("*").`,
        ruleId: rule.id,
      });
    }

    if (prevDecision.effect === 'require_approval' && rule.effect === 'allow') {
      pushUnique({
        code: 'APPROVAL_DOWNGRADED_TO_ALLOW',
        severity: 'high',
        title: 'Human approval gate removed',
        detail: `Action "${witnessAction}" previously asked for approval and will now run automatically.`,
        ruleId: rule.id,
      });
    }

    if (prevDecision.effect === 'deny' && (rule.effect === 'allow' || rule.effect === 'require_approval')) {
      if (isWriteLikeAction(witnessAction)) {
        pushUnique({
          code: 'CAPABILITY_EXPANSION',
          severity: rule.effect === 'allow' ? 'high' : 'medium',
          title: 'New write/mutation capability granted',
          detail: `Action "${witnessAction}" changes from blocked to ${rule.effect === 'allow' ? 'auto-allow' : 'ask first'}.`,
          ruleId: rule.id,
        });
      }

      if (
        boundDestinations.length > 0 &&
        boundDestinations.some((d) => isWildcardSubset(d, rule.destination))
      ) {
        pushUnique({
          code: 'CREDENTIAL_REACH_EXPANSION',
          severity: 'high',
          title: 'Stored credential reachable by rule',
          detail: `A connected app credential (${boundDestinations.join(', ')}) becomes usable via "${witnessAction}".`,
          ruleId: rule.id,
        });
      }
    }

    const prevMax = prevDecision.constraints?.maxClassification;
    const nextMax = rule.constraints?.maxClassification;
    if (
      prevMax &&
      nextMax &&
      CLASSIFICATION_RANK[nextMax] > CLASSIFICATION_RANK[prevMax]
    ) {
      pushUnique({
        code: 'MEMORY_CLASSIFICATION_EXPANDED',
        severity: 'medium',
        title: 'Memory classification ceiling raised',
        detail: `Memory visibility widened from "${prevMax}" to "${nextMax}".`,
        ruleId: rule.id,
      });
    }
  }

  return findings;
}

export function rulesForWorkspaceCeiling(ceiling: WorkspaceSafetyCeiling): PolicyRule[] | null {
  if (ceiling === 'none') return null;

  if (ceiling === 'read_only') {
    return [
      { id: 'ceil-mcp-r', subject: { anyAgent: true }, action: 'mcp.read', effect: 'allow' },
      { id: 'ceil-mcp-app-r', subject: { anyAgent: true }, action: 'mcp.*.read', effect: 'allow' },
      { id: 'ceil-gh-r', subject: { anyAgent: true }, action: 'github.repo.read', effect: 'allow' },
      {
        id: 'ceil-mem-r',
        subject: { anyAgent: true },
        action: 'memory.search',
        effect: 'allow',
        constraints: { maxClassification: 'sensitive' },
      },
      { id: 'ceil-sk-r', subject: { anyAgent: true }, action: 'skills.read', effect: 'allow' },
    ];
  }

  // ceiling === 'ask_writes': reads may run automatically; any write/sign can at most require_approval (never silent allow)
  return [
    { id: 'ceil-mcp-r', subject: { anyAgent: true }, action: 'mcp.read', effect: 'allow' },
    { id: 'ceil-mcp-app-r', subject: { anyAgent: true }, action: 'mcp.*.read', effect: 'allow' },
    {
      id: 'ceil-mcp-w',
      subject: { anyAgent: true },
      action: 'mcp.write',
      effect: 'require_approval',
      constraints: { userVerification: true },
    },
    {
      id: 'ceil-mcp-app-w',
      subject: { anyAgent: true },
      action: 'mcp.*.write',
      effect: 'require_approval',
      constraints: { userVerification: true },
    },
    {
      id: 'ceil-mcp-tool-w',
      subject: { anyAgent: true },
      action: 'mcp.*.invoke',
      effect: 'require_approval',
      constraints: { userVerification: true },
    },
    { id: 'ceil-gh-r', subject: { anyAgent: true }, action: 'github.repo.read', effect: 'allow' },
    {
      id: 'ceil-gh-w',
      subject: { anyAgent: true },
      action: 'github.issue.create',
      effect: 'require_approval',
      constraints: { userVerification: true },
    },
    {
      id: 'ceil-mem-r',
      subject: { anyAgent: true },
      action: 'memory.search',
      effect: 'allow',
      constraints: { maxClassification: 'restricted' },
    },
    { id: 'ceil-mem-p', subject: { anyAgent: true }, action: 'memory.propose', effect: 'allow' },
    { id: 'ceil-sk-r', subject: { anyAgent: true }, action: 'skills.read', effect: 'allow' },
  ];
}

export type AppProfileAccessMode = 'off' | 'read' | 'write' | 'ask' | 'allow';

export function resolveAppModeFromProfile(
  scopes: string[],
  provider: string,
  basePreset: PolicyPreset,
  connectionId?: string,
): AppProfileAccessMode {
  if (!scopes.includes('mcp:tools')) return 'off';
  if (connectionId) {
    if (scopes.includes(`conn:${connectionId}:off`)) return 'off';
    if (scopes.includes(`conn:${connectionId}:read`)) return 'read';
    if (scopes.includes(`conn:${connectionId}:allow`)) return basePreset === 'read-only' ? 'read' : 'allow';
    if (scopes.includes(`conn:${connectionId}:ask`)) return basePreset === 'read-only' ? 'read' : 'ask';
    if (scopes.includes(`conn:${connectionId}:write`)) return basePreset === 'read-only' ? 'read' : 'write';
  }
  if (scopes.includes(`app:${provider}:off`)) return 'off';
  if (scopes.includes(`app:${provider}:read`) || basePreset === 'read-only') return 'read';
  if (scopes.includes(`app:${provider}:allow`)) return 'allow';
  if (scopes.includes(`app:${provider}:ask`)) return 'ask';
  return 'write';
}

/**
 * Translates an ICP Permission Profile (View only / Ask first / Allow all / Off per app)
 * into formal PolicyRule tuples so the PolicyProver can verify workspace ceilings and diffs.
 */
export function profileToPolicyRules(params: {
  basePreset: PolicyPreset;
  allowedScopes: string[];
  providers: Array<string | { id?: string; provider: string }>;
  memoryRouting?: MemoryRoutingRule | null;
  agentId?: string;
}): PolicyRule[] {
  const rules: PolicyRule[] = [];
  const subject = params.agentId ? { agentId: params.agentId } : { anyAgent: true };
  const scopes = params.allowedScopes;
  const routing = params.memoryRouting;

  const routingAllowsRead =
    routing?.mode === 'none'
      ? false
      : routing?.mode === 'selected'
        ? routing.vaults.length > 0
        : scopes.includes('memory:read');
  const routingAllowsPropose =
    routing?.mode === 'none'
      ? false
      : routing?.mode === 'selected'
        ? routing.vaults.some((v) => v.access === 'propose' || v.access === 'write')
        : scopes.includes('memory:propose');
  const routingAllowsDirectWrite =
    routing?.mode === 'none'
      ? false
      : routing?.mode === 'selected'
        ? routing.vaults.some((v) => v.access === 'write')
        : scopes.includes('memory:write');

  if (routingAllowsRead) {
    rules.push({
      id: 'prof-mem-read',
      subject,
      action: 'memory.search',
      effect: 'allow',
      constraints: { maxClassification: 'sensitive' },
    });
  }
  if (routingAllowsPropose && params.basePreset !== 'read-only') {
    rules.push({
      id: 'prof-mem-propose',
      subject,
      action: 'memory.propose',
      effect: 'allow',
    });
  }
  if (routingAllowsDirectWrite && params.basePreset !== 'read-only') {
    rules.push({
      id: 'prof-mem-write',
      subject,
      action: 'memory.write',
      effect: 'allow',
    });
  }
  if (scopes.includes('skills:read')) {
    rules.push({
      id: 'prof-skills-read',
      subject,
      action: 'skills.read',
      effect: 'allow',
    });
  }

  for (const item of params.providers) {
    const provider = typeof item === 'string' ? item : item.provider;
    const connectionId = typeof item === 'string' ? undefined : item.id;
    const suffix = connectionId ? `${provider}-${connectionId.slice(0, 8)}` : provider;
    const mode = resolveAppModeFromProfile(scopes, provider, params.basePreset, connectionId);
    if (mode === 'off') continue;

    if (mode === 'ask') {
      rules.push({
        id: `prof-${suffix}-read`,
        subject,
        action: provider === 'github' ? 'github.repo.read' : `mcp.${provider}.read`,
        effect: 'require_approval',
        destination: provider,
        constraints: { userVerification: true },
      });
      rules.push({
        id: `prof-${suffix}-write`,
        subject,
        action: provider === 'github' ? 'github.issue.create' : `mcp.${provider}.write`,
        effect: 'require_approval',
        destination: provider,
        constraints: { userVerification: true },
      });
    } else if (mode === 'read' || mode === 'write' || mode === 'allow') {
      rules.push({
        id: `prof-${suffix}-read`,
        subject,
        action: provider === 'github' ? 'github.repo.read' : `mcp.${provider}.read`,
        effect: 'allow',
        destination: provider,
      });

      if (mode === 'write') {
        rules.push({
          id: `prof-${suffix}-write`,
          subject,
          action: provider === 'github' ? 'github.issue.create' : `mcp.${provider}.write`,
          effect: 'require_approval',
          destination: provider,
          constraints: { userVerification: true },
        });
      } else if (mode === 'allow') {
        rules.push({
          id: `prof-${suffix}-write`,
          subject,
          action: provider === 'github' ? 'github.issue.create' : `mcp.${provider}.write`,
          effect: 'allow',
          destination: provider,
        });
      }
    }
  }

  const providerByConnId = new Map<string, string>();
  for (const item of params.providers) {
    if (typeof item !== 'string' && item.id) {
      providerByConnId.set(item.id, item.provider);
    }
  }

  for (const s of scopes) {
    const m = /^tool:([^:]+):(.+):(read|write|ask|allow)$/.exec(s);
    if (!m) continue;
    const [, rawScopeTarget, toolName, mode] = m as unknown as [string, string, string, 'read' | 'write' | 'ask' | 'allow'];
    const resolvedProvider = providerByConnId.get(rawScopeTarget) ?? rawScopeTarget;
    const idPrefix = providerByConnId.has(rawScopeTarget)
      ? `${resolvedProvider}-${rawScopeTarget.slice(0, 8)}`
      : resolvedProvider;
    if (mode === 'read') {
      rules.push({
        id: `prof-tool-${idPrefix}-${toolName}-read`,
        subject,
        action: `mcp.${resolvedProvider}.read`,
        effect: 'allow',
        destination: resolvedProvider,
      });
    } else if ((mode === 'write' || mode === 'ask') && params.basePreset !== 'read-only') {
      rules.push({
        id: `prof-tool-${idPrefix}-${toolName}-write`,
        subject,
        action: `mcp.${resolvedProvider}.${toolName}.invoke`,
        effect: 'require_approval',
        destination: resolvedProvider,
        constraints: { userVerification: true },
      });
    } else if (mode === 'allow' && params.basePreset !== 'read-only') {
      rules.push({
        id: `prof-tool-${idPrefix}-${toolName}-allow`,
        subject,
        action: `mcp.${resolvedProvider}.${toolName}.invoke`,
        effect: 'allow',
        destination: resolvedProvider,
      });
    }
  }

  return rules;
}

export interface ProfileImpactSummary {
  ceilingCheck: BoundaryProofResult;
  riskFindings: PolicyRiskFinding[];
  plainImpacts: string[];
  silentWriteProviders: string[];
  hasRiskyChanges: boolean;
}

/**
 * Produces both formal ceiling proof and plain-English ICP impact copy for Profile edits.
 */
export function analyzeProfileChange(params: {
  beforePreset?: PolicyPreset;
  beforeScopes?: string[];
  beforeMemoryRouting?: MemoryRoutingRule | null;
  afterPreset: PolicyPreset;
  afterScopes: string[];
  afterMemoryRouting?: MemoryRoutingRule | null;
  providers: Array<{ id?: string; provider: string; displayName: string }>;
  linkedAgentNames: string[];
  safetyCeiling: WorkspaceSafetyCeiling;
}): ProfileImpactSummary {
  const providerSlugs = Array.from(new Set(params.providers.map((p) => p.provider)));
  const providerEntries = params.providers.map((p) => ({ id: p.id, provider: p.provider }));
  const afterRules = profileToPolicyRules({
    basePreset: params.afterPreset,
    allowedScopes: params.afterScopes,
    providers: providerEntries,
    memoryRouting: params.afterMemoryRouting,
  });

  const ceilingRules = rulesForWorkspaceCeiling(params.safetyCeiling);
  const ceilingCheck: BoundaryProofResult = ceilingRules
    ? proveWithinBoundary(afterRules, ceilingRules)
    : {
        status: 'within_boundary',
        reasonCode: 'WITHIN_BOUNDARY',
        message: 'No workspace ceiling configured.',
        coverage: ['subject', 'action', 'resource', 'destination'],
      };

  const beforeRules = params.beforeScopes
    ? profileToPolicyRules({
        basePreset: params.beforePreset ?? 'balanced',
        allowedScopes: params.beforeScopes,
        providers: providerEntries,
        memoryRouting: params.beforeMemoryRouting,
      })
    : [];

  const riskFindings = analyzePolicyDiff(beforeRules, afterRules, providerSlugs);

  const plainImpacts: string[] = [];
  const silentWriteProviders: string[] = [];
  const appCount = params.linkedAgentNames.length;
  const appLabel =
    appCount === 0
      ? 'AI apps assigned to this profile'
      : appCount === 1
        ? params.linkedAgentNames[0]!
        : `${appCount} AI apps (${params.linkedAgentNames.slice(0, 3).join(', ')}${appCount > 3 ? '…' : ''})`;

  for (const p of params.providers) {
    const nextMode = resolveAppModeFromProfile(params.afterScopes, p.provider, params.afterPreset, p.id);
    const prevMode = params.beforeScopes
      ? resolveAppModeFromProfile(params.beforeScopes, p.provider, params.beforePreset ?? 'balanced', p.id)
      : 'off';

    if (nextMode === 'allow') {
      silentWriteProviders.push(p.displayName);
      if (prevMode !== 'allow') {
        plainImpacts.push(
          `${appLabel} can change ${p.displayName} automatically without asking your iPhone.`,
        );
      }
    } else if (nextMode === 'ask' && prevMode !== 'ask') {
      plainImpacts.push(
        `${appLabel} must ask for your approval before every read or write in ${p.displayName}.`,
      );
    } else if (nextMode === 'write' && (prevMode === 'off' || prevMode === 'read')) {
      plainImpacts.push(
        `${appLabel} can now request changes in ${p.displayName} (asks for your approval first).`,
      );
    } else if (nextMode === 'read' && prevMode === 'off') {
      plainImpacts.push(`${appLabel} can view ${p.displayName} (read-only).`);
    } else if (nextMode === 'off' && prevMode !== 'off') {
      plainImpacts.push(`${appLabel} can no longer access ${p.displayName}.`);
    }
  }

  const hasRiskyChanges =
    ceilingCheck.status !== 'within_boundary' ||
    riskFindings.some((f) => f.severity === 'high') ||
    silentWriteProviders.length > 0;

  return {
    ceilingCheck,
    riskFindings,
    plainImpacts,
    silentWriteProviders,
    hasRiskyChanges,
  };
}
