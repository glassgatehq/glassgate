import { HandoffRoutingRuleSchema } from './mcp-events.js';
import { z } from 'zod';

// Use z.guid() so Zod v4 preserves Zod v3 / PostgreSQL `uuid` acceptance (including
// non-RFC-9562 test/legacy UUIDs from older clients) while still emitting format: "uuid".
export const UuidSchema = z.guid();
export const IsoTimestampSchema = z.string().datetime({ offset: true });

export const PolicyEffectSchema = z.enum(['allow', 'require_approval', 'deny']);
export type PolicyEffect = z.infer<typeof PolicyEffectSchema>;

export const PolicyPresetSchema = z.enum(['read-only', 'balanced', 'custom']);
export type PolicyPreset = z.infer<typeof PolicyPresetSchema>;

export const PolicyConstraintsSchema = z.object({
  ttlSeconds: z.number().int().positive().max(86400).optional(),
  maxUses: z.number().int().positive().max(100).optional(),
  userVerification: z.boolean().optional(),
  allowedRepositories: z.array(z.string().min(1)).optional(),
  allowedPaths: z.array(z.string().min(1)).optional(),
  allowedDestinations: z.array(z.string().min(1)).optional(),
  maxClassification: z.enum(['general', 'sensitive', 'restricted']).optional(),
});

export const PolicyRuleSchema = z.object({
  id: z.string().min(1),
  subject: z.object({
    agentId: z.string().min(1).optional(),
    agentGroup: z.string().min(1).optional(),
    anyAgent: z.boolean().optional(),
  }),
  action: z.string().min(1),
  resource: z.object({
    type: z.string().min(1).optional(),
    id: z.string().min(1).optional(),
    pattern: z.string().min(1).optional(),
  }).optional(),
  destination: z.string().min(1).optional(),
  effect: PolicyEffectSchema,
  constraints: PolicyConstraintsSchema.optional(),
  description: z.string().optional(),
});
export type PolicyRule = z.infer<typeof PolicyRuleSchema>;

export const InvocationStateSchema = z.enum([
  'requested',
  'pending',
  'approved',
  'dispatching',
  'executing',
  'succeeded',
  'failed',
  'unknown',
  'denied',
  'expired',
  'cancelled',
]);
export type InvocationState = z.infer<typeof InvocationStateSchema>;

export const ApprovalStatusSchema = z.enum([
  'pending',
  'approved',
  'denied',
  'expired',
  'cancelled',
]);
export type ApprovalStatus = z.infer<typeof ApprovalStatusSchema>;

export const CredentialKindSchema = z.enum([
  'encrypted_secret',
  'oauth_token',
]);
export type CredentialKind = z.infer<typeof CredentialKindSchema>;

export const CreateConnectionSchema = z.object({
  workspaceId: UuidSchema,
  provider: z.enum([
    'github',
    'linear',
    'brandcaptain',
    'remote_mcp',
    'manual_secret',
    'gmail',
    'google_calendar',
    'google_drive',
    'google_docs',
    'outlook',
    'outlook_calendar',
    'onedrive',
    'notion',
    'slack',
    'cloudflare',
    'posthog',
    'context7',
    'figma',
    'jira',
    'confluence',
    'sentry',
    'vercel',
    'supabase',
    'postgres',
    'stripe',
    'datadog',
    'dbt',
    'snowflake',
    'bigquery',
    'huggingface',
    'canva',
    'dropbox',
    'spotify',
    'higgsfield',
    'miro',
    'todoist',
    'n8n',
    'wordpress',
    'sap',
    'gitlab',
    'neon',
    'railway',
    'netlify',
    'grafana',
    'postman',
    'resend',
    'expo',
    'deepwiki',
    'asana',
    'monday',
    'clickup',
    'airtable',
    'intercom',
    'calendly',
    'gamma',
    'fireflies',
    'zapier',
    'paypal',
    'square',
    'mixpanel',
    'amplitude',
    'webflow',
    'sanity',
    'contentful',
    'attio',
    'klaviyo',
    'revenuecat',
    'render',
    'digitalocean',
    'upstash',
    'planetscale',
    'prisma',
    'polar',
    'pagerduty',
    'clickhouse',
    'hubspot',
    'exa',
    'tavily',
    'perplexity',
    'excalidraw',
    'buffer',
    'ahrefs',
    'brave_search',
    'firecrawl',
    'playwright',
    'filesystem',
    'git',
  ]),
  displayName: z.string().min(1).max(120),
  credentialKind: CredentialKindSchema,
  secretValue: z.string().min(1).max(16384).optional(),
  baseUrl: z.string().url().optional(),
  allowedScopes: z.array(z.string().min(1)).default([]),
  allowedResources: z.array(z.string().min(1)).default([]),
  projectRef: z.string().max(64).optional(),
});

/** Valid Supabase project ref format (e.g. `abcdefghijklmnopqrst`, local/branch refs). */
export const SUPABASE_PROJECT_REF_REGEX = /^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$/;

/** Extracts a valid `project_ref` query parameter from a Supabase MCP URL, if present. */
export function extractSupabaseProjectRefFromUrl(rawUrl?: string | null): string | null {
  if (!rawUrl) return null;
  try {
    const ref = new URL(rawUrl).searchParams.get('project_ref')?.trim() ?? '';
    return ref && SUPABASE_PROJECT_REF_REGEX.test(ref) ? ref : null;
  } catch {
    return null;
  }
}

export const MemoryVaultAccessSchema = z.enum(['ask_read', 'read', 'propose', 'write']);
export type MemoryVaultAccess = z.infer<typeof MemoryVaultAccessSchema>;

export const MemoryTypeSchema = z.enum(['working', 'core', 'semantic', 'episodic']);
export type MemoryType = z.infer<typeof MemoryTypeSchema>;

export const MemoryVaultArchetypeSchema = z.enum(['general', 'personal', 'project', 'scratchpad', 'reference']);
export type MemoryVaultArchetype = z.infer<typeof MemoryVaultArchetypeSchema>;

export const MemoryVaultVisibilitySchema = z.enum(['workspace_shared', 'personal_private', 'agent_private']);
export type MemoryVaultVisibility = z.infer<typeof MemoryVaultVisibilitySchema>;

export const MemoryTaintedWritePolicySchema = z.enum(['quarantine_working', 'propose_flagged', 'block']);
export type MemoryTaintedWritePolicy = z.infer<typeof MemoryTaintedWritePolicySchema>;

export const MemoryVaultPolicyConfigSchema = z.object({
  enabledTypes: z
    .array(z.enum(['working', 'core', 'semantic', 'episodic', 'graph']))
    .default(['working', 'core', 'semantic', 'episodic', 'graph']),
  defaultTtlDays: z
    .object({
      working: z.number().int().min(1).max(30).nullable().default(7),
      episodic: z.number().int().min(1).max(3650).nullable().default(null),
      semantic: z.number().int().min(1).max(3650).nullable().default(null),
      core: z.number().int().min(1).max(3650).nullable().default(null),
      sourceChunks: z.number().int().min(1).max(3650).nullable().default(180),
    })
    .default({ working: 7, episodic: null, semantic: null, core: null, sourceChunks: 180 }),
  consolidationMode: z.enum(['off', 'heuristic', 'llm_assisted']).default('heuristic'),
  taintedWritePolicy: MemoryTaintedWritePolicySchema.default('quarantine_working'),
  autoCompileBriefings: z.boolean().default(true),
  coreTokenCap: z.number().int().min(200).max(8000).default(1500),
});
export type MemoryVaultPolicyConfig = z.infer<typeof MemoryVaultPolicyConfigSchema>;

export const MemoryVaultRouteSchema = z.object({
  vaultId: UuidSchema,
  access: MemoryVaultAccessSchema,
  typeOverrides: z.record(MemoryTypeSchema, MemoryVaultAccessSchema).optional(),
});
export type MemoryVaultRoute = z.infer<typeof MemoryVaultRouteSchema>;

export const MemoryRoutingRuleSchema = z.object({
  mode: z.enum(['all', 'selected', 'none']).default('all'),
  vaults: z.array(MemoryVaultRouteSchema).default([]),
  defaultWriteVaultId: UuidSchema.nullable().optional(),
});
export type MemoryRoutingRule = z.infer<typeof MemoryRoutingRuleSchema>;

export const CreateAgentSchema = z.object({
  workspaceId: UuidSchema,
  name: z.string().min(1).max(100),
  clientType: z.enum([
    'claude',
    'codex',
    'chatgpt',
    'opencode',
    'gemini',
    'grok',
    'muse',
    'openclaw',
    'cursor',
    'jetbrains',
    'vscode',
    'cli',
    'custom',
  ]),
  attributionConfidence: z.enum(['high', 'connector_only', 'self_reported']).default('high'),
  preset: PolicyPresetSchema.default('balanced'),
  profileId: UuidSchema.optional(),
  allowedScopes: z.array(z.string().min(1)).default(['mcp:tools', 'memory:read']),
  memoryRouting: MemoryRoutingRuleSchema.nullable().optional(),
  handoffRouting: HandoffRoutingRuleSchema.nullable().optional(),
  allowAccessRequests: z.boolean().optional(),
  expiryDisabled: z.boolean().optional(),
  expiresInDays: z.number().int().min(1).max(3650).optional(),
});

export const ApprovalProofSchema = z.object({
  deviceId: UuidSchema,
  algorithm: z.enum(['ecdsa-p256-sha256', 'webauthn-es256', 'ed25519']),
  signatureBase64: z.string().min(16),
  challengeNonce: z.string().min(16),
  userVerified: z.boolean(),
  expectedRevision: z.number().int().nonnegative(),
});
export type ApprovalProof = z.infer<typeof ApprovalProofSchema>;

export const GrantModeSchema = z.enum([
  'once',
  'lease_calls_5',
  'lease_15m',
  'lease_1h',
  'agent_always',
  'profile_always',
  'tool_always',
  'trust_connection',
]);
export type GrantMode = z.infer<typeof GrantModeSchema>;

export const GrantTargetKindSchema = z.enum(['connection', 'tool', 'memory_vault']);
export type GrantTargetKind = z.infer<typeof GrantTargetKindSchema>;

export const AgentPermissionRuleSchema = z.object({
  id: UuidSchema,
  workspaceId: UuidSchema,
  agentId: UuidSchema,
  targetKind: GrantTargetKindSchema,
  targetId: z.string().min(1),
  accessMode: z.enum(['read', 'propose', 'write']),
  effect: z.enum(['allow', 'deny']),
  durationKind: z.enum(['lease', 'persistent']),
  remainingUses: z.number().int().nonnegative().nullable().optional(),
  securityEpoch: z.number().int().nonnegative(),
  sourceApprovalId: UuidSchema.nullable().optional(),
  createdByUserId: UuidSchema.nullable().optional(),
  createdByDeviceId: UuidSchema.nullable().optional(),
  expiresAt: IsoTimestampSchema.nullable().optional(),
  revokedAt: IsoTimestampSchema.nullable().optional(),
  createdAt: IsoTimestampSchema,
});
export type AgentPermissionRule = z.infer<typeof AgentPermissionRuleSchema>;

export const ApprovalChallengeRequestSchema = z.object({
  workspaceId: UuidSchema.default('20000000-0000-4000-8000-000000000001'),
  grantMode: GrantModeSchema.default('once'),
  grantTarget: z.string().min(1).max(200).optional(),
  recoverExpiredRead: z.boolean().optional(),
});

export const ApproveApprovalRequestSchema = z.object({
  workspaceId: UuidSchema.default('20000000-0000-4000-8000-000000000001'),
  proof: ApprovalProofSchema.optional(),
  ownerSessionConfirm: z.boolean().optional(),
  grantMode: GrantModeSchema.optional(),
  grantTarget: z.string().min(1).max(200).optional(),
  elicitationChoice: z.string().min(1).max(128).optional(),
});

export const RecoverExpiredReadLeaseSchema = z.object({
  workspaceId: UuidSchema.default('20000000-0000-4000-8000-000000000001'),
  grantMode: z.enum(['lease_15m', 'lease_1h', 'agent_always']).default('lease_15m'),
  grantTarget: z.string().min(1).max(200).optional(),
  proof: ApprovalProofSchema.optional(),
  ownerSessionConfirm: z.boolean().optional(),
});

export const MemoryClassificationSchema = z.enum(['general', 'sensitive', 'restricted']);
export const MemoryTrustStatusSchema = z.enum(['proposed', 'confirmed', 'rejected']);
export const MemoryTrustTierSchema = z.enum(['human_verified', 'agent_confirmed', 'working_tainted']);
export type MemoryTrustTier = z.infer<typeof MemoryTrustTierSchema>;

export const MemoryEntityTypeSchema = z.enum([
  'person',
  'project',
  'service',
  'repo',
  'tool',
  'org',
  'concept',
  'location',
  'document',
]);
export type MemoryEntityType = z.infer<typeof MemoryEntityTypeSchema>;

export const MemoryProvenanceSchema = z
  .object({
    agentId: z.string().max(120).optional(),
    agentName: z.string().max(120).optional(),
    sessionId: z.string().max(160).optional(),
    traceId: z.string().max(160).optional(),
    repo: z.string().max(200).optional(),
    commitSha: z.string().max(64).optional(),
    prUrl: z.string().max(500).optional(),
    receiptIds: z.array(z.string().max(120)).max(20).optional(),
    evidenceIds: z.array(UuidSchema).max(20).optional(),
    importSource: z.string().max(80).optional(),
  })
  .passthrough();
export type MemoryProvenance = z.infer<typeof MemoryProvenanceSchema>;

export const MemoryRelationInputSchema = z.object({
  subject: z.string().min(1).max(120),
  subjectType: MemoryEntityTypeSchema.optional(),
  predicate: z.string().min(1).max(80),
  object: z.string().min(1).max(120),
  objectType: MemoryEntityTypeSchema.optional(),
  factSummary: z.string().max(500).optional(),
  confidence: z.number().min(0).max(1).optional(),
});
export type MemoryRelationInput = z.infer<typeof MemoryRelationInputSchema>;

export const MemoryFeedbackSignalSchema = z.enum(['helpful', 'unhelpful', 'outdated', 'wrong']);
export type MemoryFeedbackSignal = z.infer<typeof MemoryFeedbackSignalSchema>;

export const MemoryConflictKindSchema = z.enum([
  'contradiction',
  'stale_cascade',
  'near_duplicate',
  'low_utility_prune',
  'skill_promotion',
]);
export type MemoryConflictKind = z.infer<typeof MemoryConflictKindSchema>;

export const MemoryConflictResolutionSchema = z.enum([
  'supersede',
  'merge',
  'coexist',
  'dismiss',
]);
export type MemoryConflictResolution = z.infer<typeof MemoryConflictResolutionSchema>;

export const CreateMemoryVaultSchema = z.object({
  workspaceId: UuidSchema,
  name: z.string().min(1).max(80),
  slug: z.string().regex(/^[a-z0-9][a-z0-9-]{0,62}[a-z0-9]?$/).optional(),
  description: z.string().max(240).default(''),
  stateless: z.boolean().default(false),
  archetype: MemoryVaultArchetypeSchema.default('general'),
  visibilityScope: MemoryVaultVisibilitySchema.default('workspace_shared'),
  policyConfig: MemoryVaultPolicyConfigSchema.partial().optional(),
});

export const CreateMemorySchema = z.object({
  workspaceId: UuidSchema,
  vaultId: UuidSchema.optional(),
  scope: z.string().min(1).max(120).default('default'),
  category: z.string().min(1).max(80).default('fact'),
  memoryType: MemoryTypeSchema.default('semantic'),
  blockKey: z.string().min(1).max(80).optional(),
  sessionKey: z.string().min(1).max(160).optional(),
  classification: MemoryClassificationSchema.default('general'),
  title: z.string().min(1).max(200),
  content: z.string().min(1).max(20_000),
  verbatimSource: z.string().min(1).max(50_000).optional(),
  sourceOrigin: z.enum(['user', 'agent', 'import']).default('user'),
  sourceRef: z.string().max(500).optional(),
  expiresAt: IsoTimestampSchema.optional(),
  validFrom: IsoTimestampSchema.optional(),
  confidence: z.number().min(0).max(1).optional(),
  provenance: MemoryProvenanceSchema.optional(),
  relations: z.array(MemoryRelationInputSchema).max(20).optional(),
  pinned: z.boolean().optional(),
  supersedesId: UuidSchema.optional(),
});

export const SearchMemorySchema = z.object({
  workspaceId: UuidSchema,
  vaultId: UuidSchema.optional(),
  query: z.string().min(1).max(500),
  scope: z.string().min(1).max(120).optional(),
  types: z.array(MemoryTypeSchema).max(4).optional(),
  entity: z.string().min(1).max(120).optional(),
  asOf: IsoTimestampSchema.optional(),
  includeSuperseded: z.boolean().optional(),
  includeExplain: z.boolean().optional(),
  sessionKey: z.string().min(1).max(160).optional(),
  limit: z.number().int().min(1).max(50).default(10),
  mode: z.enum(['compact', 'full']).optional(),
  tokenBudget: z.number().int().min(150).max(30_000).optional(),
});

export const CreateSkillSchema = z.object({
  workspaceId: UuidSchema,
  slug: z.string().regex(/^[a-z0-9][a-z0-9-]{1,62}[a-z0-9]$/),
  name: z.string().min(1).max(120),
  description: z.string().max(1000).default(''),
  skillMarkdown: z.string().min(1).max(200_000),
  referenceFiles: z.array(z.object({
    path: z.string().min(1).max(255),
    content: z.string().max(200_000),
  })).max(50).default([]),
});

export const AccessReceiptStageSchema = z.enum([
  'blocked',
  'retrieved_upstream',
  'delivered_to_agent',
  'written_upstream',
  'delivery_unknown',
]);

export const ApiErrorSchema = z.object({
  code: z.string(),
  message: z.string(),
  requestId: z.string(),
  details: z.record(z.string(), z.unknown()).optional(),
});
export type ApiError = z.infer<typeof ApiErrorSchema>;

// ─── Semantic & Content Tool Firewall Contracts (ADR-013) ────────────────────

export const FirewallHookStageSchema = z.enum(['before_execute', 'after_execute']);
export type FirewallHookStage = z.infer<typeof FirewallHookStageSchema>;

export const FirewallSensitivityPresetSchema = z.enum(['relaxed', 'balanced', 'strict']);
export type FirewallSensitivityPreset = z.infer<typeof FirewallSensitivityPresetSchema>;

export const FirewallSinkClassSchema = z.enum([
  'private_internal',
  'external_egress',
  'destructive_or_privileged',
]);
export type FirewallSinkClass = z.infer<typeof FirewallSinkClassSchema>;

export const FirewallSourceTrustSchema = z.enum(['trusted_personal', 'untrusted_external']);
export type FirewallSourceTrust = z.infer<typeof FirewallSourceTrustSchema>;

export const FirewallActionImpactSchema = z.enum([
  'low',
  'share',
  'destructive',
  'financial_or_infra',
]);
export type FirewallActionImpact = z.infer<typeof FirewallActionImpactSchema>;

export const ConnectorToolRiskRuleSchema = z.object({
  /** Case-insensitive regex pattern matched against the raw tool name. */
  pattern: z.string().min(1).max(200),
  sink: FirewallSinkClassSchema.optional(),
  impact: FirewallActionImpactSchema.optional(),
  /** Argument keys that hold real network/human routing targets (e.g. to, cc, attendees). */
  routingArgs: z.array(z.string().min(1).max(64)).max(32).optional(),
  /** If any listed argument is present and non-empty, escalate sink to external_egress (e.g. calendar attendees). */
  escalateToExternalIfArgPresent: z.array(z.string().min(1).max(64)).max(16).optional(),
});
export type ConnectorToolRiskRule = z.infer<typeof ConnectorToolRiskRuleSchema>;

export const FirewallConnectionProvenanceSchema = z.enum([
  'glassgate_verified',
  'organization_pack',
  'owner_override',
  'unknown',
]);
export type FirewallConnectionProvenance = z.infer<typeof FirewallConnectionProvenanceSchema>;

export const ConnectorFirewallProfileSchema = z.object({
  provider: z.string().min(1).max(80),
  sourceTrust: FirewallSourceTrustSchema.default('untrusted_external'),
  defaultSensitivity: MemoryClassificationSchema.default('general'),
  defaultSink: FirewallSinkClassSchema.default('external_egress'),
  defaultImpact: FirewallActionImpactSchema.default('low'),
  /** Plain-English hint for mixed apps like Gmail (Drafts stay private · Sending asks first). */
  mixedSummary: z.string().max(160).optional(),
  routingArgs: z.array(z.string().min(1).max(64)).max(32).optional(),
  toolRules: z.array(ConnectorToolRiskRuleSchema).max(40).default([]),
  /**
   * Bare hostnames that must match the connection endpoint for this profile to apply.
   * Built-ins may omit this and fall back to catalog defaultAllowedHosts at resolve time.
   */
  verifiedHosts: z.array(z.string().min(1).max(253)).max(32).optional(),
});
export type ConnectorFirewallProfile = z.infer<typeof ConnectorFirewallProfileSchema>;

export const FirewallAppliesToSchema = z.union([
  z.literal('all'),
  z.object({
    providers: z.array(z.string().min(1)).min(1).optional(),
    excludeProviders: z.array(z.string().min(1)).min(1).optional(),
    connections: z.array(z.string().min(1)).min(1).optional(),
    excludeConnections: z.array(z.string().min(1)).min(1).optional(),
    tools: z.array(z.string().min(1)).min(1).optional(),
    accessModes: z.array(z.enum(['read', 'write'])).min(1).optional(),
  }),
]);
export type FirewallAppliesTo = z.infer<typeof FirewallAppliesToSchema>;

export const FirewallActionSchema = z.enum(['block', 'require_approval', 'redact', 'audit']);
export type FirewallAction = z.infer<typeof FirewallActionSchema>;

export const FirewallHandlerSchema = z.discriminatedUnion('type', [
  z.object({
    type: z.literal('prompt_injection_check'),
    action: z.enum(['block', 'require_approval', 'audit']).default('block'),
    blockThreshold: z.number().min(0.05).max(0.99).default(0.88),
    approvalThreshold: z.number().min(0.05).max(0.99).default(0.55),
    /**
     * How to handle borderline scores in [approvalThreshold, blockThreshold):
     * - 'elevate_caution' (default): deliver sanitized read AND elevate outbound taint caution for subsequent writes
     * - 'quarantine': withhold output immediately (legacy strict behavior)
     */
    borderlineMode: z.enum(['elevate_caution', 'quarantine']).optional(),
  }),
  z.object({
    type: z.literal('pii_secret_check'),
    action: z.enum(['redact', 'block', 'require_approval', 'audit']).default('redact'),
    categories: z.array(z.string().min(1)).optional(),
  }),
  z.object({
    type: z.literal('taint_flow_check'),
    action: z.enum(['require_approval', 'block']).default('require_approval'),
    escalateOnUntrustedRead: z.boolean().default(true),
    blockSecretToEgress: z.boolean().default(true),
    sensitivity: FirewallSensitivityPresetSchema.optional(),
    outboundAskThreshold: z.number().int().min(0).max(100).optional(),
    taintDecayMinutes: z.number().int().min(1).max(240).optional(),
    trustedProviders: z.array(z.string().min(1).max(80)).max(200).optional(),
    strictProviders: z.array(z.string().min(1).max(80)).max(200).optional(),
    trustedConnections: z.array(z.string().min(1).max(80)).max(200).optional(),
    strictConnections: z.array(z.string().min(1).max(80)).max(200).optional(),
    trustedTools: z.array(z.string().min(1).max(160)).max(200).optional(),
  }),
  z.object({
    type: z.literal('condition_check'),
    condition: z.string().min(3).max(500),
    action: z.enum(['block', 'require_approval', 'audit']).default('block'),
    blockThreshold: z.number().min(0.05).max(0.99).default(0.8),
    approvalThreshold: z.number().min(0.05).max(0.99).default(0.45),
  }),
  z.object({
    type: z.literal('alignment_check'),
    action: z.enum(['require_approval', 'block', 'audit']).default('require_approval'),
    blockThreshold: z.number().min(0.05).max(0.99).default(0.88),
    approvalThreshold: z.number().min(0.05).max(0.99).default(0.5),
  }),
  z.object({
    type: z.literal('webhook'),
    url: z.string().url().optional(),
    timeoutMs: z.number().int().min(100).max(5000).default(1500),
    fallbackAction: z.enum(['block', 'continue']).default('block'),
  }),
]);
export type FirewallHandler = z.infer<typeof FirewallHandlerSchema>;

export const FirewallHookSchema = z.object({
  id: z.string().min(1).max(80),
  name: z.string().min(1).max(120).optional(),
  standardRef: z.string().max(120).optional(),
  source: z.enum(['builtin_standard', 'custom']).optional(),
  enabled: z.boolean().default(true),
  type: FirewallHookStageSchema,
  appliesTo: FirewallAppliesToSchema.default('all'),
  handler: FirewallHandlerSchema,
});
export type FirewallHook = z.infer<typeof FirewallHookSchema>;

export const FirewallProviderKindSchema = z.enum([
  'hybrid',
  'local',
  'cloudflare_clef',
  'typesafe_jev',
  'heuristic_only',
]);
export type FirewallProviderKind = z.infer<typeof FirewallProviderKindSchema>;

export const TaskScopeSchema = z.object({
  goal: z.string().max(2000).default(''),
  allowedParties: z.array(z.string().min(1).max(200)).max(100).default([]),
  allowedDomains: z.array(z.string().min(1).max(200)).max(100).default([]),
  maxSensitivity: MemoryClassificationSchema.default('sensitive'),
});
export type TaskScope = z.infer<typeof TaskScopeSchema>;

export const CLOUDFLARE_CLEF_MODELS = [
  '@cf/cloudflare/clef-flash',
  '@cf/cloudflare/clef',
  '@cf/cloudflare/clef-omni',
] as const;
export const CloudflareClefModelSchema = z.enum(CLOUDFLARE_CLEF_MODELS);
export type CloudflareClefModel = z.infer<typeof CloudflareClefModelSchema>;

export const WorkspaceFirewallConfigSchema = z.object({
  enabled: z.boolean().default(true),
  mode: z.enum(['enforce', 'audit_only']).default('enforce'),
  provider: FirewallProviderKindSchema.default('hybrid'),
  sidecarUrl: z.string().url().nullable().optional(),
  cloudflareAccountId: z.string().min(4).max(128).nullable().optional(),
  cloudflareModel: CloudflareClefModelSchema.nullable().optional(),
  webhookUrl: z.string().url().nullable().optional(),
  zdrMode: z.boolean().default(true),
  taskScope: TaskScopeSchema.nullable().optional(),
  hooks: z.array(FirewallHookSchema).max(50).default([]),
});
export type WorkspaceFirewallConfig = z.infer<typeof WorkspaceFirewallConfigSchema>;

export const FirewallOutcomeSchema = z.enum([
  'allow',
  'allow_redacted',
  'require_approval',
  'block',
]);
export type FirewallOutcome = z.infer<typeof FirewallOutcomeSchema>;

export const FirewallEvaluateRequestSchema = z.object({
  sessionId: z.string().min(1).max(160).default('default'),
  stage: FirewallHookStageSchema,
  toolCall: z.object({
    provider: z.string().min(1).max(80).default('custom'),
    connectionId: z.string().min(1).max(80).optional(),
    tool: z.string().min(1).max(160),
    accessMode: z.enum(['read', 'write']).default('write'),
    destination: z.string().max(255).optional(),
    arguments: z.record(z.string(), z.unknown()).default({}),
    description: z.string().max(2000).optional(),
    annotations: z
      .object({
        readOnlyHint: z.boolean().optional(),
        destructiveHint: z.boolean().optional(),
        idempotentHint: z.boolean().optional(),
        openWorldHint: z.boolean().optional(),
      })
      .optional(),
  }),
  toolResult: z
    .object({
      content: z.unknown(),
      isError: z.boolean().optional(),
    })
    .optional(),
  taskScope: TaskScopeSchema.optional(),
  knownTargets: z.array(z.string().min(1)).max(200).optional(),
  hooks: z.array(FirewallHookSchema).max(50).optional(),
  zdrMode: z.boolean().optional(),
});
export type FirewallEvaluateRequest = z.infer<typeof FirewallEvaluateRequestSchema>;

export const CreateWorkspaceApiKeySchema = z.object({
  workspaceId: UuidSchema,
  name: z.string().min(1).max(100),
  profileId: UuidSchema.optional(),
  scopes: z
    .array(z.string().min(1))
    .default(['firewall:evaluate', 'gateway:execute']),
  rateLimitRpm: z.number().int().min(10).max(60000).default(600),
  monthlyTokenQuota: z.number().int().min(1000).max(1_000_000_000).default(10_000_000),
});
export type CreateWorkspaceApiKey = z.infer<typeof CreateWorkspaceApiKeySchema>;

// ─── Core Control Plane API Schemas ──────────────────────────────────────────

export const DEFAULT_DEMO_WORKSPACE_ID = '20000000-0000-4000-8000-000000000001';

export const HealthResponseSchema = z.object({
  status: z.literal('ok'),
  service: z.string(),
  version: z.string(),
});
export type HealthResponse = z.infer<typeof HealthResponseSchema>;

export const ReadyResponseSchema = z.object({
  status: z.enum(['ready', 'not_ready']),
  postgres: z.enum(['connected', 'unavailable']),
});
export type ReadyResponse = z.infer<typeof ReadyResponseSchema>;

export const WorkspaceProfileSchema = z.enum(['personal', 'work', 'sandbox']);
export type WorkspaceProfile = z.infer<typeof WorkspaceProfileSchema>;

export const WorkspaceSafetyCeilingSchema = z.enum(['none', 'ask_writes', 'read_only']);
export type WorkspaceSafetyCeiling = z.infer<typeof WorkspaceSafetyCeilingSchema>;

export const CreateWorkspaceSchema = z.object({
  name: z.string().min(1).max(100),
  slug: z.string().regex(/^[a-z0-9-]+$/),
  profile: WorkspaceProfileSchema.default('personal'),
});
export type CreateWorkspace = z.infer<typeof CreateWorkspaceSchema>;

export const UpdateWorkspaceSchema = z.object({
  name: z.string().min(1).max(100).optional(),
  profile: WorkspaceProfileSchema.optional(),
  safetyCeiling: WorkspaceSafetyCeilingSchema.optional(),
  suspended: z.boolean().optional(),
  policyProposalsEnabled: z.boolean().optional(),
});
export type UpdateWorkspace = z.infer<typeof UpdateWorkspaceSchema>;

export const WorkspaceSummarySchema = z.object({
  id: UuidSchema,
  slug: z.string(),
  name: z.string(),
  profile: WorkspaceProfileSchema,
  safety_ceiling: WorkspaceSafetyCeilingSchema,
  policy_proposals_enabled: z.boolean(),
  suspended: z.boolean(),
  retention_days: z.number().int(),
  role: z.string().optional(),
  created_at: z.string().optional(),
});
export type WorkspaceSummary = z.infer<typeof WorkspaceSummarySchema>;

export const CreateWorkspaceResponseSchema = z.object({
  id: UuidSchema,
  slug: z.string(),
  name: z.string(),
  profile: WorkspaceProfileSchema,
});
export type CreateWorkspaceResponse = z.infer<typeof CreateWorkspaceResponseSchema>;

export const ListWorkspacesResponseSchema = z.object({
  workspaces: z.array(WorkspaceSummarySchema),
});

export const AgentClientTypeSchema = z.enum([
  'claude',
  'codex',
  'chatgpt',
  'opencode',
  'gemini',
  'grok',
  'muse',
  'openclaw',
  'cursor',
  'jetbrains',
  'vscode',
  'cli',
  'custom',
]);
export type AgentClientType = z.infer<typeof AgentClientTypeSchema>;

export const UpdateAgentSchema = z.object({
  workspaceId: UuidSchema.default(DEFAULT_DEMO_WORKSPACE_ID),
  name: z.string().trim().min(1).max(100).optional(),
  profileId: UuidSchema.nullable().optional(),
  preset: PolicyPresetSchema.optional(),
  allowedScopes: z.array(z.string().min(1)).optional(),
  memoryRouting: MemoryRoutingRuleSchema.nullable().optional(),
  allowAccessRequests: z.boolean().optional(),
  expiryDisabled: z.boolean().optional(),
  expiresInDays: z.number().int().min(1).max(3650).optional(),
  expiresAt: IsoTimestampSchema.optional(),
});
export type UpdateAgent = z.infer<typeof UpdateAgentSchema>;

export const CreateAgentResponseSchema = z.object({
  id: UuidSchema,
  clientId: z.string(),
  clientSecret: z.string(),
  accessToken: z.string(),
  profileId: UuidSchema.nullable(),
  preset: PolicyPresetSchema,
  allowedScopes: z.array(z.string()),
  allowAccessRequests: z.boolean().optional(),
  expiryDisabled: z.boolean(),
  expiresAt: IsoTimestampSchema,
});
export type CreateAgentResponse = z.infer<typeof CreateAgentResponseSchema>;

export const AgentPermissionRuleRowSchema = z.object({
  id: UuidSchema,
  workspace_id: UuidSchema.optional(),
  agent_id: UuidSchema,
  target_kind: GrantTargetKindSchema,
  target_id: z.string(),
  access_mode: z.enum(['read', 'propose', 'write']),
  effect: z.enum(['allow', 'deny']),
  duration_kind: z.enum(['lease', 'persistent']),
  security_epoch: z.union([z.number(), z.string()]),
  source_approval_id: UuidSchema.nullable().optional(),
  created_by_user_id: UuidSchema.nullable().optional(),
  created_by_device_id: UuidSchema.nullable().optional(),
  expires_at: z.string().nullable().optional(),
  revoked_at: z.string().nullable().optional(),
  created_at: z.string(),
});

export const AgentSummarySchema = z.object({
  id: UuidSchema,
  workspace_id: UuidSchema,
  name: z.string(),
  client_type: z.string(),
  attribution_confidence: z.string(),
  preset: PolicyPresetSchema,
  profile_id: UuidSchema.nullable().optional(),
  profile_name: z.string().nullable().optional(),
  memory_routing: MemoryRoutingRuleSchema.nullable().optional(),
  allow_access_requests: z.boolean().optional(),
  status: z.string(),
  allowed_scopes: z.array(z.string()),
  permission_rules: z.array(AgentPermissionRuleRowSchema).optional(),
  last_seen_at: z.string().nullable().optional(),
  expiry_disabled: z.boolean().optional(),
  expires_at: z.string().nullable().optional(),
  revoked_at: z.string().nullable().optional(),
  created_at: z.string().optional(),
});

export const ListAgentsResponseSchema = z.object({
  agents: z.array(AgentSummarySchema),
});

export const AgentRulesResponseSchema = z.object({
  rules: z.array(AgentPermissionRuleRowSchema),
  securityEpoch: z.number().int().nonnegative(),
});

export const RevokeAgentResponseSchema = z.object({
  agentId: UuidSchema,
  status: z.literal('revoked'),
});

export const RevokeAgentRuleResponseSchema = z.object({
  revoked: z.literal(true),
  ruleId: UuidSchema,
});

export const CreateProfileSchema = z.object({
  workspaceId: UuidSchema.default(DEFAULT_DEMO_WORKSPACE_ID),
  name: z.string().min(1).max(80),
  description: z.string().max(240).default(''),
  basePreset: PolicyPresetSchema.default('custom'),
  allowedScopes: z
    .array(z.string().min(1))
    .default(['mcp:tools', 'memory:read', 'memory:propose', 'skills:read']),
  memoryRouting: MemoryRoutingRuleSchema.nullable().optional(),
  handoffRouting: HandoffRoutingRuleSchema.nullable().optional(),
  allowAccessRequests: z.boolean().default(true),
  agentIds: z.array(UuidSchema).optional(),
});
export type CreateProfile = z.infer<typeof CreateProfileSchema>;

export const UpdateProfileSchema = z.object({
  workspaceId: UuidSchema.default(DEFAULT_DEMO_WORKSPACE_ID),
  name: z.string().min(1).max(80).optional(),
  description: z.string().max(240).optional(),
  basePreset: PolicyPresetSchema.optional(),
  allowedScopes: z.array(z.string().min(1)).optional(),
  memoryRouting: MemoryRoutingRuleSchema.nullable().optional(),
  handoffRouting: HandoffRoutingRuleSchema.nullable().optional(),
  allowAccessRequests: z.boolean().optional(),
  agentIds: z.array(UuidSchema).optional(),
});
export type UpdateProfile = z.infer<typeof UpdateProfileSchema>;

export const PreviewProfileImpactSchema = z.object({
  workspaceId: UuidSchema.default(DEFAULT_DEMO_WORKSPACE_ID),
  profileId: UuidSchema.optional(),
  basePreset: PolicyPresetSchema,
  allowedScopes: z.array(z.string().min(1)),
  memoryRouting: MemoryRoutingRuleSchema.nullable().optional(),
  handoffRouting: HandoffRoutingRuleSchema.nullable().optional(),
  allowAccessRequests: z.boolean().optional(),
  agentIds: z.array(UuidSchema).optional(),
});
export type PreviewProfileImpact = z.infer<typeof PreviewProfileImpactSchema>;

export const PermissionProfileSchema = z.object({
  id: UuidSchema,
  workspace_id: UuidSchema,
  name: z.string(),
  description: z.string(),
  base_preset: PolicyPresetSchema,
  allowed_scopes: z.array(z.string()),
  memory_routing: MemoryRoutingRuleSchema.nullable().optional(),
  handoff_routing: HandoffRoutingRuleSchema.nullable().optional(),
  allow_access_requests: z.boolean().default(true),
  created_at: z.string().optional(),
  updated_at: z.string().optional(),
});

export const ListProfilesResponseSchema = z.object({
  profiles: z.array(PermissionProfileSchema),
});

export const UpdatePolicySchema = z.object({
  workspaceId: UuidSchema,
  rules: z.array(PolicyRuleSchema),
});
export type UpdatePolicy = z.infer<typeof UpdatePolicySchema>;

export const EvaluatePolicyRequestSchema = z.object({
  workspaceId: UuidSchema,
  agentId: UuidSchema,
  action: z.string().min(1),
  resourceType: z.string().optional(),
  resourceId: z.string().optional(),
  destination: z.string().default('internal'),
});
export type EvaluatePolicyRequest = z.infer<typeof EvaluatePolicyRequestSchema>;

export const UpdateConnectionSchema = z.object({
  workspaceId: UuidSchema.default(DEFAULT_DEMO_WORKSPACE_ID),
  displayName: z.string().min(1).max(120).optional(),
  allowedResources: z.array(z.string().min(1)).optional(),
  projectRef: z.string().max(64).nullable().optional(),
  secretValue: z.string().min(1).optional(),
});
export type UpdateConnection = z.infer<typeof UpdateConnectionSchema>;

export const CreateConnectionResponseSchema = z.object({
  connectionId: UuidSchema,
  credentialRefId: UuidSchema,
  allowedHosts: z.array(z.string()),
});
export type CreateConnectionResponse = z.infer<typeof CreateConnectionResponseSchema>;

export const ConnectionSummarySchema = z.object({
  id: UuidSchema,
  workspace_id: UuidSchema,
  provider: z.string(),
  display_name: z.string(),
  status: z.string(),
  base_url: z.string().nullable().optional(),
  allowed_scopes: z.array(z.string()),
  allowed_resources: z.array(z.string()),
  upstream_revocation_status: z.string().nullable().optional(),
  server_metadata: z.record(z.string(), z.unknown()).optional(),
  created_at: z.string(),
  credential_ref_id: UuidSchema.nullable().optional(),
  credential_kind: CredentialKindSchema.nullable().optional(),
  alias: z.string().nullable().optional(),
  allowed_hosts: z.array(z.string()).optional(),
  tool_count: z.number().int().nonnegative().optional(),
  resource_count: z.number().int().nonnegative().optional(),
  prompt_count: z.number().int().nonnegative().optional(),
});

export const ListConnectionsResponseSchema = z.object({
  connections: z.array(ConnectionSummarySchema),
});

export const DiscoverGatewaySchema = z.object({
  id: z.string().min(1).max(64),
  name: z.string().min(1).max(120),
  url: z.string().url(),
  timeoutMs: z.number().int().min(1000).max(30000).optional(),
});
export type DiscoverGateway = z.infer<typeof DiscoverGatewaySchema>;

export const DiscoverGatewayResponseSchema = z.object({
  gatewayId: z.string(),
  tools: z.array(z.record(z.string(), z.unknown())),
  resources: z.array(z.record(z.string(), z.unknown())),
  resourceTemplates: z.array(z.record(z.string(), z.unknown())),
  prompts: z.array(z.record(z.string(), z.unknown())),
  serverInfo: z.record(z.string(), z.unknown()).optional(),
  firewallScan: z.object({
    clean: z.boolean(),
    findings: z.array(z.record(z.string(), z.unknown())),
  }),
});

export const ToolMetricItemSchema = z.object({
  toolName: z.string(),
  gatewayId: z.string(),
  totalCalls: z.number().int().nonnegative(),
  successCount: z.number().int().nonnegative(),
  errorCount: z.number().int().nonnegative(),
  blockedCount: z.number().int().nonnegative(),
  avgLatencyMs: z.number().nonnegative(),
  p95LatencyMs: z.number().nonnegative(),
  lastCalledAt: z.string().optional(),
});

export const ToolMetricsResponseSchema = z.object({
  metrics: z.array(ToolMetricItemSchema),
});

export const DenyApprovalRequestSchema = z.object({
  workspaceId: UuidSchema.default(DEFAULT_DEMO_WORKSPACE_ID),
  deviceId: UuidSchema.optional(),
});
export type DenyApprovalRequest = z.infer<typeof DenyApprovalRequestSchema>;

export const ApprovalGrantPolicySchema = z.object({
  category: z.enum([
    'gated_read',
    'access_request_read',
    'access_request_write',
    'write_mutation',
    'firewall_flagged',
    'diagnostic',
  ]),
  permittedGrantModes: z.array(GrantModeSchema),
  defaultGrantMode: GrantModeSchema,
  recoverableWhenExpired: z.boolean(),
  targetKind: GrantTargetKindSchema,
  defaultTargetId: z.string(),
  accessMode: z.enum(['read', 'propose', 'write']),
  provider: z.string().optional(),
  connectionId: z.string().optional(),
  toolName: z.string().optional(),
});

export const ApprovalChallengePayloadSchema = z.object({
  approvalId: UuidSchema,
  workspaceId: UuidSchema,
  instanceId: z.string(),
  operationDigest: z.string(),
  subjectId: UuidSchema,
  action: z.string(),
  resourceSummary: z.string(),
  destination: z.string(),
  keyFingerprint: z.string().nullable(),
  policyRevision: z.number().int().nonnegative(),
  securityEpoch: z.number().int().nonnegative(),
  nonce: z.string(),
  expiresAt: z.string(),
  purpose: z.enum(['execution_approval', 'device_enrollment', 'security_restore']),
  grantMode: GrantModeSchema.optional(),
  grantTarget: z.string().optional(),
});

export const ApprovalChallengeResponseSchema = z.object({
  challenge: ApprovalChallengePayloadSchema,
  canonicalChallenge: z.string(),
  revision: z.number().int().nonnegative(),
  grantPolicy: ApprovalGrantPolicySchema,
});

export const ApproveApprovalResponseSchema = z.object({
  grantId: UuidSchema,
  status: z.literal('approved'),
  grantMode: GrantModeSchema,
  ruleId: UuidSchema.nullable().optional(),
  execution: z.record(z.string(), z.unknown()),
});

export const RecoverExpiredReadLeaseResponseSchema = z.object({
  recovered: z.literal(true),
  ruleId: UuidSchema,
  agentId: UuidSchema,
  targetKind: GrantTargetKindSchema,
  targetId: z.string(),
  grantMode: GrantModeSchema,
  expiresAt: z.string().nullable(),
  securityEpoch: z.number().int().nonnegative(),
});

export const DevicePlatformSchema = z.enum(['ios', 'macos']);
export const DeviceAlgorithmSchema = z.enum(['ecdsa-p256-sha256', 'ed25519']);
export const DevicePurposeSchema = z.enum(['approval']);
export const DeviceAssignModeSchema = z.enum(['all_spaces', 'selected']);

export const PairDeviceRequestSchema = z.object({
  scope: z.enum(['account', 'workspace']).optional(),
  workspaceId: UuidSchema.optional(),
  workspaceIds: z.array(UuidSchema).optional(),
  assignMode: DeviceAssignModeSchema.optional(),
  deviceName: z.string().min(1).max(100),
  platform: DevicePlatformSchema,
});
export type PairDeviceRequest = z.infer<typeof PairDeviceRequestSchema>;

export const PairDeviceResponseSchema = z.object({
  pairingToken: z.string(),
  expiresAt: IsoTimestampSchema,
  instanceUrl: z.string(),
  workspaceId: UuidSchema.nullable(),
  scope: z.enum(['account', 'workspace']),
  assignMode: DeviceAssignModeSchema,
  tlsSpkiPins: z.array(z.string()),
  pairingUri: z.string(),
});

export const EnrollDeviceSchema = z.object({
  pairingToken: z.string().min(10),
  publicKeyPem: z.string().min(32),
  algorithm: DeviceAlgorithmSchema,
  purpose: DevicePurposeSchema.default('approval'),
  possessionSignatureBase64: z.string().min(16),
  capabilities: z.array(z.string()).default([]),
});
export type EnrollDevice = z.infer<typeof EnrollDeviceSchema>;

export const EnrollDeviceResponseSchema = z.object({
  deviceId: UuidSchema,
  userDeviceId: UuidSchema,
  workspaceId: UuidSchema.nullable(),
  workspaceName: z.string(),
  assignMode: DeviceAssignModeSchema,
  assignedWorkspaces: z.array(
    z.object({
      workspaceId: UuidSchema,
      workspaceName: z.string(),
      deviceId: UuidSchema,
    }),
  ),
  deviceName: z.string(),
  platform: z.string(),
  fingerprint: z.string(),
  sessionToken: z.string(),
});

export const UpdateUserDeviceSchema = z.object({
  name: z.string().trim().min(1).max(100).optional(),
  assignMode: DeviceAssignModeSchema.optional(),
});
export type UpdateUserDevice = z.infer<typeof UpdateUserDeviceSchema>;

export const EnrollApprovalKeySchema = z.object({
  publicKeyPem: z.string().min(32),
  algorithm: z.enum(['ecdsa-p256-sha256', 'webauthn-es256']).default('ecdsa-p256-sha256'),
  possessionSignatureBase64: z.string().min(16),
  challenge: z.string().optional(),
  capabilities: z.array(z.string()).default(['biometric_approval', 'macos_secure_enclave']),
});
export type EnrollApprovalKey = z.infer<typeof EnrollApprovalKeySchema>;

export const RegisterPushSchema = z.object({
  workspaceId: UuidSchema.optional(),
  deviceId: UuidSchema,
  apnsToken: z.string().min(16).max(512),
  environment: z.enum(['sandbox', 'production']).default('sandbox'),
});
export type RegisterPush = z.infer<typeof RegisterPushSchema>;

export const RegisterPushResponseSchema = z.object({
  opaqueHandle: z.string(),
  registered: z.literal(true),
  syncedSpaces: z.number().int().nonnegative().optional(),
});

export const SecurityStateSchema = z.object({
  securityEpoch: z.number().int().nonnegative(),
  lockedDown: z.boolean(),
  reason: z.string().nullable(),
  instanceId: z.string().optional(),
  /** Caller may trigger instance-wide lockdown (instance owner on a self-hosted deployment). */
  instanceLockdownAvailable: z.boolean().optional(),
  /** Caller may lift an instance-wide lockdown (instance owner). */
  instanceRestoreAvailable: z.boolean().optional(),
});
export type SecurityState = z.infer<typeof SecurityStateSchema>;

export const LockdownRequestSchema = z.object({
  reason: z.string().min(1).max(500).optional(),
});
export type LockdownRequest = z.infer<typeof LockdownRequestSchema>;

export const DevSessionRequestSchema = z.object({
  email: z.string().email().optional(),
});
export type DevSessionRequest = z.infer<typeof DevSessionRequestSchema>;

export const DevSessionResponseSchema = z.object({
  user: z.object({
    id: UuidSchema,
    email: z.string(),
    display_name: z.string(),
  }),
  token: z.string().optional(),
});

export const FeatureFlagsSchema = z.object({
  enableDiagnostics: z.boolean().default(false),
});
export type FeatureFlags = z.infer<typeof FeatureFlagsSchema>;

export const PublicAuthConfigSchema = z.object({
  devAuthEnabled: z.boolean(),
  googleAuthEnabled: z.boolean().default(false),
  hasUsers: z.boolean(),
  allowPublicSignup: z.boolean(),
  requiresAllowlist: z.boolean(),
  signupOpen: z.boolean(),
  turnstileSiteKey: z.string().nullable().optional(),
  features: FeatureFlagsSchema.default({ enableDiagnostics: false }),
});

export const AuthMeResponseSchema = z.object({
  user: z.object({
    userId: UuidSchema,
    email: z.string(),
    displayName: z.string(),
    role: z.string(),
    stepUpVerified: z.boolean(),
    authMethod: z.string(),
    activeWorkspaceId: UuidSchema.nullable().optional(),
    hasPasskey: z.boolean(),
    hasGoogleAuth: z.boolean().default(false),
    googleEmail: z.string().nullable().optional(),
    passkeys: z.array(
      z.object({
        id: UuidSchema,
        label: z.string(),
        transports: z.array(z.string()),
        createdAt: z.string(),
      }),
    ),
    recoveryCodesRemaining: z.number().int().nonnegative(),
  }),
});

export const RealtimeEventSchema = z.discriminatedUnion('type', [
  z.object({
    type: z.literal('approval.created'),
    approvalId: UuidSchema,
    action: z.string().optional(),
  }),
  z.object({
    type: z.literal('approval.approved'),
    approvalId: UuidSchema,
    grantId: UuidSchema.optional(),
    executionStatus: z.string().optional(),
  }),
  z.object({
    type: z.literal('approval.denied'),
    approvalId: UuidSchema,
  }),
  z.object({
    type: z.literal('agent_permission_rule.created'),
    approvalId: UuidSchema.optional(),
    ruleId: UuidSchema,
    grantMode: GrantModeSchema.optional(),
  }),
  z.object({
    type: z.literal('agent_permission_rule.revoked'),
    ruleId: UuidSchema,
    agentId: UuidSchema,
  }),
  z.object({
    type: z.literal('security.lockdown'),
    securityEpoch: z.number().int().nonnegative(),
    reason: z.string().nullable().optional(),
  }),
  z.object({
    type: z.literal('security.restored'),
    securityEpoch: z.number().int().nonnegative(),
  }),
  z.object({
    type: z.literal('device.enrolled'),
    deviceId: UuidSchema,
    userDeviceId: UuidSchema.optional(),
    deviceName: z.string().optional(),
    platform: z.string().optional(),
    fingerprint: z.string().optional(),
  }),
  z.object({
    type: z.literal('device.revoked'),
    deviceId: UuidSchema,
    userDeviceId: UuidSchema.optional(),
  }),
]);
export type RealtimeEvent = z.infer<typeof RealtimeEventSchema>;

// ─── Configuration Backup, Export & Import Contracts ─────────────────────────

const BackupHttpUrlSchema = z
  .string()
  .url()
  .refine((value) => {
    try {
      const parsed = new URL(value);
      return parsed.protocol === 'http:' || parsed.protocol === 'https:';
    } catch {
      return false;
    }
  }, 'URL must use http or https protocol');

export const BackupSectionsSchema = z.object({
  instanceSettings: z.boolean().default(true),
  guardrails: z.boolean().default(true),
  policy: z.boolean().default(true),
  profiles: z.boolean().default(true),
  firewall: z.boolean().default(true),
  skills: z.boolean().default(true),
  memoryVaults: z.boolean().default(true),
  memories: z.boolean().default(false),
});
export type BackupSections = z.infer<typeof BackupSectionsSchema>;

export const BackupProfileMemoryRoutingSchema = z.object({
  mode: z.enum(['all', 'selected', 'none']).default('all'),
  vaults: z
    .array(
      z.object({
        vaultSlug: z.string().min(1).max(80),
        access: MemoryVaultAccessSchema,
      }),
    )
    .default([]),
  defaultWriteVaultSlug: z.string().min(1).max(80).nullable().optional(),
});
export type BackupProfileMemoryRouting = z.infer<typeof BackupProfileMemoryRoutingSchema>;

export const BackupWorkspaceGuardrailsSchema = z.object({
  safetyCeiling: WorkspaceSafetyCeilingSchema.default('none'),
  policyProposalsEnabled: z.boolean().default(true),
  retentionDays: z.number().int().min(1).max(3650).default(30),
});
export type BackupWorkspaceGuardrails = z.infer<typeof BackupWorkspaceGuardrailsSchema>;

export const BackupProfileEntrySchema = z.object({
  name: z.string().min(1).max(100),
  description: z.string().max(400).default(''),
  basePreset: PolicyPresetSchema.default('balanced'),
  allowedScopes: z.array(z.string().min(1)).max(5000).default([]),
  memoryRouting: BackupProfileMemoryRoutingSchema.nullable().optional(),
  allowAccessRequests: z.boolean().default(true),
});
export type BackupProfileEntry = z.infer<typeof BackupProfileEntrySchema>;

export const BackupMemoryVaultEntrySchema = z.object({
  slug: z.string().regex(/^[a-z0-9][a-z0-9-]{0,62}[a-z0-9]?$/),
  name: z.string().min(1).max(80),
  description: z.string().max(240).default(''),
  stateless: z.boolean().default(false),
  isDefault: z.boolean().default(false),
});
export type BackupMemoryVaultEntry = z.infer<typeof BackupMemoryVaultEntrySchema>;

export const BackupSkillEntrySchema = z.object({
  slug: z.string().regex(/^[a-z0-9][a-z0-9-]{1,62}[a-z0-9]$/),
  name: z.string().min(1).max(120),
  description: z.string().max(1000).default(''),
  skillMarkdown: z.string().min(1).max(200_000),
  referenceFiles: z
    .array(
      z.object({
        path: z.string().min(1).max(255),
        content: z.string().max(200_000),
      }),
    )
    .max(50)
    .default([]),
  vaultSlug: z.string().min(1).max(80).nullable().optional(),
});
export type BackupSkillEntry = z.infer<typeof BackupSkillEntrySchema>;

export const BackupMemoryEntrySchema = z.object({
  vaultSlug: z.string().min(1).max(80).nullable().optional(),
  scope: z.string().min(1).max(120).default('default'),
  category: z.string().min(1).max(80).default('fact'),
  classification: MemoryClassificationSchema.default('general'),
  trustStatus: MemoryTrustStatusSchema.default('confirmed'),
  title: z.string().min(1).max(200),
  content: z.string().min(1).max(20_000),
  pinned: z.boolean().default(false),
  sourceRef: z.string().max(500).nullable().optional(),
  expiresAt: IsoTimestampSchema.nullable().optional(),
});
export type BackupMemoryEntry = z.infer<typeof BackupMemoryEntrySchema>;

export const BackupFirewallEntrySchema = WorkspaceFirewallConfigSchema.extend({
  sidecarUrl: BackupHttpUrlSchema.nullable().optional(),
  webhookUrl: BackupHttpUrlSchema.nullable().optional(),
});
export type BackupFirewallEntry = z.infer<typeof BackupFirewallEntrySchema>;

export const BackupWorkspaceEntrySchema = z.object({
  slug: z.string().regex(/^[a-z0-9-]+$/).max(100),
  name: z.string().min(1).max(100),
  profile: WorkspaceProfileSchema.default('personal'),
  guardrails: BackupWorkspaceGuardrailsSchema.optional(),
  policy: z
    .object({
      name: z.string().min(1).max(120),
      rules: z.array(PolicyRuleSchema).max(500),
    })
    .optional(),
  profiles: z.array(BackupProfileEntrySchema).max(100).optional(),
  firewall: BackupFirewallEntrySchema.optional(),
  memoryVaults: z.array(BackupMemoryVaultEntrySchema).max(100).optional(),
  skills: z.array(BackupSkillEntrySchema).max(200).optional(),
  memories: z.array(BackupMemoryEntrySchema).max(5000).optional(),
});
export type BackupWorkspaceEntry = z.infer<typeof BackupWorkspaceEntrySchema>;

export const BackupInstanceSettingsSchema = z.object({
  allowPublicSignup: z.boolean(),
  allowedSignupEmails: z.array(z.string().trim().toLowerCase().email()).max(50),
});
export type BackupInstanceSettings = z.infer<typeof BackupInstanceSettingsSchema>;

export const BackupBundlePayloadSchema = z.object({
  format: z.literal('glassgate.backup.v1'),
  schemaVersion: z.literal(1),
  scope: z.enum(['workspace', 'instance']),
  exportedAt: IsoTimestampSchema,
  glassgateVersion: z.string().min(1).max(64),
  secretsIncluded: z.literal(false),
  excludedSecretWarningMemories: z.number().int().nonnegative().optional(),
  instanceSettings: BackupInstanceSettingsSchema.optional(),
  workspaces: z.array(BackupWorkspaceEntrySchema).min(1).max(5000),
});
export type BackupBundlePayload = z.infer<typeof BackupBundlePayloadSchema>;

export const BackupBundleSchema = BackupBundlePayloadSchema.extend({
  checksumSha256: z.string().regex(/^[a-f0-9]{64}$/).optional(),
});
export type BackupBundle = z.infer<typeof BackupBundleSchema>;

export const ExportBackupQuerySchema = z.object({
  scope: z.enum(['workspace', 'instance']).default('workspace'),
  workspaceId: UuidSchema.optional(),
  includeInstanceSettings: z.enum(['true', 'false']).optional(),
  includeGuardrails: z.enum(['true', 'false']).optional(),
  includePolicy: z.enum(['true', 'false']).optional(),
  includeProfiles: z.enum(['true', 'false']).optional(),
  includeFirewall: z.enum(['true', 'false']).optional(),
  includeSkills: z.enum(['true', 'false']).optional(),
  includeMemoryVaults: z.enum(['true', 'false']).optional(),
  includeMemories: z.enum(['true', 'false']).optional(),
  download: z.enum(['true', 'false']).optional(),
});
export type ExportBackupQuery = z.infer<typeof ExportBackupQuerySchema>;

export const ImportBackupRequestSchema = z.object({
  bundle: BackupBundleSchema,
  mode: z.enum(['merge', 'replace']).default('merge'),
  dryRun: z.boolean().default(false),
  targetWorkspaceId: UuidSchema.optional(),
  sourceWorkspaceSlug: z.string().regex(/^[a-z0-9-]+$/).max(100).optional(),
  createMissingWorkspaces: z.boolean().default(false),
  allowUnverifiedChecksum: z.boolean().default(false),
  sections: BackupSectionsSchema.partial().optional(),
});
export type ImportBackupRequest = z.infer<typeof ImportBackupRequestSchema>;

export const ImportBackupRiskFindingSchema = z.object({
  severity: z.enum(['info', 'warning', 'high']),
  code: z.string(),
  message: z.string(),
});

export const ImportBackupWorkspaceResultSchema = z.object({
  sourceSlug: z.string(),
  sourceName: z.string(),
  workspaceId: UuidSchema.nullable(),
  workspaceSlug: z.string(),
  workspaceName: z.string(),
  action: z.enum(['updated', 'created', 'skipped']),
  reason: z.string().optional(),
  guardrailsUpdated: z.boolean(),
  policy: z.object({
    applied: z.boolean(),
    previousRevision: z.number().int().nullable(),
    newRevision: z.number().int().nullable(),
    ruleCount: z.number().int().nonnegative(),
    riskFindings: z.array(ImportBackupRiskFindingSchema),
  }),
  profiles: z.object({
    created: z.number().int().nonnegative(),
    updated: z.number().int().nonnegative(),
    deleted: z.number().int().nonnegative(),
  }),
  firewall: z.object({
    applied: z.boolean(),
    hookCount: z.number().int().nonnegative(),
  }),
  memoryVaults: z.object({
    created: z.number().int().nonnegative(),
    updated: z.number().int().nonnegative(),
  }),
  skills: z.object({
    upserted: z.number().int().nonnegative(),
  }),
  memories: z.object({
    imported: z.number().int().nonnegative(),
    skippedDuplicates: z.number().int().nonnegative(),
    skippedSecretWarnings: z.number().int().nonnegative(),
  }),
});
export type ImportBackupWorkspaceResult = z.infer<typeof ImportBackupWorkspaceResultSchema>;

export const ImportBackupResponseSchema = z.object({
  dryRun: z.boolean(),
  mode: z.enum(['merge', 'replace']),
  checksumStatus: z.enum(['valid', 'missing', 'mismatch_overridden']),
  instanceSettingsApplied: z.boolean(),
  workspaces: z.array(ImportBackupWorkspaceResultSchema),
});
export type ImportBackupResponse = z.infer<typeof ImportBackupResponseSchema>;
