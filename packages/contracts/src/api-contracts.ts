import { z } from 'zod';
import {
  AgentRulesResponseSchema,
  ApiErrorSchema,
  ApprovalChallengeRequestSchema,
  ApprovalChallengeResponseSchema,
  ApproveApprovalRequestSchema,
  ApproveApprovalResponseSchema,
  AuthMeResponseSchema,
  BackupBundleSchema,
  CreateAgentResponseSchema,
  CreateAgentSchema,
  CreateConnectionResponseSchema,
  CreateConnectionSchema,
  CreateMemorySchema,
  CreateMemoryVaultSchema,
  CreateProfileSchema,
  CreateSkillSchema,
  CreateWorkspaceApiKeySchema,
  CreateWorkspaceResponseSchema,
  CreateWorkspaceSchema,
  DenyApprovalRequestSchema,
  DevSessionRequestSchema,
  DevSessionResponseSchema,
  DiscoverGatewayResponseSchema,
  DiscoverGatewaySchema,
  EnrollDeviceResponseSchema,
  EnrollDeviceSchema,
  EvaluatePolicyRequestSchema,
  ExportBackupQuerySchema,
  FirewallEvaluateRequestSchema,
  HealthResponseSchema,
  ImportBackupRequestSchema,
  ImportBackupResponseSchema,
  ListAgentsResponseSchema,
  ListConnectionsResponseSchema,
  ListProfilesResponseSchema,
  ListWorkspacesResponseSchema,
  LockdownRequestSchema,
  PairDeviceRequestSchema,
  PairDeviceResponseSchema,
  PreviewProfileImpactSchema,
  PublicAuthConfigSchema,
  ReadyResponseSchema,
  RecoverExpiredReadLeaseResponseSchema,
  RecoverExpiredReadLeaseSchema,
  RegisterPushResponseSchema,
  RegisterPushSchema,
  RevokeAgentResponseSchema,
  RevokeAgentRuleResponseSchema,
  SearchMemorySchema,
  SecurityStateSchema,
  ToolMetricsResponseSchema,
  UpdateAgentSchema,
  UpdateConnectionSchema,
  UpdatePolicySchema,
  UpdateProfileSchema,
  UpdateWorkspaceSchema,
  UuidSchema,
  WorkspaceFirewallConfigSchema,
} from './schemas.js';

export type HttpMethod = 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE';
export type AuthRequirement = 'public' | 'human' | 'agent' | 'human_or_agent' | 'api_key';

export interface EndpointContract<
  TParams extends z.ZodTypeAny | undefined = z.ZodTypeAny | undefined,
  TQuery extends z.ZodTypeAny | undefined = z.ZodTypeAny | undefined,
  TBody extends z.ZodTypeAny | undefined = z.ZodTypeAny | undefined,
  TResponses extends Record<number, z.ZodTypeAny> = Record<number, z.ZodTypeAny>,
> {
  readonly method: HttpMethod;
  readonly path: string;
  readonly summary: string;
  readonly tag: string;
  readonly auth: AuthRequirement;
  readonly params?: TParams;
  readonly query?: TQuery;
  readonly body?: TBody;
  readonly responses: TResponses;
}

export function defineEndpoint<
  TParams extends z.ZodTypeAny | undefined = undefined,
  TQuery extends z.ZodTypeAny | undefined = undefined,
  TBody extends z.ZodTypeAny | undefined = undefined,
  TResponses extends Record<number, z.ZodTypeAny> = Record<number, z.ZodTypeAny>,
>(contract: EndpointContract<TParams, TQuery, TBody, TResponses>) {
  return contract;
}

const WorkspaceQuerySchema = z.object({
  workspaceId: UuidSchema.optional(),
});

const IdParamSchema = z.object({
  id: UuidSchema,
});

const AgentRuleParamsSchema = z.object({
  id: UuidSchema,
  ruleId: UuidSchema,
});

const WorkspaceScopedBodySchema = z.object({
  workspaceId: UuidSchema.optional(),
});

const GenericRecordSchema = z.record(z.string(), z.unknown());

export const API_CONTRACTS = {
  healthz: defineEndpoint({
    method: 'GET',
    path: '/healthz',
    summary: 'API liveness check',
    tag: 'System',
    auth: 'public',
    responses: { 200: HealthResponseSchema },
  }),

  readyz: defineEndpoint({
    method: 'GET',
    path: '/readyz',
    summary: 'API & PostgreSQL readiness check',
    tag: 'System',
    auth: 'public',
    responses: {
      200: ReadyResponseSchema,
      503: ReadyResponseSchema,
    },
  }),

  publicAuthConfig: defineEndpoint({
    method: 'GET',
    path: '/v1/auth/public-config',
    summary: 'Get public authentication & signup configuration',
    tag: 'Auth',
    auth: 'public',
    responses: { 200: PublicAuthConfigSchema },
  }),

  devSession: defineEndpoint({
    method: 'POST',
    path: '/v1/auth/dev-session',
    summary: 'Issue a loopback dev session token (requires GLASSGATE_DEV_AUTH=true)',
    tag: 'Auth',
    auth: 'public',
    body: DevSessionRequestSchema,
    responses: {
      200: DevSessionResponseSchema,
      404: ApiErrorSchema,
    },
  }),

  authMe: defineEndpoint({
    method: 'GET',
    path: '/v1/auth/me',
    summary: 'Get current authenticated human user and passkey metadata',
    tag: 'Auth',
    auth: 'human',
    responses: {
      200: AuthMeResponseSchema,
      401: ApiErrorSchema,
    },
  }),

  listWorkspaces: defineEndpoint({
    method: 'GET',
    path: '/v1/workspaces',
    summary: 'List workspaces accessible to the authenticated human user',
    tag: 'Workspaces',
    auth: 'human',
    responses: {
      200: ListWorkspacesResponseSchema,
      401: ApiErrorSchema,
    },
  }),

  createWorkspace: defineEndpoint({
    method: 'POST',
    path: '/v1/workspaces',
    summary: 'Create a new workspace and default starter policy/profiles/vault',
    tag: 'Workspaces',
    auth: 'human',
    body: CreateWorkspaceSchema,
    responses: {
      201: CreateWorkspaceResponseSchema,
      400: ApiErrorSchema,
      401: ApiErrorSchema,
    },
  }),

  updateWorkspace: defineEndpoint({
    method: 'PATCH',
    path: '/v1/workspaces/:id',
    summary: 'Update workspace profile, safety ceiling, or suspension settings',
    tag: 'Workspaces',
    auth: 'human',
    params: IdParamSchema,
    body: UpdateWorkspaceSchema,
    responses: {
      200: GenericRecordSchema,
      400: ApiErrorSchema,
      403: ApiErrorSchema,
    },
  }),

  listAgents: defineEndpoint({
    method: 'GET',
    path: '/v1/agents',
    summary: 'List agents and active scoped permission rules in a workspace',
    tag: 'Agents',
    auth: 'human',
    query: WorkspaceQuerySchema,
    responses: {
      200: ListAgentsResponseSchema,
      401: ApiErrorSchema,
      403: ApiErrorSchema,
    },
  }),

  createAgent: defineEndpoint({
    method: 'POST',
    path: '/v1/agents',
    summary: 'Register a new agent client identity and scoped credentials',
    tag: 'Agents',
    auth: 'human',
    body: CreateAgentSchema,
    responses: {
      201: CreateAgentResponseSchema,
      400: ApiErrorSchema,
      403: ApiErrorSchema,
      404: ApiErrorSchema,
    },
  }),

  updateAgent: defineEndpoint({
    method: 'PATCH',
    path: '/v1/agents/:id',
    summary: 'Update agent profile binding, scopes, memory routing, or expiry',
    tag: 'Agents',
    auth: 'human',
    params: IdParamSchema,
    body: UpdateAgentSchema,
    responses: {
      200: GenericRecordSchema,
      400: ApiErrorSchema,
      403: ApiErrorSchema,
      404: ApiErrorSchema,
    },
  }),

  listAgentRules: defineEndpoint({
    method: 'GET',
    path: '/v1/agents/:id/rules',
    summary: 'List permission rules and leases for an agent',
    tag: 'Agents',
    auth: 'human',
    params: IdParamSchema,
    query: z.object({
      workspaceId: UuidSchema.optional(),
      includeInactive: z.enum(['true', 'false']).optional(),
    }),
    responses: {
      200: AgentRulesResponseSchema,
      403: ApiErrorSchema,
    },
  }),

  revokeAgentRule: defineEndpoint({
    method: 'DELETE',
    path: '/v1/agents/:id/rules/:ruleId',
    summary: 'Revoke an active agent permission rule or read lease',
    tag: 'Agents',
    auth: 'human',
    params: AgentRuleParamsSchema,
    query: WorkspaceQuerySchema,
    responses: {
      200: RevokeAgentRuleResponseSchema,
      403: ApiErrorSchema,
      404: ApiErrorSchema,
    },
  }),

  revokeAgent: defineEndpoint({
    method: 'POST',
    path: '/v1/agents/:id/revoke',
    summary: 'Immediately revoke an agent and all its active sessions',
    tag: 'Agents',
    auth: 'human',
    params: IdParamSchema,
    body: WorkspaceScopedBodySchema,
    responses: {
      200: RevokeAgentResponseSchema,
      403: ApiErrorSchema,
    },
  }),

  listConnections: defineEndpoint({
    method: 'GET',
    path: '/v1/connections',
    summary: 'List workspace connections without exposing credential plaintext',
    tag: 'Connections',
    auth: 'human',
    query: WorkspaceQuerySchema,
    responses: {
      200: ListConnectionsResponseSchema,
      403: ApiErrorSchema,
    },
  }),

  createConnection: defineEndpoint({
    method: 'POST',
    path: '/v1/connections',
    summary: 'Create a host-pinned upstream app connection',
    tag: 'Connections',
    auth: 'human',
    body: CreateConnectionSchema,
    responses: {
      201: CreateConnectionResponseSchema,
      400: ApiErrorSchema,
      403: ApiErrorSchema,
      503: ApiErrorSchema,
    },
  }),

  updateConnection: defineEndpoint({
    method: 'PATCH',
    path: '/v1/connections/:id',
    summary: 'Update connection display name, allowed resources, or sealed secret',
    tag: 'Connections',
    auth: 'human',
    params: IdParamSchema,
    body: UpdateConnectionSchema,
    responses: {
      200: GenericRecordSchema,
      403: ApiErrorSchema,
      404: ApiErrorSchema,
    },
  }),

  discoverGateway: defineEndpoint({
    method: 'POST',
    path: '/v1/gateways/discover',
    summary: 'Discover and firewall-scan upstream MCP tools, resources, and prompts',
    tag: 'Gateways',
    auth: 'human',
    body: DiscoverGatewaySchema,
    responses: {
      200: DiscoverGatewayResponseSchema,
      400: ApiErrorSchema,
      401: ApiErrorSchema,
    },
  }),

  toolMetrics: defineEndpoint({
    method: 'GET',
    path: '/v1/metrics/tools',
    summary: 'Return aggregated tool execution latency & error metrics',
    tag: 'Gateways',
    auth: 'human',
    responses: {
      200: ToolMetricsResponseSchema,
      401: ApiErrorSchema,
    },
  }),

  listProfiles: defineEndpoint({
    method: 'GET',
    path: '/v1/profiles',
    summary: 'List workspace permission profiles',
    tag: 'Profiles',
    auth: 'human',
    query: WorkspaceQuerySchema,
    responses: {
      200: ListProfilesResponseSchema,
      403: ApiErrorSchema,
    },
  }),

  createProfile: defineEndpoint({
    method: 'POST',
    path: '/v1/profiles',
    summary: 'Create a named permission profile within the workspace safety ceiling',
    tag: 'Profiles',
    auth: 'human',
    body: CreateProfileSchema,
    responses: {
      201: GenericRecordSchema,
      403: ApiErrorSchema,
    },
  }),

  updateProfile: defineEndpoint({
    method: 'PATCH',
    path: '/v1/profiles/:id',
    summary: 'Update a permission profile and sync linked agents',
    tag: 'Profiles',
    auth: 'human',
    params: IdParamSchema,
    body: UpdateProfileSchema,
    responses: {
      200: GenericRecordSchema,
      403: ApiErrorSchema,
      404: ApiErrorSchema,
    },
  }),

  previewProfileImpact: defineEndpoint({
    method: 'POST',
    path: '/v1/profiles/preview-impact',
    summary: 'Analyze safety ceiling & blast-radius impact of a profile change',
    tag: 'Profiles',
    auth: 'human',
    body: PreviewProfileImpactSchema,
    responses: {
      200: GenericRecordSchema,
      403: ApiErrorSchema,
    },
  }),

  updatePolicy: defineEndpoint({
    method: 'PUT',
    path: '/v1/policies/:id',
    summary: 'Publish a new policy revision after safety-ceiling verification',
    tag: 'Policies',
    auth: 'human',
    params: IdParamSchema,
    body: UpdatePolicySchema,
    responses: {
      200: GenericRecordSchema,
      403: ApiErrorSchema,
      404: ApiErrorSchema,
    },
  }),

  evaluatePolicy: defineEndpoint({
    method: 'POST',
    path: '/v1/policies/evaluate',
    summary: 'Dry-run deterministic policy evaluation for an agent action',
    tag: 'Policies',
    auth: 'human',
    body: EvaluatePolicyRequestSchema,
    responses: {
      200: GenericRecordSchema,
      403: ApiErrorSchema,
    },
  }),

  listApprovals: defineEndpoint({
    method: 'GET',
    path: '/v1/approvals',
    summary: 'List approval requests for a workspace or across all spaces',
    tag: 'Approvals',
    auth: 'human',
    query: z.object({
      workspaceId: z.string().optional(),
      scope: z.string().optional(),
      status: z.string().optional(),
    }),
    responses: {
      200: GenericRecordSchema,
      401: ApiErrorSchema,
    },
  }),

  approvalChallenge: defineEndpoint({
    method: 'POST',
    path: '/v1/approvals/:id/challenge',
    summary: 'Build canonical domain-separated approval challenge payload for signing',
    tag: 'Approvals',
    auth: 'human',
    params: IdParamSchema,
    body: ApprovalChallengeRequestSchema,
    responses: {
      200: ApprovalChallengeResponseSchema,
      400: ApiErrorSchema,
      403: ApiErrorSchema,
      404: ApiErrorSchema,
      409: ApiErrorSchema,
      410: ApiErrorSchema,
    },
  }),

  approveApproval: defineEndpoint({
    method: 'POST',
    path: '/v1/approvals/:id/approve',
    summary: 'Approve a pending request with a cryptographic device proof or owner session',
    tag: 'Approvals',
    auth: 'human',
    params: IdParamSchema,
    body: ApproveApprovalRequestSchema,
    responses: {
      200: ApproveApprovalResponseSchema,
      400: ApiErrorSchema,
      403: ApiErrorSchema,
      404: ApiErrorSchema,
      409: ApiErrorSchema,
      410: ApiErrorSchema,
    },
  }),

  recoverApprovalLease: defineEndpoint({
    method: 'POST',
    path: '/v1/approvals/:id/recover-lease',
    summary: 'Recover an expired read approval into a scoped read lease',
    tag: 'Approvals',
    auth: 'human',
    params: IdParamSchema,
    body: RecoverExpiredReadLeaseSchema,
    responses: {
      200: RecoverExpiredReadLeaseResponseSchema,
      400: ApiErrorSchema,
      403: ApiErrorSchema,
      404: ApiErrorSchema,
      409: ApiErrorSchema,
    },
  }),

  denyApproval: defineEndpoint({
    method: 'POST',
    path: '/v1/approvals/:id/deny',
    summary: 'Deny a pending approval request',
    tag: 'Approvals',
    auth: 'human',
    params: IdParamSchema,
    body: DenyApprovalRequestSchema,
    responses: {
      200: GenericRecordSchema,
      403: ApiErrorSchema,
      409: ApiErrorSchema,
    },
  }),

  getSecurityState: defineEndpoint({
    method: 'GET',
    path: '/v1/security/state',
    summary: 'Read monotonic security_epoch and global lockdown state',
    tag: 'Security',
    auth: 'human',
    responses: {
      200: SecurityStateSchema,
      401: ApiErrorSchema,
    },
  }),

  triggerLockdown: defineEndpoint({
    method: 'POST',
    path: '/v1/security/lockdown',
    summary: 'Trigger instance-wide lockdown and increment security_epoch (self-hosted instance owner only)',
    tag: 'Security',
    auth: 'human',
    body: LockdownRequestSchema,
    responses: {
      200: SecurityStateSchema,
      403: ApiErrorSchema,
    },
  }),

  pairDevice: defineEndpoint({
    method: 'POST',
    path: '/v1/devices/pairing-challenge',
    summary: 'Create a short-lived device pairing challenge & glassgate://pair URI',
    tag: 'Devices',
    auth: 'human',
    body: PairDeviceRequestSchema,
    responses: {
      201: PairDeviceResponseSchema,
      400: ApiErrorSchema,
      403: ApiErrorSchema,
    },
  }),

  enrollDevice: defineEndpoint({
    method: 'POST',
    path: '/v1/devices/enroll',
    summary: 'Enroll a companion device by verifying key proof of possession',
    tag: 'Devices',
    auth: 'public',
    body: EnrollDeviceSchema,
    responses: {
      201: EnrollDeviceResponseSchema,
      400: ApiErrorSchema,
      403: ApiErrorSchema,
    },
  }),

  registerPush: defineEndpoint({
    method: 'POST',
    path: '/v1/push/register',
    summary: 'Register an APNs push token for opaque wake-up notifications',
    tag: 'Devices',
    auth: 'human',
    body: RegisterPushSchema,
    responses: {
      200: RegisterPushResponseSchema,
      404: ApiErrorSchema,
    },
  }),

  getFirewallConfig: defineEndpoint({
    method: 'GET',
    path: '/v1/firewall/config',
    summary: 'Get workspace Semantic Tool Firewall configuration (secrets redacted)',
    tag: 'Firewall',
    auth: 'human',
    query: WorkspaceQuerySchema,
    responses: {
      200: GenericRecordSchema,
      403: ApiErrorSchema,
    },
  }),

  updateFirewallConfig: defineEndpoint({
    method: 'PUT',
    path: '/v1/firewall/config',
    summary: 'Update workspace Semantic Tool Firewall mode, provider, and hooks',
    tag: 'Firewall',
    auth: 'human',
    query: WorkspaceQuerySchema,
    body: WorkspaceFirewallConfigSchema,
    responses: {
      200: GenericRecordSchema,
      403: ApiErrorSchema,
    },
  }),

  evaluateFirewall: defineEndpoint({
    method: 'POST',
    path: '/v1/firewall/evaluate',
    summary: 'Evaluate a tool call or output through the Semantic Tool Firewall via API key',
    tag: 'Firewall',
    auth: 'api_key',
    body: FirewallEvaluateRequestSchema,
    responses: {
      200: GenericRecordSchema,
      401: ApiErrorSchema,
      403: ApiErrorSchema,
    },
  }),

  createFirewallApiKey: defineEndpoint({
    method: 'POST',
    path: '/v1/firewall/api-keys',
    summary: 'Create a scoped hosted API key for firewall evaluation',
    tag: 'Firewall',
    auth: 'human',
    body: CreateWorkspaceApiKeySchema,
    responses: {
      201: GenericRecordSchema,
      403: ApiErrorSchema,
    },
  }),

  createMemoryVault: defineEndpoint({
    method: 'POST',
    path: '/v1/memory/vaults',
    summary: 'Create a scoped memory vault inside a workspace',
    tag: 'Memory',
    auth: 'human',
    body: CreateMemoryVaultSchema,
    responses: {
      201: GenericRecordSchema,
      400: ApiErrorSchema,
      403: ApiErrorSchema,
    },
  }),

  createMemory: defineEndpoint({
    method: 'POST',
    path: '/v1/memory',
    summary: 'Create or propose a memory entry inside a workspace vault',
    tag: 'Memory',
    auth: 'human',
    body: CreateMemorySchema,
    responses: {
      201: GenericRecordSchema,
      400: ApiErrorSchema,
      403: ApiErrorSchema,
    },
  }),

  searchMemories: defineEndpoint({
    method: 'POST',
    path: '/v1/memory/search',
    summary: 'Search authorized workspace memories via BM25 and entity filters',
    tag: 'Memory',
    auth: 'human',
    body: SearchMemorySchema,
    responses: {
      200: GenericRecordSchema,
      403: ApiErrorSchema,
    },
  }),

  createSkill: defineEndpoint({
    method: 'POST',
    path: '/v1/skills',
    summary: 'Create or update an inert SKILL.md bundle in a workspace',
    tag: 'Skills',
    auth: 'human',
    body: CreateSkillSchema,
    responses: {
      201: GenericRecordSchema,
      400: ApiErrorSchema,
      403: ApiErrorSchema,
    },
  }),

  exportBackup: defineEndpoint({
    method: 'GET',
    path: '/v1/backups/export',
    summary: 'Export secret-free workspace or instance rules, profiles, firewall hooks, skills, and vaults',
    tag: 'Backup',
    auth: 'human',
    query: ExportBackupQuerySchema,
    responses: {
      200: BackupBundleSchema,
      400: ApiErrorSchema,
      401: ApiErrorSchema,
      403: ApiErrorSchema,
      404: ApiErrorSchema,
    },
  }),

  importBackup: defineEndpoint({
    method: 'POST',
    path: '/v1/backups/import',
    summary: 'Preview (dry-run) or import a Glassgate backup bundle for workspace or instance owners',
    tag: 'Backup',
    auth: 'human',
    body: ImportBackupRequestSchema,
    responses: {
      200: ImportBackupResponseSchema,
      400: ApiErrorSchema,
      401: ApiErrorSchema,
      403: ApiErrorSchema,
      404: ApiErrorSchema,
    },
  }),
} as const satisfies Record<string, EndpointContract>;

export type ApiContractKey = keyof typeof API_CONTRACTS;

export type ContractParams<K extends ApiContractKey> =
  (typeof API_CONTRACTS)[K] extends { params: infer P }
    ? P extends z.ZodTypeAny
      ? z.infer<P>
      : undefined
    : undefined;

export type ContractQuery<K extends ApiContractKey> =
  (typeof API_CONTRACTS)[K] extends { query: infer Q }
    ? Q extends z.ZodTypeAny
      ? z.infer<Q>
      : undefined
    : undefined;

export type ContractRequestBody<K extends ApiContractKey> =
  (typeof API_CONTRACTS)[K] extends { body: infer B }
    ? B extends z.ZodTypeAny
      ? z.infer<B>
      : undefined
    : undefined;

export type ContractResponse<
  K extends ApiContractKey,
  S extends keyof (typeof API_CONTRACTS)[K]['responses'] = keyof (typeof API_CONTRACTS)[K]['responses'],
> = (typeof API_CONTRACTS)[K]['responses'][S] extends z.ZodTypeAny
  ? z.infer<(typeof API_CONTRACTS)[K]['responses'][S]>
  : unknown;

export function interpolateContractPath(
  pathTemplate: string,
  params?: Record<string, string>,
  query?: Record<string, string | number | boolean | undefined>,
): string {
  let resolved = pathTemplate;
  if (params) {
    for (const [key, value] of Object.entries(params)) {
      resolved = resolved.replace(`:${key}`, encodeURIComponent(value));
    }
  }
  const missingParam = /:([A-Za-z0-9_]+)/.exec(resolved);
  if (missingParam) {
    throw new Error(`Missing path parameter "${missingParam[1]}" for contract path ${pathTemplate}`);
  }
  if (query) {
    const search = new URLSearchParams();
    for (const [key, value] of Object.entries(query)) {
      if (value !== undefined) {
        search.set(key, String(value));
      }
    }
    const qs = search.toString();
    if (qs) {
      resolved = `${resolved}?${qs}`;
    }
  }
  return resolved;
}

export function validateContractResponse<K extends ApiContractKey>(
  key: K,
  status: number,
  payload: unknown,
): { ok: true; data: unknown } | { ok: false; error: string } {
  const contract = API_CONTRACTS[key];
  const responses = contract.responses as Record<number, z.ZodTypeAny>;
  const schema = responses[status];
  if (!schema) {
    return {
      ok: false,
      error: `Unexpected status ${status} for ${contract.method} ${contract.path} (expected: ${Object.keys(responses).join(', ')})`,
    };
  }
  const parsed = schema.safeParse(payload);
  if (!parsed.success) {
    const issue = parsed.error.issues[0];
    return {
      ok: false,
      error: `Response schema mismatch on ${contract.method} ${contract.path} (${status}): ${issue ? `${issue.path.join('.')} - ${issue.message}` : parsed.error.message}`,
    };
  }
  return { ok: true, data: parsed.data };
}

// ─── Lightweight Zod -> JSON Schema & OpenAPI 3.1 Generator ──────────────────

export type JsonSchema = Record<string, unknown>;

type ZodCheckDefLike = {
  check?: string;
  format?: string;
  minimum?: number;
  maximum?: number;
  length?: number;
  value?: number;
  pattern?: RegExp;
};

type ZodCheckLike = {
  _zod?: { def?: ZodCheckDefLike };
  def?: ZodCheckDefLike;
};

type ZodDefLike = {
  type?: string;
  format?: string;
  innerType?: z.ZodTypeAny;
  in?: z.ZodTypeAny;
  element?: z.ZodTypeAny;
  defaultValue?: unknown;
  values?: readonly unknown[];
  entries?: Record<string, string | number>;
  options?: readonly z.ZodTypeAny[];
  discriminator?: string;
  shape?: Record<string, z.ZodTypeAny> | (() => Record<string, z.ZodTypeAny>);
  keyType?: z.ZodTypeAny;
  valueType?: z.ZodTypeAny;
  checks?: readonly ZodCheckLike[];
};

function getZodDef(schema: z.ZodTypeAny): ZodDefLike {
  const raw = schema as unknown as { _zod?: { def?: ZodDefLike }; def?: ZodDefLike };
  return raw._zod?.def ?? raw.def ?? {};
}

function isOptionalSchema(schema: z.ZodTypeAny): boolean {
  const def = getZodDef(schema);
  return def.type === 'optional' || def.type === 'default' || def.type === 'prefault';
}

function applyStringFormat(out: JsonSchema, format: string | undefined): void {
  if (format === 'uuid' || format === 'guid') out.format = 'uuid';
  else if (format === 'email') out.format = 'email';
  else if (format === 'url') out.format = 'uri';
  else if (format === 'datetime') out.format = 'date-time';
}

export function zodToJsonSchema(schema: z.ZodTypeAny): JsonSchema {
  const def = getZodDef(schema);

  switch (def.type) {
    case 'optional':
    case 'readonly':
    case 'catch':
      return def.innerType ? zodToJsonSchema(def.innerType) : {};
    case 'default':
    case 'prefault': {
      const base = def.innerType ? zodToJsonSchema(def.innerType) : {};
      try {
        const defaultValue =
          typeof def.defaultValue === 'function'
            ? (def.defaultValue as () => unknown)()
            : def.defaultValue;
        return { ...base, default: defaultValue };
      } catch {
        return base;
      }
    }
    case 'nullable': {
      const inner = def.innerType ? zodToJsonSchema(def.innerType) : {};
      if (typeof inner.type === 'string') {
        return { ...inner, type: [inner.type, 'null'] };
      }
      return { anyOf: [inner, { type: 'null' }] };
    }
    case 'pipe':
      return def.in ? zodToJsonSchema(def.in) : {};
    case 'string': {
      const out: JsonSchema = { type: 'string' };
      applyStringFormat(out, def.format);
      for (const check of def.checks ?? []) {
        const c = check._zod?.def ?? check.def;
        if (!c) continue;
        if (c.check === 'string_format') {
          applyStringFormat(out, c.format);
          if (c.format === 'regex' && c.pattern) out.pattern = c.pattern.source;
        } else if (c.check === 'min_length' && typeof c.minimum === 'number') {
          out.minLength = c.minimum;
        } else if (c.check === 'max_length' && typeof c.maximum === 'number') {
          out.maxLength = c.maximum;
        } else if (c.check === 'length_equals' && typeof c.length === 'number') {
          out.minLength = c.length;
          out.maxLength = c.length;
        }
      }
      return out;
    }
    case 'number':
    case 'int': {
      const out: JsonSchema = {
        type:
          def.type === 'int' ||
          def.format === 'safeint' ||
          def.format === 'int32' ||
          def.format === 'uint32'
            ? 'integer'
            : 'number',
      };
      for (const check of def.checks ?? []) {
        const c = check._zod?.def ?? check.def;
        if (!c) continue;
        if (
          c.check === 'number_format' &&
          (c.format === 'safeint' || c.format === 'int32' || c.format === 'uint32')
        ) {
          out.type = 'integer';
        } else if (c.check === 'greater_than' && typeof c.value === 'number') {
          out.minimum = c.value;
        } else if (c.check === 'less_than' && typeof c.value === 'number') {
          out.maximum = c.value;
        }
      }
      return out;
    }
    case 'boolean':
      return { type: 'boolean' };
    case 'literal': {
      const values = def.values ?? [];
      if (values.length === 1) {
        const value = values[0];
        return {
          const: value,
          type:
            typeof value === 'string'
              ? 'string'
              : typeof value === 'number'
                ? 'number'
                : typeof value === 'boolean'
                  ? 'boolean'
                  : undefined,
        };
      }
      return values.length > 1 ? { enum: [...values] } : {};
    }
    case 'enum':
      return {
        type: 'string',
        enum: def.entries ? Object.values(def.entries) : [...(def.values ?? [])],
      };
    case 'array': {
      const out: JsonSchema = {
        type: 'array',
        items: def.element ? zodToJsonSchema(def.element) : {},
      };
      for (const check of def.checks ?? []) {
        const c = check._zod?.def ?? check.def;
        if (!c) continue;
        if (c.check === 'min_length' && typeof c.minimum === 'number') out.minItems = c.minimum;
        else if (c.check === 'max_length' && typeof c.maximum === 'number') out.maxItems = c.maximum;
        else if (c.check === 'length_equals' && typeof c.length === 'number') {
          out.minItems = c.length;
          out.maxItems = c.length;
        }
      }
      return out;
    }
    case 'object': {
      const shape = typeof def.shape === 'function' ? def.shape() : (def.shape ?? {});
      const properties: Record<string, JsonSchema> = {};
      const required: string[] = [];
      for (const [key, fieldSchema] of Object.entries(shape)) {
        properties[key] = zodToJsonSchema(fieldSchema);
        if (!isOptionalSchema(fieldSchema)) {
          required.push(key);
        }
      }
      return {
        type: 'object',
        properties,
        ...(required.length > 0 ? { required } : {}),
      };
    }
    case 'record':
      return {
        type: 'object',
        additionalProperties: def.valueType ? zodToJsonSchema(def.valueType) : true,
      };
    case 'union': {
      const opts = Array.isArray(def.options) ? def.options : [];
      if (def.discriminator) {
        return {
          oneOf: opts.map((o) => zodToJsonSchema(o)),
          discriminator: { propertyName: def.discriminator },
        };
      }
      return { anyOf: opts.map((o) => zodToJsonSchema(o)) };
    }
    case 'unknown':
    case 'any':
    default:
      return {};
  }
}

function toOpenApiPath(pathTemplate: string): string {
  return pathTemplate.replace(/:([A-Za-z0-9_]+)/g, '{$1}');
}

function extractQueryParams(schema: z.ZodTypeAny): Array<Record<string, unknown>> {
  const json = zodToJsonSchema(schema);
  const props = (json.properties ?? {}) as Record<string, JsonSchema>;
  const reqSet = new Set(Array.isArray(json.required) ? (json.required as string[]) : []);
  return Object.entries(props).map(([name, propSchema]) => ({
    name,
    in: 'query',
    required: reqSet.has(name),
    schema: propSchema,
  }));
}

function extractPathParams(schema: z.ZodTypeAny): Array<Record<string, unknown>> {
  const json = zodToJsonSchema(schema);
  const props = (json.properties ?? {}) as Record<string, JsonSchema>;
  return Object.entries(props).map(([name, propSchema]) => ({
    name,
    in: 'path',
    required: true,
    schema: propSchema,
  }));
}

export function buildOpenApiDocument(options: {
  title?: string;
  version?: string;
  serverUrl?: string;
} = {}): Record<string, unknown> {
  const paths: Record<string, Record<string, unknown>> = {};

  for (const [operationId, contract] of Object.entries(API_CONTRACTS)) {
    const openApiPath = toOpenApiPath(contract.path);
    const methodKey = contract.method.toLowerCase();
    paths[openApiPath] ??= {};

    const parameters: Array<Record<string, unknown>> = [
      ...(contract.params ? extractPathParams(contract.params) : []),
      ...(contract.query ? extractQueryParams(contract.query) : []),
    ];

    const responses: Record<string, unknown> = {};
    for (const [statusStr, respSchema] of Object.entries(contract.responses)) {
      responses[statusStr] = {
        description: `HTTP ${statusStr}`,
        content: {
          'application/json': {
            schema: zodToJsonSchema(respSchema),
          },
        },
      };
    }

    const security =
      contract.auth === 'public'
        ? []
        : contract.auth === 'api_key'
          ? [{ apiKeyAuth: [] }]
          : [{ bearerAuth: [] }, { cookieAuth: [] }];

    const op: Record<string, unknown> = {
      operationId,
      summary: contract.summary,
      tags: [contract.tag],
      security,
      responses,
    };
    if (parameters.length > 0) {
      op.parameters = parameters;
    }
    if (contract.body) {
      op.requestBody = {
        required: true,
        content: {
          'application/json': {
            schema: zodToJsonSchema(contract.body),
          },
        },
      };
    }

    paths[openApiPath]![methodKey] = op;
  }

  return {
    openapi: '3.1.0',
    info: {
      title: options.title ?? 'Glassgate Control Plane API',
      version: options.version ?? '0.2.0',
      license: {
        name: 'AGPL-3.0-only',
        identifier: 'AGPL-3.0-only',
      },
    },
    ...(options.serverUrl ? { servers: [{ url: options.serverUrl }] } : {}),
    paths,
    components: {
      securitySchemes: {
        bearerAuth: {
          type: 'http',
          scheme: 'bearer',
        },
        cookieAuth: {
          type: 'apiKey',
          in: 'cookie',
          name: 'glassgate_session',
        },
        apiKeyAuth: {
          type: 'http',
          scheme: 'bearer',
          description: 'Scoped workspace firewall API key (gg_fw_...)',
        },
      },
      schemas: {
        ApiError: zodToJsonSchema(ApiErrorSchema),
      },
    },
  };
}
