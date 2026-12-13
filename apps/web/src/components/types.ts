export type CockpitScope = 'global' | 'workspace';

export type NavTab =
  | 'overview'
  | 'approvals'
  | 'activity'
  | 'agents'
  | 'events'
  | 'profiles'
  | 'firewall'
  | 'connections'
  | 'memory'
  | 'skills'
  | 'devices'
  | 'people'
  | 'profile'
  | 'settings';

export interface FlaggedToolFinding {
  severity?: string;
  code?: string;
  detail?: string;
}

export interface FlaggedToolItem {
  id: string;
  connection_id?: string | null;
  workspace_id?: string;
  workspace_name?: string;
  name: string;
  description?: string | null;
  provider: string;
  connection_name?: string | null;
  base_url?: string | null;
  server_metadata?: {
    websiteUrl?: string;
    iconUrl?: string;
  } | null;
  firewall_status: string;
  firewall_findings?: FlaggedToolFinding[] | null;
}

export interface Workspace {
  id: string;
  slug: string;
  name: string;
  profile?: 'personal' | 'work' | 'sandbox';
  safety_ceiling?: 'none' | 'ask_writes' | 'read_only';
  policy_proposals_enabled?: boolean;
  suspended: boolean;
  retention_days: number;
  role?: string;
}

export interface WorkspaceOverviewSummary extends Workspace {
  activeConnections: Array<{
    id: string;
    provider: string;
    display_name: string;
    tool_count?: number;
  }>;
  connectionsCount: number;
  profilesCount: number;
  pendingApprovalsCount: number;
  memoriesCount: number;
  skillsCount: number;
  devicesCount: number;
  membersCount: number;
  standaloneAgentsCount: number;
}

export interface WorkspaceMember {
  user_id: string;
  email: string;
  display_name: string;
  role: 'owner' | 'approver' | 'member' | string;
  created_at?: string;
}

export interface WorkspaceInvite {
  id: string;
  invited_email: string | null;
  label: string | null;
  role: 'owner' | 'approver' | 'member' | string;
  require_email_match: boolean;
  has_verification_code: boolean;
  expires_at: string;
  consumed_at: string | null;
  revoked_at: string | null;
  created_at: string;
}

export interface PasskeySummary {
  id: string;
  label: string;
  transports: string[];
  createdAt: string;
}

export interface SecurityState {
  securityEpoch: number;
  lockedDown: boolean;
  reason: string | null;
}

export type MemoryVaultAccess = 'ask_read' | 'read' | 'propose' | 'write';
export type MemoryType = 'working' | 'core' | 'semantic' | 'episodic';
export type MemoryVaultArchetype = 'general' | 'personal' | 'project' | 'scratchpad' | 'reference';
export type MemoryVaultVisibility = 'workspace_shared' | 'personal_private' | 'agent_private';

export interface MemoryVaultPolicyConfig {
  enabledTypes: Array<'working' | 'core' | 'semantic' | 'episodic' | 'graph'>;
  defaultTtlDays: {
    working: number | null;
    episodic: number | null;
    semantic: number | null;
    core: number | null;
    sourceChunks: number | null;
  };
  consolidationMode: 'off' | 'heuristic' | 'llm_assisted';
  taintedWritePolicy: 'quarantine_working' | 'propose_flagged' | 'block';
  autoCompileBriefings: boolean;
  coreTokenCap: number;
}

export interface MemoryVaultRoute {
  vaultId: string;
  access: MemoryVaultAccess;
}

export interface MemoryRoutingRule {
  mode: 'all' | 'selected' | 'none';
  vaults: MemoryVaultRoute[];
  defaultWriteVaultId?: string | null;
}

export interface MemoryVaultItem {
  id: string;
  workspace_id: string;
  slug: string;
  name: string;
  description: string;
  stateless: boolean;
  is_default: boolean;
  visibility_scope?: MemoryVaultVisibility;
  archetype?: MemoryVaultArchetype;
  policy_config?: MemoryVaultPolicyConfig;
  memory_count: number;
  pending_count: number;
  open_conflicts_count?: number;
  created_at: string;
  updated_at: string;
}

export interface MemoryConflictItem {
  id: string;
  vaultId: string;
  conflictKind: 'contradiction' | 'stale_cascade' | 'near_duplicate' | 'low_utility_prune' | 'skill_promotion';
  existingMemoryId: string;
  existingTitle: string;
  existingContent: string;
  existingUpdatedAt: string;
  candidateMemoryId: string | null;
  candidateTitle: string | null;
  candidateContent: string | null;
  candidateUpdatedAt: string | null;
  similarityScore: number;
  explanation: string;
  suggestedAction: 'supersede' | 'merge' | 'coexist' | 'archive' | 'promote_skill';
  status: string;
  createdAt: string;
}

export interface MemoryGraphData {
  entities: Array<{
    id: string;
    vaultId: string;
    canonicalName: string;
    entityType: string;
    aliases: string[];
    mentionCount: number;
  }>;
  relations: Array<{
    id: string;
    sourceEntityId: string;
    sourceName: string;
    targetEntityId: string;
    targetName: string;
    relationType: string;
    factSummary: string;
    confidence: number;
    validFrom: string;
    validUntil: string | null;
  }>;
}

export interface MemoryBriefingItem {
  id: string;
  vaultId: string;
  briefingKind: string;
  subjectKey: string;
  title: string;
  contentMarkdown: string;
  citedMemoryIds: string[];
  tokenCount: number;
  revision: number;
  compiledAt: string;
}

export interface MemoryInferenceStatus {
  health: {
    embeddings: { configured: boolean; disabled: boolean; model: string | null; healthy: boolean; dimensions: number | null };
    reranker: { configured: boolean; disabled: boolean; model: string | null; healthy: boolean };
  };
  stats: {
    total_confirmed: number;
    embedded_count: number;
    graph_entities: number;
    graph_relations: number;
  };
}

export interface RecallExplainView {
  matchedTiers: string[];
  signals: {
    rrfScore: number;
    ftsRank: number | null;
    bm25Score: number;
    vectorSimilarity: number | null;
    rerankScore: number | null;
    graphHops: number | null;
    entityMatches: string[];
    freshnessStrength: number;
    temporalFit: number;
    utilityMultiplier: number;
    confidence: number;
  };
  graphPath?: Array<{ from: string; relation: string; to: string }>;
  validity: {
    validFrom: string;
    validUntil: string | null;
    isCurrent: boolean;
    supersededById: string | null;
  };
  provenance: {
    sourceOrigin: string;
    sourceRef: string | null;
    commitSha?: string;
    prUrl?: string;
    sessionId?: string;
    agentId?: string;
  };
}

export type GrantMode =
  | 'once'
  | 'lease_calls_5'
  | 'lease_15m'
  | 'lease_1h'
  | 'agent_always'
  | 'profile_always'
  | 'tool_always'
  | 'trust_connection';

export interface FirewallConnectionBoundary {
  id: string;
  provider: string;
  displayName: string;
  baseUrl?: string | null;
  serverMetadata?: { websiteUrl?: string; iconUrl?: string } | null;
  defaultBoundary: 'private' | 'external';
  effectiveBoundary: 'private' | 'external';
  userOverride: 'private' | 'external' | null;
  lockedHighImpact: boolean;
  provenance: 'glassgate_verified' | 'organization_pack' | 'owner_override' | 'unknown';
  verifiedEndpoint: boolean;
  mixedSummary: string | null;
}

export interface AgentPermissionRuleItem {
  id: string;
  workspace_id?: string;
  agent_id: string;
  target_kind: 'connection' | 'tool' | 'memory_vault';
  target_id: string;
  access_mode: 'read' | 'propose' | 'write';
  effect: 'allow' | 'deny';
  duration_kind: 'lease' | 'persistent';
  remaining_uses?: number | null;
  security_epoch: number | string;
  source_approval_id?: string | null;
  expires_at?: string | null;
  revoked_at?: string | null;
  created_at: string;
}

export interface ApprovalGrantPolicy {
  category:
    | 'gated_read'
    | 'access_request_read'
    | 'access_request_write'
    | 'write_mutation'
    | 'firewall_flagged'
    | 'diagnostic';
  permittedGrantModes: GrantMode[];
  defaultGrantMode: GrantMode;
  recoverableWhenExpired: boolean;
  targetKind: 'connection' | 'tool' | 'memory_vault';
  defaultTargetId: string;
  accessMode: 'read' | 'propose' | 'write';
  provider?: string;
  connectionId?: string;
  toolName?: string;
}

export interface AgentItem {
  id: string;
  name: string;
  client_type: string;
  attribution_confidence: string;
  preset: string;
  profile_id?: string | null;
  profile_name?: string | null;
  memory_routing?: MemoryRoutingRule | null;
  allow_access_requests?: boolean;
  status: string;
  allowed_scopes: string[];
  permission_rules?: AgentPermissionRuleItem[];
  binding_enabled?: boolean | null;
  last_seen_at: string | null;
  expiry_disabled?: boolean;
  expires_at?: string | null;
  created_at?: string;
  workspace_id?: string;
  workspace_name?: string;
  workspace_slug?: string;
}

export interface HarnessBindingItem {
  id: string;
  workspace_id: string;
  workspace_name: string;
  harness_id: string;
  agent_id: string;
  profile_id: string | null;
  profile_name: string | null;
  preset: 'read-only' | 'balanced' | 'custom';
  allowed_scopes: string[];
  memory_routing?: MemoryRoutingRule | null;
  allow_access_requests?: boolean;
  permission_rules?: AgentPermissionRuleItem[];
  enabled: boolean;
}

export interface HarnessItem {
  id: string;
  name: string;
  client_type: string;
  routing_mode: 'follow_user' | 'pinned' | 'hard_pinned';
  active_workspace_id: string | null;
  effective_workspace_id: string | null;
  effective_workspace_name: string | null;
  effective_binding: HarnessBindingItem | null;
  context_epoch: number;
  status: string;
  last_seen_at: string | null;
  expiry_disabled?: boolean;
  expires_at?: string | null;
  revoked_at: string | null;
  created_at: string;
  bindings: HarnessBindingItem[];
}

export interface ConnectionItem {
  id: string;
  app_id?: string | null;
  app_key?: string | null;
  app_display_name?: string | null;
  provider: string;
  display_name: string;
  status: string;
  base_url?: string | null;
  allowed_scopes: string[];
  allowed_resources: string[];
  upstream_revocation_status: string;
  credential_ref_id?: string | null;
  credential_kind: string | null;
  alias: string | null;
  allowed_hosts?: string[];
  tool_count?: number;
  flagged_tool_count?: number;
  resource_count?: number;
  prompt_count?: number;
  server_metadata?: {
    serverName?: string;
    title?: string;
    version?: string;
    websiteUrl?: string;
    iconUrl?: string;
    accountEmail?: string;
    accountName?: string;
    accountHandle?: string;
  };
  created_at?: string;
}

export interface WorkspaceToolItem {
  id: string;
  connection_id: string;
  name: string;
  raw_name: string;
  description: string | null;
  access_mode: 'read' | 'write';
  provider: string;
  connection_name: string;
  metadata?: {
    title?: string;
    annotations?: Record<string, unknown>;
    _meta?: Record<string, unknown>;
  };
}

export interface ApprovalItem {
  id: string;
  workspace_id?: string;
  workspace_name?: string;
  workspace_slug?: string;
  invocation_id: string;
  subject_id?: string;
  agent_name?: string | null;
  agent_client_type?: string | null;
  profile_id?: string | null;
  profile_name?: string | null;
  profile_agents_count?: number;
  action: string;
  resource_summary: string;
  destination: string;
  key_fingerprint: string | null;
  operation_digest: string;
  policy_revision: number;
  security_epoch: number;
  status: string;
  grant_mode?: GrantMode;
  grant_scope?: string | null;
  grant_policy?: ApprovalGrantPolicy;
  trusted_facts: Record<string, unknown>;
  agent_reported_reason: string | null;
  expires_at: string;
  decided_at?: string | null;
  created_at: string;
}

export interface ReceiptItem {
  id: string;
  workspace_id?: string;
  workspace_name?: string;
  workspace_slug?: string;
  agent_id?: string | null;
  agent_name?: string | null;
  agent_client_type?: string | null;
  agent_profile_id?: string | null;
  agent_profile_name?: string | null;
  agent_preset?: string | null;
  adapter: string;
  action: string;
  stage: string;
  plain_summary: string;
  agent_reported_reason: string | null;
  coverage_mode: string;
  policy_revision: number;
  destination: string;
  result_status: string;
  trace_id: string;
  created_at: string;
  resources: Array<{
    resourceType: string;
    resourceId: string;
    displayLabel: string;
    accessKind: string;
  }>;
  firewall_meta?: {
    stage: string;
    outcome: string;
    provider: string;
    model: string;
    hook_id: string | null;
    score: number | null;
    latency_ms: number;
    tokens_evaluated: number;
    zdr: boolean;
  };
}

export interface MemoryItem {
  id: string;
  vault_id?: string | null;
  vault_name?: string | null;
  scope: string;
  memory_type?: MemoryType;
  block_key?: string | null;
  session_key?: string | null;
  source_chunk_id?: string | null;
  category: string;
  classification: string;
  trust_status: string;
  source_origin: string;
  source_ref?: string | null;
  title: string;
  content: string;
  entities?: string[];
  pinned?: boolean;
  recall_count?: number;
  helpful_count?: number;
  unhelpful_count?: number;
  confidence?: number;
  last_recalled_at?: string | null;
  supersedes_id?: string | null;
  superseded_by_id?: string | null;
  valid_from?: string | null;
  valid_until?: string | null;
  event_date?: string | null;
  taint_flags?: string[];
  provenance?: Record<string, unknown>;
  expires_at?: string | null;
  revision: number;
  contains_secret_warning: boolean;
  created_at?: string;
  updated_at?: string;
}

export interface MemoryEntitySummary {
  entity: string;
  count: number;
  categories: string[];
  memoryIds: string[];
}

export interface SkillItem {
  id: string;
  slug: string;
  name: string;
  description: string;
  current_version_hash: string;
  assigned_agent_ids?: string[];
  skill_markdown: string;
  updated_at?: string;
}

export type HandoffMode = 'off' | 'receive_only' | 'ask_first' | 'allow';

export interface HandoffRoutingRule {
  mode: HandoffMode;
  allowSameProfile: boolean;
  allowBroadcast: boolean;
}

export interface HandoffRouteItem {
  id: string;
  workspaceId?: string;
  sourceKind: 'agent' | 'profile';
  sourceId: string;
  sourceName: string;
  sourceClientType?: string | null;
  sourceProfileName?: string | null;
  targetKind: 'agent' | 'profile';
  targetId: string;
  targetName: string;
  targetClientType?: string | null;
  targetProfileName?: string | null;
  effect: 'allow' | 'ask' | 'deny';
  allowEscalation: boolean;
  isEscalation: boolean;
  escalationReasons: string[];
  createdAt: string;
  updatedAt: string;
}

export interface HandoffPermissionsPayload {
  safetyCeiling: 'none' | 'ask_writes' | 'read_only';
  profiles: Array<{
    id: string;
    name: string;
    description: string;
    basePreset: 'read-only' | 'balanced' | 'custom';
    handoffRouting: HandoffRoutingRule;
    agentCount: number;
  }>;
  agents: Array<{
    agentId: string;
    name: string;
    clientType: string;
    preset: string;
    profileId: string | null;
    profileName: string | null;
    handoffMode: HandoffMode;
  }>;
  routes: HandoffRouteItem[];
}

export interface PermissionProfileItem {
  id: string;
  workspace_id: string;
  name: string;
  description: string;
  base_preset: 'read-only' | 'balanced' | 'custom';
  allowed_scopes: string[];
  account_grants?: Array<{ connectionId: string; accessMode: string }>;
  memory_routing?: MemoryRoutingRule | null;
  handoff_routing?: HandoffRoutingRule | null;
  allow_access_requests?: boolean;
  created_at?: string;
  updated_at?: string;
}

export interface DeviceItem {
  id: string;
  user_device_id?: string | null;
  name: string;
  platform: string;
  status: string;
  capabilities?: string[];
  fingerprint: string | null;
  purpose: string | null;
  algorithm: string | null;
  has_push?: boolean;
  last_seen_at: string | null;
}

export interface UserDeviceBindingItem {
  id: string;
  workspace_id: string;
  workspace_name: string;
  user_device_id: string;
  device_id: string;
  enabled: boolean;
  device_status: string;
  has_push: boolean;
}

export interface UserDeviceItem {
  id: string;
  name: string;
  platform: 'ios' | 'macos' | string;
  status: 'active' | 'revoked' | string;
  assign_mode: 'all_spaces' | 'selected';
  capabilities: string[];
  purpose: string;
  algorithm: string;
  fingerprint: string;
  has_push: boolean;
  apns_environment: string | null;
  last_seen_at: string | null;
  revoked_at: string | null;
  created_at: string;
  bindings: UserDeviceBindingItem[];
}

export interface PolicyRule {
  id: string;
  action: string;
  effect: 'allow' | 'require_approval' | 'deny';
  description?: string;
  subject?: { anyAgent?: boolean; agentIds?: string[] };
  constraints?: Record<string, unknown>;
}

export interface PolicyRecord {
  id: string;
  name: string;
  current_revision: number;
  rules: PolicyRule[];
  created_at: string;
}

export type PushDeliveryMode = 'off' | 'relay' | 'direct_apns';

export interface InstancePushSettings {
  isInstanceOwner: boolean;
  hostedMode: boolean;
  effectiveMode: PushDeliveryMode;
  pushConfigured: boolean;
  canConfigure: boolean;
  mode?: PushDeliveryMode;
  managedByEnv?: boolean;
  relayPreset?: 'official' | 'custom';
  relayUrl?: string;
  defaultRelayUrl?: string;
  relayHost?: string | null;
  relayAuthMode?: 'ed25519_pop' | 'static_bearer';
  relayInstanceId?: string | null;
  hasRelayCredentials?: boolean;
  relayCertExpiresAt?: string | null;
  directApnsEnvReady?: boolean;
  apnsBundleId?: string;
  apnsSandboxDefault?: boolean;
  stepUpVerified?: boolean;
  updatedAt?: string | null;
}

export interface PushRelayCheckResult {
  reachable: boolean;
  latencyMs: number;
  protocolVersion?: number;
  authMode?: string;
  bundleId?: string;
  environments?: string[];
  version?: string;
  commitSha?: string;
  registrationPaused?: boolean;
  forwardingPaused?: boolean;
  error?: string;
}

export interface EventSubscriptionItem {
  id: string;
  subscriptionId: string;
  label: string | null;
  principalKind: string;
  principalId: string;
  agentId: string | null;
  agentName: string | null;
  targetKind: 'mcp_webhook' | 'grok_bot_webhook' | string;
  eventName: string;
  arguments: Record<string, unknown>;
  callbackHost: string;
  callbackUrlRedacted: string;
  opaqueWake: boolean;
  maxWakesPerWindow: number;
  responseLevel: 'observe' | 'prepare' | 'ask_first' | 'act' | string;
  debounceMs: number;
  dailyBudget: number;
  heldCount: number;
  deliveredTodayCount: number;
  status: 'active' | 'suspended' | 'revoked' | 'expired' | string;
  expiresAt: string | null;
  lastDeliveredAt: string | null;
  lastErrorCode: string | null;
  consecutiveFailures: number;
  createdAt: string;
  updatedAt: string;
}

export interface HeldDeliveryItem {
  id: string;
  subscriptionPk: string;
  subscriptionId: string;
  subscriptionLabel: string | null;
  callbackHost: string;
  targetKind: string;
  eventId: string;
  eventName: string;
  topic: string | null;
  summary: string | null;
  reason: string;
  createdAt: string;
}

export interface BusAgentStatusItem {
  agentId: string;
  name: string;
  clientType: string;
  preset: string;
  profileId?: string | null;
  profileName?: string | null;
  handoffMode?: HandoffMode;
  status: string;
  lastSeenAt: string | null;
  waitingInInbox: boolean;
  liveSseConnected?: boolean;
  activeWebhookSubscriptions: number;
  pickupMode?: 'off' | 'auto_wake' | 'live_wait' | 'on_next_turn';
}

export interface BusEventItem {
  seq: string;
  eventId: string;
  eventName: string;
  topic: string | null;
  senderKind: 'agent' | 'human_overseer' | 'system' | string;
  publisherAgentId: string | null;
  publisherAgentName: string | null;
  targetAgentId: string | null;
  targetAgentName: string | null;
  threadId: string | null;
  onceKey: string | null;
  hopCount: number;
  hops: string[];
  tainted: boolean;
  approvalStatus?: 'approved' | 'pending_approval' | 'rejected';
  approvalReason?: string | null;
  reviewedAt?: string | null;
  data: Record<string, unknown>;
  timestamp: string;
}
