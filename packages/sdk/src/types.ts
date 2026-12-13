export interface GlassgateClientOptions {
  /** Base URL of your Glassgate API or dedicated MCP origin (e.g. https://glassgate.example.com). */
  baseUrl: string;
  /** Scoped Glassgate agent or OAuth Bearer token (`gg_at_...`). */
  token: string;
  /** Optional explicit MCP path override (defaults to `/mcp` unless `baseUrl` already ends with `/mcp`). */
  mcpPath?: string;
  /** Optional workspace ID for workspace-pinned endpoints (`/w/:workspaceId/mcp`). */
  workspaceId?: string;
  /** Optional custom fetch implementation (for testing or custom runtimes). */
  fetchImpl?: typeof fetch;
  /** Optional tool exposure mode hint (`router` | `direct`). */
  toolMode?: 'router' | 'direct';
}

export interface GlassgateContext {
  harness: {
    id: string;
    name: string;
    clientType: string;
    routingMode: string;
  };
  workspace: {
    id: string;
    name: string;
  };
  profile: {
    id: string | null;
    name: string | null;
    preset: string;
  };
  capabilities: Record<string, boolean>;
  unreadInboxCount?: number;
  connectedServices: Array<{
    connectionId: string;
    appKey?: string;
    provider: string;
    displayName: string;
    toolsCount: number;
  }>;
  availableFederatedToolsCount: number;
  [key: string]: unknown;
}

export interface GlassgateSearchResult {
  workspace: string;
  capabilities: Array<{
    capability: string;
    service: string;
    provider: string;
    tool: string;
    accessMode: 'read' | 'write';
    description?: string;
    hasFullSchema?: boolean;
    inputSchema?: Record<string, unknown>;
  }>;
  totalAvailableTools: number;
  totalMatched: number;
  hasMore: boolean;
  [key: string]: unknown;
}

export interface GlassgateExecuteApprovalRequired {
  status: 'approval_required';
  requestId: string;
  approvalId?: string;
  expiresIn?: number;
  message?: string;
  [key: string]: unknown;
}

export interface GlassgateExecuteCompleted {
  status?: 'succeeded' | 'completed' | string;
  capability?: string;
  output?: unknown;
  result?: unknown;
  [key: string]: unknown;
}

export type GlassgateExecuteResult = GlassgateExecuteApprovalRequired | GlassgateExecuteCompleted;

export interface GlassgateApprovalResult {
  approved: boolean;
  status: 'approved' | 'executed' | 'completed' | 'denied' | 'expired' | 'pending' | string;
  requestId: string;
  result?: unknown;
  raw: Record<string, unknown>;
}

export interface GlassgateToolSpec {
  name: string;
  description: string;
  parameters: Record<string, unknown>;
  invoke(args: Record<string, unknown>): Promise<unknown>;
}

export interface GlassgateRemoteMcpConfig {
  type: 'mcp';
  server_url: string;
  server_label: string;
  server_description?: string;
  authorization: string;
  allowed_tools?: string[];
  headers?: Record<string, string>;
}

export interface GlassgateEventDefinition {
  name: string;
  description: string;
  delivery: Array<'webhook' | 'push' | 'poll'>;
  inputSchema: Record<string, unknown>;
  payloadSchema: Record<string, unknown>;
}

export interface GlassgateEventOccurrence {
  eventId: string;
  name: string;
  timestamp: string;
  data: Record<string, unknown>;
  cursor?: string | null;
}

export interface GlassgatePollResult {
  events: GlassgateEventOccurrence[];
  cursor: string | null;
  truncated: boolean;
  hasMore: boolean;
  nextPollMs: number;
}

export interface GlassgateEventSubscriptionHandle {
  /** Stop listening cleanly and abort any open stream/poll timer. */
  close(): void;
  /** Latest safe-to-persist cursor observed by this listener. */
  getCursor(): string | null;
}

export interface GlassgateBusPublishInput {
  topic: string;
  summary: string;
  data?: Record<string, unknown>;
  targetAgentId?: string;
  threadId?: string;
  correlationId?: string;
  /** Optional idempotency key so retried publishes deduplicate without emitting duplicate events. */
  once?: string;
  hopCount?: number;
  ttlSeconds?: number;
}

export interface GlassgateBusPublishResult {
  status: 'published' | 'echo_suppressed' | 'deduplicated';
  eventId: string;
  seq: string;
  topic: string;
  threadId: string;
  threadUri: string;
  hopCount?: number;
  hops?: string[];
  tainted: boolean;
  deliveriesQueued: number;
  deliveriesHeld?: number;
  suppressedActiveWaiters?: number;
  timestamp: string;
}

export interface GlassgateInboxItem {
  eventId: string;
  seq: string;
  topic: string | null;
  senderKind?: 'agent' | 'human_overseer' | 'system' | string;
  fromAgentId: string | null;
  targetAgentId: string | null;
  threadId: string | null;
  threadUri: string | null;
  hopCount: number;
  hops?: string[];
  tainted: boolean;
  acked: boolean;
  timestamp: string;
  data: Record<string, unknown>;
}

export interface GlassgateInboxResult {
  items: GlassgateInboxItem[];
  nextCursor: string;
  hadTaintedEvent: boolean;
  waitedMs?: number;
}

export interface GlassgateBusAgent {
  agentId: string;
  name: string;
  clientType: string;
  preset: string;
  status: string;
  lastSeenAt: string | null;
  waitingInInbox: boolean;
  activeWebhookSubscriptions: number;
}

export interface GlassgateBusAgentsResult {
  selfAgentId: string;
  agents: GlassgateBusAgent[];
}

export interface GlassgateBusThread {
  threadId: string;
  entries: Array<{
    eventId: string;
    seq: string;
    topic: string | null;
    senderKind?: 'agent' | 'human_overseer' | 'system' | string;
    fromAgentId: string | null;
    targetAgentId: string | null;
    hopCount: number;
    hops?: string[];
    tainted: boolean;
    timestamp: string;
    data: Record<string, unknown>;
  }>;
  hadTaintedEvent: boolean;
}
