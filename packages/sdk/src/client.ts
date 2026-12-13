import {
  ApprovalDeniedError,
  ApprovalExpiredError,
  FirewallBlockedError,
  GlassgateError,
  LockdownError,
  PolicyDeniedError,
  UnauthorizedError,
} from './errors.js';
import type {
  GlassgateApprovalResult,
  GlassgateBusAgentsResult,
  GlassgateBusPublishInput,
  GlassgateBusPublishResult,
  GlassgateBusThread,
  GlassgateClientOptions,
  GlassgateContext,
  GlassgateEventDefinition,
  GlassgateEventOccurrence,
  GlassgateEventSubscriptionHandle,
  GlassgateExecuteResult,
  GlassgateInboxResult,
  GlassgatePollResult,
  GlassgateRemoteMcpConfig,
  GlassgateSearchResult,
  GlassgateToolSpec,
} from './types.js';

interface JsonRpcResponse {
  jsonrpc?: string;
  id?: unknown;
  result?: unknown;
  error?: { code?: number; message?: string; data?: unknown };
}

function parseSseJsonRpc(raw: string): JsonRpcResponse {
  let lastParsed: JsonRpcResponse | null = null;
  for (const line of raw.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed.startsWith('data:')) continue;
    const data = trimmed.slice(5).trim();
    if (!data || data === '[DONE]') continue;
    try {
      const obj = JSON.parse(data) as JsonRpcResponse;
      if (obj && typeof obj === 'object' && ('result' in obj || 'error' in obj)) {
        lastParsed = obj;
      }
    } catch {
      // ignore non-JSON SSE frames
    }
  }
  if (!lastParsed) {
    throw new GlassgateError('INVALID_RESPONSE', 'No JSON-RPC payload found in SSE response');
  }
  return lastParsed;
}

function extractMcpToolPayload(toolResult: unknown): Record<string, unknown> {
  const obj = toolResult as {
    isError?: boolean;
    content?: Array<{ type?: string; text?: string }>;
  };
  const firstText = obj?.content?.find((c) => typeof c.text === 'string')?.text ?? '';
  let parsed: Record<string, unknown> = {};
  if (firstText) {
    try {
      const json = JSON.parse(firstText) as unknown;
      if (json && typeof json === 'object' && !Array.isArray(json)) {
        parsed = json as Record<string, unknown>;
      } else {
        parsed = { output: json };
      }
    } catch {
      parsed = { text: firstText };
    }
  }

  if (obj?.isError) {
    const errCode = String(parsed.error ?? parsed.code ?? 'TOOL_ERROR');
    const reasonCode = typeof parsed.reasonCode === 'string' ? parsed.reasonCode : undefined;
    const message = String(parsed.message ?? parsed.text ?? firstText ?? 'Glassgate tool call failed');

    if (reasonCode === 'LOCKDOWN_ACTIVE' || reasonCode === 'WORKSPACE_SUSPENDED' || errCode === 'LOCKDOWN_ACTIVE') {
      throw new LockdownError(message, parsed);
    }
    if (errCode === 'BLOCKED_BY_FIREWALL' || errCode.startsWith('FIREWALL_')) {
      throw new FirewallBlockedError(message, parsed);
    }
    if (
      errCode === 'POLICY_DENIED' ||
      errCode === 'APP_DISABLED_FOR_AGENT' ||
      errCode === 'APP_READ_ONLY_FOR_AGENT' ||
      errCode === 'READ_ONLY_PRESET' ||
      reasonCode === 'EXPLICIT_DENY' ||
      reasonCode === 'DEFAULT_DENY' ||
      reasonCode === 'SAFETY_CEILING_EXCEEDED'
    ) {
      throw new PolicyDeniedError(message, reasonCode ?? errCode, parsed);
    }
    throw new GlassgateError(errCode, message, { details: parsed });
  }

  return parsed;
}

export class Glassgate {
  readonly mcpUrl: string;
  private readonly token: string;
  private readonly fetchImpl: typeof fetch;
  private readonly defaultToolMode?: 'router' | 'direct';
  private nextRpcId = 1;

  constructor(options: GlassgateClientOptions) {
    if (!options.baseUrl) throw new Error('Glassgate baseUrl is required');
    if (!options.token) throw new Error('Glassgate token is required');
    const cleanBase = options.baseUrl.replace(/\/+$/, '');
    if (options.mcpPath) {
      const cleanPath = options.mcpPath.startsWith('/') ? options.mcpPath : `/${options.mcpPath}`;
      this.mcpUrl = `${cleanBase}${cleanPath}`;
    } else if (cleanBase.endsWith('/mcp')) {
      this.mcpUrl = cleanBase;
    } else if (options.workspaceId) {
      this.mcpUrl = `${cleanBase}/w/${encodeURIComponent(options.workspaceId)}/mcp`;
    } else {
      this.mcpUrl = `${cleanBase}/mcp`;
    }
    this.token = options.token;
    this.fetchImpl = options.fetchImpl ?? globalThis.fetch;
    this.defaultToolMode = options.toolMode;
  }

  private buildHeaders(extra?: Record<string, string>): Record<string, string> {
    return {
      'Content-Type': 'application/json',
      Accept: 'application/json, text/event-stream',
      Authorization: `Bearer ${this.token}`,
      'MCP-Protocol-Version': '2026-07-28',
      ...(this.defaultToolMode ? { 'X-Glassgate-Tool-Mode': this.defaultToolMode } : {}),
      ...extra,
    };
  }

  async rpc<T = Record<string, unknown>>(
    method: string,
    params: Record<string, unknown> = {},
    options?: { signal?: AbortSignal; headers?: Record<string, string> },
  ): Promise<T> {
    const id = this.nextRpcId++;
    const res = await this.fetchImpl(this.mcpUrl, {
      method: 'POST',
      headers: this.buildHeaders({
        'Mcp-Method': method,
        ...(typeof params.name === 'string' ? { 'Mcp-Name': params.name } : {}),
        ...options?.headers,
      }),
      body: JSON.stringify({
        jsonrpc: '2.0',
        id,
        method,
        params,
      }),
      ...(options?.signal ? { signal: options.signal } : {}),
    });

    if (res.status === 401) {
      const body = await res.text().catch(() => '');
      throw new UnauthorizedError(body || 'Unauthorized Glassgate token');
    }
    if (res.status === 403) {
      const body = await res.text().catch(() => '');
      if (body.includes('LOCKDOWN')) throw new LockdownError(body);
      throw new PolicyDeniedError(body || 'Forbidden by Glassgate policy');
    }
    if (!res.ok) {
      const body = await res.text().catch(() => '');
      throw new GlassgateError(`HTTP_${res.status}`, body || `Glassgate HTTP ${res.status}`, { status: res.status });
    }

    const ct = res.headers.get('content-type') ?? '';
    const text = await res.text();
    const payload = ct.includes('text/event-stream') ? parseSseJsonRpc(text) : (JSON.parse(text) as JsonRpcResponse);

    if (payload.error) {
      const code = payload.error.code ?? -32000;
      const msg = payload.error.message ?? 'Glassgate RPC error';
      if (code === -32012 || code === -32024) {
        throw new PolicyDeniedError(msg, String(code), payload.error.data);
      }
      throw new GlassgateError(`RPC_${code}`, msg, { details: payload.error.data });
    }

    return payload.result as T;
  }

  async callTool<T = Record<string, unknown>>(
    name: string,
    args: Record<string, unknown> = {},
    options?: { signal?: AbortSignal },
  ): Promise<T> {
    const raw = await this.rpc('tools/call', { name, arguments: args }, options);
    return extractMcpToolPayload(raw) as T;
  }

  /** 1. Inspect active workspace, Security Profile, connected apps, and unread Agent Bus inbox count. */
  async context(options?: { includeCoreMemory?: boolean; tokenBudget?: number }): Promise<GlassgateContext> {
    return this.callTool<GlassgateContext>('glassgate_context', {
      ...(options?.includeCoreMemory !== undefined ? { includeCoreMemory: options.includeCoreMemory } : {}),
      ...(options?.tokenBudget !== undefined ? { tokenBudget: options.tokenBudget } : {}),
    });
  }

  /** 2. Search connected app capabilities by natural-language intent. */
  async search(
    query: string,
    options?: { includeSchemas?: boolean; limit?: number; includeContext?: boolean },
  ): Promise<GlassgateSearchResult> {
    return this.callTool<GlassgateSearchResult>('search_capabilities', {
      query,
      includeSchemas: options?.includeSchemas ?? true,
      limit: options?.limit ?? 10,
      includeContext: options?.includeContext ?? false,
    });
  }

  /** 3. Execute a single capability through Glassgate policy, firewall, and approval checks. */
  async execute(input: {
    capability: string;
    args?: Record<string, unknown>;
    reason?: string;
  }): Promise<GlassgateExecuteResult> {
    return this.callTool<GlassgateExecuteResult>('execute_capability', {
      capability: input.capability,
      args: input.args ?? {},
      ...(input.reason ? { reason: input.reason } : {}),
    });
  }

  /** Execute up to 8 independent capabilities in parallel via the Glassgate router. */
  async executeBatch(
    calls: Array<{ capability: string; args?: Record<string, unknown>; reason?: string }>,
  ): Promise<Record<string, unknown>> {
    return this.callTool('execute_capability', {
      calls: calls.map((c) => ({
        capability: c.capability,
        args: c.args ?? {},
        ...(c.reason ? { reason: c.reason } : {}),
      })),
    });
  }

  /** Check current status for a pending approval requestId. */
  async approvalStatus(requestId: string): Promise<Record<string, unknown>> {
    return this.callTool('approval_status', { requestId });
  }

  /**
   * 4. Turn a pending `approval_required` write into a single `await`.
   * Watches `glassgate.approval.resolved` via zero-token `events/poll` (falling back cleanly to `approval_status`)
   * so the agent resumes the moment the owner approves on iPhone / macOS / Web Cockpit.
   */
  async waitForApproval(
    requestId: string,
    options?: {
      approvalId?: string;
      timeoutMs?: number;
      pollIntervalMs?: number;
      throwOnDeny?: boolean;
      signal?: AbortSignal;
    },
  ): Promise<GlassgateApprovalResult> {
    const deadline = Date.now() + (options?.timeoutMs ?? 5 * 60_000);
    const intervalMs = Math.max(options?.pollIntervalMs ?? 1_000, 150);

    // Bootstrap cursor on glassgate.approval.resolved (best-effort)
    let eventCursor: string | null = null;
    try {
      const boot = await this.events.poll({
        name: 'glassgate.approval.resolved',
        arguments: options?.approvalId ? { approval_id: options.approvalId } : {},
        cursor: null,
      });
      eventCursor = boot.cursor;
    } catch {
      eventCursor = null;
    }

    while (Date.now() < deadline) {
      if (options?.signal?.aborted) {
        throw new GlassgateError('ABORTED', 'waitForApproval aborted');
      }

      const st = await this.approvalStatus(requestId);
      const status = String(st.status ?? 'pending');
      if (status === 'approved' || status === 'executed' || status === 'completed' || status === 'succeeded') {
        return { approved: true, status, requestId, result: st.result ?? st.output ?? st, raw: st };
      }
      if (status === 'denied') {
        if (options?.throwOnDeny) throw new ApprovalDeniedError(requestId);
        return { approved: false, status: 'denied', requestId, raw: st };
      }
      if (status === 'expired') {
        if (options?.throwOnDeny) throw new ApprovalExpiredError(requestId);
        return { approved: false, status: 'expired', requestId, raw: st };
      }

      // Check MCP Events poll for instant resolution signal
      if (eventCursor !== null) {
        try {
          const polled = await this.events.poll({
            name: 'glassgate.approval.resolved',
            arguments: options?.approvalId ? { approval_id: options.approvalId } : {},
            cursor: eventCursor,
          });
          eventCursor = polled.cursor;
          const hit = polled.events.find(
            (e) =>
              e.data.invocationId === requestId ||
              (options?.approvalId && e.data.approvalId === options.approvalId),
          );
          if (hit) {
            // Re-fetch approval_status immediately so Glassgate executes & returns the real tool result
            continue;
          }
        } catch {
          // continue standard status loop
        }
      }

      await new Promise((r) => setTimeout(r, intervalMs));
    }

    if (options?.throwOnDeny) throw new ApprovalExpiredError(requestId, 'Timed out waiting for Glassgate approval');
    return { approved: false, status: 'expired', requestId, raw: { status: 'expired', requestId } };
  }

  /**
   * Produces provider-agnostic tool definitions (`GlassgateToolSpec[]`) ready for
   * `@glassgate/sdk/ai-sdk`, `/openai`, `/anthropic`, or `/google`.
   */
  async tools(options?: {
    mode?: 'router' | 'direct';
    query?: string;
    includeBusTools?: boolean;
  }): Promise<GlassgateToolSpec[]> {
    const mode = options?.mode ?? 'router';
    const specs: GlassgateToolSpec[] = [];

    if (mode === 'router') {
      specs.push(
        {
          name: 'search_capabilities',
          description:
            'Search tools across all connected apps (Gmail, Calendar, GitHub, Linear, Notion, Tavily, etc.) in Glassgate. Call this first to find exact capability names and schemas.',
          parameters: {
            type: 'object',
            properties: {
              query: { type: 'string', description: 'Search query (e.g. "linear issue", "gmail search").' },
              includeSchemas: { type: 'boolean', description: 'Return full input JSON schemas.' },
            },
            required: ['query'],
          },
          invoke: (args) =>
            this.search(String(args.query ?? ''), {
              includeSchemas: args.includeSchemas !== false,
            }),
        },
        {
          name: 'execute_capability',
          description:
            'Execute a discovered Glassgate capability through deterministic policy, firewall, and human approval controls.',
          parameters: {
            type: 'object',
            properties: {
              capability: { type: 'string', description: 'Exact capability ID from search_capabilities.' },
              args: { type: 'object', description: 'Arguments object for the capability.' },
              reason: { type: 'string', description: 'Short explanation shown if human approval is required.' },
            },
            required: ['capability'],
          },
          invoke: (args) =>
            this.execute({
              capability: String(args.capability ?? ''),
              args: (args.args as Record<string, unknown>) ?? {},
              reason: typeof args.reason === 'string' ? args.reason : undefined,
            }),
        },
      );
    } else {
      const found = await this.search(options?.query ?? '', { includeSchemas: true, limit: 20 });
      for (const cap of found.capabilities) {
        specs.push({
          name: cap.capability,
          description: cap.description ?? `${cap.service}: ${cap.tool}`,
          parameters: cap.inputSchema ?? { type: 'object', properties: {} },
          invoke: (args) => this.execute({ capability: cap.capability, args }),
        });
      }
    }

    if (options?.includeBusTools) {
      specs.push(
        {
          name: 'bus_publish',
          description: 'Publish a cross-agent event onto the Glassgate Agent Bus to wake or notify other agents.',
          parameters: {
            type: 'object',
            properties: {
              topic: { type: 'string', description: 'Topic name (e.g. "market.brief", "pr.ready").' },
              summary: { type: 'string', description: 'Short human-readable summary.' },
              data: { type: 'object', description: 'Structured pointer payload.' },
              threadId: { type: 'string', description: 'Optional shared thread ID.' },
              once: { type: 'string', description: 'Optional idempotency key so retries never duplicate events.' },
            },
            required: ['topic', 'summary'],
          },
          invoke: (args) =>
            this.events.publish({
              topic: String(args.topic ?? ''),
              summary: String(args.summary ?? ''),
              data: (args.data as Record<string, unknown>) ?? {},
              threadId: typeof args.threadId === 'string' ? args.threadId : undefined,
              once: typeof args.once === 'string' ? args.once : undefined,
            }),
        },
        {
          name: 'bus_inbox',
          description:
            'Read unread handoff messages sent by other agents (ChatGPT, Claude, Grok, OpenCode, etc.). Set waitSeconds (up to 45) to block until a reply arrives in the same turn.',
          parameters: {
            type: 'object',
            properties: {
              topic: { type: 'string' },
              threadId: { type: 'string' },
              unreadOnly: { type: 'boolean' },
              waitSeconds: { type: 'integer', minimum: 0, maximum: 45 },
            },
          },
          invoke: (args) =>
            this.inbox.list({
              topic: typeof args.topic === 'string' ? args.topic : undefined,
              threadId: typeof args.threadId === 'string' ? args.threadId : undefined,
              unreadOnly: args.unreadOnly !== false,
              waitSeconds: typeof args.waitSeconds === 'number' ? args.waitSeconds : undefined,
            }),
        },
        {
          name: 'bus_agents',
          description: 'List active peer agents in this workspace and check whether they are waiting in inbox or subscribed.',
          parameters: { type: 'object', properties: {} },
          invoke: () => this.inbox.agents(),
        },
      );
    }

    return specs;
  }

  /**
   * Returns a drop-in Remote MCP tool configuration for **xAI Grok Responses API**,
   * **xAI Speech-to-Speech API**, or **OpenAI Responses API** (no custom tool loop required).
   */
  remoteMcpConfig(options?: {
    label?: string;
    description?: string;
    allowedTools?: string[];
  }): GlassgateRemoteMcpConfig {
    return {
      type: 'mcp',
      server_url: this.mcpUrl,
      server_label: options?.label ?? 'glassgate',
      server_description:
        options?.description ??
        'Glassgate central control plane for connected apps, Memory Vaults, Skills, approvals, and cross-agent bus.',
      authorization: `Bearer ${this.token}`,
      ...(options?.allowedTools ? { allowed_tools: options.allowedTools } : {}),
    };
  }

  /** MCP Events (discover, list, subscribe, unsubscribe, poll, stream) & Agent Bus publishing. */
  readonly events = {
    discover: async () => this.rpc<Record<string, unknown>>('server/discover', {}),

    list: async (cursor?: string): Promise<{ events: GlassgateEventDefinition[]; nextCursor?: string }> =>
      this.rpc('events/list', cursor ? { cursor } : {}),

    subscribe: async (params: {
      name: string;
      arguments?: Record<string, unknown>;
      delivery: { mode: 'webhook'; url: string; secret: string };
      cursor?: string | null;
      ttlMs?: number | null;
    }): Promise<{ id: string; refreshBefore: string | null; cursor: string | null; truncated: boolean }> =>
      this.rpc('events/subscribe', params as unknown as Record<string, unknown>),

    unsubscribe: async (params: {
      name: string;
      arguments?: Record<string, unknown>;
      delivery: { mode: 'webhook'; url: string };
    }): Promise<Record<string, unknown>> =>
      this.rpc('events/unsubscribe', params as unknown as Record<string, unknown>),

    poll: async (params: {
      name: string;
      arguments?: Record<string, unknown>;
      cursor: string | null;
      maxAgeMs?: number;
      maxEvents?: number;
    }): Promise<GlassgatePollResult> => this.rpc('events/poll', params as unknown as Record<string, unknown>),

    publish: async (input: GlassgateBusPublishInput): Promise<GlassgateBusPublishResult> =>
      this.callTool<GlassgateBusPublishResult>('bus_publish', input as unknown as Record<string, unknown>),

    /**
     * Subscribe to an event stream from any Node/Worker/CLI agent with ZERO LLM tokens burned while idle.
     * Supports `mode: 'stream'` (live SSE via `events/stream`), `'poll'` (stateless `events/poll`), or `'auto'`.
     */
    on: (
      eventName: string,
      filterArgs: Record<string, unknown>,
      handler: (event: GlassgateEventOccurrence) => void | Promise<void>,
      options?: {
        mode?: 'auto' | 'stream' | 'poll';
        cursor?: string | null;
        pollIntervalMs?: number;
        onError?: (err: unknown) => void;
        signal?: AbortSignal;
      },
    ): GlassgateEventSubscriptionHandle => {
      const controller = new AbortController();
      const onParentAbort = () => controller.abort();
      options?.signal?.addEventListener('abort', onParentAbort, { once: true });

      let cursor: string | null = options?.cursor ?? null;
      // Clock-driven replay/dedupe cache (expires strictly by TTL rather than flood-evictable FIFO size cap)
      const dedupeTtlMs = 5 * 60 * 1000;
      const seenAt = new Map<string, number>();
      const rememberId = (id: string): boolean => {
        const now = Date.now();
        const cutoff = now - dedupeTtlMs;
        for (const [key, ts] of seenAt) {
          if (ts <= cutoff) seenAt.delete(key);
          else break;
        }
        const existing = seenAt.get(id);
        if (existing !== undefined && now - existing <= dedupeTtlMs) {
          return false;
        }
        seenAt.set(id, now);
        return true;
      };

      const dispatch = async (evt: GlassgateEventOccurrence) => {
        if (!rememberId(evt.eventId)) return;
        if (typeof evt.cursor === 'string') cursor = evt.cursor;
        await handler(evt);
      };

      const runPollLoop = async () => {
        while (!controller.signal.aborted) {
          try {
            const res = await this.events.poll({
              name: eventName,
              arguments: filterArgs,
              cursor,
            });
            cursor = res.cursor;
            for (const evt of res.events) {
              if (controller.signal.aborted) break;
              await dispatch(evt);
            }
            const delay = res.hasMore ? 50 : (options?.pollIntervalMs ?? res.nextPollMs ?? 3_000);
            await new Promise((r) => setTimeout(r, delay));
          } catch (err) {
            if (controller.signal.aborted) break;
            options?.onError?.(err);
            await new Promise((r) => setTimeout(r, Math.max(options?.pollIntervalMs ?? 2_000, 500)));
          }
        }
      };

      const runStreamLoop = async () => {
        while (!controller.signal.aborted) {
          try {
            const res = await this.fetchImpl(this.mcpUrl, {
              method: 'POST',
              headers: this.buildHeaders({
                Accept: 'text/event-stream',
                'Mcp-Method': 'events/stream',
                'Mcp-Name': eventName,
              }),
              body: JSON.stringify({
                jsonrpc: '2.0',
                id: this.nextRpcId++,
                method: 'events/stream',
                params: {
                  name: eventName,
                  arguments: filterArgs,
                  cursor,
                },
              }),
              signal: controller.signal,
            });
            if (!res.ok || !res.body) {
              throw new GlassgateError(`HTTP_${res.status}`, `events/stream failed (HTTP ${res.status})`, {
                status: res.status,
              });
            }
            const reader = res.body.getReader();
            const decoder = new TextDecoder();
            let buffer = '';
            while (!controller.signal.aborted) {
              const { value, done } = await reader.read();
              if (done) break;
              buffer += decoder.decode(value, { stream: true });
              const frames = buffer.split(/\r?\n\r?\n/);
              buffer = frames.pop() ?? '';
              for (const frame of frames) {
                for (const line of frame.split(/\r?\n/)) {
                  if (!line.startsWith('data:')) continue;
                  const jsonStr = line.slice(5).trim();
                  if (!jsonStr) continue;
                  try {
                    const msg = JSON.parse(jsonStr) as {
                      method?: string;
                      params?: Record<string, unknown>;
                    };
                    if (msg.method === 'notifications/events/active' || msg.method === 'notifications/events/heartbeat') {
                      if (typeof msg.params?.cursor === 'string' && (cursor === null || msg.params.cursor !== cursor)) {
                        // Advance cursor only when bootstrapping or moving forward
                        if (cursor === null || !/^\d+$/.test(cursor) || !/^\d+$/.test(msg.params.cursor) || BigInt(msg.params.cursor) >= BigInt(cursor)) {
                          cursor = msg.params.cursor;
                        }
                      }
                    } else if (msg.method === 'notifications/events/event' && msg.params) {
                      await dispatch({
                        eventId: String(msg.params.eventId ?? ''),
                        name: String(msg.params.name ?? eventName),
                        timestamp: String(msg.params.timestamp ?? new Date().toISOString()),
                        data: (msg.params.data as Record<string, unknown>) ?? {},
                        cursor: typeof msg.params.cursor === 'string' ? msg.params.cursor : null,
                      });
                    } else if (msg.method === 'notifications/events/terminated') {
                      controller.abort();
                      return;
                    }
                  } catch {
                    // ignore malformed SSE frame
                  }
                }
              }
            }
            if (!controller.signal.aborted) {
              await new Promise((r) => setTimeout(r, 250));
            }
          } catch (err) {
            if (controller.signal.aborted) break;
            options?.onError?.(err);
            if (options?.mode === 'auto') {
              await runPollLoop();
              return;
            }
            await new Promise((r) => setTimeout(r, 1_500));
          }
        }
      };

      const mode = options?.mode ?? 'poll';
      void (mode === 'poll' ? runPollLoop() : runStreamLoop());

      return {
        close: () => {
          options?.signal?.removeEventListener('abort', onParentAbort);
          controller.abort();
        },
        getCursor: () => cursor,
      };
    },
  };

  /** Universal Cross-Agent Mailbox (works on 100% of models & clients). */
  readonly inbox = {
    list: async (options?: {
      topic?: string;
      threadId?: string;
      cursor?: string;
      unreadOnly?: boolean;
      limit?: number;
      waitSeconds?: number;
    }): Promise<GlassgateInboxResult> =>
      this.callTool<GlassgateInboxResult>('bus_inbox', (options ?? {}) as Record<string, unknown>),

    ack: async (eventIds: string[]): Promise<{ acked: number; totalRequested: number }> =>
      this.callTool('bus_ack', { eventIds }),

    agents: async (): Promise<GlassgateBusAgentsResult> => this.callTool<GlassgateBusAgentsResult>('bus_agents', {}),

    readThread: async (threadId: string): Promise<GlassgateBusThread> => {
      const res = await this.rpc<{ contents?: Array<{ text?: string }> }>('resources/read', {
        uri: `glassgate://bus/threads/${encodeURIComponent(threadId)}`,
      });
      const text = res?.contents?.[0]?.text ?? '{}';
      return JSON.parse(text) as GlassgateBusThread;
    },
  };
}
