import crypto from 'node:crypto';
import { z } from 'zod';
import { canonicalJson } from './canonical.js';

export const MCP_EVENT_MAX_PAYLOAD_BYTES = 262_144; // 256 KiB (OpenAI / SEP-3415 spec ceiling)
export const MCP_EVENT_MIN_TTL_MS = 5 * 60 * 1000; // 5 minutes floor to prevent refresh storms
export const MCP_EVENT_DEFAULT_TTL_MS = 24 * 60 * 60 * 1000; // 24 hours
export const MCP_EVENT_MAX_TTL_MS = 7 * 24 * 60 * 60 * 1000; // 7 days
export const MCP_EVENT_MIN_POLL_MS = 2_000;
export const MCP_EVENT_DEFAULT_POLL_MS = 10_000;
export const MCP_EVENT_DEFAULT_MAX_HOPS = 3;
export const MCP_EVENT_DEFAULT_DAILY_BUDGET = 200;
export const MCP_EVENT_MAX_DAILY_BUDGET = 5_000;
export const MCP_EVENT_DEFAULT_SENDER_PER_WINDOW = 30;
export const MCP_EVENT_SENDER_WINDOW_MS = 5 * 60 * 1000; // 5 minutes
export const MCP_EVENT_DEFAULT_WAKES_PER_WINDOW = 10;
export const MCP_EVENT_WAKE_WINDOW_MS = 10 * 60 * 1000; // 10 minutes
export const MCP_EVENT_MAX_WAIT_SECONDS = 45; // Safely under Gemini/ChatGPT 60s tool cutoff
export const MCP_EVENT_SECRET_ROTATION_GRACE_MS = 10 * 60 * 1000; // 10 minutes dual-sign window
export const MCP_EVENT_VERIFICATION_CACHE_TTL_MS = 15 * 60 * 1000; // 15 minutes bounded cache

export const MCP_EVENTS_EXTENSION_ID = 'io.modelcontextprotocol/events';
export const MCP_SKILLS_EXTENSION_ID = 'io.modelcontextprotocol/skills';
export const SUPPORTED_MCP_PROTOCOL_VERSIONS = [
  '2026-07-28',
  '2025-11-25',
  '2025-06-18',
  '2025-03-26',
  '2024-11-05',
  '2024-10-07',
] as const;

export const HandoffModeSchema = z.enum(['off', 'receive_only', 'ask_first', 'allow']);
export type HandoffMode = z.infer<typeof HandoffModeSchema>;

export const HandoffRoutingRuleSchema = z.object({
  mode: HandoffModeSchema.default('off'),
  allowSameProfile: z.boolean().default(false),
  allowBroadcast: z.boolean().default(false),
});
export type HandoffRoutingRule = z.infer<typeof HandoffRoutingRuleSchema>;

export const DEFAULT_HANDOFF_ROUTING: HandoffRoutingRule = {
  mode: 'off',
  allowSameProfile: false,
  allowBroadcast: false,
};

export const HandoffRouteEndpointKindSchema = z.enum(['agent', 'profile']);
export type HandoffRouteEndpointKind = z.infer<typeof HandoffRouteEndpointKindSchema>;

export const HandoffRouteEffectSchema = z.enum(['allow', 'ask', 'deny']);
export type HandoffRouteEffect = z.infer<typeof HandoffRouteEffectSchema>;

export const UpsertHandoffRouteSchema = z.object({
  workspaceId: z.string().uuid(),
  sourceKind: HandoffRouteEndpointKindSchema,
  sourceId: z.string().uuid(),
  targetKind: HandoffRouteEndpointKindSchema,
  targetId: z.string().uuid(),
  effect: HandoffRouteEffectSchema,
  allowEscalation: z.boolean().optional().default(false),
});
export type UpsertHandoffRouteInput = z.infer<typeof UpsertHandoffRouteSchema>;

export const HandoffApprovalStatusSchema = z.enum(['approved', 'pending_approval', 'rejected']);
export type HandoffApprovalStatus = z.infer<typeof HandoffApprovalStatusSchema>;

export const MCP_EVENT_ID_REGEX = /^[a-zA-Z0-9._:-]{1,160}$/;

export function isValidMcpEventId(id: unknown): id is string {
  return typeof id === 'string' && MCP_EVENT_ID_REGEX.test(id);
}

export type McpEventErrorEra = 'legacy' | '2026-07-28';

export const MCP_EVENT_ERROR_CODES = {
  invalidParams: -32602,
  methodHeaderMismatch: -32020,
  unsupportedProtocolVersion: -32022,
  legacy: {
    notFound: -32011,
    forbidden: -32012,
    resourceExhausted: -32013,
    unsupported: -32014,
    callbackEndpointError: -32015,
  },
  modern: {
    notFound: -32023,
    forbidden: -32024,
    resourceExhausted: -32025,
    unsupported: -32026,
    callbackEndpointError: -32027,
  },
} as const;

export type McpEventErrorKind = keyof typeof MCP_EVENT_ERROR_CODES.legacy;

export function resolveMcpEventErrorCode(kind: McpEventErrorKind, era: McpEventErrorEra = 'legacy'): number {
  return era === '2026-07-28' ? MCP_EVENT_ERROR_CODES.modern[kind] : MCP_EVENT_ERROR_CODES.legacy[kind];
}

export const CallbackErrorReasonSchema = z.enum([
  'connection_refused',
  'timeout',
  'tls_error',
  'http_4xx',
  'http_5xx',
  'challenge_failed',
]);
export type CallbackErrorReason = z.infer<typeof CallbackErrorReasonSchema>;

export const McpEventDeliveryModeSchema = z.enum(['webhook', 'push', 'poll']);
export type McpEventDeliveryMode = z.infer<typeof McpEventDeliveryModeSchema>;

export const AmbientResponseLevelSchema = z.enum(['observe', 'prepare', 'ask_first', 'act']);
export type AmbientResponseLevel = z.infer<typeof AmbientResponseLevelSchema>;

/**
 * Validates a Standard Webhooks signing secret (`whsec_<base64-of-24-to-64-bytes>`).
 * Strict base64 validation prevents malformed or low-entropy secrets.
 */
export function validateWhsecSecret(raw: string): { ok: true; keyBytes: Buffer } | { ok: false; message: string } {
  if (typeof raw !== 'string' || !raw.startsWith('whsec_')) {
    return { ok: false, message: 'Webhook secret must start with "whsec_"' };
  }
  const encoded = raw.slice('whsec_'.length);
  if (!encoded || !/^[A-Za-z0-9+/]+={0,2}$/.test(encoded) || encoded.length % 4 !== 0) {
    return { ok: false, message: 'Webhook secret must contain valid base64 after "whsec_"' };
  }
  const decoded = Buffer.from(encoded, 'base64');
  // Re-encode check guarantees canonical base64 without trailing garbage
  if (decoded.toString('base64') !== encoded) {
    return { ok: false, message: 'Webhook secret base64 encoding is not canonical' };
  }
  if (decoded.length < 24 || decoded.length > 64) {
    return {
      ok: false,
      message: `Webhook secret must decode to 24-64 bytes (got ${decoded.length})`,
    };
  }
  return { ok: true, keyBytes: decoded };
}

export const WhsecSecretSchema = z.string().superRefine((val, ctx) => {
  const res = validateWhsecSecret(val);
  if (!res.ok) {
    ctx.addIssue({ code: z.ZodIssueCode.custom, message: res.message });
  }
});

export const McpEventDefinitionSchema = z.object({
  name: z.string().min(1).max(128),
  description: z.string().min(1).max(1000),
  delivery: z.array(McpEventDeliveryModeSchema).min(1),
  inputSchema: z.record(z.string(), z.unknown()),
  payloadSchema: z.record(z.string(), z.unknown()),
  _meta: z.record(z.string(), z.unknown()).optional(),
});
export type McpEventDefinition = z.infer<typeof McpEventDefinitionSchema>;

export const McpEventOccurrenceSchema = z.object({
  eventId: z.string().min(1).max(160),
  name: z.string().min(1).max(128),
  timestamp: z.string().min(1),
  data: z.record(z.string(), z.unknown()),
  cursor: z.string().nullable().optional(),
  _meta: z.record(z.string(), z.unknown()).optional(),
});
export type McpEventOccurrence = z.infer<typeof McpEventOccurrenceSchema>;

export const EventsListParamsSchema = z
  .object({
    cursor: z.string().min(1).max(256).optional(),
  })
  .optional();

export const EventsSubscribeParamsSchema = z.object({
  name: z.string().min(1).max(128),
  arguments: z.record(z.string(), z.unknown()).optional().default({}),
  delivery: z.object({
    mode: z.string().min(1),
    url: z.string().url().max(2048),
    secret: z.string().min(1).max(512),
  }),
  cursor: z.string().max(256).nullable().optional(),
  maxAgeMs: z.number().int().min(0).max(30 * 24 * 60 * 60 * 1000).optional(),
  ttlMs: z.number().int().min(1).max(365 * 24 * 60 * 60 * 1000).nullable().optional(),
});
export type EventsSubscribeParams = z.infer<typeof EventsSubscribeParamsSchema>;

export const EventsUnsubscribeParamsSchema = z.object({
  name: z.string().min(1).max(128),
  arguments: z.record(z.string(), z.unknown()).optional().default({}),
  delivery: z.object({
    mode: z.string().min(1),
    url: z.string().url().max(2048),
  }),
});
export type EventsUnsubscribeParams = z.infer<typeof EventsUnsubscribeParamsSchema>;

export const EventsPollParamsSchema = z.object({
  name: z.string().min(1).max(128),
  arguments: z.record(z.string(), z.unknown()).optional().default({}),
  cursor: z.string().max(256).nullable().optional(),
  maxAgeMs: z.number().int().min(0).max(30 * 24 * 60 * 60 * 1000).optional(),
  maxEvents: z.number().int().min(1).max(100).optional().default(25),
});
export type EventsPollParams = z.infer<typeof EventsPollParamsSchema>;

export const EventsStreamParamsSchema = z.object({
  name: z.string().min(1).max(128),
  arguments: z.record(z.string(), z.unknown()).optional().default({}),
  cursor: z.string().max(256).nullable().optional(),
  maxAgeMs: z.number().int().min(0).max(30 * 24 * 60 * 60 * 1000).optional(),
});
export type EventsStreamParams = z.infer<typeof EventsStreamParamsSchema>;

export const BusPublishInputSchema = z.object({
  topic: z
    .string()
    .min(1)
    .max(120)
    .regex(/^[a-zA-Z0-9._:/-]+$/, 'Topic may contain only alphanumeric characters and . _ : / -'),
  summary: z.string().min(1).max(500),
  data: z.record(z.string(), z.unknown()).optional().default({}),
  to: z.string().min(1).max(160).optional(),
  targetAgentId: z.string().uuid().optional(),
  threadId: z
    .string()
    .min(1)
    .max(120)
    .regex(/^[a-zA-Z0-9._-]+$/)
    .optional(),
  correlationId: z.string().min(1).max(120).optional(),
  once: z
    .string()
    .min(1)
    .max(120)
    .regex(/^[a-zA-Z0-9._:/-]+$/, 'Idempotency key may contain only alphanumeric characters and . _ : / -')
    .optional(),
  hopCount: z.number().int().min(0).max(20).optional().default(0),
  ttlSeconds: z.number().int().min(60).max(30 * 24 * 3600).optional().default(7 * 24 * 3600),
});
export type BusPublishInput = z.infer<typeof BusPublishInputSchema>;

export const BusInboxInputSchema = z.object({
  topic: z.string().min(1).max(120).optional(),
  threadId: z.string().min(1).max(120).optional(),
  cursor: z.string().max(64).optional(),
  unreadOnly: z.boolean().optional().default(true),
  limit: z.number().int().min(1).max(50).optional().default(20),
  waitSeconds: z.number().int().min(0).max(MCP_EVENT_MAX_WAIT_SECONDS).optional().default(0),
});
export type BusInboxInput = z.infer<typeof BusInboxInputSchema>;

export const BusAckInputSchema = z.object({
  eventIds: z.array(z.string().min(1).max(160)).min(1).max(100),
});
export type BusAckInput = z.infer<typeof BusAckInputSchema>;

export const CreateWakeTargetSchema = z.object({
  workspaceId: z.string().uuid(),
  label: z.string().min(1).max(120),
  targetKind: z.enum(['grok_bot_webhook', 'mcp_webhook']),
  eventName: z.string().min(1).max(128).default('agent.topic.published'),
  arguments: z.record(z.string(), z.unknown()).optional().default({}),
  callbackUrl: z.string().url().max(2048),
  secret: z.string().min(1).max(512),
  opaqueWake: z.boolean().optional().default(false),
  maxWakesPerWindow: z.number().int().min(1).max(500).optional().default(MCP_EVENT_DEFAULT_WAKES_PER_WINDOW),
  responseLevel: AmbientResponseLevelSchema.optional().default('prepare'),
  debounceMs: z.number().int().min(0).max(300_000).optional().default(0),
  dailyBudget: z.number().int().min(1).max(MCP_EVENT_MAX_DAILY_BUDGET).optional().default(MCP_EVENT_DEFAULT_DAILY_BUDGET),
  expiresAt: z.string().datetime().nullable().optional(),
});
export type CreateWakeTargetInput = z.infer<typeof CreateWakeTargetSchema>;

export const OverseerBroadcastSchema = z.object({
  workspaceId: z.string().uuid(),
  topic: z
    .string()
    .min(1)
    .max(120)
    .regex(/^[a-zA-Z0-9._:/-]+$/, 'Topic may contain only alphanumeric characters and . _ : / -')
    .default('overseer.steer'),
  summary: z.string().min(1).max(500),
  message: z.string().max(4000).optional().default(''),
  priority: z.enum(['normal', 'urgent']).optional().default('normal'),
  targetAgentId: z.string().uuid().nullable().optional(),
  threadId: z
    .string()
    .min(1)
    .max(120)
    .regex(/^[a-zA-Z0-9._-]+$/)
    .optional(),
});
export type OverseerBroadcastInput = z.infer<typeof OverseerBroadcastSchema>;

// Strip ANSI escape sequences, ASCII control chars (except \n and \t), and zero-width / bidi spoofing codepoints
const ANSI_ESCAPE_RE = /\x1B\[[0-?]*[ -/]*[@-~]|\x1B[@-Z\\-_]/g;
const UNSAFE_CONTROL_RE = /[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]/g;
const BIDI_AND_ZW_RE = /[\u200B-\u200F\u202A-\u202E\u2060-\u206F\uFEFF]/g;
// Neutralize horizontal divider lines (box-drawing ────, ====, ----, ****) that spoof message/overseer frames
const SPOOF_DIVIDER_LINE_RE = /^[ \t]*[─━═=\-_*~]{4,}[ \t]*$/;

export function sanitizeBusText(raw: string): string {
  const cleaned = raw
    .replace(ANSI_ESCAPE_RE, '')
    .replace(UNSAFE_CONTROL_RE, '')
    .replace(BIDI_AND_ZW_RE, '');
  return cleaned
    .split('\n')
    .map((line) => (SPOOF_DIVIDER_LINE_RE.test(line) ? '[divider]' : line))
    .join('\n')
    .trim();
}

export function sanitizeBusPayload(value: unknown, depth = 0): unknown {
  if (depth > 8) return value;
  if (typeof value === 'string') return sanitizeBusText(value);
  if (Array.isArray(value)) return value.map((item) => sanitizeBusPayload(item, depth + 1));
  if (value && typeof value === 'object') {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      out[sanitizeBusText(k)] = sanitizeBusPayload(v, depth + 1);
    }
    return out;
  }
  return value;
}

/**
 * Strips credentials (`userinfo`), query strings, fragments, and masks sensitive path tails
 * before returning webhook URLs in status/UI APIs or logs.
 */
export function scrubWebhookUrlForDisplay(rawUrl: string): string {
  try {
    const u = new URL(rawUrl);
    u.username = '';
    u.password = '';
    u.search = '';
    u.hash = '';
    const segments = u.pathname.split('/').filter(Boolean);
    if (segments.length === 0) {
      return `${u.protocol}//${u.host}/`;
    }
    if (segments.length === 1) {
      const seg = segments[0]!;
      const safeSeg = seg.length > 16 ? `${seg.slice(0, 6)}…` : seg;
      return `${u.protocol}//${u.host}/${safeSeg}`;
    }
    return `${u.protocol}//${u.host}/${segments[0]}/•••`;
  } catch {
    return '[redacted-url]';
  }
}

export function computeCanonicalArgumentsHash(args: Record<string, unknown>): string {
  return crypto.createHash('sha256').update(canonicalJson(args ?? {})).digest('hex');
}

/**
 * Deterministic routing handle derived from `(workspaceId, principal, callbackUrl, eventName, canonicalJson(args))`.
 * Stable across refreshes and server restarts; never acts as an auth capability.
 */
export function computeDeterministicSubscriptionId(input: {
  workspaceId: string;
  principalKind: 'harness' | 'agent' | 'target';
  principalId: string;
  callbackUrl: string;
  eventName: string;
  arguments: Record<string, unknown>;
}): string {
  const canonical = canonicalJson({
    workspaceId: input.workspaceId,
    principal: `${input.principalKind}:${input.principalId}`,
    url: input.callbackUrl,
    name: input.eventName,
    arguments: input.arguments ?? {},
  });
  const digest = crypto.createHash('sha256').update(canonical).digest('hex').slice(0, 24);
  return `sub_${digest}`;
}

/**
 * Computes the server-granted expiration timestamp for a webhook subscription according to SEP-3415 / OpenAI rules:
 * - Omitted `ttlMs` -> server default (24h)
 * - Finite `ttlMs` -> clamped between min floor (5m) and max cap (7d)
 * - `ttlMs: null` -> returns `null` only if `allowNoExpiry` is enabled, otherwise finite max cap
 */
export function negotiateSubscriptionRefreshBefore(
  ttlMs: number | null | undefined,
  options?: { nowMs?: number; allowNoExpiry?: boolean; defaultTtlMs?: number; minTtlMs?: number; maxTtlMs?: number },
): { expiresAt: Date | null; refreshBefore: string | null } {
  const nowMs = options?.nowMs ?? Date.now();
  const minTtl = options?.minTtlMs ?? MCP_EVENT_MIN_TTL_MS;
  const maxTtl = options?.maxTtlMs ?? MCP_EVENT_MAX_TTL_MS;
  const defaultTtl = options?.defaultTtlMs ?? MCP_EVENT_DEFAULT_TTL_MS;

  if (ttlMs === null) {
    if (options?.allowNoExpiry) {
      return { expiresAt: null, refreshBefore: null };
    }
    const granted = new Date(nowMs + maxTtl);
    return { expiresAt: granted, refreshBefore: granted.toISOString() };
  }

  const requested = typeof ttlMs === 'number' && Number.isFinite(ttlMs) ? ttlMs : defaultTtl;
  const effectiveMs = Math.min(maxTtl, Math.max(minTtl, Math.floor(requested)));
  const granted = new Date(nowMs + effectiveMs);
  return { expiresAt: granted, refreshBefore: granted.toISOString() };
}
