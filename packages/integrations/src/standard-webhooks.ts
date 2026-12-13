import crypto from 'node:crypto';
import {
  MCP_EVENT_MAX_PAYLOAD_BYTES,
  isValidMcpEventId,
  validateWhsecSecret,
  type CallbackErrorReason,
  type McpEventOccurrence,
} from '@glassgate/contracts';
import { SsrfBlockedError } from './ssrf.js';
import { safePinnedHttpsRequest, type PinnedHttpsOptions } from './pinned-https.js';

/**
 * Clock-driven replay deduplication cache.
 * Entries expire strictly by wall-clock TTL (`ttlMs`) rather than FIFO count eviction so
 * an attacker cannot flood dummy IDs to evict a legitimate recent webhook/event ID and replay it.
 */
export class ClockReplayCache {
  private readonly entries = new Map<string, number>();
  private readonly ttlMs: number;

  constructor(ttlMs = 5 * 60 * 1000) {
    this.ttlMs = Math.max(ttlMs, 1_000);
  }

  prune(nowMs = Date.now()): void {
    const cutoff = nowMs - this.ttlMs;
    for (const [id, recordedAt] of this.entries) {
      if (recordedAt <= cutoff) {
        this.entries.delete(id);
      } else {
        // Map preserves insertion order; older entries come first when timestamps are monotonic
        break;
      }
    }
  }

  /**
   * Records `id` if not currently present within the TTL window.
   * Returns `true` if `id` is fresh (first time seen), or `false` if it is a replay/duplicate.
   */
  recordIfFresh(id: string, nowMs = Date.now()): boolean {
    this.prune(nowMs);
    const existing = this.entries.get(id);
    if (existing !== undefined && nowMs - existing <= this.ttlMs) {
      return false;
    }
    this.entries.set(id, nowMs);
    return true;
  }

  get size(): number {
    return this.entries.size;
  }
}

const SAFE_TOPIC_RE = /^[a-zA-Z0-9._:/-]{1,120}$/;
const SAFE_THREAD_URI_RE = /^glassgate:\/\/bus\/threads\/[a-zA-Z0-9._%-]{1,160}$/;

/**
 * Builds a zero-leak opaque wake ping for webhook targets (`opaqueWake: true`).
 * Strips ALL sender-authored message text/data and strictly validates `eventId`, `topic`, and `threadUri`
 * so sensitive workspace data never leaves Glassgate over a third-party webhook URL.
 */
export function buildOpaqueWakeEvent(event: McpEventOccurrence): McpEventOccurrence {
  const safeEventId = isValidMcpEventId(event.eventId) ? event.eventId : `evt_opaque_${crypto.randomUUID().slice(0, 12)}`;
  const rawTopic = typeof event.data?.topic === 'string' && SAFE_TOPIC_RE.test(event.data.topic) ? event.data.topic : undefined;
  const rawThreadUri =
    typeof event.data?.threadUri === 'string' && SAFE_THREAD_URI_RE.test(event.data.threadUri)
      ? event.data.threadUri
      : undefined;

  return {
    eventId: safeEventId,
    name: event.name,
    timestamp: event.timestamp,
    cursor: event.cursor ?? null,
    data: {
      opaque: true,
      ...(rawTopic ? { topic: rawTopic } : {}),
      ...(rawThreadUri ? { threadUri: rawThreadUri } : {}),
      notice:
        'A Glassgate event is waiting. Call bus_inbox or read threadUri over authenticated MCP. This wake ping carries no message body and grants no approval.',
    },
  };
}

export class WebhookCallbackError extends Error {
  readonly reason: CallbackErrorReason;
  readonly httpStatus?: number;

  constructor(reason: CallbackErrorReason, message: string, httpStatus?: number) {
    super(message);
    this.name = 'WebhookCallbackError';
    this.reason = reason;
    this.httpStatus = httpStatus;
  }
}

function signSingleHmac(keyBytes: Buffer, webhookId: string, timestampSec: string, bodyBuf: Buffer): string {
  const hmac = crypto.createHmac('sha256', keyBytes);
  hmac.update(`${webhookId}.${timestampSec}.`, 'utf8');
  hmac.update(bodyBuf);
  return `v1,${hmac.digest('base64')}`;
}

/**
 * Generates a Standard Webhooks signature header (`v1,<base64>`), supporting space-separated
 * dual signatures during secret rotation grace windows (`v1,<current> v1,<previous>`).
 */
export function signStandardWebhook(input: {
  webhookId: string;
  timestampSec: number;
  body: string | Buffer;
  secret: string;
  previousSecret?: string;
}): { timestamp: string; signature: string } {
  const primary = validateWhsecSecret(input.secret);
  if (!primary.ok) {
    throw new Error(`Invalid webhook secret: ${primary.message}`);
  }
  const timestamp = String(Math.floor(input.timestampSec));
  const bodyBuf = Buffer.isBuffer(input.body) ? input.body : Buffer.from(input.body, 'utf8');
  const sigs = [signSingleHmac(primary.keyBytes, input.webhookId, timestamp, bodyBuf)];
  if (input.previousSecret && input.previousSecret !== input.secret) {
    const prev = validateWhsecSecret(input.previousSecret);
    if (prev.ok) {
      sigs.push(signSingleHmac(prev.keyBytes, input.webhookId, timestamp, bodyBuf));
    }
  }
  return { timestamp, signature: sigs.join(' ') };
}

/**
 * Constant-time Standard Webhooks signature verifier (checks any `v1,<base64>` token in header).
 */
export function verifyStandardWebhookSignature(input: {
  webhookId: string;
  timestampSec: string;
  body: string | Buffer;
  signatureHeader: string;
  secret: string;
  maxAgeSeconds?: number;
  nowMs?: number;
}): boolean {
  const parsed = validateWhsecSecret(input.secret);
  if (!parsed.ok) return false;
  const ts = Number(input.timestampSec);
  if (!Number.isInteger(ts) || ts <= 0) return false;
  const maxAge = input.maxAgeSeconds ?? 300;
  const nowSec = Math.floor((input.nowMs ?? Date.now()) / 1000);
  if (Math.abs(nowSec - ts) > maxAge) return false;

  const bodyBuf = Buffer.isBuffer(input.body) ? input.body : Buffer.from(input.body, 'utf8');
  const expected = Buffer.from(signSingleHmac(parsed.keyBytes, input.webhookId, input.timestampSec, bodyBuf), 'utf8');
  const candidates = input.signatureHeader.trim().split(/\s+/).filter(Boolean);
  for (const candidate of candidates) {
    const candBuf = Buffer.from(candidate, 'utf8');
    if (candBuf.length === expected.length && crypto.timingSafeEqual(candBuf, expected)) {
      return true;
    }
  }
  return false;
}

export function encodeBoundedEventBody(event: McpEventOccurrence): Buffer {
  const bodyBuf = Buffer.from(JSON.stringify(event), 'utf8');
  if (bodyBuf.byteLength > MCP_EVENT_MAX_PAYLOAD_BYTES) {
    throw new Error(`Event payload exceeds ${MCP_EVENT_MAX_PAYLOAD_BYTES} byte limit`);
  }
  return bodyBuf;
}

export function classifyTransportError(err: unknown): CallbackErrorReason {
  if (err instanceof WebhookCallbackError) return err.reason;
  if (err instanceof SsrfBlockedError) return 'connection_refused';
  const code = (err as NodeJS.ErrnoException | undefined)?.code ?? '';
  const msg = err instanceof Error ? err.message.toLowerCase() : '';
  if (code === 'ETIMEDOUT' || code === 'ABORT_ERR' || msg.includes('timed out') || msg.includes('timeout')) {
    return 'timeout';
  }
  if (
    code.startsWith('ERR_TLS_') ||
    code.includes('CERT') ||
    code === 'UNABLE_TO_VERIFY_LEAF_SIGNATURE' ||
    code === 'DEPTH_ZERO_SELF_SIGNED_CERT' ||
    msg.includes('tls') ||
    msg.includes('certificate') ||
    msg.includes('ssl')
  ) {
    return 'tls_error';
  }
  return 'connection_refused';
}

/**
 * Performs OpenAI / SEP-3415 signed callback verification handshake:
 * POST `{ type: "verification", challenge }` signed with Standard Webhooks headers + `X-MCP-Subscription-Id`,
 * requires 2xx JSON response echoing `{ challenge }` matched in constant time.
 * Never returns raw response bodies or headers on failure (anti-SSRF oracle).
 */
export async function sendSignedWebhookVerification(
  input: {
    subscriptionId: string;
    callbackUrl: string;
    secret: string;
    challenge?: string;
    timeoutMs?: number;
  },
  options?: PinnedHttpsOptions,
): Promise<{ verified: true }> {
  const challenge = input.challenge ?? crypto.randomBytes(32).toString('base64url');
  const webhookId = `msg_verification_${crypto.randomUUID()}`;
  const bodyBuf = Buffer.from(JSON.stringify({ type: 'verification', challenge }), 'utf8');
  const { timestamp, signature } = signStandardWebhook({
    webhookId,
    timestampSec: Math.floor(Date.now() / 1000),
    body: bodyBuf,
    secret: input.secret,
  });

  let res;
  try {
    res = await safePinnedHttpsRequest(
      {
        url: input.callbackUrl,
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'webhook-id': webhookId,
          'webhook-timestamp': timestamp,
          'webhook-signature': signature,
          'X-MCP-Subscription-Id': input.subscriptionId,
          'User-Agent': 'Glassgate-MCP-Events/1.0',
        },
        body: bodyBuf,
        timeoutMs: input.timeoutMs ?? 10_000,
        maxResponseBytes: 4096,
      },
      options,
    );
  } catch (err) {
    const reason = classifyTransportError(err);
    throw new WebhookCallbackError(reason, `Callback endpoint verification failed (${reason})`);
  }

  if (res.status >= 400 && res.status < 500) {
    throw new WebhookCallbackError('http_4xx', 'Callback endpoint verification returned HTTP 4xx', res.status);
  }
  if (res.status < 200 || res.status >= 300) {
    throw new WebhookCallbackError('http_5xx', 'Callback endpoint verification returned non-2xx status', res.status);
  }

  let echoed: unknown;
  try {
    const parsed = JSON.parse(res.bodyText) as { challenge?: unknown };
    echoed = parsed?.challenge;
  } catch {
    throw new WebhookCallbackError('challenge_failed', 'Callback endpoint did not return valid verification JSON');
  }

  if (typeof echoed !== 'string') {
    throw new WebhookCallbackError('challenge_failed', 'Callback endpoint did not echo verification challenge');
  }

  const expectedBuf = Buffer.from(challenge, 'utf8');
  const echoedBuf = Buffer.from(echoed, 'utf8');
  if (expectedBuf.length !== echoedBuf.length || !crypto.timingSafeEqual(expectedBuf, echoedBuf)) {
    throw new WebhookCallbackError('challenge_failed', 'Callback verification challenge mismatch');
  }

  return { verified: true };
}

export interface WebhookEventDeliveryOutcome {
  accepted: boolean;
  retryable: boolean;
  status?: number;
  errorCode?: CallbackErrorReason;
}

/**
 * Sends one signed MCP Event occurrence using Standard Webhooks headers + `X-MCP-Subscription-Id`.
 * Non-retryable on HTTP 410 Gone or 413 Payload Too Large per OpenAI / SEP-3415 spec.
 */
export async function sendSignedWebhookEvent(
  input: {
    subscriptionId: string;
    callbackUrl: string;
    secret: string;
    previousSecret?: string;
    event: McpEventOccurrence;
    opaqueWake?: boolean;
    timeoutMs?: number;
  },
  options?: PinnedHttpsOptions,
): Promise<WebhookEventDeliveryOutcome> {
  const effectiveEvent = input.opaqueWake ? buildOpaqueWakeEvent(input.event) : input.event;
  const safeWebhookId = isValidMcpEventId(effectiveEvent.eventId)
    ? effectiveEvent.eventId
    : `evt_${crypto.randomUUID().replace(/-/g, '')}`;
  const bodyBuf = encodeBoundedEventBody(effectiveEvent);
  const { timestamp, signature } = signStandardWebhook({
    webhookId: safeWebhookId,
    timestampSec: Math.floor(Date.now() / 1000),
    body: bodyBuf,
    secret: input.secret,
    previousSecret: input.previousSecret,
  });

  try {
    const res = await safePinnedHttpsRequest(
      {
        url: input.callbackUrl,
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'webhook-id': safeWebhookId,
          'webhook-timestamp': timestamp,
          'webhook-signature': signature,
          'X-MCP-Subscription-Id': input.subscriptionId,
          'User-Agent': 'Glassgate-MCP-Events/1.0',
        },
        body: bodyBuf,
        timeoutMs: input.timeoutMs ?? 10_000,
        discardResponseBody: true,
      },
      options,
    );

    if (res.status >= 200 && res.status < 300) {
      return { accepted: true, retryable: false, status: res.status };
    }
    if (res.status === 410 || res.status === 413) {
      return { accepted: false, retryable: false, status: res.status, errorCode: 'http_4xx' };
    }
    return {
      accepted: false,
      retryable: true,
      status: res.status,
      errorCode: res.status >= 400 && res.status < 500 ? 'http_4xx' : 'http_5xx',
    };
  } catch (err) {
    const reason = classifyTransportError(err);
    const retryable = !(err instanceof SsrfBlockedError);
    return { accepted: false, retryable, errorCode: reason };
  }
}

/**
 * Sends a wake-up webhook to a Bearer-authenticated routine endpoint (e.g. Grok Bot Routine Webhook).
 */
export async function sendBearerWakeWebhook(
  input: {
    callbackUrl: string;
    bearerToken: string;
    event: McpEventOccurrence;
    opaqueWake?: boolean;
    timeoutMs?: number;
  },
  options?: PinnedHttpsOptions,
): Promise<WebhookEventDeliveryOutcome> {
  const effectiveEvent = input.opaqueWake ? buildOpaqueWakeEvent(input.event) : input.event;
  const safeEventId = isValidMcpEventId(effectiveEvent.eventId)
    ? effectiveEvent.eventId
    : `evt_${crypto.randomUUID().replace(/-/g, '')}`;
  const bodyBuf = encodeBoundedEventBody(effectiveEvent);
  try {
    const res = await safePinnedHttpsRequest(
      {
        url: input.callbackUrl,
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${input.bearerToken}`,
          'X-Glassgate-Event-Id': safeEventId,
          'User-Agent': 'Glassgate-MCP-Events/1.0',
        },
        body: bodyBuf,
        timeoutMs: input.timeoutMs ?? 10_000,
        discardResponseBody: true,
      },
      options,
    );
    if (res.status >= 200 && res.status < 300) {
      return { accepted: true, retryable: false, status: res.status };
    }
    if (res.status === 401 || res.status === 403 || res.status === 410 || res.status === 413) {
      return { accepted: false, retryable: false, status: res.status, errorCode: 'http_4xx' };
    }
    return {
      accepted: false,
      retryable: true,
      status: res.status,
      errorCode: res.status >= 400 && res.status < 500 ? 'http_4xx' : 'http_5xx',
    };
  } catch (err) {
    const reason = classifyTransportError(err);
    const retryable = !(err instanceof SsrfBlockedError);
    return { accepted: false, retryable, errorCode: reason };
  }
}
