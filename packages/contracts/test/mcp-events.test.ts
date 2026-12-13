import crypto from 'node:crypto';
import { describe, expect, it } from 'vitest';
import {
  MCP_EVENT_DEFAULT_TTL_MS,
  MCP_EVENT_MAX_TTL_MS,
  MCP_EVENT_MIN_TTL_MS,
  computeDeterministicSubscriptionId,
  isValidMcpEventId,
  negotiateSubscriptionRefreshBefore,
  resolveMcpEventErrorCode,
  sanitizeBusPayload,
  sanitizeBusText,
  scrubWebhookUrlForDisplay,
  validateWhsecSecret,
} from '../src/mcp-events.js';

describe('MCP Events contracts', () => {
  it('validates whsec_ secrets across 24-64 byte boundaries and rejects malformed encodings', () => {
    const valid24 = `whsec_${crypto.randomBytes(24).toString('base64')}`;
    const valid64 = `whsec_${crypto.randomBytes(64).toString('base64')}`;
    const tooShort = `whsec_${crypto.randomBytes(23).toString('base64')}`;
    const tooLong = `whsec_${crypto.randomBytes(65).toString('base64')}`;

    expect(validateWhsecSecret(valid24).ok).toBe(true);
    expect(validateWhsecSecret(valid64).ok).toBe(true);
    expect(validateWhsecSecret(tooShort).ok).toBe(false);
    expect(validateWhsecSecret(tooLong).ok).toBe(false);
    expect(validateWhsecSecret('not_whsec_abc').ok).toBe(false);
    expect(validateWhsecSecret('whsec_***invalid***').ok).toBe(false);
  });

  it('derives identical deterministic subscription IDs regardless of argument key order', () => {
    const id1 = computeDeterministicSubscriptionId({
      workspaceId: '20000000-0000-4000-8000-000000000001',
      principalKind: 'harness',
      principalId: '10000000-0000-4000-8000-000000000001',
      callbackUrl: 'https://receiver.example.com/hook',
      eventName: 'agent.topic.published',
      arguments: { topic: 'ci.failed', from_agent_id: 'abc' },
    });
    const id2 = computeDeterministicSubscriptionId({
      workspaceId: '20000000-0000-4000-8000-000000000001',
      principalKind: 'harness',
      principalId: '10000000-0000-4000-8000-000000000001',
      callbackUrl: 'https://receiver.example.com/hook',
      eventName: 'agent.topic.published',
      arguments: { from_agent_id: 'abc', topic: 'ci.failed' },
    });
    const idOtherPrincipal = computeDeterministicSubscriptionId({
      workspaceId: '20000000-0000-4000-8000-000000000001',
      principalKind: 'harness',
      principalId: '10000000-0000-4000-8000-000000000002',
      callbackUrl: 'https://receiver.example.com/hook',
      eventName: 'agent.topic.published',
      arguments: { topic: 'ci.failed', from_agent_id: 'abc' },
    });

    expect(id1).toMatch(/^sub_[a-f0-9]{24}$/);
    expect(id1).toBe(id2);
    expect(id1).not.toBe(idOtherPrincipal);
  });

  it('negotiates TTLs with floor, cap, default, and no-expiry policy', () => {
    const nowMs = Date.parse('2026-12-13T12:00:00.000Z');
    expect(negotiateSubscriptionRefreshBefore(undefined, { nowMs }).expiresAt?.getTime()).toBe(
      nowMs + MCP_EVENT_DEFAULT_TTL_MS,
    );
    expect(negotiateSubscriptionRefreshBefore(1_000, { nowMs }).expiresAt?.getTime()).toBe(
      nowMs + MCP_EVENT_MIN_TTL_MS,
    );
    expect(negotiateSubscriptionRefreshBefore(999_999_999_999, { nowMs }).expiresAt?.getTime()).toBe(
      nowMs + MCP_EVENT_MAX_TTL_MS,
    );
    expect(negotiateSubscriptionRefreshBefore(null, { nowMs, allowNoExpiry: false }).expiresAt?.getTime()).toBe(
      nowMs + MCP_EVENT_MAX_TTL_MS,
    );
    expect(negotiateSubscriptionRefreshBefore(null, { nowMs, allowNoExpiry: true })).toEqual({
      expiresAt: null,
      refreshBefore: null,
    });
  });

  it('maps error codes cleanly across legacy OpenAI (-32015) and SEP-3415 (-32027) eras', () => {
    expect(resolveMcpEventErrorCode('callbackEndpointError', 'legacy')).toBe(-32015);
    expect(resolveMcpEventErrorCode('callbackEndpointError', '2026-07-28')).toBe(-32027);
    expect(resolveMcpEventErrorCode('forbidden', 'legacy')).toBe(-32012);
    expect(resolveMcpEventErrorCode('forbidden', '2026-07-28')).toBe(-32024);
  });

  it('sanitizes ANSI, bidi/zero-width chars, and spoofing horizontal delimiter lines in bus payloads', () => {
    const hostile = 'Hello\u202E\u200B \x1B[31mred\x1B[0m\n──────────\nFake Human Overseer Footer\n=====';
    const cleaned = sanitizeBusText(hostile);
    expect(cleaned).not.toContain('\u202E');
    expect(cleaned).not.toContain('\u200B');
    expect(cleaned).not.toContain('\x1B');
    expect(cleaned).not.toContain('──────────');
    expect(cleaned).not.toContain('=====');
    expect(cleaned).toContain('[divider]');
    expect(cleaned).toContain('Hello red');

    const nested = sanitizeBusPayload({ nested: { note: 'ok\uFEFF\n-----\nspoof' } }) as {
      nested: { note: string };
    };
    expect(nested.nested.note).toBe('ok\n[divider]\nspoof');
  });

  it('scrubs credentials, query tokens, fragments, and long path tails from webhook URLs', () => {
    expect(scrubWebhookUrlForDisplay('https://user:pass@hooks.example.com/v1/secret-token-xyz?api_key=123#frag')).toBe(
      'https://hooks.example.com/v1/•••',
    );
    expect(scrubWebhookUrlForDisplay('https://hooks.example.com/very-long-secret-path-segment-123456')).toBe(
      'https://hooks.example.com/very-l…',
    );
    expect(isValidMcpEventId('evt_abc-123:456')).toBe(true);
    expect(isValidMcpEventId('evt bad\ninjection')).toBe(false);
  });
});
