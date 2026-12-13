import crypto from 'node:crypto';
import http from 'node:http';
import { describe, expect, it } from 'vitest';
import {
  ClockReplayCache,
  SsrfBlockedError,
  WebhookCallbackError,
  buildOpaqueWakeEvent,
  encodeBoundedEventBody,
  isBlockedIp,
  sendBearerWakeWebhook,
  sendSignedWebhookEvent,
  sendSignedWebhookVerification,
  signStandardWebhook,
  validateOutboundUrl,
  verifyStandardWebhookSignature,
} from '../src/index.js';

describe('MCP Events Standard Webhooks & SSRF hardening', () => {
  const secret1 = `whsec_${crypto.randomBytes(32).toString('base64')}`;
  const secret2 = `whsec_${crypto.randomBytes(32).toString('base64')}`;

  it('signs and verifies Standard Webhooks single and dual-key rotation headers', () => {
    const body = JSON.stringify({ eventId: 'evt_1', name: 'agent.topic.published', timestamp: '2026-12-13T00:00:00Z', data: { ok: true } });
    const ts = Math.floor(Date.now() / 1000);
    const signed = signStandardWebhook({
      webhookId: 'evt_1',
      timestampSec: ts,
      body,
      secret: secret2,
      previousSecret: secret1,
    });

    expect(signed.signature.split(' ')).toHaveLength(2);
    expect(
      verifyStandardWebhookSignature({
        webhookId: 'evt_1',
        timestampSec: signed.timestamp,
        body,
        signatureHeader: signed.signature,
        secret: secret2,
      }),
    ).toBe(true);
    expect(
      verifyStandardWebhookSignature({
        webhookId: 'evt_1',
        timestampSec: signed.timestamp,
        body,
        signatureHeader: signed.signature,
        secret: secret1,
      }),
    ).toBe(true);
    expect(
      verifyStandardWebhookSignature({
        webhookId: 'evt_1',
        timestampSec: signed.timestamp,
        body: `${body}tampered`,
        signatureHeader: signed.signature,
        secret: secret2,
      }),
    ).toBe(false);
  });

  it('enforces the 256 KiB payload ceiling', () => {
    expect(() =>
      encodeBoundedEventBody({
        eventId: 'evt_big',
        name: 'agent.topic.published',
        timestamp: '2026-12-13T00:00:00Z',
        data: { blob: 'x'.repeat(270_000) },
      }),
    ).toThrow(/262144/);
  });

  it('blocks newly added RFC/OpenAI reserved CIDRs and URL fragments', async () => {
    expect(isBlockedIp('192.88.99.1')).toBe(true);
    expect(isBlockedIp('2001:1ff::1')).toBe(true);
    expect(isBlockedIp('3fff::1')).toBe(true);
    expect(isBlockedIp('93.184.216.34')).toBe(false);
    await expect(validateOutboundUrl('https://receiver.example.com/hook#frag')).rejects.toBeInstanceOf(SsrfBlockedError);
  });

  it('performs signed verification handshake, rejects bad challenge/redirects, and distinguishes 410 vs 503', async () => {
    const server = http.createServer(async (req, res) => {
      const chunks: Buffer[] = [];
      for await (const c of req) chunks.push(c as Buffer);
      const raw = Buffer.concat(chunks).toString('utf8');

      if (req.url === '/verify-ok') {
        const parsed = JSON.parse(raw) as { type?: string; challenge?: string };
        const sigOk = verifyStandardWebhookSignature({
          webhookId: String(req.headers['webhook-id'] ?? ''),
          timestampSec: String(req.headers['webhook-timestamp'] ?? ''),
          body: raw,
          signatureHeader: String(req.headers['webhook-signature'] ?? ''),
          secret: secret1,
        });
        expect(sigOk).toBe(true);
        expect(req.headers['x-mcp-subscription-id']).toBe('sub_abc123');
        res.setHeader('content-type', 'application/json');
        res.end(JSON.stringify({ challenge: parsed.challenge }));
        return;
      }
      if (req.url === '/verify-bad') {
        res.setHeader('content-type', 'application/json');
        res.end(JSON.stringify({ challenge: 'wrong-challenge' }));
        return;
      }
      if (req.url === '/redirect') {
        res.statusCode = 302;
        res.setHeader('location', 'https://receiver.example.com/other');
        res.end();
        return;
      }
      if (req.url === '/gone') {
        res.statusCode = 410;
        res.end('gone');
        return;
      }
      if (req.url === '/flaky') {
        res.statusCode = 503;
        res.end('retry later');
        return;
      }
      res.statusCode = 200;
      res.end('ok');
    });

    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    const addr = server.address() as { port: number };
    const base = `http://127.0.0.1:${addr.port}`;

    try {
      const ok = await sendSignedWebhookVerification(
        { subscriptionId: 'sub_abc123', callbackUrl: `${base}/verify-ok`, secret: secret1 },
        { allowInsecureLocalForTest: true },
      );
      expect(ok.verified).toBe(true);

      await expect(
        sendSignedWebhookVerification(
          { subscriptionId: 'sub_abc123', callbackUrl: `${base}/verify-bad`, secret: secret1 },
          { allowInsecureLocalForTest: true },
        ),
      ).rejects.toMatchObject({ reason: 'challenge_failed' } satisfies Partial<WebhookCallbackError>);

      await expect(
        sendSignedWebhookVerification(
          { subscriptionId: 'sub_abc123', callbackUrl: `${base}/redirect`, secret: secret1 },
          { allowInsecureLocalForTest: true },
        ),
      ).rejects.toMatchObject({ reason: 'connection_refused' } satisfies Partial<WebhookCallbackError>);

      const evt = { eventId: 'evt_test_1', name: 'agent.topic.published', timestamp: '2026-12-13T00:00:00Z', data: { topic: 't' } };
      const gone = await sendSignedWebhookEvent(
        { subscriptionId: 'sub_abc123', callbackUrl: `${base}/gone`, secret: secret1, event: evt },
        { allowInsecureLocalForTest: true },
      );
      expect(gone).toEqual({ accepted: false, retryable: false, status: 410, errorCode: 'http_4xx' });

      const flaky = await sendSignedWebhookEvent(
        { subscriptionId: 'sub_abc123', callbackUrl: `${base}/flaky`, secret: secret1, event: evt },
        { allowInsecureLocalForTest: true },
      );
      expect(flaky).toEqual({ accepted: false, retryable: true, status: 503, errorCode: 'http_5xx' });
    } finally {
      server.close();
    }
  });

  it('builds zero-leak opaque wake pings without sender text and enforces clock-driven replay cache', async () => {
    const opaque = buildOpaqueWakeEvent({
      eventId: 'evt_secret_01',
      name: 'agent.topic.published',
      timestamp: '2026-12-13T00:00:00Z',
      cursor: '42',
      data: {
        topic: 'finance.report',
        summary: 'CONFIDENTIAL Q4 EBITDA NUMBERS',
        threadUri: 'glassgate://bus/threads/thr_abc123',
        data: { secretMemo: 'do-not-leak' },
      },
    });
    const raw = JSON.stringify(opaque);
    expect(raw).not.toContain('CONFIDENTIAL');
    expect(raw).not.toContain('do-not-leak');
    expect(opaque.data.opaque).toBe(true);
    expect(opaque.data.topic).toBe('finance.report');
    expect(opaque.data.threadUri).toBe('glassgate://bus/threads/thr_abc123');

    // Invalid eventId is replaced with a safe opaque ID
    const badIdOpaque = buildOpaqueWakeEvent({
      eventId: 'evil\nheader: injection',
      name: 'agent.topic.published',
      timestamp: '2026-12-13T00:00:00Z',
      data: { summary: 'hidden' },
    });
    expect(badIdOpaque.eventId).toMatch(/^evt_opaque_/);

    // ClockReplayCache cannot be flood-evicted by sending thousands of dummy IDs inside TTL
    const cache = new ClockReplayCache(60_000);
    const t0 = 1_700_000_000_000;
    expect(cache.recordIfFresh('real_evt_1', t0)).toBe(true);
    for (let i = 0; i < 3_000; i += 1) {
      cache.recordIfFresh(`flood_${i}`, t0 + 1_000);
    }
    expect(cache.recordIfFresh('real_evt_1', t0 + 30_000)).toBe(false);
    // After TTL elapses, old entries expire cleanly
    expect(cache.recordIfFresh('real_evt_1', t0 + 61_000)).toBe(true);

    // Verify sendBearerWakeWebhook with opaqueWake=true sends zero sender text over HTTP
    let receivedBody = '';
    const srv = http.createServer(async (req, res) => {
      const chunks: Buffer[] = [];
      for await (const c of req) chunks.push(c as Buffer);
      receivedBody = Buffer.concat(chunks).toString('utf8');
      res.statusCode = 200;
      res.end('huge-untrusted-response'.repeat(100));
    });
    await new Promise<void>((resolve) => srv.listen(0, '127.0.0.1', resolve));
    const port = (srv.address() as { port: number }).port;
    try {
      const out = await sendBearerWakeWebhook(
        {
          callbackUrl: `http://127.0.0.1:${port}/wake`,
          bearerToken: 'tok_test',
          opaqueWake: true,
          event: {
            eventId: 'evt_opaque_http_1',
            name: 'agent.topic.published',
            timestamp: '2026-12-13T00:00:00Z',
            data: { topic: 'ops.alert', summary: 'TOP_SECRET_BODY_DO_NOT_SEND' },
          },
        },
        { allowInsecureLocalForTest: true },
      );
      expect(out.accepted).toBe(true);
      expect(receivedBody).not.toContain('TOP_SECRET_BODY_DO_NOT_SEND');
      expect(receivedBody).toContain('"opaque":true');
    } finally {
      srv.close();
    }
  });
});
