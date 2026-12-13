import crypto from 'node:crypto';
import http from 'node:http';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { verifyStandardWebhookSignature } from '@glassgate/integrations';
import { parseRootKeyring } from '@glassgate/credentials';
import { runEventDeliverySweep } from '../../apps/executor/src/index.js';
import { createGlassgateHarness, type GlassgateTestHarness } from '../harness/index.js';
import { Glassgate } from '../../packages/sdk/src/index.js';

describe('MCP Events (ChatGPT Webhooks, OpenCode Stream, Poll, Grok Bot Target) & @glassgate/sdk E2E', () => {
  let harness: GlassgateTestHarness;

  beforeAll(async () => {
    harness = await createGlassgateHarness({ withExecutor: true });
  });

  afterAll(async () => {
    await harness.close();
  });

  it('completes full ChatGPT webhook lifecycle: discover, list, verify+cache, signed delivery, rotation dual-sign, 410 drop, unsubscribe', async () => {
    const human = await harness.loginDevSession();
    const ws = await harness.createWorkspace(human, { name: 'Events E2E WS' });
    const agPub = await harness.createAgent(human, { workspaceId: ws.id, name: 'Grok Researcher', preset: 'balanced' });
    const agChat = await harness.createAgent(human, { workspaceId: ws.id, name: 'ChatGPT Work', preset: 'balanced' });

    const secret1 = `whsec_${crypto.randomBytes(32).toString('base64')}`;
    const secret2 = `whsec_${crypto.randomBytes(32).toString('base64')}`;
    let activeVerifySecret = secret1;
    let verificationCount = 0;
    let deliveryMode: '200' | '410' = '200';
    const deliveries: Array<{
      body: Record<string, unknown>;
      rawBody: string;
      headers: Record<string, string>;
    }> = [];

    const receiver = http.createServer(async (req, res) => {
      const chunks: Buffer[] = [];
      for await (const c of req) chunks.push(c as Buffer);
      const rawBody = Buffer.concat(chunks).toString('utf8');
      const headers: Record<string, string> = {};
      for (const [k, v] of Object.entries(req.headers)) {
        if (typeof v === 'string') headers[k.toLowerCase()] = v;
      }
      const parsed = JSON.parse(rawBody) as { type?: string; challenge?: string };

      if (parsed.type === 'verification') {
        verificationCount += 1;
        const ok = verifyStandardWebhookSignature({
          webhookId: headers['webhook-id'] ?? '',
          timestampSec: headers['webhook-timestamp'] ?? '',
          body: rawBody,
          signatureHeader: headers['webhook-signature'] ?? '',
          secret: activeVerifySecret,
        });
        if (!ok) {
          res.statusCode = 401;
          res.end('bad sig');
          return;
        }
        res.setHeader('content-type', 'application/json');
        res.end(JSON.stringify({ challenge: parsed.challenge }));
        return;
      }

      deliveries.push({ body: parsed, rawBody, headers });
      res.statusCode = deliveryMode === '410' ? 410 : 200;
      res.end(deliveryMode === '410' ? 'gone' : 'ok');
    });
    await new Promise<void>((resolve) => receiver.listen(0, '127.0.0.1', resolve));
    const port = (receiver.address() as { port: number }).port;
    const callbackUrl = `http://127.0.0.1:${port}/chatgpt-events`;

    try {
      const ggPub = new Glassgate({ baseUrl: harness.apiBaseUrl, token: agPub.accessToken, workspaceId: ws.id });
      const ggChat = new Glassgate({ baseUrl: harness.apiBaseUrl, token: agChat.accessToken, workspaceId: ws.id });

      // 1. MCP 2026-07-28 server/discover advertises BOTH top-level events (ChatGPT) and SEP-3415 extension
      const disc = await ggChat.events.discover();
      expect(disc.resultType).toBe('complete');
      expect(disc.supportedVersions).toContain('2026-07-28');
      const caps = disc.capabilities as Record<string, unknown>;
      expect(caps.events).toEqual({});
      expect((caps.extensions as Record<string, unknown>)['io.modelcontextprotocol/events']).toBeDefined();

      // 2. events/list exposes native + cross-agent bus events
      const catalog = await ggChat.events.list();
      expect(catalog.events.map((e) => e.name)).toContain('agent.topic.published');
      expect(catalog.events.map((e) => e.name)).toContain('glassgate.approval.resolved');

      // 3. Initial events/subscribe triggers signed challenge verification
      const sub1 = await ggChat.events.subscribe({
        name: 'agent.topic.published',
        arguments: { topic: 'market.*' },
        delivery: { mode: 'webhook', url: callbackUrl, secret: secret1 },
      });
      expect(sub1.id).toMatch(/^sub_/);
      expect(sub1.refreshBefore).toBeTruthy();
      expect(verificationCount).toBe(1);

      // 4. Idempotent refresh with rotated secret hits 15m verification cache (no 2nd challenge) & preserves deterministic ID
      activeVerifySecret = secret2;
      const sub2 = await ggChat.events.subscribe({
        name: 'agent.topic.published',
        arguments: { topic: 'market.*' },
        delivery: { mode: 'webhook', url: callbackUrl, secret: secret2 },
      });
      expect(sub2.id).toBe(sub1.id);
      expect(verificationCount).toBe(1);

      // 5. Agent A publishes matching event -> executor delivers dual-signed Standard Webhooks POST
      const pub = await ggPub.events.publish({
        topic: 'market.brief',
        summary: 'Competitor launched MCP Events support',
        data: { source: 'grok-research', confidence: 'high' },
      });
      expect(pub.deliveriesQueued).toBe(1);

      // Wait briefly for the async executor dispatch nudge (or trigger a fallback sweep)
      for (let i = 0; i < 30 && deliveries.length < 1; i += 1) {
        await new Promise((r) => setTimeout(r, 25));
      }
      if (deliveries.length < 1) {
        const keyring = parseRootKeyring({ singleKey: harness.rootWrappingKey });
        try {
          await runEventDeliverySweep(harness.pool, keyring, {
            workspaceId: ws.id,
            allowInsecureLocalForTest: true,
          });
        } finally {
          keyring.dispose();
        }
      }

      expect(deliveries.length).toBe(1);
      const first = deliveries[0]!;
      expect(first.headers['x-mcp-subscription-id']).toBe(sub1.id);
      expect(first.headers['webhook-id']).toBe(pub.eventId);
      // Dual-signature rotation: MUST verify under BOTH old secret1 and new secret2!
      expect(
        verifyStandardWebhookSignature({
          webhookId: first.headers['webhook-id'] ?? '',
          timestampSec: first.headers['webhook-timestamp'] ?? '',
          body: first.rawBody,
          signatureHeader: first.headers['webhook-signature'] ?? '',
          secret: secret2,
        }),
      ).toBe(true);
      expect(
        verifyStandardWebhookSignature({
          webhookId: first.headers['webhook-id'] ?? '',
          timestampSec: first.headers['webhook-timestamp'] ?? '',
          body: first.rawBody,
          signatureHeader: first.headers['webhook-signature'] ?? '',
          secret: secret1,
        }),
      ).toBe(true);

      // 6. Non-matching topic must NOT be delivered
      const nonMatch = await ggPub.events.publish({
        topic: 'unrelated.topic',
        summary: 'Ignored by market.* subscription',
      });
      expect(nonMatch.deliveriesQueued).toBe(0);

      // 7. 410 Gone marks delivery abandoned with zero retry
      deliveryMode = '410';
      const beforeGoneCount = deliveries.length;
      await ggPub.events.publish({ topic: 'market.gone', summary: 'Endpoint returns 410' });
      for (let i = 0; i < 30 && deliveries.length <= beforeGoneCount; i += 1) {
        await new Promise((r) => setTimeout(r, 25));
      }
      const keyring2 = parseRootKeyring({ singleKey: harness.rootWrappingKey });
      try {
        // Any follow-up sweep must NOT retry the 410 Gone delivery
        const secondSweep = await runEventDeliverySweep(harness.pool, keyring2, {
          workspaceId: ws.id,
          allowInsecureLocalForTest: true,
        });
        expect(secondSweep.claimed).toBe(0);
      } finally {
        keyring2.dispose();
      }

      // 8. Unsubscribe is idempotent and stops further queuing
      const unsub1 = await ggChat.events.unsubscribe({
        name: 'agent.topic.published',
        arguments: { topic: 'market.*' },
        delivery: { mode: 'webhook', url: callbackUrl },
      });
      expect(unsub1).toBeDefined();
      const afterUnsub = await ggPub.events.publish({ topic: 'market.after', summary: 'Should not queue' });
      expect(afterUnsub.deliveriesQueued).toBe(0);
    } finally {
      receiver.close();
    }
  });

  it('supports Grok Bot Bearer wake targets, live SSE events/stream, zero-token events/poll, and cross-agent mailbox/thread hydration via @glassgate/sdk', async () => {
    const human = await harness.loginDevSession();
    const ws = await harness.createWorkspace(human, { name: 'Bus & SDK WS' });
    const agA = await harness.createAgent(human, { workspaceId: ws.id, name: 'Claude Architect', preset: 'balanced' });
    const agB = await harness.createAgent(human, { workspaceId: ws.id, name: 'OpenCode Builder', preset: 'balanced' });

    const grokBearer = 'grok_routine_secret_0123456789abcdef';
    const grokHits: Array<{ auth: string; body: Record<string, unknown> }> = [];
    const grokServer = http.createServer(async (req, res) => {
      const chunks: Buffer[] = [];
      for await (const c of req) chunks.push(c as Buffer);
      grokHits.push({
        auth: String(req.headers.authorization ?? ''),
        body: JSON.parse(Buffer.concat(chunks).toString('utf8')) as Record<string, unknown>,
      });
      res.statusCode = 200;
      res.end(JSON.stringify({ started: true }));
    });
    await new Promise<void>((resolve) => grokServer.listen(0, '127.0.0.1', resolve));
    const grokPort = (grokServer.address() as { port: number }).port;

    try {
      // 1. Register a Grok Bot Routine Webhook target via REST management API
      const createRes = await fetch(`${harness.apiBaseUrl}/v1/events/wake-targets`, {
        method: 'POST',
        headers: { ...human.headers, 'Content-Type': 'application/json' },
        body: JSON.stringify({
          workspaceId: ws.id,
          label: 'Grok PR Reviewer Routine',
          targetKind: 'grok_bot_webhook',
          eventName: 'agent.topic.published',
          arguments: { topic: 'pr.ready' },
          callbackUrl: `http://127.0.0.1:${grokPort}/routine/trigger`,
          secret: grokBearer,
        }),
      });
      expect(createRes.status).toBe(201);

      const ggA = new Glassgate({ baseUrl: harness.apiBaseUrl, token: agA.accessToken, workspaceId: ws.id });
      const ggB = new Glassgate({ baseUrl: harness.apiBaseUrl, token: agB.accessToken, workspaceId: ws.id });

      // 2. Open live SSE `events/stream` on Agent B (OpenCode style)
      const streamedEvents: Array<{ eventId: string; summary: string }> = [];
      const streamHandle = ggB.events.on(
        'agent.topic.published',
        { topic: 'pr.*' },
        (evt) => {
          streamedEvents.push({ eventId: evt.eventId, summary: String(evt.data.summary ?? '') });
        },
        { mode: 'stream' },
      );

      let pub: Awaited<ReturnType<typeof ggA.events.publish>>;
      try {
        // Give SSE stream a brief moment to emit `active` cursor before Agent A publishes
        await new Promise((r) => setTimeout(r, 150));

        // 3. Agent A publishes onto the bus -> wakes Grok Bot + streams to OpenCode + queues in Agent B mailbox
        pub = await ggA.events.publish({
          topic: 'pr.ready',
          summary: 'PR #99 ready for review',
          data: { repo: 'glassgatehq/glassgate', pr: 99 },
          threadId: 'pr-99-thread',
        });
        expect(pub.status).toBe('published');
        expect(pub.deliveriesQueued).toBe(1);

        // Wait for async executor dispatch nudge (or flush explicitly)
        for (let i = 0; i < 30 && grokHits.length < 1; i += 1) {
          await new Promise((r) => setTimeout(r, 25));
        }
        if (grokHits.length < 1) {
          const keyring = parseRootKeyring({ singleKey: harness.rootWrappingKey });
          try {
            await runEventDeliverySweep(harness.pool, keyring, {
              workspaceId: ws.id,
              allowInsecureLocalForTest: true,
            });
          } finally {
            keyring.dispose();
          }
        }
        expect(grokHits.length).toBe(1);
        expect(grokHits[0]!.auth).toBe(`Bearer ${grokBearer}`);

        // Wait for SSE stream frame on Agent B
        for (let i = 0; i < 20 && streamedEvents.length === 0; i += 1) {
          await new Promise((r) => setTimeout(r, 100));
        }
      } finally {
        streamHandle.close();
      }
      expect(streamedEvents).toEqual([{ eventId: pub.eventId, summary: 'PR #99 ready for review' }]);

      // 4. Stateless Agent B inspects context (unreadInboxCount >= 1), drains inbox, hydrates thread, and acks
      const ctxB = await ggB.context();
      expect(ctxB.unreadInboxCount).toBe(1);

      const inbox = await ggB.inbox.list({ unreadOnly: true });
      expect(inbox.items).toHaveLength(1);
      expect(inbox.items[0]!.threadUri).toBe('glassgate://bus/threads/pr-99-thread');

      const thread = await ggB.inbox.readThread('pr-99-thread');
      expect(thread.entries).toHaveLength(1);
      expect((thread.entries[0]!.data as { summary?: string }).summary).toBe('PR #99 ready for review');

      const acked = await ggB.inbox.ack([pub.eventId]);
      expect(acked.acked).toBe(1);
      const ctxAfterAck = await ggB.context();
      expect(ctxAfterAck.unreadInboxCount).toBe(0);
    } finally {
      grokServer.close();
    }
  });

  it('supports same-turn bus_inbox(waitSeconds) long-poll with duplicate webhook suppression, once idempotency, and bus_agents directory', async () => {
    const human = await harness.loginDevSession();
    const ws = await harness.createWorkspace(human, { name: 'Wait & Once WS' });
    const agWeb = await harness.createAgent(human, { workspaceId: ws.id, name: 'Gemini Web', preset: 'balanced' });
    const agWorker = await harness.createAgent(human, { workspaceId: ws.id, name: 'Claude Worker', preset: 'balanced' });

    const whSecret = `whsec_${crypto.randomBytes(32).toString('base64')}`;
    let duplicateWebhookHits = 0;
    const hookSrv = http.createServer(async (req, res) => {
      const chunks: Buffer[] = [];
      for await (const c of req) chunks.push(c as Buffer);
      const parsed = JSON.parse(Buffer.concat(chunks).toString('utf8')) as { type?: string; challenge?: string };
      if (parsed.type === 'verification') {
        res.setHeader('content-type', 'application/json');
        res.end(JSON.stringify({ challenge: parsed.challenge }));
        return;
      }
      duplicateWebhookHits += 1;
      res.statusCode = 200;
      res.end('ok');
    });
    await new Promise<void>((resolve) => hookSrv.listen(0, '127.0.0.1', resolve));
    const port = (hookSrv.address() as { port: number }).port;

    try {
      const ggWeb = new Glassgate({ baseUrl: harness.apiBaseUrl, token: agWeb.accessToken, workspaceId: ws.id });
      const ggWorker = new Glassgate({ baseUrl: harness.apiBaseUrl, token: agWorker.accessToken, workspaceId: ws.id });

      // Agent Web ALSO has a webhook subscription on sync.*
      await ggWeb.events.subscribe({
        name: 'agent.topic.published',
        arguments: { topic: 'sync.*' },
        delivery: { mode: 'webhook', url: `http://127.0.0.1:${port}/hook`, secret: whSecret },
      });

      // 1. Start same-turn long-poll on Agent Web BEFORE Worker publishes
      const waitPromise = ggWeb.inbox.list({ topic: 'sync.*', waitSeconds: 5 });

      // Give long-poll a brief moment to register its active waiter
      await new Promise((r) => setTimeout(r, 120));

      // 2. bus_agents reports Agent Web as waitingInInbox: true with 1 active webhook subscription
      const dir = await ggWorker.inbox.agents();
      const webEntry = dir.agents.find((a) => a.agentId === agWeb.id);
      expect(webEntry?.waitingInInbox).toBe(true);
      expect(webEntry?.activeWebhookSubscriptions).toBe(1);

      // 3. Worker publishes with `once` idempotency key -> wakes long-poll AND suppresses duplicate webhook!
      const pub1 = await ggWorker.events.publish({
        topic: 'sync.reply',
        summary: 'Audit complete: LGTM',
        threadId: 'thr_same_turn',
        once: 'audit-reply-001',
      });
      expect(pub1.status).toBe('published');
      expect(pub1.suppressedActiveWaiters).toBe(1);
      expect(pub1.deliveriesQueued).toBe(0);

      // Retrying with the exact same `once` key deduplicates cleanly
      const pubDup = await ggWorker.events.publish({
        topic: 'sync.reply',
        summary: 'Audit complete: LGTM (retry)',
        threadId: 'thr_same_turn',
        once: 'audit-reply-001',
      });
      expect(pubDup.status).toBe('deduplicated');
      expect(pubDup.eventId).toBe(pub1.eventId);

      // Same-turn long-poll resolves immediately with the reply
      const waited = await waitPromise;
      expect(waited.items).toHaveLength(1);
      expect(waited.items[0]!.eventId).toBe(pub1.eventId);
      expect(waited.waitedMs).toBeLessThan(4000);
      expect(duplicateWebhookHits).toBe(0);
    } finally {
      hookSrv.close();
    }
  });
});
