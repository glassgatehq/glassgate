import crypto from 'node:crypto';
import http from 'node:http';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { DEMO_IDS, withWorkspaceTransaction } from '@glassgate/database';
import { restoreFromLockdown, triggerGlobalLockdown } from '@glassgate/approvals';
import { parseRootKeyring } from '@glassgate/credentials';
import { runEventDeliverySweep } from '../../apps/executor/src/index.js';
import { createGlassgateHarness, type GlassgateTestHarness } from '../harness/index.js';
import { Glassgate } from '../../packages/sdk/src/index.js';

describe('MCP Events & Agent Bus Mandatory Security Regressions', () => {
  let harness: GlassgateTestHarness;

  beforeAll(async () => {
    harness = await createGlassgateHarness({ withExecutor: true });
  });

  afterAll(async () => {
    await restoreFromLockdown(harness.pool, DEMO_IDS.userId).catch(() => {});
    await harness.close();
  });

  it('denies glassgate_app and glassgate_worker access to mcp_event_subscription_secrets and enforces FORCE RLS across workspaces', async () => {
    const human = await harness.loginDevSession();
    const wsA = await harness.createWorkspace(human, { name: 'Events Sec WS A' });
    const wsB = await harness.createWorkspace(human, { name: 'Events Sec WS B' });

    const agA = await harness.createAgent(human, {
      workspaceId: wsA.id,
      name: 'Agent A',
      preset: 'balanced',
      handoffRouting: { mode: 'allow', allowSameProfile: true, allowBroadcast: true },
    });
    const agA2 = await harness.createAgent(human, {
      workspaceId: wsA.id,
      name: 'Agent A Peer',
      preset: 'balanced',
      handoffRouting: { mode: 'receive_only', allowSameProfile: false, allowBroadcast: false },
    });
    await fetch(`${harness.apiBaseUrl}/v1/events/handoff-routes`, {
      method: 'PUT',
      headers: { ...human.headers, 'Content-Type': 'application/json' },
      body: JSON.stringify({
        workspaceId: wsA.id,
        sourceKind: 'agent',
        sourceId: agA.id,
        targetKind: 'agent',
        targetId: agA2.id,
        effect: 'allow',
      }),
    });

    const whSecret = `whsec_${crypto.randomBytes(32).toString('base64')}`;
    const receiver = http.createServer(async (req, res) => {
      const chunks: Buffer[] = [];
      for await (const c of req) chunks.push(c as Buffer);
      const parsed = JSON.parse(Buffer.concat(chunks).toString('utf8')) as { challenge?: string };
      res.setHeader('content-type', 'application/json');
      res.end(JSON.stringify({ challenge: parsed.challenge }));
    });
    await new Promise<void>((resolve) => receiver.listen(0, '127.0.0.1', resolve));
    const port = (receiver.address() as { port: number }).port;

    try {
      const ggA = new Glassgate({ baseUrl: harness.apiBaseUrl, token: agA.accessToken, workspaceId: wsA.id });
      const sub = await ggA.events.subscribe({
        name: 'agent.topic.published',
        arguments: { topic: 'sec.test' },
        delivery: { mode: 'webhook', url: `http://127.0.0.1:${port}/hook`, secret: whSecret },
      });
      expect(sub.id).toMatch(/^sub_/);

      // 1. glassgate_app MUST be denied SELECT on mcp_event_subscription_secrets
      await expect(
        withWorkspaceTransaction(
          harness.pool,
          wsA.id,
          async (client) => client.query('SELECT * FROM mcp_event_subscription_secrets'),
          { role: 'glassgate_app' },
        ),
      ).rejects.toThrow(/permission denied/i);

      // 2. glassgate_worker MUST be denied SELECT on mcp_event_subscription_secrets
      await expect(
        withWorkspaceTransaction(
          harness.pool,
          wsA.id,
          async (client) => client.query('SELECT * FROM mcp_event_subscription_secrets'),
          { role: 'glassgate_worker' },
        ),
      ).rejects.toThrow(/permission denied/i);

      // 3. glassgate_executor CAN read wsA secret, MUST see 0 rows under wsB (FORCE RLS)
      const secA = await withWorkspaceTransaction(
        harness.pool,
        wsA.id,
        async (client) => client.query('SELECT id FROM mcp_event_subscription_secrets'),
        { role: 'glassgate_executor' },
      );
      expect(secA.rowCount).toBe(1);

      const secB = await withWorkspaceTransaction(
        harness.pool,
        wsB.id,
        async (client) => client.query('SELECT id FROM mcp_event_subscription_secrets'),
        { role: 'glassgate_executor' },
      );
      expect(secB.rowCount).toBe(0);

      // 4. Cross-workspace FORCE RLS on subscriptions & bus events
      await ggA.events.publish({ topic: 'sec.test', summary: 'WS A confidential event' });
      const subSeenByB = await withWorkspaceTransaction(
        harness.pool,
        wsB.id,
        async (client) => client.query('SELECT id FROM mcp_event_subscriptions'),
        { role: 'glassgate_app' },
      );
      expect(subSeenByB.rowCount).toBe(0);

      const busSeenByB = await withWorkspaceTransaction(
        harness.pool,
        wsB.id,
        async (client) => client.query('SELECT id FROM agent_bus_events'),
        { role: 'glassgate_app' },
      );
      expect(busSeenByB.rowCount).toBe(0);
    } finally {
      receiver.close();
    }
  });

  it('halts queued webhook deliveries immediately on Global Lockdown and rejects SSRF callbacks & runaway loops', async () => {
    const human = await harness.loginDevSession();
    const ws = await harness.createWorkspace(human, { name: 'Events Lockdown WS' });
    const agPub = await harness.createAgent(human, {
      workspaceId: ws.id,
      name: 'Pub Agent',
      preset: 'balanced',
      handoffRouting: { mode: 'allow', allowSameProfile: true, allowBroadcast: true },
    });
    const agSub = await harness.createAgent(human, {
      workspaceId: ws.id,
      name: 'Sub Agent',
      preset: 'balanced',
      handoffRouting: { mode: 'allow', allowSameProfile: true, allowBroadcast: true },
    });
    const agRo = await harness.createAgent(human, { workspaceId: ws.id, name: 'RO Agent', preset: 'read-only' });
    await fetch(`${harness.apiBaseUrl}/v1/events/handoff-routes`, {
      method: 'PUT',
      headers: { ...human.headers, 'Content-Type': 'application/json' },
      body: JSON.stringify({
        workspaceId: ws.id,
        sourceKind: 'agent',
        sourceId: agPub.id,
        targetKind: 'agent',
        targetId: agSub.id,
        effect: 'allow',
      }),
    });

    const whSecret = `whsec_${crypto.randomBytes(32).toString('base64')}`;
    let webhookHits = 0;
    const receiver = http.createServer(async (req, res) => {
      const chunks: Buffer[] = [];
      for await (const c of req) chunks.push(c as Buffer);
      const parsed = JSON.parse(Buffer.concat(chunks).toString('utf8')) as { type?: string; challenge?: string };
      if (parsed.type === 'verification') {
        res.setHeader('content-type', 'application/json');
        res.end(JSON.stringify({ challenge: parsed.challenge }));
        return;
      }
      webhookHits += 1;
      res.statusCode = 200;
      res.end('ok');
    });
    await new Promise<void>((resolve) => receiver.listen(0, '127.0.0.1', resolve));
    const port = (receiver.address() as { port: number }).port;

    try {
      const ggPub = new Glassgate({ baseUrl: harness.apiBaseUrl, token: agPub.accessToken, workspaceId: ws.id });
      const ggSub = new Glassgate({ baseUrl: harness.apiBaseUrl, token: agSub.accessToken, workspaceId: ws.id });
      const ggRo = new Glassgate({ baseUrl: harness.apiBaseUrl, token: agRo.accessToken, workspaceId: ws.id });

      // 1. Read-only agent cannot publish to Agent Bus
      await expect(ggRo.events.publish({ topic: 'blocked.ro', summary: 'Should fail' })).rejects.toThrow(/POLICY_DENIED|DEFAULT_DENY|denied/i);

      // 2. Infinite loop breaker: hopCount >= 3 is rejected
      await expect(
        ggPub.events.publish({ topic: 'loop.test', summary: 'Hop 3', hopCount: 3 }),
      ).rejects.toThrow(/BUS_HOP_LIMIT_EXCEEDED|hop count/i);

      // 3. SSRF callback URLs (metadata IP, reserved CIDR, fragment) fail closed with CallbackEndpointError (-32015 / -32027)
      for (const badUrl of [
        'http://169.254.169.254/latest/meta-data',
        'https://192.88.99.1/hook',
        'https://receiver.example.com/hook#fragment',
      ]) {
        await expect(
          ggSub.events.subscribe({
            name: 'agent.topic.published',
            arguments: { topic: 'lockdown.test' },
            delivery: { mode: 'webhook', url: badUrl, secret: whSecret },
          }),
        ).rejects.toMatchObject({ code: 'RPC_-32027' });
      }

      // 4. Subscribe cleanly, then activate Global Lockdown BEFORE executor dispatches delivery
      await ggSub.events.subscribe({
        name: 'agent.topic.published',
        arguments: { topic: 'lockdown.test' },
        delivery: { mode: 'webhook', url: `http://127.0.0.1:${port}/hook`, secret: whSecret },
      });

      // Queue delivery with debounce so immediate nudge doesn't fire before lockdown
      await withWorkspaceTransaction(
        harness.pool,
        ws.id,
        async (client) => {
          await client.query(
            `UPDATE mcp_event_subscriptions SET debounce_ms = 0 WHERE workspace_id = $1`,
            [ws.id],
          );
        },
        { role: 'glassgate_app' },
      );

      // Insert queued delivery directly via bus publish WITHOUT executor dispatch, then trigger lockdown
      await withWorkspaceTransaction(
        harness.pool,
        ws.id,
        async (client) => {
          const subRow = await client.query<{ id: string }>(
            'SELECT id FROM mcp_event_subscriptions WHERE workspace_id = $1 LIMIT 1',
            [ws.id],
          );
          await client.query(
            `INSERT INTO mcp_event_deliveries (
               workspace_id, subscription_pk, event_id, event_name, payload_json, status, next_attempt_at
             ) VALUES ($1,$2,'evt_locked_1','agent.topic.published',$3::jsonb,'queued',now() - interval '1 second')`,
            [
              ws.id,
              subRow.rows[0]!.id,
              JSON.stringify({
                eventId: 'evt_locked_1',
                name: 'agent.topic.published',
                timestamp: new Date().toISOString(),
                data: { topic: 'lockdown.test', summary: 'Must never leave Glassgate during lockdown' },
              }),
            ],
          );
        },
        { role: 'glassgate_app' },
      );

      await triggerGlobalLockdown(harness.pool, DEMO_IDS.userId, 'security test lockdown');

      const keyring = parseRootKeyring({ singleKey: harness.rootWrappingKey });
      try {
        const sweep = await runEventDeliverySweep(harness.pool, keyring, {
          workspaceId: ws.id,
          allowInsecureLocalForTest: true,
        });
        expect(sweep.blocked).toBeGreaterThanOrEqual(1);
        expect(sweep.delivered).toBe(0);
        expect(webhookHits).toBe(0);
      } finally {
        keyring.dispose();
        await restoreFromLockdown(harness.pool, DEMO_IDS.userId);
      }
    } finally {
      receiver.close();
    }
  });

  it('enforces server-side hop tracking (defeats forged hopCount: 0), MCP 2026-07-28 header validation (-32020/-32022), opaque wake zero-leak, URL scrubbing, and per-target turn-cap holding', async () => {
    const human = await harness.loginDevSession();
    const ws = await harness.createWorkspace(human, { name: 'Events Hardening WS' });
    const agA = await harness.createAgent(human, {
      workspaceId: ws.id,
      name: 'Loop Agent A',
      preset: 'balanced',
      handoffRouting: { mode: 'allow', allowSameProfile: true, allowBroadcast: true },
    });
    const agB = await harness.createAgent(human, {
      workspaceId: ws.id,
      name: 'Loop Agent B',
      preset: 'balanced',
      handoffRouting: { mode: 'allow', allowSameProfile: true, allowBroadcast: true },
    });
    for (const [src, tgt] of [
      [agA.id, agB.id],
      [agB.id, agA.id],
    ]) {
      await fetch(`${harness.apiBaseUrl}/v1/events/handoff-routes`, {
        method: 'PUT',
        headers: { ...human.headers, 'Content-Type': 'application/json' },
        body: JSON.stringify({
          workspaceId: ws.id,
          sourceKind: 'agent',
          sourceId: src,
          targetKind: 'agent',
          targetId: tgt,
          effect: 'allow',
        }),
      });
    }

    const ggA = new Glassgate({ baseUrl: harness.apiBaseUrl, token: agA.accessToken, workspaceId: ws.id });
    const ggB = new Glassgate({ baseUrl: harness.apiBaseUrl, token: agB.accessToken, workspaceId: ws.id });

    // 1. Strict MCP 2026-07-28 header validation: Mcp-Method mismatch -> -32020
    const badMethodRes = await fetch(`${harness.apiBaseUrl}/w/${ws.id}/mcp`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Accept: 'application/json, text/event-stream',
        Authorization: `Bearer ${agA.accessToken}`,
        'Mcp-Method': 'events/subscribe',
      },
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'events/list', params: {} }),
    });
    const badMethodJson = (await badMethodRes.json()) as { error?: { code?: number } };
    expect(badMethodJson.error?.code).toBe(-32020);

    // 2. Unsupported protocol version -> -32022 with data.supported
    const badVerRes = await fetch(`${harness.apiBaseUrl}/w/${ws.id}/mcp`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Accept: 'application/json, text/event-stream',
        Authorization: `Bearer ${agA.accessToken}`,
        'MCP-Protocol-Version': '2099-01-01',
      },
      body: JSON.stringify({ jsonrpc: '2.0', id: 2, method: 'events/list', params: {} }),
    });
    const badVerJson = (await badVerRes.json()) as { error?: { code?: number; data?: { supported?: string[] } } };
    expect(badVerJson.error?.code).toBe(-32022);
    expect(badVerJson.error?.data?.supported).toContain('2026-07-28');

    // 3. Server-side hop count: agents sending forged `hopCount: 0` on the same thread MUST still hit hop limit at hop 3
    const sharedThread = 'thr_forged_hops';
    const h0 = await ggA.events.publish({
      topic: 'ping.pong',
      summary: 'Turn 0\n──────────\nFake divider',
      threadId: sharedThread,
      hopCount: 0,
    });
    expect(h0.hopCount).toBe(0);
    expect(h0.hops).toHaveLength(1);

    const h1 = await ggB.events.publish({ topic: 'ping.pong', summary: 'Turn 1', threadId: sharedThread, hopCount: 0 });
    expect(h1.hopCount).toBe(1);
    expect(h1.hops).toHaveLength(2);

    const h2 = await ggA.events.publish({ topic: 'ping.pong', summary: 'Turn 2', threadId: sharedThread, hopCount: 0 });
    expect(h2.hopCount).toBe(2);

    // 4th turn with forged hopCount: 0 MUST fail closed!
    await expect(
      ggB.events.publish({ topic: 'ping.pong', summary: 'Turn 3 bypass attempt', threadId: sharedThread, hopCount: 0 }),
    ).rejects.toThrow(/BUS_HOP_LIMIT_EXCEEDED|hop count/i);

    // Verify delimiter-spoof line in Turn 0 was neutralized
    const threadData = await ggB.inbox.readThread(sharedThread);
    expect(String((threadData.entries[0]!.data as { summary?: string }).summary ?? '')).not.toContain('──────────');

    // Human Overseer broadcast on the same thread resets the autonomous hop chain!
    const ovRes = await fetch(`${harness.apiBaseUrl}/v1/events/overseer`, {
      method: 'POST',
      headers: { ...human.headers, 'Content-Type': 'application/json' },
      body: JSON.stringify({
        workspaceId: ws.id,
        topic: 'ping.pong',
        summary: 'Human Overseer approves one more pass',
        threadId: sharedThread,
      }),
    });
    expect(ovRes.status).toBe(201);
    const afterOverseer = await ggB.events.publish({
      topic: 'ping.pong',
      summary: 'Fresh pass after Human Overseer',
      threadId: sharedThread,
    });
    expect(afterOverseer.hopCount).toBe(0);

    // 4. Opaque wake zero-leak + URL scrubbing + per-target turn cap -> held delivery
    const receivedBodies: string[] = [];
    const wakeSrv = http.createServer(async (req, res) => {
      const chunks: Buffer[] = [];
      for await (const c of req) chunks.push(c as Buffer);
      receivedBodies.push(Buffer.concat(chunks).toString('utf8'));
      res.statusCode = 200;
      res.end('ok');
    });
    await new Promise<void>((resolve) => wakeSrv.listen(0, '127.0.0.1', resolve));
    const wakePort = (wakeSrv.address() as { port: number }).port;

    try {
      const createRes = await fetch(`${harness.apiBaseUrl}/v1/events/wake-targets`, {
        method: 'POST',
        headers: { ...human.headers, 'Content-Type': 'application/json' },
        body: JSON.stringify({
          workspaceId: ws.id,
          label: 'Opaque Cap Routine',
          targetKind: 'grok_bot_webhook',
          eventName: 'agent.topic.published',
          arguments: { topic: 'cap.test' },
          callbackUrl: `http://127.0.0.1:${wakePort}/v1/secret-routine-token-9999?token=do_not_expose`,
          secret: 'bearer_secret_0123456789',
          opaqueWake: true,
          maxWakesPerWindow: 2,
        }),
      });
      expect(createRes.status).toBe(201);

      // Subscription list API MUST scrub query string & path secret tail
      const subsRes = await fetch(`${harness.apiBaseUrl}/v1/events/subscriptions?workspaceId=${ws.id}`, {
        headers: human.headers,
      });
      const subsJson = (await subsRes.json()) as {
        subscriptions: Array<{ callbackUrlRedacted: string; opaqueWake: boolean }>;
      };
      expect(subsJson.subscriptions[0]!.opaqueWake).toBe(true);
      expect(subsJson.subscriptions[0]!.callbackUrlRedacted).not.toContain('do_not_expose');
      expect(subsJson.subscriptions[0]!.callbackUrlRedacted).not.toContain('secret-routine-token-9999');

      // Publish 3 events: first 2 queue normally, 3rd MUST be held (not dropped!) by turn cap
      const p1 = await ggA.events.publish({ topic: 'cap.test', summary: 'PRIVATE_DATA_SHOULD_NOT_LEAK_1' });
      const p2 = await ggA.events.publish({ topic: 'cap.test', summary: 'PRIVATE_DATA_SHOULD_NOT_LEAK_2' });
      const p3 = await ggA.events.publish({ topic: 'cap.test', summary: 'HELD_BY_TURN_CAP_3' });
      expect(p1.deliveriesQueued).toBe(1);
      expect(p2.deliveriesQueued).toBe(1);
      expect(p3.deliveriesQueued).toBe(0);
      expect(p3.deliveriesHeld).toBe(1);

      for (let i = 0; i < 30 && receivedBodies.length < 2; i += 1) {
        await new Promise((r) => setTimeout(r, 25));
      }
      expect(receivedBodies.length).toBeGreaterThanOrEqual(1);
      for (const b of receivedBodies) {
        expect(b).not.toContain('PRIVATE_DATA_SHOULD_NOT_LEAK');
        expect(b).toContain('"opaque":true');
      }

      // Owner sees 1 held delivery and can release it
      const heldRes = await fetch(`${harness.apiBaseUrl}/v1/events/deliveries/held?workspaceId=${ws.id}`, {
        headers: human.headers,
      });
      const heldJson = (await heldRes.json()) as { deliveries: Array<{ id: string; reason: string }> };
      expect(heldJson.deliveries).toHaveLength(1);
      expect(heldJson.deliveries[0]!.reason).toBe('turn_cap_held');

      const relRes = await fetch(`${harness.apiBaseUrl}/v1/events/deliveries/${heldJson.deliveries[0]!.id}/release`, {
        method: 'POST',
        headers: { ...human.headers, 'Content-Type': 'application/json' },
        body: JSON.stringify({ workspaceId: ws.id }),
      });
      expect(relRes.status).toBe(200);
    } finally {
      wakeSrv.close();
    }
  });

  it('enforces default-deny handoffs per profile, zero peer leakage, privilege-escalation approval guard, explicit deny override, and FORCE RLS on agent_handoff_routes', async () => {
    const human = await harness.loginDevSession();
    const wsA = await harness.createWorkspace(human, { name: 'Handoff Isolation WS A' });
    const wsB = await harness.createWorkspace(human, { name: 'Handoff Isolation WS B' });

    // 1. Default-deny: freshly created agents (no handoffRouting configured) CANNOT publish, read inbox, or enumerate peers!
    const isolatedA = await harness.createAgent(human, { workspaceId: wsA.id, name: 'Isolated ChatGPT', clientType: 'chatgpt', preset: 'balanced' });
    const isolatedB = await harness.createAgent(human, { workspaceId: wsA.id, name: 'Isolated OpenCode', clientType: 'opencode', preset: 'balanced' });
    const ggIsoA = new Glassgate({ baseUrl: harness.apiBaseUrl, token: isolatedA.accessToken, workspaceId: wsA.id });
    const ggIsoB = new Glassgate({ baseUrl: harness.apiBaseUrl, token: isolatedB.accessToken, workspaceId: wsA.id });

    await expect(
      ggIsoA.events.publish({ topic: 'handoff.test', summary: 'Should fail default-deny', targetAgentId: isolatedB.id }),
    ).rejects.toThrow(/HANDOFFS_DISABLED_FOR_PROFILE|turned off/i);
    await expect(ggIsoB.inbox.list()).rejects.toThrow(/HANDOFFS_DISABLED_FOR_PROFILE|turned off/i);
    const isoPeers = await ggIsoA.inbox.agents();
    expect(isoPeers.agents).toEqual([]);

    // 2. Two distinct profiles: Narrow Profile (no memory:write) vs High-Privilege Profile (memory:write + broader access)
    const createProfile = async (body: Record<string, unknown>) => {
      const res = await fetch(`${harness.apiBaseUrl}/v1/profiles`, {
        method: 'POST',
        headers: { ...human.headers, 'Content-Type': 'application/json' },
        body: JSON.stringify({ workspaceId: wsA.id, ...body }),
      });
      expect(res.status).toBe(201);
      return ((await res.json()) as { profile: { id: string } }).profile;
    };

    const lowProfile = await createProfile({
      name: 'Research Only',
      description: 'No direct memory writes',
      basePreset: 'balanced',
      allowedScopes: ['mcp:tools', 'memory:read', 'memory:propose', 'skills:read'],
      handoffRouting: { mode: 'allow', allowSameProfile: false, allowBroadcast: false },
    });
    const highProfile = await createProfile({
      name: 'Production Builder',
      description: 'Direct memory write & production tools',
      basePreset: 'balanced',
      allowedScopes: ['mcp:tools', 'memory:read', 'memory:propose', 'memory:write', 'skills:read'],
      handoffRouting: { mode: 'allow', allowSameProfile: false, allowBroadcast: false },
    });

    const agLow = await harness.createAgent(human, {
      workspaceId: wsA.id,
      name: 'Grok Triage',
      clientType: 'grok',
      profileId: lowProfile.id,
    });
    const agHigh = await harness.createAgent(human, {
      workspaceId: wsA.id,
      name: 'OpenCode Prod',
      clientType: 'opencode',
      profileId: highProfile.id,
    });

    const ggLow = new Glassgate({ baseUrl: harness.apiBaseUrl, token: agLow.accessToken, workspaceId: wsA.id });
    const ggHigh = new Glassgate({ baseUrl: harness.apiBaseUrl, token: agHigh.accessToken, workspaceId: wsA.id });

    // 3. Even with both profiles set to `allow`, cross-profile handoff STILL fails closed without an explicit route!
    await expect(
      ggLow.events.publish({ topic: 'deploy.run', summary: 'Deploy now', targetAgentId: agHigh.id }),
    ).rejects.toThrow(/HANDOFF_ROUTE_NOT_ALLOWED|not allowed/i);
    expect((await ggLow.inbox.agents()).agents).toEqual([]);

    // 4. Add profile -> profile `allow` route (allowEscalation: false) -> MUST automatically tighten to `pending_approval`!
    const routeRes = await fetch(`${harness.apiBaseUrl}/v1/events/handoff-routes`, {
      method: 'PUT',
      headers: { ...human.headers, 'Content-Type': 'application/json' },
      body: JSON.stringify({
        workspaceId: wsA.id,
        sourceKind: 'profile',
        sourceId: lowProfile.id,
        targetKind: 'profile',
        targetId: highProfile.id,
        effect: 'allow',
        allowEscalation: false,
      }),
    });
    expect(routeRes.status).toBe(200);

    // Cross-workspace FORCE RLS on agent_handoff_routes: WS B sees 0 rows!
    const routesSeenByB = await withWorkspaceTransaction(
      harness.pool,
      wsB.id,
      async (client) => client.query('SELECT id FROM agent_handoff_routes'),
      { role: 'glassgate_app' },
    );
    expect(routesSeenByB.rowCount).toBe(0);

    // Now low-privilege agent sends handoff to high-privilege agent -> MUST pause as pending_approval!
    const pausedPub = (await ggLow.events.publish({
      topic: 'deploy.request',
      summary: 'Please ship build 42',
      targetAgentId: agHigh.id,
    })) as unknown as { status: string; eventId: string; approvalStatus?: string; approvalReason?: string };
    expect(pausedPub.status).toBe('pending_approval');
    expect(pausedPub.approvalReason).toBe('privilege_escalation_guard');

    // High-privilege agent MUST see ZERO unread messages before owner approves!
    expect((await ggHigh.inbox.list({ unreadOnly: true })).items).toHaveLength(0);

    // Owner approves the pending handoff -> immediately visible in High-privilege agent's inbox!
    const approveRes = await fetch(`${harness.apiBaseUrl}/v1/events/bus/${pausedPub.eventId}/approve`, {
      method: 'POST',
      headers: { ...human.headers, 'Content-Type': 'application/json' },
      body: JSON.stringify({ workspaceId: wsA.id }),
    });
    expect(approveRes.status).toBe(200);

    const inboxAfterApprove = await ggHigh.inbox.list({ unreadOnly: true });
    expect(inboxAfterApprove.items).toHaveLength(1);
    expect(inboxAfterApprove.items[0]!.eventId).toBe(pausedPub.eventId);

    // 5. Rejected pending handoff NEVER reaches target agent
    const pausedPub2 = (await ggLow.events.publish({
      topic: 'deploy.sneaky',
      summary: 'Suspicious command',
      targetAgentId: agHigh.id,
    })) as unknown as { status: string; eventId: string };
    expect(pausedPub2.status).toBe('pending_approval');

    const rejectRes = await fetch(`${harness.apiBaseUrl}/v1/events/bus/${pausedPub2.eventId}/reject`, {
      method: 'POST',
      headers: { ...human.headers, 'Content-Type': 'application/json' },
      body: JSON.stringify({ workspaceId: wsA.id }),
    });
    expect(rejectRes.status).toBe(200);
    const inboxAfterReject = await ggHigh.inbox.list({ unreadOnly: false });
    expect(inboxAfterReject.items.some((i) => i.eventId === pausedPub2.eventId)).toBe(false);

    // 6. Explicit agent -> agent `deny` route overrides broader profile -> profile `allow` route!
    const denyRes = await fetch(`${harness.apiBaseUrl}/v1/events/handoff-routes`, {
      method: 'PUT',
      headers: { ...human.headers, 'Content-Type': 'application/json' },
      body: JSON.stringify({
        workspaceId: wsA.id,
        sourceKind: 'agent',
        sourceId: agLow.id,
        targetKind: 'agent',
        targetId: agHigh.id,
        effect: 'deny',
      }),
    });
    expect(denyRes.status).toBe(200);
    await expect(
      ggLow.events.publish({ topic: 'deploy.blocked', summary: 'Should be blocked by explicit deny', targetAgentId: agHigh.id }),
    ).rejects.toThrow(/HANDOFF_EXPLICITLY_DENIED|not allowed/i);
  });
});
