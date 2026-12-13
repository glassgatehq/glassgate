import http from 'node:http';
import { test, expect } from '@playwright/test';
import { Glassgate } from '../../packages/sdk/src/index.js';

const API_BASE = (process.env.PLAYWRIGHT_API_URL ?? 'http://127.0.0.1:4000').replace(/\/+$/, '');
const DEMO_WORKSPACE_ID = '20000000-0000-4000-8000-000000000001';

test.describe('Handoffs & MCP Events Full-Stack E2E', () => {
  test('exercises agent handoff, live SSE thread update, human reply, opaque auto-wake creation, safety-cap pause + Send now, and removal', async ({
    page,
  }) => {
    const runTag = `${Date.now().toString(36)}`;
    const consoleErrors: string[] = [];
    page.on('console', (msg) => {
      if (msg.type() === 'error') {
        const text = msg.text();
        // Ignore expected initial unauthenticated /v1/auth/me 401 before dev sign-in
        if (!text.includes('401')) consoleErrors.push(text);
      }
    });
    page.on('pageerror', (err) => consoleErrors.push(err.message));

    // 1. Start local webhook receiver to verify real HTTP POST deliveries from apps/executor
    const receivedWebhooks: Array<{ auth: string; rawBody: string; parsed: Record<string, unknown> }> = [];
    const webhookServer = http.createServer(async (req, res) => {
      const chunks: Buffer[] = [];
      for await (const c of req) chunks.push(c as Buffer);
      const rawBody = Buffer.concat(chunks).toString('utf8');
      receivedWebhooks.push({
        auth: String(req.headers.authorization ?? ''),
        rawBody,
        parsed: JSON.parse(rawBody) as Record<string, unknown>,
      });
      res.statusCode = 200;
      res.end(JSON.stringify({ ok: true }));
    });
    await new Promise<void>((resolve) => webhookServer.listen(0, '127.0.0.1', resolve));
    const webhookPort = (webhookServer.address() as { port: number }).port;
    const webhookSecret = `grok_e2e_tok_${runTag}_0123456789`;

    // 2. Obtain founder dev session token & create 2 isolated E2E agents via real API
    const loginRes = await fetch(`${API_BASE}/v1/auth/dev-session`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email: 'founder@glassgate.local' }),
    });
    expect(loginRes.status).toBe(200);
    const { token: humanToken } = (await loginRes.json()) as { token: string };
    const humanHeaders = {
      Authorization: `Bearer ${humanToken}`,
      'Content-Type': 'application/json',
    };

    const createAgent = async (name: string, clientType: string, handoffRouting?: Record<string, unknown>) => {
      const res = await fetch(`${API_BASE}/v1/agents`, {
        method: 'POST',
        headers: humanHeaders,
        body: JSON.stringify({
          workspaceId: DEMO_WORKSPACE_ID,
          name,
          clientType,
          preset: 'balanced',
          ...(handoffRouting ? { handoffRouting } : {}),
        }),
      });
      expect(res.status).toBe(201);
      return (await res.json()) as { id: string; accessToken: string };
    };

    const claudeAgent = await createAgent(`E2E Claude ${runTag}`, 'claude', {
      mode: 'allow',
      allowSameProfile: false,
      allowBroadcast: true,
    });
    const chatgptAgent = await createAgent(`E2E ChatGPT ${runTag}`, 'chatgpt', {
      mode: 'allow',
      allowSameProfile: false,
      allowBroadcast: false,
    });

    const ggClaude = new Glassgate({ baseUrl: API_BASE, token: claudeAgent.accessToken, workspaceId: DEMO_WORKSPACE_ID });
    const ggChatGpt = new Glassgate({ baseUrl: API_BASE, token: chatgptAgent.accessToken, workspaceId: DEMO_WORKSPACE_ID });

    let createdSubId: string | null = null;
    let createdRouteId: string | null = null;
    try {
      // 3. Sign in via real Web Cockpit UI & navigate to Handoffs
      await page.goto('/');
      const signInBtn = page.getByTestId('dev-signin-btn');
      await expect(signInBtn).toBeVisible();
      await signInBtn.click();
      await expect(page.getByRole('heading', { name: 'Overview', exact: true })).toBeVisible();

      await page.getByTestId('nav-events').click();
      await expect(page).toHaveURL(/\/events$/);
      await expect(page.getByRole('heading', { name: 'Handoffs', exact: true })).toBeVisible();

      // 3b. Default-deny: before adding an explicit route, Claude -> ChatGPT handoff fails closed!
      await expect(
        ggClaude.events.publish({ topic: 'pr.ready', summary: 'Must fail before route', targetAgentId: chatgptAgent.id }),
      ).rejects.toThrow(/HANDOFF_ROUTE_NOT_ALLOWED|not allowed/i);

      // 3c. Configure the explicit Claude -> ChatGPT route (`Ask first`) right inside the Permissions tab!
      await page.getByTestId('events-subtab-permissions').click();
      await expect(page.getByTestId('handoff-permissions-panel')).toBeVisible();
      await page.getByRole('combobox', { name: 'From (sender)' }).click();
      await page.getByRole('option', { name: new RegExp(`E2E Claude ${runTag}`) }).click();
      await page.getByRole('combobox', { name: 'To (recipient)' }).click();
      await page.getByRole('option', { name: new RegExp(`E2E ChatGPT ${runTag}`) }).click();
      await page.getByTestId('handoff-route-add-btn').click();
      await expect(page.getByText('Saved handoff route.')).toBeVisible({ timeout: 10_000 });
      if (process.env.E2E_SCREENSHOT_DIR) {
        await page.screenshot({ path: `${process.env.E2E_SCREENSHOT_DIR}/handoffs-permissions.png`, fullPage: false });
      }

      const permRes = await fetch(`${API_BASE}/v1/events/handoff-permissions?workspaceId=${DEMO_WORKSPACE_ID}`, {
        headers: humanHeaders,
      });
      const permJson = (await permRes.json()) as {
        routes: Array<{ id: string; sourceId: string; targetId: string }>;
      };
      createdRouteId =
        permJson.routes.find((r) => r.sourceId === claudeAgent.id && r.targetId === chatgptAgent.id)?.id ?? null;
      expect(createdRouteId).toBeTruthy();

      // 4. Real agent publishes a handoff over /mcp -> pauses for owner approval (`Ask first`), then owner clicks "Approve & send"!
      await page.getByTestId('events-subtab-bus').click();
      const threadId = `e2e_thr_${runTag}`;
      const handoffText = `E2E handoff ${runTag}: auth patch green, ready for release notes`;
      const pub = (await ggClaude.events.publish({
        topic: 'pr.ready',
        summary: handoffText,
        targetAgentId: chatgptAgent.id,
        threadId,
        once: `e2e-once-${runTag}`,
      })) as unknown as { status: string; eventId: string };
      expect(pub.status).toBe('pending_approval');

      // ChatGPT MUST NOT see it yet
      expect((await ggChatGpt.inbox.list({ threadId, unreadOnly: true })).items).toHaveLength(0);

      // Owner approves right in the Handoffs UI
      await expect(page.getByTestId(`pending-handoff-${pub.eventId}`)).toBeVisible({ timeout: 10_000 });
      if (process.env.E2E_SCREENSHOT_DIR) {
        await page.screenshot({ path: `${process.env.E2E_SCREENSHOT_DIR}/handoffs-pending-approval.png`, fullPage: false });
      }
      await page.getByTestId(`approve-handoff-${pub.eventId}`).click();
      await expect(page.getByText('Handoff approved and delivered.')).toBeVisible({ timeout: 10_000 });

      const threadItem = page.getByTestId(`thread-item-${threadId}`);
      await expect(threadItem).toBeVisible({ timeout: 10_000 });
      await threadItem.click();
      await expect(page.getByText(handoffText).first()).toBeVisible();

      // 5. Human steps in and replies directly inside the thread -> real agent receives verified human note!
      const humanReply = `E2E steer ${runTag}: hold release email until I review`;
      await page.getByTestId('overseer-summary-input').fill(humanReply);
      await page.getByRole('switch', { name: 'Mark reply urgent' }).click();
      await page.getByTestId('overseer-send-btn').click();

      await expect(page.getByText(humanReply).first()).toBeVisible({ timeout: 10_000 });
      await expect(page.getByText('Your instruction — wakes active agents and resets loop limits').first()).toBeVisible();
      if (process.env.E2E_SCREENSHOT_DIR) {
        await page.screenshot({ path: `${process.env.E2E_SCREENSHOT_DIR}/handoffs-conversation-delete.png`, fullPage: false });
      }

      // Verify ChatGPT actually receives both Claude's handoff AND our verified human reply over MCP
      const inbox = await ggChatGpt.inbox.list({ threadId, unreadOnly: true });
      expect(inbox.items.length).toBeGreaterThanOrEqual(2);
      const overseerItem = inbox.items.find((i) => i.senderKind === 'human_overseer');
      expect(overseerItem).toBeDefined();
      expect(overseerItem?.data.summary).toBe(humanReply);
      expect(overseerItem?.hops).toEqual(['human:overseer']);
      await ggChatGpt.inbox.ack(inbox.items.map((i) => i.eventId));

      // 5b. Delete the conversation cleanly via the Delete button + ConfirmDialog!
      await page.getByTestId('delete-thread-btn').click();
      await expect(page.getByRole('heading', { name: 'Delete this conversation?' })).toBeVisible();
      await page.getByRole('button', { name: 'Delete conversation', exact: true }).click();
      await expect(page.getByText('Conversation deleted.')).toBeVisible({ timeout: 10_000 });
      await expect(page.getByTestId(`thread-item-${threadId}`)).toHaveCount(0);

      // Switch route to `allow` for the automated Auto-Wake turn-cap test
      await fetch(`${API_BASE}/v1/events/handoff-routes`, {
        method: 'PUT',
        headers: humanHeaders,
        body: JSON.stringify({
          workspaceId: DEMO_WORKSPACE_ID,
          sourceKind: 'agent',
          sourceId: claudeAgent.id,
          targetKind: 'agent',
          targetId: chatgptAgent.id,
          effect: 'allow',
        }),
      });

      // 6. Create an Opaque Auto-Wake Grok routine in the UI with safety cap = 1 per 10 min
      const wakeLabel = `E2E Grok Watcher ${runTag}`;
      const wakeTopic = `e2e.${runTag}`;
      await page.getByTestId('add-wake-target-btn').click();
      await expect(page.getByRole('heading', { name: 'Add auto-wake' })).toBeVisible();

      await page.getByTestId('wt-label-input').fill(wakeLabel);
      await page.locator('#wt-topic').fill(wakeTopic);
      await page.getByTestId('wt-url-input').fill(`http://127.0.0.1:${webhookPort}/v1/routines/secret_e2e_${runTag}?key=hidden`);
      await page.getByTestId('wt-secret-input').fill(webhookSecret);
      // Keep message private is ON by default for Grok routine
      await expect(page.getByRole('switch', { name: 'Keep message private' })).toHaveAttribute('aria-checked', 'true');
      // Expand Safety limits & timing and set Pause after = 1
      await page.getByRole('button', { name: /Safety limits & timing/i }).click();
      await page.locator('#wt-turncap').fill('1');
      await page.getByTestId('wt-submit-btn').click();

      // Verify auto-wake appears on Auto-wake tab, with Private ping and WITHOUT exposing the raw secret or query string
      await expect(page.getByText(wakeLabel, { exact: true }).first()).toBeVisible({ timeout: 10_000 });
      await expect(page.getByText('Private ping').first()).toBeVisible();
      await expect(page.locator('body')).not.toContainText(webhookSecret);
      await expect(page.locator('body')).not.toContainText('key=hidden');

      // Capture created subscription ID for cleanup
      const subsListRes = await fetch(`${API_BASE}/v1/events/subscriptions?workspaceId=${DEMO_WORKSPACE_ID}`, {
        headers: humanHeaders,
      });
      const subsList = (await subsListRes.json()) as { subscriptions: Array<{ id: string; label: string | null }> };
      createdSubId = subsList.subscriptions.find((s) => s.label === wakeLabel)?.id ?? null;

      // 7. Publish 2 events on wakeTopic:
      //    - #1 delivers immediately as a ZERO-LEAK opaque wake ping (no sender secret text in HTTP POST!)
      //    - #2 exceeds cap (1/10m) and is PAUSED for safety -> shows "Send now / Skip" banner in UI!
      const confidential1 = `CONFIDENTIAL_E2E_BODY_1_${runTag}`;
      const confidential2 = `CONFIDENTIAL_E2E_BODY_2_${runTag}`;
      const p1 = await ggClaude.events.publish({ topic: wakeTopic, summary: confidential1 });
      expect(p1.deliveriesQueued).toBe(1);

      await expect.poll(() => receivedWebhooks.length, { timeout: 10_000 }).toBe(1);
      expect(receivedWebhooks[0]!.auth).toBe(`Bearer ${webhookSecret}`);
      expect(receivedWebhooks[0]!.rawBody).not.toContain(confidential1);
      expect((receivedWebhooks[0]!.parsed.data as { opaque?: boolean })?.opaque).toBe(true);

      const p2 = await ggClaude.events.publish({ topic: wakeTopic, summary: confidential2 });
      expect(p2.deliveriesQueued).toBe(0);
      expect(p2.deliveriesHeld).toBe(1);

      // Browser receives live SSE update and displays the amber safety-pause banner with "Send now"
      await expect(page.getByText(/auto-wake paused for safety/i)).toBeVisible({ timeout: 10_000 });
      await page.getByRole('button', { name: 'Send now' }).first().click();

      // Clicking "Send now" releases delivery -> real HTTP POST #2 arrives (still opaque!) and banner clears
      await expect.poll(() => receivedWebhooks.length, { timeout: 10_000 }).toBe(2);
      expect(receivedWebhooks[1]!.rawBody).not.toContain(confidential2);
      expect((receivedWebhooks[1]!.parsed.data as { opaque?: boolean })?.opaque).toBe(true);

      // 8. Remove the auto-wake via ··· menu + ConfirmDialog -> stops all future wakes
      await page.getByRole('button', { name: `Actions for ${wakeLabel}` }).click();
      await page.getByRole('menuitem', { name: 'Remove auto-wake' }).click();
      await expect(page.getByRole('heading', { name: 'Remove auto-wake?' })).toBeVisible();
      await page.getByRole('button', { name: 'Remove', exact: true }).click();
      await expect(page.getByText('Auto-wake removed.')).toBeVisible({ timeout: 10_000 });
      createdSubId = null;

      // Subsequent event MUST NOT trigger any webhook delivery
      const p3 = await ggClaude.events.publish({ topic: wakeTopic, summary: `After revoke ${runTag}` });
      expect(p3.deliveriesQueued).toBe(0);
      expect(receivedWebhooks.length).toBe(2);

      // 9. Verify "How it works" tab renders copyable prompts + collapsible SDK drawer
      await page.getByTestId('events-subtab-connect').click();
      await expect(page.getByText('Try a handoff in 10 seconds')).toBeVisible();
      await page.getByRole('button', { name: /Build with code/i }).click();
      await expect(page.getByText("import { Glassgate } from '@glassgate/sdk';")).toBeVisible();

      expect(consoleErrors).toEqual([]);
    } finally {
      webhookServer.close();
      // Best-effort cleanup of E2E agents, route & subscription
      if (createdRouteId) {
        await fetch(`${API_BASE}/v1/events/handoff-routes/${createdRouteId}?workspaceId=${DEMO_WORKSPACE_ID}`, {
          method: 'DELETE',
          headers: { Authorization: `Bearer ${humanToken}` },
        }).catch(() => {});
      }
      if (createdSubId) {
        await fetch(`${API_BASE}/v1/events/subscriptions/${createdSubId}/revoke`, {
          method: 'POST',
          headers: humanHeaders,
          body: JSON.stringify({ workspaceId: DEMO_WORKSPACE_ID }),
        }).catch(() => {});
      }
      for (const ag of [claudeAgent, chatgptAgent]) {
        const delRes = await fetch(`${API_BASE}/v1/agents/${ag.id}?workspaceId=${DEMO_WORKSPACE_ID}`, {
          method: 'DELETE',
          headers: { Authorization: `Bearer ${humanToken}` },
        });
        expect(delRes.status).toBe(200);
      }
    }
  });
});
