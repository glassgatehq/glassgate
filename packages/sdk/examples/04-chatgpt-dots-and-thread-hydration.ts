/**
 * Example 04 — ChatGPT Work / Dots MCP Events Subscription + Mailbox Drain for Stateless Clients
 *
 * User Story:
 *   Demonstrates:
 *   (a) How ChatGPT / OpenClaw discovers and subscribes via MCP Events webhooks (`events/list` + `events/subscribe`), and
 *   (b) How a stateless web/CLI agent checks `unreadInboxCount` in `glassgate_context`, drains `bus_inbox`, and acks processed handoffs.
 */
import { Glassgate } from '../src/index.js';

async function main() {
  const token = process.env.GLASSGATE_AGENT_TOKEN;
  if (!token) throw new Error('Set GLASSGATE_AGENT_TOKEN before running this example.');

  const gg = new Glassgate({
    baseUrl: process.env.GLASSGATE_URL ?? 'http://127.0.0.1:4000',
    token,
  });

  // 1. Discover MCP 2026-07-28 capabilities + available event types
  const discovery = await gg.events.discover();
  const catalog = await gg.events.list();
  console.log('Supported MCP versions:', discovery.supportedVersions);
  console.log('Available events:', catalog.events.map((e) => `${e.name} [${e.delivery.join(',')}]`));

  // 2. Stateless agent turn: check context -> drain unread handoffs -> ack
  const ctx = await gg.context();
  console.log(`Workspace "${ctx.workspace.name}" — unread agent inbox: ${ctx.unreadInboxCount ?? 0}`);

  if ((ctx.unreadInboxCount ?? 0) > 0) {
    const inbox = await gg.inbox.list({ unreadOnly: true, limit: 10 });
    for (const item of inbox.items) {
      console.log(`- [${item.topic}] ${String(item.data.summary ?? '')} (tainted=${item.tainted})`);
    }
    if (inbox.items.length > 0) {
      await gg.inbox.ack(inbox.items.map((i) => i.eventId));
    }
  }
}

void main();
