/**
 * Example 03 — Cross-Agent Relay Race + Zero-Token Idle Watching + Instant Face ID Resume
 *
 * User Story:
 *   1. Agent A (e.g. Grok / researcher) publishes a finding on topic "incident.triage".
 *   2. Agent B (this worker) sleeps with ZERO LLM tokens burned via `gg.events.on(..., { mode: 'stream' })`.
 *   3. When the event arrives, Agent B hydrates the full handoff thread (`glassgate://bus/threads/...`),
 *      executes an approval-gated write, and awaits Face ID via `gg.waitForApproval(requestId)`
 *      (woken immediately by `glassgate.approval.resolved`).
 */
import { Glassgate, PolicyDeniedError, LockdownError } from '../src/index.js';

async function main() {
  const token = process.env.GLASSGATE_AGENT_TOKEN;
  if (!token) throw new Error('Set GLASSGATE_AGENT_TOKEN before running this example.');

  const gg = new Glassgate({
    baseUrl: process.env.GLASSGATE_URL ?? 'http://127.0.0.1:4000',
    token,
  });

  // Watch Agent Bus live (use mode: 'poll' for serverless/stateless zero-token polling)
  const listener = gg.events.on(
    'agent.topic.published',
    { topic: 'incident.*' },
    async (evt) => {
      console.log(`[wake] received ${evt.eventId} on ${String(evt.data.topic)}: ${String(evt.data.summary)}`);

      // Hydrate full shared thread context on demand (claim-check pattern)
      if (typeof evt.data.threadId === 'string') {
        const thread = await gg.inbox.readThread(evt.data.threadId);
        console.log(`Hydrated thread (${thread.entries.length} entries, tainted=${thread.hadTaintedEvent})`);
      }

      try {
        const res = await gg.execute({
          capability: 'linear__create_issue',
          args: { title: String(evt.data.summary ?? 'Follow-up') },
          reason: `Triggered by cross-agent event ${evt.eventId}`,
        });

        if (res.status === 'approval_required' && typeof res.requestId === 'string') {
          console.log(`Paused for iPhone/Mac Face ID approval (${res.requestId})...`);
          const done = await gg.waitForApproval(res.requestId, {
            approvalId: typeof res.approvalId === 'string' ? res.approvalId : undefined,
          });
          console.log('Approval resolved:', done.approved ? 'APPROVED' : done.status, done.result);
        }
      } catch (err) {
        if (err instanceof LockdownError) {
          console.error('Global lockdown active — stopping worker immediately.');
          listener.close();
        } else if (err instanceof PolicyDeniedError) {
          console.warn('Action denied by Security Profile:', err.reasonCode);
        } else {
          throw err;
        }
      }
    },
    { mode: 'auto' },
  );

  // Publish a sample event to demonstrate the relay
  const published = await gg.events.publish({
    topic: 'incident.triage',
    summary: 'API latency spike detected in eu-central',
    data: { service: 'checkout', p95Ms: 1420 },
  });
  console.log('Published bus event:', published.eventId, 'thread:', published.threadUri);

  // Stop after 5s in demo mode
  setTimeout(() => listener.close(), 5_000);
}

void main();
