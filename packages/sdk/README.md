# `@glassgate/sdk`

> Tiny, zero-dependency, **untrusted** TypeScript client for Glassgate's `/mcp` gateway, MCP Events (`2026-07-28` / OpenAI ChatGPT / SEP-3415), and Cross-Vendor Agent Bus.
> Every call goes through `apps/api` and `apps/executor` where policy, the Semantic Tool Firewall, `SecretHandle` isolation, human Face ID approvals, and PostgreSQL `FORCE RLS` are enforced.

## User Stories

1. **One Control Plane for Every Model (Grok, ChatGPT, Claude, Gemini, Antigravity, OpenCode):**
   Plug `gg.tools()` into **Vercel AI SDK**, **OpenAI / xAI Grok Responses API** (`gg.remoteMcpConfig()`), **Anthropic**, or **Google GenAI / ADK** without duplicating credentials or OAuth code.
2. **Zero-Token Ambient Event Watching (`events.on`):**
   Sleep with zero LLM tokens burned via `events/poll` or live SSE `events/stream`, waking your agent only when an approval resolves, memory changes, or another agent publishes a topic.
3. **Instant Face ID Resume (`waitForApproval`):**
   Turn a paused `approval_required` write into one `await` backed by `glassgate.approval.resolved`.
4. **Cross-Agent Handoffs ("Pass the Baton"):**
   Grok or OpenCode calls `gg.events.publish({ topic, summary, data })` → wakes ChatGPT (webhook), OpenCode (SSE stream), Grok Bot (Routine Webhook), or queues an inbox handoff for Claude/Gemini (`gg.inbox.list()` + `gg.inbox.readThread(threadId)`).

## Quickstart

```ts
import { Glassgate, PolicyDeniedError, LockdownError } from '@glassgate/sdk';

const gg = new Glassgate({
  baseUrl: 'https://glassgate.example.com',
  token: process.env.GLASSGATE_AGENT_TOKEN!,
});

const ctx = await gg.context();
const hits = await gg.search('create linear issue');
const res = await gg.execute({
  capability: 'linear__create_issue',
  args: { title: 'Investigate flaky CI run' },
  reason: 'CI failed 3 times on main',
});

if (res.status === 'approval_required') {
  const done = await gg.waitForApproval(res.requestId, { approvalId: res.approvalId });
  if (done.approved) console.log('Executed:', done.result);
}
```

## Multi-Provider Adapters

| Provider / Stack | Import | Helper |
| --- | --- | --- |
| **xAI Grok & OpenAI Responses API** (Remote MCP, zero tool loop) | `@glassgate/sdk/openai` | `toRemoteMcpTool(gg)` / `gg.remoteMcpConfig()` |
| **Vercel AI SDK** (Grok, OpenAI, Anthropic, Google, Bedrock) | `@glassgate/sdk/ai-sdk` | `toVercelAITools(specs)` |
| **OpenAI Chat / Responses Function Tools** | `@glassgate/sdk/openai` | `toOpenAITools(specs)` / `toOpenAIResponsesTools(specs)` |
| **Anthropic Messages / Claude Agent SDK** | `@glassgate/sdk/anthropic` | `toAnthropicTools(specs)` |
| **Google GenAI / Gemini / ADK** | `@glassgate/sdk/google` | `toGoogleFunctionDeclarations(specs)` |

## Runnable Examples

- [`examples/01-grok-and-openai-remote-mcp.ts`](./examples/01-grok-and-openai-remote-mcp.ts) — Connect xAI Grok & OpenAI Responses API directly via Remote MCP.
- [`examples/02-vercel-ai-sdk-multi-provider.ts`](./examples/02-vercel-ai-sdk-multi-provider.ts) — One Glassgate toolset across Vercel AI SDK, OpenAI, Anthropic & Google.
- [`examples/03-cross-agent-relay-and-faceid.ts`](./examples/03-cross-agent-relay-and-faceid.ts) — Cross-agent pub/sub + zero-token event listener + thread hydration + Face ID `waitForApproval`.
- [`examples/04-chatgpt-dots-and-thread-hydration.ts`](./examples/04-chatgpt-dots-and-thread-hydration.ts) — MCP `2026-07-28` discovery, `events/list`, and stateless `bus_inbox` drain/ack.

## Monorepo vs. Separate Repository Note

`@glassgate/sdk` lives in `packages/sdk` right now so contracts, MCP Event schemas, and live integration tests stay tightly synchronized while the protocol evolves. Before publishing publicly to npm (or adding Python/Go SDKs), mirroring or extracting into a dedicated `glassgatehq/glassgate-sdk` repository under a permissive license (`MIT`/`Apache-2.0`) allows closed-source applications to depend on the untrusted client SDK without AGPL-3.0 constraints.
