# `@glassgate/sdk` (MVP — Draft)

> Tiny, **untrusted** TypeScript client for the Glassgate `/mcp` gateway. It is ergonomics only:
> every call goes through `apps/api`, where policy, the tool firewall, `SecretHandle` isolation,
> human approvals, and PostgreSQL RLS are enforced. The SDK never holds credentials or evaluates policy.
>
> **Status:** design draft — no code shipped yet. License `AGPL-3.0-only` for now.

## Why

MCP is the surface for interactive AI harnesses. This SDK is for **code-first agents** (CI bots,
scripts, small services) that want typed calls and a single `await` for human approvals instead of
polling `approval_status` and unwrapping MCP JSON-RPC payloads.

## The whole surface (4 methods)

```ts
import { Glassgate, PolicyDeniedError, LockdownError } from '@glassgate/sdk';

// Scoped AI App token (gg_at_...) from the Web Cockpit, already bound to a workspace + Profile.
const gg = new Glassgate({
  baseUrl: 'https://glassgate.example.com',
  token: process.env.GLASSGATE_AGENT_TOKEN!,
});

// 1. context: active workspace, Security Profile, connected apps.
const ctx = await gg.context();

// 2. search: find a capability by intent.
const hits = await gg.search('create a github issue');

// 3. execute: run it. Returns the result, or an approval-required handle.
const res = await gg.execute({
  capability: 'github:create_issue',
  args: { repo: 'glassgatehq/glassgate', title: 'Investigate flaky test' },
  reason: 'CI saw 3 failures on main', // untrusted; shown as Unverified
});

// 4. waitForApproval: turn a pending write into one await (polls approval_status).
if (res.status === 'approval_required') {
  const done = await gg.waitForApproval(res.requestId); // resolves on approve / deny / expire
  if (done.approved) console.log('created', done.result);
}
```

Deny and lockdown surface as typed errors:

```ts
try {
  await gg.execute({ capability: 'gmail:send_email', args: { to: 'team@example.com' } });
} catch (err) {
  if (err instanceof PolicyDeniedError) { /* blocked by Profile */ }
  else if (err instanceof LockdownError) { process.exit(1); /* global lockdown */ }
}
```

## Provider-agnostic tools (plug into any model SDK)

`tools()` returns Glassgate's router meta-tools in one neutral format; a small adapter maps that into
each provider's native tool shape. The model picks a tool, and `invoke` runs it through `/mcp` so
policy, firewall, and approvals still apply.

```ts
// One neutral format the SDK produces.
interface GlassgateToolSpec {
  name: string;            // "search_capabilities" | "execute_capability"
  description: string;
  parameters: object;      // JSON Schema from the router
  invoke(args: unknown): Promise<unknown>; // -> gg.execute under the hood
}

const specs = await gg.tools({ mode: 'router' }); // 'router' (compact) | 'direct' (specific capabilities)
```

```ts
// OpenAI
import { toOpenAITools } from '@glassgate/sdk/openai';
import OpenAI from 'openai';

const openai = new OpenAI();
const resp = await openai.chat.completions.create({
  model: 'gpt-5',
  messages: [{ role: 'user', content: 'Open a GitHub issue for the flaky test' }],
  tools: toOpenAITools(specs), // [{ type:'function', function:{ name, description, parameters } }]
});

for (const call of resp.choices[0].message.tool_calls ?? []) {
  const spec = specs.find((s) => s.name === call.function.name)!;
  const result = await spec.invoke(JSON.parse(call.function.arguments));
  // result may be { status:'approval_required', requestId } -> await gg.waitForApproval(requestId)
}
```

```ts
// Same specs, different provider — only the mapping differs.
import { toAnthropicTools } from '@glassgate/sdk/anthropic'; // { name, description, input_schema }
import { toVercelAITools } from '@glassgate/sdk/ai-sdk';     // { [name]: tool({ parameters, execute }) }

const anthropicTools = toAnthropicTools(specs);
const aiSdkTools      = toVercelAITools(specs);
```

## Not in the MVP

Python SDK, SSE push, memory/skills helpers, triggers, signing. Added later only if this proves useful.
