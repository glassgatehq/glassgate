/**
 * Example 01 — Connect xAI Grok & OpenAI Responses API directly to Glassgate Remote MCP
 *
 * User Story:
 *   Give Grok (xAI) or GPT (OpenAI) secure, policy-governed access to Gmail, Linear, Notion,
 *   Memory Vaults, and the Cross-Agent Bus — WITH Glassgate Face ID approvals on writes
 *   (especially valuable on xAI where Responses API does not implement client-side `require_approval`).
 *
 * Run:
 *   GLASSGATE_URL=https://glassgate.example.com GLASSGATE_AGENT_TOKEN=gg_at_... XAI_API_KEY=... \
 *     npx tsx packages/sdk/examples/01-grok-and-openai-remote-mcp.ts
 */
import { Glassgate } from '../src/index.js';
import { toRemoteMcpTool } from '../src/adapters/openai.js';

async function main() {
  const token = process.env.GLASSGATE_AGENT_TOKEN;
  if (!token) throw new Error('Set GLASSGATE_AGENT_TOKEN before running this example.');

  const gg = new Glassgate({
    baseUrl: process.env.GLASSGATE_URL ?? 'http://127.0.0.1:4000',
    token,
  });

  // Drop-in Remote MCP tool config for xAI Responses API (POST https://api.x.ai/v1/responses)
  // AND OpenAI Responses API (POST https://api.openai.com/v1/responses).
  const mcpTool = toRemoteMcpTool(gg, {
    label: 'glassgate',
    allowedTools: ['glassgate_context', 'search_capabilities', 'execute_capability', 'bus_publish', 'bus_inbox'],
  });

  const xaiPayload = {
    model: 'grok-4',
    input: [
      {
        role: 'user',
        content:
          'Research top 3 AI security trends today, then call bus_publish(topic="market.brief") so ChatGPT and Claude can pick it up.',
      },
    ],
    tools: [mcpTool],
  };

  console.log('Ready xAI / OpenAI Responses API payload (secret redacted):');
  console.log(JSON.stringify({ ...xaiPayload, tools: [{ ...mcpTool, authorization: 'Bearer ***' }] }, null, 2));

  if (process.env.XAI_API_KEY) {
    const res = await fetch('https://api.x.ai/v1/responses', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${process.env.XAI_API_KEY}`,
      },
      body: JSON.stringify(xaiPayload),
    });
    console.log('xAI status:', res.status, await res.text());
  }
}

void main();
