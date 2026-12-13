/**
 * Example 02 — One Glassgate Toolset Across Grok, Claude, ChatGPT & Gemini (Vercel AI SDK / Native Adapters)
 *
 * User Story:
 *   Write your agent once with `@glassgate/sdk`. Swap models freely between Grok, Claude, GPT,
 *   and Gemini while Glassgate enforces the exact same Security Profile, Firewall, and Face ID approvals.
 */
import { Glassgate } from '../src/index.js';
import { toVercelAITools } from '../src/adapters/ai-sdk.js';
import { toOpenAITools } from '../src/adapters/openai.js';
import { toAnthropicTools } from '../src/adapters/anthropic.js';
import { toGoogleFunctionDeclarations } from '../src/adapters/google.js';

async function main() {
  const token = process.env.GLASSGATE_AGENT_TOKEN;
  if (!token) throw new Error('Set GLASSGATE_AGENT_TOKEN before running this example.');

  const gg = new Glassgate({
    baseUrl: process.env.GLASSGATE_URL ?? 'http://127.0.0.1:4000',
    token,
  });

  // Compact router meta-tools + cross-agent bus mailbox tools (saves 90%+ tool-schema tokens)
  const specs = await gg.tools({ mode: 'router', includeBusTools: true });

  // 1. Vercel AI SDK (works with @ai-sdk/xai Grok, @ai-sdk/openai, @ai-sdk/anthropic, @ai-sdk/google)
  const vercelTools = toVercelAITools(specs);

  // 2. Native vendor SDK shapes
  const openaiTools = toOpenAITools(specs);
  const anthropicTools = toAnthropicTools(specs);
  const googleTools = toGoogleFunctionDeclarations(specs);

  console.log('Generated provider adapters from 1 Glassgate spec:', {
    vercelToolNames: Object.keys(vercelTools),
    openaiCount: openaiTools.length,
    anthropicCount: anthropicTools.length,
    googleCount: googleTools.length,
  });
}

void main();
