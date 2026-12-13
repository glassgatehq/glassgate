import type { GlassgateToolSpec } from '../types.js';

export interface VercelAISdkToolEntry {
  description: string;
  inputSchema: Record<string, unknown>;
  parameters: Record<string, unknown>;
  execute: (args: Record<string, unknown>) => Promise<unknown>;
}

/**
 * Maps neutral Glassgate tool specs into a tool map compatible with Vercel AI SDK
 * (`generateText` / `streamText` / `ToolLoopAgent`), working seamlessly across
 * `@ai-sdk/xai` (Grok), `@ai-sdk/openai` (GPT), `@ai-sdk/anthropic` (Claude), and `@ai-sdk/google` (Gemini).
 */
export function toVercelAITools(specs: GlassgateToolSpec[]): Record<string, VercelAISdkToolEntry> {
  const out: Record<string, VercelAISdkToolEntry> = {};
  for (const spec of specs) {
    out[spec.name] = {
      description: spec.description,
      inputSchema: spec.parameters,
      parameters: spec.parameters,
      execute: (args: Record<string, unknown>) => spec.invoke(args),
    };
  }
  return out;
}
