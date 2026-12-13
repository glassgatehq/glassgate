import type { Glassgate } from '../client.js';
import type { GlassgateRemoteMcpConfig, GlassgateToolSpec } from '../types.js';

export interface OpenAIChatCompletionTool {
  type: 'function';
  function: {
    name: string;
    description: string;
    parameters: Record<string, unknown>;
  };
}

export interface OpenAIResponsesFunctionTool {
  type: 'function';
  name: string;
  description: string;
  parameters: Record<string, unknown>;
}

/** Maps neutral Glassgate tool specs to OpenAI Chat Completions / xAI OpenAI-compatible `tools[]`. */
export function toOpenAITools(specs: GlassgateToolSpec[]): OpenAIChatCompletionTool[] {
  return specs.map((spec) => ({
    type: 'function',
    function: {
      name: spec.name,
      description: spec.description,
      parameters: spec.parameters,
    },
  }));
}

/** Maps neutral Glassgate tool specs to OpenAI / xAI Responses API function `tools[]`. */
export function toOpenAIResponsesTools(specs: GlassgateToolSpec[]): OpenAIResponsesFunctionTool[] {
  return specs.map((spec) => ({
    type: 'function',
    name: spec.name,
    description: spec.description,
    parameters: spec.parameters,
  }));
}

/**
 * Produces a server-side Remote MCP tool entry ready for **xAI Grok Responses API**,
 * **xAI Speech-to-Speech**, or **OpenAI Responses API** (`tools: [toRemoteMcpTool(gg)]`).
 */
export function toRemoteMcpTool(
  gg: Glassgate,
  options?: { label?: string; description?: string; allowedTools?: string[] },
): GlassgateRemoteMcpConfig {
  return gg.remoteMcpConfig(options);
}
