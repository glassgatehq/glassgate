import type { GlassgateToolSpec } from '../types.js';

export interface AnthropicToolDefinition {
  name: string;
  description: string;
  input_schema: Record<string, unknown>;
}

/** Maps neutral Glassgate tool specs to Anthropic Messages API / Claude Agent SDK `tools[]`. */
export function toAnthropicTools(specs: GlassgateToolSpec[]): AnthropicToolDefinition[] {
  return specs.map((spec) => ({
    name: spec.name,
    description: spec.description,
    input_schema: spec.parameters,
  }));
}
