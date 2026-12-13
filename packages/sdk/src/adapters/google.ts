import type { GlassgateToolSpec } from '../types.js';

export interface GoogleFunctionDeclaration {
  name: string;
  description: string;
  parameters: Record<string, unknown>;
}

/** Maps neutral Glassgate tool specs to Google GenAI / Gemini / ADK `functionDeclarations[]`. */
export function toGoogleFunctionDeclarations(specs: GlassgateToolSpec[]): GoogleFunctionDeclaration[] {
  return specs.map((spec) => ({
    name: spec.name,
    description: spec.description,
    parameters: spec.parameters,
  }));
}
