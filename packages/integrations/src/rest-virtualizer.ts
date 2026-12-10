import { validateOutboundUrl } from './ssrf.js';
import { globalToolMetrics } from './metrics.js';
import { redactSensitiveOutput } from './mcp-gateway.js';

export interface VirtualRestToolSpec {
  name: string;
  description: string;
  method: 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE';
  urlTemplate: string;
  headers?: Record<string, string>;
  timeoutMs?: number;
}

export interface VirtualRestResult {
  status: number;
  body: string;
  latencyMs: number;
}

export function renderUrlTemplate(template: string, params: Record<string, unknown>): string {
  return template.replace(/\{([A-Za-z0-9_]+)\}/g, (_match, key: string) => {
    const value = params[key];
    if (value === undefined || value === null) {
      throw new Error(`Missing required URL template parameter: ${key}`);
    }
    return encodeURIComponent(String(value));
  });
}

export async function executeVirtualRestTool(
  spec: VirtualRestToolSpec,
  args: {
    pathParams?: Record<string, unknown>;
    query?: Record<string, string | number | boolean>;
    body?: unknown;
  },
  traceId?: string,
): Promise<VirtualRestResult> {
  const startedAt = Date.now();
  const baseUrl = renderUrlTemplate(spec.urlTemplate, args.pathParams ?? {});
  const url = new URL(baseUrl);
  if (args.query) {
    for (const [k, v] of Object.entries(args.query)) {
      url.searchParams.set(k, String(v));
    }
  }

  await validateOutboundUrl(url.toString());

  const timeoutMs = spec.timeoutMs ?? 15_000;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);

  try {
    const res = await fetch(url.toString(), {
      method: spec.method,
      headers: {
        Accept: 'application/json, text/plain;q=0.9',
        ...(args.body !== undefined ? { 'Content-Type': 'application/json' } : {}),
        ...(traceId ? { 'X-Glassgate-Trace-Id': traceId } : {}),
        ...(spec.headers ?? {}),
      },
      body: args.body !== undefined && spec.method !== 'GET' ? JSON.stringify(args.body) : undefined,
      signal: controller.signal,
    });

    const rawText = await res.text();
    const latencyMs = Date.now() - startedAt;

    globalToolMetrics.record({
      toolName: spec.name,
      gatewayId: 'virtual-rest',
      status: res.ok ? 'success' : 'error',
      latencyMs,
      timestamp: Date.now(),
    });

    return {
      status: res.status,
      body: redactSensitiveOutput(rawText.slice(0, 65_536)),
      latencyMs,
    };
  } catch (err) {
    const latencyMs = Date.now() - startedAt;
    globalToolMetrics.record({
      toolName: spec.name,
      gatewayId: 'virtual-rest',
      status: 'error',
      latencyMs,
      timestamp: Date.now(),
    });
    throw err;
  } finally {
    clearTimeout(timer);
  }
}
