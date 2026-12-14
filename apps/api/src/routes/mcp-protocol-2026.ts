import type { FastifyRequest } from 'fastify';
import type { StreamableHTTPServerTransport } from '@modelcontextprotocol/sdk/server/streamableHttp.js';
import type { JSONRPCMessage } from '@modelcontextprotocol/sdk/types.js';
import {
  MCP_EVENT_ERROR_CODES,
  SUPPORTED_MCP_PROTOCOL_VERSIONS,
  type McpEventErrorEra,
} from '@glassgate/contracts';

/**
 * MCP 2026-07-28 cacheable operations (SEP-2549).
 *
 * Every response in Glassgate is tenant-, workspace-, and Security-Profile-scoped,
 * so `cacheScope` MUST always be `'private'`.
 */
export const MCP_2026_CACHEABLE_HINTS: Record<string, { ttlMs: number; cacheScope: 'private' }> = {
  'server/discover': { ttlMs: 30_000, cacheScope: 'private' },
  'tools/list': { ttlMs: 30_000, cacheScope: 'private' },
  'prompts/list': { ttlMs: 30_000, cacheScope: 'private' },
  'resources/list': { ttlMs: 30_000, cacheScope: 'private' },
  'resources/templates/list': { ttlMs: 30_000, cacheScope: 'private' },
  'resources/read': { ttlMs: 0, cacheScope: 'private' },
  'events/list': { ttlMs: 30_000, cacheScope: 'private' },
};

export interface JsonRpcRequestEnvelope {
  jsonrpc?: string;
  id?: string | number | null;
  method?: string;
  params?: Record<string, unknown>;
}

export interface McpHeaderValidationError {
  code: number;
  message: string;
  data?: Record<string, unknown>;
}

const BASE64_SENTINEL_RE = /^=\?base64\?([A-Za-z0-9+/=]+)\?=$/;

/**
 * Decodes an MCP 2026-07-28 header value that may use the `=?base64?...?=` sentinel
 * encoding (SEP-2243) for non-ASCII or whitespace-padded names/URIs.
 */
export function decodeMcpHeaderValue(raw: string): string {
  const match = raw.match(BASE64_SENTINEL_RE);
  if (!match?.[1]) return raw;
  try {
    return Buffer.from(match[1], 'base64').toString('utf8');
  } catch {
    return raw;
  }
}

export function detectRequestProtocolEra(req: FastifyRequest, body: unknown): McpEventErrorEra {
  const hdr = typeof req.headers['mcp-protocol-version'] === 'string' ? req.headers['mcp-protocol-version'].trim() : '';
  if (hdr === '2026-07-28') return '2026-07-28';

  const items = Array.isArray(body) ? body : body && typeof body === 'object' ? [body] : [];
  for (const item of items) {
    if (!item || typeof item !== 'object') continue;
    const reqObj = item as JsonRpcRequestEnvelope;
    const meta = reqObj.params?._meta;
    if (
      meta &&
      typeof meta === 'object' &&
      (meta as Record<string, unknown>)['io.modelcontextprotocol/protocolVersion'] === '2026-07-28'
    ) {
      return '2026-07-28';
    }
    if (reqObj.method === 'server/discover') return '2026-07-28';
  }
  return 'legacy';
}

function extractBodyResourceName(body: JsonRpcRequestEnvelope): string | undefined {
  const params = body.params;
  if (!params || typeof params !== 'object') return undefined;
  if (typeof params.name === 'string') return params.name;
  if (typeof params.uri === 'string') return params.uri;
  return undefined;
}

/**
 * Validates MCP 2026-07-28 HTTP request metadata headers (`Mcp-Method`, `Mcp-Name`,
 * `MCP-Protocol-Version`) against the JSON-RPC body, while preserving backward
 * compatibility with legacy clients that omit those headers.
 */
export function validateMcp2026RequestHeaders(
  req: FastifyRequest,
  body: JsonRpcRequestEnvelope,
): McpHeaderValidationError | null {
  const mcpMethodHeader = typeof req.headers['mcp-method'] === 'string' ? req.headers['mcp-method'].trim() : '';
  if (mcpMethodHeader && body.method && mcpMethodHeader !== body.method) {
    return {
      code: MCP_EVENT_ERROR_CODES.methodHeaderMismatch,
      message: `Mcp-Method header "${mcpMethodHeader}" does not match JSON-RPC method "${body.method}"`,
      data: { headerMethod: mcpMethodHeader, bodyMethod: body.method },
    };
  }

  const rawMcpNameHeader = typeof req.headers['mcp-name'] === 'string' ? req.headers['mcp-name'] : '';
  if (rawMcpNameHeader) {
    const decodedHeaderName = decodeMcpHeaderValue(rawMcpNameHeader.trim());
    const expectedName = extractBodyResourceName(body);
    if (expectedName !== undefined && decodedHeaderName !== expectedName) {
      return {
        code: MCP_EVENT_ERROR_CODES.methodHeaderMismatch,
        message: `Mcp-Name header "${decodedHeaderName}" does not match request body target "${expectedName}"`,
        data: { headerName: decodedHeaderName, bodyName: expectedName },
      };
    }
  }

  const hdrVersion =
    typeof req.headers['mcp-protocol-version'] === 'string' ? req.headers['mcp-protocol-version'].trim() : '';
  const metaVersion =
    body.params?._meta &&
    typeof body.params._meta === 'object' &&
    typeof (body.params._meta as Record<string, unknown>)['io.modelcontextprotocol/protocolVersion'] === 'string'
      ? String((body.params._meta as Record<string, unknown>)['io.modelcontextprotocol/protocolVersion']).trim()
      : '';

  if (hdrVersion && metaVersion && hdrVersion !== metaVersion) {
    return {
      code: MCP_EVENT_ERROR_CODES.methodHeaderMismatch,
      message: `MCP-Protocol-Version header "${hdrVersion}" does not match _meta protocolVersion "${metaVersion}"`,
      data: { headerVersion: hdrVersion, metaVersion },
    };
  }

  const requestedVersion = metaVersion || hdrVersion;
  if (requestedVersion && !(SUPPORTED_MCP_PROTOCOL_VERSIONS as readonly string[]).includes(requestedVersion)) {
    return {
      code: MCP_EVENT_ERROR_CODES.unsupportedProtocolVersion,
      message: `Unsupported MCP protocol version "${requestedVersion}"`,
      data: {
        supported: [...SUPPORTED_MCP_PROTOCOL_VERSIONS],
        requested: requestedVersion,
      },
    };
  }

  return null;
}

export function collectJsonRpcMethodsById(body: unknown): Map<string | number, string> {
  const map = new Map<string | number, string>();
  const items = Array.isArray(body) ? body : body && typeof body === 'object' ? [body] : [];
  for (const item of items) {
    if (!item || typeof item !== 'object') continue;
    const req = item as JsonRpcRequestEnvelope;
    if ((typeof req.id === 'string' || typeof req.id === 'number') && typeof req.method === 'string') {
      map.set(req.id, req.method);
    }
  }
  return map;
}

/**
 * Upgrades an outgoing JSON-RPC message produced by `@modelcontextprotocol/sdk` v1.x
 * to conform to MCP revision `2026-07-28`:
 * - Adds required `resultType: 'complete'` on every result (SEP-2322)
 * - Adds required `ttlMs` and `cacheScope: 'private'` on cacheable results (SEP-2549)
 * - Adds `_meta['io.modelcontextprotocol/serverInfo']` (SEP-2575)
 * - Deterministically orders `tools/list` results by tool name for caching stability
 * - Maps legacy resource-not-found error `-32002` to `-32602` on `resources/read` (SEP-2164)
 */
export function transformMcp2026OutgoingMessage(
  message: JSONRPCMessage,
  opts: {
    method?: string;
    serverInfo: Record<string, unknown>;
  },
): JSONRPCMessage {
  const msg = message as unknown as Record<string, unknown>;

  if ('result' in msg && msg.result && typeof msg.result === 'object' && !Array.isArray(msg.result)) {
    const rawResult = msg.result as Record<string, unknown>;
    const resultType =
      typeof rawResult.resultType === 'string' && rawResult.resultType.length > 0
        ? rawResult.resultType
        : 'complete';

    const cacheHint =
      resultType === 'complete' && opts.method ? MCP_2026_CACHEABLE_HINTS[opts.method] : undefined;

    const existingMeta =
      rawResult._meta && typeof rawResult._meta === 'object' && !Array.isArray(rawResult._meta)
        ? (rawResult._meta as Record<string, unknown>)
        : {};

    const nextResult: Record<string, unknown> = {
      ...rawResult,
      resultType,
      ...(cacheHint
        ? {
            ttlMs:
              typeof rawResult.ttlMs === 'number' && Number.isInteger(rawResult.ttlMs) && rawResult.ttlMs >= 0
                ? rawResult.ttlMs
                : cacheHint.ttlMs,
            cacheScope:
              rawResult.cacheScope === 'public' || rawResult.cacheScope === 'private'
                ? rawResult.cacheScope
                : cacheHint.cacheScope,
          }
        : {}),
      _meta: {
        ...existingMeta,
        'io.modelcontextprotocol/serverInfo':
          existingMeta['io.modelcontextprotocol/serverInfo'] ?? opts.serverInfo,
      },
    };

    // MCP 2026-07-28: servers SHOULD return tools from tools/list in deterministic order
    if (opts.method === 'tools/list' && Array.isArray(nextResult.tools)) {
      nextResult.tools = [...nextResult.tools].sort((a, b) => {
        const na = typeof (a as { name?: unknown })?.name === 'string' ? (a as { name: string }).name : '';
        const nb = typeof (b as { name?: unknown })?.name === 'string' ? (b as { name: string }).name : '';
        return na.localeCompare(nb);
      });
    }

    return {
      ...msg,
      result: nextResult,
    } as unknown as JSONRPCMessage;
  }

  // SEP-2164: resource not found error code changed from -32002 to -32602 in 2026-07-28
  if ('error' in msg && msg.error && typeof msg.error === 'object' && !Array.isArray(msg.error)) {
    const err = msg.error as Record<string, unknown>;
    if (opts.method === 'resources/read' && err.code === -32002) {
      return {
        ...msg,
        error: {
          ...err,
          code: -32602,
        },
      } as unknown as JSONRPCMessage;
    }
  }

  return message;
}

/**
 * Wraps a `StreamableHTTPServerTransport` instance so every JSON-RPC response sent for
 * a negotiated MCP `2026-07-28` request conforms to the 2026-07-28 wire schema while
 * leaving legacy (`2025-11-25` and earlier) requests untouched.
 */
export function decorateTransportForMcp2026(
  transport: StreamableHTTPServerTransport,
  opts: {
    requestMethodsById: Map<string | number, string>;
    serverInfo: Record<string, unknown>;
  },
): void {
  const originalSend = transport.send.bind(transport);
  transport.send = async (message, sendOptions) => {
    const msgId = (message as { id?: unknown }).id;
    const method =
      typeof msgId === 'string' || typeof msgId === 'number'
        ? opts.requestMethodsById.get(msgId)
        : undefined;
    const upgraded = transformMcp2026OutgoingMessage(message, {
      method,
      serverInfo: opts.serverInfo,
    });
    return originalSend(upgraded, sendOptions);
  };
}
