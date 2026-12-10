import Fastify from '../../apps/api/node_modules/fastify/fastify.js';

export interface MockMcpTool {
  name: string;
  title?: string;
  description?: string;
  inputSchema?: Record<string, unknown>;
  annotations?: {
    readOnlyHint?: boolean;
    destructiveHint?: boolean;
    idempotentHint?: boolean;
    openWorldHint?: boolean;
    [key: string]: unknown;
  };
  _meta?: Record<string, unknown>;
}

export interface MockMcpResource {
  uri: string;
  name: string;
  title?: string;
  description?: string;
  mimeType?: string;
  text?: string;
}

export interface MockMcpPrompt {
  name: string;
  title?: string;
  description?: string;
  arguments?: Array<{ name: string; description?: string; required?: boolean }>;
}

export interface MockMcpRecordedCall {
  method: string;
  name?: string;
  uri?: string;
  arguments?: Record<string, unknown>;
  headers: Record<string, string | string[] | undefined>;
}

export interface StartMockMcpServerOptions {
  path?: string;
  protocolVersion?: string;
  serverInfo?: {
    name: string;
    title?: string;
    version: string;
    websiteUrl?: string;
    icons?: Array<{ src: string; mimeType?: string }>;
  };
  instructions?: string | (() => string | undefined);
  tools?: MockMcpTool[] | (() => MockMcpTool[]);
  resources?: MockMcpResource[] | (() => MockMcpResource[]);
  resourceTemplates?: Array<Record<string, unknown>>;
  prompts?: MockMcpPrompt[] | (() => MockMcpPrompt[]);
  onToolCall?: (
    name: string,
    args: Record<string, unknown>,
    headers: Record<string, string | string[] | undefined>,
  ) =>
    | Promise<{ content: Array<Record<string, unknown>>; isError?: boolean }>
    | { content: Array<Record<string, unknown>>; isError?: boolean };
  onResourceRead?: (
    uri: string,
  ) =>
    | Promise<{ contents: Array<{ uri: string; mimeType?: string; text: string }> }>
    | { contents: Array<{ uri: string; mimeType?: string; text: string }> };
  onPromptGet?: (
    name: string,
    args: Record<string, unknown>,
  ) =>
    | Promise<{ description?: string; messages: Array<Record<string, unknown>> }>
    | { description?: string; messages: Array<Record<string, unknown>> };
}

export interface MockMcpServerHandle {
  origin: string;
  url: string;
  calls: MockMcpRecordedCall[];
  clearCalls(): void;
  close(): Promise<void>;
}

const DEFAULT_TOOLS: MockMcpTool[] = [
  {
    name: 'read_item',
    description: 'Read a single item safely',
    annotations: { readOnlyHint: true },
    inputSchema: { type: 'object', properties: { id: { type: 'string' } } },
  },
  {
    name: 'list_items',
    description: 'List items safely',
    annotations: { readOnlyHint: true },
    inputSchema: { type: 'object', properties: { q: { type: 'string' } } },
  },
  {
    name: 'create_item',
    description: 'Create an item',
    annotations: { readOnlyHint: false, destructiveHint: false },
    inputSchema: { type: 'object', properties: { name: { type: 'string' } }, required: ['name'] },
  },
];

export async function startMockMcpServer(
  options: StartMockMcpServerOptions = {},
): Promise<MockMcpServerHandle> {
  const routePath = options.path ?? '/mcp';
  const calls: MockMcpRecordedCall[] = [];
  const server = Fastify();

  server.post(routePath, async (req) => {
    const rpc = (req.body ?? {}) as {
      id?: number | string | null;
      method: string;
      params?: {
        name?: string;
        uri?: string;
        arguments?: Record<string, unknown>;
      };
    };

    const resolveTools = () =>
      typeof options.tools === 'function' ? options.tools() : (options.tools ?? DEFAULT_TOOLS);
    const resolveResources = () =>
      typeof options.resources === 'function' ? options.resources() : (options.resources ?? []);
    const resolvePrompts = () =>
      typeof options.prompts === 'function' ? options.prompts() : (options.prompts ?? []);
    const resolveInstructions = () =>
      typeof options.instructions === 'function' ? options.instructions() : options.instructions;

    if (rpc.method === 'initialize') {
      const instructions = resolveInstructions();
      return {
        jsonrpc: '2.0',
        id: rpc.id,
        result: {
          protocolVersion: options.protocolVersion ?? '2025-11-25',
          capabilities: {
            tools: {},
            resources: {},
            prompts: {},
          },
          serverInfo: options.serverInfo ?? { name: 'MockMcpServer', version: '1.0.0' },
          ...(instructions !== undefined ? { instructions } : {}),
        },
      };
    }

    if (rpc.method === 'notifications/initialized') {
      return { jsonrpc: '2.0', id: rpc.id ?? null, result: {} };
    }

    if (rpc.method === 'tools/list') {
      calls.push({ method: 'tools/list', headers: req.headers });
      return {
        jsonrpc: '2.0',
        id: rpc.id,
        result: { tools: resolveTools() },
      };
    }

    if (rpc.method === 'tools/call') {
      const name = rpc.params?.name ?? 'unknown';
      const args = rpc.params?.arguments ?? {};
      calls.push({ method: 'tools/call', name, arguments: args, headers: req.headers });
      const result = options.onToolCall
        ? await options.onToolCall(name, args, req.headers)
        : {
            content: [{ type: 'text', text: JSON.stringify({ ok: true, tool: name, args }) }],
          };
      return {
        jsonrpc: '2.0',
        id: rpc.id,
        result,
      };
    }

    if (rpc.method === 'resources/list') {
      calls.push({ method: 'resources/list', headers: req.headers });
      return {
        jsonrpc: '2.0',
        id: rpc.id,
        result: {
          resources: resolveResources().map(({ text: _text, ...meta }) => meta),
        },
      };
    }

    if (rpc.method === 'resources/templates/list') {
      return {
        jsonrpc: '2.0',
        id: rpc.id,
        result: { resourceTemplates: options.resourceTemplates ?? [] },
      };
    }

    if (rpc.method === 'resources/read') {
      const uri = rpc.params?.uri ?? '';
      calls.push({ method: 'resources/read', uri, headers: req.headers });
      if (options.onResourceRead) {
        const result = await options.onResourceRead(uri);
        return { jsonrpc: '2.0', id: rpc.id, result };
      }
      const match = resolveResources().find((r) => r.uri === uri);
      return {
        jsonrpc: '2.0',
        id: rpc.id,
        result: {
          contents: [
            {
              uri,
              mimeType: match?.mimeType ?? 'text/plain',
              text: match?.text ?? `Mock content for ${uri}`,
            },
          ],
        },
      };
    }

    if (rpc.method === 'prompts/list') {
      calls.push({ method: 'prompts/list', headers: req.headers });
      return {
        jsonrpc: '2.0',
        id: rpc.id,
        result: { prompts: resolvePrompts() },
      };
    }

    if (rpc.method === 'prompts/get') {
      const name = rpc.params?.name ?? '';
      const args = rpc.params?.arguments ?? {};
      calls.push({ method: 'prompts/get', name, arguments: args, headers: req.headers });
      if (options.onPromptGet) {
        const result = await options.onPromptGet(name, args);
        return { jsonrpc: '2.0', id: rpc.id, result };
      }
      return {
        jsonrpc: '2.0',
        id: rpc.id,
        result: {
          description: `Mock prompt ${name}`,
          messages: [{ role: 'user', content: { type: 'text', text: `Prompt ${name}` } }],
        },
      };
    }

    return { jsonrpc: '2.0', id: rpc.id, result: {} };
  });

  const origin = await server.listen({ port: 0, host: '127.0.0.1' });
  return {
    origin,
    url: `${origin}${routePath}`,
    calls,
    clearCalls() {
      calls.length = 0;
    },
    async close() {
      await server.close();
    },
  };
}
