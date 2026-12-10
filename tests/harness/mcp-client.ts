import { Client } from '../../apps/api/node_modules/@modelcontextprotocol/sdk/dist/esm/client/index.js';
import { StreamableHTTPClientTransport } from '../../apps/api/node_modules/@modelcontextprotocol/sdk/dist/esm/client/streamableHttp.js';

export interface ConnectMcpClientOptions {
  baseUrl: string;
  accessToken: string;
  workspaceId?: string;
  toolMode?: 'router' | 'direct';
  clientName?: string;
  clientVersion?: string;
}

export interface McpClientHandle {
  client: Client;
  transport: StreamableHTTPClientTransport;
  listTools(): ReturnType<Client['listTools']>;
  callTool(name: string, args?: Record<string, unknown>): ReturnType<Client['callTool']>;
  callToolJson<T = Record<string, unknown>>(
    name: string,
    args?: Record<string, unknown>,
  ): Promise<{ isError: boolean; data: T; rawText: string }>;
  listResources(): ReturnType<Client['listResources']>;
  readResource(uri: string): ReturnType<Client['readResource']>;
  listPrompts(): ReturnType<Client['listPrompts']>;
  getPrompt(name: string, args?: Record<string, string>): ReturnType<Client['getPrompt']>;
  close(): Promise<void>;
}

export async function connectMcpClient(
  options: ConnectMcpClientOptions,
): Promise<McpClientHandle> {
  const path = options.workspaceId ? `/w/${options.workspaceId}/mcp` : '/mcp';
  const url = new URL(`${options.baseUrl}${path}`);
  if (options.toolMode) {
    url.searchParams.set('toolMode', options.toolMode);
  }

  const client = new Client(
    {
      name: options.clientName ?? 'glassgate-test-client',
      version: options.clientVersion ?? '1.0.0',
    },
    { capabilities: {} },
  );
  const transport = new StreamableHTTPClientTransport(url, {
    requestInit: {
      headers: {
        Authorization: `Bearer ${options.accessToken}`,
      },
    },
  });
  await client.connect(transport);

  return {
    client,
    transport,
    listTools() {
      return client.listTools();
    },
    callTool(name, args = {}) {
      return client.callTool({ name, arguments: args });
    },
    async callToolJson<T = Record<string, unknown>>(name: string, args: Record<string, unknown> = {}) {
      const res = await client.callTool({ name, arguments: args });
      const content = Array.isArray(res.content) ? res.content : [];
      const firstText = content.find(
        (item): item is { type: 'text'; text: string } =>
          typeof item === 'object' &&
          item !== null &&
          'type' in item &&
          item.type === 'text' &&
          'text' in item &&
          typeof item.text === 'string',
      );
      const rawText = firstText?.text ?? '{}';
      let data: T;
      try {
        data = JSON.parse(rawText) as T;
      } catch {
        data = { text: rawText } as T;
      }
      return {
        isError: Boolean(res.isError),
        data,
        rawText,
      };
    },
    listResources() {
      return client.listResources();
    },
    readResource(uri: string) {
      return client.readResource({ uri });
    },
    listPrompts() {
      return client.listPrompts();
    },
    getPrompt(name: string, args?: Record<string, string>) {
      return client.getPrompt({ name, arguments: args });
    },
    async close() {
      await transport.close().catch(() => {});
    },
  };
}
