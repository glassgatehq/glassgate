import { describe, expect, it } from 'vitest';
import type { FastifyRequest } from 'fastify';
import type { JSONRPCMessage } from '@modelcontextprotocol/sdk/types.js';
import {
  collectJsonRpcMethodsById,
  decodeMcpHeaderValue,
  detectRequestProtocolEra,
  transformMcp2026OutgoingMessage,
  validateMcp2026RequestHeaders,
} from '../src/routes/mcp-protocol-2026.js';

const SERVER_INFO = { name: 'Glassgate', version: '0.5.1' };

function fakeReq(headers: Record<string, string>): FastifyRequest {
  return { headers } as unknown as FastifyRequest;
}

describe('MCP 2026-07-28 protocol compliance helpers', () => {
  it('adds resultType, private caching hints, serverInfo _meta, and deterministic tool sorting on 2026-07-28 responses', () => {
    const toolsMsg: JSONRPCMessage = {
      jsonrpc: '2.0',
      id: 1,
      result: {
        tools: [
          { name: 'z_tool', inputSchema: { type: 'object' } },
          { name: 'a_tool', inputSchema: { type: 'object' } },
        ],
      },
    };
    const upgradedTools = transformMcp2026OutgoingMessage(toolsMsg, {
      method: 'tools/list',
      serverInfo: SERVER_INFO,
    }) as { result: Record<string, unknown> };

    expect(upgradedTools.result.resultType).toBe('complete');
    expect(upgradedTools.result.ttlMs).toBe(30_000);
    expect(upgradedTools.result.cacheScope).toBe('private');
    expect((upgradedTools.result._meta as Record<string, unknown>)['io.modelcontextprotocol/serverInfo']).toEqual(
      SERVER_INFO,
    );
    expect((upgradedTools.result.tools as Array<{ name: string }>).map((t) => t.name)).toEqual(['a_tool', 'z_tool']);

    // Cacheable resources/read uses ttlMs: 0 + private scope
    const readRes = transformMcp2026OutgoingMessage(
      { jsonrpc: '2.0', id: 2, result: { contents: [{ uri: 'glassgate://skills/test', text: 'hi' }] } },
      { method: 'resources/read', serverInfo: SERVER_INFO },
    ) as { result: Record<string, unknown> };
    expect(readRes.result.resultType).toBe('complete');
    expect(readRes.result.ttlMs).toBe(0);
    expect(readRes.result.cacheScope).toBe('private');

    // Non-cacheable tools/call includes resultType and serverInfo, no ttlMs/cacheScope
    const callRes = transformMcp2026OutgoingMessage(
      { jsonrpc: '2.0', id: 3, result: { content: [{ type: 'text', text: 'ok' }], _meta: { traceId: 't1' } } },
      { method: 'tools/call', serverInfo: SERVER_INFO },
    ) as { result: Record<string, unknown> };
    expect(callRes.result.resultType).toBe('complete');
    expect(callRes.result.ttlMs).toBeUndefined();
    expect(callRes.result.cacheScope).toBeUndefined();
    expect(callRes.result._meta).toEqual({
      traceId: 't1',
      'io.modelcontextprotocol/serverInfo': SERVER_INFO,
    });

    // Interim input_required results MUST NOT receive caching hints
    const inputReqRes = transformMcp2026OutgoingMessage(
      { jsonrpc: '2.0', id: 4, result: { resultType: 'input_required', inputRequests: [] } },
      { method: 'resources/read', serverInfo: SERVER_INFO },
    ) as { result: Record<string, unknown> };
    expect(inputReqRes.result.resultType).toBe('input_required');
    expect(inputReqRes.result.ttlMs).toBeUndefined();
    expect(inputReqRes.result.cacheScope).toBeUndefined();
  });

  it('maps legacy resource-not-found error -32002 to -32602 for 2026-07-28 resources/read (SEP-2164)', () => {
    const errMsg: JSONRPCMessage = {
      jsonrpc: '2.0',
      id: 9,
      error: { code: -32002, message: 'Resource not found' },
    };
    const mapped = transformMcp2026OutgoingMessage(errMsg, {
      method: 'resources/read',
      serverInfo: SERVER_INFO,
    }) as { error: { code: number } };
    expect(mapped.error.code).toBe(-32602);

    const otherMethod = transformMcp2026OutgoingMessage(errMsg, {
      method: 'tools/call',
      serverInfo: SERVER_INFO,
    }) as { error: { code: number } };
    expect(otherMethod.error.code).toBe(-32002);
  });

  it('validates Mcp-Method, Mcp-Name (including SEP-2243 base64 sentinel), and MCP-Protocol-Version headers', () => {
    const b64Name = `=?base64?${Buffer.from('glassgate://skills/my skill', 'utf8').toString('base64')}?=`;
    expect(decodeMcpHeaderValue(b64Name)).toBe('glassgate://skills/my skill');

    // Valid 2026-07-28 request with base64 Mcp-Name
    expect(
      validateMcp2026RequestHeaders(
        fakeReq({
          'mcp-protocol-version': '2026-07-28',
          'mcp-method': 'resources/read',
          'mcp-name': b64Name,
        }),
        {
          id: 1,
          method: 'resources/read',
          params: {
            uri: 'glassgate://skills/my skill',
            _meta: { 'io.modelcontextprotocol/protocolVersion': '2026-07-28' },
          },
        },
      ),
    ).toBeNull();

    // Mcp-Name mismatch -> -32020
    const badName = validateMcp2026RequestHeaders(
      fakeReq({ 'mcp-method': 'tools/call', 'mcp-name': 'other_tool' }),
      { id: 2, method: 'tools/call', params: { name: 'glassgate_context' } },
    );
    expect(badName?.code).toBe(-32020);

    // Header vs _meta version conflict -> -32020
    const versionConflict = validateMcp2026RequestHeaders(
      fakeReq({ 'mcp-protocol-version': '2025-11-25' }),
      {
        id: 3,
        method: 'tools/list',
        params: { _meta: { 'io.modelcontextprotocol/protocolVersion': '2026-07-28' } },
      },
    );
    expect(versionConflict?.code).toBe(-32020);

    // Unsupported version -> -32022 with supported list
    const unsupported = validateMcp2026RequestHeaders(fakeReq({ 'mcp-protocol-version': '2099-01-01' }), {
      id: 4,
      method: 'tools/list',
      params: {},
    });
    expect(unsupported?.code).toBe(-32022);
    expect(unsupported?.data?.supported).toContain('2026-07-28');
    expect(unsupported?.data?.supported).toContain('2025-11-25');
  });

  it('detects 2026-07-28 from header, _meta, or server/discover and collects batch methods by ID', () => {
    expect(detectRequestProtocolEra(fakeReq({ 'mcp-protocol-version': '2026-07-28' }), { method: 'tools/list' })).toBe(
      '2026-07-28',
    );
    expect(
      detectRequestProtocolEra(fakeReq({}), {
        method: 'tools/list',
        params: { _meta: { 'io.modelcontextprotocol/protocolVersion': '2026-07-28' } },
      }),
    ).toBe('2026-07-28');
    expect(detectRequestProtocolEra(fakeReq({ 'mcp-protocol-version': '2025-11-25' }), { method: 'tools/list' })).toBe(
      'legacy',
    );
    expect(detectRequestProtocolEra(fakeReq({ 'mcp-protocol-version': '2025-06-18' }), { method: 'tools/list' })).toBe(
      'legacy',
    );

    const map = collectJsonRpcMethodsById([
      { jsonrpc: '2.0', id: 'a', method: 'tools/list' },
      { jsonrpc: '2.0', id: 2, method: 'resources/list' },
    ]);
    expect(map.get('a')).toBe('tools/list');
    expect(map.get(2)).toBe('resources/list');
  });
});
