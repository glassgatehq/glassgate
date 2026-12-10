import crypto from 'node:crypto';
import http from 'node:http';
import https from 'node:https';
import type { SecretHandle } from '@glassgate/credentials';
import { validateOutboundUrl } from './ssrf.js';
import { globalToolMetrics } from './metrics.js';
import { UpstreamUnauthorizedError } from './errors.js';

export interface FederatedMcpTool {
  name: string;
  title?: string;
  description?: string;
  inputSchema?: Record<string, unknown>;
  annotations?: {
    readOnlyHint?: boolean;
    destructiveHint?: boolean;
    idempotentHint?: boolean;
    openWorldHint?: boolean;
  };
  _meta?: Record<string, unknown>;
}

export interface FederatedMcpResource {
  uri: string;
  name: string;
  title?: string;
  description?: string;
  mimeType?: string;
  annotations?: Record<string, unknown>;
}

export interface FederatedMcpResourceTemplate {
  uriTemplate: string;
  name: string;
  title?: string;
  description?: string;
  mimeType?: string;
  annotations?: Record<string, unknown>;
}

export interface FederatedMcpPrompt {
  name: string;
  title?: string;
  description?: string;
  arguments?: Array<{
    name: string;
    description?: string;
    required?: boolean;
  }>;
}

export const MCP_PROTOCOL_2026 = '2026-07-28';

export function isGoogleWorkspaceMcpUrl(rawUrl: string): boolean {
  try {
    const parsed = new URL(rawUrl);
    const host = parsed.hostname.toLowerCase();
    if (host.endsWith('mcp.googleapis.com')) {
      return true;
    }
    if (host === 'people.googleapis.com' && parsed.pathname.startsWith('/mcp')) {
      return true;
    }
    return false;
  } catch {
    return false;
  }
}

export interface McpServerMetadata {
  serverName?: string;
  title?: string;
  version?: string;
  websiteUrl?: string;
  iconUrl?: string;
  instructions?: string;
  capabilities?: Record<string, unknown>;
  resourceTemplates?: FederatedMcpResourceTemplate[];
  protocolVersion?: string;
  supportedVersions?: string[];
  accountEmail?: string;
  accountName?: string;
  accountHandle?: string;
}

export interface McpDiscoverySnapshot {
  serverInfo: McpServerMetadata;
  tools: FederatedMcpTool[];
  resources: FederatedMcpResource[];
  resourceTemplates?: FederatedMcpResourceTemplate[];
  prompts: FederatedMcpPrompt[];
}

export interface McpGatewayConfig {
  id: string;
  name: string;
  url: string;
  timeoutMs?: number;
  headers?: Record<string, string>;
  bearerToken?: SecretHandle;
  allowInsecureLocal?: boolean;
  protocolVersion?: string;
  clientName?: string;
}

export interface McpElicitationOption {
  value: string;
  label: string;
}

export interface McpElicitationPrompt {
  requestKey: string;
  method: 'elicitation/create';
  mode: 'form';
  message: string;
  fieldKey: string;
  questionTitle: string;
  required: boolean;
  fieldType: 'enum' | 'boolean' | 'string' | 'number' | 'integer';
  options: McpElicitationOption[];
  rawSchema?: Record<string, unknown>;
  title?: string;
  learnMoreUrl?: string;
}

export interface McpElicitationChallenge {
  resultType: 'input_required';
  requestState?: unknown;
  prompts: McpElicitationPrompt[];
}

export interface McpElicitationContinuation {
  requestState?: unknown;
  inputResponses?: Record<string, unknown>;
}

export interface McpToolCallResult {
  content: Array<{ type: string; text?: string; [key: string]: unknown }>;
  isError?: boolean;
  latencyMs: number;
  resultType?: 'complete' | 'input_required';
  elicitation?: McpElicitationChallenge;
}

export interface UpstreamOAuthDiscoveryResult {
  requiresAuth: boolean;
  resource?: string;
  authorizationServer?: string;
  authorizationEndpoint?: string;
  tokenEndpoint?: string;
  registrationEndpoint?: string;
  scopesSupported: string[];
  tokenEndpointAuthMethod?: string;
  registeredClientId?: string;
  registeredClientSecret?: string;
  registrationError?: string;
}

const SECRET_PATTERNS: RegExp[] = [
  /ghp_[A-Za-z0-9]{20,}/g,
  /github_pat_[A-Za-z0-9_]{20,}/g,
  /sk-[A-Za-z0-9]{20,}/g,
  /ya29\.[A-Za-z0-9._-]{20,}/g,
  /xox[bpas]-[A-Za-z0-9-]{16,}/g,
  /Bearer\s+[A-Za-z0-9._-]{20,}/gi,
  /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/g,
];

export function redactSensitiveOutput(text: string, secretHandle?: SecretHandle): string {
  let redacted = secretHandle ? secretHandle.redactOutput(text) : text;
  for (const pattern of SECRET_PATTERNS) {
    redacted = redacted.replace(pattern, '[REDACTED]');
  }
  return redacted;
}

/**
 * Reliable IPv4-first HTTP/HTTPS request helper using node:http / node:https.
 * Avoids Node undici Happy-Eyeballs IPv6 hangs against Cloudflare/SaaS MCP endpoints.
 */
export function httpRequest(
  rawUrl: string,
  options: {
    method?: string;
    headers?: Record<string, string>;
    body?: string;
    timeoutMs?: number;
  } = {},
): Promise<{ status: number; headers: Record<string, string | string[] | undefined>; body: string }> {
  return new Promise((resolve, reject) => {
    const u = new URL(rawUrl);
    const isHttps = u.protocol === 'https:';
    const lib = isHttps ? https : http;
    const headers: Record<string, string> = { ...(options.headers ?? {}) };
    if (options.body !== undefined && !headers['Content-Length'] && !headers['content-length']) {
      headers['Content-Length'] = String(Buffer.byteLength(options.body));
    }

    const req = lib.request(
      u,
      {
        method: options.method ?? 'GET',
        headers,
        family: 4,
        timeout: options.timeoutMs ?? 12_000,
      },
      (res) => {
        const chunks: Buffer[] = [];
        res.on('data', (c) => chunks.push(c as Buffer));
        res.on('end', () => {
          resolve({
            status: res.statusCode ?? 0,
            headers: res.headers,
            body: Buffer.concat(chunks).toString('utf8'),
          });
        });
      },
    );

    req.on('timeout', () => {
      req.destroy(new Error(`Upstream request timed out (${u.host})`));
    });
    req.on('error', reject);
    if (options.body !== undefined) {
      req.write(options.body);
    }
    req.end();
  });
}

async function assertAllowedMcpUrl(rawUrl: string, allowInsecureLocal = false): Promise<URL> {
  const parsed = new URL(rawUrl);
  if (
    allowInsecureLocal &&
    parsed.protocol === 'http:' &&
    (parsed.hostname === '127.0.0.1' || parsed.hostname === 'localhost')
  ) {
    return parsed;
  }
  return validateOutboundUrl(rawUrl);
}

function parseWwwAuthenticateResourceMetadata(header: string | string[] | undefined): string | null {
  const str = Array.isArray(header) ? header.join(', ') : header;
  if (!str) return null;
  const quoted = str.match(/resource_metadata="([^"]+)"/i);
  if (quoted?.[1]) return quoted[1];
  const unquoted = str.match(/resource_metadata=([^\s,;]+)/i);
  return unquoted?.[1] ?? null;
}

async function fetchJsonSafe(
  url: string,
  allowInsecureLocal = false,
): Promise<Record<string, unknown> | null> {
  try {
    await assertAllowedMcpUrl(url, allowInsecureLocal);
    const res = await httpRequest(url, {
      method: 'GET',
      headers: { Accept: 'application/json' },
      timeoutMs: 10_000,
    });
    if (res.status < 200 || res.status >= 300) return null;
    const ct = String(res.headers['content-type'] ?? '');
    if (!ct.includes('json')) return null;
    return JSON.parse(res.body) as Record<string, unknown>;
  } catch {
    return null;
  }
}

/**
 * Discovers upstream MCP server OAuth metadata per RFC 9728 + RFC 8414 + Dynamic Client Registration
 * (matching OpenWork / MCP 2025-03-26 Authorization specification).
 */
export async function discoverUpstreamMcpOAuth(
  mcpUrl: string,
  callbackUrl: string,
  options?: { allowInsecureLocal?: boolean; clientName?: string; skipDcr?: boolean },
): Promise<UpstreamOAuthDiscoveryResult> {
  const allowLocal = options?.allowInsecureLocal ?? false;
  const target = await assertAllowedMcpUrl(mcpUrl, allowLocal);

  // 1. Probe MCP server with unauthenticated initialize
  const probeRes = await httpRequest(target.toString(), {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      Accept: 'application/json, text/event-stream',
    },
    body: JSON.stringify({
      jsonrpc: '2.0',
      id: 'probe-1',
      method: 'initialize',
      params: {
        protocolVersion: '2025-03-26',
        capabilities: {},
        clientInfo: { name: options?.clientName ?? 'Glassgate Connect', version: '0.1.0' },
      },
    }),
    timeoutMs: 10_000,
  });

  if (probeRes.status >= 200 && probeRes.status < 300) {
    return { requiresAuth: false, scopesSupported: [] };
  }

  // 2. Locate RFC 9728 Protected Resource Metadata
  const wwwAuth = probeRes.headers['www-authenticate'];
  const challengedMetaUrl = parseWwwAuthenticateResourceMetadata(wwwAuth);
  const origin = `${target.protocol}//${target.host}`;
  const metaCandidates = [
    challengedMetaUrl,
    `${origin}/.well-known/oauth-protected-resource${target.pathname === '/' ? '' : target.pathname}`,
    `${origin}/.well-known/oauth-protected-resource`,
  ].filter((x): x is string => Boolean(x));

  let prm: Record<string, unknown> | null = null;
  for (const candidate of metaCandidates) {
    prm = await fetchJsonSafe(candidate, allowLocal);
    if (prm) break;
  }

  const authServers = Array.isArray(prm?.authorization_servers)
    ? prm.authorization_servers.map(String)
    : [];
  const authServer = authServers[0] ?? origin;
  const prmScopes = Array.isArray(prm?.scopes_supported) ? prm.scopes_supported.map(String) : null;

  // 3. Fetch RFC 8414 Authorization Server Metadata (path-aware + root fallback)
  const authOrigin = new URL(authServer);
  const asOrigin = `${authOrigin.protocol}//${authOrigin.host}`;
  const asPath = authOrigin.pathname === '/' ? '' : authOrigin.pathname.replace(/\/+$/, '');
  const asMetaCandidates = Array.from(
    new Set(
      [
        ...(asPath
          ? [
              `${asOrigin}/.well-known/oauth-authorization-server${asPath}`,
              `${asOrigin}${asPath}/.well-known/oauth-authorization-server`,
              `${asOrigin}/.well-known/openid-configuration${asPath}`,
              `${asOrigin}${asPath}/.well-known/openid-configuration`,
            ]
          : []),
        `${asOrigin}/.well-known/oauth-authorization-server`,
        `${asOrigin}/.well-known/openid-configuration`,
      ],
    ),
  );
  let asMeta: Record<string, unknown> | null = null;
  for (const candidate of asMetaCandidates) {
    asMeta = await fetchJsonSafe(candidate, allowLocal);
    if (asMeta && typeof asMeta.authorization_endpoint === 'string' && typeof asMeta.token_endpoint === 'string') {
      break;
    }
    asMeta = null;
  }

  const asScopes = Array.isArray(asMeta?.scopes_supported) ? asMeta.scopes_supported.map(String) : null;
  const baseScopes = prmScopes ?? asScopes ?? ['mcp:tools'];
  const scopesSupported =
    asScopes?.includes('offline_access') && !baseScopes.includes('offline_access')
      ? [...baseScopes, 'offline_access']
      : baseScopes;

  if (!asMeta || typeof asMeta.authorization_endpoint !== 'string' || typeof asMeta.token_endpoint !== 'string') {
    return {
      requiresAuth: probeRes.status === 401 || probeRes.status === 403,
      scopesSupported,
    };
  }

  const supportedAuthMethods = Array.isArray(asMeta.token_endpoint_auth_methods_supported)
    ? asMeta.token_endpoint_auth_methods_supported.map(String)
    : [];
  const defaultTokenEndpointAuthMethod =
    supportedAuthMethods.length === 0 || supportedAuthMethods.includes('none')
      ? 'none'
      : supportedAuthMethods.includes('client_secret_post')
        ? 'client_secret_post'
        : supportedAuthMethods[0]!;

  const result: UpstreamOAuthDiscoveryResult = {
    requiresAuth: true,
    resource: typeof prm?.resource === 'string' ? prm.resource : target.toString(),
    authorizationServer: authServer,
    authorizationEndpoint: asMeta.authorization_endpoint,
    tokenEndpoint: asMeta.token_endpoint,
    registrationEndpoint:
      typeof asMeta.registration_endpoint === 'string' ? asMeta.registration_endpoint : undefined,
    scopesSupported,
    tokenEndpointAuthMethod: defaultTokenEndpointAuthMethod,
  };

  // 4. Dynamic Client Registration if advertised (and no pre-configured client ID supplied)
  if (!options?.skipDcr && result.registrationEndpoint) {
    await assertAllowedMcpUrl(result.registrationEndpoint, allowLocal);
    const tokenEndpointAuthMethod = defaultTokenEndpointAuthMethod;

    const regRes = await httpRequest(result.registrationEndpoint, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Accept: 'application/json',
        'User-Agent': 'Glassgate/0.1',
      },
      body: JSON.stringify({
        client_name: options?.clientName ?? 'Glassgate Connect',
        redirect_uris: [callbackUrl],
        grant_types: ['authorization_code', 'refresh_token'],
        response_types: ['code'],
        token_endpoint_auth_method: tokenEndpointAuthMethod,
      }),
      timeoutMs: 10_000,
    });
    if (regRes.status >= 200 && regRes.status < 300) {
      const regBody = JSON.parse(regRes.body) as {
        client_id?: string;
        client_secret?: string;
        token_endpoint_auth_method?: string;
      };
      if (regBody.client_id) {
        result.registeredClientId = regBody.client_id;
        result.registeredClientSecret = regBody.client_secret;
        if (typeof regBody.token_endpoint_auth_method === 'string' && regBody.token_endpoint_auth_method) {
          result.tokenEndpointAuthMethod = regBody.token_endpoint_auth_method;
        }
      }
    } else {
      result.registrationError = `DCR HTTP ${regRes.status}`;
    }
  }

  return result;
}

function build2026Meta(clientName?: string): Record<string, unknown> {
  return {
    'io.modelcontextprotocol/protocolVersion': MCP_PROTOCOL_2026,
    'io.modelcontextprotocol/clientInfo': {
      name: clientName ?? 'Glassgate Connect',
      version: '0.1.0',
    },
    'io.modelcontextprotocol/clientCapabilities': {
      elicitation: { form: {} },
    },
  };
}

function shouldUseStateless2026(gateway: McpGatewayConfig): boolean {
  return gateway.protocolVersion === MCP_PROTOCOL_2026 || isGoogleWorkspaceMcpUrl(gateway.url);
}

function parseSseJsonRpcPayload(body: string): { result?: unknown; error?: { code?: number; message?: string } } {
  const dataLines = body
    .split('\n')
    .map((l) => l.trimEnd())
    .filter((l) => l.startsWith('data:'))
    .map((l) => l.slice(5).trimStart())
    .filter((l) => l.length > 0 && l !== '[DONE]');
  if (dataLines.length === 0) {
    throw new Error('Upstream MCP SSE response missing data line');
  }
  for (let i = dataLines.length - 1; i >= 0; i -= 1) {
    try {
      const parsed = JSON.parse(dataLines[i]!) as { result?: unknown; error?: { code?: number; message?: string } };
      if (parsed && (parsed.result !== undefined || parsed.error !== undefined)) {
        return parsed;
      }
    } catch {
      // keep scanning earlier lines
    }
  }
  return JSON.parse(dataLines[dataLines.length - 1]!) as { result?: unknown; error?: { code?: number; message?: string } };
}

async function postJsonRpc(
  gateway: McpGatewayConfig,
  method: string,
  params: Record<string, unknown>,
  traceId?: string,
  sessionId?: string,
  protocolOpts?: { protocolVersion?: string; toolName?: string },
): Promise<{ result: unknown; sessionId?: string }> {
  const authHeaders: Record<string, string> = {};
  if (gateway.bearerToken) {
    authHeaders.Authorization = `Bearer ${gateway.bearerToken.exposeForRequest({
      url: gateway.url,
      headerName: 'Authorization',
      allowInsecureLocal: gateway.allowInsecureLocal,
    })}`;
  }

  await assertAllowedMcpUrl(gateway.url, gateway.allowInsecureLocal);

  const is2026 = protocolOpts?.protocolVersion === MCP_PROTOCOL_2026;
  const effectiveParams: Record<string, unknown> = is2026
    ? {
        ...params,
        _meta:
          params._meta && typeof params._meta === 'object'
            ? params._meta
            : build2026Meta(gateway.clientName),
      }
    : params;

  const protocolHeaders: Record<string, string> = {};
  if (is2026) {
    protocolHeaders['MCP-Protocol-Version'] = MCP_PROTOCOL_2026;
    protocolHeaders['Mcp-Method'] = method;
    if (method === 'tools/call' && protocolOpts?.toolName) {
      protocolHeaders['Mcp-Name'] = protocolOpts.toolName;
    }
  }

  const res = await httpRequest(gateway.url, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      Accept: 'application/json, text/event-stream',
      ...(sessionId && !is2026 ? { 'Mcp-Session-Id': sessionId } : {}),
      ...(traceId ? { 'X-Glassgate-Trace-Id': traceId } : {}),
      ...protocolHeaders,
      ...(gateway.headers ?? {}),
      ...authHeaders,
    },
    body: JSON.stringify({
      jsonrpc: '2.0',
      id: crypto.randomUUID(),
      method,
      params: effectiveParams,
    }),
    timeoutMs: gateway.timeoutMs ?? 15_000,
  });

  if (res.status === 401) {
    throw new UpstreamUnauthorizedError(`Upstream MCP gateway returned HTTP 401`);
  }
  if (res.status < 200 || res.status >= 300) {
    throw new Error(`Upstream MCP gateway returned HTTP ${res.status}`);
  }

  const rawSession = res.headers['mcp-session-id'];
  const nextSessionId = Array.isArray(rawSession) ? rawSession[0] : rawSession;

  const ct = String(res.headers['content-type'] ?? '');
  const payload = ct.includes('text/event-stream')
    ? parseSseJsonRpcPayload(res.body)
    : (JSON.parse(res.body) as { result?: unknown; error?: { code?: number; message?: string } });

  if (payload.error) {
    throw new Error(`Upstream MCP error (${payload.error.code ?? -1}): ${payload.error.message ?? 'Unknown error'}`);
  }

  return { result: payload.result, sessionId: nextSessionId || sessionId };
}

function sanitizeOptionalHttpsUrl(raw: unknown): string | undefined {
  if (typeof raw !== 'string') return undefined;
  const trimmed = raw.trim();
  if (!trimmed || trimmed.length > 500) return undefined;
  try {
    const parsed = new URL(trimmed);
    return parsed.protocol === 'https:' ? parsed.toString() : undefined;
  } catch {
    return undefined;
  }
}

function parseElicitationPrompts(
  result: Record<string, unknown>,
  secretHandle?: SecretHandle,
): McpElicitationPrompt[] {
  const inputRequests = result.inputRequests;
  if (!inputRequests || typeof inputRequests !== 'object' || Array.isArray(inputRequests)) {
    return [];
  }

  const resultMeta =
    result._meta && typeof result._meta === 'object' ? (result._meta as Record<string, unknown>) : {};
  const prompts: McpElicitationPrompt[] = [];

  for (const [requestKey, rawReq] of Object.entries(inputRequests as Record<string, unknown>)) {
    if (!rawReq || typeof rawReq !== 'object') continue;
    const reqObj = rawReq as { method?: unknown; params?: unknown };
    if (reqObj.method !== 'elicitation/create') continue;
    const params =
      reqObj.params && typeof reqObj.params === 'object' ? (reqObj.params as Record<string, unknown>) : {};
    if (params.mode !== 'form') continue;

    const reqMeta =
      params._meta && typeof params._meta === 'object' ? (params._meta as Record<string, unknown>) : {};
    const rawMsg = typeof params.message === 'string' && params.message.trim() ? params.message : 'Confirm this action.';
    const message = redactSensitiveOutput(rawMsg, secretHandle).slice(0, 4000);

    const requestedSchema =
      params.requestedSchema && typeof params.requestedSchema === 'object'
        ? (params.requestedSchema as Record<string, unknown>)
        : {};
    const properties =
      requestedSchema.properties && typeof requestedSchema.properties === 'object'
        ? (requestedSchema.properties as Record<string, unknown>)
        : {};
    const requiredList = Array.isArray(requestedSchema.required)
      ? requestedSchema.required.map(String)
      : [];

    const firstEntry = Object.entries(properties)[0];
    if (!firstEntry) continue;
    const [fieldKey, rawFieldSchema] = firstEntry;
    const fieldSchema =
      rawFieldSchema && typeof rawFieldSchema === 'object' ? (rawFieldSchema as Record<string, unknown>) : {};

    const questionTitle =
      typeof fieldSchema.title === 'string' && fieldSchema.title.trim()
        ? fieldSchema.title.trim().slice(0, 500)
        : 'Confirm this action?';

    const options: McpElicitationOption[] = [];
    if (Array.isArray(fieldSchema.enum)) {
      const enumNames = Array.isArray(fieldSchema.enumNames) ? fieldSchema.enumNames : [];
      for (let i = 0; i < Math.min(fieldSchema.enum.length, 20); i += 1) {
        const val = String(fieldSchema.enum[i]);
        const labelRaw = i < enumNames.length ? String(enumNames[i] ?? val) : val;
        options.push({ value: val.slice(0, 128), label: labelRaw.slice(0, 200) });
      }
    } else if (Array.isArray(fieldSchema.oneOf)) {
      for (const opt of fieldSchema.oneOf.slice(0, 20)) {
        if (!opt || typeof opt !== 'object') continue;
        const optObj = opt as { const?: unknown; title?: unknown };
        if (optObj.const === undefined) continue;
        const val = String(optObj.const);
        const label = typeof optObj.title === 'string' && optObj.title.trim() ? optObj.title : val;
        options.push({ value: val.slice(0, 128), label: label.slice(0, 200) });
      }
    }

    const rawType = typeof fieldSchema.type === 'string' ? fieldSchema.type : 'string';
    const fieldType: McpElicitationPrompt['fieldType'] =
      options.length > 0
        ? 'enum'
        : rawType === 'boolean' || rawType === 'number' || rawType === 'integer'
          ? rawType
          : 'string';

    const title =
      (typeof reqMeta.title === 'string' && reqMeta.title.trim()) ||
      (typeof resultMeta.title === 'string' && resultMeta.title.trim()) ||
      undefined;
    const learnMoreUrl = sanitizeOptionalHttpsUrl(reqMeta.learn_more_url ?? resultMeta.learn_more_url);

    prompts.push({
      requestKey: requestKey.slice(0, 128),
      method: 'elicitation/create',
      mode: 'form',
      message,
      fieldKey: fieldKey.slice(0, 128),
      questionTitle,
      required: requiredList.includes(fieldKey),
      fieldType,
      options,
      ...(fieldType !== 'enum' ? { rawSchema: fieldSchema } : {}),
      ...(title ? { title: title.slice(0, 200) } : {}),
      ...(learnMoreUrl ? { learnMoreUrl } : {}),
    });
  }

  return prompts;
}

export function selectDefaultAllowChoice(prompts: McpElicitationPrompt[]): string | undefined {
  const first = prompts[0];
  if (!first || first.options.length === 0) return undefined;
  const allowOnce = first.options.find((o) => o.value === 'ALLOW_ONCE');
  if (allowOnce) return allowOnce.value;
  const firstNonDeny = first.options.find((o) => !o.value.startsWith('DENY'));
  return firstNonDeny?.value;
}

export function buildElicitationInputResponses(
  prompts: McpElicitationPrompt[],
  selectedChoice?: string,
): Record<string, unknown> {
  const responses: Record<string, unknown> = {};
  for (const prompt of prompts) {
    if (selectedChoice === '__CANCEL__') {
      responses[prompt.requestKey] = { action: 'cancel' };
      continue;
    }
    if (prompt.options.length > 0) {
      const matched =
        selectedChoice && prompt.options.some((o) => o.value === selectedChoice)
          ? selectedChoice
          : selectDefaultAllowChoice([prompt]);
      if (matched) {
        responses[prompt.requestKey] = {
          action: 'accept',
          content: { [prompt.fieldKey]: matched },
        };
      } else {
        responses[prompt.requestKey] = { action: 'cancel' };
      }
    } else if (prompt.fieldType === 'boolean') {
      responses[prompt.requestKey] = {
        action: 'accept',
        content: { [prompt.fieldKey]: selectedChoice !== 'false' },
      };
    } else if (selectedChoice !== undefined) {
      responses[prompt.requestKey] = {
        action: 'accept',
        content: { [prompt.fieldKey]: selectedChoice },
      };
    } else {
      responses[prompt.requestKey] = { action: 'cancel' };
    }
  }
  return responses;
}

function extractSafeIconUrl(icons: unknown): string | undefined {
  if (Array.isArray(icons)) {
    for (const item of icons) {
      const src =
        item && typeof item === 'object' && typeof (item as { src?: unknown }).src === 'string'
          ? (item as { src: string }).src.trim()
          : '';
      if (src.startsWith('https://') || src.startsWith('data:image/')) {
        return src;
      }
    }
  }
  return undefined;
}

export async function discoverMcpGatewaySnapshot(
  gateway: McpGatewayConfig,
  traceId?: string,
): Promise<McpDiscoverySnapshot> {
  let sessionId: string | undefined;
  let serverInfo: McpServerMetadata = {};
  let capObj: Record<string, unknown> = {};
  let use2026 = shouldUseStateless2026(gateway);

  if (use2026) {
    try {
      const disc = await postJsonRpc(
        gateway,
        'server/discover',
        {},
        traceId,
        undefined,
        { protocolVersion: MCP_PROTOCOL_2026 },
      );
      const discRes = disc.result as {
        _meta?: Record<string, unknown>;
        capabilities?: Record<string, unknown>;
        instructions?: string;
        supportedVersions?: unknown;
      } | null;

      if (discRes && typeof discRes === 'object') {
        const metaInfo =
          discRes._meta &&
          typeof discRes._meta['io.modelcontextprotocol/serverInfo'] === 'object' &&
          discRes._meta['io.modelcontextprotocol/serverInfo']
            ? (discRes._meta['io.modelcontextprotocol/serverInfo'] as {
                name?: string;
                title?: string;
                version?: string;
                websiteUrl?: string;
                icons?: unknown;
              })
            : {};
        capObj = discRes.capabilities && typeof discRes.capabilities === 'object' ? discRes.capabilities : {};
        const websiteUrl = typeof metaInfo.websiteUrl === 'string' ? metaInfo.websiteUrl : undefined;
        const supportedVersions = Array.isArray(discRes.supportedVersions)
          ? discRes.supportedVersions.map(String)
          : [MCP_PROTOCOL_2026];
        serverInfo = {
          serverName: typeof metaInfo.name === 'string' ? metaInfo.name : undefined,
          title: typeof metaInfo.title === 'string' ? metaInfo.title : undefined,
          version: typeof metaInfo.version === 'string' ? metaInfo.version : undefined,
          websiteUrl,
          iconUrl: extractSafeIconUrl(metaInfo.icons),
          instructions: typeof discRes.instructions === 'string' ? discRes.instructions : undefined,
          capabilities: capObj,
          protocolVersion: MCP_PROTOCOL_2026,
          supportedVersions,
        };
      }
    } catch {
      use2026 = false;
    }
  }

  if (!use2026) {
    try {
      const init = await postJsonRpc(
        gateway,
        'initialize',
        {
          protocolVersion: '2025-03-26',
          capabilities: { elicitation: { form: {} } },
          clientInfo: { name: gateway.clientName ?? 'Glassgate Connect', version: '0.1.0' },
        },
        traceId,
      );
      sessionId = init.sessionId;
      const initRes = init.result as {
        protocolVersion?: string;
        serverInfo?: {
          name?: string;
          title?: string;
          version?: string;
          websiteUrl?: string;
          icons?: unknown;
        };
        capabilities?: Record<string, unknown>;
        instructions?: string;
      } | null;

      if (initRes && typeof initRes === 'object') {
        if (initRes.protocolVersion === MCP_PROTOCOL_2026) {
          use2026 = true;
          sessionId = undefined;
        }
        const si = initRes.serverInfo ?? {};
        capObj = initRes.capabilities && typeof initRes.capabilities === 'object' ? initRes.capabilities : {};
        const websiteUrl = typeof si.websiteUrl === 'string' ? si.websiteUrl : undefined;
        serverInfo = {
          serverName: typeof si.name === 'string' ? si.name : undefined,
          title: typeof si.title === 'string' ? si.title : undefined,
          version: typeof si.version === 'string' ? si.version : undefined,
          websiteUrl,
          iconUrl: extractSafeIconUrl(si.icons),
          instructions: typeof initRes.instructions === 'string' ? initRes.instructions : undefined,
          capabilities: capObj,
          ...(typeof initRes.protocolVersion === 'string' ? { protocolVersion: initRes.protocolVersion } : {}),
        };
      }
    } catch {
      // ignore if upstream only accepts tools/list directly
    }
  }

  const rpcOpts = use2026 ? { protocolVersion: MCP_PROTOCOL_2026 } : undefined;
  const activeSession = use2026 ? undefined : sessionId;
  const MAX_LIST_PAGES = 25;

  let tools: FederatedMcpTool[] = [];
  try {
    let cursor: string | undefined;
    const seenCursors = new Set<string>();
    for (let page = 0; page < MAX_LIST_PAGES; page += 1) {
      const res = await postJsonRpc(
        gateway,
        'tools/list',
        cursor ? { cursor } : {},
        traceId,
        activeSession,
        rpcOpts,
      );
      const result = res.result as { tools?: FederatedMcpTool[]; nextCursor?: string } | undefined;
      if (result && Array.isArray(result.tools)) {
        for (const t of result.tools) {
          tools.push({
            name: String(t.name),
            title: typeof t.title === 'string' ? t.title : undefined,
            description: typeof t.description === 'string' ? t.description : undefined,
            inputSchema: t.inputSchema && typeof t.inputSchema === 'object' ? t.inputSchema : undefined,
            annotations: t.annotations && typeof t.annotations === 'object' ? t.annotations : undefined,
            _meta: t._meta && typeof t._meta === 'object' ? t._meta : undefined,
          });
        }
      }
      const next = typeof result?.nextCursor === 'string' && result.nextCursor.trim() ? result.nextCursor : undefined;
      if (!next || seenCursors.has(next)) break;
      seenCursors.add(next);
      cursor = next;
    }
  } catch (err) {
    // Re-throw if neither resources nor prompts are advertised (or if unauthorized)
    if (err instanceof UpstreamUnauthorizedError || (!capObj.resources && !capObj.prompts)) {
      throw err;
    }
  }

  let resources: FederatedMcpResource[] = [];
  if (capObj.resources || (!use2026 && tools.length >= 0)) {
    try {
      let cursor: string | undefined;
      const seenCursors = new Set<string>();
      for (let page = 0; page < MAX_LIST_PAGES; page += 1) {
        const res = await postJsonRpc(
          gateway,
          'resources/list',
          cursor ? { cursor } : {},
          traceId,
          activeSession,
          rpcOpts,
        );
        const result = res.result as { resources?: Array<Record<string, unknown>>; nextCursor?: string } | undefined;
        if (result && Array.isArray(result.resources)) {
          for (const r of result.resources) {
            if (typeof r.uri !== 'string') continue;
            resources.push({
              uri: String(r.uri),
              name: typeof r.name === 'string' ? r.name : String(r.uri),
              title: typeof r.title === 'string' ? r.title : undefined,
              description: typeof r.description === 'string' ? r.description : undefined,
              mimeType: typeof r.mimeType === 'string' ? r.mimeType : undefined,
              annotations: r.annotations && typeof r.annotations === 'object' ? (r.annotations as Record<string, unknown>) : undefined,
            });
          }
        }
        const next = typeof result?.nextCursor === 'string' && result.nextCursor.trim() ? result.nextCursor : undefined;
        if (!next || seenCursors.has(next)) break;
        seenCursors.add(next);
        cursor = next;
      }
    } catch {
      // Upstream does not support resources/list
    }
  }

  let resourceTemplates: FederatedMcpResourceTemplate[] = [];
  if (capObj.resources || (!use2026 && tools.length >= 0)) {
    try {
      let cursor: string | undefined;
      const seenCursors = new Set<string>();
      for (let page = 0; page < MAX_LIST_PAGES; page += 1) {
        const res = await postJsonRpc(
          gateway,
          'resources/templates/list',
          cursor ? { cursor } : {},
          traceId,
          activeSession,
          rpcOpts,
        );
        const result = res.result as { resourceTemplates?: Array<Record<string, unknown>>; nextCursor?: string } | undefined;
        if (result && Array.isArray(result.resourceTemplates)) {
          for (const t of result.resourceTemplates) {
            if (typeof t.uriTemplate !== 'string') continue;
            resourceTemplates.push({
              uriTemplate: String(t.uriTemplate),
              name: typeof t.name === 'string' ? t.name : String(t.uriTemplate),
              title: typeof t.title === 'string' ? t.title : undefined,
              description: typeof t.description === 'string' ? t.description : undefined,
              mimeType: typeof t.mimeType === 'string' ? t.mimeType : undefined,
              annotations: t.annotations && typeof t.annotations === 'object' ? (t.annotations as Record<string, unknown>) : undefined,
            });
          }
        }
        const next = typeof result?.nextCursor === 'string' && result.nextCursor.trim() ? result.nextCursor : undefined;
        if (!next || seenCursors.has(next)) break;
        seenCursors.add(next);
        cursor = next;
      }
    } catch {
      // Upstream does not support resources/templates/list
    }
  }

  let prompts: FederatedMcpPrompt[] = [];
  if (capObj.prompts || (!use2026 && tools.length >= 0)) {
    try {
      let cursor: string | undefined;
      const seenCursors = new Set<string>();
      for (let page = 0; page < MAX_LIST_PAGES; page += 1) {
        const res = await postJsonRpc(
          gateway,
          'prompts/list',
          cursor ? { cursor } : {},
          traceId,
          activeSession,
          rpcOpts,
        );
        const result = res.result as { prompts?: Array<Record<string, unknown>>; nextCursor?: string } | undefined;
        if (result && Array.isArray(result.prompts)) {
          for (const p of result.prompts) {
            if (typeof p.name !== 'string') continue;
            prompts.push({
              name: String(p.name),
              title: typeof p.title === 'string' ? p.title : undefined,
              description: typeof p.description === 'string' ? p.description : undefined,
              arguments: Array.isArray(p.arguments)
                ? p.arguments.map((a: Record<string, unknown>) => ({
                    name: String(a.name ?? ''),
                    description: typeof a.description === 'string' ? a.description : undefined,
                    required: typeof a.required === 'boolean' ? a.required : undefined,
                  }))
                : undefined,
            });
          }
        }
        const next = typeof result?.nextCursor === 'string' && result.nextCursor.trim() ? result.nextCursor : undefined;
        if (!next || seenCursors.has(next)) break;
        seenCursors.add(next);
        cursor = next;
      }
    } catch {
      // Upstream does not support prompts/list
    }
  }

  if (resourceTemplates.length > 0) {
    serverInfo.resourceTemplates = resourceTemplates;
  }

  return { serverInfo, tools, resources, resourceTemplates, prompts };
}

export async function discoverMcpGatewayTools(
  gateway: McpGatewayConfig,
  traceId?: string,
): Promise<FederatedMcpTool[]> {
  const snapshot = await discoverMcpGatewaySnapshot(gateway, traceId);
  return snapshot.tools;
}

export async function readFederatedMcpResource(
  gateway: McpGatewayConfig,
  uri: string,
  traceId?: string,
): Promise<{ contents: Array<{ uri: string; mimeType?: string; text?: string; blob?: string }> }> {
  let use2026 = shouldUseStateless2026(gateway);
  let sessionId: string | undefined;
  if (!use2026) {
    try {
      const init = await postJsonRpc(
        gateway,
        'initialize',
        {
          protocolVersion: '2025-03-26',
          capabilities: { elicitation: { form: {} } },
          clientInfo: { name: gateway.clientName ?? 'Glassgate Connect', version: '0.1.0' },
        },
        traceId,
      );
      sessionId = init.sessionId;
      const initRes = init.result as { protocolVersion?: string } | null;
      if (initRes?.protocolVersion === MCP_PROTOCOL_2026) {
        use2026 = true;
        sessionId = undefined;
      }
    } catch {
      // ignore
    }
  }
  const res = await postJsonRpc(
    gateway,
    'resources/read',
    { uri },
    traceId,
    use2026 ? undefined : sessionId,
    use2026 ? { protocolVersion: MCP_PROTOCOL_2026 } : undefined,
  );
  const result = res.result as {
    contents?: Array<{ uri?: string; mimeType?: string; text?: string; blob?: string }>;
  } | null;
  const contents = (result?.contents ?? []).map((item) => ({
    uri: String(item.uri ?? uri),
    ...(typeof item.mimeType === 'string' ? { mimeType: item.mimeType } : {}),
    ...(typeof item.text === 'string' ? { text: redactSensitiveOutput(item.text, gateway.bearerToken) } : {}),
    ...(typeof item.blob === 'string' ? { blob: item.blob } : {}),
  }));
  return { contents };
}

export async function getFederatedMcpPrompt(
  gateway: McpGatewayConfig,
  name: string,
  args: Record<string, string>,
  traceId?: string,
): Promise<{
  description?: string;
  messages: Array<{ role: 'user' | 'assistant'; content: Record<string, unknown> }>;
}> {
  let use2026 = shouldUseStateless2026(gateway);
  let sessionId: string | undefined;
  if (!use2026) {
    try {
      const init = await postJsonRpc(
        gateway,
        'initialize',
        {
          protocolVersion: '2025-03-26',
          capabilities: { elicitation: { form: {} } },
          clientInfo: { name: gateway.clientName ?? 'Glassgate Connect', version: '0.1.0' },
        },
        traceId,
      );
      sessionId = init.sessionId;
      const initRes = init.result as { protocolVersion?: string } | null;
      if (initRes?.protocolVersion === MCP_PROTOCOL_2026) {
        use2026 = true;
        sessionId = undefined;
      }
    } catch {
      // ignore
    }
  }
  const res = await postJsonRpc(
    gateway,
    'prompts/get',
    { name, arguments: args },
    traceId,
    use2026 ? undefined : sessionId,
    use2026 ? { protocolVersion: MCP_PROTOCOL_2026 } : undefined,
  );
  const result = res.result as {
    description?: string;
    messages?: Array<{ role?: string; content?: Record<string, unknown> }>;
  } | null;
  const messages = (result?.messages ?? []).map((m) => {
    const role: 'user' | 'assistant' = m.role === 'assistant' ? 'assistant' : 'user';
    const content = m.content && typeof m.content === 'object' ? { ...m.content } : { type: 'text', text: '' };
    if (typeof content.text === 'string') {
      content.text = redactSensitiveOutput(content.text, gateway.bearerToken);
    }
    return { role, content };
  });
  return {
    ...(typeof result?.description === 'string' ? { description: result.description } : {}),
    messages,
  };
}

export async function invokeFederatedMcpTool(
  gateway: McpGatewayConfig,
  toolName: string,
  args: Record<string, unknown>,
  traceId?: string,
  elicitationContinuation?: McpElicitationContinuation,
): Promise<McpToolCallResult> {
  const startedAt = Date.now();
  try {
    let use2026 = shouldUseStateless2026(gateway);
    let sessionId: string | undefined;
    if (!use2026) {
      try {
        const init = await postJsonRpc(
          gateway,
          'initialize',
          {
            protocolVersion: '2025-03-26',
            capabilities: { elicitation: { form: {} } },
            clientInfo: { name: gateway.clientName ?? 'Glassgate Connect', version: '0.1.0' },
          },
          traceId,
        );
        sessionId = init.sessionId;
        const initRes = init.result as { protocolVersion?: string } | null;
        if (initRes?.protocolVersion === MCP_PROTOCOL_2026) {
          use2026 = true;
          sessionId = undefined;
        }
      } catch {
        // ignore if upstream accepts stateless tools/call
      }
    }

    const callParams: Record<string, unknown> = {
      name: toolName,
      arguments: args,
    };
    if (elicitationContinuation?.requestState !== undefined) {
      callParams.requestState = elicitationContinuation.requestState;
    }
    if (elicitationContinuation?.inputResponses !== undefined) {
      callParams.inputResponses = elicitationContinuation.inputResponses;
    }

    const callRes = await postJsonRpc(
      gateway,
      'tools/call',
      callParams,
      traceId,
      use2026 ? undefined : sessionId,
      use2026 ? { protocolVersion: MCP_PROTOCOL_2026, toolName } : undefined,
    );
    const result = callRes.result as
      | (Record<string, unknown> & {
          content?: Array<{ type: string; text?: string; [key: string]: unknown }>;
          isError?: boolean;
          resultType?: string;
        })
      | undefined;

    const latencyMs = Date.now() - startedAt;

    if (result && result.resultType === 'input_required') {
      const prompts = parseElicitationPrompts(result, gateway.bearerToken);
      if (prompts.length > 0) {
        globalToolMetrics.record({
          toolName,
          gatewayId: gateway.id,
          status: 'success',
          latencyMs,
          timestamp: Date.now(),
        });
        return {
          content: [],
          isError: false,
          latencyMs,
          resultType: 'input_required',
          elicitation: {
            resultType: 'input_required',
            requestState: result.requestState,
            prompts,
          },
        };
      }
    }

    const isError = Boolean(result?.isError);

    globalToolMetrics.record({
      toolName,
      gatewayId: gateway.id,
      status: isError ? 'error' : 'success',
      latencyMs,
      timestamp: Date.now(),
    });

    const sanitizedContent = (result?.content ?? []).map((item) => {
      if (typeof item.text === 'string') {
        return { ...item, text: redactSensitiveOutput(item.text, gateway.bearerToken) };
      }
      return item;
    });

    return {
      content: sanitizedContent,
      isError,
      latencyMs,
      resultType: 'complete',
    };
  } catch (err) {
    const latencyMs = Date.now() - startedAt;
    globalToolMetrics.record({
      toolName,
      gatewayId: gateway.id,
      status: 'error',
      latencyMs,
      timestamp: Date.now(),
    });
    throw err;
  }
}
