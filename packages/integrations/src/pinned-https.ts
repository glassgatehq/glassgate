import dns from 'node:dns/promises';
import http from 'node:http';
import https from 'node:https';
import net from 'node:net';
import { SsrfBlockedError, isBlockedIp, validateOutboundUrl } from './ssrf.js';

export interface PinnedHttpsRequestParams {
  url: string;
  method: 'GET' | 'POST';
  headers?: Record<string, string>;
  body?: string | Buffer;
  timeoutMs?: number;
  maxResponseBytes?: number;
  /** When true, cancels/discards the response stream immediately after reading HTTP status (never buffers untrusted response bodies). */
  discardResponseBody?: boolean;
}

export interface PinnedHttpsResponse {
  status: number;
  headers: Record<string, string>;
  bodyText: string;
}

export type PinnedHttpsRequester = (params: PinnedHttpsRequestParams) => Promise<PinnedHttpsResponse>;

export interface PinnedHttpsOptions {
  allowedHosts?: string[];
  allowInsecureLocalForTest?: boolean;
  customRequester?: PinnedHttpsRequester;
  resolveFn?: (host: string) => Promise<Array<{ address: string; family?: number }>>;
}

export const DEFAULT_PINNED_RESPONSE_BYTES = 16 * 1024;

/**
 * IP-pinned SSRF-hardened HTTPS requester:
 * 1. Validates scheme (HTTPS), rejects credentials & fragments, blocks internal hostnames & private/reserved IPs.
 * 2. Resolves DNS once, validates EVERY returned IP, and pins the validated IP directly into Node's TLS socket
 *    `lookup` callback (eliminating DNS rebinding TOCTOU while preserving TLS SNI & certificate verification).
 * 3. Rejects 3xx redirects and caps response size + request timeout.
 */
export async function safePinnedHttpsRequest(
  params: PinnedHttpsRequestParams,
  options?: PinnedHttpsOptions,
): Promise<PinnedHttpsResponse> {
  if (options?.customRequester) {
    return options.customRequester(params);
  }

  let parsed: URL;
  try {
    parsed = new URL(params.url);
  } catch {
    throw new SsrfBlockedError('Invalid outbound URL');
  }

  if (parsed.username || parsed.password) {
    throw new SsrfBlockedError('URL credentials are not allowed');
  }
  if (parsed.hash) {
    throw new SsrfBlockedError('URL fragments are not allowed');
  }

  const timeoutMs = params.timeoutMs ?? 10_000;
  const maxResponseBytes = params.maxResponseBytes ?? DEFAULT_PINNED_RESPONSE_BYTES;
  const hostname = parsed.hostname.replace(/^\[|\]$/g, '').replace(/\.+$/, '').toLowerCase();

  if (
    options?.allowInsecureLocalForTest &&
    parsed.protocol === 'http:' &&
    (hostname === '127.0.0.1' || hostname === 'localhost' || hostname === '::1')
  ) {
    if (options.allowedHosts && options.allowedHosts.length > 0) {
      if (!options.allowedHosts.some((h) => h.toLowerCase() === hostname)) {
        throw new SsrfBlockedError(`Host ${hostname} is not in allowlist`);
      }
    }
    return executePinnedNodeRequest({
      parsed,
      useHttps: false,
      method: params.method,
      headers: params.headers ?? {},
      body: params.body,
      timeoutMs,
      maxResponseBytes,
      discardResponseBody: Boolean(params.discardResponseBody),
    });
  }

  await validateOutboundUrl(params.url, {
    allowedHosts: options?.allowedHosts,
    resolveFn: options?.resolveFn,
  });

  let pinnedAddress: string;
  let pinnedFamily: 4 | 6;

  if (net.isIP(hostname)) {
    if (isBlockedIp(hostname)) {
      throw new SsrfBlockedError(`Blocked IP literal: ${hostname}`);
    }
    pinnedAddress = hostname;
    pinnedFamily = net.isIPv6(hostname) ? 6 : 4;
  } else {
    const records = options?.resolveFn
      ? await options.resolveFn(hostname)
      : await dns.lookup(hostname, { all: true });
    if (records.length === 0) {
      throw new SsrfBlockedError(`DNS resolution returned no addresses for ${hostname}`);
    }
    for (const rec of records) {
      if (isBlockedIp(rec.address)) {
        throw new SsrfBlockedError(`DNS resolved to blocked IP ${rec.address} for ${hostname}`);
      }
    }
    const chosen = records.find((r) => net.isIPv4(r.address)) ?? records[0]!;
    pinnedAddress = chosen.address;
    pinnedFamily = net.isIPv6(chosen.address) ? 6 : 4;
  }

  return executePinnedNodeRequest({
    parsed,
    useHttps: true,
    pinnedAddress,
    pinnedFamily,
    method: params.method,
    headers: params.headers ?? {},
    body: params.body,
    timeoutMs,
    maxResponseBytes,
    discardResponseBody: Boolean(params.discardResponseBody),
  });
}

function executePinnedNodeRequest(params: {
  parsed: URL;
  useHttps: boolean;
  pinnedAddress?: string;
  pinnedFamily?: 4 | 6;
  method: 'GET' | 'POST';
  headers: Record<string, string>;
  body?: string | Buffer;
  timeoutMs: number;
  maxResponseBytes: number;
  discardResponseBody?: boolean;
}): Promise<PinnedHttpsResponse> {
  return new Promise((resolve, reject) => {
    let settled = false;
    const finishResolve = (res: PinnedHttpsResponse) => {
      if (settled) return;
      settled = true;
      resolve(res);
    };
    const finishReject = (err: Error) => {
      if (settled) return;
      settled = true;
      reject(err);
    };

    const bodyBuf =
      params.body === undefined
        ? undefined
        : Buffer.isBuffer(params.body)
          ? params.body
          : Buffer.from(params.body, 'utf8');
    const headers: Record<string, string> = {
      ...params.headers,
      ...(bodyBuf !== undefined ? { 'content-length': String(bodyBuf.byteLength) } : {}),
    };

    const reqOptions: https.RequestOptions = {
      protocol: params.parsed.protocol,
      hostname: params.parsed.hostname,
      port: params.parsed.port ? Number(params.parsed.port) : params.useHttps ? 443 : 80,
      path: `${params.parsed.pathname}${params.parsed.search}`,
      method: params.method,
      headers,
      timeout: params.timeoutMs,
      ...(params.useHttps ? { servername: params.parsed.hostname, minVersion: 'TLSv1.2' as const } : {}),
      ...(params.pinnedAddress
        ? {
            lookup: ((_host: string, optsOrCb: unknown, maybeCb?: unknown) => {
              const cb = (typeof optsOrCb === 'function' ? optsOrCb : maybeCb) as (
                err: NodeJS.ErrnoException | null,
                address: string | Array<{ address: string; family: number }>,
                family?: number,
              ) => void;
              const opts = typeof optsOrCb === 'object' && optsOrCb !== null ? (optsOrCb as { all?: boolean }) : {};
              if (opts.all) {
                cb(null, [{ address: params.pinnedAddress!, family: params.pinnedFamily ?? 4 }]);
              } else {
                cb(null, params.pinnedAddress!, params.pinnedFamily ?? 4);
              }
            }) as https.RequestOptions['lookup'],
          }
        : {}),
    };

    const transport = params.useHttps ? https : http;
    const req = transport.request(reqOptions, (res) => {
      const status = res.statusCode ?? 0;
      if (status >= 300 && status < 400) {
        res.destroy();
        finishReject(new SsrfBlockedError(`Outbound HTTP redirect (${status}) blocked`));
        return;
      }

      const flatHeaders: Record<string, string> = {};
      for (const [k, v] of Object.entries(res.headers)) {
        if (typeof v === 'string') flatHeaders[k.toLowerCase()] = v;
        else if (Array.isArray(v) && v[0]) flatHeaders[k.toLowerCase()] = v[0];
      }

      if (params.discardResponseBody) {
        res.destroy();
        finishResolve({ status, headers: flatHeaders, bodyText: '' });
        return;
      }

      const chunks: Buffer[] = [];
      let totalBytes = 0;
      res.on('data', (chunk: Buffer) => {
        totalBytes += chunk.byteLength;
        if (totalBytes > params.maxResponseBytes) {
          res.destroy();
          finishReject(new Error(`Response exceeded ${params.maxResponseBytes} byte limit`));
          return;
        }
        chunks.push(chunk);
      });
      res.on('end', () => {
        finishResolve({
          status,
          headers: flatHeaders,
          bodyText: Buffer.concat(chunks).toString('utf8'),
        });
      });
      res.on('error', (err) => finishReject(err instanceof Error ? err : new Error(String(err))));
    });

    req.on('timeout', () => {
      const timeoutErr = new Error('Outbound webhook request timed out');
      (timeoutErr as NodeJS.ErrnoException).code = 'ETIMEDOUT';
      req.destroy(timeoutErr);
    });
    req.on('error', (err) => finishReject(err instanceof Error ? err : new Error(String(err))));

    if (bodyBuf !== undefined) {
      req.end(bodyBuf);
    } else {
      req.end();
    }
  });
}
