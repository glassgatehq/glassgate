import http from 'node:http';
import https from 'node:https';
import type { Pool } from 'pg';
import { signExecutorRequest } from '@glassgate/credentials';
import { withWorkspaceTransaction } from '@glassgate/database';
import type { ApiConfig } from './config.js';

export type ExecutorClientConfig = Pick<ApiConfig, 'executorUrl' | 'executorAuthToken'>;

export class UpstreamReauthRequiredError extends Error {
  readonly code = 'UPSTREAM_REAUTH_REQUIRED';
  readonly connectionId?: string;
  readonly provider?: string;
  readonly displayName?: string;

  constructor(
    message: string,
    meta?: { connectionId?: string; provider?: string; displayName?: string },
  ) {
    super(message);
    this.name = 'UpstreamReauthRequiredError';
    this.connectionId = meta?.connectionId;
    this.provider = meta?.provider;
    this.displayName = meta?.displayName;
  }
}

export async function markConnectionReauthRequired(
  pool: Pool,
  workspaceId: string,
  connectionId: string,
): Promise<void> {
  try {
    await withWorkspaceTransaction(
      pool,
      workspaceId,
      async (client) => {
        const res = await client.query<{ provider: string }>(
          `UPDATE connections
           SET upstream_revocation_status = 'reauth_required'
           WHERE id = $1 AND workspace_id = $2 AND status = 'active'
           RETURNING provider`,
          [connectionId, workspaceId],
        );
        if (res.rows[0]) {
          await client.query(
            `INSERT INTO outbox_events (workspace_id, event_type, payload)
             VALUES ($1, 'connection.updated', $2::jsonb)`,
            [
              workspaceId,
              JSON.stringify({
                connectionId,
                provider: res.rows[0].provider,
                upstreamRevocationStatus: 'reauth_required',
              }),
            ],
          );
        }
      },
      { role: 'glassgate_app' },
    );
  } catch {
    // non-fatal status update
  }
}

function nodeFetchWithTimeout(
  rawUrl: string,
  options: {
    method: 'POST' | 'GET';
    headers: Record<string, string>;
    body?: string;
    timeoutMs: number;
    signal?: AbortSignal;
  },
): Promise<Response> {
  return new Promise((resolve, reject) => {
    if (options.signal?.aborted) {
      reject(options.signal.reason ?? new DOMException('The operation was aborted.', 'AbortError'));
      return;
    }
    const u = new URL(rawUrl);
    const lib = u.protocol === 'https:' ? https : http;
    const reqHeaders: Record<string, string> = { ...options.headers };
    if (options.body !== undefined && !reqHeaders['Content-Length'] && !reqHeaders['content-length']) {
      reqHeaders['Content-Length'] = String(Buffer.byteLength(options.body));
    }

    let settled = false;
    const finishReject = (err: unknown) => {
      if (settled) return;
      settled = true;
      cleanup();
      reject(err);
    };
    const finishResolve = (res: Response) => {
      if (settled) return;
      settled = true;
      cleanup();
      resolve(res);
    };

    const req = lib.request(
      u,
      {
        method: options.method,
        headers: reqHeaders,
        timeout: options.timeoutMs,
      },
      (res) => {
        const chunks: Buffer[] = [];
        res.on('data', (chunk: Buffer) => {
          chunks.push(chunk);
        });
        res.on('end', () => {
          const status = res.statusCode ?? 502;
          const webHeaders = new Headers();
          for (const [k, v] of Object.entries(res.headers)) {
            if (typeof v === 'string') {
              webHeaders.append(k, v);
            } else if (Array.isArray(v)) {
              for (const entry of v) webHeaders.append(k, entry);
            }
          }
          const bodyBuf = Buffer.concat(chunks);
          const nullBodyStatus = status === 204 || status === 205 || status === 304;
          finishResolve(
            new Response(nullBodyStatus && bodyBuf.length === 0 ? null : bodyBuf, {
              status,
              statusText: res.statusMessage,
              headers: webHeaders,
            }),
          );
        });
        res.on('error', finishReject);
      },
    );

    const onAbort = () => {
      const reason = options.signal?.reason ?? new DOMException('The operation was aborted.', 'AbortError');
      req.destroy(reason instanceof Error ? reason : new Error(String(reason)));
    };
    const cleanup = () => {
      options.signal?.removeEventListener('abort', onAbort);
    };
    options.signal?.addEventListener('abort', onAbort, { once: true });

    req.on('timeout', () => {
      req.destroy(new DOMException(`Executor request timed out after ${options.timeoutMs}ms`, 'TimeoutError'));
    });
    req.on('error', finishReject);

    if (options.body !== undefined) {
      req.write(options.body);
    }
    req.end();
  });
}

/**
 * Sends an HMAC-SHA256 authenticated JSON request to isolated apps/executor.
 * Centralizes signing so no API route can accidentally omit executor authentication.
 */
export async function fetchExecutor(
  config: ExecutorClientConfig,
  path: string,
  options: {
    method?: 'POST' | 'GET';
    body?: unknown;
    signal?: AbortSignal;
    /** Optional socket/request timeout in ms (uses node:http/https to bypass undici's 300s headersTimeout ceiling). */
    timeoutMs?: number;
  } = {},
): Promise<Response> {
  const method = options.method ?? 'POST';
  const normalizedPath = path.startsWith('/') ? path : `/${path}`;
  const baseUrl = config.executorUrl.replace(/\/+$/, '');
  const serializedBody = options.body !== undefined ? JSON.stringify(options.body) : undefined;

  const headers: Record<string, string> = {};
  if (serializedBody !== undefined) {
    headers['Content-Type'] = 'application/json';
  }
  if (config.executorAuthToken) {
    Object.assign(
      headers,
      signExecutorRequest({
        token: config.executorAuthToken,
        method,
        path: normalizedPath,
        body: serializedBody ?? '',
      }),
    );
  }

  if (options.timeoutMs !== undefined) {
    return nodeFetchWithTimeout(`${baseUrl}${normalizedPath}`, {
      method,
      headers,
      ...(serializedBody !== undefined ? { body: serializedBody } : {}),
      timeoutMs: options.timeoutMs,
      ...(options.signal ? { signal: options.signal } : {}),
    });
  }

  return fetch(`${baseUrl}${normalizedPath}`, {
    method,
    headers,
    ...(serializedBody !== undefined ? { body: serializedBody } : {}),
    ...(options.signal ? { signal: options.signal } : {}),
  });
}
