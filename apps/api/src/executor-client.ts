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

  return fetch(`${baseUrl}${normalizedPath}`, {
    method,
    headers,
    ...(serializedBody !== undefined ? { body: serializedBody } : {}),
    ...(options.signal ? { signal: options.signal } : {}),
  });
}
