import { Pool, type PoolClient, type QueryResult, type QueryResultRow } from 'pg';

export function createPgPool(connectionString?: string): Pool {
  const url = connectionString ?? process.env.DATABASE_URL ?? 'postgresql://postgres:postgres@localhost:5432/glassgate_dev';
  return new Pool({
    connectionString: url,
    max: 20,
    idleTimeoutMillis: 30_000,
    connectionTimeoutMillis: 5_000,
  });
}

export interface DbClient {
  query<T extends QueryResultRow = QueryResultRow>(text: string, params?: unknown[]): Promise<QueryResult<T>>;
}

/**
 * Executes a callback inside a PostgreSQL transaction with transaction-local
 * `SET LOCAL app.workspace_id` and `SET LOCAL ROLE` so pooled connections
 * never leak tenant context or silently run under a BYPASSRLS login role.
 *
 * When `options?.role` is omitted, automatically drops `BYPASSRLS` / superuser
 * logins (`glassgate_api_login`, `glassgate_worker_login`, `postgres`) to their
 * matching `NOBYPASSRLS` role (`glassgate_app` / `glassgate_worker`) while leaving
 * already-isolated `glassgate_executor_login` connections intact.
 * Pass `{ role: null }` only from trusted offline admin/seed scripts.
 */
export async function withWorkspaceTransaction<T>(
  pool: Pool,
  workspaceId: string,
  fn: (client: PoolClient) => Promise<T>,
  options?: {
    role?: 'glassgate_app' | 'glassgate_worker' | 'glassgate_executor' | null;
    userId?: string | null;
  },
): Promise<T> {
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    if (options?.role) {
      await client.query(`SET LOCAL ROLE ${options.role}`);
    } else if (options?.role === undefined) {
      await client.query(`
        DO $$
        BEGIN
          IF current_user IN ('glassgate_api_login', 'postgres')
             AND pg_has_role(current_user, 'glassgate_app', 'MEMBER') THEN
            SET LOCAL ROLE glassgate_app;
          ELSIF current_user = 'glassgate_worker_login'
             AND pg_has_role(current_user, 'glassgate_worker', 'MEMBER') THEN
            SET LOCAL ROLE glassgate_worker;
          END IF;
        END
        $$
      `);
    }
    await client.query("SELECT set_config('app.workspace_id', $1, true)", [workspaceId]);
    if (options?.userId) {
      await client.query("SELECT set_config('app.user_id', $1, true)", [options.userId]);
    } else {
      await client.query("SELECT set_config('app.user_id', '', true)");
    }
    const result = await fn(client);
    await client.query('COMMIT');
    return result;
  } catch (err) {
    await client.query('ROLLBACK').catch(() => {});
    throw err;
  } finally {
    client.release();
  }
}

export async function withTransaction<T>(
  pool: Pool,
  fn: (client: PoolClient) => Promise<T>,
  options?: { role?: 'glassgate_app' | 'glassgate_worker' | 'glassgate_executor' },
): Promise<T> {
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    if (options?.role) {
      await client.query(`SET LOCAL ROLE ${options.role}`);
    }
    const result = await fn(client);
    await client.query('COMMIT');
    return result;
  } catch (err) {
    await client.query('ROLLBACK').catch(() => {});
    throw err;
  } finally {
    client.release();
  }
}
