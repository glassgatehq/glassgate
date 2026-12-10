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
 * `SET LOCAL app.workspace_id` and optional `SET LOCAL ROLE` so pooled
 * connections never leak tenant context across requests.
 */
export async function withWorkspaceTransaction<T>(
  pool: Pool,
  workspaceId: string,
  fn: (client: PoolClient) => Promise<T>,
  options?: { role?: 'glassgate_app' | 'glassgate_worker' | 'glassgate_executor' },
): Promise<T> {
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    if (options?.role) {
      await client.query(`SET LOCAL ROLE ${options.role}`);
    }
    await client.query("SELECT set_config('app.workspace_id', $1, true)", [workspaceId]);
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
