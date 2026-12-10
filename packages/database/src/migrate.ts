import fs from 'node:fs/promises';
import { existsSync, readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { Pool } from 'pg';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const MIGRATIONS_DIR = path.resolve(__dirname, '../migrations');

function loadDotEnvIfPresent() {
  if (process.env.NODE_ENV === 'test' || process.env.VITEST) return;
  const repoRoot = path.resolve(__dirname, '../../..');
  const candidates = [
    path.resolve(process.cwd(), '.env'),
    path.resolve(process.cwd(), '.env.local'),
    path.resolve(repoRoot, '.env'),
    path.resolve(repoRoot, '.env.local'),
  ];
  for (const file of candidates) {
    if (!existsSync(file)) continue;
    const raw = readFileSync(file, 'utf8');
    for (const line of raw.split(/\r?\n/)) {
      const trimmed = line.trim();
      if (!trimmed || trimmed.startsWith('#')) continue;
      const eq = trimmed.indexOf('=');
      if (eq <= 0) continue;
      const key = trimmed.slice(0, eq).trim();
      let val = trimmed.slice(eq + 1).trim();
      if (
        (val.startsWith('"') && val.endsWith('"')) ||
        (val.startsWith("'") && val.endsWith("'"))
      ) {
        val = val.slice(1, -1);
      }
      if (key && process.env[key] === undefined) {
        process.env[key] = val;
      }
    }
  }
}

export async function runMigrations(pool: Pool): Promise<string[]> {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS _schema_migrations (
      filename TEXT PRIMARY KEY,
      applied_at TIMESTAMPTZ NOT NULL DEFAULT now()
    );
  `);

  const files = (await fs.readdir(MIGRATIONS_DIR))
    .filter((f) => f.endsWith('.sql'))
    .sort();

  const applied: string[] = [];
  for (const file of files) {
    const existing = await pool.query(
      'SELECT 1 FROM _schema_migrations WHERE filename = $1',
      [file],
    );
    if ((existing.rowCount ?? 0) > 0) continue;

    const sql = await fs.readFile(path.join(MIGRATIONS_DIR, file), 'utf8');
    const client = await pool.connect();
    try {
      await client.query('BEGIN');
      await client.query(sql);
      await client.query(
        'INSERT INTO _schema_migrations (filename) VALUES ($1)',
        [file],
      );
      await client.query('COMMIT');
      applied.push(file);
    } catch (err) {
      await client.query('ROLLBACK').catch(() => {});
      throw err;
    } finally {
      client.release();
    }
  }
  return applied;
}

const LOGIN_ROLE_SPECS = [
  {
    loginRole: 'glassgate_executor_login',
    parentRole: 'glassgate_executor',
    passwordEnv: 'GLASSGATE_DB_EXECUTOR_PASSWORD',
    bypassRls: false,
  },
  {
    loginRole: 'glassgate_api_login',
    parentRole: 'glassgate_app',
    passwordEnv: 'GLASSGATE_DB_APP_PASSWORD',
    bypassRls: true,
  },
  {
    loginRole: 'glassgate_worker_login',
    parentRole: 'glassgate_worker',
    passwordEnv: 'GLASSGATE_DB_WORKER_PASSWORD',
    bypassRls: true,
  },
] as const;

/**
 * Idempotently provisions least-privilege non-superuser PostgreSQL LOGIN roles
 * (inheriting glassgate_executor / glassgate_app / glassgate_worker) whenever their
 * password environment variables are provided (e.g., in Docker Compose deployments).
 * Table-level REVOKEs on secret ciphertext tables are strictly enforced by Postgres
 * for all NOSUPERUSER roles even when BYPASSRLS is set for global pool lookups;
 * withWorkspaceTransaction() still switches via SET LOCAL ROLE to NOBYPASSRLS roles.
 */
export async function syncDatabaseLoginRoles(
  pool: Pool,
  env: NodeJS.ProcessEnv = process.env,
): Promise<string[]> {
  const provisioned: string[] = [];
  const client = await pool.connect();
  try {
    const dbRes = await client.query<{ db: string }>('SELECT current_database() AS db');
    const dbName = dbRes.rows[0]?.db;
    if (!dbName) return provisioned;

    for (const spec of LOGIN_ROLE_SPECS) {
      const password = env[spec.passwordEnv]?.trim();
      if (!password) continue;

      await client.query('BEGIN');
      try {
        await client.query("SELECT set_config('app.provision_login', $1, true)", [spec.loginRole]);
        await client.query("SELECT set_config('app.provision_parent', $1, true)", [spec.parentRole]);
        await client.query("SELECT set_config('app.provision_pwd', $1, true)", [password]);
        await client.query("SELECT set_config('app.provision_db', $1, true)", [dbName]);
        await client.query("SELECT set_config('app.provision_bypassrls', $1, true)", [
          spec.bypassRls ? 'BYPASSRLS' : 'NOBYPASSRLS',
        ]);
        await client.query(
          `DO $do$
           DECLARE
             v_login TEXT := current_setting('app.provision_login', true);
             v_parent TEXT := current_setting('app.provision_parent', true);
             v_pwd TEXT := current_setting('app.provision_pwd', true);
             v_db TEXT := current_setting('app.provision_db', true);
             v_rls TEXT := current_setting('app.provision_bypassrls', true);
           BEGIN
             IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = v_login) THEN
               EXECUTE format(
                 'CREATE ROLE %I LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE %s INHERIT PASSWORD %L',
                 v_login, v_rls, v_pwd
               );
             ELSE
               EXECUTE format(
                 'ALTER ROLE %I WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE %s INHERIT PASSWORD %L',
                 v_login, v_rls, v_pwd
               );
             END IF;
             EXECUTE format('GRANT %I TO %I', v_parent, v_login);
             EXECUTE format('GRANT CONNECT ON DATABASE %I TO %I', v_db, v_login);
           END
           $do$`,
        );
        await client.query('COMMIT');
        provisioned.push(spec.loginRole);
      } catch (err) {
        await client.query('ROLLBACK').catch(() => {});
        throw err;
      }
    }
  } finally {
    client.release();
  }
  return provisioned;
}

if (import.meta.url === `file://${process.argv[1]}`) {
  loadDotEnvIfPresent();
  const pool = new Pool({
    connectionString: process.env.DATABASE_URL ?? 'postgresql://postgres:postgres@localhost:5432/glassgate_dev',
  });
  runMigrations(pool)
    .then(async (applied) => {
      console.log('Migrations applied:', applied.length ? applied : 'up-to-date');
      const roles = await syncDatabaseLoginRoles(pool);
      if (roles.length > 0) {
        console.log('Least-privilege DB login roles synced:', roles.join(', '));
      }
      return pool.end();
    })
    .catch((err) => {
      console.error('Migration failed:', err);
      process.exit(1);
    });
}
