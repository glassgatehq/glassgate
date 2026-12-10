import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import type { Pool } from 'pg';
import { createPgPool, runMigrations, seedSyntheticDemo } from '@glassgate/database';
import { createOrProposeMemory } from '@glassgate/memory';
import { buildApp } from '../../apps/api/src/app.js';

const TEST_DB_URL = process.env.DATABASE_URL ?? 'postgresql://postgres:postgres@localhost:5432/glassgate_test';

describe('Workspace deletion with step-up verification and full cascade purge', () => {
  let pool: Pool;
  let baseUrl: string;
  let closeApp: () => Promise<void>;

  beforeAll(async () => {
    pool = createPgPool(TEST_DB_URL);
    await runMigrations(pool);
    await seedSyntheticDemo(pool);
    const { app } = await buildApp({ pool, allowDevAuth: true });
    baseUrl = await app.listen({ port: 0, host: '127.0.0.1' });
    closeApp = async () => {
      await app.close();
    };
  });

  afterAll(async () => {
    await closeApp();
    await pool.end();
  });

  it('requires step-up confirmation and deletes every row belonging to the space', async () => {
    // 1. Sign in as synthetic owner
    const loginRes = await fetch(`${baseUrl}/v1/auth/dev-session`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email: 'founder@glassgate.local' }),
    });
    const { token, user } = (await loginRes.json()) as { token: string; user: { id: string } };
    const authHeaders = { 'Content-Type': 'application/json', Authorization: `Bearer ${token}` };

    // 2. Create a disposable space + populate it with app, agent, memory, skill, profile
    const spaceName = `Temp Space ${Date.now()}`;
    const createWsRes = await fetch(`${baseUrl}/v1/workspaces`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({
        name: spaceName,
        slug: `temp-space-${Date.now()}`,
      }),
    });
    expect(createWsRes.status).toBe(201);
    const createdWs = (await createWsRes.json()) as { id: string; name: string };

    const connRes = await fetch(`${baseUrl}/v1/connections`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({
        workspaceId: createdWs.id,
        provider: 'github',
        displayName: 'GitHub Temp',
        credentialKind: 'oauth_token',
        allowedScopes: ['read'],
        allowedResources: [],
      }),
    });
    expect(connRes.status).toBe(201);

    const agentRes = await fetch(`${baseUrl}/v1/agents`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({
        workspaceId: createdWs.id,
        name: 'Temp Claude',
        clientType: 'claude',
      }),
    });
    expect(agentRes.status).toBe(201);

    await createOrProposeMemory(pool, {
      workspaceId: createdWs.id,
      scope: 'default',
      category: 'fact',
      classification: 'general',
      title: 'Temp Note',
      content: 'Should be completely purged when space is deleted.',
      sourceOrigin: 'user',
      actorId: user.id,
    });

    // 3. Delete challenge reports accurate counts
    const chRes = await fetch(`${baseUrl}/v1/workspaces/${createdWs.id}/delete-challenge`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({}),
    });
    expect(chRes.status).toBe(200);
    const chJson = (await chRes.json()) as {
      canDelete: boolean;
      counts: { connections: number; agents: number; memories: number };
    };
    expect(chJson.canDelete).toBe(true);
    expect(chJson.counts.connections).toBe(1);
    expect(chJson.counts.agents).toBe(1);
    expect(chJson.counts.memories).toBe(1);

    // 4. Reject deletion without verification or with mismatched name
    const unverifiedRes = await fetch(`${baseUrl}/v1/workspaces/${createdWs.id}`, {
      method: 'DELETE',
      headers: authHeaders,
      body: JSON.stringify({ confirmName: spaceName }),
    });
    expect(unverifiedRes.status).toBe(403);

    const mismatchRes = await fetch(`${baseUrl}/v1/workspaces/${createdWs.id}`, {
      method: 'DELETE',
      headers: authHeaders,
      body: JSON.stringify({ confirmName: 'Wrong Name', devConfirm: true }),
    });
    expect(mismatchRes.status).toBe(400);

    // 5. Generate recovery code and delete with recovery code verification
    const recGenRes = await fetch(`${baseUrl}/v1/auth/recovery-codes/generate`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({}),
    });
    const { recoveryCodes } = (await recGenRes.json()) as { recoveryCodes: string[] };

    const delRes = await fetch(`${baseUrl}/v1/workspaces/${createdWs.id}`, {
      method: 'DELETE',
      headers: authHeaders,
      body: JSON.stringify({
        confirmName: spaceName,
        recoveryCode: recoveryCodes[0],
      }),
    });
    expect(delRes.status).toBe(200);

    // 6. Verify 0 rows remain across workspace and all child tables
    for (const table of [
      'connections',
      'agents',
      'oauth_clients',
      'agent_sessions',
      'memories',
      'memory_versions',
      'policies',
      'policy_versions',
      'permission_profiles',
      'workspace_members',
    ]) {
      const cnt = await pool.query<{ c: string }>(
        `SELECT COUNT(*)::text AS c FROM ${table} WHERE workspace_id = $1`,
        [createdWs.id],
      );
      expect(Number(cnt.rows[0]?.c ?? -1)).toBe(0);
    }
    const wsLeft = await pool.query('SELECT id FROM workspaces WHERE id = $1', [createdWs.id]);
    expect(wsLeft.rowCount).toBe(0);
  });
});
