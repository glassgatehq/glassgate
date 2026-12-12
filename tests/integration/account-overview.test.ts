import crypto from 'node:crypto';
import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import type { Pool } from 'pg';
import { createPgPool, runMigrations, seedSyntheticDemo, withWorkspaceTransaction } from '@glassgate/database';
import { generateOpaqueToken, hashToken } from '@glassgate/auth';
import { buildApp } from '../../apps/api/src/app.js';

const TEST_DB_URL = process.env.DATABASE_URL ?? 'postgresql://postgres:postgres@localhost:5432/glassgate_test';

describe('Global Account Overview, Cross-Space Activity & Approvals (RLS Isolated)', () => {
  let pool: Pool;
  let baseUrl: string;
  let closeApp: () => Promise<void>;

  beforeAll(async () => {
    pool = createPgPool(TEST_DB_URL);
    await runMigrations(pool);
    await seedSyntheticDemo(pool);
    const { app } = await buildApp({ pool, allowDevAuth: true, webOrigin: 'https://app.example.com' });
    baseUrl = await app.listen({ port: 0, host: '127.0.0.1' });
    closeApp = async () => {
      await app.close();
    };
  });

  afterAll(async () => {
    await closeApp();
    await pool.end();
  });

  async function createTestUser(label: string) {
    const suffix = `${Date.now()}-${crypto.randomBytes(3).toString('hex')}`;
    const res = await pool.query<{ id: string }>(
      `INSERT INTO users (email, display_name) VALUES ($1, $2) RETURNING id`,
      [`${label}-${suffix}@example.com`, label],
    );
    const userId = res.rows[0]!.id;
    const token = generateOpaqueToken('gg_hs');
    await pool.query(
      `INSERT INTO human_sessions (user_id, token_hash, step_up_verified_at, expires_at)
       VALUES ($1, $2, now(), now() + interval '1 day')`,
      [userId, hashToken(token)],
    );
    return { userId, token, suffix };
  }

  it('aggregates workspaces, harnesses, approvals, and activity across only the authenticated user Spaces', async () => {
    const userA = await createTestUser('owner-a');
    const userB = await createTestUser('owner-b');

    const headersA = { 'Content-Type': 'application/json', Authorization: `Bearer ${userA.token}` };
    const headersB = { 'Content-Type': 'application/json', Authorization: `Bearer ${userB.token}` };

    const wsWork = (await (
      await fetch(`${baseUrl}/v1/workspaces`, {
        method: 'POST',
        headers: headersA,
        body: JSON.stringify({ name: 'Work HQ', slug: `work-hq-${userA.suffix}`, profile: 'work' }),
      })
    ).json()) as { id: string; slug: string };

    const wsPersonal = (await (
      await fetch(`${baseUrl}/v1/workspaces`, {
        method: 'POST',
        headers: headersA,
        body: JSON.stringify({ name: 'Home Life', slug: `home-life-${userA.suffix}`, profile: 'personal' }),
      })
    ).json()) as { id: string; slug: string };

    const wsOther = (await (
      await fetch(`${baseUrl}/v1/workspaces`, {
        method: 'POST',
        headers: headersB,
        body: JSON.stringify({ name: 'Secret Org', slug: `secret-org-${userB.suffix}`, profile: 'work' }),
      })
    ).json()) as { id: string; slug: string };

    // Create a universal harness for User A across Work HQ + Home Life
    const harnessRes = await fetch(`${baseUrl}/v1/harnesses`, {
      method: 'POST',
      headers: headersA,
      body: JSON.stringify({
        name: 'Claude Desktop',
        clientType: 'claude',
        routingMode: 'follow_user',
        activeWorkspaceId: wsWork.id,
        bindings: [
          { workspaceId: wsWork.id, preset: 'balanced' },
          { workspaceId: wsPersonal.id, preset: 'read-only' },
        ],
      }),
    });
    expect(harnessRes.status).toBe(201);

    // Seed receipts in all three Spaces and approvals in Work HQ + Secret Org
    await withWorkspaceTransaction(pool, wsWork.id, async (client) => {
      await client.query(
        `INSERT INTO access_receipts (workspace_id, adapter, action, stage, plain_summary, policy_revision, destination, result_status, trace_id, retain_until)
         VALUES ($1, 'github', 'github.issue.read', 'delivered_to_agent', 'Read Work HQ issue #42', 1, 'api.github.com', 'ok', 'trace-work-1', now() + interval '7 days')`,
        [wsWork.id],
      );
    });

    await withWorkspaceTransaction(pool, wsPersonal.id, async (client) => {
      await client.query(
        `INSERT INTO access_receipts (workspace_id, adapter, action, stage, plain_summary, policy_revision, destination, result_status, trace_id, retain_until)
         VALUES ($1, 'memory', 'memory.search', 'delivered_to_agent', 'Searched Home Life notes', 1, 'internal', 'ok', 'trace-personal-1', now() + interval '7 days')`,
        [wsPersonal.id],
      );
    });

    await withWorkspaceTransaction(pool, wsOther.id, async (client) => {
      await client.query(
        `INSERT INTO access_receipts (workspace_id, adapter, action, stage, plain_summary, policy_revision, destination, result_status, trace_id, retain_until)
         VALUES ($1, 'slack', 'slack.post', 'written_upstream', 'LEAK_CHECK_OTHER_USER_SECRET', 1, 'slack.com', 'ok', 'trace-other-1', now() + interval '7 days')`,
        [wsOther.id],
      );
    });

    const testAppWork = await fetch(`${baseUrl}/v1/approvals/test`, {
      method: 'POST',
      headers: headersA,
      body: JSON.stringify({ workspaceId: wsWork.id }),
    });
    expect(testAppWork.status).toBe(201);

    const testAppOther = await fetch(`${baseUrl}/v1/approvals/test`, {
      method: 'POST',
      headers: headersB,
      body: JSON.stringify({ workspaceId: wsOther.id }),
    });
    expect(testAppOther.status).toBe(201);

    // 1. Account overview for User A
    const ovRes = await fetch(`${baseUrl}/v1/account/overview`, { headers: headersA });
    expect(ovRes.status).toBe(200);
    const ov = (await ovRes.json()) as {
      activeWorkspaceId: string | null;
      webOrigin: string;
      workspaces: Array<{ id: string; name: string; pendingApprovalsCount: number; profilesCount: number }>;
      harnesses: Array<{ name: string; bindings: Array<{ workspace_id: string }> }>;
      approvals: Array<{ workspace_id: string; workspace_name: string }>;
      receipts: Array<{ workspace_id: string; workspace_name: string; plain_summary: string }>;
    };

    expect(ov.webOrigin).toBe('https://app.example.com');
    expect(ov.workspaces.map((w) => w.id)).toEqual([wsWork.id, wsPersonal.id]);
    expect(ov.workspaces.find((w) => w.id === wsWork.id)?.pendingApprovalsCount).toBe(1);
    expect(ov.workspaces.find((w) => w.id === wsWork.id)?.profilesCount).toBeGreaterThanOrEqual(2);
    expect(ov.harnesses).toHaveLength(1);
    expect(ov.harnesses[0]!.bindings).toHaveLength(2);
    expect(ov.receipts.some((r) => r.plain_summary === 'Read Work HQ issue #42' && r.workspace_name === 'Work HQ')).toBe(true);
    expect(ov.receipts.some((r) => r.plain_summary === 'Searched Home Life notes' && r.workspace_name === 'Home Life')).toBe(true);
    expect(ov.receipts.some((r) => r.plain_summary.includes('LEAK_CHECK_OTHER_USER_SECRET'))).toBe(false);
    expect(ov.approvals.every((a) => a.workspace_id !== wsOther.id)).toBe(true);

    // 2. Global activity endpoint (?scope=all) vs single-workspace endpoint
    const allAct = (await (
      await fetch(`${baseUrl}/v1/activity?scope=all&limit=50`, { headers: headersA })
    ).json()) as { receipts: Array<{ workspace_id: string; plain_summary: string }> };
    expect(allAct.receipts).toHaveLength(2);
    expect(allAct.receipts.some((r) => r.plain_summary.includes('LEAK_CHECK_OTHER_USER_SECRET'))).toBe(false);

    const workOnlyAct = (await (
      await fetch(`${baseUrl}/v1/activity?workspaceId=${wsWork.id}`, { headers: headersA })
    ).json()) as { receipts: Array<{ workspace_id: string; plain_summary: string }> };
    expect(workOnlyAct.receipts).toHaveLength(1);
    expect(workOnlyAct.receipts[0]!.plain_summary).toBe('Read Work HQ issue #42');

    // 3. Global approvals endpoint (?scope=all)
    const allApps = (await (
      await fetch(`${baseUrl}/v1/approvals?scope=all`, { headers: headersA })
    ).json()) as { approvals: Array<{ workspace_id: string; workspace_name: string }> };
    expect(allApps.approvals).toHaveLength(1);
    expect(allApps.approvals[0]!.workspace_id).toBe(wsWork.id);
    expect(allApps.approvals[0]!.workspace_name).toBe('Work HQ');
  });
});
