import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import crypto from 'node:crypto';
import type { Pool } from 'pg';
import { createPgPool, DEMO_IDS, runMigrations, seedSyntheticDemo } from '@glassgate/database';
import { buildApp } from '../../apps/api/src/app.js';

const TEST_DB_URL = process.env.DATABASE_URL ?? 'postgresql://postgres:postgres@localhost:5432/glassgate_test';

async function callMcpTool(
  baseUrl: string,
  agentToken: string,
  toolName: string,
  args: Record<string, unknown>,
) {
  const res = await fetch(`${baseUrl}/mcp`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      Accept: 'application/json, text/event-stream',
      Authorization: `Bearer ${agentToken}`,
    },
    body: JSON.stringify({
      jsonrpc: '2.0',
      id: crypto.randomInt(1, 1_000_000),
      method: 'tools/call',
      params: { name: toolName, arguments: args },
    }),
  });
  expect(res.status).toBe(200);
  const raw = await res.text();
  const dataLine = raw
    .split('\n')
    .find((line) => line.startsWith('data: '));
  const parsed = JSON.parse(dataLine ? dataLine.slice(6) : raw) as {
    result?: { isError?: boolean; content?: Array<{ text?: string }> };
    error?: unknown;
  };
  const text = parsed.result?.content?.[0]?.text ?? '{}';
  return {
    isError: Boolean(parsed.result?.isError || parsed.error),
    body: JSON.parse(text) as Record<string, unknown>,
  };
}

describe('Memory Vaults, Profile Memory Routing Rules, Connection-ID Rules & 1Password Removal', () => {
  let pool: Pool;
  let baseUrl: string;
  let closeApp: () => Promise<void>;
  let authHeaders: Record<string, string>;
  let workspaceId: string;

  beforeAll(async () => {
    pool = createPgPool(TEST_DB_URL);
    await runMigrations(pool);
    await seedSyntheticDemo(pool);
    const { app } = await buildApp({ pool, allowDevAuth: true });
    baseUrl = await app.listen({ port: 0, host: '127.0.0.1' });
    closeApp = async () => {
      await app.close();
    };

    const loginRes = await fetch(`${baseUrl}/v1/auth/dev-session`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email: 'founder@glassgate.local' }),
    });
    const { token } = (await loginRes.json()) as { token: string };
    authHeaders = {
      'Content-Type': 'application/json',
      Authorization: `Bearer ${token}`,
    };

    const suffix = `${Date.now()}-${crypto.randomBytes(2).toString('hex')}`;
    const wsRes = await fetch(`${baseUrl}/v1/workspaces`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({ name: `OnePane Plane ${suffix}`, slug: `onepane-${suffix}`, profile: 'personal' }),
    });
    expect(wsRes.status).toBe(201);
    const ws = (await wsRes.json()) as { id: string };
    workspaceId = ws.id;
  });

  afterAll(async () => {
    await closeApp();
    await pool.end();
  });

  it('rejects removed 1password provider and supports isolated Memory Vaults with Profile routing rules', async () => {
    // 1. 1Password provider must be rejected on connection creation
    const opRes = await fetch(`${baseUrl}/v1/connections`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({
        workspaceId,
        provider: '1password',
        displayName: 'Legacy 1Password',
        credentialKind: 'encrypted_secret',
      }),
    });
    expect(opRes.status).toBe(400);

    // 2. Create two isolated Memory Vaults inside one flat workspace: Personal & Work
    const [personalVaultRes, workVaultRes] = await Promise.all([
      fetch(`${baseUrl}/v1/memory/vaults`, {
        method: 'POST',
        headers: authHeaders,
        body: JSON.stringify({ workspaceId, name: 'Personal', description: 'Private personal notes' }),
      }),
      fetch(`${baseUrl}/v1/memory/vaults`, {
        method: 'POST',
        headers: authHeaders,
        body: JSON.stringify({ workspaceId, name: 'Work', description: 'Work architecture & projects' }),
      }),
    ]);
    expect(personalVaultRes.status).toBe(201);
    expect(workVaultRes.status).toBe(201);
    const personalVault = ((await personalVaultRes.json()) as { vault: { id: string } }).vault;
    const workVault = ((await workVaultRes.json()) as { vault: { id: string } }).vault;

    // 3. Seed distinct memories in Personal and Work vaults
    const [pMemRes, wMemRes] = await Promise.all([
      fetch(`${baseUrl}/v1/memory`, {
        method: 'POST',
        headers: authHeaders,
        body: JSON.stringify({
          workspaceId,
          vaultId: personalVault.id,
          title: 'Personal Passport Renewal',
          content: 'Personal secret trip alpha-personal-marker-771 to Lisbon in May.',
          pinned: true,
        }),
      }),
      fetch(`${baseUrl}/v1/memory`, {
        method: 'POST',
        headers: authHeaders,
        body: JSON.stringify({
          workspaceId,
          vaultId: workVault.id,
          title: 'Work Postgres Policy',
          content: 'Engineering uses PostgreSQL 17 with FORCE RLS beta-work-marker-882.',
          pinned: true,
        }),
      }),
    ]);
    expect(pMemRes.status).toBe(201);
    expect(wMemRes.status).toBe(201);
    const personalMem = (await pMemRes.json()) as { id: string };
    const workMem = (await wMemRes.json()) as { id: string };

    // 4. Create Profile "Work Coder" with Memory Routing = ONLY Work vault (propose)
    const workProfRes = await fetch(`${baseUrl}/v1/profiles`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({
        workspaceId,
        name: 'Work Coder',
        description: 'Can only see Work memory vault',
        basePreset: 'balanced',
        allowedScopes: ['mcp:tools', 'memory:read', 'memory:propose', 'skills:read'],
        memoryRouting: {
          mode: 'selected',
          vaults: [{ vaultId: workVault.id, access: 'propose' }],
          defaultWriteVaultId: workVault.id,
        },
      }),
    });
    expect(workProfRes.status).toBe(201);
    const { profile: workProfile } = (await workProfRes.json()) as { profile: { id: string } };

    // 5. Create Profile "Stateless Sandbox" with Memory Routing = none
    const sandboxProfRes = await fetch(`${baseUrl}/v1/profiles`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({
        workspaceId,
        name: 'Stateless Sandbox',
        description: 'Zero memory access',
        basePreset: 'read-only',
        allowedScopes: ['mcp:tools'],
        memoryRouting: { mode: 'none', vaults: [], defaultWriteVaultId: null },
      }),
    });
    expect(sandboxProfRes.status).toBe(201);
    const { profile: sandboxProfile } = (await sandboxProfRes.json()) as { profile: { id: string } };

    // 6. Bind two agents to those profiles
    const [workAgRes, sandboxAgRes] = await Promise.all([
      fetch(`${baseUrl}/v1/agents`, {
        method: 'POST',
        headers: authHeaders,
        body: JSON.stringify({ workspaceId, name: 'OpenCode Work', clientType: 'opencode', profileId: workProfile.id }),
      }),
      fetch(`${baseUrl}/v1/agents`, {
        method: 'POST',
        headers: authHeaders,
        body: JSON.stringify({ workspaceId, name: 'Sandbox Bot', clientType: 'cli', profileId: sandboxProfile.id }),
      }),
    ]);
    const workAgent = (await workAgRes.json()) as { accessToken: string };
    const sandboxAgent = (await sandboxAgRes.json()) as { accessToken: string };

    // 7. Work agent glassgate_context exposes ONLY Work vault
    const ctx = await callMcpTool(baseUrl, workAgent.accessToken, 'glassgate_context', { includeCoreMemory: true });
    expect(ctx.isError).toBe(false);
    const mr = ctx.body.memoryRouting as { mode: string; defaultWriteVaultId: string; vaults: Array<{ id: string }> };
    expect(mr.mode).toBe('selected');
    expect(mr.defaultWriteVaultId).toBe(workVault.id);
    expect(mr.vaults.map((v) => v.id)).toEqual([workVault.id]);

    // 8. Work agent searches for Work memory -> found; searches for Personal memory -> 0 hits!
    const workHit = await callMcpTool(baseUrl, workAgent.accessToken, 'memory_search', {
      query: 'PostgreSQL FORCE RLS',
    });
    expect(workHit.isError).toBe(false);
    expect((workHit.body.memories as Array<{ id: string }>).map((m) => m.id)).toContain(workMem.id);

    const personalMiss = await callMcpTool(baseUrl, workAgent.accessToken, 'memory_search', {
      query: 'Lisbon passport renewal',
    });
    expect(personalMiss.isError).toBe(false);
    const personalMissIds = (personalMiss.body.memories as Array<{ id: string }>).map((m) => m.id);
    expect(personalMissIds).not.toContain(personalMem.id);
    expect(personalMissIds).toHaveLength(0);

    // Direct memory_get by Personal memory UUID MUST return empty (SQL pre-filtered!)
    const directGet = await callMcpTool(baseUrl, workAgent.accessToken, 'memory_get', {
      ids: [personalMem.id, workMem.id],
    });
    expect(directGet.isError).toBe(false);
    expect((directGet.body.memories as Array<{ id: string }>).map((m) => m.id)).toEqual([workMem.id]);

    // Explicit vaultId pointing at Personal vault MUST fail closed
    const unauthorizedVault = await callMcpTool(baseUrl, workAgent.accessToken, 'memory_search', {
      query: 'Lisbon',
      vaultId: personalVault.id,
    });
    expect(unauthorizedVault.isError).toBe(true);
    expect(unauthorizedVault.body.error).toBe('VAULT_NOT_AUTHORIZED');

    // 9. Work agent memory_propose without explicit vaultId routes automatically into Work vault!
    const proposed = await callMcpTool(baseUrl, workAgent.accessToken, 'memory_propose', {
      title: 'Work Migration Note',
      content: 'Always run pnpm db:migrate before integration tests.',
    });
    expect(proposed.isError).toBe(false);
    expect(proposed.body.vaultId).toBe(workVault.id);
    expect(proposed.body.trustStatus).toBe('proposed');

    // Attempting to propose into Personal vault fails closed
    const forbiddenPropose = await callMcpTool(baseUrl, workAgent.accessToken, 'memory_propose', {
      title: 'Sneaky Personal Note',
      content: 'Should not land in personal vault',
      vaultId: personalVault.id,
    });
    expect(forbiddenPropose.isError).toBe(true);
    expect(forbiddenPropose.body.error).toBe('VAULT_WRITE_NOT_AUTHORIZED');

    // 10. Server-enforced Stateless Mode on Work vault blocks agent memory_propose!
    const patchStateless = await fetch(`${baseUrl}/v1/memory/vaults/${workVault.id}`, {
      method: 'PATCH',
      headers: authHeaders,
      body: JSON.stringify({ workspaceId, stateless: true }),
    });
    expect(patchStateless.status).toBe(200);

    const statelessBlocked = await callMcpTool(baseUrl, workAgent.accessToken, 'memory_propose', {
      title: 'Blocked Stateless Note',
      content: 'Must be rejected while vault is stateless.',
    });
    expect(statelessBlocked.isError).toBe(true);
    expect(statelessBlocked.body.error).toBe('VAULT_STATELESS_MODE');

    // 11. Sandbox agent (memoryRouting.mode = 'none') fails closed on memory_search & memory_propose
    const sbSearch = await callMcpTool(baseUrl, sandboxAgent.accessToken, 'memory_search', {
      query: 'PostgreSQL',
    });
    expect(sbSearch.isError).toBe(true);
    expect(sbSearch.body.error).toBe('MEMORY_ROUTING_DENIED');

    const sbPropose = await callMcpTool(baseUrl, sandboxAgent.accessToken, 'memory_propose', {
      title: 'Blocked Sandbox Note',
      content: 'Must fail closed.',
    });
    expect(sbPropose.isError).toBe(true);
    expect(sbPropose.body.error).toBe('MEMORY_ROUTING_DENIED');
  });

  it('enforces per-connection_id profile permissions across two accounts of the same provider', async () => {
    // Create two connections of the same provider (github: Personal vs Work) on one plane
    const [cPersonalRes, cWorkRes] = await Promise.all([
      fetch(`${baseUrl}/v1/connections`, {
        method: 'POST',
        headers: authHeaders,
        body: JSON.stringify({
          workspaceId,
          provider: 'remote_mcp',
          displayName: 'Personal MCP',
          credentialKind: 'oauth_token',
          baseUrl: 'https://personal-mcp.example.com/mcp',
        }),
      }),
      fetch(`${baseUrl}/v1/connections`, {
        method: 'POST',
        headers: authHeaders,
        body: JSON.stringify({
          workspaceId,
          provider: 'remote_mcp',
          displayName: 'Work MCP',
          credentialKind: 'oauth_token',
          baseUrl: 'https://work-mcp.example.com/mcp',
        }),
      }),
    ]);
    expect(cPersonalRes.status).toBe(201);
    expect(cWorkRes.status).toBe(201);
    const personalConn = (await cPersonalRes.json()) as { connectionId: string };
    const workConn = (await cWorkRes.json()) as { connectionId: string };

    // Seed one clean approved read tool for each connection directly in PostgreSQL
    const client = await pool.connect();
    try {
      await client.query('BEGIN');
      await client.query(`SELECT set_config('app.workspace_id', $1, true)`, [workspaceId]);
      await client.query(
        `INSERT INTO tools (workspace_id, connection_id, name, description, access_mode, schema_hash, schema_json, approved_by_owner, firewall_status)
         VALUES
           ($1, $2, 'remote_mcp:personal_notes', 'Read personal notes', 'read', 'h1', '{"type":"object","properties":{}}'::jsonb, true, 'clean'),
           ($1, $3, 'remote_mcp:work_tickets', 'Read work tickets', 'read', 'h2', '{"type":"object","properties":{}}'::jsonb, true, 'clean')`,
        [workspaceId, personalConn.connectionId, workConn.connectionId],
      );
      await client.query('COMMIT');
    } finally {
      client.release();
    }

    // Create a Profile enabling ONLY Work MCP and disabling Personal MCP by connection_id
    const profRes = await fetch(`${baseUrl}/v1/profiles`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({
        workspaceId,
        name: 'Work Apps Only',
        basePreset: 'custom',
        allowedScopes: [
          'mcp:tools',
          `conn:${workConn.connectionId}:read`,
          `conn:${personalConn.connectionId}:off`,
        ],
      }),
    });
    expect(profRes.status).toBe(201);
    const { profile } = (await profRes.json()) as { profile: { id: string } };

    const agRes = await fetch(`${baseUrl}/v1/agents`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({ workspaceId, name: 'Work Scoped Client', clientType: 'claude', profileId: profile.id }),
    });
    const ag = (await agRes.json()) as { accessToken: string };

    const caps = await callMcpTool(baseUrl, ag.accessToken, 'search_capabilities', {});
    expect(caps.isError).toBe(false);
    const capList = caps.body.capabilities as Array<{ service: string; tool: string }>;
    expect(capList.some((c) => c.service === 'Work MCP' && c.tool === 'work_tickets')).toBe(true);
    expect(capList.some((c) => c.service === 'Personal MCP' || c.tool === 'personal_notes')).toBe(false);

    // Sanity check DEMO_IDS export still valid
    expect(DEMO_IDS.workspaceId).toBeTruthy();
  });
});
