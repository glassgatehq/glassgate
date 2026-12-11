import { Pool } from 'pg';
import crypto from 'node:crypto';
import { withWorkspaceTransaction } from './db.js';

export const DEMO_IDS = {
  userId: '10000000-0000-4000-8000-000000000001',
  workspaceId: '20000000-0000-4000-8000-000000000001',
  secondWorkspaceId: '20000000-0000-4000-8000-000000000002',
  claudeAgentId: '30000000-0000-4000-8000-000000000001',
  codexAgentId: '30000000-0000-4000-8000-000000000002',
  policyId: '40000000-0000-4000-8000-000000000001',
  githubConnectionId: '50000000-0000-4000-8000-000000000001',
  defaultVaultId: '70000000-0000-4000-8000-000000000001',
  workVaultId: '70000000-0000-4000-8000-000000000002',
};

export function sha256(val: string): string {
  return crypto.createHash('sha256').update(val).digest('hex');
}

export async function seedSyntheticDemo(pool: Pool): Promise<void> {
  await pool.query(
    `INSERT INTO users (id, email, display_name, role)
     VALUES ($1, 'founder@glassgate.local', 'Founder (Synthetic)', 'owner')
     ON CONFLICT (id) DO UPDATE SET
       email = EXCLUDED.email,
       display_name = EXCLUDED.display_name`,
    [DEMO_IDS.userId],
  );

  await pool.query(
    `INSERT INTO workspaces (id, slug, name, profile)
     VALUES
       ($1, 'personal-alpha', 'Personal Alpha', 'personal'),
       ($2, 'isolated-sandbox', 'Isolated Sandbox', 'sandbox')
     ON CONFLICT (id) DO NOTHING`,
    [DEMO_IDS.workspaceId, DEMO_IDS.secondWorkspaceId],
  );

  await pool.query(
    `UPDATE workspaces SET profile = 'sandbox' WHERE id = $1 AND slug = 'isolated-sandbox' AND profile = 'personal'`,
    [DEMO_IDS.secondWorkspaceId],
  );

  await pool.query(
    `INSERT INTO workspace_members (workspace_id, user_id, role)
     VALUES ($1, $2, 'owner')
     ON CONFLICT DO NOTHING`,
    [DEMO_IDS.workspaceId, DEMO_IDS.userId],
  );
  // Keep secondWorkspaceId as an isolated cross-tenant RLS fixture (not in founder's solo plane)
  await pool.query(
    `DELETE FROM workspace_members WHERE workspace_id = $1 AND user_id = $2`,
    [DEMO_IDS.secondWorkspaceId, DEMO_IDS.userId],
  );
  await pool.query(
    `UPDATE users SET active_workspace_id = COALESCE(active_workspace_id, $2) WHERE id = $1`,
    [DEMO_IDS.userId, DEMO_IDS.workspaceId],
  );

  await withWorkspaceTransaction(pool, DEMO_IDS.workspaceId, async (client) => {
    const existingProfiles = await client.query<{ id: string; name: string; base_preset: string }>(
      'SELECT id, name, base_preset FROM permission_profiles WHERE workspace_id = $1 ORDER BY created_at ASC',
      [DEMO_IDS.workspaceId],
    );
    let balancedProfileId = existingProfiles.rows.find((p) => p.base_preset === 'balanced')?.id;
    if ((existingProfiles.rowCount ?? 0) === 0) {
      await client.query(
        `INSERT INTO permission_profiles (workspace_id, name, description, base_preset, allowed_scopes, memory_routing)
         VALUES
           ($1, 'View Only', 'Read-only across connected apps and Memory Vaults. Cannot make changes.', 'read-only', '["mcp:tools","memory:read","skills:read"]'::jsonb, '{"mode":"all","vaults":[],"defaultWriteVaultId":null}'::jsonb),
           ($1, 'Ask First (Safe Default)', 'Reads run smoothly; any write or edit waits for your approval.', 'balanced', '["mcp:tools","memory:read","memory:propose","skills:read"]'::jsonb, '{"mode":"all","vaults":[],"defaultWriteVaultId":null}'::jsonb),
           ($1, 'Sandbox (No Memory)', 'Strict read-only mode with zero memory access for untrusted or experimental agents.', 'read-only', '["mcp:tools"]'::jsonb, '{"mode":"none","vaults":[],"defaultWriteVaultId":null}'::jsonb)`,
        [DEMO_IDS.workspaceId],
      );
      const profRes = await client.query<{ id: string }>(
        `SELECT id FROM permission_profiles WHERE workspace_id = $1 AND base_preset = 'balanced' LIMIT 1`,
        [DEMO_IDS.workspaceId],
      );
      balancedProfileId = profRes.rows[0]?.id;
    }
    await client.query(
      'UPDATE workspaces SET starter_profiles_seeded = true WHERE id = $1 AND starter_profiles_seeded = false',
      [DEMO_IDS.workspaceId],
    );

    await client.query(
      `INSERT INTO agents (id, workspace_id, name, client_type, attribution_confidence, preset, profile_id, allowed_scopes)
       VALUES
         ($1, $2, 'Claude Desktop', 'claude', 'high', 'balanced', $4, '["mcp:tools","memory:read","memory:propose","skills:read"]'::jsonb),
         ($3, $2, 'Codex CLI', 'codex', 'high', 'balanced', $4, '["mcp:tools","memory:read","git:sign"]'::jsonb)
       ON CONFLICT (id) DO NOTHING`,
      [DEMO_IDS.claudeAgentId, DEMO_IDS.workspaceId, DEMO_IDS.codexAgentId, balancedProfileId ?? null],
    );

    if (balancedProfileId) {
      await client.query(
        `UPDATE agents
         SET profile_id = $1
         WHERE workspace_id = $2 AND id IN ($3, $4) AND profile_id IS NULL`,
        [balancedProfileId, DEMO_IDS.workspaceId, DEMO_IDS.claudeAgentId, DEMO_IDS.codexAgentId],
      );
    }

    const rules = [
      {
        id: 'rule-github-read',
        subject: { anyAgent: true },
        action: 'github.repo.read',
        effect: 'allow',
        description: 'Allow scoped repository reads for connected agents',
      },
      {
        id: 'rule-github-issue-create',
        subject: { anyAgent: true },
        action: 'github.issue.create',
        effect: 'require_approval',
        constraints: { ttlSeconds: 86400, maxUses: 1, userVerification: true },
        description: 'Require human approval before creating GitHub issues',
      },
      {
        id: 'rule-memory-read',
        subject: { anyAgent: true },
        action: 'memory.search',
        effect: 'allow',
        constraints: { maxClassification: 'sensitive' },
      },
      {
        id: 'rule-memory-propose',
        subject: { anyAgent: true },
        action: 'memory.propose',
        effect: 'allow',
      },
      {
        id: 'rule-skills-read',
        subject: { anyAgent: true },
        action: 'skills.read',
        effect: 'allow',
      },
      {
        id: 'rule-mcp-read',
        subject: { anyAgent: true },
        action: 'mcp.read',
        effect: 'allow',
        description: 'Allow read-only tools from owner-connected MCP apps',
      },
      {
        id: 'rule-mcp-write',
        subject: { anyAgent: true },
        action: 'mcp.write',
        effect: 'require_approval',
        constraints: { ttlSeconds: 86400, maxUses: 1, userVerification: true },
        description: 'Require human approval before running mutating tools on connected MCP apps',
      },
    ];

    await client.query(
      `INSERT INTO policies (id, workspace_id, name, current_revision)
       VALUES ($1, $2, 'Default Workspace Policy', 1)
       ON CONFLICT (id) DO NOTHING`,
      [DEMO_IDS.policyId, DEMO_IDS.workspaceId],
    );

    await client.query(
      `INSERT INTO policy_versions (workspace_id, policy_id, revision, rules, created_by)
       VALUES ($1, $2, 1, $3::jsonb, $4)
       ON CONFLICT (policy_id, revision) DO NOTHING`,
      [DEMO_IDS.workspaceId, DEMO_IDS.policyId, JSON.stringify(rules), DEMO_IDS.userId],
    );

    await client.query(
      `INSERT INTO memory_vaults (id, workspace_id, slug, name, description, is_default)
       VALUES
         ($1, $2, 'default', 'General', 'Default shared memory vault.', true),
         ($3, $2, 'work', 'Work', 'Work projects, architecture decisions, and engineering context.', false)
       ON CONFLICT (workspace_id, slug) DO NOTHING`,
      [DEMO_IDS.defaultVaultId, DEMO_IDS.workspaceId, DEMO_IDS.workVaultId],
    );

    await client.query(
      `INSERT INTO connections (id, workspace_id, provider, display_name, allowed_scopes, allowed_resources)
       VALUES
         ($1, $2, 'github', 'GitHub Synthetic App', '["contents:read","issues:write"]'::jsonb, '["glassgate/demo-repo"]'::jsonb)
       ON CONFLICT (id) DO NOTHING`,
      [DEMO_IDS.githubConnectionId, DEMO_IDS.workspaceId],
    );
  }, { role: null });
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const pool = new Pool({
    connectionString: process.env.DATABASE_URL ?? 'postgresql://postgres:postgres@localhost:5432/glassgate_dev',
  });
  seedSyntheticDemo(pool)
    .then(() => {
      console.log('Synthetic demo workspace seeded.');
      return pool.end();
    })
    .catch((err) => {
      console.error('Seed failed:', err);
      process.exit(1);
    });
}
