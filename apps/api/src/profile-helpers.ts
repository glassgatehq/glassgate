import type { PoolClient } from 'pg';
import type { HandoffRoutingRule, MemoryRoutingRule, MemoryVaultAccess } from '@glassgate/contracts';

export interface PermissionProfileRow {
  id: string;
  workspace_id: string;
  name: string;
  description: string;
  base_preset: 'read-only' | 'balanced' | 'custom';
  allowed_scopes: string[];
  memory_routing: MemoryRoutingRule | null;
  handoff_routing: HandoffRoutingRule | null;
  allow_access_requests: boolean;
  created_at: string;
  updated_at: string;
}

export interface EffectiveMemoryRouting {
  mode: 'all' | 'selected' | 'none';
  canRead: boolean;
  canPropose: boolean;
  canWrite: boolean;
  /** null means all vaults in workspace are directly readable; empty array means none (fail closed). */
  readableVaultIds: string[] | null;
  /** Vaults configured as ask_read (require Face ID / Touch ID step-up approval or active read lease). */
  askReadVaultIds: string[];
  /** null means all non-stateless vaults in workspace accept proposals; empty array means none. */
  proposableVaultIds: string[] | null;
  /** null means all non-stateless vaults allow direct auto-confirmed writes; empty array means none. */
  directWriteVaultIds: string[] | null;
  defaultWriteVaultId: string | null;
  vaults: Array<{ vaultId: string; access: MemoryVaultAccess }>;
}

export function clampMemoryRoutingForCeiling(
  routing: MemoryRoutingRule | null | undefined,
  preset: string,
  safetyCeiling: 'none' | 'ask_writes' | 'read_only' = 'none',
): MemoryRoutingRule | null {
  if (!routing) return null;
  if (routing.mode === 'none') {
    return { mode: 'none', vaults: [], defaultWriteVaultId: null };
  }
  const readOnly = preset === 'read-only' || safetyCeiling === 'read_only';
  const askWrites = safetyCeiling === 'ask_writes';
  const clampedVaults = (routing.vaults ?? []).map((v) => {
    let access: MemoryVaultAccess = v.access;
    if (readOnly) {
      // Never weaken ask_read into direct read under read-only ceiling
      access = access === 'ask_read' ? 'ask_read' : 'read';
    } else if (askWrites && access === 'write') {
      access = 'propose';
    }
    return { ...v, vaultId: v.vaultId, access };
  });
  return {
    mode: routing.mode,
    vaults: clampedVaults,
    defaultWriteVaultId: readOnly ? null : (routing.defaultWriteVaultId ?? null),
  };
}

export function resolveEffectiveMemoryRouting(params: {
  memoryRouting?: MemoryRoutingRule | null;
  scopes: string[];
  preset: string;
  safetyCeiling?: 'none' | 'ask_writes' | 'read_only';
}): EffectiveMemoryRouting {
  const ceiling = params.safetyCeiling ?? 'none';
  const clamped = clampMemoryRoutingForCeiling(params.memoryRouting, params.preset, ceiling);

  if (clamped?.mode === 'none') {
    return {
      mode: 'none',
      canRead: false,
      canPropose: false,
      canWrite: false,
      readableVaultIds: [],
      askReadVaultIds: [],
      proposableVaultIds: [],
      directWriteVaultIds: [],
      defaultWriteVaultId: null,
      vaults: [],
    };
  }

  if (clamped?.mode === 'selected') {
    const askReadVaultIds = clamped.vaults
      .filter((v) => v.access === 'ask_read')
      .map((v) => v.vaultId);
    const readableVaultIds = clamped.vaults
      .filter((v) => v.access !== 'ask_read')
      .map((v) => v.vaultId);
    const proposableVaultIds = clamped.vaults
      .filter((v) => v.access === 'propose' || v.access === 'write')
      .map((v) => v.vaultId);
    const directWriteVaultIds = clamped.vaults
      .filter((v) => v.access === 'write')
      .map((v) => v.vaultId);
    const defaultWriteVaultId =
      clamped.defaultWriteVaultId && proposableVaultIds.includes(clamped.defaultWriteVaultId)
        ? clamped.defaultWriteVaultId
        : (proposableVaultIds[0] ?? null);
    return {
      mode: 'selected',
      canRead: readableVaultIds.length > 0 || askReadVaultIds.length > 0,
      canPropose: proposableVaultIds.length > 0,
      canWrite: directWriteVaultIds.length > 0,
      readableVaultIds,
      askReadVaultIds,
      proposableVaultIds,
      directWriteVaultIds,
      defaultWriteVaultId,
      vaults: clamped.vaults,
    };
  }

  const readOnly = params.preset === 'read-only' || ceiling === 'read_only';
  const canRead = params.scopes.includes('memory:read');
  const canWrite = !readOnly && ceiling !== 'ask_writes' && params.scopes.includes('memory:write');
  const canPropose = !readOnly && (canWrite || params.scopes.includes('memory:propose'));

  return {
    mode: 'all',
    canRead,
    canPropose,
    canWrite,
    readableVaultIds: canRead ? null : [],
    askReadVaultIds: [],
    proposableVaultIds: canPropose ? null : [],
    directWriteVaultIds: canWrite ? null : [],
    defaultWriteVaultId: clamped?.defaultWriteVaultId ?? null,
    vaults: [],
  };
}

export function withConnectionOffScope(scopes: unknown, connectionId: string): string[] | null {
  const list = Array.isArray(scopes)
    ? scopes.filter((s): s is string => typeof s === 'string' && s.length > 0)
    : [];
  const prefix = `conn:${connectionId}:`;
  if (list.some((s) => s.startsWith(prefix))) {
    return null;
  }
  return [...list, `${prefix}off`];
}

/**
 * Default-deny newly connected apps for all existing profiles, agents, bindings,
 * OAuth clients, and active sessions in the workspace so connecting an app never
 * silently exposes it (even read-only) until the owner explicitly grants access.
 */
export async function lockNewConnectionInWorkspace(
  client: PoolClient,
  workspaceId: string,
  connectionId: string,
): Promise<void> {
  const profRes = await client.query<{ id: string; allowed_scopes: unknown }>(
    `SELECT id, allowed_scopes
     FROM permission_profiles
     WHERE workspace_id = $1
     FOR UPDATE`,
    [workspaceId],
  );
  for (const row of profRes.rows) {
    const next = withConnectionOffScope(row.allowed_scopes, connectionId);
    if (next) {
      await client.query(
        `UPDATE permission_profiles
         SET allowed_scopes = $3::jsonb, updated_at = now()
         WHERE id = $1 AND workspace_id = $2`,
        [row.id, workspaceId, JSON.stringify(next)],
      );
      await client.query(
        `INSERT INTO profile_account_grants (workspace_id, profile_id, connection_id, access_mode, updated_at)
         VALUES ($1, $2, $3, 'off', now())
         ON CONFLICT (workspace_id, profile_id, connection_id) DO NOTHING`,
        [workspaceId, row.id, connectionId],
      );
    }
  }

  const agRes = await client.query<{ id: string; allowed_scopes: unknown }>(
    `SELECT id, allowed_scopes
     FROM agents
     WHERE workspace_id = $1 AND revoked_at IS NULL
     FOR UPDATE`,
    [workspaceId],
  );
  for (const row of agRes.rows) {
    const next = withConnectionOffScope(row.allowed_scopes, connectionId);
    if (next) {
      await client.query(
        `UPDATE agents
         SET allowed_scopes = $3::jsonb
         WHERE id = $1 AND workspace_id = $2`,
        [row.id, workspaceId, JSON.stringify(next)],
      );
    }
  }

  const bindRes = await client.query<{ id: string; allowed_scopes: unknown }>(
    `SELECT id, allowed_scopes
     FROM harness_workspace_bindings
     WHERE workspace_id = $1
     FOR UPDATE`,
    [workspaceId],
  );
  for (const row of bindRes.rows) {
    const next = withConnectionOffScope(row.allowed_scopes, connectionId);
    if (next) {
      await client.query(
        `UPDATE harness_workspace_bindings
         SET allowed_scopes = $3::jsonb, updated_at = now()
         WHERE id = $1 AND workspace_id = $2`,
        [row.id, workspaceId, JSON.stringify(next)],
      );
    }
  }

  const ocRes = await client.query<{ id: string; allowed_scopes: unknown }>(
    `SELECT id, allowed_scopes
     FROM oauth_clients
     WHERE workspace_id = $1 AND revoked_at IS NULL
     FOR UPDATE`,
    [workspaceId],
  );
  for (const row of ocRes.rows) {
    const next = withConnectionOffScope(row.allowed_scopes, connectionId);
    if (next) {
      await client.query(
        `UPDATE oauth_clients
         SET allowed_scopes = $3::jsonb
         WHERE id = $1 AND workspace_id = $2`,
        [row.id, workspaceId, JSON.stringify(next)],
      );
    }
  }

  const sessRes = await client.query<{ id: string; scopes: unknown }>(
    `SELECT id, scopes
     FROM agent_sessions
     WHERE workspace_id = $1 AND revoked_at IS NULL AND expires_at > now()
     FOR UPDATE`,
    [workspaceId],
  );
  for (const row of sessRes.rows) {
    const next = withConnectionOffScope(row.scopes, connectionId);
    if (next) {
      await client.query(
        `UPDATE agent_sessions
         SET scopes = $3::jsonb
         WHERE id = $1 AND workspace_id = $2`,
        [row.id, workspaceId, JSON.stringify(next)],
      );
    }
  }
}

export async function listPermissionProfiles(
  client: PoolClient,
  workspaceId: string,
): Promise<PermissionProfileRow[]> {
  const res = await client.query<PermissionProfileRow>(
    `SELECT id, workspace_id, name, description, base_preset, allowed_scopes, memory_routing, handoff_routing, allow_access_requests, created_at, updated_at
     FROM permission_profiles
     WHERE workspace_id = $1
     ORDER BY created_at ASC`,
    [workspaceId],
  );
  return res.rows;
}

export async function ensureStarterProfiles(
  client: PoolClient,
  workspaceId: string,
): Promise<PermissionProfileRow[]> {
  const wsRes = await client.query<{ starter_profiles_seeded: boolean }>(
    'SELECT starter_profiles_seeded FROM workspaces WHERE id = $1',
    [workspaceId],
  );
  if (wsRes.rows[0]?.starter_profiles_seeded) {
    return listPermissionProfiles(client, workspaceId);
  }

  // Claim one-time starter seeding atomically so concurrent reads don't duplicate
  // and user deletion of all profiles stays empty.
  const claim = await client.query<{ id: string }>(
    `UPDATE workspaces
     SET starter_profiles_seeded = true
     WHERE id = $1 AND starter_profiles_seeded = false
     RETURNING id`,
    [workspaceId],
  );
  if ((claim.rowCount ?? 0) === 0) {
    return listPermissionProfiles(client, workspaceId);
  }

  const existing = await listPermissionProfiles(client, workspaceId);
  if (existing.length > 0) return existing;

  const starters = [
    {
      name: 'View Only',
      description: 'Read-only across connected apps and Memory Bank. Cannot make changes.',
      basePreset: 'read-only',
      allowedScopes: ['mcp:tools', 'memory:read', 'skills:read'],
    },
    {
      name: 'Ask First (Safe Default)',
      description: 'Reads run smoothly; any write or edit waits for your approval.',
      basePreset: 'balanced',
      allowedScopes: ['mcp:tools', 'memory:read', 'memory:propose', 'skills:read'],
    },
  ];
  for (const s of starters) {
    await client.query(
      `INSERT INTO permission_profiles (workspace_id, name, description, base_preset, allowed_scopes)
       VALUES ($1,$2,$3,$4,$5::jsonb)`,
      [workspaceId, s.name, s.description, s.basePreset, JSON.stringify(s.allowedScopes)],
    );
  }
  return listPermissionProfiles(client, workspaceId);
}

export function rulesForWorkspaceProfile(profile: 'personal' | 'work' | 'sandbox') {
  if (profile === 'sandbox') {
    return {
      policyName: 'Sandbox (View Only)',
      rules: [
        { id: 'ws-ro-mcp-r', subject: { anyAgent: true }, action: 'mcp.read', effect: 'allow', description: 'Allow reading connected apps' },
        { id: 'ws-ro-mem', subject: { anyAgent: true }, action: 'memory.search', effect: 'allow', constraints: { maxClassification: 'general' }, description: 'Read general workspace memory' },
        { id: 'ws-ro-sk', subject: { anyAgent: true }, action: 'skills.read', effect: 'allow', description: 'Read reusable instructions' },
      ],
    };
  }
  return {
    policyName: profile === 'work' ? 'Work / Enterprise Guardrails' : 'Personal Default Rules',
    rules: [
      { id: 'ws-bal-mcp-r', subject: { anyAgent: true }, action: 'mcp.read', effect: 'allow', description: 'Allow reading connected apps' },
      { id: 'ws-bal-mcp-w', subject: { anyAgent: true }, action: 'mcp.write', effect: 'require_approval', constraints: { ttlSeconds: 86400, maxUses: 1, userVerification: true }, description: 'Ask before writing or changing data in connected apps' },
      { id: 'ws-bal-mem-r', subject: { anyAgent: true }, action: 'memory.search', effect: 'allow', constraints: { maxClassification: 'sensitive' }, description: 'Search saved notes & Memory Bank' },
      { id: 'ws-bal-mem-p', subject: { anyAgent: true }, action: 'memory.propose', effect: 'allow', description: 'Suggest memory updates for your approval' },
      { id: 'ws-bal-sk', subject: { anyAgent: true }, action: 'skills.read', effect: 'allow', description: 'Read reusable instructions' },
    ],
  };
}
