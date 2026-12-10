import { describe, expect, it } from 'vitest';
import { isAgentExpired, resolveActiveWorkspaceAgents } from '../../apps/web/src/lib/profile-agents';
import { hasAnyCapabilityScope, isNoAccessAssignment, NO_ACCESS_MEMORY_ROUTING } from '../../apps/web/src/lib/grants';
import type { AgentItem, HarnessItem, PermissionProfileItem } from '../../apps/web/src/components/types';

const WS_ID = '20000000-0000-4000-8000-000000000001';
const OTHER_WS_ID = '20000000-0000-4000-8000-000000000002';
const NOW = Date.parse('2026-12-09T12:00:00.000Z');

const profiles: PermissionProfileItem[] = [
  {
    id: 'prof-1',
    name: 'Ask First',
    description: 'Default',
    base_preset: 'balanced',
    allowed_scopes: ['mcp:tools', 'memory:read', 'memory:propose', 'skills:read'],
  },
  {
    id: 'prof-2',
    name: 'View Only',
    description: 'Read only',
    base_preset: 'read-only',
    allowed_scopes: ['mcp:tools', 'memory:read', 'skills:read'],
  },
];

function makeAgent(overrides: Partial<AgentItem> = {}): AgentItem {
  return {
    id: 'ag-1',
    name: 'Claude (abc123)',
    client_type: 'claude',
    attribution_confidence: 'high',
    preset: 'balanced',
    profile_id: 'prof-1',
    profile_name: 'Ask First',
    status: 'active',
    allowed_scopes: ['mcp:tools'],
    last_seen_at: null,
    expiry_disabled: false,
    expires_at: '2027-01-01T00:00:00.000Z',
    ...overrides,
  };
}

function makeHarness(overrides: Partial<HarnessItem> = {}): HarnessItem {
  return {
    id: 'h-1',
    name: 'Claude Desktop',
    client_type: 'claude',
    routing_mode: 'pinned',
    active_workspace_id: WS_ID,
    effective_workspace_id: WS_ID,
    effective_workspace_name: 'Personal',
    effective_binding: null,
    context_epoch: 1,
    status: 'active',
    last_seen_at: null,
    expiry_disabled: false,
    expires_at: '2027-01-01T00:00:00.000Z',
    revoked_at: null,
    created_at: '2026-12-01T00:00:00.000Z',
    bindings: [
      {
        id: 'b-1',
        workspace_id: WS_ID,
        workspace_name: 'Personal',
        harness_id: 'h-1',
        agent_id: 'ag-1',
        profile_id: 'prof-1',
        profile_name: 'Ask First',
        preset: 'balanced',
        allowed_scopes: ['mcp:tools'],
        enabled: true,
      },
    ],
    ...overrides,
  };
}

describe('profile-agents', () => {
  it('detects expired agents accurately', () => {
    expect(isAgentExpired(false, '2026-12-01T00:00:00.000Z', NOW)).toBe(true);
    expect(isAgentExpired(true, '2026-12-01T00:00:00.000Z', NOW)).toBe(false);
    expect(isAgentExpired(false, '2027-01-01T00:00:00.000Z', NOW)).toBe(false);
    expect(isAgentExpired(false, null, NOW)).toBe(false);
  });

  it('prefers authoritative harness binding profile_id and clean harness name', () => {
    const res = resolveActiveWorkspaceAgents({
      workspaceId: WS_ID,
      profiles,
      agents: [
        makeAgent({
          id: 'ag-1',
          name: 'Claude Desktop (112233)',
          profile_id: 'prof-1', // stale on agents row
          profile_name: 'Ask First',
        }),
      ],
      harnesses: [
        makeHarness({
          name: 'Claude Desktop',
          bindings: [
            {
              id: 'b-1',
              workspace_id: WS_ID,
              workspace_name: 'Personal',
              harness_id: 'h-1',
              agent_id: 'ag-1',
              profile_id: 'prof-2', // updated on binding
              profile_name: 'Old Name',
              preset: 'read-only',
              allowed_scopes: ['mcp:tools'],
              enabled: true,
            },
          ],
        }),
      ],
      nowMs: NOW,
    });

    expect(res).toHaveLength(1);
    expect(res[0]).toMatchObject({
      id: 'ag-1',
      name: 'Claude Desktop',
      profileId: 'prof-2',
      profileName: 'View Only', // resolved from current profiles list
    });
  });

  it('excludes expired agents, revoked harnesses, and disabled harness bindings', () => {
    const res = resolveActiveWorkspaceAgents({
      workspaceId: WS_ID,
      profiles,
      agents: [
        makeAgent({ id: 'ag-expired', name: 'Expired Standalone', expires_at: '2026-12-01T00:00:00.000Z' }),
        makeAgent({ id: 'ag-disabled-binding', name: 'Disabled Binding', binding_enabled: false }),
        makeAgent({ id: 'ag-revoked-harness', name: 'Revoked Harness Agent' }),
        makeAgent({ id: 'ag-expired-harness', name: 'Expired Harness Agent' }),
        makeAgent({ id: 'ag-other-ws', name: 'Other WS Agent' }),
        makeAgent({ id: 'ag-active-standalone', name: 'Codex CLI', client_type: 'codex', profile_id: 'prof-2' }),
      ],
      harnesses: [
        makeHarness({
          id: 'h-revoked',
          status: 'revoked',
          bindings: [
            {
              id: 'b-rev',
              workspace_id: WS_ID,
              workspace_name: 'Personal',
              harness_id: 'h-revoked',
              agent_id: 'ag-revoked-harness',
              profile_id: 'prof-1',
              profile_name: 'Ask First',
              preset: 'balanced',
              allowed_scopes: [],
              enabled: true,
            },
          ],
        }),
        makeHarness({
          id: 'h-exp',
          expires_at: '2026-12-01T00:00:00.000Z',
          bindings: [
            {
              id: 'b-exp',
              workspace_id: WS_ID,
              workspace_name: 'Personal',
              harness_id: 'h-exp',
              agent_id: 'ag-expired-harness',
              profile_id: 'prof-1',
              profile_name: 'Ask First',
              preset: 'balanced',
              allowed_scopes: [],
              enabled: true,
            },
          ],
        }),
        makeHarness({
          id: 'h-other-ws',
          bindings: [
            {
              id: 'b-other',
              workspace_id: OTHER_WS_ID,
              workspace_name: 'Work',
              harness_id: 'h-other-ws',
              agent_id: 'ag-other-ws',
              profile_id: 'prof-1',
              profile_name: 'Ask First',
              preset: 'balanced',
              allowed_scopes: [],
              enabled: true,
            },
          ],
        }),
      ],
      nowMs: NOW,
    });

    expect(res.map((r) => r.id)).toEqual(['ag-active-standalone']);
    expect(res[0]?.profileName).toBe('View Only');
  });

  it('includes active harness bound to the workspace even if missing from agents list without duplicating existing ones', () => {
    const res = resolveActiveWorkspaceAgents({
      workspaceId: WS_ID,
      profiles,
      agents: [makeAgent({ id: 'ag-1', profile_id: 'prof-1' })],
      harnesses: [
        makeHarness({
          id: 'h-1',
          name: 'Claude Desktop',
          bindings: [
            {
              id: 'b-1',
              workspace_id: WS_ID,
              workspace_name: 'Personal',
              harness_id: 'h-1',
              agent_id: 'ag-1',
              profile_id: 'prof-1',
              profile_name: 'Ask First',
              preset: 'balanced',
              allowed_scopes: [],
              enabled: true,
            },
          ],
        }),
        makeHarness({
          id: 'h-2',
          name: 'OpenCode',
          client_type: 'opencode',
          bindings: [
            {
              id: 'b-2',
              workspace_id: WS_ID,
              workspace_name: 'Personal',
              harness_id: 'h-2',
              agent_id: 'ag-missing-from-list',
              profile_id: 'prof-2',
              profile_name: 'View Only',
              preset: 'read-only',
              allowed_scopes: [],
              enabled: true,
            },
          ],
        }),
      ],
      nowMs: NOW,
    });

    expect(res).toHaveLength(2);
    expect(res.map((r) => ({ id: r.id, name: r.name, profileId: r.profileId }))).toEqual([
      { id: 'ag-1', name: 'Claude Desktop', profileId: 'prof-1' },
      { id: 'ag-missing-from-list', name: 'OpenCode', profileId: 'prof-2' },
    ]);
  });

  it('detects agents added without a profile (no access) even after new app conn:*:off scopes are added', () => {
    expect(hasAnyCapabilityScope([])).toBe(false);
    expect(hasAnyCapabilityScope(['conn:111:off', 'app:github:off'])).toBe(false);
    expect(hasAnyCapabilityScope(['mcp:tools'])).toBe(true);
    expect(hasAnyCapabilityScope(['memory:read'])).toBe(true);

    expect(
      isNoAccessAssignment({
        profileId: null,
        allowedScopes: [],
        memoryRouting: NO_ACCESS_MEMORY_ROUTING,
      }),
    ).toBe(true);
    expect(
      isNoAccessAssignment({
        profileId: null,
        allowedScopes: ['conn:111:off'],
        memoryRouting: NO_ACCESS_MEMORY_ROUTING,
      }),
    ).toBe(true);
    expect(
      isNoAccessAssignment({
        profileId: 'prof-1',
        allowedScopes: [],
        memoryRouting: NO_ACCESS_MEMORY_ROUTING,
      }),
    ).toBe(false);
    expect(
      isNoAccessAssignment({
        profileId: null,
        allowedScopes: ['mcp:tools'],
        memoryRouting: NO_ACCESS_MEMORY_ROUTING,
      }),
    ).toBe(false);
    expect(
      isNoAccessAssignment({
        profileId: null,
        allowedScopes: undefined,
        memoryRouting: null,
      }),
    ).toBe(false);

    const resolved = resolveActiveWorkspaceAgents({
      workspaceId: WS_ID,
      profiles,
      agents: [
        makeAgent({
          id: 'ag-no-access',
          name: 'Unassigned Agent',
          profile_id: null,
          profile_name: null,
          preset: 'custom',
          allowed_scopes: [],
          memory_routing: NO_ACCESS_MEMORY_ROUTING,
        }),
      ],
      harnesses: [
        makeHarness({
          id: 'h-no-access',
          name: 'Sandbox Claude',
          bindings: [
            {
              id: 'b-no-access',
              workspace_id: WS_ID,
              workspace_name: 'Personal',
              harness_id: 'h-no-access',
              agent_id: 'ag-no-access',
              profile_id: null,
              profile_name: null,
              preset: 'custom',
              allowed_scopes: ['conn:abc:off'],
              memory_routing: NO_ACCESS_MEMORY_ROUTING,
              enabled: true,
            },
          ],
        }),
      ],
      nowMs: NOW,
    });

    expect(resolved).toHaveLength(1);
    expect(resolved[0]).toMatchObject({
      id: 'ag-no-access',
      name: 'Sandbox Claude',
      profileId: null,
      profileName: null,
      hasNoAccess: true,
    });
  });
});
