import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import crypto from 'node:crypto';
import type { BackupBundle } from '@glassgate/contracts';
import {
  createGlassgateHarness,
  type GlassgateTestHarness,
  type HumanTestSession,
} from '../harness/index.js';

describe('Configuration Backup, Export & Import (Workspace & Instance Owners)', () => {
  let harness: GlassgateTestHarness;
  let ownerSession: HumanTestSession;

  beforeAll(async () => {
    harness = await createGlassgateHarness({ withExecutor: true });
    ownerSession = await harness.loginDevSession('founder@glassgate.local');
  });

  afterAll(async () => {
    await harness.close();
  });

  it('enforces fail-closed RBAC for unauthenticated users, non-owner workspace members, and non-instance owners', async () => {
    const ws = await harness.createWorkspace(ownerSession, {
      name: 'Backup RBAC Space',
      profile: 'personal',
    });

    // Unauthenticated requests fail closed
    const unauthExport = await harness.api.rawFetch(`/v1/backups/export?scope=workspace&workspaceId=${ws.id}`);
    expect(unauthExport.status).toBe(401);

    const unauthImport = await harness.api.rawFetch('/v1/backups/import', {
      method: 'POST',
      body: JSON.stringify({}),
    });
    expect(unauthImport.status).toBe(401);

    // Create a second user and invite them as an approver (non-owner)
    const memberEmail = `approver-${Date.now()}@example.com`;
    const inviteRes = await ownerSession.api.rawFetch(`/v1/workspaces/${ws.id}/invites`, {
      method: 'POST',
      body: JSON.stringify({
        email: memberEmail,
        role: 'approver',
        label: 'Approver Teammate',
        expiresInHours: 24,
      }),
    });
    expect(inviteRes.status).toBe(201);
    const { inviteToken, verificationCode } = inviteRes.data as {
      inviteToken: string;
      verificationCode: string;
    };

    // Accept invite via a non-owner user session
    const memberUserRes = await harness.pool.query<{ id: string }>(
      `INSERT INTO users (email, display_name, role) VALUES ($1, 'Approver', 'member') RETURNING id`,
      [memberEmail],
    );
    const memberUserId = memberUserRes.rows[0]!.id;
    const memberRawToken = `gg_hs_${crypto.randomBytes(16).toString('hex')}`;
    const memberTokenHash = crypto.createHash('sha256').update(memberRawToken).digest('hex');
    await harness.pool.query(
      `INSERT INTO human_sessions (user_id, token_hash, expires_at)
       VALUES ($1, $2, now() + interval '1 hour')`,
      [memberUserId, memberTokenHash],
    );

    const acceptRes = await harness.api.rawFetch(`/v1/invites/${inviteToken}/accept`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${memberRawToken}` },
      body: JSON.stringify({ verificationCode }),
    });
    expect(acceptRes.status).toBe(200);

    // Approver (non-owner) cannot export workspace backup
    const memberExport = await harness.api.rawFetch(`/v1/backups/export?scope=workspace&workspaceId=${ws.id}`, {
      headers: { Authorization: `Bearer ${memberRawToken}` },
    });
    expect(memberExport.status).toBe(403);

    // Approver cannot export instance backup
    const memberInstExport = await harness.api.rawFetch('/v1/backups/export?scope=instance', {
      headers: { Authorization: `Bearer ${memberRawToken}` },
    });
    expect(memberInstExport.status).toBe(403);

    // Owner exports valid bundle, then non-owner tries to import it -> 403
    const validExport = await ownerSession.api.call('exportBackup', {
      query: { scope: 'workspace', workspaceId: ws.id },
    });
    expect(validExport.status).toBe(200);

    const memberImport = await harness.api.rawFetch('/v1/backups/import', {
      method: 'POST',
      headers: { Authorization: `Bearer ${memberRawToken}` },
      body: JSON.stringify({
        bundle: validExport.data,
        targetWorkspaceId: ws.id,
      }),
    });
    expect(memberImport.status).toBe(403);

    // Create a second workspace owned by the member user (who is NOT an instance owner)
    const ownWsRes = await harness.api.rawFetch('/v1/workspaces', {
      method: 'POST',
      headers: { Authorization: `Bearer ${memberRawToken}` },
      body: JSON.stringify({
        name: 'Member Own Space',
        slug: `member-own-${Date.now()}`,
        profile: 'personal',
      }),
    });
    expect(ownWsRes.status).toBe(201);
    const ownWs = ownWsRes.data as { id: string };

    // Workspace owner CAN export/import their own workspace
    const ownWsExport = await harness.api.rawFetch(`/v1/backups/export?scope=workspace&workspaceId=${ownWs.id}`, {
      headers: { Authorization: `Bearer ${memberRawToken}` },
    });
    expect(ownWsExport.status).toBe(200);

    // Workspace owner CANNOT export or import instance-wide or instanceSettings
    const nonInstOwnerExport = await harness.api.rawFetch('/v1/backups/export?scope=instance', {
      headers: { Authorization: `Bearer ${memberRawToken}` },
    });
    expect(nonInstOwnerExport.status).toBe(403);

    const nonInstOwnerImport = await harness.api.rawFetch('/v1/backups/import', {
      method: 'POST',
      headers: { Authorization: `Bearer ${memberRawToken}` },
      body: JSON.stringify({
        bundle: {
          ...(ownWsExport.data as BackupBundle),
          instanceSettings: { allowPublicSignup: false, allowedSignupEmails: [] },
        },
        targetWorkspaceId: ownWs.id,
        allowUnverifiedChecksum: true,
        sections: { instanceSettings: true },
      }),
    });
    expect(nonInstOwnerImport.status).toBe(403);
  });

  it('never exports secrets, webhook HMACs, or secret-flagged memories and round-trips rules, profiles, vaults, firewall, and skills', async () => {
    const srcWs = await harness.createWorkspace(ownerSession, {
      name: 'Source Config Space',
      profile: 'work',
    });

    const secretToken = ['ghp', 'TestSecretNeverExported1234567890abcdef'].join('_');
    await harness.createConnection(ownerSession, {
      workspaceId: srcWs.id,
      provider: 'github',
      displayName: 'GitHub Prod',
      credentialKind: 'encrypted_secret',
      secretValue: secretToken,
      allowedScopes: ['github:read'],
    });

    // Update guardrails
    const patchWs = await ownerSession.api.call('updateWorkspace', {
      params: { id: srcWs.id },
      body: {
        safetyCeiling: 'ask_writes',
        policyProposalsEnabled: false,
      },
    });
    expect(patchWs.status).toBe(200);

    // Create custom vault
    const vaultRes = await ownerSession.api.call('createMemoryVault', {
      body: {
        workspaceId: srcWs.id,
        name: 'Engineering Vault',
        slug: 'engineering-vault',
        description: 'Engineering architecture notes',
        stateless: false,
      },
    });
    expect(vaultRes.status).toBe(201);
    const vaultId = (vaultRes.data as { vault: { id: string } }).vault.id;

    // Create custom profile with vault routing
    const profRes = await ownerSession.api.call('createProfile', {
      body: {
        workspaceId: srcWs.id,
        name: 'Strict Reviewer',
        description: 'Only reads engineering vault and asks on writes',
        basePreset: 'balanced',
        allowedScopes: ['mcp:tools', 'memory:read', 'memory:propose', 'skills:read', 'app:github:read'],
        allowAccessRequests: false,
        memoryRouting: {
          mode: 'selected',
          vaults: [{ vaultId, access: 'propose' }],
          defaultWriteVaultId: vaultId,
        },
      },
    });
    expect(profRes.status).toBe(201);

    // Update policy rules (within ask_writes safety ceiling)
    const polGet = await ownerSession.api.rawFetch(`/v1/policies?workspaceId=${srcWs.id}`);
    expect(polGet.status).toBe(200);
    const policyId = (polGet.data as { policy: { id: string } }).policy.id;

    const customRules = [
      {
        id: 'backup-rule-read-gh',
        subject: { anyAgent: true },
        action: 'github.repo.read',
        destination: 'api.github.com',
        effect: 'allow' as const,
        description: 'Allow GitHub repo reads',
      },
      {
        id: 'backup-rule-ask-gh',
        subject: { anyAgent: true },
        action: 'github.issue.create',
        destination: 'api.github.com',
        effect: 'require_approval' as const,
        constraints: { userVerification: true },
        description: 'Ask before creating GitHub issues',
      },
    ];
    const polPut = await ownerSession.api.rawFetch(`/v1/policies/${policyId}`, {
      method: 'PUT',
      body: JSON.stringify({ workspaceId: srcWs.id, rules: customRules }),
    });
    expect(polPut.status).toBe(200);

    // Configure firewall with webhook URL + generated HMAC secret
    const fwPut = await ownerSession.api.rawFetch('/v1/firewall/config', {
      method: 'PUT',
      body: JSON.stringify({
        workspaceId: srcWs.id,
        enabled: true,
        mode: 'enforce',
        provider: 'heuristic_only',
        webhookUrl: 'https://hooks.example.com/firewall',
        rotateWebhookSecret: true,
        zdrMode: true,
        hooks: [
          {
            id: 'custom-block-hook',
            name: 'Custom Injection Hook',
            enabled: true,
            type: 'before_execute',
            appliesTo: 'all',
            handler: {
              type: 'prompt_injection_check',
              action: 'block',
              blockThreshold: 0.8,
              approvalThreshold: 0.5,
            },
          },
        ],
      }),
    });
    expect(fwPut.status).toBe(200);
    const generatedWebhookSecret = (fwPut.data as { webhookSecret: string }).webhookSecret;
    expect(generatedWebhookSecret).toMatch(/^whsec_/);

    // Create inert skill
    const skillRes = await ownerSession.api.call('createSkill', {
      body: {
        workspaceId: srcWs.id,
        slug: 'release-checklist',
        name: 'Release Checklist',
        description: 'Safe release review checklist',
        skillMarkdown: '# Release Checklist\n\n- Verify tests pass before tagging.\n',
        referenceFiles: [{ path: 'notes/checks.md', content: 'Always run pnpm test.' }],
      },
    });
    expect(skillRes.status).toBe(201);

    // Create 1 safe memory and 1 secret-like memory
    await ownerSession.api.call('createMemory', {
      body: {
        workspaceId: srcWs.id,
        vaultId,
        title: 'Repo convention',
        content: 'Use pnpm workspaces for all TypeScript packages.',
        scope: 'engineering',
        category: 'decision',
        classification: 'general',
        pinned: true,
      },
    });
    const secretMemVal = ['sk-ant', 'api03-SecretTestValue12345678901234567890'].join('-');
    await ownerSession.api.call('createMemory', {
      body: {
        workspaceId: srcWs.id,
        vaultId,
        title: 'Accidental pasted token',
        content: `Do not share ${secretMemVal}`,
        scope: 'engineering',
        category: 'fact',
        classification: 'restricted',
      },
    });

    // Export workspace backup including memories
    const exportRes = await ownerSession.api.call('exportBackup', {
      query: {
        scope: 'workspace',
        workspaceId: srcWs.id,
        includeMemories: 'true',
      },
    });
    expect(exportRes.status).toBe(200);
    const bundle = exportRes.data;
    expect(bundle.format).toBe('glassgate.backup.v1');
    expect(bundle.secretsIncluded).toBe(false);
    expect(bundle.excludedSecretWarningMemories).toBe(1);
    expect(bundle.checksumSha256).toMatch(/^[a-f0-9]{64}$/);

    const serialized = JSON.stringify(bundle);
    expect(serialized).not.toContain(secretToken);
    expect(serialized).not.toContain(generatedWebhookSecret);
    expect(serialized).not.toContain(secretMemVal);

    const exportedWs = bundle.workspaces[0]!;
    expect(exportedWs.guardrails?.safetyCeiling).toBe('ask_writes');
    expect(exportedWs.guardrails?.policyProposalsEnabled).toBe(false);
    expect(exportedWs.policy?.rules.map((r) => r.id)).toEqual(['backup-rule-read-gh', 'backup-rule-ask-gh']);
    expect(exportedWs.memories).toHaveLength(1);
    expect(exportedWs.memories?.[0]?.title).toBe('Repo convention');
    expect(exportedWs.skills?.some((s) => s.slug === 'release-checklist')).toBe(true);

    // Import into a brand-new target workspace: first dryRun=true
    const dstWs = await harness.createWorkspace(ownerSession, {
      name: 'Target Restore Space',
      profile: 'personal',
    });

    // Configure an existing webhook secret on dstWs to ensure import preserves it
    const dstFwPut = await ownerSession.api.rawFetch('/v1/firewall/config', {
      method: 'PUT',
      body: JSON.stringify({
        workspaceId: dstWs.id,
        enabled: true,
        mode: 'enforce',
        provider: 'hybrid',
        webhookUrl: 'https://old.example.com/hook',
        rotateWebhookSecret: true,
        zdrMode: true,
        hooks: [],
      }),
    });
    expect(dstFwPut.status).toBe(200);
    const dstOldWebhookSecret = (dstFwPut.data as { webhookSecret: string }).webhookSecret;

    const dryRunRes = await ownerSession.api.call('importBackup', {
      body: {
        bundle,
        mode: 'merge',
        dryRun: true,
        targetWorkspaceId: dstWs.id,
      },
    });
    expect(dryRunRes.status).toBe(200);
    expect(dryRunRes.data.dryRun).toBe(true);
    expect(dryRunRes.data.checksumStatus).toBe('valid');
    expect(dryRunRes.data.workspaces[0]?.action).toBe('updated');
    expect(dryRunRes.data.workspaces[0]?.memoryVaults.created).toBeGreaterThanOrEqual(1);
    expect(dryRunRes.data.workspaces[0]?.skills.upserted).toBe(1);
    expect(dryRunRes.data.workspaces[0]?.memories.imported).toBe(1);

    // Confirm dry-run wrote nothing to target workspace
    const dstVaultsBefore = await ownerSession.api.rawFetch(`/v1/memory/vaults?workspaceId=${dstWs.id}`);
    expect((dstVaultsBefore.data as { vaults: Array<{ slug: string }> }).vaults.some((v) => v.slug === 'engineering-vault')).toBe(false);

    // Apply merge restore
    const applyRes = await ownerSession.api.call('importBackup', {
      body: {
        bundle,
        mode: 'merge',
        dryRun: false,
        targetWorkspaceId: dstWs.id,
      },
    });
    expect(applyRes.status).toBe(200);
    expect(applyRes.data.dryRun).toBe(false);
    expect(applyRes.data.workspaces[0]?.policy.applied).toBe(true);

    // Verify vaults, profiles with remapped vaultId, skills, memories, and preserved webhook secret
    const dstVaultsAfter = await ownerSession.api.rawFetch(`/v1/memory/vaults?workspaceId=${dstWs.id}`);
    const dstEngVault = (dstVaultsAfter.data as { vaults: Array<{ id: string; slug: string }> }).vaults.find(
      (v) => v.slug === 'engineering-vault',
    );
    expect(dstEngVault).toBeDefined();
    expect(dstEngVault!.id).not.toBe(vaultId);

    const dstProfilesAfter = await ownerSession.api.call('listProfiles', {
      query: { workspaceId: dstWs.id },
    });
    const restoredReviewer = (
      dstProfilesAfter.data as {
        profiles: Array<{
          name: string;
          allow_access_requests?: boolean;
          memory_routing?: { mode: string; vaults: Array<{ vaultId: string; access: string }>; defaultWriteVaultId?: string | null };
        }>;
      }
    ).profiles.find((p) => p.name === 'Strict Reviewer');
    expect(restoredReviewer).toBeDefined();
    expect(restoredReviewer?.allow_access_requests).toBe(false);
    expect(restoredReviewer?.memory_routing?.vaults[0]?.vaultId).toBe(dstEngVault!.id);
    expect(restoredReviewer?.memory_routing?.defaultWriteVaultId).toBe(dstEngVault!.id);

    const dstSkillsAfter = await ownerSession.api.rawFetch(`/v1/skills?workspaceId=${dstWs.id}`);
    expect((dstSkillsAfter.data as { skills: Array<{ slug: string }> }).skills.some((s) => s.slug === 'release-checklist')).toBe(true);

    const dstFwRow = await harness.pool.query<{ webhook_url: string; webhook_secret_hmac: string }>(
      'SELECT webhook_url, webhook_secret_hmac FROM workspace_firewall_configs WHERE workspace_id = $1',
      [dstWs.id],
    );
    expect(dstFwRow.rows[0]?.webhook_url).toBe('https://hooks.example.com/firewall');
    expect(dstFwRow.rows[0]?.webhook_secret_hmac).toBe(dstOldWebhookSecret);

    // Second merge import deduplicates existing memories
    const secondMerge = await ownerSession.api.call('importBackup', {
      body: {
        bundle,
        mode: 'merge',
        dryRun: false,
        targetWorkspaceId: dstWs.id,
      },
    });
    expect(secondMerge.status).toBe(200);
    expect(secondMerge.data.workspaces[0]?.memories.imported).toBe(0);
    expect(secondMerge.data.workspaces[0]?.memories.skippedDuplicates).toBe(1);

    // Create an extra profile then run replace mode -> extra profile is removed
    await ownerSession.api.call('createProfile', {
      body: {
        workspaceId: dstWs.id,
        name: 'Temporary Extra Profile',
        description: 'Should be removed in replace mode',
        basePreset: 'read-only',
        allowedScopes: ['mcp:tools', 'memory:read'],
      },
    });
    const replaceRes = await ownerSession.api.call('importBackup', {
      body: {
        bundle,
        mode: 'replace',
        dryRun: false,
        targetWorkspaceId: dstWs.id,
      },
    });
    expect(replaceRes.status).toBe(200);
    expect(replaceRes.data.workspaces[0]?.profiles.deleted).toBeGreaterThanOrEqual(1);
    const profilesAfterReplace = await ownerSession.api.call('listProfiles', {
      query: { workspaceId: dstWs.id },
    });
    expect(
      (profilesAfterReplace.data as { profiles: Array<{ name: string }> }).profiles.some(
        (p) => p.name === 'Temporary Extra Profile',
      ),
    ).toBe(false);
  });

  it('fails closed on checksum mismatch, safety ceiling violation, and unsafe skill assets', async () => {
    const ws = await harness.createWorkspace(ownerSession, {
      name: 'Ceiling Guarded Space',
      profile: 'personal',
    });

    await ownerSession.api.call('updateWorkspace', {
      params: { id: ws.id },
      body: { safetyCeiling: 'read_only' },
    });

    const exported = await ownerSession.api.call('exportBackup', {
      query: { scope: 'workspace', workspaceId: ws.id },
    });
    expect(exported.status).toBe(200);
    const baseBundle = exported.data;

    // 1. Tampered bundle fails checksum verification
    const tamperedBundle: BackupBundle = {
      ...baseBundle,
      workspaces: [
        {
          ...baseBundle.workspaces[0]!,
          name: 'Tampered Name',
        },
      ],
    };
    const checksumFail = await ownerSession.api.call('importBackup', {
      body: {
        bundle: tamperedBundle,
        targetWorkspaceId: ws.id,
      },
    });
    expect(checksumFail.status).toBe(400);
    expect((checksumFail.data as { code: string }).code).toBe('BACKUP_CHECKSUM_MISMATCH');

    // 2. Policy rule exceeding read_only ceiling fails closed (even in dryRun)
    const escalatingBundle: BackupBundle = {
      ...baseBundle,
      workspaces: [
        {
          ...baseBundle.workspaces[0]!,
          guardrails: undefined,
          policy: {
            name: 'Escalated',
            rules: [
              {
                id: 'allow-write',
                subject: { anyAgent: true },
                action: 'github.issue.create',
                destination: 'api.github.com',
                effect: 'allow',
              },
            ],
          },
        },
      ],
    };
    const ceilingFail = await ownerSession.api.call('importBackup', {
      body: {
        bundle: escalatingBundle,
        targetWorkspaceId: ws.id,
        dryRun: true,
        allowUnverifiedChecksum: true,
        sections: { guardrails: false, policy: true },
      },
    });
    expect(ceilingFail.status).toBe(403);
    expect((ceilingFail.data as { code: string }).code).toBe('SAFETY_CEILING_EXCEEDED');

    // 3. Skill asset traversal or executable script fails closed with 400
    const unsafeSkillBundle: BackupBundle = {
      ...baseBundle,
      workspaces: [
        {
          ...baseBundle.workspaces[0]!,
          skills: [
            {
              slug: 'bad-skill',
              name: 'Bad Skill',
              description: '',
              skillMarkdown: '# Bad',
              referenceFiles: [{ path: 'scripts/exploit.sh', content: 'rm -rf /' }],
              vaultSlug: null,
            },
          ],
        },
      ],
    };
    const skillFail = await ownerSession.api.call('importBackup', {
      body: {
        bundle: unsafeSkillBundle,
        targetWorkspaceId: ws.id,
        allowUnverifiedChecksum: true,
      },
    });
    expect(skillFail.status).toBe(400);
    expect((skillFail.data as { code: string }).code).toBe('INVALID_SKILL_ASSET');
  });

  it('supports instance-owner full export and restore including instanceSettings and creating missing spaces', async () => {
    const instPatch = await ownerSession.api.rawFetch('/v1/instance/settings', {
      method: 'PATCH',
      body: JSON.stringify({
        allowPublicSignup: false,
        allowedSignupEmails: ['teammate@example.com'],
      }),
    });
    expect(instPatch.status).toBe(200);

    const extraWs = await harness.createWorkspace(ownerSession, {
      name: 'Instance Export Space',
      profile: 'sandbox',
    });

    const instExport = await ownerSession.api.call('exportBackup', {
      query: { scope: 'instance' },
    });
    expect(instExport.status).toBe(200);
    expect(instExport.data.scope).toBe('instance');
    expect(instExport.data.instanceSettings).toEqual({
      allowPublicSignup: false,
      allowedSignupEmails: ['teammate@example.com'],
    });
    expect(instExport.data.workspaces.some((w) => w.slug === extraWs.slug)).toBe(true);

    // Flip instanceSettings back & craft an instance bundle with a brand-new missing space slug
    await ownerSession.api.rawFetch('/v1/instance/settings', {
      method: 'PATCH',
      body: JSON.stringify({ allowPublicSignup: true, allowedSignupEmails: [] }),
    });

    const missingSlug = `restored-space-${Date.now()}`;
    const bundleWithMissing: BackupBundle = {
      ...instExport.data,
      workspaces: [
        {
          ...instExport.data.workspaces.find((w) => w.slug === extraWs.slug)!,
          slug: missingSlug,
          name: 'Restored Missing Space',
        },
      ],
    };

    const instRestore = await ownerSession.api.call('importBackup', {
      body: {
        bundle: bundleWithMissing,
        mode: 'merge',
        dryRun: false,
        createMissingWorkspaces: true,
        allowUnverifiedChecksum: true,
      },
    });
    expect(instRestore.status).toBe(200);
    expect(instRestore.data.instanceSettingsApplied).toBe(true);
    expect(instRestore.data.workspaces[0]?.action).toBe('created');
    expect(instRestore.data.workspaces[0]?.workspaceSlug).toBe(missingSlug);

    // Verify instanceSettings was restored
    const instGetAfter = await ownerSession.api.rawFetch('/v1/instance/settings');
    expect((instGetAfter.data as { allowPublicSignup: boolean }).allowPublicSignup).toBe(false);
    expect((instGetAfter.data as { allowedSignupEmails: string[] }).allowedSignupEmails).toEqual([
      'teammate@example.com',
    ]);

    // Clean up instance settings back to open signup for subsequent test suites
    await ownerSession.api.rawFetch('/v1/instance/settings', {
      method: 'PATCH',
      body: JSON.stringify({ allowPublicSignup: true, allowedSignupEmails: [] }),
    });
  });
});
