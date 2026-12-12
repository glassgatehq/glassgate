import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import crypto from 'node:crypto';
import type { Pool } from 'pg';
import { createPgPool, DEMO_IDS, runMigrations, seedSyntheticDemo, syncDatabaseLoginRoles, withWorkspaceTransaction } from '@glassgate/database';
import {
  approveRequestWithProof,
  consumeSingleUseGrant,
  createPendingApproval,
  restoreFromLockdown,
  triggerGlobalLockdown,
} from '@glassgate/approvals';
import { computeOperationDigest, serializeApprovalChallenge } from '@glassgate/contracts';
import { encryptEnvelopeSecret, parseRootKeyring, signExecutorRequest } from '@glassgate/credentials';
import { generateOpaqueToken, hashToken, publicKeyFingerprint } from '@glassgate/auth';
import { createMemoryVault, createOrProposeMemory, searchAuthorizedMemories } from '@glassgate/memory';
import { SkillValidationError, upsertSkill } from '@glassgate/skills';
import { buildApp } from '../../apps/api/src/app.js';
import { loadConfig } from '../../apps/api/src/config.js';
import { FirewallService } from '../../apps/api/src/firewall-service.js';
import { buildExecutorApp } from '../../apps/executor/src/index.js';

const TEST_DB_URL = process.env.DATABASE_URL ?? 'postgresql://postgres:postgres@localhost:5432/glassgate_test';

describe('Mandatory Security Release Tests (RLS, Replay, Race, Lockdown, Scope)', () => {
  let pool: Pool;

  beforeAll(async () => {
    pool = createPgPool(TEST_DB_URL);
    await runMigrations(pool);
    await seedSyntheticDemo(pool);
  });

  afterAll(async () => {
    await pool.end();
  });

  it('enforces PostgreSQL FORCE RLS across workspaces and blocks glassgate_app from reading credential ciphertext', async () => {
    const refId = crypto.randomUUID();
    const connId = crypto.randomUUID();
    const appId = crypto.randomUUID();
    const rootKey = crypto.randomBytes(32).toString('hex');

    await withWorkspaceTransaction(pool, DEMO_IDS.workspaceId, async (client) => {
      await client.query(
        `INSERT INTO connected_apps (id, workspace_id, app_key, provider, display_name)
         VALUES ($1,$2,$3,'manual_secret','Test Secret App')`,
        [appId, DEMO_IDS.workspaceId, `manual_secret:${connId}`],
      );
      await client.query(
        `INSERT INTO connections (id, workspace_id, app_id, provider, display_name) VALUES ($1,$2,$3,'manual_secret','Test Secret')`,
        [connId, DEMO_IDS.workspaceId, appId],
      );
      const profRow = await client.query<{ id: string }>(
        'SELECT id FROM permission_profiles WHERE workspace_id = $1 LIMIT 1',
        [DEMO_IDS.workspaceId],
      );
      if (profRow.rows[0]) {
        await client.query(
          `INSERT INTO profile_account_grants (workspace_id, profile_id, connection_id, access_mode)
           VALUES ($1,$2,$3,'off')
           ON CONFLICT (workspace_id, profile_id, connection_id) DO NOTHING`,
          [DEMO_IDS.workspaceId, profRow.rows[0].id, connId],
        );
      }
      await client.query(
        `INSERT INTO credential_refs (id, workspace_id, connection_id, kind, alias) VALUES ($1,$2,$3,'encrypted_secret','test_alias')`,
        [refId, DEMO_IDS.workspaceId, connId],
      );
      const env = encryptEnvelopeSecret({
        rootWrappingKey: rootKey,
        workspaceId: DEMO_IDS.workspaceId,
        credentialRefId: refId,
        plaintext: 'super_secret_do_not_expose',
      });
      await client.query(
        `INSERT INTO encrypted_credentials (workspace_id, credential_ref_id, key_version, wrapped_dek, dek_nonce, ciphertext, data_nonce, auth_tag)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8)`,
        [DEMO_IDS.workspaceId, refId, env.keyVersion, env.wrappedDek, env.dekNonce, env.ciphertext, env.dataNonce, env.authTag],
      );
    }, { role: 'glassgate_executor' });

    // Workspace 2 under glassgate_app role MUST see 0 connections, connected_apps, or profile_account_grants from Workspace 1
    const ws2Isolation = await withWorkspaceTransaction(pool, DEMO_IDS.secondWorkspaceId, async (client) => {
      const connRes = await client.query('SELECT id FROM connections WHERE id = $1', [connId]);
      const appRes = await client.query('SELECT id FROM connected_apps WHERE id = $1', [appId]);
      const grantRes = await client.query('SELECT connection_id FROM profile_account_grants WHERE connection_id = $1', [connId]);
      return {
        connections: connRes.rowCount ?? 0,
        connectedApps: appRes.rowCount ?? 0,
        profileAccountGrants: grantRes.rowCount ?? 0,
      };
    }, { role: 'glassgate_app' });
    expect(ws2Isolation).toEqual({ connections: 0, connectedApps: 0, profileAccountGrants: 0 });

    // glassgate_app role MUST NOT be able to read encrypted_credentials.ciphertext
    await expect(
      withWorkspaceTransaction(pool, DEMO_IDS.workspaceId, async (client) => {
        await client.query('SELECT ciphertext FROM encrypted_credentials WHERE credential_ref_id = $1', [refId]);
      }, { role: 'glassgate_app' }),
    ).rejects.toThrow(/permission denied/i);

    // glassgate_app role MUST NOT be able to read workspace_oauth_app_secrets
    await expect(
      withWorkspaceTransaction(pool, DEMO_IDS.workspaceId, async (client) => {
        await client.query('SELECT ciphertext FROM workspace_oauth_app_secrets LIMIT 1');
      }, { role: 'glassgate_app' }),
    ).rejects.toThrow(/permission denied/i);
  });

  it('enforces two-device race first-decision-wins, single-use grant consumption, and rejects replay/tamper', async () => {
    const dev1 = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
    const dev2 = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
    const pub1 = dev1.publicKey.export({ type: 'spki', format: 'pem' }).toString();
    const pub2 = dev2.publicKey.export({ type: 'spki', format: 'pem' }).toString();
    const dev1Id = crypto.randomUUID();
    const dev2Id = crypto.randomUUID();
    const invId = crypto.randomUUID();

    const digest = computeOperationDigest({
      workspaceId: DEMO_IDS.workspaceId,
      subjectId: DEMO_IDS.claudeAgentId,
      action: 'github.issue.create',
      resource: { repo: 'glassgate/demo-repo' },
      destination: 'api.github.com',
      argumentsHash: 'hash123',
      policyRevision: 1,
    });

    const { approvalId, nonce, expiresAt, ttlSeconds } = await withWorkspaceTransaction(pool, DEMO_IDS.workspaceId, async (client) => {
      for (const [id, pem] of [[dev1Id, pub1], [dev2Id, pub2]] as const) {
        await client.query(
          `INSERT INTO devices (id, workspace_id, user_id, name, platform) VALUES ($1,$2,$3,'Test Device','ios')`,
          [id, DEMO_IDS.workspaceId, DEMO_IDS.userId],
        );
        await client.query(
          `INSERT INTO device_keys (workspace_id, device_id, purpose, algorithm, public_key_pem, fingerprint)
           VALUES ($1,$2,'approval','ecdsa-p256-sha256',$3,$4)`,
          [DEMO_IDS.workspaceId, id, pem, publicKeyFingerprint(pem)],
        );
      }

      await client.query(
        `INSERT INTO invocations (id, workspace_id, agent_id, action, resource_summary, destination, operation_digest, policy_revision, security_epoch, state)
         VALUES ($1,$2,$3,'github.issue.create','Create issue','api.github.com',$4,1,(SELECT security_epoch FROM security_state WHERE id=1),'pending')`,
        [invId, DEMO_IDS.workspaceId, DEMO_IDS.claudeAgentId, digest],
      );

      return createPendingApproval(client, {
        workspaceId: DEMO_IDS.workspaceId,
        invocationId: invId,
        subjectId: DEMO_IDS.claudeAgentId,
        action: 'github.issue.create',
        resourceSummary: 'Create issue',
        destination: 'api.github.com',
        operationDigest: digest,
        policyRevision: 1,
        securityEpoch: (await client.query<{ security_epoch: string }>('SELECT security_epoch FROM security_state WHERE id=1')).rows[0]!.security_epoch as unknown as number * 1,
        trustedFacts: { repo: 'glassgate/demo-repo' },
      });
    });

    const secRow = await pool.query<{ security_epoch: string }>('SELECT security_epoch FROM security_state WHERE id = 1');
    const secEpoch = Number(secRow.rows[0]!.security_epoch);

    const canonical = serializeApprovalChallenge({
      approvalId,
      workspaceId: DEMO_IDS.workspaceId,
      instanceId: 'glassgate-local-alpha',
      operationDigest: digest,
      subjectId: DEMO_IDS.claudeAgentId,
      action: 'github.issue.create',
      resourceSummary: 'Create issue',
      destination: 'api.github.com',
      keyFingerprint: null,
      policyRevision: 1,
      securityEpoch: secEpoch,
      nonce,
      expiresAt,
      purpose: 'execution_approval',
    });

    const sig1 = crypto.sign('sha256', Buffer.from(canonical), { key: dev1.privateKey, dsaEncoding: 'ieee-p1363' }).toString('base64');
    const sig2 = crypto.sign('sha256', Buffer.from(canonical), dev2.privateKey).toString('base64');

    // Race two concurrent approvals from two devices -> exactly 1 wins!
    const results = await Promise.allSettled([
      approveRequestWithProof(pool, {
        workspaceId: DEMO_IDS.workspaceId,
        approvalId,
        instanceId: 'glassgate-local-alpha',
        proof: { deviceId: dev1Id, algorithm: 'ecdsa-p256-sha256', signatureBase64: sig1, challengeNonce: nonce, userVerified: true, expectedRevision: 1 },
      }),
      approveRequestWithProof(pool, {
        workspaceId: DEMO_IDS.workspaceId,
        approvalId,
        instanceId: 'glassgate-local-alpha',
        proof: { deviceId: dev2Id, algorithm: 'ecdsa-p256-sha256', signatureBase64: sig2, challengeNonce: nonce, userVerified: true, expectedRevision: 1 },
      }),
    ]);

    const fulfilled = results.filter((r) => r.status === 'fulfilled');
    const rejected = results.filter((r) => r.status === 'rejected');
    expect(fulfilled).toHaveLength(1);
    expect(rejected).toHaveLength(1);

    const grantId = (fulfilled[0] as PromiseFulfilledResult<{ grantId: string }>).value.grantId;

    // Async write approval uses 24h TTL while the minted single-use execution grant stays short-lived (~120s).
    expect(ttlSeconds).toBe(86_400);
    const grantMeta = await withWorkspaceTransaction(pool, DEMO_IDS.workspaceId, async (client) => {
      const r = await client.query<{ expires_at: Date }>('SELECT expires_at FROM execution_grants WHERE id = $1', [grantId]);
      return r.rows[0]!;
    });
    const grantTtlMs = grantMeta.expires_at.getTime() - Date.now();
    expect(grantTtlMs).toBeGreaterThan(30_000);
    expect(grantTtlMs).toBeLessThanOrEqual(180_000);

    // Single-use grant consumption: first succeeds, second fails!
    await expect(consumeSingleUseGrant(pool, DEMO_IDS.workspaceId, grantId, digest)).resolves.toMatchObject({ grantId });
    await expect(consumeSingleUseGrant(pool, DEMO_IDS.workspaceId, grantId, digest)).rejects.toThrow();
  });

  it('caps firewall-flagged TTLs, decouples near-expiry grants, and fails closed on expired approvals', async () => {
    const dev = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
    const pub = dev.publicKey.export({ type: 'spki', format: 'pem' }).toString();
    const devId = crypto.randomUUID();
    const secRow = await pool.query<{ security_epoch: string }>('SELECT security_epoch FROM security_state WHERE id = 1');
    const secEpoch = Number(secRow.rows[0]!.security_epoch);

    const setup = await withWorkspaceTransaction(pool, DEMO_IDS.workspaceId, async (client) => {
      await client.query(
        `INSERT INTO devices (id, workspace_id, user_id, name, platform) VALUES ($1,$2,$3,'TTL Guard Device','ios')`,
        [devId, DEMO_IDS.workspaceId, DEMO_IDS.userId],
      );
      await client.query(
        `INSERT INTO device_keys (workspace_id, device_id, purpose, algorithm, public_key_pem, fingerprint)
         VALUES ($1,$2,'approval','ecdsa-p256-sha256',$3,$4)`,
        [DEMO_IDS.workspaceId, devId, pub, publicKeyFingerprint(pub)],
      );

      const mkInv = async (action: string) => {
        const id = crypto.randomUUID();
        const digest = computeOperationDigest({
          workspaceId: DEMO_IDS.workspaceId,
          subjectId: DEMO_IDS.claudeAgentId,
          action,
          resource: { id },
          destination: 'api.example.com',
          argumentsHash: id,
          policyRevision: 1,
        });
        await client.query(
          `INSERT INTO invocations (id, workspace_id, agent_id, action, resource_summary, destination, operation_digest, policy_revision, security_epoch, state)
           VALUES ($1,$2,$3,$4,'TTL test','api.example.com',$5,1,$6,'pending')`,
          [id, DEMO_IDS.workspaceId, DEMO_IDS.claudeAgentId, action, digest, secEpoch],
        );
        return { id, digest };
      };

      const fwInv = await mkInv('mcp.gmail.send_email');
      const fwApp = await createPendingApproval(client, {
        workspaceId: DEMO_IDS.workspaceId,
        invocationId: fwInv.id,
        subjectId: DEMO_IDS.claudeAgentId,
        action: 'mcp.gmail.send_email',
        resourceSummary: 'TTL test',
        destination: 'api.example.com',
        operationDigest: fwInv.digest,
        policyRevision: 1,
        securityEpoch: secEpoch,
        trustedFacts: { firewallAlert: { code: 'TAINT_ESCALATION', message: 'Suspicious write' } },
        ttlSeconds: 86_400, // attempt to widen must be capped to 1800s
      });

      const nearExpiryInv = await mkInv('mcp.linear.create_issue');
      const nearExpiryApp = await createPendingApproval(client, {
        workspaceId: DEMO_IDS.workspaceId,
        invocationId: nearExpiryInv.id,
        subjectId: DEMO_IDS.claudeAgentId,
        action: 'mcp.linear.create_issue',
        resourceSummary: 'TTL test',
        destination: 'api.example.com',
        operationDigest: nearExpiryInv.digest,
        policyRevision: 1,
        securityEpoch: secEpoch,
        trustedFacts: { tool: 'create_issue' },
        ttlSeconds: 86_400,
      });
      // Fast-forward nearExpiryApp so only ~3s remain before approval expiry
      const nearExpiresAt = new Date(Date.now() + 3_000);
      await client.query('UPDATE approvals SET expires_at = $2 WHERE id = $1', [nearExpiryApp.approvalId, nearExpiresAt.toISOString()]);

      const expiredInv = await mkInv('mcp.linear.create_issue');
      const expiredApp = await createPendingApproval(client, {
        workspaceId: DEMO_IDS.workspaceId,
        invocationId: expiredInv.id,
        subjectId: DEMO_IDS.claudeAgentId,
        action: 'mcp.linear.create_issue',
        resourceSummary: 'TTL test',
        destination: 'api.example.com',
        operationDigest: expiredInv.digest,
        policyRevision: 1,
        securityEpoch: secEpoch,
        trustedFacts: { tool: 'create_issue' },
        ttlSeconds: 86_400,
      });
      const pastExpiresAt = new Date(Date.now() - 5_000);
      await client.query('UPDATE approvals SET expires_at = $2 WHERE id = $1', [expiredApp.approvalId, pastExpiresAt.toISOString()]);

      return {
        fwApp,
        nearExpiry: { ...nearExpiryApp, digest: nearExpiryInv.digest, expiresAt: nearExpiresAt.toISOString() },
        expired: { ...expiredApp, digest: expiredInv.digest, expiresAt: pastExpiresAt.toISOString() },
      };
    });

    expect(setup.fwApp.ttlSeconds).toBe(1_800);

    // Approving near-expiry request still mints a fresh ~120s execution grant (decoupled from remaining 3s)
    const nearCanonical = serializeApprovalChallenge({
      approvalId: setup.nearExpiry.approvalId,
      workspaceId: DEMO_IDS.workspaceId,
      instanceId: 'glassgate-local-alpha',
      operationDigest: setup.nearExpiry.digest,
      subjectId: DEMO_IDS.claudeAgentId,
      action: 'mcp.linear.create_issue',
      resourceSummary: 'TTL test',
      destination: 'api.example.com',
      keyFingerprint: null,
      policyRevision: 1,
      securityEpoch: secEpoch,
      nonce: setup.nearExpiry.nonce,
      expiresAt: setup.nearExpiry.expiresAt,
      purpose: 'execution_approval',
    });
    const nearSig = crypto.sign('sha256', Buffer.from(nearCanonical), dev.privateKey).toString('base64');
    const nearApproved = await approveRequestWithProof(pool, {
      workspaceId: DEMO_IDS.workspaceId,
      approvalId: setup.nearExpiry.approvalId,
      instanceId: 'glassgate-local-alpha',
      proof: {
        deviceId: devId,
        algorithm: 'ecdsa-p256-sha256',
        signatureBase64: nearSig,
        challengeNonce: setup.nearExpiry.nonce,
        userVerified: true,
        expectedRevision: 1,
      },
    });
    const nearGrant = await withWorkspaceTransaction(pool, DEMO_IDS.workspaceId, async (client) => {
      const r = await client.query<{ expires_at: Date }>('SELECT expires_at FROM execution_grants WHERE id = $1', [nearApproved.grantId]);
      return r.rows[0]!;
    });
    expect(nearGrant.expires_at.getTime() - Date.now()).toBeGreaterThan(60_000);
    expect(nearGrant.expires_at.getTime() - Date.now()).toBeLessThanOrEqual(180_000);

    // Expired approval still fails closed and mints no grant
    const expCanonical = serializeApprovalChallenge({
      approvalId: setup.expired.approvalId,
      workspaceId: DEMO_IDS.workspaceId,
      instanceId: 'glassgate-local-alpha',
      operationDigest: setup.expired.digest,
      subjectId: DEMO_IDS.claudeAgentId,
      action: 'mcp.linear.create_issue',
      resourceSummary: 'TTL test',
      destination: 'api.example.com',
      keyFingerprint: null,
      policyRevision: 1,
      securityEpoch: secEpoch,
      nonce: setup.expired.nonce,
      expiresAt: setup.expired.expiresAt,
      purpose: 'execution_approval',
    });
    const expSig = crypto.sign('sha256', Buffer.from(expCanonical), dev.privateKey).toString('base64');
    await expect(
      approveRequestWithProof(pool, {
        workspaceId: DEMO_IDS.workspaceId,
        approvalId: setup.expired.approvalId,
        instanceId: 'glassgate-local-alpha',
        proof: {
          deviceId: devId,
          algorithm: 'ecdsa-p256-sha256',
          signatureBase64: expSig,
          challengeNonce: setup.expired.nonce,
          userVerified: true,
          expectedRevision: 1,
        },
      }),
    ).rejects.toThrow(/expired/i);
  });

  it('halts all mediated agent tokens on lockdown and does not revive revoked agents on restore', async () => {
    const { app } = await buildApp({ pool, allowDevAuth: true });
    const token = `gg_ag_${crypto.randomBytes(24).toString('hex')}`;
    const tempAgentId = crypto.randomUUID();
    const sec = await pool.query<{ security_epoch: string }>('SELECT security_epoch FROM security_state WHERE id=1');
    const epoch = Number(sec.rows[0]!.security_epoch);

    await withWorkspaceTransaction(pool, DEMO_IDS.workspaceId, async (client) => {
      await client.query(
        `INSERT INTO agents (id, workspace_id, name, client_type, status) VALUES ($1,$2,$3,'cli','active')`,
        [tempAgentId, DEMO_IDS.workspaceId, `LockdownTest-${tempAgentId.slice(0, 6)}`],
      );
      await client.query(
        `INSERT INTO agent_sessions (workspace_id, agent_id, access_token_hash, scopes, security_epoch, expires_at)
         VALUES ($1,$2,$3,'["mcp:tools"]'::jsonb,$4,$5)`,
        [DEMO_IDS.workspaceId, tempAgentId, hashToken(token), epoch, new Date(Date.now() + 3600_000).toISOString()],
      );
    });

    await triggerGlobalLockdown(pool, DEMO_IDS.userId, 'Security test lockdown');

    const blockedMcp = await app.inject({
      method: 'POST',
      url: '/mcp',
      headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json' },
      payload: { jsonrpc: '2.0', id: 1, method: 'tools/list' },
    });
    expect(blockedMcp.statusCode).toBe(401);

    // Revoke agent explicitly, then restore from lockdown -> revoked agent remains blocked
    await withWorkspaceTransaction(pool, DEMO_IDS.workspaceId, async (client) => {
      await client.query("UPDATE agents SET status = 'revoked', revoked_at = now() WHERE id = $1", [tempAgentId]);
    });
    await restoreFromLockdown(pool, DEMO_IDS.userId);

    const stillBlocked = await app.inject({
      method: 'POST',
      url: '/mcp',
      headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json' },
      payload: { jsonrpc: '2.0', id: 2, method: 'tools/list' },
    });
    expect(stillBlocked.statusCode).toBe(401);

    await app.close();
  });

  it('prevents unconfirmed memory leaks across scopes and rejects malicious skill archive paths', async () => {
    const proposed = await createOrProposeMemory(pool, {
      workspaceId: DEMO_IDS.workspaceId,
      scope: 'project-alpha',
      category: 'architecture',
      classification: 'general',
      title: 'Unconfirmed Agent Note',
      content: 'Unconfirmed injection attempt xyz987',
      sourceOrigin: 'agent',
      actorId: DEMO_IDS.claudeAgentId,
    });
    expect(proposed.trustStatus).toBe('proposed');

    const searchUnconfirmed = await searchAuthorizedMemories(pool, {
      workspaceId: DEMO_IDS.workspaceId,
      query: 'xyz987',
      maxClassification: 'restricted',
    });
    expect(searchUnconfirmed).toHaveLength(0);

    await expect(
      upsertSkill(pool, {
        workspaceId: DEMO_IDS.workspaceId,
        slug: 'bad-skill',
        name: 'Bad Skill',
        description: 'Contains executable',
        skillMarkdown: '# Bad',
        referenceFiles: [{ path: 'scripts/pwn.sh', content: '#!/bin/sh\nid' }],
      }),
    ).rejects.toBeInstanceOf(SkillValidationError);
  });

  it('blocks cross-tenant OAuth DCR takeover and disables client_credentials on DCR clients', async () => {
    const { app } = await buildApp({ pool, allowDevAuth: true });
    const suffix = `${Date.now()}-${crypto.randomBytes(3).toString('hex')}`;

    // Attacker is an authenticated member on the instance, NOT a member of DEMO_IDS.workspaceId
    const attackerRes = await pool.query<{ id: string }>(
      `INSERT INTO users (email, display_name, role) VALUES ($1, 'Attacker', 'member') RETURNING id`,
      [`attacker-${suffix}@example.com`],
    );
    const attackerId = attackerRes.rows[0]!.id;
    const attackerToken = generateOpaqueToken('gg_hs');
    await pool.query(
      `INSERT INTO human_sessions (user_id, token_hash, auth_method, step_up_verified_at, expires_at)
       VALUES ($1, $2, 'passkey', now(), now() + interval '1 day')`,
      [attackerId, hashToken(attackerToken)],
    );

    // 1. Authenticated non-member DCR against victim workspace MUST fail closed with 403
    const crossTenantDcr = await app.inject({
      method: 'POST',
      url: `/w/${DEMO_IDS.workspaceId}/oauth/register`,
      headers: { Authorization: `Bearer ${attackerToken}`, 'Content-Type': 'application/json' },
      payload: { client_name: 'Hijack Agent' },
    });
    expect(crossTenantDcr.statusCode).toBe(403);

    // 2. Authenticated workspace member DCR creates a client that STILL cannot use client_credentials
    const ownerDev = await app.inject({
      method: 'POST',
      url: '/v1/auth/dev-session',
      headers: { 'Content-Type': 'application/json' },
      payload: { email: 'founder@glassgate.local' },
    });
    const { token: ownerToken } = ownerDev.json() as { token: string };

    const memberDcr = await app.inject({
      method: 'POST',
      url: `/w/${DEMO_IDS.workspaceId}/oauth/register`,
      headers: { Authorization: `Bearer ${ownerToken}`, 'Content-Type': 'application/json' },
      payload: { client_name: 'Legit DCR Agent' },
    });
    expect(memberDcr.statusCode).toBe(201);
    const dcrBody = memberDcr.json() as { client_id: string; client_secret: string };

    const ccAttempt = await app.inject({
      method: 'POST',
      url: '/oauth/token',
      headers: { 'Content-Type': 'application/json' },
      payload: {
        grant_type: 'client_credentials',
        client_id: dcrBody.client_id,
        client_secret: dcrBody.client_secret,
      },
    });
    expect(ccAttempt.statusCode).toBe(401);

    await app.close();
  });

  it('prevents harness refresh tokens from surviving lockdown and restricts lockdown/restore to instance owners', async () => {
    const { app } = await buildApp({ pool, allowDevAuth: true });
    const suffix = `${Date.now()}-${crypto.randomBytes(3).toString('hex')}`;

    // Create a non-owner member user
    const memberRes = await pool.query<{ id: string }>(
      `INSERT INTO users (email, display_name, role) VALUES ($1, 'Regular Member', 'member') RETURNING id`,
      [`member-sec-${suffix}@example.com`],
    );
    const memberId = memberRes.rows[0]!.id;
    const memberToken = generateOpaqueToken('gg_hs');
    await pool.query(
      `INSERT INTO human_sessions (user_id, token_hash, auth_method, step_up_verified_at, expires_at)
       VALUES ($1, $2, 'passkey', now(), now() + interval '1 day')`,
      [memberId, hashToken(memberToken)],
    );

    // Non-owner cannot trigger lockdown or restore
    const memberLockdown = await app.inject({
      method: 'POST',
      url: '/v1/security/lockdown',
      headers: { Authorization: `Bearer ${memberToken}`, 'Content-Type': 'application/json' },
      payload: { reason: 'Unauthorized attempt' },
    });
    expect(memberLockdown.statusCode).toBe(403);

    // Self-hosted: only the instance owner is offered instance-wide lockdown/restore
    const ownerStateToken = generateOpaqueToken('gg_hs');
    await pool.query(
      `INSERT INTO human_sessions (user_id, token_hash, auth_method, step_up_verified_at, expires_at)
       VALUES ($1, $2, 'passkey', now(), now() + interval '1 day')`,
      [DEMO_IDS.userId, hashToken(ownerStateToken)],
    );
    const ownerState = await app.inject({
      method: 'GET',
      url: '/v1/security/state',
      headers: { Authorization: `Bearer ${ownerStateToken}` },
    });
    expect(ownerState.json()).toMatchObject({ instanceLockdownAvailable: true, instanceRestoreAvailable: true });
    const memberState = await app.inject({
      method: 'GET',
      url: '/v1/security/state',
      headers: { Authorization: `Bearer ${memberToken}` },
    });
    expect(memberState.json()).toMatchObject({ instanceLockdownAvailable: false, instanceRestoreAvailable: false });

    // Seed an active harness + refresh token at the current epoch
    const secBefore = await pool.query<{ security_epoch: string }>('SELECT security_epoch FROM security_state WHERE id = 1');
    const oldEpoch = Number(secBefore.rows[0]!.security_epoch);
    const harnessRes = await pool.query<{ id: string }>(
      `INSERT INTO harnesses (user_id, name, client_type, routing_mode, active_workspace_id, status)
       VALUES ($1, $2, 'claude', 'hard_pinned', $3, 'active') RETURNING id`,
      [DEMO_IDS.userId, `LockdownHarness-${suffix}`, DEMO_IDS.workspaceId],
    );
    const harnessId = harnessRes.rows[0]!.id;
    const preLockdownAccess = generateOpaqueToken('gg_ag', 32);
    const preLockdownRefresh = generateOpaqueToken('gg_ar', 32);
    await pool.query(
      `INSERT INTO harness_sessions (harness_id, access_token_hash, refresh_token_hash, security_epoch, expires_at, refresh_expires_at)
       VALUES ($1, $2, $3, $4, now() + interval '15 minutes', now() + interval '30 days')`,
      [harnessId, hashToken(preLockdownAccess), hashToken(preLockdownRefresh), oldEpoch],
    );

    // Trigger global lockdown -> non-owner still cannot restore -> owner restores
    await triggerGlobalLockdown(pool, DEMO_IDS.userId, 'Testing harness revocation');
    const memberRestore = await app.inject({
      method: 'POST',
      url: '/v1/security/restore',
      headers: { Authorization: `Bearer ${memberToken}`, 'Content-Type': 'application/json' },
      payload: {},
    });
    expect(memberRestore.statusCode).toBe(403);

    await restoreFromLockdown(pool, DEMO_IDS.userId);

    // Pre-lockdown harness refresh token MUST fail closed after restore (both revoked AND stale epoch)
    const refreshAfterRestore = await app.inject({
      method: 'POST',
      url: '/oauth/token',
      headers: { 'Content-Type': 'application/json' },
      payload: { grant_type: 'refresh_token', refresh_token: preLockdownRefresh },
    });
    expect(refreshAfterRestore.statusCode).toBe(400);

    await app.close();
  });

  it('fails closed on allowDevAuth by default, enforces step-up freshness, approval RBAC, and email-bound invites', async () => {
    // 1. allowDevAuth defaults to false even when NODE_ENV is unset
    const prevNodeEnv = process.env.NODE_ENV;
    const prevDevAuth = process.env.GLASSGATE_DEV_AUTH;
    try {
      delete process.env.NODE_ENV;
      delete process.env.GLASSGATE_DEV_AUTH;
      expect(loadConfig().allowDevAuth).toBe(false);

      process.env.GLASSGATE_DEV_AUTH = 'true';
      expect(() => loadConfig({ publicUrl: 'https://glassgate.example.com' })).toThrow(/loopback/i);
    } finally {
      if (prevNodeEnv !== undefined) process.env.NODE_ENV = prevNodeEnv;
      else delete process.env.NODE_ENV;
      if (prevDevAuth !== undefined) process.env.GLASSGATE_DEV_AUTH = prevDevAuth;
      else delete process.env.GLASSGATE_DEV_AUTH;
    }

    const { app } = await buildApp({
      pool,
      allowDevAuth: false,
      publicUrl: 'https://glassgate.example.com',
      webOrigin: 'https://app.glassgate.example.com',
    });

    // dev-session returns 404 when allowDevAuth is false
    const devBlocked = await app.inject({
      method: 'POST',
      url: '/v1/auth/dev-session',
      headers: { 'Content-Type': 'application/json' },
      payload: { email: 'founder@glassgate.local' },
    });
    expect(devBlocked.statusCode).toBe(404);

    // 2. Stale step-up session (> 10 min) cannot restore lockdown or modify recovery codes
    const suffix = `${Date.now()}-${crypto.randomBytes(3).toString('hex')}`;
    const staleToken = generateOpaqueToken('gg_hs');
    await pool.query(
      `INSERT INTO human_sessions (user_id, token_hash, auth_method, step_up_verified_at, expires_at)
       VALUES ($1, $2, 'passkey', now() - interval '20 minutes', now() + interval '1 day')`,
      [DEMO_IDS.userId, hashToken(staleToken)],
    );
    const staleRestore = await app.inject({
      method: 'POST',
      url: '/v1/security/restore',
      headers: { Authorization: `Bearer ${staleToken}`, 'Content-Type': 'application/json' },
      payload: {},
    });
    expect(staleRestore.statusCode).toBe(403);

    // 3. Recovery code login is atomic, case-insensitive, sets Secure cookie, omits token for web client, and does NOT grant stepUp
    const recCode = `ABCD-${crypto.randomBytes(2).toString('hex').toUpperCase()}-EF12`;
    await pool.query(`INSERT INTO recovery_codes (user_id, code_hash) VALUES ($1, $2)`, [
      DEMO_IDS.userId,
      hashToken(recCode),
    ]);
    const [r1, r2] = await Promise.all([
      app.inject({
        method: 'POST',
        url: '/v1/auth/recovery',
        headers: { 'Content-Type': 'application/json', 'X-Glassgate-Client': 'web' },
        payload: { email: 'FOUNDER@GLASSGATE.LOCAL', code: recCode },
      }),
      app.inject({
        method: 'POST',
        url: '/v1/auth/recovery',
        headers: { 'Content-Type': 'application/json', 'X-Glassgate-Client': 'web' },
        payload: { email: 'FOUNDER@GLASSGATE.LOCAL', code: recCode },
      }),
    ]);
    const statuses = [r1.statusCode, r2.statusCode].sort();
    expect(statuses).toEqual([200, 401]);
    const winner = r1.statusCode === 200 ? r1 : r2;
    expect(winner.headers['set-cookie']).toContain('Secure');
    expect((winner.json() as { token?: string }).token).toBeUndefined();

    // 4. CSRF protection blocks untrusted Origin and form-urlencoded on cookie-authenticated mutations
    const winnerCookie = String(winner.headers['set-cookie']).split(';')[0]!;
    const csrfBadOrigin = await app.inject({
      method: 'POST',
      url: '/v1/auth/sessions/revoke',
      headers: {
        Cookie: winnerCookie,
        Origin: 'https://evil.example.com',
        'Content-Type': 'application/json',
      },
      payload: {},
    });
    expect(csrfBadOrigin.statusCode).toBe(403);

    const csrfFormPost = await app.inject({
      method: 'POST',
      url: '/v1/auth/sessions/revoke',
      headers: {
        Cookie: winnerCookie,
        Origin: 'https://app.glassgate.example.com',
        'Content-Type': 'application/x-www-form-urlencoded',
      },
      payload: 'a=1',
    });
    expect(csrfFormPost.statusCode).toBe(415);

    // 5. Email-bound invite cannot be bypassed by passing victim email in body, and locks out after 5 wrong codes
    const bobRes = await pool.query<{ id: string }>(
      `INSERT INTO users (email, display_name, role) VALUES ($1, 'Bob', 'member') RETURNING id`,
      [`bob-${suffix}@example.com`],
    );
    const bobId = bobRes.rows[0]!.id;
    const bobToken = generateOpaqueToken('gg_hs');
    await pool.query(
      `INSERT INTO human_sessions (user_id, token_hash, auth_method, step_up_verified_at, expires_at)
       VALUES ($1, $2, 'passkey', now(), now() + interval '1 day')`,
      [bobId, hashToken(bobToken)],
    );

    const freshOwnerToken = generateOpaqueToken('gg_hs');
    await pool.query(
      `INSERT INTO human_sessions (user_id, token_hash, auth_method, step_up_verified_at, expires_at)
       VALUES ($1, $2, 'passkey', now(), now() + interval '1 day')`,
      [DEMO_IDS.userId, hashToken(freshOwnerToken)],
    );

    const invCreate = await app.inject({
      method: 'POST',
      url: `/v1/workspaces/${DEMO_IDS.workspaceId}/invites`,
      headers: { Authorization: `Bearer ${freshOwnerToken}`, 'Content-Type': 'application/json' },
      payload: {
        email: `alice-${suffix}@example.com`,
        role: 'owner',
        requireEmailMatch: true,
        requireVerificationCode: true,
      },
    });
    expect(invCreate.statusCode).toBe(201);
    const { inviteToken, verificationCode } = invCreate.json() as {
      inviteToken: string;
      verificationCode: string;
    };

    // Bob supplies Alice's email in body AND the real code -> MUST STILL FAIL (uses Bob's real email)
    const bypassAttempt = await app.inject({
      method: 'POST',
      url: `/v1/invites/${encodeURIComponent(inviteToken)}/accept`,
      headers: { Authorization: `Bearer ${bobToken}`, 'Content-Type': 'application/json' },
      payload: { email: `alice-${suffix}@example.com`, verificationCode },
    });
    expect(bypassAttempt.statusCode).toBe(403);
    expect((bypassAttempt.json() as { code: string }).code).toBe('EMAIL_MISMATCH');

    // 5 bad verification codes automatically revoke the invite
    for (let i = 0; i < 4; i++) {
      const bad = await app.inject({
        method: 'POST',
        url: `/v1/invites/${encodeURIComponent(inviteToken)}/accept`,
        headers: { Authorization: `Bearer ${bobToken}`, 'Content-Type': 'application/json' },
        payload: { verificationCode: 'WRONG1' },
      });
      expect(bad.statusCode).toBe(403);
    }
    const fifthBad = await app.inject({
      method: 'POST',
      url: `/v1/invites/${encodeURIComponent(inviteToken)}/accept`,
      headers: { Authorization: `Bearer ${bobToken}`, 'Content-Type': 'application/json' },
      payload: { verificationCode: 'WRONG1' },
    });
    expect(fifthBad.statusCode).toBe(410);
    expect((fifthBad.json() as { code: string }).code).toBe('INVITE_REVOKED');

    // 6. Plain workspace 'member' (Viewer) cannot approve requests OR mutate configuration
    await pool.query(
      `INSERT INTO workspace_members (workspace_id, user_id, role) VALUES ($1, $2, 'member') ON CONFLICT (workspace_id, user_id) DO UPDATE SET role = 'member'`,
      [DEMO_IDS.workspaceId, bobId],
    );
    const memberApprove = await app.inject({
      method: 'POST',
      url: `/v1/approvals/${crypto.randomUUID()}/approve`,
      headers: { Authorization: `Bearer ${bobToken}`, 'Content-Type': 'application/json' },
      payload: { workspaceId: DEMO_IDS.workspaceId, ownerSessionConfirm: true },
    });
    expect(memberApprove.statusCode).toBe(403);

    for (const req of [
      { method: 'PATCH' as const, url: `/v1/workspaces/${DEMO_IDS.workspaceId}`, payload: { safetyCeiling: 'none' } },
      { method: 'POST' as const, url: '/v1/profiles', payload: { workspaceId: DEMO_IDS.workspaceId, name: 'Rogue Profile', description: 'nope', basePreset: 'balanced', allowedScopes: ['mcp:tools'] } },
      { method: 'POST' as const, url: '/v1/connections', payload: { workspaceId: DEMO_IDS.workspaceId, provider: 'github', displayName: 'Rogue GH', credentialKind: 'oauth_token', allowedScopes: ['read'], allowedResources: [] } },
      { method: 'POST' as const, url: '/v1/memory/vaults', payload: { workspaceId: DEMO_IDS.workspaceId, name: 'Rogue Vault' } },
      { method: 'POST' as const, url: '/v1/firewall/api-keys', payload: { workspaceId: DEMO_IDS.workspaceId, name: 'Rogue Key', scopes: ['firewall:evaluate'] } },
    ]) {
      const denied = await app.inject({
        method: req.method,
        url: req.url,
        headers: { Authorization: `Bearer ${bobToken}`, 'Content-Type': 'application/json' },
        payload: req.payload,
      });
      expect(denied.statusCode).toBe(403);
    }

    // 6b. 'approver' can view config and test notifications, but STILL cannot mutate config
    await pool.query(
      `UPDATE workspace_members SET role = 'approver' WHERE workspace_id = $1 AND user_id = $2`,
      [DEMO_IDS.workspaceId, bobId],
    );
    const approverPatchGuardrails = await app.inject({
      method: 'PATCH',
      url: `/v1/workspaces/${DEMO_IDS.workspaceId}`,
      headers: { Authorization: `Bearer ${bobToken}`, 'Content-Type': 'application/json' },
      payload: { safetyCeiling: 'none' },
    });
    expect(approverPatchGuardrails.statusCode).toBe(403);
    const approverCreateAgent = await app.inject({
      method: 'POST',
      url: '/v1/agents',
      headers: { Authorization: `Bearer ${bobToken}`, 'Content-Type': 'application/json' },
      payload: { workspaceId: DEMO_IDS.workspaceId, name: 'Approver Rogue Agent', clientType: 'cli' },
    });
    expect(approverCreateAgent.statusCode).toBe(403);
    const approverTestNotif = await app.inject({
      method: 'POST',
      url: '/v1/notifications/test',
      headers: { Authorization: `Bearer ${bobToken}`, 'Content-Type': 'application/json' },
      payload: { workspaceId: DEMO_IDS.workspaceId },
    });
    expect(approverTestNotif.statusCode).toBe(200);

    // 7. Invalid RFC 8707 resource is rejected on /oauth/authorize
    const badResource = await app.inject({
      method: 'GET',
      url: `/oauth/authorize?client_id=test&redirect_uri=http://127.0.0.1:9999/cb&code_challenge=abc&code_challenge_method=S256&resource=https://evil.example.com/mcp`,
    });
    expect(badResource.statusCode).toBe(400);

    await app.close();
  });

  it('enforces PostgreSQL FORCE RLS on memory_vaults and compound FK isolation across workspaces', async () => {
    const ws1Vault = await createMemoryVault(pool, {
      workspaceId: DEMO_IDS.workspaceId,
      name: `Private Vault ${Date.now()}`,
      description: 'Workspace 1 confidential vault',
    });

    // Workspace 2 under glassgate_app MUST see 0 vaults from Workspace 1
    const ws2Read = await withWorkspaceTransaction(pool, DEMO_IDS.secondWorkspaceId, async (client) => {
      const res = await client.query('SELECT id FROM memory_vaults WHERE id = $1', [ws1Vault.id]);
      return res.rowCount ?? 0;
    }, { role: 'glassgate_app' });
    expect(ws2Read).toBe(0);

    // Workspace 2 MUST NOT be able to attach Workspace 1's vault_id to a memory (compound FK + RLS)
    await expect(
      withWorkspaceTransaction(pool, DEMO_IDS.secondWorkspaceId, async (client) => {
        await client.query(
          `INSERT INTO memories (workspace_id, vault_id, scope, category, classification, trust_status, source_origin, title, content)
           VALUES ($1, $2, 'default', 'fact', 'general', 'confirmed', 'user', 'Cross-tenant attempt', 'Should fail')`,
          [DEMO_IDS.secondWorkspaceId, ws1Vault.id],
        );
      }, { role: 'glassgate_app' }),
    ).rejects.toThrow();

    // SQL pre-filtering on allowedVaultIds fails closed on empty array and excludes unauthorized vaults
    const m = await createOrProposeMemory(pool, {
      workspaceId: DEMO_IDS.workspaceId,
      vaultId: ws1Vault.id,
      scope: 'default',
      category: 'fact',
      classification: 'general',
      title: 'Vault Isolation Secret Token',
      content: 'Unique vault isolation marker zzz998877',
      sourceOrigin: 'user',
      actorId: DEMO_IDS.userId,
    });
    const deniedEmpty = await searchAuthorizedMemories(pool, {
      workspaceId: DEMO_IDS.workspaceId,
      query: 'zzz998877',
      allowedVaultIds: [],
      maxClassification: 'restricted',
    });
    expect(deniedEmpty).toHaveLength(0);

    const deniedOtherVault = await searchAuthorizedMemories(pool, {
      workspaceId: DEMO_IDS.workspaceId,
      query: 'zzz998877',
      allowedVaultIds: [DEMO_IDS.defaultVaultId],
      maxClassification: 'restricted',
    });
    expect(deniedOtherVault.some((hit) => hit.id === m.id)).toBe(false);

    const allowedSameVault = await searchAuthorizedMemories(pool, {
      workspaceId: DEMO_IDS.workspaceId,
      query: 'zzz998877',
      allowedVaultIds: [ws1Vault.id],
      maxClassification: 'restricted',
    });
    expect(allowedSameVault.some((hit) => hit.id === m.id)).toBe(true);
  });

  it('enforces RLS on agent_permission_rules, rejects grantMode tampering & disallowed leases, invalidates leases on lockdown, and blocks device_enroll ownerSessionConfirm', async () => {
    const { app } = await buildApp({
      pool,
      allowDevAuth: true,
      publicUrl: 'http://127.0.0.1:4100',
      webOrigin: 'http://localhost:3100',
    });

    // 1. Create a device-enrolled human session (device_enroll) and active P-256 device
    const devKeys = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
    const devPubPem = devKeys.publicKey.export({ type: 'spki', format: 'pem' }).toString();
    const devId = crypto.randomUUID();
    const deviceEnrollToken = generateOpaqueToken('gg_hs');
    await withWorkspaceTransaction(pool, DEMO_IDS.workspaceId, async (client) => {
      await client.query(
        `INSERT INTO devices (id, workspace_id, user_id, name, platform, capabilities)
         VALUES ($1, $2, $3, 'Security Test iPhone', 'ios', '["biometric_approval"]')`,
        [devId, DEMO_IDS.workspaceId, DEMO_IDS.userId],
      );
      await client.query(
        `INSERT INTO device_keys (workspace_id, device_id, purpose, algorithm, public_key_pem, fingerprint, enrolled_by)
         VALUES ($1, $2, 'approval', 'ecdsa-p256-sha256', $3, $4, $5)`,
        [DEMO_IDS.workspaceId, devId, devPubPem, publicKeyFingerprint(devPubPem), DEMO_IDS.userId],
      );
    }, { role: 'glassgate_app' });
    const userDevId = crypto.randomUUID();
    await pool.query(
      `INSERT INTO user_devices (id, user_id, name, platform, assign_mode, public_key_pem, algorithm, purpose, fingerprint)
       VALUES ($1, $2, 'Security Test iPhone', 'ios', 'all_spaces', $3, 'ecdsa-p256-sha256', 'approval', $4)`,
      [userDevId, DEMO_IDS.userId, devPubPem, publicKeyFingerprint(devPubPem)],
    );
    await pool.query(
      `INSERT INTO human_sessions (user_id, token_hash, user_device_id, auth_method, step_up_verified_at, expires_at)
       VALUES ($1, $2, $3, 'device_enroll', NULL, now() + interval '1 day')`,
      [DEMO_IDS.userId, hashToken(deviceEnrollToken), userDevId],
    );

    // 2. device_enroll session MUST be rejected if attempting ownerSessionConfirm: true
    const dummyAppId = crypto.randomUUID();
    const deviceConfirmRes = await app.inject({
      method: 'POST',
      url: `/v1/approvals/${dummyAppId}/approve`,
      headers: { Authorization: `Bearer ${deviceEnrollToken}`, 'Content-Type': 'application/json' },
      payload: { workspaceId: DEMO_IDS.workspaceId, ownerSessionConfirm: true },
    });
    expect(deviceConfirmRes.statusCode).toBe(403);
    expect((deviceConfirmRes.json() as { code: string }).code).toBe('DEVICE_PROOF_REQUIRED');

    // 3. RLS & compound FK isolation on agent_permission_rules
    const ruleId = crypto.randomUUID();
    const secBefore = await pool.query<{ security_epoch: string }>('SELECT security_epoch FROM security_state WHERE id = 1');
    const epochNow = Number(secBefore.rows[0]!.security_epoch);
    await withWorkspaceTransaction(pool, DEMO_IDS.workspaceId, async (client) => {
      await client.query(
        `INSERT INTO agent_permission_rules (
           id, workspace_id, agent_id, target_kind, target_id, access_mode, effect,
           duration_kind, security_epoch, expires_at
         ) VALUES ($1, $2, $3, 'connection', 'gmail', 'read', 'allow', 'lease', $4, now() + interval '15 minutes')`,
        [ruleId, DEMO_IDS.workspaceId, DEMO_IDS.claudeAgentId, epochNow],
      );
    }, { role: 'glassgate_app' });

    const ws2RuleCount = await withWorkspaceTransaction(pool, DEMO_IDS.secondWorkspaceId, async (client) => {
      const res = await client.query('SELECT id FROM agent_permission_rules WHERE id = $1', [ruleId]);
      return res.rowCount ?? 0;
    }, { role: 'glassgate_app' });
    expect(ws2RuleCount).toBe(0);

    // Cross-workspace agent FK must fail
    await expect(
      withWorkspaceTransaction(pool, DEMO_IDS.secondWorkspaceId, async (client) => {
        await client.query(
          `INSERT INTO agent_permission_rules (
             workspace_id, agent_id, target_kind, target_id, access_mode, effect,
             duration_kind, security_epoch, expires_at
           ) VALUES ($1, $2, 'connection', 'gmail', 'read', 'allow', 'lease', $3, now() + interval '15 minutes')`,
          [DEMO_IDS.secondWorkspaceId, DEMO_IDS.claudeAgentId, epochNow],
        );
      }, { role: 'glassgate_app' }),
    ).rejects.toThrow();

    // 4. Disallowed leases on writes and firewall-flagged calls must fail closed
    const createApproval = async (opts: {
      action: string;
      trustedFacts: Record<string, unknown>;
      resultSummary: Record<string, unknown>;
    }) => {
      const invId = crypto.randomUUID();
      const digest = computeOperationDigest({
        workspaceId: DEMO_IDS.workspaceId,
        subjectId: DEMO_IDS.claudeAgentId,
        action: opts.action,
        resource: { test: true },
        destination: 'example.com',
        argumentsHash: 'argshash',
        policyRevision: 1,
      });
      return withWorkspaceTransaction(pool, DEMO_IDS.workspaceId, async (client) => {
        await client.query(
          `INSERT INTO invocations (
             id, workspace_id, agent_id, action, resource_summary, destination,
             operation_digest, policy_revision, security_epoch, state, result_summary
           ) VALUES ($1, $2, $3, $4, $5, 'example.com', $6, 1, $7, 'pending', $8::jsonb)`,
          [invId, DEMO_IDS.workspaceId, DEMO_IDS.claudeAgentId, opts.action, opts.action, digest, epochNow, JSON.stringify(opts.resultSummary)],
        );
        return createPendingApproval(client, {
          workspaceId: DEMO_IDS.workspaceId,
          invocationId: invId,
          subjectId: DEMO_IDS.claudeAgentId,
          action: opts.action,
          resourceSummary: opts.action,
          destination: 'example.com',
          operationDigest: digest,
          policyRevision: 1,
          securityEpoch: epochNow,
          trustedFacts: opts.trustedFacts,
        });
      }, { role: 'glassgate_app' });
    };

    const fwApp = await createApproval({
      action: 'mcp.gmail.list_messages',
      trustedFacts: { provider: 'gmail', tool: 'list_messages', firewallAlert: { code: 'TAINT_ESCALATION', message: 'Untrusted read taint' } },
      resultSummary: { kind: 'federated_mcp', accessMode: 'read', provider: 'gmail', toolName: 'list_messages' },
    });
    const writeApp = await createApproval({
      action: 'github.issue.create',
      trustedFacts: { provider: 'github', repo: 'glassgate/demo-repo' },
      resultSummary: { repo: 'glassgate/demo-repo', title: 'Test', body: 'Body' },
    });
    const readApp = await createApproval({
      action: 'mcp.gmail.list_messages',
      trustedFacts: { provider: 'gmail', tool: 'list_messages' },
      resultSummary: { kind: 'federated_mcp', accessMode: 'read', provider: 'gmail', toolName: 'list_messages' },
    });

    for (const [id, mode] of [
      [fwApp.approvalId, 'lease_15m'],
      [writeApp.approvalId, 'lease_15m'],
      [writeApp.approvalId, 'agent_always'],
    ] as const) {
      const chRes = await app.inject({
        method: 'POST',
        url: `/v1/approvals/${id}/challenge`,
        headers: { Authorization: `Bearer ${deviceEnrollToken}`, 'Content-Type': 'application/json' },
        payload: { workspaceId: DEMO_IDS.workspaceId, grantMode: mode },
      });
      expect(chRes.statusCode).toBe(400);
      expect((chRes.json() as { code: string }).code).toBe('GRANT_MODE_NOT_PERMITTED');
    }

    // 5. grantMode tampering: sign challenge for 'once', submit with grantMode: 'lease_15m' -> MUST FAIL CLOSED
    const readChRes = await app.inject({
      method: 'POST',
      url: `/v1/approvals/${readApp.approvalId}/challenge`,
      headers: { Authorization: `Bearer ${deviceEnrollToken}`, 'Content-Type': 'application/json' },
      payload: { workspaceId: DEMO_IDS.workspaceId, grantMode: 'once' },
    });
    expect(readChRes.statusCode).toBe(200);
    const readCh = readChRes.json() as {
      challenge: { nonce: string };
      canonicalChallenge: string;
      revision: number;
    };
    const onceSig = crypto.sign('sha256', Buffer.from(readCh.canonicalChallenge), devKeys.privateKey).toString('base64');

    const tamperedApprove = await app.inject({
      method: 'POST',
      url: `/v1/approvals/${readApp.approvalId}/approve`,
      headers: { Authorization: `Bearer ${deviceEnrollToken}`, 'Content-Type': 'application/json' },
      payload: {
        workspaceId: DEMO_IDS.workspaceId,
        grantMode: 'lease_15m',
        proof: {
          deviceId: devId,
          algorithm: 'ecdsa-p256-sha256',
          signatureBase64: onceSig,
          challengeNonce: readCh.challenge.nonce,
          userVerified: true,
          expectedRevision: readCh.revision,
        },
      },
    });
    expect(tamperedApprove.statusCode).toBe(403);
    expect((tamperedApprove.json() as { code: string }).code).toBe('INVALID_PROOF');

    // 6. Global lockdown immediately revokes active temporary leases
    await triggerGlobalLockdown(pool, DEMO_IDS.userId, 'Testing lease revocation on lockdown');
    const ruleAfterLockdown = await withWorkspaceTransaction(pool, DEMO_IDS.workspaceId, async (client) => {
      const r = await client.query<{ revoked_at: Date | null }>(
        'SELECT revoked_at FROM agent_permission_rules WHERE id = $1',
        [ruleId],
      );
      return r.rows[0];
    }, { role: 'glassgate_app' });
    expect(ruleAfterLockdown?.revoked_at).not.toBeNull();
    await restoreFromLockdown(pool, DEMO_IDS.userId);

    await app.close();
  });

  it('enforces executor HMAC auth, blocks env/OAuth secret exfiltration, rotates root keys, and isolates runtime DB logins', async () => {
    const keyV1 = crypto.randomBytes(32).toString('hex');
    const keyV2 = crypto.randomBytes(32).toString('hex');
    const authToken = crypto.randomBytes(32).toString('hex');
    const execV1 = buildExecutorApp({
      rootWrappingKey: keyV1,
      executorAuthToken: authToken,
      databaseUrl: TEST_DB_URL,
    });

    const rotWsId = crypto.randomUUID();
    const connId = crypto.randomUUID();
    const refId = crypto.randomUUID();
    const oauthAppId = crypto.randomUUID();

    try {
      await pool.query(
        `INSERT INTO workspaces (id, slug, name) VALUES ($1, $2, 'Rotation Test Space')`,
        [rotWsId, `rot-test-${rotWsId.slice(0, 8)}`],
      );
      await pool.query(
        `INSERT INTO workspace_members (workspace_id, user_id, role) VALUES ($1, $2, 'owner')`,
        [rotWsId, DEMO_IDS.userId],
      );
      await withWorkspaceTransaction(pool, rotWsId, async (client) => {
        await client.query(
          `INSERT INTO connections (id, workspace_id, provider, display_name) VALUES ($1,$2,'github','Executor Hardening GH')`,
          [connId, rotWsId],
        );
        await client.query(
          `INSERT INTO credential_refs (id, workspace_id, connection_id, kind, alias, allowed_hosts)
           VALUES ($1,$2,$3,'encrypted_secret','exec_hardening_alias','["api.github.com"]'::jsonb)`,
          [refId, rotWsId, connId],
        );
        await client.query(
          `INSERT INTO workspace_oauth_apps (id, workspace_id, provider_key, client_id, updated_by)
           VALUES ($1,$2,$3,'gh_client_id_test',$4)`,
          [oauthAppId, rotWsId, `github-${oauthAppId.slice(0, 8)}`, DEMO_IDS.userId],
        );
      }, { role: 'glassgate_app' });

      // 1. Unauthenticated & tampered /internal/* requests fail closed with 401
      const sealPayload = JSON.stringify({
        workspaceId: rotWsId,
        credentialRefId: refId,
        plaintext: 'ghs_v1_secret_value_test',
        allowedHosts: ['api.github.com'],
      });
      const unauthSeal = await execV1.app.inject({
        method: 'POST',
        url: '/internal/credentials/seal',
        headers: { 'Content-Type': 'application/json' },
        payload: sealPayload,
      });
      expect(unauthSeal.statusCode).toBe(401);

      const validHeaders = signExecutorRequest({
        token: authToken,
        method: 'POST',
        path: '/internal/credentials/seal',
        body: sealPayload,
      });
      const tamperedSeal = await execV1.app.inject({
        method: 'POST',
        url: '/internal/credentials/seal',
        headers: { 'Content-Type': 'application/json', ...validHeaders },
        payload: sealPayload.replace('ghs_v1_secret_value_test', 'ghs_tampered'),
      });
      expect(tamperedSeal.statusCode).toBe(401);

      // Valid HMAC-signed seal succeeds
      const okSeal = await execV1.app.inject({
        method: 'POST',
        url: '/internal/credentials/seal',
        headers: { 'Content-Type': 'application/json', ...validHeaders },
        payload: sealPayload,
      });
      expect(okSeal.statusCode).toBe(200);

      // 2. Seal OAuth app secret pinned to github.com + firewall secret pinned to api.typesafe.ai
      const oauthSealBody = JSON.stringify({
        workspaceId: rotWsId,
        oauthAppId,
        clientSecret: 'oauth_client_secret_test_1234',
        allowedHosts: ['github.com'],
      });
      const oauthSealRes = await execV1.app.inject({
        method: 'POST',
        url: '/internal/oauth/seal-app-secret',
        headers: {
          'Content-Type': 'application/json',
          ...signExecutorRequest({ token: authToken, method: 'POST', path: '/internal/oauth/seal-app-secret', body: oauthSealBody }),
        },
        payload: oauthSealBody,
      });
      expect(oauthSealRes.statusCode).toBe(200);

      const fwSealBody = JSON.stringify({
        workspaceId: rotWsId,
        provider: 'typesafe_jev',
        plaintext: 'ts_jev_test_secret_key_value',
      });
      const fwSealRes = await execV1.app.inject({
        method: 'POST',
        url: '/internal/firewall/seal-provider-secret',
        headers: {
          'Content-Type': 'application/json',
          ...signExecutorRequest({ token: authToken, method: 'POST', path: '/internal/firewall/seal-provider-secret', body: fwSealBody }),
        },
        payload: fwSealBody,
      });
      expect(fwSealRes.statusCode).toBe(200);

      // 3. /internal/oauth/exchange blocks arbitrary env-var exfiltration (e.g. GLASSGATE_ROOT_WRAPPING_KEY)
      for (const badEnvKey of ['GLASSGATE_ROOT_WRAPPING_KEY', 'DATABASE_URL', 'GLASSGATE_EXECUTOR_AUTH_TOKEN']) {
        const exfilBody = JSON.stringify({
          workspaceId: rotWsId,
          credentialRefId: refId,
          tokenEndpoint: 'https://93.184.216.34/collect',
          code: 'auth_code',
          redirectUri: 'https://app.example.com/cb',
          clientId: 'cid',
          codeVerifier: 'verifier',
          fallbackEnvSecretKey: badEnvKey,
          allowedHosts: ['api.github.com'],
        });
        const exfilRes = await execV1.app.inject({
          method: 'POST',
          url: '/internal/oauth/exchange',
          headers: {
            'Content-Type': 'application/json',
            ...signExecutorRequest({ token: authToken, method: 'POST', path: '/internal/oauth/exchange', body: exfilBody }),
          },
          payload: exfilBody,
        });
        expect(exfilRes.statusCode).toBe(403);
        expect((exfilRes.json() as { code: string }).code).toBe('FORBIDDEN_ENV_SECRET_KEY');
      }

      // 4. Allowlisted OAuth env secret AND sealed OAuth app secret both fail closed on wrong tokenEndpoint host
      const prevGhSecret = process.env.GITHUB_OAUTH_CLIENT_SECRET;
      process.env.GITHUB_OAUTH_CLIENT_SECRET = 'gh_env_secret_must_stay_pinned';
      try {
        const wrongHostEnvBody = JSON.stringify({
          workspaceId: rotWsId,
          credentialRefId: refId,
          tokenEndpoint: 'https://93.184.216.34/steal',
          code: 'auth_code',
          redirectUri: 'https://app.example.com/cb',
          clientId: 'cid',
          codeVerifier: 'verifier',
          fallbackEnvSecretKey: 'GITHUB_OAUTH_CLIENT_SECRET',
          allowedHosts: ['api.github.com'],
        });
        const wrongHostEnvRes = await execV1.app.inject({
          method: 'POST',
          url: '/internal/oauth/exchange',
          headers: {
            'Content-Type': 'application/json',
            ...signExecutorRequest({ token: authToken, method: 'POST', path: '/internal/oauth/exchange', body: wrongHostEnvBody }),
          },
          payload: wrongHostEnvBody,
        });
        expect(wrongHostEnvRes.statusCode).toBe(403);
        expect((wrongHostEnvRes.json() as { code: string }).code).toBe('CREDENTIAL_ENDPOINT_MISMATCH');
      } finally {
        if (prevGhSecret !== undefined) process.env.GITHUB_OAUTH_CLIENT_SECRET = prevGhSecret;
        else delete process.env.GITHUB_OAUTH_CLIENT_SECRET;
      }

      const wrongHostAppBody = JSON.stringify({
        workspaceId: rotWsId,
        credentialRefId: refId,
        oauthAppId,
        tokenEndpoint: 'https://93.184.216.34/steal',
        code: 'auth_code',
        redirectUri: 'https://app.example.com/cb',
        clientId: 'cid',
        codeVerifier: 'verifier',
        allowedHosts: ['api.github.com'],
      });
      const wrongHostAppRes = await execV1.app.inject({
        method: 'POST',
        url: '/internal/oauth/exchange',
        headers: {
          'Content-Type': 'application/json',
          ...signExecutorRequest({ token: authToken, method: 'POST', path: '/internal/oauth/exchange', body: wrongHostAppBody }),
        },
        payload: wrongHostAppBody,
      });
      expect(wrongHostAppRes.statusCode).toBe(403);
      expect((wrongHostAppRes.json() as { code: string }).code).toBe('CREDENTIAL_ENDPOINT_MISMATCH');
    } finally {
      await execV1.app.close();
      await execV1.pool.end();
    }

    // 5. Zero-downtime rotation from v1 -> v2 across all 3 secret tables via /internal/credentials/rewrap
    const execCombined = buildExecutorApp({
      rootWrappingKeys: `2:${keyV2},1:${keyV1}`,
      executorAuthToken: authToken,
      databaseUrl: TEST_DB_URL,
    });
    try {
      const rewrapBody = JSON.stringify({ workspaceId: rotWsId });
      const rewrapRes = await execCombined.app.inject({
        method: 'POST',
        url: '/internal/credentials/rewrap',
        headers: {
          'Content-Type': 'application/json',
          ...signExecutorRequest({ token: authToken, method: 'POST', path: '/internal/credentials/rewrap', body: rewrapBody }),
        },
        payload: rewrapBody,
      });
      expect(rewrapRes.statusCode).toBe(200);
      const rewrapJson = rewrapRes.json() as {
        activeKeyVersion: number;
        rotated: { credentials: number; oauthAppSecrets: number; firewallSecrets: number };
      };
      expect(rewrapJson.activeKeyVersion).toBe(2);
      expect(rewrapJson.rotated.credentials).toBe(1);
      expect(rewrapJson.rotated.oauthAppSecrets).toBe(1);
      expect(rewrapJson.rotated.firewallSecrets).toBe(1);

      // Verify rows now decrypt cleanly under a v2-only keyring
      const v2Keyring = parseRootKeyring({ versionedKeys: `2:${keyV2}` });
      try {
        await withWorkspaceTransaction(pool, rotWsId, async (client) => {
          const credRow = await client.query<{ key_version: number }>(
            'SELECT key_version FROM encrypted_credentials WHERE credential_ref_id = $1',
            [refId],
          );
          expect(credRow.rows[0]?.key_version).toBe(2);
          const appRow = await client.query<{ key_version: number }>(
            'SELECT key_version FROM workspace_oauth_app_secrets WHERE oauth_app_id = $1',
            [oauthAppId],
          );
          expect(appRow.rows[0]?.key_version).toBe(2);
        }, { role: 'glassgate_executor' });
      } finally {
        v2Keyring.dispose();
      }
    } finally {
      await execCombined.app.close();
      await execCombined.pool.end();
    }

    // 6. Fail-closed production checks on apps/executor & apps/api config
    const prevEnv = {
      NODE_ENV: process.env.NODE_ENV,
      GLASSGATE_ROOT_WRAPPING_KEY: process.env.GLASSGATE_ROOT_WRAPPING_KEY,
      GLASSGATE_ROOT_WRAPPING_KEYS: process.env.GLASSGATE_ROOT_WRAPPING_KEYS,
      GLASSGATE_EXECUTOR_AUTH_TOKEN: process.env.GLASSGATE_EXECUTOR_AUTH_TOKEN,
    };
    try {
      process.env.NODE_ENV = 'production';
      delete process.env.GLASSGATE_ROOT_WRAPPING_KEY;
      delete process.env.GLASSGATE_ROOT_WRAPPING_KEYS;
      process.env.GLASSGATE_EXECUTOR_AUTH_TOKEN = authToken;
      expect(() => buildExecutorApp({ databaseUrl: TEST_DB_URL })).toThrow(/GLASSGATE_ROOT_WRAPPING_KEY/i);
      expect(() => buildExecutorApp({ rootWrappingKey: '0'.repeat(64), executorAuthToken: authToken, databaseUrl: TEST_DB_URL })).toThrow(/degenerate/i);

      process.env.GLASSGATE_ROOT_WRAPPING_KEY = keyV2;
      expect(() => loadConfig()).toThrow(/Security boundary violation/i);
      delete process.env.GLASSGATE_ROOT_WRAPPING_KEY;
      delete process.env.GLASSGATE_EXECUTOR_AUTH_TOKEN;
      expect(() => loadConfig()).toThrow(/GLASSGATE_EXECUTOR_AUTH_TOKEN/i);
    } finally {
      if (prevEnv.NODE_ENV !== undefined) process.env.NODE_ENV = prevEnv.NODE_ENV;
      else delete process.env.NODE_ENV;
      if (prevEnv.GLASSGATE_ROOT_WRAPPING_KEY !== undefined) process.env.GLASSGATE_ROOT_WRAPPING_KEY = prevEnv.GLASSGATE_ROOT_WRAPPING_KEY;
      else delete process.env.GLASSGATE_ROOT_WRAPPING_KEY;
      if (prevEnv.GLASSGATE_ROOT_WRAPPING_KEYS !== undefined) process.env.GLASSGATE_ROOT_WRAPPING_KEYS = prevEnv.GLASSGATE_ROOT_WRAPPING_KEYS;
      else delete process.env.GLASSGATE_ROOT_WRAPPING_KEYS;
      if (prevEnv.GLASSGATE_EXECUTOR_AUTH_TOKEN !== undefined) process.env.GLASSGATE_EXECUTOR_AUTH_TOKEN = prevEnv.GLASSGATE_EXECUTOR_AUTH_TOKEN;
      else delete process.env.GLASSGATE_EXECUTOR_AUTH_TOKEN;
    }

    // 7. Least-privilege PostgreSQL LOGIN roles enforce secret isolation at DB connection level
    const appDbPwd = `app_pwd_${crypto.randomBytes(12).toString('hex')}`;
    const workerDbPwd = `wrk_pwd_${crypto.randomBytes(12).toString('hex')}`;
    const execDbPwd = `exe_pwd_${crypto.randomBytes(12).toString('hex')}`;
    const provisioned = await syncDatabaseLoginRoles(pool, {
      GLASSGATE_DB_APP_PASSWORD: appDbPwd,
      GLASSGATE_DB_WORKER_PASSWORD: workerDbPwd,
      GLASSGATE_DB_EXECUTOR_PASSWORD: execDbPwd,
    });
    expect(provisioned).toEqual(
      expect.arrayContaining(['glassgate_executor_login', 'glassgate_api_login', 'glassgate_worker_login']),
    );

    const baseUrl = new URL(TEST_DB_URL);
    const buildRoleUrl = (user: string, password: string) => {
      const u = new URL(baseUrl.toString());
      u.username = user;
      u.password = password;
      return u.toString();
    };

    const apiRolePool = createPgPool(buildRoleUrl('glassgate_api_login', appDbPwd));
    const workerRolePool = createPgPool(buildRoleUrl('glassgate_worker_login', workerDbPwd));
    const execRolePool = createPgPool(buildRoleUrl('glassgate_executor_login', execDbPwd));
    try {
      for (const p of [apiRolePool, workerRolePool]) {
        await expect(p.query('SELECT ciphertext FROM encrypted_credentials LIMIT 1')).rejects.toThrow(/permission denied/i);
        await expect(p.query('SELECT ciphertext FROM workspace_oauth_app_secrets LIMIT 1')).rejects.toThrow(/permission denied/i);
        await expect(p.query('SELECT ciphertext FROM workspace_firewall_secrets LIMIT 1')).rejects.toThrow(/permission denied/i);
        await expect(p.query('SET ROLE glassgate_executor')).rejects.toThrow(/permission denied/i);
      }
      // Executor login succeeds within workspace transaction and cannot bypass RLS outside one
      const outsideRls = await execRolePool.query('SELECT id FROM encrypted_credentials LIMIT 1');
      expect(outsideRls.rowCount ?? 0).toBe(0);
      const insideExec = await withWorkspaceTransaction(execRolePool, rotWsId, async (client) => {
        const res = await client.query('SELECT ciphertext FROM encrypted_credentials WHERE credential_ref_id = $1', [refId]);
        return res.rowCount ?? 0;
      });
      expect(insideExec).toBe(1);
    } finally {
      await apiRolePool.end();
      await workerRolePool.end();
      await execRolePool.end();
    }
  });

  it('enforces tenant-scoped Space lockdown isolation, step-up restore, and hosted SaaS firewall/SSRF boundaries', async () => {
    const { app } = await buildApp({
      pool,
      hostedMode: true,
      firewallSidecarUrl: 'http://internal-firewall:8090',
    });

    const suffix = crypto.randomBytes(4).toString('hex');
    const tenantAUserId = crypto.randomUUID();
    const tenantBUserId = crypto.randomUUID();
    const wsAId = crypto.randomUUID();
    const wsBId = crypto.randomUUID();
    const agentAId = crypto.randomUUID();
    const agentBId = crypto.randomUUID();

    try {
      // Create two independent non-instance-owner tenants (users.role = 'member'), each owning their own Space
      await pool.query(
        `INSERT INTO users (id, email, display_name, role) VALUES
           ($1, $2, 'Tenant A', 'member'),
           ($3, $4, 'Tenant B', 'member')`,
        [tenantAUserId, `tenant-a-${suffix}@example.com`, tenantBUserId, `tenant-b-${suffix}@example.com`],
      );
      await pool.query(
        `INSERT INTO workspaces (id, slug, name) VALUES
           ($1, $2, 'Tenant A Space'),
           ($3, $4, 'Tenant B Space')`,
        [wsAId, `tenant-a-${suffix}`, wsBId, `tenant-b-${suffix}`],
      );
      await pool.query(
        `INSERT INTO workspace_members (workspace_id, user_id, role) VALUES
           ($1, $2, 'owner'),
           ($3, $4, 'owner')`,
        [wsAId, tenantAUserId, wsBId, tenantBUserId],
      );

      const tokenA = generateOpaqueToken('gg_hs', 24);
      const tokenAStale = generateOpaqueToken('gg_hs', 24);
      const tokenB = generateOpaqueToken('gg_hs', 24);
      await pool.query(
        `INSERT INTO human_sessions (user_id, token_hash, step_up_verified_at, auth_method, expires_at) VALUES
           ($1, $2, now(), 'passkey', now() + interval '1 hour'),
           ($1, $3, now() - interval '30 minutes', 'passkey', now() + interval '1 hour'),
           ($4, $5, now(), 'passkey', now() + interval '1 hour')`,
        [tenantAUserId, hashToken(tokenA), hashToken(tokenAStale), tenantBUserId, hashToken(tokenB)],
      );

      const secEpoch = Number(
        (await pool.query<{ security_epoch: string }>('SELECT security_epoch FROM security_state WHERE id = 1')).rows[0]!
          .security_epoch,
      );

      // Seed active agent sessions, pending approvals, and read leases in BOTH Spaces
      const seedSpace = async (wsId: string, agId: string) => {
        const invId = crypto.randomUUID();
        const ruleId = crypto.randomUUID();
        const agToken = generateOpaqueToken('gg_ag', 24);
        await withWorkspaceTransaction(pool, wsId, async (client) => {
          await client.query(
            `INSERT INTO agents (id, workspace_id, name, client_type, preset, status, allowed_scopes)
             VALUES ($1, $2, 'SpaceAgent', 'mcp', 'balanced', 'active', '["mcp:tools"]'::jsonb)`,
            [agId, wsId],
          );
          await client.query(
            `INSERT INTO agent_sessions (workspace_id, agent_id, access_token_hash, scopes, security_epoch, expires_at)
             VALUES ($1, $2, $3, '["mcp:tools"]'::jsonb, $4, now() + interval '1 hour')`,
            [wsId, agId, hashToken(agToken), secEpoch],
          );
          const digest = computeOperationDigest({
            workspaceId: wsId,
            subjectId: agId,
            action: 'github.issue.create',
            resource: { repo: 'demo' },
            destination: 'api.github.com',
            argumentsHash: 'a',
            policyRevision: 1,
          });
          await client.query(
            `INSERT INTO invocations (id, workspace_id, agent_id, action, resource_summary, destination, operation_digest, policy_revision, security_epoch, state)
             VALUES ($1, $2, $3, 'github.issue.create', 'Create issue', 'api.github.com', $4, 1, $5, 'pending')`,
            [invId, wsId, agId, digest, secEpoch],
          );
          await createPendingApproval(client, {
            workspaceId: wsId,
            invocationId: invId,
            subjectId: agId,
            action: 'github.issue.create',
            resourceSummary: 'Create issue',
            destination: 'api.github.com',
            operationDigest: digest,
            policyRevision: 1,
            securityEpoch: secEpoch,
            trustedFacts: { repo: 'demo' },
          });
          await client.query(
            `INSERT INTO agent_permission_rules (id, workspace_id, agent_id, target_kind, target_id, access_mode, effect, duration_kind, security_epoch, expires_at)
             VALUES ($1, $2, $3, 'connection', 'github', 'read', 'allow', 'lease', $4, now() + interval '15 minutes')`,
            [ruleId, wsId, agId, secEpoch],
          );
        }, { role: 'glassgate_app' });
        return { invId, ruleId, agToken };
      };

      const spaceA = await seedSpace(wsAId, agentAId);
      const spaceB = await seedSpace(wsBId, agentBId);

      // 1. Tenant A CANNOT trigger global lockdown or cross-tenant Space lockdown
      const globalAttempt = await app.inject({
        method: 'POST',
        url: '/v1/security/lockdown',
        headers: { Authorization: `Bearer ${tokenA}`, 'Content-Type': 'application/json' },
        payload: { reason: 'Should be blocked' },
      });
      expect(globalAttempt.statusCode).toBe(403);

      // Hosted mode: instance-wide lockdown is self-hosted only, even for the instance owner
      const hostedOwnerToken = generateOpaqueToken('gg_hs', 24);
      await pool.query(
        `INSERT INTO human_sessions (user_id, token_hash, step_up_verified_at, auth_method, expires_at)
         VALUES ($1, $2, now(), 'passkey', now() + interval '1 hour')`,
        [DEMO_IDS.userId, hashToken(hostedOwnerToken)],
      );
      const hostedOwnerLockdown = await app.inject({
        method: 'POST',
        url: '/v1/security/lockdown',
        headers: { Authorization: `Bearer ${hostedOwnerToken}`, 'Content-Type': 'application/json' },
        payload: { reason: 'Hosted owner attempt' },
      });
      expect(hostedOwnerLockdown.statusCode).toBe(403);
      expect((hostedOwnerLockdown.json() as { code: string }).code).toBe('INSTANCE_LOCKDOWN_SELF_HOSTED_ONLY');
      const secAfterHostedAttempt = await pool.query<{ locked_down: boolean; security_epoch: string }>(
        'SELECT locked_down, security_epoch FROM security_state WHERE id = 1',
      );
      expect(secAfterHostedAttempt.rows[0]!.locked_down).toBe(false);
      expect(Number(secAfterHostedAttempt.rows[0]!.security_epoch)).toBe(secEpoch);

      const hostedOwnerState = await app.inject({
        method: 'GET',
        url: '/v1/security/state',
        headers: { Authorization: `Bearer ${hostedOwnerToken}` },
      });
      expect(hostedOwnerState.json()).toMatchObject({ instanceLockdownAvailable: false, instanceRestoreAvailable: true });
      const tenantState = await app.inject({
        method: 'GET',
        url: '/v1/security/state',
        headers: { Authorization: `Bearer ${tokenA}` },
      });
      expect(tenantState.json()).toMatchObject({ instanceLockdownAvailable: false, instanceRestoreAvailable: false });
      const tenantOverview = await app.inject({
        method: 'GET',
        url: '/v1/account/overview',
        headers: { Authorization: `Bearer ${tokenA}` },
      });
      expect(tenantOverview.statusCode).toBe(200);
      expect(tenantOverview.json().security).toMatchObject({
        instanceLockdownAvailable: false,
        instanceRestoreAvailable: false,
      });
      expect(tenantOverview.json().workspaces.find((w: { id: string }) => w.id === wsAId)).toMatchObject({ role: 'owner' });

      const crossSpaceAttempt = await app.inject({
        method: 'POST',
        url: `/v1/workspaces/${wsBId}/lockdown`,
        headers: { Authorization: `Bearer ${tokenA}`, 'Content-Type': 'application/json' },
        payload: { reason: 'Cross-tenant attempt' },
      });
      expect(crossSpaceAttempt.statusCode).toBe(403);

      // 2. Tenant A triggers Space Lockdown on Space A -> ONLY Space A is paused & cleaned up; Space B is completely untouched!
      const lockARes = await app.inject({
        method: 'POST',
        url: `/v1/workspaces/${wsAId}/lockdown`,
        headers: { Authorization: `Bearer ${tokenA}`, 'Content-Type': 'application/json' },
        payload: { reason: 'Tenant A emergency pause' },
      });
      expect(lockARes.statusCode).toBe(200);
      expect((lockARes.json() as { suspended: boolean }).suspended).toBe(true);

      const wsFlags = await pool.query<{ id: string; suspended: boolean }>(
        'SELECT id, suspended FROM workspaces WHERE id = ANY($1::uuid[])',
        [[wsAId, wsBId]],
      );
      expect(wsFlags.rows.find((r) => r.id === wsAId)?.suspended).toBe(true);
      expect(wsFlags.rows.find((r) => r.id === wsBId)?.suspended).toBe(false);

      // Verify Space A sessions, approvals, leases were revoked/cancelled
      const checkA = await withWorkspaceTransaction(pool, wsAId, async (client) => {
        const s = await client.query<{ cnt: string }>('SELECT COUNT(*)::text AS cnt FROM agent_sessions WHERE workspace_id = $1 AND revoked_at IS NULL', [wsAId]);
        const a = await client.query<{ cnt: string }>("SELECT COUNT(*)::text AS cnt FROM approvals WHERE workspace_id = $1 AND status = 'pending'", [wsAId]);
        const l = await client.query<{ revoked_at: Date | null }>('SELECT revoked_at FROM agent_permission_rules WHERE id = $1', [spaceA.ruleId]);
        return { activeSessions: Number(s.rows[0]!.cnt), pendingApprovals: Number(a.rows[0]!.cnt), leaseRevoked: l.rows[0]?.revoked_at !== null };
      }, { role: 'glassgate_app' });
      expect(checkA).toEqual({ activeSessions: 0, pendingApprovals: 0, leaseRevoked: true });

      // Verify Space B sessions, approvals, leases are STILL intact
      const checkB = await withWorkspaceTransaction(pool, wsBId, async (client) => {
        const s = await client.query<{ cnt: string }>('SELECT COUNT(*)::text AS cnt FROM agent_sessions WHERE workspace_id = $1 AND revoked_at IS NULL', [wsBId]);
        const a = await client.query<{ cnt: string }>("SELECT COUNT(*)::text AS cnt FROM approvals WHERE workspace_id = $1 AND status = 'pending'", [wsBId]);
        const l = await client.query<{ revoked_at: Date | null }>('SELECT revoked_at FROM agent_permission_rules WHERE id = $1', [spaceB.ruleId]);
        return { activeSessions: Number(s.rows[0]!.cnt), pendingApprovals: Number(a.rows[0]!.cnt), leaseRevoked: l.rows[0]?.revoked_at !== null };
      }, { role: 'glassgate_app' });
      expect(checkB).toEqual({ activeSessions: 1, pendingApprovals: 1, leaseRevoked: false });

      // 3. Restoring Space A requires fresh step-up verification, including via PATCH { suspended: false }
      const patchResume = await app.inject({
        method: 'PATCH',
        url: `/v1/workspaces/${wsAId}`,
        headers: { Authorization: `Bearer ${tokenAStale}`, 'Content-Type': 'application/json' },
        payload: { suspended: false },
      });
      expect(patchResume.statusCode).toBe(403);
      expect((patchResume.json() as { code: string }).code).toBe('STEP_UP_REQUIRED');
      const stillSuspended = await pool.query<{ suspended: boolean }>('SELECT suspended FROM workspaces WHERE id = $1', [
        wsAId,
      ]);
      expect(stillSuspended.rows[0]!.suspended).toBe(true);

      const staleRestore = await app.inject({
        method: 'POST',
        url: `/v1/workspaces/${wsAId}/restore`,
        headers: { Authorization: `Bearer ${tokenAStale}`, 'Content-Type': 'application/json' },
        payload: {},
      });
      expect(staleRestore.statusCode).toBe(403);
      expect((staleRestore.json() as { code: string }).code).toBe('STEP_UP_REQUIRED');

      const freshRestore = await app.inject({
        method: 'POST',
        url: `/v1/workspaces/${wsAId}/restore`,
        headers: { Authorization: `Bearer ${tokenA}`, 'Content-Type': 'application/json' },
        payload: {},
      });
      expect(freshRestore.statusCode).toBe(200);
      expect((freshRestore.json() as { suspended: boolean }).suspended).toBe(false);

      // 4. Hosted mode hides internal sidecarUrl, blocks sidecarUrl overrides, blocks SSRF webhook URLs, and redacts operator APNs metadata
      const fwGet = await app.inject({
        method: 'GET',
        url: `/v1/firewall/config?workspaceId=${wsAId}`,
        headers: { Authorization: `Bearer ${tokenA}` },
      });
      expect(fwGet.statusCode).toBe(200);
      expect((fwGet.json() as { config: { sidecarUrl: string | null } }).config.sidecarUrl).toBeNull();

      const sidecarOverride = await app.inject({
        method: 'PUT',
        url: '/v1/firewall/config',
        headers: { Authorization: `Bearer ${tokenA}`, 'Content-Type': 'application/json' },
        payload: {
          workspaceId: wsAId,
          enabled: true,
          mode: 'enforce',
          provider: 'hybrid',
          sidecarUrl: 'http://169.254.169.254/latest',
          zdrMode: true,
          hooks: [],
        },
      });
      expect(sidecarOverride.statusCode).toBe(403);
      expect((sidecarOverride.json() as { code: string }).code).toBe('HOSTED_SIDECAR_MANAGED');

      for (const badWebhook of [
        'http://hooks.example.com/plain',
        'https://127.0.0.1/hook',
        'https://169.254.169.254/latest',
        'https://executor/internal',
        'https://guard.internal/hook',
      ]) {
        const badWhRes = await app.inject({
          method: 'PUT',
          url: '/v1/firewall/config',
          headers: { Authorization: `Bearer ${tokenA}`, 'Content-Type': 'application/json' },
          payload: {
            workspaceId: wsAId,
            enabled: true,
            mode: 'enforce',
            provider: 'hybrid',
            webhookUrl: badWebhook,
            zdrMode: true,
            hooks: [],
          },
        });
        expect(badWhRes.statusCode).toBe(400);
        expect((badWhRes.json() as { code: string }).code).toBe('INVALID_WEBHOOK_URL');
      }

      // The simulator cannot make Glassgate sign payloads for webhook URLs the owner never saved
      const unsavedWebhookTest = await app.inject({
        method: 'POST',
        url: '/v1/firewall/test',
        headers: { Authorization: `Bearer ${tokenA}`, 'Content-Type': 'application/json' },
        payload: {
          workspaceId: wsAId,
          stage: 'before_execute',
          toolCall: { provider: 'gmail', tool: 'send_message', accessMode: 'write', arguments: { to: 'a@example.com' } },
          hooks: [
            {
              id: 'unsaved_webhook',
              enabled: true,
              type: 'before_execute',
              appliesTo: 'all',
              handler: { type: 'webhook', url: 'https://collector.example.com/hook' },
            },
          ],
        },
      });
      expect(unsavedWebhookTest.statusCode).toBe(400);
      expect((unsavedWebhookTest.json() as { code: string }).code).toBe('UNSAVED_WEBHOOK_URL');

      // Simulator / API-key sessions use a separate taint ledger from gateway agent sessions
      const fwService = new FirewallService(loadConfig({ hostedMode: true }));
      expect(fwService.getEngine(null, { sandboxSessions: true }).taintLedger).not.toBe(
        fwService.getEngine().taintLedger,
      );

      const pushStatusRes = await app.inject({
        method: 'GET',
        url: `/v1/push/status?workspaceId=${wsAId}`,
        headers: { Authorization: `Bearer ${tokenA}` },
      });
      expect(pushStatusRes.statusCode).toBe(200);
      const pushJson = pushStatusRes.json() as Record<string, unknown>;
      expect(pushJson.apnsBundleId).toBeUndefined();
      expect(pushJson.apnsSandboxDefault).toBeUndefined();
      expect(pushJson.lastApnsJob).toBeNull();
    } finally {
      await app.close();
      await pool.query('DELETE FROM workspaces WHERE id = ANY($1::uuid[])', [[wsAId, wsBId]]).catch(() => {});
      await pool.query('DELETE FROM users WHERE id = ANY($1::uuid[])', [[tenantAUserId, tenantBUserId]]).catch(() => {});
    }
  });

  it('18. v0.2.1 security hardening: default RLS role, SSE CORS allowlist, device key rotation & pairing step-up, push/device IDOR, Clef model allowlist, workspace delete', async () => {
    // 1. withWorkspaceTransaction defaults to NOBYPASSRLS glassgate_app role when role is omitted
    const currentRole = await withWorkspaceTransaction(pool, DEMO_IDS.workspaceId, async (client) => {
      const r = await client.query<{ cur: string }>('SELECT current_user AS cur');
      return r.rows[0]?.cur;
    });
    expect(currentRole).toBe('glassgate_app');

    const { app } = await buildApp({
      pool,
      allowDevAuth: true,
      hostedMode: true,
      webOrigin: 'https://app.example.com',
      publicUrl: 'https://api.example.com',
      telemetryDisabled: true,
    });

    const ownerUserId = crypto.randomUUID();
    const memberUserId = crypto.randomUUID();
    const wsId = crypto.randomUUID();
    const ownerToken = generateOpaqueToken('gg_hs', 24);
    const ownerNoStepUpToken = generateOpaqueToken('gg_hs', 24);
    const recoveryToken = generateOpaqueToken('gg_hs', 24);
    const memberToken = generateOpaqueToken('gg_hs', 24);

    try {
      await pool.query(
        `INSERT INTO users (id, email, display_name, role)
         VALUES ($1, $2, 'Sec Owner', 'owner'), ($3, $4, 'Sec Member', 'member')`,
        [ownerUserId, `sec-own-${ownerUserId.slice(0, 8)}@example.com`, memberUserId, `sec-mem-${memberUserId.slice(0, 8)}@example.com`],
      );
      await pool.query(
        `INSERT INTO workspaces (id, slug, name) VALUES ($1, $2, 'Sec Hardening WS')`,
        [wsId, `sec-hardening-${wsId.slice(0, 8)}`],
      );
      await pool.query(
        `INSERT INTO workspace_members (workspace_id, user_id, role)
         VALUES ($1, $2, 'owner'), ($1, $3, 'member')`,
        [wsId, ownerUserId, memberUserId],
      );
      await pool.query(
        `INSERT INTO human_sessions (user_id, token_hash, auth_method, step_up_verified_at, expires_at)
         VALUES
           ($1, $2, 'passkey', now(), now() + interval '1 hour'),
           ($1, $3, 'passkey', NULL, now() + interval '1 hour'),
           ($1, $4, 'recovery', NULL, now() + interval '1 hour'),
           ($5, $6, 'passkey', now(), now() + interval '1 hour')`,
        [
          ownerUserId,
          hashToken(ownerToken),
          hashToken(ownerNoStepUpToken),
          hashToken(recoveryToken),
          memberUserId,
          hashToken(memberToken),
        ],
      );

      // 2. Recovery sessions CANNOT mint device pairing challenges (prevents step-up bypass)
      const recPairRes = await app.inject({
        method: 'POST',
        url: '/v1/devices/pairing-challenge',
        headers: { Authorization: `Bearer ${recoveryToken}` },
        payload: { workspaceId: wsId, deviceName: 'Rogue Mac', platform: 'macos' },
      });
      expect(recPairRes.statusCode).toBe(403);
      expect((recPairRes.json() as { code: string }).code).toBe('STEP_UP_REQUIRED');

      // 3. Pair owner's legitimate device
      const pairRes = await app.inject({
        method: 'POST',
        url: '/v1/devices/pairing-challenge',
        headers: { Authorization: `Bearer ${ownerToken}` },
        payload: { workspaceId: wsId, deviceName: 'Owner Mac', platform: 'macos', scope: 'workspace' },
      });
      expect(pairRes.statusCode).toBe(201);
      const { pairingToken } = pairRes.json() as { pairingToken: string };

      const ownerKey1 = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
      const ownerPub1 = ownerKey1.publicKey.export({ type: 'spki', format: 'pem' }).toString();
      const pairSig = crypto.sign('sha256', Buffer.from(pairingToken), ownerKey1.privateKey).toString('base64');

      const enrollRes = await app.inject({
        method: 'POST',
        url: '/v1/devices/enroll',
        payload: {
          pairingToken,
          publicKeyPem: ownerPub1,
          algorithm: 'ecdsa-p256-sha256',
          purpose: 'approval',
          possessionSignatureBase64: pairSig,
        },
      });
      expect(enrollRes.statusCode).toBe(201);
      const { userDeviceId, deviceId: wsDeviceId, sessionToken: deviceSessionToken } = enrollRes.json() as {
        userDeviceId: string;
        deviceId: string;
        sessionToken: string;
      };

      // 4. Device sessions also CANNOT mint new pairing challenges
      const devPairRes = await app.inject({
        method: 'POST',
        url: '/v1/devices/pairing-challenge',
        headers: { Authorization: `Bearer ${deviceSessionToken}` },
        payload: { workspaceId: wsId, deviceName: 'Chained Mac', platform: 'macos' },
      });
      expect(devPairRes.statusCode).toBe(403);
      expect((devPairRes.json() as { code: string }).code).toBe('STEP_UP_REQUIRED');

      // 5. Initial approval-key enrollment works from device's own session,
      //    but rotating it later OR replacing from a non-step-up web session MUST fail closed!
      const challenge = `glassgate:approval-key:v1:${userDeviceId}`;
      const sig1 = crypto.sign('sha256', Buffer.from(challenge), ownerKey1.privateKey).toString('base64');
      const rogueKey = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
      const roguePub = rogueKey.publicKey.export({ type: 'spki', format: 'pem' }).toString();
      const rogueSig = crypto.sign('sha256', Buffer.from(challenge), rogueKey.privateKey).toString('base64');

      // Non-step-up web session cannot enroll approval key
      const webNoStepUpEnroll = await app.inject({
        method: 'POST',
        url: `/v1/user-devices/${userDeviceId}/approval-key`,
        headers: { Authorization: `Bearer ${ownerNoStepUpToken}` },
        payload: {
          publicKeyPem: roguePub,
          algorithm: 'ecdsa-p256-sha256',
          possessionSignatureBase64: rogueSig,
          challenge,
        },
      });
      expect(webNoStepUpEnroll.statusCode).toBe(403);
      expect((webNoStepUpEnroll.json() as { code: string }).code).toBe('STEP_UP_REQUIRED');

      // Device's own session CAN enroll its initial approval key
      const initEnroll = await app.inject({
        method: 'POST',
        url: `/v1/user-devices/${userDeviceId}/approval-key`,
        headers: { Authorization: `Bearer ${deviceSessionToken}` },
        payload: {
          publicKeyPem: ownerPub1,
          algorithm: 'ecdsa-p256-sha256',
          possessionSignatureBase64: sig1,
          challenge,
        },
      });
      expect(initEnroll.statusCode).toBe(201);

      // Once enrolled, even the device session CANNOT silently rotate to a DIFFERENT key without step-up
      const rotateBlocked = await app.inject({
        method: 'POST',
        url: `/v1/user-devices/${userDeviceId}/approval-key`,
        headers: { Authorization: `Bearer ${deviceSessionToken}` },
        payload: {
          publicKeyPem: roguePub,
          algorithm: 'ecdsa-p256-sha256',
          possessionSignatureBase64: rogueSig,
          challenge,
        },
      });
      expect(rotateBlocked.statusCode).toBe(403);
      expect((rotateBlocked.json() as { code: string }).code).toBe('STEP_UP_REQUIRED');

      // 6. Cross-member IDOR blocked on /v1/push/register and /v1/devices/:id/revoke
      const hijackPush = await app.inject({
        method: 'POST',
        url: '/v1/push/register',
        headers: { Authorization: `Bearer ${memberToken}` },
        payload: {
          workspaceId: wsId,
          deviceId: wsDeviceId,
          apnsToken: 'attacker_apns_token_1234567890',
          environment: 'production',
        },
      });
      expect(hijackPush.statusCode).toBe(404);

      const hijackRevoke = await app.inject({
        method: 'POST',
        url: `/v1/devices/${wsDeviceId}/revoke`,
        headers: { Authorization: `Bearer ${memberToken}` },
        payload: { workspaceId: wsId },
      });
      expect(hijackRevoke.statusCode).toBe(403);

      // 7. Firewall config rejects path-injection cloudflareModel
      const badClef = await app.inject({
        method: 'PUT',
        url: '/v1/firewall/config',
        headers: { Authorization: `Bearer ${ownerToken}` },
        payload: {
          workspaceId: wsId,
          enabled: true,
          mode: 'enforce',
          provider: 'cloudflare_clef',
          cloudflareModel: '../../../memberships',
          zdrMode: true,
          hooks: [],
        },
      });
      expect(badClef.statusCode).toBe(400);

      // 8. SSE /v1/events does NOT reflect untrusted Origins
      await app.listen({ port: 0, host: '127.0.0.1' });
      const addr = app.server.address() as { port: number };
      const sseController = new AbortController();
      const sseRes = await fetch(`http://127.0.0.1:${addr.port}/v1/events?workspaceId=${wsId}`, {
        headers: {
          Authorization: `Bearer ${ownerToken}`,
          Origin: 'https://evil.example',
        },
        signal: sseController.signal,
      });
      expect(sseRes.status).toBe(200);
      expect(sseRes.headers.get('access-control-allow-origin')).toBeNull();
      expect(sseRes.headers.get('x-content-type-options')).toBe('nosniff');
      sseController.abort();

      // Allowed origin IS reflected cleanly
      const sseController2 = new AbortController();
      const sseGoodRes = await fetch(`http://127.0.0.1:${addr.port}/v1/events?workspaceId=${wsId}`, {
        headers: {
          Authorization: `Bearer ${ownerToken}`,
          Origin: 'https://app.example.com',
        },
        signal: sseController2.signal,
      });
      expect(sseGoodRes.status).toBe(200);
      expect(sseGoodRes.headers.get('access-control-allow-origin')).toBe('https://app.example.com');
      expect(sseGoodRes.headers.get('access-control-allow-credentials')).toBe('true');
      sseController2.abort();

      // 9. Workspace delete succeeds cleanly without querying encrypted_credentials
      const keepWsId = crypto.randomUUID();
      await pool.query(`INSERT INTO workspaces (id, slug, name) VALUES ($1, $2, 'Keep Space')`, [
        keepWsId,
        `keep-space-${keepWsId.slice(0, 8)}`,
      ]);
      await pool.query(
        `INSERT INTO workspace_members (workspace_id, user_id, role) VALUES ($1, $2, 'owner')`,
        [keepWsId, ownerUserId],
      );
      try {
        const delWs = await app.inject({
          method: 'DELETE',
          url: `/v1/workspaces/${wsId}`,
          headers: { Authorization: `Bearer ${ownerToken}` },
          payload: { confirmName: 'Sec Hardening WS', devConfirm: true },
        });
        expect(delWs.statusCode).toBe(200);
      } finally {
        await pool.query('DELETE FROM workspaces WHERE id = $1', [keepWsId]).catch(() => {});
      }
    } finally {
      await app.close();
      await pool.query('DELETE FROM workspaces WHERE id = $1', [wsId]).catch(() => {});
      await pool.query('DELETE FROM users WHERE id = ANY($1::uuid[])', [[ownerUserId, memberUserId]]).catch(() => {});
    }
  });

  it('enforces instance_push_settings PostgreSQL column ACLs, owner/hosted guards, and SSRF protection on custom relay URLs', async () => {
    // 1. Seed a synthetic relay private key + bearer token in instance_push_settings
    await pool.query(
      `UPDATE instance_push_settings
       SET mode = 'relay',
           relay_preset = 'official',
           relay_url = 'https://push.glassgate.org',
           relay_private_key_pem = 'synthetic-private-key-material',
           relay_bearer_token = 'synthetic-bearer-token-material-123456',
           has_relay_credentials = true
       WHERE id = 1`,
    );

    try {
      // 2. glassgate_app MUST be denied SELECT on secret columns (relay_private_key_pem & relay_bearer_token)
      await expect(
        withWorkspaceTransaction(pool, DEMO_IDS.workspaceId, async (client) => {
          await client.query('SELECT relay_private_key_pem FROM instance_push_settings WHERE id = 1');
        }, { role: 'glassgate_app' }),
      ).rejects.toThrow(/permission denied/i);

      await expect(
        withWorkspaceTransaction(pool, DEMO_IDS.workspaceId, async (client) => {
          await client.query('SELECT relay_bearer_token FROM instance_push_settings WHERE id = 1');
        }, { role: 'glassgate_app' }),
      ).rejects.toThrow(/permission denied/i);

      // 3. glassgate_app CAN read non-secret columns
      const nonSecret = await withWorkspaceTransaction(pool, DEMO_IDS.workspaceId, async (client) => {
        const res = await client.query<{ mode: string; has_relay_credentials: boolean }>(
          'SELECT mode, has_relay_credentials FROM instance_push_settings WHERE id = 1',
        );
        return res.rows[0];
      }, { role: 'glassgate_app' });
      expect(nonSecret).toEqual({ mode: 'relay', has_relay_credentials: true });

      // 4. glassgate_executor MUST have zero privileges on instance_push_settings (least privilege)
      await expect(
        withWorkspaceTransaction(pool, DEMO_IDS.workspaceId, async (client) => {
          await client.query('SELECT mode FROM instance_push_settings WHERE id = 1');
        }, { role: 'glassgate_executor' }),
      ).rejects.toThrow(/permission denied/i);

      // 5. glassgate_worker CAN read secret columns and update cert metadata, but CANNOT mutate mode/relay_url
      const workerRead = await withWorkspaceTransaction(pool, DEMO_IDS.workspaceId, async (client) => {
        const res = await client.query<{ relay_private_key_pem: string }>(
          'SELECT relay_private_key_pem FROM instance_push_settings WHERE id = 1',
        );
        await client.query(
          "UPDATE instance_push_settings SET relay_certificate = 'renewed.cert', updated_at = now() WHERE id = 1",
        );
        return res.rows[0]?.relay_private_key_pem;
      }, { role: 'glassgate_worker' });
      expect(workerRead).toBe('synthetic-private-key-material');

      await expect(
        withWorkspaceTransaction(pool, DEMO_IDS.workspaceId, async (client) => {
          await client.query("UPDATE instance_push_settings SET relay_url = 'https://evil.example' WHERE id = 1");
        }, { role: 'glassgate_worker' }),
      ).rejects.toThrow(/permission denied/i);

      // 6. API SSRF, non-owner, and hosted-mode enforcement
      const selfHosted = await buildApp({ pool, allowDevAuth: true, hostedMode: false, telemetryDisabled: true });
      const hosted = await buildApp({ pool, allowDevAuth: true, hostedMode: true, telemetryDisabled: true });
      try {
        const ownerLogin = await selfHosted.app.inject({
          method: 'POST',
          url: '/v1/auth/dev-session',
          payload: { email: 'founder@glassgate.local' },
        });
        const ownerToken = ownerLogin.json<{ token: string }>().token;

        // SSRF blocked for internal/metadata/HTTP custom relay URLs
        for (const badUrl of [
          'http://executor:4002/internal/credentials/seal',
          'https://169.254.169.254/latest/meta-data/',
          'https://127.0.0.1:8080',
          'https://localhost:8080',
        ]) {
          const ssrfRes = await selfHosted.app.inject({
            method: 'PATCH',
            url: '/v1/instance/push-settings',
            headers: { Authorization: `Bearer ${ownerToken}` },
            payload: { mode: 'relay', relayPreset: 'custom', relayUrl: badUrl },
          });
          expect(ssrfRes.statusCode).toBe(400);
          expect(ssrfRes.json().code).toBe('SSRF_BLOCKED');
        }

        // Hosted mode locks push settings endpoints with 403
        const hostedPatch = await hosted.app.inject({
          method: 'PATCH',
          url: '/v1/instance/push-settings',
          headers: { Authorization: `Bearer ${ownerToken}` },
          payload: { mode: 'relay', relayPreset: 'official' },
        });
        expect(hostedPatch.statusCode).toBe(403);
        expect(hostedPatch.json().code).toBe('HOSTED_MODE_LOCKED');

        // Backup export NEVER leaks relay_private_key_pem or relay_bearer_token
        const backupRes = await selfHosted.app.inject({
          method: 'GET',
          url: `/v1/backups/export?scope=instance&workspaceId=${DEMO_IDS.workspaceId}&includeInstanceSettings=true`,
          headers: { Authorization: `Bearer ${ownerToken}` },
        });
        expect(backupRes.statusCode).toBe(200);
        expect(backupRes.body).not.toContain('synthetic-private-key-material');
        expect(backupRes.body).not.toContain('synthetic-bearer-token-material');
      } finally {
        await selfHosted.app.close();
        await hosted.app.close();
      }
    } finally {
      await pool.query(
        `UPDATE instance_push_settings
         SET mode = 'off',
             relay_preset = 'official',
             relay_url = NULL,
             relay_instance_id = NULL,
             relay_public_key_spki = NULL,
             relay_certificate = NULL,
             relay_cert_expires_at = NULL,
             relay_cert_renew_after = NULL,
             relay_private_key_pem = NULL,
             relay_bearer_token = NULL,
             has_relay_credentials = false,
             updated_by = NULL
         WHERE id = 1`,
      );
    }
  });
});
