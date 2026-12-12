import crypto from 'node:crypto';
import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import type { Pool } from 'pg';
import { createPgPool, runMigrations, seedSyntheticDemo, withWorkspaceTransaction } from '@glassgate/database';
import { generateOpaqueToken, hashToken } from '@glassgate/auth';
import { computeOperationDigest } from '@glassgate/contracts';
import { createPendingApproval, getSecurityState } from '@glassgate/approvals';
import { buildApp } from '../../apps/api/src/app.js';

const TEST_DB_URL = process.env.DATABASE_URL ?? 'postgresql://postgres:postgres@localhost:5432/glassgate_test';

describe('First-Class Account-Level Devices & Space Assignments', () => {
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
      'INSERT INTO users (email, display_name) VALUES ($1, $2) RETURNING id',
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

  async function seedApprovalInSpace(workspaceId: string, subjectId: string, suffix: string) {
    const invId = crypto.randomUUID();
    const digest = computeOperationDigest({
      workspaceId,
      subjectId,
      action: 'github.issue.create',
      resource: { repo: `glassgate/${suffix}` },
      destination: 'api.github.com',
      argumentsHash: suffix,
      policyRevision: 1,
    });
    const sec = await getSecurityState(pool);
    return withWorkspaceTransaction(pool, workspaceId, async (client) => {
      await client.query(
        `INSERT INTO invocations (id, workspace_id, action, resource_summary, destination, operation_digest, policy_revision, security_epoch, state)
         VALUES ($1,$2,'github.issue.create',$3,'api.github.com',$4,1,$5,'pending')`,
        [invId, workspaceId, `Create issue ${suffix}`, digest, sec.securityEpoch],
      );
      return createPendingApproval(client, {
        workspaceId,
        invocationId: invId,
        subjectId,
        action: 'github.issue.create',
        resourceSummary: `Create issue ${suffix}`,
        destination: 'api.github.com',
        operationDigest: digest,
        policyRevision: 1,
        securityEpoch: sec.securityEpoch,
        trustedFacts: { repo: `glassgate/${suffix}` },
      });
    });
  }

  it('pairs a device once, syncs push across Spaces, approves in any assigned Space, and fails closed when unassigned or revoked', async () => {
    const owner = await createTestUser('dev-owner');
    const other = await createTestUser('dev-other');
    const headers = { 'Content-Type': 'application/json', Authorization: `Bearer ${owner.token}` };
    const otherHeaders = { 'Content-Type': 'application/json', Authorization: `Bearer ${other.token}` };

    const ws1 = (await (
      await fetch(`${baseUrl}/v1/workspaces`, {
        method: 'POST',
        headers,
        body: JSON.stringify({ name: 'Space One', slug: `space-one-${owner.suffix}`, profile: 'work' }),
      })
    ).json()) as { id: string };

    const ws2 = (await (
      await fetch(`${baseUrl}/v1/workspaces`, {
        method: 'POST',
        headers,
        body: JSON.stringify({ name: 'Space Two', slug: `space-two-${owner.suffix}`, profile: 'personal' }),
      })
    ).json()) as { id: string };

    const otherWs = (await (
      await fetch(`${baseUrl}/v1/workspaces`, {
        method: 'POST',
        headers: otherHeaders,
        body: JSON.stringify({ name: 'Other Space', slug: `other-space-${other.suffix}`, profile: 'personal' }),
      })
    ).json()) as { id: string };

    // 1. Account-level pairing challenge (all_spaces)
    const pairResp = await fetch(`${baseUrl}/v1/devices/pairing-challenge`, {
      method: 'POST',
      headers,
      body: JSON.stringify({
        scope: 'account',
        assignMode: 'all_spaces',
        deviceName: 'Test iPhone',
        platform: 'ios',
      }),
    });
    expect(pairResp.status).toBe(201);
    const { pairingToken, webOrigin: pairWebOrigin } = (await pairResp.json()) as {
      pairingToken: string;
      webOrigin: string;
    };
    expect(pairWebOrigin).toBe('https://app.example.com');

    const kp = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
    const pubPem = kp.publicKey.export({ type: 'spki', format: 'pem' }).toString();
    const pairSig = crypto.sign('sha256', Buffer.from(pairingToken), { key: kp.privateKey, dsaEncoding: 'ieee-p1363' }).toString('base64');

    const enrollResp = await fetch(`${baseUrl}/v1/devices/enroll`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        pairingToken,
        publicKeyPem: pubPem,
        algorithm: 'ecdsa-p256-sha256',
        purpose: 'approval',
        possessionSignatureBase64: pairSig,
        capabilities: ['biometric_approval', 'apns'],
      }),
    });
    expect(enrollResp.status).toBe(201);
    const enrolled = (await enrollResp.json()) as {
      userDeviceId: string;
      sessionToken: string;
      webOrigin: string;
      assignedWorkspaces: Array<{ workspaceId: string }>;
    };
    expect(enrolled.webOrigin).toBe('https://app.example.com');
    expect(enrolled.assignedWorkspaces.map((w) => w.workspaceId)).toEqual(expect.arrayContaining([ws1.id, ws2.id]));
    expect(enrolled.assignedWorkspaces.map((w) => w.workspaceId)).not.toContain(otherWs.id);

    // 2. Register APNs push token once using userDeviceId -> synced across ws1 & ws2
    const deviceHeaders = { 'Content-Type': 'application/json', Authorization: `Bearer ${enrolled.sessionToken}` };
    const pushResp = await fetch(`${baseUrl}/v1/push/register`, {
      method: 'POST',
      headers: deviceHeaders,
      body: JSON.stringify({
        deviceId: enrolled.userDeviceId,
        apnsToken: 'a'.repeat(64),
        environment: 'sandbox',
      }),
    });
    expect(pushResp.status).toBe(200);
    const pushJson = (await pushResp.json()) as { registered: boolean; syncedSpaces: number };
    expect(pushJson.registered).toBe(true);
    expect(pushJson.syncedSpaces).toBe(2);

    // 3. Approve in ws2 using userDeviceId
    const ap2 = await seedApprovalInSpace(ws2.id, owner.userId, 'ws2-ok');
    const ch2Resp = await fetch(`${baseUrl}/v1/approvals/${ap2.approvalId}/challenge`, {
      method: 'POST',
      headers: deviceHeaders,
      body: JSON.stringify({ workspaceId: ws2.id }),
    });
    const ch2 = (await ch2Resp.json()) as { challenge: { nonce: string }; canonicalChallenge: string; revision: number };
    const sig2 = crypto.sign('sha256', Buffer.from(ch2.canonicalChallenge), { key: kp.privateKey, dsaEncoding: 'ieee-p1363' }).toString('base64');

    const app2Resp = await fetch(`${baseUrl}/v1/approvals/${ap2.approvalId}/approve`, {
      method: 'POST',
      headers: deviceHeaders,
      body: JSON.stringify({
        workspaceId: ws2.id,
        proof: {
          deviceId: enrolled.userDeviceId,
          algorithm: 'ecdsa-p256-sha256',
          signatureBase64: sig2,
          challengeNonce: ch2.challenge.nonce,
          userVerified: true,
          expectedRevision: ch2.revision,
        },
      }),
    });
    expect(app2Resp.status).toBe(200);

    // 4. Unassign from ws2 -> fail closed in ws2, still works in ws1
    const unbindResp = await fetch(`${baseUrl}/v1/user-devices/${enrolled.userDeviceId}/bindings/${ws2.id}`, {
      method: 'DELETE',
      headers: { Authorization: `Bearer ${owner.token}` },
    });
    expect(unbindResp.status).toBe(200);

    const ap2Blocked = await seedApprovalInSpace(ws2.id, owner.userId, 'ws2-blocked');
    const ch2b = (await (
      await fetch(`${baseUrl}/v1/approvals/${ap2Blocked.approvalId}/challenge`, {
        method: 'POST',
        headers: deviceHeaders,
        body: JSON.stringify({ workspaceId: ws2.id }),
      })
    ).json()) as { challenge: { nonce: string }; canonicalChallenge: string; revision: number };
    const sig2b = crypto.sign('sha256', Buffer.from(ch2b.canonicalChallenge), { key: kp.privateKey, dsaEncoding: 'ieee-p1363' }).toString('base64');

    const blockedResp = await fetch(`${baseUrl}/v1/approvals/${ap2Blocked.approvalId}/approve`, {
      method: 'POST',
      headers: deviceHeaders,
      body: JSON.stringify({
        workspaceId: ws2.id,
        proof: {
          deviceId: enrolled.userDeviceId,
          algorithm: 'ecdsa-p256-sha256',
          signatureBase64: sig2b,
          challengeNonce: ch2b.challenge.nonce,
          userVerified: true,
          expectedRevision: ch2b.revision,
        },
      }),
    });
    expect(blockedResp.status).toBe(403);

    // 5. Switch back to all_spaces -> creates ws3 -> auto-assigned with push!
    await fetch(`${baseUrl}/v1/user-devices/${enrolled.userDeviceId}`, {
      method: 'PATCH',
      headers,
      body: JSON.stringify({ assignMode: 'all_spaces' }),
    });
    const ws3 = (await (
      await fetch(`${baseUrl}/v1/workspaces`, {
        method: 'POST',
        headers,
        body: JSON.stringify({ name: 'Space Three', slug: `space-three-${owner.suffix}`, profile: 'sandbox' }),
      })
    ).json()) as { id: string };

    const udList = (await (await fetch(`${baseUrl}/v1/user-devices`, { headers })).json()) as {
      devices: Array<{ id: string; bindings: Array<{ workspace_id: string; enabled: boolean; has_push: boolean }> }>;
    };
    const devEntry = udList.devices.find((d) => d.id === enrolled.userDeviceId)!;
    const ws3Binding = devEntry.bindings.find((b) => b.workspace_id === ws3.id);
    expect(ws3Binding?.enabled).toBe(true);
    expect(ws3Binding?.has_push).toBe(true);

    // 6. Global revoke revokes across all spaces AND immediately revokes the device's session token
    const revokeResp = await fetch(`${baseUrl}/v1/user-devices/${enrolled.userDeviceId}/revoke`, {
      method: 'POST',
      headers,
      body: JSON.stringify({}),
    });
    expect(revokeResp.status).toBe(200);

    const ap1AfterRevoke = await seedApprovalInSpace(ws1.id, owner.userId, 'ws1-revoked');
    // Revoked device's sessionToken fails closed immediately with 401
    const revokedSessionCh = await fetch(`${baseUrl}/v1/approvals/${ap1AfterRevoke.approvalId}/challenge`, {
      method: 'POST',
      headers: deviceHeaders,
      body: JSON.stringify({ workspaceId: ws1.id }),
    });
    expect(revokedSessionCh.status).toBe(401);

    // Even using the owner's active browser session, submitting the revoked device's signed proof fails closed with 403
    const ch1r = (await (
      await fetch(`${baseUrl}/v1/approvals/${ap1AfterRevoke.approvalId}/challenge`, {
        method: 'POST',
        headers,
        body: JSON.stringify({ workspaceId: ws1.id }),
      })
    ).json()) as { challenge: { nonce: string }; canonicalChallenge: string; revision: number };
    const sig1r = crypto.sign('sha256', Buffer.from(ch1r.canonicalChallenge), { key: kp.privateKey, dsaEncoding: 'ieee-p1363' }).toString('base64');

    const revokedApprove = await fetch(`${baseUrl}/v1/approvals/${ap1AfterRevoke.approvalId}/approve`, {
      method: 'POST',
      headers,
      body: JSON.stringify({
        workspaceId: ws1.id,
        proof: {
          deviceId: enrolled.userDeviceId,
          algorithm: 'ecdsa-p256-sha256',
          signatureBase64: sig1r,
          challengeNonce: ch1r.challenge.nonce,
          userVerified: true,
          expectedRevision: ch1r.revision,
        },
      }),
    });
    expect(revokedApprove.status).toBe(403);
  });
});
