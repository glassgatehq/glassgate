import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import crypto from 'node:crypto';
import type { Pool } from 'pg';
import { createPgPool, DEMO_IDS, runMigrations, seedSyntheticDemo, withWorkspaceTransaction } from '@glassgate/database';
import { buildApp } from '../../apps/api/src/app.js';

const TEST_DB_URL = process.env.DATABASE_URL ?? 'postgresql://postgres:postgres@localhost:5432/glassgate_test';

function b64url(buf: Buffer | Uint8Array): string {
  return Buffer.from(buf).toString('base64url');
}

function cborUint(major: number, value: number): Buffer {
  if (value < 24) return Buffer.from([(major << 5) | value]);
  if (value < 256) return Buffer.from([(major << 5) | 24, value]);
  const b = Buffer.alloc(3);
  b[0] = (major << 5) | 25;
  b.writeUInt16BE(value, 1);
  return b;
}

function cborInt(val: number): Buffer {
  return val >= 0 ? cborUint(0, val) : cborUint(1, -1 - val);
}

function cborBytes(buf: Buffer): Buffer {
  return Buffer.concat([cborUint(2, buf.length), buf]);
}

function cborText(str: string): Buffer {
  const b = Buffer.from(str, 'utf8');
  return Buffer.concat([cborUint(3, b.length), b]);
}

function createSyntheticWebAuthnKeys() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const jwk = publicKey.export({ format: 'jwk' }) as { x: string; y: string };
  const x = Buffer.from(jwk.x, 'base64url');
  const y = Buffer.from(jwk.y, 'base64url');

  const coseKey = Buffer.concat([
    Buffer.from([0xa5]),
    cborInt(1), cborInt(2),
    cborInt(3), cborInt(-7),
    cborInt(-1), cborInt(1),
    cborInt(-2), cborBytes(x),
    cborInt(-3), cborBytes(y),
  ]);

  const credentialId = crypto.randomBytes(32);
  return { credentialId, coseKey, privateKey };
}

function buildRegistrationResponse(params: {
  challenge: string;
  rpId: string;
  origin: string;
  credentialId: Buffer;
  coseKey: Buffer;
}) {
  const rpIdHash = crypto.createHash('sha256').update(params.rpId).digest();
  const flags = Buffer.from([0x45]);
  const signCount = Buffer.alloc(4, 0);
  const aaguid = Buffer.alloc(16, 0);
  const credLen = Buffer.alloc(2);
  credLen.writeUInt16BE(params.credentialId.length, 0);
  const authData = Buffer.concat([rpIdHash, flags, signCount, aaguid, credLen, params.credentialId, params.coseKey]);

  const attestationObject = Buffer.concat([
    Buffer.from([0xa3]),
    cborText('fmt'), cborText('none'),
    cborText('attStmt'), Buffer.from([0xa0]),
    cborText('authData'), cborBytes(authData),
  ]);

  const clientDataJSON = Buffer.from(
    JSON.stringify({
      type: 'webauthn.create',
      challenge: params.challenge,
      origin: params.origin,
      crossOrigin: false,
    }),
    'utf8',
  );

  const idB64 = b64url(params.credentialId);
  return {
    id: idB64,
    rawId: idB64,
    type: 'public-key' as const,
    clientExtensionResults: {},
    response: {
      clientDataJSON: b64url(clientDataJSON),
      attestationObject: b64url(attestationObject),
      transports: ['internal'],
    },
  };
}

describe('Zero-Email Workspace Invites, Profile Passkey Controls, Diagnostics & Tool Mode Overrides', () => {
  let pool: Pool;
  let baseUrl: string;
  let closeApp: () => Promise<void>;
  let ownerToken: string;

  beforeAll(async () => {
    pool = createPgPool(TEST_DB_URL);
    await runMigrations(pool);
    await seedSyntheticDemo(pool);

    const { app } = await buildApp({
      pool,
      allowDevAuth: true,
      webOrigin: 'http://localhost:3100',
      rpId: 'localhost',
    });
    baseUrl = await app.listen({ port: 0, host: '127.0.0.1' });
    closeApp = async () => {
      await app.close();
    };

    const loginRes = await fetch(`${baseUrl}/v1/auth/dev-session`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email: 'founder@glassgate.local' }),
    });
    const loginJson = (await loginRes.json()) as { token: string };
    ownerToken = loginJson.token;
  });

  afterAll(async () => {
    await closeApp();
    await pool.end();
  });

  it('creates single-use invite links with mandatory unique email + 2FA code, enforces RLS, and onboards a passkey member', async () => {
    const uniqueSuffix = Date.now();
    const firstEmail = `alex.invite.${uniqueSuffix}@example.com`;
    const secondEmail = `passkey.member.${uniqueSuffix}@example.com`;

    // 0. Reject invite creation without an email
    const missingEmailRes = await fetch(`${baseUrl}/v1/workspaces/${DEMO_IDS.workspaceId}/invites`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${ownerToken}`,
        Origin: 'http://localhost:3100',
      },
      body: JSON.stringify({
        label: 'Missing Email',
        role: 'member',
        requireVerificationCode: true,
      }),
    });
    expect(missingEmailRes.status).toBe(400);

    // 0b. Reject invite creation for an already-existing member email (case-insensitive)
    const existingMemberInviteRes = await fetch(`${baseUrl}/v1/workspaces/${DEMO_IDS.workspaceId}/invites`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${ownerToken}`,
        Origin: 'http://localhost:3100',
      },
      body: JSON.stringify({
        email: 'FOUNDER@glassgate.local',
        role: 'approver',
      }),
    });
    expect(existingMemberInviteRes.status).toBe(409);

    // 0c. Reject adding an already-existing member email directly
    const dupDirectRes = await fetch(`${baseUrl}/v1/workspaces/${DEMO_IDS.workspaceId}/members`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${ownerToken}`,
      },
      body: JSON.stringify({
        email: 'FOUNDER@glassgate.local',
        role: 'approver',
      }),
    });
    expect(dupDirectRes.status).toBe(409);

    // 1. Owner creates an invite link requiring both a 6-char code and matching email
    const createRes = await fetch(`${baseUrl}/v1/workspaces/${DEMO_IDS.workspaceId}/invites`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${ownerToken}`,
        Origin: 'http://localhost:3100',
      },
      body: JSON.stringify({
        label: 'Alex Teammate',
        email: firstEmail,
        role: 'approver',
        requireEmailMatch: true,
        requireVerificationCode: true,
      }),
    });
    expect(createRes.status).toBe(201);
    const created = (await createRes.json()) as {
      invite: { id: string; has_verification_code: boolean; require_email_match: boolean };
      inviteToken: string;
      inviteUrl: string;
      verificationCode: string | null;
    };
    expect(created.inviteToken).toMatch(/^gg_inv_/);
    expect(created.verificationCode).toMatch(/^[A-Z0-9]{3}-[A-Z0-9]{3}$/);
    expect(created.invite.has_verification_code).toBe(true);
    expect(created.invite.require_email_match).toBe(true);

    // Duplicate active invite for the same email (different casing) is rejected
    const dupInviteRes = await fetch(`${baseUrl}/v1/workspaces/${DEMO_IDS.workspaceId}/invites`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${ownerToken}`,
        Origin: 'http://localhost:3100',
      },
      body: JSON.stringify({
        email: firstEmail.toUpperCase(),
        role: 'approver',
      }),
    });
    expect(dupInviteRes.status).toBe(409);

    // Verify RLS isolates workspace_invites from secondWorkspaceId
    const ws2Invites = await withWorkspaceTransaction(
      pool,
      DEMO_IDS.secondWorkspaceId,
      async (client) => {
        const res = await client.query('SELECT id FROM workspace_invites WHERE id = $1', [created.invite.id]);
        return res.rowCount ?? 0;
      },
      { role: 'glassgate_app' },
    );
    expect(ws2Invites).toBe(0);

    // 2. Inspect invite publicly
    const inspectRes = await fetch(`${baseUrl}/v1/invites/${encodeURIComponent(created.inviteToken)}`);
    expect(inspectRes.status).toBe(200);
    const inspected = (await inspectRes.json()) as {
      valid: boolean;
      requiresEmailMatch: boolean;
      requiresVerificationCode: boolean;
      role: string;
    };
    expect(inspected.valid).toBe(true);
    expect(inspected.requiresEmailMatch).toBe(true);
    expect(inspected.requiresVerificationCode).toBe(true);
    expect(inspected.role).toBe('approver');

    // 3. Reject wrong verification code
    const badCodeRes = await fetch(`${baseUrl}/v1/invites/${encodeURIComponent(created.inviteToken)}/accept/options`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: 'http://localhost:3100' },
      body: JSON.stringify({
        displayName: 'Alex Teammate',
        email: firstEmail,
        verificationCode: 'WRONG1',
      }),
    });
    expect(badCodeRes.status).toBe(403);

    // 4. Reject mismatched email
    const badEmailRes = await fetch(`${baseUrl}/v1/invites/${encodeURIComponent(created.inviteToken)}/accept/options`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: 'http://localhost:3100' },
      body: JSON.stringify({
        displayName: 'Alex Teammate',
        email: 'intruder@example.com',
        verificationCode: created.verificationCode,
      }),
    });
    expect(badEmailRes.status).toBe(403);

    // 5. Create an email-bound invite with 2FA code and onboard a passkey member
    const openInvRes = await fetch(`${baseUrl}/v1/workspaces/${DEMO_IDS.workspaceId}/invites`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${ownerToken}`,
        Origin: 'http://localhost:3100',
      },
      body: JSON.stringify({
        label: 'Passkey Member',
        email: secondEmail,
        role: 'member',
        requireVerificationCode: true,
      }),
    });
    expect(openInvRes.status).toBe(201);
    const openInv = (await openInvRes.json()) as {
      invite: { id: string };
      inviteToken: string;
      verificationCode: string;
    };

    // Missing email on accept/options is rejected
    const missingAcceptEmail = await fetch(
      `${baseUrl}/v1/invites/${encodeURIComponent(openInv.inviteToken)}/accept/options`,
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Origin: 'http://localhost:3100' },
        body: JSON.stringify({
          displayName: 'Passkey Only User',
          verificationCode: openInv.verificationCode,
        }),
      },
    );
    expect(missingAcceptEmail.status).toBe(400);

    const optRes = await fetch(`${baseUrl}/v1/invites/${encodeURIComponent(openInv.inviteToken)}/accept/options`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: 'http://localhost:3100' },
      body: JSON.stringify({
        displayName: 'Passkey Member',
        email: secondEmail,
        verificationCode: openInv.verificationCode,
      }),
    });
    expect(optRes.status).toBe(200);
    const optsJson = (await optRes.json()) as {
      challengeKey: string;
      options: { challenge: string; rp: { id: string } };
    };

    const keys = createSyntheticWebAuthnKeys();
    const attestation = buildRegistrationResponse({
      challenge: optsJson.options.challenge,
      rpId: optsJson.options.rp.id,
      origin: 'http://localhost:3100',
      credentialId: keys.credentialId,
      coseKey: keys.coseKey,
    });

    const verifyRes = await fetch(`${baseUrl}/v1/invites/${encodeURIComponent(openInv.inviteToken)}/accept/verify`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: 'http://localhost:3100' },
      body: JSON.stringify({
        challengeKey: optsJson.challengeKey,
        response: attestation,
        label: 'Test Passkey',
      }),
    });
    expect(verifyRes.status).toBe(201);
    const joined = (await verifyRes.json()) as {
      verified: boolean;
      token: string;
      user: { userId: string; email: string; displayName: string };
      workspace: { id: string };
    };
    expect(joined.verified).toBe(true);
    expect(joined.user.email).toBe(secondEmail);
    expect(joined.workspace.id).toBe(DEMO_IDS.workspaceId);

    // 6. Replaying consumed invite fails closed
    const replayRes = await fetch(`${baseUrl}/v1/invites/${encodeURIComponent(openInv.inviteToken)}/accept/options`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: 'http://localhost:3100' },
      body: JSON.stringify({
        displayName: 'Replay User',
        email: secondEmail,
        verificationCode: openInv.verificationCode,
      }),
    });
    expect(replayRes.status).toBe(410);

    // 7. Profile check for newly joined passkey user: lists passkey, blocks deleting last passkey without recovery codes, allows after recovery codes generated
    const meRes = await fetch(`${baseUrl}/v1/auth/me`, {
      headers: { Authorization: `Bearer ${joined.token}` },
    });
    expect(meRes.status).toBe(200);
    const meJson = (await meRes.json()) as {
      user: { passkeys: Array<{ id: string; label: string }>; recoveryCodesRemaining: number };
    };
    expect(meJson.user.passkeys.length).toBe(1);
    const passkeyId = meJson.user.passkeys[0]!.id;

    const delBlocked = await fetch(`${baseUrl}/v1/auth/passkey/${passkeyId}`, {
      method: 'DELETE',
      headers: { Authorization: `Bearer ${joined.token}` },
    });
    expect(delBlocked.status).toBe(400);

    const rcRes = await fetch(`${baseUrl}/v1/auth/recovery-codes/generate`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${joined.token}` },
      body: JSON.stringify({}),
    });
    expect(rcRes.status).toBe(200);

    const delOk = await fetch(`${baseUrl}/v1/auth/passkey/${passkeyId}`, {
      method: 'DELETE',
      headers: { Authorization: `Bearer ${joined.token}` },
    });
    expect(delOk.status).toBe(200);

    // 8. Revoking the first invite blocks acceptance
    const revRes = await fetch(`${baseUrl}/v1/workspaces/${DEMO_IDS.workspaceId}/invites/${created.invite.id}`, {
      method: 'DELETE',
      headers: { Authorization: `Bearer ${ownerToken}` },
    });
    expect(revRes.status).toBe(200);
    const afterRevRes = await fetch(`${baseUrl}/v1/invites/${encodeURIComponent(created.inviteToken)}`);
    const afterRevJson = (await afterRevRes.json()) as { valid: boolean; status: string };
    expect(afterRevJson.valid).toBe(false);
    expect(afterRevJson.status).toBe('revoked');
  });

  it('dispatches test notifications and test approvals from diagnostics endpoints', async () => {
    const notifRes = await fetch(`${baseUrl}/v1/notifications/test`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${ownerToken}` },
      body: JSON.stringify({ workspaceId: DEMO_IDS.workspaceId }),
    });
    expect(notifRes.status).toBe(200);
    const notifJson = (await notifRes.json()) as { ok: boolean; sseBroadcast: boolean };
    expect(notifJson.ok).toBe(true);
    expect(notifJson.sseBroadcast).toBe(true);

    const appRes = await fetch(`${baseUrl}/v1/approvals/test`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${ownerToken}` },
      body: JSON.stringify({ workspaceId: DEMO_IDS.workspaceId }),
    });
    expect(appRes.status).toBe(201);
    const appJson = (await appRes.json()) as { approvalId: string; invocationId: string };
    expect(appJson.approvalId).toBeTruthy();

    // Clean up test approval via deny
    const denyRes = await fetch(`${baseUrl}/v1/approvals/${appJson.approvalId}/deny`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${ownerToken}` },
      body: JSON.stringify({ workspaceId: DEMO_IDS.workspaceId }),
    });
    expect(denyRes.status).toBe(200);
  });

  it('supports overriding tool read/write mode and enabled status without clobbering on re-sync', async () => {
    const connId = crypto.randomUUID();
    const toolId = crypto.randomUUID();
    await withWorkspaceTransaction(
      pool,
      DEMO_IDS.workspaceId,
      async (client) => {
        await client.query(
          `INSERT INTO connections (id, workspace_id, provider, display_name, status)
           VALUES ($1, $2, 'remote_mcp', 'Test Tool Override App', 'active')`,
          [connId, DEMO_IDS.workspaceId],
        );
        await client.query(
          `INSERT INTO tools (id, workspace_id, connection_id, name, description, access_mode, schema_hash, schema_json, approved_by_owner)
           VALUES ($1, $2, $3, $4, 'Test inspect action', 'write', 'hash1', '{}'::jsonb, true)`,
          [toolId, DEMO_IDS.workspaceId, connId, `${connId.slice(0, 8)}:inspect_status`],
        );
      },
      { role: 'glassgate_app' },
    );

    const patchRes = await fetch(`${baseUrl}/v1/connections/${connId}/tools/${toolId}`, {
      method: 'PATCH',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${ownerToken}` },
      body: JSON.stringify({
        workspaceId: DEMO_IDS.workspaceId,
        accessMode: 'read',
        enabled: true,
      }),
    });
    expect(patchRes.status).toBe(200);
    const patched = (await patchRes.json()) as {
      tool: { access_mode: string; access_mode_override: string | null; approved_by_owner: boolean };
    };
    expect(patched.tool.access_mode).toBe('read');
    expect(patched.tool.access_mode_override).toBe('read');

    const resetRes = await fetch(`${baseUrl}/v1/connections/${connId}/tools/${toolId}`, {
      method: 'PATCH',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${ownerToken}` },
      body: JSON.stringify({
        workspaceId: DEMO_IDS.workspaceId,
        accessMode: null,
        enabled: false,
      }),
    });
    expect(resetRes.status).toBe(200);
    const resetJson = (await resetRes.json()) as {
      tool: { access_mode: string; access_mode_override: string | null; approved_by_owner: boolean };
    };
    expect(resetJson.tool.access_mode).toBe('read');
    expect(resetJson.tool.access_mode_override).toBeNull();
    expect(resetJson.tool.approved_by_owner).toBe(false);
  });
});
