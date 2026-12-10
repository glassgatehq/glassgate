import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import crypto from 'node:crypto';
import type { Pool } from 'pg';
import { createPgPool, runMigrations, seedSyntheticDemo } from '@glassgate/database';
import { buildApp } from '../../apps/api/src/app.js';
import { loadConfig } from '../../apps/api/src/config.js';

const TEST_DB_URL = process.env.DATABASE_URL ?? 'postgresql://postgres:postgres@localhost:5432/glassgate_test';

function b64url(buf: Buffer | Uint8Array): string {
  return Buffer.from(buf).toString('base64url');
}

// Minimal CBOR encoder for test COSE EC2 P-256 key + WebAuthn none attestationObject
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

  // COSE Key Map: { 1: 2 (EC2), 3: -7 (ES256), -1: 1 (P-256), -2: x, -3: y }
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
  // Flags: UP (0x01) | UV (0x04) | AT (0x40) = 0x45
  const flags = Buffer.from([0x45]);
  const signCount = Buffer.alloc(4, 0);
  const aaguid = Buffer.alloc(16, 0);
  const credLen = Buffer.alloc(2);
  credLen.writeUInt16BE(params.credentialId.length, 0);
  const authData = Buffer.concat([rpIdHash, flags, signCount, aaguid, credLen, params.credentialId, params.coseKey]);

  // attestationObject CBOR map { "fmt": "none", "attStmt": {}, "authData": <bytes> }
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

function buildAuthResponse(params: {
  challenge: string;
  rpId: string;
  origin: string;
  credentialId: Buffer;
  privateKey: crypto.KeyObject;
  counter: number;
}) {
  const rpIdHash = crypto.createHash('sha256').update(params.rpId).digest();
  // Flags: UP (0x01) | UV (0x04) = 0x05
  const flags = Buffer.from([0x05]);
  const signCount = Buffer.alloc(4);
  signCount.writeUInt32BE(params.counter, 0);
  const authenticatorData = Buffer.concat([rpIdHash, flags, signCount]);

  const clientDataJSON = Buffer.from(
    JSON.stringify({
      type: 'webauthn.get',
      challenge: params.challenge,
      origin: params.origin,
      crossOrigin: false,
    }),
    'utf8',
  );
  const clientDataHash = crypto.createHash('sha256').update(clientDataJSON).digest();
  const signedBytes = Buffer.concat([authenticatorData, clientDataHash]);
  const signature = crypto.sign('sha256', signedBytes, params.privateKey);

  const idB64 = b64url(params.credentialId);
  return {
    id: idB64,
    rawId: idB64,
    type: 'public-key' as const,
    clientExtensionResults: {},
    response: {
      clientDataJSON: b64url(clientDataJSON),
      authenticatorData: b64url(authenticatorData),
      signature: b64url(signature),
    },
  };
}

describe('WebAuthn RP ID Normalization & Passkey Signup Flow', () => {
  let pool: Pool;
  let baseUrl: string;
  let closeApp: () => Promise<void>;

  beforeAll(async () => {
    pool = createPgPool(TEST_DB_URL);
    await runMigrations(pool);
    await seedSyntheticDemo(pool);

    // Intentionally pass 127.0.0.1 webOrigin & rpId to verify IP RP IDs never leak into WebAuthn options
    const { app } = await buildApp({
      pool,
      allowDevAuth: true,
      webOrigin: 'http://127.0.0.1:3100',
      rpId: '127.0.0.1',
    });
    baseUrl = await app.listen({ port: 0, host: '127.0.0.1' });
    closeApp = async () => {
      await app.close();
    };
  });

  afterAll(async () => {
    await closeApp();
    await pool.end();
  });

  it('normalizes IP RP IDs to localhost while preserving domain RP IDs', () => {
    expect(loadConfig({ webOrigin: 'http://127.0.0.1:3000', rpId: undefined }).rpId).toBe('localhost');
    expect(loadConfig({ webOrigin: 'http://[::1]:3000', rpId: undefined }).rpId).toBe('localhost');
    expect(loadConfig({ rpId: '127.0.0.1' }).rpId).toBe('localhost');
    expect(loadConfig({ webOrigin: 'https://bench.example.com', rpId: undefined }).rpId).toBe('bench.example.com');
  });

  it('rejects signup for an already registered email', async () => {
    const res = await fetch(`${baseUrl}/v1/auth/passkey/signup/options`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Origin: 'http://localhost:3100',
      },
      body: JSON.stringify({
        displayName: 'Existing Founder',
        email: 'founder@glassgate.local',
      }),
    });
    expect(res.status).toBe(409);
    const body = (await res.json()) as { code: string };
    expect(body.code).toBe('ACCOUNT_EXISTS');
  });

  it('completes passkey signup, provisions personal workspace & policies, and supports passkey login', async () => {
    const uniqueEmail = `alex-${Date.now()}@example.com`;
    const origin = 'http://localhost:3100';

    // 1. Request signup options from localhost origin even though API started with 127.0.0.1 webOrigin
    const optRes = await fetch(`${baseUrl}/v1/auth/passkey/signup/options`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Origin: origin,
      },
      body: JSON.stringify({
        displayName: 'Alex Rivera',
        email: uniqueEmail,
        workspaceName: 'Alex Studio',
      }),
    });
    expect(optRes.status).toBe(200);
    const optData = (await optRes.json()) as {
      challengeKey: string;
      options: { challenge: string; rp: { id: string; name: string } };
    };
    expect(optData.options.rp.id).toBe('localhost');

    // 2. Verify passkey attestation and create user + workspace
    const keys = createSyntheticWebAuthnKeys();
    const regPayload = buildRegistrationResponse({
      challenge: optData.options.challenge,
      rpId: optData.options.rp.id,
      origin,
      credentialId: keys.credentialId,
      coseKey: keys.coseKey,
    });

    const verifyRes = await fetch(`${baseUrl}/v1/auth/passkey/signup/verify`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Origin: origin,
      },
      body: JSON.stringify({
        challengeKey: optData.challengeKey,
        response: regPayload,
        label: 'Test Passkey',
        workspaceName: 'Alex Studio',
      }),
    });
    expect(verifyRes.status).toBe(201);
    const verifyData = (await verifyRes.json()) as {
      verified: boolean;
      token: string;
      user: { userId: string; email: string; displayName: string };
      workspace: { id: string; slug: string; name: string };
    };
    expect(verifyData.verified).toBe(true);
    expect(verifyData.token).toMatch(/^gg_hs_/);
    expect(verifyData.user.email).toBe(uniqueEmail);
    expect(verifyData.workspace.name).toBe('Alex Studio');

    // 3. Verify workspace has starter profiles and policy using the new session token
    const [wsRes, profRes, polRes] = await Promise.all([
      fetch(`${baseUrl}/v1/workspaces`, { headers: { Authorization: `Bearer ${verifyData.token}` } }),
      fetch(`${baseUrl}/v1/profiles?workspaceId=${verifyData.workspace.id}`, {
        headers: { Authorization: `Bearer ${verifyData.token}` },
      }),
      fetch(`${baseUrl}/v1/policies?workspaceId=${verifyData.workspace.id}`, {
        headers: { Authorization: `Bearer ${verifyData.token}` },
      }),
    ]);
    expect(wsRes.status).toBe(200);
    expect(profRes.status).toBe(200);
    expect(polRes.status).toBe(200);

    const wsBody = (await wsRes.json()) as { workspaces: Array<{ id: string }> };
    expect(wsBody.workspaces.map((w) => w.id)).toContain(verifyData.workspace.id);

    const profBody = (await profRes.json()) as { profiles: Array<{ name: string }> };
    expect(profBody.profiles.length).toBeGreaterThanOrEqual(2);

    const polBody = (await polRes.json()) as { policy: { rules: unknown[] } | null };
    expect(polBody.policy).not.toBeNull();
    expect(polBody.policy!.rules.length).toBeGreaterThan(0);

    // 4. Sign back in with the newly registered passkey
    const loginOptRes = await fetch(`${baseUrl}/v1/auth/passkey/login/options`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Origin: origin,
      },
      body: JSON.stringify({ email: uniqueEmail }),
    });
    expect(loginOptRes.status).toBe(200);
    const loginOpt = (await loginOptRes.json()) as {
      challengeKey: string;
      options: { challenge: string; rpId: string; allowCredentials?: Array<{ id: string }> };
    };
    expect(loginOpt.options.rpId).toBe('localhost');
    expect(loginOpt.options.allowCredentials?.map((c) => c.id)).toContain(b64url(keys.credentialId));

    const authPayload = buildAuthResponse({
      challenge: loginOpt.options.challenge,
      rpId: loginOpt.options.rpId,
      origin,
      credentialId: keys.credentialId,
      privateKey: keys.privateKey,
      counter: 1,
    });

    const loginVerifyRes = await fetch(`${baseUrl}/v1/auth/passkey/login/verify`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Origin: origin,
      },
      body: JSON.stringify({
        challengeKey: loginOpt.challengeKey,
        response: authPayload,
      }),
    });
    expect(loginVerifyRes.status).toBe(200);
    const loginVerifyData = (await loginVerifyRes.json()) as { verified: boolean; token: string };
    expect(loginVerifyData.verified).toBe(true);
    expect(loginVerifyData.token).toMatch(/^gg_hs_/);
  });

  it('allows instance owner to disable public signups and restrict to approved emails', async () => {
    const devRes = await fetch(`${baseUrl}/v1/auth/dev-session`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email: 'founder@glassgate.local' }),
    });
    expect(devRes.status).toBe(200);
    const { token: ownerToken } = (await devRes.json()) as { token: string };

    try {
      const patchRes = await fetch(`${baseUrl}/v1/instance/settings`, {
        method: 'PATCH',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${ownerToken}`,
        },
        body: JSON.stringify({
          allowPublicSignup: false,
          allowedSignupEmails: ['approved-invite@example.com'],
        }),
      });
      expect(patchRes.status).toBe(200);
      const settings = (await patchRes.json()) as {
        isInstanceOwner: boolean;
        allowPublicSignup: boolean;
        allowedSignupEmails: string[];
      };
      expect(settings.isInstanceOwner).toBe(true);
      expect(settings.allowPublicSignup).toBe(false);
      expect(settings.allowedSignupEmails).toEqual(['approved-invite@example.com']);

      const pubCfgRes = await fetch(`${baseUrl}/v1/auth/public-config`);
      expect(pubCfgRes.status).toBe(200);
      const pubCfg = (await pubCfgRes.json()) as {
        allowPublicSignup: boolean;
        requiresAllowlist: boolean;
        signupOpen: boolean;
      };
      expect(pubCfg.allowPublicSignup).toBe(false);
      expect(pubCfg.requiresAllowlist).toBe(true);
      expect(pubCfg.signupOpen).toBe(true);

      const blockedRes = await fetch(`${baseUrl}/v1/auth/passkey/signup/options`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          email: 'stranger@example.com',
          displayName: 'Stranger',
        }),
      });
      expect(blockedRes.status).toBe(403);

      const allowedRes = await fetch(`${baseUrl}/v1/auth/passkey/signup/options`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          email: 'approved-invite@example.com',
          displayName: 'Approved Invite',
        }),
      });
      expect(allowedRes.status).toBe(200);

      // Locking with empty allowlist hides signupOpen completely
      const lockRes = await fetch(`${baseUrl}/v1/instance/settings`, {
        method: 'PATCH',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${ownerToken}`,
        },
        body: JSON.stringify({
          allowPublicSignup: false,
          allowedSignupEmails: [],
        }),
      });
      expect(lockRes.status).toBe(200);
      const lockedPubCfg = (await (await fetch(`${baseUrl}/v1/auth/public-config`)).json()) as {
        signupOpen: boolean;
      };
      expect(lockedPubCfg.signupOpen).toBe(false);
    } finally {
      await fetch(`${baseUrl}/v1/instance/settings`, {
        method: 'PATCH',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${ownerToken}`,
        },
        body: JSON.stringify({
          allowPublicSignup: true,
          allowedSignupEmails: [],
        }),
      });
    }
  });
});
