import { describe, expect, it } from 'vitest';
import type { Pool } from 'pg';
import { buildApp } from '../src/app.js';
import { loadConfig } from '../src/config.js';
import { verifyTurnstileToken } from '../src/turnstile.js';

describe('Cloudflare Turnstile verification & auth route enforcement', () => {
  it('rejects missing, oversized, failed, errored, or action-mismatched tokens', async () => {
    const missing = await verifyTurnstileToken({ secretKey: 'sec_test', token: '   ' });
    expect(missing).toMatchObject({ ok: false, code: 'TURNSTILE_REQUIRED' });

    const oversized = await verifyTurnstileToken({
      secretKey: 'sec_test',
      token: 'a'.repeat(2049),
    });
    expect(oversized).toMatchObject({ ok: false, code: 'TURNSTILE_FAILED' });

    const networkFail = await verifyTurnstileToken({
      secretKey: 'sec_test',
      token: 'tok_123',
      fetchImpl: async () => {
        throw new Error('network down');
      },
    });
    expect(networkFail).toMatchObject({ ok: false, code: 'TURNSTILE_FAILED' });

    const httpFail = await verifyTurnstileToken({
      secretKey: 'sec_test',
      token: 'tok_123',
      fetchImpl: async () => new Response('bad gateway', { status: 502 }),
    });
    expect(httpFail).toMatchObject({ ok: false, code: 'TURNSTILE_FAILED' });

    const rejected = await verifyTurnstileToken({
      secretKey: 'sec_test',
      token: 'tok_123',
      fetchImpl: async () =>
        new Response(JSON.stringify({ success: false, 'error-codes': ['invalid-input-response'] }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        }),
    });
    expect(rejected).toMatchObject({
      ok: false,
      code: 'TURNSTILE_FAILED',
      errorCodes: ['invalid-input-response'],
    });

    const wrongAction = await verifyTurnstileToken({
      secretKey: 'sec_test',
      token: 'tok_123',
      expectedAction: 'signup',
      fetchImpl: async () =>
        new Response(JSON.stringify({ success: true, action: 'recovery', hostname: 'app.example.com' }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        }),
    });
    expect(wrongAction).toMatchObject({ ok: false, code: 'TURNSTILE_FAILED' });

    const missingAction = await verifyTurnstileToken({
      secretKey: 'sec_test',
      token: 'tok_123',
      expectedAction: 'signup',
      fetchImpl: async () =>
        new Response(JSON.stringify({ success: true, hostname: 'app.example.com' }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        }),
    });
    expect(missingAction).toMatchObject({ ok: false, code: 'TURNSTILE_FAILED' });

    const wrongHostname = await verifyTurnstileToken({
      secretKey: 'sec_test',
      token: 'tok_123',
      expectedAction: 'signup',
      expectedHostnames: ['app.example.com'],
      fetchImpl: async () =>
        new Response(JSON.stringify({ success: true, action: 'signup', hostname: 'localhost' }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        }),
    });
    expect(wrongHostname).toMatchObject({ ok: false, code: 'TURNSTILE_FAILED' });

    const missingHostname = await verifyTurnstileToken({
      secretKey: 'sec_test',
      token: 'tok_123',
      expectedAction: 'signup',
      expectedHostnames: ['app.example.com'],
      fetchImpl: async () =>
        new Response(JSON.stringify({ success: true, action: 'signup' }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        }),
    });
    expect(missingHostname).toMatchObject({ ok: false, code: 'TURNSTILE_FAILED' });

    let capturedBody: Record<string, unknown> | null = null;
    const verified = await verifyTurnstileToken({
      secretKey: 'sec_test',
      token: 'tok_good',
      remoteIp: '198.51.100.10',
      expectedAction: 'signup',
      expectedHostnames: ['app.example.com'],
      fetchImpl: async (_url, init) => {
        capturedBody = JSON.parse(String(init?.body ?? '{}')) as Record<string, unknown>;
        return new Response(JSON.stringify({ success: true, action: 'signup', hostname: 'app.example.com' }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      },
    });
    expect(verified).toEqual({ ok: true });
    expect(capturedBody).toEqual({
      secret: 'sec_test',
      response: 'tok_good',
      remoteip: '198.51.100.10',
    });
  });

  it('requires secret key when Turnstile site key is configured', () => {
    expect(() =>
      loadConfig({
        turnstileSiteKey: '0x4AAAAAAATestSiteKey',
        turnstileSecretKey: '',
      }),
    ).toThrow(/GLASSGATE_TURNSTILE_SECRET_KEY/i);
  });

  it('enforces Turnstile on signup, invite signup, and recovery while keeping passkey login frictionless', async () => {
    const fakePool = {
      query: async (sql: string) => {
        if (sql.includes('instance_settings')) {
          return { rows: [{ allow_public_signup: true, allowed_signup_emails: [] }], rowCount: 1 };
        }
        if (sql.includes('COUNT(*)::text AS cnt FROM users')) {
          return { rows: [{ cnt: '0' }], rowCount: 1 };
        }
        return { rows: [], rowCount: 0 };
      },
    } as unknown as Pool;

    const { app } = await buildApp({
      pool: fakePool,
      webOrigin: 'https://app.example.com',
      publicUrl: 'https://api.example.com',
      telemetryDisabled: true,
      allowDevAuth: false,
      turnstileSiteKey: '0x4AAAAAAATestSiteKey',
      turnstileSecretKey: '0x4AAAAAAATestSecretKey',
      turnstileFetchImpl: async (_url, init) => {
        const parsed = JSON.parse(String(init?.body ?? '{}')) as { response?: string };
        if (parsed.response === 'valid-signup-token') {
          return new Response(
            JSON.stringify({ success: true, action: 'signup', hostname: 'app.example.com' }),
            {
              status: 200,
              headers: { 'Content-Type': 'application/json' },
            },
          );
        }
        if (parsed.response === 'wrong-host-signup-token') {
          return new Response(
            JSON.stringify({ success: true, action: 'signup', hostname: 'localhost' }),
            {
              status: 200,
              headers: { 'Content-Type': 'application/json' },
            },
          );
        }
        if (parsed.response === 'valid-recovery-token') {
          return new Response(
            JSON.stringify({ success: true, action: 'recovery', hostname: 'app.example.com' }),
            {
              status: 200,
              headers: { 'Content-Type': 'application/json' },
            },
          );
        }
        return new Response(JSON.stringify({ success: false, 'error-codes': ['invalid-input-response'] }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      },
    });

    try {
      const pubCfg = await app.inject({ method: 'GET', url: '/v1/auth/public-config' });
      expect(pubCfg.statusCode).toBe(200);
      const pubJson = pubCfg.json() as Record<string, unknown>;
      expect(pubJson.turnstileSiteKey).toBe('0x4AAAAAAATestSiteKey');
      expect(JSON.stringify(pubJson)).not.toContain('0x4AAAAAAATestSecretKey');

      // Signup without token -> 400 TURNSTILE_REQUIRED
      const signupMissing = await app.inject({
        method: 'POST',
        url: '/v1/auth/passkey/signup/options',
        payload: { email: 'alex@example.com', displayName: 'Alex' },
      });
      expect(signupMissing.statusCode).toBe(400);
      expect(signupMissing.json()).toMatchObject({ code: 'TURNSTILE_REQUIRED' });

      // Signup with wrong-action token -> 403 TURNSTILE_FAILED
      const signupWrongAction = await app.inject({
        method: 'POST',
        url: '/v1/auth/passkey/signup/options',
        payload: {
          email: 'alex@example.com',
          displayName: 'Alex',
          turnstileToken: 'valid-recovery-token',
        },
      });
      expect(signupWrongAction.statusCode).toBe(403);
      expect(signupWrongAction.json()).toMatchObject({ code: 'TURNSTILE_FAILED' });

      // Signup with token solved on localhost against production webOrigin -> 403 TURNSTILE_FAILED
      const signupWrongHost = await app.inject({
        method: 'POST',
        url: '/v1/auth/passkey/signup/options',
        payload: {
          email: 'alex@example.com',
          displayName: 'Alex',
          turnstileToken: 'wrong-host-signup-token',
        },
      });
      expect(signupWrongHost.statusCode).toBe(403);
      expect(signupWrongHost.json()).toMatchObject({ code: 'TURNSTILE_FAILED' });

      // Signup with valid token -> 200 WebAuthn options
      const signupValid = await app.inject({
        method: 'POST',
        url: '/v1/auth/passkey/signup/options',
        payload: {
          email: 'alex@example.com',
          displayName: 'Alex',
          turnstileToken: 'valid-signup-token',
        },
      });
      expect(signupValid.statusCode).toBe(200);
      expect(signupValid.json()).toHaveProperty('challengeKey');

      // Recovery without token -> 400 TURNSTILE_REQUIRED
      const recMissing = await app.inject({
        method: 'POST',
        url: '/v1/auth/recovery',
        payload: { email: 'alex@example.com', code: 'ABCD-EFGH' },
      });
      expect(recMissing.statusCode).toBe(400);
      expect(recMissing.json()).toMatchObject({ code: 'TURNSTILE_REQUIRED' });

      // Recovery with invalid token -> 403 TURNSTILE_FAILED
      const recInvalid = await app.inject({
        method: 'POST',
        url: '/v1/auth/recovery',
        payload: { email: 'alex@example.com', code: 'ABCD-EFGH', turnstileToken: 'bad-token' },
      });
      expect(recInvalid.statusCode).toBe(403);
      expect(recInvalid.json()).toMatchObject({ code: 'TURNSTILE_FAILED' });

      // Recovery with valid token proceeds to recovery_codes lookup (returns 401 INVALID_RECOVERY_CODE on fake empty pool)
      const recValid = await app.inject({
        method: 'POST',
        url: '/v1/auth/recovery',
        payload: {
          email: 'alex@example.com',
          code: 'ABCD-EFGH',
          turnstileToken: 'valid-recovery-token',
        },
      });
      expect(recValid.statusCode).toBe(401);
      expect(recValid.json()).toMatchObject({ code: 'INVALID_RECOVERY_CODE' });

      // Invite signup without token -> 400 TURNSTILE_REQUIRED
      const invMissing = await app.inject({
        method: 'POST',
        url: '/v1/invites/gg_inv_testtoken1234567890/accept/options',
        payload: { email: 'alex@example.com', displayName: 'Alex' },
      });
      expect(invMissing.statusCode).toBe(400);
      expect(invMissing.json()).toMatchObject({ code: 'TURNSTILE_REQUIRED' });

      // Passkey login does NOT require Turnstile
      const loginOpt = await app.inject({
        method: 'POST',
        url: '/v1/auth/passkey/login/options',
        payload: {},
      });
      expect(loginOpt.statusCode).toBe(200);
      expect(loginOpt.json()).toHaveProperty('challengeKey');
    } finally {
      await app.close();
    }
  });
});
