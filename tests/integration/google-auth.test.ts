import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import crypto from 'node:crypto';
import type { Pool } from 'pg';
import { createPgPool, runMigrations, seedSyntheticDemo } from '@glassgate/database';
import { generateOpaqueToken, hashToken } from '@glassgate/auth';
import { buildApp } from '../../apps/api/src/app.js';
import { loadConfig } from '../../apps/api/src/config.js';

function signRs256Jwt(
  payload: Record<string, unknown>,
  privateKey: crypto.KeyObject,
  kid: string,
): string {
  const headerB64 = Buffer.from(JSON.stringify({ alg: 'RS256', typ: 'JWT', kid })).toString('base64url');
  const payloadB64 = Buffer.from(JSON.stringify(payload)).toString('base64url');
  const signingInput = `${headerB64}.${payloadB64}`;
  const sig = crypto.sign('sha256', Buffer.from(signingInput), privateKey).toString('base64url');
  return `${signingInput}.${sig}`;
}

const TEST_DB_URL = process.env.DATABASE_URL ?? 'postgresql://postgres:postgres@localhost:5432/glassgate_test';
const GOOGLE_CLIENT_ID = 'test-google-client-123.apps.googleusercontent.com';
const GOOGLE_CLIENT_SECRET = 'test-google-secret-456';

function extractCookieValue(setCookieHeader: string | string[] | undefined, cookieName: string): string | null {
  if (!setCookieHeader) return null;
  const list = Array.isArray(setCookieHeader) ? setCookieHeader : [setCookieHeader];
  for (const entry of list) {
    const firstPart = entry.split(';')[0] ?? '';
    const eq = firstPart.indexOf('=');
    if (eq > 0 && firstPart.slice(0, eq).trim() === cookieName) {
      return decodeURIComponent(firstPart.slice(eq + 1).trim());
    }
  }
  return null;
}

describe('Google Web Sign-In / Sign-Up (OIDC + PKCE + CSRF + Linking)', () => {
  let pool: Pool;
  let publicKey: crypto.KeyObject;
  let privateKey: crypto.KeyObject;
  let jwk: Record<string, unknown>;

  let nextClaims: {
    sub: string;
    email: string;
    email_verified: boolean;
    name: string;
  } = {
    sub: 'google-user-1',
    email: 'google-user@example.com',
    email_verified: true,
    name: 'Google User',
  };
  let lastSeenNonce = '';

  const mockGoogleFetch: typeof fetch = async (input, init) => {
    const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
    if (url === 'https://oauth2.googleapis.com/token') {
      const params = new URLSearchParams(String(init?.body ?? ''));
      expect(params.get('client_id')).toBe(GOOGLE_CLIENT_ID);
      expect(params.get('client_secret')).toBe(GOOGLE_CLIENT_SECRET);
      expect(params.get('code_verifier')?.length).toBeGreaterThanOrEqual(43);

      const nowSec = Math.floor(Date.now() / 1000);
      const idToken = signRs256Jwt(
        {
          iss: 'https://accounts.google.com',
          aud: GOOGLE_CLIENT_ID,
          sub: nextClaims.sub,
          email: nextClaims.email,
          email_verified: nextClaims.email_verified,
          name: nextClaims.name,
          nonce: lastSeenNonce,
          iat: nowSec,
          exp: nowSec + 300,
        },
        privateKey,
        'test-google-kid',
      );

      return new Response(JSON.stringify({ id_token: idToken, token_type: 'Bearer' }), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      });
    }
    if (url === 'https://www.googleapis.com/oauth2/v3/certs') {
      return new Response(JSON.stringify({ keys: [jwk] }), {
        status: 200,
        headers: { 'Content-Type': 'application/json', 'Cache-Control': 'public, max-age=300' },
      });
    }
    return new Response('not found', { status: 404 });
  };

  beforeAll(async () => {
    pool = createPgPool(TEST_DB_URL);
    await runMigrations(pool);
    await seedSyntheticDemo(pool);

    const kp = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
    publicKey = kp.publicKey;
    privateKey = kp.privateKey;
    jwk = publicKey.export({ format: 'jwk' }) as Record<string, unknown>;
    jwk.kid = 'test-google-kid';
    jwk.alg = 'RS256';
    jwk.use = 'sig';
  });

  afterAll(async () => {
    await pool.end();
  });

  it('requires both Google Auth client ID and secret when either is configured', () => {
    expect(() =>
      loadConfig({
        googleAuthClientId: GOOGLE_CLIENT_ID,
        googleAuthClientSecret: '',
      }),
    ).toThrow(/GLASSGATE_GOOGLE_AUTH_CLIENT_SECRET/i);

    expect(() =>
      loadConfig({
        googleAuthClientId: '',
        googleAuthClientSecret: GOOGLE_CLIENT_SECRET,
      }),
    ).toThrow(/GLASSGATE_GOOGLE_AUTH_CLIENT_ID/i);
  });

  async function runGoogleFlow(
    app: Awaited<ReturnType<typeof buildApp>>['app'],
    opts: {
      mode: 'signin' | 'signup' | 'invite' | 'link' | 'step_up';
      returnTo?: string;
      turnstileToken?: string;
      inviteToken?: string;
      verificationCode?: string;
      sessionCookie?: string;
      omitTxCookie?: boolean;
    },
  ) {
    const startRes = await app.inject({
      method: 'POST',
      url: '/v1/auth/google/start',
      headers: {
        'Content-Type': 'application/json',
        Origin: 'http://localhost:3100',
        ...(opts.sessionCookie ? { Cookie: opts.sessionCookie } : {}),
      },
      payload: {
        mode: opts.mode,
        ...(opts.returnTo ? { returnTo: opts.returnTo } : {}),
        ...(opts.turnstileToken ? { turnstileToken: opts.turnstileToken } : {}),
        ...(opts.inviteToken ? { inviteToken: opts.inviteToken } : {}),
        ...(opts.verificationCode ? { verificationCode: opts.verificationCode } : {}),
      },
    });
    if (startRes.statusCode !== 200) {
      return { stage: 'start' as const, res: startRes };
    }

    const { authorizeUrl } = startRes.json() as { authorizeUrl: string };
    const launchParsed = new URL(authorizeUrl);
    const launchRes = await app.inject({
      method: 'GET',
      url: `${launchParsed.pathname}${launchParsed.search}`,
    });
    expect(launchRes.statusCode).toBe(302);

    const googleAuthUrl = new URL(String(launchRes.headers.location));
    expect(googleAuthUrl.origin).toBe('https://accounts.google.com');
    const state = googleAuthUrl.searchParams.get('state')!;
    lastSeenNonce = googleAuthUrl.searchParams.get('nonce')!;
    const txCookie = extractCookieValue(launchRes.headers['set-cookie'], 'glassgate_google_oauth_tx');
    expect(txCookie).toBeTruthy();

    const cookies = [
      ...(!opts.omitTxCookie && txCookie ? [`glassgate_google_oauth_tx=${encodeURIComponent(txCookie)}`] : []),
      ...(opts.sessionCookie ? [opts.sessionCookie] : []),
    ].join('; ');

    const cbRes = await app.inject({
      method: 'GET',
      url: `/v1/auth/google/callback?code=synthetic_google_code&state=${encodeURIComponent(state)}`,
      headers: cookies ? { Cookie: cookies } : undefined,
    });
    return { stage: 'callback' as const, res: cbRes, launchUrl: launchParsed, state };
  }

  it('completes Google sign-up, returning sign-in, blocks Login CSRF & replay, and enforces signup policy', async () => {
    const { app } = await buildApp({
      pool,
      allowDevAuth: true,
      publicUrl: 'http://localhost:4100',
      webOrigin: 'http://localhost:3100',
      googleAuthClientId: GOOGLE_CLIENT_ID,
      googleAuthClientSecret: GOOGLE_CLIENT_SECRET,
      googleAuthFetchImpl: mockGoogleFetch,
    });

    try {
      // 1. public-config reports googleAuthEnabled without exposing credentials
      const pubCfg = await app.inject({ method: 'GET', url: '/v1/auth/public-config' });
      expect(pubCfg.statusCode).toBe(200);
      expect(pubCfg.json()).toMatchObject({ googleAuthEnabled: true });
      expect(JSON.stringify(pubCfg.json())).not.toContain(GOOGLE_CLIENT_ID);
      expect(JSON.stringify(pubCfg.json())).not.toContain(GOOGLE_CLIENT_SECRET);

      // 2. Sign up a brand-new user with Google (also verifies open-redirect returnTo is sanitized)
      const uniqueSub = `google-sub-${Date.now()}`;
      const uniqueEmail = `guser-${Date.now()}@example.com`;
      nextClaims = {
        sub: uniqueSub,
        email: uniqueEmail,
        email_verified: true,
        name: 'Grace Hopper',
      };

      const signupFlow = await runGoogleFlow(app, {
        mode: 'signup',
        returnTo: 'https://evil.example/steal',
      });
      expect(signupFlow.stage).toBe('callback');
      if (signupFlow.stage !== 'callback') throw new Error('expected callback');
      expect(signupFlow.res.statusCode).toBe(302);
      expect(signupFlow.res.headers.location).toBe('http://localhost:3100/');

      const sessionToken = extractCookieValue(signupFlow.res.headers['set-cookie'], 'glassgate_session');
      expect(sessionToken).toMatch(/^gg_hs_/);
      const sessionCookie = `glassgate_session=${encodeURIComponent(sessionToken!)}`;

      // Replaying launch ticket or state fails closed
      const replayLaunch = await app.inject({
        method: 'GET',
        url: `${signupFlow.launchUrl.pathname}${signupFlow.launchUrl.search}`,
      });
      expect(replayLaunch.statusCode).toBe(302);
      expect(replayLaunch.headers.location).toContain('googleAuthError=state_expired');

      // /v1/auth/me exposes Google link & stepUpVerified, plus provisioned personal workspace
      const meRes = await app.inject({
        method: 'GET',
        url: '/v1/auth/me',
        headers: { Cookie: sessionCookie },
      });
      expect(meRes.statusCode).toBe(200);
      expect(meRes.json()).toMatchObject({
        user: {
          email: uniqueEmail,
          displayName: 'Grace Hopper',
          authMethod: 'google',
          stepUpVerified: true,
          hasPasskey: false,
          hasGoogleAuth: true,
          googleEmail: uniqueEmail,
        },
      });

      const wsRes = await app.inject({
        method: 'GET',
        url: '/v1/workspaces',
        headers: { Cookie: sessionCookie },
      });
      expect(wsRes.statusCode).toBe(200);
      expect((wsRes.json() as { workspaces: unknown[] }).workspaces.length).toBe(1);

      // 3. Cannot unlink Google while it's the user's sole authentication factor
      const unlinkBlocked = await app.inject({
        method: 'DELETE',
        url: '/v1/auth/google',
        headers: { Cookie: sessionCookie, Origin: 'http://localhost:3100' },
      });
      expect(unlinkBlocked.statusCode).toBe(400);
      expect(unlinkBlocked.json()).toMatchObject({ code: 'LAST_AUTH_FACTOR' });

      // 4. Login CSRF: callback without glassgate_google_oauth_tx cookie fails closed
      const csrfFlow = await runGoogleFlow(app, {
        mode: 'signin',
        omitTxCookie: true,
      });
      expect(csrfFlow.stage).toBe('callback');
      if (csrfFlow.stage !== 'callback') throw new Error('expected callback');
      expect(csrfFlow.res.statusCode).toBe(302);
      expect(csrfFlow.res.headers.location).toContain('googleAuthError=state_expired');
      expect(extractCookieValue(csrfFlow.res.headers['set-cookie'], 'glassgate_session')).toBeNull();

      // 5. Reject unverified Google emails fail-closed
      nextClaims = {
        sub: `unverified-${Date.now()}`,
        email: `unverified-${Date.now()}@example.com`,
        email_verified: false,
        name: 'Unverified User',
      };
      const unverifiedFlow = await runGoogleFlow(app, { mode: 'signup' });
      expect(unverifiedFlow.stage).toBe('callback');
      if (unverifiedFlow.stage !== 'callback') throw new Error('expected callback');
      expect(unverifiedFlow.res.statusCode).toBe(302);
      expect(unverifiedFlow.res.headers.location).toContain('googleAuthError=email_unverified');

      // 6. When public signups are disabled: returning Google user still signs in, strangers are blocked
      const devOwner = await app.inject({
        method: 'POST',
        url: '/v1/auth/dev-session',
        payload: { email: 'founder@glassgate.local' },
      });
      const ownerToken = (devOwner.json() as { token: string }).token;

      try {
        await app.inject({
          method: 'PATCH',
          url: '/v1/instance/settings',
          headers: { Authorization: `Bearer ${ownerToken}` },
          payload: { allowPublicSignup: false, allowedSignupEmails: [] },
        });

        // Stranger blocked on signin
        nextClaims = {
          sub: `stranger-${Date.now()}`,
          email: `stranger-${Date.now()}@example.com`,
          email_verified: true,
          name: 'Stranger',
        };
        const strangerFlow = await runGoogleFlow(app, { mode: 'signin' });
        expect(strangerFlow.stage).toBe('callback');
        if (strangerFlow.stage !== 'callback') throw new Error('expected callback');
        expect(strangerFlow.res.headers.location).toContain('googleAuthError=signup_disabled');

        // Returning Google user still signs in!
        nextClaims = {
          sub: uniqueSub,
          email: uniqueEmail,
          email_verified: true,
          name: 'Grace Hopper',
        };
        const returningFlow = await runGoogleFlow(app, {
          mode: 'signin',
          returnTo: '/oauth/consent?client_id=gg_cid_test',
        });
        expect(returningFlow.stage).toBe('callback');
        if (returningFlow.stage !== 'callback') throw new Error('expected callback');
        expect(returningFlow.res.headers.location).toBe('http://localhost:3100/oauth/consent?client_id=gg_cid_test');
        expect(extractCookieValue(returningFlow.res.headers['set-cookie'], 'glassgate_session')).toMatch(/^gg_hs_/);
      } finally {
        await app.inject({
          method: 'PATCH',
          url: '/v1/instance/settings',
          headers: { Authorization: `Bearer ${ownerToken}` },
          payload: { allowPublicSignup: true, allowedSignupEmails: [] },
        });
      }
    } finally {
      await app.close();
    }
  });

  it('prevents passkey pre-hijacking, allows explicit linking & step-up, and redeems email-bound workspace invites', async () => {
    const { app } = await buildApp({
      pool,
      allowDevAuth: true,
      publicUrl: 'http://localhost:4100',
      webOrigin: 'http://localhost:3100',
      googleAuthClientId: GOOGLE_CLIENT_ID,
      googleAuthClientSecret: GOOGLE_CLIENT_SECRET,
      googleAuthFetchImpl: mockGoogleFetch,
    });

    try {
      // 1. Create a passkey-protected user without Google linked
      const passkeyEmail = `passkey-owner-${Date.now()}@example.com`;
      const pkUserRes = await pool.query<{ id: string }>(
        `INSERT INTO users (email, display_name, role) VALUES ($1, 'Passkey Owner', 'member') RETURNING id`,
        [passkeyEmail],
      );
      const pkUserId = pkUserRes.rows[0]!.id;
      await pool.query(
        `INSERT INTO webauthn_credentials (user_id, credential_id, public_key, counter, label)
         VALUES ($1, $2, $3, 0, 'Test Key')`,
        [pkUserId, `cred-${Date.now()}`, Buffer.from('synthetic-pub-key')],
      );

      // Unauthenticated Google login for that email MUST NOT auto-link onto the passkey account!
      const pkSub = `sub-pk-${Date.now()}`;
      nextClaims = {
        sub: pkSub,
        email: passkeyEmail,
        email_verified: true,
        name: 'Passkey Owner',
      };
      const hijackCheck = await runGoogleFlow(app, { mode: 'signin' });
      expect(hijackCheck.stage).toBe('callback');
      if (hijackCheck.stage !== 'callback') throw new Error('expected callback');
      expect(hijackCheck.res.headers.location).toContain('googleAuthError=account_exists_passkey');

      // Explicit link while authenticated with fresh passkey step-up succeeds (even when Google email differs from primary email)
      const pkSessionRaw = generateOpaqueToken('gg_hs');
      await pool.query(
        `INSERT INTO human_sessions (user_id, token_hash, auth_method, step_up_verified_at, expires_at)
         VALUES ($1, $2, 'passkey', now(), now() + interval '1 day')`,
        [pkUserId, hashToken(pkSessionRaw)],
      );
      const pkCookie = `glassgate_session=${encodeURIComponent(pkSessionRaw)}`;
      const linkedGoogleEmail = `personal-gmail-${Date.now()}@example.com`;
      nextClaims = {
        sub: pkSub,
        email: linkedGoogleEmail,
        email_verified: true,
        name: 'Passkey Owner Gmail',
      };
      const linkFlow = await runGoogleFlow(app, { mode: 'link', sessionCookie: pkCookie });
      expect(linkFlow.stage).toBe('callback');
      if (linkFlow.stage !== 'callback') throw new Error('expected callback');
      expect(linkFlow.res.statusCode).toBe(200);
      expect(linkFlow.res.body).toContain('glassgate:google_linked');
      expect(linkFlow.res.body).toContain('"ok":true');

      // /v1/auth/me reports both Passkey and linked Google email, and Google sign-in logs into that same user
      const linkedMeRes = await app.inject({
        method: 'GET',
        url: '/v1/auth/me',
        headers: { Cookie: pkCookie },
      });
      expect(linkedMeRes.statusCode).toBe(200);
      expect(linkedMeRes.json()).toMatchObject({
        user: {
          userId: pkUserId,
          email: passkeyEmail,
          hasPasskey: true,
          hasGoogleAuth: true,
          googleEmail: linkedGoogleEmail,
        },
      });

      const googleSignInAsLinked = await runGoogleFlow(app, { mode: 'signin' });
      expect(googleSignInAsLinked.stage).toBe('callback');
      if (googleSignInAsLinked.stage !== 'callback') throw new Error('expected callback');
      const linkedSession = extractCookieValue(googleSignInAsLinked.res.headers['set-cookie'], 'glassgate_session');
      expect(linkedSession).toMatch(/^gg_hs_/);
      const signedInMeRes = await app.inject({
        method: 'GET',
        url: '/v1/auth/me',
        headers: { Cookie: `glassgate_session=${encodeURIComponent(linkedSession!)}` },
      });
      expect(signedInMeRes.statusCode).toBe(200);
      expect(signedInMeRes.json()).toMatchObject({
        user: {
          userId: pkUserId,
          email: passkeyEmail,
          authMethod: 'google',
          hasPasskey: true,
          hasGoogleAuth: true,
        },
      });

      // Step-up rejects mismatched Google subject, accepts matching subject
      nextClaims = {
        sub: `wrong-sub-${Date.now()}`,
        email: 'other@example.com',
        email_verified: true,
        name: 'Other Person',
      };
      const badStepUp = await runGoogleFlow(app, { mode: 'step_up', sessionCookie: pkCookie });
      expect(badStepUp.stage).toBe('callback');
      if (badStepUp.stage !== 'callback') throw new Error('expected callback');
      expect(badStepUp.res.body).toContain('"ok":false');
      expect(badStepUp.res.body).toContain('identity_conflict');

      nextClaims = {
        sub: pkSub,
        email: linkedGoogleEmail,
        email_verified: true,
        name: 'Passkey Owner Gmail',
      };
      const goodStepUp = await runGoogleFlow(app, { mode: 'step_up', sessionCookie: pkCookie });
      expect(goodStepUp.stage).toBe('callback');
      if (goodStepUp.stage !== 'callback') throw new Error('expected callback');
      expect(goodStepUp.res.body).toContain('"ok":true');

      // Unlinking succeeds because the account still has an active passkey
      const unlinkRes = await app.inject({
        method: 'DELETE',
        url: '/v1/auth/google',
        headers: { Cookie: pkCookie, Origin: 'http://localhost:3100' },
      });
      expect(unlinkRes.statusCode).toBe(200);
      expect(unlinkRes.json()).toEqual({ unlinked: true });

      // 2. Invite redemption with Google enforces require_email_match and verificationCode
      const devOwner = await app.inject({
        method: 'POST',
        url: '/v1/auth/dev-session',
        payload: { email: 'founder@glassgate.local' },
      });
      const ownerToken = (devOwner.json() as { token: string }).token;
      const wsList = await app.inject({
        method: 'GET',
        url: '/v1/workspaces',
        headers: { Authorization: `Bearer ${ownerToken}` },
      });
      const wsId = (wsList.json() as { workspaces: Array<{ id: string }> }).workspaces[0]!.id;

      const invitedEmail = `invited-google-${Date.now()}@example.com`;
      const invCreate = await app.inject({
        method: 'POST',
        url: `/v1/workspaces/${wsId}/invites`,
        headers: { Authorization: `Bearer ${ownerToken}` },
        payload: {
          email: invitedEmail,
          role: 'approver',
          requireEmailMatch: true,
          requireVerificationCode: true,
        },
      });
      expect(invCreate.statusCode).toBe(201);
      const { inviteToken, verificationCode } = invCreate.json() as {
        inviteToken: string;
        verificationCode: string;
      };

      // Wrong verification code fails immediately at /start
      const badCodeStart = await runGoogleFlow(app, {
        mode: 'invite',
        inviteToken,
        verificationCode: 'WRONG1',
      });
      expect(badCodeStart.stage).toBe('start');
      expect(badCodeStart.res.statusCode).toBe(403);

      // Google account with mismatched email fails on callback
      nextClaims = {
        sub: `wrong-invite-sub-${Date.now()}`,
        email: `someone-else-${Date.now()}@example.com`,
        email_verified: true,
        name: 'Wrong Invitee',
      };
      const wrongEmailInv = await runGoogleFlow(app, {
        mode: 'invite',
        inviteToken,
        verificationCode,
      });
      expect(wrongEmailInv.stage).toBe('callback');
      if (wrongEmailInv.stage !== 'callback') throw new Error('expected callback');
      expect(wrongEmailInv.res.headers.location).toContain('googleAuthError=invite_email_mismatch');

      // Exact invited Google email succeeds and provisions membership
      nextClaims = {
        sub: `invited-sub-${Date.now()}`,
        email: invitedEmail,
        email_verified: true,
        name: 'Invited Teammate',
      };
      const goodInv = await runGoogleFlow(app, {
        mode: 'invite',
        inviteToken,
        verificationCode,
      });
      expect(goodInv.stage).toBe('callback');
      if (goodInv.stage !== 'callback') throw new Error('expected callback');
      expect(goodInv.res.statusCode).toBe(302);
      expect(goodInv.res.headers.location).toBe('http://localhost:3100/');

      const invCookieVal = extractCookieValue(goodInv.res.headers['set-cookie'], 'glassgate_session');
      expect(invCookieVal).toMatch(/^gg_hs_/);
      const invWs = await app.inject({
        method: 'GET',
        url: '/v1/workspaces',
        headers: { Cookie: `glassgate_session=${encodeURIComponent(invCookieVal!)}` },
      });
      expect(invWs.statusCode).toBe(200);
      expect((invWs.json() as { workspaces: Array<{ id: string; role: string }> }).workspaces).toEqual(
        expect.arrayContaining([expect.objectContaining({ id: wsId, role: 'approver' })]),
      );
    } finally {
      await app.close();
    }
  });

  it('enforces Turnstile on Google signup and prevents mode=signin from bypassing Turnstile for new accounts', async () => {
    const { app } = await buildApp({
      pool,
      allowDevAuth: false,
      publicUrl: 'http://localhost:4100',
      webOrigin: 'http://localhost:3100',
      googleAuthClientId: GOOGLE_CLIENT_ID,
      googleAuthClientSecret: GOOGLE_CLIENT_SECRET,
      googleAuthFetchImpl: mockGoogleFetch,
      turnstileSiteKey: '0x4AAAAAAATestSiteKey',
      turnstileSecretKey: '0x4AAAAAAATestSecretKey',
      turnstileFetchImpl: async (_url, init) => {
        const parsed = JSON.parse(String(init?.body ?? '{}')) as { response?: string };
        if (parsed.response === 'valid-google-signup-turnstile') {
          return new Response(JSON.stringify({ success: true, action: 'signup', hostname: 'localhost' }), {
            status: 200,
            headers: { 'Content-Type': 'application/json' },
          });
        }
        return new Response(JSON.stringify({ success: false }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      },
    });

    try {
      // Signup without Turnstile fails closed
      const missingTurnstile = await runGoogleFlow(app, { mode: 'signup' });
      expect(missingTurnstile.stage).toBe('start');
      expect(missingTurnstile.res.statusCode).toBe(400);
      expect(missingTurnstile.res.json()).toMatchObject({ code: 'TURNSTILE_REQUIRED' });

      // mode=signin for an unregistered email cannot bypass Turnstile
      nextClaims = {
        sub: `turnstile-bypass-${Date.now()}`,
        email: `turnstile-bypass-${Date.now()}@example.com`,
        email_verified: true,
        name: 'Bypass Attempt',
      };
      const bypassAttempt = await runGoogleFlow(app, { mode: 'signin' });
      expect(bypassAttempt.stage).toBe('callback');
      if (bypassAttempt.stage !== 'callback') throw new Error('expected callback');
      expect(bypassAttempt.res.headers.location).toContain('googleAuthError=use_signup_tab');

      // Signup WITH valid Turnstile succeeds
      nextClaims = {
        sub: `turnstile-ok-${Date.now()}`,
        email: `turnstile-ok-${Date.now()}@example.com`,
        email_verified: true,
        name: 'Turnstile Verified',
      };
      const okSignup = await runGoogleFlow(app, {
        mode: 'signup',
        turnstileToken: 'valid-google-signup-turnstile',
      });
      expect(okSignup.stage).toBe('callback');
      if (okSignup.stage !== 'callback') throw new Error('expected callback');
      expect(okSignup.res.statusCode).toBe(302);
      expect(okSignup.res.headers.location).toBe('http://localhost:3100/');
      expect(extractCookieValue(okSignup.res.headers['set-cookie'], 'glassgate_session')).toMatch(/^gg_hs_/);
    } finally {
      await app.close();
    }
  });
});
