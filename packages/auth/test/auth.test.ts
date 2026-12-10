import { describe, it, expect } from 'vitest';
import crypto from 'node:crypto';
import { exportJWK, SignJWT } from 'jose';
import {
  createGoogleAuthUrl,
  createPkceChallenge,
  exchangeAndVerifyGoogleCode,
  generateOpaqueToken,
  GoogleAuthError,
  hashToken,
  verifyPkceS256,
  verifyApprovalSignature,
  publicKeyFingerprint,
  generateRecoveryCodes,
} from '../src/index.js';

describe('Auth utilities and cross-platform signatures', () => {
  it('verifies PKCE S256 challenges', () => {
    const verifier = 'glassgate_verifier_abcdefghijklmnopqrstuvwxyz_123456';
    const challenge = crypto.createHash('sha256').update(verifier).digest('base64url');
    expect(verifyPkceS256(verifier, challenge)).toBe(true);
    expect(verifyPkceS256(`${verifier}tampered`, challenge)).toBe(false);
    expect(verifyPkceS256('short', challenge)).toBe(false);
  });

  it('verifies P-256 signatures in both DER and IEEE P1363 raw formats', () => {
    const { publicKey, privateKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
    const pubPem = publicKey.export({ type: 'spki', format: 'pem' }).toString();
    const msg = 'glassgate:approval:v1:{"approvalId":"test"}';

    const derSig = crypto.sign('sha256', Buffer.from(msg), privateKey);
    expect(verifyApprovalSignature({
      algorithm: 'ecdsa-p256-sha256',
      publicKeyPem: pubPem,
      canonicalChallenge: msg,
      signatureBase64: derSig.toString('base64'),
    })).toBe(true);

    const rawSig = crypto.sign('sha256', Buffer.from(msg), { key: privateKey, dsaEncoding: 'ieee-p1363' });
    expect(rawSig.length).toBe(64);
    expect(verifyApprovalSignature({
      algorithm: 'ecdsa-p256-sha256',
      publicKeyPem: pubPem,
      canonicalChallenge: msg,
      signatureBase64: rawSig.toString('base64'),
    })).toBe(true);

    expect(verifyApprovalSignature({
      algorithm: 'ecdsa-p256-sha256',
      publicKeyPem: pubPem,
      canonicalChallenge: `${msg}mutated`,
      signatureBase64: rawSig.toString('base64'),
    })).toBe(false);

    expect(publicKeyFingerprint(pubPem)).toMatch(/^SHA256:/);
  });

  it('verifies Ed25519 signatures and generates unique recovery codes', () => {
    const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
    const pubPem = publicKey.export({ type: 'spki', format: 'pem' }).toString();
    const msg = 'glassgate:approval:v1:ed25519';
    const sig = crypto.sign(null, Buffer.from(msg), privateKey);
    expect(verifyApprovalSignature({
      algorithm: 'ed25519',
      publicKeyPem: pubPem,
      canonicalChallenge: msg,
      signatureBase64: sig.toString('base64'),
    })).toBe(true);

    const codes = generateRecoveryCodes(8);
    expect(codes.plain).toHaveLength(8);
    expect(hashToken(codes.plain[0]!)).toBe(codes.hashes[0]);
    expect(generateOpaqueToken('ag')).toMatch(/^ag_/);
  });

  it('builds Google OIDC auth URLs with PKCE S256 and verifies RS256 Google ID tokens fail-closed', async () => {
    const verifier = 'google_pkce_verifier_abcdefghijklmnopqrstuvwxyz_123456';
    const challenge = createPkceChallenge(verifier);
    const authUrl = createGoogleAuthUrl({
      clientId: 'client-123.apps.googleusercontent.com',
      redirectUri: 'https://api.example.com/v1/auth/google/callback',
      state: 'state-abc',
      nonce: 'nonce-xyz',
      codeChallenge: challenge,
      prompt: 'select_account',
    });
    const parsedUrl = new URL(authUrl);
    expect(parsedUrl.origin).toBe('https://accounts.google.com');
    expect(parsedUrl.searchParams.get('scope')).toBe('openid email profile');
    expect(parsedUrl.searchParams.get('code_challenge_method')).toBe('S256');
    expect(parsedUrl.searchParams.get('nonce')).toBe('nonce-xyz');

    const { publicKey, privateKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
    const jwk = await exportJWK(publicKey);
    jwk.kid = 'google-key-1';
    jwk.alg = 'RS256';
    jwk.use = 'sig';

    const makeIdToken = async (claims: Record<string, unknown>, overrides?: { iss?: string; aud?: string; exp?: string }) =>
      new SignJWT({
        sub: 'google-sub-123',
        email: 'Alice@Example.com',
        email_verified: true,
        name: 'Alice Example',
        nonce: 'nonce-xyz',
        ...claims,
      })
        .setProtectedHeader({ alg: 'RS256', kid: 'google-key-1' })
        .setIssuer(overrides?.iss ?? 'https://accounts.google.com')
        .setAudience(overrides?.aud ?? 'client-123.apps.googleusercontent.com')
        .setIssuedAt()
        .setExpirationTime(overrides?.exp ?? '5m')
        .sign(privateKey);

    let nextIdToken = await makeIdToken({});
    const mockFetch: typeof fetch = async (input) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      if (url === 'https://oauth2.googleapis.com/token') {
        return new Response(JSON.stringify({ id_token: nextIdToken, token_type: 'Bearer' }), {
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

    const verified = await exchangeAndVerifyGoogleCode({
      code: 'auth-code-1',
      codeVerifier: verifier,
      redirectUri: 'https://api.example.com/v1/auth/google/callback',
      clientId: 'client-123.apps.googleusercontent.com',
      clientSecret: 'secret-123',
      expectedNonce: 'nonce-xyz',
      fetchImpl: mockFetch,
    });
    expect(verified).toEqual({
      sub: 'google-sub-123',
      email: 'alice@example.com',
      displayName: 'Alice Example',
    });

    // Reject unverified email
    nextIdToken = await makeIdToken({ email_verified: false });
    await expect(
      exchangeAndVerifyGoogleCode({
        code: 'auth-code-2',
        codeVerifier: verifier,
        redirectUri: 'https://api.example.com/v1/auth/google/callback',
        clientId: 'client-123.apps.googleusercontent.com',
        clientSecret: 'secret-123',
        expectedNonce: 'nonce-xyz',
        fetchImpl: mockFetch,
      }),
    ).rejects.toMatchObject({ code: 'GOOGLE_EMAIL_UNVERIFIED' } satisfies Partial<GoogleAuthError>);

    // Reject nonce mismatch
    nextIdToken = await makeIdToken({ nonce: 'wrong-nonce' });
    await expect(
      exchangeAndVerifyGoogleCode({
        code: 'auth-code-3',
        codeVerifier: verifier,
        redirectUri: 'https://api.example.com/v1/auth/google/callback',
        clientId: 'client-123.apps.googleusercontent.com',
        clientSecret: 'secret-123',
        expectedNonce: 'nonce-xyz',
        fetchImpl: mockFetch,
      }),
    ).rejects.toMatchObject({ code: 'GOOGLE_ID_TOKEN_INVALID' } satisfies Partial<GoogleAuthError>);

    // Reject wrong audience
    nextIdToken = await makeIdToken({}, { aud: 'other-client.apps.googleusercontent.com' });
    await expect(
      exchangeAndVerifyGoogleCode({
        code: 'auth-code-4',
        codeVerifier: verifier,
        redirectUri: 'https://api.example.com/v1/auth/google/callback',
        clientId: 'client-123.apps.googleusercontent.com',
        clientSecret: 'secret-123',
        expectedNonce: 'nonce-xyz',
        fetchImpl: mockFetch,
      }),
    ).rejects.toMatchObject({ code: 'GOOGLE_ID_TOKEN_INVALID' } satisfies Partial<GoogleAuthError>);

    // Reject HTTP redirect on token endpoint
    const redirectFetch: typeof fetch = async () =>
      new Response(null, { status: 302, headers: { Location: 'https://evil.example/' } });
    await expect(
      exchangeAndVerifyGoogleCode({
        code: 'auth-code-5',
        codeVerifier: verifier,
        redirectUri: 'https://api.example.com/v1/auth/google/callback',
        clientId: 'client-123.apps.googleusercontent.com',
        clientSecret: 'secret-123',
        expectedNonce: 'nonce-xyz',
        fetchImpl: redirectFetch,
      }),
    ).rejects.toMatchObject({ code: 'GOOGLE_TOKEN_EXCHANGE_FAILED' } satisfies Partial<GoogleAuthError>);
  });
});
