import crypto from 'node:crypto';
import { describe, expect, it } from 'vitest';
import {
  buildCanonicalPushPopString,
  countLeadingZeroBits,
  generatePushRelayKeypair,
  normalizeAndValidateRelayBaseUrl,
  OFFICIAL_PUSH_RELAY_BASE_URL,
  resolveEffectivePushConfig,
  signPushPopHeaders,
  solvePushPowChallenge,
  SsrfBlockedError,
} from '../src/push-relay.js';

describe('@glassgate/integrations push-relay helpers', () => {
  it('blocks SSRF, insecure HTTP, embedded creds, query params, and internal hosts on custom relay URLs', async () => {
    const resolvePrivate = async () => [{ address: '10.0.0.5' }];
    const resolvePublic = async () => [{ address: '198.51.100.10' }]; // RFC 5737 TEST-NET-2 is blocked too!
    const resolveRealPublic = async () => [{ address: '93.184.216.34' }];

    await expect(normalizeAndValidateRelayBaseUrl('http://push.example.com')).rejects.toThrow(SsrfBlockedError);
    await expect(normalizeAndValidateRelayBaseUrl('https://localhost:8080')).rejects.toThrow(SsrfBlockedError);
    await expect(normalizeAndValidateRelayBaseUrl('https://127.0.0.1/v1/push')).rejects.toThrow(SsrfBlockedError);
    await expect(normalizeAndValidateRelayBaseUrl('https://169.254.169.254/latest')).rejects.toThrow(SsrfBlockedError);
    await expect(normalizeAndValidateRelayBaseUrl('https://executor.internal')).rejects.toThrow(SsrfBlockedError);
    await expect(normalizeAndValidateRelayBaseUrl('https://user:pass@push.example.com')).rejects.toThrow(SsrfBlockedError);
    await expect(normalizeAndValidateRelayBaseUrl('https://push.example.com?foo=bar')).rejects.toThrow(SsrfBlockedError);
    await expect(
      normalizeAndValidateRelayBaseUrl('https://rebind.example.com', { resolveFn: resolvePrivate }),
    ).rejects.toThrow(SsrfBlockedError);
    await expect(
      normalizeAndValidateRelayBaseUrl('https://testnet.example.com', { resolveFn: resolvePublic }),
    ).rejects.toThrow(SsrfBlockedError);

    const ok = await normalizeAndValidateRelayBaseUrl('https://push.example.com/v1/push/', {
      resolveFn: resolveRealPublic,
    });
    expect(ok).toBe('https://push.example.com');
  });

  it('enforces deterministic config precedence (Hosted > Env Lock > Legacy Direct APNs > Web Settings)', () => {
    // 1. Hosted mode always locks to Direct APNs
    const hosted = resolveEffectivePushConfig({
      env: {
        hostedMode: true,
        apnsKeyId: 'K1',
        apnsTeamId: 'T1',
        apnsBundleId: 'com.glassgate.companion',
        pushModeEnv: 'relay',
      },
      dbRow: {
        mode: 'relay',
        relay_preset: 'official',
        relay_url: OFFICIAL_PUSH_RELAY_BASE_URL,
        relay_auth_mode: 'ed25519_pop',
        relay_instance_id: 'inst_123',
        relay_public_key_spki: 'pk',
        relay_certificate: 'cert',
        relay_cert_expires_at: null,
        relay_cert_renew_after: null,
        has_relay_credentials: true,
        updated_by: 'u1',
        updated_at: null,
      },
    });
    expect(hosted.effectiveMode).toBe('direct_apns');
    expect(hosted.managedByEnv).toBe(true);
    expect(hosted.hostedMode).toBe(true);
    expect(hosted.pushConfigured).toBe(true);

    // 2. Backwards compatibility: untouched DB + APNS_* env vars keeps Direct APNs working
    const legacy = resolveEffectivePushConfig({
      env: {
        hostedMode: false,
        apnsKeyId: 'K1',
        apnsTeamId: 'T1',
        apnsBundleId: 'com.example.app',
      },
      dbRow: {
        mode: 'off',
        relay_preset: 'official',
        relay_url: null,
        relay_auth_mode: 'ed25519_pop',
        relay_instance_id: null,
        relay_public_key_spki: null,
        relay_certificate: null,
        relay_cert_expires_at: null,
        relay_cert_renew_after: null,
        has_relay_credentials: false,
        updated_by: null,
        updated_at: null,
      },
    });
    expect(legacy.effectiveMode).toBe('direct_apns');
    expect(legacy.pushConfigured).toBe(true);

    // 3. Explicit Web Settings choice (`off` with updated_by) overrides legacy fallback
    const explicitOff = resolveEffectivePushConfig({
      env: {
        hostedMode: false,
        apnsKeyId: 'K1',
        apnsTeamId: 'T1',
        apnsBundleId: 'com.example.app',
      },
      dbRow: {
        mode: 'off',
        relay_preset: 'official',
        relay_url: null,
        relay_auth_mode: 'ed25519_pop',
        relay_instance_id: null,
        relay_public_key_spki: null,
        relay_certificate: null,
        relay_cert_expires_at: null,
        relay_cert_renew_after: null,
        has_relay_credentials: false,
        updated_by: 'owner-uuid',
        updated_at: new Date().toISOString(),
      },
    });
    expect(explicitOff.effectiveMode).toBe('off');
    expect(explicitOff.pushConfigured).toBe(false);

    // 4. Web Settings enrolled official relay
    const relayActive = resolveEffectivePushConfig({
      env: { hostedMode: false },
      dbRow: {
        mode: 'relay',
        relay_preset: 'official',
        relay_url: OFFICIAL_PUSH_RELAY_BASE_URL,
        relay_auth_mode: 'ed25519_pop',
        relay_instance_id: 'inst_abc',
        relay_public_key_spki: 'pk',
        relay_certificate: 'cert.sig',
        relay_cert_expires_at: null,
        relay_cert_renew_after: null,
        has_relay_credentials: true,
        updated_by: 'owner-uuid',
        updated_at: new Date().toISOString(),
      },
    });
    expect(relayActive.effectiveMode).toBe('relay');
    expect(relayActive.pushConfigured).toBe(true);
    expect(relayActive.relayHost).toBe('push.glassgate.org');
  });

  it('solves PoW within difficulty cap, rejects excessive difficulty, and signs verifiable Ed25519 PoP headers', async () => {
    const { privateKeyPem, publicKeySpkiBase64 } = generatePushRelayKeypair();
    const salt = '0123456789abcdef0123456789abcdef';

    await expect(solvePushPowChallenge(salt, 25, publicKeySpkiBase64)).rejects.toThrow(/safe ceiling/);

    const nonce = await solvePushPowChallenge(salt, 8, publicKeySpkiBase64);
    const digest = crypto.createHash('sha256').update(`${salt}:${nonce}:${publicKeySpkiBase64}`).digest();
    expect(countLeadingZeroBits(digest)).toBeGreaterThanOrEqual(8);

    const rawBody = JSON.stringify({ deviceToken: 'a'.repeat(64), environment: 'production', kind: 'test' });
    const headers = signPushPopHeaders({
      certificate: 'fake.cert',
      privateKeyPem,
      method: 'POST',
      path: '/v1/push',
      rawBody,
    });
    const canonical = buildCanonicalPushPopString({
      method: 'POST',
      path: '/v1/push',
      timestamp: headers['x-glassgate-timestamp']!,
      nonce: headers['x-glassgate-nonce']!,
      rawBody: Buffer.from(rawBody, 'utf8'),
    });
    const pubKey = crypto.createPublicKey({
      key: Buffer.from(publicKeySpkiBase64, 'base64'),
      format: 'der',
      type: 'spki',
    });
    expect(
      crypto.verify(
        null,
        Buffer.from(canonical, 'utf8'),
        pubKey,
        Buffer.from(headers['x-glassgate-signature']!, 'base64url'),
      ),
    ).toBe(true);
  });
});
