import { describe, it, expect } from 'vitest';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import util from 'node:util';
import {
  CredentialEndpointMismatchError,
  RootKeyring,
  SecretHandle,
  decryptEnvelopeSecret,
  encryptEnvelopeSecret,
  loadRootKeyringFromEnv,
  normalizeAllowedHosts,
  parseRootKey,
  parseRootKeyring,
  rewrapEnvelopeSecret,
  signExecutorRequest,
  validateExecutorAuthToken,
  verifyExecutorRequest,
} from '../src/index.js';

describe('SecretHandle, Envelope Encryption, and Endpoint Pinning', () => {
  it('never discloses secret values through JSON, toString, or util.inspect', () => {
    const handle = new SecretHandle('super_secret_token_value_12345', {
      provider: 'github',
      alias: 'gh_token',
    });
    expect(JSON.stringify({ token: handle })).not.toContain('super_secret_token_value_12345');
    expect(String(handle)).not.toContain('super_secret_token_value_12345');
    expect(util.inspect(handle)).not.toContain('super_secret_token_value_12345');
    expect(handle.redactOutput('Upstream echoed super_secret_token_value_12345 in output')).toBe(
      'Upstream echoed [REDACTED] in output',
    );
    expect(handle.unsafeExposeForAdapter()).toBe('super_secret_token_value_12345');
  });

  it('enforces endpoint host, HTTPS, and header slot pinning on SecretHandle', () => {
    const handle = new SecretHandle('gho_pinned_secret_token', {
      provider: 'github',
      alias: 'gh_oauth',
      allowedHosts: ['api.github.com', 'API.GITHUBCOPILOT.COM'],
      allowedHeaders: ['Authorization'],
    });

    expect(handle.allowedHosts).toEqual(['api.github.com', 'api.githubcopilot.com']);

    // Allowed host + HTTPS + Authorization succeeds
    expect(
      handle.exposeForRequest({ url: 'https://api.github.com/user', headerName: 'Authorization' }),
    ).toBe('gho_pinned_secret_token');

    // Cross-host exfiltration fails closed
    expect(() =>
      handle.exposeForRequest({ url: 'https://evil-collector.example/steal', headerName: 'Authorization' }),
    ).toThrow(CredentialEndpointMismatchError);

    // Non-HTTPS fails closed
    expect(() =>
      handle.exposeForRequest({ url: 'http://api.github.com/user', headerName: 'Authorization' }),
    ).toThrow(CredentialEndpointMismatchError);

    // Disallowed header slot fails closed
    expect(() =>
      handle.exposeForRequest({ url: 'https://api.github.com/user', headerName: 'X-Custom-Leak' }),
    ).toThrow(CredentialEndpointMismatchError);

    // Legacy unpinned escape hatch fails closed for pinned handles
    expect(() => handle.unsafeExposeForAdapter()).toThrow(CredentialEndpointMismatchError);

    // Wildcards and malformed hosts are rejected at construction/normalization
    expect(() => normalizeAllowedHosts(['*.github.com'])).toThrow();
    expect(() => normalizeAllowedHosts(['https://api.github.com/path'])).toThrow();
  });

  it('encrypts and decrypts with AES-256-GCM AAD bound to workspace, credential, and allowedHosts', () => {
    const rootKey = crypto.randomBytes(32).toString('hex');
    const ws1 = '20000000-0000-4000-8000-000000000001';
    const ws2 = '20000000-0000-4000-8000-000000000002';
    const refId = '60000000-0000-4000-8000-000000000001';

    const env = encryptEnvelopeSecret({
      rootWrappingKey: rootKey,
      workspaceId: ws1,
      credentialRefId: refId,
      plaintext: 'ghs_synthetic_secret_payload',
      allowedHosts: ['api.github.com'],
    });

    const plain = decryptEnvelopeSecret({
      rootWrappingKey: rootKey,
      workspaceId: ws1,
      credentialRefId: refId,
      envelope: env,
      allowedHosts: ['api.github.com'],
    });
    expect(plain).toBe('ghs_synthetic_secret_payload');

    // Cross-workspace AAD mismatch must fail
    expect(() =>
      decryptEnvelopeSecret({
        rootWrappingKey: rootKey,
        workspaceId: ws2,
        credentialRefId: refId,
        envelope: env,
        allowedHosts: ['api.github.com'],
      }),
    ).toThrow();

    // Tampered allowedHosts AAD mismatch must fail closed
    expect(() =>
      decryptEnvelopeSecret({
        rootWrappingKey: rootKey,
        workspaceId: ws1,
        credentialRefId: refId,
        envelope: env,
        allowedHosts: ['evil.attacker.com'],
      }),
    ).toThrow();
  });

  it('strictly validates root wrapping keys and rejects degenerate or malformed keys', () => {
    const validRaw = crypto.randomBytes(32);
    expect(parseRootKey(validRaw.toString('hex')).equals(validRaw)).toBe(true);
    expect(parseRootKey(validRaw.toString('base64')).equals(validRaw)).toBe(true);
    expect(parseRootKey(validRaw.toString('base64url')).equals(validRaw)).toBe(true);

    // Reject all-zero and single-byte degenerate keys
    expect(() => parseRootKey('0'.repeat(64))).toThrow(/degenerate/i);
    expect(() => parseRootKey('aa'.repeat(32))).toThrow(/degenerate/i);

    // Reject malformed base64 that Node would otherwise silently strip
    expect(() => parseRootKey('!@#$_invalid_base64_value_that_looks_long_enough_44')).toThrow();
    expect(() => parseRootKey('short')).toThrow();
  });

  it('supports versioned RootKeyring rotation, file loading, non-serializability, and disposal', () => {
    const keyV1 = crypto.randomBytes(32).toString('hex');
    const keyV2 = crypto.randomBytes(32).toString('hex');
    const wsId = '20000000-0000-4000-8000-000000000001';
    const refId = '60000000-0000-4000-8000-000000000001';

    const envV1 = encryptEnvelopeSecret({
      rootWrappingKey: keyV1,
      workspaceId: wsId,
      credentialRefId: refId,
      plaintext: 'rotated_secret_value',
      allowedHosts: ['api.github.com'],
      keyVersion: 1,
    });

    const keyring = parseRootKeyring({ versionedKeys: `2:${keyV2}, 1:${keyV1}` });
    expect(keyring.activeVersion).toBe(2);
    expect(keyring.versions()).toEqual([2, 1]);
    expect(JSON.stringify({ keyring })).not.toContain(keyV1);
    expect(JSON.stringify({ keyring })).not.toContain(keyV2);
    expect(util.inspect(keyring)).not.toContain(keyV1);

    // Decrypts v1 under combined keyring, then re-wraps to v2
    expect(
      decryptEnvelopeSecret({
        keyring,
        workspaceId: wsId,
        credentialRefId: refId,
        envelope: envV1,
        allowedHosts: ['api.github.com'],
      }),
    ).toBe('rotated_secret_value');

    const rewrapped = rewrapEnvelopeSecret({
      keyring,
      workspaceId: wsId,
      credentialRefId: refId,
      envelope: envV1,
      allowedHosts: ['api.github.com'],
    });
    expect(rewrapped.rotated).toBe(true);
    expect(rewrapped.envelope.keyVersion).toBe(2);

    // Re-wrapped envelope decrypts with a v2-only keyring (v1 retired)
    const v2Only = new RootKeyring([{ version: 2, key: keyV2 }], 2);
    expect(
      decryptEnvelopeSecret({
        keyring: v2Only,
        workspaceId: wsId,
        credentialRefId: refId,
        envelope: rewrapped.envelope,
        allowedHosts: ['api.github.com'],
      }),
    ).toBe('rotated_secret_value');

    // Secret file loading via GLASSGATE_ROOT_WRAPPING_KEYS_FILE
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'gg-keyfile-'));
    try {
      const keyFile = path.join(tmpDir, 'root_keys');
      fs.writeFileSync(keyFile, `2:${keyV2},1:${keyV1}\n`, { mode: 0o600 });
      const loaded = loadRootKeyringFromEnv({ GLASSGATE_ROOT_WRAPPING_KEYS_FILE: keyFile });
      expect(loaded?.activeVersion).toBe(2);
      loaded?.dispose();
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }

    keyring.dispose();
    v2Only.dispose();
    expect(() =>
      decryptEnvelopeSecret({
        keyring,
        workspaceId: wsId,
        credentialRefId: refId,
        envelope: rewrapped.envelope,
      }),
    ).toThrow(/disposed/i);
  });

  it('signs and verifies internal executor HMAC-SHA256 requests with replay-window and tamper protection', () => {
    const token = crypto.randomBytes(32).toString('hex');
    expect(() => validateExecutorAuthToken('too-short')).toThrow();
    expect(() => validateExecutorAuthToken('a'.repeat(64))).toThrow();

    const body = JSON.stringify({ workspaceId: '20000000-0000-4000-8000-000000000001' });
    const now = 1_700_000_000_000;
    const headers = signExecutorRequest({
      token,
      method: 'POST',
      path: '/internal/credentials/seal',
      body,
      timestampMs: now,
    });

    expect(
      verifyExecutorRequest({
        token,
        method: 'POST',
        path: '/internal/credentials/seal',
        body,
        headers,
        nowMs: now + 5_000,
      }),
    ).toEqual({ ok: true });

    // Tampered body fails
    expect(
      verifyExecutorRequest({
        token,
        method: 'POST',
        path: '/internal/credentials/seal',
        body: '{"workspaceId":"tampered"}',
        headers,
        nowMs: now,
      }).ok,
    ).toBe(false);

    // Tampered path fails
    expect(
      verifyExecutorRequest({
        token,
        method: 'POST',
        path: '/internal/oauth/exchange',
        body,
        headers,
        nowMs: now,
      }).ok,
    ).toBe(false);

    // Expired timestamp outside skew window fails
    expect(
      verifyExecutorRequest({
        token,
        method: 'POST',
        path: '/internal/credentials/seal',
        body,
        headers,
        nowMs: now + 120_000,
      }).ok,
    ).toBe(false);
  });
});
