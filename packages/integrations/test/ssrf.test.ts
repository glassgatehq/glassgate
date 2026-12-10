import { describe, it, expect } from 'vitest';
import { isBlockedIp, validateOutboundUrl, SsrfBlockedError } from '../src/index.js';

describe('SSRF, DNS Rebinding, and Redirect Protection', () => {
  it('blocks private IPv4, loopback, metadata, and IPv6 addresses', () => {
    expect(isBlockedIp('127.0.0.1')).toBe(true);
    expect(isBlockedIp('169.254.169.254')).toBe(true);
    expect(isBlockedIp('10.0.0.5')).toBe(true);
    expect(isBlockedIp('192.168.1.1')).toBe(true);
    expect(isBlockedIp('172.16.0.1')).toBe(true);
    expect(isBlockedIp('::1')).toBe(true);
    expect(isBlockedIp('fe80::1')).toBe(true);
    expect(isBlockedIp('fc00::1')).toBe(true);
    expect(isBlockedIp('::ffff:127.0.0.1')).toBe(true);
    expect(isBlockedIp('::ffff:169.254.169.254')).toBe(true);
    expect(isBlockedIp('140.82.121.6')).toBe(false);
  });

  it('rejects non-HTTPS, internal hostnames, and DNS resolving to private IPs', async () => {
    await expect(validateOutboundUrl('http://api.github.com/repos')).rejects.toBeInstanceOf(
      SsrfBlockedError,
    );
    await expect(validateOutboundUrl('https://localhost/secret')).rejects.toBeInstanceOf(
      SsrfBlockedError,
    );
    await expect(
      validateOutboundUrl('https://rebind.example.com/hook', {
        resolveFn: async () => [{ address: '169.254.169.254' }],
      }),
    ).rejects.toBeInstanceOf(SsrfBlockedError);

    const ok = await validateOutboundUrl('https://api.github.com/repos', {
      allowedHosts: ['api.github.com'],
      resolveFn: async () => [{ address: '140.82.121.6' }],
    });
    expect(ok.hostname).toBe('api.github.com');
  });
});
