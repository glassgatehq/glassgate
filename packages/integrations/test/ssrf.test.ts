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
    expect(isBlockedIp('0:0:0:0:0:0:0:1')).toBe(true);
    expect(isBlockedIp('0:0:0:0:0:0:0:0')).toBe(true);
    expect(isBlockedIp('0:0:0:0:0:ffff:7f00:1')).toBe(true);
    expect(isBlockedIp('0:0:0:0:0:ffff:169.254.169.254')).toBe(true);
    expect(isBlockedIp('::ffff:0:127.0.0.1')).toBe(true);
    expect(isBlockedIp('::127.0.0.1')).toBe(true);
    expect(isBlockedIp('64:ff9b::127.0.0.1')).toBe(true);
    expect(isBlockedIp('64:ff9b::169.254.169.254')).toBe(true);
    expect(isBlockedIp('64:ff9b:1::1')).toBe(true);
    expect(isBlockedIp('2002:7f00:0001::')).toBe(true);
    expect(isBlockedIp('2001:0000:4136:e378::1')).toBe(true);
    expect(isBlockedIp('fec0::1')).toBe(true);
    expect(isBlockedIp('100::1')).toBe(true);
    expect(isBlockedIp('2001:db8::1')).toBe(true);
    expect(isBlockedIp('fe80::1%eth0')).toBe(true);
    expect(isBlockedIp('192.0.2.1')).toBe(true);
    expect(isBlockedIp('198.51.100.1')).toBe(true);
    expect(isBlockedIp('203.0.113.1')).toBe(true);
    expect(isBlockedIp('140.82.121.6')).toBe(false);
    expect(isBlockedIp('2606:4700:4700::1111')).toBe(false);
  });

  it('rejects non-HTTPS, internal hostnames (including trailing dots), and DNS resolving to private IPs', async () => {
    await expect(validateOutboundUrl('http://api.github.com/repos')).rejects.toBeInstanceOf(
      SsrfBlockedError,
    );
    await expect(validateOutboundUrl('https://localhost/secret')).rejects.toBeInstanceOf(
      SsrfBlockedError,
    );
    await expect(validateOutboundUrl('https://localhost./secret')).rejects.toBeInstanceOf(
      SsrfBlockedError,
    );
    await expect(validateOutboundUrl('https://metadata.google.internal./latest')).rejects.toBeInstanceOf(
      SsrfBlockedError,
    );
    await expect(
      validateOutboundUrl('https://rebind.example.com/hook', {
        resolveFn: async () => [{ address: '169.254.169.254' }],
      }),
    ).rejects.toBeInstanceOf(SsrfBlockedError);
    await expect(
      validateOutboundUrl('https://nat64.example.com/hook', {
        resolveFn: async () => [{ address: '64:ff9b::169.254.169.254' }],
      }),
    ).rejects.toBeInstanceOf(SsrfBlockedError);

    const ok = await validateOutboundUrl('https://api.github.com/repos', {
      allowedHosts: ['api.github.com'],
      resolveFn: async () => [{ address: '140.82.121.6' }],
    });
    expect(ok.hostname).toBe('api.github.com');
  });
});
