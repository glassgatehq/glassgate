import dns from 'node:dns/promises';
import net from 'node:net';

export class SsrfBlockedError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'SsrfBlockedError';
  }
}

function ipv4ToInt(ip: string): number {
  const parts = ip.split('.').map(Number);
  return (((parts[0]! << 24) >>> 0) + ((parts[1]! << 16) >>> 0) + ((parts[2]! << 8) >>> 0) + parts[3]!) >>> 0;
}

export function isBlockedIp(rawIp: string): boolean {
  const ip = rawIp.trim().toLowerCase();
  if (net.isIPv4(ip)) {
    const n = ipv4ToInt(ip);
    const inRange = (cidrBase: string, bits: number) => {
      const mask = bits === 0 ? 0 : (~0 << (32 - bits)) >>> 0;
      return (n & mask) === (ipv4ToInt(cidrBase) & mask);
    };
    return (
      inRange('0.0.0.0', 8) ||
      inRange('10.0.0.0', 8) ||
      inRange('100.64.0.0', 10) ||
      inRange('127.0.0.0', 8) ||
      inRange('169.254.0.0', 16) ||
      inRange('172.16.0.0', 12) ||
      inRange('192.0.0.0', 24) ||
      inRange('192.168.0.0', 16) ||
      inRange('198.18.0.0', 15) ||
      inRange('224.0.0.0', 4) ||
      inRange('240.0.0.0', 4)
    );
  }
  if (net.isIPv6(ip)) {
    if (ip === '::' || ip === '::1') return true;
    // IPv4-mapped IPv6 addresses (e.g. ::ffff:127.0.0.1 or ::ffff:7f00:1)
    if (ip.startsWith('::ffff:')) {
      const rest = ip.slice(7);
      if (net.isIPv4(rest)) return isBlockedIp(rest);
      // Hex form e.g. 7f00:1 or a9fe:a9fe
      const hexParts = rest.split(':');
      if (hexParts.length === 2) {
        const hi = parseInt(hexParts[0]!, 16);
        const lo = parseInt(hexParts[1]!, 16);
        if (!Number.isNaN(hi) && !Number.isNaN(lo)) {
          const v4 = `${(hi >> 8) & 0xff}.${hi & 0xff}.${(lo >> 8) & 0xff}.${lo & 0xff}`;
          return isBlockedIp(v4);
        }
      }
      return true;
    }
    // Unique local fc00::/7 (fc.. or fd..) and link-local fe80::/10
    if (ip.startsWith('fc') || ip.startsWith('fd')) return true;
    if (ip.startsWith('fe8') || ip.startsWith('fe9') || ip.startsWith('fea') || ip.startsWith('feb')) {
      return true;
    }
    if (ip.startsWith('ff')) return true; // multicast
    return false;
  }
  return true;
}

export async function validateOutboundUrl(
  rawUrl: string,
  options?: { allowedHosts?: string[]; resolveFn?: (host: string) => Promise<Array<{ address: string }>> },
): Promise<URL> {
  let url: URL;
  try {
    url = new URL(rawUrl);
  } catch {
    throw new SsrfBlockedError('Invalid outbound URL');
  }

  if (url.protocol !== 'https:') {
    throw new SsrfBlockedError(`Blocked protocol ${url.protocol}; HTTPS required`);
  }
  if (url.username || url.password) {
    throw new SsrfBlockedError('URL credentials are not allowed');
  }

  const hostname = url.hostname.replace(/^\[|\]$/g, '').toLowerCase();
  if (!hostname || hostname === 'localhost' || hostname.endsWith('.local') || hostname.endsWith('.internal')) {
    throw new SsrfBlockedError(`Blocked internal hostname: ${hostname}`);
  }

  if (options?.allowedHosts && options.allowedHosts.length > 0) {
    if (!options.allowedHosts.some((h) => h.toLowerCase() === hostname)) {
      throw new SsrfBlockedError(`Host ${hostname} is not in allowlist`);
    }
  }

  if (net.isIP(hostname)) {
    if (isBlockedIp(hostname)) {
      throw new SsrfBlockedError(`Blocked IP literal: ${hostname}`);
    }
    return url;
  }

  const resolver = options?.resolveFn ?? ((h: string) => dns.lookup(h, { all: true }));
  const records = await resolver(hostname);
  if (!records.length) {
    throw new SsrfBlockedError(`DNS resolution returned no addresses for ${hostname}`);
  }
  for (const rec of records) {
    if (isBlockedIp(rec.address)) {
      throw new SsrfBlockedError(`DNS resolved to blocked IP ${rec.address} for ${hostname}`);
    }
  }

  return url;
}

export async function safeHttpsFetch(
  rawUrl: string,
  init: RequestInit & { allowedHosts?: string[] } = {},
): Promise<Response> {
  const { allowedHosts, ...fetchInit } = init;
  const validated = await validateOutboundUrl(rawUrl, { allowedHosts });
  const response = await fetch(validated.toString(), {
    ...fetchInit,
    redirect: 'manual',
  });
  if (response.status >= 300 && response.status < 400) {
    throw new SsrfBlockedError(`Outbound HTTP redirect (${response.status}) blocked`);
  }
  return response;
}
