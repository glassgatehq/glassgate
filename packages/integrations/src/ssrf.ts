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

function isBlockedIpv4(ip: string): boolean {
  if (!net.isIPv4(ip)) return true;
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
    inRange('192.0.2.0', 24) ||
    inRange('192.88.99.0', 24) ||
    inRange('192.168.0.0', 16) ||
    inRange('198.18.0.0', 15) ||
    inRange('198.51.100.0', 24) ||
    inRange('203.0.113.0', 24) ||
    inRange('224.0.0.0', 4) ||
    inRange('240.0.0.0', 4)
  );
}

function parseIpv6Groups(raw: string): number[] | null {
  let addr = raw;
  // Convert embedded trailing IPv4 (e.g. ::ffff:127.0.0.1 or 64:ff9b::169.254.169.254)
  if (addr.includes('.')) {
    const lastColon = addr.lastIndexOf(':');
    if (lastColon === -1) return null;
    const v4Part = addr.slice(lastColon + 1);
    if (!net.isIPv4(v4Part)) return null;
    const octets = v4Part.split('.').map(Number);
    const hi = ((octets[0]! << 8) | octets[1]!).toString(16);
    const lo = ((octets[2]! << 8) | octets[3]!).toString(16);
    addr = `${addr.slice(0, lastColon + 1)}${hi}:${lo}`;
  }

  const halves = addr.split('::');
  if (halves.length > 2) return null;

  const parsePart = (part: string): number[] | null => {
    if (!part) return [];
    const tokens = part.split(':');
    const out: number[] = [];
    for (const tok of tokens) {
      if (!/^[0-9a-f]{1,4}$/.test(tok)) return null;
      out.push(parseInt(tok, 16));
    }
    return out;
  };

  if (halves.length === 1) {
    const groups = parsePart(halves[0]!);
    return groups && groups.length === 8 ? groups : null;
  }

  const left = parsePart(halves[0]!);
  const right = parsePart(halves[1]!);
  if (!left || !right || left.length + right.length >= 8) return null;
  const missing = 8 - left.length - right.length;
  return [...left, ...new Array<number>(missing).fill(0), ...right];
}

function twoGroupsToIpv4(hi: number, lo: number): string {
  return `${(hi >> 8) & 0xff}.${hi & 0xff}.${(lo >> 8) & 0xff}.${lo & 0xff}`;
}

export function isBlockedIp(rawIp: string): boolean {
  const trimmed = rawIp.trim().replace(/^\[|\]$/g, '').toLowerCase();
  if (!trimmed) return true;
  // Any scoped IPv6 address carrying an interface zone identifier (%eth0, %lo0) is local/non-public
  if (trimmed.includes('%')) return true;

  if (net.isIPv4(trimmed)) {
    return isBlockedIpv4(trimmed);
  }
  if (net.isIPv6(trimmed)) {
    const g = parseIpv6Groups(trimmed);
    if (!g) return true;
    const [g0, g1, g2, g3, g4, g5, g6, g7] = g as [number, number, number, number, number, number, number, number];

    // ::/96 (includes :: unspecified, ::1 loopback, and deprecated IPv4-compatible ::a.b.c.d)
    if (g0 === 0 && g1 === 0 && g2 === 0 && g3 === 0 && g4 === 0 && g5 === 0) return true;
    // ::ffff:0:0/96 (IPv4-mapped IPv6, both compressed and uncompressed forms)
    if (g0 === 0 && g1 === 0 && g2 === 0 && g3 === 0 && g4 === 0 && g5 === 0xffff) {
      return isBlockedIpv4(twoGroupsToIpv4(g6, g7));
    }
    // ::ffff:0:0:0/96 (RFC 2765 IPv4-translated)
    if (g0 === 0 && g1 === 0 && g2 === 0 && g3 === 0 && g4 === 0xffff && g5 === 0) return true;
    // 64:ff9b::/96 (RFC 6052 NAT64 well-known prefix -> check embedded IPv4)
    if (g0 === 0x0064 && g1 === 0xff9b && g2 === 0 && g3 === 0 && g4 === 0 && g5 === 0) {
      return isBlockedIpv4(twoGroupsToIpv4(g6, g7));
    }
    // 64:ff9b:1::/48 (RFC 8215 local-use NAT64)
    if (g0 === 0x0064 && g1 === 0xff9b && g2 === 0x0001) return true;
    // 100::/64 (RFC 6666 discard-only)
    if (g0 === 0x0100 && g1 === 0 && g2 === 0 && g3 === 0) return true;
    // 2001::/23 (RFC 2928 / IETF protocol assignments; includes Teredo 2001::/32 & 2001:2::/48)
    if (g0 === 0x2001 && (g1 & 0xfe00) === 0x0000) return true;
    // 2001:db8::/32 (RFC 3849 documentation)
    if (g0 === 0x2001 && g1 === 0x0db8) return true;
    // 2002::/16 (RFC 3056 / RFC 7526 deprecated 6to4 IPv4-embedding)
    if (g0 === 0x2002) return true;
    // 3fff::/20 (RFC 9637 documentation)
    if (g0 === 0x3fff && (g1 & 0xf000) === 0x0000) return true;
    // fc00::/7 (Unique Local Address)
    if ((g0 & 0xfe00) === 0xfc00) return true;
    // fe80::/10 (Link-Local)
    if ((g0 & 0xffc0) === 0xfe80) return true;
    // fec0::/10 (Deprecated Site-Local)
    if ((g0 & 0xffc0) === 0xfec0) return true;
    // ff00::/8 (Multicast)
    if ((g0 & 0xff00) === 0xff00) return true;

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
  if (url.hash) {
    throw new SsrfBlockedError('URL fragments are not allowed');
  }

  const hostname = url.hostname.replace(/^\[|\]$/g, '').replace(/\.+$/, '').toLowerCase();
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
