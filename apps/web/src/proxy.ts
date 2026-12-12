import { NextResponse, type NextRequest } from 'next/server';

function parseOrigin(raw?: string | null): string | null {
  if (!raw) return null;
  const trimmed = raw.trim();
  if (!trimmed) return null;
  try {
    const parsed = new URL(trimmed);
    if (parsed.protocol === 'https:' || parsed.protocol === 'http:') {
      return parsed.origin;
    }
  } catch {
    // ignore invalid URL
  }
  return null;
}

function isLoopbackHost(host: string): boolean {
  const clean = host.trim().toLowerCase().replace(/^\[|\]$/g, '');
  return clean === 'localhost' || clean === '127.0.0.1' || clean === '::1';
}

function isPrivateLanIpv4(host: string): boolean {
  return /^(10\.|172\.(1[6-9]|2\d|3[01])\.|192\.168\.)/.test(host);
}

function buildContentSecurityPolicy(request: NextRequest, isHttps: boolean): string {
  const isDev = process.env.NODE_ENV === 'development';
  const reqHost = (request.headers.get('host') ?? request.nextUrl.hostname ?? '')
    .split(':')[0]
    ?.trim()
    .toLowerCase() ?? '';

  const connectOrigins = new Set<string>([
    "'self'",
    'https://challenges.cloudflare.com',
    'https://eu.i.posthog.com',
    'https://us.i.posthog.com',
  ]);

  const allowLoopbackConnect = isLoopbackHost(reqHost) || isDev;
  const envUrlCandidates = [
    process.env.GLASSGATE_API_URL,
    process.env.GLASSGATE_PUBLIC_URL,
    process.env.NEXT_PUBLIC_API_URL,
    process.env.GLASSGATE_MCP_URL,
    process.env.NEXT_PUBLIC_MCP_URL,
    process.env.GLASSGATE_POSTHOG_HOST,
    process.env.POSTHOG_HOST,
    process.env.NEXT_PUBLIC_POSTHOG_HOST,
  ];
  for (const candidate of envUrlCandidates) {
    const origin = parseOrigin(candidate);
    if (!origin) continue;
    if (!allowLoopbackConnect) {
      try {
        if (isLoopbackHost(new URL(origin).hostname)) continue;
      } catch {
        continue;
      }
    }
    connectOrigins.add(origin);
  }

  const rawDomain = (process.env.GLASSGATE_DOMAIN ?? '')
    .trim()
    .replace(/^https?:\/\//i, '')
    .replace(/\/.*$/, '')
    .toLowerCase();
  if (rawDomain && !isLoopbackHost(rawDomain)) {
    connectOrigins.add(`https://${rawDomain}`);
    if (!rawDomain.startsWith('api.')) {
      const apex = rawDomain.replace(/^app\./, '');
      connectOrigins.add(`https://api.${apex}`);
    }
  }

  if (reqHost.startsWith('app.') && reqHost.length > 4) {
    connectOrigins.add(`https://api.${reqHost.slice(4)}`);
  }

  if (isLoopbackHost(reqHost) || isDev) {
    connectOrigins.add('http://localhost:*');
    connectOrigins.add('http://127.0.0.1:*');
    if (isDev) {
      connectOrigins.add('ws://localhost:*');
      connectOrigins.add('ws://127.0.0.1:*');
    }
  } else if (isPrivateLanIpv4(reqHost)) {
    connectOrigins.add(`http://${reqHost}:4000`);
  }

  const scriptSrc = [
    "'self'",
    "'unsafe-inline'",
    'https://challenges.cloudflare.com',
    ...(isDev ? ["'unsafe-eval'"] : []),
  ].join(' ');

  const directives = [
    "default-src 'self'",
    "base-uri 'self'",
    "object-src 'none'",
    "frame-ancestors 'none'",
    "form-action 'self'",
    "frame-src 'self' https://challenges.cloudflare.com",
    `script-src ${scriptSrc}`,
    "style-src 'self' 'unsafe-inline'",
    "img-src 'self' data: blob: https:",
    "font-src 'self' data:",
    `connect-src ${Array.from(connectOrigins).join(' ')}`,
    ...(isHttps ? ['upgrade-insecure-requests'] : []),
  ];

  return directives.join('; ');
}

export function proxy(request: NextRequest) {
  const response = NextResponse.next();

  const forwardedProto = (request.headers.get('x-forwarded-proto') ?? '')
    .split(',')[0]
    ?.trim()
    .toLowerCase();
  const isHttps = forwardedProto === 'https' || request.nextUrl.protocol === 'https:';
  const reqHost = (request.headers.get('host') ?? request.nextUrl.hostname ?? '')
    .split(':')[0]
    ?.trim()
    .toLowerCase() ?? '';

  response.headers.set('Content-Security-Policy', buildContentSecurityPolicy(request, isHttps));
  response.headers.set('X-Frame-Options', 'DENY');
  response.headers.set('X-Content-Type-Options', 'nosniff');
  response.headers.set('Referrer-Policy', 'strict-origin-when-cross-origin');
  response.headers.set('Permissions-Policy', 'camera=(), microphone=(), geolocation=(), payment=(), usb=()');
  response.headers.set('Cross-Origin-Opener-Policy', 'same-origin-allow-popups');

  if (isHttps && reqHost && !isLoopbackHost(reqHost)) {
    response.headers.set('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');
  }

  return response;
}

export const config = {
  matcher: [
    '/((?!_next/static|_next/image|favicon.ico|icon.svg|icon.png|apple-touch-icon.png).*)',
  ],
};
