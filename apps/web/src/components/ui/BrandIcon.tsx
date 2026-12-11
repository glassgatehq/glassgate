'use client';

import React, { useEffect, useRef, useState } from 'react';
import { IBM_Plex_Mono } from 'next/font/google';

const ibmPlexMono = IBM_Plex_Mono({
  subsets: ['latin'],
  weight: ['600', '700'],
});

interface BrandIconProps {
  name: string;
  domain?: string;
  simpleIconSlug?: string;
  iconUrl?: string;
  fallbackIcon?: React.ReactNode;
  className?: string;
}

const CONNECTOR_BRANDS: Record<string, { name: string; domain?: string; simpleIconSlug?: string; iconUrl?: string }> = {
  brandcaptain: { name: 'BrandCaptain', domain: 'brandcaptain.ai', iconUrl: 'https://brandcaptain.ai/icon.png' },
  github: { name: 'GitHub', domain: 'github.com', simpleIconSlug: 'github' },
  linear: { name: 'Linear', domain: 'linear.app', simpleIconSlug: 'linear' },
  notion: { name: 'Notion', domain: 'notion.so', simpleIconSlug: 'notion' },
  slack: { name: 'Slack', domain: 'slack.com' },
  gmail: { name: 'Gmail', domain: 'mail.google.com', simpleIconSlug: 'gmail' },
  google_calendar: { name: 'Google Calendar', domain: 'calendar.google.com', simpleIconSlug: 'googlecalendar' },
  google_drive: { name: 'Google Drive', domain: 'drive.google.com', simpleIconSlug: 'googledrive' },
  google_docs: { name: 'Google Docs', domain: 'docs.google.com', simpleIconSlug: 'googledocs' },
  outlook: { name: 'Outlook', domain: 'outlook.com' },
  outlook_calendar: { name: 'Outlook Calendar', domain: 'outlook.com' },
  onedrive: { name: 'OneDrive', domain: 'office.com' },
  sap: { name: 'SAP', domain: 'sap.com', simpleIconSlug: 'sap' },
  figma: { name: 'Figma', domain: 'figma.com', simpleIconSlug: 'figma' },
  canva: { name: 'Canva', domain: 'canva.com' },
  dropbox: { name: 'Dropbox', domain: 'dropbox.com', simpleIconSlug: 'dropbox' },
  spotify: { name: 'Spotify', domain: 'spotify.com', simpleIconSlug: 'spotify' },
  higgsfield: { name: 'Higgsfield', domain: 'higgsfield.ai' },
  miro: { name: 'Miro', domain: 'miro.com', simpleIconSlug: 'miro' },
  todoist: { name: 'Todoist', domain: 'todoist.com', simpleIconSlug: 'todoist' },
  n8n: { name: 'n8n', domain: 'n8n.io', simpleIconSlug: 'n8n' },
  wordpress: { name: 'WordPress', domain: 'wordpress.com', simpleIconSlug: 'wordpress' },
  gitlab: { name: 'GitLab', domain: 'gitlab.com', simpleIconSlug: 'gitlab' },
  neon: { name: 'Neon', domain: 'neon.tech' },
  railway: { name: 'Railway', domain: 'railway.app', simpleIconSlug: 'railway' },
  netlify: { name: 'Netlify', domain: 'netlify.com', simpleIconSlug: 'netlify' },
  grafana: { name: 'Grafana', domain: 'grafana.com', simpleIconSlug: 'grafana' },
  postman: { name: 'Postman', domain: 'postman.com', simpleIconSlug: 'postman' },
  resend: { name: 'Resend', domain: 'resend.com', simpleIconSlug: 'resend' },
  expo: { name: 'Expo', domain: 'expo.dev', simpleIconSlug: 'expo' },
  deepwiki: { name: 'DeepWiki', domain: 'deepwiki.com' },
  asana: { name: 'Asana', domain: 'asana.com', simpleIconSlug: 'asana' },
  monday: { name: 'monday.com', domain: 'monday.com' },
  clickup: { name: 'ClickUp', domain: 'clickup.com', simpleIconSlug: 'clickup' },
  airtable: { name: 'Airtable', domain: 'airtable.com', simpleIconSlug: 'airtable' },
  intercom: { name: 'Intercom', domain: 'intercom.com', simpleIconSlug: 'intercom' },
  calendly: { name: 'Calendly', domain: 'calendly.com', simpleIconSlug: 'calendly' },
  gamma: { name: 'Gamma', domain: 'gamma.app' },
  fireflies: { name: 'Fireflies.ai', domain: 'fireflies.ai' },
  zapier: { name: 'Zapier', domain: 'zapier.com', simpleIconSlug: 'zapier' },
  paypal: { name: 'PayPal', domain: 'paypal.com', simpleIconSlug: 'paypal' },
  square: { name: 'Square', domain: 'squareup.com', simpleIconSlug: 'square' },
  mixpanel: { name: 'Mixpanel', domain: 'mixpanel.com', simpleIconSlug: 'mixpanel' },
  amplitude: { name: 'Amplitude', domain: 'amplitude.com' },
  webflow: { name: 'Webflow', domain: 'webflow.com', simpleIconSlug: 'webflow' },
  sanity: { name: 'Sanity', domain: 'sanity.io', simpleIconSlug: 'sanity' },
  contentful: { name: 'Contentful', domain: 'contentful.com', simpleIconSlug: 'contentful' },
  attio: { name: 'Attio', domain: 'attio.com' },
  klaviyo: { name: 'Klaviyo', domain: 'klaviyo.com' },
  revenuecat: { name: 'RevenueCat', domain: 'revenuecat.com' },
  render: { name: 'Render', domain: 'render.com', simpleIconSlug: 'render' },
  digitalocean: { name: 'DigitalOcean', domain: 'digitalocean.com', simpleIconSlug: 'digitalocean' },
  upstash: { name: 'Upstash', domain: 'upstash.com', simpleIconSlug: 'upstash' },
  planetscale: { name: 'PlanetScale', domain: 'planetscale.com', simpleIconSlug: 'planetscale' },
  prisma: { name: 'Prisma', domain: 'prisma.io', simpleIconSlug: 'prisma' },
  polar: { name: 'Polar', domain: 'polar.sh' },
  pagerduty: { name: 'PagerDuty', domain: 'pagerduty.com', simpleIconSlug: 'pagerduty' },
  clickhouse: { name: 'ClickHouse', domain: 'clickhouse.com', simpleIconSlug: 'clickhouse' },
  hubspot: { name: 'HubSpot', domain: 'hubspot.com', simpleIconSlug: 'hubspot' },
  exa: { name: 'Exa', domain: 'exa.ai' },
  tavily: { name: 'Tavily', domain: 'tavily.com' },
  perplexity: { name: 'Perplexity', domain: 'perplexity.ai', simpleIconSlug: 'perplexity' },
  excalidraw: { name: 'Excalidraw', domain: 'excalidraw.com', simpleIconSlug: 'excalidraw' },
  buffer: { name: 'Buffer', domain: 'buffer.com', simpleIconSlug: 'buffer' },
  ahrefs: { name: 'Ahrefs', domain: 'ahrefs.com' },
  sentry: { name: 'Sentry', domain: 'sentry.io', simpleIconSlug: 'sentry' },
  posthog: { name: 'PostHog', domain: 'posthog.com', simpleIconSlug: 'posthog' },
  cloudflare: { name: 'Cloudflare', domain: 'cloudflare.com', simpleIconSlug: 'cloudflare' },
  vercel: { name: 'Vercel', domain: 'vercel.com', simpleIconSlug: 'vercel' },
  supabase: { name: 'Supabase', domain: 'supabase.com', simpleIconSlug: 'supabase' },
  postgres: { name: 'PostgreSQL', domain: 'postgresql.org', simpleIconSlug: 'postgresql' },
  stripe: { name: 'Stripe', domain: 'stripe.com', simpleIconSlug: 'stripe' },
  datadog: { name: 'Datadog', domain: 'datadoghq.com', simpleIconSlug: 'datadog' },
  dbt: { name: 'dbt', domain: 'getdbt.com' },
  snowflake: { name: 'Snowflake', domain: 'snowflake.com', simpleIconSlug: 'snowflake' },
  bigquery: { name: 'BigQuery', domain: 'cloud.google.com', simpleIconSlug: 'googlebigquery' },
  jira: { name: 'Jira', domain: 'atlassian.com', simpleIconSlug: 'jira' },
  confluence: { name: 'Confluence', domain: 'atlassian.com', simpleIconSlug: 'confluence' },
  huggingface: { name: 'Hugging Face', domain: 'huggingface.co', simpleIconSlug: 'huggingface' },
  brave_search: { name: 'Brave Search', domain: 'search.brave.com', simpleIconSlug: 'brave' },
  firecrawl: { name: 'Firecrawl', domain: 'firecrawl.dev' },
  playwright: { name: 'Playwright', domain: 'playwright.dev' },
  context7: { name: 'Context7', domain: 'context7.com' },
  filesystem: { name: 'Files', domain: 'apple.com' },
  git: { name: 'Git', domain: 'git-scm.com', simpleIconSlug: 'git' },
  remote_mcp: { name: 'Custom App' },
};

const DOMAIN_ICON_OVERRIDES: Record<string, string> = {
  'brandcaptain.ai': 'https://brandcaptain.ai/icon.png',
  'app.brandcaptain.ai': 'https://brandcaptain.ai/icon.png',
};

export function isGenericFaviconUrl(url?: string | null): boolean {
  if (!url) return false;
  try {
    const parsed = new URL(url);
    return (
      (parsed.hostname === 'www.google.com' && parsed.pathname.startsWith('/s2/favicons')) ||
      parsed.hostname.endsWith('.gstatic.com')
    );
  } catch {
    return false;
  }
}

export function getConnectorBrand(provider: string): {
  name: string;
  domain?: string;
  simpleIconSlug?: string;
  iconUrl?: string;
} {
  const key = provider.toLowerCase();
  return CONNECTOR_BRANDS[key] ?? CONNECTOR_BRANDS[provider] ?? { name: provider };
}

export function extractBrandDomainFromUrl(urlCandidate?: string | null): string | undefined {
  if (!urlCandidate) return undefined;
  try {
    const parsed = new URL(urlCandidate);
    const host = parsed.hostname.replace(/^(mcp|api|app|docs)\./i, '').toLowerCase();
    if (!host || host === 'localhost' || /^\d+(?:\.\d+){3}$/.test(host) || !host.includes('.')) {
      return undefined;
    }
    return host;
  } catch {
    return undefined;
  }
}

export function resolveConnectionBrand(
  conn: {
    provider: string;
    base_url?: string | null;
    server_metadata?: { websiteUrl?: string; iconUrl?: string } | null;
  },
  override?: { domain?: string; simpleIconSlug?: string; iconUrl?: string },
): {
  domain?: string;
  simpleIconSlug?: string;
  iconUrl?: string;
} {
  const brand = getConnectorBrand(conn.provider);
  const domain =
    override?.domain ??
    brand.domain ??
    extractBrandDomainFromUrl(conn.server_metadata?.websiteUrl || conn.base_url);
  const simpleIconSlug = override?.simpleIconSlug ?? brand.simpleIconSlug;
  const rawServerIcon = conn.server_metadata?.iconUrl;
  const safeServerIcon =
    rawServerIcon && (!isGenericFaviconUrl(rawServerIcon) || (!domain && !simpleIconSlug))
      ? rawServerIcon
      : undefined;
  return {
    domain,
    simpleIconSlug,
    iconUrl: safeServerIcon ?? override?.iconUrl ?? brand.iconUrl,
  };
}

const AGENT_BRANDS: Record<string, { name: string; domain?: string; simpleIconSlug?: string }> = {
  claude: { name: 'Claude', domain: 'claude.ai', simpleIconSlug: 'anthropic' },
  gemini: { name: 'Gemini', domain: 'gemini.google.com', simpleIconSlug: 'googlegemini' },
  grok: { name: 'Grok', domain: 'grok.com' },
  muse: { name: 'Muse (Meta)', domain: 'ai.meta.com' },
  openclaw: { name: 'OpenClaw', domain: 'openclaw.ai' },
  cursor: { name: 'Cursor', domain: 'cursor.com', simpleIconSlug: 'cursor' },
  jetbrains: { name: 'JetBrains', domain: 'jetbrains.com', simpleIconSlug: 'jetbrains' },
  opencode: { name: 'OpenCode', domain: 'opencode.ai' },
  chatgpt: { name: 'ChatGPT', domain: 'chatgpt.com' },
  codex: { name: 'Codex', domain: 'openai.com' },
  vscode: { name: 'VS Code', domain: 'code.visualstudio.com' },
  cli: { name: 'MCP Client', domain: 'modelcontextprotocol.io' },
};

export function getAgentBrand(clientType?: string | null): {
  name: string;
  domain?: string;
  simpleIconSlug?: string;
} {
  if (!clientType) return { name: 'AI Agent' };
  const key = clientType.toLowerCase();
  return AGENT_BRANDS[key] ?? { name: clientType };
}

export function BrandIcon({ name, domain, simpleIconSlug, iconUrl, fallbackIcon, className = 'size-5' }: BrandIconProps) {
  const logoDevToken = typeof process !== 'undefined' ? process.env.NEXT_PUBLIC_LOGODEV_TOKEN : undefined;

  const sources: string[] = [];
  const validIconUrl =
    iconUrl && (iconUrl.startsWith('https://') || iconUrl.startsWith('data:image/'))
      ? iconUrl
      : undefined;
  if (validIconUrl && !isGenericFaviconUrl(validIconUrl)) {
    sources.push(validIconUrl);
  }
  const domainOverride = domain ? DOMAIN_ICON_OVERRIDES[domain.toLowerCase()] : undefined;
  if (domainOverride && !sources.includes(domainOverride)) {
    sources.push(domainOverride);
  }
  if (domain && logoDevToken) {
    sources.push(`https://img.logo.dev/${domain}?token=${encodeURIComponent(logoDevToken)}&size=64&format=png`);
  }
  if (simpleIconSlug) {
    sources.push(`https://cdn.simpleicons.org/${simpleIconSlug}`);
  }
  if (domain) {
    sources.push(`https://www.google.com/s2/favicons?domain=${encodeURIComponent(domain)}&sz=64`);
  }
  if (validIconUrl && isGenericFaviconUrl(validIconUrl) && !sources.includes(validIconUrl)) {
    sources.push(validIconUrl);
  }

  const sourcesKey = sources.join('|');
  const [sourceIndex, setSourceIndex] = useState(0);
  const [loaded, setLoaded] = useState(false);
  const imgRef = useRef<HTMLImageElement | null>(null);

  useEffect(() => {
    setSourceIndex(0);
    setLoaded(false);
  }, [sourcesKey]);

  // Handle images that resolve synchronously from browser cache before React attaches onLoad
  useEffect(() => {
    const img = imgRef.current;
    if (!img || !img.complete) return;
    if (img.naturalWidth > 0) {
      setLoaded(true);
    } else if (sourceIndex < sources.length) {
      const failedIdx = sourceIndex;
      setLoaded(false);
      setSourceIndex((prev) => (prev === failedIdx ? prev + 1 : prev));
    }
  }, [sourcesKey, sourceIndex, sources.length]);

  const fallback = fallbackIcon ? (
    <span className="flex items-center justify-center text-muted-foreground">{fallbackIcon}</span>
  ) : (
    <span className="text-[11px] font-semibold uppercase tracking-tight text-muted-foreground">
      {name.slice(0, 2)}
    </span>
  );

  if (sourceIndex >= sources.length) {
    return fallback;
  }

  const currentIdx = sourceIndex;
  const currentSrc = sources[currentIdx];

  return (
    <span className="relative flex items-center justify-center">
      {!loaded && <span className="flex items-center justify-center">{fallback}</span>}
      {/* eslint-disable-next-line @next/next/no-img-element */}
      <img
        key={currentSrc}
        ref={imgRef}
        src={currentSrc}
        alt={`${name} icon`}
        className={`${className} rounded-sm object-contain transition-opacity duration-150 ${
          loaded ? 'opacity-100' : 'absolute inset-0 opacity-0'
        }`}
        onLoad={(e) => {
          if (e.currentTarget.naturalWidth > 0) {
            setLoaded(true);
          } else {
            setLoaded(false);
            setSourceIndex((prev) => (prev === currentIdx ? prev + 1 : prev));
          }
        }}
        onError={() => {
          setLoaded(false);
          setSourceIndex((prev) => (prev === currentIdx ? prev + 1 : prev));
        }}
      />
    </span>
  );
}

/** Official 4-color Google G monogram for authentication buttons. */
export function GoogleLogo({ className = 'size-4' }: { className?: string }) {
  return (
    <svg viewBox="0 0 24 24" className={className} aria-hidden="true">
      <path
        fill="#4285F4"
        d="M23.745 12.27c0-.79-.07-1.54-.19-2.27H12v4.51h6.6c-.29 1.52-1.14 2.82-2.4 3.68v3.05h3.88c2.27-2.09 3.665-5.17 3.665-8.97Z"
      />
      <path
        fill="#34A853"
        d="M12 24c3.24 0 5.95-1.08 7.93-2.91l-3.88-3.05c-1.08.72-2.45 1.16-4.05 1.16-3.12 0-5.77-2.11-6.72-4.96H1.29v3.14C3.26 21.3 7.31 24 12 24Z"
      />
      <path
        fill="#FBBC05"
        d="M5.28 14.24c-.24-.72-.38-1.49-.38-2.24s.14-1.52.38-2.24V6.62H1.29C.47 8.24 0 10.06 0 12s.47 3.76 1.29 5.38l3.99-3.14Z"
      />
      <path
        fill="#EA4335"
        d="M12 4.75c1.77 0 3.35.61 4.6 1.8l3.42-3.42C17.95 1.19 15.24 0 12 0 7.31 0 3.26 2.7 1.29 6.62l3.99 3.14c.95-2.85 3.6-4.96 6.72-4.96Z"
      />
    </svg>
  );
}

/** Glassgate brand mark: isometric transparent cube with an agent silhouette inside (flat purple). */
export function BrandMark({ className = 'size-6' }: { className?: string }) {
  return (
    <svg
      viewBox="0 0 24 24"
      fill="none"
      xmlns="http://www.w3.org/2000/svg"
      className={`text-primary ${className}`}
      aria-hidden="true"
    >
      <path
        d="M12 2.5L20.2 7.25V16.75L12 21.5L3.8 16.75V7.25L12 2.5Z"
        stroke="currentColor"
        strokeWidth="1.8"
        strokeLinejoin="round"
      />
      <path
        d="M3.8 7.25L12 12L20.2 7.25M12 12V21.5"
        stroke="currentColor"
        strokeWidth="1.3"
        strokeLinecap="round"
        strokeLinejoin="round"
        strokeOpacity="0.4"
      />
      <path
        fillRule="evenodd"
        clipRule="evenodd"
        d="M8.5 9H15.5V15H8.5V9ZM10.1 11V12.9H11.3V11H10.1ZM12.7 11V12.9H13.9V11H12.7Z"
        fill="currentColor"
      />
    </svg>
  );
}

/** Glassgate wordmark: IBM Plex Mono (Security Mono), lower 2-tone (`glass` + `gate`). */
export function BrandWordmark({
  size = 'sm',
  suffix,
}: {
  size?: 'xs' | 'sm' | 'lg';
  suffix?: string;
}) {
  const textSize = size === 'lg' ? 'text-[26px]' : size === 'xs' ? 'text-[13px]' : 'text-[17px]';
  return (
    <span
      className={`${ibmPlexMono.className} inline-flex items-baseline font-bold tracking-[-0.04em] leading-none select-none ${textSize}`}
    >
      <span className="text-foreground">glass</span>
      <span className="text-primary">gate</span>
      {suffix && (
        <span className="ml-1.5 font-sans font-medium tracking-normal text-xs text-muted-foreground">{suffix}</span>
      )}
    </span>
  );
}
