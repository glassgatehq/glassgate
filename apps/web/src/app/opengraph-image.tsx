import { existsSync } from 'node:fs';
import { readFile } from 'node:fs/promises';
import { join } from 'node:path';
import { ImageResponse } from 'next/og';

export const alt =
  'Glassgate — The control center for all your AI. Connect your apps once, share memory across assistants and agents, and guard every action with a firewall and approvals.';
export const size = { width: 1200, height: 630 };
export const contentType = 'image/png';

const webRoot = existsSync(join(process.cwd(), 'public', 'illustrations', 'how-it-works-sketch.jpg'))
  ? process.cwd()
  : join(process.cwd(), 'apps', 'web');

const assetsDir = join(webRoot, 'src', 'assets', 'fonts');
const illustrationsDir = join(webRoot, 'public', 'illustrations');

const [
  newsreaderMedium,
  newsreaderSemiBold,
  newsreaderItalic,
  hankenRegular,
  hankenMedium,
  ibmMonoMedium,
  logoBuffer,
  sketchBuffer,
] = await Promise.all([
  readFile(join(assetsDir, 'Newsreader-Medium.ttf')),
  readFile(join(assetsDir, 'Newsreader-SemiBold.ttf')),
  readFile(join(assetsDir, 'Newsreader-Italic.ttf')),
  readFile(join(assetsDir, 'HankenGrotesk-Regular.ttf')),
  readFile(join(assetsDir, 'HankenGrotesk-Medium.ttf')),
  readFile(join(assetsDir, 'IBMPlexMono-Medium.ttf')),
  readFile(join(illustrationsDir, 'logo-sketch.png')),
  readFile(join(illustrationsDir, 'how-it-works-sketch.jpg')),
]);

const logoSrc = `data:image/png;base64,${logoBuffer.toString('base64')}`;
const sketchSrc = `data:image/jpeg;base64,${sketchBuffer.toString('base64')}`;

const CAPABILITIES = [
  { label: 'Apps & agents', icon: 'link' as const },
  { label: 'Shared memory', icon: 'bookmark' as const },
  { label: 'Tool firewall', icon: 'shield' as const },
  { label: 'Human approvals', icon: 'check' as const },
];

function CapabilityIcon({ icon }: { icon: (typeof CAPABILITIES)[number]['icon'] }) {
  const common = {
    width: 14,
    height: 14,
    viewBox: '0 0 24 24',
    fill: 'none',
    stroke: '#585254',
    strokeWidth: 1.9,
    strokeLinecap: 'round' as const,
    strokeLinejoin: 'round' as const,
  };

  switch (icon) {
    case 'link':
      return (
        <svg {...common}>
          <path d="M9 17H7A5 5 0 0 1 7 7h2" />
          <path d="M15 7h2a5 5 0 1 1 0 10h-2" />
          <line x1="8" x2="16" y1="12" y2="12" />
        </svg>
      );
    case 'bookmark':
      return (
        <svg {...common}>
          <path d="m19 21-7-4-7 4V5a2 2 0 0 1 2-2h10a2 2 0 0 1 2 2v16z" />
        </svg>
      );
    case 'shield':
      return (
        <svg {...common}>
          <path d="M20 13c0 5-3.5 7.5-7.66 8.95a1 1 0 0 1-.67-.01C7.5 20.5 4 18 4 13V6a1 1 0 0 1 1-1c2 0 4.5-1.2 6.24-2.72a1.17 1.17 0 0 1 1.52 0C14.51 3.81 17 5 19 5a1 1 0 0 1 1 1z" />
        </svg>
      );
    case 'check':
      return (
        <svg {...common}>
          <circle cx="12" cy="12" r="10" />
          <path d="m9 12 2 2 4-4" />
        </svg>
      );
  }
}

function resolveDomainLabel(): string {
  const raw = (process.env.NEXT_PUBLIC_SITE_URL ?? process.env.GLASSGATE_WEB_ORIGIN ?? '').trim();
  if (raw) {
    try {
      const host = new URL(raw).host;
      if (host && !host.startsWith('localhost') && !host.startsWith('127.0.0.1')) {
        return host;
      }
    } catch {
      // fall back to canonical public app host
    }
  }
  return 'app.glassgate.org';
}

export default async function OpenGraphImage() {
  const domainLabel = resolveDomainLabel();

  return new ImageResponse(
    (
      <div
        style={{
          width: '100%',
          height: '100%',
          backgroundColor: '#f4efec',
          padding: 18,
          display: 'flex',
        }}
      >
        <div
          style={{
            width: '100%',
            height: '100%',
            backgroundColor: '#ffffff',
            borderRadius: 12,
            border: '1px solid rgba(31, 35, 34, 0.12)',
            padding: '38px 48px 32px 48px',
            display: 'flex',
            flexDirection: 'column',
            justifyContent: 'space-between',
          }}
        >
          {/* Top header strip */}
          <div
            style={{
              display: 'flex',
              justifyContent: 'space-between',
              alignItems: 'center',
            }}
          >
            <div
              style={{
                display: 'flex',
                alignItems: 'center',
                gap: 12,
              }}
            >
              {/* eslint-disable-next-line @next/next/no-img-element */}
              <img src={logoSrc} width={38} height={38} alt="" />
              <div
                style={{
                  display: 'flex',
                  fontFamily: 'Newsreader',
                  fontWeight: 500,
                  fontSize: 28,
                  letterSpacing: '-0.025em',
                  lineHeight: 1,
                  paddingBottom: 2,
                }}
              >
                <span style={{ color: '#1f2322' }}>glass</span>
                <span style={{ color: '#585254' }}>gate</span>
              </div>
            </div>

            <div
              style={{
                display: 'flex',
                alignItems: 'center',
                backgroundColor: '#fdfcfb',
                border: '1px solid rgba(31, 35, 34, 0.12)',
                borderRadius: 999,
                padding: '7px 16px',
                fontFamily: 'Hanken Grotesk',
                fontWeight: 500,
                fontSize: 14,
                color: '#585254',
              }}
            >
              <span>Open-source cockpit</span>
            </div>
          </div>

          {/* Center split hero */}
          <div
            style={{
              display: 'flex',
              flexDirection: 'row',
              alignItems: 'center',
              justifyContent: 'space-between',
              gap: 16,
              flex: 1,
            }}
          >
            {/* Left editorial copy */}
            <div
              style={{
                width: 505,
                display: 'flex',
                flexDirection: 'column',
                gap: 22,
              }}
            >
              <div
                style={{
                  display: 'flex',
                  flexDirection: 'column',
                  fontFamily: 'Newsreader',
                  fontWeight: 600,
                  fontSize: 52,
                  lineHeight: 1.08,
                  letterSpacing: '-0.025em',
                  color: '#1f2322',
                }}
              >
                <span>The control center</span>
                <div
                  style={{
                    display: 'flex',
                    flexDirection: 'row',
                    alignItems: 'baseline',
                    gap: 12,
                  }}
                >
                  <span>for</span>
                  <div
                    style={{
                      position: 'relative',
                      display: 'flex',
                      alignItems: 'baseline',
                    }}
                  >
                    <div
                      style={{
                        position: 'absolute',
                        left: -5,
                        right: -3,
                        bottom: 8,
                        height: 18,
                        borderRadius: 999,
                        backgroundColor: 'rgba(225, 213, 205, 0.72)',
                      }}
                    />
                    <span style={{ position: 'relative' }}>all your AI.</span>
                  </div>
                </div>
              </div>

              <div
                style={{
                  fontFamily: 'Hanken Grotesk',
                  fontWeight: 400,
                  fontSize: 19,
                  lineHeight: 1.5,
                  letterSpacing: '-0.01em',
                  color: '#585254',
                  maxWidth: 475,
                }}
              >
                Connect your apps once, share memory across your assistants and agents, and guard
                every action with a firewall and approvals.
              </div>

              <div
                style={{
                  display: 'flex',
                  flexDirection: 'column',
                  gap: 10,
                  marginTop: 4,
                }}
              >
                {[CAPABILITIES.slice(0, 2), CAPABILITIES.slice(2, 4)].map((row, rowIdx) => (
                  <div
                    key={rowIdx}
                    style={{
                      display: 'flex',
                      flexDirection: 'row',
                      alignItems: 'center',
                      gap: 10,
                    }}
                  >
                    {row.map((item) => (
                      <div
                        key={item.label}
                        style={{
                          width: 182,
                          display: 'flex',
                          alignItems: 'center',
                          gap: 8,
                          backgroundColor: '#faf7f4',
                          border: '1px solid rgba(31, 35, 34, 0.11)',
                          borderRadius: 999,
                          padding: '7px 14px 7px 13px',
                          fontFamily: 'Hanken Grotesk',
                          fontWeight: 500,
                          fontSize: 14,
                          color: '#1f2322',
                          letterSpacing: '-0.01em',
                        }}
                      >
                        <CapabilityIcon icon={item.icon} />
                        <span>{item.label}</span>
                      </div>
                    ))}
                  </div>
                ))}
              </div>
            </div>

            {/* Right hand-drawn illustration */}
            <div
              style={{
                width: 548,
                display: 'flex',
                flexDirection: 'column',
                alignItems: 'center',
                justifyContent: 'center',
              }}
            >
              {/* eslint-disable-next-line @next/next/no-img-element */}
              <img src={sketchSrc} width={548} height={306} alt="" />

              <div
                style={{
                  width: 468,
                  display: 'flex',
                  justifyContent: 'space-between',
                  alignItems: 'center',
                  marginTop: 2,
                  fontFamily: 'Hanken Grotesk',
                  fontWeight: 400,
                  fontSize: 13,
                  color: '#585254',
                  letterSpacing: '-0.01em',
                }}
              >
                <span>AI &amp; agents</span>
                <span style={{ color: '#1f2322', fontWeight: 500 }}>glassgate</span>
                <span>Apps &amp; memory</span>
              </div>
            </div>
          </div>

          {/* Bottom editorial footer */}
          <div
            style={{
              display: 'flex',
              justifyContent: 'space-between',
              alignItems: 'center',
              paddingTop: 20,
              borderTop: '1px solid rgba(31, 35, 34, 0.11)',
            }}
          >
            <span
              style={{
                fontFamily: 'IBM Plex Mono',
                fontWeight: 500,
                fontSize: 16,
                color: '#1f2322',
                letterSpacing: '-0.01em',
              }}
            >
              {domainLabel}
            </span>

            <span
              style={{
                fontFamily: 'Newsreader',
                fontStyle: 'italic',
                fontWeight: 400,
                fontSize: 19,
                color: '#585254',
              }}
            >
              Your apps. Your memory. Your rules.
            </span>
          </div>
        </div>
      </div>
    ),
    {
      ...size,
      fonts: [
        {
          name: 'Newsreader',
          data: newsreaderMedium,
          style: 'normal',
          weight: 500,
        },
        {
          name: 'Newsreader',
          data: newsreaderSemiBold,
          style: 'normal',
          weight: 600,
        },
        {
          name: 'Newsreader',
          data: newsreaderItalic,
          style: 'italic',
          weight: 400,
        },
        {
          name: 'Hanken Grotesk',
          data: hankenRegular,
          style: 'normal',
          weight: 400,
        },
        {
          name: 'Hanken Grotesk',
          data: hankenMedium,
          style: 'normal',
          weight: 500,
        },
        {
          name: 'IBM Plex Mono',
          data: ibmMonoMedium,
          style: 'normal',
          weight: 500,
        },
      ],
    },
  );
}
