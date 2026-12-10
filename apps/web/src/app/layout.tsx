import type { Metadata } from 'next';
import { Geist, Geist_Mono } from 'next/font/google';
import './globals.css';

const geistSans = Geist({
  subsets: ['latin'],
  variable: '--font-geist-sans',
});

const geistMono = Geist_Mono({
  subsets: ['latin'],
  variable: '--font-geist-mono',
});

function resolveMetadataBase(): URL {
  const candidate = (process.env.NEXT_PUBLIC_SITE_URL ?? process.env.GLASSGATE_WEB_ORIGIN ?? '').trim();
  if (candidate) {
    try {
      const parsed = new URL(candidate);
      if (!parsed.hostname.startsWith('localhost') && parsed.hostname !== '127.0.0.1') {
        return parsed;
      }
    } catch {
      // fall back to canonical public app origin
    }
  }
  return new URL('https://app.glassgate.org');
}

const metadataBase = resolveMetadataBase();

export const metadata: Metadata = {
  metadataBase,
  title: {
    default: 'glassgate',
    template: '%s | glassgate',
  },
  description:
    'Connect your apps once, share memory across your assistants and agents, and guard every action with a firewall and approvals.',
  openGraph: {
    type: 'website',
    locale: 'en_US',
    siteName: 'glassgate',
    title: 'Glassgate — The control center for all your AI',
    description:
      'Connect your apps once, share memory across your assistants and agents, and guard every action with a firewall and approvals.',
    url: metadataBase.toString().replace(/\/$/, ''),
  },
  twitter: {
    card: 'summary_large_image',
    title: 'Glassgate — The control center for all your AI',
    description:
      'Connect your apps once, share memory across your assistants and agents, and guard every action with a firewall and approvals.',
  },
};

const THEME_INIT_SCRIPT = `(function(){try{var t=localStorage.getItem('glassgate_theme');var d=t==='dark'||(!t&&window.matchMedia('(prefers-color-scheme: dark)').matches);document.documentElement.classList.toggle('dark',d);}catch(e){}})();`;

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en" className={`${geistSans.variable} ${geistMono.variable}`} suppressHydrationWarning>
      <head>
        <script dangerouslySetInnerHTML={{ __html: THEME_INIT_SCRIPT }} />
      </head>
      <body className="min-h-screen bg-background font-sans text-foreground antialiased">
        {children}
      </body>
    </html>
  );
}
