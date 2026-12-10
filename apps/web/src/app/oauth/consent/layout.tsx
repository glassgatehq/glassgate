import type { Metadata } from 'next';

export const metadata: Metadata = {
  title: 'Authorize App',
};

export default function OAuthConsentLayout({ children }: { children: React.ReactNode }) {
  return children;
}
