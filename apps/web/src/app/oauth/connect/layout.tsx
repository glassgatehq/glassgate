import type { Metadata } from 'next';

export const metadata: Metadata = {
  title: 'Connect App',
};

export default function OAuthConnectLayout({ children }: { children: React.ReactNode }) {
  return children;
}
