import type { Metadata } from 'next';

export const metadata: Metadata = {
  title: 'Logo & Font Playground',
};

export default function LogoPlaygroundLayout({ children }: { children: React.ReactNode }) {
  return children;
}
