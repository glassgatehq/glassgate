import type { Metadata } from 'next';
import { Cockpit } from '../../components/Cockpit';

export const metadata: Metadata = {
  title: 'Settings',
};

export default function GlobalSettingsPage() {
  return <Cockpit initialScope="global" initialTab="settings" />;
}
