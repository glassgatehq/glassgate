import type { Metadata } from 'next';
import { Cockpit } from '../../components/Cockpit';

export const metadata: Metadata = {
  title: 'Profile',
};

export default function GlobalProfilePage() {
  return <Cockpit initialScope="global" initialTab="profile" />;
}
