import type { Metadata } from 'next';
import { Cockpit } from '../../components/Cockpit';

export const metadata: Metadata = {
  title: 'Activity Log',
};

export default function GlobalActivityPage() {
  return <Cockpit initialScope="global" initialTab="activity" />;
}
