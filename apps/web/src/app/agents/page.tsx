import type { Metadata } from 'next';
import { Cockpit } from '../../components/Cockpit';

export const metadata: Metadata = {
  title: 'Agents',
};

export default function GlobalAgentsPage() {
  return <Cockpit initialScope="global" initialTab="agents" />;
}
