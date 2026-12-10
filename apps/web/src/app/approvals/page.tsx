import type { Metadata } from 'next';
import { Cockpit } from '../../components/Cockpit';

export const metadata: Metadata = {
  title: 'Approvals',
};

export default function GlobalApprovalsPage() {
  return <Cockpit initialScope="global" initialTab="approvals" />;
}
