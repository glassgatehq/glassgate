import type { Metadata } from 'next';
import { Cockpit } from '../components/Cockpit';

export const metadata: Metadata = {
  title: 'Overview',
};

export default function HomePage() {
  return <Cockpit initialTab="overview" />;
}
