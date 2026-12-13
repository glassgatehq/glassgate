import type { Metadata } from 'next';
import { notFound } from 'next/navigation';
import { Cockpit } from '../../components/Cockpit';
import { resolveTabTitle } from '../../lib/page-title';

const FLAT_ROUTE_TABS = new Set([
  'overview',
  'agents',
  'events',
  'handoffs',
  'connections',
  'profiles',
  'firewall',
  'memory',
  'skills',
  'devices',
  'approvals',
  'activity',
  'privacy',
  'people',
  'profile',
  'settings',
]);

export async function generateMetadata({
  params,
}: {
  params: Promise<{ tab: string[] }>;
}): Promise<Metadata> {
  const { tab } = await params;
  const first = tab[0];
  if (!first || tab.length > 1 || !FLAT_ROUTE_TABS.has(first)) {
    return {};
  }
  return {
    title: resolveTabTitle(first),
  };
}

export default async function FlatTabRoutePage({
  params,
}: {
  params: Promise<{ tab: string[] }>;
}) {
  const { tab } = await params;
  const first = tab[0];
  if (!first || tab.length > 1 || !FLAT_ROUTE_TABS.has(first)) {
    notFound();
  }
  return <Cockpit initialTab={first} />;
}
