import type { Metadata } from 'next';
import { Cockpit } from '../../../../components/Cockpit';
import { resolveTabTitle } from '../../../../lib/page-title';

export async function generateMetadata({
  params,
}: {
  params: Promise<{ workspace: string; tab?: string[] }>;
}): Promise<Metadata> {
  const { tab } = await params;
  return {
    title: resolveTabTitle(tab?.[0]),
  };
}

export default async function LegacyWorkspaceRoutePage({
  params,
}: {
  params: Promise<{ workspace: string; tab?: string[] }>;
}) {
  const { tab } = await params;
  return <Cockpit initialTab={tab?.[0]} />;
}
