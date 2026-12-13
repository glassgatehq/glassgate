import type { NavTab } from '../components/types';

export const APP_BRAND = 'glassgate';

export const TAB_TITLES: Record<NavTab, string> = {
  overview: 'Overview',
  connections: 'Connected Apps',
  profiles: 'Profiles',
  firewall: 'Firewall',
  agents: 'AI Agents',
  events: 'Handoffs',
  memory: 'Memory',
  skills: 'Skills',
  approvals: 'Approvals',
  activity: 'Activity Log',
  devices: 'Devices',
  people: 'People',
  profile: 'Profile',
  settings: 'Settings',
};

export function resolveTabTitle(tab?: string | null): string {
  if (!tab) return TAB_TITLES.overview;
  if (tab === 'privacy') return TAB_TITLES.activity;
  if (tab === 'handoffs') return TAB_TITLES.events;
  return TAB_TITLES[tab as NavTab] ?? TAB_TITLES.overview;
}

export function formatWorkspaceSlugFallback(slug?: string | null): string | undefined {
  const raw = slug?.trim();
  if (!raw) return undefined;
  try {
    const decoded = decodeURIComponent(raw).trim();
    if (!decoded) return undefined;
    return decoded
      .split(/[-_]+/)
      .filter(Boolean)
      .map((part) => part.charAt(0).toUpperCase() + part.slice(1))
      .join(' ');
  } catch {
    return raw;
  }
}

export function formatTitleSegment(page: string, workspace?: string | null): string {
  const cleanPage = page.trim() || TAB_TITLES.overview;
  const cleanWorkspace = workspace?.trim();
  return cleanWorkspace ? `${cleanPage} | ${cleanWorkspace}` : cleanPage;
}

export function formatBrowserTitle(page: string, workspace?: string | null): string {
  return `${formatTitleSegment(page, workspace)} | ${APP_BRAND}`;
}
