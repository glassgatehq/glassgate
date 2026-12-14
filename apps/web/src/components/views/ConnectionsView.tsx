'use client';

import React, { useEffect, useMemo, useRef, useState } from 'react';
import { SUPABASE_PROJECT_REF_REGEX, extractSupabaseProjectRefFromUrl } from '@glassgate/contracts';
import { sanitizeOAuthAuthorizeUrl } from '../../lib/safe-url';
import {
  AlertTriangle,
  ArrowUpRight,
  Check,
  ChevronDown,
  ChevronRight,
  ChevronUp,
  Cloud,
  Database,
  FileText,
  Folder,
  GitBranch,
  Globe,
  Layers,
  Loader2,
  Lock,
  Mail,
  MessageSquare,
  Plug,
  Plus,
  RefreshCw,
  Server,
  Share2,
  ShieldCheck,
  Store,
  User,
  X,
} from 'lucide-react';
import { ClientSnippetModal } from '../ClientSnippetModal';
import {
  OAuthErrorBox,
  OAuthFooter,
  OAuthGlassgateTile,
  OAuthHero,
  OAuthIconTile,
} from '../oauth/OAuthConnectShell';
import { getApiBase } from '../../lib/api';
import {
  getConnectionAccountIdentity,
  getConnectionAppLabels,
  groupConnectionsByApp,
  isCustomAppProvider,
  isSameLogicalApp,
  type LogicalAppGroup,
} from '../../lib/connection-identity';
import { groupFlaggedToolsByApp, type FlaggedToolAppBundle } from '../../lib/flagged-tools';
import { FlaggedToolBundles } from '../FlaggedToolBundles';
import type {
  ConnectionItem,
  FirewallConnectionBoundary,
  FlaggedToolFinding,
  FlaggedToolItem,
  PermissionProfileItem,
} from '../types';
import { BrandIcon, extractBrandDomainFromUrl, resolveConnectionBrand } from '../ui/BrandIcon';
import { Badge } from '../ui/badge';
import { Button } from '../ui/button';
import { Dialog, DialogDescription, DialogHeader, DialogTitle } from '../ui/dialog';
import { ConfirmDialog } from '../ui/confirm-dialog';
import { Input } from '../ui/input';
import { Label } from '../ui/label';
import { CopyButton, TabsList, TabsTrigger } from '../ui/primitives-extra';
import {
  CountPill,
  LastSeenIndicator,
  ResourceSearchInput,
  RowTag,
} from '../ui/resource-list';
import { RowMenu } from '../ui/row-menu';
import { Alert, Sheet } from '../ui/sheet';
import { Skeleton } from '../ui/skeleton';
import { Switch } from '../ui/switch';

export type ConnectorProvider =
  | 'brandcaptain'
  | 'github'
  | 'linear'
  | 'gmail'
  | 'google_calendar'
  | 'google_drive'
  | 'google_docs'
  | 'outlook'
  | 'outlook_calendar'
  | 'onedrive'
  | 'sap'
  | 'notion'
  | 'slack'
  | 'cloudflare'
  | 'posthog'
  | 'context7'
  | 'figma'
  | 'canva'
  | 'dropbox'
  | 'spotify'
  | 'higgsfield'
  | 'miro'
  | 'todoist'
  | 'n8n'
  | 'wordpress'
  | 'gitlab'
  | 'neon'
  | 'railway'
  | 'netlify'
  | 'grafana'
  | 'postman'
  | 'resend'
  | 'expo'
  | 'deepwiki'
  | 'asana'
  | 'monday'
  | 'clickup'
  | 'airtable'
  | 'intercom'
  | 'calendly'
  | 'gamma'
  | 'fireflies'
  | 'zapier'
  | 'paypal'
  | 'square'
  | 'mixpanel'
  | 'amplitude'
  | 'webflow'
  | 'sanity'
  | 'contentful'
  | 'attio'
  | 'klaviyo'
  | 'revenuecat'
  | 'render'
  | 'digitalocean'
  | 'upstash'
  | 'planetscale'
  | 'prisma'
  | 'polar'
  | 'pagerduty'
  | 'clickhouse'
  | 'hubspot'
  | 'exa'
  | 'tavily'
  | 'perplexity'
  | 'excalidraw'
  | 'buffer'
  | 'ahrefs'
  | 'jira'
  | 'confluence'
  | 'sentry'
  | 'vercel'
  | 'supabase'
  | 'stripe'
  | 'huggingface'
  | 'remote_mcp';

interface CatalogItem {
  provider: ConnectorProvider;
  name: string;
  subtitle: string;
  category: 'developer' | 'data' | 'productivity' | 'custom';
  domain?: string;
  simpleIconSlug?: string;
  defaultResources: string;
  resourceLabel: string;
  resourceHelp: string;
  resourcePlaceholder: string;
  fallbackIcon: React.ReactNode;
}

const CATALOG: CatalogItem[] = [
  {
    provider: 'brandcaptain',
    name: 'BrandCaptain',
    subtitle: 'Brand guidelines, assets, images & workspace approvals',
    category: 'productivity',
    domain: 'brandcaptain.ai',
    defaultResources: 'Brand Workspace',
    resourceLabel: 'Scope limit: brand workspaces (optional)',
    resourceHelp: 'Limit AI agents to specific BrandCaptain workspaces or asset collections.',
    resourcePlaceholder: 'default-brand',
    fallbackIcon: <Share2 className="size-4" />,
  },
  {
    provider: 'github',
    name: 'GitHub',
    subtitle: 'Repositories, issues, PRs & code search',
    category: 'developer',
    domain: 'github.com',
    simpleIconSlug: 'github',
    defaultResources: 'glassgate/demo-repo',
    resourceLabel: 'Scope limit: repositories (optional)',
    resourceHelp: 'Only allow AI agents to read or open PRs in these repositories.',
    resourcePlaceholder: 'owner/repo, owner/other-repo',
    fallbackIcon: <GitBranch className="size-4" />,
  },
  {
    provider: 'linear',
    name: 'Linear',
    subtitle: 'Issues, cycles & roadmap tracking',
    category: 'developer',
    domain: 'linear.app',
    simpleIconSlug: 'linear',
    defaultResources: 'ENG, PRODUCT',
    resourceLabel: 'Scope limit: Linear teams or projects (optional)',
    resourceHelp: 'Restrict AI access to specific Linear team keys (e.g. ENG) so private teams stay isolated.',
    resourcePlaceholder: 'ENG, DESIGN',
    fallbackIcon: <Layers className="size-4" />,
  },
  {
    provider: 'supabase',
    name: 'Supabase',
    subtitle: 'Postgres, Edge Functions & auth logs',
    category: 'developer',
    domain: 'supabase.com',
    simpleIconSlug: 'supabase',
    defaultResources: 'default-project',
    resourceLabel: 'Project ref (optional)',
    resourceHelp: 'Pin this connection to a single Supabase project via ?project_ref=. Leave blank for all projects.',
    resourcePlaceholder: 'e.g. abcdefghijklmnopqrst',
    fallbackIcon: <Database className="size-4" />,
  },
  {
    provider: 'figma',
    name: 'Figma',
    subtitle: 'Design files, tokens & components',
    category: 'developer',
    domain: 'figma.com',
    simpleIconSlug: 'figma',
    defaultResources: 'Design-System',
    resourceLabel: 'Scope limit: Figma teams or files (optional)',
    resourceHelp: 'Limit which Figma files or teams AI agents can read.',
    resourcePlaceholder: 'Design-System',
    fallbackIcon: <Layers className="size-4" />,
  },
  {
    provider: 'canva',
    name: 'Canva',
    subtitle: 'Designs, brand templates & asset exports',
    category: 'productivity',
    domain: 'canva.com',
    defaultResources: 'brand-designs',
    resourceLabel: 'Scope limit: Canva folders or brands (optional)',
    resourceHelp: 'Limit which Canva brand kits or folders AI agents can access.',
    resourcePlaceholder: 'Brand Kit',
    fallbackIcon: <Layers className="size-4" />,
  },
  {
    provider: 'dropbox',
    name: 'Dropbox',
    subtitle: 'Cloud files, folders & shared links',
    category: 'productivity',
    domain: 'dropbox.com',
    simpleIconSlug: 'dropbox',
    defaultResources: 'Shared',
    resourceLabel: 'Scope limit: Dropbox folders (optional)',
    resourceHelp: 'Restrict AI file access to specific Dropbox folders.',
    resourcePlaceholder: '/Projects, /Shared',
    fallbackIcon: <Folder className="size-4" />,
  },
  {
    provider: 'miro',
    name: 'Miro',
    subtitle: 'Whiteboards, diagrams & sticky notes',
    category: 'productivity',
    domain: 'miro.com',
    simpleIconSlug: 'miro',
    defaultResources: 'team-boards',
    resourceLabel: 'Scope limit: Miro boards (optional)',
    resourceHelp: 'Restrict AI agents to specific Miro board names or IDs.',
    resourcePlaceholder: 'Architecture, Sprint-Retro',
    fallbackIcon: <Layers className="size-4" />,
  },
  {
    provider: 'todoist',
    name: 'Todoist',
    subtitle: 'Tasks, projects, labels & reminders',
    category: 'productivity',
    domain: 'todoist.com',
    simpleIconSlug: 'todoist',
    defaultResources: 'Inbox',
    resourceLabel: 'Scope limit: Todoist projects (optional)',
    resourceHelp: 'Restrict AI task access to specific Todoist projects.',
    resourcePlaceholder: 'Inbox, Work',
    fallbackIcon: <FileText className="size-4" />,
  },
  {
    provider: 'spotify',
    name: 'Spotify',
    subtitle: 'Playback control, playlists & music library',
    category: 'productivity',
    domain: 'spotify.com',
    simpleIconSlug: 'spotify',
    defaultResources: 'playlists, playback',
    resourceLabel: 'Scope limit: playlists (optional)',
    resourceHelp: 'Limit which Spotify playlists AI agents can view or modify.',
    resourcePlaceholder: 'Focus Mix, Daily',
    fallbackIcon: <Globe className="size-4" />,
  },
  {
    provider: 'higgsfield',
    name: 'Higgsfield',
    subtitle: 'AI video & image generation workflows',
    category: 'data',
    domain: 'higgsfield.ai',
    defaultResources: 'studio',
    resourceLabel: 'Scope limit: Higgsfield projects (optional)',
    resourceHelp: 'Control access to Higgsfield generation tools.',
    resourcePlaceholder: 'studio',
    fallbackIcon: <Globe className="size-4" />,
  },
  {
    provider: 'n8n',
    name: 'n8n',
    subtitle: 'Workflow automation & instance tools',
    category: 'developer',
    domain: 'n8n.io',
    simpleIconSlug: 'n8n',
    defaultResources: 'workflows',
    resourceLabel: 'Scope limit: n8n workflows (optional)',
    resourceHelp: 'Restrict which n8n workflows AI agents can trigger.',
    resourcePlaceholder: 'sync-leads, daily-digest',
    fallbackIcon: <Server className="size-4" />,
  },
  {
    provider: 'wordpress',
    name: 'WordPress',
    subtitle: 'Posts, pages, media & site management',
    category: 'productivity',
    domain: 'wordpress.com',
    simpleIconSlug: 'wordpress',
    defaultResources: 'site-posts',
    resourceLabel: 'Scope limit: WordPress sites (optional)',
    resourceHelp: 'Limit AI agents to specific WordPress site domains.',
    resourcePlaceholder: 'myblog.wordpress.com',
    fallbackIcon: <FileText className="size-4" />,
  },
  {
    provider: 'jira',
    name: 'Jira',
    subtitle: 'Tickets, sprints & release boards',
    category: 'developer',
    domain: 'atlassian.com',
    simpleIconSlug: 'jira',
    defaultResources: 'PLATFORM, CORE',
    resourceLabel: 'Scope limit: Jira projects (optional)',
    resourceHelp: 'Only expose these Jira project keys to connected AI agents.',
    resourcePlaceholder: 'PLATFORM, CORE',
    fallbackIcon: <Layers className="size-4" />,
  },
  {
    provider: 'confluence',
    name: 'Confluence',
    subtitle: 'Engineering RFCs & runbooks',
    category: 'productivity',
    domain: 'atlassian.com',
    simpleIconSlug: 'confluence',
    defaultResources: 'ENG',
    resourceLabel: 'Scope limit: Confluence spaces (optional)',
    resourceHelp: 'Restrict AI reading to approved Confluence space keys.',
    resourcePlaceholder: 'ENG, DOCS',
    fallbackIcon: <FileText className="size-4" />,
  },
  {
    provider: 'sentry',
    name: 'Sentry',
    subtitle: 'Error traces, releases & stack diagnostics',
    category: 'developer',
    domain: 'sentry.io',
    simpleIconSlug: 'sentry',
    defaultResources: 'web-prod, api-prod',
    resourceLabel: 'Scope limit: Sentry projects (optional)',
    resourceHelp: 'Limit which Sentry projects AI debugging tools can inspect.',
    resourcePlaceholder: 'web-prod, api-prod',
    fallbackIcon: <Server className="size-4" />,
  },
  {
    provider: 'vercel',
    name: 'Vercel',
    subtitle: 'Deployments, logs & preview URLs',
    category: 'developer',
    domain: 'vercel.com',
    simpleIconSlug: 'vercel',
    defaultResources: 'glassgate-web',
    resourceLabel: 'Scope limit: Vercel projects (optional)',
    resourceHelp: 'Restrict deployments and log inspection to specific projects.',
    resourcePlaceholder: 'my-web-app',
    fallbackIcon: <Cloud className="size-4" />,
  },
  {
    provider: 'cloudflare',
    name: 'Cloudflare',
    subtitle: 'Workers, DNS, R2, Zero Trust & Docs',
    category: 'developer',
    domain: 'cloudflare.com',
    simpleIconSlug: 'cloudflare',
    defaultResources: 'account',
    resourceLabel: 'Scope limit: zones or accounts (optional)',
    resourceHelp: 'Restrict DNS/Worker operations to selected Cloudflare zones.',
    resourcePlaceholder: 'example.com',
    fallbackIcon: <Cloud className="size-4" />,
  },
  {
    provider: 'stripe',
    name: 'Stripe',
    subtitle: 'Read-only billing, invoices & subscriptions',
    category: 'data',
    domain: 'stripe.com',
    simpleIconSlug: 'stripe',
    defaultResources: 'test-mode',
    resourceLabel: 'Scope limit: Stripe mode or account (optional)',
    resourceHelp: 'Keep financial queries scoped to test mode or read-only views.',
    resourcePlaceholder: 'test-mode',
    fallbackIcon: <Layers className="size-4" />,
  },
  {
    provider: 'posthog',
    name: 'PostHog',
    subtitle: 'Product analytics, funnels & feature flags',
    category: 'data',
    domain: 'posthog.com',
    simpleIconSlug: 'posthog',
    defaultResources: 'glassgate-prod',
    resourceLabel: 'Scope limit: PostHog projects (optional)',
    resourceHelp: 'Choose which PostHog projects AI tools can query.',
    resourcePlaceholder: 'my-project',
    fallbackIcon: <Layers className="size-4" />,
  },
  {
    provider: 'context7',
    name: 'Context7',
    subtitle: 'Live framework & SDK documentation',
    category: 'developer',
    domain: 'context7.com',
    defaultResources: 'public-docs',
    resourceLabel: 'Scope limit: doc libraries (optional)',
    resourceHelp: 'Restrict or allow public documentation lookup.',
    resourcePlaceholder: 'public-docs',
    fallbackIcon: <Server className="size-4" />,
  },
  {
    provider: 'huggingface',
    name: 'Hugging Face',
    subtitle: 'Models, datasets & Spaces discovery',
    category: 'data',
    domain: 'huggingface.co',
    simpleIconSlug: 'huggingface',
    defaultResources: 'public-hub',
    resourceLabel: 'Scope limit: orgs or repos (optional)',
    resourceHelp: 'Limit private model/dataset access to specific orgs.',
    resourcePlaceholder: 'my-org',
    fallbackIcon: <Globe className="size-4" />,
  },
  {
    provider: 'gmail',
    name: 'Gmail',
    subtitle: 'Read & draft email with approval gates',
    category: 'productivity',
    domain: 'mail.google.com',
    simpleIconSlug: 'gmail',
    defaultResources: 'inbox:read, drafts:create',
    resourceLabel: 'Scope limit: labels or folders (optional)',
    resourceHelp: 'Only expose specific Gmail labels to AI tools.',
    resourcePlaceholder: 'inbox, important',
    fallbackIcon: <Mail className="size-4" />,
  },
  {
    provider: 'google_calendar',
    name: 'Google Calendar',
    subtitle: 'View availability & schedule events',
    category: 'productivity',
    domain: 'calendar.google.com',
    simpleIconSlug: 'googlecalendar',
    defaultResources: 'primary',
    resourceLabel: 'Scope limit: calendars (optional)',
    resourceHelp: 'Restrict which calendars AI agents can view or schedule on.',
    resourcePlaceholder: 'primary, work',
    fallbackIcon: <FileText className="size-4" />,
  },
  {
    provider: 'google_drive',
    name: 'Google Drive',
    subtitle: 'Scoped folders & shared drives',
    category: 'productivity',
    domain: 'drive.google.com',
    simpleIconSlug: 'googledrive',
    defaultResources: 'Shared/Project-Docs',
    resourceLabel: 'Scope limit: folders (optional)',
    resourceHelp: 'Keep AI access limited to selected Drive folders.',
    resourcePlaceholder: 'Projects/Alpha',
    fallbackIcon: <Folder className="size-4" />,
  },
  {
    provider: 'google_docs',
    name: 'Google Docs',
    subtitle: 'Read & draft documents safely',
    category: 'productivity',
    domain: 'docs.google.com',
    simpleIconSlug: 'googledocs',
    defaultResources: 'Project Specs',
    resourceLabel: 'Scope limit: document folders (optional)',
    resourceHelp: 'Only allow access to documents matching these scopes.',
    resourcePlaceholder: 'Project Specs',
    fallbackIcon: <FileText className="size-4" />,
  },
  {
    provider: 'outlook',
    name: 'Outlook',
    subtitle: 'Work email & inbox governance',
    category: 'productivity',
    domain: 'outlook.com',
    defaultResources: 'inbox',
    resourceLabel: 'Scope limit: mail folders (optional)',
    resourceHelp: 'Only expose approved Outlook folders.',
    resourcePlaceholder: 'inbox',
    fallbackIcon: <Mail className="size-4" />,
  },
  {
    provider: 'outlook_calendar',
    name: 'Outlook Calendar',
    subtitle: 'Meetings & work availability',
    category: 'productivity',
    domain: 'outlook.com',
    defaultResources: 'primary',
    resourceLabel: 'Scope limit: calendars (optional)',
    resourceHelp: 'Limit which Outlook calendars AI agents can read.',
    resourcePlaceholder: 'primary',
    fallbackIcon: <FileText className="size-4" />,
  },
  {
    provider: 'onedrive',
    name: 'OneDrive',
    subtitle: 'Work files & shared folders',
    category: 'productivity',
    domain: 'office.com',
    defaultResources: 'Work/Shared',
    resourceLabel: 'Scope limit: folders (optional)',
    resourceHelp: 'Restrict file access to specific OneDrive paths.',
    resourcePlaceholder: 'Work/Shared',
    fallbackIcon: <Folder className="size-4" />,
  },
  {
    provider: 'slack',
    name: 'Slack',
    subtitle: 'Channels, threads & incident digests',
    category: 'productivity',
    domain: 'slack.com',
    defaultResources: '#engineering, #alerts',
    resourceLabel: 'Scope limit: Slack channels (optional)',
    resourceHelp: 'Restrict AI reading/posting to listed Slack channels.',
    resourcePlaceholder: '#general, #eng',
    fallbackIcon: <MessageSquare className="size-4" />,
  },
  {
    provider: 'notion',
    name: 'Notion',
    subtitle: 'Team wikis, docs & databases',
    category: 'productivity',
    domain: 'notion.so',
    simpleIconSlug: 'notion',
    defaultResources: 'Engineering Wiki',
    resourceLabel: 'Scope limit: Notion pages or DBs (optional)',
    resourceHelp: 'Only share selected Notion pages with AI tools.',
    resourcePlaceholder: 'Engineering Wiki',
    fallbackIcon: <FileText className="size-4" />,
  },
  {
    provider: 'gitlab',
    name: 'GitLab',
    subtitle: 'Repos, merge requests, issues & CI',
    category: 'developer',
    domain: 'gitlab.com',
    simpleIconSlug: 'gitlab',
    defaultResources: 'group/project',
    resourceLabel: 'Scope limit: GitLab projects (optional)',
    resourceHelp: 'Restrict AI apps to approved GitLab groups or projects.',
    resourcePlaceholder: 'my-org/my-repo',
    fallbackIcon: <GitBranch className="size-4" />,
  },
  {
    provider: 'neon',
    name: 'Neon',
    subtitle: 'Serverless Postgres databases & branches',
    category: 'developer',
    domain: 'neon.tech',
    defaultResources: 'main-branch',
    resourceLabel: 'Scope limit: Neon projects (optional)',
    resourceHelp: 'Limit AI apps to specific Neon project IDs or branches.',
    resourcePlaceholder: 'proj-name',
    fallbackIcon: <Database className="size-4" />,
  },
  {
    provider: 'railway',
    name: 'Railway',
    subtitle: 'Deployments, services, variables & logs',
    category: 'developer',
    domain: 'railway.app',
    simpleIconSlug: 'railway',
    defaultResources: 'production',
    resourceLabel: 'Scope limit: Railway environments (optional)',
    resourceHelp: 'Restrict AI access to specific Railway projects or environments.',
    resourcePlaceholder: 'staging, production',
    fallbackIcon: <Cloud className="size-4" />,
  },
  {
    provider: 'netlify',
    name: 'Netlify',
    subtitle: 'Sites, builds, deploys & functions',
    category: 'developer',
    domain: 'netlify.com',
    simpleIconSlug: 'netlify',
    defaultResources: 'sites',
    resourceLabel: 'Scope limit: Netlify sites (optional)',
    resourceHelp: 'Limit AI apps to specific Netlify sites.',
    resourcePlaceholder: 'my-site',
    fallbackIcon: <Cloud className="size-4" />,
  },
  {
    provider: 'grafana',
    name: 'Grafana',
    subtitle: 'Dashboards, PromQL metrics & alerts',
    category: 'developer',
    domain: 'grafana.com',
    simpleIconSlug: 'grafana',
    defaultResources: 'dashboards',
    resourceLabel: 'Scope limit: Grafana folders (optional)',
    resourceHelp: 'Restrict queries to specific dashboards or datasources.',
    resourcePlaceholder: 'prod-observability',
    fallbackIcon: <Server className="size-4" />,
  },
  {
    provider: 'postman',
    name: 'Postman',
    subtitle: 'API collections, specs & workspaces',
    category: 'developer',
    domain: 'postman.com',
    simpleIconSlug: 'postman',
    defaultResources: 'collections',
    resourceLabel: 'Scope limit: Postman workspaces (optional)',
    resourceHelp: 'Only expose selected Postman workspaces or collections.',
    resourcePlaceholder: 'Team API',
    fallbackIcon: <Server className="size-4" />,
  },
  {
    provider: 'resend',
    name: 'Resend',
    subtitle: 'Transactional email, domains & logs',
    category: 'developer',
    domain: 'resend.com',
    simpleIconSlug: 'resend',
    defaultResources: 'domains',
    resourceLabel: 'Scope limit: sending domains (optional)',
    resourceHelp: 'Restrict email sending to verified domains.',
    resourcePlaceholder: 'mail.example.com',
    fallbackIcon: <Mail className="size-4" />,
  },
  {
    provider: 'expo',
    name: 'Expo',
    subtitle: 'React Native EAS builds & updates',
    category: 'developer',
    domain: 'expo.dev',
    simpleIconSlug: 'expo',
    defaultResources: 'projects',
    resourceLabel: 'Scope limit: Expo projects (optional)',
    resourceHelp: 'Limit AI apps to specific Expo slugs.',
    resourcePlaceholder: '@org/app',
    fallbackIcon: <Cloud className="size-4" />,
  },
  {
    provider: 'deepwiki',
    name: 'DeepWiki',
    subtitle: 'Open-source repo architecture Q&A',
    category: 'developer',
    domain: 'deepwiki.com',
    defaultResources: 'public-repos',
    resourceLabel: 'Scope limit: repositories (optional)',
    resourceHelp: 'Controls public repository architecture lookup.',
    resourcePlaceholder: 'owner/repo',
    fallbackIcon: <Globe className="size-4" />,
  },
  {
    provider: 'asana',
    name: 'Asana',
    subtitle: 'Tasks, projects, portfolios & goals',
    category: 'productivity',
    domain: 'asana.com',
    simpleIconSlug: 'asana',
    defaultResources: 'workspace',
    resourceLabel: 'Scope limit: Asana projects (optional)',
    resourceHelp: 'Restrict AI access to specific Asana projects.',
    resourcePlaceholder: 'Q4 Roadmap',
    fallbackIcon: <Layers className="size-4" />,
  },
  {
    provider: 'monday',
    name: 'monday.com',
    subtitle: 'Boards, items, updates & workflows',
    category: 'productivity',
    domain: 'monday.com',
    defaultResources: 'boards',
    resourceLabel: 'Scope limit: monday boards (optional)',
    resourceHelp: 'Restrict AI access to selected boards.',
    resourcePlaceholder: 'Sprint Board',
    fallbackIcon: <Layers className="size-4" />,
  },
  {
    provider: 'clickup',
    name: 'ClickUp',
    subtitle: 'Tasks, docs, spaces & comments',
    category: 'productivity',
    domain: 'clickup.com',
    simpleIconSlug: 'clickup',
    defaultResources: 'spaces',
    resourceLabel: 'Scope limit: ClickUp spaces (optional)',
    resourceHelp: 'Limit which ClickUp spaces AI apps can view or update.',
    resourcePlaceholder: 'Engineering',
    fallbackIcon: <Layers className="size-4" />,
  },
  {
    provider: 'airtable',
    name: 'Airtable',
    subtitle: 'Bases, tables, views & records',
    category: 'data',
    domain: 'airtable.com',
    simpleIconSlug: 'airtable',
    defaultResources: 'bases',
    resourceLabel: 'Scope limit: Airtable bases (optional)',
    resourceHelp: 'Only share selected Airtable bases.',
    resourcePlaceholder: 'Customer CRM',
    fallbackIcon: <Database className="size-4" />,
  },
  {
    provider: 'intercom',
    name: 'Intercom',
    subtitle: 'Support inbox, tickets & contacts',
    category: 'productivity',
    domain: 'intercom.com',
    simpleIconSlug: 'intercom',
    defaultResources: 'inbox',
    resourceLabel: 'Scope limit: Intercom teams (optional)',
    resourceHelp: 'Restrict AI access to specific support teams.',
    resourcePlaceholder: 'Support',
    fallbackIcon: <MessageSquare className="size-4" />,
  },
  {
    provider: 'calendly',
    name: 'Calendly',
    subtitle: 'Scheduling links, events & availability',
    category: 'productivity',
    domain: 'calendly.com',
    simpleIconSlug: 'calendly',
    defaultResources: 'events',
    resourceLabel: 'Scope limit: event types (optional)',
    resourceHelp: 'Restrict AI scheduling to selected event types.',
    resourcePlaceholder: '30min Intro',
    fallbackIcon: <FileText className="size-4" />,
  },
  {
    provider: 'gamma',
    name: 'Gamma',
    subtitle: 'AI presentations, decks & docs',
    category: 'productivity',
    domain: 'gamma.app',
    defaultResources: 'decks',
    resourceLabel: 'Scope limit: Gamma folders (optional)',
    resourceHelp: 'Control access to Gamma presentations.',
    resourcePlaceholder: 'Pitch Decks',
    fallbackIcon: <FileText className="size-4" />,
  },
  {
    provider: 'fireflies',
    name: 'Fireflies.ai',
    subtitle: 'Meeting transcripts, notes & action items',
    category: 'productivity',
    domain: 'fireflies.ai',
    defaultResources: 'meetings',
    resourceLabel: 'Scope limit: meeting channels (optional)',
    resourceHelp: 'Restrict AI transcript access to selected channels.',
    resourcePlaceholder: 'Team Syncs',
    fallbackIcon: <MessageSquare className="size-4" />,
  },
  {
    provider: 'zapier',
    name: 'Zapier',
    subtitle: 'Run 7,000+ app automations',
    category: 'productivity',
    domain: 'zapier.com',
    simpleIconSlug: 'zapier',
    defaultResources: 'zaps',
    resourceLabel: 'Scope limit: Zapier actions (optional)',
    resourceHelp: 'Limit which enabled Zapier actions AI apps can run.',
    resourcePlaceholder: 'approved-actions',
    fallbackIcon: <Plug className="size-4" />,
  },
  {
    provider: 'paypal',
    name: 'PayPal',
    subtitle: 'Invoices, orders, disputes & payouts',
    category: 'data',
    domain: 'paypal.com',
    simpleIconSlug: 'paypal',
    defaultResources: 'sandbox',
    resourceLabel: 'Scope limit: PayPal mode (optional)',
    resourceHelp: 'Scope queries to sandbox or approved accounts.',
    resourcePlaceholder: 'sandbox',
    fallbackIcon: <Layers className="size-4" />,
  },
  {
    provider: 'square',
    name: 'Square',
    subtitle: 'Payments, catalog, orders & locations',
    category: 'data',
    domain: 'squareup.com',
    simpleIconSlug: 'square',
    defaultResources: 'merchant',
    resourceLabel: 'Scope limit: Square locations (optional)',
    resourceHelp: 'Restrict AI access to specific merchant locations.',
    resourcePlaceholder: 'main-store',
    fallbackIcon: <Layers className="size-4" />,
  },
  {
    provider: 'mixpanel',
    name: 'Mixpanel',
    subtitle: 'Funnels, retention & event analytics',
    category: 'data',
    domain: 'mixpanel.com',
    simpleIconSlug: 'mixpanel',
    defaultResources: 'projects',
    resourceLabel: 'Scope limit: Mixpanel projects (optional)',
    resourceHelp: 'Choose which Mixpanel projects AI tools can query.',
    resourcePlaceholder: 'prod-web',
    fallbackIcon: <Database className="size-4" />,
  },
  {
    provider: 'amplitude',
    name: 'Amplitude',
    subtitle: 'Behavioral cohorts, charts & metrics',
    category: 'data',
    domain: 'amplitude.com',
    defaultResources: 'analytics',
    resourceLabel: 'Scope limit: Amplitude projects (optional)',
    resourceHelp: 'Choose which Amplitude projects AI tools can inspect.',
    resourcePlaceholder: 'prod-app',
    fallbackIcon: <Database className="size-4" />,
  },
  {
    provider: 'webflow',
    name: 'Webflow',
    subtitle: 'Sites, CMS collections & publishing',
    category: 'productivity',
    domain: 'webflow.com',
    simpleIconSlug: 'webflow',
    defaultResources: 'sites',
    resourceLabel: 'Scope limit: Webflow sites (optional)',
    resourceHelp: 'Restrict AI edits to specific Webflow sites.',
    resourcePlaceholder: 'marketing-site',
    fallbackIcon: <Globe className="size-4" />,
  },
  {
    provider: 'sanity',
    name: 'Sanity',
    subtitle: 'Structured content, schemas & GROQ',
    category: 'data',
    domain: 'sanity.io',
    simpleIconSlug: 'sanity',
    defaultResources: 'datasets',
    resourceLabel: 'Scope limit: Sanity datasets (optional)',
    resourceHelp: 'Limit queries to specific Sanity projects or datasets.',
    resourcePlaceholder: 'production',
    fallbackIcon: <Database className="size-4" />,
  },
  {
    provider: 'contentful',
    name: 'Contentful',
    subtitle: 'Headless CMS entries, models & assets',
    category: 'data',
    domain: 'contentful.com',
    simpleIconSlug: 'contentful',
    defaultResources: 'spaces',
    resourceLabel: 'Scope limit: Contentful spaces (optional)',
    resourceHelp: 'Restrict AI access to selected Contentful spaces.',
    resourcePlaceholder: 'blog-space',
    fallbackIcon: <FileText className="size-4" />,
  },
  {
    provider: 'attio',
    name: 'Attio',
    subtitle: 'CRM objects, deals, lists & notes',
    category: 'data',
    domain: 'attio.com',
    defaultResources: 'crm',
    resourceLabel: 'Scope limit: Attio lists (optional)',
    resourceHelp: 'Restrict CRM access to approved lists or objects.',
    resourcePlaceholder: 'Deals, People',
    fallbackIcon: <Database className="size-4" />,
  },
  {
    provider: 'klaviyo',
    name: 'Klaviyo',
    subtitle: 'Campaigns, profiles, flows & segments',
    category: 'data',
    domain: 'klaviyo.com',
    defaultResources: 'lists',
    resourceLabel: 'Scope limit: Klaviyo lists (optional)',
    resourceHelp: 'Limit AI access to selected Klaviyo lists.',
    resourcePlaceholder: 'newsletter',
    fallbackIcon: <Mail className="size-4" />,
  },
  {
    provider: 'revenuecat',
    name: 'RevenueCat',
    subtitle: 'Subscriptions, products, paywalls & revenue charts',
    category: 'developer',
    domain: 'revenuecat.com',
    defaultResources: 'projects',
    resourceLabel: 'Scope limit: projects (optional)',
    resourceHelp: 'Limit AI access to specific RevenueCat projects.',
    resourcePlaceholder: 'my-ios-app',
    fallbackIcon: <Layers className="size-4" />,
  },
  {
    provider: 'render',
    name: 'Render',
    subtitle: 'Web services, deploys, Postgres & runtime logs',
    category: 'developer',
    domain: 'render.com',
    simpleIconSlug: 'render',
    defaultResources: 'services',
    resourceLabel: 'Scope limit: Render services (optional)',
    resourceHelp: 'Restrict access to selected Render services or environments.',
    resourcePlaceholder: 'api-prod',
    fallbackIcon: <Cloud className="size-4" />,
  },
  {
    provider: 'digitalocean',
    name: 'DigitalOcean',
    subtitle: 'Droplets, App Platform, Kubernetes & Databases',
    category: 'developer',
    domain: 'digitalocean.com',
    simpleIconSlug: 'digitalocean',
    defaultResources: 'account',
    resourceLabel: 'Scope limit: projects or clusters (optional)',
    resourceHelp: 'Limit infrastructure visibility to specific DigitalOcean projects.',
    resourcePlaceholder: 'production',
    fallbackIcon: <Cloud className="size-4" />,
  },
  {
    provider: 'upstash',
    name: 'Upstash',
    subtitle: 'Serverless Redis, QStash, Vector & Search',
    category: 'developer',
    domain: 'upstash.com',
    simpleIconSlug: 'upstash',
    defaultResources: 'databases',
    resourceLabel: 'Scope limit: Redis / QStash resources (optional)',
    resourceHelp: 'Choose which Upstash databases AI agents can inspect.',
    resourcePlaceholder: 'cache-prod',
    fallbackIcon: <Database className="size-4" />,
  },
  {
    provider: 'planetscale',
    name: 'PlanetScale',
    subtitle: 'Postgres & Vitess branches, schemas & Insights',
    category: 'developer',
    domain: 'planetscale.com',
    simpleIconSlug: 'planetscale',
    defaultResources: 'databases',
    resourceLabel: 'Scope limit: databases or branches (optional)',
    resourceHelp: 'Keep queries scoped to specific PlanetScale databases or branches.',
    resourcePlaceholder: 'main',
    fallbackIcon: <Database className="size-4" />,
  },
  {
    provider: 'prisma',
    name: 'Prisma',
    subtitle: 'Prisma Postgres databases, backups & compute',
    category: 'developer',
    domain: 'prisma.io',
    simpleIconSlug: 'prisma',
    defaultResources: 'workspace',
    resourceLabel: 'Scope limit: Prisma projects (optional)',
    resourceHelp: 'Restrict access to selected Prisma Postgres projects.',
    resourcePlaceholder: 'app-db',
    fallbackIcon: <Database className="size-4" />,
  },
  {
    provider: 'polar',
    name: 'Polar',
    subtitle: 'Developer billing, subscriptions, orders & meters',
    category: 'data',
    domain: 'polar.sh',
    defaultResources: 'organization',
    resourceLabel: 'Scope limit: Polar organization (optional)',
    resourceHelp: 'Limit billing access to a specific Polar organization.',
    resourcePlaceholder: 'my-org',
    fallbackIcon: <Layers className="size-4" />,
  },
  {
    provider: 'pagerduty',
    name: 'PagerDuty',
    subtitle: 'Incidents, on-call schedules & escalation policies',
    category: 'developer',
    domain: 'pagerduty.com',
    simpleIconSlug: 'pagerduty',
    defaultResources: 'incidents',
    resourceLabel: 'Scope limit: teams or services (optional)',
    resourceHelp: 'Restrict incident triage to specific PagerDuty teams.',
    resourcePlaceholder: 'platform-oncall',
    fallbackIcon: <Server className="size-4" />,
  },
  {
    provider: 'clickhouse',
    name: 'ClickHouse',
    subtitle: 'Cloud analytics databases & fast SQL queries',
    category: 'data',
    domain: 'clickhouse.com',
    simpleIconSlug: 'clickhouse',
    defaultResources: 'services',
    resourceLabel: 'Scope limit: ClickHouse services (optional)',
    resourceHelp: 'Choose which ClickHouse Cloud services AI can query.',
    resourcePlaceholder: 'analytics-prod',
    fallbackIcon: <Database className="size-4" />,
  },
  {
    provider: 'hubspot',
    name: 'HubSpot',
    subtitle: 'CRM contacts, deals, tickets & conversations',
    category: 'productivity',
    domain: 'hubspot.com',
    simpleIconSlug: 'hubspot',
    defaultResources: 'crm',
    resourceLabel: 'Scope limit: CRM objects (optional)',
    resourceHelp: 'Restrict which HubSpot pipelines or objects AI can access.',
    resourcePlaceholder: 'deals, contacts',
    fallbackIcon: <Globe className="size-4" />,
  },
  {
    provider: 'exa',
    name: 'Exa',
    subtitle: 'Neural web, code & company search',
    category: 'data',
    domain: 'exa.ai',
    defaultResources: 'search',
    resourceLabel: 'Scope limit: search modes (optional)',
    resourceHelp: 'Controls Exa web and code search access.',
    resourcePlaceholder: 'web, code',
    fallbackIcon: <Globe className="size-4" />,
  },
  {
    provider: 'tavily',
    name: 'Tavily',
    subtitle: 'Real-time AI web search & page extraction',
    category: 'data',
    domain: 'tavily.com',
    defaultResources: 'search',
    resourceLabel: 'Scope limit: search modes (optional)',
    resourceHelp: 'Controls Tavily web search and content extraction.',
    resourcePlaceholder: 'search, extract',
    fallbackIcon: <Globe className="size-4" />,
  },
  {
    provider: 'perplexity',
    name: 'Perplexity',
    subtitle: 'Deep web research & cited answers',
    category: 'data',
    domain: 'perplexity.ai',
    simpleIconSlug: 'perplexity',
    defaultResources: 'research',
    resourceLabel: 'Scope limit: search modes (optional)',
    resourceHelp: 'Controls Perplexity research queries from AI apps.',
    resourcePlaceholder: 'research',
    fallbackIcon: <Globe className="size-4" />,
  },
  {
    provider: 'excalidraw',
    name: 'Excalidraw',
    subtitle: 'Architecture diagrams & visual sketches',
    category: 'productivity',
    domain: 'excalidraw.com',
    simpleIconSlug: 'excalidraw',
    defaultResources: 'diagrams',
    resourceLabel: 'Scope limit: diagram boards (optional)',
    resourceHelp: 'Controls diagram generation and editing.',
    resourcePlaceholder: 'diagrams',
    fallbackIcon: <Layers className="size-4" />,
  },
  {
    provider: 'buffer',
    name: 'Buffer',
    subtitle: 'Social publishing queues, drafts & analytics',
    category: 'productivity',
    domain: 'buffer.com',
    simpleIconSlug: 'buffer',
    defaultResources: 'channels',
    resourceLabel: 'Scope limit: social channels (optional)',
    resourceHelp: 'Choose which Buffer social channels AI can draft or schedule for.',
    resourcePlaceholder: 'drafts',
    fallbackIcon: <Globe className="size-4" />,
  },
  {
    provider: 'ahrefs',
    name: 'Ahrefs',
    subtitle: 'Backlinks, keyword research & SEO site audits',
    category: 'data',
    domain: 'ahrefs.com',
    defaultResources: 'projects',
    resourceLabel: 'Scope limit: SEO projects (optional)',
    resourceHelp: 'Restrict Ahrefs queries to specific domains.',
    resourcePlaceholder: 'example.com',
    fallbackIcon: <Globe className="size-4" />,
  },
  {
    provider: 'sap',
    name: 'SAP',
    subtitle: 'SAP S/4HANA, Datasphere & Business tools',
    category: 'data',
    domain: 'sap.com',
    simpleIconSlug: 'sap',
    defaultResources: 'S4HANA, Datasphere',
    resourceLabel: 'Allowed SAP systems or modules (optional)',
    resourceHelp: 'Limit AI agents to specific SAP tenants, modules, or BTP services.',
    resourcePlaceholder: 'S4HANA, Datasphere',
    fallbackIcon: <Database className="size-4" />,
  },
  {
    provider: 'remote_mcp',
    name: 'Custom App',
    subtitle: 'Connect any custom web tool or app URL',
    category: 'custom',
    defaultResources: 'default',
    resourceLabel: 'Allowed tags or groups (optional)',
    resourceHelp: 'Optional label to limit which actions from this tool are shared.',
    resourcePlaceholder: 'tools:read',
    fallbackIcon: <Plug className="size-4" />,
  },
];

const DIRECT_MCP_PROVIDERS = new Set([
  'brandcaptain',
  'linear',
  'notion',
  'posthog',
  'sentry',
  'jira',
  'confluence',
  'supabase',
  'stripe',
  'cloudflare',
  'context7',
  'figma',
  'vercel',
  'canva',
  'dropbox',
  'miro',
  'todoist',
  'higgsfield',
  'huggingface',
  'wordpress',
  'gitlab',
  'neon',
  'railway',
  'netlify',
  'grafana',
  'postman',
  'resend',
  'expo',
  'deepwiki',
  'asana',
  'monday',
  'clickup',
  'airtable',
  'intercom',
  'calendly',
  'gamma',
  'fireflies',
  'zapier',
  'paypal',
  'square',
  'mixpanel',
  'amplitude',
  'webflow',
  'sanity',
  'contentful',
  'attio',
  'klaviyo',
  'revenuecat',
  'render',
  'digitalocean',
  'upstash',
  'planetscale',
  'prisma',
  'polar',
  'pagerduty',
  'clickhouse',
  'hubspot',
  'exa',
  'tavily',
  'perplexity',
  'excalidraw',
  'buffer',
  'ahrefs',
]);

const OAUTH_APP_PROVIDERS = new Set([
  'github',
  'slack',
  'gmail',
  'google_calendar',
  'google_drive',
  'google_docs',
  'outlook',
  'outlook_calendar',
  'onedrive',
  'spotify',
]);

function getConnectionScopeEntries(conn: ConnectionItem): string[] {
  const cleaned = (conn.allowed_resources ?? [])
    .map((entry) => entry.trim())
    .filter((entry) => Boolean(entry) && !/^https?:\/\//i.test(entry));
  if (cleaned.length > 0) return cleaned;
  if (conn.provider.toLowerCase() === 'supabase') {
    const urlRef = extractSupabaseProjectRefFromUrl(conn.base_url);
    return urlRef ? [urlRef] : [];
  }
  return [];
}

function validateSupabaseProjectRefInput(raw: string): { ref: string | null; error: string | null } {
  const trimmed = raw.trim();
  if (!trimmed) return { ref: null, error: null };
  const parts = trimmed
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);
  if (parts.length > 1) {
    return {
      ref: null,
      error:
        'Supabase MCP supports scoping a connection to one project ref (?project_ref=). Leave blank for all projects, or add a second Supabase connection.',
    };
  }
  const candidate = parts[0] ?? trimmed;
  if (!SUPABASE_PROJECT_REF_REGEX.test(candidate)) {
    return {
      ref: null,
      error: 'Enter a valid Supabase Project ID (letters, numbers, hyphens, or underscores).',
    };
  }
  return { ref: candidate, error: null };
}

function resolveConnectedBrand(c: ConnectionItem, meta?: CatalogItem): {
  domain?: string;
  simpleIconSlug?: string;
  iconUrl?: string;
} {
  return resolveConnectionBrand(c, meta);
}

function getConnectionAccountInfo(conn: ConnectionItem): {
  email: string | null;
  handle: string | null;
  accountName: string | null;
  identityLabel: string | null;
  authMethodLabel: string;
} {
  const meta = conn.server_metadata;
  const rawEmail = typeof meta?.accountEmail === 'string' ? meta.accountEmail.trim() : '';
  const fallbackDisplayEmail =
    !rawEmail && /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(conn.display_name.trim())
      ? conn.display_name.trim()
      : '';
  const email = rawEmail || fallbackDisplayEmail || null;
  const rawHandle = typeof meta?.accountHandle === 'string' ? meta.accountHandle.trim() : '';
  const handle = rawHandle ? `@${rawHandle.replace(/^@/, '')}` : null;
  const accountName =
    typeof meta?.accountName === 'string' && meta.accountName.trim()
      ? meta.accountName.trim()
      : null;
  const identityLabel = email ?? handle ?? accountName ?? null;
  const authMethodLabel =
    conn.credential_kind === 'oauth_token'
      ? 'OAuth'
      : conn.credential_kind === 'encrypted_secret'
        ? 'API key / token'
        : 'Direct connection';
  return { email, handle, accountName, identityLabel, authMethodLabel };
}

const ACTION_TITLE_CASE_MAP: Record<string, string> = {
  gmail: 'Gmail',
  github: 'GitHub',
  gitlab: 'GitLab',
  slack: 'Slack',
  linear: 'Linear',
  notion: 'Notion',
  jira: 'Jira',
  figma: 'Figma',
  drive: 'Drive',
  docs: 'Docs',
  outlook: 'Outlook',
  onedrive: 'OneDrive',
  spotify: 'Spotify',
  stripe: 'Stripe',
  vercel: 'Vercel',
  supabase: 'Supabase',
  postgres: 'Postgres',
  oauth: 'OAuth',
  id: 'ID',
  ids: 'IDs',
  url: 'URL',
  urls: 'URLs',
  api: 'API',
  pr: 'PR',
  prs: 'PRs',
  sql: 'SQL',
  mcp: 'MCP',
  html: 'HTML',
  json: 'JSON',
  csv: 'CSV',
  pdf: 'PDF',
  dns: 'DNS',
  ssh: 'SSH',
  ui: 'UI',
  ai: 'AI',
  crm: 'CRM',
  db: 'DB',
};

function getRawToolName(storedName: string): string {
  const idx = storedName.indexOf(':');
  return idx > 0 ? storedName.slice(idx + 1) : storedName;
}

function formatActionTitle(storedName: string, metaTitle?: unknown): string {
  if (typeof metaTitle === 'string' && metaTitle.trim()) {
    return metaTitle.trim();
  }
  const raw = getRawToolName(storedName);
  const spaced = raw
    .replace(/([a-z0-9])([A-Z])/g, '$1 $2')
    .replace(/([A-Z]+)([A-Z][a-z])/g, '$1 $2')
    .replace(/[_-]+/g, ' ')
    .replace(/\s+/g, ' ')
    .trim();
  if (!spaced) return raw;
  return spaced
    .split(' ')
    .map((word, index) => {
      const lower = word.toLowerCase();
      const mapped = ACTION_TITLE_CASE_MAP[lower];
      if (mapped) return mapped;
      if (index === 0) return lower.charAt(0).toUpperCase() + lower.slice(1);
      return lower;
    })
    .join(' ');
}

function renderInlineCode(text: string): React.ReactNode {
  const parts = text.split(/(`[^`]+`)/g);
  if (parts.length === 1) return text;
  return parts.map((part, idx) => {
    if (part.startsWith('`') && part.endsWith('`') && part.length > 2) {
      return (
        <code
          key={idx}
          className="rounded border border-border/80 bg-muted/70 px-1 py-0.5 font-mono text-[11px] text-foreground"
        >
          {part.slice(1, -1)}
        </code>
      );
    }
    return <React.Fragment key={idx}>{part}</React.Fragment>;
  });
}

type ProfileAppMode = 'off' | 'read' | 'write' | 'ask' | 'allow';

function getProfileAppMode(
  scopes: string[],
  provider: string,
  basePreset: 'read-only' | 'balanced' | 'custom',
  connectionId: string,
): ProfileAppMode {
  if (!scopes.includes('mcp:tools')) return 'off';
  if (scopes.includes(`conn:${connectionId}:off`)) return 'off';
  if (scopes.includes(`conn:${connectionId}:read`)) return 'read';
  if (scopes.includes(`conn:${connectionId}:allow`)) return basePreset === 'read-only' ? 'read' : 'allow';
  if (scopes.includes(`conn:${connectionId}:ask`)) return basePreset === 'read-only' ? 'read' : 'ask';
  if (scopes.includes(`conn:${connectionId}:write`)) return basePreset === 'read-only' ? 'read' : 'write';
  if (scopes.includes(`app:${provider}:off`)) return 'off';
  if (scopes.includes(`app:${provider}:read`) || basePreset === 'read-only') return 'read';
  if (scopes.includes(`app:${provider}:allow`)) return 'allow';
  if (scopes.includes(`app:${provider}:ask`)) return 'ask';
  return 'write';
}

function profileModeLabel(mode: ProfileAppMode): string {
  if (mode === 'off') return 'Off';
  if (mode === 'read') return 'Read';
  if (mode === 'write') return 'Ask writes';
  if (mode === 'ask') return 'Ask all';
  return 'Allow';
}

type ConnectionDetailTool = {
  id: string;
  name: string;
  description: string | null;
  access_mode: string;
  access_mode_override?: string | null;
  approved_by_owner?: boolean;
  firewall_status?: string;
  firewall_findings?: FlaggedToolFinding[] | null;
  metadata?: Record<string, unknown>;
};

export function ConnectionsView({
  workspaceId,
  workspaceSlug,
  connections,
  profiles = [],
  firewallBoundaries = [],
  flaggedTools = [],
  canReviewTools = true,
  safetyCeiling = 'none',
  onOpenProfiles,
  onUpdateProfile,
  onSetConnectionBoundary,
  onReviewFlaggedTool,
  onReviewConnectionTools,
  oauthCallbackUrl,
  catalogMeta,
  initialConnectProvider = null,
  onConsumeInitialConnectProvider,
  onCreate,
  onRevoke,
  onDiscoverMcp,
  onDiscoverSnapshot,
  onStartOAuth,
  onListTools,
  onListCatalog,
  onUpdateTool,
  onUpdateConnection,
  onSyncTools,
}: {
  workspaceId?: string;
  workspaceSlug?: string;
  connections: ConnectionItem[];
  profiles?: PermissionProfileItem[];
  firewallBoundaries?: FirewallConnectionBoundary[];
  flaggedTools?: FlaggedToolItem[];
  canReviewTools?: boolean;
  safetyCeiling?: 'none' | 'ask_writes' | 'read_only';
  onOpenProfiles?: () => void;
  onUpdateProfile?: (
    id: string,
    input: {
      basePreset?: 'read-only' | 'balanced' | 'custom';
      allowedScopes?: string[];
    },
  ) => Promise<void>;
  onSetConnectionBoundary?: (
    connectionId: string,
    boundary: 'private' | 'external' | 'default',
    displayName?: string,
  ) => Promise<void>;
  onReviewFlaggedTool?: (
    toolId: string,
    workspaceId: string,
    decision: 'approve' | 'block',
  ) => Promise<void>;
  onReviewConnectionTools?: (
    connectionId: string,
    workspaceId: string,
    decision: 'approve' | 'block',
    opts?: { includeBlocked?: boolean; appName?: string },
  ) => Promise<void>;
  oauthCallbackUrl?: string;
  initialConnectProvider?: ConnectorProvider | null;
  onConsumeInitialConnectProvider?: () => void;
  catalogMeta?: Array<{
    provider: string;
    authMode: string;
    defaultMcpUrl?: string;
    oauthConfigured?: boolean;
    oauthSource?: 'env' | 'workspace' | null;
    oauthSetupUrl?: string;
    oauthGroup?: string;
  }>;
  onCreate: (input: {
    provider: ConnectorProvider;
    displayName: string;
    baseUrl?: string;
    secretValue?: string;
    allowedResources: string[];
    projectRef?: string;
  }) => Promise<{ connectionId?: string } | void>;
  onRevoke: (id: string) => Promise<void>;
  onDiscoverMcp?: (input: {
    id: string;
    name: string;
    url: string;
  }) => Promise<Array<{ name: string; description?: string }>>;
  onDiscoverSnapshot?: (input: {
    id: string;
    name: string;
    url: string;
  }) => Promise<{
    requiresAuth?: boolean;
    authInfo?: {
      mode: 'cimd' | 'dcr' | 'manual_required' | 'token_only';
      ready: boolean;
      authorizationServer?: string;
      scopesSupported?: string[];
      resourceDocumentation?: string;
      message: string;
    };
    tools: Array<{ name: string; description?: string }>;
    resources?: Array<{ uri: string; name: string; title?: string; mimeType?: string }>;
    prompts?: Array<{ name: string; title?: string; description?: string }>;
    serverInfo?: { serverName?: string; title?: string; version?: string; iconUrl?: string };
  }>;
  onStartOAuth?: (input: {
    provider: string;
    connectionId?: string;
    displayName?: string;
    mcpUrl?: string;
    allowedResources?: string[];
    projectRef?: string | null;
    clientId?: string;
    clientSecret?: string;
  }) => Promise<{
    requiresAuth?: boolean;
    authorizeUrl?: string;
    connected?: boolean;
    reconnected?: boolean;
    connectionId?: string;
    toolsCount?: number;
  }>;
  onListTools?: (connectionId: string) => Promise<ConnectionDetailTool[]>;
  onListCatalog?: (connectionId: string) => Promise<{
    tools: ConnectionDetailTool[];
    resources: Array<{ id: string; uri: string; name: string; title: string | null; description: string | null; mime_type: string | null }>;
    prompts: Array<{ id: string; name: string; title: string | null; description: string | null }>;
  }>;
  onUpdateTool?: (
    connectionId: string,
    toolId: string,
    input: { accessMode?: 'read' | 'write' | null; enabled?: boolean },
  ) => Promise<{ id: string; access_mode: string; access_mode_override?: string | null; approved_by_owner?: boolean }>;
  onUpdateConnection?: (
    connectionId: string,
    input: { displayName?: string; allowedResources?: string[]; projectRef?: string | null; secretValue?: string },
  ) => Promise<
    | {
        connection?: {
          id: string;
          display_name: string;
          base_url?: string | null;
          allowed_resources: string[];
        };
      }
    | void
  >;
  onSyncTools?: (
    connectionId: string,
  ) => Promise<{ toolsCount: number; tools: Array<{ name: string; description?: string }> }>;
}) {
  const [search, setSearch] = useState('');
  const [category, setCategory] = useState<
    'all' | 'connected' | 'developer' | 'data' | 'productivity' | 'custom'
  >('all');
  const [showAllCatalog, setShowAllCatalog] = useState(false);
  const [modalItem, setModalItem] = useState<CatalogItem | null>(null);
  const [distributeTarget, setDistributeTarget] = useState<string | null>(null);
  const [toolsSheet, setToolsSheet] = useState<{
    title: string;
    tools: Array<{ id: string; name: string; description: string | null; access_mode: string }>;
  } | null>(null);
  const [detailsConn, setDetailsConn] = useState<ConnectionItem | null>(null);
  const [detailsTools, setDetailsTools] = useState<ConnectionDetailTool[]>([]);
  const [detailsResources, setDetailsResources] = useState<Array<{ id: string; uri: string; name: string; title: string | null; description: string | null; mime_type: string | null }>>([]);
  const [detailsPrompts, setDetailsPrompts] = useState<Array<{ id: string; name: string; title: string | null; description: string | null }>>([]);
  const [loadingDetailsTools, setLoadingDetailsTools] = useState(false);
  const [syncingTools, setSyncingTools] = useState(false);
  const [editDisplayName, setEditDisplayName] = useState('');
  const [editResources, setEditResources] = useState('');
  const [savingDetails, setSavingDetails] = useState(false);
  const [detailsMsg, setDetailsMsg] = useState<string | null>(null);
  const [showAccountSettings, setShowAccountSettings] = useState(false);
  const [showTechDetails, setShowTechDetails] = useState(false);
  const [toolSearch, setToolSearch] = useState('');
  const [expandedToolId, setExpandedToolId] = useState<string | null>(null);
  const [editingToolTypeId, setEditingToolTypeId] = useState<string | null>(null);
  const [updatingToolId, setUpdatingToolId] = useState<string | null>(null);
  const [reconnecting, setReconnecting] = useState(false);
  const [reconnectError, setReconnectError] = useState<string | null>(null);
  const [reconnectAuthUrl, setReconnectAuthUrl] = useState<string | null>(null);
  const [showSecretReconnect, setShowSecretReconnect] = useState(false);
  const [reconnectSecretInput, setReconnectSecretInput] = useState('');
  const [showMoreConnectOptions, setShowMoreConnectOptions] = useState(false);
  const [confirmRevokeConn, setConfirmRevokeConn] = useState<ConnectionItem | null>(null);
  const [profileGrantTarget, setProfileGrantTarget] = useState<{
    id: string;
    provider: string;
    displayName: string;
    appName?: string;
    accounts?: Array<{ id: string; provider: string; displayName: string; identityLabel?: string | null }>;
    isNewConnection: boolean;
  } | null>(null);
  const [profileGrantActiveConnId, setProfileGrantActiveConnId] = useState<string | null>(null);
  const [profileGrantModesByConn, setProfileGrantModesByConn] = useState<
    Record<string, Record<string, ProfileAppMode>>
  >({});
  const [profileGrantBoundary, setProfileGrantBoundary] = useState<'private' | 'external' | 'default' | null>(null);
  const [savingProfileGrants, setSavingProfileGrants] = useState(false);
  const [savingBoundaryId, setSavingBoundaryId] = useState<string | null>(null);
  const [profileGrantError, setProfileGrantError] = useState<string | null>(null);
  const [profileGrantFlaggedTools, setProfileGrantFlaggedTools] = useState<ConnectionDetailTool[]>([]);

  const [displayName, setDisplayName] = useState('');
  const [resourceInput, setResourceInput] = useState('');
  const [baseUrlInput, setBaseUrlInput] = useState('');
  const [secretTokenInput, setSecretTokenInput] = useState('');
  const [oauthClientId, setOauthClientId] = useState('');
  const [oauthClientSecret, setOauthClientSecret] = useState('');
  const [showOauthAppInputs, setShowOauthAppInputs] = useState(false);
  const customOAuthSectionRef = useRef<HTMLDivElement | null>(null);

  function openCustomOAuthAppInputs() {
    setShowMoreConnectOptions(true);
    setShowOauthAppInputs(true);
    requestAnimationFrame(() => {
      customOAuthSectionRef.current?.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
      customOAuthSectionRef.current?.querySelector<HTMLInputElement>('input[data-custom-oauth-client-id]')?.focus();
    });
  }
  const [connectTab, setConnectTab] = useState<'oauth' | 'token'>('oauth');
  const [pendingAuthorizeUrl, setPendingAuthorizeUrl] = useState<string | null>(null);
  const [discoveredTools, setDiscoveredTools] = useState<Array<{ name: string; description?: string }> | null>(null);
  const [discoveredMeta, setDiscoveredMeta] = useState<{
    resourcesCount: number;
    promptsCount: number;
    hasUiApps: boolean;
    serverTitle?: string;
    iconUrl?: string;
    requiresAuth?: boolean;
    authInfo?: {
      mode: 'cimd' | 'dcr' | 'manual_required' | 'token_only';
      ready: boolean;
      authorizationServer?: string;
      message: string;
    };
  } | null>(null);
  const [discoverError, setDiscoverError] = useState<string | null>(null);
  const [oauthError, setOauthError] = useState<string | null>(null);
  const [startingOAuth, setStartingOAuth] = useState(false);
  const [discovering, setDiscovering] = useState(false);
  const [saving, setSaving] = useState(false);

  const resolvedCallbackUrl =
    oauthCallbackUrl || `${getApiBase().replace(/\/+$/, '')}/v1/connections/oauth/callback`;

  const activeByProvider = useMemo(() => {
    const map = new Map<string, ConnectionItem[]>();
    for (const c of connections) {
      if (c.status !== 'active') continue;
      const list = map.get(c.provider) ?? [];
      list.push(c);
      map.set(c.provider, list);
    }
    return map;
  }, [connections]);

  const filteredCatalog = useMemo(() => {
    const q = search.trim().toLowerCase();
    return CATALOG.filter((item) => {
      const isConnected = activeByProvider.has(item.provider);
      if (category === 'connected' && !isConnected) return false;
      if (category !== 'all' && category !== 'connected' && item.category !== category) return false;
      if (!q) return true;
      return item.name.toLowerCase().includes(q) || item.subtitle.toLowerCase().includes(q);
    });
  }, [search, category, activeByProvider]);

  function openConnectModal(
    item: CatalogItem,
    suggestedSuffix?: string,
    prefill?: {
      baseUrl?: string;
      baseDisplayName?: string;
      existingCount?: number;
    },
  ) {
    setModalItem(item);
    const isCustom = isCustomAppProvider(item.provider);
    const existingCount = prefill?.existingCount ?? (isCustom ? 0 : (activeByProvider.get(item.provider) ?? []).length);
    const baseName = prefill?.baseDisplayName?.trim() || item.name;
    setDisplayName(
      suggestedSuffix
        ? `${baseName} (${suggestedSuffix})`
        : existingCount > 0
          ? `${baseName} (${existingCount + 1})`
          : baseName,
    );
    const meta = catalogMeta?.find((m) => m.provider === item.provider);
    const effectiveAuthMode =
      meta?.authMode ??
      (DIRECT_MCP_PROVIDERS.has(item.provider)
        ? 'oauth_mcp'
        : OAUTH_APP_PROVIDERS.has(item.provider)
          ? 'oauth_app'
          : 'remote_mcp');
    setResourceInput('');
    setBaseUrlInput(prefill?.baseUrl ?? meta?.defaultMcpUrl ?? '');
    setSecretTokenInput('');
    setOauthClientId('');
    setOauthClientSecret('');
    setPendingAuthorizeUrl(null);
    setShowOauthAppInputs(effectiveAuthMode === 'oauth_app' && !meta?.oauthConfigured);
    setConnectTab('oauth');
    setShowMoreConnectOptions(false);
    setDiscoveredTools(null);
    setDiscoveredMeta(null);
    setDiscoverError(null);
    setOauthError(null);
  }

  useEffect(() => {
    if (!initialConnectProvider) return;
    const item = CATALOG.find((c) => c.provider === initialConnectProvider);
    if (item) {
      openConnectModal(item);
    }
    onConsumeInitialConnectProvider?.();
  }, [initialConnectProvider, onConsumeInitialConnectProvider]);

  async function refreshDetailsCatalog(connId: string) {
    if (!onListCatalog && !onListTools) return;
    setLoadingDetailsTools(true);
    try {
      if (onListCatalog) {
        const cat = await onListCatalog(connId);
        setDetailsTools(cat.tools ?? []);
        setDetailsResources(cat.resources ?? []);
        setDetailsPrompts(cat.prompts ?? []);
      } else if (onListTools) {
        const tools = await onListTools(connId);
        setDetailsTools(tools);
      }
    } catch {
      setDetailsTools([]);
    } finally {
      setLoadingDetailsTools(false);
    }
  }

  useEffect(() => {
    if (!detailsConn) return;
    const latest = connections.find((c) => c.id === detailsConn.id);
    if (!latest) return;
    setDetailsConn(latest);
  }, [connections, detailsConn?.id]);

  function openProfileGrantModal(
    target: {
      id: string;
      provider: string;
      displayName: string;
      appName?: string;
      accounts?: ConnectionItem[];
    },
    isNewConnection: boolean,
  ) {
    const targetConn = connections.find((c) => c.id === target.id);
    const groupAccounts: Array<{ id: string; provider: string; displayName: string; identityLabel?: string | null }> =
      !isNewConnection && target.accounts && target.accounts.length > 0
        ? target.accounts.map((acc) => ({
            id: acc.id,
            provider: acc.provider,
            displayName: acc.display_name,
            identityLabel: getConnectionAccountIdentity(acc).identityLabel,
          }))
        : !isNewConnection && targetConn
          ? connections
              .filter((c) => c.status === 'active' && isSameLogicalApp(c, targetConn))
              .map((acc) => ({
                id: acc.id,
                provider: acc.provider,
                displayName: acc.display_name,
                identityLabel: getConnectionAccountIdentity(acc).identityLabel,
              }))
          : [{ id: target.id, provider: target.provider, displayName: target.displayName, identityLabel: null }];

    const effectiveAccounts =
      groupAccounts.length > 0
        ? groupAccounts
        : [{ id: target.id, provider: target.provider, displayName: target.displayName, identityLabel: null }];

    const initialByConn: Record<string, Record<string, ProfileAppMode>> = {};
    for (const acc of effectiveAccounts) {
      const perProfile: Record<string, ProfileAppMode> = {};
      for (const p of profiles) {
        perProfile[p.id] =
          isNewConnection && acc.id === target.id
            ? 'off'
            : getProfileAppMode(p.allowed_scopes ?? [], acc.provider, p.base_preset, acc.id);
      }
      initialByConn[acc.id] = perProfile;
    }

    setProfileGrantModesByConn(initialByConn);
    setProfileGrantActiveConnId(target.id);
    setProfileGrantBoundary(null);
    setProfileGrantError(null);
    setProfileGrantFlaggedTools([]);
    setProfileGrantTarget({
      id: target.id,
      provider: target.provider,
      displayName: target.displayName,
      appName: target.appName,
      accounts: effectiveAccounts,
      isNewConnection,
    });
    if (onListCatalog) {
      void onListCatalog(target.id)
        .then((cat) => {
          const flagged = (cat.tools ?? []).filter(
            (t) => t.firewall_status && t.firewall_status !== 'clean' && t.firewall_status !== 'blocked',
          );
          setProfileGrantFlaggedTools(flagged);
        })
        .catch(() => {});
    }
  }

  useEffect(() => {
    if (typeof window === 'undefined') return;
    const connId = detailsConn?.id ?? null;
    const onMsg = (ev: MessageEvent) => {
      if (
        ev.data &&
        typeof ev.data === 'object' &&
        (ev.data as { type?: string; ok?: boolean; connectionId?: string }).type === 'glassgate:oauth_connected'
      ) {
        const d = ev.data as {
          ok?: boolean;
          message?: string;
          connectionId?: string;
          provider?: string;
          displayName?: string;
          reconnected?: boolean;
        };
        if (connId) {
          if (d.ok) {
            setReconnectAuthUrl(null);
            setReconnectError(null);
            if (d.message) setDetailsMsg(d.message);
            void refreshDetailsCatalog(connId);
          } else if (d.message) {
            setReconnectError(d.message);
          }
          return;
        }
        if (d.ok && !d.reconnected && d.connectionId) {
          openProfileGrantModal(
            {
              id: d.connectionId,
              provider: d.provider ?? '',
              displayName: d.displayName ?? d.provider ?? 'Connected App',
            },
            true,
          );
        }
      }
    };
    window.addEventListener('message', onMsg);
    return () => window.removeEventListener('message', onMsg);
  }, [detailsConn?.id, profiles]);

  async function openDetailsSheet(conn: ConnectionItem) {
    setDetailsConn(conn);
    setEditDisplayName(conn.display_name);
    setEditResources(getConnectionScopeEntries(conn).join(', '));
    setDetailsMsg(null);
    setReconnectError(null);
    setReconnectAuthUrl(null);
    setShowSecretReconnect(false);
    setReconnectSecretInput('');
    setShowAccountSettings(false);
    setShowTechDetails(false);
    setToolSearch('');
    setExpandedToolId(null);
    setEditingToolTypeId(null);
    setDetailsTools([]);
    setDetailsResources([]);
    setDetailsPrompts([]);
    await refreshDetailsCatalog(conn.id);
  }

  const activeConnections = useMemo(
    () => connections.filter((c) => c.status === 'active'),
    [connections],
  );

  const connectedAppGroups = useMemo(
    () =>
      groupConnectionsByApp(
        activeConnections,
        (provider) => CATALOG.find((m) => m.provider.toLowerCase() === provider.toLowerCase())?.name,
      ),
    [activeConnections],
  );

  function openAddAccountForGroup(group: LogicalAppGroup) {
    const targetCatalog =
      CATALOG.find((m) => m.provider.toLowerCase() === group.provider.toLowerCase()) ??
      CATALOG.find((m) => m.provider === 'remote_mcp')!;
    const prefill = group.isCustom
      ? {
          baseUrl: group.primary.base_url ?? undefined,
          baseDisplayName: group.appName,
          existingCount: group.accounts.length,
        }
      : {
          baseDisplayName: group.appName,
          existingCount: group.accounts.length,
        };
    openConnectModal(targetCatalog, undefined, prefill);
  }

  const displayedCatalog = useMemo(() => {
    if (showAllCatalog || search.trim() || category !== 'all') return filteredCatalog;
    return filteredCatalog.slice(0, 8);
  }, [filteredCatalog, showAllCatalog, search, category]);

  return (
    <section className="flex flex-col gap-6">
      {/* Header */}
      <div className="flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between">
        <div className="min-w-0 flex-1">
          <h1 className="text-2xl font-semibold tracking-tight text-foreground">Connected Apps</h1>
          <p className="mt-1 text-sm text-muted-foreground">
            Connect your apps once and control what each agent can access.
          </p>
        </div>
        <Button
          variant="default"
          size="default"
          className="h-9 shrink-0 self-start sm:self-auto"
          onClick={() => openConnectModal(CATALOG.find((c) => c.provider === 'remote_mcp')!)}
        >
          <Plug className="size-4" />
          Add custom app
        </Button>
      </div>

      {/* Connected Apps Table (1 row per logical app, accounts nested cleanly inside) */}
      {connectedAppGroups.length > 0 && (
        <div className="flex flex-col gap-3">
          <div className="flex flex-wrap items-center gap-2">
            <CountPill
              filtered={connectedAppGroups.length}
              total={connectedAppGroups.length}
              singular="connected app"
              plural="connected apps"
            />
            {activeConnections.length > connectedAppGroups.length && (
              <span className="inline-flex items-center rounded-md bg-muted px-2.5 py-1 text-xs font-medium text-muted-foreground tabular-nums">
                {activeConnections.length} accounts
              </span>
            )}
          </div>

          <div className="w-full" data-testid="connected-apps-table">
            <div className="hidden md:grid md:grid-cols-[minmax(200px,1.8fr)_120px_minmax(140px,1.2fr)_120px_40px] items-center gap-4 border-b border-border py-2.5 text-[11px] font-medium uppercase tracking-wider text-muted-foreground">
              <div>App</div>
              <div>Actions</div>
              <div>Scope</div>
              <div>Status</div>
              <div className="text-right">
                <span className="sr-only">Manage</span>
              </div>
            </div>

            <div className="divide-y divide-border/70 border-t border-border md:border-t-0">
              {connectedAppGroups.map((group) => {
                const c = group.primary;
                const isMultiAccount = group.accounts.length > 1;
                const meta = CATALOG.find((m) => m.provider.toLowerCase() === group.provider.toLowerCase());
                const resolvedBrand = resolveConnectedBrand(c, group.isCustom ? undefined : meta);
                const isLocalToolless = group.provider === 'filesystem';
                const needsReconnect = group.needsReconnectCount > 0;
                const hasWarning = needsReconnect || (!isLocalToolless && group.maxToolsCount === 0);

                const accountsInProfilesCount = group.accounts.filter((acc) =>
                  profiles.some(
                    (p) => getProfileAppMode(p.allowed_scopes ?? [], acc.provider, p.base_preset, acc.id) !== 'off',
                  ),
                ).length;
                const unassignedAccountsCount = group.accounts.length - accountsInProfilesCount;
                const needsProfileAssignment =
                  profiles.length > 0 && unassignedAccountsCount > 0 && Boolean(onUpdateProfile);

                const pendingFlaggedCount = group.accounts.reduce(
                  (sum, acc) =>
                    sum +
                    Math.max(
                      acc.flagged_tool_count ?? 0,
                      flaggedTools.filter((t) => t.connection_id === acc.id && t.firewall_status !== 'blocked').length,
                    ),
                  0,
                );
                const firstFlaggedAccount =
                  group.accounts.find(
                    (acc) =>
                      (acc.flagged_tool_count ?? 0) > 0 ||
                      flaggedTools.some((t) => t.connection_id === acc.id && t.firewall_status !== 'blocked'),
                  ) ?? c;

                const appLabels = getConnectionAppLabels(c, meta?.name);
                const rowTitle = isMultiAccount ? group.appName : c.display_name;
                const singleScopeEntries = getConnectionScopeEntries(c);
                const scopeText = isMultiAccount
                  ? profiles.length > 0
                    ? `${accountsInProfilesCount} of ${group.accounts.length} in profiles`
                    : `${group.accounts.length} accounts`
                  : singleScopeEntries.length > 0
                    ? singleScopeEntries.join(', ')
                    : null;

                return (
                  <div
                    key={group.appKey}
                    data-testid={`connected-app-row-${group.appKey}`}
                    className="relative grid grid-cols-1 gap-2 py-3.5 transition-colors hover:bg-muted/35 md:grid-cols-[minmax(200px,1.8fr)_120px_minmax(140px,1.2fr)_120px_40px] md:items-center md:gap-4"
                  >
                    <div className="flex items-start gap-3 min-w-0 pr-10 md:pr-0">
                      <button
                        type="button"
                        onClick={() => openDetailsSheet(c)}
                        className="mt-0.5 flex size-8 shrink-0 items-center justify-center rounded-lg border border-border/70 bg-white/95 dark:bg-muted/60 p-1.5 cursor-pointer"
                        aria-label={`Manage ${rowTitle}`}
                      >
                        <BrandIcon
                          name={rowTitle}
                          domain={resolvedBrand.domain}
                          simpleIconSlug={resolvedBrand.simpleIconSlug}
                          iconUrl={resolvedBrand.iconUrl}
                          fallbackIcon={meta?.fallbackIcon ?? <Plug className="size-4" />}
                          className="size-4"
                        />
                      </button>
                      <div className="min-w-0 flex-1">
                        <button
                          type="button"
                          onClick={() => openDetailsSheet(c)}
                          className="block max-w-full text-left cursor-pointer"
                        >
                          <div className="flex flex-wrap items-center gap-1.5 min-w-0">
                            <span className="text-sm font-semibold text-foreground truncate hover:underline">
                              {rowTitle}
                            </span>
                            {isMultiAccount && (
                              <RowTag tone="accent">{group.accounts.length} accounts</RowTag>
                            )}
                          </div>
                          {!isMultiAccount ? (
                            <div className="text-xs text-muted-foreground truncate">
                              {(() => {
                                const accInfo = getConnectionAccountIdentity(c);
                                const providerLabel = appLabels.providerLabel;
                                return accInfo.identityLabel && accInfo.identityLabel !== c.display_name
                                  ? `${providerLabel} · ${accInfo.identityLabel}`
                                  : providerLabel;
                              })()}
                            </div>
                          ) : group.isCustom && group.hostLabel ? (
                            <div className="text-xs text-muted-foreground truncate">{group.hostLabel}</div>
                          ) : null}
                        </button>

                        {isMultiAccount && (
                          <div className="mt-1.5 flex flex-wrap items-center gap-1.5">
                            {group.accounts.map((acc) => {
                              const accInfo = getConnectionAccountIdentity(acc);
                              const accNeedsReconnect = Boolean(
                                acc.upstream_revocation_status && acc.upstream_revocation_status !== 'not_revoked',
                              );
                              const chipLabel = accInfo.identityLabel ?? acc.display_name;
                              return (
                                <button
                                  key={acc.id}
                                  type="button"
                                  onClick={() => void openDetailsSheet(acc)}
                                  title={`${acc.display_name}${accInfo.identityLabel ? ` (${accInfo.identityLabel})` : ''}`}
                                  className="inline-flex max-w-[200px] items-center gap-1.5 rounded-md border border-border/80 bg-background px-2 py-0.5 text-[11px] font-medium text-foreground/85 hover:border-foreground/30 hover:bg-muted/50 transition-colors cursor-pointer"
                                >
                                  <span
                                    aria-hidden="true"
                                    className={`size-1.5 shrink-0 rounded-full ${
                                      acc.status === 'active' && !accNeedsReconnect
                                        ? 'bg-emerald-500'
                                        : 'bg-amber-500'
                                    }`}
                                  />
                                  <span className="truncate">{chipLabel}</span>
                                </button>
                              );
                            })}
                          </div>
                        )}

                        {(needsReconnect || hasWarning || needsProfileAssignment || pendingFlaggedCount > 0) && (
                          <div className="mt-1.5 flex flex-wrap items-center gap-1.5">
                            {needsReconnect ? (
                              <RowTag tone="warning">
                                {isMultiAccount
                                  ? `${group.needsReconnectCount} ${group.needsReconnectCount === 1 ? 'account needs' : 'accounts need'} reconnect`
                                  : 'Session expired · Reconnect'}
                              </RowTag>
                            ) : hasWarning ? (
                              <RowTag tone="warning">No actions synced</RowTag>
                            ) : null}
                            {pendingFlaggedCount > 0 && (
                              <RowTag tone="warning" onClick={() => void openDetailsSheet(firstFlaggedAccount)}>
                                {pendingFlaggedCount}{' '}
                                {pendingFlaggedCount === 1 ? 'tool needs review' : 'tools need review'}
                              </RowTag>
                            )}
                            {needsProfileAssignment && (
                              <>
                                <RowTag tone="warning">
                                  {isMultiAccount && accountsInProfilesCount > 0
                                    ? `${unassignedAccountsCount} ${unassignedAccountsCount === 1 ? 'account' : 'accounts'} not in any profile`
                                    : 'Not in any profile'}
                                </RowTag>
                                <button
                                  type="button"
                                  onClick={() =>
                                    openProfileGrantModal(
                                      {
                                        id: c.id,
                                        provider: group.provider,
                                        displayName: rowTitle,
                                        appName: group.appName,
                                        accounts: group.accounts,
                                      },
                                      false,
                                    )
                                  }
                                  className="text-[11px] font-medium text-primary hover:underline cursor-pointer"
                                >
                                  {isMultiAccount ? 'Manage profile access' : 'Add to profile'}
                                </button>
                              </>
                            )}
                          </div>
                        )}
                      </div>
                    </div>

                    <div className="flex flex-wrap items-center gap-x-4 gap-y-1 pl-11 md:contents">
                      <div className="text-xs text-foreground tabular-nums">
                        {group.maxToolsCount > 0
                          ? `${group.maxToolsCount} ${group.maxToolsCount === 1 ? 'action' : 'actions'}`
                          : isLocalToolless
                            ? 'Local'
                            : '0 actions'}
                      </div>

                      <div className="min-w-0 text-xs text-muted-foreground truncate" title={scopeText ?? 'Full access'}>
                        {scopeText ?? 'All resources'}
                      </div>

                      <div>
                        <LastSeenIndicator
                          state={hasWarning ? 'warning' : 'connected'}
                          label={needsReconnect ? 'Needs reconnect' : hasWarning ? 'Needs sync' : 'Connected'}
                        />
                      </div>
                    </div>

                    <div className="absolute right-0 top-3.5 md:static md:flex md:justify-end">
                      <RowMenu
                        ariaLabel={`Actions for ${rowTitle}`}
                        className="border-transparent bg-transparent hover:border-border hover:bg-muted"
                        items={[
                          {
                            label: isMultiAccount ? `Manage app (${group.accounts.length})` : 'Manage app',
                            icon: <Store />,
                            onSelect: () => void openDetailsSheet(c),
                          },
                          {
                            label: 'Add another account',
                            icon: <Plus />,
                            onSelect: () => openAddAccountForGroup(group),
                          },
                          ...(onUpdateProfile && profiles.length > 0
                            ? [
                                {
                                  label: 'Profile access',
                                  icon: <ShieldCheck />,
                                  onSelect: () =>
                                    openProfileGrantModal(
                                      {
                                        id: c.id,
                                        provider: group.provider,
                                        displayName: rowTitle,
                                        appName: group.appName,
                                        accounts: group.accounts,
                                      },
                                      false,
                                    ),
                                },
                              ]
                            : []),
                          ...(onSyncTools && !isLocalToolless && !isMultiAccount
                            ? [
                                {
                                  label: 'Re-sync actions',
                                  icon: <RefreshCw />,
                                  onSelect: () => void onSyncTools(c.id),
                                },
                              ]
                            : []),
                          ...(!isMultiAccount
                            ? [
                                {
                                  label: 'Disconnect',
                                  icon: <Plug />,
                                  destructive: true,
                                  separatorBefore: true,
                                  onSelect: () => setConfirmRevokeConn(c),
                                },
                              ]
                            : []),
                        ]}
                      />
                    </div>
                  </div>
                );
              })}
            </div>
          </div>
        </div>
      )}

      {/* Integrations Directory */}
      <div className="flex flex-col gap-3">
        <div className="flex flex-col gap-2.5 sm:flex-row sm:items-center sm:justify-between">
          <ResourceSearchInput
            value={search}
            onChange={setSearch}
            placeholder="Search Slack, Notion, Gmail, Figma, GitHub..."
            ariaLabel="Search integrations"
            className="sm:max-w-md"
          />

          <TabsList className="self-start sm:self-auto">
            <TabsTrigger active={category === 'all'} onClick={() => setCategory('all')}>
              All ({CATALOG.length})
            </TabsTrigger>
            <TabsTrigger active={category === 'connected'} onClick={() => setCategory('connected')}>
              Connected ({activeByProvider.size})
            </TabsTrigger>
            <TabsTrigger active={category === 'developer'} onClick={() => setCategory('developer')}>
              Developer
            </TabsTrigger>
            <TabsTrigger active={category === 'data'} onClick={() => setCategory('data')}>
              Data &amp; AI
            </TabsTrigger>
            <TabsTrigger active={category === 'productivity'} onClick={() => setCategory('productivity')}>
              Productivity
            </TabsTrigger>
          </TabsList>
        </div>

        <div className="flex items-center gap-2">
          <CountPill
            filtered={filteredCatalog.length}
            total={CATALOG.length}
            singular="integration"
            plural="integrations"
            isFiltered={Boolean(search.trim() || category !== 'all')}
          />
        </div>

        <div className="border-t border-border">
          <div className="grid grid-cols-1 md:grid-cols-2">
            {displayedCatalog.map((item, idx) => {
              const activeList = activeByProvider.get(item.provider) ?? [];
              const connected = activeList.length > 0;
              return (
                <div
                  key={item.provider}
                  className={`flex items-center justify-between gap-3 py-3.5 transition-colors hover:bg-muted/35 border-b border-border/70 ${
                    idx % 2 === 0 ? 'md:pr-5 md:border-r md:border-border/70' : 'md:pl-5'
                  }`}
                >
                  <div className="flex items-center gap-3 min-w-0">
                    <div className="flex size-8 shrink-0 items-center justify-center rounded-lg border border-border/70 bg-white/95 dark:bg-muted/60 text-foreground p-1.5">
                      <BrandIcon
                        name={item.name}
                        domain={item.domain}
                        simpleIconSlug={item.simpleIconSlug}
                        fallbackIcon={item.fallbackIcon}
                        className="size-4"
                      />
                    </div>
                    <div className="min-w-0">
                      <div className="flex items-center gap-1.5">
                        <span className="text-sm font-medium truncate">{item.name}</span>
                        {connected && <RowTag tone="neutral">Connected</RowTag>}
                      </div>
                      <div className="text-xs text-muted-foreground truncate">{item.subtitle}</div>
                      {connected && (activeList.length > 1 || activeList[0]?.display_name !== item.name) && (
                        <div className="mt-1 flex flex-wrap gap-1">
                          {activeList.map((conn) => (
                            <RowTag
                              key={conn.id}
                              tone="neutral"
                              onClick={() => openDetailsSheet(conn)}
                            >
                              <span className="truncate max-w-[130px]">{conn.display_name}</span>
                              {typeof conn.tool_count === 'number' && conn.tool_count > 0 && (
                                <span className="opacity-70">· {conn.tool_count}</span>
                              )}
                            </RowTag>
                          ))}
                        </div>
                      )}
                    </div>
                  </div>

                  <div className="flex items-center gap-1.5 shrink-0">
                    {connected ? (
                      <>
                        <Button
                          variant="ghost"
                          size="sm"
                          onClick={() => {
                            const first = activeList[0];
                            if (first) openDetailsSheet(first);
                          }}
                          className="h-7 px-2.5 text-xs"
                        >
                          Manage
                        </Button>
                        <Button
                          variant="outline"
                          size="sm"
                          onClick={() => openConnectModal(item)}
                          className="h-7 px-2.5 text-xs"
                        >
                          Add
                        </Button>
                      </>
                    ) : (
                      <Button
                        variant="outline"
                        size="sm"
                        onClick={() => openConnectModal(item)}
                        className="h-7 px-3 text-xs"
                      >
                        Connect
                      </Button>
                    )}
                  </div>
                </div>
              );
            })}
          </div>
          {!search.trim() && category === 'all' && filteredCatalog.length > 8 && (
            <div className="flex items-center justify-center py-3">
              <Button
                type="button"
                variant="ghost"
                size="sm"
                className="text-xs text-muted-foreground"
                onClick={() => setShowAllCatalog((v) => !v)}
              >
                {showAllCatalog ? 'Show fewer apps' : `Browse all ${filteredCatalog.length} integrations`}
              </Button>
            </div>
          )}
        </div>
      </div>

      {/* Connected accounts are shown cleanly at the top */}

      {/* Connect App Modal — minimal Glassgate OAuth design with 1-click flow & collapsible options */}
      <Dialog
        open={Boolean(modalItem)}
        className="max-w-[464px] rounded-[24px] p-0 max-h-[90dvh] overflow-y-auto"
        onOpenChange={(v) => {
          if (!v) setModalItem(null);
        }}
      >
        {modalItem && (() => {
          const serverMeta = catalogMeta?.find((m) => m.provider === modalItem.provider);
          const effectiveAuthMode =
            serverMeta?.authMode ??
            (DIRECT_MCP_PROVIDERS.has(modalItem.provider)
              ? 'oauth_mcp'
              : OAUTH_APP_PROVIDERS.has(modalItem.provider)
                ? 'oauth_app'
                : 'remote_mcp');
          const isDirectOAuth = effectiveAuthMode === 'oauth_mcp';
          const isOAuthApp = effectiveAuthMode === 'oauth_app';
          const isCustomUrlProvider = !isDirectOAuth && !isOAuthApp;
          const needsManualUrl = isCustomUrlProvider;
          const defaultProviderUrl = serverMeta?.defaultMcpUrl ?? '';
          const urlPlaceholder =
            modalItem.provider === 'n8n'
              ? 'https://your-instance.app.n8n.cloud/mcp-server/http'
              : modalItem.provider === 'wordpress'
                ? 'https://yoursite.com/wp-json/mcp/mcp-adapter-default-server'
                : 'https://mcp.example.com/mcp';
          const needsOneTimeOAuthSetup = isOAuthApp && !serverMeta?.oauthConfigured;
          const isOpenPublicMcp =
            modalItem.provider === 'context7' ||
            modalItem.provider === 'deepwiki';
          const isSupabaseModal = modalItem.provider === 'supabase';
          const supabaseProjectValidation = isSupabaseModal
            ? validateSupabaseProjectRefInput(resourceInput)
            : { ref: null, error: null };

          async function triggerOAuthConnect() {
            if (!onStartOAuth || !modalItem) return;
            if (isSupabaseModal && supabaseProjectValidation.error) {
              setOauthError(supabaseProjectValidation.error);
              return;
            }
            setStartingOAuth(true);
            setOauthError(null);
            setPendingAuthorizeUrl(null);
            const mightOpenPopup = !isOpenPublicMcp;
            const chosenDisplayName = displayName.trim() || modalItem.name;
            const popupUrl = `/oauth/connect?provider=${encodeURIComponent(modalItem.provider)}&name=${encodeURIComponent(chosenDisplayName)}&state=connecting`;
            const popup = mightOpenPopup
              ? window.open(popupUrl, 'glassgate_oauth', 'width=480,height=660')
              : null;
            try {
              const customMcpUrl = needsManualUrl
                ? baseUrlInput.trim()
                : baseUrlInput.trim() && baseUrlInput.trim() !== defaultProviderUrl
                  ? baseUrlInput.trim()
                  : undefined;
              const parsedResources = isSupabaseModal
                ? supabaseProjectValidation.ref
                  ? [supabaseProjectValidation.ref]
                  : []
                : resourceInput
                    .split(',')
                    .map((s) => s.trim())
                    .filter(Boolean);
              const res = await onStartOAuth({
                provider: modalItem.provider,
                displayName: chosenDisplayName,
                mcpUrl: customMcpUrl,
                ...(parsedResources.length > 0 ? { allowedResources: parsedResources } : {}),
                ...(isSupabaseModal && supabaseProjectValidation.ref
                  ? { projectRef: supabaseProjectValidation.ref }
                  : {}),
                clientId: oauthClientId.trim() || undefined,
                clientSecret: oauthClientSecret.trim() || undefined,
              });
              if (res.requiresAuth && res.authorizeUrl) {
                const safeUrl = sanitizeOAuthAuthorizeUrl(res.authorizeUrl);
                if (!safeUrl) {
                  popup?.close();
                  setOauthError('Blocked unsafe OAuth authorization URL returned by upstream server.');
                  return;
                }
                if (popup && !popup.closed) {
                  popup.location.href = safeUrl;
                  popup.focus();
                  setModalItem(null);
                } else {
                  setPendingAuthorizeUrl(safeUrl);
                }
              } else if (res.connected) {
                popup?.close();
                setModalItem(null);
                if (!res.reconnected && res.connectionId) {
                  openProfileGrantModal(
                    {
                      id: res.connectionId,
                      provider: modalItem.provider,
                      displayName: chosenDisplayName,
                    },
                    true,
                  );
                }
              } else {
                popup?.close();
              }
            } catch (err) {
              popup?.close();
              setOauthError(err instanceof Error ? err.message : 'Sign-in failed');
              setShowOauthAppInputs(true);
              setShowMoreConnectOptions(true);
            } finally {
              setStartingOAuth(false);
            }
          }

          const isRemoteMcp = modalItem.provider === 'remote_mcp';
          const shortName = isRemoteMcp ? 'Custom App' : modalItem.name;

          const hasManualToken = Boolean(secretTokenInput.trim());
          const useTokenSubmit =
            (needsOneTimeOAuthSetup && connectTab === 'token') ||
            (!needsOneTimeOAuthSetup && hasManualToken) ||
            !onStartOAuth;
          const showOAuthAction = Boolean(onStartOAuth) && !useTokenSubmit;
          const showFormSubmit = useTokenSubmit;

          return (
            <form
              onSubmit={async (e) => {
                e.preventDefault();
                if (showOAuthAction) {
                  if (
                    startingOAuth ||
                    (isSupabaseModal && Boolean(supabaseProjectValidation.error)) ||
                    (needsOneTimeOAuthSetup && !oauthClientId.trim()) ||
                    (!needsOneTimeOAuthSetup && needsManualUrl && !baseUrlInput.trim())
                  ) {
                    return;
                  }
                  void triggerOAuthConnect();
                  return;
                }
                if (isSupabaseModal && supabaseProjectValidation.error) {
                  setOauthError(supabaseProjectValidation.error);
                  return;
                }
                setSaving(true);
                setOauthError(null);
                try {
                  const chosenName = displayName.trim() || shortName;
                  const chosenUrl = baseUrlInput.trim() || defaultProviderUrl || undefined;
                  const parsedResources = isSupabaseModal
                    ? supabaseProjectValidation.ref
                      ? [supabaseProjectValidation.ref]
                      : []
                    : resourceInput
                        .split(',')
                        .map((s) => s.trim())
                        .filter(Boolean);
                  const created = await onCreate({
                    provider: modalItem.provider,
                    displayName: chosenName,
                    baseUrl: chosenUrl,
                    secretValue: secretTokenInput.trim() || undefined,
                    allowedResources: parsedResources,
                    ...(isSupabaseModal && supabaseProjectValidation.ref
                      ? { projectRef: supabaseProjectValidation.ref }
                      : {}),
                  });
                  setModalItem(null);
                  if (created && typeof created === 'object' && created.connectionId) {
                    openProfileGrantModal(
                      {
                        id: created.connectionId,
                        provider: modalItem.provider,
                        displayName: chosenName,
                      },
                      true,
                    );
                  }
                } catch (err) {
                  setOauthError(err instanceof Error ? err.message : 'Unable to connect app');
                } finally {
                  setSaving(false);
                }
              }}
              className="flex flex-col"
            >
              <OAuthHero
                compact
                leftTile={<OAuthGlassgateTile size="md" />}
                rightTile={
                  <OAuthIconTile size="md">
                    <BrandIcon
                      name={shortName}
                      domain={modalItem.domain ?? extractBrandDomainFromUrl(baseUrlInput)}
                      simpleIconSlug={modalItem.simpleIconSlug}
                      iconUrl={discoveredMeta?.iconUrl}
                      fallbackIcon={modalItem.fallbackIcon}
                      className="size-6"
                    />
                  </OAuthIconTile>
                }
                status={startingOAuth || saving ? 'connecting' : oauthError ? 'error' : 'idle'}
                title={
                  startingOAuth
                    ? isRemoteMcp
                      ? 'Connecting...'
                      : `Connecting ${shortName}`
                    : isRemoteMcp
                      ? 'Connect custom app'
                      : `Connect ${shortName}`
                }
                subtitle={
                  startingOAuth
                    ? isRemoteMcp
                      ? 'Taking you to authenticate...'
                      : `Taking you to ${shortName} to authenticate...`
                    : isRemoteMcp
                        ? 'Enter an app URL to connect.'
                        : needsManualUrl
                          ? `Enter your ${shortName} URL to connect.`
                          : needsOneTimeOAuthSetup
                            ? `Link a ${shortName} OAuth app once, or paste a token.`
                            : isOpenPublicMcp
                              ? `One-click connection to ${shortName}.`
                              : `Sign in once to use ${shortName} with your agents.`
                }
              />

              <div className="px-6 pb-5 flex flex-col gap-3.5">
                {needsManualUrl && (
                  <div className="flex flex-col gap-2">
                    <Label htmlFor="conn-url" className="text-xs text-muted-foreground">
                      App URL
                    </Label>
                    <div className="flex gap-2">
                      <Input
                        id="conn-url"
                        type="url"
                        value={baseUrlInput}
                        onChange={(e) => setBaseUrlInput(e.target.value)}
                        placeholder={urlPlaceholder}
                        className="h-9 rounded-xl font-mono text-xs flex-1"
                      />
                      {(onDiscoverSnapshot || onDiscoverMcp) && (
                        <Button
                          type="button"
                          variant="outline"
                          size="sm"
                          className="h-9 rounded-xl px-3"
                          disabled={discovering || !baseUrlInput.trim()}
                          onClick={async () => {
                            setDiscovering(true);
                            setDiscoverError(null);
                            try {
                              const input = {
                                id: displayName.trim().toLowerCase().replace(/[^a-z0-9-]+/g, '-') || 'custom-app',
                                name: displayName.trim() || 'Custom App',
                                url: baseUrlInput.trim(),
                              };
                              if (onDiscoverSnapshot) {
                                const snap = await onDiscoverSnapshot(input);
                                setDiscoveredTools(snap.tools ?? []);
                                const resList = snap.resources ?? [];
                                const promptList = snap.prompts ?? [];
                                const srvTitle = snap.serverInfo?.title ?? snap.serverInfo?.serverName;
                                setDiscoveredMeta({
                                  resourcesCount: resList.length,
                                  promptsCount: promptList.length,
                                  hasUiApps: resList.some((r) => r.uri.startsWith('ui://')),
                                  serverTitle: srvTitle,
                                  iconUrl: snap.serverInfo?.iconUrl,
                                  requiresAuth: snap.requiresAuth,
                                  authInfo: snap.authInfo,
                                });
                                if (snap.authInfo && !snap.authInfo.ready) {
                                  setShowMoreConnectOptions(true);
                                  if (snap.authInfo.mode === 'manual_required') {
                                    setShowOauthAppInputs(true);
                                  }
                                }
                                if (
                                  srvTitle &&
                                  (!displayName.trim() ||
                                    displayName === 'Custom App' ||
                                    displayName.startsWith('Custom App (') ||
                                    displayName === 'Custom App / Server' ||
                                    displayName.startsWith('Custom App / Server ('))
                                ) {
                                  setDisplayName(srvTitle);
                                }
                              } else if (onDiscoverMcp) {
                                const tools = await onDiscoverMcp(input);
                                setDiscoveredTools(tools);
                                setDiscoveredMeta(null);
                              }
                            } catch (err) {
                              setDiscoverError(err instanceof Error ? err.message : 'Check failed');
                              setDiscoveredTools(null);
                              setDiscoveredMeta(null);
                            } finally {
                              setDiscovering(false);
                            }
                          }}
                        >
                          {discovering ? 'Checking...' : 'Check'}
                        </Button>
                      )}
                    </div>
                    {discoverError && <OAuthErrorBox>{discoverError}</OAuthErrorBox>}
                    {discoveredMeta?.requiresAuth && discoveredMeta.authInfo ? (
                      <div className="rounded-xl border border-border/80 bg-muted/35 p-3 text-xs flex flex-col gap-1">
                        <div className="flex flex-wrap items-center justify-between gap-2 font-medium">
                          <span>
                            {discoveredMeta.serverTitle ? `${discoveredMeta.serverTitle} · ` : ''}
                            {discoveredMeta.authInfo.ready
                              ? 'Ready to sign in'
                              : discoveredMeta.authInfo.mode === 'token_only'
                                ? 'API key needed'
                                : 'App credentials needed'}
                          </span>
                        </div>
                        <p className="text-[11px] text-muted-foreground leading-relaxed">
                          {discoveredMeta.authInfo.message}
                        </p>
                      </div>
                    ) : discoveredTools && (
                      <div className="rounded-xl border border-border/80 bg-muted/35 p-3 text-xs flex flex-col gap-1.5">
                        <div className="flex flex-wrap items-center justify-between gap-2 font-medium">
                          <span>
                            {discoveredMeta?.serverTitle ? `${discoveredMeta.serverTitle} · ` : ''}
                            {discoveredTools.length} actions found
                          </span>
                          {discoveredMeta?.hasUiApps && (
                            <Badge variant="secondary" className="text-[10px]">
                              Interactive UI
                            </Badge>
                          )}
                        </div>
                        <div className="flex flex-wrap gap-1.5 max-h-32 overflow-y-auto">
                          {discoveredTools.map((t) => (
                            <Badge key={t.name} variant="outline" className="text-[11px]">
                              {t.name}
                            </Badge>
                          ))}
                        </div>
                      </div>
                    )}
                  </div>
                )}

                {needsOneTimeOAuthSetup && onStartOAuth && (
                  <TabsList className="grid w-full grid-cols-2 rounded-xl">
                    <TabsTrigger
                      type="button"
                      active={connectTab === 'oauth'}
                      onClick={() => setConnectTab('oauth')}
                    >
                      Sign in with App
                    </TabsTrigger>
                    <TabsTrigger
                      type="button"
                      active={connectTab === 'token'}
                      onClick={() => setConnectTab('token')}
                    >
                      Paste Token
                    </TabsTrigger>
                  </TabsList>
                )}

                {showOAuthAction && needsOneTimeOAuthSetup && (
                  <div className="flex flex-col gap-3 rounded-2xl border border-border/80 bg-muted/25 p-3.5">
                    <div className="flex items-center justify-between gap-2">
                      <span className="text-xs font-medium text-foreground">
                        1. Create or open your {modalItem.name} app
                      </span>
                      {serverMeta?.oauthSetupUrl && (
                        <a
                          href={serverMeta.oauthSetupUrl}
                          target="_blank"
                          rel="noopener noreferrer"
                          className="text-xs font-medium text-primary hover:underline shrink-0"
                        >
                          Open Console ↗
                        </a>
                      )}
                    </div>

                    <div className="flex items-center gap-2 rounded-xl border border-border/80 bg-background px-2.5 py-1.5">
                      <span className="text-[11px] text-muted-foreground shrink-0">Redirect</span>
                      <code className="flex-1 truncate font-mono text-[11px] text-foreground select-all">
                        {resolvedCallbackUrl}
                      </code>
                      <CopyButton value={resolvedCallbackUrl} label="Copy" />
                    </div>

                    {serverMeta?.oauthGroup === 'microsoft' && (
                      <ol className="list-decimal space-y-1 pl-4 text-[11px] leading-relaxed text-muted-foreground">
                        <li>
                          In Azure / Entra ID, pick <strong className="text-foreground">Accounts in any organizational directory and personal Microsoft accounts</strong>, set Redirect URI type to <strong className="text-foreground">Web</strong>, paste the Redirect URL above, and click <strong className="text-foreground">Register</strong>.
                        </li>
                        <li>
                          On the app&apos;s <strong className="text-foreground">Overview</strong> page, copy <strong className="text-foreground">Application (client) ID</strong> → paste into <strong className="text-foreground">Client ID</strong> below.
                        </li>
                        <li>
                          Open <strong className="text-foreground">Manage → Certificates &amp; secrets → Client secrets → New client secret</strong>, then copy the <strong className="text-foreground">Value</strong> column <em>(not Secret ID)</em> → paste into <strong className="text-foreground">Client Secret</strong> below.
                        </li>
                      </ol>
                    )}

                    {serverMeta?.oauthGroup === 'google' && (
                      <ol className="list-decimal space-y-1 pl-4 text-[11px] leading-relaxed text-muted-foreground">
                        <li>
                          In Google Cloud, create an OAuth <strong className="text-foreground">Web application</strong> client and add the Redirect URL above under <strong className="text-foreground">Authorized redirect URIs</strong>.
                        </li>
                        <li>
                          Copy the generated <strong className="text-foreground">Client ID</strong> and <strong className="text-foreground">Client Secret</strong> below.
                        </li>
                      </ol>
                    )}

                    {modalItem.provider === 'github' && (
                      <p className="text-[11px] leading-relaxed text-muted-foreground">
                        Set <strong className="text-foreground">Authorization callback URL</strong> to the Redirect URL above, register the OAuth App, then generate a <strong className="text-foreground">Client Secret</strong> and paste both below.
                      </p>
                    )}

                    {modalItem.provider === 'slack' && (
                      <p className="text-[11px] leading-relaxed text-muted-foreground">
                        Add the Redirect URL above under <strong className="text-foreground">OAuth &amp; Permissions</strong>, then copy <strong className="text-foreground">Client ID</strong> and <strong className="text-foreground">Client Secret</strong> from <strong className="text-foreground">Basic Information</strong>.
                      </p>
                    )}

                    <div className="flex flex-col gap-2">
                      <span className="text-xs font-medium text-foreground">
                        {serverMeta?.oauthGroup === 'microsoft' ? '2. Paste Application (client) ID & Secret Value' : '2. Paste app credentials'}
                      </span>
                      <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
                        <Input
                          value={oauthClientId}
                          onChange={(e) => setOauthClientId(e.target.value)}
                          placeholder={
                            serverMeta?.oauthGroup === 'microsoft'
                              ? 'Application (client) ID'
                              : 'Client ID'
                          }
                          className="h-9 rounded-xl text-xs font-mono"
                        />
                        <Input
                          type="password"
                          value={oauthClientSecret}
                          onChange={(e) => setOauthClientSecret(e.target.value)}
                          placeholder={
                            modalItem.provider === 'spotify'
                              ? 'Client Secret (optional)'
                              : serverMeta?.oauthGroup === 'microsoft'
                                ? 'Client Secret Value (not Secret ID)'
                                : 'Client Secret (if required)'
                          }
                          className="h-9 rounded-xl text-xs font-mono"
                        />
                      </div>
                    </div>

                    <p className="text-[11px] text-muted-foreground text-center">
                      {serverMeta?.oauthGroup === 'google'
                        ? 'Saved once — Gmail, Calendar, Drive & Docs become 1-click.'
                        : serverMeta?.oauthGroup === 'microsoft'
                          ? 'Saved once — Outlook, Calendar & OneDrive become 1-click.'
                          : `Saved once — future ${modalItem.name} sign-ins become 1-click.`}
                    </p>
                  </div>
                )}

                {pendingAuthorizeUrl && (
                  <div className="flex items-center justify-between gap-2 rounded-xl border border-primary/25 bg-primary/5 px-3.5 py-2.5 text-xs">
                    <span className="text-muted-foreground">Popup blocked by browser.</span>
                    <a
                      href={pendingAuthorizeUrl}
                      target="_blank"
                      rel="noopener noreferrer"
                      onClick={() => setModalItem(null)}
                      className="font-medium text-primary underline shrink-0"
                    >
                      Open {modalItem.name} Sign-in
                    </a>
                  </div>
                )}

                {oauthError && <OAuthErrorBox>{oauthError}</OAuthErrorBox>}

                {needsOneTimeOAuthSetup && connectTab === 'token' && (
                  <div className="flex flex-col gap-3 rounded-2xl border border-border/80 bg-muted/20 p-3.5">
                    <div className="flex flex-col gap-1.5">
                      <Label htmlFor="conn-token" className="text-xs">Access token</Label>
                      <Input
                        id="conn-token"
                        type="password"
                        value={secretTokenInput}
                        onChange={(e) => setSecretTokenInput(e.target.value)}
                        placeholder={`Paste your ${modalItem.name} token`}
                        className="h-9 rounded-xl font-mono text-xs"
                        autoFocus
                      />
                      <p className="text-[11px] text-muted-foreground">
                        Stored encrypted and only sent to {modalItem.name}.
                      </p>
                    </div>
                    <div className="flex flex-col gap-1.5">
                      <Label htmlFor="conn-name" className="text-xs">Account label (optional)</Label>
                      <Input
                        id="conn-name"
                        value={displayName}
                        onChange={(e) => setDisplayName(e.target.value)}
                        placeholder={modalItem.name}
                        className="h-9 rounded-xl text-xs"
                      />
                    </div>
                  </div>
                )}

                {!needsOneTimeOAuthSetup && isSupabaseModal && (
                  <div className="flex flex-col gap-1.5">
                    <Label htmlFor="conn-supabase-project-ref" className="text-xs text-muted-foreground">
                      Project ref (optional)
                    </Label>
                    <Input
                      id="conn-supabase-project-ref"
                      data-testid="supabase-project-ref-input"
                      value={resourceInput}
                      onChange={(e) => {
                        setResourceInput(e.target.value);
                        if (oauthError) setOauthError(null);
                      }}
                      placeholder={modalItem.resourcePlaceholder}
                      className="h-9 rounded-xl font-mono text-xs"
                    />
                    {supabaseProjectValidation.error ? (
                      <p className="text-[11px] leading-relaxed text-destructive">
                        {supabaseProjectValidation.error}
                      </p>
                    ) : supabaseProjectValidation.ref ? (
                      <p className="text-[11px] leading-relaxed text-muted-foreground">
                        Focuses this connection on one project by attaching{' '}
                        <code className="whitespace-nowrap rounded bg-muted px-1 py-0.5 font-mono text-[10px] text-foreground">
                          ?project_ref={supabaseProjectValidation.ref}
                        </code>
                        .
                      </p>
                    ) : (
                      <p className="text-[11px] leading-relaxed text-muted-foreground">
                        Leave blank for all projects, or paste one Project ID from Supabase Project Settings to focus this connection on a single project.
                      </p>
                    )}
                  </div>
                )}

                {!needsOneTimeOAuthSetup && isSupabaseModal && Boolean(onStartOAuth) && (
                  <div
                    data-testid="supabase-scoped-app-tip"
                    className="flex flex-col gap-2 rounded-2xl border border-border/80 bg-muted/30 px-3.5 py-2.5 text-[11px] leading-relaxed text-muted-foreground"
                  >
                    <div className="flex items-start gap-2">
                      <ShieldCheck className="mt-0.5 size-3.5 shrink-0 text-primary" />
                      <div className="min-w-0 flex-1">
                        <span className="font-medium text-foreground">Want stricter project limits? </span>
                        Quick sign-in grants access to your whole Supabase organization (even with a project ref above). For harder limits, create your own OAuth app in Supabase so you can choose exact projects and permissions when signing in.
                      </div>
                    </div>
                    <div className="flex flex-wrap items-center gap-3 pl-5.5">
                      <button
                        type="button"
                        onClick={openCustomOAuthAppInputs}
                        className="font-medium text-primary hover:underline cursor-pointer"
                      >
                        Use my own OAuth app
                      </button>
                      <a
                        href={serverMeta?.oauthSetupUrl ?? 'https://supabase.com/dashboard/org/_/apps'}
                        target="_blank"
                        rel="noopener noreferrer"
                        className="text-muted-foreground hover:text-foreground hover:underline"
                      >
                        Create OAuth app in Supabase ↗
                      </a>
                    </div>
                  </div>
                )}

                {!needsOneTimeOAuthSetup &&
                  isDirectOAuth &&
                  !isOpenPublicMcp &&
                  !isSupabaseModal &&
                  Boolean(onStartOAuth) && (
                    <div
                      data-testid="scoped-app-general-tip"
                      className="flex items-start gap-2 rounded-xl border border-border/70 bg-muted/25 px-3 py-2 text-[11px] leading-relaxed text-muted-foreground"
                    >
                      <ShieldCheck className="mt-0.5 size-3.5 shrink-0 text-muted-foreground/90" />
                      <p className="min-w-0 flex-1">
                        Want narrower access? If {shortName} lets you create your own OAuth app, you can connect with limited permissions instead of a general sign-in.{' '}
                        <button
                          type="button"
                          onClick={openCustomOAuthAppInputs}
                          className="font-medium text-foreground underline underline-offset-2 hover:text-primary cursor-pointer"
                        >
                          Use your own OAuth app
                        </button>
                      </p>
                    </div>
                  )}

                {!needsOneTimeOAuthSetup && (() => {
                  const isAdvancedOpen = showMoreConnectOptions || showOauthAppInputs;
                  return (
                    <div className="flex items-center justify-between gap-2 pt-0.5">
                      <button
                        type="button"
                        onClick={() => {
                          const next = !isAdvancedOpen;
                          setShowMoreConnectOptions(next);
                          if (!next) setShowOauthAppInputs(false);
                        }}
                        className="inline-flex items-center gap-1 text-xs text-muted-foreground hover:text-foreground transition-colors cursor-pointer"
                      >
                        <span>Advanced</span>
                        {isAdvancedOpen ? <ChevronUp className="size-3.5" /> : <ChevronDown className="size-3.5" />}
                      </button>
                    </div>
                  );
                })()}

                {!needsOneTimeOAuthSetup && (showMoreConnectOptions || showOauthAppInputs) && (
                  <div
                    className={`flex flex-col gap-2.5 rounded-2xl border border-border/80 bg-muted/20 p-3 overflow-y-auto ${
                      isSupabaseModal ? 'max-h-[28vh]' : 'max-h-[38vh]'
                    }`}
                  >
                    <div className="flex flex-col gap-1">
                      <Label htmlFor="conn-name" className="text-xs">Name (optional)</Label>
                      <Input
                        id="conn-name"
                        value={displayName}
                        onChange={(e) => setDisplayName(e.target.value)}
                        placeholder={modalItem.name}
                        className="h-8 rounded-lg text-xs"
                      />
                    </div>

                    {modalItem.provider === 'wordpress' && (
                      <div className="flex flex-col gap-1">
                        <Label htmlFor="conn-wp-url" className="text-xs">Server URL (for self-hosted WordPress)</Label>
                        <Input
                          id="conn-wp-url"
                          type="url"
                          value={baseUrlInput}
                          onChange={(e) => setBaseUrlInput(e.target.value)}
                          placeholder={urlPlaceholder}
                          className="h-8 rounded-lg font-mono text-xs"
                        />
                      </div>
                    )}

                    <div className="flex flex-col gap-1">
                      <Label htmlFor="conn-token" className="text-xs">API key or access token (optional)</Label>
                      <Input
                        id="conn-token"
                        type="password"
                        value={secretTokenInput}
                        onChange={(e) => setSecretTokenInput(e.target.value)}
                        placeholder="Paste API key or personal access token"
                        className="h-8 rounded-lg font-mono text-xs"
                      />
                    </div>

                    {Boolean(onStartOAuth) && (
                      <div
                        ref={customOAuthSectionRef}
                        className="flex flex-col gap-1.5 pt-1.5 border-t border-border/60"
                      >
                        <div className="flex items-center justify-between gap-2">
                          <span className="text-xs font-medium text-foreground">
                            Use your own OAuth app (optional)
                          </span>
                          {serverMeta?.oauthSetupUrl && (
                            <a
                              href={serverMeta.oauthSetupUrl}
                              target="_blank"
                              rel="noopener noreferrer"
                              className="text-[11px] font-medium text-primary hover:underline shrink-0"
                            >
                              Open {shortName} OAuth apps ↗
                            </a>
                          )}
                        </div>
                        <p className="text-[11px] leading-relaxed text-muted-foreground">
                          Paste credentials from an OAuth app you created in {shortName} to limit which projects or permissions are shared.
                        </p>
                        <div className="flex items-center gap-2 rounded-lg border border-border/80 bg-background px-2.5 py-1">
                          <span className="text-[11px] text-muted-foreground shrink-0">Redirect URL</span>
                          <code className="flex-1 truncate font-mono text-[11px] select-all">
                            {resolvedCallbackUrl}
                          </code>
                          <CopyButton value={resolvedCallbackUrl} label="Copy" />
                        </div>
                        <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
                          <Input
                            data-custom-oauth-client-id="true"
                            value={oauthClientId}
                            onChange={(e) => setOauthClientId(e.target.value)}
                            placeholder="Client ID"
                            className="h-8 rounded-lg text-xs font-mono"
                          />
                          <Input
                            type="password"
                            value={oauthClientSecret}
                            onChange={(e) => setOauthClientSecret(e.target.value)}
                            placeholder="Client Secret"
                            className="h-8 rounded-lg text-xs font-mono"
                          />
                        </div>
                      </div>
                    )}

                    {!isSupabaseModal && (
                      <div className="flex flex-col gap-1">
                        <Label htmlFor="conn-res" className="text-xs">
                          Scope limit (optional)
                        </Label>
                        <Input
                          id="conn-res"
                          value={resourceInput}
                          onChange={(e) => setResourceInput(e.target.value)}
                          placeholder={modalItem.resourcePlaceholder}
                          className="h-8 rounded-lg text-xs"
                        />
                      </div>
                    )}
                  </div>
                )}
              </div>

              <OAuthFooter>
                {showOAuthAction && (
                  <Button
                    type="button"
                    className="h-11 w-full rounded-xl font-medium"
                    disabled={
                      startingOAuth ||
                      (isSupabaseModal && Boolean(supabaseProjectValidation.error)) ||
                      (needsOneTimeOAuthSetup && !oauthClientId.trim()) ||
                      (!needsOneTimeOAuthSetup && needsManualUrl && !baseUrlInput.trim())
                    }
                    onClick={() => void triggerOAuthConnect()}
                  >
                    {startingOAuth ? (
                      <>
                        <Loader2 className="animate-spin" />
                        Connecting...
                      </>
                    ) : needsOneTimeOAuthSetup ? (
                      `Save & Continue with ${shortName}`
                    ) : isRemoteMcp ? (
                      'Connect'
                    ) : isOpenPublicMcp ? (
                      `Connect ${shortName}`
                    ) : (
                      `Continue with ${shortName}`
                    )}
                  </Button>
                )}

                {showFormSubmit && (
                  <Button
                    type="submit"
                    className="h-11 w-full rounded-xl font-medium"
                    disabled={
                      saving ||
                      (isSupabaseModal && Boolean(supabaseProjectValidation.error)) ||
                      (needsOneTimeOAuthSetup && connectTab === 'token' && !secretTokenInput.trim()) ||
                      (!needsOneTimeOAuthSetup && needsManualUrl && !baseUrlInput.trim())
                    }
                  >
                    {saving ? (
                      <>
                        <Loader2 className="animate-spin" />
                        Connecting...
                      </>
                    ) : (
                      isRemoteMcp ? 'Connect with key' : `Connect ${shortName} with token`
                    )}
                  </Button>
                )}

                <Button
                  type="button"
                  variant="ghost"
                  className="h-9 w-full rounded-xl text-xs text-muted-foreground hover:text-foreground"
                  onClick={() => setModalItem(null)}
                >
                  Cancel
                </Button>
              </OAuthFooter>
            </form>
          );
        })()}
      </Dialog>

      {/* Distribute / Connect AI Tools Sheet */}
      <ClientSnippetModal
        open={Boolean(distributeTarget)}
        onClose={() => setDistributeTarget(null)}
        agentName={distributeTarget ?? 'Glassgate Connect'}
        workspaceId={workspaceId}
      />

      {(() => {
        const detailsCatalogItem = detailsConn
          ? CATALOG.find((m) => m.provider.toLowerCase() === detailsConn.provider.toLowerCase())
          : undefined;
        const detailsResolvedBrand = detailsConn
          ? resolveConnectedBrand(detailsConn, detailsCatalogItem)
          : undefined;
        const detailsAccountInfo = detailsConn
          ? getConnectionAccountInfo(detailsConn)
          : undefined;
        const detailsAppLabels = detailsConn
          ? getConnectionAppLabels(detailsConn, detailsCatalogItem?.name)
          : null;
        const detailsProviderName = detailsAppLabels?.providerLabel ?? '';
        const detailsAddAccountName = detailsAppLabels?.addAccountAppName ?? detailsProviderName;
        const detailsNeedsReconnect = Boolean(
          detailsConn?.upstream_revocation_status &&
            detailsConn.upstream_revocation_status !== 'not_revoked',
        );
        const detailsStatusText = detailsConn
          ? detailsNeedsReconnect
            ? 'Needs reconnect'
            : detailsConn.status === 'active'
              ? 'Connected'
              : detailsConn.status
          : '';

        return (
          <Sheet
            open={Boolean(detailsConn)}
            onOpenChange={(v) => {
              if (!v) setDetailsConn(null);
            }}
            headerLeading={
              detailsConn && detailsResolvedBrand ? (
                <div className="flex size-9 items-center justify-center rounded-xl border border-border/70 bg-white/95 dark:bg-muted/60 p-1.5">
                  <BrandIcon
                    name={detailsConn.display_name}
                    domain={detailsResolvedBrand.domain}
                    simpleIconSlug={detailsResolvedBrand.simpleIconSlug}
                    iconUrl={detailsResolvedBrand.iconUrl}
                    fallbackIcon={detailsCatalogItem?.fallbackIcon ?? <Plug className="size-4" />}
                    className="size-5"
                  />
                </div>
              ) : undefined
            }
            title={detailsConn ? detailsConn.display_name : 'Manage Account'}
            description={
              detailsConn
                ? [
                    detailsProviderName,
                    detailsAccountInfo?.identityLabel &&
                    detailsAccountInfo.identityLabel !== detailsConn.display_name
                      ? detailsAccountInfo.identityLabel
                      : null,
                    detailsStatusText,
                  ]
                    .filter(Boolean)
                    .join(' · ')
                : undefined
            }
            footer={
              detailsConn ? (
                <div className="flex items-center justify-between gap-2">
                  <Button
                    type="button"
                    size="sm"
                    variant="outline"
                    onClick={() => {
                      const name = detailsConn.display_name;
                      setDetailsConn(null);
                      setDistributeTarget(name);
                    }}
                  >
                    Use in AI agent
                  </Button>
                  <Button
                    type="button"
                    size="sm"
                    variant="destructive"
                    onClick={() => setConfirmRevokeConn(detailsConn)}
                  >
                    Disconnect
                  </Button>
                </div>
              ) : undefined
            }
          >
            {detailsConn && (() => {
              const sameAppAccounts = connections.filter(
                (c) => c.status === 'active' && isSameLogicalApp(c, detailsConn),
              );
              const unsortedAccounts =
                sameAppAccounts.length > 0 ? sameAppAccounts : [detailsConn];
              const connectedAccountsList = [...unsortedAccounts].sort((a, b) =>
                a.id === detailsConn.id ? -1 : b.id === detailsConn.id ? 1 : 0,
              );
              const detailsFlaggedTools = detailsTools.filter(
                (t) => Boolean(t.firewall_status) && t.firewall_status !== 'clean',
              );
              const detailsFlaggedBundles: FlaggedToolAppBundle[] =
                detailsFlaggedTools.length > 0
                  ? groupFlaggedToolsByApp({
                      flaggedTools: detailsFlaggedTools.map((t) => ({
                        id: t.id,
                        connection_id: detailsConn.id,
                        workspace_id: workspaceId,
                        name: t.name,
                        description: t.description,
                        provider: detailsConn.provider,
                        connection_name: detailsConn.display_name,
                        base_url: detailsConn.base_url,
                        server_metadata: detailsConn.server_metadata,
                        firewall_status: t.firewall_status ?? 'poisoning_suspected',
                        firewall_findings: t.firewall_findings,
                      })),
                      connections: [detailsConn],
                      includeBlocked: true,
                    })
                  : [];
              const filteredTools = detailsTools.filter((t) => {
                const q = toolSearch.trim().toLowerCase();
                if (!q) return true;
                return (
                  t.name.toLowerCase().includes(q) ||
                  (t.description ?? '').toLowerCase().includes(q)
                );
              });
              return (
                <div className="flex flex-col gap-5">
                  {connectedAccountsList.length > 1 && (
                    <div
                      className="flex flex-wrap items-center gap-1.5 rounded-xl border border-border bg-muted/20 p-2"
                      data-testid="connection-account-switcher"
                    >
                      {connectedAccountsList.map((acc) => {
                        const isCurrent = acc.id === detailsConn.id;
                        const accInfo = getConnectionAccountIdentity(acc);
                        const accNeedsReconnect = Boolean(
                          acc.upstream_revocation_status && acc.upstream_revocation_status !== 'not_revoked',
                        );
                        const pillLabel = accInfo.identityLabel ?? acc.display_name;
                        return (
                          <button
                            key={acc.id}
                            type="button"
                            onClick={() => {
                              if (!isCurrent) void openDetailsSheet(acc);
                            }}
                            className={`inline-flex max-w-[200px] items-center gap-1.5 rounded-lg px-2.5 py-1 text-xs font-medium transition-colors cursor-pointer ${
                              isCurrent
                                ? 'bg-background text-foreground shadow-2xs ring-1 ring-border'
                                : 'text-muted-foreground hover:bg-background/60 hover:text-foreground'
                            }`}
                          >
                            <span
                              aria-hidden="true"
                              className={`size-1.5 shrink-0 rounded-full ${
                                acc.status === 'active' && !accNeedsReconnect
                                  ? 'bg-emerald-500'
                                  : 'bg-amber-500'
                              }`}
                            />
                            <span className="truncate">{pillLabel}</span>
                          </button>
                        );
                      })}
                      <button
                        type="button"
                        onClick={() => {
                          const targetCatalog =
                            detailsCatalogItem ?? CATALOG.find((m) => m.provider === 'remote_mcp')!;
                          const prefill = isCustomAppProvider(detailsConn.provider)
                            ? {
                                baseUrl: detailsConn.base_url ?? undefined,
                                baseDisplayName: detailsAddAccountName,
                                existingCount: connectedAccountsList.length,
                              }
                            : {
                                baseDisplayName: detailsAddAccountName,
                                existingCount: connectedAccountsList.length,
                              };
                          setDetailsConn(null);
                          openConnectModal(targetCatalog, undefined, prefill);
                        }}
                        className="inline-flex items-center gap-1 rounded-lg px-2 py-1 text-xs font-medium text-muted-foreground hover:bg-background/60 hover:text-foreground transition-colors cursor-pointer"
                      >
                        <Plus className="size-3" />
                        Add
                      </button>
                    </div>
                  )}

                  {(() => {
                    const providerMeta = catalogMeta?.find((m) => m.provider === detailsConn.provider);
                    const supportsOAuthReconnect =
                      Boolean(onStartOAuth) &&
                      (detailsConn.credential_kind === 'oauth_token' ||
                        providerMeta?.authMode === 'oauth_mcp' ||
                        providerMeta?.authMode === 'oauth_app' ||
                        Boolean(detailsConn.base_url));
                    const supportsSecretReconnect =
                      Boolean(onUpdateConnection) && detailsConn.provider !== 'oauth_only';

                    async function handleOAuthReconnect() {
                      if (!onStartOAuth || !detailsConn) return;
                      setReconnecting(true);
                      setReconnectError(null);
                      setReconnectAuthUrl(null);
                      setDetailsMsg(null);
                      const reconnectPopupUrl = `/oauth/connect?provider=${encodeURIComponent(detailsConn.provider)}&name=${encodeURIComponent(detailsConn.display_name)}&state=connecting`;
                      const popup = window.open(reconnectPopupUrl, 'glassgate_oauth', 'width=480,height=660');
                      try {
                        const res = await onStartOAuth({
                          provider: detailsConn.provider,
                          connectionId: detailsConn.id,
                          displayName: detailsConn.display_name,
                          mcpUrl: detailsConn.base_url ?? undefined,
                        });
                        if (res.requiresAuth && res.authorizeUrl) {
                          const safeUrl = sanitizeOAuthAuthorizeUrl(res.authorizeUrl);
                          if (!safeUrl) {
                            popup?.close();
                            setReconnectError('Blocked unsafe OAuth authorization URL returned by upstream server.');
                            return;
                          }
                          if (popup && !popup.closed) {
                            popup.location.href = safeUrl;
                            popup.focus();
                          } else {
                            setReconnectAuthUrl(safeUrl);
                          }
                        } else if (res.connected) {
                          popup?.close();
                          setDetailsMsg(`Reconnected (${res.toolsCount ?? 0} actions).`);
                          await refreshDetailsCatalog(detailsConn.id);
                        } else {
                          popup?.close();
                        }
                      } catch (err) {
                        popup?.close();
                        setReconnectError(err instanceof Error ? err.message : 'Reconnect failed');
                      } finally {
                        setReconnecting(false);
                      }
                    }

                    return (
                      <div className="flex flex-col gap-3 rounded-xl border border-border bg-muted/20 p-3.5 text-xs">
                        <div className="flex items-center justify-between gap-2">
                          <div className="min-w-0 flex-1">
                            <div className="flex items-center gap-1.5">
                              <span
                                className={`size-2 rounded-full shrink-0 ${
                                  detailsConn.status === 'active' && !detailsNeedsReconnect
                                    ? 'bg-emerald-500'
                                    : 'bg-amber-500'
                                }`}
                              />
                              <span className="font-medium text-foreground truncate">
                                {detailsNeedsReconnect
                                  ? 'Needs reconnect'
                                  : detailsConn.status === 'active'
                                    ? 'Connected'
                                    : detailsConn.status}
                              </span>
                            </div>
                            <div className="mt-0.5 flex items-center gap-1.5 text-[11px] text-muted-foreground min-w-0">
                              {detailsNeedsReconnect ? (
                                <span className="truncate">
                                  Upstream session expired or was revoked — click Reconnect
                                </span>
                              ) : detailsAccountInfo?.email ? (
                                <>
                                  <Mail className="size-3 shrink-0 text-muted-foreground/80" />
                                  <span className="truncate text-foreground/80 font-medium">
                                    {detailsAccountInfo.email}
                                  </span>
                                  <span className="shrink-0">· {detailsAccountInfo.authMethodLabel}</span>
                                </>
                              ) : detailsAccountInfo?.identityLabel ? (
                                <>
                                  <User className="size-3 shrink-0 text-muted-foreground/80" />
                                  <span className="truncate text-foreground/80 font-medium">
                                    {detailsAccountInfo.identityLabel}
                                  </span>
                                  <span className="shrink-0">· {detailsAccountInfo.authMethodLabel}</span>
                                </>
                              ) : (
                                <span className="truncate">
                                  {detailsConn.credential_kind === 'oauth_token'
                                    ? 'Signed in with OAuth'
                                    : detailsConn.credential_kind === 'encrypted_secret'
                                      ? 'API key / token'
                                      : 'Direct connection'}
                                </span>
                              )}
                            </div>
                          </div>
                          <div className="flex items-center gap-1.5 shrink-0">
                            {(supportsOAuthReconnect || supportsSecretReconnect) && (
                              <Button
                                type="button"
                                size="sm"
                                variant="outline"
                                className="h-7 gap-1 px-2.5 text-[11px]"
                                disabled={reconnecting}
                                onClick={() => {
                                  if (supportsOAuthReconnect && detailsConn.credential_kind !== 'encrypted_secret') {
                                    void handleOAuthReconnect();
                                  } else {
                                    setReconnectSecretInput('');
                                    setShowSecretReconnect((v) => !v);
                                    setReconnectError(null);
                                  }
                                }}
                              >
                                <RefreshCw className={`size-3 ${reconnecting ? 'animate-spin' : ''}`} />
                                {reconnecting ? 'Reconnecting...' : 'Reconnect'}
                              </Button>
                            )}
                            {onUpdateConnection && (
                              <Button
                                type="button"
                                size="sm"
                                variant="ghost"
                                className="h-7 px-2 text-[11px] text-muted-foreground"
                                onClick={() => setShowAccountSettings((v) => !v)}
                              >
                                {showAccountSettings ? 'Close' : 'Edit'}
                              </Button>
                            )}
                          </div>
                        </div>
                    {showSecretReconnect && onUpdateConnection && (
                      <form
                        onSubmit={async (e) => {
                          e.preventDefault();
                          if (!reconnectSecretInput.trim()) return;
                          setReconnecting(true);
                          setReconnectError(null);
                          setDetailsMsg(null);
                          try {
                            await onUpdateConnection(detailsConn.id, {
                              secretValue: reconnectSecretInput.trim(),
                            });
                            setShowSecretReconnect(false);
                            setReconnectSecretInput('');
                            setDetailsMsg('Credentials updated and reconnected.');
                            await refreshDetailsCatalog(detailsConn.id);
                          } catch (err) {
                            setReconnectError(err instanceof Error ? err.message : 'Reconnect failed');
                          } finally {
                            setReconnecting(false);
                          }
                        }}
                        className="flex flex-col gap-2 rounded-lg border border-border bg-background p-2.5"
                      >
                        <div className="flex items-center justify-between gap-2">
                          <Label htmlFor="det-reconnect-secret" className="text-[11px] font-medium">
                            New access token or API key
                          </Label>
                          {supportsOAuthReconnect && (
                            <button
                              type="button"
                              onClick={() => {
                                setShowSecretReconnect(false);
                                void handleOAuthReconnect();
                              }}
                              className="text-[11px] text-primary hover:underline cursor-pointer"
                            >
                              Sign in with OAuth instead
                            </button>
                          )}
                        </div>
                        <div className="flex items-center gap-2">
                          <Input
                            id="det-reconnect-secret"
                            type="password"
                            value={reconnectSecretInput}
                            onChange={(e) => setReconnectSecretInput(e.target.value)}
                            placeholder={`Paste new ${detailsCatalogItem?.name ?? detailsConn.provider} token`}
                            className="h-8 flex-1 font-mono text-xs"
                          />
                          <Button type="submit" size="sm" className="h-8 text-xs" disabled={reconnecting || !reconnectSecretInput.trim()}>
                            {reconnecting ? 'Saving...' : 'Save'}
                          </Button>
                        </div>
                      </form>
                    )}
                    {reconnectAuthUrl && (
                      <div className="flex items-center justify-between gap-2 rounded-lg border border-primary/30 bg-primary/5 px-2.5 py-2">
                        <span>Popup blocked by browser.</span>
                        <a
                          href={reconnectAuthUrl}
                          target="_blank"
                          rel="noopener noreferrer"
                          className="font-medium text-primary underline shrink-0"
                        >
                          Open {detailsCatalogItem?.name ?? detailsConn.provider} Sign-in
                        </a>
                      </div>
                    )}
                    {reconnectError && (
                      <Alert variant="destructive" className="py-1.5 text-xs">
                        {reconnectError}
                      </Alert>
                    )}
                    {detailsMsg && (
                      <div className="text-[11px] text-emerald-600 dark:text-emerald-400">{detailsMsg}</div>
                    )}
                  </div>
                );
              })()}

              {profiles.length > 0 && (() => {
                const enabledProfiles = profiles
                  .map((p) => ({
                    profile: p,
                    mode: getProfileAppMode(p.allowed_scopes ?? [], detailsConn.provider, p.base_preset, detailsConn.id),
                  }))
                  .filter((x) => x.mode !== 'off');

                return (
                  <div className="flex flex-col gap-2 rounded-xl border border-border bg-background p-3.5 text-xs">
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-medium text-foreground">Profile access</span>
                      {onUpdateProfile && (
                        <Button
                          type="button"
                          size="sm"
                          variant={enabledProfiles.length === 0 ? 'default' : 'outline'}
                          className="h-7 px-2.5 text-[11px]"
                          onClick={() =>
                            openProfileGrantModal(
                              {
                                id: detailsConn.id,
                                provider: detailsConn.provider,
                                displayName: detailsConn.display_name,
                                appName: detailsAddAccountName,
                                accounts: connectedAccountsList,
                              },
                              false,
                            )
                          }
                        >
                          {enabledProfiles.length === 0 ? 'Add to profile' : 'Edit access'}
                        </Button>
                      )}
                    </div>
                    {enabledProfiles.length === 0 ? (
                      <p className="text-[11px] text-muted-foreground">
                        Off in all profiles — AI agents cannot access {detailsConn.display_name} yet.
                      </p>
                    ) : (
                      <div className="flex flex-wrap gap-1.5">
                        {enabledProfiles.map(({ profile: p, mode }) => (
                          <RowTag key={p.id} tone="neutral">
                            {p.name} · {profileModeLabel(mode)}
                          </RowTag>
                        ))}
                      </div>
                    )}
                  </div>
                );
              })()}

              {(() => {
                const boundary = firewallBoundaries.find((b) => b.id === detailsConn.id);
                if (!boundary) return null;
                const isOverridden = Boolean(boundary.userOverride || boundary.provenance === 'owner_override');
                const badge = isOverridden
                  ? { label: 'Changed by you', tone: 'warning' as const }
                  : boundary.provenance === 'glassgate_verified'
                    ? { label: 'Verified by Glassgate', tone: 'accent' as const }
                    : boundary.provenance === 'organization_pack'
                      ? { label: 'Organization pack', tone: 'neutral' as const }
                      : { label: 'Unknown app', tone: 'warning' as const };
                const subtitle = boundary.lockedHighImpact
                  ? 'High-impact app — always asks after external reads.'
                  : boundary.effectiveBoundary === 'private'
                    ? 'Private — updates run smoothly even after reading emails or web pages (deletes & sharing still ask).'
                    : 'Outside — Firewall asks before acting after reading emails, docs, or web pages.';
                const busyBoundary = savingBoundaryId === detailsConn.id;
                return (
                  <div
                    className="flex flex-col gap-2 rounded-xl border border-border bg-background p-3.5 text-xs"
                    data-testid="connection-safety-boundary-card"
                  >
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="flex items-center gap-2 min-w-0">
                        <span className="font-medium text-foreground">Firewall trust</span>
                        <RowTag tone={badge.tone}>{badge.label}</RowTag>
                        {isOverridden && onSetConnectionBoundary && (
                          <button
                            type="button"
                            disabled={busyBoundary}
                            onClick={async () => {
                              setSavingBoundaryId(detailsConn.id);
                              try {
                                await onSetConnectionBoundary(detailsConn.id, 'default', detailsConn.display_name);
                              } finally {
                                setSavingBoundaryId(null);
                              }
                            }}
                            className="text-[11px] text-muted-foreground underline underline-offset-2 hover:text-foreground cursor-pointer"
                          >
                            Reset
                          </button>
                        )}
                      </div>
                      {boundary.lockedHighImpact ? (
                        <RowTag tone="neutral">
                          <Lock className="size-3" />
                          Always asks
                        </RowTag>
                      ) : onSetConnectionBoundary ? (
                        <TabsList aria-label={`Firewall trust for ${detailsConn.display_name}`}>
                          <TabsTrigger
                            type="button"
                            active={boundary.effectiveBoundary === 'private'}
                            disabled={busyBoundary}
                            onClick={async () => {
                              if (boundary.effectiveBoundary === 'private') return;
                              setSavingBoundaryId(detailsConn.id);
                              try {
                                await onSetConnectionBoundary(detailsConn.id, 'private', detailsConn.display_name);
                              } finally {
                                setSavingBoundaryId(null);
                              }
                            }}
                            className="px-2.5 py-0.5 text-[11px]"
                          >
                            Private
                          </TabsTrigger>
                          <TabsTrigger
                            type="button"
                            active={boundary.effectiveBoundary === 'external'}
                            disabled={busyBoundary}
                            onClick={async () => {
                              if (boundary.effectiveBoundary === 'external') return;
                              setSavingBoundaryId(detailsConn.id);
                              try {
                                await onSetConnectionBoundary(detailsConn.id, 'external', detailsConn.display_name);
                              } finally {
                                setSavingBoundaryId(null);
                              }
                            }}
                            className="px-2.5 py-0.5 text-[11px]"
                          >
                            Outside
                          </TabsTrigger>
                        </TabsList>
                      ) : (
                        <RowTag tone="neutral">
                          {boundary.effectiveBoundary === 'private' ? 'Private' : 'Outside'}
                        </RowTag>
                      )}
                    </div>
                    <p className="text-[11px] leading-relaxed text-muted-foreground">{subtitle}</p>
                  </div>
                );
              })()}

              {onUpdateConnection && showAccountSettings && (() => {
                const isSupabaseEdit = detailsConn.provider.toLowerCase() === 'supabase';
                const currentSupabaseRefs = isSupabaseEdit ? getConnectionScopeEntries(detailsConn) : [];
                return (
                <form
                  onSubmit={async (e) => {
                    e.preventDefault();
                    setSavingDetails(true);
                    setDetailsMsg(null);
                    setReconnectError(null);
                    try {
                      const nextResources = isSupabaseEdit
                        ? undefined
                        : editResources
                            .split(',')
                            .map((s) => s.trim())
                            .filter(Boolean);
                      const updated = await onUpdateConnection(detailsConn.id, {
                        displayName: editDisplayName.trim() || detailsConn.display_name,
                        ...(nextResources !== undefined ? { allowedResources: nextResources } : {}),
                      });
                      const nextDisplayName =
                        updated?.connection?.display_name ?? (editDisplayName.trim() || detailsConn.display_name);
                      const nextAllowedResources =
                        updated?.connection?.allowed_resources ?? nextResources ?? detailsConn.allowed_resources;
                      const nextBaseUrl =
                        updated?.connection && 'base_url' in updated.connection
                          ? (updated.connection.base_url ?? null)
                          : detailsConn.base_url;
                      setDetailsConn({
                        ...detailsConn,
                        display_name: nextDisplayName,
                        base_url: nextBaseUrl,
                        allowed_resources: nextAllowedResources,
                      });
                      setShowAccountSettings(false);
                      setDetailsMsg('Saved changes.');
                    } catch (err) {
                      setReconnectError(err instanceof Error ? err.message : 'Save failed');
                    } finally {
                      setSavingDetails(false);
                    }
                  }}
                  className="flex flex-col gap-3 rounded-xl border border-border bg-background p-3.5"
                >
                  <div className="flex flex-col gap-1">
                    <Label htmlFor="det-name" className="text-xs">Account name</Label>
                    <Input
                      id="det-name"
                      value={editDisplayName}
                      onChange={(e) => setEditDisplayName(e.target.value)}
                      placeholder="e.g. Linear (Work)"
                      className="h-8 text-xs"
                    />
                  </div>
                  {isSupabaseEdit ? (
                    <div
                      data-testid="supabase-project-scope-readonly"
                      className="flex flex-col gap-1 rounded-lg border border-border/70 bg-muted/25 px-3 py-2"
                    >
                      <div className="flex items-center justify-between gap-2 text-xs">
                        <span className="font-medium text-foreground">Project scope</span>
                        <span className="font-mono text-[11px] text-muted-foreground">
                          {currentSupabaseRefs[0] ?? 'All projects'}
                        </span>
                      </div>
                      <p className="text-[11px] leading-relaxed text-muted-foreground">
                        Set when connecting so your sign-in and available actions stay in sync. To use a different project, add another Supabase connection.
                      </p>
                    </div>
                  ) : (
                    <div className="flex flex-col gap-1">
                      <Label htmlFor="det-res" className="text-xs">Limit to specific items (optional)</Label>
                      <Input
                        id="det-res"
                        value={editResources}
                        onChange={(e) => setEditResources(e.target.value)}
                        placeholder={detailsCatalogItem?.resourcePlaceholder ?? 'Leave blank for full access'}
                        className="h-8 text-xs"
                      />
                    </div>
                  )}
                  <div className="flex items-center justify-end gap-2">
                    <Button type="button" size="sm" variant="ghost" onClick={() => setShowAccountSettings(false)}>
                      Cancel
                    </Button>
                    <Button type="submit" size="sm" disabled={savingDetails}>
                      {savingDetails ? 'Saving...' : 'Save'}
                    </Button>
                  </div>
                </form>
                );
              })()}

              <div className="flex flex-col gap-2.5">
                <div className="flex items-center justify-between gap-2">
                  <div>
                    <h3 className="text-xs font-semibold text-foreground">
                      Actions ({detailsTools.length || detailsConn.tool_count || 0})
                    </h3>
                    <p className="text-[11px] text-muted-foreground">
                      Turn off actions you never want agents to use. Manage approval rules in Profiles.
                    </p>
                  </div>
                  {onSyncTools && detailsConn.base_url && (
                    <Button
                      type="button"
                      size="sm"
                      variant="ghost"
                      className="h-7 shrink-0 gap-1 px-2 text-[11px] text-muted-foreground"
                      disabled={syncingTools}
                      onClick={async () => {
                        setSyncingTools(true);
                        setReconnectError(null);
                        try {
                          await onSyncTools(detailsConn.id);
                          if (onListCatalog) {
                            const cat = await onListCatalog(detailsConn.id);
                            setDetailsTools(cat.tools ?? []);
                            setDetailsResources(cat.resources ?? []);
                            setDetailsPrompts(cat.prompts ?? []);
                          } else if (onListTools) {
                            const refreshed = await onListTools(detailsConn.id);
                            setDetailsTools(refreshed);
                          }
                          setDetailsMsg('Actions refreshed.');
                        } catch (err) {
                          setReconnectError(err instanceof Error ? err.message : 'Refresh failed');
                        } finally {
                          setSyncingTools(false);
                        }
                      }}
                    >
                      <RefreshCw className={`size-3 ${syncingTools ? 'animate-spin' : ''}`} />
                      {syncingTools ? 'Syncing' : 'Sync'}
                    </Button>
                  )}
                </div>

                {detailsFlaggedBundles.length > 0 && (onReviewConnectionTools || onReviewFlaggedTool) && (
                  <div
                    className="rounded-xl border border-amber-500/35 bg-amber-500/5 p-3 space-y-2"
                    data-testid="connection-detail-flagged-tools"
                  >
                    <div className="flex items-center gap-1.5 text-xs font-semibold text-foreground">
                      <AlertTriangle className="size-3.5 text-amber-500 shrink-0" />
                      <span>Safety Shield tool review</span>
                    </div>
                    <FlaggedToolBundles
                      bundles={detailsFlaggedBundles}
                      canReview={canReviewTools}
                      compact
                      onAcceptAll={async (bundle) => {
                        if (workspaceId && onReviewConnectionTools) {
                          await onReviewConnectionTools(detailsConn.id, workspaceId, 'approve', {
                            includeBlocked: bundle.pendingCount === 0,
                            appName: detailsConn.display_name,
                          });
                        } else if (workspaceId && onReviewFlaggedTool) {
                          for (const t of bundle.tools) {
                            if (t.toolId) await onReviewFlaggedTool(t.toolId, workspaceId, 'approve');
                          }
                        }
                        await refreshDetailsCatalog(detailsConn.id);
                      }}
                      onBlockAll={async (bundle) => {
                        if (workspaceId && onReviewConnectionTools) {
                          await onReviewConnectionTools(detailsConn.id, workspaceId, 'block', {
                            appName: detailsConn.display_name,
                          });
                        } else if (workspaceId && onReviewFlaggedTool) {
                          for (const t of bundle.tools) {
                            if (t.toolId && t.firewallStatus !== 'blocked') {
                              await onReviewFlaggedTool(t.toolId, workspaceId, 'block');
                            }
                          }
                        }
                        await refreshDetailsCatalog(detailsConn.id);
                      }}
                      onReviewTool={async (t, decision) => {
                        if (!t.toolId || !workspaceId || !onReviewFlaggedTool) return;
                        await onReviewFlaggedTool(t.toolId, workspaceId, decision);
                        await refreshDetailsCatalog(detailsConn.id);
                      }}
                    />
                  </div>
                )}

                {detailsTools.length > 5 && (
                  <Input
                    value={toolSearch}
                    onChange={(e) => setToolSearch(e.target.value)}
                    placeholder="Search actions..."
                    className="h-8 text-xs"
                  />
                )}

                {loadingDetailsTools ? (
                  <div
                    role="status"
                    aria-label="Loading actions"
                    className="divide-y divide-border rounded-xl border border-border overflow-hidden"
                  >
                    <span className="sr-only">Loading actions...</span>
                    {['w-32', 'w-40', 'w-28', 'w-36'].map((widthClass, idx) => (
                      <div key={idx} className="flex items-center justify-between gap-3 px-3 py-2.5 bg-background">
                        <div className="flex flex-col gap-1.5 min-w-0 flex-1">
                          <Skeleton className={`h-3.5 ${widthClass}`} />
                          <Skeleton className="h-2.5 w-48 max-w-full" />
                        </div>
                        <Skeleton className="h-5 w-9 rounded-full shrink-0" />
                      </div>
                    ))}
                  </div>
                ) : filteredTools.length === 0 ? (
                  <p className="py-2 text-xs text-muted-foreground">
                    {detailsTools.length === 0 ? 'No actions loaded yet.' : 'No matching actions.'}
                  </p>
                ) : (
                  <div className="divide-y divide-border rounded-xl border border-border overflow-hidden max-h-[420px] overflow-y-auto">
                    {filteredTools.map((t) => {
                      const cleanName = t.name
                        .replace(/^[^:]+:/, '')
                        .replace(/_/g, ' ')
                        .replace(/\b\w/g, (ch) => ch.toUpperCase());
                      const isFlaggedByFirewall =
                        Boolean(t.firewall_status) && t.firewall_status !== 'clean';
                      const isEnabled = !isFlaggedByFirewall && t.approved_by_owner !== false;
                      const isExpanded = expandedToolId === t.id;
                      return (
                        <div
                          key={t.id}
                          className={`flex items-start justify-between gap-3 px-3 py-2.5 transition-colors ${
                            !isEnabled ? 'bg-muted/20 opacity-75' : 'bg-background'
                          }`}
                        >
                          <button
                            type="button"
                            onClick={() => setExpandedToolId(isExpanded ? null : t.id)}
                            className="flex-1 min-w-0 text-left cursor-pointer"
                          >
                            <div className="flex items-center gap-2">
                              <span className="text-xs font-medium text-foreground truncate">{cleanName}</span>
                              <span className="text-[10px] text-muted-foreground shrink-0">
                                {t.access_mode === 'read' ? 'Read' : 'Write'}
                              </span>
                            </div>
                            {t.description && (
                              <p className={`mt-0.5 text-[11px] text-muted-foreground ${isExpanded ? '' : 'line-clamp-1'}`}>
                                {t.description}
                              </p>
                            )}
                          </button>
                          {isFlaggedByFirewall ? (
                            <RowTag tone={t.firewall_status === 'blocked' ? 'danger' : 'warning'} className="shrink-0">
                              {t.firewall_status === 'blocked' ? 'Blocked' : 'Needs review'}
                            </RowTag>
                          ) : onUpdateTool ? (
                            <Switch
                              aria-label={`Enable ${cleanName}`}
                              checked={isEnabled}
                              disabled={updatingToolId === t.id}
                              onCheckedChange={async (checked) => {
                                setUpdatingToolId(t.id);
                                try {
                                  const updated = await onUpdateTool(detailsConn.id, t.id, { enabled: checked });
                                  setDetailsTools((prev) =>
                                    prev.map((item) => (item.id === t.id ? { ...item, ...updated } : item)),
                                  );
                                } finally {
                                  setUpdatingToolId(null);
                                }
                              }}
                            />
                          ) : null}
                        </div>
                      );
                    })}
                  </div>
                )}
              </div>

              {(detailsResources.length > 0 || detailsPrompts.length > 0) && (
                <div className="flex flex-col gap-2 border-t border-border pt-3">
                  {detailsResources.length > 0 && (
                    <div className="flex flex-col gap-1">
                      <span className="text-xs font-semibold">
                        Resources &amp; App Views ({detailsResources.length})
                      </span>
                      <div className="flex flex-wrap gap-1.5 max-h-36 overflow-y-auto">
                        {detailsResources.map((r) => (
                          <Badge key={r.id} variant={r.uri.startsWith('ui://') ? 'secondary' : 'outline'} className="text-[11px]">
                            {r.uri.startsWith('ui://') ? `UI: ${r.title ?? r.name}` : r.title ?? r.name}
                          </Badge>
                        ))}
                      </div>
                    </div>
                  )}
                  {detailsPrompts.length > 0 && (
                    <div className="flex flex-col gap-1">
                      <span className="text-xs font-semibold">Prompts ({detailsPrompts.length})</span>
                      <div className="flex flex-wrap gap-1.5 max-h-36 overflow-y-auto">
                        {detailsPrompts.map((p) => (
                          <Badge key={p.id} variant="outline" className="text-[11px]">
                            {p.title ?? p.name}
                          </Badge>
                        ))}
                      </div>
                    </div>
                  )}
                </div>
              )}

              <div className="border-t border-border pt-3">
                <button
                  type="button"
                  onClick={() => setShowTechDetails((v) => !v)}
                  className="flex w-full items-center justify-between text-xs font-medium text-muted-foreground hover:text-foreground cursor-pointer"
                >
                  <span>Technical details</span>
                  {showTechDetails ? <ChevronUp className="size-3.5" /> : <ChevronDown className="size-3.5" />}
                </button>
                {showTechDetails && (
                  <div className="mt-2.5 flex flex-col gap-1.5 rounded-lg border border-border bg-muted/30 p-3 font-mono text-[11px] text-muted-foreground">
                    <div>provider: {detailsConn.provider}</div>
                    {detailsAccountInfo?.email && <div>account_email: {detailsAccountInfo.email}</div>}
                    {detailsAccountInfo?.handle && <div>account_handle: {detailsAccountInfo.handle}</div>}
                    {detailsConn.created_at && <div>connected: {new Date(detailsConn.created_at).toLocaleDateString()}</div>}
                    {Array.isArray(detailsConn.allowed_hosts) && detailsConn.allowed_hosts.length > 0 && (
                      <div>token_lock: {detailsConn.allowed_hosts.join(', ')}</div>
                    )}
                    <div>
                      access_limit:{' '}
                      {(() => {
                        const scopeEntries = getConnectionScopeEntries(detailsConn);
                        return scopeEntries.length > 0 ? scopeEntries.join(', ') : 'full account';
                      })()}
                    </div>
                    {detailsConn.base_url && <div className="break-all">endpoint: {detailsConn.base_url}</div>}
                    {detailsConn.alias && <div>vault_alias: {detailsConn.alias}</div>}
                    <div>scopes: {detailsConn.allowed_scopes.join(', ') || 'default'}</div>
                  </div>
                )}
              </div>

              <div className="flex flex-col gap-2.5 border-t border-border pt-4" data-testid="connected-accounts-section">
                <div className="flex items-center justify-between gap-2">
                  <div className="flex items-center gap-2">
                    <h3 className="text-xs font-semibold text-foreground">
                      {connectedAccountsList.length === 1 ? 'Connected account' : 'Connected accounts'}
                    </h3>
                    <span className="inline-flex h-4 min-w-4 items-center justify-center rounded-full bg-muted px-1.5 text-[10px] font-medium text-muted-foreground tabular-nums">
                      {connectedAccountsList.length}
                    </span>
                  </div>
                  {connectedAccountsList.length > 1 && (
                    <span className="text-[11px] text-muted-foreground">Select to switch</span>
                  )}
                </div>

                <div className="overflow-hidden rounded-xl border border-border bg-card">
                  <div className="divide-y divide-border max-h-[240px] overflow-y-auto">
                  {connectedAccountsList.map((acc) => {
                    const isCurrent = acc.id === detailsConn.id;
                    const accInfo = getConnectionAccountInfo(acc);
                    const accBrand = resolveConnectedBrand(
                      acc,
                      isCustomAppProvider(acc.provider) ? undefined : detailsCatalogItem,
                    );
                    const accNeedsReconnect = Boolean(
                      acc.upstream_revocation_status && acc.upstream_revocation_status !== 'not_revoked',
                    );
                    const secondaryIdentity = accInfo.email ?? accInfo.handle ?? accInfo.accountName;
                    const rowContent = (
                      <>
                        <div className="flex items-center gap-2.5 min-w-0 flex-1">
                          <div className="relative flex size-8 shrink-0 items-center justify-center rounded-lg border border-border/70 bg-white/95 dark:bg-muted/60 p-1.5">
                            <BrandIcon
                              name={acc.display_name}
                              domain={accBrand.domain}
                              simpleIconSlug={accBrand.simpleIconSlug}
                              iconUrl={accBrand.iconUrl}
                              fallbackIcon={detailsCatalogItem?.fallbackIcon ?? <Plug className="size-3.5" />}
                              className="size-4"
                            />
                            <span
                              aria-hidden="true"
                              className={`absolute -bottom-0.5 -right-0.5 size-2.5 rounded-full ring-2 ring-card ${
                                acc.status === 'active' && !accNeedsReconnect
                                  ? 'bg-emerald-500'
                                  : 'bg-amber-500'
                              }`}
                            />
                          </div>
                          <div className="min-w-0 flex-1">
                            <div className="flex items-center gap-1.5 min-w-0">
                              <span className="text-xs font-medium text-foreground truncate">
                                {acc.display_name}
                              </span>
                              {isCurrent && (
                                <Badge variant="secondary" className="h-4 px-1.5 text-[10px] font-medium shrink-0">
                                  {connectedAccountsList.length > 1 ? 'Viewing' : 'Connected'}
                                </Badge>
                              )}
                              {accNeedsReconnect && (
                                <Badge
                                  variant="outline"
                                  className="h-4 border-amber-500/40 px-1.5 text-[10px] font-medium text-amber-600 dark:text-amber-400 shrink-0"
                                >
                                  Needs reconnect
                                </Badge>
                              )}
                            </div>
                            <div className="mt-0.5 flex items-center gap-1.5 text-[11px] text-muted-foreground min-w-0">
                              {accInfo.email ? (
                                <>
                                  <Mail className="size-3 shrink-0 text-muted-foreground/80" />
                                  <span className="truncate">{accInfo.email}</span>
                                  <span className="shrink-0">· {accInfo.authMethodLabel}</span>
                                </>
                              ) : secondaryIdentity ? (
                                <>
                                  <User className="size-3 shrink-0 text-muted-foreground/80" />
                                  <span className="truncate">{secondaryIdentity}</span>
                                  <span className="shrink-0">· {accInfo.authMethodLabel}</span>
                                </>
                              ) : (
                                <span className="truncate">
                                  {accInfo.authMethodLabel === 'OAuth'
                                    ? 'Signed in with OAuth'
                                    : accInfo.authMethodLabel}
                                  {acc.created_at
                                    ? ` · Added ${new Date(acc.created_at).toLocaleDateString()}`
                                    : ''}
                                </span>
                              )}
                            </div>
                          </div>
                        </div>
                        <div className="flex items-center gap-2 shrink-0">
                          {typeof acc.tool_count === 'number' && acc.tool_count > 0 && (
                            <span className="text-[11px] text-muted-foreground tabular-nums">
                              {acc.tool_count} {acc.tool_count === 1 ? 'action' : 'actions'}
                            </span>
                          )}
                          {isCurrent ? (
                            <Check className="size-3.5 text-emerald-600 dark:text-emerald-400" />
                          ) : (
                            <ChevronRight className="size-3.5 text-muted-foreground" />
                          )}
                        </div>
                      </>
                    );

                    return isCurrent ? (
                      <div
                        key={acc.id}
                        className="flex items-center justify-between gap-3 bg-muted/25 px-3.5 py-2.5"
                      >
                        {rowContent}
                      </div>
                    ) : (
                      <button
                        key={acc.id}
                        type="button"
                        onClick={() => void openDetailsSheet(acc)}
                        className="flex w-full items-center justify-between gap-3 px-3.5 py-2.5 text-left transition-colors hover:bg-muted/40 cursor-pointer"
                      >
                        {rowContent}
                      </button>
                    );
                  })}
                  </div>

                  <button
                    type="button"
                    data-testid="add-another-account-btn"
                    onClick={() => {
                      const targetCatalog =
                        detailsCatalogItem ?? CATALOG.find((m) => m.provider === 'remote_mcp')!;
                      const prefill = isCustomAppProvider(detailsConn.provider)
                        ? {
                            baseUrl: detailsConn.base_url ?? undefined,
                            baseDisplayName: detailsAddAccountName,
                            existingCount: connectedAccountsList.length,
                          }
                        : undefined;
                      setDetailsConn(null);
                      openConnectModal(targetCatalog, undefined, prefill);
                    }}
                    className="flex w-full items-center justify-between gap-3 border-t border-border bg-muted/15 px-3.5 py-2.5 text-left transition-colors hover:bg-muted/45 cursor-pointer"
                  >
                    <div className="flex items-center gap-2.5 min-w-0">
                      <div className="flex size-8 shrink-0 items-center justify-center rounded-lg border border-dashed border-border bg-background text-muted-foreground">
                        <Plus className="size-3.5" />
                      </div>
                      <div className="min-w-0">
                        <div className="text-xs font-medium text-foreground">Add another account</div>
                        <div className="text-[11px] text-muted-foreground truncate">
                          Link another {detailsAddAccountName} account
                        </div>
                      </div>
                    </div>
                    <ArrowUpRight className="size-3.5 shrink-0 text-muted-foreground" />
                  </button>
                </div>
              </div>
            </div>
          );
        })()}
          </Sheet>
        );
      })()}

      <Sheet
        open={Boolean(toolsSheet)}
        onOpenChange={(v) => {
          if (!v) setToolsSheet(null);
        }}
        title={toolsSheet ? `Tools · ${toolsSheet.title}` : 'Discovered Tools'}
        description="Automatically available through Glassgate Connect."
      >
        {toolsSheet && (
          <div className="flex flex-col gap-2">
            {toolsSheet.tools.length === 0 ? (
              <p className="text-xs text-muted-foreground">
                No actions loaded for this connector yet. Check the app URL or sign in to load its actions.
              </p>
            ) : (
              toolsSheet.tools.map((t) => (
                <div key={t.id} className="rounded-lg border border-border p-3 flex flex-col gap-1">
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-mono text-xs font-semibold">{t.name.replace(/^[^:]+:/, '')}</span>
                    <Badge variant={t.access_mode === 'read' ? 'secondary' : 'outline'}>{t.access_mode}</Badge>
                  </div>
                  {t.description && <p className="text-xs text-muted-foreground">{t.description}</p>}
                </div>
              ))
            )}
          </div>
        )}
      </Sheet>
      <ConfirmDialog
        open={Boolean(confirmRevokeConn)}
        onOpenChange={(v) => {
          if (!v) setConfirmRevokeConn(null);
        }}
        title={confirmRevokeConn ? `Disconnect ${confirmRevokeConn.display_name}?` : 'Disconnect app?'}
        description="Your AI agents will immediately stop accessing this account and any saved tokens will be revoked. You can reconnect anytime."
        confirmLabel="Disconnect"
        busyLabel="Disconnecting..."
        onConfirm={async () => {
          if (!confirmRevokeConn) return;
          const id = confirmRevokeConn.id;
          if (detailsConn?.id === id) setDetailsConn(null);
          await onRevoke(id);
        }}
      />

      {/* Post-connection / CTA: Grant Profile Access Dialog (rendered after Sheets so it stacks above Manage drawer) */}
      <Dialog
        open={Boolean(profileGrantTarget)}
        closeOnBackdropClick={false}
        className="max-w-2xl max-h-[90vh] flex flex-col p-0 overflow-hidden"
        onOpenChange={(v) => {
          if (!v && !savingProfileGrants) {
            setProfileGrantTarget(null);
          }
        }}
      >
        {profileGrantTarget && (() => {
          const modalAccounts =
            profileGrantTarget.accounts && profileGrantTarget.accounts.length > 0
              ? profileGrantTarget.accounts
              : [
                  {
                    id: profileGrantTarget.id,
                    provider: profileGrantTarget.provider,
                    displayName: profileGrantTarget.displayName,
                    identityLabel: null,
                  },
                ];
          const activeAccount =
            modalAccounts.find((a) => a.id === profileGrantActiveConnId) ?? modalAccounts[0]!;
          const activeConnModes = profileGrantModesByConn[activeAccount.id] ?? {};
          const isMultiAccountModal = modalAccounts.length > 1;

          return (
          <>
            <div className="border-b border-border px-5 py-4 pr-12 shrink-0">
              <DialogHeader className="pb-0">
                <DialogTitle>
                  {profileGrantTarget.isNewConnection
                    ? `Connected ${profileGrantTarget.displayName}`
                    : `Profile access · ${profileGrantTarget.appName ?? profileGrantTarget.displayName}`}
                </DialogTitle>
                <DialogDescription>
                  {profileGrantTarget.isNewConnection
                    ? 'Choose which profiles can use this app. Everything starts Off by default.'
                    : isMultiAccountModal
                      ? 'Choose which profiles can access each account of this app.'
                      : 'Choose which profiles can access this app and what they are allowed to do.'}
                </DialogDescription>
              </DialogHeader>
            </div>

            <div className="flex-1 overflow-y-auto px-5 py-4 flex flex-col gap-4">
              {isMultiAccountModal && (
                <div className="flex flex-col gap-1.5" data-testid="profile-grant-account-tabs">
                  <span className="text-[11px] font-medium uppercase tracking-wider text-muted-foreground">
                    Account ({modalAccounts.length})
                  </span>
                  <div className="flex flex-wrap gap-1.5">
                    {modalAccounts.map((acc) => {
                      const selected = acc.id === activeAccount.id;
                      const accModes = profileGrantModesByConn[acc.id] ?? {};
                      const enabledCount = profiles.filter((p) => {
                        const m =
                          accModes[p.id] ??
                          getProfileAppMode(p.allowed_scopes ?? [], acc.provider, p.base_preset, acc.id);
                        return m !== 'off';
                      }).length;
                      return (
                        <button
                          key={acc.id}
                          type="button"
                          onClick={() => setProfileGrantActiveConnId(acc.id)}
                          className={`inline-flex items-center gap-2 rounded-lg border px-3 py-1.5 text-xs transition-colors cursor-pointer ${
                            selected
                              ? 'border-primary bg-primary/8 text-foreground font-medium'
                              : 'border-border bg-background text-muted-foreground hover:text-foreground hover:bg-muted/40'
                          }`}
                        >
                          <span className="truncate max-w-[200px]">
                            {acc.displayName}
                            {acc.identityLabel && acc.identityLabel !== acc.displayName
                              ? ` · ${acc.identityLabel}`
                              : ''}
                          </span>
                          <span className="rounded bg-muted px-1.5 py-0.5 text-[10px] tabular-nums text-muted-foreground">
                            {enabledCount}
                          </span>
                        </button>
                      );
                    })}
                  </div>
                </div>
              )}

              {(() => {
                const targetConn = connections.find((c) => c.id === activeAccount.id);
                const mergedFlagged: FlaggedToolItem[] = [
                  ...flaggedTools.filter(
                    (t) => t.connection_id === activeAccount.id && t.firewall_status !== 'blocked',
                  ),
                  ...(activeAccount.id === profileGrantTarget.id
                    ? profileGrantFlaggedTools.map((t) => ({
                        id: t.id,
                        connection_id: activeAccount.id,
                        workspace_id: workspaceId,
                        name: t.name,
                        description: t.description,
                        provider: targetConn?.provider ?? activeAccount.provider,
                        connection_name: targetConn?.display_name ?? activeAccount.displayName,
                        base_url: targetConn?.base_url ?? null,
                        server_metadata: targetConn?.server_metadata ?? null,
                        firewall_status: t.firewall_status ?? 'poisoning_suspected',
                        firewall_findings: t.firewall_findings ?? null,
                      }))
                    : []),
                ];
                const postConnectBundles = groupFlaggedToolsByApp({
                  flaggedTools: mergedFlagged,
                  connections: targetConn ? [targetConn] : [],
                  includeBlocked: false,
                });
                if (postConnectBundles.length === 0 || (!onReviewConnectionTools && !onReviewFlaggedTool)) {
                  return null;
                }
                return (
                  <div
                    className="rounded-xl border border-amber-500/40 bg-amber-500/5 p-3 space-y-2"
                    data-testid="post-connect-flagged-tools"
                  >
                    <div className="flex items-center gap-2 text-xs font-semibold text-foreground">
                      <AlertTriangle className="size-4 text-amber-500 shrink-0" />
                      <span>Scanned tools held by Safety Shield</span>
                    </div>
                    <p className="text-[11px] text-muted-foreground">
                      Review these tools or accept all for {activeAccount.displayName} so agents can use them.
                    </p>
                    <FlaggedToolBundles
                      bundles={postConnectBundles}
                      canReview={canReviewTools}
                      compact
                      onAcceptAll={async (bundle) => {
                        if (workspaceId && onReviewConnectionTools) {
                          await onReviewConnectionTools(activeAccount.id, workspaceId, 'approve', {
                            appName: activeAccount.displayName,
                          });
                        } else if (workspaceId && onReviewFlaggedTool) {
                          for (const t of bundle.tools) {
                            if (t.toolId) await onReviewFlaggedTool(t.toolId, workspaceId, 'approve');
                          }
                        }
                        if (activeAccount.id === profileGrantTarget.id) setProfileGrantFlaggedTools([]);
                      }}
                      onBlockAll={async (bundle) => {
                        if (workspaceId && onReviewConnectionTools) {
                          await onReviewConnectionTools(activeAccount.id, workspaceId, 'block', {
                            appName: activeAccount.displayName,
                          });
                        } else if (workspaceId && onReviewFlaggedTool) {
                          for (const t of bundle.tools) {
                            if (t.toolId) await onReviewFlaggedTool(t.toolId, workspaceId, 'block');
                          }
                        }
                        if (activeAccount.id === profileGrantTarget.id) setProfileGrantFlaggedTools([]);
                      }}
                      onReviewTool={async (t, decision) => {
                        if (!t.toolId || !workspaceId || !onReviewFlaggedTool) return;
                        await onReviewFlaggedTool(t.toolId, workspaceId, decision);
                        if (activeAccount.id === profileGrantTarget.id) {
                          setProfileGrantFlaggedTools((prev) => prev.filter((item) => item.id !== t.toolId));
                        }
                      }}
                    />
                  </div>
                );
              })()}

              <div className="rounded-xl border border-border bg-muted/30 px-3.5 py-2.5 text-xs text-muted-foreground flex items-start gap-2.5">
                <ShieldCheck className="size-4 shrink-0 text-primary mt-0.5" />
                <span>
                  For security, newly connected accounts stay <strong className="text-foreground">Off</strong> across all profiles until you explicitly allow them.
                </span>
              </div>

              {profiles.length === 0 ? (
                <div className="rounded-xl border border-dashed border-border px-4 py-5 text-center text-xs text-muted-foreground flex flex-col items-center gap-2.5">
                  <span>No profiles exist yet.</span>
                  {onOpenProfiles && (
                    <Button
                      type="button"
                      size="sm"
                      variant="outline"
                      onClick={() => {
                        setProfileGrantTarget(null);
                        onOpenProfiles();
                      }}
                    >
                      Open Profiles
                    </Button>
                  )}
                </div>
              ) : (
                <div className="rounded-xl border border-border divide-y divide-border">
                  {profiles.map((p) => {
                    const mode =
                      activeConnModes[p.id] ??
                      getProfileAppMode(
                        p.allowed_scopes ?? [],
                        activeAccount.provider,
                        p.base_preset,
                        activeAccount.id,
                      );
                    const isOn = mode !== 'off';
                    const isReadOnlyProfile = p.base_preset === 'read-only' || safetyCeiling === 'read_only';
                    const defaultOnMode: ProfileAppMode = isReadOnlyProfile ? 'read' : 'write';

                    const allowedModes: ReadonlyArray<readonly [ProfileAppMode, string, string]> = isReadOnlyProfile
                      ? [['read', 'Read', 'View only — reads run automatically; changes are blocked']]
                      : safetyCeiling === 'ask_writes'
                        ? [
                            ['read', 'Read', 'View only — reads run automatically; changes are blocked'],
                            ['write', 'Ask writes', 'Reads run automatically; writes ask for approval'],
                            ['ask', 'Ask all', 'Always ask for approval before every read or write'],
                          ]
                        : [
                            ['read', 'Read', 'View only — reads run automatically; changes are blocked'],
                            ['write', 'Ask writes', 'Reads run automatically; writes ask for approval'],
                            ['ask', 'Ask all', 'Always ask for approval before every read or write'],
                            ['allow', 'Allow', 'Reads and writes run automatically without asking'],
                          ];

                    return (
                      <div key={p.id} className="flex flex-wrap items-center justify-between gap-3 px-4 py-3">
                        <div className="min-w-0 flex-1">
                          <div className="flex items-center gap-2">
                            <span className="text-xs font-semibold text-foreground truncate">{p.name}</span>
                            <RowTag tone={p.base_preset === 'custom' ? 'accent' : 'neutral'} className="shrink-0 whitespace-nowrap">
                              {p.base_preset === 'read-only'
                                ? 'Read only'
                                : p.base_preset === 'balanced'
                                  ? 'Ask first'
                                  : 'Custom'}
                            </RowTag>
                          </div>
                          {p.description && (
                            <p className="mt-0.5 text-[11px] text-muted-foreground truncate">{p.description}</p>
                          )}
                        </div>

                        <div className="flex items-center gap-2.5 shrink-0">
                          {isOn ? (
                            <TabsList>
                              {allowedModes.map(([m, label, title]) => (
                                <TabsTrigger
                                  key={m}
                                  type="button"
                                  active={mode === m}
                                  title={title}
                                  onClick={() =>
                                    setProfileGrantModesByConn((prev) => ({
                                      ...prev,
                                      [activeAccount.id]: {
                                        ...(prev[activeAccount.id] ?? {}),
                                        [p.id]: m,
                                      },
                                    }))
                                  }
                                  className="px-2 py-0.5 text-[11px]"
                                >
                                  {label}
                                </TabsTrigger>
                              ))}
                            </TabsList>
                          ) : (
                            <span className="text-[11px] text-muted-foreground">Off</span>
                          )}
                          <Switch
                            checked={isOn}
                            aria-label={`Allow ${activeAccount.displayName} in ${p.name}`}
                            onCheckedChange={(checked) =>
                              setProfileGrantModesByConn((prev) => ({
                                ...prev,
                                [activeAccount.id]: {
                                  ...(prev[activeAccount.id] ?? {}),
                                  [p.id]: checked ? defaultOnMode : 'off',
                                },
                              }))
                            }
                          />
                        </div>
                      </div>
                    );
                  })}
                </div>
              )}

              {onSetConnectionBoundary && (() => {
                const boundary = firewallBoundaries.find((b) => b.id === activeAccount.id);
                if (boundary?.lockedHighImpact) return null;
                const currentDefault: 'private' | 'external' = boundary?.effectiveBoundary ?? 'external';
                const effectiveBoundary =
                  profileGrantBoundary && profileGrantBoundary !== 'default'
                    ? profileGrantBoundary
                    : currentDefault;
                const isUnknownOrCustom =
                  boundary?.provenance === 'unknown' ||
                  activeAccount.provider.toLowerCase() === 'remote_mcp';
                return (
                  <div
                    className="flex flex-col gap-2 rounded-xl border border-border bg-muted/20 px-3.5 py-3 text-xs"
                    data-testid="post-connect-firewall-trust"
                  >
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="flex items-center gap-2">
                        <span className="font-medium text-foreground">Firewall trust</span>
                        {isUnknownOrCustom && effectiveBoundary === 'external' && (
                          <RowTag tone="warning">Unknown app</RowTag>
                        )}
                      </div>
                      <TabsList aria-label={`Firewall trust for ${activeAccount.displayName}`}>
                        <TabsTrigger
                          type="button"
                          active={effectiveBoundary === 'private'}
                          onClick={() => setProfileGrantBoundary('private')}
                          className="px-2.5 py-0.5 text-[11px]"
                        >
                          Private
                        </TabsTrigger>
                        <TabsTrigger
                          type="button"
                          active={effectiveBoundary === 'external'}
                          onClick={() => setProfileGrantBoundary('external')}
                          className="px-2.5 py-0.5 text-[11px]"
                        >
                          Outside
                        </TabsTrigger>
                      </TabsList>
                    </div>
                    <p className="text-[11px] leading-relaxed text-muted-foreground">
                      {effectiveBoundary === 'private'
                        ? 'Routine updates run smoothly even after reading emails or web pages (deletes & sharing still ask).'
                        : isUnknownOrCustom
                          ? 'Custom apps default to Outside and ask before acting after external reads. Switch to Private for personal tools like whiteboards or notes.'
                          : 'Asks you before acting after reading emails, docs, or web pages.'}
                    </p>
                  </div>
                );
              })()}

              {profileGrantError && (
                <Alert variant="destructive" className="py-2 text-xs flex items-start gap-2">
                  <AlertTriangle className="size-4 shrink-0 mt-0.5" />
                  <span>{profileGrantError}</span>
                </Alert>
              )}
            </div>

            <div className="flex items-center justify-between gap-2 border-t border-border bg-muted/20 px-5 py-3.5 shrink-0">
              <Button
                type="button"
                variant="ghost"
                size="sm"
                disabled={savingProfileGrants}
                onClick={() => setProfileGrantTarget(null)}
              >
                {profileGrantTarget.isNewConnection ? 'Keep off for now' : 'Cancel'}
              </Button>
              {profiles.length > 0 && onUpdateProfile && (
                <Button
                  type="button"
                  size="sm"
                  disabled={savingProfileGrants}
                  onClick={async () => {
                    if (!profileGrantTarget) return;
                    setSavingProfileGrants(true);
                    setProfileGrantError(null);
                    try {
                      const editedConnIds = new Set(modalAccounts.map((a) => a.id));
                      const sameProviderAllCovered =
                        !isCustomAppProvider(profileGrantTarget.provider) &&
                        activeConnections
                          .filter((c) => c.provider === profileGrantTarget.provider)
                          .every((c) => editedConnIds.has(c.id));

                      for (const p of profiles) {
                        const changedAccounts: Array<{ id: string; nextMode: ProfileAppMode }> = [];
                        for (const acc of modalAccounts) {
                          const initialMode =
                            profileGrantTarget.isNewConnection && acc.id === profileGrantTarget.id
                              ? 'off'
                              : getProfileAppMode(
                                  p.allowed_scopes ?? [],
                                  acc.provider,
                                  p.base_preset,
                                  acc.id,
                                );
                          const nextMode = profileGrantModesByConn[acc.id]?.[p.id] ?? initialMode;
                          if (nextMode !== initialMode) {
                            changedAccounts.push({ id: acc.id, nextMode });
                          }
                        }
                        if (changedAccounts.length === 0) continue;

                        const changedIds = new Set(changedAccounts.map((a) => a.id));
                        const cleaned = (p.allowed_scopes ?? []).filter((s) => {
                          for (const cid of changedIds) {
                            if (s.startsWith(`conn:${cid}:`)) return false;
                          }
                          if (
                            sameProviderAllCovered &&
                            changedIds.size === editedConnIds.size &&
                            s.startsWith(`app:${profileGrantTarget.provider}:`)
                          ) {
                            return false;
                          }
                          if (safetyCeiling === 'read_only' && (s === 'memory:propose' || s === 'memory:write')) {
                            return false;
                          }
                          return true;
                        });
                        if (changedAccounts.some((a) => a.nextMode !== 'off') && !cleaned.includes('mcp:tools')) {
                          cleaned.push('mcp:tools');
                        }
                        const nextScopes = [
                          ...cleaned,
                          ...changedAccounts.map((a) => `conn:${a.id}:${a.nextMode}`),
                        ];
                        let nextPreset: 'read-only' | 'balanced' | 'custom' = p.base_preset;
                        if (p.base_preset === 'read-only') {
                          nextPreset = changedAccounts.every((a) => a.nextMode === 'off' || a.nextMode === 'read')
                            ? 'read-only'
                            : 'custom';
                        } else if (p.base_preset === 'balanced') {
                          nextPreset = changedAccounts.every((a) => a.nextMode === 'off' || a.nextMode === 'write')
                            ? 'balanced'
                            : 'custom';
                        }
                        await onUpdateProfile(p.id, {
                          basePreset: nextPreset,
                          allowedScopes: nextScopes,
                        });
                      }
                      if (profileGrantBoundary && onSetConnectionBoundary) {
                        const existingBoundary = firewallBoundaries.find((b) => b.id === activeAccount.id);
                        if (
                          !existingBoundary?.lockedHighImpact &&
                          profileGrantBoundary !== existingBoundary?.effectiveBoundary
                        ) {
                          await onSetConnectionBoundary(
                            activeAccount.id,
                            profileGrantBoundary,
                            activeAccount.displayName,
                          );
                        }
                      }
                      setProfileGrantTarget(null);
                    } catch (err) {
                      setProfileGrantError(err instanceof Error ? err.message : 'Failed to update profiles');
                    } finally {
                      setSavingProfileGrants(false);
                    }
                  }}
                >
                  {savingProfileGrants ? 'Saving…' : 'Save access'}
                </Button>
              )}
            </div>
          </>
          );
        })()}
      </Dialog>
    </section>
  );
}
