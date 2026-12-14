import {
  SUPABASE_PROJECT_REF_REGEX,
  extractSupabaseProjectRefFromUrl,
} from '@glassgate/contracts';

export { SUPABASE_PROJECT_REF_REGEX, extractSupabaseProjectRefFromUrl };

export interface ConnectorTemplate {
  provider: string;
  name: string;
  subtitle: string;
  category: 'security' | 'developer' | 'productivity' | 'data' | 'custom';
  authMode: 'oauth_mcp' | 'oauth_app' | 'remote_mcp';
  defaultMcpUrl?: string;
  /** Explicit hostnames that credentials for this connector are pinned to at seal time. */
  defaultAllowedHosts?: string[];
  defaultResources: string;
  oauthAuthorizeUrl?: string;
  oauthTokenUrl?: string;
  oauthScopes?: string[];
  /** Extra query parameters added to the upstream OAuth authorize URL (e.g. access_type=offline). */
  extraAuthorizeParams?: Record<string, string>;
  /** Shared OAuth app group (e.g. 'google' or 'microsoft') so configuring once enables all apps in the suite. */
  oauthGroup?: string;
  /** Helpful setup link for users configuring their own OAuth client ID. */
  oauthSetupUrl?: string;
  envClientIdKey?: string;
  envClientSecretKey?: string;
}

export const CONNECTOR_CATALOG: ConnectorTemplate[] = [
  {
    provider: 'brandcaptain',
    name: 'BrandCaptain',
    subtitle: 'Official OAuth MCP · Brand guidelines, assets & approvals',
    category: 'productivity',
    authMode: 'oauth_mcp',
    defaultMcpUrl: 'https://app.brandcaptain.ai/mcp',
    defaultAllowedHosts: ['app.brandcaptain.ai', 'brandcaptain.ai'],
    defaultResources: 'Brand Workspace',
  },
  {
    provider: 'linear',
    name: 'Linear',
    subtitle: 'Official OAuth MCP · Issues & projects',
    category: 'developer',
    authMode: 'oauth_mcp',
    defaultMcpUrl: 'https://mcp.linear.app/mcp',
    defaultAllowedHosts: ['mcp.linear.app', 'api.linear.app'],
    defaultResources: 'ENG, PRODUCT',
  },
  {
    provider: 'notion',
    name: 'Notion',
    subtitle: 'Official OAuth MCP · Pages & databases',
    category: 'productivity',
    authMode: 'oauth_mcp',
    defaultMcpUrl: 'https://mcp.notion.com/mcp',
    defaultAllowedHosts: ['mcp.notion.com', 'api.notion.com'],
    defaultResources: 'Workspace',
  },
  {
    provider: 'posthog',
    name: 'PostHog',
    subtitle: 'Official OAuth MCP · Analytics & flags',
    category: 'data',
    authMode: 'oauth_mcp',
    // PostHog defaults to CLI mode (single `exec` tool) for non-Cursor clients; request
    // `mode=tools` so Glassgate can apply per-tool read/write classification, approvals, and firewall rules.
    defaultMcpUrl: 'https://mcp.posthog.com/mcp?mode=tools',
    defaultAllowedHosts: ['mcp.posthog.com', 'app.posthog.com', 'us.posthog.com', 'eu.posthog.com'],
    defaultResources: 'default',
  },
  {
    provider: 'sentry',
    name: 'Sentry',
    subtitle: 'Official OAuth MCP · Issues & releases',
    category: 'developer',
    authMode: 'oauth_mcp',
    defaultMcpUrl: 'https://mcp.sentry.dev/mcp',
    defaultAllowedHosts: ['mcp.sentry.dev', 'sentry.io'],
    defaultResources: 'org-projects',
  },
  {
    provider: 'jira',
    name: 'Jira',
    subtitle: 'Official Atlassian OAuth MCP · Tickets & sprints',
    category: 'developer',
    authMode: 'oauth_mcp',
    defaultMcpUrl: 'https://mcp.atlassian.com/v1/mcp',
    defaultAllowedHosts: ['mcp.atlassian.com', 'api.atlassian.com'],
    defaultResources: 'PLATFORM, CORE',
  },
  {
    provider: 'confluence',
    name: 'Confluence',
    subtitle: 'Official Atlassian OAuth MCP · Docs & runbooks',
    category: 'productivity',
    authMode: 'oauth_mcp',
    defaultMcpUrl: 'https://mcp.atlassian.com/v1/mcp',
    defaultAllowedHosts: ['mcp.atlassian.com', 'api.atlassian.com'],
    defaultResources: 'ENG, DOCS',
  },
  {
    provider: 'supabase',
    name: 'Supabase',
    subtitle: 'Official OAuth MCP · Postgres, Edge Functions & logs',
    category: 'developer',
    authMode: 'oauth_mcp',
    defaultMcpUrl: 'https://mcp.supabase.com/mcp',
    defaultAllowedHosts: ['mcp.supabase.com', 'api.supabase.com'],
    defaultResources: 'default-project',
    oauthSetupUrl: 'https://supabase.com/dashboard/org/_/apps',
  },
  {
    provider: 'stripe',
    name: 'Stripe',
    subtitle: 'Official OAuth MCP · Billing, invoices & subscriptions',
    category: 'data',
    authMode: 'oauth_mcp',
    defaultMcpUrl: 'https://mcp.stripe.com',
    defaultAllowedHosts: ['mcp.stripe.com', 'api.stripe.com', 'access.stripe.com'],
    defaultResources: 'test-mode',
  },
  {
    provider: 'cloudflare',
    name: 'Cloudflare',
    subtitle: 'Official OAuth MCP · Workers, DNS, R2, Zero Trust & Docs',
    category: 'developer',
    authMode: 'oauth_mcp',
    defaultMcpUrl: 'https://mcp.cloudflare.com/mcp',
    defaultAllowedHosts: ['mcp.cloudflare.com', 'docs.mcp.cloudflare.com', 'api.cloudflare.com'],
    defaultResources: 'account',
  },
  {
    provider: 'context7',
    name: 'Context7',
    subtitle: 'Official Docs MCP · Live framework & SDK docs',
    category: 'developer',
    authMode: 'oauth_mcp',
    defaultMcpUrl: 'https://mcp.context7.com/mcp',
    defaultAllowedHosts: ['mcp.context7.com'],
    defaultResources: 'public-docs',
  },
  {
    provider: 'figma',
    name: 'Figma',
    subtitle: 'Official OAuth MCP · Design files & tokens',
    category: 'productivity',
    authMode: 'oauth_mcp',
    defaultMcpUrl: 'https://mcp.figma.com/mcp',
    defaultAllowedHosts: ['mcp.figma.com', 'api.figma.com'],
    defaultResources: 'team-files',
    envClientIdKey: 'FIGMA_OAUTH_CLIENT_ID',
    envClientSecretKey: 'FIGMA_OAUTH_CLIENT_SECRET',
  },
  {
    provider: 'canva',
    name: 'Canva',
    subtitle: 'Official OAuth MCP · Designs, templates & exports',
    category: 'productivity',
    authMode: 'oauth_mcp',
    defaultMcpUrl: 'https://mcp.canva.com/mcp',
    defaultAllowedHosts: ['mcp.canva.com', 'api.canva.com'],
    defaultResources: 'brand-designs',
  },
  {
    provider: 'dropbox',
    name: 'Dropbox',
    subtitle: 'Official OAuth MCP · Files, folders & sharing',
    category: 'productivity',
    authMode: 'oauth_mcp',
    defaultMcpUrl: 'https://mcp.dropbox.com/mcp',
    defaultAllowedHosts: ['mcp.dropbox.com', 'api.dropboxapi.com', 'content.dropboxapi.com'],
    defaultResources: 'Shared',
    envClientIdKey: 'DROPBOX_OAUTH_CLIENT_ID',
    envClientSecretKey: 'DROPBOX_OAUTH_CLIENT_SECRET',
  },
  {
    provider: 'miro',
    name: 'Miro',
    subtitle: 'Official OAuth MCP · Boards, diagrams & stickies',
    category: 'productivity',
    authMode: 'oauth_mcp',
    defaultMcpUrl: 'https://mcp.miro.com/',
    defaultAllowedHosts: ['mcp.miro.com', 'api.miro.com'],
    defaultResources: 'team-boards',
  },
  {
    provider: 'todoist',
    name: 'Todoist',
    subtitle: 'Official OAuth MCP · Tasks, projects & reminders',
    category: 'productivity',
    authMode: 'oauth_mcp',
    defaultMcpUrl: 'https://ai.todoist.net/mcp',
    defaultAllowedHosts: ['ai.todoist.net', 'api.todoist.com', 'todoist.com'],
    defaultResources: 'Inbox',
  },
  {
    provider: 'higgsfield',
    name: 'Higgsfield',
    subtitle: 'Official OAuth MCP · AI video & image generation',
    category: 'data',
    authMode: 'oauth_mcp',
    defaultMcpUrl: 'https://mcp.higgsfield.ai/mcp',
    defaultAllowedHosts: ['mcp.higgsfield.ai', 'higgsfield.ai'],
    defaultResources: 'studio',
  },
  {
    provider: 'huggingface',
    name: 'Hugging Face',
    subtitle: 'Official OAuth MCP · Models, datasets & Spaces',
    category: 'data',
    authMode: 'oauth_mcp',
    defaultMcpUrl: 'https://huggingface.co/mcp',
    defaultAllowedHosts: ['huggingface.co'],
    defaultResources: 'public-hub',
  },
  {
    provider: 'wordpress',
    name: 'WordPress',
    subtitle: 'Official OAuth MCP · Posts, media & site tools',
    category: 'productivity',
    authMode: 'oauth_mcp',
    defaultMcpUrl: 'https://public-api.wordpress.com/wpcom/v2/mcp/v1',
    defaultAllowedHosts: ['public-api.wordpress.com'],
    defaultResources: 'site-posts',
  },
  {
    provider: 'vercel',
    name: 'Vercel',
    subtitle: 'OAuth MCP / Token · Deployments & logs',
    category: 'developer',
    authMode: 'oauth_mcp',
    defaultMcpUrl: 'https://mcp.vercel.com',
    defaultAllowedHosts: ['mcp.vercel.com', 'api.vercel.com'],
    defaultResources: 'glassgate-web',
    envClientIdKey: 'VERCEL_OAUTH_CLIENT_ID',
    envClientSecretKey: 'VERCEL_OAUTH_CLIENT_SECRET',
  },
  {
    provider: 'github',
    name: 'GitHub',
    subtitle: 'OAuth App / PAT · Repositories, issues & PRs',
    category: 'developer',
    authMode: 'oauth_app',
    defaultMcpUrl: 'https://api.githubcopilot.com/mcp/',
    defaultAllowedHosts: ['api.github.com', 'api.githubcopilot.com'],
    defaultResources: 'glassgate/demo-repo',
    oauthAuthorizeUrl: 'https://github.com/login/oauth/authorize',
    oauthTokenUrl: 'https://github.com/login/oauth/access_token',
    oauthScopes: ['repo', 'read:user'],
    oauthSetupUrl: 'https://github.com/settings/applications/new',
    envClientIdKey: 'GITHUB_OAUTH_CLIENT_ID',
    envClientSecretKey: 'GITHUB_OAUTH_CLIENT_SECRET',
  },
  {
    provider: 'slack',
    name: 'Slack',
    subtitle: 'Official OAuth MCP · Channels, search & messages',
    category: 'productivity',
    authMode: 'oauth_app',
    defaultMcpUrl: 'https://mcp.slack.com/mcp',
    defaultAllowedHosts: ['mcp.slack.com', 'slack.com', 'api.slack.com'],
    defaultResources: '#engineering',
    oauthAuthorizeUrl: 'https://slack.com/oauth/v2_user/authorize',
    oauthTokenUrl: 'https://slack.com/api/oauth.v2.user.access',
    oauthScopes: [
      'channels:read',
      'channels:history',
      'groups:read',
      'im:read',
      'mpim:read',
      'users:read',
      'search:read.public',
      'chat:write',
    ],
    oauthSetupUrl: 'https://api.slack.com/apps',
    envClientIdKey: 'SLACK_OAUTH_CLIENT_ID',
    envClientSecretKey: 'SLACK_OAUTH_CLIENT_SECRET',
  },
  {
    provider: 'gmail',
    name: 'Gmail',
    subtitle: 'Google OAuth MCP · Search, read & draft email',
    category: 'productivity',
    authMode: 'oauth_app',
    defaultMcpUrl: 'https://gmailmcp.googleapis.com/mcp/v1',
    defaultAllowedHosts: [
      'gmailmcp.googleapis.com',
      'gmail.googleapis.com',
      'www.googleapis.com',
      'oauth2.googleapis.com',
    ],
    defaultResources: 'inbox:read, drafts:create',
    oauthAuthorizeUrl: 'https://accounts.google.com/o/oauth2/v2/auth',
    oauthTokenUrl: 'https://oauth2.googleapis.com/token',
    oauthScopes: [
      'https://www.googleapis.com/auth/gmail.readonly',
      'https://www.googleapis.com/auth/gmail.compose',
      'https://www.googleapis.com/auth/userinfo.email',
    ],
    extraAuthorizeParams: { access_type: 'offline', prompt: 'consent' },
    oauthGroup: 'google',
    oauthSetupUrl:
      'https://console.cloud.google.com/auth/overview/personal?apis=ws,wsmcp,tasksmcp&clientType=web&isAgent=true',
    envClientIdKey: 'GOOGLE_OAUTH_CLIENT_ID',
    envClientSecretKey: 'GOOGLE_OAUTH_CLIENT_SECRET',
  },
  {
    provider: 'google_calendar',
    name: 'Google Calendar',
    subtitle: 'Google OAuth MCP · Schedule, meetings & availability',
    category: 'productivity',
    authMode: 'oauth_app',
    defaultMcpUrl: 'https://calendarmcp.googleapis.com/mcp/v1',
    defaultAllowedHosts: [
      'calendarmcp.googleapis.com',
      'www.googleapis.com',
      'calendar.googleapis.com',
      'oauth2.googleapis.com',
    ],
    defaultResources: 'primary',
    oauthAuthorizeUrl: 'https://accounts.google.com/o/oauth2/v2/auth',
    oauthTokenUrl: 'https://oauth2.googleapis.com/token',
    oauthScopes: [
      'https://www.googleapis.com/auth/calendar.readonly',
      'https://www.googleapis.com/auth/userinfo.email',
    ],
    extraAuthorizeParams: { access_type: 'offline', prompt: 'consent' },
    oauthGroup: 'google',
    oauthSetupUrl:
      'https://console.cloud.google.com/auth/overview/personal?apis=ws,wsmcp,tasksmcp&clientType=web&isAgent=true',
    envClientIdKey: 'GOOGLE_OAUTH_CLIENT_ID',
    envClientSecretKey: 'GOOGLE_OAUTH_CLIENT_SECRET',
  },
  {
    provider: 'google_drive',
    name: 'Google Drive',
    subtitle: 'Google OAuth MCP · Drive files & folders',
    category: 'productivity',
    authMode: 'oauth_app',
    defaultMcpUrl: 'https://drivemcp.googleapis.com/mcp/v1',
    defaultAllowedHosts: ['drivemcp.googleapis.com', 'www.googleapis.com', 'oauth2.googleapis.com'],
    defaultResources: 'drive.readonly',
    oauthAuthorizeUrl: 'https://accounts.google.com/o/oauth2/v2/auth',
    oauthTokenUrl: 'https://oauth2.googleapis.com/token',
    oauthScopes: [
      'https://www.googleapis.com/auth/drive.readonly',
      'https://www.googleapis.com/auth/userinfo.email',
    ],
    extraAuthorizeParams: { access_type: 'offline', prompt: 'consent' },
    oauthGroup: 'google',
    oauthSetupUrl:
      'https://console.cloud.google.com/auth/overview/personal?apis=ws,wsmcp,tasksmcp&clientType=web&isAgent=true',
    envClientIdKey: 'GOOGLE_OAUTH_CLIENT_ID',
    envClientSecretKey: 'GOOGLE_OAUTH_CLIENT_SECRET',
  },
  {
    provider: 'google_docs',
    name: 'Google Docs',
    subtitle: 'Google OAuth · Documents & notes',
    category: 'productivity',
    authMode: 'oauth_app',
    defaultAllowedHosts: ['docs.googleapis.com', 'www.googleapis.com', 'oauth2.googleapis.com'],
    defaultResources: 'docs',
    oauthAuthorizeUrl: 'https://accounts.google.com/o/oauth2/v2/auth',
    oauthTokenUrl: 'https://oauth2.googleapis.com/token',
    oauthScopes: [
      'https://www.googleapis.com/auth/documents.readonly',
      'https://www.googleapis.com/auth/userinfo.email',
    ],
    extraAuthorizeParams: { access_type: 'offline', prompt: 'consent' },
    oauthGroup: 'google',
    oauthSetupUrl:
      'https://console.cloud.google.com/auth/overview/personal?apis=ws,wsmcp,tasksmcp&clientType=web&isAgent=true',
    envClientIdKey: 'GOOGLE_OAUTH_CLIENT_ID',
    envClientSecretKey: 'GOOGLE_OAUTH_CLIENT_SECRET',
  },
  {
    provider: 'spotify',
    name: 'Spotify',
    subtitle: 'Spotify OAuth · Playback, playlists & library',
    category: 'productivity',
    authMode: 'oauth_app',
    defaultMcpUrl: 'https://api.spotify.com/v1',
    defaultAllowedHosts: ['api.spotify.com', 'accounts.spotify.com'],
    defaultResources: 'playlists, playback',
    oauthAuthorizeUrl: 'https://accounts.spotify.com/authorize',
    oauthTokenUrl: 'https://accounts.spotify.com/api/token',
    oauthScopes: [
      'user-read-playback-state',
      'user-modify-playback-state',
      'user-read-currently-playing',
      'playlist-read-private',
      'playlist-modify-private',
      'user-library-read',
    ],
    oauthSetupUrl: 'https://developer.spotify.com/dashboard/create',
    envClientIdKey: 'SPOTIFY_OAUTH_CLIENT_ID',
    envClientSecretKey: 'SPOTIFY_OAUTH_CLIENT_SECRET',
  },
  {
    provider: 'outlook',
    name: 'Outlook Mail',
    subtitle: 'Microsoft OAuth · Email via Microsoft Graph',
    category: 'productivity',
    authMode: 'oauth_app',
    defaultMcpUrl: 'https://graph.microsoft.com/v1.0/me/messages',
    defaultAllowedHosts: ['graph.microsoft.com', 'login.microsoftonline.com'],
    defaultResources: 'Mail.Read, Mail.ReadWrite',
    oauthAuthorizeUrl: 'https://login.microsoftonline.com/common/oauth2/v2.0/authorize',
    oauthTokenUrl: 'https://login.microsoftonline.com/common/oauth2/v2.0/token',
    oauthScopes: [
      'https://graph.microsoft.com/Mail.Read',
      'https://graph.microsoft.com/Mail.ReadWrite',
      'https://graph.microsoft.com/Mail.Send',
      'openid',
      'email',
      'offline_access',
    ],
    oauthGroup: 'microsoft',
    oauthSetupUrl: 'https://portal.azure.com/#view/Microsoft_AAD_RegisteredApps/CreateApplicationBlade',
    envClientIdKey: 'MICROSOFT_OAUTH_CLIENT_ID',
    envClientSecretKey: 'MICROSOFT_OAUTH_CLIENT_SECRET',
  },
  {
    provider: 'outlook_calendar',
    name: 'Outlook Calendar',
    subtitle: 'Microsoft OAuth · Events & meeting rooms',
    category: 'productivity',
    authMode: 'oauth_app',
    defaultMcpUrl: 'https://graph.microsoft.com/v1.0/me/events',
    defaultAllowedHosts: ['graph.microsoft.com', 'login.microsoftonline.com'],
    defaultResources: 'Calendars.ReadWrite',
    oauthAuthorizeUrl: 'https://login.microsoftonline.com/common/oauth2/v2.0/authorize',
    oauthTokenUrl: 'https://login.microsoftonline.com/common/oauth2/v2.0/token',
    oauthScopes: ['https://graph.microsoft.com/Calendars.ReadWrite', 'openid', 'email', 'offline_access'],
    oauthGroup: 'microsoft',
    oauthSetupUrl: 'https://portal.azure.com/#view/Microsoft_AAD_RegisteredApps/CreateApplicationBlade',
    envClientIdKey: 'MICROSOFT_OAUTH_CLIENT_ID',
    envClientSecretKey: 'MICROSOFT_OAUTH_CLIENT_SECRET',
  },
  {
    provider: 'onedrive',
    name: 'OneDrive',
    subtitle: 'Microsoft OAuth · Files & SharePoint libraries',
    category: 'productivity',
    authMode: 'oauth_app',
    defaultMcpUrl: 'https://graph.microsoft.com/v1.0/me/drive',
    defaultAllowedHosts: ['graph.microsoft.com', 'login.microsoftonline.com'],
    defaultResources: 'Files.Read',
    oauthAuthorizeUrl: 'https://login.microsoftonline.com/common/oauth2/v2.0/authorize',
    oauthTokenUrl: 'https://login.microsoftonline.com/common/oauth2/v2.0/token',
    oauthScopes: ['https://graph.microsoft.com/Files.Read', 'openid', 'email', 'offline_access'],
    oauthGroup: 'microsoft',
    oauthSetupUrl: 'https://portal.azure.com/#view/Microsoft_AAD_RegisteredApps/CreateApplicationBlade',
    envClientIdKey: 'MICROSOFT_OAUTH_CLIENT_ID',
    envClientSecretKey: 'MICROSOFT_OAUTH_CLIENT_SECRET',
  },
  {
    provider: 'gitlab',
    name: 'GitLab',
    subtitle: 'Official OAuth MCP · Repos, MRs, issues & CI',
    category: 'developer',
    authMode: 'oauth_mcp',
    defaultMcpUrl: 'https://gitlab.com/api/v4/mcp',
    defaultAllowedHosts: ['gitlab.com'],
    defaultResources: 'group/project',
  },
  {
    provider: 'neon',
    name: 'Neon',
    subtitle: 'Official OAuth MCP · Serverless Postgres & branches',
    category: 'developer',
    authMode: 'oauth_mcp',
    defaultMcpUrl: 'https://mcp.neon.tech/mcp',
    defaultAllowedHosts: ['mcp.neon.tech', 'console.neon.tech'],
    defaultResources: 'main-branch',
  },
  {
    provider: 'railway',
    name: 'Railway',
    subtitle: 'Official OAuth MCP · Services, logs & deployments',
    category: 'developer',
    authMode: 'oauth_mcp',
    defaultMcpUrl: 'https://mcp.railway.com',
    defaultAllowedHosts: ['mcp.railway.com', 'backboard.railway.com'],
    defaultResources: 'production',
  },
  {
    provider: 'netlify',
    name: 'Netlify',
    subtitle: 'Official OAuth MCP · Sites, builds & deploys',
    category: 'developer',
    authMode: 'oauth_mcp',
    defaultMcpUrl: 'https://netlify-mcp.netlify.app/mcp',
    defaultAllowedHosts: ['netlify-mcp.netlify.app', 'api.netlify.com'],
    defaultResources: 'sites',
  },
  {
    provider: 'grafana',
    name: 'Grafana',
    subtitle: 'Official OAuth MCP · Dashboards, PromQL & alerts',
    category: 'developer',
    authMode: 'oauth_mcp',
    defaultMcpUrl: 'https://mcp.grafana.com/mcp',
    defaultAllowedHosts: ['mcp.grafana.com'],
    defaultResources: 'dashboards',
  },
  {
    provider: 'postman',
    name: 'Postman',
    subtitle: 'Official OAuth MCP · API collections & workspaces',
    category: 'developer',
    authMode: 'oauth_mcp',
    defaultMcpUrl: 'https://mcp.postman.com/mcp',
    defaultAllowedHosts: ['mcp.postman.com', 'api.getpostman.com'],
    defaultResources: 'collections',
  },
  {
    provider: 'resend',
    name: 'Resend',
    subtitle: 'Official OAuth MCP · Transactional email & domains',
    category: 'developer',
    authMode: 'oauth_mcp',
    defaultMcpUrl: 'https://mcp.resend.com/mcp',
    defaultAllowedHosts: ['mcp.resend.com', 'api.resend.com'],
    defaultResources: 'domains',
  },
  {
    provider: 'expo',
    name: 'Expo',
    subtitle: 'Official OAuth MCP · EAS builds & mobile apps',
    category: 'developer',
    authMode: 'oauth_mcp',
    defaultMcpUrl: 'https://mcp.expo.dev/mcp',
    defaultAllowedHosts: ['mcp.expo.dev', 'api.expo.dev'],
    defaultResources: 'projects',
  },
  {
    provider: 'deepwiki',
    name: 'DeepWiki',
    subtitle: 'Official Public MCP · Open-source repo architecture Q&A',
    category: 'developer',
    authMode: 'oauth_mcp',
    defaultMcpUrl: 'https://mcp.deepwiki.com/mcp',
    defaultAllowedHosts: ['mcp.deepwiki.com'],
    defaultResources: 'public-repos',
  },
  {
    provider: 'asana',
    name: 'Asana',
    subtitle: 'Official OAuth MCP · Tasks, projects & goals',
    category: 'productivity',
    authMode: 'oauth_mcp',
    defaultMcpUrl: 'https://mcp.asana.com/v2/mcp',
    defaultAllowedHosts: ['mcp.asana.com', 'app.asana.com'],
    defaultResources: 'workspace',
  },
  {
    provider: 'monday',
    name: 'monday.com',
    subtitle: 'Official OAuth MCP · Boards, items & workflows',
    category: 'productivity',
    authMode: 'oauth_mcp',
    defaultMcpUrl: 'https://mcp.monday.com/mcp',
    defaultAllowedHosts: ['mcp.monday.com', 'auth.monday.com', 'api.monday.com'],
    defaultResources: 'boards',
  },
  {
    provider: 'clickup',
    name: 'ClickUp',
    subtitle: 'Official OAuth MCP · Tasks, docs & spaces',
    category: 'productivity',
    authMode: 'oauth_mcp',
    defaultMcpUrl: 'https://mcp.clickup.com/mcp',
    defaultAllowedHosts: ['mcp.clickup.com', 'api.clickup.com'],
    defaultResources: 'spaces',
  },
  {
    provider: 'airtable',
    name: 'Airtable',
    subtitle: 'Official OAuth MCP · Bases, tables & records',
    category: 'data',
    authMode: 'oauth_mcp',
    defaultMcpUrl: 'https://mcp.airtable.com/mcp',
    defaultAllowedHosts: ['mcp.airtable.com', 'api.airtable.com', 'airtable.com'],
    defaultResources: 'bases',
  },
  {
    provider: 'intercom',
    name: 'Intercom',
    subtitle: 'Official OAuth MCP · Conversations, tickets & contacts',
    category: 'productivity',
    authMode: 'oauth_mcp',
    defaultMcpUrl: 'https://mcp.intercom.com/mcp',
    defaultAllowedHosts: ['mcp.intercom.com', 'api.intercom.io'],
    defaultResources: 'inbox',
  },
  {
    provider: 'calendly',
    name: 'Calendly',
    subtitle: 'Official OAuth MCP · Scheduling, events & availability',
    category: 'productivity',
    authMode: 'oauth_mcp',
    defaultMcpUrl: 'https://mcp.calendly.com/',
    defaultAllowedHosts: ['mcp.calendly.com', 'calendly.com', 'api.calendly.com'],
    defaultResources: 'events',
  },
  {
    provider: 'gamma',
    name: 'Gamma',
    subtitle: 'Official OAuth MCP · AI decks, docs & presentations',
    category: 'productivity',
    authMode: 'oauth_mcp',
    defaultMcpUrl: 'https://mcp.gamma.app/mcp',
    defaultAllowedHosts: ['mcp.gamma.app', 'auth.gamma.app'],
    defaultResources: 'decks',
  },
  {
    provider: 'fireflies',
    name: 'Fireflies.ai',
    subtitle: 'Official OAuth MCP · Meeting transcripts & summaries',
    category: 'productivity',
    authMode: 'oauth_mcp',
    defaultMcpUrl: 'https://api.fireflies.ai/mcp',
    defaultAllowedHosts: ['api.fireflies.ai'],
    defaultResources: 'meetings',
  },
  {
    provider: 'zapier',
    name: 'Zapier',
    subtitle: 'Official OAuth MCP · Connect 7,000+ app automations',
    category: 'productivity',
    authMode: 'oauth_mcp',
    defaultMcpUrl: 'https://mcp.zapier.com/api/mcp/mcp',
    defaultAllowedHosts: ['mcp.zapier.com'],
    defaultResources: 'zaps',
  },
  {
    provider: 'paypal',
    name: 'PayPal',
    subtitle: 'Official OAuth MCP · Invoices, orders & payouts',
    category: 'data',
    authMode: 'oauth_mcp',
    defaultMcpUrl: 'https://mcp.paypal.com/mcp',
    defaultAllowedHosts: ['mcp.paypal.com', 'api-m.paypal.com'],
    defaultResources: 'sandbox',
  },
  {
    provider: 'square',
    name: 'Square',
    subtitle: 'Official OAuth MCP · Payments, catalog & orders',
    category: 'data',
    authMode: 'oauth_mcp',
    defaultMcpUrl: 'https://mcp.squareup.com/mcp',
    defaultAllowedHosts: ['mcp.squareup.com', 'connect.squareup.com'],
    defaultResources: 'merchant',
  },
  {
    provider: 'mixpanel',
    name: 'Mixpanel',
    subtitle: 'Official OAuth MCP · Product funnels & event analytics',
    category: 'data',
    authMode: 'oauth_mcp',
    defaultMcpUrl: 'https://mcp.mixpanel.com/mcp',
    defaultAllowedHosts: ['mcp.mixpanel.com', 'auth.mixpanel.com'],
    defaultResources: 'projects',
  },
  {
    provider: 'amplitude',
    name: 'Amplitude',
    subtitle: 'Official OAuth MCP · Behavioral cohorts & charts',
    category: 'data',
    authMode: 'oauth_mcp',
    defaultMcpUrl: 'https://mcp.amplitude.com/mcp',
    defaultAllowedHosts: ['mcp.amplitude.com'],
    defaultResources: 'analytics',
  },
  {
    provider: 'webflow',
    name: 'Webflow',
    subtitle: 'Official OAuth MCP · Sites, CMS collections & publish',
    category: 'productivity',
    authMode: 'oauth_mcp',
    defaultMcpUrl: 'https://mcp.webflow.com/mcp',
    defaultAllowedHosts: ['mcp.webflow.com', 'api.webflow.com'],
    defaultResources: 'sites',
  },
  {
    provider: 'sanity',
    name: 'Sanity',
    subtitle: 'Official OAuth MCP · Structured content & GROQ',
    category: 'data',
    authMode: 'oauth_mcp',
    defaultMcpUrl: 'https://mcp.sanity.io',
    defaultAllowedHosts: ['mcp.sanity.io', 'api.sanity.io'],
    defaultResources: 'datasets',
  },
  {
    provider: 'contentful',
    name: 'Contentful',
    subtitle: 'Official OAuth MCP · Headless CMS entries & assets',
    category: 'data',
    authMode: 'oauth_mcp',
    defaultMcpUrl: 'https://mcp.contentful.com/mcp',
    defaultAllowedHosts: ['mcp.contentful.com', 'api.contentful.com'],
    defaultResources: 'spaces',
  },
  {
    provider: 'attio',
    name: 'Attio',
    subtitle: 'Official OAuth MCP · CRM objects, lists & notes',
    category: 'data',
    authMode: 'oauth_mcp',
    defaultMcpUrl: 'https://mcp.attio.com/mcp',
    defaultAllowedHosts: ['mcp.attio.com', 'app.attio.com', 'api.attio.com'],
    defaultResources: 'crm',
  },
  {
    provider: 'klaviyo',
    name: 'Klaviyo',
    subtitle: 'Official OAuth MCP · Campaigns, profiles & segments',
    category: 'data',
    authMode: 'oauth_mcp',
    defaultMcpUrl: 'https://mcp.klaviyo.com/mcp',
    defaultAllowedHosts: ['mcp.klaviyo.com', 'a.klaviyo.com'],
    defaultResources: 'lists',
  },
  {
    provider: 'revenuecat',
    name: 'RevenueCat',
    subtitle: 'Official OAuth MCP · Subscriptions, products, paywalls & charts',
    category: 'developer',
    authMode: 'oauth_mcp',
    defaultMcpUrl: 'https://mcp.revenuecat.ai/mcp',
    defaultAllowedHosts: ['mcp.revenuecat.ai', 'api.revenuecat.com'],
    defaultResources: 'projects',
  },
  {
    provider: 'render',
    name: 'Render',
    subtitle: 'Official OAuth MCP · Services, deploys, Postgres & logs',
    category: 'developer',
    authMode: 'oauth_mcp',
    defaultMcpUrl: 'https://mcp.render.com/mcp',
    defaultAllowedHosts: ['mcp.render.com', 'api.render.com'],
    defaultResources: 'services',
  },
  {
    provider: 'digitalocean',
    name: 'DigitalOcean',
    subtitle: 'Official OAuth MCP · Droplets, App Platform, Kubernetes & DBs',
    category: 'developer',
    authMode: 'oauth_mcp',
    defaultMcpUrl: 'https://mcp.digitalocean.com/mcp',
    defaultAllowedHosts: ['mcp.digitalocean.com', 'api.digitalocean.com'],
    defaultResources: 'account',
  },
  {
    provider: 'upstash',
    name: 'Upstash',
    subtitle: 'Official OAuth MCP · Serverless Redis, QStash, Vector & Search',
    category: 'developer',
    authMode: 'oauth_mcp',
    defaultMcpUrl: 'https://mcp.upstash.com/mcp',
    defaultAllowedHosts: ['mcp.upstash.com', 'api.upstash.com'],
    defaultResources: 'databases',
  },
  {
    provider: 'planetscale',
    name: 'PlanetScale',
    subtitle: 'Official OAuth MCP · Postgres & Vitess branches, schemas & Insights',
    category: 'developer',
    authMode: 'oauth_mcp',
    defaultMcpUrl: 'https://mcp.pscale.dev/mcp/planetscale',
    defaultAllowedHosts: ['mcp.pscale.dev', 'api.planetscale.com'],
    defaultResources: 'databases',
  },
  {
    provider: 'prisma',
    name: 'Prisma',
    subtitle: 'Official OAuth MCP · Prisma Postgres databases, backups & compute',
    category: 'developer',
    authMode: 'oauth_mcp',
    defaultMcpUrl: 'https://mcp.prisma.io/mcp',
    defaultAllowedHosts: ['mcp.prisma.io', 'api.prisma.io'],
    defaultResources: 'workspace',
  },
  {
    provider: 'polar',
    name: 'Polar',
    subtitle: 'Official OAuth MCP · Developer billing, subscriptions & orders',
    category: 'data',
    authMode: 'oauth_mcp',
    defaultMcpUrl: 'https://mcp.polar.sh/mcp/polar-mcp',
    defaultAllowedHosts: ['mcp.polar.sh', 'api.polar.sh'],
    defaultResources: 'organization',
  },
  {
    provider: 'pagerduty',
    name: 'PagerDuty',
    subtitle: 'Official OAuth MCP · Incidents, on-call schedules & escalations',
    category: 'developer',
    authMode: 'oauth_mcp',
    defaultMcpUrl: 'https://mcp.pagerduty.com/mcp',
    defaultAllowedHosts: ['mcp.pagerduty.com', 'mcp.eu.pagerduty.com', 'api.pagerduty.com'],
    defaultResources: 'incidents',
  },
  {
    provider: 'clickhouse',
    name: 'ClickHouse',
    subtitle: 'Official OAuth MCP · Cloud analytics databases & SQL',
    category: 'data',
    authMode: 'oauth_mcp',
    defaultMcpUrl: 'https://mcp.clickhouse.cloud/mcp',
    defaultAllowedHosts: ['mcp.clickhouse.cloud', 'api.clickhouse.cloud'],
    defaultResources: 'services',
  },
  {
    provider: 'hubspot',
    name: 'HubSpot',
    subtitle: 'Official OAuth MCP · CRM contacts, deals & conversations',
    category: 'productivity',
    authMode: 'oauth_mcp',
    defaultMcpUrl: 'https://mcp.hubspot.com',
    defaultAllowedHosts: ['mcp.hubspot.com', 'api.hubapi.com'],
    defaultResources: 'crm',
  },
  {
    provider: 'exa',
    name: 'Exa',
    subtitle: 'Official MCP · Neural web, code & company search',
    category: 'data',
    authMode: 'oauth_mcp',
    defaultMcpUrl: 'https://mcp.exa.ai/mcp',
    defaultAllowedHosts: ['mcp.exa.ai', 'api.exa.ai'],
    defaultResources: 'search',
  },
  {
    provider: 'tavily',
    name: 'Tavily',
    subtitle: 'Official MCP · Real-time AI web search & page extraction',
    category: 'data',
    authMode: 'oauth_mcp',
    defaultMcpUrl: 'https://mcp.tavily.com/mcp/',
    defaultAllowedHosts: ['mcp.tavily.com', 'api.tavily.com'],
    defaultResources: 'search',
  },
  {
    provider: 'perplexity',
    name: 'Perplexity',
    subtitle: 'Official MCP · Deep web research & cited answers',
    category: 'data',
    authMode: 'oauth_mcp',
    defaultMcpUrl: 'https://api.perplexity.ai/mcp',
    defaultAllowedHosts: ['api.perplexity.ai'],
    defaultResources: 'research',
  },
  {
    provider: 'excalidraw',
    name: 'Excalidraw',
    subtitle: 'Official MCP · Architecture diagrams & visual sketches',
    category: 'productivity',
    authMode: 'oauth_mcp',
    defaultMcpUrl: 'https://api.excalidraw.com/api/v1/mcp',
    defaultAllowedHosts: ['api.excalidraw.com', 'excalidraw.com'],
    defaultResources: 'diagrams',
  },
  {
    provider: 'buffer',
    name: 'Buffer',
    subtitle: 'Official OAuth MCP · Social posts, queues & analytics',
    category: 'productivity',
    authMode: 'oauth_mcp',
    defaultMcpUrl: 'https://mcp.buffer.com/mcp',
    defaultAllowedHosts: ['mcp.buffer.com', 'api.bufferapp.com'],
    defaultResources: 'channels',
  },
  {
    provider: 'ahrefs',
    name: 'Ahrefs',
    subtitle: 'Official OAuth MCP · Backlinks, keywords & SEO site audits',
    category: 'data',
    authMode: 'oauth_mcp',
    defaultMcpUrl: 'https://api.ahrefs.com/mcp/mcp',
    defaultAllowedHosts: ['api.ahrefs.com', 'ahrefs.com'],
    defaultResources: 'projects',
  },
  {
    provider: 'n8n',
    name: 'n8n',
    subtitle: 'Instance MCP · Workflows & automations',
    category: 'developer',
    authMode: 'remote_mcp',
    defaultResources: 'workflows',
  },
  {
    provider: 'sap',
    name: 'SAP',
    subtitle: 'SAP S/4HANA, Datasphere & Business MCP',
    category: 'data',
    authMode: 'remote_mcp',
    defaultResources: 'S4HANA, Datasphere',
  },
  {
    provider: 'remote_mcp',
    name: 'Custom MCP Server',
    subtitle: 'Connect any Streamable HTTP MCP (with or without OAuth)',
    category: 'custom',
    authMode: 'remote_mcp',
    defaultResources: 'default',
  },
];

/**
 * Resolves the canonical, deduplicated list of hostnames a connector's credential
 * should be cryptographically pinned to.
 */
export function resolvePinnedHostsForProvider(provider: string, baseUrl?: string | null): string[] {
  const hosts = new Set<string>();
  const tpl = CONNECTOR_CATALOG.find((c) => c.provider === provider);
  if (tpl?.defaultAllowedHosts) {
    for (const h of tpl.defaultAllowedHosts) {
      hosts.add(h.toLowerCase());
    }
  }
  if (tpl?.defaultMcpUrl) {
    try {
      hosts.add(new URL(tpl.defaultMcpUrl).hostname.toLowerCase());
    } catch {
      // ignore
    }
  }
  if (baseUrl) {
    try {
      hosts.add(new URL(baseUrl).hostname.toLowerCase());
    } catch {
      // ignore invalid url
    }
  }
  return Array.from(hosts).sort();
}

/**
 * Returns the catalog's verified endpoint hostnames keyed by lowercase provider ID.
 * Used by the Semantic Tool Firewall so built-in profiles apply only when the
 * connection endpoint matches an official catalog host.
 */
export function getCatalogVerifiedHostsByProvider(): Record<string, string[]> {
  const out: Record<string, string[]> = {};
  for (const tpl of CONNECTOR_CATALOG) {
    const hosts = new Set<string>();
    for (const h of tpl.defaultAllowedHosts ?? []) {
      const clean = h.trim().toLowerCase().replace(/\.+$/, '');
      if (clean) hosts.add(clean);
    }
    if (tpl.defaultMcpUrl) {
      try {
        const host = new URL(tpl.defaultMcpUrl).hostname.toLowerCase().replace(/\.+$/, '');
        if (host) hosts.add(host);
      } catch {
        // ignore malformed catalog url
      }
    }
    if (hosts.size > 0) {
      out[tpl.provider.toLowerCase()] = Array.from(hosts).sort();
    }
  }
  return out;
}

export class InvalidConnectorConfigError extends Error {
  readonly code: string;

  constructor(code: string, message: string) {
    super(message);
    this.name = 'InvalidConnectorConfigError';
    this.code = code;
  }
}

export interface ProviderMcpConfigInput {
  provider: string;
  mcpUrl?: string | null;
  allowedResources?: string[];
  projectRef?: string | null;
  /**
   * When true (e.g. PATCH /v1/connections/:id), an explicitly provided empty
   * `allowedResources: []` removes `?project_ref=` from the Supabase MCP URL.
   * When false (e.g. POST /v1/connections where schemas default allowedResources to []),
   * a `?project_ref=` already present in `mcpUrl` is preserved.
   */
  clearProjectRefWhenEmpty?: boolean;
}

export interface ResolvedProviderMcpConfig {
  mcpUrl?: string;
  allowedResources?: string[];
  projectRef?: string | null;
}

const SUPABASE_SINGLE_PROJECT_MSG =
  'Supabase MCP only supports scoping a connection to a single project ref (?project_ref=<ref>). Leave it blank for all projects, or add a separate Supabase connection for another project.';
const SUPABASE_INVALID_REF_MSG =
  'Supabase project ref must be a single project ID (letters, numbers, hyphens, or underscores, e.g. abcdefghijklmnopqrst).';

function isLegacySupabaseSelfUrl(candidate: URL, parsedBaseUrl: URL | null): boolean {
  const candOrigin = candidate.origin.toLowerCase();
  const candPath = candidate.pathname.replace(/\/+$/, '');
  if (parsedBaseUrl) {
    const baseOrigin = parsedBaseUrl.origin.toLowerCase();
    const basePath = parsedBaseUrl.pathname.replace(/\/+$/, '');
    if (candOrigin === baseOrigin && candPath === basePath) {
      return true;
    }
  }
  return candOrigin === 'https://mcp.supabase.com' && candPath === '/mcp';
}

/**
 * Resolves provider-specific MCP URL query parameters and `allowedResources`.
 *
 * For Supabase (`https://mcp.supabase.com/mcp`), attaches/updates/clears the
 * official `?project_ref=<ref>` query parameter per the Supabase MCP docs so
 * both OAuth and token connections can opt into project-scoped mode while
 * preserving any other query parameters (such as `read_only=true` or `features`).
 */
export function resolveProviderMcpConnectionConfig(
  input: ProviderMcpConfigInput,
): ResolvedProviderMcpConfig {
  const providerKey = input.provider.trim().toLowerCase();
  const rawUrl = typeof input.mcpUrl === 'string' && input.mcpUrl.trim() ? input.mcpUrl.trim() : undefined;

  if (providerKey !== 'supabase') {
    const cleanedResources =
      input.allowedResources !== undefined
        ? Array.from(new Set(input.allowedResources.map((s) => s.trim()).filter(Boolean)))
        : undefined;
    return {
      mcpUrl: rawUrl,
      allowedResources: cleanedResources,
    };
  }

  const defaultSupabaseUrl =
    CONNECTOR_CATALOG.find((c) => c.provider === 'supabase')?.defaultMcpUrl ?? 'https://mcp.supabase.com/mcp';

  let parsedBaseUrl: URL | null = null;
  if (rawUrl) {
    try {
      parsedBaseUrl = new URL(rawUrl);
    } catch {
      throw new InvalidConnectorConfigError('INVALID_MCP_URL', 'Invalid Supabase MCP URL.');
    }
  }

  let urlProjectRef: string | null = null;
  if (parsedBaseUrl) {
    const rawUrlRef = parsedBaseUrl.searchParams.get('project_ref');
    if (rawUrlRef !== null) {
      const trimmedUrlRef = rawUrlRef.trim();
      if (trimmedUrlRef.length > 0) {
        if (!SUPABASE_PROJECT_REF_REGEX.test(trimmedUrlRef)) {
          throw new InvalidConnectorConfigError('INVALID_SUPABASE_PROJECT_REF', SUPABASE_INVALID_REF_MSG);
        }
        urlProjectRef = trimmedUrlRef;
      }
    }
  }

  let extractedRefs: string[] | undefined;
  if (input.allowedResources !== undefined) {
    const refs: string[] = [];
    for (const rawEntry of input.allowedResources) {
      const entry = rawEntry.trim();
      if (!entry) continue;
      if (/^https?:\/\//i.test(entry)) {
        let parsedEntry: URL;
        try {
          parsedEntry = new URL(entry);
        } catch {
          throw new InvalidConnectorConfigError('INVALID_SUPABASE_PROJECT_REF', SUPABASE_INVALID_REF_MSG);
        }
        if (!isLegacySupabaseSelfUrl(parsedEntry, parsedBaseUrl)) {
          throw new InvalidConnectorConfigError('INVALID_SUPABASE_PROJECT_REF', SUPABASE_INVALID_REF_MSG);
        }
        const legacyRef = parsedEntry.searchParams.get('project_ref')?.trim() ?? '';
        if (legacyRef) {
          if (!SUPABASE_PROJECT_REF_REGEX.test(legacyRef)) {
            throw new InvalidConnectorConfigError('INVALID_SUPABASE_PROJECT_REF', SUPABASE_INVALID_REF_MSG);
          }
          refs.push(legacyRef);
        }
        continue;
      }
      if (!SUPABASE_PROJECT_REF_REGEX.test(entry)) {
        throw new InvalidConnectorConfigError('INVALID_SUPABASE_PROJECT_REF', SUPABASE_INVALID_REF_MSG);
      }
      refs.push(entry);
    }
    extractedRefs = Array.from(new Set(refs));
    if (extractedRefs.length > 1) {
      throw new InvalidConnectorConfigError('INVALID_SUPABASE_PROJECT_REF', SUPABASE_SINGLE_PROJECT_MSG);
    }
  }

  const explicitProjectRefProvided = input.projectRef !== undefined;
  let effectiveRef: string | null;

  if (explicitProjectRefProvided) {
    const trimmedExplicit = typeof input.projectRef === 'string' ? input.projectRef.trim() : '';
    if (trimmedExplicit.length > 0) {
      if (!SUPABASE_PROJECT_REF_REGEX.test(trimmedExplicit)) {
        throw new InvalidConnectorConfigError('INVALID_SUPABASE_PROJECT_REF', SUPABASE_INVALID_REF_MSG);
      }
      if (extractedRefs && extractedRefs.length === 1 && extractedRefs[0] !== trimmedExplicit) {
        throw new InvalidConnectorConfigError(
          'INVALID_SUPABASE_PROJECT_REF',
          'Conflicting Supabase project refs provided.',
        );
      }
      effectiveRef = trimmedExplicit;
    } else {
      if (extractedRefs && extractedRefs.length === 1) {
        throw new InvalidConnectorConfigError(
          'INVALID_SUPABASE_PROJECT_REF',
          'Conflicting Supabase project ref configuration.',
        );
      }
      effectiveRef = null;
    }
  } else if (extractedRefs !== undefined) {
    if (extractedRefs.length === 1) {
      effectiveRef = extractedRefs[0]!;
    } else {
      effectiveRef = input.clearProjectRefWhenEmpty ? null : urlProjectRef;
    }
  } else {
    effectiveRef = urlProjectRef;
  }

  if (effectiveRef) {
    const targetUrl = new URL(parsedBaseUrl ? parsedBaseUrl.toString() : defaultSupabaseUrl);
    targetUrl.searchParams.set('project_ref', effectiveRef);
    return {
      mcpUrl: targetUrl.toString(),
      allowedResources: [effectiveRef],
      projectRef: effectiveRef,
    };
  }

  const explicitClearOrEmpty = explicitProjectRefProvided || input.allowedResources !== undefined;
  if (parsedBaseUrl) {
    const targetUrl = new URL(parsedBaseUrl.toString());
    targetUrl.searchParams.delete('project_ref');
    return {
      mcpUrl: targetUrl.toString(),
      allowedResources: explicitClearOrEmpty ? [] : undefined,
      projectRef: null,
    };
  }

  return {
    mcpUrl: undefined,
    allowedResources: explicitClearOrEmpty ? [] : undefined,
    projectRef: null,
  };
}
