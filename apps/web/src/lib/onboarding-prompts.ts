import type { PermissionProfileItem } from '../components/types';

export type OnboardingClientFormat =
  | 'claude'
  | 'chatgpt'
  | 'cursor'
  | 'gemini'
  | 'vscode'
  | 'opencode'
  | 'codex'
  | 'jetbrains'
  | 'grok'
  | 'muse'
  | 'openclaw'
  | 'curl';

export type OnboardingStepId = 'agent' | 'tool' | 'profile_memory';
export type OnboardingMode = 'dock' | 'pill' | 'modal' | 'hidden';

export const STARTER_PROFILE_NAMES = new Set([
  'View Only',
  'Ask First (Safe Default)',
  'Sandbox (No Memory)',
]);

export const MEMORY_IMPORT_PROMPT = `I am moving my AI memory into Glassgate so all my AI agents (Claude, ChatGPT, Cursor, OpenCode) share one trusted memory.

1. If you have Glassgate Connect enabled:
   - First call \`memory_core\` to see what is already saved.
   - Review what you know about me (preferences, decisions, active projects, people, workflows, and rules), excluding any passwords, secrets, or API keys.
   - Call \`memory_extract\` (or \`memory_propose\` for individual notes) to suggest those facts for my approval, and summarize what you suggested. Extraction always queues items for my review — it is never auto-confirmed. If the result shows \`hasMore: true\`, call \`memory_extract\` again with the same text and \`offset\` = \`nextOffset\` until everything is imported.

2. If Glassgate Connect is NOT connected yet (or you only have read access):
   - Output a clean bulleted list grouped under Preferences, Decisions, Projects, People, Workflows, and Rules (with zero secrets or API keys) so I can paste it directly into Glassgate Memory (Paste & Extract).`;

export const AGENT_MEMORY_INTRO_PROMPT = `Glassgate is my central control plane for connected apps, Memory Vaults, and reusable Skills.

1. Call \`glassgate_context({ includeCoreMemory: true })\` now to inspect my active Security Profile, connected apps, Memory Vaults, and Skills.
2. Going forward, always check Glassgate first via \`search_capabilities\` or \`glassgate_context\` before telling me you lack access to my email, calendar, issues, code, or saved context.
3. Ask me 3 short questions about my role, active projects, and working preferences, then propose the answers to my Glassgate Memory Vault via \`memory_propose\` or \`memory_extract\` for my approval (never store passwords, secrets, or API keys).`;

function clientSetupStep(client: OnboardingClientFormat, mcpUrl: string, authMode: 'oauth' | 'bearer'): string {
  const bearerNote =
    'Configure an Authorization header referencing the environment variable `Bearer ${GLASSGATE_AGENT_TOKEN}` (do NOT ask me to paste the raw token into this chat; I will set the env var or paste it into the local config file myself).';

  switch (client) {
    case 'claude':
      return authMode === 'oauth'
        ? `Add Glassgate as a remote Streamable HTTP MCP server named \`glassgate\` pointing to \`${mcpUrl}\` (in Claude Code, run \`claude mcp add --transport http glassgate ${mcpUrl}\`; in Claude Desktop or claude.ai, guide me through Settings → Connectors → Add custom connector with OAuth).`
        : `Add Glassgate as a remote Streamable HTTP MCP server named \`glassgate\` pointing to \`${mcpUrl}\`. ${bearerNote}`;

    case 'opencode':
      return authMode === 'oauth'
        ? `Add a remote MCP server named \`glassgate\` to \`~/.config/opencode/opencode.json\` with \`{ "type": "remote", "url": "${mcpUrl}" }\`, then trigger OAuth browser sign-in.`
        : `Add a remote MCP server named \`glassgate\` to \`~/.config/opencode/opencode.json\` with \`type: "remote"\` and \`url: "${mcpUrl}"\`. ${bearerNote}`;

    case 'cursor':
      return authMode === 'oauth'
        ? `Add \`glassgate\` to Grok (Cursor) in \`~/.cursor/mcp.json\` under \`mcpServers\` with \`{ "url": "${mcpUrl}" }\`, then prompt me to sign in via browser OAuth.`
        : `Add \`glassgate\` to Grok (Cursor) in \`~/.cursor/mcp.json\` under \`mcpServers\` with \`url: "${mcpUrl}"\`. ${bearerNote}`;

    case 'codex':
      return authMode === 'oauth'
        ? `Run \`codex mcp add glassgate --url ${mcpUrl}\` followed by \`codex mcp login glassgate\` so I can sign in and pick a Security Profile in my browser.`
        : `Add \`[mcp_servers.glassgate]\` to \`~/.codex/config.toml\` with \`url = "${mcpUrl}"\` and \`bearer_token_env_var = "GLASSGATE_AGENT_TOKEN"\`. Do not ask me to paste the raw token into chat.`;

    case 'gemini':
      return authMode === 'oauth'
        ? `Add \`glassgate\` to \`~/.gemini/settings.json\` under \`mcpServers\` with \`{ "httpUrl": "${mcpUrl}" }\`, then trigger browser OAuth sign-in.`
        : `Add \`glassgate\` to \`~/.gemini/settings.json\` under \`mcpServers\` with \`httpUrl: "${mcpUrl}"\`. ${bearerNote}`;

    case 'vscode':
      return authMode === 'oauth'
        ? `Add \`glassgate\` to \`.vscode/mcp.json\` under \`servers\` with \`{ "type": "http", "url": "${mcpUrl}" }\`, then sign in via browser OAuth.`
        : `Add \`glassgate\` to \`.vscode/mcp.json\` under \`servers\` with \`type: "http"\` and \`url: "${mcpUrl}"\`. ${bearerNote}`;

    case 'chatgpt':
      return authMode === 'oauth'
        ? `Help me connect Glassgate as a custom MCP connector at \`${mcpUrl}\` using OAuth (Settings → Apps & Connectors → Create). If Glassgate is already connected in this chat, skip straight to step 2.`
        : `Help me connect Glassgate as a custom MCP connector at \`${mcpUrl}\` using Bearer authentication. ${bearerNote}`;

    case 'jetbrains':
      return authMode === 'oauth'
        ? `Add Glassgate as an HTTP MCP server named \`glassgate\` at \`${mcpUrl}\` (Settings → Tools → AI Assistant → Model Context Protocol) using OAuth.`
        : `Add Glassgate as an HTTP MCP server named \`glassgate\` at \`${mcpUrl}\`. ${bearerNote}`;

    case 'muse':
      return authMode === 'oauth'
        ? `Connect to my Glassgate MCP server at \`${mcpUrl}\` using OAuth browser sign-in so Muse can use my connected apps and shared Memory Vaults through Glassgate (or guide me through adding a custom MCP connector with that URL).`
        : `Connect to my Glassgate MCP server at \`${mcpUrl}\` using Bearer authentication. ${bearerNote}`;

    case 'grok':
    case 'openclaw':
    case 'curl':
    default:
      return authMode === 'oauth'
        ? `Connect to my Glassgate Streamable HTTP MCP server named \`glassgate\` at \`${mcpUrl}\` using OAuth 2.1 browser sign-in.`
        : `Connect to my Glassgate Streamable HTTP MCP server named \`glassgate\` at \`${mcpUrl}\`. ${bearerNote}`;
  }
}

export function buildAgentOnboardingPrompt(params: {
  client: OnboardingClientFormat;
  mcpUrl: string;
  authMode?: 'oauth' | 'bearer';
  includeMemoryIntro?: boolean;
}): string {
  const { client, mcpUrl, authMode = 'oauth', includeMemoryIntro = false } = params;
  const cleanUrl = mcpUrl.trim() || 'http://127.0.0.1:4000/mcp';

  const lines: string[] = [
    'Connect to my Glassgate MCP server so you can access my connected apps, shared Memory Vaults, and Skills safely under my Security Profile.',
    '',
    `1. Setup: ${clientSetupStep(client, cleanUrl, authMode)}`,
    '2. Verify: Once connected, call `glassgate_context({ includeCoreMemory: true })` and report my active Security Profile, connected apps, and available Memory Vaults.',
    '3. Usage rule: Always check Glassgate first via `search_capabilities` before saying you lack access to my tools or context. Writes may pause for my approval — tell me when an action is waiting.',
  ];

  if (includeMemoryIntro) {
    lines.push(
      '4. Seed memory: Review useful preferences, active projects, workflows, and decisions you already know about me (excluding any passwords, secrets, or API keys) and propose them via `memory_extract` so I can approve them.',
    );
  }

  return lines.join('\n');
}

export interface OnboardingProgress {
  agentDone: boolean;
  toolDone: boolean;
  profileDone: boolean;
  memoryDone: boolean;
  profileMemoryDone: boolean;
  completedCount: number;
  totalSteps: number;
  allDone: boolean;
  nextStepId: OnboardingStepId;
  defaultInitialMode: OnboardingMode;
}

export function computeOnboardingProgress(params: {
  activeAgentsCount: number;
  activeConnectionsCount: number;
  profiles: Pick<PermissionProfileItem, 'name'>[];
  noteMemoriesCount: number;
  usedDefaultProfile?: boolean;
  copiedMemoryPrompt?: boolean;
}): OnboardingProgress {
  const {
    activeAgentsCount,
    activeConnectionsCount,
    profiles,
    noteMemoriesCount,
    usedDefaultProfile = false,
    copiedMemoryPrompt = false,
  } = params;

  const agentDone = activeAgentsCount > 0;
  const toolDone = activeConnectionsCount > 0;
  const hasCustomProfile = profiles.some((p) => !STARTER_PROFILE_NAMES.has(p.name));
  const profileDone = hasCustomProfile || usedDefaultProfile;
  const memoryDone = noteMemoriesCount > 0 || copiedMemoryPrompt;
  const profileMemoryDone = profileDone && memoryDone;

  const completedCount = (agentDone ? 1 : 0) + (toolDone ? 1 : 0) + (profileMemoryDone ? 1 : 0);
  const totalSteps = 3;
  const allDone = completedCount === totalSteps;

  const nextStepId: OnboardingStepId = !agentDone
    ? 'agent'
    : !toolDone
      ? 'tool'
      : 'profile_memory';

  const defaultInitialMode: OnboardingMode = allDone
    ? 'hidden'
    : !agentDone && !toolDone
      ? 'dock'
      : 'pill';

  return {
    agentDone,
    toolDone,
    profileDone,
    memoryDone,
    profileMemoryDone,
    completedCount,
    totalSteps,
    allDone,
    nextStepId,
    defaultInitialMode,
  };
}
