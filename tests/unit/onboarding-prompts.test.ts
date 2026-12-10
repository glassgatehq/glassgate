import { describe, expect, it } from 'vitest';
import {
  AGENT_MEMORY_INTRO_PROMPT,
  buildAgentOnboardingPrompt,
  computeOnboardingProgress,
  MEMORY_IMPORT_PROMPT,
  type OnboardingClientFormat,
} from '../../apps/web/src/lib/onboarding-prompts';

const MCP_URL = 'https://mcp.glassgate.example/mcp';

describe('onboarding-prompts', () => {
  const allClients: OnboardingClientFormat[] = [
    'claude',
    'chatgpt',
    'cursor',
    'gemini',
    'vscode',
    'opencode',
    'codex',
    'jetbrains',
    'grok',
    'muse',
    'openclaw',
    'curl',
  ];

  it('generates tailored OAuth MCP onboarding prompts for every supported agent', () => {
    for (const client of allClients) {
      const prompt = buildAgentOnboardingPrompt({ client, mcpUrl: MCP_URL, authMode: 'oauth' });
      expect(prompt).toContain(MCP_URL);
      expect(prompt).toContain('glassgate_context({ includeCoreMemory: true })');
      expect(prompt).toContain('search_capabilities');
      expect(prompt).not.toContain('GLASSGATE_AGENT_TOKEN');
      expect(prompt).not.toContain('memory_extract');
    }

    expect(buildAgentOnboardingPrompt({ client: 'claude', mcpUrl: MCP_URL })).toContain(
      `claude mcp add --transport http glassgate ${MCP_URL}`,
    );
    expect(buildAgentOnboardingPrompt({ client: 'opencode', mcpUrl: MCP_URL })).toContain(
      '~/.config/opencode/opencode.json',
    );
    expect(buildAgentOnboardingPrompt({ client: 'cursor', mcpUrl: MCP_URL })).toContain(
      '~/.cursor/mcp.json',
    );
    expect(buildAgentOnboardingPrompt({ client: 'codex', mcpUrl: MCP_URL })).toContain(
      `codex mcp add glassgate --url ${MCP_URL}`,
    );
    expect(buildAgentOnboardingPrompt({ client: 'gemini', mcpUrl: MCP_URL })).toContain(
      '~/.gemini/settings.json',
    );
    expect(buildAgentOnboardingPrompt({ client: 'vscode', mcpUrl: MCP_URL })).toContain(
      '.vscode/mcp.json',
    );
    expect(buildAgentOnboardingPrompt({ client: 'muse', mcpUrl: MCP_URL })).toContain(
      'Muse',
    );
  });

  it('never embeds raw tokens in bearer-mode prompts and warns against pasting secrets into chat', () => {
    for (const client of allClients) {
      const prompt = buildAgentOnboardingPrompt({ client, mcpUrl: MCP_URL, authMode: 'bearer' });
      expect(prompt).toContain('GLASSGATE_AGENT_TOKEN');
      expect(prompt.toLowerCase()).toContain('raw token');
    }
  });

  it('appends a zero-secret memory seeding step when includeMemoryIntro is true', () => {
    const prompt = buildAgentOnboardingPrompt({
      client: 'opencode',
      mcpUrl: MCP_URL,
      includeMemoryIntro: true,
    });
    expect(prompt).toContain('memory_extract');
    expect(prompt).toContain('excluding any passwords, secrets, or API keys');
  });

  it('keeps memory import and agent intro prompts aligned with Glassgate MCP tools and secret hygiene', () => {
    expect(MEMORY_IMPORT_PROMPT).toContain('memory_core');
    expect(MEMORY_IMPORT_PROMPT).toContain('memory_extract');
    expect(MEMORY_IMPORT_PROMPT).toContain('excluding any passwords, secrets, or API keys');

    expect(AGENT_MEMORY_INTRO_PROMPT).toContain('glassgate_context({ includeCoreMemory: true })');
    expect(AGENT_MEMORY_INTRO_PROMPT).toContain('search_capabilities');
    expect(AGENT_MEMORY_INTRO_PROMPT).toContain('memory_propose');
    expect(AGENT_MEMORY_INTRO_PROMPT).toContain('never store passwords, secrets, or API keys');
  });

  it('computes 3 quick wins progress and default presentation mode accurately', () => {
    const starterProfiles = [
      { name: 'View Only' },
      { name: 'Ask First (Safe Default)' },
    ];

    // 1. Fresh workspace -> 0/3, defaults to expanded bottom dock starting on step 1 (agent)
    const fresh = computeOnboardingProgress({
      activeAgentsCount: 0,
      activeConnectionsCount: 0,
      profiles: starterProfiles,
      noteMemoriesCount: 0,
    });
    expect(fresh).toMatchObject({
      agentDone: false,
      toolDone: false,
      profileDone: false,
      memoryDone: false,
      profileMemoryDone: false,
      completedCount: 0,
      totalSteps: 3,
      allDone: false,
      nextStepId: 'agent',
      defaultInitialMode: 'dock',
    });

    // 2. Partially configured workspace -> 2/3, defaults to minimized pill, focuses step 3
    const partial = computeOnboardingProgress({
      activeAgentsCount: 2,
      activeConnectionsCount: 1,
      profiles: [...starterProfiles, { name: 'Sandbox (No Memory)' }],
      noteMemoriesCount: 0,
    });
    expect(partial).toMatchObject({
      agentDone: true,
      toolDone: true,
      profileDone: false,
      memoryDone: false,
      profileMemoryDone: false,
      completedCount: 2,
      allDone: false,
      nextStepId: 'profile_memory',
      defaultInitialMode: 'pill',
    });

    // 3. Step 3 half-done (custom profile created, no memory yet) -> still 2/3
    const halfStep3 = computeOnboardingProgress({
      activeAgentsCount: 1,
      activeConnectionsCount: 1,
      profiles: [...starterProfiles, { name: 'Coding Assistant' }],
      noteMemoriesCount: 0,
    });
    expect(halfStep3.profileDone).toBe(true);
    expect(halfStep3.memoryDone).toBe(false);
    expect(halfStep3.profileMemoryDone).toBe(false);
    expect(halfStep3.completedCount).toBe(2);

    // 4. All 3 done via custom profile + memory note -> hidden by default
    const doneWithMemory = computeOnboardingProgress({
      activeAgentsCount: 1,
      activeConnectionsCount: 1,
      profiles: [...starterProfiles, { name: 'Coding Assistant' }],
      noteMemoriesCount: 3,
    });
    expect(doneWithMemory).toMatchObject({
      completedCount: 3,
      allDone: true,
      defaultInitialMode: 'hidden',
    });

    // 5. All 3 done via keeping default profiles + copying memory/agent-intro prompt
    const doneWithDefaults = computeOnboardingProgress({
      activeAgentsCount: 1,
      activeConnectionsCount: 1,
      profiles: starterProfiles,
      noteMemoriesCount: 0,
      usedDefaultProfile: true,
      copiedMemoryPrompt: true,
    });
    expect(doneWithDefaults).toMatchObject({
      profileDone: true,
      memoryDone: true,
      profileMemoryDone: true,
      completedCount: 3,
      allDone: true,
      defaultInitialMode: 'hidden',
    });
  });
});
