import crypto from 'node:crypto';
import type { Pool } from 'pg';
import type {
  AgentClientType,
  CreateAgentResponse,
  CreateConnectionResponse,
  CreateWorkspaceResponse,
  EnrollDeviceResponse,
  GrantMode,
  HandoffRoutingRule,
  PolicyPreset,
  WorkspaceProfile,
} from '@glassgate/contracts';
import { createPgPool, DEMO_IDS, runMigrations, seedSyntheticDemo } from '@glassgate/database';
import { buildApp } from '../../apps/api/src/app.js';
import type { ApiConfig } from '../../apps/api/src/config.js';
import { buildExecutorApp } from '../../apps/executor/src/index.js';
import { createContractClient, type ContractClient } from './contract-client.js';
import {
  createPkcePair,
  generateEd25519KeyPair,
  generateP256KeyPair,
  type Ed25519KeyPairHelper,
  type P256KeyPairHelper,
} from './crypto.js';
import { connectMcpClient, type ConnectMcpClientOptions, type McpClientHandle } from './mcp-client.js';
import {
  startMockMcpServer,
  type MockMcpServerHandle,
  type StartMockMcpServerOptions,
} from './mock-mcp.js';

export const DEFAULT_TEST_DB_URL =
  process.env.DATABASE_URL ?? 'postgresql://postgres:postgres@localhost:5432/glassgate_test';

export interface CreateGlassgateHarnessOptions {
  databaseUrl?: string;
  migrate?: boolean;
  seed?: boolean;
  withExecutor?: boolean;
  rootWrappingKey?: string;
  executorAuthToken?: string;
  apiOverrides?: Partial<ApiConfig>;
}

export interface HumanTestSession {
  token: string;
  user: { id: string; email: string; display_name: string };
  headers: Record<string, string>;
  api: ContractClient;
}

export interface EnrolledTestDevice {
  enrollment: EnrollDeviceResponse;
  deviceId: string;
  userDeviceId: string;
  keyPair: P256KeyPairHelper | Ed25519KeyPairHelper;
  approveWithProof(
    session: HumanTestSession,
    approvalId: string,
    opts?: {
      workspaceId?: string;
      grantMode?: GrantMode;
      grantTarget?: string;
      userVerified?: boolean;
    },
  ): Promise<{
    grantId: string;
    status: 'approved';
    grantMode: GrantMode;
    ruleId?: string | null;
    execution: Record<string, unknown>;
  }>;
}

export interface GlassgateTestHarness {
  pool: Pool;
  apiBaseUrl: string;
  executorUrl: string | null;
  rootWrappingKey: string;
  app: Awaited<ReturnType<typeof buildApp>>['app'];
  firewallService: Awaited<ReturnType<typeof buildApp>>['firewallService'];
  api: ContractClient;
  loginDevSession(email?: string): Promise<HumanTestSession>;
  createWorkspace(
    session: HumanTestSession,
    input?: { name?: string; slug?: string; profile?: WorkspaceProfile },
  ): Promise<CreateWorkspaceResponse>;
  createAgent(
    session: HumanTestSession,
    input: {
      workspaceId?: string;
      name?: string;
      clientType?: AgentClientType;
      preset?: PolicyPreset;
      profileId?: string;
      allowedScopes?: string[];
      handoffRouting?: HandoffRoutingRule | null;
      expiryDisabled?: boolean;
      expiresInDays?: number;
    },
  ): Promise<CreateAgentResponse>;
  createConnection(
    session: HumanTestSession,
    input: {
      workspaceId?: string;
      provider?: 'remote_mcp' | 'github' | 'linear' | 'manual_secret' | 'gmail';
      displayName?: string;
      credentialKind?: 'encrypted_secret' | 'oauth_token';
      secretValue?: string;
      baseUrl?: string;
      allowedScopes?: string[];
      allowedResources?: string[];
    },
  ): Promise<CreateConnectionResponse>;
  syncConnectionTools(
    session: HumanTestSession,
    connectionId: string,
    workspaceId?: string,
    autoApproveClean?: boolean,
  ): Promise<Record<string, unknown>>;
  enrollDevice(
    session: HumanTestSession,
    opts?: {
      workspaceId?: string;
      scope?: 'account' | 'workspace';
      assignMode?: 'all_spaces' | 'selected';
      deviceName?: string;
      platform?: 'ios' | 'macos';
      algorithm?: 'ecdsa-p256-sha256' | 'ed25519';
      purpose?: 'approval';
      capabilities?: string[];
    },
  ): Promise<EnrolledTestDevice>;
  startMockMcpServer(opts?: StartMockMcpServerOptions): Promise<MockMcpServerHandle>;
  connectMcpClient(
    accessToken: string,
    opts?: Omit<ConnectMcpClientOptions, 'baseUrl' | 'accessToken'>,
  ): Promise<McpClientHandle>;
  runOAuthPkceFlow(
    session: HumanTestSession,
    opts: {
      clientName: string;
      redirectUri?: string;
      activeWorkspaceId: string;
      routingMode?: 'follow_user' | 'pinned' | 'hard_pinned';
      bindings: Array<{ workspaceId: string; profileId: string }>;
    },
  ): Promise<{ harnessId: string; clientId: string; accessToken: string }>;
  close(): Promise<void>;
}

export async function createGlassgateHarness(
  options: CreateGlassgateHarnessOptions = {},
): Promise<GlassgateTestHarness> {
  const databaseUrl = options.databaseUrl ?? DEFAULT_TEST_DB_URL;
  const rootWrappingKey = options.rootWrappingKey ?? crypto.randomBytes(32).toString('hex');
  const executorAuthToken = options.executorAuthToken ?? crypto.randomBytes(32).toString('hex');
  const pool = createPgPool(databaseUrl);

  if (options.migrate !== false) {
    await runMigrations(pool);
  }
  if (options.seed !== false) {
    await seedSyntheticDemo(pool);
  }

  let exec: ReturnType<typeof buildExecutorApp> | null = null;
  let executorUrl: string | null = null;
  if (options.withExecutor !== false) {
    exec = buildExecutorApp({ rootWrappingKey, executorAuthToken, databaseUrl });
    executorUrl = await exec.app.listen({ port: 0, host: '127.0.0.1' });
  }

  const built = await buildApp({
    pool,
    allowDevAuth: true,
    allowLocalMcp: true,
    ...(executorUrl ? { executorUrl, executorAuthToken } : {}),
    ...options.apiOverrides,
  });
  const apiBaseUrl = await built.app.listen({ port: 0, host: '127.0.0.1' });

  const mockServers: MockMcpServerHandle[] = [];
  const mcpClients: McpClientHandle[] = [];
  const api = createContractClient(apiBaseUrl);

  return {
    pool,
    apiBaseUrl,
    executorUrl,
    rootWrappingKey,
    app: built.app,
    firewallService: built.firewallService,
    api,

    async loginDevSession(email = 'founder@glassgate.local'): Promise<HumanTestSession> {
      const res = await api.call('devSession', { body: { email } });
      if (res.status !== 200 || !('token' in res.data) || !res.data.token) {
        throw new Error(`Failed to login dev session for ${email}: status=${res.status}`);
      }
      const token = res.data.token;
      return {
        token,
        user: res.data.user,
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${token}`,
        },
        api: api.withToken(token),
      };
    },

    async createWorkspace(session, input = {}) {
      const suffix = `${Date.now()}-${crypto.randomBytes(3).toString('hex')}`;
      const res = await session.api.call('createWorkspace', {
        body: {
          name: input.name ?? `Test Space ${suffix}`,
          slug: input.slug ?? `test-space-${suffix}`,
          profile: input.profile ?? 'personal',
        },
      });
      if (res.status !== 201) {
        throw new Error(`createWorkspace failed (${res.status}): ${res.rawText}`);
      }
      return res.data as CreateWorkspaceResponse;
    },

    async createAgent(session, input) {
      const res = await session.api.call('createAgent', {
        body: {
          workspaceId: input.workspaceId ?? DEMO_IDS.workspaceId,
          name: input.name ?? `Test Agent ${crypto.randomBytes(3).toString('hex')}`,
          clientType: input.clientType ?? 'opencode',
          attributionConfidence: 'high',
          preset: input.preset ?? 'balanced',
          profileId: input.profileId,
          allowedScopes: input.allowedScopes ?? ['mcp:tools', 'memory:read', 'skills:read'],
          handoffRouting: input.handoffRouting,
          expiryDisabled: input.expiryDisabled,
          expiresInDays: input.expiresInDays,
        },
      });
      if (res.status !== 201) {
        throw new Error(`createAgent failed (${res.status}): ${res.rawText}`);
      }
      return res.data as CreateAgentResponse;
    },

    async createConnection(session, input) {
      const res = await session.api.call('createConnection', {
        body: {
          workspaceId: input.workspaceId ?? DEMO_IDS.workspaceId,
          provider: input.provider ?? 'remote_mcp',
          displayName: input.displayName ?? 'MockApp',
          credentialKind: input.credentialKind ?? 'encrypted_secret',
          secretValue: input.secretValue ?? 'tok_synthetic_test_secret',
          baseUrl: input.baseUrl,
          allowedScopes: input.allowedScopes ?? [],
          allowedResources: input.allowedResources ?? [],
        },
      });
      if (res.status !== 201) {
        throw new Error(`createConnection failed (${res.status}): ${res.rawText}`);
      }
      return res.data as CreateConnectionResponse;
    },

    async syncConnectionTools(
      session,
      connectionId,
      workspaceId = DEMO_IDS.workspaceId,
      autoApproveClean = true,
    ) {
      const res = await session.api.rawFetch(`/v1/connections/${connectionId}/sync-tools`, {
        method: 'POST',
        body: JSON.stringify({ workspaceId, autoApproveClean }),
      });
      if (res.status !== 200) {
        throw new Error(`syncConnectionTools failed (${res.status}): ${res.rawText}`);
      }
      return res.data as Record<string, unknown>;
    },

    async enrollDevice(session, opts = {}): Promise<EnrolledTestDevice> {
      const pairRes = await session.api.call('pairDevice', {
        body: {
          scope: opts.scope ?? (opts.workspaceId ? 'workspace' : 'account'),
          workspaceId: opts.workspaceId,
          assignMode: opts.assignMode,
          deviceName: opts.deviceName ?? 'Test Approver Device',
          platform: opts.platform ?? 'ios',
        },
      });
      if (pairRes.status !== 201 || !('pairingToken' in pairRes.data)) {
        throw new Error(`pairDevice failed (${pairRes.status}): ${pairRes.rawText}`);
      }

      const keyPair =
        opts.algorithm === 'ed25519' ? generateEd25519KeyPair() : generateP256KeyPair();
      const possessionSig = keyPair.signChallenge(pairRes.data.pairingToken);

      const enrollRes = await api.call('enrollDevice', {
        body: {
          pairingToken: pairRes.data.pairingToken,
          publicKeyPem: keyPair.publicKeyPem,
          algorithm: keyPair.algorithm,
          purpose: opts.purpose ?? 'approval',
          possessionSignatureBase64: possessionSig,
          capabilities: opts.capabilities ?? ['biometric_approval'],
        },
      });
      if (enrollRes.status !== 201 || !('deviceId' in enrollRes.data)) {
        throw new Error(`enrollDevice failed (${enrollRes.status}): ${enrollRes.rawText}`);
      }
      const enrollment = enrollRes.data;

      return {
        enrollment,
        deviceId: enrollment.deviceId,
        userDeviceId: enrollment.userDeviceId,
        keyPair,
        async approveWithProof(authSession, approvalId, approveOpts = {}) {
          const workspaceId = approveOpts.workspaceId ?? opts.workspaceId ?? DEMO_IDS.workspaceId;
          const grantMode = approveOpts.grantMode ?? 'once';
          const chRes = await authSession.api.call('approvalChallenge', {
            params: { id: approvalId },
            body: {
              workspaceId,
              grantMode,
              grantTarget: approveOpts.grantTarget,
            },
          });
          if (chRes.status !== 200 || !('canonicalChallenge' in chRes.data)) {
            throw new Error(`approvalChallenge failed (${chRes.status}): ${chRes.rawText}`);
          }
          const ch = chRes.data;
          const sig = keyPair.signChallenge(ch.canonicalChallenge);
          const appRes = await authSession.api.call('approveApproval', {
            params: { id: approvalId },
            body: {
              workspaceId,
              grantMode,
              grantTarget: approveOpts.grantTarget,
              proof: {
                deviceId: enrollment.deviceId,
                algorithm: keyPair.algorithm,
                signatureBase64: sig,
                challengeNonce: ch.challenge.nonce,
                userVerified: approveOpts.userVerified ?? true,
                expectedRevision: ch.revision,
              },
            },
          });
          if (appRes.status !== 200 || !('grantId' in appRes.data)) {
            throw new Error(`approveApproval failed (${appRes.status}): ${appRes.rawText}`);
          }
          return appRes.data;
        },
      };
    },

    async startMockMcpServer(opts = {}) {
      const handle = await startMockMcpServer(opts);
      mockServers.push(handle);
      return handle;
    },

    async connectMcpClient(accessToken, opts = {}) {
      const handle = await connectMcpClient({
        baseUrl: apiBaseUrl,
        accessToken,
        ...opts,
      });
      mcpClients.push(handle);
      return handle;
    },

    async runOAuthPkceFlow(session, opts) {
      const redirectUri = opts.redirectUri ?? 'http://127.0.0.1:9876/callback';
      const dcrRes = await session.api.rawFetch('/oauth/register', {
        method: 'POST',
        body: JSON.stringify({
          client_name: opts.clientName,
          redirect_uris: [redirectUri],
          token_endpoint_auth_method: 'none',
        }),
      });
      if (dcrRes.status !== 201) {
        throw new Error(`OAuth DCR failed (${dcrRes.status}): ${dcrRes.rawText}`);
      }
      const dcr = dcrRes.data as { client_id: string; harness_id: string };

      const pkce = createPkcePair();
      const decRes = await session.api.rawFetch('/v1/oauth/consent/decision', {
        method: 'POST',
        body: JSON.stringify({
          client_id: dcr.client_id,
          redirect_uri: redirectUri,
          code_challenge: pkce.challenge,
          state: 'harness-state',
          decision: 'allow',
          harnessName: opts.clientName,
          routingMode: opts.routingMode ?? 'follow_user',
          activeWorkspaceId: opts.activeWorkspaceId,
          bindings: opts.bindings,
        }),
      });
      if (decRes.status !== 200) {
        throw new Error(`OAuth consent decision failed (${decRes.status}): ${decRes.rawText}`);
      }
      const dec = decRes.data as { redirectTo: string };
      const code = new URL(dec.redirectTo).searchParams.get('code');
      if (!code) {
        throw new Error(`Missing authorization code in redirectTo: ${dec.redirectTo}`);
      }

      const tokRes = await fetch(`${apiBaseUrl}/oauth/token`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({
          grant_type: 'authorization_code',
          code,
          redirect_uri: redirectUri,
          client_id: dcr.client_id,
          code_verifier: pkce.verifier,
        }).toString(),
      });
      const tokJson = (await tokRes.json()) as { access_token?: string };
      if (!tokRes.ok || !tokJson.access_token) {
        throw new Error(`OAuth token exchange failed (${tokRes.status}): ${JSON.stringify(tokJson)}`);
      }
      return {
        harnessId: dcr.harness_id,
        clientId: dcr.client_id,
        accessToken: tokJson.access_token,
      };
    },

    async close() {
      await Promise.allSettled(mcpClients.map((c) => c.close()));
      await Promise.allSettled(mockServers.map((s) => s.close()));
      await built.app.close();
      if (exec) {
        await exec.app.close();
        await exec.pool.end();
      }
      await pool.end();
    },
  };
}
