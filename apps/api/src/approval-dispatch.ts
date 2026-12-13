import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import type { Pool } from 'pg';
import { extractEndpointHost } from '@glassgate/firewall';
import { computeOperationDigest, type MemoryRoutingRule } from '@glassgate/contracts';
import { withWorkspaceTransaction } from '@glassgate/database';
import { analyzeProfileChange, type WorkspaceSafetyCeiling } from '@glassgate/policy';
import {
  consumeSingleUseGrant,
  createPendingApproval,
  getSecurityState,
  resolveApprovalTtlSeconds,
} from '@glassgate/approvals';
import { fetchExecutor, markConnectionReauthRequired } from './executor-client.js';
import { resolveEffectiveMemoryRouting } from './profile-helpers.js';
import {
  MCP_PROTOCOL_2026,
  buildElicitationInputResponses,
  executeGitHubOperation,
  isGoogleWorkspaceMcpUrl,
  recordAccessReceipt,
  type McpElicitationChallenge,
  type McpElicitationPrompt,
} from '@glassgate/integrations';
import {
  createOrProposeMemory,
  getAuthorizedMemoriesByIds,
  getCoreMemories,
  ingestTextAsMemories,
  listWorkspaceEntities,
  readMemoryBank,
  searchAuthorizedMemoriesDetailed,
} from '@glassgate/memory';
import type { ApiConfig } from './config.js';
import type { FirewallService } from './firewall-service.js';

export const MAX_ELICITATION_ROUNDS = 3;

export async function enqueueElicitationApproval(params: {
  pool: Pool;
  workspaceId: string;
  agentId: string | null;
  toolRowId: string;
  connectionId: string;
  provider: string;
  displayName: string;
  mcpUrl: string;
  credentialRefId?: string | null;
  accessMode: 'read' | 'write';
  protocolVersion?: string;
  toolName: string;
  args: Record<string, unknown>;
  destination: string;
  policyRevision: number;
  securityEpoch?: number;
  elicitation: McpElicitationChallenge;
  round: number;
  reason?: string;
}): Promise<{
  invocationId: string;
  approvalId: string;
  expiresAt: string;
  ttlSeconds: number;
  primaryPrompt: McpElicitationPrompt;
}> {
  const sec =
    typeof params.securityEpoch === 'number'
      ? { securityEpoch: params.securityEpoch }
      : await getSecurityState(params.pool);
  const subjectId = params.agentId ?? params.workspaceId;
  const actionName = `mcp.${params.provider}.${params.toolName}`;
  const primaryPrompt = params.elicitation.prompts[0]!;

  const digest = computeOperationDigest({
    workspaceId: params.workspaceId,
    subjectId,
    action: actionName,
    resource: {
      connectionId: params.connectionId,
      toolName: params.toolName,
      elicitationRound: params.round,
    },
    destination: params.destination,
    argumentsHash: computeOperationDigest({
      workspaceId: params.workspaceId,
      subjectId,
      action: 'args',
      resource: params.args,
      destination: params.destination,
      argumentsHash: '0',
      policyRevision: params.policyRevision,
    }),
    policyRevision: params.policyRevision,
  });

  const upstreamConfirmation = {
    source: params.destination,
    title: primaryPrompt.title ?? `${params.displayName} confirmation`,
    message: primaryPrompt.message,
    questionTitle: primaryPrompt.questionTitle,
    fieldKey: primaryPrompt.fieldKey,
    options: primaryPrompt.options,
    ...(primaryPrompt.learnMoreUrl ? { learnMoreUrl: primaryPrompt.learnMoreUrl } : {}),
  };

  const pending = await withWorkspaceTransaction(
    params.pool,
    params.workspaceId,
    async (client) => {
      const inv = await client.query<{ id: string }>(
        `INSERT INTO invocations (
           workspace_id, agent_id, action, resource_summary, destination,
           operation_digest, policy_revision, security_epoch, state, agent_reported_reason, result_summary
         ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,'pending',$9,$10::jsonb)
         RETURNING id`,
        [
          params.workspaceId,
          params.agentId,
          actionName,
          `${params.displayName}: ${params.toolName}`,
          params.destination,
          digest,
          params.policyRevision,
          sec.securityEpoch,
          params.reason ?? null,
          JSON.stringify({
            kind: 'federated_mcp_elicitation',
            toolRowId: params.toolRowId,
            connectionId: params.connectionId,
            provider: params.provider,
            displayName: params.displayName,
            mcpUrl: params.mcpUrl,
            credentialRefId: params.credentialRefId ?? null,
            accessMode: params.accessMode,
            protocolVersion: params.protocolVersion ?? MCP_PROTOCOL_2026,
            toolName: params.toolName,
            args: params.args,
            requestState: params.elicitation.requestState ?? null,
            prompts: params.elicitation.prompts,
            round: params.round,
          }),
        ],
      );
      const invocationId = inv.rows[0]!.id;
      const trustedFacts = {
        service: params.displayName,
        provider: params.provider,
        tool: params.toolName,
        argsPreview: params.args,
        messagePreview: primaryPrompt.message.slice(0, 500),
        upstreamConfirmation,
      };
      const ttlSeconds = resolveApprovalTtlSeconds({
        action: actionName,
        trustedFacts,
        resultSummary: {
          kind: 'federated_mcp_elicitation',
          accessMode: params.accessMode,
          toolName: params.toolName,
        },
      });
      const appRes = await createPendingApproval(client, {
        workspaceId: params.workspaceId,
        invocationId,
        subjectId,
        action: actionName,
        resourceSummary: `${params.displayName}: ${params.toolName}`,
        destination: params.destination,
        operationDigest: digest,
        policyRevision: params.policyRevision,
        securityEpoch: sec.securityEpoch,
        trustedFacts,
        agentReportedReason: params.reason,
        ttlSeconds,
      });
      return { invocationId, ...appRes };
    },
    { role: 'glassgate_app' },
  );

  return {
    invocationId: pending.invocationId,
    approvalId: pending.approvalId,
    expiresAt: pending.expiresAt,
    ttlSeconds: pending.ttlSeconds,
    primaryPrompt,
  };
}

const DEFAULT_OUTPUT_MAX_CHARS = 12_000;

function truncateText(text: string, maxChars = DEFAULT_OUTPUT_MAX_CHARS): string {
  if (text.length <= maxChars) return text;
  const omitted = text.length - maxChars;
  return `${text.slice(0, maxChars)}\n\n[truncated ${omitted} chars to preserve context tokens]`;
}

function normalizeSanitizedContent(
  originalContent: Array<{ type: string; text?: string; [key: string]: unknown }>,
  sanitizedResult: unknown,
): Array<{ type: 'text'; text: string }> {
  if (Array.isArray(sanitizedResult)) {
    return sanitizedResult.map((item) => {
      if (item && typeof item === 'object' && typeof (item as { text?: unknown }).text === 'string') {
        return { type: 'text' as const, text: truncateText((item as { text: string }).text) };
      }
      return {
        type: 'text' as const,
        text: truncateText(typeof item === 'string' ? item : JSON.stringify(item)),
      };
    });
  }
  if (typeof sanitizedResult === 'string') {
    return [{ type: 'text' as const, text: truncateText(sanitizedResult) }];
  }
  if (sanitizedResult !== undefined && sanitizedResult !== null) {
    return [{ type: 'text' as const, text: truncateText(JSON.stringify(sanitizedResult)) }];
  }
  return originalContent.map((c) => ({
    type: 'text' as const,
    text: truncateText(typeof c.text === 'string' ? c.text : JSON.stringify(c)),
  }));
}

function loadBuiltinSkillFallback() {
  let markdown = 'Use Glassgate MCP tools across Connected Apps, Memory Vaults, Security Profiles, Skills, and human-approved writes.';
  try {
    const here = path.dirname(fileURLToPath(import.meta.url));
    const candidates = [
      path.resolve(process.cwd(), 'skills/glassgate-mcp/SKILL.md'),
      path.resolve(here, '../../../skills/glassgate-mcp/SKILL.md'),
    ];
    for (const candidate of candidates) {
      if (fs.existsSync(candidate)) {
        markdown = fs.readFileSync(candidate, 'utf8');
        break;
      }
    }
  } catch {
    // ignore
  }
  return {
    slug: 'glassgate-mcp',
    name: 'Glassgate Control Plane MCP',
    description: 'Use Glassgate MCP tools across Connected Apps, Memory Vaults, Security Profiles, Skills, and human-approved writes.',
    current_version_hash: crypto.createHash('sha256').update(markdown).digest('hex'),
    skill_markdown: markdown,
  };
}

export interface ApprovalDispatchResult {
  dispatched: boolean;
  status: 'succeeded' | 'failed' | 'deferred';
  isError?: boolean;
  message?: string;
}

/**
 * Executes an approved invocation immediately upon human approval (Cockpit or iPhone)
 * so external side effects (e.g. Todoist, GitHub, access unlocks) happen without requiring
 * the calling AI agent to poll `approval_status`.
 */
export async function dispatchApprovedInvocation(params: {
  pool: Pool;
  config: ApiConfig;
  firewallService: FirewallService;
  workspaceId: string;
  approvalId: string;
  grantId: string;
  traceId: string;
  elicitationChoice?: string;
}): Promise<ApprovalDispatchResult> {
  const { pool, config, firewallService, workspaceId, approvalId, grantId, traceId } = params;

  const row = await withWorkspaceTransaction(
    pool,
    workspaceId,
    async (client) => {
      const res = await client.query<{
        id: string;
        agent_id: string | null;
        agent_name: string | null;
        action: string;
        destination: string;
        policy_revision: number;
        state: string;
        operation_digest: string;
        result_summary: Record<string, unknown> | null;
      }>(
        `SELECT i.id, i.agent_id, ag.name AS agent_name, i.action, i.destination,
                i.policy_revision, i.state, i.operation_digest, i.result_summary
         FROM approvals a
         JOIN invocations i ON i.id = a.invocation_id AND i.workspace_id = a.workspace_id
         LEFT JOIN agents ag ON ag.id = i.agent_id AND ag.workspace_id = i.workspace_id
         WHERE a.id = $1 AND a.workspace_id = $2`,
        [approvalId, workspaceId],
      );
      return res.rows[0] ?? null;
    },
    { role: 'glassgate_app' },
  );

  if (!row) {
    return { dispatched: false, status: 'deferred' };
  }
  if (row.state === 'succeeded') {
    return { dispatched: false, status: 'succeeded' };
  }

  const summary = row.result_summary ?? {};
  const kind = typeof summary.kind === 'string' ? summary.kind : null;
  const agentName = row.agent_name ?? 'AI agent';

  if (kind === 'diagnostic_test') {
    await withWorkspaceTransaction(
      pool,
      workspaceId,
      async (client) => {
        await client.query(
          "UPDATE invocations SET state = 'succeeded', updated_at = now() WHERE id = $1",
          [row.id],
        );
      },
      { role: 'glassgate_app' },
    );
    return { dispatched: true, status: 'succeeded' };
  }

  if (kind === 'mcp_tool_trust') {
    const toolId = typeof summary.toolId === 'string' ? summary.toolId : null;
    await withWorkspaceTransaction(
      pool,
      workspaceId,
      async (client) => {
        if (toolId) {
          await client.query(
            `UPDATE tools
             SET firewall_status = 'clean',
                 approved_by_owner = true,
                 metadata = jsonb_set(COALESCE(metadata, '{}'::jsonb), '{firewall_review}', '"approved"'::jsonb, true)
             WHERE id = $1 AND workspace_id = $2`,
            [toolId, workspaceId],
          );
        }
        await client.query(
          "UPDATE invocations SET state = 'succeeded', updated_at = now() WHERE id = $1",
          [row.id],
        );
      },
      { role: 'glassgate_app' },
    );
    return { dispatched: true, status: 'succeeded' };
  }

  // 1. Federated MCP tool call (including 2026-07-28 stateless form elicitation replays)
  if (kind === 'federated_mcp' || kind === 'federated_mcp_elicitation') {
    const meta = summary as {
      toolRowId: string;
      connectionId: string;
      provider: string;
      displayName: string;
      mcpUrl: string;
      credentialRefId?: string | null;
      accessMode?: 'read' | 'write';
      protocolVersion?: string;
      toolName: string;
      args?: Record<string, unknown>;
      requestState?: unknown;
      prompts?: McpElicitationPrompt[];
      round?: number;
      selectedChoice?: string;
    };

    const isElicitation = kind === 'federated_mcp_elicitation';
    const currentRound = typeof meta.round === 'number' ? meta.round : 0;
    const accessMode: 'read' | 'write' = meta.accessMode === 'read' ? 'read' : 'write';
    const protocolVersion =
      meta.protocolVersion ?? (isGoogleWorkspaceMcpUrl(meta.mcpUrl) ? MCP_PROTOCOL_2026 : undefined);
    const chosenOption = params.elicitationChoice ?? meta.selectedChoice;
    const elicitationContinuation =
      isElicitation && Array.isArray(meta.prompts) && meta.prompts.length > 0
        ? {
            requestState: meta.requestState,
            inputResponses: buildElicitationInputResponses(meta.prompts, chosenOption),
          }
        : undefined;

    try {
      const execRes = await fetchExecutor(config, '/internal/execute/mcp-tool', {
        method: 'POST',
        body: {
          workspaceId,
          connectionId: meta.connectionId,
          mcpUrl: meta.mcpUrl,
          toolName: meta.toolName,
          args: meta.args ?? {},
          credentialRefId: meta.credentialRefId ?? undefined,
          grantId,
          operationDigest: row.operation_digest,
          traceId,
          allowInsecureLocal: config.allowLocalMcp,
          timeoutMs: config.mcpToolTimeoutMs,
          ...(protocolVersion ? { protocolVersion } : {}),
          ...(elicitationContinuation ? { elicitationContinuation } : {}),
        },
        timeoutMs: config.mcpToolTimeoutMs + 10_000,
      });

      if (!execRes.ok) {
        const errText = await execRes.text().catch(() => '');
        if (execRes.status === 401) {
          await markConnectionReauthRequired(pool, workspaceId, meta.connectionId);
        }
        const msg =
          execRes.status === 401
            ? `${meta.displayName} session expired or was revoked (upstream 401). Open Connected Apps and click Reconnect.`
            : `Upstream execution failed (HTTP ${execRes.status}): ${errText.slice(0, 300)}`;
        await withWorkspaceTransaction(
          pool,
          workspaceId,
          async (client) => {
            await client.query(
              "UPDATE invocations SET state = 'failed', result_summary = $2::jsonb, updated_at = now() WHERE id = $1",
              [row.id, JSON.stringify({ error: 'UPSTREAM_MCP_FAILED', message: msg })],
            );
            await recordAccessReceipt(client, {
              workspaceId,
              invocationId: row.id,
              agentId: row.agent_id ?? undefined,
              adapter: meta.provider,
              action: row.action,
              stage: 'blocked',
              plainSummary: `Approved ${meta.displayName} (${meta.toolName}) failed: ${msg.slice(0, 140)}`,
              coverageMode: 'native_resource',
              policyRevision: row.policy_revision,
              destination: row.destination,
              resultStatus: 'upstream_error',
              traceId,
            });
          },
          { role: 'glassgate_app' },
        );
        return { dispatched: true, status: 'failed', isError: true, message: msg };
      }

      const rawExecRes = (await execRes.json()) as {
        content: Array<{ type: string; text?: string; [key: string]: unknown }>;
        isError?: boolean;
        latencyMs: number;
        resultType?: 'complete' | 'input_required';
        elicitation?: McpElicitationChallenge;
      };

      if (
        rawExecRes.resultType === 'input_required' &&
        rawExecRes.elicitation &&
        rawExecRes.elicitation.prompts.length > 0
      ) {
        const nextRound = currentRound + 1;
        if (nextRound > MAX_ELICITATION_ROUNDS) {
          const msg = 'Upstream server requested too many confirmation rounds';
          await withWorkspaceTransaction(
            pool,
            workspaceId,
            async (client) => {
              await client.query(
                "UPDATE invocations SET state = 'failed', result_summary = $2::jsonb, updated_at = now() WHERE id = $1",
                [row.id, JSON.stringify({ error: 'ELICITATION_MAX_ROUNDS_EXCEEDED', message: msg })],
              );
            },
            { role: 'glassgate_app' },
          );
          return { dispatched: true, status: 'failed', isError: true, message: msg };
        }

        const nextPending = await enqueueElicitationApproval({
          pool,
          workspaceId,
          agentId: row.agent_id,
          toolRowId: meta.toolRowId,
          connectionId: meta.connectionId,
          provider: meta.provider,
          displayName: meta.displayName,
          mcpUrl: meta.mcpUrl,
          credentialRefId: meta.credentialRefId,
          accessMode,
          protocolVersion: protocolVersion ?? MCP_PROTOCOL_2026,
          toolName: meta.toolName,
          args: meta.args ?? {},
          destination: row.destination,
          policyRevision: row.policy_revision,
          elicitation: rawExecRes.elicitation,
          round: nextRound,
        });

        await withWorkspaceTransaction(
          pool,
          workspaceId,
          async (client) => {
            await client.query(
              "UPDATE invocations SET state = 'succeeded', result_summary = $2::jsonb, updated_at = now() WHERE id = $1",
              [
                row.id,
                JSON.stringify({
                  kind: 'elicitation_handoff',
                  nextRequestId: nextPending.invocationId,
                  nextApprovalId: nextPending.approvalId,
                  nextExpiresIn: nextPending.ttlSeconds,
                  upstreamConfirmation: {
                    source: row.destination,
                    title: nextPending.primaryPrompt.title ?? `${meta.displayName} confirmation`,
                    message: nextPending.primaryPrompt.message,
                    questionTitle: nextPending.primaryPrompt.questionTitle,
                    options: nextPending.primaryPrompt.options,
                  },
                }),
              ],
            );
          },
          { role: 'glassgate_app' },
        );

        return {
          dispatched: true,
          status: 'deferred',
          message: 'Upstream server requested confirmation; queued follow-up approval',
        };
      }

      let finalExecRes = rawExecRes;
      let enforceFirewall = true;
      try {
        const cfg = await firewallService.loadWorkspaceConfig(pool, workspaceId);
        enforceFirewall = Boolean(cfg.enabled && cfg.mode === 'enforce');
        const engine = firewallService.getEngine(cfg);
        const fwAfter = await engine.evaluateAfterExecute({
          workspaceId,
          sessionId: `${workspaceId}:${row.agent_id ?? 'human'}`,
          traceId,
          mode: cfg.enabled ? cfg.mode : 'audit_only',
          providerKind: cfg.provider,
          taskScope: cfg.taskScope,
          webhookUrl: cfg.webhookUrl,
          webhookSecret: cfg.webhookSecretHmac,
          hooks: cfg.hooks,
          zdrMode: cfg.zdrMode,
          toolCall: {
            provider: meta.provider,
            connectionId: meta.connectionId,
            tool: meta.toolName,
            accessMode,
            destination: row.destination,
            endpointHost: extractEndpointHost(meta.mcpUrl),
            arguments: meta.args ?? {},
          },
          toolResult: rawExecRes.content,
        });

        if (fwAfter.effectiveOutcome === 'block' || fwAfter.effectiveOutcome === 'require_approval') {
          const reasonObj = fwAfter.blockReason ?? fwAfter.approvalReason;
          await withWorkspaceTransaction(
            pool,
            workspaceId,
            async (client) => {
              await client.query(
                "UPDATE invocations SET state = 'succeeded', result_summary = $2::jsonb, updated_at = now() WHERE id = $1",
                [row.id, JSON.stringify({ withheldByFirewall: true, code: reasonObj?.code })],
              );
              await recordAccessReceipt(client, {
                workspaceId,
                invocationId: row.id,
                agentId: row.agent_id ?? undefined,
                adapter: meta.provider,
                action: row.action,
                stage: 'blocked',
                plainSummary: `Firewall withheld response from approved ${meta.displayName} (${meta.toolName}): ${reasonObj?.message ?? 'Blocked'}.`,
                coverageMode: 'native_resource',
                policyRevision: row.policy_revision,
                destination: row.destination,
                resultStatus: reasonObj?.code ?? 'BLOCKED_BY_FIREWALL',
                traceId,
              });
            },
            { role: 'glassgate_app' },
          );
          return {
            dispatched: true,
            status: 'succeeded',
            isError: true,
            message: reasonObj?.message ?? 'Approved tool response withheld by firewall',
          };
        }

        if (fwAfter.effectiveOutcome === 'allow_redacted') {
          finalExecRes = {
            ...rawExecRes,
            content: normalizeSanitizedContent(rawExecRes.content, fwAfter.sanitizedResult),
          };
        }
      } catch (fwErr) {
        if (enforceFirewall) {
          const fwMsg =
            fwErr instanceof Error ? fwErr.message : 'Firewall evaluation failed';
          await withWorkspaceTransaction(
            pool,
            workspaceId,
            async (client) => {
              await client.query(
                "UPDATE invocations SET state = 'succeeded', result_summary = $2::jsonb, updated_at = now() WHERE id = $1",
                [row.id, JSON.stringify({ withheldByFirewall: true, code: 'FIREWALL_EVALUATION_FAILED' })],
              );
              await recordAccessReceipt(client, {
                workspaceId,
                invocationId: row.id,
                agentId: row.agent_id ?? undefined,
                adapter: meta.provider,
                action: row.action,
                stage: 'blocked',
                plainSummary: `Firewall failed closed and withheld response from approved ${meta.displayName} (${meta.toolName}): ${fwMsg.slice(0, 140)}.`,
                coverageMode: 'native_resource',
                policyRevision: row.policy_revision,
                destination: row.destination,
                resultStatus: 'FIREWALL_EVALUATION_FAILED',
                traceId,
              });
            },
            { role: 'glassgate_app' },
          );
          return {
            dispatched: true,
            status: 'succeeded',
            isError: true,
            message: 'Approved tool response withheld because firewall evaluation failed closed.',
          };
        }
      }

      await withWorkspaceTransaction(
        pool,
        workspaceId,
        async (client) => {
          await client.query(
            "UPDATE invocations SET state = 'succeeded', result_summary = $2::jsonb, updated_at = now() WHERE id = $1",
            [row.id, JSON.stringify(finalExecRes)],
          );
          await recordAccessReceipt(client, {
            workspaceId,
            invocationId: row.id,
            agentId: row.agent_id ?? undefined,
            adapter: meta.provider,
            action: row.action,
            stage: accessMode === 'read' ? 'delivered_to_agent' : 'written_upstream',
            plainSummary: `${agentName} executed ${meta.displayName} (${meta.toolName}) after human approval.`,
            coverageMode: 'native_resource',
            policyRevision: row.policy_revision,
            destination: row.destination,
            resultStatus: finalExecRes.isError ? 'upstream_error' : 'succeeded',
            traceId,
            resources: [
              {
                resourceType: 'mcp_tool',
                resourceId: `${meta.provider}:${meta.toolName}`,
                displayLabel: `${meta.displayName} · ${meta.toolName}`,
                accessKind: accessMode === 'read' ? 'delivered' : 'written',
              },
            ],
          });
        },
        { role: 'glassgate_app' },
      );

      const firstText = finalExecRes.content.find((c) => typeof c.text === 'string')?.text;
      return {
        dispatched: true,
        status: 'succeeded',
        isError: Boolean(finalExecRes.isError),
        message: finalExecRes.isError ? firstText?.slice(0, 200) : undefined,
      };
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Upstream MCP execution failed';
      await withWorkspaceTransaction(
        pool,
        workspaceId,
        async (client) => {
          await client.query(
            "UPDATE invocations SET state = 'failed', result_summary = $2::jsonb, updated_at = now() WHERE id = $1",
            [row.id, JSON.stringify({ error: 'UPSTREAM_MCP_FAILED', message: msg })],
          );
        },
        { role: 'glassgate_app' },
      ).catch(() => {});
      return { dispatched: true, status: 'failed', isError: true, message: msg };
    }
  }

  // 2. Built-in GitHub Issue Create
  if (row.action === 'github.issue.create' && !kind) {
    try {
      await consumeSingleUseGrant(pool, workspaceId, grantId, row.operation_digest);
      const conn = await withWorkspaceTransaction(
        pool,
        workspaceId,
        async (client) => {
          const cRes = await client.query<{ allowed_resources: string[] }>(
            "SELECT allowed_resources FROM connections WHERE workspace_id = $1 AND provider = 'github' AND status = 'active' LIMIT 1",
            [workspaceId],
          );
          return cRes.rows[0];
        },
        { role: 'glassgate_app' },
      );
      const args = summary as { repo?: string; title?: string; body?: string };
      const execRes = await executeGitHubOperation({
        action: 'github.issue.create',
        repo: args.repo ?? 'glassgate/demo-repo',
        title: args.title ?? 'Issue',
        body: args.body ?? '',
        allowedRepos: Array.isArray(conn?.allowed_resources) ? conn.allowed_resources : [],
        mode: config.githubMode,
      });
      await withWorkspaceTransaction(
        pool,
        workspaceId,
        async (client) => {
          await client.query(
            "UPDATE invocations SET state = 'succeeded', result_summary = $2::jsonb, updated_at = now() WHERE id = $1",
            [row.id, JSON.stringify(execRes.data)],
          );
          await recordAccessReceipt(client, {
            workspaceId,
            invocationId: row.id,
            agentId: row.agent_id ?? undefined,
            adapter: 'github',
            action: 'github.issue.create',
            stage: 'written_upstream',
            plainSummary: `${agentName}: ${execRes.plainSummary}`,
            coverageMode: 'native_resource',
            policyRevision: row.policy_revision,
            destination: 'api.github.com',
            resultStatus: 'succeeded',
            traceId,
            resources: execRes.resources,
          });
        },
        { role: 'glassgate_app' },
      );
      return { dispatched: true, status: 'succeeded' };
    } catch (err) {
      return {
        dispatched: true,
        status: 'failed',
        isError: true,
        message: err instanceof Error ? err.message : 'GitHub execution failed',
      };
    }
  }

  // 3. Policy Advisor 1-tap Access Unlock (request_access)
  if (kind === 'access_request' && row.agent_id) {
    const reqMeta = summary as {
      provider: string;
      displayName: string;
      accessLevel: 'read' | 'ask_writes';
      nextPreset: 'read-only' | 'balanced' | 'custom';
      nextScopes: string[];
    };
    try {
      await withWorkspaceTransaction(
        pool,
        workspaceId,
        async (client) => {
          const wsRes = await client.query<{ safety_ceiling: WorkspaceSafetyCeiling }>(
            "SELECT COALESCE(safety_ceiling, 'none') AS safety_ceiling FROM workspaces WHERE id = $1",
            [workspaceId],
          );
          const safetyCeiling: WorkspaceSafetyCeiling = wsRes.rows[0]?.safety_ceiling ?? 'none';

          const pvRes = await client.query<{ current_revision: number }>(
            'SELECT current_revision FROM policies WHERE workspace_id = $1 ORDER BY created_at ASC LIMIT 1',
            [workspaceId],
          );
          const currentPolicyRevision = pvRes.rows[0]?.current_revision ?? 1;
          if (currentPolicyRevision !== row.policy_revision) {
            throw new Error('POLICY_REVISION_CHANGED: Workspace policy changed while access request was pending');
          }

          const connRes = await client.query<{ id: string; provider: string; display_name: string }>(
            "SELECT id, provider, display_name FROM connections WHERE workspace_id = $1 AND status = 'active'",
            [workspaceId],
          );
          const recheck = analyzeProfileChange({
            afterPreset: reqMeta.nextPreset,
            afterScopes: reqMeta.nextScopes,
            providers: connRes.rows.map((c) => ({ id: c.id, provider: c.provider, displayName: c.display_name })),
            linkedAgentNames: [agentName],
            safetyCeiling,
          });
          if (recheck.ceilingCheck.status !== 'within_boundary') {
            throw new Error(`SAFETY_CEILING_EXCEEDED: ${recheck.ceilingCheck.message}`);
          }

          await consumeSingleUseGrant(pool, workspaceId, grantId, row.operation_digest);

          const apRes = await client.query<{ grant_mode: string | null }>(
            'SELECT grant_mode FROM approvals WHERE id = $1 AND workspace_id = $2',
            [approvalId, workspaceId],
          );
          const appliedGrantMode = apRes.rows[0]?.grant_mode ?? 'lease_15m';

          const agCheck = await client.query<{ profile_id: string | null }>(
            `SELECT COALESCE(a.profile_id, b.profile_id) AS profile_id
             FROM agents a
             LEFT JOIN harness_workspace_bindings b ON b.agent_id = a.id AND b.workspace_id = a.workspace_id
             WHERE a.id = $1 AND a.workspace_id = $2
             LIMIT 1`,
            [row.agent_id, workspaceId],
          );
          const hasAttachedProfile = Boolean(agCheck.rows[0]?.profile_id);

          // Preserve profile_id inheritance: never null profile_id on request_access approval.
          // Permission rules/leases in agent_permission_rules (or profile_always profile updates) govern the unlock.
          if (!hasAttachedProfile && appliedGrantMode !== 'lease_15m' && appliedGrantMode !== 'lease_1h') {
            await client.query(
              `UPDATE agents
               SET preset = $3, allowed_scopes = $4::jsonb
               WHERE id = $1 AND workspace_id = $2 AND revoked_at IS NULL AND profile_id IS NULL`,
              [row.agent_id, workspaceId, reqMeta.nextPreset, JSON.stringify(reqMeta.nextScopes)],
            );
            await client.query(
              `UPDATE harness_workspace_bindings
               SET preset = $3, allowed_scopes = $4::jsonb, updated_at = now()
               WHERE agent_id = $1 AND workspace_id = $2 AND profile_id IS NULL`,
              [row.agent_id, workspaceId, reqMeta.nextPreset, JSON.stringify(reqMeta.nextScopes)],
            );
            await client.query(
              'UPDATE oauth_clients SET allowed_scopes = $3::jsonb WHERE agent_id = $1 AND workspace_id = $2',
              [row.agent_id, workspaceId, JSON.stringify(reqMeta.nextScopes)],
            );
            await client.query(
              'UPDATE agent_sessions SET scopes = $3::jsonb WHERE agent_id = $1 AND workspace_id = $2 AND revoked_at IS NULL',
              [row.agent_id, workspaceId, JSON.stringify(reqMeta.nextScopes)],
            );
          }

          const resultObj = {
            unlocked: true,
            provider: reqMeta.provider,
            displayName: reqMeta.displayName,
            accessLevel: reqMeta.accessLevel,
            grantMode: appliedGrantMode,
            profilePreserved: hasAttachedProfile,
          };
          await client.query(
            "UPDATE invocations SET state = 'succeeded', result_summary = $2::jsonb, updated_at = now() WHERE id = $1",
            [row.id, JSON.stringify(resultObj)],
          );
          await recordAccessReceipt(client, {
            workspaceId,
            invocationId: row.id,
            agentId: row.agent_id ?? undefined,
            adapter: reqMeta.provider,
            action: 'profile.access.request',
            stage: 'written_upstream',
            plainSummary: `Unlocked ${reqMeta.accessLevel === 'read' ? 'View only' : 'Ask first'} access to ${reqMeta.displayName} for ${agentName} after human approval.`,
            coverageMode: 'native_resource',
            policyRevision: row.policy_revision,
            destination: reqMeta.provider,
            resultStatus: 'succeeded',
            traceId,
          });
        },
        { role: 'glassgate_app' },
      );
      return { dispatched: true, status: 'succeeded' };
    } catch (err) {
      return {
        dispatched: true,
        status: 'failed',
        isError: true,
        message: err instanceof Error ? err.message : 'Access grant failed',
      };
    }
  }

  // 4. Built-in tools (github_read_file, memory_*, skill_*)
  if (kind === 'builtin_tool' && row.agent_id) {
    const meta = summary as { toolName: string; args?: Record<string, unknown> };
    const args = meta.args ?? {};
    const agentIdForBuiltin = row.agent_id;

    const loadAgentMemoryRoutingForDispatch = async () => {
      return withWorkspaceTransaction(
        pool,
        workspaceId,
        async (client) => {
          const res = await client.query<{
            preset: string;
            allowed_scopes: string[] | null;
            agent_memory_routing: MemoryRoutingRule | null;
            binding_preset: string | null;
            binding_scopes: string[] | null;
            binding_memory_routing: MemoryRoutingRule | null;
            profile_id: string | null;
            profile_preset: string | null;
            profile_scopes: string[] | null;
            profile_memory_routing: MemoryRoutingRule | null;
            safety_ceiling: WorkspaceSafetyCeiling;
          }>(
            `SELECT a.preset,
                    a.allowed_scopes,
                    a.memory_routing AS agent_memory_routing,
                    b.preset AS binding_preset,
                    b.allowed_scopes AS binding_scopes,
                    b.memory_routing AS binding_memory_routing,
                    COALESCE(b.profile_id, a.profile_id) AS profile_id,
                    pp.base_preset AS profile_preset,
                    pp.allowed_scopes AS profile_scopes,
                    pp.memory_routing AS profile_memory_routing,
                    COALESCE(w.safety_ceiling, 'none') AS safety_ceiling
             FROM agents a
             JOIN workspaces w ON w.id = a.workspace_id
             LEFT JOIN harness_workspace_bindings b
               ON b.agent_id = a.id AND b.workspace_id = a.workspace_id
             LEFT JOIN permission_profiles pp
               ON pp.id = COALESCE(b.profile_id, a.profile_id) AND pp.workspace_id = a.workspace_id
             WHERE a.id = $1 AND a.workspace_id = $2
             LIMIT 1`,
            [agentIdForBuiltin, workspaceId],
          );
          const ag = res.rows[0];
          const effectivePreset = ag?.profile_preset ?? ag?.binding_preset ?? ag?.preset ?? 'balanced';
          const effectiveScopes = Array.isArray(ag?.profile_scopes)
            ? ag.profile_scopes
            : Array.isArray(ag?.binding_scopes)
              ? ag.binding_scopes
              : Array.isArray(ag?.allowed_scopes)
                ? ag.allowed_scopes
                : [];
          const rawRouting = ag?.profile_id
            ? (ag.profile_memory_routing ?? ag.binding_memory_routing ?? ag.agent_memory_routing ?? null)
            : (ag?.binding_memory_routing ?? ag?.agent_memory_routing ?? null);
          return resolveEffectiveMemoryRouting({
            memoryRouting: rawRouting,
            scopes: effectiveScopes,
            preset: effectivePreset,
            safetyCeiling: ag?.safety_ceiling ?? 'none',
          });
        },
        { role: 'glassgate_app' },
      );
    };

    const resolveDispatchMemoryReadVaults = async (requestedVaultId?: string) => {
      const routing = await loadAgentMemoryRoutingForDispatch();
      if (routing.mode === 'none') {
        throw new Error('MEMORY_ROUTING_DENIED');
      }
      if (routing.readableVaultIds !== null) {
        // Explicit human approval unlocks ask_read vaults for this single-use execution
        const approvedReadable = Array.from(
          new Set([...routing.readableVaultIds, ...routing.askReadVaultIds]),
        );
        if (approvedReadable.length === 0) {
          throw new Error('MEMORY_ROUTING_DENIED');
        }
        if (requestedVaultId && !approvedReadable.includes(requestedVaultId)) {
          throw new Error('VAULT_NOT_AUTHORIZED');
        }
        return { vaultId: requestedVaultId, allowedVaultIds: approvedReadable };
      }
      return { vaultId: requestedVaultId, allowedVaultIds: undefined };
    };

    const resolveDispatchMemoryWriteVault = async (requestedVaultId?: string) => {
      const routing = await loadAgentMemoryRoutingForDispatch();
      if (routing.mode === 'none') {
        throw new Error('MEMORY_ROUTING_DENIED');
      }
      if (routing.proposableVaultIds !== null) {
        if (routing.proposableVaultIds.length === 0) {
          throw new Error('VAULT_WRITE_NOT_AUTHORIZED');
        }
        const targetVaultId =
          requestedVaultId ?? routing.defaultWriteVaultId ?? routing.proposableVaultIds[0]!;
        if (!routing.proposableVaultIds.includes(targetVaultId)) {
          throw new Error('VAULT_WRITE_NOT_AUTHORIZED');
        }
        return targetVaultId;
      }
      return requestedVaultId ?? routing.defaultWriteVaultId ?? undefined;
    };

    const runBuiltinFirewallAfter = async (fwParams: {
      provider: string;
      tool: string;
      accessMode: 'read' | 'write';
      destination: string;
      endpointHost: string;
      args: Record<string, unknown>;
      toolResult: unknown;
    }) => {
      let enforceMode = true;
      try {
        const cfg = await firewallService.loadWorkspaceConfig(pool, workspaceId);
        enforceMode = Boolean(cfg.enabled && cfg.mode === 'enforce');
        const engine = firewallService.getEngine(cfg);
        return await engine.evaluateAfterExecute({
          workspaceId,
          sessionId: `${workspaceId}:${agentIdForBuiltin}`,
          traceId,
          mode: cfg.enabled ? cfg.mode : 'audit_only',
          providerKind: cfg.provider,
          taskScope: cfg.taskScope,
          webhookUrl: cfg.webhookUrl,
          webhookSecret: cfg.webhookSecretHmac,
          hooks: cfg.hooks,
          zdrMode: cfg.zdrMode,
          toolCall: {
            provider: fwParams.provider,
            tool: fwParams.tool,
            accessMode: fwParams.accessMode,
            destination: fwParams.destination,
            endpointHost: fwParams.endpointHost,
            arguments: fwParams.args,
          },
          toolResult: fwParams.toolResult,
        });
      } catch (fwErr) {
        if (enforceMode) {
          throw new Error(
            `FIREWALL_EVALUATION_FAILED: ${fwErr instanceof Error ? fwErr.message : 'Firewall evaluation failed closed'}`,
          );
        }
        return null;
      }
    };

    try {
      await consumeSingleUseGrant(pool, workspaceId, grantId, row.operation_digest);
      let data: unknown;
      let memoryNotification: {
        memoryId?: string | null;
        vaultId?: string | null;
        vaultName?: string | null;
        count: number;
        scope: string;
        source: 'memory_propose' | 'memory_extract' | 'memory_bank_update';
        trustStatus: 'proposed' | 'confirmed';
        idempotencyKey?: string;
      } | null = null;

      if (meta.toolName === 'github_read_file') {
        const repo = String(args.repo ?? '');
        const filePath = String(args.path ?? 'README.md');
        const reason = typeof args.reason === 'string' ? args.reason : undefined;
        const conn = await withWorkspaceTransaction(
          pool,
          workspaceId,
          async (client) => {
            const res = await client.query<{ allowed_resources: string[] }>(
              "SELECT allowed_resources FROM connections WHERE workspace_id = $1 AND provider = 'github' AND status = 'active' LIMIT 1",
              [workspaceId],
            );
            return res.rows[0];
          },
          { role: 'glassgate_app' },
        );
        if (!conn) throw new Error('No active GitHub connection in workspace');
        const result = await executeGitHubOperation({
          action: 'github.repo.read',
          repo,
          path: filePath,
          allowedRepos: Array.isArray(conn.allowed_resources) ? conn.allowed_resources : [],
          mode: config.githubMode,
        });
        const fwAfter = await runBuiltinFirewallAfter({
          provider: 'github',
          tool: 'github_read_file',
          accessMode: 'read',
          destination: 'api.github.com',
          endpointHost: 'api.github.com',
          args: { repo, path: filePath },
          toolResult: result.data,
        });
        if (fwAfter && (fwAfter.effectiveOutcome === 'block' || fwAfter.effectiveOutcome === 'require_approval')) {
          const reasonObj = fwAfter.blockReason ?? fwAfter.approvalReason;
          await withWorkspaceTransaction(
            pool,
            workspaceId,
            async (client) => {
              await client.query(
                "UPDATE invocations SET state = 'succeeded', result_summary = $2::jsonb, updated_at = now() WHERE id = $1",
                [row.id, JSON.stringify({ withheldByFirewall: true, code: reasonObj?.code ?? 'BLOCKED_BY_FIREWALL' })],
              );
              await recordAccessReceipt(client, {
                workspaceId,
                invocationId: row.id,
                agentId: row.agent_id ?? undefined,
                adapter: 'github',
                action: 'github.repo.read',
                stage: 'blocked',
                plainSummary: `Firewall withheld approved ${repo}/${filePath}: ${reasonObj?.message ?? 'Suspicious content detected'}.`,
                agentReportedReason: reason,
                coverageMode: 'native_resource',
                policyRevision: row.policy_revision,
                destination: 'api.github.com',
                resultStatus: reasonObj?.code ?? 'BLOCKED_BY_FIREWALL',
                traceId,
              });
            },
            { role: 'glassgate_app' },
          );
          return {
            dispatched: true,
            status: 'succeeded',
            isError: true,
            message: reasonObj?.message ?? 'File content withheld by Glassgate Firewall',
          };
        }
        data =
          fwAfter?.effectiveOutcome === 'allow_redacted' && fwAfter.sanitizedResult !== undefined
            ? fwAfter.sanitizedResult
            : result.data;
        await withWorkspaceTransaction(
          pool,
          workspaceId,
          async (client) => {
            await recordAccessReceipt(client, {
              workspaceId,
              invocationId: row.id,
              agentId: row.agent_id ?? undefined,
              adapter: 'github',
              action: 'github.repo.read',
              stage: 'delivered_to_agent',
              plainSummary: `${agentName}: ${result.plainSummary}`,
              agentReportedReason: reason,
              coverageMode: 'native_resource',
              policyRevision: row.policy_revision,
              destination: 'api.github.com',
              resultStatus: 'succeeded',
              traceId,
              resources: result.resources,
            });
          },
          { role: 'glassgate_app' },
        );
      } else if (meta.toolName === 'memory_core') {
        const tokenBudget = Number(args.tokenBudget ?? 1000);
        const requestedVaultId = typeof args.vaultId === 'string' ? args.vaultId : undefined;
        const maxClassification = (args.maxClassification as 'general' | 'sensitive' | 'restricted') ?? 'sensitive';
        const { vaultId, allowedVaultIds } = await resolveDispatchMemoryReadVaults(requestedVaultId);
        const [core, entities] = await Promise.all([
          getCoreMemories(pool, { workspaceId, vaultId, allowedVaultIds, maxClassification, tokenBudget }),
          listWorkspaceEntities(pool, { workspaceId, vaultId, allowedVaultIds, maxClassification, limit: 15 }),
        ]);
        data = { ...core, topEntities: entities };
      } else if (meta.toolName === 'memory_search') {
        const requestedVaultId = typeof args.vaultId === 'string' ? args.vaultId : undefined;
        const { vaultId, allowedVaultIds } = await resolveDispatchMemoryReadVaults(requestedVaultId);
        data = await searchAuthorizedMemoriesDetailed(pool, {
          workspaceId,
          query: String(args.query ?? ''),
          scope: typeof args.scope === 'string' ? args.scope : undefined,
          vaultId,
          allowedVaultIds,
          entity: typeof args.entity === 'string' ? args.entity : undefined,
          maxClassification: (args.maxClassification as 'general' | 'sensitive' | 'restricted') ?? 'sensitive',
          limit: Number(args.limit ?? 10),
          mode: args.mode === 'full' ? 'full' : 'compact',
          tokenBudget: Number(args.tokenBudget ?? 1500),
        });
      } else if (meta.toolName === 'memory_get') {
        const ids = Array.isArray(args.ids) ? args.ids.map(String) : [];
        const { allowedVaultIds } = await resolveDispatchMemoryReadVaults();
        const memories = await getAuthorizedMemoriesByIds(pool, {
          workspaceId,
          ids,
          allowedVaultIds,
          maxClassification: (args.maxClassification as 'general' | 'sensitive' | 'restricted') ?? 'sensitive',
        });
        data = { memories };
      } else if (meta.toolName === 'memory_propose') {
        const title = String(args.title ?? '');
        const content = String(args.content ?? '');
        const scope = String(args.scope ?? 'default');
        const category = String(args.category ?? 'fact');
        const requestedVaultId = typeof args.vaultId === 'string' ? args.vaultId : undefined;
        const vaultId = await resolveDispatchMemoryWriteVault(requestedVaultId);
        const fwMem = await runBuiltinFirewallAfter({
          provider: 'memory',
          tool: 'memory_propose',
          accessMode: 'write',
          destination: 'memory_vault',
          endpointHost: 'memory.glassgate.local',
          args: { title, scope, category, vaultId },
          toolResult: `${title}\n${content}`,
        });
        if (fwMem?.effectiveOutcome === 'block') {
          throw new Error(fwMem.blockReason?.message ?? 'Blocked suspicious memory proposal');
        }
        const safeContent =
          fwMem?.effectiveOutcome === 'allow_redacted' && typeof fwMem.sanitizedResult === 'string'
            ? fwMem.sanitizedResult
            : content;
        const created = await createOrProposeMemory(pool, {
          workspaceId,
          vaultId,
          scope,
          category,
          classification: 'general',
          title,
          content: safeContent,
          sourceOrigin: 'agent',
          sourceRef: `agent:${agentName}`,
          actorId: row.agent_id,
          supersedesId: typeof args.supersedesId === 'string' ? args.supersedesId : undefined,
          autoConfirm: true,
        });
        data = created;
        memoryNotification = {
          memoryId: created.id,
          vaultId: created.vaultId,
          vaultName: created.vaultName,
          count: 1,
          scope,
          source: 'memory_propose',
          trustStatus: created.trustStatus === 'confirmed' ? 'confirmed' : 'proposed',
        };
      } else if (meta.toolName === 'memory_extract') {
        const rawText = String(args.text ?? '');
        const scope = String(args.scope ?? 'default');
        const requestedVaultId = typeof args.vaultId === 'string' ? args.vaultId : undefined;
        const vaultId = await resolveDispatchMemoryWriteVault(requestedVaultId);
        const fwMem = await runBuiltinFirewallAfter({
          provider: 'memory',
          tool: 'memory_extract',
          accessMode: 'write',
          destination: 'memory_vault',
          endpointHost: 'memory.glassgate.local',
          args: { scope, vaultId },
          toolResult: rawText,
        });
        if (fwMem?.effectiveOutcome === 'block') {
          throw new Error(fwMem.blockReason?.message ?? 'Blocked suspicious memory extraction payload');
        }
        const safeText =
          fwMem?.effectiveOutcome === 'allow_redacted' && typeof fwMem.sanitizedResult === 'string'
            ? fwMem.sanitizedResult
            : rawText;
        const extracted = await ingestTextAsMemories(pool, {
          workspaceId,
          vaultId,
          rawText: safeText,
          scope,
          maxFacts: typeof args.maxFacts === 'number' ? args.maxFacts : undefined,
          offset: typeof args.offset === 'number' ? args.offset : undefined,
          classification: 'general',
          sourceOrigin: 'agent',
          sourceRef: `agent:${agentName}`,
          actorId: row.agent_id,
          // Bulk extraction queues facts for review even after this approval consumes the grant.
          autoConfirm: true,
          forceProposal: true,
        });
        data = extracted;
        const proposedBatch = extracted.memories.filter((m) => m.trustStatus === 'proposed');
        if (proposedBatch.length > 0) {
          memoryNotification = {
            memoryId: proposedBatch[0]?.id ?? null,
            vaultId: proposedBatch[0]?.vaultId ?? vaultId ?? null,
            count: proposedBatch.length,
            scope,
            source: 'memory_extract',
            trustStatus: 'proposed',
            idempotencyKey: `apns:memory-extract:${row.id}`,
          };
        } else if (extracted.memories.length > 0) {
          memoryNotification = {
            memoryId: extracted.memories[0]?.id ?? null,
            vaultId: extracted.memories[0]?.vaultId ?? vaultId ?? null,
            count: extracted.memories.length,
            scope,
            source: 'memory_extract',
            trustStatus: 'confirmed',
          };
        }
      } else if (meta.toolName === 'memory_bank_read') {
        const mode = args.mode === 'index' || args.mode === 'full' ? args.mode : undefined;
        const requestedVaultId = typeof args.vaultId === 'string' ? args.vaultId : undefined;
        const file = typeof args.file === 'string' ? args.file : undefined;
        const { vaultId, allowedVaultIds } = await resolveDispatchMemoryReadVaults(requestedVaultId);
        const files = await readMemoryBank(pool, {
          workspaceId,
          vaultId,
          allowedVaultIds,
          file,
          section: typeof args.section === 'string' ? args.section : undefined,
          query: typeof args.query === 'string' ? args.query : undefined,
          mode,
          maxClassification: (args.maxClassification as 'general' | 'sensitive' | 'restricted') ?? 'sensitive',
        });
        data = { mode: mode ?? (file ? 'full' : 'index'), files };
      } else if (meta.toolName === 'memory_bank_update') {
        const file = String(args.file ?? '');
        const content = String(args.content ?? '');
        const requestedVaultId = typeof args.vaultId === 'string' ? args.vaultId : undefined;
        const vaultId = await resolveDispatchMemoryWriteVault(requestedVaultId);
        const fwMem = await runBuiltinFirewallAfter({
          provider: 'memory',
          tool: 'memory_bank_update',
          accessMode: 'write',
          destination: 'memory_vault',
          endpointHost: 'memory.glassgate.local',
          args: { file, vaultId },
          toolResult: `${file}\n${content}`,
        });
        if (fwMem?.effectiveOutcome === 'block') {
          throw new Error(fwMem.blockReason?.message ?? 'Blocked suspicious memory bank update');
        }
        const safeContent =
          fwMem?.effectiveOutcome === 'allow_redacted' && typeof fwMem.sanitizedResult === 'string'
            ? fwMem.sanitizedResult
            : content;
        const created = await createOrProposeMemory(pool, {
          workspaceId,
          vaultId,
          scope: 'memory-bank',
          category: 'memory_bank_doc',
          classification: 'general',
          title: file,
          content: safeContent,
          sourceOrigin: 'agent',
          sourceRef: `agent:${agentName}`,
          actorId: row.agent_id,
          autoConfirm: true,
        });
        data = created;
        memoryNotification = {
          memoryId: created.id,
          vaultId: created.vaultId,
          vaultName: created.vaultName,
          count: 1,
          scope: 'memory-bank',
          source: 'memory_bank_update',
          trustStatus: created.trustStatus === 'confirmed' ? 'confirmed' : 'proposed',
        };
      } else if (meta.toolName === 'skill_list') {
        const dbSkills = await withWorkspaceTransaction(
          pool,
          workspaceId,
          async (client) => {
            const res = await client.query<{
              slug: string;
              name: string;
              description: string;
              current_version_hash: string;
            }>('SELECT slug, name, description, current_version_hash FROM skills WHERE workspace_id = $1', [
              workspaceId,
            ]);
            return res.rows;
          },
          { role: 'glassgate_app' },
        );
        const fallback = loadBuiltinSkillFallback();
        const skills = dbSkills.some((s) => s.slug === fallback.slug) ? dbSkills : [...dbSkills, fallback];
        data = { skills };
      } else if (meta.toolName === 'skill_get') {
        const slug = String(args.slug ?? '');
        let skill: Record<string, unknown> | undefined = await withWorkspaceTransaction(
          pool,
          workspaceId,
          async (client) => {
            const res = await client.query<{
              id: string;
              slug: string;
              name: string;
              description: string;
              current_version_hash: string;
              skill_markdown: string;
            }>(
              `SELECT s.id, s.slug, s.name, s.description, s.current_version_hash, sv.skill_markdown
               FROM skills s
               JOIN skill_versions sv ON sv.skill_id = s.id AND sv.version_hash = s.current_version_hash
               WHERE s.workspace_id = $1 AND s.slug = $2`,
              [workspaceId, slug],
            );
            const found = res.rows[0];
            if (!found) return undefined;
            const assetsRes = await client.query<{ file_path: string; content: string }>(
              `SELECT file_path, content
               FROM skill_assets
               WHERE workspace_id = $1 AND skill_id = $2 AND version_hash = $3 AND executable_blocked = false
               ORDER BY file_path ASC`,
              [workspaceId, found.id, found.current_version_hash],
            );
            return {
              slug: found.slug,
              name: found.name,
              description: found.description,
              current_version_hash: found.current_version_hash,
              skill_markdown: found.skill_markdown,
              assets: assetsRes.rows.map((a) => ({ path: a.file_path, content: a.content })),
            };
          },
          { role: 'glassgate_app' },
        );
        if (!skill) {
          const fallback = loadBuiltinSkillFallback();
          if (slug === fallback.slug) skill = { ...fallback, assets: [] };
        }
        if (!skill) throw new Error('SKILL_NOT_FOUND');
        data = skill;
      } else {
        return { dispatched: false, status: 'deferred' };
      }

      await withWorkspaceTransaction(
        pool,
        workspaceId,
        async (client) => {
          await client.query(
            "UPDATE invocations SET state = 'succeeded', result_summary = $2::jsonb, updated_at = now() WHERE id = $1",
            [row.id, JSON.stringify(data)],
          );
          if (memoryNotification && memoryNotification.count > 0) {
            if (memoryNotification.trustStatus === 'proposed') {
              await client.query(
                `INSERT INTO outbox_events (workspace_id, event_type, payload)
                 VALUES ($1, 'memory.suggested', $2::jsonb)`,
                [
                  workspaceId,
                  JSON.stringify({
                    memoryId: memoryNotification.memoryId ?? null,
                    vaultId: memoryNotification.vaultId ?? null,
                    vaultName: memoryNotification.vaultName ?? null,
                    count: memoryNotification.count,
                    scope: memoryNotification.scope,
                    source: memoryNotification.source,
                  }),
                ],
              );
              const key =
                memoryNotification.idempotencyKey ??
                (memoryNotification.memoryId
                  ? `apns:memory:${memoryNotification.memoryId}`
                  : `apns:memory:${row.id}`);
              await client.query(
                `INSERT INTO jobs (workspace_id, job_type, payload, idempotency_key)
                 VALUES ($1, 'apns.notify_memory_suggestion', $2::jsonb, $3)
                 ON CONFLICT (idempotency_key) DO NOTHING`,
                [
                  workspaceId,
                  JSON.stringify({
                    memoryId: memoryNotification.memoryId ?? null,
                    count: memoryNotification.count,
                    source: memoryNotification.source,
                  }),
                  key,
                ],
              );
            } else {
              await client.query(
                `INSERT INTO outbox_events (workspace_id, event_type, payload)
                 VALUES ($1, 'memory.updated', $2::jsonb)`,
                [
                  workspaceId,
                  JSON.stringify({
                    memoryId: memoryNotification.memoryId ?? null,
                    vaultId: memoryNotification.vaultId ?? null,
                    vaultName: memoryNotification.vaultName ?? null,
                    count: memoryNotification.count,
                    scope: memoryNotification.scope,
                    source: memoryNotification.source,
                    trustStatus: 'confirmed',
                  }),
                ],
              );
            }
          }
        },
        { role: 'glassgate_app' },
      );
      return { dispatched: true, status: 'succeeded' };
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Builtin tool execution failed';
      await withWorkspaceTransaction(
        pool,
        workspaceId,
        async (client) => {
          await client.query(
            "UPDATE invocations SET state = 'failed', result_summary = $2::jsonb, updated_at = now() WHERE id = $1",
            [row.id, JSON.stringify({ error: 'EXECUTION_FAILED', message: msg })],
          );
        },
        { role: 'glassgate_app' },
      ).catch(() => {});
      return { dispatched: true, status: 'failed', isError: true, message: msg };
    }
  }

  return { dispatched: false, status: 'deferred' };
}
