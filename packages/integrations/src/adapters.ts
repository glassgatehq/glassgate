import type { PoolClient } from 'pg';
import type { SecretHandle } from '@glassgate/credentials';
import { safeHttpsFetch } from './ssrf.js';

export interface ReceiptResourceInput {
  resourceType: string;
  resourceId: string;
  displayLabel: string;
  accessKind: 'retrieved' | 'delivered' | 'written' | 'blocked';
}

export async function recordAccessReceipt(
  client: PoolClient,
  input: {
    workspaceId: string;
    invocationId?: string;
    agentId?: string;
    adapter: string;
    action: string;
    stage: 'blocked' | 'retrieved_upstream' | 'delivered_to_agent' | 'written_upstream' | 'delivery_unknown';
    plainSummary: string;
    agentReportedReason?: string | null;
    coverageMode: 'native_resource' | 'generic_tool_only';
    policyRevision: number;
    destination: string;
    resultStatus: string;
    traceId: string;
    retentionDays?: number;
    resources?: ReceiptResourceInput[];
  },
): Promise<string> {
  const retainUntil = new Date(Date.now() + (input.retentionDays ?? 30) * 86_400_000).toISOString();
  const res = await client.query<{ id: string }>(
    `INSERT INTO access_receipts (
       workspace_id, invocation_id, agent_id, adapter, action, stage,
       plain_summary, agent_reported_reason, coverage_mode, policy_revision,
       destination, result_status, trace_id, retain_until
     ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14)
     RETURNING id`,
    [
      input.workspaceId,
      input.invocationId ?? null,
      input.agentId ?? null,
      input.adapter,
      input.action,
      input.stage,
      input.plainSummary,
      input.agentReportedReason ?? null,
      input.coverageMode,
      input.policyRevision,
      input.destination,
      input.resultStatus,
      input.traceId,
      retainUntil,
    ],
  );
  const receiptId = res.rows[0]!.id;

  for (const r of input.resources ?? []) {
    await client.query(
      `INSERT INTO receipt_resources (
         workspace_id, receipt_id, resource_type, resource_id, display_label, access_kind
       ) VALUES ($1,$2,$3,$4,$5,$6)`,
      [input.workspaceId, receiptId, r.resourceType, r.resourceId, r.displayLabel, r.accessKind],
    );
  }

  await client.query(
    `INSERT INTO outbox_events (workspace_id, event_type, payload)
     VALUES ($1, 'receipt.created', $2::jsonb)`,
    [
      input.workspaceId,
      JSON.stringify({
        receiptId,
        agentId: input.agentId ?? null,
        adapter: input.adapter,
        action: input.action,
        stage: input.stage,
        plainSummary: input.plainSummary,
        traceId: input.traceId,
        resultStatus: input.resultStatus,
      }),
    ],
  );

  return receiptId;
}

export interface GitHubOperationInput {
  action: 'github.repo.read' | 'github.issue.create';
  repo: string;
  path?: string;
  title?: string;
  body?: string;
  allowedRepos: string[];
  credential?: SecretHandle;
  mode?: 'synthetic' | 'live';
}

export async function executeGitHubOperation(input: GitHubOperationInput): Promise<{
  data: Record<string, unknown>;
  resources: ReceiptResourceInput[];
  plainSummary: string;
}> {
  if (input.allowedRepos.length > 0 && !input.allowedRepos.includes(input.repo)) {
    throw new Error(`Repository ${input.repo} is outside configured connection scope`);
  }

  // Synthetic deterministic fixture mode for offline/alpha testing without live GitHub PATs
  if (input.mode !== 'live' || !input.credential) {
    if (input.action === 'github.repo.read') {
      const targetPath = input.path ?? 'README.md';
      return {
        data: {
          repo: input.repo,
          path: targetPath,
          content: `# ${input.repo}\n\nSynthetic repository file (${targetPath}) mediated by Glassgate.`,
          sha: 'synthetic-sha-714fb83',
          mode: 'synthetic',
        },
        resources: [
          {
            resourceType: 'github_file',
            resourceId: `${input.repo}:${targetPath}`,
            displayLabel: `${input.repo}/${targetPath}`,
            accessKind: 'retrieved',
          },
        ],
        plainSummary: `Retrieved file ${targetPath} from ${input.repo} and returned it to the agent connection. No repository writes performed.`,
      };
    }

    const issueNumber = 42;
    return {
      data: {
        repo: input.repo,
        issueNumber,
        title: input.title ?? 'Glassgate Test Issue',
        url: `https://github.com/${input.repo}/issues/${issueNumber}`,
        mode: 'synthetic',
      },
      resources: [
        {
          resourceType: 'github_issue',
          resourceId: `${input.repo}#${issueNumber}`,
          displayLabel: `${input.repo} #${issueNumber}: ${input.title ?? 'Issue'}`,
          accessKind: 'written',
        },
      ],
      plainSummary: `Created GitHub issue #${issueNumber} in ${input.repo} after human approval.`,
    };
  }

  const token = input.credential.exposeForRequest({
    url: 'https://api.github.com',
    headerName: 'Authorization',
  });
  const [owner, repoName] = input.repo.split('/');
  if (!owner || !repoName) {
    throw new Error('Invalid repository format; expected owner/repo');
  }

  if (input.action === 'github.repo.read') {
    const filePath = encodeURIComponent(input.path ?? 'README.md').replace(/%2F/g, '/');
    const resp = await safeHttpsFetch(
      `https://api.github.com/repos/${owner}/${repoName}/contents/${filePath}`,
      {
        allowedHosts: ['api.github.com'],
        headers: {
          Authorization: `Bearer ${token}`,
          Accept: 'application/vnd.github+json',
          'User-Agent': 'Glassgate/0.1',
        },
      },
    );
    if (!resp.ok) {
      throw new Error(`GitHub API error ${resp.status}`);
    }
    const json = (await resp.json()) as { content?: string; sha?: string; path?: string };
    const decoded = json.content ? Buffer.from(json.content, 'base64').toString('utf8') : '';
    return {
      data: { repo: input.repo, path: json.path ?? input.path, content: decoded, sha: json.sha },
      resources: [
        {
          resourceType: 'github_file',
          resourceId: `${input.repo}:${json.path ?? input.path}`,
          displayLabel: `${input.repo}/${json.path ?? input.path}`,
          accessKind: 'retrieved',
        },
      ],
      plainSummary: `Retrieved file ${json.path ?? input.path} from ${input.repo} and delivered it to the agent.`,
    };
  }

  const resp = await safeHttpsFetch(
    `https://api.github.com/repos/${owner}/${repoName}/issues`,
    {
      method: 'POST',
      allowedHosts: ['api.github.com'],
      headers: {
        Authorization: `Bearer ${token}`,
        Accept: 'application/vnd.github+json',
        'Content-Type': 'application/json',
        'User-Agent': 'Glassgate/0.1',
      },
      body: JSON.stringify({ title: input.title, body: input.body ?? '' }),
    },
  );
  if (!resp.ok) {
    throw new Error(`GitHub API error ${resp.status}`);
  }
  const created = (await resp.json()) as { number: number; html_url: string; title: string };
  return {
    data: { repo: input.repo, issueNumber: created.number, url: created.html_url, title: created.title },
    resources: [
      {
        resourceType: 'github_issue',
        resourceId: `${input.repo}#${created.number}`,
        displayLabel: `${input.repo} #${created.number}: ${created.title}`,
        accessKind: 'written',
      },
    ],
    plainSummary: `Created GitHub issue #${created.number} in ${input.repo}.`,
  };
}
