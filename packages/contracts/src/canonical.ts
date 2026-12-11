import { createHash } from 'node:crypto';

/**
 * Deterministic RFC 8785 (JCS)-compatible canonical JSON serializer for
 * cross-language (TypeScript, Swift) signature verification.
 */
export function canonicalJson(value: unknown): string {
  if (value === null) return 'null';
  if (typeof value === 'boolean') return value ? 'true' : 'false';
  if (typeof value === 'number') {
    if (!Number.isFinite(value)) {
      throw new Error('Non-finite numbers are not allowed in canonical JSON');
    }
    return Object.is(value, -0) ? '0' : JSON.stringify(value);
  }
  if (typeof value === 'string') return JSON.stringify(value);
  if (Array.isArray(value)) {
    return `[${value.map((item) => (item === undefined ? 'null' : canonicalJson(item))).join(',')}]`;
  }
  if (typeof value === 'object') {
    const record = value as Record<string, unknown>;
    const keys = Object.keys(record)
      .filter((k) => record[k] !== undefined)
      .sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
    const entries = keys.map((k) => `${JSON.stringify(k)}:${canonicalJson(record[k])}`);
    return `{${entries.join(',')}}`;
  }
  throw new Error(`Unsupported type in canonical JSON: ${typeof value}`);
}

export const OPERATION_DOMAIN_PREFIX = 'glassgate:op:v1:';
export const APPROVAL_CHALLENGE_DOMAIN_PREFIX = 'glassgate:approval:v1:';

export function sha256Hex(input: string | Uint8Array): string {
  return createHash('sha256').update(input).digest('hex');
}

export function computeOperationDigest(payload: {
  workspaceId: string;
  subjectId: string;
  action: string;
  resource: Record<string, unknown>;
  destination: string;
  argumentsHash: string;
  keyFingerprint?: string | null;
  policyRevision: number;
}): string {
  const canonical = canonicalJson({
    workspaceId: payload.workspaceId,
    subjectId: payload.subjectId,
    action: payload.action,
    resource: payload.resource,
    destination: payload.destination,
    argumentsHash: payload.argumentsHash,
    keyFingerprint: payload.keyFingerprint ?? null,
    policyRevision: payload.policyRevision,
  });
  return sha256Hex(`${OPERATION_DOMAIN_PREFIX}${canonical}`);
}

export type ApprovalGrantMode =
  | 'once'
  | 'lease_calls_5'
  | 'lease_15m'
  | 'lease_1h'
  | 'agent_always'
  | 'profile_always'
  | 'tool_always'
  | 'trust_connection';

export interface ApprovalChallengePayload {
  approvalId: string;
  workspaceId: string;
  instanceId: string;
  operationDigest: string;
  subjectId: string;
  action: string;
  resourceSummary: string;
  destination: string;
  keyFingerprint: string | null;
  policyRevision: number;
  securityEpoch: number;
  nonce: string;
  expiresAt: string;
  purpose: 'execution_approval' | 'device_enrollment' | 'security_restore';
  grantMode?: ApprovalGrantMode;
  grantTarget?: string;
}

export function serializeApprovalChallenge(challenge: ApprovalChallengePayload): string {
  const payload: Record<string, unknown> = {
    approvalId: challenge.approvalId,
    workspaceId: challenge.workspaceId,
    instanceId: challenge.instanceId,
    operationDigest: challenge.operationDigest,
    subjectId: challenge.subjectId,
    action: challenge.action,
    resourceSummary: challenge.resourceSummary,
    destination: challenge.destination,
    keyFingerprint: challenge.keyFingerprint,
    policyRevision: challenge.policyRevision,
    securityEpoch: challenge.securityEpoch,
    nonce: challenge.nonce,
    expiresAt: challenge.expiresAt,
    purpose: challenge.purpose,
  };
  if (challenge.grantMode && challenge.grantMode !== 'once') {
    payload.grantMode = challenge.grantMode;
    if (challenge.grantTarget) {
      payload.grantTarget = challenge.grantTarget;
    }
  }
  return `${APPROVAL_CHALLENGE_DOMAIN_PREFIX}${canonicalJson(payload)}`;
}
