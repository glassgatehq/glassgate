import {
  type FirewallActionImpact,
  type FirewallSensitivityPreset,
  type FirewallSinkClass,
} from '@glassgate/contracts';
import {
  ConnectorProfileRegistry,
  DEFAULT_ROUTING_ARG_KEYS,
  defaultConnectorProfileRegistry,
  FIREWALL_SENSITIVITY_PRESETS,
  type ResolvedToolSecurityProfile,
  type ToolTrustOverrides,
} from './profiles/index.js';

/**
 * ZDR-Safe Session Taint & Data-Flow Ledger.
 *
 * Tracks compact metadata only (trust flags, confidentiality ceiling, known targets,
 * time-decayed taint timestamps, and last-K structural tool call facts) without retaining
 * third-party content bodies.
 * Prevents indirect-injection exfiltration chains (e.g. untrusted read -> external send)
 * while letting private personal sinks (e.g. Todoist, Drafts, personal Calendar) run smoothly.
 */

export type SensitivityLevel = 'general' | 'sensitive' | 'restricted';

export interface StructuralToolFact {
  provider: string;
  tool: string;
  accessMode: 'read' | 'write';
  untrustedSource: boolean;
  sensitivity: SensitivityLevel;
  targets: string[];
  hadInjectionSignal: boolean;
  hadSecretSignal: boolean;
  timestampMs: number;
}

export interface SessionTaintState {
  sessionId: string;
  untrustedExternalRead: boolean;
  lastUntrustedReadAtMs: number | null;
  lastUntrustedSource: { provider: string; tool: string } | null;
  elevatedCaution: boolean;
  lastCautionAtMs: number | null;
  lastCautionReason?: string;
  secretAccessed: boolean;
  lastSecretAtMs: number | null;
  restrictedDataRead: boolean;
  lastRestrictedAtMs: number | null;
  sensitivityMax: SensitivityLevel;
  knownTargets: string[];
  recentFacts: StructuralToolFact[];
  updatedAtMs: number;
}

const SENSITIVITY_RANK: Record<SensitivityLevel, number> = {
  general: 0,
  sensitive: 1,
  restricted: 2,
};

function formatProviderName(provider: string): string {
  const map: Record<string, string> = {
    gmail: 'Gmail',
    outlook: 'Outlook',
    google_calendar: 'Google Calendar',
    outlook_calendar: 'Outlook Calendar',
    google_drive: 'Google Drive',
    google_docs: 'Google Docs',
    onedrive: 'OneDrive',
    todoist: 'Todoist',
    notion: 'Notion',
    slack: 'Slack',
    github: 'GitHub',
    gitlab: 'GitLab',
    linear: 'Linear',
    jira: 'Jira',
    hubspot: 'HubSpot',
    remote_mcp: 'Custom app',
    custom: 'Custom app',
  };
  const key = provider.toLowerCase();
  if (map[key]) return map[key]!;
  return key
    .split(/[_-]+/)
    .filter(Boolean)
    .map((w) => w.charAt(0).toUpperCase() + w.slice(1))
    .join(' ');
}

function formatAgeBrief(msAgo: number): string {
  if (msAgo < 45_000) return 'just now';
  const mins = Math.max(1, Math.round(msAgo / 60_000));
  return `${mins}m ago`;
}

export function inferSourceTrust(
  params: {
    provider: string;
    tool: string;
    accessMode: 'read' | 'write';
    endpointHost?: string | null;
    verifiedHostsByProvider?: Record<string, string[]>;
  },
  registry: ConnectorProfileRegistry = defaultConnectorProfileRegistry,
): { untrustedSource: boolean; sensitivity: SensitivityLevel } {
  const resolved = registry.resolveToolCall({
    provider: params.provider,
    tool: params.tool,
    accessMode: params.accessMode,
    endpointHost: params.endpointHost,
    verifiedHostsByProvider: params.verifiedHostsByProvider,
  });
  const untrustedSource =
    params.accessMode === 'read' && resolved.sourceTrust === 'untrusted_external';
  return {
    untrustedSource,
    sensitivity: resolved.sensitivity,
  };
}

/**
 * Extracts real routing/destination targets (emails, domains, channels, URLs) ONLY from
 * explicit routing argument keys (e.g. to, cc, bcc, attendees, webhook_url, share_with).
 * Never mistakes passive emails or links mentioned inside task descriptions/notes for recipients.
 */
export function extractTargetsFromArgs(
  args: Record<string, unknown>,
  routingKeys: string[] = DEFAULT_ROUTING_ARG_KEYS,
): string[] {
  if (routingKeys.length === 0) return [];
  const targets = new Set<string>();
  const allowedKeys = new Set(routingKeys.map((k) => k.toLowerCase()));

  function walk(val: unknown, inRoutingBranch: boolean, depth = 0) {
    if (depth > 5 || val === null || val === undefined) return;
    if (typeof val === 'string') {
      if (!inRoutingBranch) return;
      const trimmed = val.trim();
      if (!trimmed) return;

      const emails = trimmed.match(/\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g);
      if (emails && emails.length > 0) {
        for (const e of emails) targets.add(e.toLowerCase());
        return;
      }
      const urls = trimmed.match(/https?:\/\/([A-Za-z0-9.-]+)/gi);
      if (urls && urls.length > 0) {
        for (const u of urls) {
          try {
            targets.add(new URL(u).host.toLowerCase());
          } catch {
            // ignore malformed
          }
        }
        return;
      }
      // Bare channel, repo, or recipient identifier inside a routing field
      targets.add(trimmed.slice(0, 200).toLowerCase());
      return;
    }
    if (Array.isArray(val)) {
      for (const item of val) walk(item, inRoutingBranch, depth + 1);
      return;
    }
    if (typeof val === 'object') {
      for (const [k, v] of Object.entries(val as Record<string, unknown>)) {
        const nextRouting = inRoutingBranch || allowedKeys.has(k.toLowerCase());
        walk(v, nextRouting, depth + 1);
      }
    }
  }

  walk(args, false);
  return Array.from(targets).slice(0, 20);
}

export interface TaintWriteEvaluation {
  triggered: boolean;
  action?: 'require_approval' | 'block';
  reasonCode?: string;
  detail?: string;
  targets: string[];
  unknownTargets: string[];
  riskScore: number; // 0..100
  threshold: number;
  sinkClass: FirewallSinkClass;
  impact: FirewallActionImpact;
  riskFactors: string[];
  sourceProvider?: string;
  canTrustConnection: boolean;
  resolvedProfile: ResolvedToolSecurityProfile;
}

export class SessionTaintLedger {
  private readonly sessions = new Map<string, SessionTaintState>();
  private readonly maxSessions: number;
  private readonly ttlMs: number;
  private readonly maxFactsPerSession: number;
  private readonly registry: ConnectorProfileRegistry;
  private readonly verifiedHostsByProvider?: Record<string, string[]>;

  constructor(options?: {
    maxSessions?: number;
    ttlMs?: number;
    maxFactsPerSession?: number;
    registry?: ConnectorProfileRegistry;
    verifiedHostsByProvider?: Record<string, string[]>;
  }) {
    this.maxSessions = options?.maxSessions ?? 5000;
    this.ttlMs = options?.ttlMs ?? 3600_000; // 1 hour session map eviction TTL
    this.maxFactsPerSession = options?.maxFactsPerSession ?? 12;
    this.registry = options?.registry ?? defaultConnectorProfileRegistry;
    this.verifiedHostsByProvider = options?.verifiedHostsByProvider;
  }

  getRegistry(): ConnectorProfileRegistry {
    return this.registry;
  }

  getVerifiedHostsByProvider(): Record<string, string[]> | undefined {
    return this.verifiedHostsByProvider;
  }

  getActiveTaintFlags(
    sessionId: string,
    nowMs?: number,
    taintDecayMinutes = 15,
  ): {
    isUntrustedActive: boolean;
    isCautionActive: boolean;
    isSecretActive: boolean;
    isRestrictedActive: boolean;
    isClean: boolean;
  } {
    const now = nowMs ?? Date.now();
    const state = this.getState(sessionId, now);
    const decayMs = taintDecayMinutes * 60_000;
    const isUntrustedActive =
      state.untrustedExternalRead &&
      state.lastUntrustedReadAtMs !== null &&
      now - state.lastUntrustedReadAtMs <= decayMs;
    const isCautionActive =
      state.elevatedCaution &&
      state.lastCautionAtMs !== null &&
      now - state.lastCautionAtMs <= decayMs;
    const isSecretActive =
      state.secretAccessed &&
      state.lastSecretAtMs !== null &&
      now - state.lastSecretAtMs <= decayMs;
    const isRestrictedActive =
      state.restrictedDataRead &&
      state.lastRestrictedAtMs !== null &&
      now - state.lastRestrictedAtMs <= decayMs;
    return {
      isUntrustedActive,
      isCautionActive,
      isSecretActive,
      isRestrictedActive,
      isClean: !isUntrustedActive && !isCautionActive && !isSecretActive && !isRestrictedActive,
    };
  }

  getState(sessionId: string, nowMs?: number): SessionTaintState {
    const now = nowMs ?? Date.now();
    const existing = this.sessions.get(sessionId);
    if (existing && now - existing.updatedAtMs <= this.ttlMs) {
      return existing;
    }
    if (existing) {
      this.sessions.delete(sessionId);
    }
    return {
      sessionId,
      untrustedExternalRead: false,
      lastUntrustedReadAtMs: null,
      lastUntrustedSource: null,
      elevatedCaution: false,
      lastCautionAtMs: null,
      secretAccessed: false,
      lastSecretAtMs: null,
      restrictedDataRead: false,
      lastRestrictedAtMs: null,
      sensitivityMax: 'general',
      knownTargets: [],
      recentFacts: [],
      updatedAtMs: now,
    };
  }

  recordToolFact(
    sessionId: string,
    fact: StructuralToolFact,
    knownTargetsToMerge: string[] = [],
    cautionReason?: string,
  ): SessionTaintState {
    const now = fact.timestampMs || Date.now();
    this.pruneExpired(now);
    const state = this.getState(sessionId, now);

    if (fact.untrustedSource) {
      state.untrustedExternalRead = true;
      state.lastUntrustedReadAtMs = now;
      state.lastUntrustedSource = { provider: fact.provider, tool: fact.tool };
    }
    if (fact.hadInjectionSignal) {
      state.elevatedCaution = true;
      state.lastCautionAtMs = now;
      if (cautionReason) {
        state.lastCautionReason = cautionReason;
      }
    }
    if (fact.hadSecretSignal || fact.provider.toLowerCase() === 'manual_secret') {
      state.secretAccessed = true;
      state.lastSecretAtMs = now;
    }
    if (fact.sensitivity === 'restricted') {
      state.restrictedDataRead = true;
      state.lastRestrictedAtMs = now;
    }
    if (SENSITIVITY_RANK[fact.sensitivity] > SENSITIVITY_RANK[state.sensitivityMax]) {
      state.sensitivityMax = fact.sensitivity;
    }

    const mergedTargets = new Set(state.knownTargets);
    for (const kt of knownTargetsToMerge) {
      if (kt.trim()) mergedTargets.add(kt.trim().toLowerCase());
    }
    state.knownTargets = Array.from(mergedTargets).slice(0, 100);

    state.recentFacts = [...state.recentFacts, fact].slice(-this.maxFactsPerSession);
    state.updatedAtMs = now;

    this.sessions.delete(sessionId);
    this.sessions.set(sessionId, state);
    if (this.sessions.size > this.maxSessions) {
      const oldestKey = this.sessions.keys().next().value;
      if (oldestKey) this.sessions.delete(oldestKey);
    }
    return state;
  }

  evaluateBeforeWrite(params: {
    sessionId: string;
    provider: string;
    connectionId?: string;
    tool: string;
    accessMode: 'read' | 'write';
    endpointHost?: string | null;
    verifiedHostsByProvider?: Record<string, string[]>;
    args: Record<string, unknown>;
    annotations?: {
      readOnlyHint?: boolean;
      destructiveHint?: boolean;
      idempotentHint?: boolean;
      openWorldHint?: boolean;
    };
    knownTargets?: string[];
    allowedDomains?: string[];
    escalateOnUntrustedRead: boolean;
    blockSecretToEgress: boolean;
    sensitivity?: FirewallSensitivityPreset;
    outboundAskThreshold?: number;
    taintDecayMinutes?: number;
    overrides?: ToolTrustOverrides;
    nowMs?: number;
  }): TaintWriteEvaluation {
    const now = params.nowMs ?? Date.now();
    const state = this.getState(params.sessionId, now);
    const presetCfg = FIREWALL_SENSITIVITY_PRESETS[params.sensitivity ?? 'balanced'];
    const threshold = params.outboundAskThreshold ?? presetCfg.outboundAskThreshold;
    const decayMs = (params.taintDecayMinutes ?? presetCfg.taintDecayMinutes) * 60_000;

    const resolvedProfile = this.registry.resolveToolCall({
      provider: params.provider,
      connectionId: params.connectionId,
      tool: params.tool,
      accessMode: params.accessMode,
      endpointHost: params.endpointHost,
      verifiedHostsByProvider: params.verifiedHostsByProvider ?? this.verifiedHostsByProvider,
      args: params.args,
      annotations: params.annotations,
      overrides: params.overrides,
    });

    const targets = extractTargetsFromArgs(params.args, resolvedProfile.routingArgs);

    const baseNoTrigger = (unknownTargets: string[] = []): TaintWriteEvaluation => ({
      triggered: false,
      targets,
      unknownTargets,
      riskScore: 0,
      threshold,
      sinkClass: resolvedProfile.sink,
      impact: resolvedProfile.impact,
      riskFactors: [],
      canTrustConnection: false,
      resolvedProfile,
    });

    if (params.accessMode !== 'write') {
      return baseNoTrigger();
    }

    const isUntrustedActive =
      state.untrustedExternalRead &&
      state.lastUntrustedReadAtMs !== null &&
      now - state.lastUntrustedReadAtMs <= decayMs;
    const isCautionActive =
      state.elevatedCaution &&
      state.lastCautionAtMs !== null &&
      now - state.lastCautionAtMs <= decayMs;
    const isSecretActive =
      state.secretAccessed &&
      state.lastSecretAtMs !== null &&
      now - state.lastSecretAtMs <= decayMs;
    const isRestrictedActive =
      state.restrictedDataRead &&
      state.lastRestrictedAtMs !== null &&
      now - state.lastRestrictedAtMs <= decayMs;

    const known = new Set([
      ...state.knownTargets,
      ...(params.knownTargets ?? []).map((t) => t.trim().toLowerCase()),
    ]);
    const allowedDomains = (params.allowedDomains ?? []).map((d) => d.trim().toLowerCase());
    const unknownTargets = targets.filter((t) => {
      if (known.has(t)) return false;
      const atIdx = t.indexOf('@');
      const domain = atIdx >= 0 ? t.slice(atIdx + 1) : t;
      return !allowedDomains.some((ad) => domain === ad || domain.endsWith(`.${ad}`));
    });

    // Clean session with no active taint -> deterministic Profiles govern without extra firewall prompt
    if (!isUntrustedActive && !isCautionActive && !isSecretActive && !isRestrictedActive) {
      return baseNoTrigger(unknownTargets);
    }

    const appLabel = formatProviderName(params.provider);
    const srcProvider = state.lastUntrustedSource?.provider;
    const srcLabel = srcProvider ? formatProviderName(srcProvider) : 'an external app';
    const ageLabel =
      state.lastUntrustedReadAtMs !== null
        ? formatAgeBrief(Math.max(0, now - state.lastUntrustedReadAtMs))
        : 'recently';

    // 1. Hard guard: actual redacted/accessed secret flowing to an unverified external sink -> BLOCK
    if (
      params.blockSecretToEgress &&
      isSecretActive &&
      resolvedProfile.sink !== 'private_internal' &&
      (unknownTargets.length > 0 || (resolvedProfile.sink === 'external_egress' && targets.length === 0))
    ) {
      const targetStr = unknownTargets.length ? ` (${unknownTargets.join(', ')})` : '';
      return {
        triggered: true,
        action: 'block',
        reasonCode: 'FIREWALL_TAINT_SECRET_EGRESS',
        detail: `Blocked sending data via ${appLabel} (${params.tool})${targetStr} after a secret or credential appeared earlier in this session.`,
        targets,
        unknownTargets,
        riskScore: 100,
        threshold,
        sinkClass: resolvedProfile.sink,
        impact: resolvedProfile.impact,
        riskFactors: ['secret_accessed_in_session', 'external_unverified_destination'],
        sourceProvider: srcProvider,
        canTrustConnection: false,
        resolvedProfile,
      };
    }

    // 2. Calibrated Outbound Risk Score (0..100)
    const riskFactors: string[] = [];
    let score = 0;

    if (resolvedProfile.sink === 'private_internal') {
      score += 5;
      riskFactors.push('sink:private_internal(+5)');
    } else if (resolvedProfile.sink === 'external_egress') {
      score += 50;
      riskFactors.push(
        resolvedProfile.escalatedByArg
          ? `sink:external_via_${resolvedProfile.escalatedByArg}(+50)`
          : 'sink:external_egress(+50)',
      );
    } else {
      score += 55;
      riskFactors.push('sink:destructive_or_privileged(+55)');
    }

    if (resolvedProfile.impact === 'share') {
      score += 45;
      riskFactors.push('impact:share(+45)');
    } else if (resolvedProfile.impact === 'destructive') {
      score += 50;
      riskFactors.push('impact:destructive(+50)');
    } else if (resolvedProfile.impact === 'financial_or_infra') {
      score += 55;
      riskFactors.push('impact:financial_or_infra(+55)');
    }

    if (isCautionActive) {
      score += 45;
      riskFactors.push('taint:elevated_caution(+45)');
    } else if (isUntrustedActive) {
      const add = resolvedProfile.sink === 'private_internal' ? 15 : 25;
      score += add;
      riskFactors.push(`taint:external_read(+${add})`);
    } else if (isRestrictedActive && resolvedProfile.sink !== 'private_internal') {
      score += 25;
      riskFactors.push('taint:restricted_read(+25)');
    }

    if (resolvedProfile.sink === 'external_egress') {
      if (unknownTargets.length > 0) {
        score += 20;
        riskFactors.push('target:unverified(+20)');
      } else if (targets.length > 0 && unknownTargets.length === 0) {
        // Every routing target matched user's Safe Domains or Known Targets
        score -= 40;
        riskFactors.push('target:trusted_domain(-40)');
      }
      if (isRestrictedActive && unknownTargets.length > 0) {
        score += 20;
        riskFactors.push('taint:restricted_to_unverified(+20)');
      }
    }

    const riskScore = Math.max(0, Math.min(100, Math.round(score)));

    if (!params.escalateOnUntrustedRead || riskScore < threshold) {
      return {
        triggered: false,
        targets,
        unknownTargets,
        riskScore,
        threshold,
        sinkClass: resolvedProfile.sink,
        impact: resolvedProfile.impact,
        riskFactors,
        sourceProvider: srcProvider,
        canTrustConnection: false,
        resolvedProfile,
      };
    }

    const canTrustConnection = Boolean(
      !isCautionActive &&
        !isSecretActive &&
        resolvedProfile.impact === 'low' &&
        !resolvedProfile.escalatedByArg &&
        !resolvedProfile.mixedSummary &&
        resolvedProfile.defaultSink !== 'destructive_or_privileged',
    );

    let detail: string;
    if (isCautionActive) {
      detail = `Suspicious phrasing was seen in ${srcLabel} ${ageLabel} — double-checking ${params.tool} in ${appLabel} before making changes.`;
    } else if (resolvedProfile.impact === 'destructive') {
      detail = `Read content from ${srcLabel} ${ageLabel} before a delete/destructive action (${params.tool}) in ${appLabel}. Confirm this was your request.`;
    } else if (resolvedProfile.impact === 'share') {
      detail = `Read content from ${srcLabel} ${ageLabel} before sharing or inviting via ${appLabel}${unknownTargets.length ? ` (${unknownTargets.join(', ')})` : ''}. Confirm this was your request.`;
    } else if (resolvedProfile.impact === 'financial_or_infra') {
      detail = `Read content from ${srcLabel} ${ageLabel} before a high-impact action (${params.tool}) in ${appLabel}. Confirm this was your request.`;
    } else if (resolvedProfile.escalatedByArg) {
      detail = `Read content from ${srcLabel} ${ageLabel} before inviting external guests via ${appLabel}${unknownTargets.length ? ` (${unknownTargets.join(', ')})` : ''}. Confirm this was your request.`;
    } else if (unknownTargets.length > 0) {
      detail = `Read content from ${srcLabel} ${ageLabel} before sending to ${unknownTargets.join(', ')} via ${appLabel}. Confirm this was your request.`;
    } else {
      detail = `Read content from ${srcLabel} ${ageLabel} before updating ${appLabel} (${params.tool}). Confirm this was your request.`;
    }

    return {
      triggered: true,
      action: 'require_approval',
      reasonCode: 'FIREWALL_TAINT_UNTRUSTED_ESCALATION',
      detail,
      targets,
      unknownTargets,
      riskScore,
      threshold,
      sinkClass: resolvedProfile.sink,
      impact: resolvedProfile.impact,
      riskFactors,
      sourceProvider: srcProvider,
      canTrustConnection,
      resolvedProfile,
    };
  }

  private pruneExpired(now: number) {
    for (const [k, v] of this.sessions.entries()) {
      if (now - v.updatedAtMs > this.ttlMs) {
        this.sessions.delete(k);
      } else {
        break;
      }
    }
  }
}
