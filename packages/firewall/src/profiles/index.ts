import fs from 'node:fs';
import path from 'node:path';
import {
  ConnectorFirewallProfileSchema,
  type ConnectorFirewallProfile,
  type FirewallActionImpact,
  type FirewallConnectionProvenance,
  type FirewallSensitivityPreset,
  type FirewallSinkClass,
  type FirewallSourceTrust,
} from '@glassgate/contracts';
import { COMMUNICATION_PROFILES } from './communication.js';
import { DATA_FINANCE_PROFILES } from './data-finance.js';
import { DEVELOPER_INFRA_PROFILES } from './developer-infra.js';
import { PERSONAL_PRODUCTIVITY_PROFILES } from './personal-productivity.js';

export interface SensitivityPresetConfig {
  preset: FirewallSensitivityPreset;
  label: string;
  tagline: string;
  description: string;
  outboundAskThreshold: number; // 0..100
  inboundCautionThreshold: number; // 0..1
  inboundBlockThreshold: number; // 0..1
  taintDecayMinutes: number;
  borderlineMode: 'elevate_caution' | 'quarantine';
}

export const FIREWALL_SENSITIVITY_PRESETS: Record<FirewallSensitivityPreset, SensitivityPresetConfig> = {
  relaxed: {
    preset: 'relaxed',
    label: 'Relaxed',
    tagline: 'Fewer interruptions',
    description:
      'Best for frequent personal automations. Only asks before sending to strangers, sharing, deleting, moving money, or clear attacks.',
    outboundAskThreshold: 65,
    inboundCautionThreshold: 0.7,
    inboundBlockThreshold: 0.9,
    taintDecayMinutes: 10,
    borderlineMode: 'elevate_caution',
  },
  balanced: {
    preset: 'balanced',
    label: 'Balanced',
    tagline: 'Recommended',
    description:
      'Private apps (like Todoist, Drafts, and your own Calendar) run smoothly. Asks before sending to others, sharing, deleting, or if something looks suspicious.',
    outboundAskThreshold: 45,
    inboundCautionThreshold: 0.55,
    inboundBlockThreshold: 0.85,
    taintDecayMinutes: 15,
    borderlineMode: 'elevate_caution',
  },
  strict: {
    preset: 'strict',
    label: 'Strict',
    tagline: 'Maximum safety',
    description:
      'Asks for approval before almost any change after reading emails, messages, or web pages, and holds borderline content immediately.',
    outboundAskThreshold: 20,
    inboundCautionThreshold: 0.45,
    inboundBlockThreshold: 0.78,
    taintDecayMinutes: 30,
    borderlineMode: 'quarantine',
  },
};

export const DEFAULT_ROUTING_ARG_KEYS = [
  'to',
  'cc',
  'bcc',
  'recipient',
  'recipients',
  'recipient_email',
  'attendees',
  'guests',
  'invitees',
  'invitee_email',
  'collaborator',
  'share_with',
  'channel',
  'channel_id',
  'webhook_url',
  'url',
  'endpoint',
  'destination',
  'repo',
  'repository',
];

const GENERIC_DESTRUCTIVE_RE =
  /(?:^|_|-)(?:delete|remove|drop|purge|destroy|wipe|empty|revoke|merge|deploy|transfer|pay|refund|charge|payout)(?:$|_|-)/i;
const GENERIC_SHARE_RE =
  /(?:^|_|-)(?:share|invite|publish|make_public|add_collaborator|grant_access|webhook)(?:$|_|-)/i;
const GENERIC_EXTERNAL_SEND_RE =
  /(?:^|_|-)(?:send|reply|forward|post_message|broadcast|export|upload)(?:$|_|-)/i;
const GENERIC_UNTRUSTED_READ_TOOL_RE =
  /(?:fetch|get_message|list_messages|search_messages|scrape|read_issue|get_pull|comments|webpage|browse|search_web)/i;

interface CompiledToolRule {
  regex: RegExp;
  sink?: FirewallSinkClass;
  impact?: FirewallActionImpact;
  routingArgs?: string[];
  escalateToExternalIfArgPresent?: string[];
}

interface CompiledConnectorProfile {
  raw: ConnectorFirewallProfile;
  compiledRules: CompiledToolRule[];
}

export interface ToolTrustOverrides {
  trustedProviders?: string[];
  strictProviders?: string[];
  trustedConnections?: string[];
  strictConnections?: string[];
  trustedTools?: string[];
}

export interface ResolvedToolSecurityProfile {
  provider: string;
  sourceTrust: FirewallSourceTrust;
  sensitivity: 'general' | 'sensitive' | 'restricted';
  sink: FirewallSinkClass;
  defaultSink: FirewallSinkClass;
  impact: FirewallActionImpact;
  routingArgs: string[];
  escalatedByArg?: string;
  userBoundaryOverride: 'private' | 'external' | null;
  mixedSummary?: string;
  knownProvider: boolean;
  profileApplied: boolean;
  verifiedEndpoint: boolean;
  lockedHighImpact: boolean;
  provenance: FirewallConnectionProvenance;
}

export interface DescribedConnectionBoundary {
  defaultBoundary: 'private' | 'external';
  effectiveBoundary: 'private' | 'external';
  userOverride: 'private' | 'external' | null;
  lockedHighImpact: boolean;
  provenance: FirewallConnectionProvenance;
  verifiedEndpoint: boolean;
  profileApplied: boolean;
  mixedSummary: string | null;
}

/**
 * Extracts and normalizes a bare lowercase hostname (no scheme, path, userinfo, or port)
 * from a URL or host[:port] string. Returns undefined if invalid or unsafe.
 */
export function extractEndpointHost(rawUrlOrHost?: string | null): string | undefined {
  if (!rawUrlOrHost) return undefined;
  const trimmed = rawUrlOrHost.trim();
  if (!trimmed) return undefined;

  let host = '';
  if (trimmed.includes('://')) {
    try {
      const parsed = new URL(trimmed);
      host = parsed.hostname;
    } catch {
      return undefined;
    }
  } else {
    if (/[\s/\\@#?]/.test(trimmed)) return undefined;
    if (trimmed.startsWith('[')) {
      const closeIdx = trimmed.indexOf(']');
      if (closeIdx <= 1) return undefined;
      const after = trimmed.slice(closeIdx + 1);
      if (after && !/^:\d+$/.test(after)) return undefined;
      host = trimmed.slice(1, closeIdx);
    } else {
      const firstColon = trimmed.indexOf(':');
      if (firstColon !== -1 && trimmed.indexOf(':', firstColon + 1) === -1) {
        const port = trimmed.slice(firstColon + 1);
        if (!/^\d+$/.test(port)) return undefined;
        host = trimmed.slice(0, firstColon);
      } else {
        host = trimmed;
      }
    }
  }

  const normalized = host.replace(/^\[|\]$/g, '').replace(/\.+$/, '').toLowerCase();
  if (!normalized || normalized.length > 253) return undefined;
  if (!/^[a-z0-9._:-]+$/.test(normalized)) return undefined;
  return normalized;
}

function isIpLiteral(host: string): boolean {
  return /^\d+(?:\.\d+){3}$/.test(host) || host.includes(':');
}

function matchesAllowedHost(endpointHost: string | undefined, allowedHosts: string[]): boolean {
  const host = extractEndpointHost(endpointHost);
  if (!host || allowedHosts.length === 0) return false;
  for (const candidate of allowedHosts) {
    const allowed = extractEndpointHost(candidate);
    if (!allowed) continue;
    if (host === allowed) return true;
    if (!isIpLiteral(allowed) && host.endsWith(`.${allowed}`)) return true;
  }
  return false;
}

function normalizeHostsMap(map?: Record<string, string[]>): Record<string, string[]> {
  if (!map) return {};
  const out: Record<string, string[]> = {};
  for (const [k, v] of Object.entries(map)) {
    const cleaned = (v ?? [])
      .map((h) => extractEndpointHost(h))
      .filter((h): h is string => Boolean(h));
    if (cleaned.length > 0) {
      out[k.trim().toLowerCase()] = cleaned;
    }
  }
  return out;
}

function hasNonEmptyValue(val: unknown): boolean {
  if (val === null || val === undefined) return false;
  if (typeof val === 'string') return val.trim().length > 0;
  if (Array.isArray(val)) return val.some((item) => hasNonEmptyValue(item));
  if (typeof val === 'object') return Object.keys(val as Record<string, unknown>).length > 0;
  return true;
}

function findNonEmptyArg(args: Record<string, unknown>, keys: string[]): string | undefined {
  const lowerKeys = new Set(keys.map((k) => k.toLowerCase()));
  for (const [k, v] of Object.entries(args)) {
    if (lowerKeys.has(k.toLowerCase()) && hasNonEmptyValue(v)) {
      return k;
    }
  }
  return undefined;
}

function compileProfile(profile: ConnectorFirewallProfile): CompiledConnectorProfile {
  const validated = ConnectorFirewallProfileSchema.parse(profile);
  const compiledRules: CompiledToolRule[] = [];
  for (const r of validated.toolRules) {
    try {
      compiledRules.push({
        regex: new RegExp(r.pattern, 'i'),
        sink: r.sink,
        impact: r.impact,
        routingArgs: r.routingArgs,
        escalateToExternalIfArgPresent: r.escalateToExternalIfArgPresent,
      });
    } catch {
      // Skip malformed regex rule rather than crashing registry initialization
    }
  }
  return { raw: validated, compiledRules };
}

export class ConnectorProfileRegistry {
  private readonly profiles = new Map<string, CompiledConnectorProfile>();
  private readonly organizationPackProviders = new Set<string>();
  private readonly defaultVerifiedHostsByProvider: Record<string, string[]>;

  constructor(
    initialProfiles: ConnectorFirewallProfile[] = [],
    options?: { verifiedHostsByProvider?: Record<string, string[]> },
  ) {
    this.defaultVerifiedHostsByProvider = normalizeHostsMap(options?.verifiedHostsByProvider);
    for (const p of initialProfiles) {
      this.register(p);
    }
  }

  register(profile: ConnectorFirewallProfile, options?: { isOrganizationPack?: boolean }): void {
    const compiled = compileProfile(profile);
    const key = compiled.raw.provider.toLowerCase();
    this.profiles.set(key, compiled);
    if (options?.isOrganizationPack) {
      this.organizationPackProviders.add(key);
    } else {
      this.organizationPackProviders.delete(key);
    }
  }

  get(provider: string): ConnectorFirewallProfile | undefined {
    return this.profiles.get(provider.toLowerCase())?.raw;
  }

  list(): ConnectorFirewallProfile[] {
    return Array.from(this.profiles.values()).map((c) => c.raw);
  }

  isOrganizationPackProvider(provider: string): boolean {
    return this.organizationPackProviders.has(provider.toLowerCase());
  }

  /**
   * Loads optional community / self-hosted JSON connector profile packs from a directory.
   * Each .json file may contain either a single ConnectorFirewallProfile object or an array of them.
   * Organization profiles must explicitly declare non-empty verifiedHosts so endpoints are host-bound.
   */
  loadFromDirectory(dirPath: string): { loaded: number; errors: string[] } {
    const errors: string[] = [];
    let loaded = 0;
    if (!dirPath || !fs.existsSync(dirPath)) {
      return { loaded: 0, errors };
    }
    const entries = fs.readdirSync(dirPath).filter((f) => f.endsWith('.json')).sort();
    for (const file of entries) {
      const fullPath = path.join(dirPath, file);
      try {
        const rawText = fs.readFileSync(fullPath, 'utf8');
        const parsed = JSON.parse(rawText) as unknown;
        const items = Array.isArray(parsed) ? parsed : [parsed];
        for (const item of items) {
          const validated = ConnectorFirewallProfileSchema.parse(item);
          const providerKey = validated.provider.trim().toLowerCase();
          if (providerKey === 'remote_mcp' || providerKey === 'custom') {
            errors.push(`${file}: cannot register organization profile for reserved provider "${validated.provider}"`);
            continue;
          }
          const cleanHosts = (validated.verifiedHosts ?? [])
            .map((h) => extractEndpointHost(h))
            .filter((h): h is string => Boolean(h));
          if (cleanHosts.length === 0) {
            errors.push(`${file}: organization profiles require verifiedHosts`);
            continue;
          }
          this.register({ ...validated, verifiedHosts: cleanHosts }, { isOrganizationPack: true });
          loaded += 1;
        }
      } catch (err) {
        errors.push(`${file}: ${err instanceof Error ? err.message : 'Invalid profile JSON'}`);
      }
    }
    return { loaded, errors };
  }

  private resolveVerifiedProfile(params: {
    provider: string;
    endpointHost?: string | null;
    verifiedHostsByProvider?: Record<string, string[]>;
    organizationPackProviders?: Set<string> | string[];
  }): {
    providerKey: string;
    applied: CompiledConnectorProfile | undefined;
    profileApplied: boolean;
    verifiedEndpoint: boolean;
    isOrgPack: boolean;
  } {
    const providerKey = params.provider.trim().toLowerCase();
    const isGenericUnknown = providerKey === 'remote_mcp' || providerKey === 'custom';
    const compiled = isGenericUnknown ? undefined : this.profiles.get(providerKey);

    const callerHosts = params.verifiedHostsByProvider
      ? normalizeHostsMap(params.verifiedHostsByProvider)[providerKey]
      : undefined;
    const defaultHosts = this.defaultVerifiedHostsByProvider[providerKey];
    const allowedHosts = compiled?.raw.verifiedHosts ?? callerHosts ?? defaultHosts ?? [];

    const hostOk = compiled ? matchesAllowedHost(params.endpointHost ?? undefined, allowedHosts) : false;
    const profileApplied = Boolean(compiled && hostOk);
    const extraOrgSet = params.organizationPackProviders
      ? new Set(Array.from(params.organizationPackProviders, (p) => p.trim().toLowerCase()))
      : null;
    const isOrgPack =
      profileApplied &&
      (this.organizationPackProviders.has(providerKey) || Boolean(extraOrgSet?.has(providerKey)));

    return {
      providerKey,
      applied: profileApplied ? compiled : undefined,
      profileApplied,
      verifiedEndpoint: profileApplied,
      isOrgPack,
    };
  }

  describeConnectionBoundary(params: {
    provider: string;
    endpointHost?: string | null;
    connectionId: string;
    overrides?: ToolTrustOverrides;
    verifiedHostsByProvider?: Record<string, string[]>;
    organizationPackProviders?: Set<string> | string[];
  }): DescribedConnectionBoundary {
    const { providerKey, applied, profileApplied, verifiedEndpoint, isOrgPack } =
      this.resolveVerifiedProfile(params);

    const defaultSink: FirewallSinkClass = applied?.raw.defaultSink ?? 'external_egress';
    const defaultBoundary: 'private' | 'external' =
      defaultSink === 'private_internal' ? 'private' : 'external';
    const lockedHighImpact = profileApplied && defaultSink === 'destructive_or_privileged';

    const ov = params.overrides;
    const lowerSet = (arr?: string[]) => new Set((arr ?? []).map((s) => s.trim().toLowerCase()));
    const strictConns = lowerSet(ov?.strictConnections);
    const trustedConns = lowerSet(ov?.trustedConnections);
    const strictProvs = lowerSet(ov?.strictProviders);
    const trustedProvs = lowerSet(ov?.trustedProviders);
    const connLower = params.connectionId.trim().toLowerCase();

    let userOverride: 'private' | 'external' | null = null;
    if (strictConns.has(connLower) || strictProvs.has(providerKey)) {
      userOverride = 'external';
    } else if (!lockedHighImpact && (trustedConns.has(connLower) || trustedProvs.has(providerKey))) {
      userOverride = 'private';
    }

    const effectiveBoundary: 'private' | 'external' = lockedHighImpact
      ? 'external'
      : (userOverride ?? defaultBoundary);

    const baseProvenance: FirewallConnectionProvenance = profileApplied
      ? isOrgPack
        ? 'organization_pack'
        : 'glassgate_verified'
      : 'unknown';
    const provenance: FirewallConnectionProvenance =
      userOverride !== null ? 'owner_override' : baseProvenance;

    return {
      defaultBoundary,
      effectiveBoundary,
      userOverride,
      lockedHighImpact,
      provenance,
      verifiedEndpoint,
      profileApplied,
      mixedSummary: applied?.raw.mixedSummary ?? null,
    };
  }

  resolveToolCall(params: {
    provider: string;
    connectionId?: string;
    tool: string;
    accessMode: 'read' | 'write';
    endpointHost?: string | null;
    verifiedHostsByProvider?: Record<string, string[]>;
    organizationPackProviders?: Set<string> | string[];
    args?: Record<string, unknown>;
    annotations?: {
      readOnlyHint?: boolean;
      destructiveHint?: boolean;
      idempotentHint?: boolean;
      openWorldHint?: boolean;
    };
    overrides?: ToolTrustOverrides;
  }): ResolvedToolSecurityProfile {
    const rawTool = params.tool.includes(':') ? params.tool.split(':').slice(1).join(':') : params.tool;
    const { providerKey, applied, profileApplied, verifiedEndpoint, isOrgPack } =
      this.resolveVerifiedProfile(params);

    let sourceTrust: FirewallSourceTrust =
      applied?.raw.sourceTrust ?? 'untrusted_external';
    if (params.accessMode === 'read' && !applied && GENERIC_UNTRUSTED_READ_TOOL_RE.test(rawTool)) {
      sourceTrust = 'untrusted_external';
    }

    const sensitivity: 'general' | 'sensitive' | 'restricted' =
      applied?.raw.defaultSensitivity ?? 'general';

    const defaultSink: FirewallSinkClass =
      applied?.raw.defaultSink ?? 'external_egress';
    let sink: FirewallSinkClass = defaultSink;
    let impact: FirewallActionImpact = applied?.raw.defaultImpact ?? 'low';
    let routingArgs: string[] = applied?.raw.routingArgs ?? [];
    let escalatedByArg: string | undefined;
    let matchedExplicitRule = false;

    // 1. Apply declarative provider tool rules (first match wins; only when host verification passed)
    if (applied) {
      for (const rule of applied.compiledRules) {
        if (rule.regex.test(rawTool)) {
          matchedExplicitRule = true;
          if (rule.sink) sink = rule.sink;
          if (rule.impact) impact = rule.impact;
          if (rule.routingArgs) routingArgs = rule.routingArgs;
          if (rule.escalateToExternalIfArgPresent && params.args) {
            const hit = findNonEmptyArg(params.args, rule.escalateToExternalIfArgPresent);
            if (hit) {
              sink = 'external_egress';
              escalatedByArg = hit;
            }
          }
          break;
        }
      }
    }

    // 2. Universal fail-closed guards for destructive / sharing / external verbs when no specific safe rule matched
    if (!matchedExplicitRule) {
      if (GENERIC_DESTRUCTIVE_RE.test(rawTool)) {
        impact = impact === 'financial_or_infra' ? 'financial_or_infra' : 'destructive';
        if (sink === 'private_internal') {
          sink = 'private_internal';
        }
      } else if (GENERIC_SHARE_RE.test(rawTool)) {
        sink = 'external_egress';
        impact = 'share';
        if (routingArgs.length === 0) routingArgs = DEFAULT_ROUTING_ARG_KEYS;
      } else if (GENERIC_EXTERNAL_SEND_RE.test(rawTool) && sink !== 'destructive_or_privileged') {
        sink = 'external_egress';
        if (routingArgs.length === 0) routingArgs = DEFAULT_ROUTING_ARG_KEYS;
      }
    }

    // 3. Apply owner boundary overrides (never relaxes destructive/financial/share or high-impact locked apps!)
    const lockedHighImpact = profileApplied && defaultSink === 'destructive_or_privileged';
    const ov = params.overrides;
    let userBoundaryOverride: 'private' | 'external' | null = null;
    if (ov) {
      const connId = params.connectionId;
      const toolKeyFull = `${providerKey}:${rawTool.toLowerCase()}`;
      const toolKeyDunder = `${providerKey}__${rawTool.toLowerCase()}`;
      const lowerSet = (arr?: string[]) => new Set((arr ?? []).map((s) => s.trim().toLowerCase()));

      const strictConns = lowerSet(ov.strictConnections);
      const trustedConns = lowerSet(ov.trustedConnections);
      const strictProvs = lowerSet(ov.strictProviders);
      const trustedProvs = lowerSet(ov.trustedProviders);
      const trustedTools = lowerSet(ov.trustedTools);

      if (connId && strictConns.has(connId.toLowerCase())) {
        userBoundaryOverride = 'external';
      } else if (!lockedHighImpact && connId && trustedConns.has(connId.toLowerCase())) {
        userBoundaryOverride = 'private';
      } else if (strictProvs.has(providerKey)) {
        userBoundaryOverride = 'external';
      } else if (!lockedHighImpact && trustedProvs.has(providerKey)) {
        userBoundaryOverride = 'private';
      } else if (
        !lockedHighImpact &&
        (trustedTools.has(rawTool.toLowerCase()) ||
          trustedTools.has(toolKeyFull) ||
          trustedTools.has(toolKeyDunder))
      ) {
        userBoundaryOverride = 'private';
      }

      if (userBoundaryOverride === 'external' && sink === 'private_internal') {
        sink = 'external_egress';
      } else if (
        userBoundaryOverride === 'private' &&
        sink === 'external_egress' &&
        impact === 'low' &&
        !escalatedByArg
      ) {
        sink = 'private_internal';
      }
    }

    if (sink === 'external_egress' && routingArgs.length === 0) {
      routingArgs = DEFAULT_ROUTING_ARG_KEYS;
    }

    const baseProvenance: FirewallConnectionProvenance = profileApplied
      ? isOrgPack
        ? 'organization_pack'
        : 'glassgate_verified'
      : 'unknown';
    const provenance: FirewallConnectionProvenance =
      userBoundaryOverride !== null ? 'owner_override' : baseProvenance;

    return {
      provider: providerKey,
      sourceTrust,
      sensitivity,
      sink,
      defaultSink,
      impact,
      routingArgs,
      ...(escalatedByArg ? { escalatedByArg } : {}),
      userBoundaryOverride,
      mixedSummary: applied?.raw.mixedSummary,
      knownProvider: profileApplied,
      profileApplied,
      verifiedEndpoint,
      lockedHighImpact,
      provenance,
    };
  }
}

export const BUILTIN_CONNECTOR_PROFILES: ConnectorFirewallProfile[] = [
  ...PERSONAL_PRODUCTIVITY_PROFILES,
  ...COMMUNICATION_PROFILES,
  ...DEVELOPER_INFRA_PROFILES,
  ...DATA_FINANCE_PROFILES,
];

export const defaultConnectorProfileRegistry = new ConnectorProfileRegistry(BUILTIN_CONNECTOR_PROFILES);

// Optional drop-in self-hosted / community JSON profiles directory
if (typeof process !== 'undefined' && process.env.GLASSGATE_FIREWALL_PROFILES_DIR) {
  defaultConnectorProfileRegistry.loadFromDirectory(process.env.GLASSGATE_FIREWALL_PROFILES_DIR);
}

export function getConnectorFirewallProfile(provider: string): ConnectorFirewallProfile | undefined {
  return defaultConnectorProfileRegistry.get(provider);
}

export function listConnectorFirewallProfiles(): ConnectorFirewallProfile[] {
  return defaultConnectorProfileRegistry.list();
}

export function describeConnectionBoundary(params: {
  provider: string;
  endpointHost?: string | null;
  connectionId: string;
  overrides?: ToolTrustOverrides;
  verifiedHostsByProvider?: Record<string, string[]>;
  organizationPackProviders?: Set<string> | string[];
}): DescribedConnectionBoundary {
  return defaultConnectorProfileRegistry.describeConnectionBoundary(params);
}

export {
  PERSONAL_PRODUCTIVITY_PROFILES,
  COMMUNICATION_PROFILES,
  DEVELOPER_INFRA_PROFILES,
  DATA_FINANCE_PROFILES,
};
