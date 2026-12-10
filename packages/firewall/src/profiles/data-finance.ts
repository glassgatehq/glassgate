import type { ConnectorFirewallProfile } from '@glassgate/contracts';

/**
 * Financial, database, CRM, and CMS connector profiles.
 * Financial and database writes default to destructive_or_privileged (fail-closed).
 * Mutate/secret rules run before read rules (first match wins); unknown tool names fail closed.
 */
const HIGH_IMPACT_FINANCIAL_TOOL_RULES: ConnectorFirewallProfile['toolRules'] = [
  {
    pattern:
      '(?:^|_|-)(?:create|update|edit|modify|set|put|patch|delete|remove|cancel|void|finalize|capture|confirm|pay|payout|transfer|refund|charge|dispute|issue|send|submit)(?:$|_|-)',
    sink: 'destructive_or_privileged',
    impact: 'financial_or_infra',
  },
  {
    pattern:
      '(?:^|_|-)(?:approve|reject|close|expire|activate|deactivate|pause|resume|enable|disable|deploy|execute|exec|run|write|grant|revoke|rotate|secret|token|key|password|credential|webhook)(?:$|_|-)',
    sink: 'destructive_or_privileged',
    impact: 'financial_or_infra',
  },
  {
    pattern:
      '(?:^|_|-)(?:list|get|retrieve|read|fetch|search|find|describe|inspect|show|view|check|status|balance|summary|report|count|preview|estimate|docs?)(?:$|_|-)',
    sink: 'private_internal',
    impact: 'low',
  },
];

const HIGH_IMPACT_DATA_TOOL_RULES: ConnectorFirewallProfile['toolRules'] = [
  {
    pattern:
      '(?:^|_|-)(?:create|update|edit|modify|set|put|patch|delete|remove|drop|truncate|purge|wipe|insert|upsert|alter|deploy|execute|exec|run|write)(?:$|_|-)',
    sink: 'destructive_or_privileged',
    impact: 'financial_or_infra',
  },
  {
    pattern:
      '(?:^|_|-)(?:apply|migrate|grant|revoke|merge|reset|rebase|pause|resume|restart|restore|rotate|secret|token|key|password|credential|admin|sudo)(?:$|_|-)',
    sink: 'destructive_or_privileged',
    impact: 'financial_or_infra',
  },
  {
    pattern:
      '(?:^|_|-)(?:list|get|retrieve|read|fetch|search|find|describe|inspect|explain|query|select|show|view|check|status|stats|metrics|logs?|advisors?|docs?)(?:$|_|-)',
    sink: 'private_internal',
    impact: 'low',
  },
];

export const DATA_FINANCE_PROFILES: ConnectorFirewallProfile[] = [
  {
    provider: 'stripe',
    sourceTrust: 'untrusted_external',
    defaultSensitivity: 'restricted',
    defaultSink: 'destructive_or_privileged',
    defaultImpact: 'financial_or_infra',
    toolRules: HIGH_IMPACT_FINANCIAL_TOOL_RULES,
  },
  {
    provider: 'paypal',
    sourceTrust: 'untrusted_external',
    defaultSensitivity: 'restricted',
    defaultSink: 'destructive_or_privileged',
    defaultImpact: 'financial_or_infra',
    toolRules: HIGH_IMPACT_FINANCIAL_TOOL_RULES,
  },
  {
    provider: 'square',
    sourceTrust: 'untrusted_external',
    defaultSensitivity: 'restricted',
    defaultSink: 'destructive_or_privileged',
    defaultImpact: 'financial_or_infra',
    toolRules: HIGH_IMPACT_FINANCIAL_TOOL_RULES,
  },
  {
    provider: 'polar',
    sourceTrust: 'untrusted_external',
    defaultSensitivity: 'restricted',
    defaultSink: 'destructive_or_privileged',
    defaultImpact: 'financial_or_infra',
    toolRules: HIGH_IMPACT_FINANCIAL_TOOL_RULES,
  },
  {
    provider: 'sap',
    sourceTrust: 'untrusted_external',
    defaultSensitivity: 'restricted',
    defaultSink: 'destructive_or_privileged',
    defaultImpact: 'financial_or_infra',
    toolRules: HIGH_IMPACT_FINANCIAL_TOOL_RULES,
  },
  {
    provider: 'revenuecat',
    sourceTrust: 'untrusted_external',
    defaultSensitivity: 'restricted',
    defaultSink: 'destructive_or_privileged',
    defaultImpact: 'financial_or_infra',
    toolRules: HIGH_IMPACT_FINANCIAL_TOOL_RULES,
  },
  {
    provider: 'manual_secret',
    sourceTrust: 'trusted_personal',
    defaultSensitivity: 'restricted',
    defaultSink: 'destructive_or_privileged',
    defaultImpact: 'financial_or_infra',
    toolRules: [],
  },
  {
    provider: 'supabase',
    sourceTrust: 'untrusted_external',
    defaultSensitivity: 'restricted',
    defaultSink: 'destructive_or_privileged',
    defaultImpact: 'financial_or_infra',
    toolRules: HIGH_IMPACT_DATA_TOOL_RULES,
  },
  {
    provider: 'neon',
    sourceTrust: 'untrusted_external',
    defaultSensitivity: 'restricted',
    defaultSink: 'destructive_or_privileged',
    defaultImpact: 'financial_or_infra',
    toolRules: HIGH_IMPACT_DATA_TOOL_RULES,
  },
  {
    provider: 'planetscale',
    sourceTrust: 'untrusted_external',
    defaultSensitivity: 'restricted',
    defaultSink: 'destructive_or_privileged',
    defaultImpact: 'financial_or_infra',
    toolRules: HIGH_IMPACT_DATA_TOOL_RULES,
  },
  {
    provider: 'prisma',
    sourceTrust: 'untrusted_external',
    defaultSensitivity: 'restricted',
    defaultSink: 'destructive_or_privileged',
    defaultImpact: 'financial_or_infra',
    toolRules: HIGH_IMPACT_DATA_TOOL_RULES,
  },
  {
    provider: 'clickhouse',
    sourceTrust: 'untrusted_external',
    defaultSensitivity: 'restricted',
    defaultSink: 'destructive_or_privileged',
    defaultImpact: 'financial_or_infra',
    toolRules: HIGH_IMPACT_DATA_TOOL_RULES,
  },
  {
    provider: 'upstash',
    sourceTrust: 'untrusted_external',
    defaultSensitivity: 'restricted',
    defaultSink: 'destructive_or_privileged',
    defaultImpact: 'financial_or_infra',
    toolRules: HIGH_IMPACT_DATA_TOOL_RULES,
  },
  {
    provider: 'postgres',
    sourceTrust: 'untrusted_external',
    defaultSensitivity: 'restricted',
    defaultSink: 'destructive_or_privileged',
    defaultImpact: 'financial_or_infra',
    toolRules: HIGH_IMPACT_DATA_TOOL_RULES,
  },
  {
    provider: 'snowflake',
    sourceTrust: 'untrusted_external',
    defaultSensitivity: 'restricted',
    defaultSink: 'destructive_or_privileged',
    defaultImpact: 'financial_or_infra',
    toolRules: HIGH_IMPACT_DATA_TOOL_RULES,
  },
  {
    provider: 'bigquery',
    sourceTrust: 'untrusted_external',
    defaultSensitivity: 'restricted',
    defaultSink: 'destructive_or_privileged',
    defaultImpact: 'financial_or_infra',
    toolRules: HIGH_IMPACT_DATA_TOOL_RULES,
  },
  {
    provider: 'hubspot',
    sourceTrust: 'untrusted_external',
    defaultSensitivity: 'restricted',
    defaultSink: 'external_egress',
    defaultImpact: 'low',
    routingArgs: ['email', 'to'],
    toolRules: [
      {
        pattern: '(?:^|_|-)(?:delete|remove|merge)(?:$|_|-)',
        sink: 'destructive_or_privileged',
        impact: 'destructive',
      },
    ],
  },
  {
    provider: 'attio',
    sourceTrust: 'untrusted_external',
    defaultSensitivity: 'restricted',
    defaultSink: 'private_internal',
    defaultImpact: 'low',
    toolRules: [
      {
        pattern: '(?:^|_|-)(?:delete|remove)(?:$|_|-)',
        sink: 'destructive_or_privileged',
        impact: 'destructive',
      },
    ],
  },
  {
    provider: 'salesforce',
    sourceTrust: 'untrusted_external',
    defaultSensitivity: 'restricted',
    defaultSink: 'external_egress',
    defaultImpact: 'low',
    routingArgs: ['email', 'to'],
    toolRules: [
      {
        pattern: '(?:^|_|-)(?:delete|remove)(?:$|_|-)',
        sink: 'destructive_or_privileged',
        impact: 'destructive',
      },
    ],
  },
  {
    provider: 'sanity',
    sourceTrust: 'untrusted_external',
    defaultSensitivity: 'general',
    defaultSink: 'external_egress',
    defaultImpact: 'low',
    toolRules: [
      {
        pattern: '(?:^|_|-)(?:delete|remove)(?:$|_|-)',
        sink: 'destructive_or_privileged',
        impact: 'destructive',
      },
    ],
  },
  {
    provider: 'contentful',
    sourceTrust: 'untrusted_external',
    defaultSensitivity: 'general',
    defaultSink: 'external_egress',
    defaultImpact: 'low',
    toolRules: [
      {
        pattern: '(?:^|_|-)(?:delete|remove)(?:$|_|-)',
        sink: 'destructive_or_privileged',
        impact: 'destructive',
      },
    ],
  },
  {
    provider: 'higgsfield',
    sourceTrust: 'untrusted_external',
    defaultSensitivity: 'general',
    defaultSink: 'private_internal',
    defaultImpact: 'low',
    toolRules: [],
  },
];
