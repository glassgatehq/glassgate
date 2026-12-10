import type { ConnectorFirewallProfile } from '@glassgate/contracts';

/**
 * Email, messaging, publishing, and external communication connector profiles.
 * Mixed apps like Gmail/Outlook split safe private actions (drafts, labels) from external sends.
 */
const EMAIL_ROUTING_ARGS = ['to', 'cc', 'bcc', 'recipient', 'recipients', 'recipient_email', 'email'];

const MAILBOX_TOOL_RULES: ConnectorFirewallProfile['toolRules'] = [
  {
    pattern: 'send[_-]?draft',
    sink: 'external_egress',
    impact: 'low',
    routingArgs: EMAIL_ROUTING_ARGS,
  },
  {
    pattern: '(?:^|_|-)(?:create|update|save|edit)[_-]?draft(?:s)?(?:$|_|-)',
    sink: 'private_internal',
    impact: 'low',
  },
  {
    pattern: '(?:^|_|-)(?:add[_-]label|remove[_-]label|modify[_-]labels|mark[_-]read|mark[_-]unread|star|unstar|archive|move[_-]to[_-]folder)(?:$|_|-)',
    sink: 'private_internal',
    impact: 'low',
  },
  {
    pattern: '(?:^|_|-)(?:send|reply|forward)(?:$|_|-)',
    sink: 'external_egress',
    impact: 'low',
    routingArgs: EMAIL_ROUTING_ARGS,
  },
  {
    pattern: '(?:^|_|-)(?:delete|trash|purge|empty)(?:$|_|-)',
    sink: 'private_internal',
    impact: 'destructive',
  },
];

export const COMMUNICATION_PROFILES: ConnectorFirewallProfile[] = [
  {
    provider: 'gmail',
    sourceTrust: 'untrusted_external',
    defaultSensitivity: 'sensitive',
    defaultSink: 'external_egress',
    defaultImpact: 'low',
    mixedSummary: 'Drafts & labels stay private · Sending asks first',
    routingArgs: EMAIL_ROUTING_ARGS,
    toolRules: MAILBOX_TOOL_RULES,
  },
  {
    provider: 'outlook',
    sourceTrust: 'untrusted_external',
    defaultSensitivity: 'sensitive',
    defaultSink: 'external_egress',
    defaultImpact: 'low',
    mixedSummary: 'Drafts & folders stay private · Sending asks first',
    routingArgs: EMAIL_ROUTING_ARGS,
    toolRules: MAILBOX_TOOL_RULES,
  },
  {
    provider: 'resend',
    sourceTrust: 'untrusted_external',
    defaultSensitivity: 'sensitive',
    defaultSink: 'external_egress',
    defaultImpact: 'low',
    routingArgs: EMAIL_ROUTING_ARGS,
    toolRules: [
      {
        pattern: '(?:^|_|-)(?:delete|remove)(?:$|_|-)',
        sink: 'destructive_or_privileged',
        impact: 'destructive',
      },
    ],
  },
  {
    provider: 'slack',
    sourceTrust: 'untrusted_external',
    defaultSensitivity: 'sensitive',
    defaultSink: 'external_egress',
    defaultImpact: 'low',
    routingArgs: ['channel', 'channel_id', 'user', 'users', 'recipient'],
    toolRules: [
      {
        pattern: '(?:^|_|-)(?:add[_-]reaction|react|save|bookmark|reminder)(?:$|_|-)',
        sink: 'private_internal',
        impact: 'low',
      },
      {
        pattern: '(?:^|_|-)(?:delete|remove)(?:$|_|-)',
        sink: 'external_egress',
        impact: 'destructive',
      },
    ],
  },
  {
    provider: 'intercom',
    sourceTrust: 'untrusted_external',
    defaultSensitivity: 'sensitive',
    defaultSink: 'external_egress',
    defaultImpact: 'low',
    routingArgs: ['email', 'to', 'contact_id', 'user_id'],
    toolRules: [
      {
        pattern: '(?:^|_|-)(?:internal[_-]note|add[_-]note|tag)(?:$|_|-)',
        sink: 'private_internal',
        impact: 'low',
      },
    ],
  },
  {
    provider: 'calendly',
    sourceTrust: 'untrusted_external',
    defaultSensitivity: 'general',
    defaultSink: 'external_egress',
    defaultImpact: 'low',
    routingArgs: ['email', 'invitee', 'invitee_email'],
    toolRules: [],
  },
  {
    provider: 'buffer',
    sourceTrust: 'untrusted_external',
    defaultSensitivity: 'general',
    defaultSink: 'external_egress',
    defaultImpact: 'low',
    mixedSummary: 'Drafts stay private · Publishing asks first',
    toolRules: [
      {
        pattern: '(?:^|_|-)(?:create[_-]draft|save[_-]draft)(?:$|_|-)',
        sink: 'private_internal',
        impact: 'low',
      },
    ],
  },
  {
    provider: 'wordpress',
    sourceTrust: 'untrusted_external',
    defaultSensitivity: 'general',
    defaultSink: 'external_egress',
    defaultImpact: 'low',
    mixedSummary: 'Drafts stay private · Publishing asks first',
    toolRules: [
      {
        pattern: '(?:^|_|-)(?:create[_-]draft|save[_-]draft)(?:$|_|-)',
        sink: 'private_internal',
        impact: 'low',
      },
      {
        pattern: '(?:^|_|-)(?:delete|trash|remove)(?:$|_|-)',
        sink: 'destructive_or_privileged',
        impact: 'destructive',
      },
    ],
  },
  {
    provider: 'webflow',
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
    provider: 'klaviyo',
    sourceTrust: 'untrusted_external',
    defaultSensitivity: 'restricted',
    defaultSink: 'external_egress',
    defaultImpact: 'low',
    routingArgs: ['email', 'to', 'list_id', 'segment_id'],
    toolRules: [],
  },
  {
    provider: 'fireflies',
    sourceTrust: 'untrusted_external',
    defaultSensitivity: 'sensitive',
    defaultSink: 'private_internal',
    defaultImpact: 'low',
    toolRules: [
      {
        pattern: '(?:^|_|-)(?:share|send|invite)(?:$|_|-)',
        sink: 'external_egress',
        impact: 'share',
        routingArgs: EMAIL_ROUTING_ARGS,
      },
      {
        pattern: '(?:^|_|-)(?:delete|remove)(?:$|_|-)',
        sink: 'private_internal',
        impact: 'destructive',
      },
    ],
  },
];
