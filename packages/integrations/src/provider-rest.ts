import type { SecretHandle } from '@glassgate/credentials';
import { safeHttpsFetch } from './ssrf.js';
import { globalToolMetrics } from './metrics.js';
import { redactSensitiveOutput, type FederatedMcpTool, type McpToolCallResult } from './mcp-gateway.js';
import { UpstreamUnauthorizedError } from './errors.js';

export { UpstreamUnauthorizedError };

export const GMAIL_REST_BASE_URL = 'https://gmail.googleapis.com/gmail/v1';
export const GOOGLE_CALENDAR_REST_BASE_URL = 'https://www.googleapis.com/calendar/v3';
export const GOOGLE_DRIVE_REST_BASE_URL = 'https://www.googleapis.com/drive/v3';
export const OUTLOOK_MAIL_REST_BASE_URL = 'https://graph.microsoft.com/v1.0/me/messages';
export const OUTLOOK_CALENDAR_REST_BASE_URL = 'https://graph.microsoft.com/v1.0/me/events';
export const ONEDRIVE_REST_BASE_URL = 'https://graph.microsoft.com/v1.0/me/drive';
export const SPOTIFY_REST_BASE_URL = 'https://api.spotify.com/v1';

export const GMAIL_REST_TOOLS: FederatedMcpTool[] = [
  {
    name: 'list_messages',
    description: 'List recent Gmail messages with subject, sender, date, and snippet',
    inputSchema: {
      type: 'object',
      properties: {
        q: { type: 'string', description: 'Optional Gmail search query (e.g. from:alice is:unread)' },
        maxResults: { type: 'number', description: 'Maximum messages to return (1-20, default 10)' },
      },
    },
    annotations: { readOnlyHint: true },
  },
  {
    name: 'search_messages',
    description: 'Search Gmail messages using Gmail search syntax',
    inputSchema: {
      type: 'object',
      properties: {
        query: { type: 'string', description: 'Gmail search query (e.g. "subject:invoice newer_than:7d")' },
        maxResults: { type: 'number', description: 'Maximum messages to return (1-20, default 10)' },
      },
      required: ['query'],
    },
    annotations: { readOnlyHint: true },
  },
  {
    name: 'get_message',
    description: 'Get full headers and plain-text body of a Gmail message by ID',
    inputSchema: {
      type: 'object',
      properties: {
        messageId: { type: 'string', description: 'Gmail message ID' },
      },
      required: ['messageId'],
    },
    annotations: { readOnlyHint: true },
  },
  {
    name: 'list_labels',
    description: 'List Gmail labels in the mailbox',
    inputSchema: { type: 'object', properties: {} },
    annotations: { readOnlyHint: true },
  },
  {
    name: 'create_draft',
    description: 'Create a draft email in Gmail',
    inputSchema: {
      type: 'object',
      properties: {
        to: { type: 'string', description: 'Recipient email address' },
        subject: { type: 'string', description: 'Email subject line' },
        body: { type: 'string', description: 'Plain text email body' },
      },
      required: ['to', 'subject', 'body'],
    },
    annotations: { destructiveHint: true },
  },
  {
    name: 'send_message',
    description: 'Send an email via Gmail',
    inputSchema: {
      type: 'object',
      properties: {
        to: { type: 'string', description: 'Recipient email address' },
        subject: { type: 'string', description: 'Email subject line' },
        body: { type: 'string', description: 'Plain text email body' },
      },
      required: ['to', 'subject', 'body'],
    },
    annotations: { destructiveHint: true },
  },
];

export const SPOTIFY_REST_TOOLS: FederatedMcpTool[] = [
  {
    name: 'get_current_playback',
    description: 'Get the user current Spotify playback state and active track',
    inputSchema: { type: 'object', properties: {} },
    annotations: { readOnlyHint: true },
  },
  {
    name: 'search',
    description: 'Search Spotify tracks, artists, albums, or playlists',
    inputSchema: {
      type: 'object',
      properties: {
        query: { type: 'string', description: 'Search query' },
        type: { type: 'string', description: 'Comma-separated types: track,artist,album,playlist (default track)' },
        limit: { type: 'number', description: 'Number of results (1-20, default 10)' },
      },
      required: ['query'],
    },
    annotations: { readOnlyHint: true },
  },
  {
    name: 'list_playlists',
    description: 'List the user Spotify playlists',
    inputSchema: {
      type: 'object',
      properties: {
        limit: { type: 'number', description: 'Maximum playlists to return (1-50, default 20)' },
      },
    },
    annotations: { readOnlyHint: true },
  },
  {
    name: 'get_playlist',
    description: 'Get tracks and details for a Spotify playlist by ID',
    inputSchema: {
      type: 'object',
      properties: {
        playlistId: { type: 'string', description: 'Spotify playlist ID' },
      },
      required: ['playlistId'],
    },
    annotations: { readOnlyHint: true },
  },
  {
    name: 'play',
    description: 'Start or resume Spotify playback',
    inputSchema: {
      type: 'object',
      properties: {
        uri: { type: 'string', description: 'Optional Spotify track/episode URI (e.g. spotify:track:...)' },
        contextUri: { type: 'string', description: 'Optional Spotify album/playlist URI' },
      },
    },
    annotations: { destructiveHint: true },
  },
  {
    name: 'pause',
    description: 'Pause Spotify playback',
    inputSchema: { type: 'object', properties: {} },
    annotations: { destructiveHint: true },
  },
  {
    name: 'add_to_queue',
    description: 'Add a track or episode URI to the Spotify playback queue',
    inputSchema: {
      type: 'object',
      properties: {
        uri: { type: 'string', description: 'Spotify URI (e.g. spotify:track:...)' },
      },
      required: ['uri'],
    },
    annotations: { destructiveHint: true },
  },
];

export const GOOGLE_CALENDAR_REST_TOOLS: FederatedMcpTool[] = [
  {
    name: 'list_calendars',
    description: 'List the user Google Calendars',
    inputSchema: { type: 'object', properties: {} },
    annotations: { readOnlyHint: true },
  },
  {
    name: 'list_events',
    description: 'List upcoming events from a Google Calendar',
    inputSchema: {
      type: 'object',
      properties: {
        calendarId: { type: 'string', description: 'Calendar ID (default primary)' },
        timeMin: { type: 'string', description: 'ISO 8601 start time' },
        maxResults: { type: 'number', description: 'Max events (1-25, default 10)' },
      },
    },
    annotations: { readOnlyHint: true },
  },
  {
    name: 'create_event',
    description: 'Create a new Google Calendar event',
    inputSchema: {
      type: 'object',
      properties: {
        summary: { type: 'string', description: 'Event title' },
        start: { type: 'string', description: 'ISO 8601 start timestamp' },
        end: { type: 'string', description: 'ISO 8601 end timestamp' },
        description: { type: 'string', description: 'Event description' },
        calendarId: { type: 'string', description: 'Calendar ID (default primary)' },
      },
      required: ['summary', 'start', 'end'],
    },
    annotations: { destructiveHint: true },
  },
];

export const GOOGLE_DRIVE_REST_TOOLS: FederatedMcpTool[] = [
  {
    name: 'list_files',
    description: 'List or search files in Google Drive',
    inputSchema: {
      type: 'object',
      properties: {
        q: { type: 'string', description: 'Optional Drive query string' },
        pageSize: { type: 'number', description: 'Maximum files (1-50, default 20)' },
      },
    },
    annotations: { readOnlyHint: true },
  },
  {
    name: 'get_file_metadata',
    description: 'Get metadata for a Google Drive file by ID',
    inputSchema: {
      type: 'object',
      properties: {
        fileId: { type: 'string', description: 'Google Drive file ID' },
      },
      required: ['fileId'],
    },
    annotations: { readOnlyHint: true },
  },
];

export const OUTLOOK_MAIL_REST_TOOLS: FederatedMcpTool[] = [
  {
    name: 'list_messages',
    description: 'List recent Outlook Mail messages with subject, sender, and preview',
    inputSchema: {
      type: 'object',
      properties: {
        top: { type: 'number', description: 'Maximum messages to return (1-25, default 10)' },
      },
    },
    annotations: { readOnlyHint: true },
  },
  {
    name: 'search_messages',
    description: 'Search Outlook Mail messages by keyword',
    inputSchema: {
      type: 'object',
      properties: {
        query: { type: 'string', description: 'Search query' },
        top: { type: 'number', description: 'Maximum messages to return (1-25, default 10)' },
      },
      required: ['query'],
    },
    annotations: { readOnlyHint: true },
  },
  {
    name: 'get_message',
    description: 'Read a specific Outlook email message by ID',
    inputSchema: {
      type: 'object',
      properties: {
        messageId: { type: 'string', description: 'Microsoft Graph message ID' },
      },
      required: ['messageId'],
    },
    annotations: { readOnlyHint: true },
  },
  {
    name: 'create_draft',
    description: 'Create an email draft in Outlook',
    inputSchema: {
      type: 'object',
      properties: {
        to: { type: 'string', description: 'Recipient email address' },
        subject: { type: 'string', description: 'Email subject' },
        body: { type: 'string', description: 'Plain text email body' },
      },
      required: ['to', 'subject', 'body'],
    },
    annotations: { destructiveHint: true },
  },
  {
    name: 'send_message',
    description: 'Send an email from Outlook',
    inputSchema: {
      type: 'object',
      properties: {
        to: { type: 'string', description: 'Recipient email address' },
        subject: { type: 'string', description: 'Email subject' },
        body: { type: 'string', description: 'Plain text email body' },
      },
      required: ['to', 'subject', 'body'],
    },
    annotations: { destructiveHint: true },
  },
];

export const OUTLOOK_CALENDAR_REST_TOOLS: FederatedMcpTool[] = [
  {
    name: 'list_events',
    description: 'List upcoming events on Outlook Calendar',
    inputSchema: {
      type: 'object',
      properties: {
        top: { type: 'number', description: 'Maximum events (1-25, default 10)' },
      },
    },
    annotations: { readOnlyHint: true },
  },
  {
    name: 'get_event',
    description: 'Get details of an Outlook Calendar event by ID',
    inputSchema: {
      type: 'object',
      properties: {
        eventId: { type: 'string', description: 'Microsoft Graph event ID' },
      },
      required: ['eventId'],
    },
    annotations: { readOnlyHint: true },
  },
  {
    name: 'create_event',
    description: 'Create an event on Outlook Calendar',
    inputSchema: {
      type: 'object',
      properties: {
        subject: { type: 'string', description: 'Event title' },
        start: { type: 'string', description: 'ISO 8601 start timestamp' },
        end: { type: 'string', description: 'ISO 8601 end timestamp' },
        timeZone: { type: 'string', description: 'IANA or Windows time zone (default UTC)' },
        body: { type: 'string', description: 'Event notes' },
      },
      required: ['subject', 'start', 'end'],
    },
    annotations: { destructiveHint: true },
  },
];

export const ONEDRIVE_REST_TOOLS: FederatedMcpTool[] = [
  {
    name: 'list_files',
    description: 'List items in the root of OneDrive',
    inputSchema: {
      type: 'object',
      properties: {
        top: { type: 'number', description: 'Maximum items (1-50, default 20)' },
      },
    },
    annotations: { readOnlyHint: true },
  },
  {
    name: 'search_files',
    description: 'Search files in OneDrive',
    inputSchema: {
      type: 'object',
      properties: {
        query: { type: 'string', description: 'File search query' },
      },
      required: ['query'],
    },
    annotations: { readOnlyHint: true },
  },
  {
    name: 'get_file_metadata',
    description: 'Get metadata for a OneDrive item by ID',
    inputSchema: {
      type: 'object',
      properties: {
        itemId: { type: 'string', description: 'OneDrive item ID' },
      },
      required: ['itemId'],
    },
    annotations: { readOnlyHint: true },
  },
];

export function getBuiltInRestToolsForProvider(provider: string): {
  baseUrl: string;
  tools: FederatedMcpTool[];
} | null {
  if (provider === 'gmail') {
    return { baseUrl: GMAIL_REST_BASE_URL, tools: GMAIL_REST_TOOLS };
  }
  if (provider === 'google_calendar') {
    return { baseUrl: GOOGLE_CALENDAR_REST_BASE_URL, tools: GOOGLE_CALENDAR_REST_TOOLS };
  }
  if (provider === 'google_drive') {
    return { baseUrl: GOOGLE_DRIVE_REST_BASE_URL, tools: GOOGLE_DRIVE_REST_TOOLS };
  }
  if (provider === 'outlook') {
    return { baseUrl: OUTLOOK_MAIL_REST_BASE_URL, tools: OUTLOOK_MAIL_REST_TOOLS };
  }
  if (provider === 'outlook_calendar') {
    return { baseUrl: OUTLOOK_CALENDAR_REST_BASE_URL, tools: OUTLOOK_CALENDAR_REST_TOOLS };
  }
  if (provider === 'onedrive') {
    return { baseUrl: ONEDRIVE_REST_BASE_URL, tools: ONEDRIVE_REST_TOOLS };
  }
  if (provider === 'spotify') {
    return { baseUrl: SPOTIFY_REST_BASE_URL, tools: SPOTIFY_REST_TOOLS };
  }
  return null;
}

export function getBuiltInRestToolsForUrl(mcpUrl: string): FederatedMcpTool[] | null {
  if (mcpUrl.startsWith(GMAIL_REST_BASE_URL)) return GMAIL_REST_TOOLS;
  if (mcpUrl.startsWith(GOOGLE_CALENDAR_REST_BASE_URL)) return GOOGLE_CALENDAR_REST_TOOLS;
  if (mcpUrl.startsWith(GOOGLE_DRIVE_REST_BASE_URL)) return GOOGLE_DRIVE_REST_TOOLS;
  if (mcpUrl.startsWith(OUTLOOK_MAIL_REST_BASE_URL)) return OUTLOOK_MAIL_REST_TOOLS;
  if (mcpUrl.startsWith(OUTLOOK_CALENDAR_REST_BASE_URL)) return OUTLOOK_CALENDAR_REST_TOOLS;
  if (mcpUrl.startsWith(ONEDRIVE_REST_BASE_URL)) return ONEDRIVE_REST_TOOLS;
  if (mcpUrl.startsWith(SPOTIFY_REST_BASE_URL)) return SPOTIFY_REST_TOOLS;
  return null;
}

export function isBuiltInRestMcpUrl(mcpUrl: string): boolean {
  return getBuiltInRestToolsForUrl(mcpUrl) !== null;
}

function decodeBase64Url(data?: string): string {
  if (!data) return '';
  const norm = data.replace(/-/g, '+').replace(/_/g, '/');
  return Buffer.from(norm, 'base64').toString('utf8');
}

function extractEmailBody(payload: Record<string, unknown> | undefined): string {
  if (!payload) return '';
  const mime = typeof payload.mimeType === 'string' ? payload.mimeType : '';
  const body = payload.body as { data?: string } | undefined;
  if (mime === 'text/plain' && body?.data) {
    return decodeBase64Url(body.data);
  }
  const parts = Array.isArray(payload.parts) ? (payload.parts as Array<Record<string, unknown>>) : [];
  for (const p of parts) {
    if (p.mimeType === 'text/plain') {
      const text = extractEmailBody(p);
      if (text) return text;
    }
  }
  for (const p of parts) {
    const text = extractEmailBody(p);
    if (text) return text;
  }
  if (body?.data) return decodeBase64Url(body.data);
  return '';
}

function buildRawRfc2822Email(to: string, subject: string, body: string): string {
  const safeTo = to.replace(/[\r\n\u2028\u2029\0]+/g, ' ').trim();
  const safeSubj = subject.replace(/[\r\n\u2028\u2029\0]+/g, ' ').trim();
  if (!safeTo || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(safeTo.replace(/^.*<([^>]+)>$/, '$1').trim())) {
    throw new Error('Invalid recipient email address');
  }
  const safeBody = body.replace(/\0/g, '');
  const raw = [`To: ${safeTo}`, `Subject: ${safeSubj}`, 'Content-Type: text/plain; charset=utf-8', '', safeBody].join('\r\n');
  return Buffer.from(raw, 'utf8').toString('base64url');
}

export async function executeBuiltInRestMcpTool(input: {
  mcpUrl: string;
  toolName: string;
  args: Record<string, unknown>;
  bearerToken?: SecretHandle;
  traceId?: string;
}): Promise<McpToolCallResult> {
  const startedAt = Date.now();
  if (!input.bearerToken) {
    throw new Error('Credential required to call upstream REST API');
  }

  try {
    if (input.mcpUrl.startsWith(GMAIL_REST_BASE_URL)) {
      const token = input.bearerToken.exposeForRequest({
        url: 'https://gmail.googleapis.com',
        headerName: 'Authorization',
      });
      const headers = {
        Authorization: `Bearer ${token}`,
        Accept: 'application/json',
        ...(input.traceId ? { 'X-Glassgate-Trace-Id': input.traceId } : {}),
      };

      const gmailFetch = async (path: string, init?: RequestInit) => {
        const resp = await safeHttpsFetch(`${GMAIL_REST_BASE_URL}${path}`, {
          ...init,
          allowedHosts: ['gmail.googleapis.com'],
          headers: { ...headers, ...(init?.headers ?? {}) },
        });
        if (resp.status === 401) {
          throw new UpstreamUnauthorizedError('Gmail access token expired or unauthorized');
        }
        return resp;
      };

      let payloadText = '';
      let isError = false;

      if (input.toolName === 'list_messages' || input.toolName === 'search_messages') {
        const q =
          typeof input.args.query === 'string'
            ? input.args.query
            : typeof input.args.q === 'string'
              ? input.args.q
              : '';
        const max = Math.min(Math.max(Number(input.args.maxResults ?? 10) || 10, 1), 20);
        const qs = new URLSearchParams({ maxResults: String(max) });
        if (q.trim()) qs.set('q', q.trim());
        const listRes = await gmailFetch(`/users/me/messages?${qs.toString()}`);
        const listBody = (await listRes.json()) as { messages?: Array<{ id: string; threadId: string }>; error?: unknown };
        if (!listRes.ok) {
          isError = true;
          payloadText = JSON.stringify(listBody);
        } else {
          const ids = (listBody.messages ?? []).slice(0, 15);
          const details = await Promise.all(
            ids.map(async (m) => {
              const mr = await gmailFetch(
                `/users/me/messages/${encodeURIComponent(m.id)}?format=metadata&metadataHeaders=Subject&metadataHeaders=From&metadataHeaders=Date`,
              );
              if (!mr.ok) return { id: m.id, threadId: m.threadId };
              const mj = (await mr.json()) as {
                id: string;
                threadId: string;
                snippet?: string;
                payload?: { headers?: Array<{ name: string; value: string }> };
              };
              const hdrs = mj.payload?.headers ?? [];
              const h = (n: string) => hdrs.find((x) => x.name.toLowerCase() === n)?.value ?? '';
              return {
                id: mj.id,
                threadId: mj.threadId,
                subject: h('subject'),
                from: h('from'),
                date: h('date'),
                snippet: mj.snippet ?? '',
              };
            }),
          );
          payloadText = JSON.stringify({ messages: details });
        }
      } else if (input.toolName === 'get_message') {
        const messageId = String(input.args.messageId ?? '').trim();
        if (!messageId) throw new Error('messageId is required');
        const res = await gmailFetch(`/users/me/messages/${encodeURIComponent(messageId)}?format=full`);
        const json = (await res.json()) as {
          id?: string;
          threadId?: string;
          snippet?: string;
          labelIds?: string[];
          payload?: { headers?: Array<{ name: string; value: string }> } & Record<string, unknown>;
          error?: unknown;
        };
        if (!res.ok) {
          isError = true;
          payloadText = JSON.stringify(json);
        } else {
          const hdrs = json.payload?.headers ?? [];
          const h = (n: string) => hdrs.find((x) => x.name.toLowerCase() === n)?.value ?? '';
          const fullBody = extractEmailBody(json.payload);
          const bodyCap = 12_000;
          const bodyTruncated = fullBody.length > bodyCap;
          payloadText = JSON.stringify({
            id: json.id,
            threadId: json.threadId,
            labelIds: json.labelIds ?? [],
            subject: h('subject'),
            from: h('from'),
            to: h('to'),
            date: h('date'),
            body: bodyTruncated
              ? `${fullBody.slice(0, bodyCap)}\n\n[truncated ${fullBody.length - bodyCap} chars]`
              : fullBody,
          });
        }
      } else if (input.toolName === 'list_labels') {
        const res = await gmailFetch('/users/me/labels');
        const text = await res.text();
        isError = !res.ok;
        payloadText = text;
      } else if (input.toolName === 'create_draft') {
        const raw = buildRawRfc2822Email(
          String(input.args.to ?? ''),
          String(input.args.subject ?? ''),
          String(input.args.body ?? ''),
        );
        const res = await gmailFetch('/users/me/drafts', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ message: { raw } }),
        });
        payloadText = await res.text();
        isError = !res.ok;
      } else if (input.toolName === 'send_message') {
        const raw = buildRawRfc2822Email(
          String(input.args.to ?? ''),
          String(input.args.subject ?? ''),
          String(input.args.body ?? ''),
        );
        const res = await gmailFetch('/users/me/messages/send', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ raw }),
        });
        payloadText = await res.text();
        isError = !res.ok;
      } else {
        throw new Error(`Unknown Gmail tool: ${input.toolName}`);
      }

      const latencyMs = Date.now() - startedAt;
      globalToolMetrics.record({
        toolName: input.toolName,
        gatewayId: 'gmail-rest',
        status: isError ? 'error' : 'success',
        latencyMs,
        timestamp: Date.now(),
      });
      return {
        content: [{ type: 'text', text: redactSensitiveOutput(payloadText.slice(0, 24_000), input.bearerToken) }],
        isError,
        latencyMs,
      };
    }

    if (input.mcpUrl.startsWith(GOOGLE_CALENDAR_REST_BASE_URL)) {
      const token = input.bearerToken.exposeForRequest({
        url: 'https://www.googleapis.com',
        headerName: 'Authorization',
      });
      const headers = {
        Authorization: `Bearer ${token}`,
        Accept: 'application/json',
        ...(input.traceId ? { 'X-Glassgate-Trace-Id': input.traceId } : {}),
      };
      const gcalFetch = async (path: string, init?: RequestInit) => {
        const resp = await safeHttpsFetch(`${GOOGLE_CALENDAR_REST_BASE_URL}${path}`, {
          ...init,
          allowedHosts: ['www.googleapis.com'],
          headers: { ...headers, ...(init?.headers ?? {}) },
        });
        if (resp.status === 401) throw new UpstreamUnauthorizedError('Google Calendar token expired or unauthorized');
        return resp;
      };
      let payloadText = '';
      let isError = false;
      if (input.toolName === 'list_calendars') {
        const res = await gcalFetch('/users/me/calendarList');
        payloadText = await res.text();
        isError = !res.ok;
      } else if (input.toolName === 'list_events') {
        const calId = encodeURIComponent(String(input.args.calendarId ?? 'primary'));
        const max = Math.min(Math.max(Number(input.args.maxResults ?? 10) || 10, 1), 25);
        const qs = new URLSearchParams({ maxResults: String(max), singleEvents: 'true', orderBy: 'startTime' });
        qs.set('timeMin', typeof input.args.timeMin === 'string' && input.args.timeMin ? input.args.timeMin : new Date().toISOString());
        const res = await gcalFetch(`/calendars/${calId}/events?${qs.toString()}`);
        payloadText = await res.text();
        isError = !res.ok;
      } else if (input.toolName === 'create_event') {
        const calId = encodeURIComponent(String(input.args.calendarId ?? 'primary'));
        const res = await gcalFetch(`/calendars/${calId}/events`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            summary: String(input.args.summary ?? ''),
            description: typeof input.args.description === 'string' ? input.args.description : undefined,
            start: { dateTime: String(input.args.start ?? '') },
            end: { dateTime: String(input.args.end ?? '') },
          }),
        });
        payloadText = await res.text();
        isError = !res.ok;
      } else {
        throw new Error(`Unknown Google Calendar tool: ${input.toolName}`);
      }
      const latencyMs = Date.now() - startedAt;
      globalToolMetrics.record({ toolName: input.toolName, gatewayId: 'gcal-rest', status: isError ? 'error' : 'success', latencyMs, timestamp: Date.now() });
      return { content: [{ type: 'text', text: redactSensitiveOutput(payloadText.slice(0, 65_536)) }], isError, latencyMs };
    }

    if (input.mcpUrl.startsWith(GOOGLE_DRIVE_REST_BASE_URL)) {
      const token = input.bearerToken.exposeForRequest({
        url: 'https://www.googleapis.com',
        headerName: 'Authorization',
      });
      const headers = {
        Authorization: `Bearer ${token}`,
        Accept: 'application/json',
        ...(input.traceId ? { 'X-Glassgate-Trace-Id': input.traceId } : {}),
      };
      const driveFetch = async (path: string) => {
        const resp = await safeHttpsFetch(`${GOOGLE_DRIVE_REST_BASE_URL}${path}`, {
          allowedHosts: ['www.googleapis.com'],
          headers,
        });
        if (resp.status === 401) throw new UpstreamUnauthorizedError('Google Drive token expired or unauthorized');
        return resp;
      };
      let payloadText = '';
      let isError = false;
      if (input.toolName === 'list_files') {
        const pageSize = Math.min(Math.max(Number(input.args.pageSize ?? 20) || 20, 1), 50);
        const qs = new URLSearchParams({
          pageSize: String(pageSize),
          fields: 'files(id,name,mimeType,modifiedTime,webViewLink)',
        });
        if (typeof input.args.q === 'string' && input.args.q.trim()) qs.set('q', input.args.q.trim());
        const res = await driveFetch(`/files?${qs.toString()}`);
        payloadText = await res.text();
        isError = !res.ok;
      } else if (input.toolName === 'get_file_metadata') {
        const fileId = encodeURIComponent(String(input.args.fileId ?? '').trim());
        if (!fileId) throw new Error('fileId is required');
        const res = await driveFetch(`/files/${fileId}?fields=id,name,mimeType,size,modifiedTime,webViewLink`);
        payloadText = await res.text();
        isError = !res.ok;
      } else {
        throw new Error(`Unknown Google Drive tool: ${input.toolName}`);
      }
      const latencyMs = Date.now() - startedAt;
      globalToolMetrics.record({ toolName: input.toolName, gatewayId: 'gdrive-rest', status: isError ? 'error' : 'success', latencyMs, timestamp: Date.now() });
      return { content: [{ type: 'text', text: redactSensitiveOutput(payloadText.slice(0, 65_536)) }], isError, latencyMs };
    }

    if (
      input.mcpUrl.startsWith(OUTLOOK_MAIL_REST_BASE_URL) ||
      input.mcpUrl.startsWith(OUTLOOK_CALENDAR_REST_BASE_URL) ||
      input.mcpUrl.startsWith(ONEDRIVE_REST_BASE_URL)
    ) {
      const token = input.bearerToken.exposeForRequest({
        url: 'https://graph.microsoft.com',
        headerName: 'Authorization',
      });
      const headers = {
        Authorization: `Bearer ${token}`,
        Accept: 'application/json',
        ...(input.traceId ? { 'X-Glassgate-Trace-Id': input.traceId } : {}),
      };
      const graphFetch = async (path: string, init?: RequestInit) => {
        const resp = await safeHttpsFetch(`https://graph.microsoft.com/v1.0${path}`, {
          ...init,
          allowedHosts: ['graph.microsoft.com'],
          headers: { ...headers, ...(init?.headers ?? {}) },
        });
        if (resp.status === 401) throw new UpstreamUnauthorizedError('Microsoft Graph token expired or unauthorized');
        return resp;
      };
      let payloadText = '';
      let isError = false;

      if (input.mcpUrl.startsWith(OUTLOOK_MAIL_REST_BASE_URL)) {
        if (input.toolName === 'list_messages') {
          const top = Math.min(Math.max(Number(input.args.top ?? 10) || 10, 1), 25);
          const res = await graphFetch(`/me/messages?$top=${top}&$select=id,subject,from,receivedDateTime,bodyPreview`);
          payloadText = await res.text();
          isError = !res.ok;
        } else if (input.toolName === 'search_messages') {
          const q = String(input.args.query ?? '').trim().replace(/"/g, '');
          const top = Math.min(Math.max(Number(input.args.top ?? 10) || 10, 1), 25);
          const res = await graphFetch(`/me/messages?$top=${top}&$search=${encodeURIComponent(`"${q}"`)}&$select=id,subject,from,receivedDateTime,bodyPreview`);
          payloadText = await res.text();
          isError = !res.ok;
        } else if (input.toolName === 'get_message') {
          const id = encodeURIComponent(String(input.args.messageId ?? '').trim());
          if (!id) throw new Error('messageId is required');
          const res = await graphFetch(`/me/messages/${id}?$select=id,subject,from,toRecipients,receivedDateTime,body`);
          payloadText = await res.text();
          isError = !res.ok;
        } else if (input.toolName === 'create_draft') {
          const res = await graphFetch('/me/messages', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
              subject: String(input.args.subject ?? ''),
              body: { contentType: 'Text', content: String(input.args.body ?? '') },
              toRecipients: [{ emailAddress: { address: String(input.args.to ?? '') } }],
            }),
          });
          payloadText = await res.text();
          isError = !res.ok;
        } else if (input.toolName === 'send_message') {
          const res = await graphFetch('/me/sendMail', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
              message: {
                subject: String(input.args.subject ?? ''),
                body: { contentType: 'Text', content: String(input.args.body ?? '') },
                toRecipients: [{ emailAddress: { address: String(input.args.to ?? '') } }],
              },
            }),
          });
          payloadText = res.status === 202 ? JSON.stringify({ sent: true }) : await res.text();
          isError = !res.ok && res.status !== 202;
        } else {
          throw new Error(`Unknown Outlook Mail tool: ${input.toolName}`);
        }
      } else if (input.mcpUrl.startsWith(OUTLOOK_CALENDAR_REST_BASE_URL)) {
        if (input.toolName === 'list_events') {
          const top = Math.min(Math.max(Number(input.args.top ?? 10) || 10, 1), 25);
          const res = await graphFetch(`/me/events?$top=${top}&$select=id,subject,start,end,location,organizer`);
          payloadText = await res.text();
          isError = !res.ok;
        } else if (input.toolName === 'get_event') {
          const id = encodeURIComponent(String(input.args.eventId ?? '').trim());
          if (!id) throw new Error('eventId is required');
          const res = await graphFetch(`/me/events/${id}`);
          payloadText = await res.text();
          isError = !res.ok;
        } else if (input.toolName === 'create_event') {
          const tz = String(input.args.timeZone ?? 'UTC');
          const res = await graphFetch('/me/events', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
              subject: String(input.args.subject ?? ''),
              body: typeof input.args.body === 'string' ? { contentType: 'Text', content: input.args.body } : undefined,
              start: { dateTime: String(input.args.start ?? ''), timeZone: tz },
              end: { dateTime: String(input.args.end ?? ''), timeZone: tz },
            }),
          });
          payloadText = await res.text();
          isError = !res.ok;
        } else {
          throw new Error(`Unknown Outlook Calendar tool: ${input.toolName}`);
        }
      } else {
        if (input.toolName === 'list_files') {
          const top = Math.min(Math.max(Number(input.args.top ?? 20) || 20, 1), 50);
          const res = await graphFetch(`/me/drive/root/children?$top=${top}&$select=id,name,size,lastModifiedDateTime,webUrl,folder,file`);
          payloadText = await res.text();
          isError = !res.ok;
        } else if (input.toolName === 'search_files') {
          const q = String(input.args.query ?? '').trim().replace(/'/g, '');
          const res = await graphFetch(`/me/drive/root/search(q='${encodeURIComponent(q)}')?$select=id,name,size,webUrl`);
          payloadText = await res.text();
          isError = !res.ok;
        } else if (input.toolName === 'get_file_metadata') {
          const id = encodeURIComponent(String(input.args.itemId ?? '').trim());
          if (!id) throw new Error('itemId is required');
          const res = await graphFetch(`/me/drive/items/${id}`);
          payloadText = await res.text();
          isError = !res.ok;
        } else {
          throw new Error(`Unknown OneDrive tool: ${input.toolName}`);
        }
      }

      const latencyMs = Date.now() - startedAt;
      globalToolMetrics.record({ toolName: input.toolName, gatewayId: 'ms-graph-rest', status: isError ? 'error' : 'success', latencyMs, timestamp: Date.now() });
      return { content: [{ type: 'text', text: redactSensitiveOutput(payloadText.slice(0, 65_536)) }], isError, latencyMs };
    }

    if (input.mcpUrl.startsWith(SPOTIFY_REST_BASE_URL)) {
      const token = input.bearerToken.exposeForRequest({
        url: 'https://api.spotify.com',
        headerName: 'Authorization',
      });
      const headers = {
        Authorization: `Bearer ${token}`,
        Accept: 'application/json',
        ...(input.traceId ? { 'X-Glassgate-Trace-Id': input.traceId } : {}),
      };
      const spotifyFetch = async (path: string, init?: RequestInit) => {
        const resp = await safeHttpsFetch(`${SPOTIFY_REST_BASE_URL}${path}`, {
          ...init,
          allowedHosts: ['api.spotify.com'],
          headers: { ...headers, ...(init?.headers ?? {}) },
        });
        if (resp.status === 401) {
          throw new UpstreamUnauthorizedError('Spotify access token expired or unauthorized');
        }
        return resp;
      };

      let payloadText = '';
      let isError = false;

      if (input.toolName === 'get_current_playback') {
        const res = await spotifyFetch('/me/player');
        payloadText = res.status === 204 ? JSON.stringify({ playing: false }) : await res.text();
        isError = !res.ok && res.status !== 204;
      } else if (input.toolName === 'search') {
        const q = String(input.args.query ?? '').trim();
        const type = String(input.args.type ?? 'track');
        const limit = Math.min(Math.max(Number(input.args.limit ?? 10) || 10, 1), 20);
        const qs = new URLSearchParams({ q, type, limit: String(limit) });
        const res = await spotifyFetch(`/search?${qs.toString()}`);
        payloadText = await res.text();
        isError = !res.ok;
      } else if (input.toolName === 'list_playlists') {
        const limit = Math.min(Math.max(Number(input.args.limit ?? 20) || 20, 1), 50);
        const res = await spotifyFetch(`/me/playlists?limit=${limit}`);
        payloadText = await res.text();
        isError = !res.ok;
      } else if (input.toolName === 'get_playlist') {
        const playlistId = String(input.args.playlistId ?? '').trim();
        if (!playlistId) throw new Error('playlistId is required');
        const res = await spotifyFetch(`/playlists/${encodeURIComponent(playlistId)}`);
        payloadText = await res.text();
        isError = !res.ok;
      } else if (input.toolName === 'play') {
        const bodyObj: Record<string, unknown> = {};
        if (typeof input.args.contextUri === 'string' && input.args.contextUri) {
          bodyObj.context_uri = input.args.contextUri;
        }
        if (typeof input.args.uri === 'string' && input.args.uri) {
          bodyObj.uris = [input.args.uri];
        }
        const res = await spotifyFetch('/me/player/play', {
          method: 'PUT',
          headers: { 'Content-Type': 'application/json' },
          body: Object.keys(bodyObj).length ? JSON.stringify(bodyObj) : undefined,
        });
        payloadText = res.status === 204 ? JSON.stringify({ ok: true }) : await res.text();
        isError = !res.ok && res.status !== 204;
      } else if (input.toolName === 'pause') {
        const res = await spotifyFetch('/me/player/pause', { method: 'PUT' });
        payloadText = res.status === 204 ? JSON.stringify({ ok: true }) : await res.text();
        isError = !res.ok && res.status !== 204;
      } else if (input.toolName === 'add_to_queue') {
        const uri = String(input.args.uri ?? '').trim();
        if (!uri) throw new Error('uri is required');
        const res = await spotifyFetch(`/me/player/queue?uri=${encodeURIComponent(uri)}`, { method: 'POST' });
        payloadText = res.status === 204 ? JSON.stringify({ ok: true }) : await res.text();
        isError = !res.ok && res.status !== 204;
      } else {
        throw new Error(`Unknown Spotify tool: ${input.toolName}`);
      }

      const latencyMs = Date.now() - startedAt;
      globalToolMetrics.record({
        toolName: input.toolName,
        gatewayId: 'spotify-rest',
        status: isError ? 'error' : 'success',
        latencyMs,
        timestamp: Date.now(),
      });
      return {
        content: [{ type: 'text', text: redactSensitiveOutput(payloadText.slice(0, 24_000), input.bearerToken) }],
        isError,
        latencyMs,
      };
    }

    throw new Error(`Unsupported REST MCP URL: ${input.mcpUrl}`);
  } catch (err) {
    const latencyMs = Date.now() - startedAt;
    globalToolMetrics.record({
      toolName: input.toolName,
      gatewayId: 'provider-rest',
      status: 'error',
      latencyMs,
      timestamp: Date.now(),
    });
    throw err;
  }
}
