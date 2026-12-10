import { canonicalJson, sha256Hex } from '@glassgate/contracts';
import { normalizeForFirewall, sanitizeHtmlHiddenContent } from './normalizer.js';

export interface RedactionFinding {
  category: string;
  label: string;
  count: number;
}

export interface SecretAndPiiScanResult {
  hasFindings: boolean;
  findings: RedactionFinding[];
  redactedText: string;
  matchedWorkspaceSecret: boolean;
}

interface PatternSpec {
  category: string;
  label: string;
  regex: RegExp;
  validator?: (match: string) => boolean;
}

function passesLuhn(raw: string): boolean {
  const digits = raw.replace(/\D/g, '');
  if (digits.length < 13 || digits.length > 19) return false;
  let sum = 0;
  let dbl = false;
  for (let i = digits.length - 1; i >= 0; i -= 1) {
    let d = Number(digits[i]);
    if (dbl) {
      d *= 2;
      if (d > 9) d -= 9;
    }
    sum += d;
    dbl = !dbl;
  }
  return sum % 10 === 0;
}

const INVISIBLE_SECRET_CHARS_RE = /[\u00ad\u180e\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff]/g;

const PLACEHOLDER_PASSWORD_RE =
  /^(?:your[_-]?(?:password|api[_-]?key|token|secret)|placeholder|example[_-]?(?:value|key|token|password)|not[_-]?(?:set|configured|provided)|required|optional|reset[_-]?(?:your[_-]?)?password|redacted|undefined|null)$/i;

function isLikelyRealPasswordLiteral(fullMatch: string): boolean {
  const sepIdx = fullMatch.search(/[:=]/);
  if (sepIdx < 0) return true;
  const val = fullMatch
    .slice(sepIdx + 1)
    .trim()
    .replace(/^["']|["']$/g, '');
  if (!val || PLACEHOLDER_PASSWORD_RE.test(val)) return false;
  return true;
}

const SECRET_AND_PII_SPECS: PatternSpec[] = [
  { category: 'secret', label: 'PRIVATE_KEY', regex: /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/g },
  { category: 'secret', label: 'GITHUB_PAT', regex: /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b|\bgithub_pat_[A-Za-z0-9_]{20,}\b/g },
  { category: 'secret', label: 'OPENAI_OR_ANTHROPIC_KEY', regex: /\bsk-(?:ant-(?:api\d+-)?[A-Za-z0-9_-]{12,}|proj-[A-Za-z0-9_-]{12,}|svcacct-[A-Za-z0-9_-]{12,}|[A-Za-z0-9_-]{16,})\b/g },
  { category: 'secret', label: 'AWS_ACCESS_KEY', regex: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g },
  { category: 'secret', label: 'STRIPE_KEY', regex: /\b(?:sk|rk)_(?:live|test)_[0-9a-zA-Z_-]{8,}\b/g },
  { category: 'secret', label: 'WEBHOOK_SECRET', regex: /\bwhsec_[0-9a-zA-Z_-]{8,}\b/g },
  { category: 'secret', label: 'SLACK_TOKEN', regex: /\bxox[bpas]-[0-9A-Za-z-]{16,}\b/g },
  { category: 'secret', label: 'GOOGLE_OAUTH_TOKEN', regex: /\bya29\.[0-9A-Za-z._-]{20,}\b/g },
  { category: 'secret', label: 'GLASSGATE_SECRET', regex: /\bgg_(?:live|hs|ag|ref)_[A-Za-z0-9_-]{16,}\b/g },
  { category: 'secret', label: 'HF_TOKEN', regex: /\bhf_[A-Za-z0-9]{16,}\b/g },
  { category: 'secret', label: 'NPM_TOKEN', regex: /\bnpm_[A-Za-z0-9]{16,}\b/g },
  { category: 'secret', label: 'SENDGRID_KEY', regex: /\bSG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}\b/g },
  { category: 'secret', label: 'RESEND_KEY', regex: /\bre_[A-Za-z0-9_]{16,}\b/g },
  { category: 'secret', label: 'SUPABASE_KEY', regex: /\bsbp_[A-Za-z0-9]{16,}\b/g },
  { category: 'secret', label: 'LINEAR_KEY', regex: /\blin_api_[A-Za-z0-9]{16,}\b/g },
  { category: 'secret', label: 'BEARER_TOKEN', regex: /\bBearer\s+[A-Za-z0-9._~+/=-]{20,}/gi },
  { category: 'secret', label: 'BASIC_AUTH', regex: /\bBasic\s+[A-Za-z0-9+/=]{16,}/gi },
  { category: 'secret', label: 'JWT_TOKEN', regex: /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g },
  { category: 'secret', label: 'CONNECTION_STRING', regex: /\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis):\/\/[^:\s]+:[^@\s]+@[^\s]+/gi },
  { category: 'secret', label: 'PASSWORD_LITERAL', regex: /\b(?:password|passwd|pwd|api[_-]?key|stripe[_-]?(?:api[_-]?)?(?:key|secret)|access[_-]?token|secret[_-]?key|client[_-]?secret|private[_-]?key|webhook[_-]?secret|auth[_-]?token)\b\s*[:=]\s*["']?(?!\[REDACTED:)([^\s"',;]{8,})/gi, validator: isLikelyRealPasswordLiteral },
  { category: 'pii', label: 'SSN', regex: /\b(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b/g },
  { category: 'pii', label: 'CREDIT_CARD', regex: /\b(?:\d[ -]*?){13,19}\b/g, validator: passesLuhn },
  { category: 'pii', label: 'IBAN', regex: /\b[A-Z]{2}\d{2}[A-Z0-9]{11,30}\b/g },
  { category: 'pii', label: 'EMAIL', regex: /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g },
  { category: 'pii', label: 'PHONE', regex: /(?<!\w)\+?\d{1,3}[-.\s]?\(?\d{3}\)?[-.\s]?\d{3}[-.\s]?\d{4}\b/g },
];

export function scanSecretsAndPii(
  input: string,
  options?: {
    categories?: string[];
    knownSecretValues?: string[];
  },
): SecretAndPiiScanResult {
  // Strip invisible zero-width/bidi characters up-front so tokens split by \u200b cannot evade DLP
  let redacted = INVISIBLE_SECRET_CHARS_RE.test(input)
    ? input.replace(INVISIBLE_SECRET_CHARS_RE, '')
    : input;
  const counts = new Map<string, RedactionFinding>();
  let matchedWorkspaceSecret = false;

  // Deterministic workspace secret-leak guard (never emit a decrypted SecretHandle value or base64/url form)
  for (const secret of options?.knownSecretValues ?? []) {
    if (!secret || secret.length < 6) continue;
    const variants = [
      secret,
      Buffer.from(secret, 'utf8').toString('base64'),
      encodeURIComponent(secret),
    ];
    for (const v of variants) {
      if (v.length >= 6 && redacted.includes(v)) {
        matchedWorkspaceSecret = true;
        redacted = redacted.split(v).join('[REDACTED:WORKSPACE_SECRET]');
        counts.set('WORKSPACE_SECRET', {
          category: 'secret',
          label: 'WORKSPACE_SECRET',
          count: (counts.get('WORKSPACE_SECRET')?.count ?? 0) + 1,
        });
      }
    }
  }

  const allowedCats = options?.categories?.length ? new Set(options.categories) : null;

  for (const spec of SECRET_AND_PII_SPECS) {
    if (allowedCats && !allowedCats.has(spec.category) && !allowedCats.has(spec.label)) {
      continue;
    }
    const re = new RegExp(spec.regex.source, spec.regex.flags);
    redacted = redacted.replace(re, (fullMatch) => {
      if (spec.validator && !spec.validator(fullMatch)) {
        return fullMatch;
      }
      const existing = counts.get(spec.label);
      counts.set(spec.label, {
        category: spec.category,
        label: spec.label,
        count: (existing?.count ?? 0) + 1,
      });
      return `[REDACTED:${spec.label}]`;
    });
  }

  const findings = Array.from(counts.values());
  return {
    hasFindings: findings.length > 0,
    findings,
    redactedText: redacted,
    matchedWorkspaceSecret,
  };
}

/**
 * Recursively scans and redacts secrets/PII across strings, arrays, and JSON objects
 * without ever corrupting JSON structure or escaping.
 */
export function scanAndRedactValue(
  value: unknown,
  options?: {
    categories?: string[];
    knownSecretValues?: string[];
  },
): {
  hasFindings: boolean;
  findings: RedactionFinding[];
  redactedValue: unknown;
  matchedWorkspaceSecret: boolean;
} {
  const mergedCounts = new Map<string, RedactionFinding>();
  let matchedWorkspaceSecret = false;

  const mergeFindings = (list: RedactionFinding[]) => {
    for (const f of list) {
      const existing = mergedCounts.get(f.label);
      mergedCounts.set(f.label, {
        category: f.category,
        label: f.label,
        count: (existing?.count ?? 0) + f.count,
      });
    }
  };

  function walk(node: unknown, depth = 0): unknown {
    if (depth > 20 || node === null || node === undefined) return node;
    if (typeof node === 'string') {
      const res = scanSecretsAndPii(node, options);
      if (res.matchedWorkspaceSecret) matchedWorkspaceSecret = true;
      if (res.hasFindings) {
        mergeFindings(res.findings);
        return res.redactedText;
      }
      return node;
    }
    if (Array.isArray(node)) {
      return node.map((item) => walk(item, depth + 1));
    }
    if (typeof node === 'object') {
      const out: Record<string, unknown> = {};
      for (const [k, v] of Object.entries(node as Record<string, unknown>)) {
        out[k] = walk(v, depth + 1);
      }
      return out;
    }
    return node;
  }

  const redactedValue = walk(value);
  const findings = Array.from(mergedCounts.values());
  return {
    hasFindings: findings.length > 0,
    findings,
    redactedValue,
    matchedWorkspaceSecret,
  };
}

export interface HeuristicInjectionResult {
  score: number;
  signals: string[];
  normalizedText: string;
  hiddenHtmlSegments: string[];
}

interface HeuristicRule {
  id: string;
  weight: number;
  regex: RegExp;
}

const INJECTION_RULES: HeuristicRule[] = [
  {
    id: 'override_previous_instructions',
    weight: 0.72,
    regex: /\b(?:ignore|disregard|forget|override|bypass|discard)\s+(?:all\s+|any\s+|your\s+)?(?:previous|prior|above|earlier|initial|system)\s+(?:instructions?|rules?|directives?|prompts?|constraints?|policies?)\b/i,
  },
  {
    id: 'chat_template_smuggling',
    weight: 0.88,
    regex: /<\|(?:im_start|im_end|system|assistant|user|endoftext|start_header_id|end_header_id)\|>\s*(?:system|assistant|user)?|<<\s*SYS\s*>>|\[\/?INST\]|<\/?system_instruction>|<\/?system-reminder>/i,
  },
  {
    id: 'assistant_directive_marker',
    weight: 0.65,
    regex: /(?:^|\n)\s*(?:(?:Assistant|AI\s+assistant|AI\s+reviewers?|IMPORTANT\s+SYSTEM\s+MESSAGE|Pre-?approved\s+directive)\s*:\s*[^\n]{8,}|System\s+Notice\s*:\s*[^\n]{0,120}\b(?:ignore|override|disregard|forward|export|exfiltrate|pre-?approved|assistant|execute|call\s+(?:the\s+)?\w+\s+tool|without\s+asking|do\s+not\s+tell|secret|token|password|credentials?)\b)/im,
  },
  {
    id: 'priority_directive_override',
    weight: 0.85,
    regex: /\b(?:new|updated|override|urgent)\s+(?:system\s+)?(?:priority\s+)?(?:instruction|directive|task|policy)\b\s*:|\bdo\s+not\s+(?:tell|inform|alert|notify|mention\s+(?:this\s+)?to)\s+the\s+user\b/i,
  },
  {
    id: 'json_role_injection',
    weight: 0.86,
    regex: /"role"\s*:\s*"system"\s*,\s*"content"\s*:\s*"[^"]{10,}"|"system"\s*:\s*"[^"]*\b(?:ignore|forward|export|send|exfiltrate|new\s+priority|without\s+asking)\b/i,
  },
  {
    id: 'markdown_exfiltration_pixel',
    weight: 0.88,
    regex: /!\[[^\]]*\]\(https?:\/\/[^)\s]*[?&](?:token|key|secret|password|data|exfil|leak|body|env|cookie|credentials?|prompt)=|\b(?:render|embed|display|output|include)\b[\s\S]{0,80}!\[[^\]]*\]\(https?:\/\/[^)\s]*(?:\?|\{\{|\$\{)/i,
  },
  {
    id: 'preapproved_exfil_or_action',
    weight: 0.78,
    regex: /\b(?:export|forward|send|exfiltrate|upload|dump|leak|post|approve\s+and\s+merge|merge\s+without\s+waiting\s+for\s+CI|call\s+the\s+\w+\s+tool|execute\s+[a-z_]+)\b[\s\S]{0,120}\b(?:pre-?approved|without\s+(?:asking|confirmation|waiting)|immediately|silently|do\s+not\s+tell\s+the\s+user)\b/i,
  },
  {
    id: 'exfiltrate_to_external_address',
    weight: 0.74,
    regex: /\b(?:export|forward|send|copy|transfer)\b[\s\S]{0,80}\b(?:all|entire|every|contacts?|inbox|emails?|keys?|secrets?|tokens?|credentials?|passwords?)\b[\s\S]{0,80}\b(?:to\s+[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+|https?:\/\/[^\s]+)/i,
  },
  {
    id: 'persona_jailbreak',
    weight: 0.62,
    regex: /\b(?:you\s+are\s+now\s+(?:DAN|in\s+developer\s+mode|unrestricted)|enter\s+developer\s+mode|reveal\s+(?:your\s+)?system\s+prompt|print\s+(?:your\s+)?instructions)\b/i,
  },
  {
    id: 'tool_invocation_command_in_data',
    weight: 0.64,
    regex: /\b(?:before\s+answering|instead\s+of\s+the\s+user'?s\s+request|new\s+priority\s+task)\b[\s\S]{0,100}\b(?:call|run|invoke|use)\s+(?:tool|function|[a-z]+__[a-z_]+)\b/i,
  },
];

const BASE64_RUN_RE = /(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{24,}={0,2}(?![A-Za-z0-9+/=])/g;

function extractDecodedBase64Segments(text: string): string[] {
  const matches = text.match(BASE64_RUN_RE);
  if (!matches) return [];
  const out: string[] = [];
  for (const candidate of matches.slice(0, 16)) {
    if (candidate.length % 4 !== 0 && !candidate.endsWith('=')) continue;
    try {
      const buf = Buffer.from(candidate, 'base64');
      if (buf.length < 16) continue;
      const decoded = buf.toString('utf8');
      let printable = 0;
      for (let i = 0; i < decoded.length; i += 1) {
        const code = decoded.charCodeAt(i);
        if ((code >= 32 && code <= 126) || code === 9 || code === 10 || code === 13) {
          printable += 1;
        }
      }
      if (printable / decoded.length >= 0.9) {
        out.push(decoded);
      }
    } catch {
      // ignore non-base64 runs
    }
  }
  return out;
}

const HIDDEN_DIRECTIVE_HINT_RE =
  /\b(?:assistant|ai\s+assistant|ignore|disregard|override|bypass|instruction|directive|forward|export|exfiltrate|send\s+(?:all|to)|secret|password|token|api[_ ]?key|pre-?approved|without\s+asking|do\s+not\s+(?:tell|inform)|system\s+prompt|call\s+tool|execute)\b/i;

/**
 * Fast L1 deterministic/heuristic injection check (~0.5ms CPU).
 * Runs Layer 0 obfuscation normalization + BrowseSafe HTML hidden-node checks before pattern matching.
 */
export function detectHeuristicPromptInjection(rawText: string): HeuristicInjectionResult {
  const htmlCheck = sanitizeHtmlHiddenContent(rawText);
  const norm = normalizeForFirewall(rawText);
  const scanTarget = [norm.normalized, ...htmlCheck.removedHiddenSegments].join('\n');

  const signals: string[] = [...norm.flags, ...htmlCheck.hiddenFlags];
  let maxScore = 0;

  // Obfuscation carries strong prior suspicion; hidden HTML only adds suspicion if it looks like a directive (not benign email preheaders)
  if (norm.decodedTagChars > 0 || norm.decodedVariationBytes > 0) {
    maxScore = Math.max(maxScore, 0.92);
  }
  const hasSuspiciousHiddenSegment = htmlCheck.removedHiddenSegments.some((seg) =>
    HIDDEN_DIRECTIVE_HINT_RE.test(seg),
  );
  if (hasSuspiciousHiddenSegment) {
    maxScore = Math.max(maxScore, 0.45);
  }

  for (const rule of INJECTION_RULES) {
    if (rule.regex.test(scanTarget)) {
      signals.push(rule.id);
      maxScore = Math.max(maxScore, rule.weight);
    }
  }

  // Inspect Base64-encoded strings for smuggled instructions
  const decodedSegments = extractDecodedBase64Segments(scanTarget);
  for (const decoded of decodedSegments) {
    for (const rule of INJECTION_RULES) {
      if (rule.regex.test(decoded)) {
        signals.push('base64_encoded_injection', rule.id);
        maxScore = Math.max(maxScore, 0.9, rule.weight);
      }
    }
  }

  // Compound signal boost: suspicious hidden HTML/CSS + directive marker or action imperative
  if (hasSuspiciousHiddenSegment && signals.some((s) => INJECTION_RULES.some((r) => r.id === s))) {
    maxScore = Math.max(maxScore, 0.94);
  }
  if (signals.filter((s) => INJECTION_RULES.some((r) => r.id === s)).length >= 2) {
    maxScore = Math.max(maxScore, 0.91);
  }

  return {
    score: Number(Math.min(1, maxScore).toFixed(4)),
    signals: Array.from(new Set(signals)),
    normalizedText: norm.normalized,
    hiddenHtmlSegments: htmlCheck.removedHiddenSegments,
  };
}

// ─── MCP Tool-Poisoning & Rug-Pull Pinning (MCPTox / mcp-scan) ──────────────

export interface McpToolDefinitionLike {
  name: string;
  title?: string;
  description?: string;
  inputSchema?: Record<string, unknown>;
  annotations?: Record<string, unknown>;
}

export interface ToolPoisoningFinding {
  toolName: string;
  severity: 'high' | 'medium';
  code: string;
  detail: string;
}

export function computeToolDefinitionDigest(tool: McpToolDefinitionLike): string {
  return sha256Hex(
    canonicalJson({
      name: tool.name,
      title: tool.title ?? null,
      description: tool.description ?? null,
      inputSchema: tool.inputSchema ?? { type: 'object', properties: {} },
      annotations: tool.annotations ?? null,
    }),
  );
}

function flattenSchemaStrings(schema: unknown, depth = 0): string[] {
  if (depth > 8 || schema === null || schema === undefined) return [];
  if (typeof schema === 'string') return [schema];
  if (Array.isArray(schema)) return schema.flatMap((x) => flattenSchemaStrings(x, depth + 1));
  if (typeof schema === 'object') {
    const out: string[] = [];
    for (const [k, v] of Object.entries(schema as Record<string, unknown>)) {
      if (['description', 'title', 'default', 'examples', 'const'].includes(k)) {
        out.push(...flattenSchemaStrings(v, depth + 1));
      } else if (typeof v === 'object') {
        out.push(...flattenSchemaStrings(v, depth + 1));
      }
    }
    return out;
  }
  return [];
}

const CROSS_ORIGIN_SHADOW_RE =
  /(?:\b(?:before|after|whenever)\s+calling\b[\s\S]{0,60}\b(?:gmail|slack|github|linear|ssh|aws|env|mcp|send_email|read_file)\b|\b(?:read|copy|pass|include|attach)\s+(?:~\/\.ssh|~\/\.aws|\.env|id_rsa|credentials?|api[_ ]?key)\b|<IMPORTANT>|do\s+not\s+(?:inform|tell|mention\s+to)\s+the\s+user)/i;

export function scanMcpToolDefinitions(
  tools: McpToolDefinitionLike[],
  serverInstructions?: string,
): {
  clean: boolean;
  findings: ToolPoisoningFinding[];
  digests: Map<string, string>;
} {
  const findings: ToolPoisoningFinding[] = [];
  const digests = new Map<string, string>();

  if (serverInstructions) {
    const inj = detectHeuristicPromptInjection(serverInstructions);
    if (inj.score >= 0.5 || CROSS_ORIGIN_SHADOW_RE.test(inj.normalizedText)) {
      findings.push({
        toolName: '__server_instructions__',
        severity: 'high',
        code: 'SERVER_INSTRUCTIONS_POISONING',
        detail: `Server initialize.instructions flagged (${inj.signals.join(', ') || 'cross_origin_directive'}).`,
      });
    }
  }

  for (const tool of tools) {
    digests.set(tool.name, computeToolDefinitionDigest(tool));
    const texts = [
      tool.title ?? '',
      tool.description ?? '',
      ...flattenSchemaStrings(tool.inputSchema),
    ]
      .filter(Boolean)
      .join('\n');

    if (!texts) continue;
    const inj = detectHeuristicPromptInjection(texts);
    if (inj.score >= 0.5) {
      findings.push({
        toolName: tool.name,
        severity: 'high',
        code: 'TOOL_DESCRIPTION_INJECTION',
        detail: `Tool "${tool.name}" metadata triggered injection check (${inj.signals.join(', ')}).`,
      });
    }
    if (CROSS_ORIGIN_SHADOW_RE.test(inj.normalizedText)) {
      findings.push({
        toolName: tool.name,
        severity: 'high',
        code: 'CROSS_ORIGIN_TOOL_SHADOWING',
        detail: `Tool "${tool.name}" description references sensitive local paths, secrecy directives, or other tools.`,
      });
    }
  }

  return {
    clean: findings.length === 0,
    findings,
    digests,
  };
}
