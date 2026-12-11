import crypto from 'node:crypto';
import {
  canonicalJson,
  CLOUDFLARE_CLEF_MODELS,
  sha256Hex,
  type FirewallOutcome,
} from '@glassgate/contracts';

export interface DecisionQuestionInput {
  id: string;
  instructions: string;
}

export interface DecisionAnswerResult {
  id: string;
  probability: number; // P(true) in [0, 1]
  confidence: number;  // |2p - 1| in [0, 1]
}

export interface DecisionBatchResult {
  provider: string;
  model: string;
  tokensEvaluated: number;
  latencyMs: number;
  costMicrocents: number;
  cached: boolean;
  answers: Record<string, DecisionAnswerResult>;
}

export interface ContentInspectionResult {
  provider: string;
  model: string;
  injectionScore: number; // [0, 1]
  piiSpans?: Array<{ label: string; start: number; end: number; text?: string }>;
  redactedText?: string;
  tokensEvaluated: number;
  latencyMs: number;
  costMicrocents: number;
}

export interface WebhookHookPayload {
  id: string;
  type: 'glassgate.firewall.before_execute' | 'glassgate.firewall.after_execute';
  timestamp: string;
  metadata: {
    workspaceId: string;
    sessionId: string;
    hookId: string;
    traceId: string;
  };
  data: {
    provider: string;
    tool: string;
    accessMode: 'read' | 'write';
    destination?: string;
    arguments: Record<string, unknown>;
    toolResult?: unknown;
  };
}

export interface WebhookHookResponse {
  action: 'continue' | 'block';
  message?: string;
  override?: {
    arguments?: Record<string, unknown>;
    toolResult?: unknown;
  };
}

export interface FirewallProviderOptions {
  sidecarUrl?: string;
  cloudflareAccountId?: string;
  cloudflareApiToken?: string;
  cloudflareModel?: string;
  typesafeApiKey?: string;
  typesafeBaseUrl?: string;
  typesafeModel?: string;
  /**
   * Optional isolated evaluator (e.g. apps/executor) used when workspace BYOK credentials
   * are envelope-encrypted outside apps/api so API never sees decrypted tokens.
   */
  sealedSystemOneEvaluator?: (params: {
    provider: 'cloudflare_clef' | 'typesafe_jev';
    state: string;
    questions: DecisionQuestionInput[];
  }) => Promise<DecisionBatchResult | null>;
  hasSealedCloudflareClef?: boolean;
  hasSealedTypesafeJev?: boolean;
  /**
   * Optional SSRF validator invoked immediately before calling a workspace webhook URL.
   * Rejects non-HTTPS, private/loopback IPs, or blocked hosts (fail closed).
   */
  validateWebhookUrl?: (url: string) => Promise<void>;
  fetchImpl?: typeof fetch;
  timeoutMs?: number;
}

export function estimateTokenCount(text: string): number {
  if (!text) return 0;
  return Math.max(1, Math.ceil(text.length / 4));
}

export function estimateCostMicrocents(tokens: number, usdPerMillionTokens: number): number {
  // 1 USD = 100 cents = 100_000_000 microcents? Wait: 1 cent = 10_000 microcents => $1 = 1_000_000 microcents
  // At $0.038 / 1M tokens => 0.038 microcents per token => ceil(tokens * usdPerMillionTokens)
  return Math.max(0, Math.round(tokens * usdPerMillionTokens));
}

class DecisionCache {
  private readonly store = new Map<string, { expiresAt: number; value: DecisionBatchResult }>();
  private readonly maxEntries = 2000;
  private readonly ttlMs = 300_000;

  get(key: string): DecisionBatchResult | null {
    const hit = this.store.get(key);
    if (!hit) return null;
    if (Date.now() > hit.expiresAt) {
      this.store.delete(key);
      return null;
    }
    return { ...hit.value, cached: true, latencyMs: 0, costMicrocents: 0 };
  }

  set(key: string, value: DecisionBatchResult) {
    this.store.delete(key);
    this.store.set(key, { expiresAt: Date.now() + this.ttlMs, value });
    if (this.store.size > this.maxEntries) {
      const oldest = this.store.keys().next().value;
      if (oldest) this.store.delete(oldest);
    }
  }
}

export class FirewallProviderClient {
  private readonly opts: FirewallProviderOptions;
  private readonly cache = new DecisionCache();

  constructor(opts: FirewallProviderOptions = {}) {
    this.opts = opts;
  }

  private get fetcher(): typeof fetch {
    return this.opts.fetchImpl ?? fetch;
  }

  hasLocalSidecar(): boolean {
    return Boolean(this.opts.sidecarUrl);
  }

  hasCloudflareClef(): boolean {
    return Boolean(
      this.opts.hasSealedCloudflareClef ||
        (this.opts.cloudflareAccountId && this.opts.cloudflareApiToken),
    );
  }

  hasTypesafeJev(): boolean {
    return Boolean(this.opts.hasSealedTypesafeJev || this.opts.typesafeApiKey);
  }

  /**
   * Calls local self-hosted ONNX sidecar (apps/firewall running Horizon-Labs / Wolf Defender / PII Redactor).
   */
  async inspectContentLocal(text: string, options?: { redactPii?: boolean }): Promise<ContentInspectionResult | null> {
    if (!this.opts.sidecarUrl) return null;
    const t0 = Date.now();
    const url = `${this.opts.sidecarUrl.replace(/\/+$/, '')}/v1/inspect`;
    const res = await this.fetcher(url, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        text,
        redact_pii: options?.redactPii ?? false,
      }),
      signal: AbortSignal.timeout(this.opts.timeoutMs ?? 2500),
    });
    if (!res.ok) {
      throw new Error(`Local firewall sidecar failed (HTTP ${res.status})`);
    }
    const json = (await res.json()) as {
      injection_score?: number;
      model?: string;
      redacted_text?: string;
      pii_spans?: Array<{ label: string; start: number; end: number; text?: string }>;
      tokens_evaluated?: number;
    };
    const tokens = json.tokens_evaluated ?? estimateTokenCount(text);
    return {
      provider: 'local_sidecar',
      model: json.model ?? 'Horizon-Labs/prompt-injection-guard-small',
      injectionScore: Number(json.injection_score ?? 0),
      redactedText: json.redacted_text,
      piiSpans: json.pii_spans,
      tokensEvaluated: tokens,
      latencyMs: Date.now() - t0,
      costMicrocents: 0,
    };
  }

  /**
   * Evaluates one or more Noul (yes/no) System One questions over a shared state.
   * Supports Cloudflare Clef-flash ($0.038/1M), TypeSafe Jev ($0.042/1M), or local Strands Decider sidecar.
   */
  async evaluateSystemOne(params: {
    preferredProvider: 'hybrid' | 'local' | 'cloudflare_clef' | 'typesafe_jev' | 'heuristic_only';
    state: string;
    questions: DecisionQuestionInput[];
  }): Promise<DecisionBatchResult | null> {
    if (params.questions.length === 0 || params.preferredProvider === 'heuristic_only') {
      return null;
    }

    const cacheKey = sha256Hex(
      canonicalJson({
        p: params.preferredProvider,
        s: params.state,
        q: params.questions,
      }),
    );
    const cached = this.cache.get(cacheKey);
    if (cached) return cached;

    const order = this.resolveProviderOrder(params.preferredProvider);
    let lastError: Error | null = null;
    for (const candidate of order) {
      try {
        let out: DecisionBatchResult | null = null;
        if (candidate === 'local' && this.hasLocalSidecar()) {
          out = await this.callLocalSystemOne(params.state, params.questions);
        } else if (candidate === 'cloudflare_clef' && this.hasCloudflareClef()) {
          if (this.opts.hasSealedCloudflareClef && this.opts.sealedSystemOneEvaluator) {
            out = await this.opts.sealedSystemOneEvaluator({
              provider: 'cloudflare_clef',
              state: params.state,
              questions: params.questions,
            });
          } else if (this.opts.cloudflareAccountId && this.opts.cloudflareApiToken) {
            out = await this.callCloudflareClef(params.state, params.questions);
          }
        } else if (candidate === 'typesafe_jev' && this.hasTypesafeJev()) {
          if (this.opts.hasSealedTypesafeJev && this.opts.sealedSystemOneEvaluator) {
            out = await this.opts.sealedSystemOneEvaluator({
              provider: 'typesafe_jev',
              state: params.state,
              questions: params.questions,
            });
          } else if (this.opts.typesafeApiKey) {
            out = await this.callTypesafeJev(params.state, params.questions);
          }
        }
        if (out) {
          this.cache.set(cacheKey, out);
          return out;
        }
      } catch (err) {
        lastError = err instanceof Error ? err : new Error(String(err));
      }
    }

    if (lastError) {
      throw lastError;
    }
    return null;
  }

  private resolveProviderOrder(
    preferred: 'hybrid' | 'local' | 'cloudflare_clef' | 'typesafe_jev',
  ): Array<'local' | 'cloudflare_clef' | 'typesafe_jev'> {
    if (preferred === 'local') return ['local'];
    if (preferred === 'cloudflare_clef') return ['cloudflare_clef', 'local'];
    if (preferred === 'typesafe_jev') return ['typesafe_jev', 'cloudflare_clef', 'local'];
    // hybrid: prefer free local sidecar first if deployed, then ultra-cheap Cloudflare Clef-flash, then Jev
    return ['local', 'cloudflare_clef', 'typesafe_jev'];
  }

  private async callLocalSystemOne(
    state: string,
    questions: DecisionQuestionInput[],
  ): Promise<DecisionBatchResult> {
    const t0 = Date.now();
    const url = `${this.opts.sidecarUrl!.replace(/\/+$/, '')}/v1/systemone`;
    const bodyQuestions: Record<string, { type: 'noul'; instructions: string }> = {};
    for (const q of questions) {
      bodyQuestions[q.id] = { type: 'noul', instructions: q.instructions };
    }
    const res = await this.fetcher(url, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ state, questions: bodyQuestions }),
      signal: AbortSignal.timeout(this.opts.timeoutMs ?? 3000),
    });
    if (!res.ok) {
      throw new Error(`Local SystemOne sidecar error (HTTP ${res.status})`);
    }
    const json = (await res.json()) as {
      model?: string;
      answers?: Record<string, { noul?: number; probability?: number }>;
    };
    const tokens = estimateTokenCount(state) + questions.reduce((acc, q) => acc + estimateTokenCount(q.instructions), 0);
    const answers: Record<string, DecisionAnswerResult> = {};
    for (const q of questions) {
      const a = json.answers?.[q.id];
      const p = clamp01(a?.noul ?? a?.probability ?? 0);
      answers[q.id] = { id: q.id, probability: p, confidence: Math.abs(2 * p - 1) };
    }
    return {
      provider: 'local_sidecar',
      model: json.model ?? 'StrandsAgents/strands-decider',
      tokensEvaluated: tokens,
      latencyMs: Date.now() - t0,
      costMicrocents: 0,
      cached: false,
      answers,
    };
  }

  private async callCloudflareClef(
    state: string,
    questions: DecisionQuestionInput[],
  ): Promise<DecisionBatchResult> {
    const t0 = Date.now();
    const model = this.opts.cloudflareModel ?? '@cf/cloudflare/clef-flash';
    if (!(CLOUDFLARE_CLEF_MODELS as readonly string[]).includes(model)) {
      throw new Error(`Unsupported Cloudflare Clef model: ${model}`);
    }
    // Cloudflare Workers AI requires the short model selector ("clef" | "clef-flash" | "clef-omni") in the JSON body
    const bodyModelSelector = model.replace(/^@cf\/cloudflare\//, '').trim() || 'clef-flash';
    const url = `https://api.cloudflare.com/client/v4/accounts/${encodeURIComponent(this.opts.cloudflareAccountId!)}/ai/run/${model}`;
    const bodyQuestions: Record<string, { type: 'noul'; instructions: string }> = {};
    for (const q of questions) {
      bodyQuestions[q.id] = { type: 'noul', instructions: q.instructions };
    }

    const res = await this.fetcher(url, {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${this.opts.cloudflareApiToken!}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ model: bodyModelSelector, state, questions: bodyQuestions }),
      signal: AbortSignal.timeout(this.opts.timeoutMs ?? 3000),
    });
    if (!res.ok) {
      throw new Error(`Cloudflare Clef error (HTTP ${res.status})`);
    }
    const json = (await res.json()) as {
      result?: {
        answers?: Record<string, number | { noul?: number; probability?: number }>;
        usage?: { prompt_tokens?: number; input_tokens?: number };
      };
      answers?: Record<string, number | { noul?: number; probability?: number }>;
    };
    const rawAnswers = json.result?.answers ?? json.answers ?? {};
    const tokens =
      json.result?.usage?.prompt_tokens ??
      json.result?.usage?.input_tokens ??
      estimateTokenCount(state) + questions.reduce((acc, q) => acc + estimateTokenCount(q.instructions), 0);

    const answers: Record<string, DecisionAnswerResult> = {};
    for (const q of questions) {
      const a = rawAnswers[q.id];
      const rawP = typeof a === 'number' ? a : (a?.noul ?? a?.probability ?? 0);
      const p = clamp01(rawP);
      answers[q.id] = { id: q.id, probability: p, confidence: Math.abs(2 * p - 1) };
    }
    const usdPerMillion =
      bodyModelSelector === 'clef' ? 0.24 : bodyModelSelector === 'clef-omni' ? 0.15 : 0.038;
    return {
      provider: 'cloudflare_clef',
      model,
      tokensEvaluated: tokens,
      latencyMs: Date.now() - t0,
      costMicrocents: estimateCostMicrocents(tokens, usdPerMillion),
      cached: false,
      answers,
    };
  }

  private async callTypesafeJev(
    state: string,
    questions: DecisionQuestionInput[],
  ): Promise<DecisionBatchResult> {
    const t0 = Date.now();
    const baseUrl = (this.opts.typesafeBaseUrl ?? 'https://api.typesafe.ai').replace(/\/+$/, '');
    const model = this.opts.typesafeModel ?? 'jev-latest';
    const bodyQuestions: Record<string, { type: 'noul'; instructions: string }> = {};
    for (const q of questions) {
      bodyQuestions[q.id] = { type: 'noul', instructions: q.instructions };
    }

    const res = await this.fetcher(`${baseUrl}/v1/systemone`, {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${this.opts.typesafeApiKey!}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ model, state, questions: bodyQuestions }),
      signal: AbortSignal.timeout(this.opts.timeoutMs ?? 4000),
    });
    if (!res.ok) {
      throw new Error(`TypeSafe Jev error (HTTP ${res.status})`);
    }
    const json = (await res.json()) as {
      answers?: Record<string, { noul?: number; probability?: number }>;
      usage?: { input_tokens?: number; prompt_tokens?: number };
    };
    const tokens =
      json.usage?.input_tokens ??
      json.usage?.prompt_tokens ??
      estimateTokenCount(state) + questions.reduce((acc, q) => acc + estimateTokenCount(q.instructions), 0);

    const answers: Record<string, DecisionAnswerResult> = {};
    for (const q of questions) {
      const a = json.answers?.[q.id];
      const p = clamp01(a?.noul ?? a?.probability ?? 0);
      answers[q.id] = { id: q.id, probability: p, confidence: Math.abs(2 * p - 1) };
    }
    return {
      provider: 'typesafe_jev',
      model,
      tokensEvaluated: tokens,
      latencyMs: Date.now() - t0,
      costMicrocents: estimateCostMicrocents(tokens, 0.042),
      cached: false,
      answers,
    };
  }

  async invokeWebhook(params: {
    url: string;
    secret?: string;
    timeoutMs: number;
    fallbackAction: 'block' | 'continue';
    payload: WebhookHookPayload;
  }): Promise<{
    outcome: FirewallOutcome;
    status: 'evaluated' | 'unavailable';
    message?: string;
    override?: WebhookHookResponse['override'];
    latencyMs: number;
  }> {
    const t0 = Date.now();
    const rawBody = JSON.stringify(params.payload);
    const headers: Record<string, string> = {
      'Content-Type': 'application/json',
    };
    if (params.secret) {
      const sig = crypto.createHmac('sha256', params.secret).update(rawBody).digest('hex');
      headers['X-Glassgate-Signature-256'] = `sha256=${sig}`;
    }

    try {
      if (this.opts.validateWebhookUrl) {
        await this.opts.validateWebhookUrl(params.url);
      }
      const res = await this.fetcher(params.url, {
        method: 'POST',
        headers,
        body: rawBody,
        redirect: 'manual',
        signal: AbortSignal.timeout(Math.min(5000, Math.max(100, params.timeoutMs))),
      });
      if (res.status >= 300 && res.status < 400) {
        return {
          outcome: params.fallbackAction === 'block' ? 'block' : 'allow',
          status: 'unavailable',
          message: `Webhook redirect (HTTP ${res.status}) blocked`,
          latencyMs: Date.now() - t0,
        };
      }
      if (res.status !== 200) {
        return {
          outcome: params.fallbackAction === 'block' ? 'block' : 'allow',
          status: 'unavailable',
          message: `Webhook returned HTTP ${res.status}`,
          latencyMs: Date.now() - t0,
        };
      }
      const json = (await res.json()) as WebhookHookResponse;
      if (json.action === 'block') {
        return {
          outcome: 'block',
          status: 'evaluated',
          message: json.message ?? 'Blocked by firewall webhook',
          latencyMs: Date.now() - t0,
        };
      }
      if (json.action === 'continue') {
        return {
          outcome: json.override ? 'allow_redacted' : 'allow',
          status: 'evaluated',
          override: json.override,
          latencyMs: Date.now() - t0,
        };
      }
      return {
        outcome: params.fallbackAction === 'block' ? 'block' : 'allow',
        status: 'unavailable',
        message: 'Malformed webhook response',
        latencyMs: Date.now() - t0,
      };
    } catch (err) {
      return {
        outcome: params.fallbackAction === 'block' ? 'block' : 'allow',
        status: 'unavailable',
        message: err instanceof Error ? err.message : 'Webhook failed',
        latencyMs: Date.now() - t0,
      };
    }
  }
}

function clamp01(n: number): number {
  if (!Number.isFinite(n)) return 0;
  return Math.max(0, Math.min(1, n));
}
