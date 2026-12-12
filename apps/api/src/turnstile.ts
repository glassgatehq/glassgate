export const TURNSTILE_SITEVERIFY_URL = 'https://challenges.cloudflare.com/turnstile/v0/siteverify';
export const TURNSTILE_MAX_TOKEN_LENGTH = 2048;

export interface TurnstileVerificationResult {
  ok: boolean;
  code?: 'TURNSTILE_REQUIRED' | 'TURNSTILE_FAILED';
  message?: string;
  errorCodes?: string[];
}

export async function verifyTurnstileToken(params: {
  secretKey: string;
  token?: string | null;
  remoteIp?: string;
  expectedAction?: string;
  expectedHostnames?: string[];
  fetchImpl?: typeof fetch;
}): Promise<TurnstileVerificationResult> {
  const rawToken = typeof params.token === 'string' ? params.token.trim() : '';
  if (!rawToken) {
    return {
      ok: false,
      code: 'TURNSTILE_REQUIRED',
      message: 'Please complete the security check before continuing.',
    };
  }
  if (rawToken.length > TURNSTILE_MAX_TOKEN_LENGTH) {
    return {
      ok: false,
      code: 'TURNSTILE_FAILED',
      message: 'Security verification token is invalid. Please try again.',
    };
  }

  const fetchFn = params.fetchImpl ?? fetch;
  try {
    const res = await fetchFn(TURNSTILE_SITEVERIFY_URL, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      signal: AbortSignal.timeout(10_000),
      body: JSON.stringify({
        secret: params.secretKey,
        response: rawToken,
        ...(params.remoteIp ? { remoteip: params.remoteIp } : {}),
      }),
    });
    if (!res.ok) {
      return {
        ok: false,
        code: 'TURNSTILE_FAILED',
        message: 'Security verification failed. Please try again.',
      };
    }
    const data = (await res.json()) as {
      success?: boolean;
      action?: string;
      hostname?: string;
      'error-codes'?: string[];
    };
    if (data.success !== true) {
      return {
        ok: false,
        code: 'TURNSTILE_FAILED',
        message: 'Security verification failed. Please try again.',
        errorCodes: Array.isArray(data['error-codes']) ? data['error-codes'] : undefined,
      };
    }
    if (params.expectedAction) {
      const actualAction = typeof data.action === 'string' ? data.action.trim() : '';
      if (!actualAction || actualAction !== params.expectedAction) {
        return {
          ok: false,
          code: 'TURNSTILE_FAILED',
          message: 'Security verification mismatch. Please refresh and try again.',
        };
      }
    }
    const allowedHostnames = (params.expectedHostnames ?? [])
      .map((h) => h.trim().replace(/^\[|\]$/g, '').toLowerCase())
      .filter(Boolean);
    if (allowedHostnames.length > 0) {
      const actualHost =
        typeof data.hostname === 'string'
          ? data.hostname.trim().replace(/^\[|\]$/g, '').toLowerCase()
          : '';
      if (!actualHost || !allowedHostnames.includes(actualHost)) {
        return {
          ok: false,
          code: 'TURNSTILE_FAILED',
          message: 'Security verification origin mismatch. Please refresh and try again.',
        };
      }
    }
    return { ok: true };
  } catch {
    return {
      ok: false,
      code: 'TURNSTILE_FAILED',
      message: 'Unable to verify security check. Please try again.',
    };
  }
}
