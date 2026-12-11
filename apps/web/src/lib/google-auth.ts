import { apiFetch } from './api';
import { sanitizeOAuthAuthorizeUrl } from './safe-url';

export const GOOGLE_AUTH_ERROR_MESSAGES: Record<string, string> = {
  access_denied: 'Google sign-in was cancelled.',
  email_unverified: 'Your Google account email address must be verified before signing in.',
  signup_disabled: 'New account signups are disabled on this Glassgate instance.',
  use_signup_tab: 'No Glassgate account exists for that Google email yet. Use the Create account tab to sign up.',
  account_exists_passkey:
    'An account with this email already exists. Sign in with your passkey first, then link Google from Profile.',
  identity_conflict: 'This email or Google account is already linked to a different Glassgate account.',
  invite_email_mismatch: 'Please sign in with the exact Google email address this invite was created for.',
  invite_code_invalid: 'Verification code does not match. Ask an owner for the 6-character code.',
  invite_invalid: 'This invite link is no longer active.',
  already_member: 'This account already has access.',
  state_expired: 'Your Google sign-in session expired. Please try again.',
  auth_failed: 'Could not verify your Google sign-in. Please try again.',
};

export function consumeGoogleAuthErrorFromUrl(): string | null {
  if (typeof window === 'undefined') return null;
  const params = new URLSearchParams(window.location.search);
  const code = params.get('googleAuthError');
  if (!code) return null;

  params.delete('googleAuthError');
  const nextQuery = params.toString();
  const nextUrl = `${window.location.pathname}${nextQuery ? `?${nextQuery}` : ''}${window.location.hash}`;
  window.history.replaceState({}, '', nextUrl);

  return GOOGLE_AUTH_ERROR_MESSAGES[code] ?? GOOGLE_AUTH_ERROR_MESSAGES.auth_failed!;
}

export async function startGoogleOAuthRedirect(input: {
  mode: 'signin' | 'signup' | 'invite';
  returnTo?: string;
  turnstileToken?: string;
  inviteToken?: string;
  verificationCode?: string;
}): Promise<void> {
  const res = await apiFetch<{ authorizeUrl: string }>('/v1/auth/google/start', {
    method: 'POST',
    body: JSON.stringify(input),
  });
  const safeUrl = sanitizeOAuthAuthorizeUrl(res.authorizeUrl);
  if (!safeUrl) {
    throw new Error('Blocked unsafe Google authorization URL.');
  }
  window.location.href = safeUrl;
}

export async function openGoogleOAuthPopup(input: {
  mode: 'step_up' | 'link';
  expectedEventType: 'glassgate:google_step_up' | 'glassgate:google_linked';
  returnTo?: string;
  allowRedirectFallback?: boolean;
}): Promise<{ email?: string; message?: string; redirected?: boolean }> {
  const res = await apiFetch<{ authorizeUrl: string }>('/v1/auth/google/start', {
    method: 'POST',
    body: JSON.stringify({
      mode: input.mode,
      ...(input.returnTo ? { returnTo: input.returnTo } : {}),
    }),
  });

  const safeUrl = sanitizeOAuthAuthorizeUrl(res.authorizeUrl);
  if (!safeUrl) {
    throw new Error('Blocked unsafe Google authorization URL.');
  }
  const expectedOrigin = new URL(safeUrl).origin;
  const width = 500;
  const height = 640;
  const left = Math.max(0, Math.round(window.screenX + (window.outerWidth - width) / 2));
  const top = Math.max(0, Math.round(window.screenY + (window.outerHeight - height) / 2));
  const popup = window.open(
    safeUrl,
    'glassgate-google-auth',
    `width=${width},height=${height},left=${left},top=${top},popup=yes`,
  );
  if (!popup) {
    if (input.allowRedirectFallback) {
      window.location.href = safeUrl;
      return { redirected: true };
    }
    throw new Error('Popup blocked. Allow popups for Glassgate or enroll a passkey in Profile.');
  }

  return new Promise<{ email?: string; message?: string }>((resolve, reject) => {
    let settled = false;

    const cleanup = () => {
      window.removeEventListener('message', onMessage);
      clearInterval(closePoll);
      clearTimeout(timeoutId);
    };

    const onMessage = (ev: MessageEvent) => {
      if (ev.origin !== expectedOrigin) return;
      if (!ev.data || typeof ev.data !== 'object') return;
      const msg = ev.data as {
        type?: string;
        ok?: boolean;
        message?: string;
        email?: string;
      };
      if (msg.type !== input.expectedEventType) return;
      settled = true;
      cleanup();
      if (msg.ok) {
        resolve({ email: msg.email, message: msg.message });
      } else {
        reject(new Error(msg.message ?? 'Google verification failed.'));
      }
    };

    const closePoll = setInterval(() => {
      if (popup.closed && !settled) {
        settled = true;
        cleanup();
        reject(new Error('Google verification window was closed before completing.'));
      }
    }, 300);

    const timeoutId = setTimeout(() => {
      if (!settled) {
        settled = true;
        cleanup();
        try {
          popup.close();
        } catch {
          // ignore
        }
        reject(new Error('Google verification timed out. Please try again.'));
      }
    }, 180_000);

    window.addEventListener('message', onMessage);
  });
}
