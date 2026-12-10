'use client';

import React, { useEffect, useRef } from 'react';

interface TurnstileRenderOptions {
  sitekey: string;
  action?: string;
  theme?: 'light' | 'dark' | 'auto';
  callback?: (token: string) => void;
  'expired-callback'?: () => void;
  'error-callback'?: () => void;
  'timeout-callback'?: () => void;
}

interface TurnstileApi {
  render: (container: HTMLElement, options: TurnstileRenderOptions) => string;
  reset: (widgetId?: string) => void;
  remove: (widgetId?: string) => void;
}

declare global {
  interface Window {
    turnstile?: TurnstileApi;
  }
}

const TURNSTILE_SCRIPT_SRC = 'https://challenges.cloudflare.com/turnstile/v0/api.js?render=explicit';

let turnstileScriptPromise: Promise<TurnstileApi> | null = null;

function loadTurnstileScript(): Promise<TurnstileApi> {
  if (typeof window === 'undefined') {
    return Promise.reject(new Error('Turnstile requires a browser environment.'));
  }
  if (window.turnstile) {
    return Promise.resolve(window.turnstile);
  }
  if (turnstileScriptPromise) {
    return turnstileScriptPromise;
  }

  turnstileScriptPromise = new Promise<TurnstileApi>((resolve, reject) => {
    const existing = document.querySelector<HTMLScriptElement>(
      `script[src="${TURNSTILE_SCRIPT_SRC}"]`,
    );
    if (existing) {
      const checkReady = () => {
        if (window.turnstile) resolve(window.turnstile);
        else reject(new Error('Turnstile failed to initialize.'));
      };
      existing.addEventListener('load', checkReady, { once: true });
      existing.addEventListener(
        'error',
        () => {
          turnstileScriptPromise = null;
          reject(new Error('Unable to load Cloudflare Turnstile.'));
        },
        { once: true },
      );
      return;
    }

    const script = document.createElement('script');
    script.src = TURNSTILE_SCRIPT_SRC;
    script.async = true;
    script.defer = true;
    script.onload = () => {
      if (window.turnstile) {
        resolve(window.turnstile);
      } else {
        turnstileScriptPromise = null;
        reject(new Error('Turnstile failed to initialize.'));
      }
    };
    script.onerror = () => {
      turnstileScriptPromise = null;
      reject(new Error('Unable to load Cloudflare Turnstile.'));
    };
    document.head.appendChild(script);
  });

  return turnstileScriptPromise;
}

export function TurnstileWidget({
  siteKey,
  action,
  resetNonce = 0,
  onToken,
  className = '',
}: {
  siteKey: string | null;
  action?: string;
  resetNonce?: number;
  onToken: (token: string | null) => void;
  className?: string;
}) {
  const containerRef = useRef<HTMLDivElement | null>(null);
  const widgetIdRef = useRef<string | null>(null);
  const onTokenRef = useRef(onToken);
  onTokenRef.current = onToken;

  useEffect(() => {
    if (!siteKey || !containerRef.current) return;
    let cancelled = false;

    onTokenRef.current(null);

    void loadTurnstileScript()
      .then((api) => {
        if (cancelled || !containerRef.current) return;
        const theme = document.documentElement.classList.contains('dark') ? 'dark' : 'light';
        widgetIdRef.current = api.render(containerRef.current, {
          sitekey: siteKey,
          ...(action ? { action } : {}),
          theme,
          callback: (token) => {
            onTokenRef.current(token);
          },
          'expired-callback': () => {
            onTokenRef.current(null);
          },
          'error-callback': () => {
            onTokenRef.current(null);
          },
          'timeout-callback': () => {
            onTokenRef.current(null);
          },
        });
      })
      .catch(() => {
        if (!cancelled) onTokenRef.current(null);
      });

    return () => {
      cancelled = true;
      if (widgetIdRef.current && window.turnstile) {
        try {
          window.turnstile.remove(widgetIdRef.current);
        } catch {
          // ignore cleanup failures
        }
        widgetIdRef.current = null;
      }
    };
  }, [siteKey, action]);

  useEffect(() => {
    if (resetNonce === 0) return;
    onTokenRef.current(null);
    if (widgetIdRef.current && window.turnstile) {
      try {
        window.turnstile.reset(widgetIdRef.current);
      } catch {
        // ignore reset failures
      }
    }
  }, [resetNonce]);

  if (!siteKey) return null;

  return (
    <div
      ref={containerRef}
      data-testid="turnstile-widget"
      className={`flex min-h-[65px] items-center justify-center ${className}`}
    />
  );
}
