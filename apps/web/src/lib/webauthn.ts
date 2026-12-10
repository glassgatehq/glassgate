export function getLocalhostPasskeyUrl(): string | null {
  if (typeof window === 'undefined') return null;
  const host = window.location.hostname.toLowerCase();
  if (host === '127.0.0.1' || host === '[::1]' || host === '::1') {
    const port = window.location.port ? `:${window.location.port}` : '';
    return `${window.location.protocol}//localhost${port}${window.location.pathname}${window.location.search}`;
  }
  return null;
}

export function formatPasskeyError(err: unknown): string {
  if (!(err instanceof Error)) return 'Passkey authentication failed';
  if (err.name === 'NotAllowedError') {
    return 'Passkey prompt was cancelled or timed out. Please try again.';
  }
  if (err.message.includes('RP ID') && err.message.includes('invalid')) {
    return 'Passkeys cannot run on an IP address like 127.0.0.1. Open glassgate on localhost instead.';
  }
  return err.message;
}
