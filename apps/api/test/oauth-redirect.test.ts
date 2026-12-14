import { describe, expect, it } from 'vitest';
import { isAllowedOAuthRedirectUri, matchesRegisteredRedirectUri } from '../src/oauth-redirect.js';

describe('OAuth 2.1 / RFC 8252 §7.3 redirect_uri validation & matching', () => {
  it('allows dynamic ephemeral ports on loopback HTTP redirect URIs (CIMD + native apps)', () => {
    const opencodeCimdRedirects = [
      'http://127.0.0.1/callback',
      'http://localhost/callback',
      'http://127.0.0.1/mcp/oauth/callback',
    ];

    expect(matchesRegisteredRedirectUri(opencodeCimdRedirects, 'http://127.0.0.1:62263/callback')).toBe(true);
    expect(matchesRegisteredRedirectUri(opencodeCimdRedirects, 'http://127.0.0.1/callback')).toBe(true);
    expect(matchesRegisteredRedirectUri(opencodeCimdRedirects, 'http://localhost:19877/callback')).toBe(true);
    expect(matchesRegisteredRedirectUri(opencodeCimdRedirects, 'http://127.0.0.1:41234/mcp/oauth/callback')).toBe(true);
    expect(matchesRegisteredRedirectUri(['http://[::1]/callback'], 'http://[::1]:54321/callback')).toBe(true);
    expect(matchesRegisteredRedirectUri(['http://127.0.0.1:9876/callback'], 'http://127.0.0.1:43210/callback')).toBe(true);
  });

  it('rejects cross-host loopback confusion, path/query mismatches, traversal, fragments, and credentials', () => {
    expect(matchesRegisteredRedirectUri(['http://127.0.0.1/callback'], 'http://localhost:62263/callback')).toBe(false);
    expect(matchesRegisteredRedirectUri(['http://127.0.0.1/callback'], 'http://[::1]:62263/callback')).toBe(false);
    expect(matchesRegisteredRedirectUri(['http://127.0.0.1/callback'], 'http://127.0.0.1:62263/evil')).toBe(false);
    expect(matchesRegisteredRedirectUri(['http://127.0.0.1/callback'], 'http://127.0.0.1:62263/callback/extra')).toBe(false);
    expect(matchesRegisteredRedirectUri(['http://127.0.0.1/callback'], 'http://127.0.0.1:62263/callback?x=1')).toBe(false);
    expect(matchesRegisteredRedirectUri(['http://127.0.0.1/callback'], 'http://127.0.0.1:62263/a/../callback')).toBe(false);
    expect(matchesRegisteredRedirectUri(['http://127.0.0.1/callback'], 'http://127.0.0.1:62263/callback#frag')).toBe(false);
    expect(matchesRegisteredRedirectUri(['http://127.0.0.1/callback'], 'http://user:pass@127.0.0.1:62263/callback')).toBe(false);
    expect(matchesRegisteredRedirectUri(['https://127.0.0.1/callback'], 'http://127.0.0.1:62263/callback')).toBe(false);
    expect(matchesRegisteredRedirectUri(['http://127.0.0.1/callback'], 'https://127.0.0.1:62263/callback')).toBe(false);
  });

  it('enforces exact string equality for non-loopback HTTPS and custom IDE schemes', () => {
    const registered = ['https://client.example.com/oauth/callback', 'cursor://anysphere.cursor-mcp/oauth/callback'];
    expect(matchesRegisteredRedirectUri(registered, 'https://client.example.com/oauth/callback')).toBe(true);
    expect(matchesRegisteredRedirectUri(registered, 'cursor://anysphere.cursor-mcp/oauth/callback')).toBe(true);
    expect(matchesRegisteredRedirectUri(registered, 'https://client.example.com:8443/oauth/callback')).toBe(false);
    expect(matchesRegisteredRedirectUri(registered, 'https://evil.example.com/oauth/callback')).toBe(false);
    expect(matchesRegisteredRedirectUri(registered, 'https://client.example.com/oauth/callback#frag')).toBe(false);
  });

  it('validates allowed DCR redirect URIs including IPv6 loopback and blocks fragments/credentials', () => {
    expect(isAllowedOAuthRedirectUri('http://127.0.0.1:19877/callback')).toBe(true);
    expect(isAllowedOAuthRedirectUri('http://localhost/callback')).toBe(true);
    expect(isAllowedOAuthRedirectUri('http://[::1]:5555/callback')).toBe(true);
    expect(isAllowedOAuthRedirectUri('https://app.example.com/callback')).toBe(true);
    expect(isAllowedOAuthRedirectUri('cursor://anysphere.cursor-mcp/oauth/callback')).toBe(true);
    expect(isAllowedOAuthRedirectUri('vscode://publisher.ext/callback')).toBe(true);

    expect(isAllowedOAuthRedirectUri('http://evil.example.com/callback')).toBe(false);
    expect(isAllowedOAuthRedirectUri('http://127.0.0.1:19877/callback#frag')).toBe(false);
    expect(isAllowedOAuthRedirectUri('http://user@127.0.0.1:19877/callback')).toBe(false);
    expect(isAllowedOAuthRedirectUri('javascript:alert(1)')).toBe(false);
  });
});
