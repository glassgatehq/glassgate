export class UpstreamUnauthorizedError extends Error {
  constructor(message = 'Upstream returned HTTP 401 Unauthorized') {
    super(message);
    this.name = 'UpstreamUnauthorizedError';
  }
}

export class UpstreamInsufficientScopeError extends Error {
  readonly requiredScopes: string[];
  readonly wwwAuthenticate?: string;

  constructor(
    requiredScopes: string[] = [],
    wwwAuthenticate?: string,
    message = 'Upstream returned HTTP 403 insufficient_scope',
  ) {
    super(message);
    this.name = 'UpstreamInsufficientScopeError';
    this.requiredScopes = requiredScopes;
    this.wwwAuthenticate = wwwAuthenticate;
  }
}
