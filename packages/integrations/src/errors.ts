export class UpstreamUnauthorizedError extends Error {
  constructor(message = 'Upstream returned HTTP 401 Unauthorized') {
    super(message);
    this.name = 'UpstreamUnauthorizedError';
  }
}
