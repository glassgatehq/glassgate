export class GlassgateError extends Error {
  readonly code: string;
  readonly status?: number;
  readonly details?: unknown;

  constructor(code: string, message: string, options?: { status?: number; details?: unknown }) {
    super(message);
    this.name = 'GlassgateError';
    this.code = code;
    this.status = options?.status;
    this.details = options?.details;
  }
}

export class UnauthorizedError extends GlassgateError {
  constructor(message = 'Unauthorized or expired Glassgate agent token', details?: unknown) {
    super('UNAUTHORIZED', message, { status: 401, details });
    this.name = 'UnauthorizedError';
  }
}

export class LockdownError extends GlassgateError {
  constructor(message = 'Glassgate workspace or global lockdown is active', details?: unknown) {
    super('LOCKDOWN_ACTIVE', message, { status: 403, details });
    this.name = 'LockdownError';
  }
}

export class PolicyDeniedError extends GlassgateError {
  readonly reasonCode?: string;

  constructor(message: string, reasonCode?: string, details?: unknown) {
    super('POLICY_DENIED', message, { status: 403, details });
    this.name = 'PolicyDeniedError';
    this.reasonCode = reasonCode;
  }
}

export class FirewallBlockedError extends GlassgateError {
  constructor(message: string, details?: unknown) {
    super('BLOCKED_BY_FIREWALL', message, { status: 403, details });
    this.name = 'FirewallBlockedError';
  }
}

export class ApprovalDeniedError extends GlassgateError {
  readonly requestId: string;
  constructor(requestId: string, message = 'Approval request was denied') {
    super('APPROVAL_DENIED', message, { details: { requestId } });
    this.name = 'ApprovalDeniedError';
    this.requestId = requestId;
  }
}

export class ApprovalExpiredError extends GlassgateError {
  readonly requestId: string;
  constructor(requestId: string, message = 'Approval request expired before decision') {
    super('APPROVAL_EXPIRED', message, { details: { requestId } });
    this.name = 'ApprovalExpiredError';
    this.requestId = requestId;
  }
}
