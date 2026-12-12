import { describe, it, expect } from 'vitest';
import { z } from 'zod';
import {
  ApprovalChallengeRequestSchema,
  ApproveApprovalRequestSchema,
  EnrollApprovalKeySchema,
  EnrollDeviceSchema,
  IsoTimestampSchema,
  RegisterPushSchema,
  UuidSchema,
} from '../src/schemas.js';
import {
  API_CONTRACTS,
  RealtimeEventSchema,
  buildOpenApiDocument,
  interpolateContractPath,
  validateContractResponse,
  zodToJsonSchema,
  type EndpointContract,
} from '../src/api.js';

describe('API Contracts Registry & OpenAPI Generation', () => {
  it('registers unique method+path entries with consistent path parameter schemas', () => {
    const seen = new Set<string>();
    for (const [key, raw] of Object.entries(API_CONTRACTS)) {
      const contract = raw as EndpointContract;
      const sig = `${contract.method} ${contract.path}`;
      expect(seen.has(sig), `Duplicate contract route: ${sig} (${key})`).toBe(false);
      seen.add(sig);

      const pathParamNames = Array.from(contract.path.matchAll(/:([A-Za-z0-9_]+)/g)).map((m) => m[1]!);
      if (pathParamNames.length > 0) {
        expect(contract.params, `Contract "${key}" has path params but no params schema`).toBeDefined();
        const json = zodToJsonSchema(contract.params!);
        const props = (json.properties ?? {}) as Record<string, unknown>;
        for (const p of pathParamNames) {
          expect(props[p], `Contract "${key}" missing param "${p}" in params schema`).toBeDefined();
        }
      }

      const statusCodes = Object.keys(contract.responses).map(Number);
      expect(statusCodes.some((s) => s >= 200 && s < 300)).toBe(true);
    }
  });

  it('interpolates contract paths and rejects missing path parameters', () => {
    const url = interpolateContractPath(
      '/v1/agents/:id/rules/:ruleId',
      { id: '11111111-1111-4111-8111-111111111111', ruleId: '22222222-2222-4222-8222-222222222222' },
      { workspaceId: '33333333-3333-4333-8333-333333333333', ignored: undefined },
    );
    expect(url).toBe(
      '/v1/agents/11111111-1111-4111-8111-111111111111/rules/22222222-2222-4222-8222-222222222222?workspaceId=33333333-3333-4333-8333-333333333333',
    );
    expect(() => interpolateContractPath('/v1/agents/:id', {})).toThrow(/Missing path parameter "id"/);
  });

  it('validates contract responses and surfaces clear schema errors', () => {
    const ok = validateContractResponse('healthz', 200, {
      status: 'ok',
      service: 'glassgate-api',
      version: '0.3.0',
    });
    expect(ok.ok).toBe(true);

    const badPayload = validateContractResponse('healthz', 200, { status: 'broken' });
    expect(badPayload.ok).toBe(false);
    if (!badPayload.ok) {
      expect(badPayload.error).toContain('Response schema mismatch');
    }

    const badStatus = validateContractResponse('healthz', 500, {});
    expect(badStatus.ok).toBe(false);
    if (!badStatus.ok) {
      expect(badStatus.error).toContain('Unexpected status 500');
    }
  });

  it('converts complex Zod schemas to JSON Schema cleanly', () => {
    const sample = z.object({
      id: z.string().uuid(),
      email: z.string().email().optional(),
      tags: z.array(z.string().min(1)).default([]),
      mode: z.enum(['a', 'b']),
      meta: z.record(z.string(), z.unknown()).nullable(),
    });
    const json = zodToJsonSchema(sample);
    expect(json).toMatchObject({
      type: 'object',
      required: ['id', 'mode', 'meta'],
      properties: {
        id: { type: 'string', format: 'uuid' },
        email: { type: 'string', format: 'email' },
        tags: { type: 'array', items: { type: 'string', minLength: 1 }, default: [] },
        mode: { type: 'string', enum: ['a', 'b'] },
        meta: { type: ['object', 'null'] },
      },
    });
  });

  it('builds a valid OpenAPI 3.1.0 document from API_CONTRACTS', () => {
    const spec = buildOpenApiDocument({ serverUrl: 'http://127.0.0.1:4000' }) as {
      openapi: string;
      info: { title: string; license: { identifier: string } };
      servers: Array<{ url: string }>;
      paths: Record<string, Record<string, { operationId: string }>>;
      components: { securitySchemes: Record<string, unknown>; schemas: Record<string, unknown> };
    };

    expect(spec.openapi).toBe('3.1.0');
    expect(spec.info.license.identifier).toBe('AGPL-3.0-only');
    expect(spec.servers[0]?.url).toBe('http://127.0.0.1:4000');
    expect(spec.paths['/healthz']?.get?.operationId).toBe('healthz');
    expect(spec.paths['/v1/agents/{id}/rules/{ruleId}']?.delete?.operationId).toBe('revokeAgentRule');
    expect(spec.components.securitySchemes.bearerAuth).toBeDefined();
    expect(spec.components.schemas.ApiError).toBeDefined();
  });

  it('validates discriminated RealtimeEventSchema payloads', () => {
    expect(
      RealtimeEventSchema.safeParse({
        type: 'security.lockdown',
        securityEpoch: 5,
        reason: 'Owner triggered emergency lockdown',
      }).success,
    ).toBe(true);
    expect(
      RealtimeEventSchema.safeParse({
        type: 'unknown.event',
      }).success,
    ).toBe(false);
  });

  it('preserves backward compatibility for older macOS and iOS companion payloads', () => {
    // Standard v4, uppercase Swift UUID().uuidString, nil UUID, and legacy PostgreSQL hex UUIDs
    expect(UuidSchema.safeParse('20000000-0000-4000-8000-000000000001').success).toBe(true);
    expect(UuidSchema.safeParse('550E8400-E29B-41D4-A716-446655440000').success).toBe(true);
    expect(UuidSchema.safeParse('00000000-0000-0000-0000-000000000000').success).toBe(true);
    expect(UuidSchema.safeParse('11111111-1111-1111-1111-111111111111').success).toBe(true);
    expect(UuidSchema.safeParse('not-a-uuid').success).toBe(false);
    expect(zodToJsonSchema(UuidSchema)).toMatchObject({ type: 'string', format: 'uuid' });

    // Swift ISO8601DateFormatter variants (UTC Z, fractional seconds, numeric offsets)
    expect(IsoTimestampSchema.safeParse('2026-12-10T07:16:07Z').success).toBe(true);
    expect(IsoTimestampSchema.safeParse('2026-12-10T07:16:07.123Z').success).toBe(true);
    expect(IsoTimestampSchema.safeParse('2026-12-10T07:16:07+02:00').success).toBe(true);
    expect(IsoTimestampSchema.safeParse('2026-12-10T07:16:07.123456+00:00').success).toBe(true);

    // Older companion payloads with omitted defaults or extra forward-compatible fields
    const enroll = EnrollDeviceSchema.parse({
      pairingToken: 'gg_pair_legacy_token_12345',
      publicKeyPem: '-----BEGIN PUBLIC KEY-----\nMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQc=\n-----END PUBLIC KEY-----',
      algorithm: 'ecdsa-p256-sha256',
      legacyUnusedField: 'ignored-by-default',
      possessionSignatureBase64: 'c2lnbmF0dXJlLWJhc2U2NC1wYXlsb2Fk',
    });
    expect(enroll.purpose).toBe('approval');
    expect(enroll.capabilities).toEqual([]);

    const keyEnroll = EnrollApprovalKeySchema.parse({
      publicKeyPem: '-----BEGIN PUBLIC KEY-----\nMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQc=\n-----END PUBLIC KEY-----',
      possessionSignatureBase64: 'c2lnbmF0dXJlLWJhc2U2NC1wYXlsb2Fk',
    });
    expect(keyEnroll.algorithm).toBe('ecdsa-p256-sha256');
    expect(keyEnroll.capabilities).toEqual(['biometric_approval', 'macos_secure_enclave']);

    const push = RegisterPushSchema.parse({
      deviceId: '550E8400-E29B-41D4-A716-446655440000',
      apnsToken: '0123456789abcdef0123456789abcdef',
    });
    expect(push.environment).toBe('sandbox');

    const challenge = ApprovalChallengeRequestSchema.parse({});
    expect(challenge.grantMode).toBe('once');

    const approve = ApproveApprovalRequestSchema.parse({ ownerSessionConfirm: true });
    expect(approve.ownerSessionConfirm).toBe(true);
  });

  it('rejects oversized length-constrained arrays without per-element issue explosion (CVE-2023-54404)', () => {
    const schema = z.array(z.string().min(1)).max(50);
    const oversizedInvalid = Array.from({ length: 10_000 }, () => 123);
    const result = schema.safeParse(oversizedInvalid);
    expect(result.success).toBe(false);
    if (!result.success) {
      expect(result.error.issues.length).toBe(1);
      expect(result.error.issues[0]?.code).toBe('too_big');
    }
  });
});
