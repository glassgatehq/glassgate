import { describe, expect, it } from 'vitest';
import type { Pool } from 'pg';
import { buildApp } from '../src/app.js';

describe('Instance signup policy and invite-only lockdown', () => {
  it('sets signupOpen=false when allowPublicSignup=false and all allowlisted/admin emails are already registered', async () => {
    const fakePool = {
      query: async (sql: string, params?: unknown[]) => {
        if (sql.includes('instance_settings')) {
          return {
            rows: [{ allow_public_signup: false, allowed_signup_emails: [] }],
            rowCount: 1,
          };
        }
        if (sql.includes('COUNT(*)::text AS cnt FROM users')) {
          return { rows: [{ cnt: '1' }], rowCount: 1 };
        }
        if (sql.includes('SELECT lower(trim(email)) AS email FROM users WHERE lower(trim(email)) = ANY')) {
          const candidates = Array.isArray(params?.[0]) ? (params[0] as string[]) : [];
          return {
            rows: candidates.includes('admin@example.com') ? [{ email: 'admin@example.com' }] : [],
            rowCount: candidates.includes('admin@example.com') ? 1 : 0,
          };
        }
        return { rows: [], rowCount: 0 };
      },
    } as unknown as Pool;

    const { app } = await buildApp({
      pool: fakePool,
      telemetryDisabled: true,
      allowDevAuth: false,
      adminEmails: ['admin@example.com'],
    });

    try {
      const pubCfg = await app.inject({ method: 'GET', url: '/v1/auth/public-config' });
      expect(pubCfg.statusCode).toBe(200);
      expect(pubCfg.json()).toMatchObject({
        allowPublicSignup: false,
        requiresAllowlist: false,
        signupOpen: false,
      });

      const signupRes = await app.inject({
        method: 'POST',
        url: '/v1/auth/passkey/signup/options',
        payload: { email: 'newuser@example.com', displayName: 'New User' },
      });
      expect(signupRes.statusCode).toBe(403);
      expect(signupRes.json()).toMatchObject({ code: 'SIGNUP_DISABLED' });
    } finally {
      await app.close();
    }
  });

  it('keeps signupOpen=true only while unregistered allowlist emails remain, and always permits invite redemption', async () => {
    const fakePool = {
      query: async (sql: string) => {
        if (sql.includes('instance_settings')) {
          return {
            rows: [{ allow_public_signup: false, allowed_signup_emails: ['pending@example.com'] }],
            rowCount: 1,
          };
        }
        if (sql.includes('COUNT(*)::text AS cnt FROM users')) {
          return { rows: [{ cnt: '1' }], rowCount: 1 };
        }
        if (sql.includes('SELECT lower(trim(email)) AS email FROM users WHERE lower(trim(email)) = ANY')) {
          return { rows: [], rowCount: 0 };
        }
        if (sql.includes('FROM workspace_invites wi')) {
          return {
            rows: [
              {
                id: '00000000-0000-4000-8000-000000000010',
                workspace_id: '00000000-0000-4000-8000-000000000001',
                workspace_slug: 'alpha',
                workspace_name: 'Alpha',
                invited_email: 'invited@example.com',
                label: 'Invited User',
                role: 'approver',
                require_email_match: true,
                verification_code_hash: null,
                failed_code_attempts: 0,
                expires_at: new Date(Date.now() + 3600_000),
                consumed_at: null,
                revoked_at: null,
              },
            ],
            rowCount: 1,
          };
        }
        return { rows: [], rowCount: 0 };
      },
    } as unknown as Pool;

    const { app } = await buildApp({
      pool: fakePool,
      telemetryDisabled: true,
      allowDevAuth: false,
      adminEmails: [],
    });

    try {
      const pubCfg = await app.inject({ method: 'GET', url: '/v1/auth/public-config' });
      expect(pubCfg.statusCode).toBe(200);
      expect(pubCfg.json()).toMatchObject({
        allowPublicSignup: false,
        requiresAllowlist: true,
        signupOpen: true,
      });

      // Invite preview & options still work regardless of public signup policy
      const inviteRes = await app.inject({
        method: 'GET',
        url: '/v1/invites/gg_inv_testtoken1234567890',
      });
      expect(inviteRes.statusCode).toBe(200);
      expect(inviteRes.json()).toMatchObject({ valid: true, role: 'approver' });

      const inviteOpt = await app.inject({
        method: 'POST',
        url: '/v1/invites/gg_inv_testtoken1234567890/accept/options',
        payload: { email: 'invited@example.com', displayName: 'Invited User' },
      });
      expect(inviteOpt.statusCode).toBe(200);
      expect(inviteOpt.json()).toHaveProperty('challengeKey');
    } finally {
      await app.close();
    }
  });
});
