import { describe, expect, it } from 'vitest';
import { evaluateHostAccess } from '../../src/auth/policy.js';
import type { SessionPayload } from '../../src/auth/types.js';
import type { PolicyConfig } from '../../src/config/schema.js';

const policy: PolicyConfig = {
  providers: {
    'auth0-primary': {
      type: 'auth0',
      issuer: 'https://tenant.example.com/',
      clientId: 'client-1',
      clientSecret: 'secret-1',
      scopes: ['openid', 'profile', 'email'],
      groupsClaim: 'groups',
      allowedAlgs: ['RS256'],
    },
  },
  hosts: {
    'app.example.com': {
      provider: 'auth0-primary',
      requireMfa: false,
      allowedDomains: ['example.com'],
      defaultRole: 'member',
      roleMappings: { 'admin@example.com': 'admin' },
    },
    'admin.example.com': {
      provider: 'auth0-primary',
      requireMfa: true,
      allowedEmails: ['admin@example.com'],
      defaultRole: 'admin',
      upstreamAuth: {
        type: 'header',
        name: 'Authorization',
        value: 'Basic c2VjcmV0',
      },
    },
  },
};

function makeSession(overrides: Partial<SessionPayload> = {}): SessionPayload {
  return {
    providerId: 'auth0-primary',
    sub: 'auth0|123',
    email: 'admin@example.com',
    emailVerified: true,
    groups: [],
    amr: ['pwd'],
    iat: 1000,
    exp: 9999999999,
    ...overrides,
  };
}

describe('evaluateHostAccess', () => {
  it('default-denies unknown or missing hosts', () => {
    expect(evaluateHostAccess(undefined, makeSession(), policy).status).toBe('forbidden');
    expect(evaluateHostAccess('unknown.example.com', makeSession(), policy).status).toBe(
      'forbidden',
    );
  });

  it('requires authentication when session is missing', () => {
    expect(evaluateHostAccess('app.example.com', null, policy).status).toBe('unauthenticated');
  });

  it('enforces MFA on requireMfa hosts', () => {
    const withoutMfa = evaluateHostAccess(
      'admin.example.com',
      makeSession({ amr: ['pwd'] }),
      policy,
    );
    expect(withoutMfa.status).toBe('mfa_required');

    const withMfa = evaluateHostAccess(
      'admin.example.com',
      makeSession({ amr: ['pwd', 'mfa'] }),
      policy,
    );
    expect(withMfa.status).toBe('allow');
    if (withMfa.status === 'allow') {
      expect(withMfa.headers['X-Auth-User']).toBe('auth0|123');
      expect(withMfa.headers['X-Auth-Email']).toBe('admin@example.com');
      expect(withMfa.headers['X-Auth-Role']).toBe('admin');
      expect(withMfa.headers.Authorization).toBe('Basic c2VjcmV0');
    }
  });

  it('rejects unverified email for domain-based ACLs and unauthorized users', () => {
    const unverified = evaluateHostAccess(
      'app.example.com',
      makeSession({ email: 'user@example.com', emailVerified: false }),
      policy,
    );
    expect(unverified.status).toBe('forbidden');

    const wrongUser = evaluateHostAccess(
      'admin.example.com',
      makeSession({ email: 'other@example.com', amr: ['pwd', 'mfa'] }),
      policy,
    );
    expect(wrongUser.status).toBe('forbidden');
  });
});
