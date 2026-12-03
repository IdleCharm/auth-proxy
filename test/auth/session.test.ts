import { describe, expect, it } from 'vitest';
import { extractCookieValue, SessionManager } from '../../src/auth/session.js';
import { AuthStateStore } from '../../src/auth/state-store.js';

describe('SessionManager and AuthStateStore', () => {
  const key = Uint8Array.from(Buffer.alloc(32, 42));

  it('seals and unseals JWE session cookies and rejects tampering', async () => {
    const manager = new SessionManager({
      sessionKey: key,
      cookieName: 'auth_proxy_session',
      cookieDomain: '.example.com',
      ttlSeconds: 3600,
      secure: true,
    });

    const token = await manager.seal('auth0-primary', {
      sub: 'auth0|user-1',
      email: 'alice@example.com',
      emailVerified: true,
      name: 'Alice',
      groups: ['admins'],
      amr: ['pwd', 'mfa'],
      acr: 'http://schemas.openid.net/pape/policies/2007/06/multi-factor',
    });

    const session = await manager.unseal(token);
    expect(session?.sub).toBe('auth0|user-1');
    expect(session?.email).toBe('alice@example.com');
    expect(session?.amr).toEqual(['pwd', 'mfa']);
    expect(session?.groups).toEqual(['admins']);

    // Tampered token must fail decryption.
    const tampered = `${token.slice(0, -4)}xxxx`;
    expect(await manager.unseal(tampered)).toBeNull();

    const header = manager.buildSetCookieHeader(token);
    expect(header).toContain('HttpOnly');
    expect(header).toContain('Secure');
    expect(header).toContain('SameSite=Lax');
    expect(header).toContain('Domain=.example.com');

    expect(
      extractCookieValue(`other=1; auth_proxy_session=${token}; foo=bar`, 'auth_proxy_session'),
    ).toBe(token);
  });

  it('enforces single-use and TTL expiry on AuthStateStore', () => {
    let now = 1_000_000;
    const store = new AuthStateStore({
      ttlMs: 5_000,
      maxEntries: 2,
      now: () => now,
    });

    store.set({
      state: 's1',
      codeVerifier: 'v1',
      nonce: 'n1',
      rd: 'https://app.example.com/',
      providerId: 'auth0',
      requireMfa: false,
    });

    const first = store.consume('s1');
    expect(first?.nonce).toBe('n1');
    // Second consume must fail (single-use).
    expect(store.consume('s1')).toBeNull();

    store.set({
      state: 's2',
      codeVerifier: 'v2',
      nonce: 'n2',
      rd: 'https://app.example.com/',
      providerId: 'auth0',
      requireMfa: true,
    });

    now += 6_000;
    expect(store.consume('s2')).toBeNull();
  });
});
