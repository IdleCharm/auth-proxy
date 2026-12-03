import { createLocalJWKSet, exportJWK, generateKeyPair, SignJWT, type JWTVerifyGetKey } from 'jose';
import { beforeAll, describe, expect, it } from 'vitest';
import { createApp } from '../../src/app.js';
import { ProviderRegistry } from '../../src/auth/registry.js';
import { SessionManager } from '../../src/auth/session.js';
import { AuthStateStore } from '../../src/auth/state-store.js';
import { MFA_PAPE_ACR_VALUE } from '../../src/auth/types.js';
import type { AppConfig } from '../../src/config/schema.js';

interface MockIdpState {
  nextAmr: string[];
  lastNonce: string;
}

const IDP_ORIGIN = 'https://tenant.example.com';

describe('auth-proxy end-to-end forward_auth + OIDC/Auth0 flow', () => {
  let mockFetch: typeof fetch;
  let localJwks: JWTVerifyGetKey;
  const idpState: MockIdpState = {
    nextAmr: ['pwd'],
    lastNonce: '',
  };

  beforeAll(async () => {
    const { publicKey, privateKey } = await generateKeyPair('RS256');
    const publicJwk = await exportJWK(publicKey);
    publicJwk.kid = 'test-key-1';
    publicJwk.use = 'sig';
    publicJwk.alg = 'RS256';
    localJwks = createLocalJWKSet({ keys: [publicJwk] });

    mockFetch = async (input: string | URL | Request, init?: RequestInit): Promise<Response> => {
      const urlString =
        typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      const url = new URL(urlString);

      if (url.pathname === '/.well-known/openid-configuration') {
        return new Response(
          JSON.stringify({
            issuer: `${IDP_ORIGIN}/`,
            authorization_endpoint: `${IDP_ORIGIN}/authorize`,
            token_endpoint: `${IDP_ORIGIN}/oauth/token`,
            jwks_uri: `${IDP_ORIGIN}/.well-known/jwks.json`,
          }),
          { status: 200, headers: { 'content-type': 'application/json' } },
        );
      }

      if (url.pathname === '/oauth/token' && (init?.method ?? 'GET') === 'POST') {
        const idToken = await new SignJWT({
          sub: 'auth0|alice',
          email: 'admin@example.com',
          email_verified: true,
          nonce: idpState.lastNonce,
          amr: idpState.nextAmr,
          acr: idpState.nextAmr.includes('mfa') ? MFA_PAPE_ACR_VALUE : undefined,
        })
          .setProtectedHeader({ alg: 'RS256', kid: 'test-key-1' })
          .setIssuer(`${IDP_ORIGIN}/`)
          .setAudience('test-client-id')
          .setIssuedAt()
          .setExpirationTime('5m')
          .sign(privateKey);

        return new Response(JSON.stringify({ id_token: idToken, token_type: 'Bearer' }), {
          status: 200,
          headers: { 'content-type': 'application/json' },
        });
      }

      return new Response('Not Found', { status: 404 });
    };
  });

  function buildTestApp(): ReturnType<typeof createApp> {
    const config: AppConfig = {
      host: '127.0.0.1',
      port: 4180,
      gateUrl: 'https://gate.example.com',
      cookieDomain: '.example.com',
      cookieName: 'auth_proxy_session',
      sessionTtlSeconds: 3600,
      sessionKey: Uint8Array.from(Buffer.alloc(32, 9)),
      allowInsecureDev: false,
      policy: {
        providers: {
          'auth0-primary': {
            type: 'auth0',
            issuer: `${IDP_ORIGIN}/`,
            clientId: 'test-client-id',
            clientSecret: 'test-client-secret',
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
          },
          'admin.example.com': {
            provider: 'auth0-primary',
            requireMfa: true,
            allowedEmails: ['admin@example.com'],
            defaultRole: 'admin',
            upstreamAuth: {
              type: 'header',
              name: 'Authorization',
              value: 'Basic dXNlcjpwYXNz',
            },
          },
        },
      },
    };

    const registry = new ProviderRegistry(config.policy, {
      fetchImpl: mockFetch,
      jwksResolver: () => localJwks,
    });
    const sessionManager = new SessionManager({
      sessionKey: config.sessionKey,
      cookieName: config.cookieName,
      cookieDomain: config.cookieDomain,
      ttlSeconds: config.sessionTtlSeconds,
      secure: true,
    });
    const stateStore = new AuthStateStore();

    return createApp({
      config,
      registry,
      sessionManager,
      stateStore,
      logger: () => undefined,
    });
  }

  it('serves /healthz and differentiates browser redirects vs API 401s on /verify', async () => {
    const app = buildTestApp();

    const health = await app.request('/healthz');
    expect(health.status).toBe(200);

    const browserRes = await app.request('/verify', {
      headers: {
        'x-forwarded-host': 'app.example.com',
        'x-forwarded-proto': 'https',
        'x-forwarded-uri': '/dashboard',
        'x-forwarded-method': 'GET',
        accept: 'text/html',
      },
    });
    expect(browserRes.status).toBe(302);
    expect(browserRes.headers.get('location')).toBe(
      'https://gate.example.com/login?rd=https%3A%2F%2Fapp.example.com%2Fdashboard',
    );

    const apiRes = await app.request('/verify', {
      headers: {
        'x-forwarded-host': 'app.example.com',
        'x-forwarded-method': 'GET',
        accept: 'application/json',
      },
    });
    expect(apiRes.status).toBe(401);

    const wsRes = await app.request('/verify', {
      headers: {
        'x-forwarded-host': 'app.example.com',
        'x-forwarded-method': 'GET',
        accept: 'text/html',
        upgrade: 'websocket',
      },
    });
    expect(wsRes.status).toBe(401);
  });

  it('completes login, enforces MFA step-up on sensitive hosts, and clears session on logout', async () => {
    const app = buildTestApp();

    // 1. Start login for app.example.com
    const loginRes = await app.request('/login?rd=https%3A%2F%2Fapp.example.com%2Fhome');
    expect(loginRes.status).toBe(302);
    const authRedirect = new URL(loginRes.headers.get('location') ?? '');
    expect(authRedirect.searchParams.get('code_challenge_method')).toBe('S256');
    const state = authRedirect.searchParams.get('state') ?? '';
    idpState.lastNonce = authRedirect.searchParams.get('nonce') ?? '';
    idpState.nextAmr = ['pwd'];

    // 2. Callback issues encrypted session cookie
    const callbackRes = await app.request(`/callback?code=fake-code&state=${state}`);
    expect(callbackRes.status).toBe(302);
    expect(callbackRes.headers.get('location')).toBe('https://app.example.com/home');
    const setCookie = callbackRes.headers.get('set-cookie') ?? '';
    expect(setCookie).toContain('auth_proxy_session=');
    const cookiePair = setCookie.split(';')[0] ?? '';

    // Replaying the same state must fail
    const replayRes = await app.request(`/callback?code=fake-code&state=${state}`);
    expect(replayRes.status).toBe(400);

    // 3. Verify passes on app.example.com
    const appVerify = await app.request('/verify', {
      headers: {
        'x-forwarded-host': 'app.example.com',
        cookie: cookiePair,
      },
    });
    expect(appVerify.status).toBe(200);
    expect(appVerify.headers.get('x-auth-email')).toBe('admin@example.com');
    expect(appVerify.headers.get('x-auth-role')).toBe('member');

    // Revisiting /login with a valid session redirects straight back to rd
    const repeatLogin = await app.request('/login?rd=https%3A%2F%2Fapp.example.com%2Fagain', {
      headers: { cookie: cookiePair },
    });
    expect(repeatLogin.status).toBe(302);
    expect(repeatLogin.headers.get('location')).toBe('https://app.example.com/again');

    // GET / shows signed-in status when authenticated and signed-out when unauthenticated
    const homeSignedIn = await app.request('/', {
      headers: { accept: 'text/html', cookie: cookiePair },
    });
    expect(homeSignedIn.status).toBe(200);
    expect(await homeSignedIn.text()).toContain('admin@example.com');

    const homeSignedOut = await app.request('/', {
      headers: { accept: 'text/html' },
    });
    expect(homeSignedOut.status).toBe(200);
    expect(await homeSignedOut.text()).toContain('Signed Out');

    // 4. Same non-MFA session on admin.example.com triggers /step-up redirect for browser
    const adminVerify = await app.request('/verify', {
      headers: {
        'x-forwarded-host': 'admin.example.com',
        'x-forwarded-proto': 'https',
        'x-forwarded-uri': '/console',
        'x-forwarded-method': 'GET',
        accept: 'text/html',
        cookie: cookiePair,
      },
    });
    expect(adminVerify.status).toBe(302);
    expect(adminVerify.headers.get('location')).toBe(
      'https://gate.example.com/step-up?rd=https%3A%2F%2Fadmin.example.com%2Fconsole',
    );

    // 5. /step-up sends PAPE acr_values + max_age=0
    const stepUpRes = await app.request('/step-up?rd=https%3A%2F%2Fadmin.example.com%2Fconsole');
    expect(stepUpRes.status).toBe(302);
    const stepUpUrl = new URL(stepUpRes.headers.get('location') ?? '');
    expect(stepUpUrl.searchParams.get('acr_values')).toBe(MFA_PAPE_ACR_VALUE);
    expect(stepUpUrl.searchParams.get('max_age')).toBe('0');

    // Callback without MFA in amr is rejected with 403
    const mfaFailState = stepUpUrl.searchParams.get('state') ?? '';
    idpState.lastNonce = stepUpUrl.searchParams.get('nonce') ?? '';
    idpState.nextAmr = ['pwd'];
    const failedMfaCb = await app.request(`/callback?code=fake-code&state=${mfaFailState}`);
    expect(failedMfaCb.status).toBe(403);

    // 6. Retry step-up with amr including mfa -> succeeds
    const stepUpRes2 = await app.request('/step-up?rd=https%3A%2F%2Fadmin.example.com%2Fconsole');
    const stepUpUrl2 = new URL(stepUpRes2.headers.get('location') ?? '');
    const mfaOkState = stepUpUrl2.searchParams.get('state') ?? '';
    idpState.lastNonce = stepUpUrl2.searchParams.get('nonce') ?? '';
    idpState.nextAmr = ['pwd', 'mfa'];

    const okMfaCb = await app.request(`/callback?code=fake-code&state=${mfaOkState}`);
    expect(okMfaCb.status).toBe(302);
    const mfaCookiePair = (okMfaCb.headers.get('set-cookie') ?? '').split(';')[0] ?? '';

    const adminVerifyOk = await app.request('/verify', {
      headers: {
        'x-forwarded-host': 'admin.example.com',
        cookie: mfaCookiePair,
      },
    });
    expect(adminVerifyOk.status).toBe(200);
    expect(adminVerifyOk.headers.get('x-auth-role')).toBe('admin');
    expect(adminVerifyOk.headers.get('authorization')).toBe('Basic dXNlcjpwYXNz');

    // 7. Logout clears cookie and redirects to Auth0 /v2/logout
    const logoutRes = await app.request('/logout', {
      headers: { cookie: mfaCookiePair },
    });
    expect(logoutRes.status).toBe(302);
    expect(logoutRes.headers.get('set-cookie')).toContain('Max-Age=0');
    expect(logoutRes.headers.get('location')).toContain('/v2/logout');
  });
});
