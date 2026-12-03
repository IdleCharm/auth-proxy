import { Hono, type Context } from 'hono';
import { createAuthTransactionParams } from '../auth/pkce.js';
import { evaluateHostAccess } from '../auth/policy.js';
import { validateRedirectUrl } from '../auth/redirect.js';
import type { ProviderRegistry } from '../auth/registry.js';
import { extractCookieValue, type SessionManager } from '../auth/session.js';
import type { AuthStateStore } from '../auth/state-store.js';
import type { AppConfig } from '../config/schema.js';

export interface AuthRouteDeps {
  readonly config: AppConfig;
  readonly registry: ProviderRegistry;
  readonly sessionManager: SessionManager;
  readonly stateStore: AuthStateStore;
}

export function createAuthRoutes(deps: AuthRouteDeps): Hono {
  const app = new Hono();
  const allowedHosts = new Set(Object.keys(deps.config.policy.hosts));
  const callbackUri = new URL('/callback', deps.config.gateUrl).toString();

  async function handleStartAuth(c: Context, forceStepUp: boolean): Promise<Response> {
    const validRd = validateRedirectUrl(c.req.query('rd'), {
      allowedHosts,
      allowInsecureDev: deps.config.allowInsecureDev,
    });

    if (!validRd) {
      return c.json({ error: 'invalid_redirect', message: 'Redirect target is not allowed.' }, 400);
    }

    const targetHost = new URL(validRd).hostname.toLowerCase();
    const hostPolicy = deps.config.policy.hosts[targetHost];
    if (!hostPolicy) {
      return c.json({ error: 'forbidden', message: 'Host is not configured.' }, 403);
    }

    if (!forceStepUp) {
      const rawCookie = extractCookieValue(c.req.header('cookie'), deps.sessionManager.cookieName);
      const existingSession = rawCookie ? await deps.sessionManager.unseal(rawCookie) : null;
      const decision = evaluateHostAccess(targetHost, existingSession, deps.config.policy);
      if (decision.status === 'allow') {
        return c.redirect(validRd, 302);
      }
    }

    const provider = deps.registry.get(hostPolicy.provider);
    const tx = createAuthTransactionParams();
    const requireMfa = forceStepUp || hostPolicy.requireMfa;

    deps.stateStore.set({
      state: tx.state,
      codeVerifier: tx.codeVerifier,
      nonce: tx.nonce,
      rd: validRd,
      providerId: hostPolicy.provider,
      requireMfa,
    });

    const authUrl = await provider.buildAuthUrl({
      state: tx.state,
      nonce: tx.nonce,
      codeChallenge: tx.codeChallenge,
      redirectUri: callbackUri,
      requireMfa,
      ...(hostPolicy.connection ? { connection: hostPolicy.connection } : {}),
      ...(hostPolicy.organization ? { organization: hostPolicy.organization } : {}),
    });

    return c.redirect(authUrl, 302);
  }

  app.get('/login', (c) => handleStartAuth(c, false));
  app.get('/step-up', (c) => handleStartAuth(c, true));

  app.get('/callback', async (c) => {
    const idpError = c.req.query('error');
    if (idpError) {
      return c.json({ error: 'idp_error', code: idpError }, 401);
    }

    const code = c.req.query('code');
    const state = c.req.query('state');
    if (!code || !state) {
      return c.json(
        { error: 'invalid_callback', message: 'Missing code or state parameter.' },
        400,
      );
    }

    const entry = deps.stateStore.consume(state);
    if (!entry) {
      return c.json(
        { error: 'invalid_state', message: 'Authentication state is invalid or expired.' },
        400,
      );
    }

    const provider = deps.registry.get(entry.providerId);
    let claims;
    try {
      claims = await provider.exchangeAndVerify({
        code,
        nonce: entry.nonce,
        codeVerifier: entry.codeVerifier,
        redirectUri: callbackUri,
      });
    } catch {
      return c.json({ error: 'token_verification_failed' }, 401);
    }

    if (entry.requireMfa && !claims.amr.includes('mfa')) {
      return c.json(
        { error: 'mfa_not_satisfied', message: 'Multi-factor authentication was not completed.' },
        403,
      );
    }

    const sealedCookie = await deps.sessionManager.seal(entry.providerId, claims);
    c.header('Set-Cookie', deps.sessionManager.buildSetCookieHeader(sealedCookie));
    return c.redirect(entry.rd, 302);
  });

  app.get('/logout', async (c) => {
    const rawCookie = extractCookieValue(c.req.header('cookie'), deps.sessionManager.cookieName);
    const session = rawCookie ? await deps.sessionManager.unseal(rawCookie) : null;

    c.header('Set-Cookie', deps.sessionManager.buildClearCookieHeader());

    const validatedReturnTo =
      validateRedirectUrl(c.req.query('rd'), {
        allowedHosts,
        allowInsecureDev: deps.config.allowInsecureDev,
      }) ?? deps.config.gateUrl;

    const providerId = session?.providerId ?? deps.registry.listIds()[0];
    if (providerId) {
      const provider = deps.registry.get(providerId);
      const logoutUrl = await provider.buildLogoutUrl(validatedReturnTo);
      if (logoutUrl) {
        return c.redirect(logoutUrl, 302);
      }
    }

    return c.json({ status: 'logged_out' }, 200);
  });

  return app;
}
