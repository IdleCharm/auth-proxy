import { Hono } from 'hono';
import { evaluateHostAccess } from '../auth/policy.js';
import { extractCookieValue, type SessionManager } from '../auth/session.js';
import type { AppConfig } from '../config/schema.js';

export interface VerifyRouteDeps {
  readonly config: AppConfig;
  readonly sessionManager: SessionManager;
}

function isInteractiveBrowserRequest(
  method: string,
  accept: string | undefined,
  upgrade: string | undefined,
): boolean {
  if (upgrade?.toLowerCase() === 'websocket') {
    return false;
  }

  const normalizedMethod = method.toUpperCase();
  if (normalizedMethod !== 'GET' && normalizedMethod !== 'HEAD') {
    return false;
  }

  return accept?.toLowerCase().includes('text/html') ?? false;
}

function buildOriginalUrl(
  proto: string | undefined,
  host: string,
  uri: string | undefined,
  allowInsecureDev: boolean,
): string {
  const normalizedProto = proto?.toLowerCase() === 'http' && allowInsecureDev ? 'http' : 'https';
  const safeUri = uri?.startsWith('/') ? uri : '/';
  return `${normalizedProto}://${host}${safeUri}`;
}

export function createVerifyRoutes(deps: VerifyRouteDeps): Hono {
  const app = new Hono();

  app.get('/verify', async (c) => {
    const forwardedHost = c.req.header('x-forwarded-host');
    const forwardedProto = c.req.header('x-forwarded-proto');
    const forwardedUri = c.req.header('x-forwarded-uri');
    const forwardedMethod = c.req.header('x-forwarded-method') ?? 'GET';
    const accept = c.req.header('accept');
    const upgrade = c.req.header('upgrade');

    const rawCookie = extractCookieValue(c.req.header('cookie'), deps.sessionManager.cookieName);
    const session = rawCookie ? await deps.sessionManager.unseal(rawCookie) : null;

    const decision = evaluateHostAccess(forwardedHost, session, deps.config.policy);

    if (decision.status === 'allow') {
      for (const [headerName, headerValue] of Object.entries(decision.headers)) {
        c.header(headerName, headerValue);
      }
      return c.body(null, 200);
    }

    if (decision.status === 'forbidden') {
      return c.json({ error: 'forbidden', message: decision.reason }, 403);
    }

    const isBrowser = isInteractiveBrowserRequest(forwardedMethod, accept, upgrade);
    if (!isBrowser || !forwardedHost) {
      const statusCode = decision.status === 'mfa_required' ? 403 : 401;
      return c.json({ error: decision.status }, statusCode);
    }

    const originalUrl = buildOriginalUrl(
      forwardedProto,
      forwardedHost,
      forwardedUri,
      deps.config.allowInsecureDev,
    );
    const gatePath = decision.status === 'mfa_required' ? '/step-up' : '/login';
    const redirectTarget = new URL(gatePath, deps.config.gateUrl);
    redirectTarget.searchParams.set('rd', originalUrl);

    return c.redirect(redirectTarget.toString(), 302);
  });

  return app;
}
