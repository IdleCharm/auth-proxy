import { Hono } from 'hono';
import { extractCookieValue, type SessionManager } from '../auth/session.js';

export interface HomeRouteDeps {
  readonly sessionManager: SessionManager;
}

function escapeHtml(value: string): string {
  return value
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&#39;');
}

function renderPage(title: string, heading: string, bodyHtml: string): string {
  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>${escapeHtml(title)}</title>
  <style>
    :root { color-scheme: light dark; }
    body {
      font-family: system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
      display: grid;
      place-items: center;
      min-height: 100vh;
      margin: 0;
      padding: 1.5rem;
      background: Canvas;
      color: CanvasText;
    }
    main {
      max-width: 26rem;
      width: 100%;
      padding: 2rem;
      border: 1px solid color-mix(in srgb, CanvasText 15%, transparent);
      border-radius: 0.75rem;
      text-align: center;
    }
    h1 { font-size: 1.25rem; margin: 0 0 0.75rem; }
    p { margin: 0 0 1.25rem; opacity: 0.8; line-height: 1.5; }
    a.btn {
      display: inline-block;
      padding: 0.55rem 1.1rem;
      border-radius: 0.5rem;
      text-decoration: none;
      font-weight: 500;
      border: 1px solid color-mix(in srgb, CanvasText 25%, transparent);
      color: inherit;
    }
  </style>
</head>
<body>
  <main>
    <h1>${escapeHtml(heading)}</h1>
    ${bodyHtml}
  </main>
</body>
</html>`;
}

export function createHomeRoutes(deps: HomeRouteDeps): Hono {
  const app = new Hono();

  app.get('/', async (c) => {
    const rawCookie = extractCookieValue(c.req.header('cookie'), deps.sessionManager.cookieName);
    const session = rawCookie ? await deps.sessionManager.unseal(rawCookie) : null;
    const wantsJson =
      (c.req.header('accept')?.toLowerCase().includes('application/json') ?? false) &&
      !(c.req.header('accept')?.toLowerCase().includes('text/html') ?? false);

    if (session) {
      if (wantsJson) {
        return c.json({ status: 'signed_in', email: session.email }, 200);
      }

      const safeEmail = escapeHtml(session.email);
      return c.html(
        renderPage(
          'Signed In',
          'Signed In',
          `<p>You are currently signed in as <strong>${safeEmail}</strong>.</p><a class="btn" href="/logout">Sign out</a>`,
        ),
        200,
      );
    }

    if (wantsJson) {
      return c.json({ status: 'signed_out' }, 200);
    }

    return c.html(
      renderPage(
        'Signed Out',
        'Signed Out',
        '<p>You are signed out. Navigate to any protected service to sign in again.</p>',
      ),
      200,
    );
  });

  return app;
}
