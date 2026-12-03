import { Hono } from 'hono';
import type { ProviderRegistry } from './auth/registry.js';
import type { SessionManager } from './auth/session.js';
import type { AuthStateStore } from './auth/state-store.js';
import type { AppConfig } from './config/schema.js';
import { createAuthRoutes } from './routes/auth.js';
import { createHealthRoutes } from './routes/health.js';
import { createHomeRoutes } from './routes/home.js';
import { createVerifyRoutes } from './routes/verify.js';

export interface AppDependencies {
  readonly config: AppConfig;
  readonly registry: ProviderRegistry;
  readonly sessionManager: SessionManager;
  readonly stateStore: AuthStateStore;
  readonly logger?: (entry: Readonly<Record<string, unknown>>) => void;
}

function defaultLogger(entry: Readonly<Record<string, unknown>>): void {
  process.stdout.write(`${JSON.stringify(entry)}\n`);
}

export function createApp(deps: AppDependencies): Hono {
  const app = new Hono();
  const log = deps.logger ?? defaultLogger;

  app.use('*', async (c, next) => {
    const startMs = Date.now();
    await next();

    c.header('X-Content-Type-Options', 'nosniff');
    c.header('X-Frame-Options', 'DENY');
    c.header('Referrer-Policy', 'no-referrer');
    c.header('Cache-Control', 'no-store');

    log({
      ts: new Date().toISOString(),
      method: c.req.method,
      path: c.req.path,
      status: c.res.status,
      durationMs: Date.now() - startMs,
    });
  });

  app.route('/', createHomeRoutes({ sessionManager: deps.sessionManager }));
  app.route('/', createHealthRoutes());
  app.route('/', createVerifyRoutes({ config: deps.config, sessionManager: deps.sessionManager }));
  app.route(
    '/',
    createAuthRoutes({
      config: deps.config,
      registry: deps.registry,
      sessionManager: deps.sessionManager,
      stateStore: deps.stateStore,
    }),
  );

  app.notFound((c) => c.json({ error: 'not_found' }, 404));

  return app;
}
