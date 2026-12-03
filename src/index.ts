import { serve } from '@hono/node-server';
import { createApp } from './app.js';
import { ProviderRegistry } from './auth/registry.js';
import { SessionManager } from './auth/session.js';
import { AuthStateStore } from './auth/state-store.js';
import { loadConfig } from './config/loader.js';

function main(): void {
  const config = loadConfig();
  const registry = new ProviderRegistry(config.policy);
  const sessionManager = new SessionManager({
    sessionKey: config.sessionKey,
    cookieName: config.cookieName,
    ...(config.cookieDomain ? { cookieDomain: config.cookieDomain } : {}),
    ttlSeconds: config.sessionTtlSeconds,
    secure: !config.allowInsecureDev,
  });
  const stateStore = new AuthStateStore();

  const app = createApp({
    config,
    registry,
    sessionManager,
    stateStore,
  });

  const server = serve(
    {
      fetch: app.fetch,
      hostname: config.host,
      port: config.port,
    },
    (info) => {
      process.stdout.write(
        `${JSON.stringify({
          ts: new Date().toISOString(),
          event: 'server_started',
          host: info.address,
          port: info.port,
          providers: registry.listIds(),
          hosts: Object.keys(config.policy.hosts).length,
        })}\n`,
      );
    },
  );

  const shutdown = (signal: string): void => {
    process.stdout.write(
      `${JSON.stringify({ ts: new Date().toISOString(), event: 'shutdown', signal })}\n`,
    );
    server.close(() => {
      process.exit(0);
    });
  };

  process.on('SIGINT', () => {
    shutdown('SIGINT');
  });
  process.on('SIGTERM', () => {
    shutdown('SIGTERM');
  });
}

main();
