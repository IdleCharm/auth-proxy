import { Hono } from 'hono';

export function createHealthRoutes(): Hono {
  const app = new Hono();

  app.get('/healthz', (c) => {
    return c.json({ status: 'ok' }, 200);
  });

  return app;
}
