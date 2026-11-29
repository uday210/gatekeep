import Fastify from 'fastify';
import helmet from '@fastify/helmet';
import cookie from '@fastify/cookie';
import formbody from '@fastify/formbody';
import rateLimit from '@fastify/rate-limit';
import { sql } from 'drizzle-orm';
import { loadConfig } from './config.js';
import { createDb } from './db/client.js';
import { tenantScope } from './tenancy.js';
import { tenantInfoRoutes } from './routes/tenant-info.js';

export async function buildServer() {
  const cfg = loadConfig();
  const { db, sql: pg } = createDb(cfg.DATABASE_URL);

  const app = Fastify({
    trustProxy: true, // Railway terminates TLS in front of us
    logger:
      cfg.NODE_ENV === 'development'
        ? { transport: { target: 'pino-pretty' } }
        : { redact: ['req.headers.authorization', 'req.headers.cookie'] },
  });

  await app.register(helmet, {
    contentSecurityPolicy: {
      directives: {
        defaultSrc: ["'self'"],
        // SAML HTTP-POST binding auto-submits a form to the SP's ACS URL.
        formAction: ["'self'", 'https:'],
        frameAncestors: ["'none'"],
      },
    },
  });
  await app.register(cookie, { secret: cfg.COOKIE_SECRETS });
  await app.register(formbody);
  await app.register(rateLimit, { global: true, max: 300, timeWindow: '1 minute' });

  // Never leak internals (SQL, stack traces) to clients on 5xx.
  app.setErrorHandler((err: { statusCode?: number; message: string }, req, reply) => {
    const status = err.statusCode && err.statusCode < 500 ? err.statusCode : 500;
    if (status >= 500) req.log.error({ err }, 'unhandled error');
    return reply.code(status).send({ error: status >= 500 ? 'internal_error' : err.message });
  });

  app.get('/healthz', async (_req, reply) => {
    try {
      await db.execute(sql`select 1`);
      return { ok: true };
    } catch (err) {
      app.log.error({ err }, 'healthcheck db failure');
      return reply.code(503).send({ ok: false });
    }
  });

  await app.register(tenantScope(db, [tenantInfoRoutes(cfg)]), { prefix: '/t/:tenant' });

  app.addHook('onClose', async () => {
    await pg.end({ timeout: 5 });
  });

  return { app, cfg };
}

const isMain = import.meta.url === `file://${process.argv[1]}`;
if (isMain) {
  const { app, cfg } = await buildServer();
  for (const signal of ['SIGINT', 'SIGTERM'] as const) {
    process.once(signal, () => void app.close().then(() => process.exit(0)));
  }
  await app.listen({ port: cfg.PORT, host: '0.0.0.0' });
}
