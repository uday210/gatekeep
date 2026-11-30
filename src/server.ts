import Fastify from 'fastify';
import helmet from '@fastify/helmet';
import cookie from '@fastify/cookie';
import formbody from '@fastify/formbody';
import rateLimit from '@fastify/rate-limit';
import csrf from '@fastify/csrf-protection';
import { sql } from 'drizzle-orm';
import { loadConfig } from './config.js';
import { createDb } from './db/client.js';
import { tenantScope } from './tenancy.js';
import { tenantInfoRoutes } from './routes/tenant-info.js';
import { createSessionStore } from './auth/sessions.js';
import { platformRoutes } from './routes/platform.js';
import { docsRoutes } from './routes/docs.js';
import { orgRoutes } from './routes/org.js';
import { createMailer } from './email.js';
import { createKek } from './crypto/kek.js';
import { createMfa } from './auth/mfa.js';
import { createOidc } from './oidc/provider.js';
import { oidcProtocolRoutes } from './oidc/routes.js';
import { CSS, JS, LOGO_SVG } from './views/assets.js';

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
  const secureCookies = cfg.PUBLIC_URL.startsWith('https://');
  await app.register(cookie, { secret: cfg.COOKIE_SECRETS });
  // CSRF secret lives in its own signed cookie; forms post it back as `_csrf`.
  await app.register(csrf, {
    cookieKey: secureCookies ? '__Host-gk_csrf' : 'gk_csrf',
    cookieOpts: { signed: true, httpOnly: true, sameSite: 'strict', secure: secureCookies, path: '/' },
  });
  await app.register(formbody);
  await app.register(rateLimit, { global: true, max: 300, timeWindow: '1 minute' });

  // Never leak internals (SQL, stack traces) to clients on 5xx.
  app.setErrorHandler((err: { statusCode?: number; message: string }, req, reply) => {
    const status = err.statusCode && err.statusCode < 500 ? err.statusCode : 500;
    if (status >= 500) req.log.error({ err }, 'unhandled error');
    return reply.code(status).send({ error: status >= 500 ? 'internal_error' : err.message });
  });

  // Static design-system assets (versioned URLs, so they can be cached for a long time).
  app.get('/assets/logo.svg', { config: { rateLimit: false } }, async (_req, reply) =>
    reply.type('image/svg+xml').header('cache-control', 'public, max-age=86400').send(LOGO_SVG),
  );
  for (const [path, body, type] of [['/assets/gk.css', CSS, 'text/css'], ['/assets/gk.js', JS, 'text/javascript']] as const) {
    app.get(path, { config: { rateLimit: false } }, async (_req, reply) =>
      reply.type(`${type}; charset=utf-8`).header('cache-control', 'public, max-age=31536000, immutable').send(body),
    );
  }
  app.get('/', async (_req, reply) => reply.redirect('/admin'));

  app.get('/healthz', async (_req, reply) => {
    try {
      await db.execute(sql`select 1`);
      return { ok: true };
    } catch (err) {
      app.log.error({ err }, 'healthcheck db failure');
      return reply.code(503).send({ ok: false });
    }
  });

  const sessions = createSessionStore(db, { secureCookies });
  const mailer = createMailer(cfg, app.log);
  if (!mailer.configured) app.log.warn('RESEND_API_KEY not set: invite links are shown in the admin console instead of emailed');
  const kek = createKek(cfg.KEY_ENCRYPTION_KEY);
  const mfa = createMfa(db, kek);
  const oidc = createOidc({ db, kek, cfg, sessions, log: app.log, secureCookies });
  const authDeps = { db, sessions, mfa, secureCookies };
  await app.register(docsRoutes(cfg), { prefix: '/docs' });
  await app.register(platformRoutes({ ...authDeps, cfg, mailer }), { prefix: '/admin' });
  await app.register(
    tenantScope(db, [tenantInfoRoutes(cfg), oidcProtocolRoutes(oidc), orgRoutes({ ...authDeps, cfg, mailer, kek, oidc })]),
    { prefix: '/t/:tenant' },
  );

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
