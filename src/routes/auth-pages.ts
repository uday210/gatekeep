import { eq } from 'drizzle-orm';
import type { FastifyInstance, FastifyReply, FastifyRequest } from 'fastify';
import { audit } from '../audit.js';
import { checkPassword } from '../auth/passwords.js';
import type { Auth } from '../auth/sessions.js';
import type { Db } from '../db/client.js';
import { and } from 'drizzle-orm';
import { platformAdmins, tenantAdmins, users } from '../db/schema.js';
import { createSecondStep, registerMfaPages, type MfaDeps } from './mfa-pages.js';
import type { Tenant } from '../tenancy.js';
import { html, page } from '../views/html.js';

declare module 'fastify' {
  interface FastifyRequest {
    auth: Auth | null;
  }
}

export type AuthArea = {
  /** 'org' → /t/<slug>, 'platform' → /admin (super admins only) */
  kind: 'org' | 'platform';
  tenant: (req: FastifyRequest) => Promise<Tenant>;
  base: (tenant: Tenant) => string;
  landing: (tenant: Tenant) => string;
};

type LoginBody = { email?: string; password?: string; next?: string };

const GENERIC_ERROR = 'Incorrect email or password.';

/** Only allow redirects back into this same area: blocks open redirects like `//evil.com` or `/\evil.com`. */
function safeNext(next: string | undefined, base: string): string | null {
  if (!next || !next.startsWith('/') || next.startsWith('//') || next.includes('\\')) return null;
  return next === base || next.startsWith(`${base}/`) || next.startsWith(`${base}?`) ? next : null;
}

function loginPage(tenant: Tenant, area: AuthArea, opts: { csrf: string; next?: string; error?: string; email?: string; notice?: string }) {
  const base = area.base(tenant);
  const title = area.kind === 'platform' ? 'Platform admin' : tenant.name;
  const br = (area.kind === 'org' && tenant.branding) || {};
  return page(
    `Sign in · ${title}`,
    html`<main class="wrap"><div class="card">
      <h1>${br.headline || 'Sign in'}</h1>
      <p class="sub">${br.subheadline || title}</p>
      ${opts.error ? html`<div class="err" role="alert">${opts.error}</div>` : ''}
      ${opts.notice ? html`<div class="ok" role="status">${opts.notice}</div>` : ''}
      <form method="post" action="${base}/login" autocomplete="on">
        <input type="hidden" name="_csrf" value="${opts.csrf}">
        ${opts.next ? html`<input type="hidden" name="next" value="${opts.next}">` : ''}
        <label for="email">Email</label>
        <input id="email" name="email" type="email" autocomplete="username" required value="${opts.email ?? ''}" ${opts.email ? '' : 'autofocus'}>
        <div class="label-row"><label for="password">Password</label>${area.kind === 'org' ? html`<a href="${base}/forgot" class="forgot">Forgot password?</a>` : ''}</div>
        <input id="password" name="password" type="password" autocomplete="current-password" required ${opts.email ? 'autofocus' : ''}>
        <button type="submit">${br.buttonLabel || 'Sign in'}</button>
      </form>
      ${br.message ? html`<p class="brand-msg">${br.message}</p>` : ''}
      ${br.helpUrl || br.privacyUrl || br.termsUrl
        ? html`<nav class="brand-links">${br.helpUrl ? html`<a href="${br.helpUrl}" rel="noopener">${br.helpLabel || 'Need help?'}</a>` : ''}${br.privacyUrl ? html`<a href="${br.privacyUrl}" rel="noopener">Privacy</a>` : ''}${br.termsUrl ? html`<a href="${br.termsUrl}" rel="noopener">Terms</a>` : ''}</nav>`
        : ''}
    </div></main>`,
  );
}

export function registerAuthPages(app: FastifyInstance, deps: MfaDeps, area: AuthArea) {
  const { db, sessions } = deps;
  const secondStep = createSecondStep(deps, area);

  app.decorateRequest('auth', null);

  /** Resolves the session for every route in this area; guards below decide what to do with it. */
  app.addHook('preHandler', async (req, reply) => {
    req.auth = await sessions.load(req, await area.tenant(req));
    // A super admin's session only counts in the platform area if they're still a platform admin.
    if (area.kind === 'platform' && req.auth && !req.auth.isSuperAdmin) req.auth = null;
    // Sessions from before MFA became mandatory for this person are not good enough: sign in again.
    if (req.auth?.mfaRequired && !req.auth.mfaDone) {
      await sessions.destroy(req, reply, await area.tenant(req));
      req.auth = null;
    }
  });

  registerMfaPages(app, deps, area, secondStep);

  const renderLogin = async (req: FastifyRequest, reply: FastifyReply, opts: { next?: string; error?: string; email?: string; notice?: string }) => {
    const tenant = await area.tenant(req);
    return reply
      .code(opts.error ? 401 : 200)
      .header('cache-control', 'no-store')
      .type('text/html')
      .send(loginPage(tenant, area, { ...opts, csrf: reply.generateCsrf() }));
  };

  app.get<{ Querystring: { next?: string; notice?: string } }>('/login', async (req, reply) => {
    const tenant = await area.tenant(req);
    const next = safeNext(req.query.next, area.base(tenant)) ?? undefined;
    if (req.auth) return reply.redirect(next ?? area.landing(tenant));
    return renderLogin(req, reply, { next, notice: req.query.notice === 'reset' ? 'Password updated. Sign in with your new password.' : undefined });
  });

  app.post<{ Body: LoginBody }>(
    '/login',
    {
      preValidation: app.csrfProtection,
      config: { rateLimit: { max: 10, timeWindow: '1 minute' } },
    },
    async (req, reply) => {
      const tenant = await area.tenant(req);
      const email = String(req.body?.email ?? '').trim().slice(0, 320);
      const password = String(req.body?.password ?? '').slice(0, 1024);
      const next = safeNext(req.body?.next, area.base(tenant)) ?? undefined;
      if (!email || !password) return renderLogin(req, reply, { next, email, error: GENERIC_ERROR });

      const result = await checkPassword(db, tenant.id, email, password);
      const userId = result.ok ? result.user.id : result.userId;

      // The platform area only admits rows in platform_admins.
      if (result.ok && area.kind === 'platform') {
        const [pa] = await db.select().from(platformAdmins).where(eq(platformAdmins.userId, result.user.id)).limit(1);
        if (!pa) {
          await audit(db, req, { event: 'user.login.failure', tenantId: tenant.id, actorUserId: userId, metadata: { reason: 'not_platform_admin' } });
          return renderLogin(req, reply, { next, email, error: GENERIC_ERROR });
        }
      }

      if (!result.ok) {
        await audit(db, req, {
          event: result.reason === 'locked' ? 'user.login.locked' : 'user.login.failure',
          tenantId: tenant.id,
          actorUserId: userId ?? null,
          metadata: { reason: result.reason },
        });
        const error =
          result.reason === 'locked' ? 'Too many failed attempts. Try again in 15 minutes.' : GENERIC_ERROR;
        return renderLogin(req, reply, { next, email, error });
      }

      const [orgAdmin] =
        area.kind === 'org'
          ? await db
              .select({ r: tenantAdmins.role })
              .from(tenantAdmins)
              .where(and(eq(tenantAdmins.tenantId, tenant.id), eq(tenantAdmins.userId, result.user.id)))
              .limit(1)
          : [];
      const roles = { isOrgAdmin: Boolean(orgAdmin), isSuperAdmin: area.kind === 'platform' };
      const to = await secondStep.afterPassword(req, reply, tenant, result.user, roles, next);
      // Only a finished sign-in counts as success; MFA pages log their own outcome.
      if (!to.includes('/mfa')) {
        await db.update(users).set({ lastLoginAt: new Date() }).where(eq(users.id, result.user.id));
        await audit(db, req, { event: 'user.login.success', tenantId: tenant.id, actorUserId: result.user.id });
      }
      return reply.redirect(to, 303);
    },
  );

  app.post('/logout', { preValidation: app.csrfProtection }, async (req, reply) => {
    const tenant = await area.tenant(req);
    if (req.auth) await audit(db, req, { event: 'user.logout', tenantId: tenant.id, actorUserId: req.auth.user.id });
    await sessions.destroy(req, reply, tenant);
    return reply.redirect(`${area.base(tenant)}/login`, 303);
  });
  return { secondStep };
}

/** preHandler guard: redirect to this area's login (keeping the target) unless `allow` passes. */
export function guard(area: AuthArea, allow: (auth: Auth) => boolean = () => true) {
  return async (req: FastifyRequest, reply: FastifyReply) => {
    const tenant = await area.tenant(req);
    if (!req.auth) {
      const next = encodeURIComponent(req.url);
      return reply.redirect(`${area.base(tenant)}/login?next=${next}`);
    }
    if (!allow(req.auth)) {
      return reply.code(403).type('text/html').send(
        page('Not allowed', html`<main class="wrap"><div class="card"><h1>Not allowed</h1>
          <p class="sub">Your account doesn't have access to this page.</p>
          <a href="${area.landing(tenant)}">Go back</a></div></main>`),
      );
    }
  };
}
