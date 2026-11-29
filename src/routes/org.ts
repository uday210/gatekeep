import type { FastifyPluginAsync } from 'fastify';
import type { SessionStore } from '../auth/sessions.js';
import type { Db } from '../db/client.js';
import { html, page, type Raw } from '../views/html.js';
import { guard, registerAuthPages, type AuthArea } from './auth-pages.js';

/** Org login, user dashboard and org admin console, mounted inside /t/:tenant. */
export const orgRoutes =
  (deps: { db: Db; sessions: SessionStore }): FastifyPluginAsync =>
  async (app) => {
    const area: AuthArea = {
      kind: 'org',
      tenant: async (req) => req.tenant,
      base: (t) => `/t/${t.slug}`,
      landing: (t) => `/t/${t.slug}/dashboard`,
    };
    registerAuthPages(app, deps, area);

    const shell = (title: string, csrf: string, base: string, nav: Raw, body: Raw, email: string) =>
      page(
        title,
        html`<main class="wrap wide">
          <header><div><h1>${title}</h1><span class="muted">${email}</span></div>
            <nav>${nav}</nav>
            <form method="post" action="${base}/logout"><input type="hidden" name="_csrf" value="${csrf}">
            <button class="link" type="submit">Sign out</button></form></header>
          ${body}
        </main>`,
      );

    app.get('/dashboard', { preHandler: guard(area) }, async (req, reply) => {
      const base = area.base(req.tenant);
      const a = req.auth!;
      return reply.type('text/html').header('cache-control', 'no-store').send(
        shell(
          req.tenant.name,
          reply.generateCsrf(),
          base,
          a.isOrgAdmin ? html`<a href="${base}/admin">Admin console</a>` : html``,
          html`<div class="card"><h2>Your apps</h2><p class="muted">No apps assigned yet.</p></div>`,
          a.user.email,
        ),
      );
    });

    app.get('/admin', { preHandler: guard(area, (a) => a.isOrgAdmin) }, async (req, reply) => {
      const base = area.base(req.tenant);
      return reply.type('text/html').header('cache-control', 'no-store').send(
        shell(
          `${req.tenant.name} · Admin`,
          reply.generateCsrf(),
          base,
          html`<a href="${base}/dashboard">My apps</a>`,
          html`<div class="card"><p class="muted">Users, groups, applications and MFA policy arrive in the next steps.</p></div>`,
          req.auth!.user.email,
        ),
      );
    });
  };
