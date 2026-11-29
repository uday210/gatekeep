import type { FastifyPluginAsync } from 'fastify';
import type { SessionStore } from '../auth/sessions.js';
import type { Db } from '../db/client.js';
import { systemTenantLoader } from '../tenancy.js';
import { html, page } from '../views/html.js';
import { guard, registerAuthPages, type AuthArea } from './auth-pages.js';

/** Super admin console, mounted at /admin. */
export const platformRoutes =
  (deps: { db: Db; sessions: SessionStore }): FastifyPluginAsync =>
  async (app) => {
    const loadSystemTenant = systemTenantLoader(deps.db);
    const area: AuthArea = {
      kind: 'platform',
      tenant: () => loadSystemTenant(),
      base: () => '/admin',
      landing: () => '/admin',
    };
    registerAuthPages(app, deps, area);

    app.get('/', { preHandler: guard(area, (a) => a.isSuperAdmin) }, async (req, reply) => {
      const user = req.auth!.user;
      return reply.type('text/html').header('cache-control', 'no-store').send(
        page(
          'Platform admin',
          html`<main class="wrap wide">
            <header><div><h1>Platform admin</h1><span class="muted">${user.email}</span></div>
              <form method="post" action="/admin/logout"><input type="hidden" name="_csrf" value="${reply.generateCsrf()}">
              <button class="link" type="submit">Sign out</button></form></header>
            <div class="card"><p>Signed in as super admin.</p>
              <p class="muted">Organizations, invites and MFA enrollment arrive in the next steps.</p></div>
          </main>`,
        ),
      );
    });
  };
