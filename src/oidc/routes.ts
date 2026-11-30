import type { FastifyInstance, FastifyPluginAsync, FastifyReply, FastifyRequest } from 'fastify';
import { audit } from '../audit.js';
import { isAssigned } from '../apps.js';
import type { Db } from '../db/client.js';
import { html, page } from '../views/html.js';
import type { AuthArea } from '../routes/auth-pages.js';
import type { Oidc } from './provider.js';

/**
 * Hands /t/:tenant/.well-known/* and /t/:tenant/oauth2/* to that tenant's oidc-provider.
 * Registered in its own encapsulated plugin so Fastify doesn't consume request bodies first.
 */
export const oidcProtocolRoutes =
  (oidc: Oidc): FastifyPluginAsync =>
  async (app) => {
    app.removeAllContentTypeParsers();
    app.addContentTypeParser('*', (_req, _payload, done) => done(null));

    const handle = async (req: FastifyRequest, reply: FastifyReply) => {
      const { handler } = await oidc.get(req.tenant);
      const prefix = `/t/${req.tenant.slug}`;
      // Mount like Express's app.use('/t/<slug>', ...): oidc-provider derives its mount path from
      // originalUrl vs url, and builds endpoint URLs (discovery, resume, redirects) from it.
      (req.raw as typeof req.raw & { originalUrl?: string }).originalUrl = req.raw.url;
      req.raw.url = req.raw.url!.slice(prefix.length) || '/';
      reply.hijack();
      handler(req.raw, reply.raw);
    };

    app.all('/.well-known/*', handle);
    app.all('/oauth2/*', handle);
  };

const notice = (title: string, body: string, link?: { href: string; text: string }) =>
  page(
    title,
    html`<main class="wrap"><div class="card"><h1>${title}</h1><p class="sub">${body}</p>
      ${link ? html`<a href="${link.href}">${link.text}</a>` : ''}</div></main>`,
  );

/**
 * /t/:tenant/interaction/:uid — where oidc-provider sends the browser when it needs a signed-in user.
 * Reuses the normal Gatekeep login (and MFA), then checks the user is assigned to the app.
 */
export function registerOidcInteractions(app: FastifyInstance, deps: { db: Db; oidc: Oidc }, area: AuthArea) {
  const { db, oidc } = deps;

  const details = async (req: FastifyRequest<{ Params: { uid: string } }>, reply: FastifyReply) => {
    const { provider } = await oidc.get(req.tenant);
    try {
      const d = await provider.interactionDetails(req.raw, reply.raw);
      if (d.uid !== req.params.uid) return null;
      const client = await provider.Client.find(String(d.params.client_id));
      return client ? { provider, d, client } : null;
    } catch {
      return null; // expired or missing interaction cookie
    }
  };

  app.get<{ Params: { uid: string } }>('/interaction/:uid', async (req, reply) => {
    const base = area.base(req.tenant);
    const ctx = await details(req, reply);
    if (!ctx) {
      return reply
        .code(400)
        .type('text/html')
        .send(notice('Sign-in expired', 'This sign-in request has expired. Go back to the app and try again.', { href: area.landing(req.tenant), text: 'Go to your apps' }));
    }
    if (!req.auth) {
      return reply.redirect(`${base}/login?next=${encodeURIComponent(`${base}/interaction/${req.params.uid}`)}`);
    }

    const appId = String((ctx.client as unknown as { gk_app_id?: string }).gk_app_id ?? '');
    const appName = ctx.client.clientName ?? 'this app';
    if (!appId || !(await isAssigned(db, req.tenant.id, appId, req.auth.user.id))) {
      await audit(db, req, { event: 'app.access.denied', tenantId: req.tenant.id, actorUserId: req.auth.user.id, targetType: 'application', targetId: appId || undefined });
      return reply
        .code(403)
        .type('text/html')
        .header('cache-control', 'no-store')
        .send(
          page(
            'No access',
            html`<main class="wrap"><div class="card"><h1>You don't have access</h1>
              <p class="sub">${req.auth.user.email} isn't assigned to <strong>${appName}</strong>. Ask your administrator for access.</p>
              <form method="post" action="${base}/interaction/${req.params.uid}/abort">
                <input type="hidden" name="_csrf" value="${reply.generateCsrf()}">
                <button type="submit">Return to ${appName}</button></form>
              <p style="margin-top:16px"><a href="${area.landing(req.tenant)}">Go to your apps</a></p></div></main>`,
          ),
        );
    }

    // Per-app step-up: this app needs a session that passed two-step verification.
    if ((ctx.client as unknown as { gk_require_mfa?: boolean }).gk_require_mfa && !req.auth.amr.includes('mfa')) {
      return reply.redirect(`${base}/mfa/verify?next=${encodeURIComponent(`${base}/interaction/${req.params.uid}`)}`);
    }
    await audit(db, req, { event: 'app.sso', tenantId: req.tenant.id, actorUserId: req.auth.user.id, targetType: 'application', targetId: appId, metadata: { protocol: 'oidc' } });
    reply.hijack();
    await ctx.provider.interactionFinished(
      req.raw,
      reply.raw,
      { login: { accountId: req.auth.user.id, amr: req.auth.amr, remember: true } },
      { mergeWithLastSubmission: false },
    );
  });

  app.post<{ Params: { uid: string } }>('/interaction/:uid/abort', { preValidation: app.csrfProtection }, async (req, reply) => {
    const ctx = await details(req, reply);
    if (!ctx) return reply.redirect(area.landing(req.tenant), 303);
    reply.hijack();
    await ctx.provider.interactionFinished(
      req.raw,
      reply.raw,
      { error: 'access_denied', error_description: 'The user is not assigned to this application.' },
      { mergeWithLastSubmission: false },
    );
  });
}
