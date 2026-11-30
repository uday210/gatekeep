import { and, eq } from 'drizzle-orm';
import type { FastifyPluginAsync, FastifyReply, FastifyRequest } from 'fastify';
import { audit } from '../audit.js';
import { hashPassword } from '../auth/passwords.js';
import type { MfaDeps } from './mfa-pages.js';
import { consumeToken, peekToken } from '../auth/tokens.js';
import type { Db } from '../db/client.js';
import { tenantAdmins, userCredentials, users } from '../db/schema.js';
import { html, monogram, page, shell, type Raw } from '../views/html.js';
import { icon } from '../views/icons.js';
import { connectorById } from '../connectors/index.js';
import { guard, registerAuthPages, type AuthArea } from './auth-pages.js';
import { registerOrgAdmin } from './org-admin.js';
import { registerAppsAdmin } from './apps-admin.js';
import { registerOidcInteractions } from '../oidc/routes.js';
import { registerSamlRoutes } from '../saml/routes.js';
import multipart from '@fastify/multipart';
import { appIconUrl, registerBranding } from './branding.js';
import { registerAccount } from './account.js';
import { registerGroupsAdmin } from './groups-admin.js';
import { registerUsersImport } from './users-import.js';
import type { Oidc } from '../oidc/provider.js';
import type { Kek } from '../crypto/kek.js';
import { appsForUser } from '../apps.js';
import type { InviteDeps } from '../invites.js';

type InviteBody = { password?: string; confirm?: string };

/** Org login, invite acceptance, user dashboard and org admin console, mounted inside /t/:tenant. */
export const orgRoutes =
  (deps: MfaDeps & InviteDeps & { kek: Kek; oidc: Oidc }): FastifyPluginAsync =>
  async (app) => {
    const { db } = deps;
    const area: AuthArea = {
      kind: 'org',
      tenant: async (req) => req.tenant,
      base: (t) => `/t/${t.slug}`,
      landing: (t) => `/t/${t.slug}/dashboard`,
    };
    // Logo / icon uploads: fields land on req.body (files as Buffers), so CSRF reads body._csrf as usual.
    await app.register(multipart, { attachFieldsToBody: 'keyValues', limits: { fileSize: 5 * 1024 * 1024, files: 3, fields: 60, fieldSize: 8192 } });
    const { secondStep } = registerAuthPages(app, deps, area);
    registerBranding(app, deps, area);
    registerAccount(app, deps, area);
    registerGroupsAdmin(app, deps, area);
    registerUsersImport(app, deps, area);
    registerOrgAdmin(app, deps, area);
    registerAppsAdmin(app, deps, area);
    registerOidcInteractions(app, deps, area);
    registerSamlRoutes(app, deps, area);

    const portal = (req: FastifyRequest, reply: FastifyReply, body: Raw) => {
      const base = area.base(req.tenant);
      const u = req.auth!.user;
      return reply
        .type('text/html')
        .header('cache-control', 'no-store')
        .send(
          shell({
            title: `${req.tenant.name} apps`,
            org: { name: req.tenant.name, tag: req.tenant.slug },
            user: { email: u.email, name: [u.givenName, u.familyName].filter(Boolean).join(' ') || null },
            csrf: reply.generateCsrf(),
            logoutAction: `${base}/logout`,
            homeHref: `${base}/dashboard`,
            topLinks: req.auth!.isOrgAdmin ? [{ href: `${base}/admin`, label: 'Admin console' }] : [],
            menuLinks: [
              ...(req.auth!.isOrgAdmin ? [{ href: `${base}/admin`, label: 'Admin console', icon: 'settings' as const }] : []),
              { href: `${base}/security`, label: 'Account security', icon: 'key' as const },
            ],
            body,
          }),
        );
    };

    app.get('/dashboard', { preHandler: guard(area) }, async (req, reply) => {
      const apps = await appsForUser(db, req.tenant.id, req.auth!.user.id);
      const u = req.auth!.user;
      const br = req.tenant.branding ?? {};
      // "{name}" becomes the first name; without one, drop it along with a leading comma/space ("Welcome back, {name}!" → "Welcome back!").
      const hello = br.dashboardTitle
        ? (u.givenName ? br.dashboardTitle.replace(/\{name\}/g, u.givenName) : br.dashboardTitle.replace(/,?\s*\{name\}/g, '')).trim() || 'Your apps'
        : u.givenName ? `Hi ${u.givenName}` : 'Your apps';
      return portal(
        req,
        reply,
        html`<div class="page-head"><div><h1>${hello}</h1><p>${br.dashboardMessage || (apps.length ? 'Pick an app to sign in.' : 'Apps your administrator gives you will show up here.')}</p></div></div>
        ${apps.length === 0
          ? html`<div class="card empty">${monogram('?', 'var(--subtle)', 'lg')}<h2>No apps yet</h2><p>Ask your administrator for access.</p></div>`
          : html`<div class="apps-grid">${apps.map((a) => {
              const c = connectorById(a.connector);
              const iconUrl = appIconUrl(a.logoUrl);
              const inner = html`${iconUrl ? html`<img class="app-icon lg" src="${iconUrl}" alt="">` : monogram(c.mono, c.color, 'lg')}<div class="a-name">${a.name}</div>`;
              const href = a.protocol === 'saml' ? `${area.base(req.tenant)}/saml/${a.id}/init` : a.initiateLoginUri;
              return href
                ? html`<a class="app-tile" href="${href}" target="_blank" rel="noopener noreferrer">${inner}<div class="a-sub">Open ${icon('external', 13)}</div></a>`
                : html`<div class="app-tile" title="This app doesn't have a login URL yet; sign in from the app itself">${inner}<div class="a-sub">Open it from the app</div></div>`;
            })}</div>`}`,
      );
    });

    // ── Invite acceptance: set a password, activate the account, sign in ──
    const invitePage = (
      req: FastifyRequest<{ Params: { token: string } }>,
      reply: FastifyReply,
      o: { email?: string; error?: string; invalid?: boolean },
    ) => {
      const t = req.tenant;
      const minLen = t.settings.passwordMinLength ?? 12;
      const body = o.invalid
        ? html`<h1>Invite link not valid</h1>
            <p class="sub">This link has expired or was already used. Ask your administrator to send a new invite.</p>
            <a href="/t/${t.slug}/login">Go to sign in</a>`
        : html`<h1>Welcome to ${t.name}</h1>
            <p class="sub">Choose a password for <strong>${o.email ?? ''}</strong>.</p>
            ${o.error ? html`<div class="err" role="alert">${o.error}</div>` : ''}
            <form method="post" action="/t/${t.slug}/invite/${req.params.token}">
              <input type="hidden" name="_csrf" value="${reply.generateCsrf()}">
              <input type="email" name="username" value="${o.email ?? ''}" autocomplete="username" hidden readonly>
              <label for="password">New password</label>
              <input id="password" name="password" type="password" autocomplete="new-password" minlength="${minLen}" maxlength="1024" required autofocus>
              <div class="hint">At least ${minLen} characters.</div>
              <label for="confirm">Confirm password</label>
              <input id="confirm" name="confirm" type="password" autocomplete="new-password" required>
              <button type="submit">Set password and continue</button>
            </form>`;
      return reply
        .code(o.invalid ? 410 : o.error ? 400 : 200)
        .type('text/html')
        .header('cache-control', 'no-store')
        .send(page(`Join ${t.name}`, html`<main class="wrap"><div class="card">${body}</div></main>`));
    };

    const invitee = async (tenantId: string, userId: string) => {
      const [u] = await db
        .select()
        .from(users)
        .where(and(eq(users.id, userId), eq(users.tenantId, tenantId), eq(users.status, 'invited')))
        .limit(1);
      return u ?? null;
    };

    app.get<{ Params: { token: string } }>('/invite/:token', async (req, reply) => {
      const tok = await peekToken(db, req.params.token, req.tenant.id, 'invite');
      const user = tok && (await invitee(req.tenant.id, tok.userId));
      if (!user) return invitePage(req, reply, { invalid: true });
      return invitePage(req, reply, { email: user.email });
    });

    app.post<{ Params: { token: string }; Body: InviteBody }>(
      '/invite/:token',
      { preValidation: app.csrfProtection, config: { rateLimit: { max: 10, timeWindow: '1 minute' } } },
      async (req, reply) => {
        const t = req.tenant;
        const tok = await peekToken(db, req.params.token, t.id, 'invite');
        const user = tok && (await invitee(t.id, tok.userId));
        if (!user) return invitePage(req, reply, { invalid: true });

        const password = String(req.body?.password ?? '');
        const minLen = t.settings.passwordMinLength ?? 12;
        let error: string | undefined;
        if (password.length < minLen) error = `Use at least ${minLen} characters.`;
        else if (password.length > 1024) error = 'That password is too long.';
        else if (password !== String(req.body?.confirm ?? '')) error = "The passwords don't match.";
        else if (password.toLowerCase() === user.email.toLowerCase()) error = "Don't use your email as your password.";
        if (error) return invitePage(req, reply, { email: user.email, error });

        // Consume last, atomically: a second submit of the same link fails here.
        if (!(await consumeToken(db, req.params.token, t.id, 'invite'))) return invitePage(req, reply, { invalid: true });

        const passwordHash = await hashPassword(password);
        await db.transaction(async (tx) => {
          await tx
            .insert(userCredentials)
            .values({ userId: user.id, passwordHash })
            .onConflictDoUpdate({
              target: userCredentials.userId,
              set: { passwordHash, passwordUpdatedAt: new Date(), failedAttempts: 0, lockedUntil: null },
            });
          await tx
            .update(users)
            .set({ status: 'active', emailVerified: true, lastLoginAt: new Date(), updatedAt: new Date() })
            .where(eq(users.id, user.id));
        });
        await audit(db, req, { event: 'user.invite.accepted', tenantId: t.id, actorUserId: user.id, targetType: 'user', targetId: user.id });

        const [isAdmin] = await db
          .select({ r: tenantAdmins.role })
          .from(tenantAdmins)
          .where(and(eq(tenantAdmins.tenantId, t.id), eq(tenantAdmins.userId, user.id)))
          .limit(1);
        // Same path as a password login: straight in, or through MFA setup if policy requires it.
        const to = await secondStep.afterPassword(
          req,
          reply,
          t,
          { ...user, status: 'active' },
          { isOrgAdmin: Boolean(isAdmin), isSuperAdmin: false },
          isAdmin ? `/t/${t.slug}/admin` : `/t/${t.slug}/dashboard`,
        );
        return reply.redirect(to, 303);
      },
    );
  };
