import { and, eq } from 'drizzle-orm';
import type { FastifyPluginAsync, FastifyReply, FastifyRequest } from 'fastify';
import { audit } from '../audit.js';
import { hashPassword } from '../auth/passwords.js';
import type { MfaDeps } from './mfa-pages.js';
import { consumeToken, peekToken } from '../auth/tokens.js';
import type { Db } from '../db/client.js';
import { tenantAdmins, userCredentials, users } from '../db/schema.js';
import { consolePage, html, page, type Raw } from '../views/html.js';
import { guard, registerAuthPages, type AuthArea } from './auth-pages.js';
import { registerOrgAdmin } from './org-admin.js';
import { registerAppsAdmin } from './apps-admin.js';
import { registerOidcInteractions } from '../oidc/routes.js';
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
    const { secondStep } = registerAuthPages(app, deps, area);
    registerOrgAdmin(app, deps, area);
    registerAppsAdmin(app, deps, area);
    registerOidcInteractions(app, deps, area);

    const send = (req: FastifyRequest, reply: FastifyReply, title: string, nav: Raw, body: Raw) =>
      reply
        .type('text/html')
        .header('cache-control', 'no-store')
        .send(
          consolePage({
            title,
            subtitle: req.auth!.user.email,
            csrf: reply.generateCsrf(),
            logoutAction: `${area.base(req.tenant)}/logout`,
            nav,
            body,
          }),
        );

    const appTiles = async (tenantId: string, userId: string): Promise<Raw> => {
      const apps = await appsForUser(db, tenantId, userId);
      return html`<section class="card"><h2 style="margin-top:0;font-size:17px">Your apps</h2>
        ${apps.length === 0
          ? html`<p class="muted">No apps assigned yet. Your administrator can give you access.</p>`
          : html`<div style="display:grid;grid-template-columns:repeat(auto-fill,minmax(160px,1fr));gap:12px">
              ${apps.map((a) => {
                const tile = html`<div style="width:44px;height:44px;border-radius:10px;background:var(--accent);color:var(--accent-text);display:grid;place-items:center;font-weight:700;font-size:20px;margin-bottom:10px">${a.name.slice(0, 1).toUpperCase()}</div>
                  <div style="font-weight:600">${a.name}</div>`;
                return a.initiateLoginUri
                  ? html`<a href="${a.initiateLoginUri}" style="display:block;padding:16px;border:1px solid var(--border);border-radius:12px;text-decoration:none;color:var(--text)">${tile}<div class="hint">Open</div></a>`
                  : html`<div style="padding:16px;border:1px solid var(--border);border-radius:12px;opacity:.7">${tile}<div class="hint">Sign in from the app itself</div></div>`;
              })}</div>`}
      </section>`;
    };

    app.get('/dashboard', { preHandler: guard(area) }, async (req, reply) => {
      const base = area.base(req.tenant);
      return send(
        req,
        reply,
        req.tenant.name,
        html`${req.auth!.isOrgAdmin ? html`<a href="${base}/admin">Admin console</a>` : ''}<a href="${base}/security">Security</a>`,
        await appTiles(req.tenant.id, req.auth!.user.id),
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
