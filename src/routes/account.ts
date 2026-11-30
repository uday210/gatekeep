import { and, desc, eq, gt, ne, sql } from 'drizzle-orm';
import type { FastifyInstance, FastifyReply, FastifyRequest } from 'fastify';
import { audit } from '../audit.js';
import { checkPassword, hashPassword } from '../auth/passwords.js';
import { consumeToken, issueToken, peekToken } from '../auth/tokens.js';
import type { Config } from '../config.js';
import type { Db } from '../db/client.js';
import { idpSessions, userCredentials, users } from '../db/schema.js';
import type { Mailer } from '../email.js';
import type { Tenant } from '../tenancy.js';
import { escape, html, page, type Raw } from '../views/html.js';
import { icon } from '../views/icons.js';
import type { AuthArea } from './auth-pages.js';
import { relTime } from './org-admin.js';

export const RESET_TTL_MINUTES = 30;

/** Shared rules for any new password. Returns an error message, or null if it's fine. */
export function passwordProblem(password: string, confirm: string, email: string, minLen: number): string | null {
  if (password.length < minLen) return `Use at least ${minLen} characters.`;
  if (password.length > 1024) return 'That password is too long.';
  if (password !== confirm) return "The passwords don't match.";
  if (password.toLowerCase() === email.toLowerCase()) return "Don't use your email as your password.";
  return null;
}

/** "Chrome on macOS" from a user-agent string; good enough to recognize your own devices. */
export function describeDevice(ua: string | null | undefined): string {
  if (!ua) return 'Unknown device';
  const browser = /Edg\//.test(ua) ? 'Edge' : /OPR\//.test(ua) ? 'Opera' : /Firefox\//.test(ua) ? 'Firefox' : /Chrome\//.test(ua) ? 'Chrome' : /Safari\//.test(ua) ? 'Safari' : /curl\//.test(ua) ? 'curl' : 'Browser';
  const os = /iPhone|iPad/.test(ua) ? 'iOS' : /Android/.test(ua) ? 'Android' : /Mac OS X/.test(ua) ? 'macOS' : /Windows/.test(ua) ? 'Windows' : /Linux/.test(ua) ? 'Linux' : '';
  return os ? `${browser} on ${os}` : browser;
}

/** Issues a reset link and emails it. Returns the link when email couldn't be sent (for admins to hand over). */
export async function sendPasswordReset(
  deps: { db: Db; cfg: Config; mailer: Mailer },
  req: FastifyRequest,
  o: { tenant: Tenant; user: typeof users.$inferSelect; requestedBy: string | null },
): Promise<{ manualLink: string | null; emailError: string | null }> {
  const token = await issueToken(deps.db, { tenantId: o.tenant.id, userId: o.user.id, purpose: 'password_reset', ttlMinutes: RESET_TTL_MINUTES });
  const link = `${deps.cfg.PUBLIC_URL}/t/${o.tenant.slug}/reset/${token}`;
  let emailError: string | null = null;
  if (deps.mailer.configured) {
    try {
      await deps.mailer.send({
        to: o.user.email,
        subject: `Reset your ${o.tenant.name} password`,
        text: `Someone asked to reset the password for ${o.user.email} at ${o.tenant.name}.\n\nChoose a new password: ${link}\n\nThis link expires in ${RESET_TTL_MINUTES} minutes. If you didn't ask for this, ignore this email; your password hasn't changed.`,
        html: `<p>Someone asked to reset the password for <strong>${escape(o.user.email)}</strong> at <strong>${escape(o.tenant.name)}</strong>.</p>
<p><a href="${escape(link)}">Choose a new password</a></p>
<p style="color:#666;font-size:13px">This link expires in ${RESET_TTL_MINUTES} minutes. If you didn't ask for this, ignore this email; your password hasn't changed.</p>`,
      });
    } catch (err) {
      req.log.error({ err }, 'password reset email failed');
      emailError = err instanceof Error ? err.message.replace(/^Resend \d+: /, '').slice(0, 300) : 'unknown error';
    }
  }
  const emailed = deps.mailer.configured && !emailError;
  await audit(deps.db, req, {
    event: 'user.password.reset.requested',
    tenantId: o.tenant.id,
    actorUserId: o.requestedBy,
    targetType: 'user',
    targetId: o.user.id,
    metadata: { emailed, byAdmin: Boolean(o.requestedBy && o.requestedBy !== o.user.id) },
  });
  return { manualLink: emailed ? null : link, emailError };
}

/** Cards appended to the Account security page: password and active sessions. */
export async function accountCards(db: Db, req: FastifyRequest, csrf: string, base: string, tenantId: string): Promise<Raw> {
  const a = req.auth!;
  const now = new Date();
  const sessions = await db
    .select()
    .from(idpSessions)
    .where(and(eq(idpSessions.userId, a.user.id), eq(idpSessions.tenantId, tenantId), gt(idpSessions.expiresAt, now)))
    .orderBy(desc(idpSessions.lastSeenAt));
  const [cred] = await db.select({ updated: userCredentials.passwordUpdatedAt }).from(userCredentials).where(eq(userCredentials.userId, a.user.id)).limit(1);
  const others = sessions.filter((s) => s.id !== a.sessionId).length;
  return html`
    <section class="card">
      <div class="row"><h2>Profile</h2></div>
      <form method="post" action="${base}/security/profile" style="max-width:520px">
        <input type="hidden" name="_csrf" value="${csrf}">
        <div class="grid2">
          <div><label for="givenName">First name</label><input id="givenName" name="givenName" maxlength="100" value="${a.user.givenName ?? ''}" autocomplete="given-name"></div>
          <div><label for="familyName">Last name</label><input id="familyName" name="familyName" maxlength="100" value="${a.user.familyName ?? ''}" autocomplete="family-name"></div>
        </div>
        <div class="hint">Apps receive your name when you sign in. Your email and Federation ID are managed by your administrator.</div>
        <div class="actions"><button class="secondary" type="submit">Save profile</button></div>
      </form>
    </section>
    <section class="card">
      <div class="row"><h2>Password</h2>${cred?.updated ? html`<span class="hint" style="margin:0">Changed ${relTime(cred.updated)}</span>` : ''}</div>
      <form method="post" action="${base}/security/password" style="max-width:420px">
        <input type="hidden" name="_csrf" value="${csrf}">
        <input type="email" name="username" value="${a.user.email}" autocomplete="username" hidden readonly>
        <label for="current">Current password</label>
        <input id="current" name="current" type="password" autocomplete="current-password" required>
        <label for="newPassword">New password</label>
        <input id="newPassword" name="password" type="password" autocomplete="new-password" required>
        <label for="confirm">Confirm new password</label>
        <input id="confirm" name="confirm" type="password" autocomplete="new-password" required>
        <div class="actions"><button type="submit">Change password</button></div>
        <p class="hint">Changing it signs you out on your other devices.</p>
      </form>
    </section>
    <section class="card">
      <div class="row"><h2>Where you're signed in</h2>
        ${others > 0
          ? html`<form method="post" action="${base}/security/sessions/revoke-others" class="inline" data-confirm="Sign out of all other devices?">
              <input type="hidden" name="_csrf" value="${csrf}"><button class="btn secondary sm" type="submit">${icon('logout', 16)} Sign out other devices</button></form>`
          : ''}</div>
      <div class="table-wrap"><table><thead><tr><th>Device</th><th>Location (IP)</th><th>Signed in</th><th>Last active</th><th></th></tr></thead><tbody>
        ${sessions.map(
          (s) => html`<tr><td><strong>${describeDevice(s.userAgent)}</strong>${s.id === a.sessionId ? html` <span class="badge active">This device</span>` : ''}
              ${s.amr.includes('mfa') ? html`<div class="hint" style="margin:0">With two-step verification</div>` : ''}</td>
            <td class="muted">${s.ip ?? '—'}</td><td>${relTime(s.createdAt)}</td><td>${relTime(s.lastSeenAt)}</td>
            <td style="text-align:right">${s.id === a.sessionId
              ? ''
              : html`<form method="post" action="${base}/security/sessions/${encodeURIComponent(s.id)}/revoke" class="inline">
                  <input type="hidden" name="_csrf" value="${csrf}"><button class="btn secondary sm" type="submit">Sign out</button></form>`}</td></tr>`,
        )}</tbody></table></div>
    </section>`;
}

export const ACCOUNT_NOTICES: Record<string, { ok?: string; err?: string }> = {
  password: { ok: 'Password changed. Your other devices were signed out.' },
  'password-wrong': { err: 'Your current password is incorrect.' },
  'password-locked': { err: 'Too many wrong attempts. Try again in 15 minutes.' },
  revoked: { ok: 'Signed out of that device.' },
  profile: { ok: 'Profile saved.' },
  'revoked-others': { ok: 'Signed out of all other devices.' },
};

type Deps = { db: Db; cfg: Config; mailer: Mailer };

export function registerAccount(app: FastifyInstance, deps: Deps, area: AuthArea) {
  const { db } = deps;
  const signedIn = async (req: FastifyRequest, reply: FastifyReply) => {
    if (!req.auth) return reply.redirect(`${area.base(await area.tenant(req))}/login`);
  };
  const back = async (req: FastifyRequest, reply: FastifyReply, code: string, extra = '') =>
    reply.redirect(`${area.base(await area.tenant(req))}/security?done=${encodeURIComponent(code)}${extra}`, 303);

  // ── Change password (signed in) ──────────────────────────────────
  app.post<{ Body: { current?: string; password?: string; confirm?: string } }>(
    '/security/password',
    { preHandler: signedIn, preValidation: app.csrfProtection, config: { rateLimit: { max: 10, timeWindow: '1 minute' } } },
    async (req, reply) => {
      const tenant = await area.tenant(req);
      const u = req.auth!.user;
      const problem = passwordProblem(String(req.body?.password ?? ''), String(req.body?.confirm ?? ''), u.email, tenant.settings.passwordMinLength ?? 12);
      if (problem) return back(req, reply, 'password-invalid', `&msg=${encodeURIComponent(problem)}`);
      const check = await checkPassword(db, tenant.id, u.email, String(req.body?.current ?? ''));
      if (!check.ok) return back(req, reply, check.reason === 'locked' ? 'password-locked' : 'password-wrong');
      const passwordHash = await hashPassword(String(req.body!.password));
      await db.update(userCredentials).set({ passwordHash, passwordUpdatedAt: new Date(), failedAttempts: 0, lockedUntil: null }).where(eq(userCredentials.userId, u.id));
      await db.delete(idpSessions).where(and(eq(idpSessions.userId, u.id), ne(idpSessions.id, req.auth!.sessionId)));
      await audit(db, req, { event: 'user.password.changed', tenantId: tenant.id, actorUserId: u.id, targetType: 'user', targetId: u.id });
      return back(req, reply, 'password');
    },
  );

  // ── Profile (own name) ───────────────────────────────────────────
  app.post<{ Body: { givenName?: string; familyName?: string } }>('/security/profile', { preHandler: signedIn, preValidation: app.csrfProtection }, async (req, reply) => {
    const tenant = await area.tenant(req);
    const clean = (v: unknown) => String(v ?? '').replace(/[\u0000-\u001f\u007f]/g, '').trim().slice(0, 100) || null;
    await db.update(users).set({ givenName: clean(req.body?.givenName), familyName: clean(req.body?.familyName), updatedAt: new Date() }).where(eq(users.id, req.auth!.user.id));
    await audit(db, req, { event: 'user.profile.updated', tenantId: tenant.id, actorUserId: req.auth!.user.id, targetType: 'user', targetId: req.auth!.user.id });
    return back(req, reply, 'profile');
  });

  // ── Sessions ─────────────────────────────────────────────────────
  app.post<{ Params: { id: string } }>('/security/sessions/:id/revoke', { preHandler: signedIn, preValidation: app.csrfProtection }, async (req, reply) => {
    const tenant = await area.tenant(req);
    if (req.params.id !== req.auth!.sessionId) {
      await db.delete(idpSessions).where(and(eq(idpSessions.id, req.params.id), eq(idpSessions.userId, req.auth!.user.id), eq(idpSessions.tenantId, tenant.id)));
      await audit(db, req, { event: 'user.sessions.revoked', tenantId: tenant.id, actorUserId: req.auth!.user.id, targetType: 'user', targetId: req.auth!.user.id, metadata: { scope: 'one' } });
    }
    return back(req, reply, 'revoked');
  });
  app.post('/security/sessions/revoke-others', { preHandler: signedIn, preValidation: app.csrfProtection }, async (req, reply) => {
    const tenant = await area.tenant(req);
    await db.delete(idpSessions).where(and(eq(idpSessions.userId, req.auth!.user.id), eq(idpSessions.tenantId, tenant.id), ne(idpSessions.id, req.auth!.sessionId)));
    await audit(db, req, { event: 'user.sessions.revoked', tenantId: tenant.id, actorUserId: req.auth!.user.id, targetType: 'user', targetId: req.auth!.user.id, metadata: { scope: 'others' } });
    return back(req, reply, 'revoked-others');
  });

  if (area.kind !== 'org') return;

  // ── Forgot / reset password (org users) ──────────────────────────
  const card = (title: string, inner: Raw, status = 200) => (reply: FastifyReply) =>
    reply.code(status).type('text/html').header('cache-control', 'no-store').send(page(title, html`<main class="wrap"><div class="card">${inner}</div></main>`));

  const forgotForm = (req: FastifyRequest, reply: FastifyReply, o: { sent?: boolean; error?: string } = {}) => {
    const base = area.base(req.tenant);
    return card(
      'Reset password',
      o.sent
        ? html`<h1>Check your email</h1>
            <p class="sub">If an account exists for that address, we've sent a link to choose a new password. It expires in ${RESET_TTL_MINUTES} minutes.</p>
            <p class="hint" style="text-align:center">No email? Check spam, or ask your administrator to send you a reset link.</p>
            <p style="text-align:center"><a href="${base}/login">Back to sign in</a></p>`
        : html`<h1>Forgot your password?</h1>
            <p class="sub">Enter your email and we'll send you a link to choose a new one.</p>
            ${o.error ? html`<div class="err" role="alert">${o.error}</div>` : ''}
            <form method="post" action="${base}/forgot">
              <input type="hidden" name="_csrf" value="${reply.generateCsrf()}">
              <label for="email">Email</label>
              <input id="email" name="email" type="email" autocomplete="username" required autofocus>
              <button type="submit">Send reset link</button>
            </form>
            <p style="text-align:center;margin-top:16px"><a href="${base}/login">Back to sign in</a></p>`,
    )(reply);
  };

  app.get('/forgot', (req, reply) => forgotForm(req, reply));
  app.post<{ Body: { email?: string } }>(
    '/forgot',
    { preValidation: app.csrfProtection, config: { rateLimit: { max: 5, timeWindow: '1 minute' } } },
    async (req, reply) => {
      const email = String(req.body?.email ?? '').trim().toLowerCase();
      if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || email.length > 320) return forgotForm(req, reply, { error: 'Enter a valid email address.' });
      const [u] = await db.select().from(users).where(and(eq(users.tenantId, req.tenant.id), eq(sql`lower(${users.email})`, email))).limit(1);
      // Same answer whether or not the account exists (no account enumeration). Only active users can reset.
      if (u && u.status === 'active') await sendPasswordReset(deps, req, { tenant: req.tenant, user: u, requestedBy: null });
      return forgotForm(req, reply, { sent: true });
    },
  );

  const resetTarget = async (req: FastifyRequest<{ Params: { token: string } }>) => {
    const tok = await peekToken(db, req.params.token, req.tenant.id, 'password_reset');
    if (!tok) return null;
    const [u] = await db.select().from(users).where(and(eq(users.id, tok.userId), eq(users.tenantId, req.tenant.id), eq(users.status, 'active'))).limit(1);
    return u ?? null;
  };
  const resetForm = (req: FastifyRequest<{ Params: { token: string } }>, reply: FastifyReply, o: { email?: string; error?: string; invalid?: boolean }) => {
    const base = area.base(req.tenant);
    const minLen = req.tenant.settings.passwordMinLength ?? 12;
    return card(
      'Choose a new password',
      o.invalid
        ? html`<h1>Link not valid</h1><p class="sub">This reset link has expired or was already used.</p>
            <p style="text-align:center"><a href="${base}/forgot">Send a new link</a></p>`
        : html`<h1>Choose a new password</h1><p class="sub">For <strong>${o.email ?? ''}</strong></p>
            ${o.error ? html`<div class="err" role="alert">${o.error}</div>` : ''}
            <form method="post" action="${base}/reset/${req.params.token}">
              <input type="hidden" name="_csrf" value="${reply.generateCsrf()}">
              <input type="email" name="username" value="${o.email ?? ''}" autocomplete="username" hidden readonly>
              <label for="password">New password</label>
              <input id="password" name="password" type="password" autocomplete="new-password" minlength="${minLen}" maxlength="1024" required autofocus>
              <div class="hint">At least ${minLen} characters.</div>
              <label for="confirm">Confirm password</label>
              <input id="confirm" name="confirm" type="password" autocomplete="new-password" required>
              <button type="submit">Save new password</button>
            </form>`,
      o.invalid ? 410 : o.error ? 400 : 200,
    )(reply);
  };

  app.get<{ Params: { token: string } }>('/reset/:token', async (req, reply) => {
    const u = await resetTarget(req);
    return u ? resetForm(req, reply, { email: u.email }) : resetForm(req, reply, { invalid: true });
  });
  app.post<{ Params: { token: string }; Body: { password?: string; confirm?: string } }>(
    '/reset/:token',
    { preValidation: app.csrfProtection, config: { rateLimit: { max: 10, timeWindow: '1 minute' } } },
    async (req, reply) => {
      const u = await resetTarget(req);
      if (!u) return resetForm(req, reply, { invalid: true });
      const password = String(req.body?.password ?? '');
      const problem = passwordProblem(password, String(req.body?.confirm ?? ''), u.email, req.tenant.settings.passwordMinLength ?? 12);
      if (problem) return resetForm(req, reply, { email: u.email, error: problem });
      if (!(await consumeToken(db, req.params.token, req.tenant.id, 'password_reset'))) return resetForm(req, reply, { invalid: true });
      const passwordHash = await hashPassword(password);
      await db
        .insert(userCredentials)
        .values({ userId: u.id, passwordHash })
        .onConflictDoUpdate({ target: userCredentials.userId, set: { passwordHash, passwordUpdatedAt: new Date(), failedAttempts: 0, lockedUntil: null } });
      await db.delete(idpSessions).where(eq(idpSessions.userId, u.id)); // anyone using the old password is signed out
      await audit(db, req, { event: 'user.password.reset', tenantId: req.tenant.id, actorUserId: u.id, targetType: 'user', targetId: u.id });
      return reply.redirect(`${area.base(req.tenant)}/login?notice=reset`, 303);
    },
  );
}
