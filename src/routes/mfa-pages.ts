import type { FastifyInstance, FastifyReply, FastifyRequest } from 'fastify';
import { ACCOUNT_NOTICES, accountCards } from './account.js';
import { audit } from '../audit.js';
import { mfaRequiredFor, RECOVERY_CODE_COUNT, type Mfa } from '../auth/mfa.js';
import type { SessionStore } from '../auth/sessions.js';
import { consumeToken, issueToken, peekToken } from '../auth/tokens.js';
import type { Db } from '../db/client.js';
import { eq } from 'drizzle-orm';
import { actionTokens, users } from '../db/schema.js';
import type { Tenant } from '../tenancy.js';
import { html, page, raw, shell, type Raw } from '../views/html.js';
import { orgAdminNav, platformNav } from '../views/nav.js';
import type { AuthArea } from './auth-pages.js';
import { safeNext } from './next.js';

export type MfaDeps = { db: Db; sessions: SessionStore; mfa: Mfa; secureCookies: boolean };

const PENDING_TTL_MINUTES = 10;
const MAX_CODE_ATTEMPTS = 5;
/** Wrong step-up codes per session (process memory; a restart just resets the count). */
const stepUpFailures = new Map<string, number>();

type Pending = { userId: string; tokenId: string; attempts: number; next?: string; roles: { isOrgAdmin: boolean; isSuperAdmin: boolean } };

/**
 * "Password OK, second factor still owed" lives in a short-lived, single-use action token.
 * The browser holds the raw token in an HttpOnly cookie; the DB holds only its hash.
 */
function pendingCookie(tenant: Tenant, secure: boolean) {
  return `${secure ? '__Host-' : ''}gk_mfa_${tenant.slug}`;
}

export function createSecondStep(deps: MfaDeps, area: AuthArea) {
  const { db, sessions, mfa, secureCookies } = deps;
  const cookieOpts = { httpOnly: true, secure: secureCookies, sameSite: 'lax' as const, path: '/' };

  async function loadPending(req: FastifyRequest, tenant: Tenant): Promise<(Pending & { user: typeof users.$inferSelect }) | null> {
    const raw = req.cookies[pendingCookie(tenant, secureCookies)];
    if (!raw) return null;
    const tok = await peekToken(db, raw, tenant.id, 'otp_login');
    if (!tok) return null;
    const [user] = await db.select().from(users).where(eq(users.id, tok.userId)).limit(1);
    if (!user || user.status !== 'active' || user.tenantId !== tenant.id) return null;
    const m = tok.metadata as { next?: string; roles?: Pending['roles'] };
    return { userId: tok.userId, tokenId: tok.id, attempts: tok.attempts, next: m.next, roles: m.roles ?? { isOrgAdmin: false, isSuperAdmin: false }, user };
  }

  return {
    loadPending,

    /** Called after a correct password. Returns where to send the browser next. */
    async afterPassword(
      req: FastifyRequest,
      reply: FastifyReply,
      tenant: Tenant,
      user: typeof users.$inferSelect,
      roles: Pending['roles'],
      next: string | undefined,
    ): Promise<string> {
      const hasFactor = (await mfa.verifiedTotp(user.id)).length > 0;
      if (!hasFactor && !mfaRequiredFor(tenant, roles)) {
        await sessions.create(req, reply, tenant, user.id, ['pwd']);
        return next ?? area.landing(tenant);
      }
      const token = await issueToken(db, {
        tenantId: tenant.id,
        userId: user.id,
        purpose: 'otp_login',
        ttlMinutes: PENDING_TTL_MINUTES,
        metadata: { next, roles },
      });
      reply.setCookie(pendingCookie(tenant, secureCookies), token, { ...cookieOpts, maxAge: PENDING_TTL_MINUTES * 60 });
      return `${area.base(tenant)}/mfa${hasFactor ? '' : '/setup'}`;
    },

    /** Turns a pending login into a full session that has passed MFA. */
    async complete(req: FastifyRequest, reply: FastifyReply, tenant: Tenant, p: Pending): Promise<string> {
      const raw = req.cookies[pendingCookie(tenant, secureCookies)]!;
      if (!(await consumeToken(db, raw, tenant.id, 'otp_login'))) return `${area.base(tenant)}/login`;
      reply.clearCookie(pendingCookie(tenant, secureCookies), cookieOpts);
      await sessions.create(req, reply, tenant, p.userId, ['pwd', 'mfa', 'otp']);
      await db.update(users).set({ lastLoginAt: new Date() }).where(eq(users.id, p.userId));
      return p.next ?? area.landing(tenant);
    },

    /** Counts a wrong code; after too many, the pending login is thrown away. Returns true if still usable. */
    async failAttempt(req: FastifyRequest, reply: FastifyReply, tenant: Tenant, p: Pending): Promise<boolean> {
      const attempts = p.attempts + 1;
      if (attempts >= MAX_CODE_ATTEMPTS) {
        await db.update(actionTokens).set({ attempts, consumedAt: new Date() }).where(eq(actionTokens.id, p.tokenId));
        reply.clearCookie(pendingCookie(tenant, secureCookies), cookieOpts);
        return false;
      }
      await db.update(actionTokens).set({ attempts }).where(eq(actionTokens.id, p.tokenId));
      return true;
    },
  };
}

export type SecondStep = ReturnType<typeof createSecondStep>;

const card = (title: string, body: Raw) => page(title, html`<main class="wrap"><div class="card">${body}</div></main>`);

function recoveryCodesBlock(codes: string[]): Raw {
  return html`<div class="ok" style="font-family:ui-monospace,Menlo,monospace;font-size:15px;line-height:1.9;columns:2">
    ${codes.map((c) => html`<div>${c}</div>`)}</div>
    <p class="hint">Save these ${RECOVERY_CODE_COUNT} recovery codes in your password manager. Each one works once, if you lose your phone. They won't be shown again.</p>`;
}

/** Registers /mfa (code prompt), /mfa/setup (authenticator enrollment) and /security in an auth area. */
export function registerMfaPages(app: FastifyInstance, deps: MfaDeps, area: AuthArea, step: SecondStep) {
  const { db, mfa, sessions } = deps;

  const noStore = (reply: FastifyReply) => reply.type('text/html').header('cache-control', 'no-store');
  const backToLogin = (tenant: Tenant, reply: FastifyReply) => reply.redirect(`${area.base(tenant)}/login`);

  // ── Code prompt during login ─────────────────────────────────────
  const challengePage = (tenant: Tenant, reply: FastifyReply, error?: string) =>
    noStore(reply)
      .code(error ? 401 : 200)
      .send(
        card(
          'Verify it’s you',
          html`<h1>Two-step verification</h1>
          <p class="sub">Enter the 6-digit code from your authenticator app.</p>
          ${error ? html`<div class="err" role="alert">${error}</div>` : ''}
          <form method="post" action="${area.base(tenant)}/mfa">
            <input type="hidden" name="_csrf" value="${reply.generateCsrf()}">
            <label for="code">Code</label>
            <input id="code" name="code" inputmode="numeric" autocomplete="one-time-code" maxlength="20" required autofocus>
            <div class="hint">Lost your phone? Enter one of your recovery codes instead.</div>
            <button type="submit">Verify</button>
          </form>`,
        ),
      );

  app.get('/mfa', async (req, reply) => {
    const tenant = await area.tenant(req);
    const p = await step.loadPending(req, tenant);
    if (!p) return backToLogin(tenant, reply);
    if ((await mfa.verifiedTotp(p.userId)).length === 0) return reply.redirect(`${area.base(tenant)}/mfa/setup`);
    return challengePage(tenant, reply);
  });

  app.post<{ Body: { code?: string } }>(
    '/mfa',
    { preValidation: app.csrfProtection, config: { rateLimit: { max: 10, timeWindow: '1 minute' } } },
    async (req, reply) => {
      const tenant = await area.tenant(req);
      const p = await step.loadPending(req, tenant);
      if (!p) return backToLogin(tenant, reply);
      const kind = await mfa.verifyLogin(tenant, p.user, String(req.body?.code ?? '').slice(0, 20));
      if (!kind) {
        await audit(db, req, { event: 'mfa.challenge.failure', tenantId: tenant.id, actorUserId: p.userId });
        if (!(await step.failAttempt(req, reply, tenant, p))) {
          return reply.redirect(`${area.base(tenant)}/login`, 303);
        }
        return challengePage(tenant, reply, 'That code didn’t work. Check your app and try again.');
      }
      await audit(db, req, { event: kind === 'recovery' ? 'mfa.recovery_code.used' : 'mfa.challenge.success', tenantId: tenant.id, actorUserId: p.userId });
      await audit(db, req, { event: 'user.login.success', tenantId: tenant.id, actorUserId: p.userId, metadata: { mfa: kind } });
      return reply.redirect(await step.complete(req, reply, tenant, p), 303);
    },
  );

  // ── Step-up: a signed-in session proves a second factor (per-app MFA) ──
  const stepUpPage = (tenant: Tenant, reply: FastifyReply, next: string, error?: string) =>
    noStore(reply)
      .code(error ? 401 : 200)
      .send(
        card(
          'Verify it’s you',
          html`<h1>Confirm it’s you</h1>
          <p class="sub">This app requires two-step verification. Enter the 6-digit code from your authenticator app.</p>
          ${error ? html`<div class="err" role="alert">${error}</div>` : ''}
          <form method="post" action="${area.base(tenant)}/mfa/verify">
            <input type="hidden" name="_csrf" value="${reply.generateCsrf()}">
            <input type="hidden" name="next" value="${next}">
            <label for="code">Code</label>
            <input id="code" name="code" inputmode="numeric" autocomplete="one-time-code" maxlength="20" required autofocus>
            <div class="hint">Lost your phone? Enter one of your recovery codes instead.</div>
            <button type="submit">Verify</button>
          </form>
          <p style="text-align:center;margin-top:16px"><a href="${area.landing(tenant)}">Cancel</a></p>`,
        ),
      );

  const stepUpTarget = async (req: FastifyRequest, raw: string | undefined) => {
    const tenant = await area.tenant(req);
    return { tenant, next: safeNext(raw, area.base(tenant)) ?? area.landing(tenant) };
  };

  app.get<{ Querystring: { next?: string } }>('/mfa/verify', async (req, reply) => {
    const { tenant, next } = await stepUpTarget(req, req.query.next);
    if (!req.auth) return reply.redirect(`${area.base(tenant)}/login?next=${encodeURIComponent(next)}`);
    if (req.auth.amr.includes('mfa')) return reply.redirect(next);
    if ((await mfa.verifiedTotp(req.auth.user.id)).length === 0) return reply.redirect(`${area.base(tenant)}/mfa/setup?next=${encodeURIComponent(next)}`);
    return stepUpPage(tenant, reply, next);
  });

  app.post<{ Body: { code?: string; next?: string } }>(
    '/mfa/verify',
    { preValidation: app.csrfProtection, config: { rateLimit: { max: 10, timeWindow: '1 minute' } } },
    async (req, reply) => {
      const { tenant, next } = await stepUpTarget(req, req.body?.next);
      if (!req.auth) return reply.redirect(`${area.base(tenant)}/login`, 303);
      const kind = await mfa.verifyLogin(tenant, req.auth.user, String(req.body?.code ?? '').slice(0, 20));
      if (!kind) {
        await audit(db, req, { event: 'mfa.challenge.failure', tenantId: tenant.id, actorUserId: req.auth.user.id, metadata: { stepUp: true } });
        const fails = (stepUpFailures.get(req.auth.sessionId) ?? 0) + 1;
        if (fails >= MAX_CODE_ATTEMPTS) {
          stepUpFailures.delete(req.auth.sessionId);
          await sessions.destroy(req, reply, tenant); // too many wrong codes: make them sign in again
          return reply.redirect(`${area.base(tenant)}/login`, 303);
        }
        stepUpFailures.set(req.auth.sessionId, fails);
        return stepUpPage(tenant, reply, next, 'That code didn’t work. Check your app and try again.');
      }
      stepUpFailures.delete(req.auth.sessionId);
      await sessions.markMfa(req.auth.sessionId, 'otp');
      await audit(db, req, { event: kind === 'recovery' ? 'mfa.recovery_code.used' : 'mfa.challenge.success', tenantId: tenant.id, actorUserId: req.auth.user.id, metadata: { stepUp: true } });
      return reply.redirect(next, 303);
    },
  );

  // ── Authenticator setup: during login (required) or from the Security page ──
  const setupSubject = async (req: FastifyRequest, tenant: Tenant) => {
    const p = await step.loadPending(req, tenant);
    if (p) return { user: p.user, pending: p };
    if (req.auth) return { user: req.auth.user, pending: null };
    return null;
  };

  const setupPage = async (tenant: Tenant, user: { id: string; email: string }, reply: FastifyReply, required: boolean, error?: string, next?: string) => {
    const { qrSvg, manualKey } = await mfa.startEnrollment(tenant, user);
    return noStore(reply)
      .code(error ? 400 : 200)
      .send(
        card(
          'Set up two-step verification',
          html`<h1>Set up your authenticator</h1>
          <p class="sub">${required ? 'Your organization requires two-step verification. ' : ''}Scan this QR code with Google Authenticator, Microsoft Authenticator, Authy or 1Password.</p>
          ${error ? html`<div class="err" role="alert">${error}</div>` : ''}
          <div style="background:#fff;padding:8px;border-radius:8px;width:208px;margin:0 auto">${raw(qrSvg.replace('<svg', '<svg width="192" height="192" role="img" aria-label="QR code"'))}</div>
          <p class="hint" style="text-align:center">Can’t scan? Enter this key: <code>${manualKey}</code></p>
          <form method="post" action="${area.base(tenant)}/mfa/setup">
            <input type="hidden" name="_csrf" value="${reply.generateCsrf()}">
            ${next ? html`<input type="hidden" name="next" value="${next}">` : ''}
            <label for="code">Enter the 6-digit code from the app</label>
            <input id="code" name="code" inputmode="numeric" autocomplete="one-time-code" pattern="[0-9 ]{6,7}" maxlength="7" required autofocus>
            <button type="submit">Verify and turn on</button>
          </form>`,
        ),
      );
  };

  app.get<{ Querystring: { next?: string } }>('/mfa/setup', async (req, reply) => {
    const tenant = await area.tenant(req);
    const s = await setupSubject(req, tenant);
    if (!s) return backToLogin(tenant, reply);
    return setupPage(tenant, s.user, reply, Boolean(s.pending), undefined, safeNext(req.query.next, area.base(tenant)) ?? undefined);
  });

  app.post<{ Body: { code?: string; next?: string } }>(
    '/mfa/setup',
    { preValidation: app.csrfProtection, config: { rateLimit: { max: 10, timeWindow: '1 minute' } } },
    async (req, reply) => {
      const tenant = await area.tenant(req);
      const s = await setupSubject(req, tenant);
      if (!s) return backToLogin(tenant, reply);
      if (!(await mfa.finishEnrollment(tenant, s.user, String(req.body?.code ?? '')))) {
        // A fresh QR is issued; the old pending secret is discarded.
        return setupPage(tenant, s.user, reply, Boolean(s.pending), 'That code didn’t match. Scan the new QR code and try again.', safeNext(req.body?.next, area.base(tenant)) ?? undefined);
      }
      const codes = await mfa.regenerateRecoveryCodes(s.user.id);
      await audit(db, req, { event: 'mfa.enrolled', tenantId: tenant.id, actorUserId: s.user.id, metadata: { type: 'totp' } });

      let continueTo: string;
      if (s.pending) {
        await audit(db, req, { event: 'user.login.success', tenantId: tenant.id, actorUserId: s.user.id, metadata: { mfa: 'enrolled' } });
        continueTo = await step.complete(req, reply, tenant, s.pending);
      } else {
        await sessions.markMfa(req.auth!.sessionId, 'otp');
        continueTo = safeNext(req.body?.next, area.base(tenant)) ?? `${area.base(tenant)}/security`;
      }
      return noStore(reply).send(
        card(
          'Recovery codes',
          html`<h1>Two-step verification is on</h1>
          <p class="sub">One more thing: your recovery codes.</p>
          ${recoveryCodesBlock(codes)}
          <a class="btn" href="${continueTo}">I’ve saved them. Continue</a>`,
        ),
      );
    },
  );

  // ── Security page (signed in) ────────────────────────────────────
  const securityPage = async (req: FastifyRequest, reply: FastifyReply, notice?: Raw) => {
    const q = (req.query ?? {}) as { done?: string; msg?: string };
    const n = ACCOUNT_NOTICES[q.done ?? ''];
    if (!notice && n) notice = n.ok ? html`<div class="ok" role="status">${n.ok}</div>` : html`<div class="err" role="alert">${n.err!}</div>`;
    if (!notice && q.done === 'password-invalid' && q.msg) notice = html`<div class="err" role="alert">${String(q.msg).slice(0, 200)}</div>`;
    const tenant = await area.tenant(req);
    const a = req.auth!;
    const enrolled = (await mfa.verifiedTotp(a.user.id))[0];
    const left = enrolled ? await mfa.unusedRecoveryCodeCount(a.user.id) : 0;
    const csrf = reply.generateCsrf();
    const base = area.base(tenant);
    const isPlatform = area.kind === 'platform';
    return noStore(reply).send(
      shell({
        title: 'Account security',
        org: isPlatform ? undefined : { name: tenant.name, tag: tenant.slug },
        user: { email: a.user.email, name: [a.user.givenName, a.user.familyName].filter(Boolean).join(' ') || null },
        csrf,
        logoutAction: `${base}/logout`,
        homeHref: area.landing(tenant),
        nav: isPlatform ? platformNav : a.isOrgAdmin ? orgAdminNav(base) : undefined,
        active: 'account',
        topLinks: !isPlatform && !a.isOrgAdmin ? [{ href: `${base}/dashboard`, label: 'My apps' }] : [],
        menuLinks: isPlatform ? [] : [{ href: `${base}/dashboard`, label: 'My apps', icon: 'logIn' }],
        body: html`<div class="page-head"><div><h1>Account security</h1><p>${a.user.email}</p></div></div>
        ${notice ?? ''}<section class="card">
          <div class="row"><h2>Authenticator app</h2>
            ${enrolled ? html`<span class="badge active">On</span>` : html`<span class="badge">Off</span>`}</div>
          ${enrolled
            ? html`<dl><dt>Added</dt><dd>${enrolled.verifiedAt!.toISOString().slice(0, 10)}</dd>
                <dt>Last used</dt><dd>${enrolled.lastUsedAt?.toISOString().slice(0, 10) ?? '—'}</dd>
                <dt>Recovery codes left</dt><dd>${left} of ${RECOVERY_CODE_COUNT}</dd></dl>
              <div style="display:flex;gap:8px;flex-wrap:wrap;margin-top:16px">
                <a class="btn" href="${base}/mfa/setup">Replace authenticator</a>
                <form method="post" action="${base}/security/recovery-codes" class="inline"><input type="hidden" name="_csrf" value="${csrf}">
                  <button class="btn secondary" type="submit">New recovery codes</button></form>
                ${a.mfaRequired
                  ? ''
                  : html`<form method="post" action="${base}/security/mfa/remove" class="inline"><input type="hidden" name="_csrf" value="${csrf}">
                      <button class="btn danger" type="submit">Turn off</button></form>`}
              </div>
              ${a.mfaRequired ? html`<p class="hint">Your organization requires two-step verification, so it can't be turned off.</p>` : ''}`
            : html`<p class="muted">Add a code from your phone when you sign in, so a stolen password isn't enough.</p>
              <a class="btn" href="${base}/mfa/setup">Set up authenticator</a>`}
        </section>
        ${await accountCards(db, req, csrf, base, tenant.id)}`,
      }),
    );
  };

  const signedIn = async (req: FastifyRequest, reply: FastifyReply) => {
    if (!req.auth) return reply.redirect(`${area.base(await area.tenant(req))}/login`);
  };

  app.get('/security', { preHandler: signedIn }, (req, reply) => securityPage(req, reply));

  app.post('/security/recovery-codes', { preHandler: signedIn, preValidation: app.csrfProtection }, async (req, reply) => {
    if ((await mfa.verifiedTotp(req.auth!.user.id)).length === 0) return securityPage(req, reply);
    const codes = await mfa.regenerateRecoveryCodes(req.auth!.user.id);
    await audit(db, req, { event: 'mfa.recovery_codes.regenerated', tenantId: (await area.tenant(req)).id, actorUserId: req.auth!.user.id });
    return securityPage(req, reply, html`<section class="card"><h2 style="margin-top:0;font-size:17px">New recovery codes</h2>
      <p class="hint">Your old codes no longer work.</p>${recoveryCodesBlock(codes)}</section>`);
  });

  app.post('/security/mfa/remove', { preHandler: signedIn, preValidation: app.csrfProtection }, async (req, reply) => {
    if (req.auth!.mfaRequired) return reply.code(403).send();
    await mfa.removeAll(req.auth!.user.id);
    await audit(db, req, { event: 'mfa.removed', tenantId: (await area.tenant(req)).id, actorUserId: req.auth!.user.id });
    return securityPage(req, reply, html`<div class="ok" role="status">Two-step verification is off.</div>`);
  });
}
