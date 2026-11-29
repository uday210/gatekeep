import { and, asc, eq, ne, sql } from 'drizzle-orm';
import type { FastifyInstance, FastifyReply, FastifyRequest } from 'fastify';
import { audit, type AuditEvent } from '../audit.js';
import { idpSessions, mfaFactors, tenantAdmins, tenants, userCredentials, users, type MfaPolicy } from '../db/schema.js';
import { sendInvite, type InviteDeps } from '../invites.js';
import { invalidateTenant } from '../tenancy.js';
import { effectiveFederationId, parseFederationId } from '../users.js';
import { consolePage, html, type Raw } from '../views/html.js';
import { guard, type AuthArea } from './auth-pages.js';
import type { MfaDeps } from './mfa-pages.js';

const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
const isUuid = (s: string) => /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(s);
const fmtDate = (d: Date | null) => (d ? d.toISOString().slice(0, 10) : '—');

type UserAction = 'resend-invite' | 'suspend' | 'activate' | 'unlock' | 'reset-mfa' | 'make-admin' | 'remove-admin';
const ACTIONS: UserAction[] = ['resend-invite', 'suspend', 'activate', 'unlock', 'reset-mfa', 'make-admin', 'remove-admin'];

/** Org admin console: users, invites and MFA policy. Mounted under /t/:tenant/admin. */
export function registerOrgAdmin(app: FastifyInstance, deps: MfaDeps & InviteDeps, area: AuthArea) {
  const { db, mfa } = deps;
  const orgAdmin = guard(area, (a) => a.isOrgAdmin);

  const send = (req: FastifyRequest, reply: FastifyReply, title: string, body: Raw, status = 200) => {
    const base = area.base(req.tenant);
    return reply
      .code(status)
      .type('text/html')
      .header('cache-control', 'no-store')
      .send(
        consolePage({
          title: `${req.tenant.name} · ${title}`,
          subtitle: `Org admin · ${req.auth!.user.email}`,
          csrf: reply.generateCsrf(),
          logoutAction: `${base}/logout`,
          nav: html`<a href="${base}/admin/users">Users</a><a href="${base}/admin/apps">Applications</a><a href="${base}/admin/settings">Settings</a>
            <a href="${base}/dashboard">My apps</a><a href="${base}/security">Security</a>`,
          body,
        }),
      );
  };

  const log = (req: FastifyRequest, event: AuditEvent, targetId?: string, metadata?: Record<string, unknown>) =>
    audit(db, req, { event, tenantId: req.tenant.id, actorUserId: req.auth!.user.id, targetType: 'user', targetId, metadata });

  const endSessions = (userId: string) => db.delete(idpSessions).where(eq(idpSessions.userId, userId));

  app.get('/admin', { preHandler: orgAdmin }, async (req, reply) => reply.redirect(`${area.base(req.tenant)}/admin/users`));

  // ── Users list + invite form ────────────────────────────────────
  type InviteForm = { email?: string; givenName?: string; familyName?: string; federationId?: string; admin?: string };

  async function usersPage(req: FastifyRequest, reply: FastifyReply, o: { notice?: Raw; error?: string; form?: InviteForm } = {}) {
    const base = area.base(req.tenant);
    const rows = await db
      .select({
        id: users.id,
        email: users.email,
        givenName: users.givenName,
        familyName: users.familyName,
        status: users.status,
        lastLoginAt: users.lastLoginAt,
        isAdmin: sql<boolean>`exists(select 1 from ${tenantAdmins} where ${tenantAdmins.userId} = ${users.id})`,
        hasMfa: sql<boolean>`exists(select 1 from ${mfaFactors} where ${mfaFactors.userId} = ${users.id} and ${mfaFactors.verifiedAt} is not null)`,
        lockedUntil: userCredentials.lockedUntil,
        federationId: users.federationId,
      })
      .from(users)
      .leftJoin(userCredentials, eq(userCredentials.userId, users.id))
      .where(eq(users.tenantId, req.tenant.id))
      .orderBy(asc(users.email));
    const f = o.form ?? {};
    const now = new Date();

    return send(
      req,
      reply,
      'Users',
      html`${o.notice ? html`<div class="ok" role="status">${o.notice}</div>` : ''}
      <section class="card">
        <div class="row"><h2>Invite a user</h2></div>
        ${o.error ? html`<div class="err" role="alert">${o.error}</div>` : ''}
        <form method="post" action="${base}/admin/users">
          <input type="hidden" name="_csrf" value="${reply.generateCsrf()}">
          <div class="grid2">
            <div><label for="email">Email</label><input id="email" name="email" type="email" required maxlength="320" value="${f.email ?? ''}"></div>
            <div><label for="givenName">First name</label><input id="givenName" name="givenName" maxlength="100" value="${f.givenName ?? ''}"></div>
            <div><label for="familyName">Last name</label><input id="familyName" name="familyName" maxlength="100" value="${f.familyName ?? ''}"></div>
            <div><label for="federationId">Federation ID (optional)</label><input id="federationId" name="federationId" maxlength="255" value="${f.federationId ?? ''}" placeholder="Defaults to the user ID"></div>
            <div><label style="display:flex;gap:8px;align-items:center;margin-top:40px;font-weight:500">
              <input type="checkbox" name="admin" value="1" style="width:auto" ${f.admin ? 'checked' : ''}> Make org admin</label></div>
          </div>
          <button type="submit" style="width:auto;padding:10px 18px">Send invite</button>
        </form>
      </section>
      <section class="card">
        <div class="row"><h2>${rows.length} user${rows.length === 1 ? '' : 's'}</h2></div>
        <div class="table-wrap"><table>
          <thead><tr><th>User</th><th>Federation ID</th><th>Role</th><th>Status</th><th>MFA</th><th>Last login</th></tr></thead>
          <tbody>${rows.map((r) => {
            const locked = r.lockedUntil && r.lockedUntil > now;
            const name = [r.givenName, r.familyName].filter(Boolean).join(' ');
            return html`<tr>
              <td><a href="${base}/admin/users/${r.id}">${r.email}</a>${name ? html`<div class="hint">${name}</div>` : ''}</td>
              <td><code style="font-size:12px;word-break:break-all">${effectiveFederationId(r)}</code>${r.federationId ? '' : html`<div class="hint">user ID</div>`}</td>
              <td>${r.isAdmin ? 'Admin' : 'User'}</td>
              <td><span class="badge ${locked ? 'locked' : r.status}">${locked ? 'locked' : r.status}</span></td>
              <td>${r.hasMfa ? 'On' : '—'}</td>
              <td>${fmtDate(r.lastLoginAt)}</td></tr>`;
          })}</tbody></table></div>
      </section>`,
      o.error ? 400 : 200,
    );
  }

  app.get('/admin/users', { preHandler: orgAdmin }, (req, reply) => usersPage(req, reply));

  app.post<{ Body: InviteForm }>('/admin/users', { preHandler: orgAdmin, preValidation: app.csrfProtection }, async (req, reply) => {
    const form = {
      email: String(req.body?.email ?? '').trim().toLowerCase(),
      givenName: String(req.body?.givenName ?? '').trim().slice(0, 100),
      familyName: String(req.body?.familyName ?? '').trim().slice(0, 100),
      federationId: String(req.body?.federationId ?? '').trim(),
      admin: req.body?.admin === '1' ? '1' : undefined,
    };
    if (!EMAIL_RE.test(form.email) || form.email.length > 320) return usersPage(req, reply, { form, error: 'Enter a valid email address.' });
    const fed = parseFederationId(form.federationId);
    if (fed.error) return usersPage(req, reply, { form, error: fed.error });
    if (fed.value && (await federationIdTaken(req.tenant.id, fed.value))) {
      return usersPage(req, reply, { form, error: `Federation ID "${fed.value}" is already used by another user.` });
    }
    const [dupe] = await db
      .select({ id: users.id })
      .from(users)
      .where(and(eq(users.tenantId, req.tenant.id), eq(sql`lower(${users.email})`, form.email)))
      .limit(1);
    if (dupe) return usersPage(req, reply, { form, error: `${form.email} is already a user in this organization.` });

    const user = await db.transaction(async (tx) => {
      const [u] = await tx
        .insert(users)
        .values({
          tenantId: req.tenant.id,
          email: form.email,
          givenName: form.givenName || null,
          familyName: form.familyName || null,
          federationId: fed.value,
          status: 'invited',
        })
        .returning();
      if (form.admin) await tx.insert(tenantAdmins).values({ tenantId: req.tenant.id, userId: u!.id, role: 'admin' });
      return u!;
    });
    const r = await sendInvite(deps, req, { tenant: req.tenant, user, invitedBy: req.auth!.user.id, asAdmin: Boolean(form.admin) });
    return usersPage(req, reply, { notice: inviteNotice(user.email, r) });
  });

  const federationIdTaken = async (tenantId: string, value: string, exceptUserId?: string) => {
    const [row] = await db
      .select({ id: users.id })
      .from(users)
      .where(and(eq(users.tenantId, tenantId), eq(users.federationId, value), ...(exceptUserId ? [ne(users.id, exceptUserId)] : [])))
      .limit(1);
    return Boolean(row);
  };

  // ── User detail + actions ───────────────────────────────────────
  const loadUser = async (req: FastifyRequest, id: string) => {
    if (!isUuid(id)) return null;
    const [u] = await db.select().from(users).where(and(eq(users.id, id), eq(users.tenantId, req.tenant.id))).limit(1);
    return u ?? null;
  };

  async function userPage(req: FastifyRequest, reply: FastifyReply, id: string, notice?: Raw, error?: string) {
    const u = await loadUser(req, id);
    if (!u) return send(req, reply, 'Not found', html`<div class="card">User not found.</div>`, 404);
    const base = area.base(req.tenant);
    const [adminRow] = await db.select().from(tenantAdmins).where(and(eq(tenantAdmins.tenantId, req.tenant.id), eq(tenantAdmins.userId, u.id))).limit(1);
    const [cred] = await db.select().from(userCredentials).where(eq(userCredentials.userId, u.id)).limit(1);
    const hasMfa = (await mfa.verifiedTotp(u.id)).length > 0;
    const locked = Boolean(cred?.lockedUntil && cred.lockedUntil > new Date());
    const self = u.id === req.auth!.user.id;
    const csrf = reply.generateCsrf();
    const btn = (action: UserAction, label: string, cls = 'secondary') =>
      html`<form method="post" action="${base}/admin/users/${u.id}/${action}" class="inline">
        <input type="hidden" name="_csrf" value="${csrf}"><button class="btn ${cls}" type="submit">${label}</button></form>`;

    return send(
      req,
      reply,
      u.email,
      html`${notice ? html`<div class="ok" role="status">${notice}</div>` : ''}
      ${error ? html`<div class="err" role="alert">${error}</div>` : ''}
      <section class="card">
        <div class="row"><h2>${[u.givenName, u.familyName].filter(Boolean).join(' ') || u.email}</h2>
          <a href="${base}/admin/users">All users</a></div>
        <dl>
          <dt>Email</dt><dd>${u.email}</dd>
          <dt>User ID</dt><dd><code style="word-break:break-all">${u.id}</code><div class="hint">Permanent. Sent to apps as the OIDC <code>sub</code>.</div></dd>
          <dt>Federation ID</dt><dd><code style="word-break:break-all">${effectiveFederationId(u)}</code>
            <div class="hint">${u.federationId ? 'Custom value.' : 'Not set, so the user ID is used.'} Sent to apps as <code>federation_id</code>. Use it for Salesforce's Federation ID.</div></dd>
          <dt>Role</dt><dd>${adminRow ? `Admin (${adminRow.role})` : 'User'}</dd>
          <dt>Status</dt><dd><span class="badge ${locked ? 'locked' : u.status}">${locked ? 'locked' : u.status}</span></dd>
          <dt>Two-step verification</dt><dd>${hasMfa ? 'On' : 'Off'}</dd>
          <dt>Last login</dt><dd>${fmtDate(u.lastLoginAt)}</dd>
          <dt>Created</dt><dd>${fmtDate(u.createdAt)}</dd>
        </dl>
        <div style="display:flex;gap:8px;flex-wrap:wrap;margin-top:20px">
          ${u.status === 'invited' ? btn('resend-invite', 'Resend invite') : ''}
          ${locked ? btn('unlock', 'Unlock') : ''}
          ${hasMfa && !self ? btn('reset-mfa', 'Reset two-step verification') : ''}
          ${!self && !adminRow ? btn('make-admin', 'Make admin') : ''}
          ${!self && adminRow ? btn('remove-admin', 'Remove admin') : ''}
          ${!self && u.status === 'active' ? btn('suspend', 'Suspend', 'danger') : ''}
          ${u.status === 'suspended' ? btn('activate', 'Reactivate') : ''}
        </div>
        ${self ? html`<p class="hint">You can't suspend yourself or change your own role.</p>` : ''}
      </section>
      <section class="card" style="max-width:640px">
        <h2 style="margin-top:0;font-size:17px">Profile</h2>
        <form method="post" action="${base}/admin/users/${u.id}/profile">
          <input type="hidden" name="_csrf" value="${csrf}">
          <div class="grid2">
            <div><label for="givenName">First name</label><input id="givenName" name="givenName" maxlength="100" value="${u.givenName ?? ''}"></div>
            <div><label for="familyName">Last name</label><input id="familyName" name="familyName" maxlength="100" value="${u.familyName ?? ''}"></div>
          </div>
          <label for="federationId">Federation ID</label>
          <input id="federationId" name="federationId" maxlength="255" value="${u.federationId ?? ''}" placeholder="${u.id}">
          <div class="hint">Leave blank to use the user ID. Changing it breaks any app that already linked this user by the old value.</div>
          <button type="submit" style="width:auto;padding:10px 18px">Save profile</button>
        </form>
      </section>`,
    );
  }

  app.post<{ Params: { id: string }; Body: { givenName?: string; familyName?: string; federationId?: string } }>(
    '/admin/users/:id/profile',
    { preHandler: orgAdmin, preValidation: app.csrfProtection },
    async (req, reply) => {
      const u = await loadUser(req, req.params.id);
      if (!u) return reply.code(404).send();
      const fed = parseFederationId(req.body?.federationId, u.id);
      if (fed.error) return userPage(req, reply, u.id, undefined, fed.error);
      if (fed.value && (await federationIdTaken(req.tenant.id, fed.value, u.id))) {
        return userPage(req, reply, u.id, undefined, `Federation ID "${fed.value}" is already used by another user.`);
      }
      const givenName = String(req.body?.givenName ?? '').trim().slice(0, 100) || null;
      const familyName = String(req.body?.familyName ?? '').trim().slice(0, 100) || null;
      await db.update(users).set({ givenName, familyName, federationId: fed.value, updatedAt: new Date() }).where(eq(users.id, u.id));
      await log(req, 'user.updated', u.id, { federationIdChanged: fed.value !== u.federationId });
      return userPage(req, reply, u.id, html`Profile saved.`);
    },
  );

  app.get<{ Params: { id: string } }>('/admin/users/:id', { preHandler: orgAdmin }, (req, reply) => userPage(req, reply, req.params.id));

  app.post<{ Params: { id: string; action: string } }>(
    '/admin/users/:id/:action',
    { preHandler: orgAdmin, preValidation: app.csrfProtection },
    async (req, reply) => {
      const action = req.params.action as UserAction;
      if (!ACTIONS.includes(action)) return reply.code(404).send();
      const u = await loadUser(req, req.params.id);
      if (!u) return reply.code(404).send();
      const self = u.id === req.auth!.user.id;
      if (self && ['suspend', 'make-admin', 'remove-admin', 'reset-mfa'].includes(action)) {
        return userPage(req, reply, u.id, undefined, "You can't do that to your own account.");
      }
      const t = req.tenant;

      switch (action) {
        case 'resend-invite': {
          if (u.status !== 'invited') break;
          const [isAdmin] = await db.select().from(tenantAdmins).where(and(eq(tenantAdmins.tenantId, t.id), eq(tenantAdmins.userId, u.id))).limit(1);
          const r = await sendInvite(deps, req, { tenant: t, user: u, invitedBy: req.auth!.user.id, asAdmin: Boolean(isAdmin) });
          return userPage(req, reply, u.id, inviteNotice(u.email, r));
        }
        case 'suspend':
          await db.update(users).set({ status: 'suspended', updatedAt: new Date() }).where(eq(users.id, u.id));
          await endSessions(u.id);
          await log(req, 'user.suspended', u.id);
          return userPage(req, reply, u.id, html`User suspended and signed out everywhere.`);
        case 'activate':
          if (u.status !== 'suspended') break;
          await db.update(users).set({ status: 'active', updatedAt: new Date() }).where(eq(users.id, u.id));
          await log(req, 'user.activated', u.id);
          return userPage(req, reply, u.id, html`User reactivated.`);
        case 'unlock':
          await db.update(userCredentials).set({ failedAttempts: 0, lockedUntil: null }).where(eq(userCredentials.userId, u.id));
          await log(req, 'user.unlocked', u.id);
          return userPage(req, reply, u.id, html`Account unlocked.`);
        case 'reset-mfa':
          await mfa.removeAll(u.id);
          await endSessions(u.id);
          await log(req, 'mfa.reset_by_admin', u.id);
          return userPage(req, reply, u.id, html`Two-step verification removed. If it's required, they'll set it up again at next sign-in.`);
        case 'make-admin':
          await db.insert(tenantAdmins).values({ tenantId: t.id, userId: u.id, role: 'admin' }).onConflictDoNothing();
          await log(req, 'user.role.changed', u.id, { admin: true });
          return userPage(req, reply, u.id, html`Now an org admin.`);
        case 'remove-admin': {
          const others = await db
            .select({ id: tenantAdmins.userId })
            .from(tenantAdmins)
            .innerJoin(users, eq(users.id, tenantAdmins.userId))
            .where(and(eq(tenantAdmins.tenantId, t.id), ne(tenantAdmins.userId, u.id), eq(users.status, 'active')));
          if (others.length === 0) return userPage(req, reply, u.id, undefined, 'An organization needs at least one active admin.');
          await db.delete(tenantAdmins).where(and(eq(tenantAdmins.tenantId, t.id), eq(tenantAdmins.userId, u.id)));
          await log(req, 'user.role.changed', u.id, { admin: false });
          return userPage(req, reply, u.id, html`Admin rights removed.`);
        }
      }
      return userPage(req, reply, u.id);
    },
  );

  // ── Settings: MFA policy ────────────────────────────────────────
  async function settingsPage(req: FastifyRequest, reply: FastifyReply, notice?: Raw) {
    const p: MfaPolicy = req.tenant.settings.mfa ?? { mode: 'optional', requireForAdmins: true, allowedFactors: ['totp'] };
    const [{ withMfa, total } = { withMfa: 0, total: 0 }] = await db
      .select({
        total: sql<number>`count(*)::int`,
        withMfa: sql<number>`count(*) filter (where exists(select 1 from ${mfaFactors} where ${mfaFactors.userId} = ${users.id} and ${mfaFactors.verifiedAt} is not null))::int`,
      })
      .from(users)
      .where(and(eq(users.tenantId, req.tenant.id), eq(users.status, 'active')));
    const radio = (mode: MfaPolicy['mode'], label: string, hint: string) =>
      html`<label style="display:flex;gap:10px;align-items:flex-start;font-weight:500;margin:12px 0">
        <input type="radio" name="mode" value="${mode}" style="width:auto;margin-top:4px" ${p.mode === mode ? 'checked' : ''}>
        <span>${label}<div class="hint">${hint}</div></span></label>`;
    return send(
      req,
      reply,
      'Settings',
      html`${notice ? html`<div class="ok" role="status">${notice}</div>` : ''}
      <section class="card" style="max-width:640px">
        <h2 style="margin-top:0;font-size:17px">Two-step verification</h2>
        <p class="muted">${withMfa} of ${total} active users have it on.</p>
        <form method="post" action="${area.base(req.tenant)}/admin/settings">
          <input type="hidden" name="_csrf" value="${reply.generateCsrf()}">
          ${radio('off', 'Off', "Users can't turn it on. Not recommended.")}
          ${radio('optional', 'Optional', 'Users can turn it on from their Security page.')}
          ${radio('required', 'Required for everyone', 'Users without it must set it up at their next sign-in.')}
          <label style="display:flex;gap:10px;align-items:flex-start;font-weight:500;margin:20px 0 0">
            <input type="checkbox" name="requireForAdmins" value="1" style="width:auto;margin-top:4px" ${p.requireForAdmins ? 'checked' : ''}>
            <span>Always require it for org admins<div class="hint">Recommended. Admins can change who has access to every app.</div></span></label>
          <button type="submit" style="width:auto;padding:10px 18px">Save</button>
        </form>
      </section>`,
    );
  }

  app.get('/admin/settings', { preHandler: orgAdmin }, (req, reply) => settingsPage(req, reply));

  app.post<{ Body: { mode?: string; requireForAdmins?: string } }>(
    '/admin/settings',
    { preHandler: orgAdmin, preValidation: app.csrfProtection },
    async (req, reply) => {
      const mode = (['off', 'optional', 'required'] as const).find((m) => m === req.body?.mode) ?? 'optional';
      const policy: MfaPolicy = { mode, requireForAdmins: req.body?.requireForAdmins === '1', allowedFactors: ['totp'] };
      const settings = { ...req.tenant.settings, mfa: policy };
      await db.update(tenants).set({ settings, updatedAt: new Date() }).where(eq(tenants.id, req.tenant.id));
      invalidateTenant(req.tenant.slug);
      req.tenant = { ...req.tenant, settings };
      await audit(db, req, { event: 'org.settings.changed', tenantId: req.tenant.id, actorUserId: req.auth!.user.id, metadata: { mfa: policy } });
      return settingsPage(req, reply, html`Saved.`);
    },
  );
}

function inviteNotice(email: string, r: { manualLink: string | null; emailError: string | null }): Raw {
  if (!r.manualLink) return html`Invite emailed to <strong>${email}</strong>.`;
  const why = r.emailError ? html`The email couldn't be sent (${r.emailError}).` : html`Email isn't configured.`;
  return html`${why} Send this invite link to <strong>${email}</strong> yourself:<br><code>${r.manualLink}</code>`;
}

