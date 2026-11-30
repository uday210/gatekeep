import { and, asc, eq, ne, sql } from 'drizzle-orm';
import type { FastifyInstance, FastifyReply, FastifyRequest } from 'fastify';
import { audit, type AuditEvent } from '../audit.js';
import { groupMembers, groups, idpSessions, mfaFactors, tenantAdmins, tenants, userCredentials, users, type MfaPolicy } from '../db/schema.js';
import { appsForUser } from '../apps.js';
import { RESET_TTL_MINUTES, sendPasswordReset } from './account.js';
import { sendInvite, type InviteDeps } from '../invites.js';
import { invalidateTenant } from '../tenancy.js';
import { effectiveFederationId, parseFederationId } from '../users.js';
import { copyable, html, monogram, shell, type Raw } from '../views/html.js';
import { icon, type IconName } from '../views/icons.js';
import { orgAdminNav } from '../views/nav.js';
import { appAssignments, applications, auditLogs } from '../db/schema.js';
import { desc } from 'drizzle-orm';
import { guard, type AuthArea } from './auth-pages.js';
import type { MfaDeps } from './mfa-pages.js';

const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
const isUuid = (s: string) => /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(s);
const fmtDate = (d: Date | null) => (d ? d.toISOString().slice(0, 10) : '—');

type UserAction = 'resend-invite' | 'suspend' | 'activate' | 'unlock' | 'reset-mfa' | 'make-admin' | 'remove-admin' | 'send-reset' | 'end-sessions';
const ACTIONS: UserAction[] = ['resend-invite', 'suspend', 'activate', 'unlock', 'reset-mfa', 'make-admin', 'remove-admin', 'send-reset', 'end-sessions'];

/** Org admin console: users, invites and MFA policy. Mounted under /t/:tenant/admin. */
export function registerOrgAdmin(app: FastifyInstance, deps: MfaDeps & InviteDeps, area: AuthArea) {
  const { db, mfa } = deps;
  const orgAdmin = guard(area, (a) => a.isOrgAdmin);

  const send = (req: FastifyRequest, reply: FastifyReply, title: string, body: Raw, status = 200, active = 'users') => {
    const base = area.base(req.tenant);
    const u = req.auth!.user;
    return reply
      .code(status)
      .type('text/html')
      .header('cache-control', 'no-store')
      .send(
        shell({
          title,
          org: { name: req.tenant.name, tag: req.tenant.slug },
          user: { email: u.email, name: [u.givenName, u.familyName].filter(Boolean).join(' ') || null },
          csrf: reply.generateCsrf(),
          logoutAction: `${base}/logout`,
          homeHref: `${base}/admin`,
          nav: orgAdminNav(base),
          active,
          menuLinks: [
            { href: `${base}/dashboard`, label: 'My apps', icon: 'logIn' },
            { href: `${base}/security`, label: 'Account security', icon: 'key' },
          ],
          body,
        }),
      );
  };

  const log = (req: FastifyRequest, event: AuditEvent, targetId?: string, metadata?: Record<string, unknown>) =>
    audit(db, req, { event, tenantId: req.tenant.id, actorUserId: req.auth!.user.id, targetType: 'user', targetId, metadata });

  const endSessions = (userId: string) => db.delete(idpSessions).where(eq(idpSessions.userId, userId));

  // ── Home ────────────────────────────────────────────────────────
  app.get('/admin', { preHandler: orgAdmin }, async (req, reply) => {
    const base = area.base(req.tenant);
    const t = req.tenant;
    const weekAgo = new Date(Date.now() - 7 * 24 * 3600_000);
    const [stats] = await db
      .select({
        users: sql<number>`(select count(*)::int from ${users} where ${users.tenantId} = ${t.id} and ${users.status} <> 'suspended')`,
        invited: sql<number>`(select count(*)::int from ${users} where ${users.tenantId} = ${t.id} and ${users.status} = 'invited')`,
        apps: sql<number>`(select count(*)::int from ${applications} where ${applications.tenantId} = ${t.id})`,
        assignments: sql<number>`(select count(*)::int from ${appAssignments} where ${appAssignments.tenantId} = ${t.id})`,
        sso7d: sql<number>`(select count(*)::int from ${auditLogs} where ${auditLogs.tenantId} = ${t.id} and ${auditLogs.event} = 'app.sso' and ${auditLogs.createdAt} >= ${weekAgo.toISOString()}::timestamptz)`,
        mfaUsers: sql<number>`(select count(distinct f.user_id)::int from mfa_factors f join users u on u.id = f.user_id where u.tenant_id = ${t.id} and f.verified_at is not null)`,
      })
      .from(sql`(select 1) as x`);
    const s0 = stats ?? { users: 0, invited: 0, apps: 0, assignments: 0, sso7d: 0, mfaUsers: 0 };
    const mode = t.settings.mfa?.mode ?? 'optional';
    const setupRow = (ico: IconName, title: string, text: string, done: boolean, href: string, cta: string) =>
      html`<li class="${done ? 'done' : ''}"><span class="ico">${icon(done ? 'check' : ico, 16)}</span>
        <div class="txt"><strong>${title}</strong><span>${text}</span></div>
        ${done ? html`<a href="${href}" class="link-sm">${cta}</a>` : html`<a class="btn secondary sm" href="${href}">${cta}</a>`}</li>`;
    const steps = [
      setupRow('apps', 'Add an application', 'Salesforce, Slack, GitHub and 25+ other integrations, or your own app.', s0.apps > 0, `${base}/admin/apps/new`, s0.apps > 0 ? 'Add another' : 'Create application'),
      setupRow('users', 'Invite your team', 'People set their own password from an email link.', s0.users > 1, `${base}/admin/users`, s0.users > 1 ? 'Manage users' : 'Invite users'),
      setupRow('logIn', 'Give people access', 'Assign users or groups to apps; their tiles appear on the dashboard.', s0.assignments > 0, `${base}/admin/apps`, s0.assignments > 0 ? 'Review' : 'Assign access'),
      setupRow('palette', 'Brand the sign-in page', 'Logo, colors and text people will recognize.', Boolean(t.branding && Object.keys(t.branding).length), `${base}/admin/branding`, t.branding && Object.keys(t.branding).length ? 'Edit' : 'Customize'),
      setupRow('shield', 'Require two-step verification', 'Every account protected by an authenticator app.', mode === 'required', `${base}/admin/security`, mode === 'required' ? 'Review' : 'Set policy'),
    ];
    const doneCount = [s0.apps > 0, s0.users > 1, s0.assignments > 0, Boolean(t.branding && Object.keys(t.branding).length), mode === 'required'].filter(Boolean).length;
    return send(
      req,
      reply,
      'Overview',
      html`<div class="page-head"><div><h1>Overview</h1><p>${t.name}</p></div>
        <a class="btn" href="${base}/admin/apps/new">${icon('plus', 16)} Create application</a></div>
      <div class="card stats-row">
        <a href="${base}/admin/users"><span class="n">${s0.users}</span><span class="l">Users${s0.invited ? ` · ${s0.invited} invited` : ''}</span></a>
        <a href="${base}/admin/apps"><span class="n">${s0.apps}</span><span class="l">Applications</span></a>
        <a href="${base}/admin/activity"><span class="n">${s0.sso7d}</span><span class="l">App sign-ins (7 days)</span></a>
        <a href="${base}/admin/security"><span class="n">${s0.mfaUsers}</span><span class="l">Users with MFA</span></a>
      </div>
      <div class="card">
        <div class="card-head"><div><h2>Sign-in link</h2><p class="muted" style="margin:0">Share it with your users. They sign in here and see their apps.</p></div>
          <a class="btn secondary sm" href="${base}/admin/branding">${icon('palette', 16)} Customize page</a></div>
        ${copyable(`${deps.cfg.PUBLIC_URL}/t/${t.slug}/login`)}
      </div>
      <div class="card">
        <div class="card-head"><div><h2>Set up your organization</h2><p class="muted" style="margin:0">${doneCount} of 5 complete</p></div>
          <div class="progress" aria-hidden="true"><span style="width:${doneCount * 20}%"></span></div></div>
        <ul class="setup-list">${steps}</ul>
      </div>`,
      200,
      'home',
    );
  });

  // ── Activity export ─────────────────────────────────────────────
  /** CSV cell: quoted, and neutralized if a spreadsheet would treat it as a formula. */
  const csvCell = (v: unknown) => {
    let s = v == null ? '' : typeof v === 'string' ? v : JSON.stringify(v);
    if (/^[=+\-@\t\r]/.test(s)) s = `'${s}`;
    return `"${s.replace(/"/g, '""')}"`;
  };
  app.get<{ Querystring: { days?: string } }>('/admin/activity.csv', { preHandler: orgAdmin }, async (req, reply) => {
    const days = Math.min(Math.max(parseInt(req.query.days ?? '30', 10) || 30, 1), 365);
    const since = new Date(Date.now() - days * 24 * 3600_000);
    const rows = await db
      .select({ createdAt: auditLogs.createdAt, event: auditLogs.event, actor: users.email, targetType: auditLogs.targetType, targetId: auditLogs.targetId, ip: auditLogs.ip, userAgent: auditLogs.userAgent, metadata: auditLogs.metadata })
      .from(auditLogs)
      .leftJoin(users, eq(users.id, auditLogs.actorUserId))
      .where(and(eq(auditLogs.tenantId, req.tenant.id), sql`${auditLogs.createdAt} >= ${since.toISOString()}::timestamptz`))
      .orderBy(desc(auditLogs.createdAt))
      .limit(50_000);
    const header = ['time', 'event', 'description', 'actor', 'target_type', 'target_id', 'ip', 'user_agent', 'details'];
    const lines = rows.map((r) =>
      [r.createdAt.toISOString(), r.event, describeEvent(r.event).label, r.actor ?? '', r.targetType ?? '', r.targetId ?? '', r.ip ?? '', r.userAgent ?? '', r.metadata].map(csvCell).join(','),
    );
    await log(req, 'audit.exported', undefined, { days, rows: rows.length });
    return reply
      .type('text/csv; charset=utf-8')
      .header('content-disposition', `attachment; filename="${req.tenant.slug}-activity-${new Date().toISOString().slice(0, 10)}.csv"`)
      .header('cache-control', 'no-store')
      .send('\ufeff' + [header.join(','), ...lines].join('\r\n') + '\r\n');
  });

  // ── Activity ────────────────────────────────────────────────────
  app.get('/admin/activity', { preHandler: orgAdmin }, async (req, reply) => {
    const rows = await db
      .select({ event: auditLogs.event, createdAt: auditLogs.createdAt, actor: users.email, ip: auditLogs.ip, metadata: auditLogs.metadata, targetType: auditLogs.targetType, targetId: auditLogs.targetId })
      .from(auditLogs)
      .leftJoin(users, eq(users.id, auditLogs.actorUserId))
      .where(eq(auditLogs.tenantId, req.tenant.id))
      .orderBy(desc(auditLogs.createdAt))
      .limit(100);
    const appNames = new Map(
      (await db.select({ id: applications.id, name: applications.name }).from(applications).where(eq(applications.tenantId, req.tenant.id))).map((a) => [a.id, a.name]),
    );
    return send(
      req,
      reply,
      'Activity',
      html`<div class="page-head"><div><h1>Activity</h1><p>The latest 100 events in ${req.tenant.name}.</p></div>
        <div class="export-row">
          <a class="btn secondary" href="${area.base(req.tenant)}/admin/activity.csv?days=30">${icon('activity', 16)} Export 30 days (CSV)</a>
          <a class="btn secondary" href="${area.base(req.tenant)}/admin/activity.csv?days=90">90 days</a></div></div>
      <div class="card">${rows.length === 0
        ? html`<div class="empty">No activity yet.</div>`
        : rows.map((r) => {
            const d = describeEvent(r.event);
            const target = r.targetType === 'application' && r.targetId ? appNames.get(r.targetId) : null;
            return html`<div class="ev"><span class="dot ${d.tone}">${icon(d.icon, 16)}</span>
              <div><div class="what">${d.label}${target ? html` · <strong>${target}</strong>` : ''}</div>
                <div class="who">${r.actor ?? 'Unknown user'}${r.ip ? ` · ${r.ip}` : ''}</div></div>
              <time datetime="${r.createdAt.toISOString()}" title="${r.createdAt.toISOString()}">${relTime(r.createdAt)}</time></div>`;
          })}</div>`,
      200,
      'activity',
    );
  });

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
        // Correlated subqueries: qualify the outer column explicitly (Drizzle omits table names in single-table queries).
        isAdmin: sql<boolean>`exists(select 1 from tenant_admins ta where ta.user_id = "users"."id")`,
        hasMfa: sql<boolean>`exists(select 1 from mfa_factors f where f.user_id = "users"."id" and f.verified_at is not null)`,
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
      html`<div class="page-head"><div><h1>Users</h1><p>People who can sign in to ${req.tenant.name}.</p></div>
        <a class="btn secondary" href="${base}/admin/users/import">${icon('users', 16)} Import from CSV</a></div>
      ${o.notice ? html`<div class="ok" role="status">${o.notice}</div>` : ''}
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
    const memberOf = await db.select({ id: groups.id, name: groups.name }).from(groupMembers).innerJoin(groups, eq(groups.id, groupMembers.groupId)).where(eq(groupMembers.userId, u.id)).orderBy(asc(groups.name));
    const userApps = await appsForUser(db, req.tenant.id, u.id);
    const [{ n: activeSessions } = { n: 0 }] = await db.select({ n: sql<number>`count(*)::int` }).from(idpSessions).where(and(eq(idpSessions.userId, u.id), sql`${idpSessions.expiresAt} > now()`));
    const csrf = reply.generateCsrf();
    const btn = (action: UserAction, label: string, cls = 'secondary') =>
      html`<form method="post" action="${base}/admin/users/${u.id}/${action}" class="inline">
        <input type="hidden" name="_csrf" value="${csrf}"><button class="btn ${cls}" type="submit">${label}</button></form>`;

    return send(
      req,
      reply,
      u.email,
      html`<a class="back" href="${base}/admin/users">${icon('arrowLeft', 16)} Back to users</a>
      <div class="app-head">${monogram((u.givenName?.[0] ?? u.email[0] ?? '?').toUpperCase(), '#e8590c', 'lg')}<div>
        <h1>${[u.givenName, u.familyName].filter(Boolean).join(' ') || u.email}</h1>
        <div class="meta">${u.email} <span class="badge ${u.status}">${u.status}</span></div></div></div>
      ${notice ? html`<div class="ok" role="status">${notice}</div>` : ''}
      ${error ? html`<div class="err" role="alert">${error}</div>` : ''}
      <section class="card">
        <div class="row"><h2>${[u.givenName, u.familyName].filter(Boolean).join(' ') || u.email}</h2>
          <a href="${base}/admin/users">All users</a></div>
        <dl>
          <dt>Email</dt><dd>${u.email}</dd>
          <dt>User ID</dt><dd>${copyable(u.id)}<div class="hint">Permanent. Sent to apps as the OIDC <code>sub</code>.</div></dd>
          <dt>Federation ID</dt><dd>${copyable(effectiveFederationId(u))}
            <div class="hint">${u.federationId ? 'Custom value.' : 'Not set, so the user ID is used.'} Sent to apps as <code>federation_id</code>. Use it for Salesforce's Federation ID.</div></dd>
          <dt>Role</dt><dd>${adminRow ? `Admin (${adminRow.role})` : 'User'}</dd>
          <dt>Status</dt><dd><span class="badge ${locked ? 'locked' : u.status}">${locked ? 'locked' : u.status}</span></dd>
          <dt>Two-step verification</dt><dd>${hasMfa ? 'On' : 'Off'}</dd>
          <dt>Groups</dt><dd>${memberOf.length ? html`<div class="chip-list">${memberOf.map((g) => html`<a class="tag" href="${base}/admin/groups/${g.id}">${g.name}</a>`)}</div>` : html`<span class="muted">None</span> · <a href="${base}/admin/groups">Groups</a>`}</dd>
          <dt>Apps</dt><dd>${userApps.length ? html`<div class="chip-list">${userApps.map((a) => html`<a class="tag" href="${base}/admin/apps/${a.id}">${a.name}</a>`)}</div><div class="hint" style="margin:4px 0 0">Assigned directly or through a group.</div>` : html`<span class="muted">None</span>`}</dd>
          <dt>Active sessions</dt><dd>${activeSessions}</dd>
          <dt>Last login</dt><dd>${fmtDate(u.lastLoginAt)}</dd>
          <dt>Created</dt><dd>${fmtDate(u.createdAt)}</dd>
        </dl>
        <div style="display:flex;gap:8px;flex-wrap:wrap;margin-top:20px">
          ${u.status === 'invited' ? btn('resend-invite', 'Resend invite') : ''}
          ${locked ? btn('unlock', 'Unlock') : ''}
          ${u.status === 'active' ? btn('send-reset', 'Send password reset') : ''}
          ${activeSessions > 0 && !self ? btn('end-sessions', 'Sign out everywhere') : ''}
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
        case 'send-reset': {
          if (u.status !== 'active') break;
          const r = await sendPasswordReset(deps, req, { tenant: t, user: u, requestedBy: req.auth!.user.id });
          if (!r.manualLink) return userPage(req, reply, u.id, html`Password reset link emailed to <strong>${u.email}</strong>. It expires in ${RESET_TTL_MINUTES} minutes.`);
          const why = r.emailError ? html`The email couldn't be sent (${r.emailError}).` : html`Email isn't configured.`;
          return userPage(req, reply, u.id, html`${why} Send this reset link to <strong>${u.email}</strong> yourself (expires in ${RESET_TTL_MINUTES} minutes):<br><code>${r.manualLink}</code>`);
        }
        case 'end-sessions':
          await endSessions(u.id);
          await log(req, 'user.sessions.revoked', u.id, { scope: 'all', byAdmin: true });
          return userPage(req, reply, u.id, html`Signed out of every device. Apps they already opened keep their own sessions until those expire.`);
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
        withMfa: sql<number>`count(*) filter (where exists(select 1 from mfa_factors f where f.user_id = "users"."id" and f.verified_at is not null))::int`,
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
      'Security',
      html`<div class="page-head"><div><h1>Security</h1><p>Sign-in policies for everyone in ${req.tenant.name}.</p></div></div>
      ${notice ? html`<div class="ok" role="status">${notice}</div>` : ''}
      <section class="card" style="max-width:720px">
        <h2 style="margin-top:0;font-size:17px">Two-step verification</h2>
        <p class="muted">${withMfa} of ${total} active users have it on.</p>
        <form method="post" action="${area.base(req.tenant)}/admin/security">
          <input type="hidden" name="_csrf" value="${reply.generateCsrf()}">
          ${radio('off', 'Off', "Users can't turn it on. Not recommended.")}
          ${radio('optional', 'Optional', 'Users can turn it on from their Security page.')}
          ${radio('required', 'Required for everyone', 'Users without it must set it up at their next sign-in.')}
          <label style="display:flex;gap:10px;align-items:flex-start;font-weight:500;margin:20px 0 0">
            <input type="checkbox" name="requireForAdmins" value="1" style="width:auto;margin-top:4px" ${p.requireForAdmins ? 'checked' : ''}>
            <span>Always require it for org admins<div class="hint">Recommended. Admins can change who has access to every app.</div></span></label>
          <div class="actions"><button type="submit">Save policy</button></div>
        </form>
        <p class="hint">Individual apps can require two-step verification even when it's optional here: app → Settings → Sign-in policy.</p>
      </section>
      <section class="card" style="max-width:720px">
        <h2 style="margin-top:0;font-size:17px">Passwords and sessions</h2>
        <form method="post" action="${area.base(req.tenant)}/admin/security/sessions">
          <input type="hidden" name="_csrf" value="${reply.generateCsrf()}">
          <div class="grid2">
            <div><label for="passwordMinLength">Minimum password length</label>
              <input id="passwordMinLength" name="passwordMinLength" type="number" min="8" max="128" value="${req.tenant.settings.passwordMinLength ?? 12}">
              <div class="hint">Applies to new and changed passwords. 12 or more recommended.</div></div>
            <div></div>
            <div><label for="sessionHours">Session lifetime (hours)</label>
              <input id="sessionHours" name="sessionHours" type="number" min="1" max="168" value="${Math.round((req.tenant.settings.sessionTtlMinutes ?? 720) / 60)}">
              <div class="hint">People sign in again after this, even if active. Default 12.</div></div>
            <div><label for="idleMinutes">Sign out after inactivity (minutes)</label>
              <input id="idleMinutes" name="idleMinutes" type="number" min="5" max="1440" value="${req.tenant.settings.idleTimeoutMinutes ?? 120}">
              <div class="hint">Default 120. Apps keep their own sessions until those expire.</div></div>
          </div>
          <div class="actions"><button type="submit">Save</button></div>
        </form>
      </section>`,
      200,
      'security',
    );
  }

  app.get('/admin/security', { preHandler: orgAdmin }, (req, reply) => settingsPage(req, reply));

  app.post<{ Body: { passwordMinLength?: string; sessionHours?: string; idleMinutes?: string } }>(
    '/admin/security/sessions',
    { preHandler: orgAdmin, preValidation: app.csrfProtection },
    async (req, reply) => {
      const num = (v: string | undefined, min: number, max: number, dflt: number) => {
        const n = parseInt(String(v ?? ''), 10);
        return Number.isFinite(n) ? Math.min(Math.max(n, min), max) : dflt;
      };
      const settings = {
        ...req.tenant.settings,
        passwordMinLength: num(req.body?.passwordMinLength, 8, 128, 12),
        sessionTtlMinutes: num(req.body?.sessionHours, 1, 168, 12) * 60,
        idleTimeoutMinutes: num(req.body?.idleMinutes, 5, 1440, 120),
      };
      await db.update(tenants).set({ settings, updatedAt: new Date() }).where(eq(tenants.id, req.tenant.id));
      invalidateTenant(req.tenant.slug);
      req.tenant = { ...req.tenant, settings };
      await audit(db, req, {
        event: 'org.settings.changed',
        tenantId: req.tenant.id,
        actorUserId: req.auth!.user.id,
        metadata: { passwordMinLength: settings.passwordMinLength, sessionTtlMinutes: settings.sessionTtlMinutes, idleTimeoutMinutes: settings.idleTimeoutMinutes },
      });
      return settingsPage(req, reply, html`Password and session settings saved.`);
    },
  );
  app.get('/admin/settings', { preHandler: orgAdmin }, async (req, reply) => reply.redirect(`${area.base(req.tenant)}/admin/security`));

  for (const path of ['/admin/security', '/admin/settings']) app.post<{ Body: { mode?: string; requireForAdmins?: string } }>(
    path,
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

const EVENTS: Record<string, { label: string; icon: IconName; tone?: 'good' | 'bad' }> = {
  'user.login.success': { label: 'Signed in', icon: 'logIn', tone: 'good' },
  'user.login.failure': { label: 'Failed sign-in', icon: 'alert', tone: 'bad' },
  'user.login.locked': { label: 'Account locked after failed sign-ins', icon: 'lock', tone: 'bad' },
  'user.logout': { label: 'Signed out', icon: 'logout' },
  'user.invited': { label: 'User invited', icon: 'mail' },
  'user.invite.accepted': { label: 'Invite accepted', icon: 'check', tone: 'good' },
  'user.suspended': { label: 'User suspended', icon: 'x', tone: 'bad' },
  'user.activated': { label: 'User reactivated', icon: 'check', tone: 'good' },
  'user.unlocked': { label: 'Account unlocked', icon: 'lock' },
  'user.role.changed': { label: 'Admin role changed', icon: 'users' },
  'user.updated': { label: 'User profile updated', icon: 'users' },
  'mfa.enrolled': { label: 'Two-step verification turned on', icon: 'shield', tone: 'good' },
  'mfa.removed': { label: 'Two-step verification turned off', icon: 'shield', tone: 'bad' },
  'mfa.reset_by_admin': { label: 'Two-step verification reset by admin', icon: 'shield' },
  'mfa.challenge.success': { label: 'Two-step code accepted', icon: 'shield', tone: 'good' },
  'mfa.challenge.failure': { label: 'Wrong two-step code', icon: 'alert', tone: 'bad' },
  'mfa.recovery_code.used': { label: 'Recovery code used', icon: 'key' },
  'mfa.recovery_codes.regenerated': { label: 'Recovery codes regenerated', icon: 'key' },
  'org.settings.changed': { label: 'Security policy changed', icon: 'settings' },
  'org.created': { label: 'Organization created', icon: 'building', tone: 'good' },
  'org.suspended': { label: 'Organization suspended', icon: 'building', tone: 'bad' },
  'org.activated': { label: 'Organization reactivated', icon: 'building', tone: 'good' },
  'app.created': { label: 'Application created', icon: 'apps', tone: 'good' },
  'app.updated': { label: 'Application updated', icon: 'apps' },
  'app.deleted': { label: 'Application deleted', icon: 'apps', tone: 'bad' },
  'app.secret.rotated': { label: 'Client secret rotated', icon: 'key' },
  'app.assigned': { label: 'User assigned to app', icon: 'users' },
  'app.unassigned': { label: 'User removed from app', icon: 'users' },
  'app.sso': { label: 'Signed in to app', icon: 'logIn', tone: 'good' },
  'app.access.denied': { label: 'App access denied (not assigned)', icon: 'alert', tone: 'bad' },
  'user.password.reset.requested': { label: 'Password reset requested', icon: 'key' },
  'user.password.reset': { label: 'Password reset', icon: 'key', tone: 'good' },
  'user.password.changed': { label: 'Password changed', icon: 'key', tone: 'good' },
  'user.sessions.revoked': { label: 'Signed out of devices', icon: 'logout' },
  'group.created': { label: 'Group created', icon: 'group' },
  'group.updated': { label: 'Group updated', icon: 'group' },
  'group.deleted': { label: 'Group deleted', icon: 'group' },
  'group.member.added': { label: 'Added to group', icon: 'group' },
  'group.member.removed': { label: 'Removed from group', icon: 'group' },
  'audit.exported': { label: 'Activity exported', icon: 'activity' },
  'users.imported': { label: 'Users imported', icon: 'users' },
  'user.profile.updated': { label: 'Updated own profile', icon: 'users' },
};
const describeEvent = (e: string) => EVENTS[e] ?? { label: e, icon: 'activity' as IconName };

export function relTime(d: Date): string {
  const s = Math.round((Date.now() - d.getTime()) / 1000);
  if (s < 60) return 'just now';
  if (s < 3600) return `${Math.floor(s / 60)} min ago`;
  if (s < 86400) return `${Math.floor(s / 3600)} h ago`;
  if (s < 7 * 86400) return `${Math.floor(s / 86400)} d ago`;
  return d.toISOString().slice(0, 10);
}

function inviteNotice(email: string, r: { manualLink: string | null; emailError: string | null }): Raw {
  if (!r.manualLink) return html`Invite emailed to <strong>${email}</strong>.`;
  const why = r.emailError ? html`The email couldn't be sent (${r.emailError}).` : html`Email isn't configured.`;
  return html`${why} Send this invite link to <strong>${email}</strong> yourself:<br><code>${r.manualLink}</code>`;
}

