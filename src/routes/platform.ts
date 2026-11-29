import { and, asc, count, desc, eq, sql } from 'drizzle-orm';
import type { FastifyPluginAsync, FastifyReply, FastifyRequest } from 'fastify';
import { audit } from '../audit.js';
import type { MfaDeps } from './mfa-pages.js';
import type { TenantSettings } from '../db/schema.js';
import { tenantAdmins, tenants, users } from '../db/schema.js';
import { sendInvite, type InviteDeps } from '../invites.js';
import { invalidateTenant, RESERVED_SLUGS, systemTenantLoader } from '../tenancy.js';
import { consolePage, html, type Raw } from '../views/html.js';
import { guard, registerAuthPages, type AuthArea } from './auth-pages.js';

const SLUG_RE = /^[a-z0-9](?:[a-z0-9-]{0,38}[a-z0-9])$/;
const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

/** Defaults for a new org: MFA optional for users, always on for org admins. */
const DEFAULT_ORG_SETTINGS: TenantSettings = {
  mfa: { mode: 'optional', requireForAdmins: true, allowedFactors: ['totp', 'email_otp'] },
  passwordMinLength: 12,
  sessionTtlMinutes: 12 * 60,
};

type NewOrgBody = { name?: string; slug?: string; adminEmail?: string; adminGivenName?: string; adminFamilyName?: string };

const fmtDate = (d: Date) => d.toISOString().slice(0, 10);

/** Super admin console, mounted at /admin. */
export const platformRoutes =
  (deps: InviteDeps & MfaDeps): FastifyPluginAsync =>
  async (app) => {
    const { db } = deps;
    const loadSystemTenant = systemTenantLoader(db);
    const area: AuthArea = {
      kind: 'platform',
      tenant: () => loadSystemTenant(),
      base: () => '/admin',
      landing: () => '/admin',
    };
    registerAuthPages(app, deps, area);
    const superAdmin = guard(area, (a) => a.isSuperAdmin);

    const send = (req: FastifyRequest, reply: FastifyReply, title: string, body: Raw, status = 200) =>
      reply
        .code(status)
        .type('text/html')
        .header('cache-control', 'no-store')
        .send(
          consolePage({
            title,
            subtitle: `Platform admin · ${req.auth!.user.email}`,
            csrf: reply.generateCsrf(),
            logoutAction: '/admin/logout',
            nav: html`<a href="/admin">Organizations</a><a href="/admin/security">Security</a>`,
            body,
          }),
        );

    // ── Organizations list ──────────────────────────────────────────
    app.get('/', { preHandler: superAdmin }, async (req, reply) => {
      const rows = await db
        .select({
          id: tenants.id,
          name: tenants.name,
          slug: tenants.slug,
          status: tenants.status,
          createdAt: tenants.createdAt,
          userCount: sql<number>`(select count(*)::int from ${users} where ${users.tenantId} = ${tenants.id})`,
        })
        .from(tenants)
        .where(eq(tenants.isSystem, false))
        .orderBy(desc(tenants.createdAt));

      return send(
        req,
        reply,
        'Organizations',
        html`<section class="card">
          <div class="row"><h2>${rows.length} organization${rows.length === 1 ? '' : 's'}</h2>
            <a class="btn" href="/admin/orgs/new">New organization</a></div>
          ${rows.length === 0
            ? html`<p class="muted">No organizations yet. Create the first one to invite its admin.</p>`
            : html`<div class="table-wrap"><table>
                <thead><tr><th>Name</th><th>Slug</th><th>Users</th><th>Status</th><th>Created</th></tr></thead>
                <tbody>${rows.map(
                  (r) => html`<tr>
                    <td><a href="/admin/orgs/${r.id}">${r.name}</a></td>
                    <td><code>${r.slug}</code></td>
                    <td>${r.userCount}</td>
                    <td><span class="badge ${r.status}">${r.status}</span></td>
                    <td>${fmtDate(r.createdAt)}</td></tr>`,
                )}</tbody></table></div>`}
        </section>`,
      );
    });

    // ── Create organization ─────────────────────────────────────────
    const newOrgForm = (req: FastifyRequest, reply: FastifyReply, v: NewOrgBody = {}, error?: string) =>
      send(
        req,
        reply,
        'New organization',
        html`<section class="card" style="max-width:640px">
          ${error ? html`<div class="err" role="alert">${error}</div>` : ''}
          <form method="post" action="/admin/orgs">
            <input type="hidden" name="_csrf" value="${reply.generateCsrf()}">
            <div class="grid2">
              <div><label for="name">Organization name</label>
                <input id="name" name="name" required maxlength="100" value="${v.name ?? ''}" autofocus></div>
              <div><label for="slug">Slug</label>
                <input id="slug" name="slug" required maxlength="40" pattern="[a-z0-9][a-z0-9\\-]*[a-z0-9]" value="${v.slug ?? ''}">
                <div class="hint">Used in URLs: /t/<em>slug</em>. Lowercase letters, numbers, hyphens. Can't be changed later.</div></div>
            </div>
            <h3 style="margin:24px 0 0;font-size:15px">First org admin</h3>
            <p class="hint">They'll get an invite link to set their password.</p>
            <label for="adminEmail">Email</label>
            <input id="adminEmail" name="adminEmail" type="email" required maxlength="320" value="${v.adminEmail ?? ''}">
            <div class="grid2">
              <div><label for="adminGivenName">First name</label>
                <input id="adminGivenName" name="adminGivenName" maxlength="100" value="${v.adminGivenName ?? ''}"></div>
              <div><label for="adminFamilyName">Last name</label>
                <input id="adminFamilyName" name="adminFamilyName" maxlength="100" value="${v.adminFamilyName ?? ''}"></div>
            </div>
            <button type="submit">Create organization and send invite</button>
          </form></section>`,
        error ? 400 : 200,
      );

    app.get('/orgs/new', { preHandler: superAdmin }, (req, reply) => newOrgForm(req, reply));

    app.post<{ Body: NewOrgBody }>(
      '/orgs',
      { preHandler: superAdmin, preValidation: app.csrfProtection },
      async (req, reply) => {
        const v = {
          name: String(req.body?.name ?? '').trim(),
          slug: String(req.body?.slug ?? '').trim().toLowerCase(),
          adminEmail: String(req.body?.adminEmail ?? '').trim().toLowerCase(),
          adminGivenName: String(req.body?.adminGivenName ?? '').trim(),
          adminFamilyName: String(req.body?.adminFamilyName ?? '').trim(),
        };
        if (!v.name || v.name.length > 100) return newOrgForm(req, reply, v, 'Enter an organization name (up to 100 characters).');
        if (!SLUG_RE.test(v.slug)) return newOrgForm(req, reply, v, 'Slug must be 2–40 lowercase letters, numbers or hyphens, and start and end with a letter or number.');
        if (RESERVED_SLUGS.has(v.slug)) return newOrgForm(req, reply, v, `"${v.slug}" is reserved. Pick another slug.`);
        if (!EMAIL_RE.test(v.adminEmail) || v.adminEmail.length > 320) return newOrgForm(req, reply, v, 'Enter a valid admin email.');

        const [existing] = await db.select({ id: tenants.id }).from(tenants).where(eq(tenants.slug, v.slug)).limit(1);
        if (existing) return newOrgForm(req, reply, v, `An organization with slug "${v.slug}" already exists.`);

        const { tenant, admin } = await db.transaction(async (tx) => {
          const [tenant] = await tx.insert(tenants).values({ name: v.name, slug: v.slug, settings: DEFAULT_ORG_SETTINGS }).returning();
          const [admin] = await tx
            .insert(users)
            .values({
              tenantId: tenant!.id,
              email: v.adminEmail,
              givenName: v.adminGivenName || null,
              familyName: v.adminFamilyName || null,
              status: 'invited',
            })
            .returning();
          await tx.insert(tenantAdmins).values({ tenantId: tenant!.id, userId: admin!.id, role: 'owner' });
          return { tenant: tenant!, admin: admin! };
        });

        const actor = req.auth!.user.id;
        await audit(db, req, { event: 'org.created', tenantId: tenant.id, actorUserId: actor, targetType: 'tenant', targetId: tenant.id, metadata: { slug: tenant.slug } });

        const invite = await sendInvite(deps, req, { tenant, user: admin, invitedBy: actor, asAdmin: true });
        return orgDetail(req, reply, tenant.id, inviteNotice('Organization created.', admin.email, invite));
      },
    );

    // ── Organization detail ─────────────────────────────────────────
    async function orgDetail(req: FastifyRequest, reply: FastifyReply, id: string, notice?: Raw) {
      const [org] = await db.select().from(tenants).where(and(eq(tenants.id, id), eq(tenants.isSystem, false))).limit(1);
      if (!org) return send(req, reply, 'Not found', html`<div class="card">Organization not found.</div>`, 404);

      const admins = await db
        .select({ id: users.id, email: users.email, status: users.status, role: tenantAdmins.role, lastLoginAt: users.lastLoginAt })
        .from(tenantAdmins)
        .innerJoin(users, eq(users.id, tenantAdmins.userId))
        .where(eq(tenantAdmins.tenantId, org.id))
        .orderBy(asc(users.email));
      const [{ n: userCount } = { n: 0 }] = await db.select({ n: count() }).from(users).where(eq(users.tenantId, org.id));
      const csrf = reply.generateCsrf();
      const loginUrl = `${deps.cfg.PUBLIC_URL}/t/${org.slug}/login`;

      return send(
        req,
        reply,
        org.name,
        html`${notice ? html`<div class="ok" role="status">${notice}</div>` : ''}
        <section class="card">
          <div class="row"><h2>Details</h2>
            <form method="post" action="/admin/orgs/${org.id}/status" class="inline">
              <input type="hidden" name="_csrf" value="${csrf}">
              <input type="hidden" name="status" value="${org.status === 'active' ? 'suspended' : 'active'}">
              <button class="btn ${org.status === 'active' ? 'danger' : 'secondary'}" type="submit">${org.status === 'active' ? 'Suspend' : 'Reactivate'}</button>
            </form></div>
          <dl>
            <dt>Status</dt><dd><span class="badge ${org.status}">${org.status}</span></dd>
            <dt>Slug</dt><dd><code>${org.slug}</code></dd>
            <dt>Login URL</dt><dd><a href="${loginUrl}">${loginUrl}</a></dd>
            <dt>Users</dt><dd>${userCount}</dd>
            <dt>Created</dt><dd>${fmtDate(org.createdAt)}</dd>
          </dl>
        </section>
        <section class="card">
          <div class="row"><h2>Org admins</h2></div>
          <div class="table-wrap"><table>
            <thead><tr><th>Email</th><th>Role</th><th>Status</th><th>Last login</th><th></th></tr></thead>
            <tbody>${admins.map(
              (a) => html`<tr><td>${a.email}</td><td>${a.role}</td>
                <td><span class="badge ${a.status}">${a.status}</span></td>
                <td>${a.lastLoginAt ? fmtDate(a.lastLoginAt) : '—'}</td>
                <td>${a.status === 'invited'
                  ? html`<form method="post" action="/admin/orgs/${org.id}/admins/${a.id}/resend-invite" class="inline">
                      <input type="hidden" name="_csrf" value="${csrf}"><button class="btn secondary" type="submit">Resend invite</button></form>`
                  : ''}</td></tr>`,
            )}</tbody></table></div>
        </section>`,
      );
    }

    app.get<{ Params: { id: string } }>('/orgs/:id', { preHandler: superAdmin }, async (req, reply) => {
      if (!isUuid(req.params.id)) return reply.code(404).send();
      return orgDetail(req, reply, req.params.id);
    });

    app.post<{ Params: { id: string }; Body: { status?: string } }>(
      '/orgs/:id/status',
      { preHandler: superAdmin, preValidation: app.csrfProtection },
      async (req, reply) => {
        const status = req.body?.status === 'suspended' ? 'suspended' : 'active';
        if (!isUuid(req.params.id)) return reply.code(404).send();
        const [org] = await db
          .update(tenants)
          .set({ status, updatedAt: new Date() })
          .where(and(eq(tenants.id, req.params.id), eq(tenants.isSystem, false)))
          .returning();
        if (!org) return reply.code(404).send();
        invalidateTenant(org.slug);
        await audit(db, req, { event: status === 'suspended' ? 'org.suspended' : 'org.activated', tenantId: org.id, actorUserId: req.auth!.user.id, targetType: 'tenant', targetId: org.id });
        return orgDetail(req, reply, org.id, html`Organization ${status === 'suspended' ? 'suspended. Its users can no longer sign in' : 'reactivated'}.`);
      },
    );

    app.post<{ Params: { id: string; userId: string } }>(
      '/orgs/:id/admins/:userId/resend-invite',
      { preHandler: superAdmin, preValidation: app.csrfProtection },
      async (req, reply) => {
        if (!isUuid(req.params.id) || !isUuid(req.params.userId)) return reply.code(404).send();
        const [org] = await db.select().from(tenants).where(and(eq(tenants.id, req.params.id), eq(tenants.isSystem, false))).limit(1);
        const [user] = org
          ? await db.select().from(users).where(and(eq(users.id, req.params.userId), eq(users.tenantId, org.id), eq(users.status, 'invited'))).limit(1)
          : [];
        if (!org || !user) return reply.code(404).send();
        const invite = await sendInvite(deps, req, { tenant: org, user, invitedBy: req.auth!.user.id, asAdmin: true });
        return orgDetail(req, reply, org.id, inviteNotice('New invite created; the old link no longer works.', user.email, invite));
      },
    );
  };

function inviteNotice(prefix: string, email: string, r: { manualLink: string | null; emailError: string | null }): Raw {
  if (!r.manualLink) return html`${prefix} Invite emailed to <strong>${email}</strong>.`;
  const why = r.emailError ? html`The email couldn't be sent (${r.emailError}).` : html`Email isn't configured.`;
  return html`${prefix} ${why} Send this invite link to <strong>${email}</strong> yourself:<br><code>${r.manualLink}</code>`;
}

const isUuid = (s: string) => /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(s);
