import { and, asc, eq, sql } from 'drizzle-orm';
import type { FastifyInstance, FastifyReply, FastifyRequest } from 'fastify';
import { audit, type AuditEvent } from '../audit.js';
import { connectorById } from '../connectors/index.js';
import type { Db } from '../db/client.js';
import { appAssignments, applications, groupMembers, groups, users } from '../db/schema.js';
import { html, monogram, shell, type Raw } from '../views/html.js';
import { icon } from '../views/icons.js';
import { orgAdminNav } from '../views/nav.js';
import { guard, type AuthArea } from './auth-pages.js';
import { appIconUrl } from './branding.js';

const isUuid = (s: string) => /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(s);
const TABS = ['members', 'apps', 'settings'] as const;
type Tab = (typeof TABS)[number];
const GROUP_COLORS = ['#4c5fd5', '#0e9f6e', '#e8590c', '#7c3aed', '#0284c7', '#db2777', '#ca8a04', '#475569'];
export const groupColor = (id: string) => GROUP_COLORS[parseInt(id.slice(0, 2), 16) % GROUP_COLORS.length]!;
const initials = (name: string) =>
  name
    .split(/\s+/)
    .filter(Boolean)
    .slice(0, 2)
    .map((w) => w[0]!.toUpperCase())
    .join('') || 'G';

/** Org admin: groups (named sets of users) that apps can be assigned to. Mounted under /t/:tenant/admin/groups. */
export function registerGroupsAdmin(app: FastifyInstance, deps: { db: Db }, area: AuthArea) {
  const { db } = deps;
  const orgAdmin = guard(area, (a) => a.isOrgAdmin);

  const send = (req: FastifyRequest, reply: FastifyReply, title: string, body: Raw, status = 200) => {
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
          active: 'groups',
          menuLinks: [
            { href: `${base}/dashboard`, label: 'My apps', icon: 'logIn' },
            { href: `${base}/security`, label: 'Account security', icon: 'key' },
          ],
          body,
        }),
      );
  };
  const log = (req: FastifyRequest, event: AuditEvent, groupId: string, metadata?: Record<string, unknown>) =>
    audit(db, req, { event, tenantId: req.tenant.id, actorUserId: req.auth!.user.id, targetType: 'group', targetId: groupId, metadata });

  const loadGroup = async (req: FastifyRequest, id: string) => {
    if (!isUuid(id)) return null;
    const [g] = await db.select().from(groups).where(and(eq(groups.id, id), eq(groups.tenantId, req.tenant.id))).limit(1);
    return g ?? null;
  };

  const parseName = (body: { name?: string; description?: string } | undefined) => {
    const name = String(body?.name ?? '').trim().slice(0, 80);
    const description = String(body?.description ?? '').trim().slice(0, 300) || null;
    return { name, description, error: name ? undefined : 'Enter a group name.' };
  };
  const nameTaken = async (tenantId: string, name: string, exceptId?: string) => {
    const rows = await db.select({ id: groups.id }).from(groups).where(and(eq(groups.tenantId, tenantId), eq(sql`lower(${groups.name})`, name.toLowerCase())));
    return rows.some((r) => r.id !== exceptId);
  };

  // ── List + create ────────────────────────────────────────────────
  async function listPage(req: FastifyRequest, reply: FastifyReply, o: { error?: string; form?: { name?: string; description?: string } } = {}) {
    const base = area.base(req.tenant);
    const rows = await db
      .select({
        id: groups.id,
        name: groups.name,
        description: groups.description,
        members: sql<number>`(select count(*)::int from group_members m where m.group_id = "groups"."id")`,
        apps: sql<number>`(select count(*)::int from app_assignments x where x.group_id = "groups"."id")`,
      })
      .from(groups)
      .where(eq(groups.tenantId, req.tenant.id))
      .orderBy(asc(groups.name));
    return send(
      req,
      reply,
      'Groups',
      html`<div class="page-head"><div><h1>Groups</h1><p>Assign apps to a group once; everyone in it gets access, and new members get it automatically.</p></div></div>
      ${o.error ? html`<div class="err" role="alert">${o.error}</div>` : ''}
      <div class="card">
        <form method="post" action="${base}/admin/groups" class="create-row">
          <input type="hidden" name="_csrf" value="${reply.generateCsrf()}">
          <div style="flex:1;min-width:200px"><label for="name">New group</label><input id="name" name="name" maxlength="80" required placeholder="e.g. Sales, Engineering, Contractors" value="${o.form?.name ?? ''}"></div>
          <div style="flex:2;min-width:220px"><label for="description">Description <span class="subtle">(optional)</span></label><input id="description" name="description" maxlength="300" value="${o.form?.description ?? ''}"></div>
          <button type="submit">${icon('plus', 16)} Create group</button>
        </form>
      </div>
      ${rows.length === 0
        ? html`<div class="card empty">${monogram('G', 'var(--accent)', 'lg')}<h2>No groups yet</h2><p>Create one, add people, then assign apps to it.</p></div>`
        : html`<div class="card" style="padding:8px 16px"><div class="table-wrap"><table>
            <thead><tr><th>Group</th><th>Members</th><th>Apps</th></tr></thead>
            <tbody>${rows.map(
              (g) => html`<tr><td><a class="cell-app" href="${base}/admin/groups/${g.id}">${monogram(initials(g.name), groupColor(g.id))}<div><strong>${g.name}</strong>${g.description ? html`<div class="hint" style="margin:0">${g.description}</div>` : ''}</div></a></td>
                <td>${g.members}</td><td>${g.apps}</td></tr>`,
            )}</tbody></table></div></div>`}`,
      o.error ? 400 : 200,
    );
  }

  app.get('/admin/groups', { preHandler: orgAdmin }, (req, reply) => listPage(req, reply));
  app.post<{ Body: { name?: string; description?: string } }>('/admin/groups', { preHandler: orgAdmin, preValidation: app.csrfProtection }, async (req, reply) => {
    const f = parseName(req.body);
    if (f.error) return listPage(req, reply, { error: f.error, form: req.body });
    if (await nameTaken(req.tenant.id, f.name)) return listPage(req, reply, { error: `A group called "${f.name}" already exists.`, form: req.body });
    const [g] = await db.insert(groups).values({ tenantId: req.tenant.id, name: f.name, description: f.description }).returning();
    await log(req, 'group.created', g!.id, { name: f.name });
    return reply.redirect(`${area.base(req.tenant)}/admin/groups/${g!.id}?tab=members&done=created`, 303);
  });

  // ── Detail ───────────────────────────────────────────────────────
  const NOTICES: Record<string, string> = {
    created: 'Group created. Add members and assign apps.',
    added: 'Member added.',
    removed: 'Member removed.',
    assigned: 'App assigned to the group.',
    unassigned: 'App removed from the group.',
    saved: 'Saved.',
  };

  async function detail(req: FastifyRequest, reply: FastifyReply, g: typeof groups.$inferSelect, tab: Tab, o: { notice?: string; error?: string } = {}) {
    const base = area.base(req.tenant);
    const gBase = `${base}/admin/groups/${g.id}`;
    const csrf = reply.generateCsrf();
    const post = (path: string, label: Raw | string, cls = 'secondary sm', confirm?: string) =>
      html`<form method="post" action="${gBase}/${path}" class="inline" ${confirm ? html`data-confirm="${confirm}"` : ''}><input type="hidden" name="_csrf" value="${csrf}"><button class="${cls}" type="submit">${label}</button></form>`;

    const members = await db
      .select({ id: users.id, email: users.email, givenName: users.givenName, familyName: users.familyName, status: users.status })
      .from(groupMembers)
      .innerJoin(users, eq(users.id, groupMembers.userId))
      .where(eq(groupMembers.groupId, g.id))
      .orderBy(asc(users.email));
    const appsAssigned = await db
      .select({ assignmentId: appAssignments.id, id: applications.id, name: applications.name, connector: applications.connector, logoUrl: applications.logoUrl, status: applications.status })
      .from(appAssignments)
      .innerJoin(applications, eq(applications.id, appAssignments.appId))
      .where(eq(appAssignments.groupId, g.id))
      .orderBy(asc(applications.name));

    let body: Raw;
    if (tab === 'members') {
      const inGroup = new Set(members.map((m) => m.id));
      const candidates = (await db.select({ id: users.id, email: users.email }).from(users).where(eq(users.tenantId, req.tenant.id)).orderBy(asc(users.email))).filter((u) => !inGroup.has(u.id));
      body = html`<div class="card">
        <div class="card-head"><div><h2>Members</h2><p class="muted" style="margin:0">Everyone here can use the group's ${appsAssigned.length} app${appsAssigned.length === 1 ? '' : 's'}.</p></div></div>
        ${candidates.length
          ? html`<form method="post" action="${gBase}/members" class="create-row" style="margin-bottom:16px">
              <input type="hidden" name="_csrf" value="${csrf}">
              <select name="userId" required style="flex:1;min-width:240px" aria-label="User to add">${candidates.map((u) => html`<option value="${u.id}">${u.email}</option>`)}</select>
              <button type="submit">${icon('plus', 16)} Add member</button></form>`
          : html`<p class="hint">Everyone in the organization is in this group.</p>`}
        ${members.length === 0
          ? html`<div class="empty"><p>No members yet.</p></div>`
          : html`<div class="table-wrap"><table><thead><tr><th>User</th><th>Status</th><th></th></tr></thead><tbody>
              ${members.map(
                (m) => html`<tr><td><a href="${base}/admin/users/${m.id}">${m.email}</a>${m.givenName || m.familyName ? html`<div class="hint" style="margin:0">${[m.givenName, m.familyName].filter(Boolean).join(' ')}</div>` : ''}</td>
                  <td><span class="badge ${m.status}">${m.status}</span></td>
                  <td style="text-align:right">${post(`members/${m.id}/remove`, 'Remove')}</td></tr>`,
              )}</tbody></table></div>`}
      </div>`;
    } else if (tab === 'apps') {
      const assigned = new Set(appsAssigned.map((a) => a.id));
      const candidates = (await db.select({ id: applications.id, name: applications.name }).from(applications).where(eq(applications.tenantId, req.tenant.id)).orderBy(asc(applications.name))).filter((a) => !assigned.has(a.id));
      body = html`<div class="card">
        <div class="card-head"><div><h2>Apps</h2><p class="muted" style="margin:0">All ${members.length} member${members.length === 1 ? '' : 's'} get these tiles and can sign in.</p></div></div>
        ${candidates.length
          ? html`<form method="post" action="${gBase}/apps" class="create-row" style="margin-bottom:16px">
              <input type="hidden" name="_csrf" value="${csrf}">
              <select name="appId" required style="flex:1;min-width:240px" aria-label="App to assign">${candidates.map((a) => html`<option value="${a.id}">${a.name}</option>`)}</select>
              <button type="submit">${icon('plus', 16)} Assign app</button></form>`
          : html`<p class="hint">${appsAssigned.length ? 'Every app is assigned to this group.' : html`No apps yet. <a href="${base}/admin/apps/new">Create one</a>.`}</p>`}
        ${appsAssigned.length === 0
          ? html`<div class="empty"><p>No apps assigned.</p></div>`
          : html`<div class="table-wrap"><table><thead><tr><th>App</th><th>Status</th><th></th></tr></thead><tbody>
              ${appsAssigned.map((a) => {
                const c = connectorById(a.connector);
                const ic = appIconUrl(a.logoUrl);
                return html`<tr><td><a class="cell-app" href="${base}/admin/apps/${a.id}">${ic ? html`<img class="app-icon" src="${ic}" alt="">` : monogram(c.mono, c.color)}<strong>${a.name}</strong></a></td>
                  <td><span class="badge ${a.status === 'active' ? 'active' : 'disabled'}">${a.status}</span></td>
                  <td style="text-align:right">${post(`apps/${a.assignmentId}/remove`, 'Remove')}</td></tr>`;
              })}</tbody></table></div>`}
      </div>`;
    } else {
      body = html`<div class="card" style="max-width:640px"><h2>Settings</h2>
          <form method="post" action="${gBase}">
            <input type="hidden" name="_csrf" value="${csrf}">
            <label for="name">Name</label><input id="name" name="name" maxlength="80" required value="${g.name}">
            <label for="description">Description</label><input id="description" name="description" maxlength="300" value="${g.description ?? ''}">
            <div class="actions"><button type="submit">Save</button></div>
          </form></div>
        <div class="card" style="max-width:640px;border-color:color-mix(in srgb,var(--danger) 35%,var(--border))">
          <h2>Delete group</h2><p class="muted">Members lose any app access that came only from this group. Users themselves aren't deleted.</p>
          ${post('delete', 'Delete group', 'danger', `Delete ${g.name}? Members lose app access that came from this group.`)}</div>`;
    }
    const tabNames: Record<Tab, string> = { members: `Members (${members.length})`, apps: `Apps (${appsAssigned.length})`, settings: 'Settings' };
    return send(
      req,
      reply,
      g.name,
      html`<a class="back" href="${base}/admin/groups">${icon('arrowLeft', 16)} Back to groups</a>
      <div class="app-head">${monogram(initials(g.name), groupColor(g.id), 'lg')}<div><h1>${g.name}</h1><div class="meta">${g.description ?? 'Group'}</div></div></div>
      <nav class="tabs">${TABS.map((t) => html`<a href="${gBase}?tab=${t}" class="${t === tab ? 'active' : ''}">${tabNames[t]}</a>`)}</nav>
      ${o.notice ? html`<div class="ok" role="status">${icon('check', 16)} ${o.notice}</div>` : ''}
      ${o.error ? html`<div class="err" role="alert">${o.error}</div>` : ''}
      ${body}`,
      o.error ? 400 : 200,
    );
  }

  app.get<{ Params: { id: string }; Querystring: { tab?: string; done?: string } }>('/admin/groups/:id', { preHandler: orgAdmin }, async (req, reply) => {
    const g = await loadGroup(req, req.params.id);
    if (!g) return send(req, reply, 'Not found', html`<div class="card empty"><h2>Group not found</h2></div>`, 404);
    const tab = (TABS as readonly string[]).includes(req.query.tab ?? '') ? (req.query.tab as Tab) : 'members';
    return detail(req, reply, g, tab, { notice: NOTICES[req.query.done ?? ''] });
  });

  const back = (req: FastifyRequest, reply: FastifyReply, id: string, tab: Tab, done: string) => reply.redirect(`${area.base(req.tenant)}/admin/groups/${id}?tab=${tab}&done=${done}`, 303);

  app.post<{ Params: { id: string }; Body: { name?: string; description?: string } }>('/admin/groups/:id', { preHandler: orgAdmin, preValidation: app.csrfProtection }, async (req, reply) => {
    const g = await loadGroup(req, req.params.id);
    if (!g) return reply.code(404).send();
    const f = parseName(req.body);
    if (f.error) return detail(req, reply, g, 'settings', { error: f.error });
    if (await nameTaken(req.tenant.id, f.name, g.id)) return detail(req, reply, g, 'settings', { error: `A group called "${f.name}" already exists.` });
    await db.update(groups).set({ name: f.name, description: f.description }).where(eq(groups.id, g.id));
    await log(req, 'group.updated', g.id, { name: f.name });
    return back(req, reply, g.id, 'settings', 'saved');
  });

  app.post<{ Params: { id: string } }>('/admin/groups/:id/delete', { preHandler: orgAdmin, preValidation: app.csrfProtection }, async (req, reply) => {
    const g = await loadGroup(req, req.params.id);
    if (!g) return reply.code(404).send();
    await db.delete(groups).where(eq(groups.id, g.id)); // memberships and group assignments cascade
    await log(req, 'group.deleted', g.id, { name: g.name });
    return reply.redirect(`${area.base(req.tenant)}/admin/groups`, 303);
  });

  app.post<{ Params: { id: string }; Body: { userId?: string } }>('/admin/groups/:id/members', { preHandler: orgAdmin, preValidation: app.csrfProtection }, async (req, reply) => {
    const g = await loadGroup(req, req.params.id);
    const userId = String(req.body?.userId ?? '');
    if (!g || !isUuid(userId)) return reply.code(404).send();
    const [u] = await db.select({ id: users.id, email: users.email }).from(users).where(and(eq(users.id, userId), eq(users.tenantId, req.tenant.id))).limit(1);
    if (!u) return reply.code(404).send();
    await db.insert(groupMembers).values({ groupId: g.id, userId: u.id }).onConflictDoNothing();
    await log(req, 'group.member.added', g.id, { userId: u.id, email: u.email });
    return back(req, reply, g.id, 'members', 'added');
  });

  app.post<{ Params: { id: string; userId: string } }>('/admin/groups/:id/members/:userId/remove', { preHandler: orgAdmin, preValidation: app.csrfProtection }, async (req, reply) => {
    const g = await loadGroup(req, req.params.id);
    if (!g || !isUuid(req.params.userId)) return reply.code(404).send();
    await db.delete(groupMembers).where(and(eq(groupMembers.groupId, g.id), eq(groupMembers.userId, req.params.userId)));
    await log(req, 'group.member.removed', g.id, { userId: req.params.userId });
    return back(req, reply, g.id, 'members', 'removed');
  });

  app.post<{ Params: { id: string }; Body: { appId?: string } }>('/admin/groups/:id/apps', { preHandler: orgAdmin, preValidation: app.csrfProtection }, async (req, reply) => {
    const g = await loadGroup(req, req.params.id);
    const appId = String(req.body?.appId ?? '');
    if (!g || !isUuid(appId)) return reply.code(404).send();
    const [a] = await db.select({ id: applications.id, name: applications.name }).from(applications).where(and(eq(applications.id, appId), eq(applications.tenantId, req.tenant.id))).limit(1);
    if (!a) return reply.code(404).send();
    await db.insert(appAssignments).values({ tenantId: req.tenant.id, appId: a.id, groupId: g.id }).onConflictDoNothing();
    await audit(db, req, { event: 'app.assigned', tenantId: req.tenant.id, actorUserId: req.auth!.user.id, targetType: 'application', targetId: a.id, metadata: { groupId: g.id, group: g.name } });
    return back(req, reply, g.id, 'apps', 'assigned');
  });

  app.post<{ Params: { id: string; assignmentId: string } }>('/admin/groups/:id/apps/:assignmentId/remove', { preHandler: orgAdmin, preValidation: app.csrfProtection }, async (req, reply) => {
    const g = await loadGroup(req, req.params.id);
    if (!g || !isUuid(req.params.assignmentId)) return reply.code(404).send();
    const [row] = await db.delete(appAssignments).where(and(eq(appAssignments.id, req.params.assignmentId), eq(appAssignments.groupId, g.id))).returning();
    if (row) await audit(db, req, { event: 'app.unassigned', tenantId: req.tenant.id, actorUserId: req.auth!.user.id, targetType: 'application', targetId: row.appId, metadata: { groupId: g.id } });
    return back(req, reply, g.id, 'apps', 'unassigned');
  });
}
