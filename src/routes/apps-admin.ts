import { randomBytes } from 'node:crypto';
import { and, asc, eq, sql } from 'drizzle-orm';
import type { FastifyInstance, FastifyReply, FastifyRequest } from 'fastify';
import { audit, type AuditEvent } from '../audit.js';
import { tenantIssuer, type Config } from '../config.js';
import type { Kek } from '../crypto/kek.js';
import type { Db } from '../db/client.js';
import { appAssignments, applications, oidcClients, users } from '../db/schema.js';
import { OIDC_ROUTES } from '../oidc/provider.js';
import { consolePage, html, type Raw } from '../views/html.js';
import { guard, type AuthArea } from './auth-pages.js';

type AuthMethod = 'client_secret_basic' | 'client_secret_post' | 'none';
const AUTH_METHODS: { value: AuthMethod; label: string }[] = [
  { value: 'client_secret_basic', label: 'Client secret in Authorization header (client_secret_basic)' },
  { value: 'client_secret_post', label: 'Client secret in request body (client_secret_post)' },
  { value: 'none', label: 'None: public client with PKCE (SPA / mobile)' },
];

type AppForm = { name?: string; redirectUris?: string; postLogoutRedirectUris?: string; initiateLoginUri?: string; authMethod?: string };

const isUuid = (s: string) => /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(s);
const newClientId = () => randomBytes(18).toString('base64url');
const newSecret = () => randomBytes(32).toString('base64url');

/** Exact-match redirect URIs: absolute, no wildcards or fragments, https except for localhost. */
function parseUris(text: string | undefined, field: string, required: boolean): { uris: string[]; error?: string } {
  const lines = String(text ?? '')
    .split(/[\n,]+/)
    .map((l) => l.trim())
    .filter(Boolean);
  if (required && lines.length === 0) return { uris: [], error: `Add at least one ${field}.` };
  if (lines.length > 20) return { uris: [], error: `Too many ${field}s (max 20).` };
  for (const l of lines) {
    let u: URL;
    try {
      u = new URL(l);
    } catch {
      return { uris: [], error: `"${l}" isn't a valid URL.` };
    }
    const local = ['localhost', '127.0.0.1', '[::1]'].includes(u.hostname);
    if (l.includes('*')) return { uris: [], error: `Wildcards aren't allowed: "${l}".` };
    if (u.hash) return { uris: [], error: `URLs can't contain a #fragment: "${l}".` };
    if (u.protocol !== 'https:' && !(u.protocol === 'http:' && local)) return { uris: [], error: `Use https:// (http:// is only allowed for localhost): "${l}".` };
  }
  return { uris: [...new Set(lines)] };
}

/** Org admin: Applications (OIDC for now), credentials, endpoints and user assignments. */
export function registerAppsAdmin(app: FastifyInstance, deps: { db: Db; kek: Kek; cfg: Config }, area: AuthArea) {
  const { db, kek, cfg } = deps;
  const orgAdmin = guard(area, (a) => a.isOrgAdmin);
  const enc = (appId: string, secret: string) => kek.encrypt(secret, `client:${appId}`);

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
          nav: html`<a href="${base}/admin/users">Users</a><a href="${base}/admin/apps">Applications</a>
            <a href="${base}/admin/settings">Settings</a><a href="${base}/dashboard">My apps</a><a href="${base}/security">Security</a>`,
          body,
        }),
      );
  };

  const log = (req: FastifyRequest, event: AuditEvent, appId: string, metadata?: Record<string, unknown>) =>
    audit(db, req, { event, tenantId: req.tenant.id, actorUserId: req.auth!.user.id, targetType: 'application', targetId: appId, metadata });

  // ── List ─────────────────────────────────────────────────────────
  app.get('/admin/apps', { preHandler: orgAdmin }, async (req, reply) => {
    const base = area.base(req.tenant);
    const rows = await db
      .select({
        id: applications.id,
        name: applications.name,
        protocol: applications.protocol,
        status: applications.status,
        assigned: sql<number>`(select count(*)::int from ${appAssignments} where ${appAssignments.appId} = ${applications.id})`,
      })
      .from(applications)
      .where(eq(applications.tenantId, req.tenant.id))
      .orderBy(asc(applications.name));
    return send(
      req,
      reply,
      'Applications',
      html`<section class="card">
        <div class="row"><h2>${rows.length} application${rows.length === 1 ? '' : 's'}</h2>
          <a class="btn" href="${base}/admin/apps/new">Add application</a></div>
        ${rows.length === 0
          ? html`<p class="muted">No applications yet. Add one to let your users sign in to it with ${req.tenant.name}.</p>`
          : html`<div class="table-wrap"><table>
              <thead><tr><th>Name</th><th>Protocol</th><th>Assigned users</th><th>Status</th></tr></thead>
              <tbody>${rows.map(
                (r) => html`<tr><td><a href="${base}/admin/apps/${r.id}">${r.name}</a></td>
                  <td>${r.protocol.toUpperCase()}</td><td>${r.assigned}</td>
                  <td><span class="badge ${r.status === 'active' ? 'active' : 'suspended'}">${r.status}</span></td></tr>`,
              )}</tbody></table></div>`}
      </section>`,
    );
  });

  // ── Create / edit form ───────────────────────────────────────────
  const formFields = (v: AppForm, csrf: string) => html`
    <input type="hidden" name="_csrf" value="${csrf}">
    <label for="name">Name</label>
    <input id="name" name="name" required maxlength="100" value="${v.name ?? ''}" placeholder="Salesforce">
    <label for="redirectUris">Redirect URIs</label>
    <textarea id="redirectUris" name="redirectUris" rows="3" required style="width:100%;padding:10px 12px;border:1px solid var(--border);border-radius:8px;background:var(--bg);color:var(--text);font:13px ui-monospace,Menlo,monospace"
      placeholder="https://yourdomain.my.salesforce.com/services/authcallback/Gatekeep">${v.redirectUris ?? ''}</textarea>
    <div class="hint">One per line. Must match exactly what the app sends.</div>
    <label for="postLogoutRedirectUris">Sign-out redirect URIs (optional)</label>
    <textarea id="postLogoutRedirectUris" name="postLogoutRedirectUris" rows="2" style="width:100%;padding:10px 12px;border:1px solid var(--border);border-radius:8px;background:var(--bg);color:var(--text);font:13px ui-monospace,Menlo,monospace">${v.postLogoutRedirectUris ?? ''}</textarea>
    <label for="initiateLoginUri">Login URL for the dashboard tile (optional)</label>
    <input id="initiateLoginUri" name="initiateLoginUri" maxlength="2000" value="${v.initiateLoginUri ?? ''}" placeholder="https://yourdomain.my.salesforce.com/services/auth/sso/Gatekeep">
    <div class="hint">Where a user lands when they click this app on their dashboard. The app then starts sign-in with us.</div>
    <label for="authMethod">Client authentication</label>
    <select id="authMethod" name="authMethod" style="width:100%;padding:10px 12px;border:1px solid var(--border);border-radius:8px;background:var(--bg);color:var(--text);font:inherit">
      ${AUTH_METHODS.map((m) => html`<option value="${m.value}" ${(v.authMethod ?? 'client_secret_basic') === m.value ? 'selected' : ''}>${m.label}</option>`)}
    </select>`;

  function parseForm(body: AppForm | undefined) {
    const v: AppForm = {
      name: String(body?.name ?? '').trim().slice(0, 100),
      redirectUris: String(body?.redirectUris ?? ''),
      postLogoutRedirectUris: String(body?.postLogoutRedirectUris ?? ''),
      initiateLoginUri: String(body?.initiateLoginUri ?? '').trim(),
      authMethod: AUTH_METHODS.some((m) => m.value === body?.authMethod) ? body!.authMethod : 'client_secret_basic',
    };
    if (!v.name) return { v, error: 'Enter a name.' };
    const r = parseUris(v.redirectUris, 'redirect URI', true);
    if (r.error) return { v, error: r.error };
    const p = parseUris(v.postLogoutRedirectUris, 'sign-out redirect URI', false);
    if (p.error) return { v, error: p.error };
    const i = parseUris(v.initiateLoginUri, 'login URL', false);
    if (i.error) return { v, error: i.error };
    return { v, data: { name: v.name, redirectUris: r.uris, postLogoutRedirectUris: p.uris, initiateLoginUri: i.uris[0] ?? null, authMethod: v.authMethod as AuthMethod } };
  }

  const newPage = (req: FastifyRequest, reply: FastifyReply, v: AppForm = {}, error?: string) =>
    send(
      req,
      reply,
      'Add application',
      html`<section class="card" style="max-width:720px">
        <h2 style="margin-top:0;font-size:17px">OpenID Connect application</h2>
        <p class="hint">SAML applications are coming next.</p>
        ${error ? html`<div class="err" role="alert">${error}</div>` : ''}
        <form method="post" action="${area.base(req.tenant)}/admin/apps">
          ${formFields(v, reply.generateCsrf())}
          <button type="submit" style="width:auto;padding:10px 18px">Create application</button>
        </form></section>`,
      error ? 400 : 200,
    );

  app.get('/admin/apps/new', { preHandler: orgAdmin }, (req, reply) => newPage(req, reply));

  app.post<{ Body: AppForm }>('/admin/apps', { preHandler: orgAdmin, preValidation: app.csrfProtection }, async (req, reply) => {
    const f = parseForm(req.body);
    if (!f.data) return newPage(req, reply, f.v, f.error);
    const d = f.data;
    const secret = d.authMethod === 'none' ? null : newSecret();
    const appRow = await db.transaction(async (tx) => {
      const [a] = await tx.insert(applications).values({ tenantId: req.tenant.id, name: d.name, protocol: 'oidc' }).returning();
      await tx.insert(oidcClients).values({
        appId: a!.id,
        tenantId: req.tenant.id,
        clientId: newClientId(),
        clientSecretEnc: secret ? enc(a!.id, secret) : null,
        redirectUris: d.redirectUris,
        postLogoutRedirectUris: d.postLogoutRedirectUris,
        initiateLoginUri: d.initiateLoginUri,
        tokenEndpointAuthMethod: d.authMethod,
      });
      return a!;
    });
    await log(req, 'app.created', appRow.id, { protocol: 'oidc', name: d.name });
    return detailPage(req, reply, appRow.id, { secret, notice: html`Application created.` });
  });

  // ── Detail ───────────────────────────────────────────────────────
  async function load(req: FastifyRequest, id: string) {
    if (!isUuid(id)) return null;
    const [row] = await db
      .select({ a: applications, c: oidcClients })
      .from(applications)
      .leftJoin(oidcClients, eq(oidcClients.appId, applications.id))
      .where(and(eq(applications.id, id), eq(applications.tenantId, req.tenant.id)))
      .limit(1);
    return row ?? null;
  }

  async function detailPage(req: FastifyRequest, reply: FastifyReply, id: string, o: { secret?: string | null; notice?: Raw; error?: string; form?: AppForm } = {}) {
    const row = await load(req, id);
    if (!row?.c) return send(req, reply, 'Not found', html`<div class="card">Application not found.</div>`, 404);
    const { a, c } = row;
    const base = area.base(req.tenant);
    const csrf = reply.generateCsrf();
    const issuer = tenantIssuer(cfg, req.tenant.slug);
    const assigned = await db
      .select({ id: appAssignments.id, userId: users.id, email: users.email, status: users.status })
      .from(appAssignments)
      .innerJoin(users, eq(users.id, appAssignments.userId))
      .where(eq(appAssignments.appId, a.id))
      .orderBy(asc(users.email));
    const assignedIds = new Set(assigned.map((x) => x.userId));
    const candidates = (
      await db.select({ id: users.id, email: users.email }).from(users).where(eq(users.tenantId, req.tenant.id)).orderBy(asc(users.email))
    ).filter((u) => !assignedIds.has(u.id));
    const endpoints: [string, string][] = [
      ['Issuer', issuer],
      ['Discovery', `${issuer}/.well-known/openid-configuration`],
      ['Authorization', `${issuer}${OIDC_ROUTES.authorization}`],
      ['Token', `${issuer}${OIDC_ROUTES.token}`],
      ['User info', `${issuer}${OIDC_ROUTES.userinfo}`],
      ['JWKS', `${issuer}${OIDC_ROUTES.jwks}`],
      ['Sign-out', `${issuer}${OIDC_ROUTES.end_session}`],
    ];
    const form: AppForm = o.form ?? {
      name: a.name,
      redirectUris: c.redirectUris.join('\n'),
      postLogoutRedirectUris: c.postLogoutRedirectUris.join('\n'),
      initiateLoginUri: c.initiateLoginUri ?? '',
      authMethod: c.tokenEndpointAuthMethod,
    };
    const post = (path: string, label: string, cls = 'secondary', extra: Raw = html``) =>
      html`<form method="post" action="${base}/admin/apps/${a.id}/${path}" class="inline">
        <input type="hidden" name="_csrf" value="${csrf}">${extra}<button class="btn ${cls}" type="submit">${label}</button></form>`;

    return send(
      req,
      reply,
      a.name,
      html`${o.notice ? html`<div class="ok" role="status">${o.notice}</div>` : ''}
      ${o.secret
        ? html`<div class="ok" role="status"><strong>Client secret:</strong> <code>${o.secret}</code><br>
            Copy it now. For security it won't be shown again (you can rotate it later).</div>`
        : ''}
      <section class="card">
        <div class="row"><h2>Credentials</h2>
          <span class="badge ${a.status === 'active' ? 'active' : 'suspended'}">${a.status}</span></div>
        <dl>
          <dt>Client ID</dt><dd><code>${c.clientId}</code></dd>
          <dt>Client secret</dt><dd>${c.tokenEndpointAuthMethod === 'none' ? 'None (public client, PKCE required)' : html`<span class="muted">Hidden</span>`}</dd>
          <dt>Client authentication</dt><dd><code>${c.tokenEndpointAuthMethod}</code></dd>
          <dt>Scopes</dt><dd><code>${c.scopes.join(' ')}</code></dd>
        </dl>
        <div style="display:flex;gap:8px;flex-wrap:wrap;margin-top:16px">
          ${c.tokenEndpointAuthMethod !== 'none' ? post('rotate-secret', 'Rotate secret') : ''}
          ${post('status', a.status === 'active' ? 'Disable' : 'Enable', a.status === 'active' ? 'danger' : 'secondary', html`<input type="hidden" name="status" value="${a.status === 'active' ? 'disabled' : 'active'}">`)}
        </div>
      </section>
      <section class="card">
        <div class="row"><h2>Endpoints</h2><span class="hint">Paste these into the app's SSO settings</span></div>
        <dl>${endpoints.map(([k, v]) => html`<dt>${k}</dt><dd><code style="word-break:break-all">${v}</code></dd>`)}</dl>
      </section>
      <section class="card">
        <div class="row"><h2>Assigned users (${assigned.length})</h2></div>
        ${candidates.length
          ? html`<form method="post" action="${base}/admin/apps/${a.id}/assign" style="display:flex;gap:8px;flex-wrap:wrap;align-items:center;margin-bottom:12px">
              <input type="hidden" name="_csrf" value="${csrf}">
              <select name="userId" required style="flex:1;min-width:220px;padding:9px 12px;border:1px solid var(--border);border-radius:8px;background:var(--bg);color:var(--text);font:inherit">
                ${candidates.map((u) => html`<option value="${u.id}">${u.email}</option>`)}</select>
              <button class="btn" type="submit">Assign</button></form>`
          : ''}
        ${assigned.length === 0
          ? html`<p class="muted">Nobody can sign in to this app yet. Assign users above.</p>`
          : html`<div class="table-wrap"><table><thead><tr><th>User</th><th>Status</th><th></th></tr></thead><tbody>
              ${assigned.map(
                (x) => html`<tr><td>${x.email}</td><td><span class="badge ${x.status}">${x.status}</span></td>
                  <td>${post(`unassign/${x.id}`, 'Remove')}</td></tr>`,
              )}</tbody></table></div>`}
      </section>
      <section class="card" style="max-width:720px">
        <h2 style="margin-top:0;font-size:17px">Settings</h2>
        ${o.error ? html`<div class="err" role="alert">${o.error}</div>` : ''}
        <form method="post" action="${base}/admin/apps/${a.id}">
          ${formFields(form, csrf)}
          <button type="submit" style="width:auto;padding:10px 18px">Save changes</button>
        </form>
      </section>
      <section class="card">
        <div class="row"><h2>Delete application</h2>${post('delete', 'Delete', 'danger')}</div>
        <p class="hint">Removes its credentials and assignments. Users will no longer be able to sign in to it.</p>
      </section>`,
      o.error ? 400 : 200,
    );
  }

  app.get<{ Params: { id: string } }>('/admin/apps/:id', { preHandler: orgAdmin }, (req, reply) => detailPage(req, reply, req.params.id));

  app.post<{ Params: { id: string }; Body: AppForm }>('/admin/apps/:id', { preHandler: orgAdmin, preValidation: app.csrfProtection }, async (req, reply) => {
    const row = await load(req, req.params.id);
    if (!row?.c) return reply.code(404).send();
    const f = parseForm(req.body);
    if (!f.data) return detailPage(req, reply, row.a.id, { error: f.error, form: f.v });
    const d = f.data;
    let secret: string | null = null;
    // Switching from a public to a confidential client needs a secret.
    if (d.authMethod !== 'none' && !row.c.clientSecretEnc) secret = newSecret();
    await db.transaction(async (tx) => {
      await tx.update(applications).set({ name: d.name, updatedAt: new Date() }).where(eq(applications.id, row.a.id));
      await tx
        .update(oidcClients)
        .set({
          redirectUris: d.redirectUris,
          postLogoutRedirectUris: d.postLogoutRedirectUris,
          initiateLoginUri: d.initiateLoginUri,
          tokenEndpointAuthMethod: d.authMethod,
          ...(secret ? { clientSecretEnc: enc(row.a.id, secret) } : {}),
          ...(d.authMethod === 'none' ? { clientSecretEnc: null } : {}),
        })
        .where(eq(oidcClients.appId, row.a.id));
    });
    await log(req, 'app.updated', row.a.id);
    return detailPage(req, reply, row.a.id, { notice: html`Saved.`, secret });
  });

  app.post<{ Params: { id: string } }>('/admin/apps/:id/rotate-secret', { preHandler: orgAdmin, preValidation: app.csrfProtection }, async (req, reply) => {
    const row = await load(req, req.params.id);
    if (!row?.c || row.c.tokenEndpointAuthMethod === 'none') return reply.code(404).send();
    const secret = newSecret();
    await db.update(oidcClients).set({ clientSecretEnc: enc(row.a.id, secret) }).where(eq(oidcClients.appId, row.a.id));
    await log(req, 'app.secret.rotated', row.a.id);
    return detailPage(req, reply, row.a.id, { secret, notice: html`Secret rotated. The old secret stopped working immediately; update the app.` });
  });

  app.post<{ Params: { id: string }; Body: { status?: string } }>('/admin/apps/:id/status', { preHandler: orgAdmin, preValidation: app.csrfProtection }, async (req, reply) => {
    const row = await load(req, req.params.id);
    if (!row) return reply.code(404).send();
    const status = req.body?.status === 'disabled' ? 'disabled' : 'active';
    await db.update(applications).set({ status, updatedAt: new Date() }).where(eq(applications.id, row.a.id));
    await log(req, 'app.updated', row.a.id, { status });
    return detailPage(req, reply, row.a.id, { notice: html`Application ${status === 'active' ? 'enabled' : 'disabled'}.` });
  });

  app.post<{ Params: { id: string }; Body: { userId?: string } }>('/admin/apps/:id/assign', { preHandler: orgAdmin, preValidation: app.csrfProtection }, async (req, reply) => {
    const row = await load(req, req.params.id);
    const userId = String(req.body?.userId ?? '');
    if (!row || !isUuid(userId)) return reply.code(404).send();
    const [u] = await db.select().from(users).where(and(eq(users.id, userId), eq(users.tenantId, req.tenant.id))).limit(1);
    if (!u) return reply.code(404).send();
    await db.insert(appAssignments).values({ tenantId: req.tenant.id, appId: row.a.id, userId: u.id }).onConflictDoNothing();
    await log(req, 'app.assigned', row.a.id, { userId: u.id });
    return detailPage(req, reply, row.a.id, { notice: html`${u.email} can now sign in to ${row.a.name}.` });
  });

  app.post<{ Params: { id: string; assignmentId: string } }>(
    '/admin/apps/:id/unassign/:assignmentId',
    { preHandler: orgAdmin, preValidation: app.csrfProtection },
    async (req, reply) => {
      const row = await load(req, req.params.id);
      if (!row || !isUuid(req.params.assignmentId)) return reply.code(404).send();
      await db.delete(appAssignments).where(and(eq(appAssignments.id, req.params.assignmentId), eq(appAssignments.appId, row.a.id)));
      await log(req, 'app.unassigned', row.a.id, { assignmentId: req.params.assignmentId });
      return detailPage(req, reply, row.a.id, { notice: html`Assignment removed.` });
    },
  );

  app.post<{ Params: { id: string } }>('/admin/apps/:id/delete', { preHandler: orgAdmin, preValidation: app.csrfProtection }, async (req, reply) => {
    const row = await load(req, req.params.id);
    if (!row) return reply.code(404).send();
    await db.delete(applications).where(eq(applications.id, row.a.id)); // cascades to client + assignments
    await log(req, 'app.deleted', row.a.id, { name: row.a.name });
    return reply.redirect(`${area.base(req.tenant)}/admin/apps`, 303);
  });

}
