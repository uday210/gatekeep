import { and, eq, sql } from 'drizzle-orm';
import type { FastifyInstance, FastifyReply, FastifyRequest } from 'fastify';
import { audit } from '../audit.js';
import { groupMembers, groups, tenantAdmins, users } from '../db/schema.js';
import { sendInvite, type InviteDeps } from '../invites.js';
import { parseFederationId } from '../users.js';
import { html, shell, type Raw } from '../views/html.js';
import { icon } from '../views/icons.js';
import { orgAdminNav } from '../views/nav.js';
import { guard, type AuthArea } from './auth-pages.js';

const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
export const MAX_IMPORT_ROWS = 500;

/** Minimal RFC 4180 CSV parser: quoted fields, escaped quotes, commas/newlines inside quotes. */
export function parseCsv(text: string): string[][] {
  const rows: string[][] = [];
  let row: string[] = [];
  let field = '';
  let quoted = false;
  const src = text.replace(/^﻿/, '');
  for (let i = 0; i < src.length; i++) {
    const c = src[i]!;
    if (quoted) {
      if (c === '"') {
        if (src[i + 1] === '"') {
          field += '"';
          i++;
        } else quoted = false;
      } else field += c;
    } else if (c === '"' && field === '') quoted = true;
    else if (c === ',') {
      row.push(field);
      field = '';
    } else if (c === '\n' || c === '\r') {
      if (c === '\r' && src[i + 1] === '\n') i++;
      row.push(field);
      rows.push(row);
      row = [];
      field = '';
    } else field += c;
  }
  if (field !== '' || row.length) {
    row.push(field);
    rows.push(row);
  }
  return rows.map((r) => r.map((f) => f.trim())).filter((r) => r.some((f) => f !== ''));
}

const COLUMNS = ['email', 'first_name', 'last_name', 'federation_id', 'groups', 'admin'] as const;
type Col = (typeof COLUMNS)[number];
const ALIASES: Record<string, Col> = {
  email: 'email', mail: 'email', 'e-mail': 'email', username: 'email',
  first_name: 'first_name', firstname: 'first_name', 'first name': 'first_name', given_name: 'first_name',
  last_name: 'last_name', lastname: 'last_name', 'last name': 'last_name', family_name: 'last_name', surname: 'last_name',
  federation_id: 'federation_id', federationid: 'federation_id', 'federation id': 'federation_id', federationidentifier: 'federation_id',
  groups: 'groups', group: 'groups',
  admin: 'admin', is_admin: 'admin', role: 'admin',
};

type Result = { line: number; email: string; status: 'invited' | 'created' | 'updated' | 'skipped' | 'error'; detail: string };

export function registerUsersImport(app: FastifyInstance, deps: InviteDeps, area: AuthArea) {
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
          active: 'users',
          menuLinks: [
            { href: `${base}/dashboard`, label: 'My apps', icon: 'logIn' },
            { href: `${base}/security`, label: 'Account security', icon: 'key' },
          ],
          body,
        }),
      );
  };

  const sample = `email,first_name,last_name,federation_id,groups,admin
alice@example.com,Alice,Ng,,Sales;Managers,no
bob@example.com,Bob,Diaz,bdiaz,Engineering,no`;

  function formPage(req: FastifyRequest, reply: FastifyReply, o: { error?: string; csv?: string; results?: Result[]; summary?: Raw } = {}) {
    const base = area.base(req.tenant);
    const r = o.results;
    return send(
      req,
      reply,
      'Import users',
      html`<a class="back" href="${base}/admin/users">${icon('arrowLeft', 16)} Back to users</a>
      <div class="page-head"><div><h1>Import users</h1><p>Invite many people at once from a CSV file or a pasted list.</p></div>
        <a class="btn secondary" href="${base}/admin/users/import/template.csv">${icon('book', 16)} Download template</a></div>
      ${o.error ? html`<div class="err" role="alert">${o.error}</div>` : ''}
      ${r
        ? html`<div class="card"><div class="card-head"><div><h2>Results</h2><p class="muted" style="margin:0">${o.summary ?? ''}</p></div></div>
            <div class="table-wrap"><table><thead><tr><th>Line</th><th>Email</th><th>Result</th><th>Details</th></tr></thead><tbody>
            ${r.map(
              (x) => html`<tr><td>${x.line}</td><td>${x.email || '—'}</td>
                <td><span class="badge ${x.status === 'error' ? 'disabled' : x.status === 'skipped' ? '' : 'active'}">${x.status}</span></td><td class="muted">${x.detail}</td></tr>`,
            )}</tbody></table></div></div>`
        : ''}
      <div class="card">
        <form method="post" action="${base}/admin/users/import" enctype="multipart/form-data">
          <input type="hidden" name="_csrf" value="${reply.generateCsrf()}">
          <label for="file">CSV file</label>
          <input id="file" name="file" type="file" accept=".csv,text/csv,text/plain">
          <label for="csv">…or paste rows</label>
          <textarea id="csv" name="csv" rows="8" placeholder="${sample}">${o.csv ?? ''}</textarea>
          <div class="hint">Columns: <code>email</code> (required), <code>first_name</code>, <code>last_name</code>, <code>federation_id</code>, <code>groups</code> (separate several with <code>;</code>), <code>admin</code> (yes/no). With a header row, columns can be in any order; without one, use this order. Up to ${MAX_IMPORT_ROWS} rows.</div>
          <label class="check"><input type="checkbox" name="sendInvites" value="1" checked> Email an invite to each new user</label>
          <label class="check"><input type="checkbox" name="createGroups" value="1" checked> Create groups that don't exist yet</label>
          <div class="hint">People who already exist aren't changed, except that they're added to the listed groups.</div>
          <div class="actions"><button type="submit">${icon('users', 16)} Import</button></div>
        </form>
      </div>`,
      o.error ? 400 : 200,
    );
  }

  app.get('/admin/users/import', { preHandler: orgAdmin }, (req, reply) => formPage(req, reply));
  app.get('/admin/users/import/template.csv', { preHandler: orgAdmin }, (_req, reply) =>
    reply.type('text/csv; charset=utf-8').header('content-disposition', 'attachment; filename="gatekeep-users-template.csv"').send(`${sample}\r\n`),
  );

  app.post<{ Body: Record<string, unknown> }>(
    '/admin/users/import',
    { preHandler: orgAdmin, preValidation: app.csrfProtection, config: { rateLimit: { max: 5, timeWindow: '1 minute' } } },
    async (req, reply) => {
      const b = req.body ?? {};
      const fileBuf = Buffer.isBuffer(b.file) ? (b.file as Buffer) : null;
      const pasted = typeof b.csv === 'string' ? b.csv : '';
      const text = fileBuf && fileBuf.length ? fileBuf.toString('utf8') : pasted;
      if (!text.trim()) return formPage(req, reply, { error: 'Choose a CSV file or paste some rows.' });
      if (text.includes('\u0000')) return formPage(req, reply, { error: "That file doesn't look like a CSV." });
      const sendInvites = b.sendInvites === '1';
      const createGroups = b.createGroups === '1';

      const rows = parseCsv(text);
      const first = rows[0]?.map((h) => h.toLowerCase()) ?? [];
      const hasHeader = first.some((h) => ALIASES[h] === 'email');
      const index: Partial<Record<Col, number>> = {};
      if (hasHeader) first.forEach((h, i) => ALIASES[h] && index[ALIASES[h]] === undefined && (index[ALIASES[h]] = i));
      else COLUMNS.forEach((c, i) => (index[c] = i));
      const data = hasHeader ? rows.slice(1) : rows;
      if (data.length === 0) return formPage(req, reply, { error: 'No rows to import.', csv: pasted });
      if (data.length > MAX_IMPORT_ROWS) return formPage(req, reply, { error: `Up to ${MAX_IMPORT_ROWS} rows at a time; this has ${data.length}.`, csv: pasted });

      const t = req.tenant;
      const groupIds = new Map(
        (await db.select({ id: groups.id, name: groups.name }).from(groups).where(eq(groups.tenantId, t.id))).map((g) => [g.name.toLowerCase(), g.id]),
      );
      const seenEmails = new Set<string>();
      const seenFed = new Set<string>();
      const results: Result[] = [];
      let emailed = 0;
      let emailFailed = 0;

      for (const [i, row] of data.entries()) {
        const line = i + (hasHeader ? 2 : 1);
        const get = (c: Col) => (index[c] !== undefined ? (row[index[c]!] ?? '').trim() : '');
        const email = get('email').toLowerCase();
        const res = (status: Result['status'], detail: string) => results.push({ line, email, status, detail });
        if (!EMAIL_RE.test(email) || email.length > 320) {
          res('error', 'Not a valid email address.');
          continue;
        }
        if (seenEmails.has(email)) {
          res('skipped', 'Listed twice in this file.');
          continue;
        }
        seenEmails.add(email);

        // Groups: existing ones, or create when allowed.
        const wanted = get('groups')
          .split(/[;|]/)
          .map((g) => g.trim().slice(0, 80))
          .filter(Boolean);
        const gids: string[] = [];
        const missing: string[] = [];
        for (const name of wanted) {
          let id = groupIds.get(name.toLowerCase());
          if (!id && createGroups) {
            const [g] = await db.insert(groups).values({ tenantId: t.id, name }).onConflictDoNothing().returning();
            id = g?.id ?? (await db.select({ id: groups.id }).from(groups).where(and(eq(groups.tenantId, t.id), eq(sql`lower(${groups.name})`, name.toLowerCase()))).limit(1))[0]?.id;
            if (id) {
              groupIds.set(name.toLowerCase(), id);
              await audit(db, req, { event: 'group.created', tenantId: t.id, actorUserId: req.auth!.user.id, targetType: 'group', targetId: id, metadata: { name, via: 'import' } });
            }
          }
          if (id) gids.push(id);
          else missing.push(name);
        }
        const groupNote = missing.length ? ` Unknown group${missing.length > 1 ? 's' : ''}: ${missing.join(', ')}.` : '';

        const [existing] = await db.select({ id: users.id }).from(users).where(and(eq(users.tenantId, t.id), eq(sql`lower(${users.email})`, email))).limit(1);
        if (existing) {
          if (gids.length) {
            for (const gid of gids) await db.insert(groupMembers).values({ groupId: gid, userId: existing.id }).onConflictDoNothing();
            res('updated', `Already a user; added to ${wanted.filter((w) => !missing.includes(w)).join(', ')}.${groupNote}`);
          } else res('skipped', `Already a user.${groupNote}`);
          continue;
        }

        const fed = parseFederationId(get('federation_id'));
        if (fed.error) {
          res('error', fed.error);
          continue;
        }
        if (fed.value) {
          const [taken] = await db.select({ id: users.id }).from(users).where(and(eq(users.tenantId, t.id), eq(users.federationId, fed.value))).limit(1);
          if (taken || seenFed.has(fed.value)) {
            res('error', `Federation ID "${fed.value}" is already used.`);
            continue;
          }
          seenFed.add(fed.value);
        }
        const asAdmin = /^(yes|y|true|1|admin)$/i.test(get('admin'));
        const user = await db.transaction(async (tx) => {
          const [u] = await tx
            .insert(users)
            .values({
              tenantId: t.id,
              email,
              givenName: get('first_name').slice(0, 100) || null,
              familyName: get('last_name').slice(0, 100) || null,
              federationId: fed.value,
              status: 'invited',
            })
            .returning();
          if (asAdmin) await tx.insert(tenantAdmins).values({ tenantId: t.id, userId: u!.id, role: 'admin' });
          for (const gid of gids) await tx.insert(groupMembers).values({ groupId: gid, userId: u!.id }).onConflictDoNothing();
          return u!;
        });
        const extra = `${asAdmin ? ' Admin.' : ''}${gids.length ? ` Groups: ${wanted.filter((w) => !missing.includes(w)).join(', ')}.` : ''}${groupNote}`;
        if (sendInvites) {
          const r = await sendInvite(deps, req, { tenant: t, user, invitedBy: req.auth!.user.id, asAdmin });
          if (r.manualLink) {
            emailFailed++;
            res('created', `Invite not emailed${r.emailError ? ` (${r.emailError})` : ''}; use “Resend invite” on their page.${extra}`);
          } else {
            emailed++;
            res('invited', `Invite emailed.${extra}`);
          }
        } else res('created', `No invite sent yet; use “Resend invite” on their page.${extra}`);
      }

      const count = (s: Result['status']) => results.filter((r) => r.status === s).length;
      await audit(db, req, {
        event: 'users.imported',
        tenantId: t.id,
        actorUserId: req.auth!.user.id,
        metadata: { rows: data.length, created: count('invited') + count('created'), updated: count('updated'), skipped: count('skipped'), errors: count('error'), emailed, emailFailed },
      });
      const summary = html`${count('invited') + count('created')} created (${emailed} emailed${emailFailed ? `, ${emailFailed} not emailed` : ''}) · ${count('updated')} updated · ${count('skipped')} skipped · ${count('error')} errors`;
      return formPage(req, reply, { results, summary });
    },
  );
}
