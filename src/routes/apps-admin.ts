import { randomBytes } from 'node:crypto';
import { and, asc, desc, eq, sql } from 'drizzle-orm';
import type { FastifyInstance, FastifyReply, FastifyRequest } from 'fastify';
import { audit, type AuditEvent } from '../audit.js';
import { tenantIssuer, type Config } from '../config.js';
import { CATEGORIES, CONNECTORS, connectorById, troubleFor, type AuthMethod, type Connector, type SamlNameIdSource, type SamlSettings } from '../connectors/index.js';
import type { Kek } from '../crypto/kek.js';
import type { Db } from '../db/client.js';
import { appAssignments, applications, auditLogs, groups, oidcClients, samlServiceProviders, users } from '../db/schema.js';
import { relTime } from './org-admin.js';
import { appIconUrl } from './branding.js';
import { loadSamlKey } from '../saml/keys.js';
import { NAMEID, normalizeCert, parseSpMetadata, SamlError } from '../saml/protocol.js';
import { samlUrls, USER_FIELD_LABELS, USER_FIELDS } from '../saml/routes.js';
import { OIDC_ROUTES } from '../oidc/provider.js';
import { copyable, html, monogram, shell, type Raw } from '../views/html.js';
import { icon } from '../views/icons.js';
import { orgAdminNav } from '../views/nav.js';
import { guard, type AuthArea } from './auth-pages.js';

const isUuid = (s: string) => /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(s);
const newClientId = () => randomBytes(18).toString('base64url');
const newSecret = () => randomBytes(32).toString('base64url');
const TABS = ['quickstart', 'settings', 'credentials', 'users'] as const;
type Tab = (typeof TABS)[number];

type Form = Record<string, string | undefined> & { name?: string; redirectUris?: string; postLogoutRedirectUris?: string; initiateLoginUri?: string; authMethod?: string };

/** Exact-match URIs: absolute, no wildcards/fragments, https except localhost; native apps may use private schemes. */
function parseUris(text: string | undefined, field: string, required: boolean, native = false): { uris: string[]; error?: string } {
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
    const privateScheme = native && !['http:', 'https:'].includes(u.protocol) && u.protocol.slice(0, -1).includes('.');
    if (l.includes('*')) return { uris: [], error: `Wildcards aren't allowed: "${l}".` };
    if (u.hash) return { uris: [], error: `URLs can't contain a #fragment: "${l}".` };
    if (!privateScheme && u.protocol !== 'https:' && !(u.protocol === 'http:' && local)) {
      return { uris: [], error: native ? `Use https://, http://127.0.0.1, or a private scheme like com.example.app:/callback: "${l}".` : `Use https:// (http:// is only allowed for localhost): "${l}".` };
    }
  }
  return { uris: [...new Set(lines)] };
}

const NAMEID_SOURCES: Record<SamlNameIdSource, string> = { federation_id: 'Federation ID', email: 'Email', id: 'User ID', username: 'Username' };
const NAMEID_FORMATS: Record<string, string> = { [NAMEID.unspecified]: 'Unspecified', [NAMEID.email]: 'Email address', [NAMEID.persistent]: 'Persistent' };

type SamlData = SamlSettings & { spSigningCert: string | null; requireSignedRequests: boolean; signResponse: boolean };

/** Custom SAML app inputs → stored settings. Pasted SP metadata fills in anything left blank. */
function parseSamlCustom(v: Form): { data?: SamlData; error?: string } {
  let entityId = (v.spEntityId ?? '').trim();
  let acsUrl = (v.acsUrl ?? '').trim();
  let cert = (v.spSigningCert ?? '').trim();
  try {
    if ((v.metadata ?? '').trim()) {
      const m = parseSpMetadata(v.metadata!.trim());
      entityId ||= m.entityId;
      acsUrl ||= m.acsUrl ?? '';
      cert ||= m.certPem ?? '';
    }
  } catch (e) {
    return { error: e instanceof SamlError ? `SP metadata: ${e.message}` : 'SP metadata could not be read.' };
  }
  if (!entityId || entityId.length > 1024) return { error: 'Enter the SP Entity ID (Audience).' };
  try {
    const u = new URL(acsUrl);
    if (u.protocol !== 'https:' && !['localhost', '127.0.0.1'].includes(u.hostname)) return { error: 'ACS URL must use https://.' };
  } catch {
    return { error: 'Enter a valid ACS URL.' };
  }
  let spSigningCert: string | null = null;
  if (cert) {
    try {
      spSigningCert = normalizeCert(cert);
    } catch (e) {
      return { error: `SP certificate: ${e instanceof Error ? e.message : 'invalid'}` };
    }
  }
  const requireSignedRequests = v.requireSigned === 'on';
  if (requireSignedRequests && !spSigningCert) return { error: 'Add the SP signing certificate to require signed requests.' };
  const nameIdSource = (Object.keys(NAMEID_SOURCES) as SamlNameIdSource[]).find((k) => k === v.nameIdSource) ?? 'email';
  const nameIdFormat = Object.keys(NAMEID_FORMATS).find((k) => k === v.nameIdFormat) ?? NAMEID.unspecified;
  const attributes: Record<string, string> = {};
  for (const line of String(v.attributes ?? '').split('\n').map((l) => l.trim()).filter(Boolean)) {
    const m = /^([^=\s][^=]*?)\s*=\s*(\w+)$/.exec(line);
    if (!m || !(m[2]! in USER_FIELDS)) return { error: `Attribute "${line}": use Name = field, where field is one of ${Object.keys(USER_FIELDS).join(', ')}.` };
    attributes[m[1]!] = m[2]!;
  }
  if (Object.keys(attributes).length > 30) return { error: 'Too many attributes (max 30).' };
  const relayState = (v.relayState ?? '').trim().slice(0, 1024) || null;
  return { data: { spEntityId: entityId, acsUrl, nameIdSource, nameIdFormat, attributes, relayState, spSigningCert, requireSignedRequests, signResponse: v.signResponse !== 'off' } };
}

export function registerAppsAdmin(app: FastifyInstance, deps: { db: Db; kek: Kek; cfg: Config }, area: AuthArea) {
  const { db, kek, cfg } = deps;
  const orgAdmin = guard(area, (a) => a.isOrgAdmin);
  const enc = (appId: string, secret: string) => kek.encrypt(secret, `client:${appId}`);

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
          active: 'apps',
          menuLinks: [
            { href: `${base}/dashboard`, label: 'My apps', icon: 'logIn' },
            { href: `${base}/security`, label: 'Account security', icon: 'key' },
          ],
          body,
        }),
      );
  };

  const log = (req: FastifyRequest, event: AuditEvent, appId: string, metadata?: Record<string, unknown>) =>
    audit(db, req, { event, tenantId: req.tenant.id, actorUserId: req.auth!.user.id, targetType: 'application', targetId: appId, metadata });

  const typeLabel = (c: Connector) => (c.kind === 'integration' ? `${c.name} · ${c.protocol.toUpperCase()}` : c.name);

  // ── List ─────────────────────────────────────────────────────────
  app.get('/admin/apps', { preHandler: orgAdmin }, async (req, reply) => {
    const base = area.base(req.tenant);
    const rows = await db
      .select({
        id: applications.id,
        name: applications.name,
        connector: applications.connector,
        status: applications.status,
        logoUrl: applications.logoUrl,
        requireMfa: applications.requireMfa,
        clientId: oidcClients.clientId,
        entityId: samlServiceProviders.spEntityId,
        assigned: sql<number>`(select count(*)::int from app_assignments x where x.app_id = "applications"."id")`,
      })
      .from(applications)
      .leftJoin(oidcClients, eq(oidcClients.appId, applications.id))
      .leftJoin(samlServiceProviders, eq(samlServiceProviders.appId, applications.id))
      .where(eq(applications.tenantId, req.tenant.id))
      .orderBy(asc(applications.name));

    return send(
      req,
      reply,
      'Applications',
      html`<div class="page-head"><div><h1>Applications</h1><p>Apps your users sign in to with ${req.tenant.name}.</p></div>
        <a class="btn" href="${base}/admin/apps/new">${icon('plus', 16)} Create application</a></div>
      ${rows.length === 0
        ? html`<div class="card empty">${monogram('+', 'var(--accent)', 'lg')}<h2>No applications yet</h2>
            <p>Start from a prebuilt integration like Salesforce, or connect your own app.</p>
            <a class="btn" href="${base}/admin/apps/new">Browse the catalog</a></div>`
        : html`<div class="card" style="padding:8px 16px"><div class="table-wrap"><table>
            <thead><tr><th>Name</th><th>Type</th><th>Identifier</th><th>Users</th><th>Status</th></tr></thead>
            <tbody>${rows.map((r) => {
              const c = connectorById(r.connector);
              return html`<tr>
                <td><a class="cell-app" href="${base}/admin/apps/${r.id}">${appMark(r, c)}<strong>${r.name}</strong>${r.requireMfa ? html` <span class="badge accent" title="Two-step verification required">MFA</span>` : ''}</a></td>
                <td class="muted">${typeLabel(c)}</td>
                <td>${r.clientId ?? r.entityId ? html`<span class="chip">${r.clientId ?? r.entityId}</span>` : '—'}</td>
                <td>${r.assigned}</td>
                <td><span class="badge ${r.status === 'active' ? 'active' : 'disabled'}">${r.status}</span></td></tr>`;
            })}</tbody></table></div></div>`}`,
    );
  });

  // ── Catalog ──────────────────────────────────────────────────────
  app.get('/admin/apps/new', { preHandler: orgAdmin }, async (req, reply) => {
    const base = area.base(req.tenant);
    const integrations = CONNECTORS.filter((c) => c.kind === 'integration' && c.available);
    const card = (c: Connector) =>
      html`<a class="tile" data-card data-proto="${c.protocol}" data-name="${`${c.name} ${c.tagline} ${c.category ?? ''}`.toLowerCase()}" href="${base}/admin/apps/new/${c.id}" style="padding-right:76px">
        ${monogram(c.mono, c.color)}<div style="min-width:0"><div class="t-name">${c.name}</div><div class="t-sub">${c.tagline}</div></div>
        <span class="soon badge ${c.protocol === 'saml' ? 'saml' : 'accent'}">${c.protocol.toUpperCase()}</span></a>`;
    const typeCard = (c: Connector) =>
      html`<a class="tile type-card" data-card data-proto="${c.protocol}" data-name="${`${c.name} ${c.tagline} ${c.examples ?? ''}`.toLowerCase()}" href="${base}/admin/apps/new/${c.id}">
        <span class="mono-tile lg neutral">${icon(c.icon ?? 'apps', 26)}</span>
        <div class="t-name">${c.name}</div><div class="t-sub">${c.tagline}</div>
        ${c.examples ? html`<div class="t-ex">e.g. ${c.examples}</div>` : ''}
        <span class="badge ${c.protocol === 'saml' ? 'saml' : 'accent'}" style="margin-top:10px">${c.protocol.toUpperCase()}</span></a>`;
    const counts = { all: integrations.length, oidc: integrations.filter((c) => c.protocol === 'oidc').length, saml: integrations.filter((c) => c.protocol === 'saml').length };
    return send(
      req,
      reply,
      'Create application',
      html`<a class="back" href="${base}/admin/apps">${icon('arrowLeft', 16)} Back to applications</a>
      <div class="page-head"><div><h1>Create application</h1><p>Pick one of ${counts.all} prebuilt integrations, or describe your own app.</p></div>
        <a class="btn secondary" href="/docs" target="_blank" rel="noopener">${icon('book', 16)} Integration guides</a></div>
      <div class="catalog-bar">
        <div class="search">${icon('search', 18)}<input type="search" placeholder="Search integrations" data-catalog-search aria-label="Search integrations"></div>
        <div class="chips" role="group" aria-label="Protocol">
          <button type="button" class="chip-btn active" data-proto-filter="">All</button>
          <button type="button" class="chip-btn" data-proto-filter="oidc">OIDC <span class="subtle">${counts.oidc}</span></button>
          <button type="button" class="chip-btn" data-proto-filter="saml">SAML <span class="subtle">${counts.saml}</span></button>
        </div>
      </div>
      ${CATEGORIES.map((cat) => {
        const list = integrations.filter((c) => c.category === cat);
        return list.length ? html`<section data-section><div class="section-title">${cat}</div><div class="grid grid-3">${list.map(card)}</div></section>` : '';
      })}
      <section data-section><div class="section-title">Build your own</div>
        <div class="grid grid-4">${CONNECTORS.filter((c) => c.kind === 'custom').map(typeCard)}</div></section>
      <div class="card empty" data-empty hidden><h2>No matches</h2><p>Try another name, or use a <a href="${base}/admin/apps/new/saml-custom">SAML 2.0</a> or <a href="${base}/admin/apps/new/oidc-web">OIDC</a> app.</p></div>`,
    );
  });

  // ── Create form per connector ────────────────────────────────────
  function createForm(req: FastifyRequest, reply: FastifyReply, c: Connector, v: Form = {}, error?: string) {
    const base = area.base(req.tenant);
    return send(
      req,
      reply,
      `New ${c.name}`,
      html`<a class="back" href="${base}/admin/apps/new">${icon('arrowLeft', 16)} Back to catalog</a>
      <div class="app-head">${monogram(c.mono, c.color, 'lg')}<div><h1>${c.kind === 'integration' ? `Connect ${c.name}` : `New ${c.protocol === 'saml' ? c.name : c.name.toLowerCase()}`}</h1>
        <div class="meta">${c.tagline}</div></div></div>
      <div class="card" style="max-width:760px">
        ${error ? html`<div class="err" role="alert">${error}</div>` : ''}
        <form method="post" action="${base}/admin/apps/new/${c.id}">
          <input type="hidden" name="_csrf" value="${reply.generateCsrf()}">
          <label for="name">Application name</label>
          <input id="name" name="name" required maxlength="100" value="${v.name ?? c.name}">
          <div class="hint">Users see this name on their dashboard.</div>
          ${connectorInputs(c, v)}
          <div class="actions"><button type="submit">Create application</button>
            <a class="btn secondary" href="${base}/admin/apps/new">Cancel</a></div>
        </form>
      </div>`,
      error ? 400 : 200,
    );
  }

  const samlInputs = (v: Form) => {
    const sel = (name: string, opts: Record<string, string>, cur: string | undefined, dflt: string) =>
      html`<select id="${name}" name="${name}">${Object.entries(opts).map(([k, label]) => html`<option value="${k}" ${(cur ?? dflt) === k ? 'selected' : ''}>${label}</option>`)}</select>`;
    return html`
      <details class="disclosure" ${v.metadata ? 'open' : ''}><summary>Have SP metadata? Paste it to fill these in</summary>
        <textarea id="metadata" name="metadata" rows="5" placeholder="&lt;md:EntityDescriptor …">${v.metadata ?? ''}</textarea>
        <div class="hint">Entity ID, ACS URL and signing certificate are read from it; fields you fill in below win.</div></details>
      <label for="spEntityId">SP Entity ID (Audience)</label>
      <input id="spEntityId" name="spEntityId" maxlength="1024" value="${v.spEntityId ?? ''}" placeholder="https://app.example.com/saml/metadata">
      <label for="acsUrl">ACS URL</label>
      <input id="acsUrl" name="acsUrl" maxlength="2000" value="${v.acsUrl ?? ''}" placeholder="https://app.example.com/saml/acs">
      <div class="hint">Where Gatekeep posts the SAML response. Requests asking for any other ACS URL are rejected.</div>
      <div class="grid grid-2" style="gap:12px">
        <div><label for="nameIdSource">NameID value</label>${sel('nameIdSource', NAMEID_SOURCES, v.nameIdSource, 'email')}</div>
        <div><label for="nameIdFormat">NameID format</label>${sel('nameIdFormat', NAMEID_FORMATS, v.nameIdFormat, NAMEID.email)}</div>
      </div>
      <label for="attributes">Attributes <span class="subtle">(optional)</span></label>
      <textarea id="attributes" name="attributes" rows="3" placeholder="email = email&#10;firstName = givenName">${v.attributes ?? ''}</textarea>
      <div class="hint">One per line: <code>AttributeName = field</code>. Fields: ${Object.entries(USER_FIELD_LABELS).map(([k, l], i) => html`${i ? ', ' : ''}<code>${k}</code> (${l})`)}.</div>
      <label for="relayState">Default RelayState <span class="subtle">(optional)</span></label>
      <input id="relayState" name="relayState" maxlength="1024" value="${v.relayState ?? ''}" placeholder="Where the app lands after IdP-initiated sign-in">
      <label for="signResponse">Signing</label>
      ${sel('signResponse', { on: 'Sign response and assertion (recommended)', off: 'Sign assertion only' }, v.signResponse, 'on')}
      <details class="disclosure" ${v.spSigningCert ? 'open' : ''}><summary>Signed AuthnRequests (optional)</summary>
        <label for="spSigningCert">SP signing certificate</label>
        <textarea id="spSigningCert" name="spSigningCert" rows="4" placeholder="-----BEGIN CERTIFICATE-----">${v.spSigningCert ?? ''}</textarea>
        <label class="check"><input type="checkbox" name="requireSigned" ${v.requireSigned === 'on' ? 'checked' : ''}> Reject unsigned AuthnRequests</label></details>`;
  };

  const connectorInputs = (c: Connector, v: Form, opts: { showAuthMethod?: boolean } = {}) =>
    c.protocol === 'saml' && !c.fields
      ? samlInputs(v)
      : c.fields
      ? html`${c.fields.map(
          (f) => html`<label for="${f.name}">${f.label}</label>
            <input id="${f.name}" name="${f.name}" required value="${v[f.name] ?? f.default ?? ''}" placeholder="${f.placeholder ?? ''}">
            ${f.hint ? html`<div class="hint">${f.hint}</div>` : ''}`,
        )}`
      : html`<label for="redirectUris">Allowed callback URLs</label>
        <textarea id="redirectUris" name="redirectUris" rows="3" required placeholder="${c.applicationType === 'native' ? 'com.example.app:/callback' : 'https://app.example.com/callback'}">${v.redirectUris ?? ''}</textarea>
        <div class="hint">One per line. Must exactly match the redirect_uri your app sends.</div>
        <label for="postLogoutRedirectUris">Allowed sign-out URLs <span class="subtle">(optional)</span></label>
        <textarea id="postLogoutRedirectUris" name="postLogoutRedirectUris" rows="2">${v.postLogoutRedirectUris ?? ''}</textarea>
        <label for="initiateLoginUri">Application login URL <span class="subtle">(optional)</span></label>
        <input id="initiateLoginUri" name="initiateLoginUri" maxlength="2000" value="${v.initiateLoginUri ?? ''}" placeholder="https://app.example.com/login">
        <div class="hint">Where the dashboard tile sends users; your app then starts sign-in with Gatekeep.</div>
        ${c.authMethod !== 'none' && opts.showAuthMethod !== false
          ? html`<label for="authMethod">Token endpoint authentication</label>
            <select id="authMethod" name="authMethod">
              ${(['client_secret_basic', 'client_secret_post'] as const).map(
                (m) => html`<option value="${m}" ${(v.authMethod ?? c.authMethod) === m ? 'selected' : ''}>${m === 'client_secret_basic' ? 'Basic (secret in Authorization header)' : 'Post (secret in request body)'}</option>`,
              )}</select>`
          : ''}`;

  /** Validates connector/custom inputs into stored values. */
  function parse(c: Connector, body: Form | undefined) {
    const v: Form = { ...(body ?? {}) };
    for (const k of Object.keys(v)) v[k] = String(v[k] ?? '');
    v.name = String(v.name ?? '').trim().slice(0, 100);
    if (!v.name) return { v, error: 'Enter an application name.' };
    if (c.protocol === 'saml') {
      if (c.fields && c.samlDerive) {
        const config: Record<string, string> = {};
        for (const f of c.fields) {
          const r = f.parse(String(v[f.name] ?? f.default ?? ''));
          if ('error' in r) return { v, error: r.error };
          config[f.name] = r.value;
        }
        const d = c.samlDerive(config);
        return { v, saml: { name: v.name, config, s: { ...d, spSigningCert: null, requireSignedRequests: false, signResponse: true } as SamlData } };
      }
      const r = parseSamlCustom(v);
      if (!r.data) return { v, error: r.error };
      return { v, saml: { name: v.name, config: {}, s: r.data } };
    }
    if (c.fields && c.derive) {
      const config: Record<string, string> = {};
      for (const f of c.fields) {
        const r = f.parse(String(v[f.name] ?? f.default ?? ''));
        if ('error' in r) return { v, error: r.error };
        config[f.name] = r.value;
      }
      const d = c.derive(config);
      return { v, data: { name: v.name, config, redirectUris: d.redirectUris, postLogoutRedirectUris: [] as string[], initiateLoginUri: d.initiateLoginUri, authMethod: c.authMethod } };
    }
    const native = c.applicationType === 'native';
    const r = parseUris(v.redirectUris, 'callback URL', true, native);
    if (r.error) return { v, error: r.error };
    const p = parseUris(v.postLogoutRedirectUris, 'sign-out URL', false, native);
    if (p.error) return { v, error: p.error };
    const i = parseUris(v.initiateLoginUri, 'login URL', false);
    if (i.error) return { v, error: i.error };
    const authMethod: AuthMethod = c.authMethod === 'none' ? 'none' : v.authMethod === 'client_secret_post' ? 'client_secret_post' : 'client_secret_basic';
    return { v, data: { name: v.name, config: {}, redirectUris: r.uris, postLogoutRedirectUris: p.uris, initiateLoginUri: i.uris[0] ?? null, authMethod } };
  }

  app.get<{ Params: { connector: string } }>('/admin/apps/new/:connector', { preHandler: orgAdmin }, async (req, reply) => {
    const c = CONNECTORS.find((x) => x.id === req.params.connector && x.available);
    if (!c) return reply.redirect(`${area.base(req.tenant)}/admin/apps/new`);
    return createForm(req, reply, c);
  });

  app.post<{ Params: { connector: string }; Body: Form }>(
    '/admin/apps/new/:connector',
    { preHandler: orgAdmin, preValidation: app.csrfProtection },
    async (req, reply) => {
      const c = CONNECTORS.find((x) => x.id === req.params.connector && x.available);
      if (!c) return reply.code(404).send();
      const f = parse(c, req.body);
      if (f.saml) {
        const { name, config, s: sp } = f.saml;
        if (await entityIdTaken(req.tenant.id, sp.spEntityId)) return createForm(req, reply, c, f.v, `Another app already uses SP Entity ID "${sp.spEntityId}".`);
        const appRow = await db.transaction(async (tx) => {
          const [a] = await tx.insert(applications).values({ tenantId: req.tenant.id, name, protocol: 'saml', connector: c.id, connectorConfig: config }).returning();
          await tx.insert(samlServiceProviders).values({ appId: a!.id, tenantId: req.tenant.id, ...samlRow(sp) });
          return a!;
        });
        await log(req, 'app.created', appRow.id, { connector: c.id, name, protocol: 'saml' });
        return detail(req, reply, appRow.id, 'quickstart', { notice: html`${icon('check', 16)} <strong>${name}</strong> created. Follow the quickstart below.` });
      }
      if (!f.data) return createForm(req, reply, c, f.v, f.error);
      const d = f.data;
      const secret = d.authMethod === 'none' ? null : newSecret();
      const appRow = await db.transaction(async (tx) => {
        const [a] = await tx
          .insert(applications)
          .values({ tenantId: req.tenant.id, name: d.name, protocol: 'oidc', connector: c.id, connectorConfig: d.config })
          .returning();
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
      await log(req, 'app.created', appRow.id, { connector: c.id, name: d.name });
      return detail(req, reply, appRow.id, 'quickstart', { secret, notice: html`${icon('check', 16)} <strong>${d.name}</strong> created. Follow the quickstart below.` });
    },
  );

  const samlRow = (sp: SamlData) => ({
    spEntityId: sp.spEntityId,
    acsUrl: sp.acsUrl,
    nameIdSource: sp.nameIdSource,
    nameIdFormat: sp.nameIdFormat,
    attributeMappings: sp.attributes,
    defaultRelayState: sp.relayState ?? null,
    spSigningCert: sp.spSigningCert,
    requireSignedRequests: sp.requireSignedRequests,
    signResponse: sp.signResponse,
    signAssertion: true,
  });

  const entityIdTaken = async (tenantId: string, entityId: string, exceptAppId?: string) => {
    const rows = await db
      .select({ appId: samlServiceProviders.appId })
      .from(samlServiceProviders)
      .where(and(eq(samlServiceProviders.tenantId, tenantId), eq(samlServiceProviders.spEntityId, entityId)));
    return rows.some((r) => r.appId !== exceptAppId);
  };

  // ── Detail (tabs) ────────────────────────────────────────────────
  async function loadAny(req: FastifyRequest, id: string) {
    if (!isUuid(id)) return null;
    const [row] = await db
      .select({ a: applications, c: oidcClients, s: samlServiceProviders })
      .from(applications)
      .leftJoin(oidcClients, eq(oidcClients.appId, applications.id))
      .leftJoin(samlServiceProviders, eq(samlServiceProviders.appId, applications.id))
      .where(and(eq(applications.id, id), eq(applications.tenantId, req.tenant.id)))
      .limit(1);
    if (!row || (!row.c && !row.s)) return null;
    return row;
  }
  /** OIDC-only actions (secret rotation, OIDC settings). */
  async function load(req: FastifyRequest, id: string) {
    const row = await loadAny(req, id);
    return row?.c ? { a: row.a, c: row.c } : null;
  }

  const appMark = (a: { logoUrl: string | null }, conn: Connector, size: 'md' | 'lg' = 'md') => {
    const url = appIconUrl(a.logoUrl);
    return url ? html`<img class="app-icon ${size}" src="${url}" alt="">` : monogram(conn.mono, conn.color, size);
  };
  const policyCard = (a: { requireMfa: boolean; name: string }, appBase: string, csrf: string) => html`
    <div class="card"><div class="card-head"><div><h2>Sign-in policy</h2><p class="muted" style="margin:0">Extra rules for ${a.name}, on top of the organization's MFA policy.</p></div></div>
      <form method="post" action="${appBase}/policy">
        <input type="hidden" name="_csrf" value="${csrf}">
        <label class="check"><input type="checkbox" name="requireMfa" value="1" ${a.requireMfa ? 'checked' : ''}>
          <span><strong>Require two-step verification for this app</strong><span class="hint" style="display:block;margin:2px 0 0">People who signed in with only a password are asked for their authenticator code before entering ${a.name}. People without an authenticator are asked to set one up.</span></span></label>
        <div class="actions" style="margin-top:8px"><button class="secondary" type="submit">Save policy</button></div>
      </form></div>`;

  const iconCard = (a: { id: string; logoUrl: string | null; name: string }, conn: Connector, appBase: string, csrf: string) => html`
    <div class="card"><div class="card-head"><div><h2>App icon</h2><p class="muted" style="margin:0">Shown on users' dashboard tiles. Without one, ${a.name} uses ${conn.kind === 'integration' ? `the ${conn.name} initials` : 'its initials'}.</p></div></div>
      <div class="logo-row">${appMark(a, conn, 'lg')}
        <form method="post" action="${appBase}/icon" enctype="multipart/form-data" class="icon-form">
          <input type="hidden" name="_csrf" value="${csrf}">
          <input name="icon" type="file" accept="image/png,image/jpeg,image/webp,image/gif" required aria-label="Icon image" data-max-bytes="1048576">
          <button class="secondary" type="submit">${icon('image', 16)} Upload</button></form>
        ${appIconUrl(a.logoUrl) ? html`<form method="post" action="${appBase}/icon" class="inline"><input type="hidden" name="_csrf" value="${csrf}"><input type="hidden" name="remove" value="1"><button class="secondary sm" type="submit">Remove</button></form>` : ''}
      </div><div class="hint">Square PNG, JPEG, WebP or GIF, up to 1 MB.</div></div>`;

  /** Setup checklist from real data: created → users assigned → first successful sign-in. */
  async function setupPanel(req: FastifyRequest, a: { id: string; name: string }, conn: Connector, appBase: string): Promise<Raw> {
    const [{ n } = { n: 0 }] = await db.select({ n: sql<number>`count(*)::int` }).from(appAssignments).where(eq(appAssignments.appId, a.id));
    const [last] = await db
      .select({ at: auditLogs.createdAt })
      .from(auditLogs)
      .where(and(eq(auditLogs.tenantId, req.tenant.id), eq(auditLogs.event, 'app.sso'), eq(auditLogs.targetId, a.id)))
      .orderBy(desc(auditLogs.createdAt))
      .limit(1);
    const vendor = conn.kind === 'integration' ? conn.name.replace(/ \(.*\)$/, '') : 'your app';
    const item = (done: boolean, title: string, sub: Raw | string) =>
      html`<li class="${done ? 'done' : ''}"><span class="ck">${done ? icon('check', 14) : ''}</span><div><strong>${title}</strong><div class="hint" style="margin:0">${sub}</div></div></li>`;
    return html`<div class="card setup">
      <div class="card-head"><div><h2>Setup progress</h2><p class="muted" style="margin:0">Part 1 happens here in Gatekeep, part 2 in ${vendor}.</p></div>
        <a class="btn secondary sm" href="/docs/apps/${conn.id}" target="_blank" rel="noopener">${icon('book', 16)} Full guide</a></div>
      <ol class="checklist">
        ${item(true, 'Created in Gatekeep', 'Settings and credentials are ready.')}
        ${item(Boolean(last), `Configured in ${vendor}`, last ? 'Confirmed by a successful sign-in.' : 'Follow the steps below.')}
        ${item(n > 0, 'Users assigned', n > 0 ? `${n} ${n === 1 ? 'person' : 'people'} can sign in.` : html`<a href="${appBase}?tab=users">Assign people</a> who should see this app.`)}
        ${item(Boolean(last), 'First sign-in', last ? html`Last successful sign-in ${relTime(last.at)}.` : 'Use “Try it” at the end of the steps.')}
      </ol></div>`;
  }

  const troubleCard = (conn: Connector) =>
    html`<div class="card"><div class="card-head"><div><h2>Troubleshooting</h2><p class="muted" style="margin:0">Common problems and how to fix them.</p></div></div>
      ${troubleFor(conn).map((t) => html`<details class="trouble"><summary>${t.problem}</summary><div class="trouble-fix">${t.fix}</div></details>`)}</div>`;

  async function usersTab(req: FastifyRequest, a: { id: string; name: string }, csrf: string, post: (path: string, label: Raw | string, cls?: string, extra?: Raw, confirm?: string) => Raw): Promise<Raw> {
    const base = area.base(req.tenant);
    const appBase = `${base}/admin/apps/${a.id}`;
    let body: Raw;
      const assigned = await db
        .select({ id: appAssignments.id, userId: users.id, email: users.email, givenName: users.givenName, familyName: users.familyName, status: users.status })
        .from(appAssignments)
        .innerJoin(users, eq(users.id, appAssignments.userId))
        .where(eq(appAssignments.appId, a.id))
        .orderBy(asc(users.email));
      const ids = new Set(assigned.map((x) => x.userId));
      const candidates = (await db.select({ id: users.id, email: users.email }).from(users).where(eq(users.tenantId, req.tenant.id)).orderBy(asc(users.email))).filter((u) => !ids.has(u.id));
      const groupRows = await db
        .select({
          id: appAssignments.id,
          groupId: groups.id,
          name: groups.name,
          members: sql<number>`(select count(*)::int from group_members m where m.group_id = ${groups.id})`,
        })
        .from(appAssignments)
        .innerJoin(groups, eq(groups.id, appAssignments.groupId))
        .where(eq(appAssignments.appId, a.id))
        .orderBy(asc(groups.name));
      const gids = new Set(groupRows.map((g) => g.groupId));
      const groupCandidates = (await db.select({ id: groups.id, name: groups.name }).from(groups).where(eq(groups.tenantId, req.tenant.id)).orderBy(asc(groups.name))).filter((g) => !gids.has(g.id));
      body = html`<div class="card">
        <div class="card-head"><div><h2>Groups</h2><p class="muted" style="margin:0">Everyone in these groups can sign in to ${a.name}, including people added later.</p></div>
          <a class="btn secondary sm" href="${base}/admin/groups">Manage groups</a></div>
        ${groupCandidates.length
          ? html`<form method="post" action="${appBase}/assign" class="create-row" style="margin-bottom:16px">
              <input type="hidden" name="_csrf" value="${csrf}">
              <select name="groupId" required style="flex:1;min-width:240px" aria-label="Group to assign">${groupCandidates.map((g) => html`<option value="${g.id}">${g.name}</option>`)}</select>
              <button type="submit">${icon('plus', 16)} Assign group</button></form>`
          : html`<p class="hint">${groupRows.length ? 'Every group is assigned.' : html`No groups yet. <a href="${base}/admin/groups">Create a group</a> to give a whole team access at once.`}</p>`}
        ${groupRows.length
          ? html`<div class="table-wrap"><table><thead><tr><th>Group</th><th>Members</th><th></th></tr></thead><tbody>
              ${groupRows.map(
                (g) => html`<tr><td><a href="${base}/admin/groups/${g.groupId}"><strong>${g.name}</strong></a></td><td>${g.members}</td>
                  <td style="text-align:right">${post(`unassign/${g.id}`, 'Remove', 'secondary sm')}</td></tr>`,
              )}</tbody></table></div>`
          : ''}
      </div>
      <div class="card">
        <div class="card-head"><div><h2>Individual users</h2><p class="muted" style="margin:0">People assigned directly, in addition to the groups above.</p></div></div>
        ${candidates.length
          ? html`<form method="post" action="${appBase}/assign" class="create-row" style="margin-bottom:16px">
              <input type="hidden" name="_csrf" value="${csrf}">
              <select name="userId" required style="flex:1;min-width:240px" aria-label="User to assign">${candidates.map((u) => html`<option value="${u.id}">${u.email}</option>`)}</select>
              <button type="submit">${icon('plus', 16)} Assign user</button></form>`
          : html`<p class="hint">Everyone in the organization is assigned.</p>`}
        ${assigned.length === 0
          ? html`<div class="empty"><p>Nobody is assigned directly.</p></div>`
          : html`<div class="table-wrap"><table><thead><tr><th>User</th><th>Status</th><th></th></tr></thead><tbody>
              ${assigned.map(
                (x) => html`<tr><td><a href="${base}/admin/users/${x.userId}">${x.email}</a>${x.givenName || x.familyName ? html`<div class="hint" style="margin:0">${[x.givenName, x.familyName].filter(Boolean).join(' ')}</div>` : ''}</td>
                  <td><span class="badge ${x.status}">${x.status}</span></td>
                  <td style="text-align:right">${post(`unassign/${x.id}`, 'Remove', 'secondary sm')}</td></tr>`,
              )}</tbody></table></div>`}
      </div>`;
    return body;
  }

  const dangerZone = (a: { status: string; name: string }, post: (path: string, label: Raw | string, cls?: string, extra?: Raw, confirm?: string) => Raw) => html`
        <div class="card" style="border-color:color-mix(in srgb,var(--danger) 35%,var(--border))">
          <h2>Danger zone</h2>
          <div class="row" style="margin:12px 0 0"><div><strong>${a.status === 'active' ? 'Disable' : 'Enable'} application</strong>
            <div class="hint" style="margin:0">${a.status === 'active' ? 'Blocks new sign-ins and hides the tile; settings are kept.' : 'Allow sign-ins again.'}</div></div>
            ${post('status', a.status === 'active' ? 'Disable' : 'Enable', a.status === 'active' ? 'danger' : 'secondary', html`<input type="hidden" name="status" value="${a.status === 'active' ? 'disabled' : 'active'}">`)}</div>
          <div class="row" style="margin:16px 0 0"><div><strong>Delete application</strong>
            <div class="hint" style="margin:0">Removes its credentials and assignments permanently.</div></div>
            ${post('delete', 'Delete', 'danger', html``, `Delete ${a.name}? Users will no longer be able to sign in to it.`)}</div>
        </div>`;

  const postFor = (appBase: string, csrf: string) => (path: string, label: Raw | string, cls = 'secondary', extra: Raw = html``, confirm?: string) =>
    html`<form method="post" action="${appBase}/${path}" class="inline" ${confirm ? html`data-confirm="${confirm}"` : ''}>
      <input type="hidden" name="_csrf" value="${csrf}">${extra}<button class="${cls}" type="submit">${label}</button></form>`;

  const tabNames: Record<Tab, string> = { quickstart: 'Quickstart', settings: 'Settings', credentials: 'Credentials', users: 'Users' };

  async function samlDetail(
    req: FastifyRequest,
    reply: FastifyReply,
    row: { a: typeof applications.$inferSelect; s: typeof samlServiceProviders.$inferSelect },
    tab: Tab,
    o: { notice?: Raw; error?: string; form?: Form } = {},
  ) {
    const { a, s: sp } = row;
    const conn = connectorById(a.connector);
    const base = area.base(req.tenant);
    const appBase = `${base}/admin/apps/${a.id}`;
    const csrf = reply.generateCsrf();
    const post = postFor(appBase, csrf);
    const urls = samlUrls(cfg, req.tenant.slug, a.id);
    const key = await loadSamlKey(db, kek, req.tenant);
    const settings: SamlSettings = { spEntityId: sp.spEntityId, acsUrl: sp.acsUrl, nameIdSource: sp.nameIdSource, nameIdFormat: sp.nameIdFormat, attributes: sp.attributeMappings, relayState: sp.defaultRelayState };
    const links = { users: `${appBase}?tab=users`, settings: `${appBase}?tab=settings`, signOn: `${appBase}?tab=credentials` };

    let body: Raw;
    if (tab === 'quickstart') {
      const qs = conn.samlQuickstart ?? connectorById('saml-custom').samlQuickstart!;
      body = html`${await setupPanel(req, a, conn, appBase)}
        <div class="card"><h2 style="margin-bottom:16px">${conn.kind === 'integration' ? `In ${conn.name.replace(/ \(.*\)$/, '')}` : 'In your app'}</h2>
          ${qs({ appName: a.name, idp: urls, certPem: key.certPem, fingerprint: key.fingerprint, sp: settings, cfg: a.connectorConfig, links })}</div>
        ${troubleCard(conn)}`;
    } else if (tab === 'credentials') {
      body = html`<div class="card">
          <div class="card-head"><div><h2>Identity provider details</h2><p class="muted" style="margin:0">Give these to ${a.name}. Most apps accept the metadata URL.</p></div>
            <a class="btn secondary sm" href="${urls.metadata}?download=1">${icon('book', 16)} Download metadata</a></div>
          <dl>
            <dt>Metadata URL</dt><dd>${copyable(urls.metadata)}</dd>
            <dt>Issuer / IdP Entity ID</dt><dd>${copyable(urls.entityId)}</dd>
            <dt>Single sign-on URL</dt><dd>${copyable(urls.sso)} <div class="hint" style="margin:4px 0 0">HTTP-Redirect and HTTP-POST bindings</div></dd>
            <dt>IdP-initiated URL</dt><dd>${copyable(urls.init)}</dd>
            <dt>Signature</dt><dd>RSA-SHA256, exclusive C14N</dd>
            <dt>Certificate expires</dt><dd>${key.notAfter.toISOString().slice(0, 10)}</dd>
          </dl></div>
        <div class="card"><div class="card-head"><div><h2>Signing certificate</h2><p class="muted" style="margin:0">Shared by all SAML apps in ${req.tenant.name}.</p></div>
            <a class="btn secondary sm" href="${urls.certificate}">${icon('key', 16)} Download .crt</a></div>
          <div class="codeblock"><button type="button" class="copy" data-copy="${key.certPem}" title="Copy" aria-label="Copy certificate">${icon('copy', 16)}</button>${key.certPem}</div></div>`;
    } else if (tab === 'users') {
      body = await usersTab(req, a, csrf, post);
    } else {
      const form: Form = o.form ?? {
        name: a.name,
        ...a.connectorConfig,
        spEntityId: sp.spEntityId,
        acsUrl: sp.acsUrl,
        nameIdSource: sp.nameIdSource,
        nameIdFormat: sp.nameIdFormat,
        attributes: Object.entries(sp.attributeMappings).map(([k, v]) => `${k} = ${v}`).join('\n'),
        relayState: sp.defaultRelayState ?? '',
        signResponse: sp.signResponse ? 'on' : 'off',
        spSigningCert: sp.spSigningCert ?? '',
        requireSigned: sp.requireSignedRequests ? 'on' : '',
      };
      body = html`<div class="card">
          <h2>Settings</h2>
          <form method="post" action="${appBase}" style="max-width:720px">
            <input type="hidden" name="_csrf" value="${csrf}">
            <label for="name">Application name</label><input id="name" name="name" required maxlength="100" value="${form.name ?? ''}">
            ${connectorInputs(conn, form)}
            ${conn.fields
              ? html`<label class="label-txt">Derived from these settings</label>
                <dl><dt>SP Entity ID</dt><dd>${copyable(sp.spEntityId)}</dd><dt>ACS URL</dt><dd>${copyable(sp.acsUrl)}</dd>
                  <dt>NameID</dt><dd>${NAMEID_SOURCES[sp.nameIdSource]} <span class="muted">(${NAMEID_FORMATS[sp.nameIdFormat] ?? sp.nameIdFormat})</span></dd>
                  <dt>Attributes</dt><dd>${Object.keys(sp.attributeMappings).length ? html`${Object.entries(sp.attributeMappings).map(([k, v]) => html`<div><code>${k}</code> ← ${USER_FIELD_LABELS[v as keyof typeof USER_FIELD_LABELS] ?? v}</div>`)}` : '—'}</dd></dl>`
              : ''}
            <div class="actions"><button type="submit">Save changes</button></div>
          </form></div>
        ${policyCard(a, appBase, csrf)}
        ${iconCard(a, conn, appBase, csrf)}
        ${dangerZone(a, post)}`;
    }

    return send(
      req,
      reply,
      a.name,
      html`<a class="back" href="${base}/admin/apps">${icon('arrowLeft', 16)} Back to applications</a>
      <div class="app-head">${appMark(a, conn, 'lg')}<div><h1>${a.name}</h1>
        <div class="meta">${typeLabel(conn)} <span>•</span> Audience <span class="chip">${sp.spEntityId}</span>
          ${a.status === 'active' ? '' : html`<span class="badge disabled">Disabled</span>`}${a.requireMfa ? html`<span class="badge accent">${icon('shield', 12)} MFA required</span>` : ''}</div></div></div>
      <nav class="tabs">${TABS.map((t) => html`<a href="${appBase}?tab=${t}" class="${t === tab ? 'active' : ''}">${t === 'credentials' ? 'Sign-on' : tabNames[t]}</a>`)}</nav>
      ${o.notice ? html`<div class="ok" role="status">${o.notice}</div>` : ''}
      ${o.error ? html`<div class="err" role="alert">${o.error}</div>` : ''}
      ${body}`,
      o.error ? 400 : 200,
    );
  }

  async function detail(
    req: FastifyRequest,
    reply: FastifyReply,
    id: string,
    tab: Tab,
    o: { secret?: string | null; notice?: Raw; error?: string; form?: Form } = {},
  ) {
    const any = await loadAny(req, id);
    if (!any) return send(req, reply, 'Not found', html`<div class="card empty"><h2>Application not found</h2></div>`, 404);
    if (any.s) return samlDetail(req, reply, { a: any.a, s: any.s }, tab, o);
    const { a, c } = { a: any.a, c: any.c! };
    const conn = connectorById(a.connector);
    const base = area.base(req.tenant);
    const appBase = `${base}/admin/apps/${a.id}`;
    const csrf = reply.generateCsrf();
    const issuer = tenantIssuer(cfg, req.tenant.slug);
    const endpoints = {
      discovery: `${issuer}/.well-known/openid-configuration`,
      authorization: `${issuer}${OIDC_ROUTES.authorization}`,
      token: `${issuer}${OIDC_ROUTES.token}`,
      userinfo: `${issuer}${OIDC_ROUTES.userinfo}`,
      jwks: `${issuer}${OIDC_ROUTES.jwks}`,
      endSession: `${issuer}${OIDC_ROUTES.end_session}`,
    };
    const publicClient = c.tokenEndpointAuthMethod === 'none';
    const post = (path: string, label: Raw | string, cls = 'secondary', extra: Raw = html``, confirm?: string) =>
      html`<form method="post" action="${appBase}/${path}" class="inline" ${confirm ? html`data-confirm="${confirm}"` : ''}>
        <input type="hidden" name="_csrf" value="${csrf}">${extra}<button class="${cls}" type="submit">${label}</button></form>`;

    let body: Raw;
    if (tab === 'quickstart') {
      body = conn.quickstart
        ? html`${await setupPanel(req, a, conn, appBase)}<div class="card"><h2 style="margin-bottom:16px">${conn.kind === 'integration' ? `In ${conn.name}` : 'In your app'}</h2>${conn.quickstart({
            appName: a.name,
            clientId: c.clientId,
            publicClient,
            issuer,
            endpoints,
            redirectUris: c.redirectUris,
            initiateLoginUri: c.initiateLoginUri,
            cfg: a.connectorConfig,
            links: { credentials: `${appBase}?tab=credentials`, users: `${appBase}?tab=users`, settings: `${appBase}?tab=settings` },
          })}</div>${troubleCard(conn)}`
        : html`<div class="card">No quickstart for this app type.</div>`;
    } else if (tab === 'credentials') {
      body = html`<div class="card">
          <div class="card-head"><div><h2>Client credentials</h2><p class="muted" style="margin:0">Your app uses these to talk to Gatekeep.</p></div></div>
          <dl>
            <dt>Client ID</dt><dd>${copyable(c.clientId)}</dd>
            <dt>Client secret</dt><dd>${publicClient ? html`<span class="muted">None: public client, PKCE required.</span>` : html`<span class="muted">••••••••••••••••  (hidden; shown once at creation or rotation)</span>`}</dd>
            <dt>Authentication method</dt><dd><code>${c.tokenEndpointAuthMethod}</code></dd>
          </dl>
          ${publicClient ? '' : html`<div class="actions">${post('rotate-secret', html`${icon('key', 16)} Rotate secret`, 'secondary', html``, 'Rotate the client secret? The current secret stops working immediately.')}</div>`}
        </div>
        <div class="card"><div class="card-head"><div><h2>Endpoints</h2><p class="muted" style="margin:0">Most libraries only need the discovery URL.</p></div></div>
          <dl>
            <dt>Issuer</dt><dd>${copyable(issuer)}</dd>
            <dt>Discovery</dt><dd>${copyable(endpoints.discovery)}</dd>
            <dt>Authorization</dt><dd>${copyable(endpoints.authorization)}</dd>
            <dt>Token</dt><dd>${copyable(endpoints.token)}</dd>
            <dt>User info</dt><dd>${copyable(endpoints.userinfo)}</dd>
            <dt>JWKS</dt><dd>${copyable(endpoints.jwks)}</dd>
            <dt>Sign-out</dt><dd>${copyable(endpoints.endSession)}</dd>
          </dl></div>`;
    } else if (tab === 'users') {
      body = await usersTab(req, a, csrf, post);
    } else {
      const form: Form = o.form ?? {
        name: a.name,
        ...a.connectorConfig,
        redirectUris: c.redirectUris.join('\n'),
        postLogoutRedirectUris: c.postLogoutRedirectUris.join('\n'),
        initiateLoginUri: c.initiateLoginUri ?? '',
        authMethod: c.tokenEndpointAuthMethod,
      };
      body = html`<div class="card">
          <h2>Settings</h2>
          <form method="post" action="${appBase}" style="max-width:720px">
            <input type="hidden" name="_csrf" value="${csrf}">
            <label for="name">Application name</label><input id="name" name="name" required maxlength="100" value="${form.name ?? ''}">
            ${connectorInputs(conn, form)}
            ${conn.fields
              ? html`<label class="label-txt">Derived from these settings</label>
                <dl><dt>Callback URL</dt><dd>${copyable(c.redirectUris[0] ?? '')}</dd>
                  <dt>Login URL (dashboard tile)</dt><dd>${c.initiateLoginUri ? copyable(c.initiateLoginUri) : '—'}</dd></dl>`
              : ''}
            <div class="actions"><button type="submit">Save changes</button></div>
          </form></div>
        ${policyCard(a, appBase, csrf)}
        ${iconCard(a, conn, appBase, csrf)}
        <div class="card" style="border-color:color-mix(in srgb,var(--danger) 35%,var(--border))">
          <h2>Danger zone</h2>
          <div class="row" style="margin:12px 0 0"><div><strong>${a.status === 'active' ? 'Disable' : 'Enable'} application</strong>
            <div class="hint" style="margin:0">${a.status === 'active' ? 'Blocks new sign-ins and hides the tile; settings are kept.' : 'Allow sign-ins again.'}</div></div>
            ${post('status', a.status === 'active' ? 'Disable' : 'Enable', a.status === 'active' ? 'danger' : 'secondary', html`<input type="hidden" name="status" value="${a.status === 'active' ? 'disabled' : 'active'}">`)}</div>
          <div class="row" style="margin:16px 0 0"><div><strong>Delete application</strong>
            <div class="hint" style="margin:0">Removes its credentials and assignments permanently.</div></div>
            ${post('delete', 'Delete', 'danger', html``, `Delete ${a.name}? Users will no longer be able to sign in to it.`)}</div>
        </div>`;
    }

    const tabNames: Record<Tab, string> = { quickstart: 'Quickstart', settings: 'Settings', credentials: 'Credentials', users: 'Users' };
    return send(
      req,
      reply,
      a.name,
      html`<a class="back" href="${base}/admin/apps">${icon('arrowLeft', 16)} Back to applications</a>
      <div class="app-head">${appMark(a, conn, 'lg')}<div><h1>${a.name}</h1>
        <div class="meta">${typeLabel(conn)} <span>•</span> Client ID <span class="chip">${c.clientId}</span>
          <button type="button" class="copy" data-copy="${c.clientId}" title="Copy client ID" aria-label="Copy client ID">${icon('copy', 16)}</button>
          ${a.status === 'active' ? '' : html`<span class="badge disabled">Disabled</span>`}${a.requireMfa ? html`<span class="badge accent">${icon('shield', 12)} MFA required</span>` : ''}</div></div></div>
      <nav class="tabs">${TABS.map((t) => html`<a href="${appBase}?tab=${t}" class="${t === tab ? 'active' : ''}">${tabNames[t]}</a>`)}</nav>
      ${o.notice ? html`<div class="ok" role="status">${o.notice}</div>` : ''}
      ${o.secret
        ? html`<div class="info" role="status" style="margin-bottom:16px">${icon('key', 18)}<div><strong>Client secret</strong>: copy it now; it won't be shown again.
            <div style="margin-top:6px">${copyable(o.secret)}</div></div></div>`
        : ''}
      ${o.error ? html`<div class="err" role="alert">${o.error}</div>` : ''}
      ${body}`,
      o.error ? 400 : 200,
    );
  }

  app.post<{ Params: { id: string }; Body: { requireMfa?: string } }>('/admin/apps/:id/policy', { preHandler: orgAdmin, preValidation: app.csrfProtection }, async (req, reply) => {
    const row = await loadAny(req, req.params.id);
    if (!row) return reply.code(404).send();
    const requireMfa = req.body?.requireMfa === '1';
    await db.update(applications).set({ requireMfa, updatedAt: new Date() }).where(eq(applications.id, row.a.id));
    await log(req, 'app.updated', row.a.id, { requireMfa });
    return detail(req, reply, row.a.id, 'settings', {
      notice: html`${icon('check', 16)} ${requireMfa ? html`Two-step verification is now required for <strong>${row.a.name}</strong>.` : 'Policy saved.'}`,
    });
  });

  const ICON_MSG: Record<string, { notice?: string; error?: string }> = {
    saved: { notice: 'App icon updated.' },
    removed: { notice: 'App icon removed.' },
    missing: { error: 'Choose an image to upload.' },
    toolarge: { error: 'That image is too large. Use one up to 1 MB.' },
    badtype: { error: 'Use a PNG, JPEG, WebP or GIF image.' },
  };
  app.get<{ Params: { id: string }; Querystring: { tab?: string; icon?: string } }>('/admin/apps/:id', { preHandler: orgAdmin }, (req, reply) => {
    const tab = (TABS as readonly string[]).includes(req.query.tab ?? '') ? (req.query.tab as Tab) : 'quickstart';
    const m = ICON_MSG[req.query.icon ?? ''];
    return detail(req, reply, req.params.id, tab, m ? { notice: m.notice ? html`${icon('check', 16)} ${m.notice}` : undefined, error: m.error } : {});
  });

  app.post<{ Params: { id: string }; Body: Form }>('/admin/apps/:id', { preHandler: orgAdmin, preValidation: app.csrfProtection }, async (req, reply) => {
    const any = await loadAny(req, req.params.id);
    if (!any) return reply.code(404).send();
    const conn = connectorById(any.a.connector);
    if (any.s) {
      const f = parse(conn, req.body);
      if (!f.saml) return detail(req, reply, any.a.id, 'settings', { error: f.error ?? 'Invalid settings.', form: f.v });
      const { name, config, s: sp } = f.saml;
      if (await entityIdTaken(req.tenant.id, sp.spEntityId, any.a.id)) return detail(req, reply, any.a.id, 'settings', { error: `Another app already uses SP Entity ID "${sp.spEntityId}".`, form: f.v });
      await db.transaction(async (tx) => {
        await tx.update(applications).set({ name, connectorConfig: conn.fields ? config : any.a.connectorConfig, updatedAt: new Date() }).where(eq(applications.id, any.a.id));
        await tx.update(samlServiceProviders).set(samlRow(sp)).where(eq(samlServiceProviders.appId, any.a.id));
      });
      await log(req, 'app.updated', any.a.id);
      return detail(req, reply, any.a.id, 'settings', { notice: html`${icon('check', 16)} Saved.` });
    }
    const row = { a: any.a, c: any.c! };
    const f = parse(conn, req.body);
    if (!f.data) return detail(req, reply, row.a.id, 'settings', { error: f.error, form: f.v });
    const d = f.data;
    let secret: string | null = null;
    if (d.authMethod !== 'none' && !row.c.clientSecretEnc) secret = newSecret();
    await db.transaction(async (tx) => {
      await tx
        .update(applications)
        .set({ name: d.name, connectorConfig: conn.fields ? d.config : row.a.connectorConfig, updatedAt: new Date() })
        .where(eq(applications.id, row.a.id));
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
    return detail(req, reply, row.a.id, 'settings', { notice: html`${icon('check', 16)} Saved.`, secret });
  });

  app.post<{ Params: { id: string } }>('/admin/apps/:id/rotate-secret', { preHandler: orgAdmin, preValidation: app.csrfProtection }, async (req, reply) => {
    const row = await load(req, req.params.id);
    if (!row || row.c.tokenEndpointAuthMethod === 'none') return reply.code(404).send();
    const secret = newSecret();
    await db.update(oidcClients).set({ clientSecretEnc: enc(row.a.id, secret) }).where(eq(oidcClients.appId, row.a.id));
    await log(req, 'app.secret.rotated', row.a.id);
    return detail(req, reply, row.a.id, 'credentials', { secret, notice: html`Secret rotated. The old secret stopped working; update your app.` });
  });

  app.post<{ Params: { id: string }; Body: { status?: string } }>('/admin/apps/:id/status', { preHandler: orgAdmin, preValidation: app.csrfProtection }, async (req, reply) => {
    const row = await loadAny(req, req.params.id);
    if (!row) return reply.code(404).send();
    const status = req.body?.status === 'disabled' ? 'disabled' : 'active';
    await db.update(applications).set({ status, updatedAt: new Date() }).where(eq(applications.id, row.a.id));
    await log(req, 'app.updated', row.a.id, { status });
    return detail(req, reply, row.a.id, 'settings', { notice: html`Application ${status === 'active' ? 'enabled' : 'disabled'}.` });
  });

  app.post<{ Params: { id: string }; Body: { userId?: string; groupId?: string } }>('/admin/apps/:id/assign', { preHandler: orgAdmin, preValidation: app.csrfProtection }, async (req, reply) => {
    const row = await loadAny(req, req.params.id);
    if (!row) return reply.code(404).send();
    const groupId = String(req.body?.groupId ?? '');
    if (groupId) {
      if (!isUuid(groupId)) return reply.code(404).send();
      const [g] = await db.select().from(groups).where(and(eq(groups.id, groupId), eq(groups.tenantId, req.tenant.id))).limit(1);
      if (!g) return reply.code(404).send();
      await db.insert(appAssignments).values({ tenantId: req.tenant.id, appId: row.a.id, groupId: g.id }).onConflictDoNothing();
      await log(req, 'app.assigned', row.a.id, { groupId: g.id, group: g.name });
      return detail(req, reply, row.a.id, 'users', { notice: html`Everyone in <strong>${g.name}</strong> can now sign in to ${row.a.name}.` });
    }
    const userId = String(req.body?.userId ?? '');
    if (!isUuid(userId)) return reply.code(404).send();
    const [u] = await db.select().from(users).where(and(eq(users.id, userId), eq(users.tenantId, req.tenant.id))).limit(1);
    if (!u) return reply.code(404).send();
    await db.insert(appAssignments).values({ tenantId: req.tenant.id, appId: row.a.id, userId: u.id }).onConflictDoNothing();
    await log(req, 'app.assigned', row.a.id, { userId: u.id });
    return detail(req, reply, row.a.id, 'users', { notice: html`${u.email} can now sign in to ${row.a.name}.` });
  });

  app.post<{ Params: { id: string; assignmentId: string } }>(
    '/admin/apps/:id/unassign/:assignmentId',
    { preHandler: orgAdmin, preValidation: app.csrfProtection },
    async (req, reply) => {
      const row = await loadAny(req, req.params.id);
      if (!row || !isUuid(req.params.assignmentId)) return reply.code(404).send();
      await db.delete(appAssignments).where(and(eq(appAssignments.id, req.params.assignmentId), eq(appAssignments.appId, row.a.id)));
      await log(req, 'app.unassigned', row.a.id, { assignmentId: req.params.assignmentId });
      return detail(req, reply, row.a.id, 'users', { notice: html`Assignment removed.` });
    },
  );

  app.post<{ Params: { id: string } }>('/admin/apps/:id/delete', { preHandler: orgAdmin, preValidation: app.csrfProtection }, async (req, reply) => {
    const row = await loadAny(req, req.params.id);
    if (!row) return reply.code(404).send();
    await db.delete(applications).where(eq(applications.id, row.a.id));
    await log(req, 'app.deleted', row.a.id, { name: row.a.name });
    return reply.redirect(`${area.base(req.tenant)}/admin/apps`, 303);
  });
}
