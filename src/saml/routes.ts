import { randomBytes } from 'node:crypto';
import { and, eq } from 'drizzle-orm';
import type { FastifyInstance, FastifyReply, FastifyRequest } from 'fastify';
import { audit } from '../audit.js';
import { isAssigned } from '../apps.js';
import { tenantIssuer, type Config } from '../config.js';
import type { Kek } from '../crypto/kek.js';
import type { Db } from '../db/client.js';
import { applications, samlServiceProviders } from '../db/schema.js';
import { effectiveFederationId } from '../users.js';
import { guard, type AuthArea } from '../routes/auth-pages.js';
import { html, page } from '../views/html.js';
import { loadSamlKey } from './keys.js';
import { buildResponse, decodeRequest, idpMetadata, NAMEID, parseAuthnRequest, SamlError, STATUS } from './protocol.js';

type Sp = typeof samlServiceProviders.$inferSelect;
type App = typeof applications.$inferSelect;
type User = NonNullable<FastifyRequest['auth']>['user'];

const isUuid = (s: string) => /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(s);
const MAX_RELAY_STATE = 1024;
const PENDING_TTL_S = 600;

/** User fields an admin can map to NameID / attributes. */
export const USER_FIELDS = {
  email: (u: User) => u.email,
  federationId: (u: User) => effectiveFederationId(u),
  id: (u: User) => u.id,
  givenName: (u: User) => u.givenName ?? '',
  familyName: (u: User) => u.familyName ?? '',
  name: (u: User) => [u.givenName, u.familyName].filter(Boolean).join(' ') || u.email,
  username: (u: User) => u.username ?? u.email,
  phone: (u: User) => u.phone ?? '',
} as const;
export type UserField = keyof typeof USER_FIELDS;
export const USER_FIELD_LABELS: Record<UserField, string> = {
  email: 'Email',
  federationId: 'Federation ID',
  id: 'User ID',
  givenName: 'First name',
  familyName: 'Last name',
  name: 'Full name',
  username: 'Username',
  phone: 'Phone',
};

const NAMEID_SOURCE: Record<Sp['nameIdSource'], UserField> = { email: 'email', federation_id: 'federationId', id: 'id', username: 'username' };

export const samlUrls = (cfg: Config, slug: string, appId: string) => {
  const base = `${tenantIssuer(cfg, slug)}/saml/${appId}`;
  return { entityId: base, sso: `${base}/sso`, metadata: `${base}/metadata`, certificate: `${base}/certificate`, init: `${base}/init` };
};

type Pending = { r: string; app: string; irt: string; rs?: string; exp: number };

export function registerSamlRoutes(app: FastifyInstance, deps: { db: Db; kek: Kek; cfg: Config; secureCookies: boolean }, area: AuthArea) {
  const { db, kek, cfg } = deps;
  const pendingCookie = 'gk_saml';

  const load = async (req: FastifyRequest, appId: string) => {
    if (!isUuid(appId)) return null;
    const [row] = await db
      .select({ a: applications, s: samlServiceProviders })
      .from(applications)
      .innerJoin(samlServiceProviders, eq(samlServiceProviders.appId, applications.id))
      .where(and(eq(applications.id, appId), eq(applications.tenantId, req.tenant.id), eq(applications.protocol, 'saml')))
      .limit(1);
    return row ?? null;
  };

  const problem = (reply: FastifyReply, status: number, title: string, body: string, req: FastifyRequest) =>
    reply
      .code(status)
      .type('text/html')
      .header('cache-control', 'no-store')
      .send(
        page(
          title,
          html`<main class="wrap"><div class="card"><h1>${title}</h1><p class="sub">${body}</p>
            <a href="${area.landing(req.tenant)}">Go to your apps</a></div></main>`,
        ),
      );

  /** Auto-submitting HTTP-POST binding form. gk.js submits [data-autosubmit]; the button covers no-JS. */
  const postToAcs = (reply: FastifyReply, acsUrl: string, samlResponse: string, relayState: string | null | undefined, appName: string) =>
    reply
      .type('text/html')
      .header('cache-control', 'no-store')
      .header('pragma', 'no-cache')
      .send(
        page(
          `Signing in to ${appName}`,
          html`<main class="wrap"><div class="card"><h1>Signing you in…</h1><p class="sub">Continuing to <strong>${appName}</strong>.</p>
            <form method="post" action="${acsUrl}" data-autosubmit>
              <input type="hidden" name="SAMLResponse" value="${Buffer.from(samlResponse).toString('base64')}">
              ${relayState ? html`<input type="hidden" name="RelayState" value="${relayState}">` : ''}
              <button type="submit">Continue</button></form></div></main>`,
        ),
      );

  async function respond(
    req: FastifyRequest,
    reply: FastifyReply,
    row: { a: App; s: Sp },
    o: { inResponseTo?: string | null; relayState?: string | null },
  ) {
    const { a, s } = row;
    const auth = req.auth!;
    if (a.status !== 'active' || !(await isAssigned(db, req.tenant.id, a.id, auth.user.id))) {
      await audit(db, req, { event: 'app.access.denied', tenantId: req.tenant.id, actorUserId: auth.user.id, targetType: 'application', targetId: a.id, metadata: { protocol: 'saml' } });
      return problem(reply, 403, "You don't have access", `${auth.user.email} isn't assigned to ${a.name}. Ask your administrator for access.`, req);
    }
    const u = auth.user;
    const attributes: Record<string, string> = {};
    for (const [name, field] of Object.entries(s.attributeMappings)) {
      const fn = USER_FIELDS[field as UserField];
      if (fn) attributes[name] = fn(u);
    }
    const key = await loadSamlKey(db, kek, req.tenant);
    const urls = samlUrls(cfg, req.tenant.slug, a.id);
    const xml = buildResponse({
      idpEntityId: urls.entityId,
      spEntityId: s.spEntityId,
      acsUrl: s.acsUrl,
      inResponseTo: o.inResponseTo,
      nameId: USER_FIELDS[NAMEID_SOURCE[s.nameIdSource]](u),
      nameIdFormat: s.nameIdFormat,
      sessionIndex: `_${auth.sessionId.replace(/-/g, '')}`,
      authnInstant: u.lastLoginAt ?? new Date(),
      mfa: auth.amr.includes('mfa'),
      attributes,
      signAssertion: s.signAssertion,
      signResponse: s.signResponse,
      key,
    });
    await audit(db, req, {
      event: 'app.sso',
      tenantId: req.tenant.id,
      actorUserId: u.id,
      targetType: 'application',
      targetId: a.id,
      metadata: { protocol: 'saml', flow: o.inResponseTo ? 'sp' : 'idp' },
    });
    // The default RelayState is for IdP-initiated sign-in; for SP-initiated, echo exactly what the SP sent.
    return postToAcs(reply, s.acsUrl, xml, o.inResponseTo ? o.relayState : (o.relayState ?? s.defaultRelayState), a.name);
  }

  // Per-app step-up: the app needs a session that passed two-step verification.
  const needsStepUp = (req: FastifyRequest, a: App) => a.requireMfa && !req.auth!.amr.includes('mfa');
  const stepUp = (req: FastifyRequest, reply: FastifyReply) => reply.redirect(`${area.base(req.tenant)}/mfa/verify?next=${encodeURIComponent(req.url)}`);

  // ── Metadata & certificate (public) ──────────────────────────────
  app.get<{ Params: { appId: string }; Querystring: { download?: string } }>('/saml/:appId/metadata', async (req, reply) => {
    const row = await load(req, req.params.appId);
    if (!row) return reply.code(404).send('Not found');
    const key = await loadSamlKey(db, kek, req.tenant);
    const urls = samlUrls(cfg, req.tenant.slug, row.a.id);
    if (req.query.download) reply.header('content-disposition', `attachment; filename="gatekeep-${req.tenant.slug}-metadata.xml"`);
    return reply
      .type('application/xml; charset=utf-8')
      .send(idpMetadata({ entityId: urls.entityId, ssoUrl: urls.sso, key, nameIdFormats: [NAMEID.email, NAMEID.unspecified, NAMEID.persistent] }));
  });

  app.get<{ Params: { appId: string } }>('/saml/:appId/certificate', async (req, reply) => {
    const row = await load(req, req.params.appId);
    if (!row) return reply.code(404).send('Not found');
    const key = await loadSamlKey(db, kek, req.tenant);
    return reply
      .type('application/x-pem-file')
      .header('content-disposition', `attachment; filename="gatekeep-${req.tenant.slug}.crt"`)
      .send(key.certPem);
  });

  // ── SP-initiated: receive AuthnRequest (Redirect or POST binding) ─
  const receive = async (req: FastifyRequest<{ Params: { appId: string } }>, reply: FastifyReply, binding: 'redirect' | 'post') => {
    const row = await load(req, req.params.appId);
    if (!row) return problem(reply, 404, 'Unknown application', 'This sign-in link points to an application that does not exist.', req);
    const { a, s } = row;
    const params = (binding === 'post' ? req.body : req.query) as Record<string, string | undefined> | undefined;
    const samlRequest = params?.SAMLRequest;
    const relayState = params?.RelayState;
    if (!samlRequest) return problem(reply, 400, 'Invalid sign-in request', 'The request did not include a SAMLRequest.', req);
    if (relayState && relayState.length > MAX_RELAY_STATE) return problem(reply, 400, 'Invalid sign-in request', 'RelayState is too long.', req);

    let redirectSig = null;
    if (binding === 'redirect') {
      // The signature covers the query string exactly as sent, so read raw (still-encoded) values.
      const rawQuery = req.url.split('?')[1] ?? '';
      const rawParams = new Map(rawQuery.split('&').map((p) => [p.split('=')[0]!, p.slice(p.indexOf('=') + 1)] as const));
      if (rawParams.has('Signature')) {
        redirectSig = { samlRequest: rawParams.get('SAMLRequest')!, relayState: rawParams.get('RelayState'), sigAlg: rawParams.get('SigAlg') ?? '', signature: rawParams.get('Signature')! };
      }
    }

    let ar;
    try {
      ar = parseAuthnRequest(decodeRequest(samlRequest, binding), { binding, spCertPem: s.spSigningCert, requireSigned: s.requireSignedRequests, redirectSig });
      if (ar.issuer !== s.spEntityId) throw new SamlError(`The request came from "${ar.issuer}", but ${a.name} is configured with Entity ID "${s.spEntityId}".`);
      // Never trust the ACS URL in the request: it must match the configured one.
      if (ar.acsUrl && ar.acsUrl !== s.acsUrl) throw new SamlError(`The request asked to send the response to "${ar.acsUrl}", which isn't ${a.name}'s configured ACS URL.`);
      if (ar.protocolBinding && ar.protocolBinding !== 'urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST') throw new SamlError('Only the HTTP-POST response binding is supported.');
    } catch (err) {
      const msg = err instanceof SamlError ? err.message : 'The SAML request could not be read.';
      req.log.warn({ app: a.id, err: msg }, 'saml authnrequest rejected');
      return problem(reply, 400, 'Invalid sign-in request', msg, req);
    }
    if (a.status !== 'active') return problem(reply, 403, 'Application disabled', `${a.name} is disabled. Ask your administrator.`, req);

    if (ar.isPassive && !req.auth) {
      const key = await loadSamlKey(db, kek, req.tenant);
      const urls = samlUrls(cfg, req.tenant.slug, a.id);
      const xml = buildResponse({
        idpEntityId: urls.entityId, spEntityId: s.spEntityId, acsUrl: s.acsUrl, inResponseTo: ar.id, nameId: '', nameIdFormat: s.nameIdFormat,
        sessionIndex: '', authnInstant: new Date(), mfa: false, attributes: {}, signAssertion: false, signResponse: true, key,
        status: { code: STATUS.noPassive },
      });
      return postToAcs(reply, s.acsUrl, xml, relayState, a.name);
    }

    // Park the validated request in a short-lived signed cookie, then continue on a same-site GET,
    // which is where Lax session cookies are available (a cross-site POST from the SP doesn't carry them).
    const rid = randomBytes(12).toString('base64url');
    const pending: Pending = { r: rid, app: a.id, irt: ar.id, ...(relayState ? { rs: relayState } : {}), exp: Date.now() + PENDING_TTL_S * 1000 };
    reply.setCookie(pendingCookie, Buffer.from(JSON.stringify(pending)).toString('base64url'), {
      signed: true,
      httpOnly: true,
      secure: deps.secureCookies,
      sameSite: 'lax',
      path: `${area.base(req.tenant)}/saml`,
      maxAge: PENDING_TTL_S,
    });
    // Note: ForceAuthn is not enforced yet; an existing Gatekeep session satisfies it.
    return reply.redirect(`${area.base(req.tenant)}/saml/${a.id}/continue?r=${rid}`, 303);
  };

  app.get<{ Params: { appId: string } }>('/saml/:appId/sso', (req, reply) => receive(req, reply, 'redirect'));
  app.post<{ Params: { appId: string } }>('/saml/:appId/sso', (req, reply) => receive(req, reply, 'post'));

  app.get<{ Params: { appId: string }; Querystring: { r?: string } }>('/saml/:appId/continue', async (req, reply) => {
    let p: Pending | null = null;
    const raw = req.cookies[pendingCookie];
    if (raw) {
      const un = req.unsignCookie(raw);
      if (un.valid && un.value) {
        try {
          p = JSON.parse(Buffer.from(un.value, 'base64url').toString('utf8')) as Pending;
        } catch {
          p = null;
        }
      }
    }
    if (!p || p.r !== req.query.r || p.app !== req.params.appId || p.exp < Date.now()) {
      return problem(reply, 400, 'Sign-in expired', 'This sign-in request has expired. Go back to the app and try again.', req);
    }
    if (!req.auth) {
      return reply.redirect(`${area.base(req.tenant)}/login?next=${encodeURIComponent(req.url)}`);
    }
    const row = await load(req, p.app);
    if (!row) return problem(reply, 404, 'Unknown application', 'This application no longer exists.', req);
    if (needsStepUp(req, row.a)) return stepUp(req, reply); // keeps the pending request for after MFA
    reply.clearCookie(pendingCookie, { path: `${area.base(req.tenant)}/saml` });
    return respond(req, reply, row, { inResponseTo: p.irt, relayState: p.rs ?? null });
  });

  // ── IdP-initiated (dashboard tiles) ──────────────────────────────
  app.get<{ Params: { appId: string } }>('/saml/:appId/init', { preHandler: guard(area) }, async (req, reply) => {
    const row = await load(req, req.params.appId);
    if (!row) return problem(reply, 404, 'Unknown application', 'This application does not exist.', req);
    if (needsStepUp(req, row.a)) return stepUp(req, reply);
    return respond(req, reply, row, {});
  });
}
