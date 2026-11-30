import { createHash } from 'node:crypto';
import { and, eq } from 'drizzle-orm';
import type { FastifyInstance, FastifyReply, FastifyRequest } from 'fastify';
import { audit } from '../audit.js';
import type { Config } from '../config.js';
import type { Db } from '../db/client.js';
import { applications, brandAssets, tenants, type TenantBranding } from '../db/schema.js';
import { invalidateTenant } from '../tenancy.js';
import { copyable, html, shell, type Raw } from '../views/html.js';
import { icon } from '../views/icons.js';
import { orgAdminNav } from '../views/nav.js';
import { guard, type AuthArea } from './auth-pages.js';

const isUuid = (s: string) => /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(s);
export const HEX_COLOR = /^#[0-9a-f]{6}$/i;
export const MAX_IMAGE_BYTES = 1024 * 1024;
const MAX_HEADLINE = 60;
const MAX_MESSAGE = 300;

/** Identify an image by its bytes, never by the file name or client-sent type. SVG is refused (it can carry script). */
export function sniffImage(buf: Buffer): string | null {
  if (buf.length >= 8 && buf.subarray(0, 8).equals(Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]))) return 'image/png';
  if (buf.length >= 3 && buf[0] === 0xff && buf[1] === 0xd8 && buf[2] === 0xff) return 'image/jpeg';
  if (buf.length >= 12 && buf.toString('ascii', 0, 4) === 'RIFF' && buf.toString('ascii', 8, 12) === 'WEBP') return 'image/webp';
  if (buf.length >= 6 && /^GIF8[79]a$/.test(buf.toString('ascii', 0, 6))) return 'image/gif';
  return null;
}

const luminance = (hex: string) => {
  const [r, g, b] = [1, 3, 5].map((i) => {
    const c = parseInt(hex.slice(i, i + 2), 16) / 255;
    return c <= 0.03928 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4;
  });
  return 0.2126 * r! + 0.7152 * g! + 0.0722 * b!;
};

/** <style>/<link> injected into every org page's <head>. Values are validated, URLs are ours. */
export function brandHead(b: TenantBranding | null | undefined): string {
  if (!b) return '';
  let css = '';
  if (b.primaryColor && HEX_COLOR.test(b.primaryColor)) {
    const c = b.primaryColor;
    const text = luminance(c) > 0.45 ? '#111418' : '#ffffff';
    css +=
      `:root{--accent:${c};--accent-hover:color-mix(in srgb,${c} 85%,#000);--accent-soft:color-mix(in srgb,${c} 12%,var(--surface));--accent-text:${text}}` +
      `@media (prefers-color-scheme:dark){:root{--accent:color-mix(in srgb,${c} 70%,#fff);--accent-hover:color-mix(in srgb,${c} 55%,#fff);--accent-soft:color-mix(in srgb,${c} 22%,var(--surface));--accent-text:#0e1014}}`;
  }
  let link = '';
  if (b.logoUrl && /^\/t\/[a-z0-9-]+\/brand\/logo\?v=[a-f0-9]+$/.test(b.logoUrl)) {
    css +=
      `main.wrap>.card::before{background-image:url("${b.logoUrl}")}` +
      `main.wrap>.card::before{width:100%;max-width:200px;height:56px;background-size:contain}` +
      `.gk-org-mark{background:#fff url("${b.logoUrl}") center/contain no-repeat;color:transparent;border:1px solid rgba(255,255,255,.2)}`;
    link = `<link rel="icon" href="${b.logoUrl}">`;
  }
  return css ? `<style>${css}</style>${link}` : link;
}

/** URL of an app's uploaded icon, if any (stored on applications.logo_url). */
export const appIconUrl = (logoUrl: string | null | undefined) => (logoUrl && /^\/t\/[a-z0-9-]+\/brand\/app\/[0-9a-f-]{36}\?v=[a-f0-9]+$/.test(logoUrl) ? logoUrl : null);

type Upload = Record<string, unknown>;
const field = (b: Upload | undefined, k: string) => (typeof b?.[k] === 'string' ? (b[k] as string) : '');
const file = (b: Upload | undefined, k: string) => (Buffer.isBuffer(b?.[k]) ? (b![k] as Buffer) : null);

export function registerBranding(app: FastifyInstance, deps: { db: Db; cfg: Config }, area: AuthArea) {
  const { db, cfg } = deps;
  const orgAdmin = guard(area, (a) => a.isOrgAdmin);

  // Uploads over the multipart hard limit fail before the handler runs: send the admin back with a readable message.
  app.setErrorHandler((err: Error & { code?: string; statusCode?: number }, req, reply) => {
    if (err.code === 'FST_REQ_FILE_TOO_LARGE' || err.code === 'FST_PARTS_LIMIT' || err.code === 'FST_FILES_LIMIT') {
      const base = area.base(req.tenant);
      const m = /\/admin\/apps\/([0-9a-f-]{36})\/icon$/.exec(req.url.split('?')[0]!);
      return reply.redirect(m ? `${base}/admin/apps/${m[1]}?tab=settings&icon=toolarge` : `${base}/admin/branding?error=toolarge`, 303);
    }
    return reply.send(err); // everything else goes to the server-wide handler
  });

  // Apply the org's branding to every HTML page in this area.
  app.addHook('onSend', async (req, reply, payload) => {
    if (typeof payload !== 'string' || !req.tenant?.branding) return payload;
    if (!String(reply.getHeader('content-type') ?? '').startsWith('text/html')) return payload;
    const head = brandHead(req.tenant.branding);
    return head ? payload.replace('</head>', `${head}</head>`) : payload;
  });

  const serve = async (req: FastifyRequest, reply: FastifyReply, key: string) => {
    const [a] = await db.select().from(brandAssets).where(and(eq(brandAssets.tenantId, req.tenant.id), eq(brandAssets.key, key))).limit(1);
    if (!a) return reply.code(404).send('Not found');
    return reply
      .type(a.mime)
      .header('cache-control', 'public, max-age=31536000, immutable')
      .header('content-security-policy', "default-src 'none'")
      .header('cross-origin-resource-policy', 'same-origin')
      .send(Buffer.from(a.dataB64, 'base64'));
  };
  app.get('/brand/logo', (req, reply) => serve(req, reply, 'logo'));
  app.get<{ Params: { appId: string } }>('/brand/app/:appId', (req, reply) => (isUuid(req.params.appId) ? serve(req, reply, `app:${req.params.appId}`) : reply.code(404).send()));

  /** Validates and stores an image; returns its versioned URL path or an error. */
  async function store(req: FastifyRequest, key: string, buf: Buffer, path: string): Promise<{ url?: string; error?: string }> {
    if (buf.length > MAX_IMAGE_BYTES) return { error: 'Images can be up to 1 MB.' };
    const mime = sniffImage(buf);
    if (!mime) return { error: 'Use a PNG, JPEG, WebP or GIF image.' };
    const dataB64 = buf.toString('base64');
    await db
      .insert(brandAssets)
      .values({ tenantId: req.tenant.id, key, mime, dataB64 })
      .onConflictDoUpdate({ target: [brandAssets.tenantId, brandAssets.key], set: { mime, dataB64, createdAt: new Date() } });
    return { url: `${path}?v=${createHash('sha256').update(buf).digest('hex').slice(0, 12)}` };
  }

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
          active: 'branding',
          menuLinks: [
            { href: `${base}/dashboard`, label: 'My apps', icon: 'logIn' },
            { href: `${base}/security`, label: 'Account security', icon: 'key' },
          ],
          body,
        }),
      );
  };

  function brandingPage(req: FastifyRequest, reply: FastifyReply, o: { notice?: string; error?: string } = {}) {
    const base = area.base(req.tenant);
    const b = req.tenant.branding ?? {};
    const color = b.primaryColor && HEX_COLOR.test(b.primaryColor) ? b.primaryColor : '#4c5fd5';
    const loginUrl = `${cfg.PUBLIC_URL}${base}/login`;
    const csrf = reply.generateCsrf();
    return send(
      req,
      reply,
      'Branding',
      html`<div class="page-head"><div><h1>Branding</h1><p>Make the sign-in page and dashboard look like ${req.tenant.name}.</p></div>
        <a class="btn secondary" href="${base}/login" target="_blank" rel="noopener">${icon('external', 16)} Open sign-in page</a></div>
      ${o.notice ? html`<div class="ok" role="status">${icon('check', 16)} ${o.notice}</div>` : ''}
      ${o.error ? html`<div class="err" role="alert">${o.error}</div>` : ''}
      <div class="card share">
        <div class="card-head"><div><h2>Share with your users</h2><p class="muted" style="margin:0">Send this link to people in ${req.tenant.name}. After signing in they see their apps.</p></div></div>
        <dl><dt>Sign-in link</dt><dd>${copyable(loginUrl)}</dd>
          <dt>My apps</dt><dd>${copyable(`${cfg.PUBLIC_URL}${base}/dashboard`)}</dd></dl>
      </div>
      <div class="brand-grid">
        <div class="card">
          <h2>Look and feel</h2>
          <form method="post" action="${base}/admin/branding" enctype="multipart/form-data">
            <input type="hidden" name="_csrf" value="${csrf}">
            <label for="logo">Logo</label>
            <div class="logo-row">${b.logoUrl ? html`<img class="logo-preview" src="${b.logoUrl}" alt="Current logo">` : html`<span class="logo-preview empty">${req.tenant.name.slice(0, 1).toUpperCase()}</span>`}
              <input id="logo" name="logo" type="file" accept="image/png,image/jpeg,image/webp,image/gif" data-max-bytes="${MAX_IMAGE_BYTES}"></div>
            <div class="hint">PNG, JPEG, WebP or GIF, up to 1 MB. A wide logo on a transparent background works best. Also used as the browser tab icon.</div>
            ${b.logoUrl ? html`<label class="check"><input type="checkbox" name="removeLogo" value="1"> Remove the logo</label>` : ''}
            <label for="primaryColor">Brand color</label>
            <div class="color-row"><input id="primaryColor" name="primaryColor" type="color" value="${color}" aria-label="Brand color">
              <code>${color}</code></div>
            <div class="hint">Used for buttons, links and highlights. Text on buttons switches to dark automatically for light colors.</div>
            <label for="headline">Sign-in headline</label>
            <input id="headline" name="headline" maxlength="${MAX_HEADLINE}" value="${b.headline ?? ''}" placeholder="Sign in">
            <label for="message">Message under the form <span class="subtle">(optional)</span></label>
            <textarea id="message" name="message" rows="3" maxlength="${MAX_MESSAGE}" placeholder="Trouble signing in? Contact it@example.com">${b.message ?? ''}</textarea>
            <div class="actions"><button type="submit">Save branding</button>
              ${b.logoUrl || b.primaryColor || b.headline || b.message ? html`<button class="secondary" type="submit" name="reset" value="1" data-confirm="Reset branding to Gatekeep defaults?">Reset to default</button>` : ''}</div>
          </form>
        </div>
        <div>
          <div class="section-title" style="margin-top:0">Preview</div>
          <div class="brand-preview">
            <div class="bp-card">
              ${b.logoUrl ? html`<img src="${b.logoUrl}" alt="" class="bp-logo">` : html`<span class="bp-logo bp-default"></span>`}
              <div class="bp-title">${b.headline || 'Sign in'}</div>
              <div class="bp-sub">${req.tenant.name}</div>
              <div class="bp-input"></div><div class="bp-input"></div>
              <div class="bp-btn">Sign in</div>
              ${b.message ? html`<div class="bp-msg">${b.message}</div>` : ''}
            </div>
          </div>
          <p class="hint">The preview shows saved settings. App icons are set on each app's Settings tab.</p>
        </div>
      </div>`,
      o.error ? 400 : 200,
    );
  }

  app.get<{ Querystring: { error?: string } }>('/admin/branding', { preHandler: orgAdmin }, (req, reply) =>
    brandingPage(req, reply, req.query.error === 'toolarge' ? { error: 'That image is too large. Use one up to 1 MB.' } : {}),
  );

  app.post<{ Body: Upload }>('/admin/branding', { preHandler: orgAdmin, preValidation: app.csrfProtection }, async (req, reply) => {
    const body = req.body;
    let branding: TenantBranding = { ...(req.tenant.branding ?? {}) };
    if (field(body, 'reset') === '1') {
      branding = {};
      await db.delete(brandAssets).where(and(eq(brandAssets.tenantId, req.tenant.id), eq(brandAssets.key, 'logo')));
    } else {
      const color = field(body, 'primaryColor').trim();
      if (color && !HEX_COLOR.test(color)) return brandingPage(req, reply, { error: 'Pick a color like #1a73e8.' });
      branding.primaryColor = color ? color.toLowerCase() : undefined;
      branding.headline = field(body, 'headline').trim().slice(0, MAX_HEADLINE) || undefined;
      branding.message = field(body, 'message').trim().slice(0, MAX_MESSAGE) || undefined;
      const logo = file(body, 'logo');
      if (field(body, 'removeLogo') === '1') {
        await db.delete(brandAssets).where(and(eq(brandAssets.tenantId, req.tenant.id), eq(brandAssets.key, 'logo')));
        branding.logoUrl = undefined;
      } else if (logo && logo.length > 0) {
        const r = await store(req, 'logo', logo, `${area.base(req.tenant)}/brand/logo`);
        if (r.error) return brandingPage(req, reply, { error: r.error });
        branding.logoUrl = r.url;
      }
    }
    branding = JSON.parse(JSON.stringify(branding)) as TenantBranding; // drop undefined keys
    await db.update(tenants).set({ branding, updatedAt: new Date() }).where(eq(tenants.id, req.tenant.id));
    invalidateTenant(req.tenant.slug);
    req.tenant = { ...req.tenant, branding };
    await audit(db, req, { event: 'org.settings.changed', tenantId: req.tenant.id, actorUserId: req.auth!.user.id, metadata: { branding: Object.keys(branding) } });
    return brandingPage(req, reply, { notice: 'Branding saved.' });
  });

  // ── App icons ────────────────────────────────────────────────────
  app.post<{ Params: { id: string }; Body: Upload }>('/admin/apps/:id/icon', { preHandler: orgAdmin, preValidation: app.csrfProtection }, async (req, reply) => {
    const base = area.base(req.tenant);
    if (!isUuid(req.params.id)) return reply.code(404).send();
    const [a] = await db.select({ id: applications.id }).from(applications).where(and(eq(applications.id, req.params.id), eq(applications.tenantId, req.tenant.id))).limit(1);
    if (!a) return reply.code(404).send();
    const back = (q: string) => reply.redirect(`${base}/admin/apps/${a.id}?tab=settings&${q}`, 303);
    if (field(req.body, 'remove') === '1') {
      await db.delete(brandAssets).where(and(eq(brandAssets.tenantId, req.tenant.id), eq(brandAssets.key, `app:${a.id}`)));
      await db.update(applications).set({ logoUrl: null, updatedAt: new Date() }).where(eq(applications.id, a.id));
      return back('icon=removed');
    }
    const img = file(req.body, 'icon');
    if (!img || img.length === 0) return back('icon=missing');
    const r = await store(req, `app:${a.id}`, img, `${base}/brand/app/${a.id}`);
    if (r.error) return back(`icon=${r.error.startsWith('Images') ? 'toolarge' : 'badtype'}`);
    await db.update(applications).set({ logoUrl: r.url!, updatedAt: new Date() }).where(eq(applications.id, a.id));
    return back('icon=saved');
  });
}
