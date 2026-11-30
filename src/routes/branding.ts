import { createHash } from 'node:crypto';
import { and, eq } from 'drizzle-orm';
import type { FastifyInstance, FastifyReply, FastifyRequest } from 'fastify';
import { audit } from '../audit.js';
import {
  assetUrl,
  brandHead,
  color,
  DEFAULT_COLORS,
  FONT_STACKS,
  HEX_COLOR,
  LABELS,
  LINK_KEYS,
  opt,
  OPTIONS,
  PRESETS,
  TEXT_LIMITS,
  type ColorKey,
  type OptionKey,
  type TextKey,
} from '../branding/theme.js';
import type { Config } from '../config.js';
import type { Db } from '../db/client.js';
import { applications, brandAssets, tenants, type TenantBranding } from '../db/schema.js';
import { invalidateTenant } from '../tenancy.js';
import { copyable, html, shell, type Raw } from '../views/html.js';
import { icon } from '../views/icons.js';
import { orgAdminNav } from '../views/nav.js';
import { guard, type AuthArea } from './auth-pages.js';

export { brandHead };

const isUuid = (s: string) => /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(s);
export const MAX_IMAGE_BYTES = 1024 * 1024;
const MAX_BACKGROUND_BYTES = 2 * 1024 * 1024;
const ORG_IMAGES = { logo: 'logoUrl', icon: 'iconUrl', background: 'backgroundUrl' } as const;
type OrgImage = keyof typeof ORG_IMAGES;

/** Identify an image by its bytes, never by the file name or client-sent type. SVG is refused (it can carry script). */
export function sniffImage(buf: Buffer): string | null {
  if (buf.length >= 8 && buf.subarray(0, 8).equals(Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]))) return 'image/png';
  if (buf.length >= 3 && buf[0] === 0xff && buf[1] === 0xd8 && buf[2] === 0xff) return 'image/jpeg';
  if (buf.length >= 12 && buf.toString('ascii', 0, 4) === 'RIFF' && buf.toString('ascii', 8, 12) === 'WEBP') return 'image/webp';
  if (buf.length >= 6 && /^GIF8[79]a$/.test(buf.toString('ascii', 0, 6))) return 'image/gif';
  return null;
}

/** URL of an app's uploaded icon, if any (stored on applications.logo_url). */
export const appIconUrl = (logoUrl: string | null | undefined) => (logoUrl && /^\/t\/[a-z0-9-]+\/brand\/app\/[0-9a-f-]{36}\?v=[a-f0-9]+$/.test(logoUrl) ? logoUrl : null);

type Upload = Record<string, unknown>;
const field = (b: Upload | undefined, k: string) => (typeof b?.[k] === 'string' ? (b[k] as string) : '');
const file = (b: Upload | undefined, k: string) => (Buffer.isBuffer(b?.[k]) && (b![k] as Buffer).length > 0 ? (b![k] as Buffer) : null);
// eslint-disable-next-line no-control-regex
const cleanText = (s: string, max: number) => s.replace(/[\u0000-\u0008\u000b-\u001f\u007f]/g, '').trim().slice(0, max) || undefined;
const cleanUrl = (s: string): { value?: string; error?: string } => {
  const v = s.trim();
  if (!v) return {};
  if (v.length > 500) return { error: 'Links can be up to 500 characters.' };
  if (/^mailto:[^\s@]+@[^\s@]+$/i.test(v)) return { value: v };
  try {
    const u = new URL(v);
    if (u.protocol !== 'https:') return { error: `Links must start with https:// (or mailto:): ${v}` };
    return { value: u.toString() };
  } catch {
    return { error: `"${v}" isn't a valid link.` };
  }
};

export function registerBranding(app: FastifyInstance, deps: { db: Db; cfg: Config }, area: AuthArea) {
  const { db, cfg } = deps;
  const orgAdmin = guard(area, (a) => a.isOrgAdmin);

  // Uploads over the multipart hard limit fail before the handler runs: send the admin back with a readable message.
  app.setErrorHandler((err: Error & { code?: string; statusCode?: number }, req, reply) => {
    if (err.code === 'FST_REQ_FILE_TOO_LARGE' || err.code === 'FST_PARTS_LIMIT' || err.code === 'FST_FILES_LIMIT' || err.code === 'FST_FIELDS_LIMIT') {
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
  app.get<{ Params: { key: string } }>('/brand/:key', (req, reply) => (req.params.key in ORG_IMAGES ? serve(req, reply, req.params.key) : reply.code(404).send('Not found')));
  app.get<{ Params: { appId: string } }>('/brand/app/:appId', (req, reply) => (isUuid(req.params.appId) ? serve(req, reply, `app:${req.params.appId}`) : reply.code(404).send()));

  /** Validates and stores an image; returns its versioned URL path or an error. */
  async function store(req: FastifyRequest, key: string, buf: Buffer, path: string, max = MAX_IMAGE_BYTES): Promise<{ url?: string; error?: string }> {
    if (buf.length > max) return { error: `Images can be up to ${max / 1024 / 1024} MB.` };
    const mime = sniffImage(buf);
    if (!mime) return { error: 'Use a PNG, JPEG, WebP or GIF image.' };
    const dataB64 = buf.toString('base64');
    await db
      .insert(brandAssets)
      .values({ tenantId: req.tenant.id, key, mime, dataB64 })
      .onConflictDoUpdate({ target: [brandAssets.tenantId, brandAssets.key], set: { mime, dataB64, createdAt: new Date() } });
    return { url: `${path}?v=${createHash('sha256').update(buf).digest('hex').slice(0, 12)}` };
  }
  const dropAsset = (req: FastifyRequest, key: string) => db.delete(brandAssets).where(and(eq(brandAssets.tenantId, req.tenant.id), eq(brandAssets.key, key)));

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

  function brandingPage(req: FastifyRequest, reply: FastifyReply, o: { notice?: string; error?: string; draft?: TenantBranding } = {}) {
    const base = area.base(req.tenant);
    const saved = req.tenant.branding ?? {};
    const b: TenantBranding = o.draft ?? saved;
    const csrf = reply.generateCsrf();
    const select = <K extends OptionKey>(k: K, label: string, hint?: string) =>
      html`<div><label for="${k}">${label}</label><select id="${k}" name="${k}">${OPTIONS[k].map(
        (v) => html`<option value="${v}" ${opt(b, k) === v ? 'selected' : ''}>${(LABELS[k] as Record<string, string>)[v]}</option>`,
      )}</select>${hint ? html`<div class="hint">${hint}</div>` : ''}</div>`;
    const colorInput = (k: ColorKey, label: string) =>
      html`<div><label for="${k}">${label}</label><div class="color-row"><input id="${k}" name="${k}" type="color" value="${color(b, k)}"><code data-hex-for="${k}">${color(b, k)}</code></div></div>`;
    const text = (k: TextKey, label: string, placeholder: string, multiline = false) =>
      html`<div><label for="${k}">${label}</label>${multiline
        ? html`<textarea id="${k}" name="${k}" rows="2" maxlength="${TEXT_LIMITS[k]}" placeholder="${placeholder}">${(b[k] as string) ?? ''}</textarea>`
        : html`<input id="${k}" name="${k}" maxlength="${TEXT_LIMITS[k]}" value="${(b[k] as string) ?? ''}" placeholder="${placeholder}">`}</div>`;
    const imageInput = (k: OrgImage, label: string, hint: string, max: number) => {
      const url = assetUrl(b[ORG_IMAGES[k]] as string | undefined);
      return html`<div class="img-field"><label for="${k}">${label}</label>
        <div class="logo-row">${url ? html`<img class="logo-preview ${k === 'icon' ? 'square' : ''}" src="${url}" alt="">` : html`<span class="logo-preview empty ${k === 'icon' ? 'square' : ''}">${icon('image', 20)}</span>`}
          <input id="${k}" name="${k}" type="file" accept="image/png,image/jpeg,image/webp,image/gif" data-max-bytes="${max}" data-preview-img="${k}"></div>
        <div class="hint">${hint}</div>
        ${url ? html`<label class="check"><input type="checkbox" name="remove_${k}" value="1"> Remove</label>` : ''}</div>`;
    };
    const logo = assetUrl(b.logoUrl);
    const bg = assetUrl(b.backgroundUrl);

    return send(
      req,
      reply,
      'Branding',
      html`<div class="page-head"><div><h1>Branding</h1><p>Customize how ${req.tenant.name}'s sign-in pages, dashboard and console look.</p></div>
        <a class="btn secondary" href="${base}/login" target="_blank" rel="noopener">${icon('external', 16)} Open sign-in page</a></div>
      ${o.notice ? html`<div class="ok" role="status">${icon('check', 16)} ${o.notice}</div>` : ''}
      ${o.error ? html`<div class="err" role="alert">${o.error}</div>` : ''}
      <div class="brand-layout">
        <form method="post" action="${base}/admin/branding" enctype="multipart/form-data" data-brand-form class="brand-form">
          <input type="hidden" name="_csrf" value="${csrf}">
          <div class="card">
            <div class="card-head"><div><h2>Start from a theme</h2><p class="muted" style="margin:0">Fills in colors and styles below. Nothing is saved until you click Save.</p></div></div>
            <div class="preset-row">${PRESETS.map(
              (p) => html`<button type="button" class="preset" data-preset="${JSON.stringify(p.values)}">
                <span class="sw" style="background:${p.values.bgStyle === 'gradient' ? `linear-gradient(135deg,${p.values.pageColor},${p.values.gradientColor})` : p.values.pageColor!}"><i style="background:${p.values.cardColor!}"><b style="background:${p.values.primaryColor!}"></b></i></span>${p.name}</button>`,
            )}</div>
          </div>

          <div class="card"><h2>Logo and icon</h2>
            <div class="grid grid-2 tight">
              ${imageInput('logo', 'Logo', 'Shown on the sign-in card. Wide, transparent PNG works best. Up to 1 MB.', MAX_IMAGE_BYTES)}
              ${imageInput('icon', 'Organization icon', 'Square. Used in the top bar and as the browser tab icon; falls back to the logo. Up to 1 MB.', MAX_IMAGE_BYTES)}
            </div>
            <div class="grid grid-2 tight">${select('logoSize', 'Logo size')}</div>
          </div>

          <div class="card"><h2>Colors</h2>
            <div class="grid grid-2 tight">
              ${colorInput('primaryColor', 'Brand color (buttons and links)')}
              ${colorInput('cardColor', 'Sign-in box color')}
            </div>
            <p class="hint">Text color adjusts automatically so it stays readable on light and dark colors.</p>
            <div class="grid grid-2 tight">${select('colorScheme', 'Light / dark mode', 'Force a mode, or follow each person’s device setting.')}${select('topBar', 'Top bar (dashboard and console)')}</div>
          </div>

          <div class="card"><h2>Background</h2>
            <div class="grid grid-2 tight">
              ${select('bgStyle', 'Style')}
              ${colorInput('pageColor', 'Background color')}
              ${colorInput('gradientColor', 'Gradient end color')}
              ${imageInput('background', 'Background image', 'Used when Style is Image. JPEG photos work well. Up to 2 MB.', MAX_BACKGROUND_BYTES)}
            </div>
          </div>

          <div class="card"><h2>Sign-in box</h2>
            <div class="grid grid-2 tight">
              ${select('layout', 'Position on the page', 'Left and right apply on wide screens.')}
              ${select('cardRadius', 'Corners')}
              ${select('shadow', 'Shadow')}
              ${select('buttonRadius', 'Button shape', 'Also used for buttons in the dashboard and console.')}
              ${select('font', 'Typeface', 'Uses fonts already on people’s devices; nothing is loaded from third parties.')}
            </div>
          </div>

          <div class="card"><h2>Text</h2>
            <div class="grid grid-2 tight">
              ${text('headline', 'Headline', 'Sign in')}
              ${text('subheadline', 'Subheadline', req.tenant.name)}
              ${text('buttonLabel', 'Button label', 'Sign in')}
              ${text('footerText', 'Footer', 'Secured by Gatekeep')}
            </div>
            ${text('message', 'Message under the form', 'Trouble signing in? Contact it@example.com', true)}
            <label class="check"><input type="checkbox" name="hideFooter" value="1" ${b.hideFooter ? 'checked' : ''}> Hide the footer</label>
          </div>

          <div class="card"><h2>Links</h2><p class="muted" style="margin-top:0">Shown under the sign-in form. Use https:// links (or mailto: for help).</p>
            <div class="grid grid-2 tight">
              ${text('helpLabel', 'Help link text', 'Need help?')}
              <div><label for="helpUrl">Help link</label><input id="helpUrl" name="helpUrl" maxlength="500" value="${b.helpUrl ?? ''}" placeholder="mailto:it@example.com"></div>
              <div><label for="privacyUrl">Privacy policy</label><input id="privacyUrl" name="privacyUrl" maxlength="500" value="${b.privacyUrl ?? ''}" placeholder="https://example.com/privacy"></div>
              <div><label for="termsUrl">Terms of use</label><input id="termsUrl" name="termsUrl" maxlength="500" value="${b.termsUrl ?? ''}" placeholder="https://example.com/terms"></div>
            </div>
          </div>

          <div class="card"><h2>Dashboard</h2><p class="muted" style="margin-top:0">What people see after signing in.</p>
            ${text('dashboardTitle', 'Title', 'Hi {name}')}
            <div class="hint">Use <code>{name}</code> for the person's first name.</div>
            ${text('dashboardMessage', 'Message', 'Pick an app to sign in.', true)}
          </div>

          <div class="save-bar"><button type="submit">${icon('check', 16)} Save branding</button>
            ${Object.keys(saved).length ? html`<button class="secondary" type="submit" name="reset" value="1" data-confirm="Reset all branding to Gatekeep defaults? Uploaded images are deleted.">Reset to default</button>` : ''}
            <span class="hint" style="margin:0">Changes apply to everyone right after saving.</span></div>
        </form>

        <aside class="brand-side">
          <div class="section-title" style="margin-top:0">Live preview</div>
          <div class="lp" data-lp data-logo="${logo ?? ''}" data-bg="${bg ?? ''}" data-org="${req.tenant.name}" data-fonts="${JSON.stringify(FONT_STACKS)}">
            <div class="lp-card">
              <img class="lp-logo" alt="" src="${logo ?? '/assets/logo.svg'}">
              <div class="lp-h">${b.headline || 'Sign in'}</div>
              <div class="lp-sub">${b.subheadline || req.tenant.name}</div>
              <div class="lp-label">Email</div><div class="lp-input"></div>
              <div class="lp-label">Password</div><div class="lp-input"></div>
              <div class="lp-btn">${b.buttonLabel || 'Sign in'}</div>
              <div class="lp-msg"></div>
              <div class="lp-links"></div>
            </div>
            <div class="lp-foot"></div>
          </div>
          <p class="hint">Updates as you edit. Shown in light mode at a small size.</p>
          <div class="card share" style="margin-top:16px">
            <h2 style="margin-bottom:4px">Share with your users</h2>
            <p class="muted" style="margin-top:0">After signing in they see their apps.</p>
            <label class="label-txt">Sign-in link</label>${copyable(`${cfg.PUBLIC_URL}${base}/login`)}
            <label class="label-txt">My apps</label>${copyable(`${cfg.PUBLIC_URL}${base}/dashboard`)}
          </div>
        </aside>
      </div>`,
      o.error ? 400 : 200,
    );
  }

  app.get<{ Querystring: { error?: string } }>('/admin/branding', { preHandler: orgAdmin }, (req, reply) =>
    brandingPage(req, reply, req.query.error === 'toolarge' ? { error: 'That image is too large. Logos and icons can be up to 1 MB, backgrounds up to 2 MB.' } : {}),
  );

  app.post<{ Body: Upload }>('/admin/branding', { preHandler: orgAdmin, preValidation: app.csrfProtection }, async (req, reply) => {
    const body = req.body;
    const base = area.base(req.tenant);
    let next: TenantBranding = { ...(req.tenant.branding ?? {}) };

    if (field(body, 'reset') === '1') {
      next = {};
      for (const k of Object.keys(ORG_IMAGES)) await dropAsset(req, k);
    } else {
      const fail = (error: string) => brandingPage(req, reply, { error, draft: next });
      for (const k of Object.keys(DEFAULT_COLORS) as ColorKey[]) {
        const v = field(body, k).trim().toLowerCase();
        if (!v) continue;
        if (!HEX_COLOR.test(v)) return fail(`Pick a color like #1a73e8 (${k}).`);
        next[k] = v === DEFAULT_COLORS[k] ? undefined : v;
      }
      for (const k of Object.keys(OPTIONS) as OptionKey[]) {
        const v = field(body, k);
        next[k] = (OPTIONS[k] as readonly string[]).includes(v) && v !== OPTIONS[k][0] ? v : undefined;
      }
      for (const k of Object.keys(TEXT_LIMITS) as TextKey[]) next[k] = cleanText(field(body, k), TEXT_LIMITS[k]);
      for (const k of LINK_KEYS) {
        const r = cleanUrl(field(body, k));
        if (r.error) return fail(r.error);
        next[k] = r.value;
      }
      next.hideFooter = field(body, 'hideFooter') === '1' || undefined;
      for (const [k, prop] of Object.entries(ORG_IMAGES) as [OrgImage, (typeof ORG_IMAGES)[OrgImage]][]) {
        const img = file(body, k);
        if (field(body, `remove_${k}`) === '1') {
          await dropAsset(req, k);
          next[prop] = undefined;
        } else if (img) {
          const r = await store(req, k, img, `${base}/brand/${k}`, k === 'background' ? MAX_BACKGROUND_BYTES : MAX_IMAGE_BYTES);
          if (r.error) return fail(`${k === 'logo' ? 'Logo' : k === 'icon' ? 'Organization icon' : 'Background image'}: ${r.error}`);
          next[prop] = r.url;
        }
      }
      if (next.bgStyle === 'image' && !next.backgroundUrl) return fail('Upload a background image, or choose another background style.');
    }
    next = JSON.parse(JSON.stringify(next)) as TenantBranding; // drop undefined keys
    await db.update(tenants).set({ branding: next, updatedAt: new Date() }).where(eq(tenants.id, req.tenant.id));
    invalidateTenant(req.tenant.slug);
    req.tenant = { ...req.tenant, branding: next };
    await audit(db, req, { event: 'org.settings.changed', tenantId: req.tenant.id, actorUserId: req.auth!.user.id, metadata: { branding: Object.keys(next) } });
    return brandingPage(req, reply, { notice: field(body, 'reset') === '1' ? 'Branding reset to defaults.' : 'Branding saved.' });
  });

  // ── App icons ────────────────────────────────────────────────────
  app.post<{ Params: { id: string }; Body: Upload }>('/admin/apps/:id/icon', { preHandler: orgAdmin, preValidation: app.csrfProtection }, async (req, reply) => {
    const base = area.base(req.tenant);
    if (!isUuid(req.params.id)) return reply.code(404).send();
    const [a] = await db.select({ id: applications.id }).from(applications).where(and(eq(applications.id, req.params.id), eq(applications.tenantId, req.tenant.id))).limit(1);
    if (!a) return reply.code(404).send();
    const back = (q: string) => reply.redirect(`${base}/admin/apps/${a.id}?tab=settings&${q}`, 303);
    if (field(req.body, 'remove') === '1') {
      await dropAsset(req, `app:${a.id}`);
      await db.update(applications).set({ logoUrl: null, updatedAt: new Date() }).where(eq(applications.id, a.id));
      return back('icon=removed');
    }
    const img = file(req.body, 'icon');
    if (!img) return back('icon=missing');
    const r = await store(req, `app:${a.id}`, img, `${base}/brand/app/${a.id}`);
    if (r.error) return back(`icon=${r.error.startsWith('Images') ? 'toolarge' : 'badtype'}`);
    await db.update(applications).set({ logoUrl: r.url!, updatedAt: new Date() }).where(eq(applications.id, a.id));
    return back('icon=saved');
  });
}
