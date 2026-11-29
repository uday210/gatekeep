import { CSS_URL, JS_URL } from './assets.js';
import { icon, logo, type IconName } from './icons.js';
/** Tiny server-side templating: auto-escapes interpolated values; nest with `raw()` / `html```. */

const ESC: Record<string, string> = { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' };

export class Raw {
  constructor(readonly value: string) {}
  toString() {
    return this.value;
  }
}

export const raw = (s: string) => new Raw(s);
export const escape = (s: unknown) => String(s ?? '').replace(/[&<>"']/g, (c) => ESC[c]!);

type Value = string | number | boolean | null | undefined | Raw | Value[];

const render = (v: Value): string =>
  v instanceof Raw ? v.value : Array.isArray(v) ? v.map(render).join('') : v === false || v == null ? '' : escape(v);

export function html(strings: TemplateStringsArray, ...values: Value[]): Raw {
  let out = strings[0]!;
  values.forEach((v, i) => (out += render(v) + strings[i + 1]!));
  return raw(out);
}


export type NavItem = { href: string; label: string; icon: IconName; key: string };
export type NavSection = { label?: string; items: NavItem[] };

export type ShellOpts = {
  title: string;
  /** Org chip in the top bar; omitted on the platform console. */
  org?: { name: string; tag: string };
  user: { email: string; name?: string | null };
  csrf: string;
  logoutAction: string;
  homeHref: string;
  /** Sidebar sections; omit for the end-user portal (top bar only). */
  nav?: NavSection[];
  active?: string;
  topLinks?: { href: string; label: string }[];
  menuLinks?: { href: string; label: string; icon: IconName }[];
  body: Raw;
};

const initials = (s: string) =>
  s
    .split(/[\s@._-]+/)
    .filter(Boolean)
    .slice(0, 2)
    .map((w) => w[0])
    .join('') || '?';

/** Signed-in layout: dark top bar (brand, org, user menu) + optional sidebar. */
export function shell(o: ShellOpts): string {
  const sidebar = o.nav
    ? html`<aside class="gk-side" aria-label="Main">
        ${o.nav.map(
          (sec) => html`${sec.label ? html`<div class="label">${sec.label}</div>` : ''}
            ${sec.items.map(
              (i) => html`<a href="${i.href}" class="${o.active === i.key ? 'active' : ''}" ${o.active === i.key ? raw('aria-current="page"') : ''}>${icon(i.icon)}${i.label}</a>`,
            )}`,
        )}
        <div class="spacer"></div>
      </aside>`
    : '';
  const body = html`<header class="gk-top">
      <a class="gk-brand" href="${o.homeHref}">${logo()}<span>Gatekeep</span></a>
      ${o.org
        ? html`<span class="gk-sep"></span>
          <div class="gk-org"><span class="gk-org-mark">${o.org.name.slice(0, 1).toUpperCase()}</span>
            <span class="gk-org-name">${o.org.name}</span><span class="gk-org-tag">${o.org.tag}</span></div>`
        : ''}
      <div class="gk-top-right">
        ${(o.topLinks ?? []).map((l) => html`<a class="gk-toplink" href="${l.href}">${l.label}</a>`)}
        <details class="gk-menu">
          <summary aria-label="Account menu"><span class="gk-avatar">${initials(o.user.name || o.user.email)}</span></summary>
          <div class="gk-menu-panel">
            <div class="who"><strong>${o.user.name || o.user.email}</strong>${o.user.name ? html`<div>${o.user.email}</div>` : ''}</div>
            ${(o.menuLinks ?? []).map((l) => html`<a href="${l.href}">${icon(l.icon)}${l.label}</a>`)}
            <form method="post" action="${o.logoutAction}"><input type="hidden" name="_csrf" value="${o.csrf}">
              <button type="submit">${icon('logout')}Sign out</button></form>
          </div>
        </details>
      </div>
    </header>
    ${o.nav
      ? html`<div class="gk-shell">${sidebar}<main class="gk-main"><div class="gk-container">${o.body}</div></main></div>`
      : html`<main class="gk-main" style="max-width:1160px;margin:0 auto">${o.body}</main>`}`;
  return page(o.title, body);
}

/** Centered card used by sign-in, MFA, invite and error pages. */
export function authPage(title: string, inner: Raw, opts: { orgName?: string } = {}): string {
  return page(
    title,
    html`<main class="auth"><div class="auth-card">
      <div class="brand">${logo(40)}${opts.orgName ? html`<div class="subtle" style="font-size:13px;font-weight:600;letter-spacing:.04em;text-transform:uppercase">${opts.orgName}</div>` : ''}</div>
      ${inner}
    </div><div class="auth-foot" style="position:fixed;bottom:16px;left:0;right:0">Secured by Gatekeep</div></main>`,
  );
}

/** Legacy console layout, kept for pages not yet moved to shell(). */
export function consolePage(o: { title: string; subtitle: string; csrf: string; logoutAction: string; nav?: Raw; body: Raw }) {
  return page(
    o.title,
    html`<main class="gk-main" style="max-width:1160px;margin:0 auto">
      <div class="page-head"><div><h1>${o.title}</h1><p>${o.subtitle}</p></div>
        <div style="display:flex;gap:16px;align-items:center">${o.nav ?? ''}
        <form method="post" action="${o.logoutAction}"><input type="hidden" name="_csrf" value="${o.csrf}">
        <button class="secondary sm" type="submit">Sign out</button></form></div></div>
      <div class="stack">${o.body}</div>
    </main>`,
  );
}

/** Value with a copy-to-clipboard button. */
export function copyable(value: string, opts: { block?: boolean } = {}): Raw {
  return html`<span class="kv-copy"><code>${value}</code><button type="button" class="copy" data-copy="${value}" title="Copy" aria-label="Copy">${icon('copy', 16)}</button></span>${opts.block ? '' : ''}`;
}

/** Brand-coloured monogram tile (connectors and apps). */
export function monogram(text: string, color: string, size: 'md' | 'lg' = 'md'): Raw {
  return html`<span class="mono-tile ${size === 'lg' ? 'lg' : ''}" style="background:${color}">${text}</span>`;
}

export function page(title: string, body: Raw): string {
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="referrer" content="no-referrer"><meta name="color-scheme" content="light dark"><title>${escape(title)} · Gatekeep</title><link rel="stylesheet" href="${CSS_URL}"><script src="${JS_URL}" defer></script></head><body>${body.value}</body></html>`;
}
