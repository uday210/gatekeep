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

const css = `
:root{--bg:#f6f7f9;--card:#fff;--text:#1a1d21;--muted:#5f6b7a;--border:#dde1e6;--accent:#3b5bdb;--accent-text:#fff;--danger:#c92a2a;--danger-bg:#fff5f5}
@media (prefers-color-scheme:dark){:root{--bg:#111418;--card:#1a1e24;--text:#e8eaed;--muted:#9aa4b2;--border:#2c323a;--accent:#5c7cfa;--danger:#ff8787;--danger-bg:#2a1a1a}}
*{box-sizing:border-box}body{margin:0;font:15px/1.5 system-ui,-apple-system,Segoe UI,Roboto,sans-serif;background:var(--bg);color:var(--text)}
.wrap{max-width:400px;margin:10vh auto;padding:0 16px}.wide{max-width:960px;margin:32px auto}
.card{background:var(--card);border:1px solid var(--border);border-radius:12px;padding:28px}
h1{font-size:20px;margin:0 0 4px}p.sub{color:var(--muted);margin:0 0 20px}
label{display:block;font-size:13px;font-weight:600;margin:14px 0 6px}
input{width:100%;padding:10px 12px;border:1px solid var(--border);border-radius:8px;background:var(--bg);color:var(--text);font:inherit}
button{margin-top:20px;width:100%;padding:11px;border:0;border-radius:8px;background:var(--accent);color:var(--accent-text);font:inherit;font-weight:600;cursor:pointer}
button.link{width:auto;margin:0;padding:0;background:none;color:var(--accent);font-weight:500}
.err{background:var(--danger-bg);color:var(--danger);border-radius:8px;padding:10px 12px;margin-bottom:8px;font-size:14px}
header{display:flex;justify-content:space-between;align-items:center;gap:12px;margin-bottom:24px}
.muted{color:var(--muted)}a{color:var(--accent)}
.ok{background:color-mix(in srgb,var(--accent) 10%,transparent);border-radius:8px;padding:10px 12px;margin-bottom:16px;font-size:14px;word-break:break-all}
nav{display:flex;gap:16px;flex-wrap:wrap}
.row{display:flex;justify-content:space-between;align-items:center;gap:12px;margin-bottom:16px;flex-wrap:wrap}
.row h2{margin:0;font-size:17px}
a.btn,button.btn{display:inline-block;width:auto;margin:0;padding:8px 14px;border-radius:8px;background:var(--accent);color:var(--accent-text);text-decoration:none;font-weight:600;font-size:14px;border:0}
button.secondary{background:transparent;color:var(--accent);border:1px solid var(--border)}
button.danger{background:transparent;color:var(--danger);border:1px solid var(--border)}
.table-wrap{overflow-x:auto}table{width:100%;border-collapse:collapse;font-size:14px}
th,td{text-align:left;padding:10px 8px;border-bottom:1px solid var(--border);vertical-align:middle}th{color:var(--muted);font-weight:600;font-size:12px;text-transform:uppercase;letter-spacing:.03em}
.badge{display:inline-block;padding:2px 8px;border-radius:999px;font-size:12px;font-weight:600;border:1px solid var(--border)}
.badge.active{color:#2b8a3e}.badge.suspended,.badge.locked{color:var(--danger)}.badge.invited{color:#e67700}
.grid2{display:grid;grid-template-columns:1fr 1fr;gap:0 16px}@media(max-width:560px){.grid2{grid-template-columns:1fr}}
.hint{font-size:12px;color:var(--muted);margin-top:4px}
form.inline{display:inline}
dl{display:grid;grid-template-columns:max-content 1fr;gap:6px 16px;margin:0}dt{color:var(--muted)}dd{margin:0}
.stack>*+*{margin-top:16px}
`;

/** Signed-in console layout (super admin + org admin + user dashboard). */
export function consolePage(o: { title: string; subtitle: string; csrf: string; logoutAction: string; nav?: Raw; body: Raw }) {
  return page(
    o.title,
    html`<main class="wrap wide">
      <header><div><h1>${o.title}</h1><span class="muted">${o.subtitle}</span></div>
        ${o.nav ? html`<nav>${o.nav}</nav>` : ''}
        <form method="post" action="${o.logoutAction}"><input type="hidden" name="_csrf" value="${o.csrf}">
        <button class="link" type="submit">Sign out</button></form></header>
      <div class="stack">${o.body}</div>
    </main>`,
  );
}

export function page(title: string, body: Raw): string {
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="referrer" content="no-referrer"><title>${escape(title)}</title><style>${css}</style></head><body>${body.value}</body></html>`;
}
