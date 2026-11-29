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
`;

export function page(title: string, body: Raw): string {
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="referrer" content="no-referrer"><title>${escape(title)}</title><style>${css}</style></head><body>${body.value}</body></html>`;
}
