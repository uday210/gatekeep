import { createHash } from 'node:crypto';

/** Light / dark design tokens (also used to force a scheme for branded orgs). */
export const LIGHT_TOKENS = `--bg:#f4f5f7;--surface:#fff;--surface-2:#f6f7f9;--text:#1b1f24;--muted:#5b6472;--subtle:#868e9a;--border:#e1e4e8;--border-strong:#cdd2d9;--accent:#1f5fc8;--accent-hover:#184fa8;--accent-soft:#edf3fc;--accent-text:#fff;--ok:#1a7f4b;--ok-soft:#eaf6ef;--warn:#9a5b00;--warn-soft:#fdf5e7;--danger:#c0341d;--danger-soft:#fcefed;--top:#fff;--top-text:#1b1f24;--top-muted:#5b6472;--shadow:none;--shadow-lg:0 4px 14px rgba(16,24,40,.08);--radius:6px;--mono:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;`;
export const DARK_TOKENS = `--bg:#0f1115;--surface:#16191e;--surface-2:#1c2026;--text:#e6e8eb;--muted:#a0a7b2;--subtle:#7b838f;--border:#2a2f37;--border-strong:#383e48;--accent:#5b9bff;--accent-hover:#7aaeff;--accent-soft:#16233a;--accent-text:#0f1115;--ok:#5fcf93;--ok-soft:#12271c;--warn:#e9b25c;--warn-soft:#2a2112;--danger:#ff8a78;--danger-soft:#2c1714;--top:#16191e;--top-text:#e6e8eb;--top-muted:#a0a7b2;--shadow:none;--shadow-lg:0 6px 20px rgba(0,0,0,.45);`;

/** Gatekeep design system. Served as /assets/gk.css (external so CSP can stay strict). */
export const CSS = `
:root{${LIGHT_TOKENS}}
@media (prefers-color-scheme:dark){:root{${DARK_TOKENS}}}
*{box-sizing:border-box}
html,body{margin:0}
body{font:15px/1.55 Inter,system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;background:var(--bg);color:var(--text);-webkit-font-smoothing:antialiased}
a{color:var(--accent);text-decoration:none}a:hover{text-decoration:underline}
code,pre,.mono{font-family:var(--mono);font-size:13px}
code{background:var(--surface-2);border:1px solid var(--border);border-radius:6px;padding:1px 6px}
h1{font-size:28px;line-height:1.2;margin:0;letter-spacing:-.01em}
h2{font-size:18px;margin:0 0 4px}h3{font-size:15px;margin:0 0 4px}
p{margin:0 0 12px}
.muted{color:var(--muted)}.subtle{color:var(--subtle)}.hint{font-size:13px;color:var(--muted);margin-top:6px}
.sr-only{position:absolute;width:1px;height:1px;overflow:hidden;clip:rect(0 0 0 0)}

/* ── Top bar ── */
.gk-top{position:sticky;top:0;z-index:20;height:56px;background:var(--top);color:var(--top-text);display:flex;align-items:center;gap:14px;padding:0 16px}
.gk-brand{display:flex;align-items:center;gap:10px;color:var(--top-text);font-weight:700;letter-spacing:.01em;font-size:16px}
.gk-brand:hover{text-decoration:none}
.gk-sep{width:1px;height:24px;background:#2a2f3a}
.gk-org{display:flex;align-items:center;gap:10px;min-width:0}
.gk-org-mark{width:30px;height:30px;border-radius:8px;background:#e9ebf0;color:#101217;display:grid;place-items:center;font-weight:700;font-size:14px;flex:none}
.gk-org-name{font-weight:600;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;max-width:240px}
.gk-org-tag{display:inline-block;white-space:nowrap;font-size:11px;font-weight:700;letter-spacing:.06em;text-transform:uppercase;background:#2c3550;color:#c7cffc;border-radius:999px;padding:1px 8px}
.gk-top-right{margin-left:auto;display:flex;align-items:center;gap:6px}
.gk-top a.gk-toplink{color:var(--top-muted);padding:6px 10px;border-radius:8px}
.gk-top a.gk-toplink:hover{color:var(--top-text);background:#1b1f28;text-decoration:none}
.gk-menu{position:relative}
.gk-menu>summary{list-style:none;cursor:pointer;display:flex;align-items:center;gap:8px;padding:4px;border-radius:999px}
.gk-menu>summary::-webkit-details-marker{display:none}
.gk-avatar{width:32px;height:32px;border-radius:999px;background:#e8590c;color:#fff;display:grid;place-items:center;font-weight:700;font-size:13px;text-transform:uppercase}
.gk-menu-panel{position:absolute;right:0;top:44px;min-width:240px;background:var(--surface);color:var(--text);border:1px solid var(--border);border-radius:12px;box-shadow:var(--shadow-lg);padding:6px}
.gk-menu-panel .who{padding:10px 12px;border-bottom:1px solid var(--border);margin-bottom:6px}
.gk-menu-panel .who div{font-size:13px;color:var(--muted);word-break:break-all}
.gk-menu-panel a,.gk-menu-panel button{display:flex;align-items:center;gap:10px;width:100%;padding:8px 12px;border-radius:8px;color:var(--text);background:none;border:0;font:inherit;text-align:left;cursor:pointer}
.gk-menu-panel a:hover,.gk-menu-panel button:hover{background:var(--surface-2);text-decoration:none}

/* ── Shell ── */
.gk-shell{display:grid;grid-template-columns:248px minmax(0,1fr);min-height:calc(100vh - 56px)}
.gk-side{border-right:1px solid var(--border);background:var(--surface);padding:16px 12px;display:flex;flex-direction:column;gap:2px;position:sticky;top:56px;height:calc(100vh - 56px);overflow:auto}
.gk-side .label{font-size:11px;font-weight:700;letter-spacing:.08em;text-transform:uppercase;color:var(--subtle);padding:14px 12px 6px}
.gk-side a{display:flex;align-items:center;gap:12px;padding:8px 12px;border-radius:8px;color:var(--text);font-weight:500}
.gk-side a svg{color:var(--muted);flex:none}
.gk-side a:hover{background:var(--surface-2);text-decoration:none}
.gk-side a.active{background:var(--accent-soft);color:var(--accent)}.gk-side a.active svg{color:var(--accent)}
.gk-side .spacer{flex:1}
.gk-main{padding:32px 40px 64px;min-width:0}
.gk-container{max-width:1160px}
@media (max-width:480px){.gk-org-tag{display:none}}
@media (max-width:900px){
  .gk-shell{grid-template-columns:minmax(0,1fr)}
  .gk-side{position:static;height:auto;flex-direction:row;overflow-x:auto;min-width:0;max-width:100vw;border-right:0;border-bottom:1px solid var(--border);padding:8px 12px}
  .gk-side .label,.gk-side .spacer{display:none}
  .gk-side a{white-space:nowrap}
  .gk-main{padding:24px 16px 48px}
  .gk-org-name{max-width:120px}.gk-top .gk-toplink,.gk-sep{display:none}
}

/* ── Page header ── */
.page-head{display:flex;align-items:flex-start;justify-content:space-between;gap:16px;margin-bottom:24px;flex-wrap:wrap}
.page-head p{margin:6px 0 0;color:var(--muted)}
.back{display:inline-flex;align-items:center;gap:6px;color:var(--muted);margin-bottom:14px;font-size:14px}
.app-head{display:flex;gap:16px;align-items:center;margin-bottom:20px}
.app-head h1{font-size:24px}
.meta{display:flex;align-items:center;gap:8px;flex-wrap:wrap;color:var(--muted);font-size:14px;margin-top:4px}
.chip{display:inline-flex;align-items:center;gap:6px;font-family:var(--mono);font-size:12.5px;background:var(--surface-2);border:1px solid var(--border);border-radius:6px;padding:2px 8px;color:var(--text)}

/* ── Tabs ── */
.tabs{display:flex;gap:4px;border-bottom:1px solid var(--border);margin-bottom:24px;overflow-x:auto}
.tabs a{padding:10px 14px;color:var(--muted);font-weight:500;border-bottom:2px solid transparent;margin-bottom:-1px;white-space:nowrap}
.tabs a:hover{color:var(--text);text-decoration:none}
.tabs a.active{color:var(--text);border-bottom-color:var(--accent);font-weight:600}

/* ── Cards & layout ── */
.card{background:var(--surface);border:1px solid var(--border);border-radius:var(--radius);padding:24px;box-shadow:var(--shadow)}
.card+.card,.stack>*+*{margin-top:16px}
.card-head{display:flex;justify-content:space-between;align-items:center;gap:12px;margin-bottom:16px;flex-wrap:wrap}
.row{display:flex;justify-content:space-between;align-items:center;gap:12px;margin-bottom:16px;flex-wrap:wrap}
.row h2{margin:0}
.grid{display:grid;gap:16px}
.grid-2{grid-template-columns:repeat(2,minmax(0,1fr))}.grid-3{grid-template-columns:repeat(3,minmax(0,1fr))}.grid-4{grid-template-columns:repeat(4,minmax(0,1fr))}
@media (max-width:1100px){.grid-4{grid-template-columns:repeat(2,minmax(0,1fr))}.grid-3{grid-template-columns:repeat(2,minmax(0,1fr))}}
@media (max-width:640px){.grid-2,.grid-3,.grid-4{grid-template-columns:1fr}}
.grid2{display:grid;grid-template-columns:1fr 1fr;gap:0 16px}@media(max-width:640px){.grid2{grid-template-columns:1fr}}
.section-title{font-size:20px;font-weight:700;margin:32px 0 14px}

/* Hero */
.hero{display:flex;gap:24px;align-items:center;justify-content:space-between;background:linear-gradient(135deg,var(--surface) 55%,var(--accent-soft));border:1px solid var(--border);border-radius:16px;padding:32px;flex-wrap:wrap}
.hero h2{font-size:22px;margin-bottom:8px}.hero p{color:var(--muted);max-width:560px}
.hero-art{display:grid;grid-template-columns:repeat(4,52px);gap:12px}
.hero-art span{width:52px;height:52px;border-radius:14px;display:grid;place-items:center;font-weight:800;color:#fff;font-size:15px;box-shadow:var(--shadow-lg)}
@media (max-width:760px){.hero-art{display:none}}

/* Stats */
.stat{background:var(--surface);border:1px solid var(--border);border-radius:var(--radius);padding:18px 20px}
.stat .n{font-size:28px;font-weight:700;letter-spacing:-.02em}
.stat .l{color:var(--muted);font-size:13px}

/* Feature/next-step cards */
.step{display:flex;gap:16px;align-items:flex-start;background:var(--surface);border:1px solid var(--border);border-radius:var(--radius);padding:20px}
.step .ico{width:44px;height:44px;border-radius:12px;background:var(--accent-soft);color:var(--accent);display:grid;place-items:center;flex:none}
.step h3{margin-bottom:4px}.step p{color:var(--muted);font-size:14px}
.step .done{color:var(--ok);font-size:13px;font-weight:600;display:inline-flex;gap:6px;align-items:center}

/* Catalog tiles */
.tile{display:flex;align-items:center;gap:14px;background:var(--surface);border:1px solid var(--border);border-radius:var(--radius);padding:16px 18px;color:var(--text);transition:border-color .12s,box-shadow .12s,transform .12s;position:relative}
a.tile:hover{border-color:var(--accent);box-shadow:var(--shadow-lg);text-decoration:none;transform:translateY(-1px)}
.tile .t-name{font-weight:600}.tile .t-sub{font-size:13px;color:var(--muted)}
.tile.disabled{opacity:.6;cursor:not-allowed}
.tile .soon{position:absolute;top:10px;right:10px}
.type-card{display:flex;flex-direction:column;align-items:center;text-align:center;gap:10px;padding:24px 18px}
.type-card .t-ex{font-size:12.5px;color:var(--subtle)}
.mono-tile{width:44px;height:44px;border-radius:10px;display:grid;place-items:center;font-weight:800;font-size:15px;color:#fff;flex:none;letter-spacing:-.02em}
.mono-tile.lg{width:56px;height:56px;border-radius:14px;font-size:20px}
.mono-tile.neutral{background:var(--surface-2);color:var(--text);border:1px solid var(--border)}

/* Portal (user dashboard) app grid */
.apps-grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(180px,1fr));gap:16px}
.app-tile{display:flex;flex-direction:column;align-items:center;gap:12px;text-align:center;background:var(--surface);border:1px solid var(--border);border-radius:16px;padding:24px 16px;color:var(--text);transition:all .12s}
a.app-tile:hover{border-color:var(--accent);box-shadow:var(--shadow-lg);transform:translateY(-2px);text-decoration:none}
.app-tile .a-name{font-weight:600}.app-tile .a-sub{font-size:12.5px;color:var(--muted)}

/* Forms */
label,.label-txt{display:block;font-size:13.5px;font-weight:600;margin:16px 0 6px}
input:not([type=checkbox]):not([type=radio]),select,textarea{width:100%;padding:10px 12px;border:1px solid var(--border-strong);border-radius:8px;background:var(--surface);color:var(--text);font:inherit;transition:border-color .12s,box-shadow .12s}
textarea{font-family:var(--mono);font-size:13px;resize:vertical}
input:focus,select:focus,textarea:focus{outline:0;border-color:var(--accent);box-shadow:0 0 0 3px var(--accent-soft)}
input[readonly]{background:var(--surface-2)}
.check{display:flex;gap:10px;align-items:flex-start;font-weight:500;margin:12px 0}
.check input{margin-top:4px}
.search{position:relative}.search svg{position:absolute;left:12px;top:50%;transform:translateY(-50%);color:var(--subtle)}
.search input{padding-left:38px!important}

/* Buttons */
button,.btn{display:inline-flex;align-items:center;justify-content:center;gap:8px;padding:10px 16px;border-radius:8px;border:1px solid transparent;background:var(--accent);color:var(--accent-text);font:inherit;font-weight:600;font-size:14px;cursor:pointer;text-decoration:none;white-space:nowrap}
button:hover,.btn:hover{background:var(--accent-hover);text-decoration:none}
.btn.secondary,button.secondary{background:var(--surface);color:var(--text);border-color:var(--border-strong)}
.btn.secondary:hover,button.secondary:hover{background:var(--surface-2)}
.btn.danger,button.danger{background:var(--surface);color:var(--danger);border-color:var(--border-strong)}
.btn.danger:hover,button.danger:hover{background:var(--danger-soft)}
.btn.sm,button.sm{padding:6px 10px;font-size:13px}
button.link{background:none;border:0;color:var(--accent);padding:0;font-weight:500}
button.block,.btn.block{width:100%}
form.inline{display:inline}
.actions{display:flex;gap:8px;flex-wrap:wrap;margin-top:20px}
.copy{background:none;border:0;padding:4px;color:var(--muted);border-radius:6px}
.copy:hover{background:var(--surface-2);color:var(--text)}
.copy.copied{color:var(--ok)}

/* Feedback */
.ok,.alert-ok{background:var(--ok-soft);color:var(--ok);border:1px solid color-mix(in srgb,var(--ok) 25%,transparent);border-radius:10px;padding:12px 14px;margin-bottom:16px;font-size:14px;word-break:break-word}
.ok code{color:var(--text)}
.err{background:var(--danger-soft);color:var(--danger);border:1px solid color-mix(in srgb,var(--danger) 25%,transparent);border-radius:10px;padding:12px 14px;margin-bottom:16px;font-size:14px}
.info{background:var(--accent-soft);border:1px solid color-mix(in srgb,var(--accent) 25%,transparent);border-radius:10px;padding:12px 14px;font-size:14px;display:flex;gap:10px;align-items:flex-start}
.info svg{color:var(--accent);flex:none;margin-top:2px}
.badge{display:inline-flex;align-items:center;gap:4px;padding:2px 9px;border-radius:999px;font-size:12px;font-weight:600;background:var(--surface-2);color:var(--muted);border:1px solid var(--border)}
.badge.active,.badge.on{background:var(--ok-soft);color:var(--ok);border-color:transparent}
.badge.invited,.badge.soon{background:var(--warn-soft);color:var(--warn);border-color:transparent}
.badge.suspended,.badge.locked,.badge.disabled{background:var(--danger-soft);color:var(--danger);border-color:transparent}
.badge.accent{background:var(--accent-soft);color:var(--accent);border-color:transparent}

/* Tables & key-values */
.table-wrap{overflow-x:auto;margin:0 -4px}
table{width:100%;border-collapse:collapse;font-size:14px}
th,td{text-align:left;padding:12px 10px;border-bottom:1px solid var(--border);vertical-align:middle}
th{color:var(--subtle);font-weight:600;font-size:12px;text-transform:uppercase;letter-spacing:.05em}
tr:last-child td{border-bottom:0}
.cell-app{display:flex;align-items:center;gap:12px}
dl,.kv{display:grid;grid-template-columns:minmax(140px,max-content) 1fr;gap:12px 24px;margin:0;align-items:baseline}
dt{color:var(--muted);font-size:14px}dd{margin:0;min-width:0}
.kv-copy{display:flex;align-items:center;gap:6px;min-width:0}
.kv-copy code{overflow-wrap:anywhere}
@media (max-width:640px){dl,.kv{grid-template-columns:1fr;gap:4px}dd{margin-bottom:10px}}

/* Quickstart */
.qs-step{display:grid;grid-template-columns:36px minmax(0,1fr);gap:16px;padding:20px 0;border-top:1px solid var(--border)}
.qs-step:first-of-type{border-top:0;padding-top:4px}
.qs-num{width:32px;height:32px;border-radius:999px;background:var(--accent);color:var(--accent-text);display:grid;place-items:center;font-weight:700;font-size:14px}
.qs-step h3{font-size:16px;margin:4px 0 6px}
.codeblock{position:relative;background:#0f1117;color:#e6e8ee;border-radius:10px;padding:16px;overflow:auto;font-family:var(--mono);font-size:12.5px;line-height:1.6;margin:10px 0 0;white-space:pre}
.codeblock .copy{position:absolute;top:8px;right:8px;color:#9aa2b1}
.codeblock .copy:hover{background:#1d2130;color:#fff}
.fields{border:1px solid var(--border);border-radius:10px;overflow:hidden;margin-top:10px}
.fields .f{display:grid;grid-template-columns:minmax(180px,34%) 1fr;gap:12px;padding:10px 14px;border-top:1px solid var(--border);align-items:center}
.fields .f:first-child{border-top:0}
.fields .f .k{color:var(--muted);font-size:14px}
@media (max-width:640px){.fields .f{grid-template-columns:1fr;gap:4px}}

/* Activity */
.ev{display:grid;grid-template-columns:34px 1fr auto;gap:12px;padding:12px 0;border-top:1px solid var(--border);align-items:center}
.ev:first-child{border-top:0}
.ev .dot{width:30px;height:30px;border-radius:999px;display:grid;place-items:center;background:var(--surface-2);color:var(--muted)}
.ev .dot.good{background:var(--ok-soft);color:var(--ok)}.ev .dot.bad{background:var(--danger-soft);color:var(--danger)}
.ev .what{font-weight:500}.ev .who{font-size:13px;color:var(--muted)}.ev time{font-size:13px;color:var(--subtle);white-space:nowrap}
.empty{text-align:center;padding:40px 16px;color:var(--muted)}
.empty .mono-tile{margin:0 auto 12px}

/* Auth pages */
.auth{min-height:100vh;display:grid;place-items:center;padding:32px 16px;background:radial-gradient(1200px 600px at 50% -10%,var(--accent-soft),transparent),var(--bg)}
.auth-card{width:100%;max-width:400px;background:var(--surface);border:1px solid var(--border);border-radius:16px;padding:36px 32px;box-shadow:var(--shadow-lg)}
.auth-card .brand{display:flex;flex-direction:column;align-items:center;gap:10px;margin-bottom:20px;text-align:center}
.auth-card h1{font-size:22px;text-align:center}
.auth-card .sub{text-align:center;color:var(--muted);margin:6px 0 20px}
.auth-card button[type=submit]{width:100%;margin-top:20px;padding:12px}
.auth-foot{margin-top:18px;text-align:center;font-size:13px;color:var(--subtle)}
.qr{background:#fff;padding:10px;border-radius:12px;width:212px;margin:8px auto;border:1px solid var(--border)}
/* Centered card pages (sign-in, MFA, invite, errors) */
main.wrap{min-height:100vh;display:grid;place-items:center;padding:40px 16px;background:radial-gradient(1200px 600px at 50% -10%,var(--accent-soft),transparent),var(--bg)}
main.wrap>.card{width:100%;max-width:420px;border-radius:16px;padding:36px 32px;box-shadow:var(--shadow-lg)}
main.wrap>.card::before{content:"";display:block;width:44px;height:44px;margin:0 auto 18px;background:url(/assets/logo.svg) center/contain no-repeat}
main.wrap>.card>h1{font-size:22px;text-align:center}
main.wrap>.card>p.sub{text-align:center}
main.wrap>.card button[type=submit]{width:100%;margin-top:20px;padding:12px}
main.wrap>.card form.inline button[type=submit],main.wrap>.card .btn{width:auto}
main.wrap::after{content:"Secured by Gatekeep";font-size:12.5px;color:var(--subtle);margin-top:16px}
main.wrap{grid-template-rows:1fr auto}
p.sub{color:var(--muted);margin:6px 0 20px}
section[data-section]{margin-bottom:4px}
.catalog-bar{display:flex;gap:12px;align-items:center;flex-wrap:wrap;margin-bottom:8px}
.catalog-bar .search{flex:1;min-width:240px;max-width:520px}
.chips{display:flex;gap:6px;flex-wrap:wrap}
.chip-btn{background:var(--surface);color:var(--text);border:1px solid var(--border);border-radius:999px;padding:6px 14px;font-size:13px;font-weight:600;cursor:pointer}
.chip-btn:hover{border-color:var(--accent)}
.chip-btn.active{background:var(--accent);border-color:var(--accent);color:var(--accent-text)}
.chip-btn.active .subtle{color:rgba(255,255,255,.8)}
.badge.saml{background:color-mix(in srgb,#0e9f6e 14%,transparent);color:#0b7a55}
ol.checklist{list-style:none;margin:8px 0 0;padding:0;display:grid;grid-template-columns:repeat(auto-fit,minmax(200px,1fr));gap:12px}
ol.checklist li{display:flex;gap:10px;align-items:flex-start;padding:12px;border:1px solid var(--border);border-radius:10px;background:var(--surface)}
ol.checklist .ck{flex:none;width:22px;height:22px;border-radius:50%;border:2px solid var(--border);display:grid;place-items:center;color:#fff}
ol.checklist li.done .ck{background:var(--good,#0e9f6e);border-color:var(--good,#0e9f6e)}
details.trouble{border-top:1px solid var(--border);padding:12px 0}
details.trouble:first-of-type{border-top:0}
details.trouble>summary{cursor:pointer;font-weight:600;list-style-position:outside}
.trouble-fix{color:var(--muted);margin-top:8px;line-height:1.55}
/* docs */
.docs-tag{color:#c9cdf9;font-weight:600;font-size:14px}
.docs{display:grid;grid-template-columns:260px minmax(0,1fr);min-height:calc(100vh - 56px)}
.docs-nav{border-right:1px solid var(--border);padding:20px 12px;background:var(--surface);position:sticky;top:0;align-self:start;max-height:calc(100vh - 56px);overflow:auto}
.docs-nav a{display:block;padding:6px 12px;border-radius:8px;color:var(--text);font-size:14px;text-decoration:none}
.docs-nav a:hover{background:var(--surface-2)}
.docs-nav a.active{background:color-mix(in srgb,var(--accent) 12%,transparent);color:var(--accent);font-weight:600}
.docs-nav .label{font-size:11px;font-weight:700;letter-spacing:.06em;text-transform:uppercase;color:var(--subtle);margin:18px 12px 6px}
.docs-main{padding:32px 40px 64px;max-width:960px;min-width:0}
.docs-main h1{font-size:30px;margin:0 0 8px}
.docs-main h2{font-size:20px;margin:36px 0 12px;scroll-margin-top:16px}
.docs-main p,.docs-main li{line-height:1.65}
.docs-main .lead{font-size:17px;color:var(--muted);margin:0 0 20px}
.docs-main .part{display:inline-block;font-size:12px;font-weight:700;letter-spacing:.04em;text-transform:uppercase;background:var(--accent);color:#fff;border-radius:6px;padding:2px 8px;margin-right:8px;vertical-align:middle}
ol.doc-steps{padding-left:20px}ol.doc-steps>li{margin-bottom:10px}
table.doc-table{width:100%;border-collapse:collapse;margin:8px 0 16px;font-size:14px}
table.doc-table td,table.doc-table th{border-bottom:1px solid var(--border);padding:10px 8px;text-align:left;vertical-align:top}
table.doc-table code{word-break:break-all}
@media (max-width:900px){.docs{grid-template-columns:1fr}.docs-nav{position:static;max-height:none;border-right:0;border-bottom:1px solid var(--border);display:flex;flex-wrap:wrap;gap:4px}.docs-nav .label{width:100%;margin:10px 12px 2px}.docs-main{padding:24px 16px 48px}}
/* branding + icons */
img.app-icon{width:44px;height:44px;border-radius:10px;object-fit:contain;background:#fff;border:1px solid var(--border);flex:none}
img.app-icon.lg{width:56px;height:56px;border-radius:14px}
.logo-row{display:flex;align-items:center;gap:14px;flex-wrap:wrap;margin:6px 0}
.icon-form{display:flex;gap:8px;align-items:center;flex-wrap:wrap}
.icon-form input[type=file],.logo-row input[type=file]{width:auto;max-width:100%;padding:6px;border-style:dashed}
.logo-preview{height:48px;max-width:200px;object-fit:contain;border:1px solid var(--border);border-radius:10px;padding:6px;background:#fff}
.logo-preview.empty{width:48px;display:grid;place-items:center;font-weight:700;font-size:20px;color:var(--muted);background:var(--surface-2)}
.color-row{display:flex;align-items:center;gap:10px}
.color-row input[type=color]{width:52px;height:40px;padding:2px;border-radius:8px;cursor:pointer}
.brand-grid{margin-top:16px;display:grid;grid-template-columns:minmax(0,1.2fr) minmax(0,1fr);gap:16px;align-items:start}
@media (max-width:900px){.brand-grid{grid-template-columns:minmax(0,1fr)}}
.brand-preview{border:1px solid var(--border);border-radius:16px;padding:28px 16px;display:grid;place-items:center;background:radial-gradient(600px 300px at 50% -10%,var(--accent-soft),transparent),var(--bg)}
.bp-card{width:100%;max-width:300px;background:var(--surface);border:1px solid var(--border);border-radius:14px;padding:24px 20px;box-shadow:var(--shadow-lg);text-align:center}
.bp-logo{display:block;height:40px;max-width:160px;object-fit:contain;margin:0 auto 12px}
.bp-default{width:40px;background:url(/assets/logo.svg) center/contain no-repeat}
.bp-title{font-weight:700;font-size:18px}.bp-sub{color:var(--muted);font-size:13px;margin-bottom:14px}
.bp-input{height:32px;border:1px solid var(--border);border-radius:8px;margin:8px 0;background:var(--surface)}
.bp-btn{margin-top:12px;background:var(--accent);color:var(--accent-text);border-radius:8px;padding:8px;font-weight:600;font-size:14px}
.bp-msg,.brand-msg{color:var(--muted);font-size:13px;margin:16px 0 0;text-align:center;white-space:pre-line}
.file-err{width:100%;margin:8px 0 0}
.brand-layout{display:grid;grid-template-columns:minmax(0,1fr) 380px;gap:20px;align-items:start}
.brand-side{position:sticky;top:16px}
@media (max-width:1100px){.brand-layout{grid-template-columns:minmax(0,1fr)}.brand-side{position:static;order:-1}}
.brand-form .card{margin-bottom:16px}
.grid.tight{gap:4px 16px}
.preset-row{display:flex;flex-wrap:wrap;gap:10px}
.preset{background:var(--surface);color:var(--text);border:1px solid var(--border);border-radius:12px;padding:8px 12px 8px 8px;display:inline-flex;align-items:center;gap:10px;font-weight:600;font-size:13px}
.preset:hover{border-color:var(--accent);background:var(--surface)}
.preset.active{border-color:var(--accent);box-shadow:0 0 0 3px var(--accent-soft)}
.preset .sw{width:44px;height:32px;border-radius:8px;display:grid;place-items:center;border:1px solid rgba(0,0,0,.08)}
.preset .sw i{width:22px;height:18px;border-radius:4px;display:grid;place-items:end center;padding-bottom:3px}
.preset .sw b{width:14px;height:4px;border-radius:2px}
.logo-preview.square{width:48px;height:48px;object-fit:contain}
.lp{border:1px solid var(--border);border-radius:16px;padding:28px 20px 14px;display:grid;justify-items:center;gap:12px;min-height:440px;align-content:center;transition:background .2s}
.lp-card{width:100%;max-width:280px;background:#fff;border:1px solid rgba(0,0,0,.06);padding:22px 20px;text-align:left;transition:all .2s}
.lp-logo{display:block;height:40px;max-width:160px;object-fit:contain;margin:0 auto 12px}
.lp-h{font-weight:700;font-size:17px;text-align:center}
.lp-sub{font-size:12.5px;text-align:center;margin:2px 0 10px}
.lp-label{font-size:11.5px;font-weight:600;margin-top:8px}
.lp-input{height:30px;border:1px solid #e3e6eb;border-radius:7px;margin-top:4px}
.lp-btn{margin-top:14px;padding:8px;text-align:center;font-weight:600;font-size:13.5px}
.lp-msg{font-size:12px;text-align:center;margin-top:12px;white-space:pre-line}
.lp-links{font-size:12px;text-align:center;margin-top:8px;font-weight:600}
.lp-foot{font-size:11.5px}
.save-bar{position:sticky;bottom:0;z-index:5;display:flex;gap:12px;align-items:center;flex-wrap:wrap;background:color-mix(in srgb,var(--bg) 92%,transparent);backdrop-filter:blur(6px);border-top:1px solid var(--border);padding:14px 0;margin-top:8px}
nav.brand-links{display:flex;justify-content:center;gap:16px;flex-wrap:wrap;margin-top:12px;font-size:13px;font-weight:600}
.chip-list{display:flex;flex-wrap:wrap;gap:6px}
a.tag{display:inline-block;font-size:13px;font-weight:600;padding:2px 10px;border-radius:999px;background:var(--accent-soft);color:var(--accent);text-decoration:none}
a.tag:hover{text-decoration:none;filter:brightness(.97)}
.export-row{display:flex;gap:8px;flex-wrap:wrap}
.create-row{display:flex;gap:8px;flex-wrap:wrap;align-items:flex-end}
.create-row label{margin-top:0}
.label-row{display:flex;justify-content:space-between;align-items:baseline;gap:8px}
.label-row a.forgot{font-size:13px;font-weight:500}
.card.share{border-color:color-mix(in srgb,var(--accent) 30%,var(--border))}
details.disclosure{margin:16px 0 4px;border:1px solid var(--border);border-radius:10px;padding:10px 14px;background:var(--surface-2,transparent)}
details.disclosure>summary{cursor:pointer;font-weight:600;font-size:14px;color:var(--accent)}
details.disclosure[open]>summary{margin-bottom:8px}
/* ════ Enterprise console layer (overrides the rules above) ════ */
body{font-size:14px;line-height:1.5}
h1{font-size:22px;font-weight:600;letter-spacing:-.005em}
h2{font-size:16px;font-weight:600}
h3{font-size:14px;font-weight:600}
code{border-radius:3px}
.gk-top{height:52px;border-bottom:1px solid var(--border);gap:12px}
.gk-brand{font-weight:600;font-size:15px;gap:8px}
.gk-sep{background:var(--border);height:20px}
.gk-org{gap:8px}
.gk-org-mark{width:24px;height:24px;border-radius:4px;background:var(--surface-2);color:var(--text);border:1px solid var(--border);font-size:12px}
.gk-org-name{font-weight:500}
.gk-org-tag{background:none;color:var(--subtle);font-family:var(--mono);font-weight:400;letter-spacing:0;text-transform:none;padding:0;font-size:12px}
.gk-top a.gk-toplink{border-radius:4px}
.gk-top a.gk-toplink:hover{background:var(--surface-2)}
.gk-avatar{width:28px;height:28px;background:var(--surface-2);color:var(--text);border:1px solid var(--border-strong);font-size:11px;font-weight:600}
.gk-menu-panel{border-radius:6px;top:40px}
.gk-menu-panel a,.gk-menu-panel button{border-radius:4px;padding:7px 10px}
.gk-shell{min-height:calc(100vh - 52px)}
.gk-side{background:var(--bg);padding:12px 8px;top:52px;height:calc(100vh - 52px);gap:1px}
.gk-side .label{font-size:11px;font-weight:600;letter-spacing:.06em;padding:18px 12px 6px}
.gk-side a{padding:7px 12px;border-radius:4px;color:var(--muted);font-weight:500;gap:10px}
.gk-side a:hover{background:var(--surface-2);color:var(--text)}
.gk-side a.active{background:var(--surface);color:var(--text);font-weight:600;box-shadow:inset 3px 0 0 var(--accent),0 0 0 1px var(--border)}
.gk-side a.active svg{color:var(--accent)}
.gk-main{padding:28px 32px 56px}
.page-head{margin-bottom:20px}
.page-head p{margin-top:4px;font-size:14px}
.back{font-size:13px;margin-bottom:10px}
.app-head{gap:14px;margin-bottom:16px}.app-head h1{font-size:21px}
.meta{font-size:13px}
.chip{border-radius:3px;font-size:12px;padding:1px 6px}
.tabs{gap:0;margin-bottom:20px}
.tabs a{padding:9px 14px;font-size:14px}
.card{border-radius:6px;box-shadow:none;padding:20px}
.card+.card,.stack>*+*{margin-top:12px}
.card-head{margin-bottom:12px}
.section-title{font-size:12px;font-weight:600;text-transform:uppercase;letter-spacing:.06em;color:var(--muted);margin:28px 0 10px}
.grid{gap:12px}
.hero{background:var(--surface);border-radius:6px;padding:20px 24px}
.hero h2{font-size:16px;margin-bottom:4px}.hero p{font-size:14px;margin-bottom:0}
.hero-art{display:none}
.stat{border-radius:6px;padding:14px 16px}
.stat .n{font-size:24px;font-weight:600;letter-spacing:-.01em}
.stat .l{font-size:12.5px}
.step{border-radius:6px;padding:16px;gap:14px}
.step .ico{width:32px;height:32px;border-radius:6px;background:var(--surface-2);color:var(--muted);border:1px solid var(--border)}
.step h3{font-size:14px}.step p{font-size:13px;margin-bottom:8px}
.tile{border-radius:6px;padding:14px 16px;gap:12px;transition:border-color .12s}
a.tile:hover{border-color:var(--border-strong);box-shadow:none;transform:none;background:var(--surface)}
.tile .t-name{font-size:14px}.tile .t-sub{font-size:12.5px}
.type-card{padding:20px 16px;gap:8px}
.mono-tile{--c:#5b6472;width:40px;height:40px;border-radius:6px;font-weight:700;font-size:13px;letter-spacing:0;background:color-mix(in srgb,var(--c) 10%,var(--surface));color:color-mix(in srgb,var(--c) 82%,#000);border:1px solid color-mix(in srgb,var(--c) 24%,var(--surface))}
.mono-tile.lg{width:48px;height:48px;border-radius:8px;font-size:16px}
.mono-tile.neutral{background:var(--surface-2);color:var(--muted);border:1px solid var(--border)}
@media (prefers-color-scheme:dark){.mono-tile{background:color-mix(in srgb,var(--c) 22%,var(--surface));color:color-mix(in srgb,var(--c) 40%,#fff);border-color:color-mix(in srgb,var(--c) 35%,var(--surface))}}
img.app-icon{width:40px;height:40px;border-radius:6px}img.app-icon.lg{width:48px;height:48px;border-radius:8px}
.apps-grid{grid-template-columns:repeat(auto-fill,minmax(168px,1fr));gap:12px}
.app-tile{border-radius:8px;padding:20px 14px;gap:10px}
a.app-tile:hover{border-color:var(--border-strong);box-shadow:var(--shadow-lg);transform:none}
.app-tile .a-name{font-size:14px}
label,.label-txt{font-size:13px;margin:14px 0 5px}
input:not([type=checkbox]):not([type=radio]),select,textarea{padding:7px 10px;border-radius:4px;font-size:14px}
input:focus,select:focus,textarea:focus{box-shadow:0 0 0 3px color-mix(in srgb,var(--accent) 18%,transparent)}
button,.btn{padding:7px 14px;border-radius:4px;font-size:13.5px;font-weight:600;gap:6px}
.btn.sm,button.sm{padding:4px 10px;font-size:12.5px}
.copy{border-radius:3px}
.ok,.alert-ok,.err,.info{border-radius:4px;padding:10px 12px;font-size:13.5px}
.ok,.alert-ok{border-left:3px solid var(--ok)}.err{border-left:3px solid var(--danger)}.info{border-left:3px solid var(--accent)}
.badge{border-radius:3px;padding:1px 7px;font-size:11.5px;border:0}
.badge.saml{background:color-mix(in srgb,#1a7f4b 12%,transparent);color:var(--ok)}
.table-wrap{margin:0}
table{font-size:13.5px}
th,td{padding:9px 12px}
th{background:var(--surface-2);color:var(--muted);font-size:11.5px;letter-spacing:.04em;border-bottom:1px solid var(--border)}
tbody tr:hover td{background:color-mix(in srgb,var(--surface-2) 60%,transparent)}
.card>.table-wrap:first-child,.card .table-wrap{border:1px solid var(--border);border-radius:4px}
.card[style*="padding:8px 16px"]{padding:0!important}
.card[style*="padding:8px 16px"] .table-wrap{border:0}
dl,.kv{gap:10px 24px}dt{font-size:13px}
.qs-step{grid-template-columns:28px minmax(0,1fr);gap:14px;padding:18px 0}
.qs-num{width:26px;height:26px;background:var(--surface);color:var(--text);border:1px solid var(--border-strong);font-size:12.5px;font-weight:600}
.qs-step h3{font-size:15px;margin:2px 0 6px}
.codeblock{background:#12161c;border-radius:6px;font-size:12px}
.fields{border-radius:6px}.fields .f{padding:9px 12px}.fields .f .k{font-size:13px}
.ev{padding:10px 0}.ev .dot{width:28px;height:28px;border-radius:6px}
main.wrap,.auth{background:var(--bg)}
main.wrap>.card,.auth-card{border-radius:8px;padding:32px 28px;box-shadow:0 1px 3px rgba(16,24,40,.06)}
main.wrap>.card::before{width:36px;height:36px;margin-bottom:16px}
main.wrap>.card>h1,.auth-card h1{font-size:20px;font-weight:600}
main.wrap>.card button[type=submit]{padding:9px 14px}
.chip-btn{border-radius:4px;padding:5px 12px;font-size:12.5px}
ol.checklist li{border-radius:6px;padding:10px 12px}
ol.checklist .ck{width:20px;height:20px;border-width:1.5px}
ol.checklist li.done .ck{background:var(--ok);border-color:var(--ok)}
.docs-tag{color:var(--muted);font-weight:500}
.docs-nav{background:var(--bg);top:52px}
.docs-nav a{border-radius:4px;color:var(--muted)}
.docs-nav a.active{background:var(--surface);color:var(--text);box-shadow:inset 3px 0 0 var(--accent),0 0 0 1px var(--border)}
.docs-main h1{font-size:26px;font-weight:600}
.docs-main .part{border-radius:3px}
.preset{border-radius:6px}
.lp{border-radius:6px}
a.tag{border-radius:3px}
.save-bar{background:color-mix(in srgb,var(--bg) 94%,transparent)}
.stats-row{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));padding:0}
.stats-row a{display:flex;flex-direction:column;gap:2px;padding:16px 20px;color:var(--text);border-left:1px solid var(--border)}
.stats-row a:first-child{border-left:0}
.stats-row a:hover{background:var(--surface-2);text-decoration:none}
.stats-row .n{font-size:24px;font-weight:600;letter-spacing:-.01em}.stats-row .l{font-size:12.5px;color:var(--muted)}
@media (max-width:760px){.stats-row{grid-template-columns:repeat(2,minmax(0,1fr))}.stats-row a:nth-child(3){border-left:0}.stats-row a:nth-child(n+3){border-top:1px solid var(--border)}}
.progress{width:160px;height:6px;background:var(--surface-2);border-radius:3px;overflow:hidden;border:1px solid var(--border)}
.progress span{display:block;height:100%;background:var(--ok)}
ul.setup-list{list-style:none;margin:0;padding:0;border:1px solid var(--border);border-radius:4px}
ul.setup-list li{display:grid;grid-template-columns:28px minmax(0,1fr) auto;gap:12px;align-items:center;padding:12px 14px;border-top:1px solid var(--border)}
ul.setup-list li:first-child{border-top:0}
ul.setup-list .ico{width:28px;height:28px;border-radius:50%;display:grid;place-items:center;background:var(--surface-2);color:var(--muted);border:1px solid var(--border)}
ul.setup-list li.done .ico{background:var(--ok-soft);color:var(--ok);border-color:transparent}
ul.setup-list .txt{display:flex;flex-direction:column;min-width:0}
ul.setup-list .txt span{font-size:13px;color:var(--muted)}
ul.setup-list li.done strong{color:var(--muted);font-weight:500}
a.link-sm{font-size:13px}
`;

/** Progressive enhancement only: copy buttons and client-side catalog filtering. */
export const JS = `
(function(){
  document.addEventListener('click', function(e){
    var b = e.target.closest('[data-copy]'); if(!b) return;
    e.preventDefault();
    var text = b.getAttribute('data-copy');
    var done = function(){ b.classList.add('copied'); var t=b.getAttribute('title'); b.setAttribute('title','Copied'); setTimeout(function(){ b.classList.remove('copied'); b.setAttribute('title', t||'Copy'); }, 1400); };
    if (navigator.clipboard) navigator.clipboard.writeText(text).then(done, function(){});
  });
  document.addEventListener('input', function(e){
    var inp = e.target.closest('[data-filter]'); if(!inp) return;
    var q = inp.value.trim().toLowerCase();
    document.querySelectorAll(inp.getAttribute('data-filter')).forEach(function(el){
      el.style.display = !q || (el.getAttribute('data-name')||'').indexOf(q) !== -1 ? '' : 'none';
    });
  });
  // Catalog: text search + protocol chips; hide empty sections.
  var proto = '';
  var applyCatalog = function(){
    var inp = document.querySelector('[data-catalog-search]'); if(!inp) return;
    var q = inp.value.trim().toLowerCase(); var any = false;
    document.querySelectorAll('[data-card]').forEach(function(el){
      var ok = (!q || (el.getAttribute('data-name')||'').indexOf(q) !== -1) && (!proto || el.getAttribute('data-proto') === proto);
      el.style.display = ok ? '' : 'none'; if (ok) any = true;
    });
    document.querySelectorAll('[data-section]').forEach(function(sec){
      var vis = Array.prototype.some.call(sec.querySelectorAll('[data-card]'), function(c){ return c.style.display !== 'none'; });
      sec.style.display = vis ? '' : 'none';
    });
    var empty = document.querySelector('[data-empty]'); if (empty) empty.hidden = any;
  };
  document.addEventListener('input', function(e){ if (e.target.closest('[data-catalog-search]')) applyCatalog(); });
  document.addEventListener('click', function(e){
    var b = e.target.closest('[data-proto-filter]'); if(!b) return;
    proto = b.getAttribute('data-proto-filter');
    document.querySelectorAll('[data-proto-filter]').forEach(function(x){ x.classList.toggle('active', x === b); });
    applyCatalog();
  });
  document.addEventListener('click', function(e){
    document.querySelectorAll('details.gk-menu[open]').forEach(function(d){ if(!d.contains(e.target)) d.removeAttribute('open'); });
  });
  document.addEventListener('submit', function(e){
    var f = e.target; var msg = f.getAttribute('data-confirm');
    if (msg && !window.confirm(msg)) e.preventDefault();
  });
  // Warn before uploading an image that's too large.
  document.addEventListener('change', function(e){
    var inp = e.target; if (!inp.matches || !inp.matches('input[type=file][data-max-bytes]')) return;
    var max = +inp.getAttribute('data-max-bytes'); var f = inp.files && inp.files[0];
    var note = inp.parentNode.querySelector('.file-err');
    if (note) note.remove();
    if (f && f.size > max) {
      inp.value = '';
      note = document.createElement('div'); note.className = 'err file-err'; note.setAttribute('role','alert');
      note.textContent = 'That image is ' + (f.size/1048576).toFixed(1) + ' MB. Use one up to ' + Math.round(max/1048576) + ' MB (try exporting a smaller PNG).';
      inp.parentNode.appendChild(note);
    }
  });
  // Branding page: presets, hex labels and a live preview of the sign-in page.
  var bf = document.querySelector('form[data-brand-form]');
  var LP = document.querySelector('[data-lp]');
  if (bf && LP) {
    var val = function(n){ var el = bf.elements[n]; if (!el) return ''; return el.type === 'checkbox' ? el.checked : el.value; };
    var lum = function(h){ if (!/^#[0-9a-f]{6}$/i.test(h)) return 1; return [1,3,5].map(function(i){ var c = parseInt(h.slice(i,i+2),16)/255; return c <= 0.03928 ? c/12.92 : Math.pow((c+0.055)/1.055, 2.4); }).reduce(function(a,c,i){ return a + c*[0.2126,0.7152,0.0722][i]; }, 0); };
    var fonts = {}; try { fonts = JSON.parse(LP.getAttribute('data-fonts') || '{}'); } catch (e) {}
    var imgs = { logo: LP.getAttribute('data-logo') || '', background: LP.getAttribute('data-bg') || '' };
    var R = { none:'0', small:'4px', medium:'8px', large:'20px' }, BR = { square:'2px', rounded:'8px', pill:'999px' };
    var SH = { none:'none', soft:'0 8px 24px rgba(16,18,23,.12)', strong:'0 24px 64px rgba(0,0,0,.3)' }, LS = { sm:['24px','110px'], md:['40px','160px'], lg:['58px','210px'] };
    var $ = function(sel){ return LP.querySelector(sel); };
    var render = function(){
      var p = val('primaryColor'), page = val('pageColor'), grad = val('gradientColor'), card = val('cardColor'), st = val('bgStyle');
      LP.style.background = st === 'solid' ? page : st === 'gradient' ? 'linear-gradient(135deg,' + page + ',' + grad + ')'
        : st === 'image' && imgs.background ? page + ' url("' + imgs.background + '") center/cover no-repeat'
        : '#f4f5f7';
      LP.style.justifyItems = { center:'center', left:'start', right:'end' }[val('layout')] || 'center';
      var dark = lum(card) < 0.35, C = $('.lp-card');
      C.style.background = card; C.style.color = dark ? '#eef0f4' : '#14161a';
      C.style.borderRadius = R[val('cardRadius')] || '16px'; C.style.boxShadow = SH[val('shadow')] || SH.soft;
      C.style.fontFamily = fonts[val('font')] || '';
      LP.querySelectorAll('.lp-input').forEach(function(i){ i.style.background = dark ? 'rgba(255,255,255,.07)' : '#fff'; i.style.borderColor = dark ? 'rgba(255,255,255,.18)' : '#e3e6eb'; });
      LP.querySelectorAll('.lp-sub,.lp-msg,.lp-label').forEach(function(i){ i.style.color = dark ? '#b4bbc8' : '#5d6675'; });
      var b = $('.lp-btn'); b.style.background = p; b.style.color = lum(p) > 0.45 ? '#111418' : '#fff'; b.style.borderRadius = BR[val('buttonRadius')] || '8px';
      b.textContent = val('buttonLabel') || 'Sign in';
      var l = $('.lp-logo'), sz = LS[val('logoSize')] || LS.md; l.src = imgs.logo || '/assets/logo.svg'; l.style.height = sz[0]; l.style.maxWidth = sz[1];
      $('.lp-h').textContent = val('headline') || 'Sign in';
      $('.lp-sub').textContent = val('subheadline') || LP.getAttribute('data-org');
      var m = $('.lp-msg'); m.textContent = val('message'); m.style.display = val('message') ? '' : 'none';
      var links = [];
      if (val('helpUrl')) links.push(val('helpLabel') || 'Need help?'); if (val('privacyUrl')) links.push('Privacy'); if (val('termsUrl')) links.push('Terms');
      var lk = $('.lp-links'); lk.textContent = links.join('  ·  '); lk.style.color = p; lk.style.display = links.length ? '' : 'none';
      var f = $('.lp-foot'); f.textContent = val('hideFooter') ? '' : (val('footerText') || 'Secured by Gatekeep');
      var bgDark = st === 'image' ? true : st === 'soft' ? false : lum(page) < 0.35; f.style.color = bgDark ? 'rgba(255,255,255,.8)' : 'rgba(20,22,26,.55)';
      bf.querySelectorAll('[data-hex-for]').forEach(function(c){ c.textContent = val(c.getAttribute('data-hex-for')); });
    };
    bf.addEventListener('input', render);
    bf.addEventListener('change', function(e){
      var t = e.target, k = t.getAttribute && t.getAttribute('data-preview-img');
      if (k && t.files && t.files[0] && (k === 'logo' || k === 'background')) {
        var r = new FileReader(); r.onload = function(){ imgs[k] = r.result; render(); }; r.readAsDataURL(t.files[0]);
      }
      if (t.name === 'remove_logo') { imgs.logo = t.checked ? '' : (LP.getAttribute('data-logo') || ''); }
      if (t.name === 'remove_background') { imgs.background = t.checked ? '' : (LP.getAttribute('data-bg') || ''); }
      render();
    });
    document.addEventListener('click', function(e){
      var b = e.target.closest('[data-preset]'); if (!b) return;
      var v = {}; try { v = JSON.parse(b.getAttribute('data-preset')); } catch (x) {}
      Object.keys(v).forEach(function(k){ if (bf.elements[k]) bf.elements[k].value = v[k]; });
      if (v.bgStyle === 'image' && !imgs.background) bf.elements.bgStyle.value = 'soft';
      document.querySelectorAll('[data-preset]').forEach(function(x){ x.classList.toggle('active', x === b); });
      render();
    });
    render();
  }
  // SAML HTTP-POST binding: send the response on to the service provider.
  var auto = function(){ var f = document.querySelector('form[data-autosubmit]'); if (f) f.submit(); };
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', auto); else auto();
})();
`;

export const LOGO_SVG = '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32"><path d="M16 2l11 4v8.5C27 22 22.4 27.6 16 30 9.6 27.6 5 22 5 14.5V6l11-4z" fill="#3b7be0"/><path d="M16 2l11 4v8.5C27 22 22.4 27.6 16 30z" fill="#1f5fc8"/><circle cx="16" cy="13" r="3.4" fill="#ffffff"/><path d="M14.6 15.5h2.8l1 6.5h-4.8z" fill="#ffffff"/></svg>';

const hash = (s: string) => createHash('sha256').update(s).digest('hex').slice(0, 10);
export const CSS_URL = `/assets/gk.css?v=${hash(CSS)}`;
export const JS_URL = `/assets/gk.js?v=${hash(JS)}`;
