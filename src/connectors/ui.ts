import { copyable, html, type Raw } from '../views/html.js';
import { icon } from '../views/icons.js';
import type { ConnectorField, QuickstartCtx, SamlQuickstartCtx, Trouble } from './types.js';

// ── Quickstart markup ─────────────────────────────────────────────
export const step = (n: number, title: string, body: Raw) =>
  html`<div class="qs-step"><span class="qs-num">${n}</span><div><h3>${title}</h3>${body}</div></div>`;
export const fields = (rows: [string, Raw | string][]) =>
  html`<div class="fields">${rows.map(([k, v]) => html`<div class="f"><div class="k">${k}</div><div>${typeof v === 'string' ? copyable(v) : v}</div></div>`)}</div>`;
export const code = (text: string) =>
  html`<div class="codeblock"><button type="button" class="copy" data-copy="${text}" title="Copy" aria-label="Copy code">${icon('copy', 16)}</button>${text}</div>`;
export const secretNote = (q: QuickstartCtx) =>
  q.publicClient
    ? html`<span class="muted">None, this is a public client (PKCE).</span>`
    : html`<span class="muted">Shown once when the app was created. <a href="${q.links.credentials}">Rotate it</a> to get a new one.</span>`;
export const assignStep = (n: number, q: QuickstartCtx) =>
  step(n, 'Assign users', html`<p class="muted">Only assigned users can sign in, and they get a tile on their dashboard. <a href="${q.links.users}">Assign users →</a></p>`);
export const oidcTry = (n: number, q: QuickstartCtx, what: string, extra: Raw | string = '') =>
  step(
    n,
    'Try it',
    html`<p class="muted">${extra || html`Open ${what}; it sends you to Gatekeep to sign in and back.`}</p>
      ${q.initiateLoginUri ? html`<a class="btn sm" href="${q.initiateLoginUri}" target="_blank" rel="noopener">${icon('external', 16)} Open ${what}</a>` : ''}`,
  );

// ── Field parsers ─────────────────────────────────────────────────
const LOCAL = ['localhost', '127.0.0.1'];

/** Base URL of a self-hosted app (https, optional sub-path). */
export const baseUrl = (label: string, opts: { pathAllowed?: boolean } = {}) => (raw: string) => {
  const v = raw.trim().replace(/\/+$/, '');
  let u: URL;
  try {
    u = new URL(v.includes('://') ? v : `https://${v}`);
  } catch {
    return { error: `${label} isn't a valid URL.` };
  }
  if (u.protocol !== 'https:' && !LOCAL.includes(u.hostname)) return { error: `${label} must use https://.` };
  if (!opts.pathAllowed && u.pathname !== '/') return { error: `${label} should be just the address, without a path.` };
  return { value: `${u.protocol}//${u.host}${opts.pathAllowed && u.pathname !== '/' ? u.pathname.replace(/\/+$/, '') : ''}` };
};

export const urlField = (name: string, label: string, placeholder: string, hint: string, pathAllowed = true): ConnectorField => ({
  name,
  label,
  placeholder,
  hint,
  parse: baseUrl(label, { pathAllowed }),
});

/** Hostname restricted to a vendor domain, e.g. acme.slack.com (a bare "acme" gets the suffix added). */
export const hostField = (name: string, label: string, suffix: string, example: string, hint: string): ConnectorField => ({
  name,
  label,
  placeholder: example,
  hint,
  parse: (raw) => {
    let h = raw.trim().replace(/^https?:\/\//, '').replace(/\/.*$/, '').toLowerCase();
    if (h && !h.includes('.')) h = `${h}.${suffix}`;
    const re = new RegExp(`^[a-z0-9-]+(\\.[a-z0-9-]+)*\\.${suffix.replace(/\./g, '\\.')}$`);
    return re.test(h) ? { value: h } : { error: `${label}: enter something like ${example}.` };
  },
});

/** A single path-safe name (org slug, team name). */
export const slugField = (name: string, label: string, example: string, hint: string): ConnectorField => ({
  name,
  label,
  placeholder: example,
  hint,
  parse: (raw) => {
    const v = raw.trim();
    return /^[A-Za-z0-9][A-Za-z0-9_-]{0,62}$/.test(v) ? { value: v } : { error: `${label}: letters, numbers, - and _ only (e.g. ${example}).` };
  },
});

export const absUrl = (label: string) => (raw: string) => {
  const v = raw.trim();
  try {
    const u = new URL(v);
    if (u.protocol !== 'https:' && !LOCAL.includes(u.hostname)) return { error: `${label} must use https://.` };
    return { value: v };
  } catch {
    return { error: `${label} isn't a valid URL.` };
  }
};
const nonEmpty = (label: string) => (raw: string) => (raw.trim() && raw.trim().length <= 1024 ? { value: raw.trim() } : { error: `Enter the ${label}.` });

/** For SPs that show their own Entity ID and ACS URL: the admin copies both into Gatekeep. */
export const spFields = (
  where: string,
  o: { entityLabel?: string; acsLabel?: string; entityDefault?: string; acsDefault?: string } = {},
): ConnectorField[] => {
  const entityLabel = o.entityLabel ?? 'Service provider Entity ID';
  const acsLabel = o.acsLabel ?? 'ACS URL';
  return [
    { name: 'spEntityId', label: entityLabel, placeholder: 'https://…', hint: `Copy it from ${where}.`, default: o.entityDefault, parse: nonEmpty(entityLabel) },
    { name: 'acsUrl', label: acsLabel, placeholder: 'https://…', hint: `Also shown in ${where}.`, default: o.acsDefault, parse: absUrl(acsLabel) },
  ];
};

// ── SAML quickstart pieces ────────────────────────────────────────
export const NAMEID_FORMAT = {
  unspecified: 'urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified',
  email: 'urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress',
  persistent: 'urn:oasis:names:tc:SAML:2.0:nameid-format:persistent',
};

export const certBlock = (q: SamlQuickstartCtx) =>
  html`<div class="codeblock"><button type="button" class="copy" data-copy="${q.certPem}" title="Copy" aria-label="Copy certificate">${icon('copy', 16)}</button>${q.certPem}</div>
    <a class="btn secondary sm" href="${q.idp.certificate}">${icon('key', 16)} Download certificate</a>`;
export const samlAssign = (n: number, q: SamlQuickstartCtx) =>
  step(n, 'Assign users', html`<p class="muted">Only assigned users can sign in, and they get a tile on their dashboard. <a href="${q.links.users}">Assign users →</a></p>`);
export const samlTry = (n: number, q: SamlQuickstartCtx, extra: Raw | string = '') =>
  step(
    n,
    'Try it',
    html`<p class="muted">Signs you in from Gatekeep (IdP-initiated), like the dashboard tile. ${extra}</p>
      <a class="btn sm" href="${q.idp.init}" target="_blank" rel="noopener">${icon('external', 16)} Sign in to ${q.appName}</a>`,
  );
/** Standard "paste these IdP values into the vendor" block. */
export const idpValues = (q: SamlQuickstartCtx, labels: { sso?: string; issuer?: string; cert?: string } = {}) =>
  html`${fields([
    [labels.sso ?? 'Single sign-on URL', q.idp.sso],
    [labels.issuer ?? 'Issuer (IdP Entity ID)', q.idp.entityId],
  ])}<label class="label-txt">${labels.cert ?? 'Signing certificate'}</label>${certBlock(q)}`;
export const spValues = (q: SamlQuickstartCtx) =>
  fields([
    ['SP Entity ID', q.sp.spEntityId],
    ['ACS URL', q.sp.acsUrl],
  ]);
export const metadataButton = (q: SamlQuickstartCtx) =>
  html`<a class="btn secondary sm" href="${q.idp.metadata}?download=1">${icon('book', 16)} Download IdP metadata</a>`;

// ── Troubleshooting shared by every app of a protocol ─────────────
export const COMMON_TROUBLE: Record<'oidc' | 'saml', Trouble[]> = {
  oidc: [
    {
      problem: 'Gatekeep says “You don’t have access”',
      fix: html`The person isn't assigned to this app. Open the app's <strong>Users</strong> tab in Gatekeep and assign them.`,
    },
    {
      problem: '“Sign-in expired” or “interaction session not found”',
      fix: html`The sign-in took longer than 10 minutes, or the browser tab was reused after signing in as someone else. Close the tab and start again from the app, or use a private window when testing a second user.`,
    },
    {
      problem: '“redirect_uri did not match” / invalid redirect URI',
      fix: html`The callback URL the app sends must match the one registered in Gatekeep exactly: scheme, host, path and trailing slash. Compare the app's callback with <strong>Settings → Callback URL</strong>.`,
    },
    {
      problem: '“invalid_client” when the app exchanges the code',
      fix: html`The client secret is wrong, or the app sends it the other way (header vs body) from what Gatekeep expects. Rotate the secret on the <strong>Credentials</strong> tab and paste the new one into the app.`,
    },
    {
      problem: 'The user signs in but lands as the wrong account in the app',
      fix: html`Apps match users by a claim, usually <code>email</code>, <code>preferred_username</code> or <code>sub</code>. Check the user's email and, for Salesforce, their <strong>Federation ID</strong> in Gatekeep.`,
    },
  ],
  saml: [
    {
      problem: 'Gatekeep says “Invalid sign-in request: the request came from …”',
      fix: html`The app's Entity ID (the Issuer of its AuthnRequest) doesn't match the <strong>SP Entity ID</strong> configured in Gatekeep. Update one so they're identical.`,
    },
    {
      problem: 'Gatekeep says the ACS URL isn’t configured',
      fix: html`For safety Gatekeep only posts to the ACS URL in its settings. Copy the exact ACS / Reply URL from the app into Gatekeep (query strings like <code>?so=…</code> count).`,
    },
    {
      problem: 'The app says the signature or certificate is invalid',
      fix: html`Re-download the certificate from the app's <strong>Sign-on</strong> tab and upload it again; make sure the app expects <strong>SHA-256</strong>. Every SAML app in an organization shares the same certificate.`,
    },
    {
      problem: 'The app says the user doesn’t exist or can’t be matched',
      fix: html`The NameID Gatekeep sends must equal the app's user identifier. Check the NameID setting (email, Federation ID, user ID or username) and that the user exists in the app.`,
    },
    {
      problem: 'The response is rejected as expired or “not yet valid”',
      fix: html`Assertions are valid for 5 minutes with 1 minute of clock skew. Make sure the app's server clock is correct, and don't reuse an old sign-in tab.`,
    },
    {
      problem: 'Gatekeep says “You don’t have access”',
      fix: html`The person isn't assigned to this app, or the app is disabled. Check the app's <strong>Users</strong> tab and status.`,
    },
  ],
};
