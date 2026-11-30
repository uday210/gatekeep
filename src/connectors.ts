import { copyable, html, type Raw } from './views/html.js';
import { icon, type IconName } from './views/icons.js';

export type AuthMethod = 'client_secret_basic' | 'client_secret_post' | 'none';

export type ConnectorField = {
  name: string;
  label: string;
  placeholder?: string;
  hint?: string;
  default?: string;
  /** Returns the normalized value, or an error message. */
  parse: (raw: string) => { value: string } | { error: string };
};

export type QuickstartCtx = {
  appName: string;
  clientId: string;
  publicClient: boolean;
  issuer: string;
  endpoints: { discovery: string; authorization: string; token: string; userinfo: string; jwks: string; endSession: string };
  redirectUris: string[];
  initiateLoginUri: string | null;
  cfg: Record<string, string>;
  links: { credentials: string; users: string; settings: string };
};

export type Connector = {
  id: string;
  name: string;
  protocol: 'oidc' | 'saml';
  kind: 'integration' | 'custom';
  available: boolean;
  tagline: string;
  examples?: string;
  color: string;
  mono: string;
  icon?: IconName;
  authMethod: AuthMethod;
  /** OIDC application_type: 'native' allows private-use URI schemes (com.example.app:/cb). */
  applicationType?: 'web' | 'native';
  /** Integration inputs; their values derive the redirect / login URLs. */
  fields?: ConnectorField[];
  derive?: (cfg: Record<string, string>) => { redirectUris: string[]; initiateLoginUri: string | null };
  quickstart?: (q: QuickstartCtx) => Raw;
  /** SAML integrations: SP settings derived from `fields`. */
  samlDerive?: (cfg: Record<string, string>) => SamlSettings;
  samlQuickstart?: (q: SamlQuickstartCtx) => Raw;
};

// ── helpers for quickstart markup ─────────────────────────────────
const step = (n: number, title: string, body: Raw) =>
  html`<div class="qs-step"><span class="qs-num">${n}</span><div><h3>${title}</h3>${body}</div></div>`;
const fields = (rows: [string, Raw | string][]) =>
  html`<div class="fields">${rows.map(([k, v]) => html`<div class="f"><div class="k">${k}</div><div>${typeof v === 'string' ? copyable(v) : v}</div></div>`)}</div>`;
const code = (text: string) =>
  html`<div class="codeblock"><button type="button" class="copy" data-copy="${text}" title="Copy" aria-label="Copy code">${icon('copy', 16)}</button>${text}</div>`;
const secretNote = (q: QuickstartCtx) =>
  q.publicClient
    ? html`<span class="muted">None, this is a public client (PKCE).</span>`
    : html`<span class="muted">Shown once when the app was created. <a href="${q.links.credentials}">Rotate it</a> to get a new one.</span>`;
const assignStep = (n: number, q: QuickstartCtx) =>
  step(n, 'Assign users', html`<p class="muted">Only assigned users can sign in. <a href="${q.links.users}">Assign users →</a></p>`);

const url = (label: string, opts: { pathAllowed?: boolean } = {}) => (raw: string) => {
  const v = raw.trim().replace(/\/+$/, '');
  let u: URL;
  try {
    u = new URL(v.includes('://') ? v : `https://${v}`);
  } catch {
    return { error: `${label} isn't a valid URL.` };
  }
  if (u.protocol !== 'https:' && !['localhost', '127.0.0.1'].includes(u.hostname)) return { error: `${label} must use https://.` };
  if (!opts.pathAllowed && u.pathname !== '/') return { error: `${label} should be just the address, without a path.` };
  return { value: `${u.protocol}//${u.host}${opts.pathAllowed && u.pathname !== '/' ? u.pathname.replace(/\/+$/, '') : ''}` };
};

// ── Salesforce (OIDC Auth. Provider) ──────────────────────────────
const salesforce: Connector = {
  id: 'salesforce',
  name: 'Salesforce',
  protocol: 'oidc',
  kind: 'integration',
  available: true,
  tagline: 'Single sign-on to Salesforce through an OpenID Connect Auth. Provider.',
  color: '#00A1E0',
  mono: 'SF',
  authMethod: 'client_secret_basic',
  fields: [
    {
      name: 'myDomain',
      label: 'Salesforce My Domain',
      placeholder: 'acme.my.salesforce.com',
      hint: 'Setup → My Domain → Current My Domain URL. Sandboxes look like acme--dev.sandbox.my.salesforce.com.',
      parse: (raw) => {
        const host = raw.trim().replace(/^https?:\/\//, '').replace(/\/.*$/, '').toLowerCase();
        if (!/^[a-z0-9-]+(\.[a-z0-9-]+)*\.(salesforce\.com|force\.com)$/.test(host)) return { error: 'Enter your My Domain, e.g. acme.my.salesforce.com.' };
        return { value: host };
      },
    },
    {
      name: 'urlSuffix',
      label: 'Auth. Provider URL Suffix',
      default: 'Gatekeep',
      hint: 'You will type the same suffix in Salesforce. Letters, numbers and underscores.',
      parse: (raw) => (/^[A-Za-z][A-Za-z0-9_]{0,39}$/.test(raw.trim()) ? { value: raw.trim() } : { error: 'URL suffix: start with a letter; letters, numbers and _ only.' }),
    },
  ],
  derive: (c) => ({
    redirectUris: [`https://${c.myDomain}/services/authcallback/${c.urlSuffix}`],
    initiateLoginUri: `https://${c.myDomain}/services/auth/sso/${c.urlSuffix}`,
  }),
  quickstart: (q) => {
    const handler = `global class GatekeepRegHandler implements Auth.RegistrationHandler {
    public class GatekeepRegException extends Exception {}

    // Links a Gatekeep user to an existing, active Salesforce user:
    // Federation ID first, then email. Does not create users.
    global User createUser(Id portalId, Auth.UserData data) {
        String fedId = data.attributeMap.get('federation_id');
        List<User> matches = new List<User>();
        if (String.isNotBlank(fedId)) {
            matches = [SELECT Id FROM User WHERE FederationIdentifier = :fedId AND IsActive = true LIMIT 1];
        }
        if (matches.isEmpty() && String.isNotBlank(data.email)) {
            matches = [SELECT Id FROM User WHERE Email = :data.email AND IsActive = true LIMIT 2];
            if (matches.size() > 1) {
                throw new GatekeepRegException('More than one Salesforce user has this email; set a Federation ID.');
            }
        }
        if (matches.isEmpty()) {
            throw new GatekeepRegException('No active Salesforce user matches this Gatekeep account.');
        }
        return matches[0];
    }

    global void updateUser(Id userId, Id portalId, Auth.UserData data) {}
}`;
    const yes = html`<span class="badge on">${icon('check', 14)} Checked</span>`;
    return html`
      ${step(1, 'Add the registration handler', html`<p class="muted">Salesforce Setup → <strong>Apex Classes</strong> → New. It links Gatekeep users to existing Salesforce users.</p>${code(handler)}`)}
      ${step(
        2,
        'Create the Auth. Provider',
        html`<p class="muted">Setup → <strong>Auth. Providers</strong> → New → Provider Type <strong>Open ID Connect</strong>. Use these values:</p>
        ${fields([
          ['Name', 'Gatekeep'],
          ['URL Suffix', q.cfg.urlSuffix ?? 'Gatekeep'],
          ['Consumer Key', q.clientId],
          ['Consumer Secret', secretNote(q)],
          ['Authorize Endpoint URL', q.endpoints.authorization],
          ['Token Endpoint URL', q.endpoints.token],
          ['User Info Endpoint URL', q.endpoints.userinfo],
          ['Token Issuer', q.issuer],
          ['Default Scopes', 'openid email profile'],
          ['Send access token in header', yes],
          ['Send client credentials in header', yes],
          ['Registration Handler', 'GatekeepRegHandler'],
          ['Execute Registration As', html`<span class="muted">A Salesforce admin user</span>`],
        ])}`,
      )}
      ${step(
        3,
        'Check the callback URL',
        html`<p class="muted">After saving, Salesforce shows a <strong>Callback URL</strong>. It must match the redirect URI registered here:</p>${fields([['Redirect URI', q.redirectUris[0] ?? '']])}`,
      )}
      ${step(4, 'Show it on the Salesforce login page', html`<p class="muted">Setup → <strong>My Domain</strong> → Authentication Configuration → Edit → check <strong>Gatekeep</strong> → Save.</p>`)}
      ${step(
        5,
        'Assign users and match identities',
        html`<p class="muted">Assign the people who may use Salesforce. Each one must match an active Salesforce user by
          <strong>Federation ID</strong> (copy it from the user's page into Salesforce's Federation ID field) or by email.</p>
          <a class="btn secondary sm" href="${q.links.users}">${icon('users', 16)} Assign users</a>`,
      )}
      ${step(
        6,
        'Try it',
        html`<p class="muted">This starts sign-in from Salesforce, just like the dashboard tile.</p>
          ${q.initiateLoginUri ? html`<a class="btn sm" href="${q.initiateLoginUri}" target="_blank" rel="noopener">${icon('external', 16)} Sign in to Salesforce</a>` : ''}
          <p class="hint">Stuck? On the Auth. Provider page, open the <strong>Test-Only Initialization URL</strong> to see exactly what Salesforce received.</p>`,
      )}`;
  },
};

// ── Grafana (generic OAuth) ───────────────────────────────────────
const grafana: Connector = {
  id: 'grafana',
  name: 'Grafana',
  protocol: 'oidc',
  kind: 'integration',
  available: true,
  tagline: 'Sign in to Grafana with Generic OAuth.',
  color: '#F46800',
  mono: 'Gf',
  authMethod: 'client_secret_post',
  fields: [{ name: 'grafanaUrl', label: 'Grafana URL', placeholder: 'https://grafana.example.com', hint: 'Grafana’s root_url, including a sub-path if you serve it under one.', parse: url('Grafana URL', { pathAllowed: true }) }],
  derive: (c) => ({ redirectUris: [`${c.grafanaUrl}/login/generic_oauth`], initiateLoginUri: `${c.grafanaUrl}/login/generic_oauth` }),
  quickstart: (q) => {
    const ini = `[auth.generic_oauth]
enabled = true
name = Gatekeep
allow_sign_up = true
client_id = ${q.clientId}
client_secret = <client secret>
auth_style = InParams
scopes = openid email profile
auth_url = ${q.endpoints.authorization}
token_url = ${q.endpoints.token}
api_url = ${q.endpoints.userinfo}
use_pkce = true
login_attribute_path = preferred_username
email_attribute_path = email
name_attribute_path = name`;
    return html`
      ${step(1, 'Configure Grafana', html`<p class="muted">Add this to <code>grafana.ini</code> (or the matching <code>GF_AUTH_GENERIC_OAUTH_*</code> environment variables) and restart Grafana.</p>${code(ini)}<p class="hint">Client secret: ${secretNote(q)}</p>`)}
      ${step(2, 'Check the redirect URI', html`<p class="muted">Grafana's <code>root_url</code> must match:</p>${fields([['Redirect URI', q.redirectUris[0] ?? '']])}`)}
      ${assignStep(3, q)}
      ${step(4, 'Try it', html`<p class="muted">Grafana's login page now shows <strong>Sign in with Gatekeep</strong>.</p>${q.initiateLoginUri ? html`<a class="btn sm" href="${q.initiateLoginUri}" target="_blank" rel="noopener">${icon('external', 16)} Open Grafana sign-in</a>` : ''}`)}`;
  },
};

// ── Build-your-own OIDC types ─────────────────────────────────────
const oidcCommon = (q: QuickstartCtx) =>
  fields([
    ['Issuer', q.issuer],
    ['Discovery URL', q.endpoints.discovery],
    ['Client ID', q.clientId],
    ['Client secret', secretNote(q)],
    ['Scopes', 'openid email profile'],
  ]);

const web: Connector = {
  id: 'oidc-web',
  name: 'Regular web application',
  protocol: 'oidc',
  kind: 'custom',
  available: true,
  tagline: 'Server-rendered app that keeps a client secret.',
  examples: 'Node.js, Java, .NET, PHP, Python',
  color: '#4c5fd5',
  mono: 'W',
  icon: 'monitor',
  authMethod: 'client_secret_basic',
  quickstart: (q) => html`
    ${step(1, 'Point your OIDC library at Gatekeep', html`<p class="muted">Most libraries only need the discovery URL, client ID and secret.</p>${oidcCommon(q)}`)}
    ${step(
      2,
      'Example (Node.js, openid-client)',
      code(`import * as client from 'openid-client';

const config = await client.discovery(
  new URL('${q.issuer}'),
  '${q.clientId}',
  process.env.GATEKEEP_CLIENT_SECRET,
);

// Login: redirect the browser here (store codeVerifier in the session)
const codeVerifier = client.randomPKCECodeVerifier();
const authUrl = client.buildAuthorizationUrl(config, {
  redirect_uri: '${q.redirectUris[0] ?? 'https://your-app/callback'}',
  scope: 'openid email profile',
  code_challenge: await client.calculatePKCECodeChallenge(codeVerifier),
  code_challenge_method: 'S256',
});

// Callback
const tokens = await client.authorizationCodeGrant(config, currentUrl, { pkceCodeVerifier: codeVerifier });
const user = tokens.claims(); // sub, email, name, federation_id, ...`),
    )}
    ${assignStep(3, q)}`,
};

const spa: Connector = {
  id: 'oidc-spa',
  name: 'Single-page application',
  protocol: 'oidc',
  kind: 'custom',
  available: true,
  tagline: 'Browser app with no backend secret; uses PKCE.',
  examples: 'React, Angular, Vue',
  color: '#0e9f6e',
  mono: 'S',
  icon: 'browser',
  authMethod: 'none',
  quickstart: (q) => html`
    ${step(1, 'Settings', oidcCommon(q))}
    ${step(
      2,
      'Example (oidc-client-ts)',
      code(`import { UserManager } from 'oidc-client-ts';

const auth = new UserManager({
  authority: '${q.issuer}',
  client_id: '${q.clientId}',
  redirect_uri: '${q.redirectUris[0] ?? 'https://your-app/callback'}',
  response_type: 'code',          // PKCE is automatic
  scope: 'openid email profile',
});

await auth.signinRedirect();             // on "Log in"
const user = await auth.signinRedirectCallback(); // on the callback page`),
    )}
    ${assignStep(3, q)}`,
};

const native: Connector = {
  id: 'oidc-native',
  name: 'Native / mobile app',
  protocol: 'oidc',
  kind: 'custom',
  available: true,
  tagline: 'Mobile, desktop or CLI app using the system browser and PKCE.',
  examples: 'iOS, Android, Electron',
  color: '#7c3aed',
  mono: 'N',
  icon: 'phone',
  authMethod: 'none',
  applicationType: 'native',
  quickstart: (q) => html`
    ${step(1, 'Settings', oidcCommon(q))}
    ${step(2, 'Use AppAuth', html`<p class="muted">Use <strong>AppAuth</strong> (iOS / Android) or your platform's OIDC library with the discovery URL above. Redirect URIs can use your app's private scheme, e.g. <code>com.example.app:/callback</code>, or <code>http://127.0.0.1</code> for desktop apps.</p>`)}
    ${assignStep(3, q)}`,
};

// ── SAML ──────────────────────────────────────────────────────────
export type SamlNameIdSource = 'email' | 'federation_id' | 'id' | 'username';
export type SamlSettings = {
  spEntityId: string;
  acsUrl: string;
  nameIdSource: SamlNameIdSource;
  nameIdFormat: string;
  /** SAML attribute name → Gatekeep user field (see USER_FIELDS). */
  attributes: Record<string, string>;
  relayState?: string | null;
};
export type SamlQuickstartCtx = {
  appName: string;
  idp: { entityId: string; sso: string; metadata: string; certificate: string; init: string };
  certPem: string;
  sp: SamlSettings;
  cfg: Record<string, string>;
  links: { users: string; settings: string; signOn: string };
};

const F = {
  unspecified: 'urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified',
  email: 'urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress',
  persistent: 'urn:oasis:names:tc:SAML:2.0:nameid-format:persistent',
};

/** Hostname field restricted to a vendor domain, e.g. acme.slack.com. */
const hostField = (name: string, label: string, suffix: string, example: string, hint: string): ConnectorField => ({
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
const absUrl = (label: string) => (raw: string) => {
  const v = raw.trim();
  try {
    const u = new URL(v);
    if (u.protocol !== 'https:' && !['localhost', '127.0.0.1'].includes(u.hostname)) return { error: `${label} must use https://.` };
    return { value: v };
  } catch {
    return { error: `${label} isn't a valid URL.` };
  }
};
const nonEmpty = (label: string) => (raw: string) => (raw.trim() && raw.trim().length <= 1024 ? { value: raw.trim() } : { error: `Enter the ${label}.` });
/** For SPs that generate their own Entity ID and ACS URL: the admin pastes both. */
const spFields = (where: string, entityLabel = 'Service provider Entity ID', acsLabel = 'ACS URL', entityDefault?: string): ConnectorField[] => [
  { name: 'spEntityId', label: entityLabel, hint: `Copy it from ${where}.`, default: entityDefault, parse: nonEmpty(entityLabel) },
  { name: 'acsUrl', label: acsLabel, placeholder: 'https://…', hint: `Also shown in ${where}.`, parse: absUrl(acsLabel) },
];

const certBlock = (q: SamlQuickstartCtx) =>
  html`<div class="codeblock"><button type="button" class="copy" data-copy="${q.certPem}" title="Copy" aria-label="Copy certificate">${icon('copy', 16)}</button>${q.certPem}</div>
    <a class="btn secondary sm" href="${q.idp.certificate}">${icon('key', 16)} Download certificate</a>`;
const samlAssign = (n: number, q: SamlQuickstartCtx) =>
  step(n, 'Assign users', html`<p class="muted">Only assigned users can sign in, and they get a tile on their dashboard. <a href="${q.links.users}">Assign users →</a></p>`);
const samlTry = (n: number, q: SamlQuickstartCtx, extra: Raw | string = '') =>
  step(n, 'Try it', html`<p class="muted">Signs you in from Gatekeep (IdP-initiated), like the dashboard tile. ${extra}</p>
    <a class="btn sm" href="${q.idp.init}" target="_blank" rel="noopener">${icon('external', 16)} Sign in to ${q.appName}</a>`);

type SamlSpec = {
  id: string;
  name: string;
  color: string;
  mono: string;
  tagline: string;
  fields: ConnectorField[];
  derive: (c: Record<string, string>) => SamlSettings;
  quickstart: (q: SamlQuickstartCtx) => Raw;
};
const samlApp = (s: SamlSpec): Connector => ({
  id: s.id,
  name: s.name,
  protocol: 'saml',
  kind: 'integration',
  available: true,
  tagline: s.tagline,
  color: s.color,
  mono: s.mono,
  authMethod: 'none',
  fields: s.fields,
  samlDerive: s.derive,
  samlQuickstart: s.quickstart,
});

/** Standard "paste these IdP values into the vendor" step. */
const idpValues = (q: SamlQuickstartCtx, labels: { sso?: string; issuer?: string; cert?: string } = {}) =>
  html`${fields([
    [labels.sso ?? 'Single sign-on URL', q.idp.sso],
    [labels.issuer ?? 'Issuer (IdP Entity ID)', q.idp.entityId],
  ])}<label class="label-txt">${labels.cert ?? 'Signing certificate'}</label>${certBlock(q)}`;
const spValues = (q: SamlQuickstartCtx) =>
  fields([
    ['SP Entity ID', q.sp.spEntityId],
    ['ACS URL', q.sp.acsUrl],
  ]);

const salesforceSaml = samlApp({
  id: 'salesforce-saml',
  name: 'Salesforce (SAML)',
  color: '#00A1E0',
  mono: 'SF',
  tagline: 'Native Salesforce single sign-on, matched by Federation ID.',
  fields: [
    salesforce.fields![0]!,
    {
      name: 'orgId',
      label: 'Salesforce Organization ID',
      placeholder: '00D5g000004XXXX',
      hint: 'Setup → Company Information → Salesforce.com Organization ID.',
      parse: (raw) => {
        const v = raw.trim();
        return /^00D[A-Za-z0-9]{12}([A-Za-z0-9]{3})?$/.test(v) ? { value: v.slice(0, 15) } : { error: 'Organization ID starts with 00D and is 15 or 18 characters.' };
      },
    },
  ],
  derive: (c) => ({ spEntityId: `https://${c.myDomain}`, acsUrl: `https://${c.myDomain}?so=${c.orgId}`, nameIdSource: 'federation_id', nameIdFormat: F.unspecified, attributes: {} }),
  quickstart: (q) => html`
    ${step(1, 'Create the SAML configuration', html`<p class="muted">Setup → <strong>Single Sign-On Settings</strong> → check <strong>SAML Enabled</strong> → <strong>New</strong>. Use these values:</p>
      ${fields([
        ['Name / API Name', 'Gatekeep'],
        ['Issuer', q.idp.entityId],
        ['Entity ID', q.sp.spEntityId],
        ['Identity Provider Certificate', html`<a href="${q.idp.certificate}">Download the certificate</a> and upload it`],
        ['Request Signature Method', 'RSA-SHA256'],
        ['Assertion Decryption Certificate', 'Assertion not encrypted'],
        ['SAML Identity Type', 'Assertion contains the Federation ID from the User object'],
        ['SAML Identity Location', 'Identity is in the NameIdentifier element of the Subject statement'],
        ['Service Provider Initiated Request Binding', 'HTTP Redirect'],
        ['Identity Provider Login URL', q.idp.sso],
      ])}`)}
    ${step(2, 'Check the Login URL', html`<p class="muted">After saving, Salesforce shows a <strong>Login URL</strong> under Endpoints. It must match the ACS URL below, or Gatekeep rejects the request. If it differs, check the My Domain and Organization ID in <a href="${q.links.settings}">Settings</a>.</p>${spValues(q)}`)}
    ${step(3, 'Show it on the login page', html`<p class="muted">Setup → <strong>My Domain</strong> → Authentication Configuration → Edit → check <strong>Gatekeep</strong> → Save.</p>`)}
    ${step(4, 'Match users by Federation ID', html`<p class="muted">Each Salesforce user's <strong>Federation ID</strong> must equal their Gatekeep Federation ID (shown, with a copy button, on the user's page). Then <a href="${q.links.users}">assign them here</a>.</p>`)}
    ${samlTry(5, q)}`,
});

const slack = samlApp({
  id: 'slack',
  name: 'Slack',
  color: '#4A154B',
  mono: 'Sl',
  tagline: 'SAML single sign-on for Slack workspaces.',
  fields: [hostField('workspace', 'Slack workspace URL', 'slack.com', 'acme.slack.com', 'Your workspace address. Enterprise Grid orgs look like acme.enterprise.slack.com.')],
  derive: (c) => ({
    spEntityId: 'https://slack.com',
    acsUrl: `https://${c.workspace}/sso/saml`,
    nameIdSource: 'id',
    nameIdFormat: F.persistent,
    attributes: { 'User.Email': 'email', 'User.Username': 'username', first_name: 'givenName', last_name: 'familyName' },
  }),
  quickstart: (q) => html`
    ${step(1, 'Open Slack’s SAML settings', html`<p class="muted">In Slack: <strong>Workspace settings → Authentication → SAML authentication → Configure</strong> (needs a paid plan and Owner role).</p>`)}
    ${step(2, 'Paste Gatekeep’s values', idpValues(q, { sso: 'SAML 2.0 Endpoint (HTTP)', issuer: 'Identity Provider Issuer', cert: 'Public (X.509) Certificate' }))}
    ${step(3, 'Signing', html`<p class="muted">Gatekeep signs both the response and the assertion, so either Slack option works. Gatekeep sends <code>User.Email</code>, <code>User.Username</code>, <code>first_name</code> and <code>last_name</code>.</p>`)}
    ${samlAssign(4, q)}
    ${samlTry(5, q, 'Use Slack’s “Test configuration” button first.')}`,
});

const googleWorkspace = samlApp({
  id: 'google-workspace',
  name: 'Google Workspace',
  color: '#1a73e8',
  mono: 'G',
  tagline: 'Use Gatekeep as Google’s third-party identity provider.',
  fields: spFields('the Admin console → Security → Authentication → SSO with third-party IdP → your SSO profile → SP details', 'Entity ID', 'ACS URL'),
  derive: (c) => ({ spEntityId: c.spEntityId!, acsUrl: c.acsUrl!, nameIdSource: 'email', nameIdFormat: F.email, attributes: {} }),
  quickstart: (q) => html`
    ${step(1, 'Create an SSO profile', html`<p class="muted">Google Admin console → <strong>Security → Authentication → SSO with third-party IdP → Add SAML profile</strong>.</p>`)}
    ${step(2, 'Paste Gatekeep’s values', idpValues(q, { sso: 'Sign-in page URL', issuer: 'IDP entity ID', cert: 'Verification certificate' }))}
    ${step(3, 'Check the SP details', html`<p class="muted">They must match what you entered here:</p>${spValues(q)}`)}
    ${step(4, 'Assign the profile', html`<p class="muted">Under <strong>Manage SSO profile assignments</strong>, pick the org units or groups that sign in with Gatekeep. Gatekeep sends the user's email as NameID; it must be their Google primary email.</p>`)}
    ${samlAssign(5, q)}
    ${samlTry(6, q)}`,
});

const zoom = samlApp({
  id: 'zoom',
  name: 'Zoom',
  color: '#0B5CFF',
  mono: 'Z',
  tagline: 'SAML single sign-on for your Zoom account.',
  fields: [hostField('vanity', 'Zoom vanity URL', 'zoom.us', 'acme.zoom.us', 'Your approved vanity URL (Account Profile).')],
  derive: (c) => ({ spEntityId: c.vanity!, acsUrl: `https://${c.vanity}/saml/SSO`, nameIdSource: 'email', nameIdFormat: F.email, attributes: { email: 'email', firstName: 'givenName', lastName: 'familyName' } }),
  quickstart: (q) => html`
    ${step(1, 'Open Zoom’s SSO settings', html`<p class="muted">Zoom web portal → <strong>Advanced → Single Sign-On</strong> → Enable.</p>`)}
    ${step(2, 'Paste Gatekeep’s values', idpValues(q, { sso: 'Sign-in page URL', issuer: 'Issuer (IDP Entity ID)', cert: 'Identity provider certificate' }))}
    ${step(3, 'Check the SP values', html`<p class="muted">Compare with Zoom's SP metadata at <code>https://${q.cfg.vanity}/saml/metadata/sp</code>:</p>${spValues(q)}
      <p class="hint">Binding: HTTP-Redirect. Signature hash: SHA-256.</p>`)}
    ${samlAssign(4, q)}
    ${samlTry(5, q)}`,
});

const aws = samlApp({
  id: 'aws',
  name: 'AWS IAM Identity Center',
  color: '#232F3E',
  mono: 'aws',
  tagline: 'Sign in to AWS accounts and permission sets.',
  fields: spFields('IAM Identity Center → Settings → Identity source → Change → External identity provider → Service provider metadata', 'IAM Identity Center issuer URL', 'IAM Identity Center ACS URL'),
  derive: (c) => ({ spEntityId: c.spEntityId!, acsUrl: c.acsUrl!, nameIdSource: 'email', nameIdFormat: F.email, attributes: {} }),
  quickstart: (q) => html`
    ${step(1, 'Switch the identity source', html`<p class="muted">IAM Identity Center → <strong>Settings → Identity source → Actions → Change identity source → External identity provider</strong>.</p>`)}
    ${step(2, 'Upload Gatekeep’s metadata', html`<p class="muted">Under <em>Identity provider metadata</em>, upload the metadata file, or enter the values by hand.</p>
      <a class="btn secondary sm" href="${q.idp.metadata}?download=1">${icon('book', 16)} Download IdP metadata</a>${idpValues(q, { sso: 'IdP sign-in URL', issuer: 'IdP issuer URL', cert: 'IdP certificate' })}`)}
    ${step(3, 'Create matching users', html`<p class="muted">Users must exist in IAM Identity Center (manually or by SCIM) with a username equal to their Gatekeep email.</p>`)}
    ${samlAssign(4, q)}
    ${samlTry(5, q)}`,
});

const atlassian = samlApp({
  id: 'atlassian',
  name: 'Atlassian Cloud',
  color: '#0052CC',
  mono: 'At',
  tagline: 'Jira and Confluence via Atlassian Guard.',
  fields: spFields('admin.atlassian.com → Security → Identity providers → your SAML directory', 'Service provider entity URL', 'Service provider assertion consumer service URL'),
  derive: (c) => ({ spEntityId: c.spEntityId!, acsUrl: c.acsUrl!, nameIdSource: 'email', nameIdFormat: F.email, attributes: {} }),
  quickstart: (q) => html`
    ${step(1, 'Add an identity provider', html`<p class="muted">admin.atlassian.com → <strong>Security → Identity providers → Other provider</strong>, then <strong>Set up SAML single sign-on</strong>.</p>`)}
    ${step(2, 'Paste Gatekeep’s values', idpValues(q, { sso: 'Identity provider SSO URL', issuer: 'Identity provider Entity ID', cert: 'Public x509 certificate' }))}
    ${step(3, 'Check the SP values', spValues(q))}
    ${step(4, 'Enforce it', html`<p class="muted">Create or edit an <strong>authentication policy</strong> to use this identity provider for your verified domain.</p>`)}
    ${samlAssign(5, q)}
    ${samlTry(6, q)}`,
});

const github = samlApp({
  id: 'github',
  name: 'GitHub Enterprise Cloud',
  color: '#24292F',
  mono: 'GH',
  tagline: 'SAML single sign-on for a GitHub organization.',
  fields: [
    {
      name: 'org',
      label: 'GitHub organization',
      placeholder: 'acme',
      hint: 'The organization’s login, as in github.com/acme.',
      parse: (raw) => {
        const v = raw.trim().replace(/^https?:\/\/github\.com\/(orgs\/)?/, '').replace(/\/.*$/, '');
        return /^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})$/.test(v) ? { value: v } : { error: 'Enter the organization name, e.g. acme.' };
      },
    },
  ],
  derive: (c) => ({ spEntityId: `https://github.com/orgs/${c.org}`, acsUrl: `https://github.com/orgs/${c.org}/saml/consume`, nameIdSource: 'id', nameIdFormat: F.persistent, attributes: { emails: 'email', full_name: 'name' } }),
  quickstart: (q) => html`
    ${step(1, 'Open the organization’s security settings', html`<p class="muted">github.com/organizations/${q.cfg.org}/settings/security → <strong>Enable SAML authentication</strong>.</p>`)}
    ${step(2, 'Paste Gatekeep’s values', idpValues(q, { sso: 'Sign on URL', issuer: 'Issuer', cert: 'Public certificate' }))}
    ${step(3, 'Signature', html`<p class="muted">Signature method <strong>RSA-SHA256</strong>, digest method <strong>SHA256</strong>. Click <strong>Test SAML configuration</strong> before saving.</p>`)}
    ${samlAssign(4, q)}
    ${samlTry(5, q)}`,
});

const servicenow = samlApp({
  id: 'servicenow',
  name: 'ServiceNow',
  color: '#293E40',
  mono: 'SN',
  tagline: 'Multi-provider SSO for ServiceNow instances.',
  fields: [hostField('instance', 'Instance URL', 'service-now.com', 'acme.service-now.com', 'Your instance address.')],
  derive: (c) => ({ spEntityId: `https://${c.instance}`, acsUrl: `https://${c.instance}/navpage.do`, nameIdSource: 'email', nameIdFormat: F.email, attributes: {} }),
  quickstart: (q) => html`
    ${step(1, 'Add a SAML identity provider', html`<p class="muted">ServiceNow → <strong>Multi-Provider SSO → Identity Providers → New → SAML</strong>. Import from URL:</p>${fields([['Metadata URL', q.idp.metadata]])}`)}
    ${step(2, 'Check the values', html`<p class="muted">In the IdP record, the <strong>ServiceNow Homepage</strong> and <strong>Entity ID / Issuer</strong> must match:</p>${spValues(q)}
      <p class="hint">User field: <code>email</code> (Gatekeep sends the email as NameID).</p>`)}
    ${samlAssign(3, q)}
    ${samlTry(4, q, 'Use ServiceNow’s “Test Connection” first.')}`,
});

const workday = samlApp({
  id: 'workday',
  name: 'Workday',
  color: '#0875E1',
  mono: 'Wd',
  tagline: 'SAML sign-in for Workday tenants.',
  fields: spFields('your Workday tenant’s SSO setup (Edit Tenant Setup – Security)', 'Service Provider ID', 'Workday login (ACS) URL', 'http://www.workday.com'),
  derive: (c) => ({ spEntityId: c.spEntityId!, acsUrl: c.acsUrl!, nameIdSource: 'username', nameIdFormat: F.unspecified, attributes: {} }),
  quickstart: (q) => html`
    ${step(1, 'Add Gatekeep as an identity provider', html`<p class="muted">Workday task <strong>Edit Tenant Setup – Security</strong> → SAML Setup → enable SAML authentication → add an Identity Provider.</p>`)}
    ${step(2, 'Paste Gatekeep’s values', idpValues(q, { sso: 'IdP SSO Service URL', issuer: 'Issuer', cert: 'x509 Certificate (create it with Create x509 Public Key)' }))}
    ${step(3, 'Usernames', html`<p class="muted">Gatekeep sends the user's <strong>Username</strong> (falls back to email) as NameID. It must equal the Workday account name.</p>`)}
    ${samlAssign(4, q)}
    ${samlTry(5, q)}`,
});

const tableau = samlApp({
  id: 'tableau',
  name: 'Tableau Cloud',
  color: '#E97627',
  mono: 'Tb',
  tagline: 'SAML authentication for Tableau Cloud sites.',
  fields: spFields('Tableau Cloud → Settings → Authentication → SAML → step 1', 'Tableau Cloud entity ID', 'Assertion consumer service URL (ACS)'),
  derive: (c) => ({ spEntityId: c.spEntityId!, acsUrl: c.acsUrl!, nameIdSource: 'email', nameIdFormat: F.email, attributes: { email: 'email', displayName: 'name' } }),
  quickstart: (q) => html`
    ${step(1, 'Upload Gatekeep’s metadata', html`<p class="muted">Tableau Cloud → <strong>Settings → Authentication → SAML</strong> → step 4, upload the metadata file:</p>
      <a class="btn secondary sm" href="${q.idp.metadata}?download=1">${icon('book', 16)} Download IdP metadata</a>`)}
    ${step(2, 'Match attributes', html`<p class="muted">Set <strong>Email</strong> to <code>email</code> and <strong>Display name</strong> to <code>displayName</code>.</p>`)}
    ${samlAssign(3, q)}
    ${samlTry(4, q)}`,
});

const samlCustom: Connector = {
  id: 'saml-custom',
  name: 'SAML 2.0 application',
  protocol: 'saml',
  kind: 'custom',
  available: true,
  tagline: 'Any service provider that supports SAML 2.0.',
  examples: 'Enterprise SaaS, internal apps',
  color: '#475569',
  mono: 'SA',
  icon: 'server',
  authMethod: 'none',
  samlQuickstart: (q) => html`
    ${step(1, 'Give your app Gatekeep’s details', html`<p class="muted">Most apps accept the metadata URL. Otherwise paste the values.</p>
      ${fields([['Metadata URL', q.idp.metadata]])}${idpValues(q)}`)}
    ${step(2, 'What Gatekeep sends', fields([
      ['Audience (SP Entity ID)', q.sp.spEntityId],
      ['ACS URL', q.sp.acsUrl],
      ['NameID', html`${q.sp.nameIdSource} <span class="muted">(${q.sp.nameIdFormat.split(':').pop()})</span>`],
      ['Attributes', Object.keys(q.sp.attributes).length ? html`${Object.entries(q.sp.attributes).map(([k, v]) => html`<div><code>${k}</code> ← ${v}</div>`)}` : html`<span class="muted">None. <a href="${q.links.settings}">Add some</a></span>`],
      ['Signing', 'RSA-SHA256; response and assertion signed'],
    ]))}
    ${samlAssign(3, q)}
    ${samlTry(4, q)}`,
};

export const CONNECTORS: Connector[] = [
  salesforce,
  grafana,
  salesforceSaml,
  slack,
  googleWorkspace,
  zoom,
  aws,
  atlassian,
  github,
  servicenow,
  workday,
  tableau,
  web,
  spa,
  native,
  samlCustom,
];

export const connectorById = (id: string | null | undefined) => CONNECTORS.find((c) => c.id === id) ?? web;

export const connectorLabel = (c: Connector) =>
  c.kind === 'integration' ? `${c.name} integration` : c.name.replace(/^\w/, (m) => m.toUpperCase());
