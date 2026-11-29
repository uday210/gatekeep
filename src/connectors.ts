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

// ── SAML: coming next ─────────────────────────────────────────────
const soon = (id: string, name: string, color: string, mono: string, tagline: string): Connector => ({
  id,
  name,
  protocol: 'saml',
  kind: 'integration',
  available: false,
  tagline,
  color,
  mono,
  authMethod: 'none',
});

const samlCustom: Connector = {
  id: 'saml-custom',
  name: 'SAML 2.0 application',
  protocol: 'saml',
  kind: 'custom',
  available: false,
  tagline: 'Any service provider that supports SAML 2.0.',
  examples: 'Enterprise SaaS',
  color: '#475569',
  mono: 'SA',
  icon: 'server',
  authMethod: 'none',
};

export const CONNECTORS: Connector[] = [
  salesforce,
  grafana,
  soon('salesforce-saml', 'Salesforce (SAML)', '#00A1E0', 'SF', 'Native Salesforce SSO with Federation ID.'),
  soon('slack', 'Slack', '#4A154B', 'Sl', 'SAML single sign-on for Slack workspaces.'),
  soon('google-workspace', 'Google Workspace', '#1a73e8', 'G', 'Use Gatekeep as Google’s third-party IdP.'),
  soon('zoom', 'Zoom', '#0B5CFF', 'Z', 'SAML SSO for your Zoom account.'),
  soon('aws', 'AWS IAM Identity Center', '#232F3E', 'aws', 'Sign in to AWS accounts and roles.'),
  soon('atlassian', 'Atlassian Cloud', '#0052CC', 'At', 'Jira and Confluence via Atlassian Guard.'),
  soon('github', 'GitHub Enterprise', '#24292F', 'GH', 'SAML SSO for GitHub organizations.'),
  soon('servicenow', 'ServiceNow', '#293E40', 'SN', 'Multi-provider SSO for ServiceNow.'),
  soon('workday', 'Workday', '#0875E1', 'Wd', 'SAML sign-in for Workday tenants.'),
  soon('tableau', 'Tableau Cloud', '#E97627', 'Tb', 'SAML authentication for Tableau sites.'),
  web,
  spa,
  native,
  samlCustom,
];

export const connectorById = (id: string | null | undefined) => CONNECTORS.find((c) => c.id === id) ?? web;

export const connectorLabel = (c: Connector) =>
  c.kind === 'integration' ? `${c.name} integration` : c.name.replace(/^\w/, (m) => m.toUpperCase());
