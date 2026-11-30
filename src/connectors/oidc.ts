import { html } from '../views/html.js';
import { icon } from '../views/icons.js';
import type { Connector, ConnectorField, QuickstartCtx } from './types.js';
import { assignStep, code, fields, oidcTry, secretNote, step, urlField } from './ui.js';

export const myDomainField: ConnectorField = {
  name: 'myDomain',
  label: 'Salesforce My Domain',
  placeholder: 'acme.my.salesforce.com',
  hint: 'Setup → My Domain → Current My Domain URL. Sandboxes look like acme--dev.sandbox.my.salesforce.com.',
  parse: (raw) => {
    const host = raw.trim().replace(/^https?:\/\//, '').replace(/\/.*$/, '').toLowerCase();
    if (!/^[a-z0-9-]+(\.[a-z0-9-]+)*\.(salesforce\.com|force\.com)$/.test(host)) return { error: 'Enter your My Domain, e.g. acme.my.salesforce.com.' };
    return { value: host };
  },
};

const scopes = 'openid email profile';

// ── Salesforce (OIDC Auth. Provider) ──────────────────────────────
export const salesforce: Connector = {
  id: 'salesforce',
  name: 'Salesforce',
  protocol: 'oidc',
  kind: 'integration',
  available: true,
  category: 'CRM & support',
  tagline: 'Single sign-on to Salesforce through an OpenID Connect Auth. Provider.',
  overview:
    'Users click the Salesforce tile (or the Gatekeep button on your Salesforce login page) and land in Salesforce signed in. A small Apex registration handler links each Gatekeep user to an existing Salesforce user by Federation ID, then email.',
  requirements: ['Salesforce System Administrator access', 'My Domain deployed (Setup → My Domain)', 'Users already exist in Salesforce'],
  color: '#00A1E0',
  mono: 'SF',
  authMethod: 'client_secret_basic',
  fields: [
    myDomainField,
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
  troubleshooting: [
    {
      problem: 'Salesforce shows “No_Endpoint_URL” (AuthorizationError)',
      fix: html`The Auth. Provider is missing an endpoint. Edit it and make sure <strong>User Info Endpoint URL</strong> and <strong>Token Issuer</strong> are filled in with the values from the Quickstart.`,
    },
    {
      problem: '“No active Salesforce user matches this Gatekeep account”',
      fix: html`The registration handler couldn't find the user. Copy the person's <strong>Federation ID</strong> from their Gatekeep user page into the Salesforce user's Federation ID field, or make their emails match.`,
    },
    {
      problem: '“More than one Salesforce user has this email”',
      fix: html`Email isn't unique in your org. Set a Federation ID on the right Salesforce user so the handler matches on that instead.`,
    },
    {
      problem: 'Debugging what Salesforce received',
      fix: html`On the Auth. Provider page, open the <strong>Test-Only Initialization URL</strong>: it signs in through Gatekeep and shows the user data Salesforce got, without logging in.`,
    },
  ],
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
          ['Default Scopes', scopes],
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
      ${oidcTry(6, q, 'Salesforce', html`This starts sign-in from Salesforce, just like the dashboard tile.`)}`;
  },
};

// ── Grafana (generic OAuth) ───────────────────────────────────────
export const grafana: Connector = {
  id: 'grafana',
  name: 'Grafana',
  protocol: 'oidc',
  kind: 'integration',
  available: true,
  category: 'Engineering',
  tagline: 'Sign in to Grafana with Generic OAuth.',
  overview: 'Grafana shows a “Sign in with Gatekeep” button. New users are created in Grafana on first sign-in.',
  requirements: ['Access to grafana.ini or Grafana environment variables', 'Grafana served over https with root_url set'],
  color: '#F46800',
  mono: 'Gf',
  authMethod: 'client_secret_post',
  fields: [urlField('grafanaUrl', 'Grafana URL', 'https://grafana.example.com', 'Grafana’s root_url, including a sub-path if you serve it under one.')],
  derive: (c) => ({ redirectUris: [`${c.grafanaUrl}/login/generic_oauth`], initiateLoginUri: `${c.grafanaUrl}/login/generic_oauth` }),
  troubleshooting: [
    {
      problem: 'Grafana redirects with “redirect_uri did not match”',
      fix: html`Grafana builds the callback from <code>root_url</code>. Set <code>[server] root_url</code> to the same Grafana URL you entered in Gatekeep.`,
    },
    {
      problem: '“Login failed: invalid_client” in the Grafana log',
      fix: html`Keep <code>auth_style = InParams</code>: this Gatekeep app expects the secret in the request body.`,
    },
  ],
  quickstart: (q) => {
    const ini = `[auth.generic_oauth]
enabled = true
name = Gatekeep
allow_sign_up = true
client_id = ${q.clientId}
client_secret = <client secret>
auth_style = InParams
scopes = ${scopes}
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
      ${oidcTry(4, q, 'Grafana sign-in')}`;
  },
};

// ── GitLab (self-managed) ─────────────────────────────────────────
export const gitlab: Connector = {
  id: 'gitlab',
  name: 'GitLab (self-managed)',
  protocol: 'oidc',
  kind: 'integration',
  available: true,
  category: 'Engineering',
  tagline: 'OmniAuth OpenID Connect sign-in for your GitLab instance.',
  overview: 'GitLab’s sign-in page gets a Gatekeep button. Accounts are created on first sign-in (or linked to existing ones with the same email, if you allow it).',
  requirements: ['Shell access to edit /etc/gitlab/gitlab.rb (Omnibus) or the Helm values', 'GitLab reachable over https'],
  color: '#FC6D26',
  mono: 'GL',
  authMethod: 'client_secret_basic',
  fields: [urlField('gitlabUrl', 'GitLab URL', 'https://gitlab.example.com', 'Your instance’s external_url.')],
  derive: (c) => ({ redirectUris: [`${c.gitlabUrl}/users/auth/openid_connect/callback`], initiateLoginUri: `${c.gitlabUrl}/users/sign_in` }),
  troubleshooting: [
    {
      problem: 'GitLab shows “Signing in using your Gatekeep account without a pre-existing GitLab account is not allowed”',
      fix: html`Add <code>openid_connect</code> to <code>omniauth_allow_single_sign_on</code>, or link the provider from an existing account's profile first.`,
    },
    {
      problem: 'New users are “blocked”',
      fix: html`Set <code>gitlab_rails['omniauth_block_auto_created_users'] = false</code>, or approve them in Admin → Users.`,
    },
  ],
  quickstart: (q) => html`
    ${step(
      1,
      'Add the provider to gitlab.rb',
      html`<p class="muted">Edit <code>/etc/gitlab/gitlab.rb</code>, then run <code>sudo gitlab-ctl reconfigure</code>.</p>
      ${code(`gitlab_rails['omniauth_allow_single_sign_on'] = ['openid_connect']
gitlab_rails['omniauth_block_auto_created_users'] = false
gitlab_rails['omniauth_providers'] = [
  {
    name: "openid_connect",
    label: "Gatekeep",
    args: {
      name: "openid_connect",
      scope: ["openid", "profile", "email"],
      response_type: "code",
      issuer: "${q.issuer}",
      discovery: true,
      client_auth_method: "basic",
      uid_field: "sub",
      pkce: true,
      client_options: {
        identifier: "${q.clientId}",
        secret: "<client secret>",
        redirect_uri: "${q.redirectUris[0] ?? ''}"
      }
    }
  }
]`)}<p class="hint">Client secret: ${secretNote(q)}</p>`,
    )}
    ${assignStep(2, q)}
    ${oidcTry(3, q, 'GitLab sign-in', html`GitLab's sign-in page now has a <strong>Gatekeep</strong> button.`)}`,
};

// ── Argo CD ───────────────────────────────────────────────────────
export const argocd: Connector = {
  id: 'argocd',
  name: 'Argo CD',
  protocol: 'oidc',
  kind: 'integration',
  available: true,
  category: 'Engineering',
  tagline: 'Sign in to the Argo CD UI with Gatekeep (no Dex needed).',
  overview: 'Argo CD talks to Gatekeep directly through its built-in OIDC support. Map users to Argo CD roles with argocd-rbac-cm.',
  requirements: ['kubectl access to the argocd namespace'],
  color: '#EF7B4D',
  mono: 'Ar',
  authMethod: 'client_secret_basic',
  fields: [urlField('argoUrl', 'Argo CD URL', 'https://argocd.example.com', 'The external URL of the Argo CD UI.')],
  derive: (c) => ({ redirectUris: [`${c.argoUrl}/auth/callback`], initiateLoginUri: `${c.argoUrl}/auth/login` }),
  troubleshooting: [
    {
      problem: 'Signed in but sees no applications',
      fix: html`That's RBAC: users get <code>policy.default</code>. Grant roles in <code>argocd-rbac-cm</code> by email, e.g. <code>g, alice@acme.com, role:admin</code>, and set <code>scopes: '[email]'</code>.`,
    },
  ],
  quickstart: (q) => html`
    ${step(1, 'Store the client secret', html`<p class="muted">Add it to the <code>argocd-secret</code> Secret:</p>
      ${code(`kubectl -n argocd patch secret argocd-secret --type merge \\
  -p '{"stringData":{"oidc.gatekeep.clientSecret":"<client secret>"}}'`)}<p class="hint">Client secret: ${secretNote(q)}</p>`)}
    ${step(2, 'Configure argocd-cm', html`<p class="muted">Edit the <code>argocd-cm</code> ConfigMap:</p>
      ${code(`data:
  url: ${q.cfg.argoUrl ?? 'https://argocd.example.com'}
  oidc.config: |
    name: Gatekeep
    issuer: ${q.issuer}
    clientID: ${q.clientId}
    clientSecret: $oidc.gatekeep.clientSecret
    requestedScopes: ["openid", "profile", "email"]`)}`)}
    ${step(3, 'Grant roles (optional)', html`<p class="muted">In <code>argocd-rbac-cm</code>:</p>${code(`data:
  scopes: '[email]'
  policy.csv: |
    g, admin@example.com, role:admin`)}`)}
    ${assignStep(4, q)}
    ${oidcTry(5, q, 'Argo CD', html`Argo CD's login page shows <strong>Log in via Gatekeep</strong>.`)}`,
};

// ── Jenkins (OpenId Connect Authentication plugin) ────────────────
export const jenkins: Connector = {
  id: 'jenkins',
  name: 'Jenkins',
  protocol: 'oidc',
  kind: 'integration',
  available: true,
  category: 'Engineering',
  tagline: 'Jenkins security realm via the OpenId Connect Authentication plugin.',
  overview: 'Jenkins sends everyone to Gatekeep to sign in. Keep a local admin password handy until you’ve confirmed it works.',
  requirements: ['Jenkins admin access', 'The “OpenId Connect Authentication” plugin (oic-auth) installed'],
  color: '#D24939',
  mono: 'Je',
  authMethod: 'client_secret_basic',
  fields: [urlField('jenkinsUrl', 'Jenkins URL', 'https://jenkins.example.com', 'Manage Jenkins → System → Jenkins URL.')],
  derive: (c) => ({ redirectUris: [`${c.jenkinsUrl}/securityRealm/finishLogin`], initiateLoginUri: `${c.jenkinsUrl}/` }),
  troubleshooting: [
    {
      problem: 'Locked out of Jenkins after switching the security realm',
      fix: html`Set <code>&lt;useSecurity&gt;false&lt;/useSecurity&gt;</code> in <code>$JENKINS_HOME/config.xml</code> and restart, then fix the OIDC settings.`,
    },
  ],
  quickstart: (q) => html`
    ${step(1, 'Choose the security realm', html`<p class="muted">Manage Jenkins → <strong>Security</strong> → Security Realm → <strong>Login with Openid Connect</strong>:</p>
      ${fields([
        ['Client id', q.clientId],
        ['Client secret', secretNote(q)],
        ['Configuration mode', 'Discovery via well-known endpoint'],
        ['Well-known configuration endpoint', q.endpoints.discovery],
        ['Token authentication method', 'client_secret_basic'],
        ['User name field', 'preferred_username'],
        ['Full name field', 'name'],
        ['Email field', 'email'],
      ])}`)}
    ${step(2, 'Check the redirect URI', html`<p class="muted">Jenkins uses its configured URL for the callback:</p>${fields([['Redirect URI', q.redirectUris[0] ?? '']])}`)}
    ${assignStep(3, q)}
    ${oidcTry(4, q, 'Jenkins')}`,
};

// ── HashiCorp Vault ───────────────────────────────────────────────
export const vault: Connector = {
  id: 'vault',
  name: 'HashiCorp Vault',
  protocol: 'oidc',
  kind: 'integration',
  available: true,
  category: 'Cloud & security',
  tagline: 'OIDC auth method for the Vault UI and CLI.',
  overview: 'People sign in to the Vault UI with Gatekeep, or run vault login -method=oidc from a terminal.',
  requirements: ['A Vault token with permission to enable auth methods'],
  color: '#000000',
  mono: 'V',
  authMethod: 'client_secret_basic',
  fields: [urlField('vaultUrl', 'Vault address', 'https://vault.example.com:8200', 'The VAULT_ADDR people use.', false)],
  derive: (c) => ({
    redirectUris: [`${c.vaultUrl}/ui/vault/auth/oidc/oidc/callback`, 'http://localhost:8250/oidc/callback'],
    initiateLoginUri: `${c.vaultUrl}/ui/vault/auth?with=oidc`,
  }),
  troubleshooting: [
    {
      problem: '“claim "sub" not found” or wrong identity in Vault',
      fix: html`Use <code>user_claim="email"</code> on the role if you want Vault entities named by email.`,
    },
  ],
  quickstart: (q) => html`
    ${step(1, 'Enable and configure the auth method', code(`vault auth enable oidc

vault write auth/oidc/config \\
  oidc_discovery_url="${q.issuer}" \\
  oidc_client_id="${q.clientId}" \\
  oidc_client_secret="<client secret>" \\
  default_role="default"

vault write auth/oidc/role/default \\
  user_claim="sub" \\
  oidc_scopes="email,profile" \\
  allowed_redirect_uris="${q.redirectUris[0] ?? ''}" \\
  allowed_redirect_uris="http://localhost:8250/oidc/callback" \\
  token_policies="default"`))}
    ${step(2, 'Sign in from the CLI', html`${code('vault login -method=oidc')}<p class="hint">Client secret: ${secretNote(q)}</p>`)}
    ${assignStep(3, q)}
    ${oidcTry(4, q, 'the Vault UI', html`In the Vault UI choose method <strong>OIDC</strong> and click <strong>Sign in with OIDC Provider</strong>.`)}`,
};

// ── Outline ───────────────────────────────────────────────────────
export const outline: Connector = {
  id: 'outline',
  name: 'Outline',
  protocol: 'oidc',
  kind: 'integration',
  available: true,
  category: 'Collaboration',
  tagline: 'Team wiki sign-in through Outline’s OIDC provider.',
  overview: 'Self-hosted Outline signs people in with Gatekeep; workspace members are created on first sign-in.',
  requirements: ['Access to Outline’s environment variables'],
  color: '#0366D6',
  mono: 'Ou',
  authMethod: 'client_secret_post',
  fields: [urlField('outlineUrl', 'Outline URL', 'https://wiki.example.com', 'The URL in Outline’s URL environment variable.', false)],
  derive: (c) => ({ redirectUris: [`${c.outlineUrl}/auth/oidc.callback`], initiateLoginUri: `${c.outlineUrl}/` }),
  quickstart: (q) => html`
    ${step(1, 'Set Outline’s environment', html`${code(`OIDC_CLIENT_ID=${q.clientId}
OIDC_CLIENT_SECRET=<client secret>
OIDC_AUTH_URI=${q.endpoints.authorization}
OIDC_TOKEN_URI=${q.endpoints.token}
OIDC_USERINFO_URI=${q.endpoints.userinfo}
OIDC_LOGOUT_URI=${q.endpoints.endSession}
OIDC_USERNAME_CLAIM=preferred_username
OIDC_DISPLAY_NAME=Gatekeep
OIDC_SCOPES=${scopes}`)}<p class="hint">Restart Outline afterwards. Client secret: ${secretNote(q)}</p>`)}
    ${assignStep(2, q)}
    ${oidcTry(3, q, 'Outline', html`Outline's login page shows <strong>Continue with Gatekeep</strong>.`)}`,
};

// ── Cloudflare Zero Trust (Access) ────────────────────────────────
export const cloudflare: Connector = {
  id: 'cloudflare-access',
  name: 'Cloudflare Access',
  protocol: 'oidc',
  kind: 'integration',
  available: true,
  category: 'Cloud & security',
  tagline: 'Use Gatekeep as a Zero Trust login method.',
  overview: 'Cloudflare Access asks people to sign in with Gatekeep before reaching any app you protect with Access policies.',
  requirements: ['Cloudflare Zero Trust admin access', 'Your team domain (<team>.cloudflareaccess.com)'],
  color: '#F38020',
  mono: 'CF',
  authMethod: 'client_secret_basic',
  fields: [
    {
      name: 'team',
      label: 'Zero Trust team name',
      placeholder: 'acme',
      hint: 'Zero Trust → Settings → Custom pages → Team domain: <team>.cloudflareaccess.com.',
      parse: (raw) => {
        const v = raw.trim().replace(/^https?:\/\//, '').replace(/\.cloudflareaccess\.com.*$/, '').toLowerCase();
        return /^[a-z0-9-]{1,63}$/.test(v) ? { value: v } : { error: 'Enter the team name, e.g. acme.' };
      },
    },
  ],
  derive: (c) => ({ redirectUris: [`https://${c.team}.cloudflareaccess.com/cdn-cgi/access/callback`], initiateLoginUri: `https://${c.team}.cloudflareaccess.com/` }),
  quickstart: (q) => html`
    ${step(1, 'Add a login method', html`<p class="muted">Zero Trust → <strong>Settings → Authentication → Login methods → Add new → OpenID Connect</strong>:</p>
      ${fields([
        ['Name', 'Gatekeep'],
        ['App ID', q.clientId],
        ['Client secret', secretNote(q)],
        ['Auth URL', q.endpoints.authorization],
        ['Token URL', q.endpoints.token],
        ['Certificate URL', q.endpoints.jwks],
        ['Proof Key for Code Exchange (PKCE)', 'On'],
        ['OIDC claims', 'email, name'],
      ])}<p class="hint">Click <strong>Test</strong> on the login method to try it.</p>`)}
    ${step(2, 'Use it in an Access policy', html`<p class="muted">On your Access applications, allow the <strong>Gatekeep</strong> login method and add rules (e.g. emails ending in your domain).</p>`)}
    ${assignStep(3, q)}`,
};

// ── Nextcloud (user_oidc app) ─────────────────────────────────────
export const nextcloud: Connector = {
  id: 'nextcloud',
  name: 'Nextcloud',
  protocol: 'oidc',
  kind: 'integration',
  available: true,
  category: 'Collaboration',
  tagline: 'Files and collaboration with the “OpenID Connect user backend” app.',
  overview: 'Nextcloud’s login page offers Gatekeep; accounts are provisioned on first sign-in.',
  requirements: ['Nextcloud admin access', 'The “OpenID Connect user backend” (user_oidc) app installed'],
  color: '#0082C9',
  mono: 'NC',
  authMethod: 'client_secret_post',
  fields: [urlField('nextcloudUrl', 'Nextcloud URL', 'https://cloud.example.com', 'Your Nextcloud address (include /index.php if you don’t use pretty URLs).')],
  derive: (c) => ({ redirectUris: [`${c.nextcloudUrl}/apps/user_oidc/code`], initiateLoginUri: `${c.nextcloudUrl}/` }),
  quickstart: (q) => html`
    ${step(1, 'Register the provider', html`<p class="muted">Administration settings → <strong>OpenID Connect</strong> → Register a new provider:</p>
      ${fields([
        ['Identifier', 'Gatekeep'],
        ['Client ID', q.clientId],
        ['Client secret', secretNote(q)],
        ['Discovery endpoint', q.endpoints.discovery],
        ['Scope', scopes],
      ])}`)}
    ${step(2, 'Check the redirect URI', fields([['Redirect URI', q.redirectUris[0] ?? '']]))}
    ${assignStep(3, q)}
    ${oidcTry(4, q, 'Nextcloud', html`The login page shows <strong>Log in with Gatekeep</strong>.`)}`,
};

// ── Build-your-own OIDC types ─────────────────────────────────────
const oidcCommon = (q: QuickstartCtx) =>
  fields([
    ['Issuer', q.issuer],
    ['Discovery URL', q.endpoints.discovery],
    ['Client ID', q.clientId],
    ['Client secret', secretNote(q)],
    ['Scopes', scopes],
  ]);

export const web: Connector = {
  id: 'oidc-web',
  name: 'Regular web application',
  protocol: 'oidc',
  kind: 'custom',
  available: true,
  tagline: 'Server-rendered app that keeps a client secret.',
  overview: 'For your own server-side app: it redirects to Gatekeep, gets a code back, and exchanges it for tokens using the client secret.',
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
  scope: '${scopes}',
  code_challenge: await client.calculatePKCECodeChallenge(codeVerifier),
  code_challenge_method: 'S256',
});

// Callback
const tokens = await client.authorizationCodeGrant(config, currentUrl, { pkceCodeVerifier: codeVerifier });
const user = tokens.claims(); // sub, email, name, federation_id, ...`),
    )}
    ${assignStep(3, q)}`,
};

export const spa: Connector = {
  id: 'oidc-spa',
  name: 'Single-page application',
  protocol: 'oidc',
  kind: 'custom',
  available: true,
  tagline: 'Browser app with no backend secret; uses PKCE.',
  overview: 'For browser apps (React, Angular, Vue): no client secret, the authorization code flow is protected with PKCE.',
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
  scope: '${scopes}',
});

await auth.signinRedirect();             // on "Log in"
const user = await auth.signinRedirectCallback(); // on the callback page`),
    )}
    ${assignStep(3, q)}`,
};

export const native: Connector = {
  id: 'oidc-native',
  name: 'Native / mobile app',
  protocol: 'oidc',
  kind: 'custom',
  available: true,
  tagline: 'Mobile, desktop or CLI app using the system browser and PKCE.',
  overview: 'For mobile, desktop and CLI apps: sign-in happens in the system browser and returns to a private URI scheme or a loopback address.',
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
