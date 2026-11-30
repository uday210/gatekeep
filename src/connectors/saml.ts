import { html, type Raw } from '../views/html.js';
import type { Category, Connector, ConnectorField, SamlQuickstartCtx, SamlSettings, Trouble } from './types.js';
import { myDomainField } from './oidc.js';
import { fields, hostField, idpValues, metadataButton, NAMEID_FORMAT as F, samlAssign, samlTry, slugField, spFields, spValues, step } from './ui.js';

type SamlSpec = {
  id: string;
  name: string;
  color: string;
  mono: string;
  category: Category;
  tagline: string;
  overview: string;
  requirements?: string[];
  troubleshooting?: Trouble[];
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
  category: s.category,
  tagline: s.tagline,
  overview: s.overview,
  requirements: s.requirements,
  troubleshooting: s.troubleshooting,
  color: s.color,
  mono: s.mono,
  authMethod: 'none',
  fields: s.fields,
  samlDerive: s.derive,
  samlQuickstart: s.quickstart,
});
const pasted = (c: Record<string, string>) => ({ spEntityId: c.spEntityId!, acsUrl: c.acsUrl! });
const byEmail = { nameIdSource: 'email' as const, nameIdFormat: F.email };

export const salesforceSaml = samlApp({
  id: 'salesforce-saml',
  name: 'Salesforce (SAML)',
  color: '#00A1E0',
  mono: 'SF',
  category: 'CRM & support',
  tagline: 'Native Salesforce single sign-on, matched by Federation ID.',
  overview:
    'Salesforce’s own SAML single sign-on. Gatekeep sends each user’s Federation ID; Salesforce logs in the user whose Federation ID matches. Works from the Gatekeep tile and from a button on your Salesforce login page.',
  requirements: ['Salesforce System Administrator access', 'My Domain deployed', 'Your Salesforce Organization ID (Setup → Company Information)'],
  fields: [
    myDomainField,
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
  troubleshooting: [
    {
      problem: 'ErrorCode=41 “Execution error … ApexAutocreatedRegHandler … List has more than 1 row”',
      fix: html`Just-in-time provisioning is on and Salesforce's generated handler is failing. If your users already exist, edit the SAML setting and <strong>uncheck User Provisioning Enabled</strong>; Salesforce then simply matches the Federation ID.`,
    },
    {
      problem: 'No Gatekeep button on the Salesforce login page',
      fix: html`Two things: the SAML setting needs an <strong>Identity Provider Login URL</strong>, and the setting must be checked under <strong>My Domain → Authentication Configuration</strong>.`,
    },
    {
      problem: '“We can’t log you in because of an issue with single sign-on” / unable to map the subject',
      fix: html`No active Salesforce user has the Federation ID Gatekeep sent. Copy it from the user's page in Gatekeep into the Salesforce user's <strong>Federation ID</strong> field.`,
    },
    {
      problem: 'Gatekeep rejects the request because of the ACS URL',
      fix: html`Compare the <strong>Login URL</strong> Salesforce shows under Endpoints with the ACS URL in Gatekeep. If they differ, recheck My Domain and Organization ID in Settings.`,
    },
    {
      problem: 'Seeing exactly why Salesforce rejected a sign-in',
      fix: html`Setup → Single Sign-On Settings → <strong>SAML Assertion Validator</strong> shows the last failed assertion and the reason.`,
    },
  ],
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
        ['User Provisioning Enabled (JIT)', html`<span class="muted">Leave <strong>unchecked</strong> if your users already exist</span>`],
      ])}`)}
    ${step(2, 'Check the Login URL', html`<p class="muted">After saving, Salesforce shows a <strong>Login URL</strong> under Endpoints. It must match the ACS URL below, or Gatekeep rejects the request. If it differs, check the My Domain and Organization ID in <a href="${q.links.settings}">Settings</a>.</p>${spValues(q)}`)}
    ${step(3, 'Show it on the login page', html`<p class="muted">Setup → <strong>My Domain</strong> → Authentication Configuration → Edit → check <strong>Gatekeep</strong> → Save.</p>`)}
    ${step(4, 'Match users by Federation ID', html`<p class="muted">Each Salesforce user's <strong>Federation ID</strong> must equal their Gatekeep Federation ID (shown, with a copy button, on the user's page). Then <a href="${q.links.users}">assign them here</a>.</p>`)}
    ${samlTry(5, q)}`,
});

export const slack = samlApp({
  id: 'slack',
  name: 'Slack',
  color: '#4A154B',
  mono: 'Sl',
  category: 'Collaboration',
  tagline: 'SAML single sign-on for Slack workspaces.',
  overview: 'Members sign in to your Slack workspace with Gatekeep. Slack links existing members by email the first time.',
  requirements: ['A Slack Business+ or Enterprise Grid plan', 'Workspace Owner role'],
  fields: [hostField('workspace', 'Slack workspace URL', 'slack.com', 'acme.slack.com', 'Your workspace address. Enterprise Grid orgs look like acme.enterprise.slack.com.')],
  derive: (c) => ({
    spEntityId: 'https://slack.com',
    acsUrl: `https://${c.workspace}/sso/saml`,
    nameIdSource: 'id',
    nameIdFormat: F.persistent,
    attributes: { 'User.Email': 'email', 'User.Username': 'username', first_name: 'givenName', last_name: 'familyName' },
  }),
  quickstart: (q) => html`
    ${step(1, 'Open Slack’s SAML settings', html`<p class="muted">In Slack: <strong>Workspace settings → Authentication → SAML authentication → Configure</strong>.</p>`)}
    ${step(2, 'Paste Gatekeep’s values', idpValues(q, { sso: 'SAML 2.0 Endpoint (HTTP)', issuer: 'Identity Provider Issuer', cert: 'Public (X.509) Certificate' }))}
    ${step(3, 'Signing', html`<p class="muted">Gatekeep signs both the response and the assertion, so either Slack option works. Gatekeep sends <code>User.Email</code>, <code>User.Username</code>, <code>first_name</code> and <code>last_name</code>.</p>`)}
    ${samlAssign(4, q)}
    ${samlTry(5, q, 'Use Slack’s “Test configuration” button first.')}`,
});

export const googleWorkspace = samlApp({
  id: 'google-workspace',
  name: 'Google Workspace',
  color: '#1a73e8',
  mono: 'G',
  category: 'Collaboration',
  tagline: 'Use Gatekeep as Google’s third-party identity provider.',
  overview: 'People in the org units you choose sign in to Gmail, Drive and other Google services through Gatekeep.',
  requirements: ['Google Workspace super admin', 'Users’ Gatekeep email equals their Google primary email'],
  fields: spFields('the Admin console → Security → Authentication → SSO with third-party IdP → your SSO profile → SP details', { entityLabel: 'Entity ID', acsLabel: 'ACS URL' }),
  derive: (c) => ({ ...pasted(c), ...byEmail, attributes: {} }),
  quickstart: (q) => html`
    ${step(1, 'Create an SSO profile', html`<p class="muted">Google Admin console → <strong>Security → Authentication → SSO with third-party IdP → Add SAML profile</strong>.</p>`)}
    ${step(2, 'Paste Gatekeep’s values', idpValues(q, { sso: 'Sign-in page URL', issuer: 'IDP entity ID', cert: 'Verification certificate' }))}
    ${step(3, 'Check the SP details', html`<p class="muted">They must match what you entered here:</p>${spValues(q)}`)}
    ${step(4, 'Assign the profile', html`<p class="muted">Under <strong>Manage SSO profile assignments</strong>, pick the org units or groups that sign in with Gatekeep. Keep a super admin outside it while testing.</p>`)}
    ${samlAssign(5, q)}
    ${samlTry(6, q)}`,
});

export const zoom = samlApp({
  id: 'zoom',
  name: 'Zoom',
  color: '#0B5CFF',
  mono: 'Z',
  category: 'Collaboration',
  tagline: 'SAML single sign-on for your Zoom account.',
  overview: 'People sign in to Zoom with “SSO” and your vanity domain, then authenticate with Gatekeep.',
  requirements: ['A Zoom Business plan or higher', 'An approved vanity URL'],
  fields: [hostField('vanity', 'Zoom vanity URL', 'zoom.us', 'acme.zoom.us', 'Your approved vanity URL (Account Profile).')],
  derive: (c) => ({ spEntityId: c.vanity!, acsUrl: `https://${c.vanity}/saml/SSO`, ...byEmail, attributes: { email: 'email', firstName: 'givenName', lastName: 'familyName' } }),
  quickstart: (q) => html`
    ${step(1, 'Open Zoom’s SSO settings', html`<p class="muted">Zoom web portal → <strong>Advanced → Single Sign-On</strong> → Enable.</p>`)}
    ${step(2, 'Paste Gatekeep’s values', idpValues(q, { sso: 'Sign-in page URL', issuer: 'Issuer (IDP Entity ID)', cert: 'Identity provider certificate' }))}
    ${step(3, 'Check the SP values', html`<p class="muted">Compare with Zoom's SP metadata at <code>https://${q.cfg.vanity ?? 'acme.zoom.us'}/saml/metadata/sp</code>:</p>${spValues(q)}
      <p class="hint">Binding: HTTP-Redirect. Signature hash: SHA-256.</p>`)}
    ${samlAssign(4, q)}
    ${samlTry(5, q)}`,
});

export const aws = samlApp({
  id: 'aws',
  name: 'AWS IAM Identity Center',
  color: '#232F3E',
  mono: 'aws',
  category: 'Cloud & security',
  tagline: 'Sign in to AWS accounts and permission sets.',
  overview: 'Gatekeep becomes the identity source for IAM Identity Center; people pick an account and role from the AWS access portal.',
  requirements: ['IAM Identity Center enabled', 'Permission to change the identity source', 'Users created in Identity Center (manually or SCIM) with usernames equal to their email'],
  fields: spFields('IAM Identity Center → Settings → Identity source → Change → External identity provider → Service provider metadata', {
    entityLabel: 'IAM Identity Center issuer URL',
    acsLabel: 'IAM Identity Center ACS URL',
  }),
  derive: (c) => ({ ...pasted(c), ...byEmail, attributes: {} }),
  quickstart: (q) => html`
    ${step(1, 'Switch the identity source', html`<p class="muted">IAM Identity Center → <strong>Settings → Identity source → Actions → Change identity source → External identity provider</strong>.</p>`)}
    ${step(2, 'Upload Gatekeep’s metadata', html`<p class="muted">Under <em>Identity provider metadata</em>, upload the metadata file, or enter the values by hand.</p>
      ${metadataButton(q)}${idpValues(q, { sso: 'IdP sign-in URL', issuer: 'IdP issuer URL', cert: 'IdP certificate' })}`)}
    ${step(3, 'Create matching users', html`<p class="muted">Users must exist in IAM Identity Center with a username equal to their Gatekeep email.</p>`)}
    ${samlAssign(4, q)}
    ${samlTry(5, q)}`,
});

export const atlassian = samlApp({
  id: 'atlassian',
  name: 'Atlassian Cloud',
  color: '#0052CC',
  mono: 'At',
  category: 'Engineering',
  tagline: 'Jira and Confluence via Atlassian Guard.',
  overview: 'Managed accounts on your verified domain sign in to Jira, Confluence and other Atlassian Cloud products with Gatekeep.',
  requirements: ['Atlassian Guard subscription', 'A verified domain', 'Organization admin'],
  fields: spFields('admin.atlassian.com → Security → Identity providers → your SAML directory', {
    entityLabel: 'Service provider entity URL',
    acsLabel: 'Service provider assertion consumer service URL',
  }),
  derive: (c) => ({ ...pasted(c), ...byEmail, attributes: {} }),
  quickstart: (q) => html`
    ${step(1, 'Add an identity provider', html`<p class="muted">admin.atlassian.com → <strong>Security → Identity providers → Other provider</strong>, then <strong>Set up SAML single sign-on</strong>.</p>`)}
    ${step(2, 'Paste Gatekeep’s values', idpValues(q, { sso: 'Identity provider SSO URL', issuer: 'Identity provider Entity ID', cert: 'Public x509 certificate' }))}
    ${step(3, 'Check the SP values', spValues(q))}
    ${step(4, 'Enforce it', html`<p class="muted">Create or edit an <strong>authentication policy</strong> to use this identity provider for your verified domain.</p>`)}
    ${samlAssign(5, q)}
    ${samlTry(6, q)}`,
});

export const github = samlApp({
  id: 'github',
  name: 'GitHub Enterprise Cloud',
  color: '#24292F',
  mono: 'GH',
  category: 'Engineering',
  tagline: 'SAML single sign-on for a GitHub organization.',
  overview: 'Members authorize their GitHub account against Gatekeep before they can access the organization’s resources.',
  requirements: ['GitHub Enterprise Cloud', 'Organization owner'],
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
    ${step(1, 'Open the organization’s security settings', html`<p class="muted">github.com/organizations/${q.cfg.org ?? 'acme'}/settings/security → <strong>Enable SAML authentication</strong>.</p>`)}
    ${step(2, 'Paste Gatekeep’s values', idpValues(q, { sso: 'Sign on URL', issuer: 'Issuer', cert: 'Public certificate' }))}
    ${step(3, 'Signature', html`<p class="muted">Signature method <strong>RSA-SHA256</strong>, digest method <strong>SHA256</strong>. Click <strong>Test SAML configuration</strong> before saving, and save the recovery codes GitHub shows.</p>`)}
    ${samlAssign(4, q)}
    ${samlTry(5, q)}`,
});

export const servicenow = samlApp({
  id: 'servicenow',
  name: 'ServiceNow',
  color: '#293E40',
  mono: 'SN',
  category: 'IT & HR',
  tagline: 'Multi-provider SSO for ServiceNow instances.',
  overview: 'ServiceNow users sign in with Gatekeep; they’re matched by email.',
  requirements: ['ServiceNow admin', 'The Multi-Provider SSO plugin active'],
  fields: [hostField('instance', 'Instance URL', 'service-now.com', 'acme.service-now.com', 'Your instance address.')],
  derive: (c) => ({ spEntityId: `https://${c.instance}`, acsUrl: `https://${c.instance}/navpage.do`, ...byEmail, attributes: {} }),
  quickstart: (q) => html`
    ${step(1, 'Add a SAML identity provider', html`<p class="muted">ServiceNow → <strong>Multi-Provider SSO → Identity Providers → New → SAML</strong>. Import from URL:</p>${fields([['Metadata URL', q.idp.metadata]])}`)}
    ${step(2, 'Check the values', html`<p class="muted">In the IdP record, the <strong>ServiceNow Homepage</strong> and <strong>Entity ID / Issuer</strong> must match:</p>${spValues(q)}
      <p class="hint">User field: <code>email</code> (Gatekeep sends the email as NameID).</p>`)}
    ${samlAssign(3, q)}
    ${samlTry(4, q, 'Use ServiceNow’s “Test Connection” first.')}`,
});

export const workday = samlApp({
  id: 'workday',
  name: 'Workday',
  color: '#0875E1',
  mono: 'Wd',
  category: 'IT & HR',
  tagline: 'SAML sign-in for Workday tenants.',
  overview: 'Workers sign in to Workday with Gatekeep; Gatekeep sends their username as NameID.',
  requirements: ['Workday security administrator', 'Gatekeep usernames equal Workday account names'],
  fields: spFields('your Workday tenant’s SSO setup (Edit Tenant Setup – Security)', { entityLabel: 'Service Provider ID', acsLabel: 'Workday login (ACS) URL', entityDefault: 'http://www.workday.com' }),
  derive: (c) => ({ ...pasted(c), nameIdSource: 'username', nameIdFormat: F.unspecified, attributes: {} }),
  quickstart: (q) => html`
    ${step(1, 'Add Gatekeep as an identity provider', html`<p class="muted">Workday task <strong>Edit Tenant Setup – Security</strong> → SAML Setup → enable SAML authentication → add an Identity Provider.</p>`)}
    ${step(2, 'Paste Gatekeep’s values', idpValues(q, { sso: 'IdP SSO Service URL', issuer: 'Issuer', cert: 'x509 Certificate (create it with Create x509 Public Key)' }))}
    ${step(3, 'Usernames', html`<p class="muted">Gatekeep sends the user's <strong>Username</strong> (falls back to email) as NameID. It must equal the Workday account name.</p>`)}
    ${samlAssign(4, q)}
    ${samlTry(5, q)}`,
});

export const tableau = samlApp({
  id: 'tableau',
  name: 'Tableau Cloud',
  color: '#E97627',
  mono: 'Tb',
  category: 'Analytics',
  tagline: 'SAML authentication for Tableau Cloud sites.',
  overview: 'Site users sign in to Tableau Cloud with Gatekeep and are matched by email.',
  requirements: ['Tableau Cloud site administrator'],
  fields: spFields('Tableau Cloud → Settings → Authentication → SAML → step 1', { entityLabel: 'Tableau Cloud entity ID', acsLabel: 'Assertion consumer service URL (ACS)' }),
  derive: (c) => ({ ...pasted(c), ...byEmail, attributes: { email: 'email', displayName: 'name' } }),
  quickstart: (q) => html`
    ${step(1, 'Upload Gatekeep’s metadata', html`<p class="muted">Tableau Cloud → <strong>Settings → Authentication → SAML</strong>, upload the metadata file:</p>${metadataButton(q)}`)}
    ${step(2, 'Match attributes', html`<p class="muted">Set <strong>Email</strong> to <code>email</code> and <strong>Display name</strong> to <code>displayName</code>.</p>`)}
    ${samlAssign(3, q)}
    ${samlTry(4, q)}`,
});

export const zendesk = samlApp({
  id: 'zendesk',
  name: 'Zendesk',
  color: '#03363D',
  mono: 'Zd',
  category: 'CRM & support',
  tagline: 'Agent and admin sign-in for Zendesk.',
  overview: 'Team members sign in to Zendesk with Gatekeep and are matched by email.',
  requirements: ['Zendesk admin (Account owner for security settings)'],
  fields: [hostField('subdomain', 'Zendesk subdomain', 'zendesk.com', 'acme.zendesk.com', 'Your Zendesk address.')],
  derive: (c) => ({ spEntityId: `https://${c.subdomain}`, acsUrl: `https://${c.subdomain}/access/saml`, ...byEmail, attributes: { first_name: 'givenName', last_name: 'familyName' } }),
  quickstart: (q) => html`
    ${step(1, 'Create a SAML configuration', html`<p class="muted">Admin Center → <strong>Account → Security → Single sign-on → Create SSO configuration → SAML</strong>:</p>
      ${fields([
        ['SAML SSO URL', q.idp.sso],
        ['Certificate fingerprint (SHA-256)', q.fingerprint],
      ])}`)}
    ${step(2, 'Turn it on for team members', html`<p class="muted">Account → Security → <strong>Team member authentication</strong> → External authentication → select the Gatekeep configuration.</p>`)}
    ${samlAssign(3, q)}
    ${samlTry(4, q)}`,
});

export const dropbox = samlApp({
  id: 'dropbox',
  name: 'Dropbox',
  color: '#0061FE',
  mono: 'Db',
  category: 'Collaboration',
  tagline: 'Single sign-on for Dropbox teams.',
  overview: 'Team members sign in to Dropbox with Gatekeep and are matched by email.',
  requirements: ['Dropbox Business/Advanced team admin'],
  fields: [],
  derive: () => ({ spEntityId: 'Dropbox', acsUrl: 'https://www.dropbox.com/saml_login', ...byEmail, attributes: {} }),
  quickstart: (q) => html`
    ${step(1, 'Open single sign-on settings', html`<p class="muted">Admin console → <strong>Settings → Single sign-on</strong> → set to <strong>Optional</strong> while testing.</p>`)}
    ${step(2, 'Paste Gatekeep’s values', idpValues(q, { sso: 'Identity provider sign-in URL', issuer: 'Issuer', cert: 'X.509 certificate' }))}
    ${samlAssign(3, q)}
    ${samlTry(4, q, html`Switch SSO to <strong>Required</strong> once it works.`)}`,
});

export const sentry = samlApp({
  id: 'sentry',
  name: 'Sentry',
  color: '#362D59',
  mono: 'Se',
  category: 'Engineering',
  tagline: 'SAML2 single sign-on for a Sentry organization.',
  overview: 'Organization members sign in to Sentry with Gatekeep; Sentry links accounts by email.',
  requirements: ['Sentry Business plan or higher', 'Organization owner'],
  fields: [slugField('org', 'Sentry organization slug', 'acme', 'From your Sentry URL, e.g. acme.sentry.io or sentry.io/organizations/acme.')],
  derive: (c) => ({
    spEntityId: `https://sentry.io/saml/metadata/${c.org}/`,
    acsUrl: `https://sentry.io/saml/acs/${c.org}/`,
    ...byEmail,
    attributes: { user_id: 'id', email: 'email', first_name: 'givenName', last_name: 'familyName' },
  }),
  troubleshooting: [
    {
      problem: 'Sentry’s ACS / entity URLs differ (regional orgs)',
      fix: html`Sentry shows its own SP values when you configure SAML2. If they aren't the <code>sentry.io/saml/…</code> ones here, use the <strong>SAML 2.0 application</strong> connector and paste Sentry's values.`,
    },
  ],
  quickstart: (q) => html`
    ${step(1, 'Configure SAML2', html`<p class="muted">Sentry → <strong>Settings → Auth → SAML2 → Configure</strong>. Choose metadata URL:</p>${fields([['Metadata URL', q.idp.metadata]])}`)}
    ${step(2, 'Map attributes', fields([
      ['IdP User ID', 'user_id'],
      ['User Email', 'email'],
      ['First Name', 'first_name'],
      ['Last Name', 'last_name'],
    ]))}
    ${step(3, 'Check the SP values', spValues(q))}
    ${samlAssign(4, q)}
    ${samlTry(5, q)}`,
});

const pastedApp = (o: {
  id: string;
  name: string;
  color: string;
  mono: string;
  category: Category;
  tagline: string;
  overview: string;
  requirements: string[];
  where: string;
  labels?: Parameters<typeof spFields>[1];
  steps: (q: SamlQuickstartCtx) => Raw;
  idpLabels?: Parameters<typeof idpValues>[1];
}) =>
  samlApp({
    id: o.id,
    name: o.name,
    color: o.color,
    mono: o.mono,
    category: o.category,
    tagline: o.tagline,
    overview: o.overview,
    requirements: o.requirements,
    fields: spFields(o.where, o.labels),
    derive: (c) => ({ ...pasted(c), ...byEmail, attributes: { email: 'email', firstName: 'givenName', lastName: 'familyName' } }),
    quickstart: (q) => html`
      ${o.steps(q)}
      ${step(2, 'Paste Gatekeep’s values', html`${idpValues(q, o.idpLabels)}<p class="hint">Or upload the metadata file if ${o.name} accepts one: ${metadataButton(q)}</p>`)}
      ${step(3, 'Check the SP values', spValues(q))}
      ${samlAssign(4, q)}
      ${samlTry(5, q)}`,
  });

export const asana = pastedApp({
  id: 'asana',
  name: 'Asana',
  color: '#F06A6A',
  mono: 'As',
  category: 'Collaboration',
  tagline: 'SAML for your Asana organization.',
  overview: 'Members of your Asana organization sign in with Gatekeep using their work email.',
  requirements: ['Asana Enterprise or Business', 'Super admin'],
  where: 'Asana Admin console → Security → SAML authentication',
  labels: { entityDefault: 'https://app.asana.com/', acsDefault: 'https://app.asana.com/-/saml/consume' },
  idpLabels: { sso: 'Sign-in page URL', cert: 'X.509 certificate' },
  steps: () => step(1, 'Open SAML settings', html`<p class="muted">Asana <strong>Admin console → Security → SAML authentication</strong>, choose <strong>Optional</strong> while testing.</p>`),
});

export const notion = pastedApp({
  id: 'notion',
  name: 'Notion',
  color: '#000000',
  mono: 'No',
  category: 'Collaboration',
  tagline: 'SAML SSO for Notion workspaces.',
  overview: 'Members with your verified email domain sign in to Notion with Gatekeep.',
  requirements: ['Notion Enterprise plan', 'Workspace owner', 'A verified email domain'],
  where: 'Notion Settings → Identity & provisioning → SAML Single sign-on',
  labels: { entityLabel: 'Entity ID', acsLabel: 'Assertion Consumer Service (ACS) URL' },
  idpLabels: { sso: 'IdP SSO URL', issuer: 'IdP Entity ID', cert: 'X.509 certificate' },
  steps: () => step(1, 'Open SAML settings', html`<p class="muted">Notion → <strong>Settings → Identity &amp; provisioning → SAML Single sign-on</strong>. Notion also accepts the IdP metadata URL.</p>`),
});

export const hubspot = pastedApp({
  id: 'hubspot',
  name: 'HubSpot',
  color: '#FF7A59',
  mono: 'Hs',
  category: 'CRM & support',
  tagline: 'Single sign-on for HubSpot users.',
  overview: 'HubSpot users sign in with Gatekeep and are matched by email.',
  requirements: ['HubSpot Enterprise', 'Super admin'],
  where: 'HubSpot Settings → Security → Login → Set up single sign-on',
  labels: { entityLabel: 'Audience URI (Service Provider Entity ID)', acsLabel: 'Sign on URL, ACS, Recipient, or Redirect' },
  idpLabels: { sso: 'Identity Provider Single Sign-On URL', issuer: 'Identity Provider Identifier or Issuer URL', cert: 'X.509 Certificate' },
  steps: () => step(1, 'Open single sign-on setup', html`<p class="muted">HubSpot → <strong>Settings → Security → Login → Set up single sign-on (SSO)</strong>.</p>`),
});

export const figma = pastedApp({
  id: 'figma',
  name: 'Figma',
  color: '#A259FF',
  mono: 'Fi',
  category: 'Collaboration',
  tagline: 'SAML SSO for Figma Organization and Enterprise.',
  overview: 'Members sign in to Figma with Gatekeep using their work email.',
  requirements: ['Figma Organization or Enterprise', 'Organization admin', 'A verified domain'],
  where: 'Figma Admin → Settings → Login and provisioning → SAML SSO',
  labels: { entityLabel: 'SP Entity ID', acsLabel: 'SP ACS URL' },
  idpLabels: { sso: 'IdP SSO target URL', issuer: 'IdP Entity ID', cert: 'Signing certificate' },
  steps: () => step(1, 'Open SAML SSO settings', html`<p class="muted">Figma <strong>Admin → Settings → Login and provisioning → SAML SSO → Configure</strong>. Figma also accepts the IdP metadata URL.</p>`),
});

export const docker = pastedApp({
  id: 'docker',
  name: 'Docker',
  color: '#1D63ED',
  mono: 'Dk',
  category: 'Engineering',
  tagline: 'SSO for Docker Hub and Docker Desktop.',
  overview: 'Organization members sign in to Docker Hub and Docker Desktop with Gatekeep.',
  requirements: ['Docker Business', 'Organization owner', 'A verified domain'],
  where: 'Docker Admin Console → SSO and SCIM → Create connection (SAML)',
  labels: { entityLabel: 'Entity ID', acsLabel: 'ACS URL' },
  idpLabels: { sso: 'SAML Sign-on URL', issuer: 'Issuer', cert: 'x509 Certificate' },
  steps: () => step(1, 'Create an SSO connection', html`<p class="muted">Docker <strong>Admin Console → SSO and SCIM → Create connection</strong>, choose <strong>SAML</strong>.</p>`),
});

export const samlCustom: Connector = {
  id: 'saml-custom',
  name: 'SAML 2.0 application',
  protocol: 'saml',
  kind: 'custom',
  available: true,
  tagline: 'Any service provider that supports SAML 2.0.',
  overview: 'For any app that supports SAML 2.0. Paste its metadata or enter its Entity ID and ACS URL, then choose what Gatekeep sends.',
  examples: 'Enterprise SaaS, internal apps',
  color: '#475569',
  mono: 'SA',
  icon: 'server',
  authMethod: 'none',
  samlQuickstart: (q) => html`
    ${step(1, 'Give your app Gatekeep’s details', html`<p class="muted">Most apps accept the metadata URL. Otherwise paste the values.</p>
      ${fields([['Metadata URL', q.idp.metadata]])}${idpValues(q)}`)}
    ${step(
      2,
      'What Gatekeep sends',
      fields([
        ['Audience (SP Entity ID)', q.sp.spEntityId],
        ['ACS URL', q.sp.acsUrl],
        ['NameID', html`${q.sp.nameIdSource} <span class="muted">(${q.sp.nameIdFormat.split(':').pop()})</span>`],
        [
          'Attributes',
          Object.keys(q.sp.attributes).length
            ? html`${Object.entries(q.sp.attributes).map(([k, v]) => html`<div><code>${k}</code> ← ${v}</div>`)}`
            : html`<span class="muted">None. <a href="${q.links.settings}">Add some</a></span>`,
        ],
        ['Signing', 'RSA-SHA256; response and assertion signed'],
      ]),
    )}
    ${samlAssign(3, q)}
    ${samlTry(4, q)}`,
};
