import type { FastifyPluginAsync } from 'fastify';
import type { Config } from '../config.js';
import { CATEGORIES, COMMON_TROUBLE, CONNECTORS, troubleFor, type Connector, type QuickstartCtx, type SamlQuickstartCtx, type SamlSettings } from '../connectors/index.js';
import { OIDC_ROUTES } from '../oidc/provider.js';
import { html, monogram, page, type Raw } from '../views/html.js';
import { icon, logo } from '../views/icons.js';

/** Public documentation: getting started, concepts, a guide per integration, troubleshooting. */
export const docsRoutes =
  (cfg: Config): FastifyPluginAsync =>
  async (app) => {
    const host = cfg.PUBLIC_URL.replace(/\/+$/, '');
    const org = `${host}/t/<your-org>`;
    const integrations = CONNECTORS.filter((c) => c.kind === 'integration' && c.available);
    const custom = CONNECTORS.filter((c) => c.kind === 'custom' && c.available);

    const layout = (title: string, active: string, body: Raw) => {
      const link = (href: string, label: string, key: string) => html`<a href="${href}" class="${active === key ? 'active' : ''}">${label}</a>`;
      return page(
        `${title} · Docs`,
        html`<header class="gk-top"><a class="gk-brand" href="/docs">${logo()}<span>Gatekeep</span></a><span class="gk-sep"></span><span class="docs-tag">Docs</span></header>
        <div class="docs">
          <nav class="docs-nav" aria-label="Documentation">
            <div class="label">Start here</div>
            ${link('/docs', 'Overview', 'home')}
            ${link('/docs/getting-started', 'Getting started', 'start')}
            ${link('/docs/concepts', 'Concepts', 'concepts')}
            ${link('/docs/branding', 'Branding & sharing', 'branding')}
            ${link('/docs/troubleshooting', 'Troubleshooting', 'trouble')}
            ${CATEGORIES.map((cat) => {
              const list = integrations.filter((c) => c.category === cat);
              return list.length ? html`<div class="label">${cat}</div>${list.map((c) => link(`/docs/apps/${c.id}`, c.name, c.id))}` : '';
            })}
            <div class="label">Build your own</div>
            ${custom.map((c) => link(`/docs/apps/${c.id}`, c.name, c.id))}
          </nav>
          <main class="docs-main">${body}</main>
        </div>`,
      );
    };
    const send = (reply: { type: (t: string) => { send: (b: string) => unknown } }, s: string) => reply.type('text/html').send(s);

    const appCard = (c: Connector) =>
      html`<a class="tile" href="/docs/apps/${c.id}" style="padding-right:76px">${c.icon ? html`<span class="mono-tile neutral">${icon(c.icon, 20)}</span>` : monogram(c.mono, c.color)}
        <div style="min-width:0"><div class="t-name">${c.name}</div><div class="t-sub">${c.tagline}</div></div>
        <span class="soon badge ${c.protocol === 'saml' ? 'saml' : 'accent'}">${c.protocol.toUpperCase()}</span></a>`;

    // ── Overview ───────────────────────────────────────────────────
    app.get('/', async (_req, reply) =>
      send(
        reply,
        layout(
          'Documentation',
          'home',
          html`<h1>Gatekeep documentation</h1>
          <p class="lead">Gatekeep is your organization's sign-in service. People sign in once (with MFA if you require it) and open their apps from a dashboard. Apps connect with <strong>OpenID Connect</strong> or <strong>SAML 2.0</strong>.</p>
          <div class="grid grid-2" style="margin:24px 0">
            ${[
              ['/docs/getting-started', 'Getting started', 'Set up your organization, users and first app.', 'home'],
              ['/docs/concepts', 'Concepts', 'OIDC vs SAML, Federation ID, assignments, MFA.', 'info'],
              ['/docs/branding', 'Branding & sharing', 'Your logo and colors on the sign-in page; the link to share.', 'globe'],
              ['/docs/troubleshooting', 'Troubleshooting', 'Error messages and how to fix them.', 'alert'],
            ].map(([href, t, d, i]) => html`<a class="tile" href="${href}"><span class="mono-tile neutral">${icon(i as 'home', 20)}</span><div><div class="t-name">${t}</div><div class="t-sub">${d}</div></div></a>`)}
          </div>
          <h2>App guides</h2>
          <p class="muted">Each guide has two parts: what to do in Gatekeep, and what to do in the app.</p>
          ${CATEGORIES.map((cat) => {
            const list = integrations.filter((c) => c.category === cat);
            return list.length ? html`<div class="section-title">${cat}</div><div class="grid grid-3">${list.map(appCard)}</div>` : '';
          })}
          <div class="section-title">Build your own</div><div class="grid grid-2">${custom.map(appCard)}</div>`,
        ),
      ),
    );

    // ── Getting started ────────────────────────────────────────────
    app.get('/getting-started', async (_req, reply) =>
      send(
        reply,
        layout(
          'Getting started',
          'start',
          html`<h1>Getting started</h1>
          <p class="lead">From an empty organization to people signing in to their first app.</p>
          <h2>Who does what</h2>
          <table class="doc-table"><thead><tr><th>Role</th><th>Signs in at</th><th>Can</th></tr></thead><tbody>
            <tr><td><strong>Platform admin</strong></td><td><code>${host}/admin</code></td><td>Create organizations and invite their first admin.</td></tr>
            <tr><td><strong>Organization admin</strong></td><td><code>${org}/admin</code></td><td>Invite users, connect apps, assign access, set MFA and branding.</td></tr>
            <tr><td><strong>User</strong></td><td><code>${org}/login</code></td><td>Sign in, open assigned apps from the dashboard, manage their MFA.</td></tr>
          </tbody></table>
          <h2>1. Secure your organization</h2>
          <p>Open <strong>Security</strong> in the admin console and choose an MFA policy. <em>Required</em> asks everyone to set up an authenticator app on their next sign-in; admins can always be required to use MFA.</p>
          <h2>2. Brand your sign-in page</h2>
          <p>Open <strong>Branding</strong> to add your logo and color. See <a href="/docs/branding">Branding &amp; sharing</a>.</p>
          <h2>3. Invite people</h2>
          <p>One at a time from <strong>Users → Invite user</strong>, or many at once with <strong>Users → Import from CSV</strong> (columns <code>email, first_name, last_name, federation_id, groups, admin</code>; groups are created as needed).</p>
          <p><strong>Users → Invite user</strong>. Each person gets an email (or a link you send yourself) to choose a password. Every user has a <strong>Federation ID</strong> you can copy into apps like Salesforce.</p>
          <h2>4. Connect an app</h2>
          <p><strong>Applications → Create application</strong>, pick an integration and fill in a few values. The app's <strong>Quickstart</strong> tab then lists exactly what to paste in the other app, with your real values. Guides for every app are <a href="/docs">here</a>.</p>
          <h2>5. Assign access</h2>
          <p>On the app's <strong>Users</strong> tab, assign people or <strong>groups</strong>. Only assigned people can sign in, and they get a tile on their dashboard.</p>
          <p>For teams, create a group under <strong>Groups</strong> (for example “Sales”), add its members and assign apps to the group once. People added to the group later get those apps automatically; people removed lose them.</p>
          <h2>6. Share the sign-in link</h2>
          <p>Send people <code>${org}/login</code>. After signing in they land on <code>${org}/dashboard</code> with their apps.</p>`,
        ),
      ),
    );

    // ── Concepts ───────────────────────────────────────────────────
    app.get('/concepts', async (_req, reply) =>
      send(
        reply,
        layout(
          'Concepts',
          'concepts',
          html`<h1>Concepts</h1>
          <h2>OIDC or SAML?</h2>
          <p><strong>OpenID Connect (OIDC)</strong> is the modern standard built on OAuth 2.0: the app redirects to Gatekeep, gets a code back and exchanges it for signed tokens. Use it for your own apps and for products that offer “OpenID Connect” or “Generic OAuth”.</p>
          <p><strong>SAML 2.0</strong> is the enterprise standard most SaaS products support for “SSO”: Gatekeep posts a signed XML assertion to the app. Use it when the product asks for an <em>Entity ID</em>, <em>ACS URL</em> or <em>X.509 certificate</em>.</p>
          <p>Salesforce supports both; either works.</p>
          <h2>Where sign-in starts</h2>
          <ul>
            <li><strong>From the app</strong> (SP-initiated): someone opens the app, clicks “Sign in with SSO”, is sent to Gatekeep and back.</li>
            <li><strong>From Gatekeep</strong> (IdP-initiated): someone clicks a tile on their Gatekeep dashboard. SAML apps are signed in directly; OIDC apps are opened at their login URL, which starts sign-in.</li>
          </ul>
          <h2>Assignments and groups</h2>
          <p>Gatekeep only lets people into apps they're assigned to, and only shows them those tiles. Unassigned people see “You don't have access”.</p>
          <p>An app can be assigned to individual users and to <strong>groups</strong>. A person can use the app if they're assigned directly or belong to any assigned group. A user's page lists their groups and every app they can reach.</p>
          <h2>Sessions and passwords</h2>
          <p>Signing in creates a Gatekeep session (12 hours, ending after 2 hours idle). People can see where they're signed in under <strong>Account security</strong> and sign out other devices; admins can sign a user out everywhere from the user's page. Changing or resetting a password signs out other devices. Apps keep their own sessions until those expire.</p>
          <p>Forgotten passwords: the sign-in page has a <strong>Forgot password?</strong> link that emails a 30-minute reset link. Admins can also send one from the user's page; if email isn't set up, Gatekeep shows the link so the admin can pass it on.</p>
          <h2>Federation ID</h2>
          <p>A stable identifier for each user that other systems use to recognize them. It defaults to the user's Gatekeep ID (a UUID) and can be changed on the user's page. OIDC apps receive it as the <code>federation_id</code> claim; SAML apps can receive it as the NameID. In Salesforce, put it in the user's <strong>Federation ID</strong> field.</p>
          <h2>Identifiers you'll be asked for</h2>
          <table class="doc-table"><thead><tr><th>Term</th><th>Meaning</th><th>Where to find it</th></tr></thead><tbody>
            <tr><td>Issuer (OIDC)</td><td>Who issues tokens</td><td><code>${org}</code></td></tr>
            <tr><td>Discovery URL</td><td>Lists every OIDC endpoint</td><td><code>${org}/.well-known/openid-configuration</code></td></tr>
            <tr><td>Client ID / secret</td><td>The app's credentials</td><td>App → Credentials</td></tr>
            <tr><td>IdP Entity ID (SAML)</td><td>Gatekeep's name for this app</td><td>App → Sign-on</td></tr>
            <tr><td>SSO URL</td><td>Where the app sends SAML requests</td><td>App → Sign-on</td></tr>
            <tr><td>SP Entity ID / Audience</td><td>The app's own name</td><td>Shown in the app's SSO settings</td></tr>
            <tr><td>ACS URL</td><td>Where Gatekeep posts the SAML response</td><td>Shown in the app's SSO settings</td></tr>
            <tr><td>Signing certificate</td><td>Lets the app verify Gatekeep's signature</td><td>App → Sign-on → Download .crt</td></tr>
          </tbody></table>
          <h2>Per-app sign-in policy</h2>
          <p>Any app can <strong>require two-step verification</strong> (app → Settings → Sign-in policy), even when it's optional for the organization. Someone who signed in with only a password is asked for their authenticator code before entering that app, or to set one up. Use it for sensitive apps like AWS, Salesforce admin orgs or HR systems.</p>
          <h2>Password and session settings</h2>
          <p>Under <strong>Security</strong>: minimum password length (8–128), session lifetime (1–168 hours) and sign-out after inactivity (5–1440 minutes).</p>
          <h2>MFA</h2>
          <p>Gatekeep supports authenticator apps (TOTP) with recovery codes. The policy can be off, optional or required, and can always require MFA for admins. Apps can rely on Gatekeep's MFA; SAML assertions say whether MFA was used.</p>`,
        ),
      ),
    );

    // ── Branding ───────────────────────────────────────────────────
    app.get('/branding', async (_req, reply) =>
      send(
        reply,
        layout(
          'Branding & sharing',
          'branding',
          html`<h1>Branding &amp; sharing</h1>
          <p class="lead">Make the sign-in page look like your company, and give people one link to remember.</p>
          <h2>Customize the sign-in page</h2>
          <ol>
            <li>In your admin console open <strong>Branding</strong>.</li>
            <li>Upload a logo (PNG, JPEG, WebP or GIF, up to 1 MB). It appears on the sign-in page, in the top bar and as the browser tab icon.</li>
            <li>Pick a brand color. Buttons and links use it.</li>
            <li>Optionally set a headline and a short message, for example who to contact for help.</li>
            <li>Save. The preview on the page shows the result; open the sign-in link in a private window to see it live.</li>
          </ol>
          <h2>App icons</h2>
          <p>Every app can have its own icon (app → <strong>Settings</strong> → App icon). Users see it on their dashboard tile; otherwise the integration's colored initials are used.</p>
          <h2>The links to share</h2>
          <table class="doc-table"><tbody>
            <tr><td>Sign in</td><td><code>${org}/login</code></td></tr>
            <tr><td>My apps (dashboard)</td><td><code>${org}/dashboard</code></td></tr>
            <tr><td>Admin console</td><td><code>${org}/admin</code></td></tr>
          </tbody></table>
          <p>Your admin console's Home and Branding pages show your organization's exact links with copy buttons.</p>`,
        ),
      ),
    );

    // ── Troubleshooting ────────────────────────────────────────────
    const troubleList = (list: { problem: string; fix: Raw }[]) =>
      html`${list.map((t) => html`<details class="trouble"><summary>${t.problem}</summary><div class="trouble-fix">${t.fix}</div></details>`)}`;
    app.get('/troubleshooting', async (_req, reply) =>
      send(
        reply,
        layout(
          'Troubleshooting',
          'trouble',
          html`<h1>Troubleshooting</h1>
          <p class="lead">Start with <strong>Activity</strong> in the admin console: it shows sign-ins, denied access and MFA events.</p>
          <h2>Signing in to Gatekeep</h2>
          ${troubleList([
            { problem: '“Too many attempts” / account locked', fix: html`After 5 wrong passwords the account is locked for 15 minutes. An admin can also unlock it from the user's page.` },
            { problem: 'Forgot the password', fix: html`Use <strong>Forgot password?</strong> on the sign-in page. If the email doesn't arrive, an admin can open the user's page and click <strong>Send password reset</strong>; when email isn't configured it shows a link to pass on.` },
            { problem: 'Lost the authenticator phone', fix: html`Use a recovery code on the MFA screen. If there are none left, an admin can reset the user's MFA from their page.` },
            { problem: 'The invite link has expired', fix: html`Invite links last 7 days. An admin can resend it from the user's page.` },
          ])}
          <h2>OIDC apps</h2>${troubleList(COMMON_TROUBLE.oidc)}
          <h2>SAML apps</h2>${troubleList(COMMON_TROUBLE.saml)}
          ${integrations
            .filter((c) => c.troubleshooting?.length)
            .map((c) => html`<h2><a href="/docs/apps/${c.id}">${c.name}</a></h2>${troubleList(c.troubleshooting!)}`)}`,
        ),
      ),
    );

    // ── Per-app guide ──────────────────────────────────────────────
    app.get<{ Params: { id: string } }>('/apps/:id', async (req, reply) => {
      const c = CONNECTORS.find((x) => x.id === req.params.id && x.available);
      if (!c) return reply.code(404).type('text/html').send(layout('Not found', '', html`<h1>Guide not found</h1><p><a href="/docs">All guides</a></p>`));
      const vendor = c.kind === 'integration' ? c.name.replace(/ \(.*\)$/, '') : 'your app';

      // Example values: field defaults/placeholders run through the field's own parser.
      const sampleCfg: Record<string, string> = {};
      for (const f of c.fields ?? []) {
        const r = f.parse(f.default ?? f.placeholder ?? '');
        sampleCfg[f.name] = 'value' in r ? r.value : `<${f.label}>`;
      }
      const links = { credentials: '#part-1', users: '#part-3', settings: '#part-1', signOn: '#part-1' };
      let partTwo: Raw;
      if (c.protocol === 'oidc' && c.quickstart) {
        const d = c.derive?.(sampleCfg);
        const q: QuickstartCtx = {
          appName: c.name,
          clientId: '<client-id>',
          publicClient: c.authMethod === 'none',
          issuer: org,
          endpoints: {
            discovery: `${org}/.well-known/openid-configuration`,
            authorization: `${org}${OIDC_ROUTES.authorization}`,
            token: `${org}${OIDC_ROUTES.token}`,
            userinfo: `${org}${OIDC_ROUTES.userinfo}`,
            jwks: `${org}${OIDC_ROUTES.jwks}`,
            endSession: `${org}${OIDC_ROUTES.end_session}`,
          },
          redirectUris: d?.redirectUris ?? ['https://app.example.com/callback'],
          initiateLoginUri: null,
          cfg: sampleCfg,
          links,
        };
        partTwo = c.quickstart(q);
      } else if (c.protocol === 'saml' && c.samlQuickstart) {
        const sp: SamlSettings = c.samlDerive?.(sampleCfg) ?? {
          spEntityId: 'https://app.example.com/saml/metadata',
          acsUrl: 'https://app.example.com/saml/acs',
          nameIdSource: 'email',
          nameIdFormat: 'urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress',
          attributes: { email: 'email' },
        };
        const base = `${org}/saml/<app-id>`;
        const q: SamlQuickstartCtx = {
          appName: c.name,
          idp: { entityId: base, sso: `${base}/sso`, metadata: `${base}/metadata`, certificate: '#part-1', init: '#part-3' },
          certPem: '-----BEGIN CERTIFICATE-----\n(your organization’s certificate: app → Sign-on → Download .crt)\n-----END CERTIFICATE-----',
          fingerprint: '(shown on the app’s Sign-on tab)',
          sp,
          cfg: sampleCfg,
          links,
        };
        partTwo = c.samlQuickstart(q);
      } else partTwo = html``;

      const gatekeepFields = c.fields?.length
        ? html`<p>Fill in:</p><table class="doc-table"><tbody>${c.fields.map((f) => html`<tr><td><strong>${f.label}</strong></td><td>${f.hint ?? ''}${f.placeholder ? html` <span class="muted">e.g. <code>${f.placeholder}</code></span>` : ''}</td></tr>`)}</tbody></table>`
        : c.protocol === 'saml' && !c.fields
          ? html`<p>Enter the app's <strong>SP Entity ID</strong> and <strong>ACS URL</strong> (or paste its SP metadata), and choose the <strong>NameID</strong> and attributes it expects.</p>`
          : c.protocol === 'oidc' && !c.fields
            ? html`<p>Enter the app's <strong>callback URL(s)</strong> exactly as the app sends them, and optionally its login URL for the dashboard tile.</p>`
            : html`<p>No extra values needed.</p>`;

      return send(
        reply,
        layout(
          `${c.name} guide`,
          c.id,
          html`<div class="app-head">${c.icon ? html`<span class="mono-tile lg neutral">${icon(c.icon, 26)}</span>` : monogram(c.mono, c.color, 'lg')}
              <div><h1 style="margin:0">${c.name}</h1><div class="meta">${c.category ?? 'Build your own'} <span>•</span> ${c.protocol === 'saml' ? 'SAML 2.0' : 'OpenID Connect'}</div></div></div>
            <p class="lead">${c.overview ?? c.tagline}</p>
            ${c.requirements?.length ? html`<div class="info" style="margin-bottom:24px">${icon('info', 18)}<div><strong>Before you start</strong><ul style="margin:6px 0 0;padding-left:18px">${c.requirements.map((r) => html`<li>${r}</li>`)}</ul></div></div>` : ''}

            <h2 id="part-1"><span class="part">Part 1</span> In Gatekeep</h2>
            <ol class="doc-steps">
              <li>Sign in to your admin console (<code>${org}/admin</code>) → <strong>Applications</strong> → <strong>Create application</strong> → <strong>${c.name}</strong>.</li>
              <li>${gatekeepFields}</li>
              <li>Click <strong>Create application</strong>. ${c.protocol === 'oidc' && c.authMethod !== 'none' ? html`<strong>Copy the client secret now</strong>; it's shown only once (you can rotate it later).` : ''} The app's <strong>Quickstart</strong> tab shows part 2 with your real values${c.protocol === 'saml' ? html`; the <strong>Sign-on</strong> tab has the metadata URL and certificate` : ''}.</li>
            </ol>

            <h2 id="part-2"><span class="part">Part 2</span> In ${vendor}</h2>
            <div class="info" style="margin-bottom:16px">${icon('info', 18)}<div>Values like <code>&lt;your-org&gt;</code>, <code>&lt;client-id&gt;</code> and <code>&lt;app-id&gt;</code> are placeholders. The Quickstart tab in Gatekeep shows these steps with your real values and copy buttons.</div></div>
            <div class="card">${partTwo}</div>

            <h2 id="part-3"><span class="part">Part 3</span> Assign and test</h2>
            <ol class="doc-steps">
              <li>On the app's <strong>Users</strong> tab, assign the people who should use ${vendor}.</li>
              <li>Open <code>${org}/dashboard</code> in a private window, sign in as one of them and click the ${c.name} tile${c.protocol === 'oidc' ? ' (or start sign-in from the app)' : ''}.</li>
              <li>The app's <strong>Quickstart</strong> tab ticks off “First sign-in” once it works, and <strong>Activity</strong> shows every attempt.</li>
            </ol>

            <h2 id="troubleshooting">Troubleshooting</h2>
            ${troubleList(troubleFor(c))}`,
        ),
      );
    });

    app.get('/*', async (_req, reply) => reply.code(404).type('text/html').send(layout('Not found', '', html`<h1>Page not found</h1><p><a href="/docs">Documentation home</a></p>`)));
  };
