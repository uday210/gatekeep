# ssoApp: Identity Provider (Okta/Auth0-style) Plan

Goal: build our own Identity Provider (IdP) that supports **OIDC** and **SAML 2.0**, keeps a user directory, and gives SSO into apps such as **Salesforce**.
Hosting: **Railway** (app server) and **Supabase** (Postgres).

---

## 1. How it fits together

```
                 ┌──────────────────────────────── Railway ───────────────────────────────┐
 Browser ──────▶ │  ssoApp IdP (Node.js + TypeScript, Fastify)                             │
                 │   • Hosted login / MFA pages     /login, /mfa                           │
                 │   • OIDC Provider                /.well-known/openid-configuration      │
                 │                                  /oauth2/authorize /token /userinfo     │
                 │                                  /oauth2/jwks  /oauth2/logout           │
                 │   • SAML IdP                     /saml/:appId/metadata                  │
                 │                                  /saml/:appId/sso  (Redirect + POST)    │
                 │                                  /saml/:appId/init (IdP-initiated)      │
                 │   • User portal (app tiles)      /apps                                  │
                 │   • Admin console + Admin API    /admin, /api/admin/*                   │
                 └───────────────────────────────┬────────────────────────────────────────┘
                                                 │ Postgres (Supavisor pooler, IPv4)
                                        ┌────────▼────────┐
                                        │    Supabase     │  users, apps, keys, sessions,
                                        │    Postgres     │  OIDC grants/codes, audit log
                                        └─────────────────┘

 Salesforce (Service Provider / Relying Party)
   • OIDC:  Auth. Provider (type "Open ID Connect") + Apex Registration Handler
   • SAML:  Single Sign-On Settings (Federation ID as NameID)
```

**Main decisions**

| Area | Choice | Why |
|---|---|---|
| Runtime | Node 20 + TypeScript + Fastify | Mature identity libraries |
| OIDC engine | [`oidc-provider`](https://github.com/panva/node-oidc-provider) (panva) | OpenID-Certified. Writing token/PKCE/discovery logic by hand is where security bugs come from |
| SAML engine | [`samlify`](https://github.com/tngan/samlify) + `xml-crypto` | Supports the IdP role: builds signed responses, parses AuthnRequests |
| DB | Supabase Postgres, accessed through Drizzle ORM from the server only | Supabase is just the database. We are the IdP, so we **don't** use Supabase Auth for end users |
| Passwords | argon2id (`@node-rs/argon2`) | Current best practice |
| MFA | TOTP (`otplib`) first, WebAuthn/passkeys (`@simplewebauthn/server`) later | |
| UI | Server-rendered login pages (no SPA on the login path). Admin console in React (Vite) served by the same service | Simple and CSP-friendly |
| Keys | RSA-2048 keys stored encrypted (AES-256-GCM, KEK in a Railway env var) in the DB | Lets us rotate keys and publish them on JWKS |

### Multi-tenancy (decided: multi-tenant from day one)

**Path-based tenants.** Every tenant gets its own issuer under a single host:

```
https://<service>.up.railway.app/t/<tenantSlug>                          ← OIDC issuer / SAML IdP entityID
https://<service>.up.railway.app/t/<tenantSlug>/.well-known/openid-configuration
https://<service>.up.railway.app/t/<tenantSlug>/oauth2/auth | /token | /me | /jwks
https://<service>.up.railway.app/t/<tenantSlug>/saml/<appId>/metadata | /sso
https://<service>.up.railway.app/t/<tenantSlug>/login        ← tenant-branded login
https://<service>.up.railway.app/admin                       ← super admin console
https://<service>.up.railway.app/t/<tenantSlug>/admin        ← org admin console
https://<service>.up.railway.app/t/<tenantSlug>/dashboard    ← user app tiles
```

- **One `oidc-provider` instance per tenant.** Each is created lazily on the first request and kept in an LRU cache. Each tenant has its **own signing keys**, clients, cookies and sessions.
- **Tenant isolation.** Every table carries `tenant_id`, and every query is scoped through a `tenantContext`. As defense in depth, Postgres RLS policies check `current_setting('app.tenant_id')`.
- **Roles.** There are three levels (super admin, org admin and user), described below.
- **Domains.** We start on Railway's `*.up.railway.app` domain. When you buy a domain, you add it in Railway as a custom domain and set `PUBLIC_URL`. The issuer then changes, so **each Salesforce Auth Provider and SAML config must be updated once**. Later, per-tenant subdomains (`acme.id.yourdomain.com`) can use a Railway wildcard domain, with `tenants.custom_domain` mapping each host to a tenant.

### Roles and what each one sees

"Organization" (org) and "tenant" mean the same thing here. The code uses `tenant`.

| | **1. Super admin** | **2. Org admin** | **3. User** |
|---|---|---|---|
| Who | You, the platform operator | An admin of one customer organization | A member of one organization |
| Signs in at | `/admin` (backed by the reserved `platform` tenant) | `/t/<org>/login`, which leads to `/t/<org>/admin` | `/t/<org>/login`, which leads to `/t/<org>/dashboard` |
| Can do | Create, suspend and delete orgs; invite each org's first admin; see and manage any org's users (support); platform-wide audit log; platform settings (email sender, default SMS provider); impersonate or "view as org admin" (audited) | Org settings and branding; **create SAML and OIDC apps**; add, invite, import (CSV), suspend and unlock users; groups; assign apps to users or groups; **MFA policy for the org**; reset a user's password or MFA; org audit log; rotate signing keys | See **app tiles** for the apps they're assigned to and click one to sign in; manage their own profile and password; **enroll and manage OTP factors**; see and revoke their active sessions |
| Stored as | Row in `platform_admins`. The user lives in the system tenant (`tenants.is_system = true`) | Row in `tenant_admins` (`owner` or `admin`) | Row in `users` |

Keeping super admins in their own system tenant means they never show up in a customer org's user list. Every login (super admin, org admin or user) goes through the same login, MFA and session code.

**Onboarding flow**
1. The super admin creates org "Acme" (slug `acme`) and enters the first admin's email.
2. That admin receives an **invite email**, sets a password, and enrolls MFA if the org requires it.
3. The org admin creates the Salesforce app (SAML or OIDC), invites users, and assigns the app to them.
4. Users accept their invites, sign in at `/t/acme/login`, and see a Salesforce tile on the dashboard. Clicking it signs them in to Salesforce.

### Login and MFA (OTP)

Every user signs in with **email + password**, then a second factor if the org policy calls for one or the user turned one on.

**Factors (users enroll on their own Security page)**

| Factor | How | Notes |
|---|---|---|
| **Authenticator app (TOTP)** | QR code → Google Authenticator, Microsoft Authenticator, Authy, 1Password and similar | Default and recommended. Free, works offline |
| **Email OTP** | 6-digit code sent to the user's verified email | Uses the platform's email provider (Resend) |
| **SMS OTP** | 6-digit code sent by SMS | Twilio. The platform default, or the org brings its own Twilio account (stored encrypted in `tenant_integrations`) |
| **Passkey / security key (WebAuthn)** | Touch ID, Windows Hello, YubiKey | Later phase. Strongest and phishing-resistant |
| **Recovery codes** | 10 single-use codes shown at enrollment | Always generated together with the first factor |

**Org MFA policy (set by the org admin)**
- `mode`: `off` | `optional` (users may enroll) | `required` (users must enroll at their next login)
- `requireForAdmins`: always require MFA for org admins (on by default)
- `allowedFactors`: which of the factors above this org allows
- Super admins always have MFA required.

**One-time code rules:** 6 digits, 5-minute lifetime, at most 5 tries, single use, stored as a hash in `action_tokens`. Sending is rate-limited per user and per IP.

---

## 2. Data model (Supabase migrations)

```
tenants            id, slug (unique, used in URL), name, status, is_system (the 'platform' tenant),
                   branding jsonb, custom_domain (nullable, later),
                   settings jsonb (password policy, MFA policy, session TTL), created_at
tenant_admins      tenant_id, user_id, role ('owner'|'admin')
platform_admins    user_id                        -- super admins (users in the system tenant)
tenant_integrations tenant_id, kind ('sms_twilio'|'email_smtp'), config_enc   -- org-owned providers
users              id, tenant_id, email (unique per tenant), email_verified, phone, phone_verified,
                   given_name, family_name, username, federation_id,
                   status (invited/active/locked/suspended), created_at, last_login_at
user_credentials   user_id, password_hash, password_updated_at, failed_attempts, locked_until
mfa_factors        id, user_id, type (totp/email_otp/sms_otp/webauthn), label,
                   secret_enc (TOTP) | credential_id + public_key (WebAuthn), verified_at, last_used_at
recovery_codes     id, user_id, code_hash, used_at
action_tokens      id, tenant_id, user_id, purpose (invite/password_reset/email_verify/otp_login/otp_enroll),
                   token_hash, expires_at, consumed_at, attempts
groups             id, tenant_id, name
group_members      group_id, user_id
applications       id, tenant_id, name, logo_url, protocol ('oidc' | 'saml'), status
oidc_clients       app_id, client_id, client_secret_hash, redirect_uris[], post_logout_redirect_uris[],
                   grant_types[], response_types[], token_endpoint_auth_method, scopes[],
                   initiate_login_uri
saml_service_providers
                   app_id, sp_entity_id, acs_url, acs_binding, slo_url, name_id_format,
                   name_id_source ('email'|'federation_id'|'username'), sign_response,
                   sign_assertion, sp_signing_cert (to validate signed AuthnRequests),
                   attribute_mappings jsonb, relay_state_default
app_assignments    app_id, user_id | group_id
signing_keys       id (kid), use ('oidc'|'saml'), alg, public_jwk / x509_cert, private_key_enc,
                   status (active/next/retired), created_at
oidc_payloads      id, type, payload jsonb, grant_id, user_code, uid, expires_at, consumed_at
                   -- storage adapter for oidc-provider (sessions, codes, refresh tokens, grants)
idp_sessions       id, user_id, amr[], acr, created_at, expires_at, ip, user_agent
audit_logs         id, tenant_id, actor_id, event, target, ip, metadata jsonb, created_at
```

Supabase notes:
- Turn on **RLS for every table and add no policies**. The server connects as the DB owner over the Postgres connection string, so the public `anon` key can't read anything. Never ship the `service_role` key to a browser.
- From Railway, use the **Supavisor pooler connection string**. The direct connection is IPv6-only.
- Add a scheduled cleanup (pg_cron) that deletes expired rows in `oidc_payloads`.

---

## 3. Build phases

### Phase 0: Foundations (1–2 days)
- [ ] Monorepo layout: `src/` (server), `web/admin` (React), `db/migrations`, `scripts/`
- [ ] Fastify + TS, zod for config validation, pino logging, helmet/CSP, CSRF on forms
- [ ] Supabase project, Drizzle schema and migrations
- [ ] Railway service, a Dockerfile or Nixpacks, health check `/healthz`
- [ ] Start on the Railway-generated domain (`*.up.railway.app`). Switch to a custom domain when it's bought, then update the Salesforce configs once.
- [ ] Env vars: `DATABASE_URL`, `PUBLIC_URL`, `KEY_ENCRYPTION_KEY`, `COOKIE_SECRETS`, `BOOTSTRAP_ADMIN_EMAIL`, `BOOTSTRAP_ADMIN_PASSWORD`

### Phase 1: Directory, login, roles and MFA (6–8 days)
- [ ] Seed the system tenant `platform` and the first super admin from env
- [ ] Hosted login page: email → password → MFA challenge → session cookie (`__Host-` prefix, HttpOnly, Secure, SameSite=Lax)
- [ ] Role guards: `requireSuperAdmin`, `requireOrgAdmin(tenant)`, `requireUser(tenant)`
- [ ] **Super admin:** create, suspend and list orgs; invite the first org admin
- [ ] **Org admin:** user CRUD, invite by email, CSV import, groups, unlock, reset password or MFA
- [ ] Invite and reset flows through `action_tokens` and email (Resend)
- [ ] **MFA:** TOTP enrollment (QR code via `otplib` + `qrcode`), email OTP, recovery codes, org MFA policy with forced enrollment
- [ ] SMS OTP over Twilio (platform default plus the org's own credentials)
- [ ] Account lockout and rate limiting (`@fastify/rate-limit`)
- [ ] Audit log for login success and failure, MFA events and admin changes

### Phase 2: OIDC provider (4–6 days)
- [ ] Mount `oidc-provider` at `/oauth2` with:
  - `findAccount` → loads the user from Supabase and returns claims (`sub`, `email`, `email_verified`, `given_name`, `family_name`, `preferred_username`, `federation_id`)
  - Postgres **adapter** backed by the `oidc_payloads` table
  - `clients` loaded dynamically from `oidc_clients`
  - JWKS from `signing_keys` (RS256)
  - Features: auth code + **PKCE**, refresh tokens, `userinfo`, RP-initiated logout, `client_secret_basic` **and** `client_secret_post`
  - `interactions.url` → our own login pages, plus a consent screen (skippable for first-party apps)
- [ ] Only users assigned to an app can log in to it (check in `loadExistingGrant` or the interaction)
- [ ] Test with https://oidcdebugger.com and then the **OpenID Conformance Suite** (Basic OP profile)

### Phase 3: Salesforce over OIDC (1–2 days)
Covered in detail in [§4.1](#41-oidc--salesforce-auth-provider).

### Phase 4: SAML IdP (4–6 days)
- [ ] Generate a self-signed X.509 cert per tenant (RSA-2048, SHA-256), stored in `signing_keys`
- [ ] `GET /saml/:appId/metadata` returns IdP metadata XML (entityID, SSO URLs, signing cert)
- [ ] `GET|POST /saml/:appId/sso`, **SP-initiated**:
  parse the AuthnRequest → check the issuer and ACS URL against the stored config → make sure a user session exists → build a signed `<Response>`/`<Assertion>` → auto-submit an HTML form to the ACS URL with `RelayState`
- [ ] `GET /saml/:appId/init`, **IdP-initiated** (used by the portal tiles)
- [ ] NameID formats: emailAddress, unspecified, persistent. Attribute mappings from user fields
- [ ] Assertion `NotBefore`/`NotOnOrAfter` (5 min), `AudienceRestriction`, `InResponseTo`, `SubjectConfirmationData.Recipient`
- [ ] Single Logout (optional, later)
- [ ] Test with Salesforce's **SAML Assertion Validator** and samltool.com decoders

### Phase 5: Salesforce over SAML (1 day)
Covered in detail in [§4.2](#42-saml--salesforce-single-sign-on-settings).

### Phase 6: Consoles and user dashboard (4–6 days)
- [ ] **Super admin console** `/admin`: Orgs list and detail, platform audit log, platform settings
- [ ] **Org admin console** `/t/<org>/admin`: Users, Groups, Applications (an "Add OIDC app" wizard that shows client_id/secret once; an "Add SAML app" wizard that accepts SP metadata XML or manual fields), Assignments, Signing keys (rotate), Audit log
- [ ] Copy-ready IdP values for each app (issuer, endpoints, cert download)
- [ ] **User dashboard** `/t/<org>/dashboard`: tiles for the apps assigned to the user (directly or through a group), plus Profile, Security (MFA factors, recovery codes, password) and Sessions
  - SAML tile → IdP-initiated SSO
  - OIDC tile → app's `initiate_login_uri` (for Salesforce: `https://<mydomain>.my.salesforce.com/services/auth/sso/<UrlSuffix>`)

### Phase 7: Hardening (ongoing)
- [ ] WebAuthn/passkeys as an extra factor
- [ ] Key rotation: publish the `next` key on JWKS before it becomes `active`
- [ ] Brute-force protection, IP throttling, breached-password check (HIBP k-anonymity)
- [ ] Session management: idle and absolute timeouts, "sign out everywhere"
- [ ] Backups (Supabase PITR), structured logs and alerts
- [ ] Security review against the OWASP ASVS V2/V3 checklist

### Later / nice to have
- SCIM 2.0 client to provision users into Salesforce
- Upstream federation ("Login with Google/Microsoft" on our login page)
- Multi-tenant custom domains, per-tenant branding
- Rules/Actions hooks (custom claims, like Auth0 Actions)

---

## 4. Salesforce configuration

> In Salesforce, **My Domain** must be deployed. Replace `<mydomain>` below.

### 4.1 OIDC → Salesforce Auth. Provider

**In ssoApp (admin console): create an OIDC app**
- Redirect URI: `https://<mydomain>.my.salesforce.com/services/authcallback/<UrlSuffix>`
- Grant types: `authorization_code`, `refresh_token`
- Scopes: `openid email profile`
- Copy the client_id and client_secret

**In Salesforce: Setup → Auth. Providers → New → "Open ID Connect"**

| Field | Value |
|---|---|
| Name / URL Suffix | `ssoApp` |
| Consumer Key | client_id |
| Consumer Secret | client_secret |
| Authorize Endpoint URL | `https://<host>/t/<tenant>/oauth2/auth` |
| Token Endpoint URL | `https://<host>/t/<tenant>/oauth2/token` |
| User Info Endpoint URL | `https://<host>/t/<tenant>/oauth2/me` |
| Token Issuer | `https://<host>/t/<tenant>` (must match the `iss` claim exactly) |
| Default Scopes | `openid email profile` |
| Registration Handler | Apex class (see below) |
| Execute Registration As | an admin user |

(The exact endpoint paths come from our discovery document. Copy them from `/.well-known/openid-configuration`.)

**Registration Handler (Apex)**: maps the IdP user to a Salesforce user:
```apex
global class SsoAppRegHandler implements Auth.RegistrationHandler {
    global User createUser(Id portalId, Auth.UserData data) {
        // Option A: match an existing user only (recommended)
        List<User> u = [SELECT Id FROM User WHERE FederationIdentifier = :data.identifier
                        OR Email = :data.email LIMIT 1];
        if (!u.isEmpty()) return u[0];
        return null; // or create a new user (JIT) here
    }
    global void updateUser(Id userId, Id portalId, Auth.UserData data) {
        // optionally sync name/email
    }
}
```

**Turn it on:** Setup → My Domain → Authentication Configuration → check **ssoApp**.
The Salesforce login page then shows a "Log in with ssoApp" button.
Direct SSO link (used for the portal tile): `https://<mydomain>.my.salesforce.com/services/auth/sso/ssoApp`

### 4.2 SAML → Salesforce Single Sign-On Settings

**In ssoApp: create a SAML app**
- SP Entity ID: `https://<mydomain>.my.salesforce.com`
- ACS URL: `https://<mydomain>.my.salesforce.com?so=<OrgId>` (shown in Salesforce after saving)
- NameID source: `federation_id`, format `unspecified`
- Sign: assertion (SHA-256)

**In Salesforce: Setup → Single Sign-On Settings → New**

| Field | Value |
|---|---|
| Issuer | `https://<host>/t/<tenant>/saml/<appId>` |
| Identity Provider Certificate | download from ssoApp |
| Entity ID | `https://<mydomain>.my.salesforce.com` |
| SAML Identity Type | Federation ID |
| SAML Identity Location | Subject NameID |
| Identity Provider Login URL | `https://<host>/t/<tenant>/saml/<appId>/sso` |
| Service Provider Initiated Request Binding | HTTP Redirect |

Set **Federation ID** on each Salesforce user to match `users.federation_id`, or turn on JIT provisioning.
Then enable it under My Domain → Authentication Configuration.

---

## 5. Security checklist (don't skip)
- PKCE required for public clients. Exact-match redirect URIs, no wildcards
- Short-lived codes (60s) and single-use (handled by oidc-provider)
- SAML: reject unsigned or unknown AuthnRequests if the SP signs them, validate the ACS URL against the config (**never** trust the ACS URL in the request), protect against XML signature wrapping (use the library, not hand-rolled XML)
- Private keys encrypted at rest. The KEK is only in Railway env vars
- Client secrets stored hashed, shown once
- CSRF tokens on all login and admin forms, strict CSP, `X-Frame-Options: DENY` on the login page
- Rate limits on `/login`, `/token`, `/mfa`
- Audit log every auth event and admin change

---

## 6. Rough timeline (one developer)

| Week | Outcome |
|---|---|
| 1 | Foundations, users, hosted login live on Railway |
| 2 | OIDC provider passes the conformance basics. **Salesforce login over OIDC works** |
| 3 | SAML IdP. **Salesforce login over SAML works** |
| 4 | Admin console, user portal, MFA |
| 5+ | Hardening, key rotation, SCIM, polish |
