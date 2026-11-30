import type { IncomingMessage, ServerResponse } from 'node:http';
import { and, eq } from 'drizzle-orm';
import type { FastifyBaseLogger } from 'fastify';
import Provider, { interactionPolicy, type Configuration, type KoaContextWithOIDC } from 'oidc-provider';
import type { SessionStore } from '../auth/sessions.js';
import { tenantIssuer, type Config } from '../config.js';
import type { Kek } from '../crypto/kek.js';
import type { Db } from '../db/client.js';
import { users } from '../db/schema.js';
import type { Tenant } from '../tenancy.js';
import { escape, html, page, raw } from '../views/html.js';
import { adapterFactory } from './adapter.js';
import { isAssigned } from '../apps.js';
import { effectiveFederationId } from '../users.js';
import { loadOidcSigningKeys } from './keys.js';

const { Check } = interactionPolicy;

export type OidcDeps = { db: Db; kek: Kek; cfg: Config; sessions: SessionStore; log: FastifyBaseLogger; secureCookies: boolean };

/** Paths are relative to the tenant issuer `${PUBLIC_URL}/t/<slug>`. */
export const OIDC_ROUTES = {
  authorization: '/oauth2/auth',
  token: '/oauth2/token',
  userinfo: '/oauth2/me',
  jwks: '/oauth2/jwks',
  end_session: '/oauth2/logout',
  revocation: '/oauth2/revoke',
  introspection: '/oauth2/introspect',
  pushed_authorization_request: '/oauth2/par',
} as const;

type Entry = { provider: Provider; handler: (req: IncomingMessage, res: ServerResponse) => void; tenantRef: { current: Tenant } };

/** One oidc-provider per tenant, built on first use and cached. */
export function createOidc(deps: OidcDeps) {
  const cache = new Map<string, Promise<Entry>>();

  async function build(tenant: Tenant): Promise<Entry> {
    const { db, kek, cfg, sessions } = deps;
    const tenantRef = { current: tenant }; // refreshed per request so policy changes apply without a rebuild
    const slug = tenant.slug;
    const cookie = { httpOnly: true, sameSite: 'lax' as const, secure: deps.secureCookies };

    const policy = interactionPolicy.base();
    // oidc-provider keeps its own SSO session; it only counts while the Gatekeep session for the same user is alive.
    policy.get('login')!.checks.push(
      new Check('gatekeep_session', 'A Gatekeep session for this user is required', async (ctx: KoaContextWithOIDC) => {
        const auth = await sessions.loadFromCookieHeader(ctx.req.headers.cookie, tenantRef.current);
        if (!auth || (auth.mfaRequired && !auth.mfaDone) || auth.user.id !== ctx.oidc.session?.accountId) return Check.REQUEST_PROMPT;
        // Silent SSO must still respect per-app rules: send the browser to the interaction, which enforces them.
        const client = ctx.oidc.client as unknown as { gk_app_id?: string; gk_require_mfa?: boolean } | undefined;
        if (client?.gk_require_mfa && !auth.mfaDone) return Check.REQUEST_PROMPT;
        if (client?.gk_app_id && !(await isAssigned(db, tenantRef.current.id, client.gk_app_id, auth.user.id))) return Check.REQUEST_PROMPT;
        return Check.NO_NEED_TO_PROMPT;
      }),
    );

    const config: Configuration = {
      adapter: adapterFactory(db, kek, tenant.id),
      jwks: { keys: await loadOidcSigningKeys(db, kek, tenant.id) } as Configuration['jwks'],
      cookies: {
        keys: cfg.COOKIE_SECRETS,
        names: { session: `_gk_oidc_${slug}`, interaction: `_gk_oidc_int_${slug}`, resume: `_gk_oidc_res_${slug}` },
        long: cookie,
        short: cookie,
      },
      routes: OIDC_ROUTES,
      scopes: ['openid', 'email', 'profile', 'offline_access'],
      claims: {
        openid: ['sub'],
        email: ['email', 'email_verified'],
        profile: ['name', 'given_name', 'family_name', 'preferred_username', 'updated_at', 'federation_id'],
      },
      conformIdTokenClaims: false, // put requested profile/email claims in the ID token too; many apps expect them there
      responseTypes: ['code'],
      clientAuthMethods: ['client_secret_basic', 'client_secret_post', 'none'],
      pkce: { required: (_ctx, client) => client.clientAuthMethod === 'none' },
      extraClientMetadata: {
        properties: ['gk_app_id', 'gk_require_mfa'],
        validator: (_ctx, key, value, metadata) => {
          if (key === 'gk_require_mfa') metadata.gk_require_mfa = value === true;
        },
      },
      // Browser apps (SPAs) call the token/userinfo endpoints cross-origin: allow only their own redirect origins.
      clientBasedCORS: (_ctx, origin, client) =>
        client.redirectUris?.some((u) => {
          try {
            return new URL(u).origin === origin;
          } catch {
            return false;
          }
        }) ?? false,
      features: {
        devInteractions: { enabled: false },
        revocation: { enabled: true },
        introspection: { enabled: true },
        rpInitiatedLogout: {
          enabled: true,
          logoutSource: async (ctx, form) => {
            const app = ctx.oidc.client?.clientName;
            ctx.body = page(
              'Sign out',
              html`<main class="wrap"><div class="card"><h1>Sign out${app ? html` of ${app}` : ''}?</h1>
                <p class="sub">${tenantRef.current.name}</p>${raw(form)}
                <button autofocus type="submit" form="op.logoutForm" value="yes" name="logout">Yes, sign me out</button>
                <button type="submit" form="op.logoutForm" class="btn secondary" style="width:100%;margin-top:10px">No, stay signed in</button>
              </div></main>`,
            );
          },
          postLogoutSuccessSource: async (ctx) => {
            ctx.body = page('Signed out', html`<main class="wrap"><div class="card"><h1>You're signed out</h1>
              <p class="sub">You can close this window.</p><a href="/t/${slug}/login">Sign in again</a></div></main>`);
          },
        },
      },
      interactions: {
        url: (_ctx, interaction) => `/t/${slug}/interaction/${interaction.uid}`,
        policy,
      },
      // Apps are assigned by admins, so there's no per-user consent screen: grant what the client may request.
      loadExistingGrant: async (ctx) => {
        const accountId = ctx.oidc.session?.accountId;
        if (!accountId || !ctx.oidc.client) return undefined;
        const grantId = ctx.oidc.result?.consent?.grantId || ctx.oidc.session!.grantIdFor(ctx.oidc.client.clientId);
        const grant =
          (grantId && (await ctx.oidc.provider.Grant.find(grantId))) ||
          new ctx.oidc.provider.Grant({ clientId: ctx.oidc.client.clientId, accountId });
        grant.addOIDCScope([...ctx.oidc.requestParamScopes].join(' '));
        await grant.save();
        return grant;
      },
      issueRefreshToken: async (_ctx, client) => client.grantTypeAllowed('refresh_token'),
      ttl: {
        AuthorizationCode: 60,
        AccessToken: 3600,
        IdToken: 3600,
        Interaction: 600,
        Session: 12 * 3600,
        Grant: 14 * 24 * 3600,
        RefreshToken: 14 * 24 * 3600,
      },
      findAccount: async (_ctx, sub) => {
        const [u] = await db
          .select()
          .from(users)
          .where(and(eq(users.id, sub), eq(users.tenantId, tenant.id), eq(users.status, 'active')))
          .limit(1);
        if (!u) return undefined;
        return {
          accountId: u.id,
          claims: async () => ({
            sub: u.id,
            email: u.email,
            email_verified: u.emailVerified,
            name: [u.givenName, u.familyName].filter(Boolean).join(' ') || u.email,
            given_name: u.givenName ?? undefined,
            family_name: u.familyName ?? undefined,
            preferred_username: u.username ?? u.email,
            federation_id: effectiveFederationId(u),
            updated_at: Math.floor(u.updatedAt.getTime() / 1000),
          }),
        };
      },
      renderError: async (ctx, out) => {
        ctx.type = 'html';
        ctx.body = page(
          'Sign-in error',
          html`<main class="wrap"><div class="card"><h1>Something went wrong</h1>
            <p class="sub">${String(out.error_description ?? out.error ?? 'The request could not be completed.')}</p>
            <p class="hint">Error code: <code>${String(out.error ?? 'unknown')}</code></p></div></main>`,
        );
      },
    };

    const provider = new Provider(tenantIssuer(cfg, slug), config);
    provider.proxy = true; // Railway terminates TLS; trust X-Forwarded-Proto/Host
    provider.on('server_error', (_ctx, err) => deps.log.error({ err, tenant: slug }, 'oidc server_error'));
    provider.on('grant.error', (_ctx, err) => deps.log.warn({ err: { name: err.name, message: err.message }, tenant: slug }, 'oidc grant.error'));
    return { provider, handler: provider.callback(), tenantRef };
  }

  return {
    async get(tenant: Tenant): Promise<Entry> {
      let entry = cache.get(tenant.id);
      if (!entry) {
        entry = build(tenant);
        cache.set(tenant.id, entry);
        entry.catch(() => cache.delete(tenant.id)); // retry the build next time if it failed
      }
      const e = await entry;
      e.tenantRef.current = tenant;
      return e;
    },
    /** Drop a tenant's provider (e.g. after key rotation) so the next request rebuilds it. */
    invalidate(tenantId: string) {
      cache.delete(tenantId);
    },
  };
}

export type Oidc = ReturnType<typeof createOidc>;
export { escape };
