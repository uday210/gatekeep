import { and, eq, inArray, isNull } from 'drizzle-orm';
import type { Kek } from '../crypto/kek.js';
import type { Db } from '../db/client.js';
import { applications, oidcClients, oidcPayloads } from '../db/schema.js';
import { connectorById } from '../connectors/index.js';

const GRANT_BOUND = new Set([
  'AccessToken',
  'AuthorizationCode',
  'RefreshToken',
  'DeviceCode',
  'BackchannelAuthenticationRequest',
  'ClientCredentials',
]);

type Payload =Record<string, unknown> & { grantId?: string; userCode?: string; uid?: string; consumed?: number };

/**
 * oidc-provider storage adapter backed by the `oidc_payloads` table, scoped to one tenant.
 * The `Client` model is special: clients are read from our applications/oidc_clients tables.
 */
export function adapterFactory(db: Db, kek: Kek, tenantId: string) {
  return class PgAdapter {
    constructor(readonly model: string) {}

    async upsert(id: string, payload: Payload, expiresIn?: number) {
      const expiresAt = expiresIn ? new Date(Date.now() + expiresIn * 1000) : null;
      const row = {
        tenantId,
        model: this.model,
        id,
        payload,
        // Only token-like models belong to a grant. Interaction/Session payloads also carry a grantId, and
        // indexing them would let revokeByGrantId (e.g. on account-switch logout) delete an in-flight login.
        grantId: GRANT_BOUND.has(this.model) ? (payload.grantId ?? null) : null,
        userCode: payload.userCode ?? null,
        uid: payload.uid ?? null,
        expiresAt,
      };
      await db
        .insert(oidcPayloads)
        .values(row)
        .onConflictDoUpdate({
          target: [oidcPayloads.tenantId, oidcPayloads.model, oidcPayloads.id],
          set: { payload, grantId: row.grantId, userCode: row.userCode, uid: row.uid, expiresAt },
        });
    }

    async find(id: string): Promise<Payload | undefined> {
      if (this.model === 'Client') return findClient(db, kek, tenantId, id);
      return this.findBy(eq(oidcPayloads.id, id));
    }

    findByUid(uid: string) {
      return this.findBy(eq(oidcPayloads.uid, uid));
    }

    findByUserCode(userCode: string) {
      return this.findBy(eq(oidcPayloads.userCode, userCode));
    }

    private async findBy(cond: ReturnType<typeof eq>) {
      const [row] = await db
        .select()
        .from(oidcPayloads)
        .where(and(eq(oidcPayloads.tenantId, tenantId), eq(oidcPayloads.model, this.model), cond))
        .limit(1);
      if (!row) return undefined;
      if (row.expiresAt && row.expiresAt <= new Date()) return undefined;
      const payload = row.payload as Payload;
      return row.consumedAt ? { ...payload, consumed: Math.floor(row.consumedAt.getTime() / 1000) } : payload;
    }

    async consume(id: string) {
      await db
        .update(oidcPayloads)
        .set({ consumedAt: new Date() })
        .where(and(eq(oidcPayloads.tenantId, tenantId), eq(oidcPayloads.model, this.model), eq(oidcPayloads.id, id), isNull(oidcPayloads.consumedAt)));
    }

    async destroy(id: string) {
      await db
        .delete(oidcPayloads)
        .where(and(eq(oidcPayloads.tenantId, tenantId), eq(oidcPayloads.model, this.model), eq(oidcPayloads.id, id)));
    }

    async revokeByGrantId(grantId: string) {
      await db
        .delete(oidcPayloads)
        .where(and(eq(oidcPayloads.tenantId, tenantId), eq(oidcPayloads.grantId, grantId), inArray(oidcPayloads.model, [...GRANT_BOUND])));
    }
  };
}

/** Builds oidc-provider client metadata from an active OIDC application in this tenant. */
async function findClient(db: Db, kek: Kek, tenantId: string, clientId: string) {
  const [row] = await db
    .select({ c: oidcClients, a: applications })
    .from(oidcClients)
    .innerJoin(applications, eq(applications.id, oidcClients.appId))
    .where(and(eq(oidcClients.clientId, clientId), eq(oidcClients.tenantId, tenantId), eq(applications.status, 'active')))
    .limit(1);
  if (!row) return undefined;
  const { c, a } = row;
  return {
    client_id: c.clientId,
    ...(c.clientSecretEnc ? { client_secret: kek.decrypt(c.clientSecretEnc, `client:${c.appId}`) } : {}),
    client_name: a.name,
    application_type: connectorById(a.connector).applicationType ?? 'web',
    redirect_uris: c.redirectUris,
    post_logout_redirect_uris: c.postLogoutRedirectUris,
    grant_types: c.grantTypes,
    response_types: c.responseTypes,
    token_endpoint_auth_method: c.tokenEndpointAuthMethod,
    scope: c.scopes.join(' '),
    gk_app_id: a.id, // declared in extraClientMetadata; used to enforce app assignment
    gk_require_mfa: a.requireMfa, // step-up: this app needs a session that passed MFA
  };
}
