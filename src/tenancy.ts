import { eq } from 'drizzle-orm';
import type { FastifyPluginAsync, FastifyRequest } from 'fastify';
import type { Db } from './db/client.js';
import { tenants } from './db/schema.js';

export type Tenant = typeof tenants.$inferSelect;

/** Holds super admins; served only through /admin, never through /t/:tenant. */
export const SYSTEM_TENANT_SLUG = 'platform';
/** Slugs an org may not take (checked when the super admin creates an org). */
export const RESERVED_SLUGS = new Set([SYSTEM_TENANT_SLUG, 'admin', 'api', 'www', 'auth', 'login', 'static', 'assets']);

declare module 'fastify' {
  interface FastifyRequest {
    tenant: Tenant;
  }
}

/** Loads (and caches) the system tenant that holds super admins. Throws if the seed hasn't run. */
export function systemTenantLoader(db: Db, ttlMs = 30_000) {
  let cached: { at: number; tenant: Tenant } | null = null;
  return async (): Promise<Tenant> => {
    if (cached && Date.now() - cached.at < ttlMs) return cached.tenant;
    const [row] = await db.select().from(tenants).where(eq(tenants.slug, SYSTEM_TENANT_SLUG)).limit(1);
    if (!row?.isSystem) throw new Error('system tenant missing: run `npm run seed`');
    cached = { at: Date.now(), tenant: row };
    return row;
  };
}

/** Process-wide tenant cache; admin changes call invalidateTenant() so they apply immediately. */
const tenantCache = new Map<string, { at: number; tenant: Tenant | null }>();
export const invalidateTenant = (slug: string) => void tenantCache.delete(slug);

/** Small TTL cache so every request doesn't hit the DB for the tenant row. */
function createTenantCache(db: Db, ttlMs = 30_000) {
  const cache = tenantCache;
  return {
    async bySlug(slug: string): Promise<Tenant | null> {
      const hit = cache.get(slug);
      if (hit && Date.now() - hit.at < ttlMs) return hit.tenant;
      const [row] = await db.select().from(tenants).where(eq(tenants.slug, slug)).limit(1);
      const tenant = row ?? null;
      cache.set(slug, { at: Date.now(), tenant });
      return tenant;
    },
    invalidate(slug: string) {
      cache.delete(slug);
    },
  };
}

/**
 * Registers everything under /t/:tenant and resolves `request.tenant`.
 * Child plugins (OIDC, SAML, login) are passed in `routes`.
 */
export function tenantScope(db: Db, routes: FastifyPluginAsync[]): FastifyPluginAsync {
  const tenantsCache = createTenantCache(db);

  return async (app) => {
    app.decorateRequest('tenant', null as unknown as Tenant);

    app.addHook('onRequest', async (req: FastifyRequest<{ Params: { tenant?: string } }>, reply) => {
      const slug = req.params.tenant;
      const tenant = slug ? await tenantsCache.bySlug(slug) : null;
      if (!tenant || tenant.status !== 'active' || tenant.isSystem) {
        return reply.code(404).send({ error: 'tenant_not_found' });
      }
      req.tenant = tenant;
    });

    for (const r of routes) await app.register(r);
  };
}
