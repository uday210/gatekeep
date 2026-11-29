import type { FastifyPluginAsync } from 'fastify';
import { tenantIssuer, type Config } from '../config.js';

/** Placeholder tenant endpoint. Replaced by the OIDC/SAML routes in Phase 2 and 4. */
export const tenantInfoRoutes =
  (cfg: Config): FastifyPluginAsync =>
  async (app) => {
    app.get('/', async (req) => ({
      tenant: req.tenant.slug,
      name: req.tenant.name,
      issuer: tenantIssuer(cfg, req.tenant.slug),
    }));
  };
