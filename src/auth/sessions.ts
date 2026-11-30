import { createHash, randomBytes } from 'node:crypto';
import { and, eq, gt, sql } from 'drizzle-orm';
import type { FastifyReply, FastifyRequest } from 'fastify';
import type { Db } from '../db/client.js';
import { idpSessions, platformAdmins, tenantAdmins, users } from '../db/schema.js';
import type { Tenant } from '../tenancy.js';
import { mfaRequiredFor } from './mfa.js';

const DEFAULT_TTL_MINUTES = 12 * 60; // absolute lifetime
const IDLE_TIMEOUT_MINUTES = 2 * 60;
const TOUCH_EVERY_MS = 5 * 60_000;

const sha256 = (s: string) => createHash('sha256').update(s).digest('hex');

export type Auth = {
  sessionId: string;
  user: typeof users.$inferSelect;
  amr: string[];
  isOrgAdmin: boolean;
  isSuperAdmin: boolean;
  /** Policy says this person must use a second factor. */
  mfaRequired: boolean;
  /** This session was completed with a second factor. */
  mfaDone: boolean;
};

/**
 * One cookie per tenant so a browser can hold sessions in several orgs at once.
 * `__Host-` (production) pins it to our host, Path=/, Secure, and no Domain attribute.
 */
export function sessionCookieName(tenant: Tenant, secure: boolean) {
  return `${secure ? '__Host-' : ''}gk_${tenant.slug}`;
}

export function createSessionStore(db: Db, opts: { secureCookies: boolean }) {
  const cookieOpts = (maxAgeSec?: number) => ({
    httpOnly: true,
    secure: opts.secureCookies,
    sameSite: 'lax' as const,
    path: '/',
    ...(maxAgeSec !== undefined ? { maxAge: maxAgeSec } : {}),
  });

  return {
    async create(req: FastifyRequest, reply: FastifyReply, tenant: Tenant, userId: string, amr: string[]) {
      // Session fixation defence: always mint a fresh token, and drop any session the browser already had here.
      await this.destroy(req, reply, tenant);
      const token = randomBytes(32).toString('base64url');
      const ttl = tenant.settings.sessionTtlMinutes ?? DEFAULT_TTL_MINUTES;
      await db.insert(idpSessions).values({
        id: sha256(token),
        tenantId: tenant.id,
        userId,
        amr,
        ip: req.ip,
        userAgent: req.headers['user-agent']?.slice(0, 512),
        expiresAt: new Date(Date.now() + ttl * 60_000),
      });
      reply.setCookie(sessionCookieName(tenant, opts.secureCookies), token, cookieOpts(ttl * 60));
    },

    async load(req: FastifyRequest, tenant: Tenant): Promise<Auth | null> {
      return this.loadToken(req.cookies[sessionCookieName(tenant, opts.secureCookies)], tenant);
    },

    /** Same as load(), from a raw Cookie header (used inside oidc-provider, which sees the Node request). */
    async loadFromCookieHeader(header: string | undefined, tenant: Tenant): Promise<Auth | null> {
      const name = sessionCookieName(tenant, opts.secureCookies);
      const pair = (header ?? '').split(/;\s*/).find((c) => c.startsWith(`${name}=`));
      return this.loadToken(pair ? decodeURIComponent(pair.slice(name.length + 1)) : undefined, tenant);
    },

    async loadToken(token: string | undefined, tenant: Tenant): Promise<Auth | null> {
      if (!token) return null;
      const now = new Date();
      const [row] = await db
        .select({ session: idpSessions, user: users })
        .from(idpSessions)
        .innerJoin(users, eq(users.id, idpSessions.userId))
        .where(and(eq(idpSessions.id, sha256(token)), eq(idpSessions.tenantId, tenant.id), gt(idpSessions.expiresAt, now)))
        .limit(1);
      if (!row || row.user.status !== 'active') return null;

      const idleFor = now.getTime() - row.session.lastSeenAt.getTime();
      if (idleFor > (tenant.settings.idleTimeoutMinutes ?? IDLE_TIMEOUT_MINUTES) * 60_000) {
        await db.delete(idpSessions).where(eq(idpSessions.id, row.session.id));
        return null;
      }
      if (idleFor > TOUCH_EVERY_MS) {
        await db.update(idpSessions).set({ lastSeenAt: now }).where(eq(idpSessions.id, row.session.id));
      }

      const [orgAdmin] = await db
        .select({ role: tenantAdmins.role })
        .from(tenantAdmins)
        .where(and(eq(tenantAdmins.tenantId, tenant.id), eq(tenantAdmins.userId, row.user.id)))
        .limit(1);
      const [superAdmin] = tenant.isSystem
        ? await db.select().from(platformAdmins).where(eq(platformAdmins.userId, row.user.id)).limit(1)
        : [];

      const roles = { isOrgAdmin: Boolean(orgAdmin), isSuperAdmin: Boolean(superAdmin) };
      return {
        sessionId: row.session.id,
        user: row.user,
        amr: row.session.amr,
        ...roles,
        mfaRequired: mfaRequiredFor(tenant, roles),
        mfaDone: row.session.amr.includes('mfa'),
      };
    },

    /** Records that this session has now passed a second factor (e.g. after enrolling from a signed-in page). */
    async markMfa(sessionId: string, method: 'otp') {
      await db
        .update(idpSessions)
        .set({ amr: sql`array(select distinct unnest(${idpSessions.amr} || ${`{mfa,${method}}`}::text[]))` })
        .where(eq(idpSessions.id, sessionId));
    },

    async destroy(req: FastifyRequest, reply: FastifyReply, tenant: Tenant) {
      const name = sessionCookieName(tenant, opts.secureCookies);
      const token = req.cookies[name];
      if (token) await db.delete(idpSessions).where(eq(idpSessions.id, sha256(token)));
      reply.clearCookie(name, cookieOpts());
    },
  };
}

export type SessionStore = ReturnType<typeof createSessionStore>;
