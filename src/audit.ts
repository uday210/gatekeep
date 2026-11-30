import type { FastifyRequest } from 'fastify';
import type { Db } from './db/client.js';
import { auditLogs } from './db/schema.js';

export type AuditEvent =
  | 'user.login.success'
  | 'user.login.failure'
  | 'user.login.locked'
  | 'user.logout'
  | 'user.invited'
  | 'user.invite.accepted'
  | 'org.created'
  | 'org.suspended'
  | 'org.activated'
  | 'mfa.enrolled'
  | 'mfa.removed'
  | 'mfa.challenge.success'
  | 'mfa.challenge.failure'
  | 'mfa.recovery_code.used'
  | 'mfa.recovery_codes.regenerated'
  | 'mfa.reset_by_admin'
  | 'user.suspended'
  | 'user.activated'
  | 'user.unlocked'
  | 'user.role.changed'
  | 'user.updated'
  | 'org.settings.changed'
  | 'app.created'
  | 'app.updated'
  | 'app.deleted'
  | 'app.secret.rotated'
  | 'app.assigned'
  | 'app.unassigned'
  | 'app.sso'
  | 'app.access.denied'
  | 'user.password.reset.requested'
  | 'user.password.reset'
  | 'user.password.changed'
  | 'user.sessions.revoked'
  | 'group.created'
  | 'group.updated'
  | 'group.deleted'
  | 'group.member.added'
  | 'group.member.removed'
  | 'audit.exported'
  | 'users.imported'
  | 'user.profile.updated';

/** Best-effort audit write: never fails the request it describes. */
export async function audit(
  db: Db,
  req: FastifyRequest,
  e: {
    event: AuditEvent;
    tenantId: string;
    actorUserId?: string | null;
    targetType?: string;
    targetId?: string;
    metadata?: Record<string, unknown>;
  },
) {
  try {
    await db.insert(auditLogs).values({
      tenantId: e.tenantId,
      actorUserId: e.actorUserId ?? null,
      event: e.event,
      targetType: e.targetType,
      targetId: e.targetId,
      ip: req.ip,
      userAgent: req.headers['user-agent']?.slice(0, 512),
      metadata: e.metadata ?? {},
    });
  } catch (err) {
    req.log.error({ err, event: e.event }, 'audit write failed');
  }
}
