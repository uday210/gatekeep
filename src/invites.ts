import type { FastifyRequest } from 'fastify';
import { audit } from './audit.js';
import { issueToken } from './auth/tokens.js';
import type { Config } from './config.js';
import type { Db } from './db/client.js';
import type { users } from './db/schema.js';
import type { Mailer } from './email.js';
import type { Tenant } from './tenancy.js';
import { escape } from './views/html.js';

export const INVITE_TTL_DAYS = 7;

export type InviteDeps = { db: Db; cfg: Config; mailer: Mailer };

/**
 * Issues a fresh invite link (revoking older ones) and emails it.
 * Returns the link whenever the email didn't go out (not configured, or the provider refused it),
 * so the admin can hand it over manually.
 */
export async function sendInvite(
  deps: InviteDeps,
  req: FastifyRequest,
  o: { tenant: Tenant; user: typeof users.$inferSelect; invitedBy: string; asAdmin: boolean },
): Promise<{ manualLink: string | null; emailError: string | null }> {
  const token = await issueToken(deps.db, {
    tenantId: o.tenant.id,
    userId: o.user.id,
    purpose: 'invite',
    ttlMinutes: INVITE_TTL_DAYS * 24 * 60,
  });
  const link = `${deps.cfg.PUBLIC_URL}/t/${o.tenant.slug}/invite/${token}`;
  const role = o.asAdmin ? 'an administrator of' : 'a member of';

  let emailError: string | null = null;
  if (deps.mailer.configured) {
    try {
      await sendEmail();
    } catch (err) {
      req.log.error({ err }, 'invite email failed');
      emailError = err instanceof Error ? err.message.replace(/^Resend \d+: /, '').slice(0, 300) : 'unknown error';
    }
  }
  const emailed = deps.mailer.configured && !emailError;

  await audit(deps.db, req, {
    event: 'user.invited',
    tenantId: o.tenant.id,
    actorUserId: o.invitedBy,
    targetType: 'user',
    targetId: o.user.id,
    metadata: { email: o.user.email, asAdmin: o.asAdmin, emailed },
  });

  return { manualLink: emailed ? null : link, emailError };

  function sendEmail() {
    return deps.mailer.send({
    to: o.user.email,
    subject: `You're invited to ${o.tenant.name}`,
    text: `You've been invited to join ${o.tenant.name} as ${role} the organization.\n\nSet your password: ${link}\n\nThis link expires in ${INVITE_TTL_DAYS} days.`,
    html: `<p>You've been invited to join <strong>${escape(o.tenant.name)}</strong> as ${role} the organization.</p>
<p><a href="${escape(link)}">Accept invite and set your password</a></p>
<p style="color:#666;font-size:13px">This link expires in ${INVITE_TTL_DAYS} days. If you weren't expecting this, ignore this email.</p>`,
    });
  }
}
