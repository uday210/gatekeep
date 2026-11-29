import { hash, verify } from '@node-rs/argon2';
import { and, eq, sql } from 'drizzle-orm';
import type { Db } from '../db/client.js';
import { userCredentials, users } from '../db/schema.js';

export const MAX_FAILED_ATTEMPTS = 5;
export const LOCKOUT_MINUTES = 15;

// Verified against when the user doesn't exist, so response time doesn't reveal which emails are registered.
const DUMMY_HASH = hash('timing-equalizer-not-a-real-password');

export const hashPassword = (pw: string) => hash(pw);

export type PasswordCheck =
  | { ok: true; user: typeof users.$inferSelect }
  | { ok: false; reason: 'invalid' | 'locked' | 'inactive'; userId?: string };

export async function checkPassword(db: Db, tenantId: string, email: string, password: string): Promise<PasswordCheck> {
  const [row] = await db
    .select({ user: users, cred: userCredentials })
    .from(users)
    .leftJoin(userCredentials, eq(userCredentials.userId, users.id))
    .where(and(eq(users.tenantId, tenantId), eq(sql`lower(${users.email})`, email.trim().toLowerCase())))
    .limit(1);

  if (!row?.cred) {
    await verify(await DUMMY_HASH, password).catch(() => false);
    return { ok: false, reason: 'invalid' };
  }
  const { user, cred } = row;

  if (cred.lockedUntil && cred.lockedUntil > new Date()) {
    return { ok: false, reason: 'locked', userId: user.id };
  }

  const valid = await verify(cred.passwordHash, password).catch(() => false);
  if (!valid) {
    const attempts = cred.failedAttempts + 1;
    const lock = attempts >= MAX_FAILED_ATTEMPTS;
    await db
      .update(userCredentials)
      .set({
        failedAttempts: lock ? 0 : attempts,
        lockedUntil: lock ? new Date(Date.now() + LOCKOUT_MINUTES * 60_000) : cred.lockedUntil,
      })
      .where(eq(userCredentials.userId, user.id));
    return { ok: false, reason: lock ? 'locked' : 'invalid', userId: user.id };
  }

  if (user.status !== 'active') return { ok: false, reason: 'inactive', userId: user.id };

  if (cred.failedAttempts > 0 || cred.lockedUntil) {
    await db
      .update(userCredentials)
      .set({ failedAttempts: 0, lockedUntil: null })
      .where(eq(userCredentials.userId, user.id));
  }
  return { ok: true, user };
}
