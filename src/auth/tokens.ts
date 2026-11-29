import { createHash, randomBytes } from 'node:crypto';
import { and, eq, gt, isNull } from 'drizzle-orm';
import type { Db } from '../db/client.js';
import { actionTokens } from '../db/schema.js';

type Purpose = (typeof actionTokens.$inferSelect)['purpose'];
const sha256 = (s: string) => createHash('sha256').update(s).digest('hex');

/** Issues a single-use token (only its hash is stored). Earlier unused tokens of the same purpose are revoked. */
export async function issueToken(
  db: Db,
  o: { tenantId: string; userId: string; purpose: Purpose; ttlMinutes: number; metadata?: Record<string, unknown> },
): Promise<string> {
  const token = randomBytes(32).toString('base64url');
  await db.transaction(async (tx) => {
    await tx
      .update(actionTokens)
      .set({ consumedAt: new Date() })
      .where(and(eq(actionTokens.userId, o.userId), eq(actionTokens.purpose, o.purpose), isNull(actionTokens.consumedAt)));
    await tx.insert(actionTokens).values({
      tenantId: o.tenantId,
      userId: o.userId,
      purpose: o.purpose,
      tokenHash: sha256(token),
      metadata: o.metadata ?? {},
      expiresAt: new Date(Date.now() + o.ttlMinutes * 60_000),
    });
  });
  return token;
}

const live = (token: string, tenantId: string, purpose: Purpose) =>
  and(
    eq(actionTokens.tokenHash, sha256(token)),
    eq(actionTokens.tenantId, tenantId),
    eq(actionTokens.purpose, purpose),
    isNull(actionTokens.consumedAt),
    gt(actionTokens.expiresAt, new Date()),
  );

/** Checks a token without using it up (for rendering the form). */
export async function peekToken(db: Db, token: string, tenantId: string, purpose: Purpose) {
  const [row] = await db.select().from(actionTokens).where(live(token, tenantId, purpose)).limit(1);
  return row ?? null;
}

/** Atomically marks the token used; returns null if it was already used, expired, or never existed. */
export async function consumeToken(db: Db, token: string, tenantId: string, purpose: Purpose) {
  const [row] = await db.update(actionTokens).set({ consumedAt: new Date() }).where(live(token, tenantId, purpose)).returning();
  return row ?? null;
}
