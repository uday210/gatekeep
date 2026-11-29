import { createHash, randomBytes } from 'node:crypto';
import { and, eq, isNotNull, isNull } from 'drizzle-orm';
import { Secret, TOTP } from 'otpauth';
import QRCode from 'qrcode';
import type { Kek } from '../crypto/kek.js';
import type { Db } from '../db/client.js';
import { mfaFactors, recoveryCodes } from '../db/schema.js';
import type { Tenant } from '../tenancy.js';

const sha256 = (s: string) => createHash('sha256').update(s).digest('hex');
const PERIOD = 30;
export const RECOVERY_CODE_COUNT = 10;

/** Org policy → is a second factor mandatory for this person? Super admins: always. */
export function mfaRequiredFor(tenant: Tenant, roles: { isOrgAdmin: boolean; isSuperAdmin: boolean }): boolean {
  if (tenant.isSystem || roles.isSuperAdmin) return true;
  const p = tenant.settings.mfa;
  if (!p) return false;
  return p.mode === 'required' || (p.requireForAdmins && roles.isOrgAdmin);
}

export function createMfa(db: Db, kek: Kek) {
  const totpFor = (tenant: Tenant, email: string, base32: string) =>
    new TOTP({
      issuer: tenant.isSystem ? 'Gatekeep Platform' : `Gatekeep · ${tenant.name}`,
      label: email,
      algorithm: 'SHA1', // what every authenticator app supports
      digits: 6,
      period: PERIOD,
      secret: Secret.fromBase32(base32),
    });

  const aad = (userId: string) => `mfa:${userId}`;

  return {
    async verifiedTotp(userId: string) {
      return db
        .select()
        .from(mfaFactors)
        .where(and(eq(mfaFactors.userId, userId), eq(mfaFactors.type, 'totp'), isNotNull(mfaFactors.verifiedAt)));
    },

    /** Creates (or replaces) the user's pending, unverified authenticator and returns what to show them. */
    async startEnrollment(tenant: Tenant, user: { id: string; email: string }) {
      const secret = new Secret({ size: 20 });
      await db.transaction(async (tx) => {
        await tx
          .delete(mfaFactors)
          .where(and(eq(mfaFactors.userId, user.id), eq(mfaFactors.type, 'totp'), isNull(mfaFactors.verifiedAt)));
        await tx.insert(mfaFactors).values({
          userId: user.id,
          type: 'totp',
          label: 'Authenticator app',
          secretEnc: kek.encrypt(secret.base32, aad(user.id)),
        });
      });
      const uri = totpFor(tenant, user.email, secret.base32).toString();
      const qrSvg = await QRCode.toString(uri, { type: 'svg', margin: 1, errorCorrectionLevel: 'M' });
      return { qrSvg, manualKey: secret.base32.replace(/(.{4})/g, '$1 ').trim() };
    },

    /** Checks a code against the pending authenticator; on success marks it verified. */
    async finishEnrollment(tenant: Tenant, user: { id: string; email: string }, code: string): Promise<boolean> {
      const [pending] = await db
        .select()
        .from(mfaFactors)
        .where(and(eq(mfaFactors.userId, user.id), eq(mfaFactors.type, 'totp'), isNull(mfaFactors.verifiedAt)))
        .limit(1);
      if (!pending?.secretEnc) return false;
      const step = this.matchStep(tenant, user, pending, code);
      if (step === null) return false;
      await db.transaction(async (tx) => {
        // One authenticator per user: the new one replaces any previous one.
        await tx
          .delete(mfaFactors)
          .where(and(eq(mfaFactors.userId, user.id), eq(mfaFactors.type, 'totp'), isNotNull(mfaFactors.verifiedAt)));
        await tx
          .update(mfaFactors)
          .set({ verifiedAt: new Date(), lastUsedAt: new Date(), signCount: step })
          .where(eq(mfaFactors.id, pending.id));
      });
      return true;
    },

    /** Returns the matched 30s time-step, or null. Allows ±1 step of clock drift. */
    matchStep(tenant: Tenant, user: { id: string; email: string }, factor: typeof mfaFactors.$inferSelect, code: string): number | null {
      const token = code.replace(/\s+/g, '');
      if (!/^\d{6}$/.test(token) || !factor.secretEnc) return null;
      const totp = totpFor(tenant, user.email, kek.decrypt(factor.secretEnc, aad(user.id)));
      const delta = totp.validate({ token, window: 1 });
      if (delta === null) return null;
      return Math.floor(Date.now() / 1000 / PERIOD) + delta;
    },

    /**
     * Verifies a login code: authenticator code (rejecting a replay of the same time-step) or a recovery code.
     * Returns which kind matched, or null.
     */
    async verifyLogin(tenant: Tenant, user: { id: string; email: string }, input: string): Promise<'totp' | 'recovery' | null> {
      for (const f of await this.verifiedTotp(user.id)) {
        const step = this.matchStep(tenant, user, f, input);
        // signCount holds the last accepted TOTP time-step for this factor (replay protection).
        if (step !== null && step > (f.signCount ?? -1)) {
          await db.update(mfaFactors).set({ signCount: step, lastUsedAt: new Date() }).where(eq(mfaFactors.id, f.id));
          return 'totp';
        }
      }
      const normalized = input.toLowerCase().replace(/[^a-z0-9]/g, '');
      if (normalized.length === 10) {
        const [used] = await db
          .update(recoveryCodes)
          .set({ usedAt: new Date() })
          .where(and(eq(recoveryCodes.userId, user.id), eq(recoveryCodes.codeHash, sha256(normalized)), isNull(recoveryCodes.usedAt)))
          .returning();
        if (used) return 'recovery';
      }
      return null;
    },

    /** Replaces all recovery codes; returns the new plaintext codes (shown to the user once). */
    async regenerateRecoveryCodes(userId: string): Promise<string[]> {
      const alphabet = 'abcdefghjkmnpqrstuvwxyz23456789'; // no look-alikes (0/o, 1/l/i)
      const codes = Array.from({ length: RECOVERY_CODE_COUNT }, () => {
        const bytes = randomBytes(10);
        return Array.from(bytes, (b) => alphabet[b % alphabet.length]).join('');
      });
      await db.transaction(async (tx) => {
        await tx.delete(recoveryCodes).where(eq(recoveryCodes.userId, userId));
        await tx.insert(recoveryCodes).values(codes.map((c) => ({ userId, codeHash: sha256(c) })));
      });
      return codes.map((c) => `${c.slice(0, 5)}-${c.slice(5)}`);
    },

    async unusedRecoveryCodeCount(userId: string) {
      const rows = await db
        .select({ id: recoveryCodes.id })
        .from(recoveryCodes)
        .where(and(eq(recoveryCodes.userId, userId), isNull(recoveryCodes.usedAt)));
      return rows.length;
    },

    async removeAll(userId: string) {
      await db.transaction(async (tx) => {
        await tx.delete(mfaFactors).where(eq(mfaFactors.userId, userId));
        await tx.delete(recoveryCodes).where(eq(recoveryCodes.userId, userId));
      });
    },
  };
}

export type Mfa = ReturnType<typeof createMfa>;
