/**
 * Idempotent bootstrap: creates the system tenant ("platform") and the first super admin.
 * Customer orgs are created afterwards by the super admin from the /admin console.
 *   npm run seed
 */
import { hash } from '@node-rs/argon2';
import { and, eq, sql as dsql } from 'drizzle-orm';
import { createDb, schema } from '../src/db/client.js';
import { SYSTEM_TENANT_SLUG } from '../src/tenancy.js';

const env = (k: string) => {
  const v = process.env[k];
  if (!v) throw new Error(`${k} is required`);
  return v;
};

const { db, sql } = createDb(env('DATABASE_URL'));
const email = env('BOOTSTRAP_ADMIN_EMAIL').toLowerCase();
const password = env('BOOTSTRAP_ADMIN_PASSWORD');
if (password.length < 12) throw new Error('BOOTSTRAP_ADMIN_PASSWORD must be at least 12 characters');

try {
  await db.transaction(async (tx) => {
    const [platform] = await tx
      .insert(schema.tenants)
      .values({
        slug: SYSTEM_TENANT_SLUG,
        name: 'Platform',
        isSystem: true,
        settings: { mfa: { mode: 'required', requireForAdmins: true, allowedFactors: ['totp', 'webauthn'] } },
      })
      .onConflictDoUpdate({ target: schema.tenants.slug, set: { updatedAt: new Date() } })
      .returning();
    if (!platform?.isSystem) throw new Error(`tenant "${SYSTEM_TENANT_SLUG}" exists but is not the system tenant`);

    let [user] = await tx
      .select()
      .from(schema.users)
      .where(and(eq(schema.users.tenantId, platform.id), eq(dsql`lower(${schema.users.email})`, email)))
      .limit(1);

    if (!user) {
      [user] = await tx
        .insert(schema.users)
        .values({ tenantId: platform.id, email, emailVerified: true, givenName: 'Super', familyName: 'Admin' })
        .returning();
      if (!user) throw new Error('user insert failed');
      await tx.insert(schema.userCredentials).values({ userId: user.id, passwordHash: await hash(password) });
      console.log(`created super admin ${email}`);
    } else {
      console.log(`super admin ${email} already exists`);
    }

    await tx.insert(schema.platformAdmins).values({ userId: user.id }).onConflictDoNothing();
    console.log('platform tenant ready — sign in at /admin (MFA enrollment required on first login)');
  });
} finally {
  await sql.end();
}
