/**
 * Idempotent bootstrap: creates the first tenant and a platform admin who also owns that tenant.
 *   npm run seed
 */
import { hash } from '@node-rs/argon2';
import { and, eq, sql as dsql } from 'drizzle-orm';
import { createDb, schema } from '../src/db/client.js';

const env = (k: string, fallback?: string) => {
  const v = process.env[k] ?? fallback;
  if (!v) throw new Error(`${k} is required`);
  return v;
};

const { db, sql } = createDb(env('DATABASE_URL'));
const slug = env('BOOTSTRAP_TENANT_SLUG', 'default');
const email = env('BOOTSTRAP_ADMIN_EMAIL').toLowerCase();
const password = env('BOOTSTRAP_ADMIN_PASSWORD');
if (password.length < 12) throw new Error('BOOTSTRAP_ADMIN_PASSWORD must be at least 12 characters');

try {
  await db.transaction(async (tx) => {
    const [tenant] = await tx
      .insert(schema.tenants)
      .values({ slug, name: env('BOOTSTRAP_TENANT_NAME', 'Default') })
      .onConflictDoUpdate({ target: schema.tenants.slug, set: { updatedAt: new Date() } })
      .returning();
    if (!tenant) throw new Error('tenant upsert failed');

    let [user] = await tx
      .select()
      .from(schema.users)
      .where(and(eq(schema.users.tenantId, tenant.id), eq(dsql`lower(${schema.users.email})`, email)))
      .limit(1);

    if (!user) {
      [user] = await tx
        .insert(schema.users)
        .values({ tenantId: tenant.id, email, emailVerified: true, givenName: 'Platform', familyName: 'Admin' })
        .returning();
      if (!user) throw new Error('user insert failed');
      await tx.insert(schema.userCredentials).values({ userId: user.id, passwordHash: await hash(password) });
      console.log(`created admin ${email}`);
    } else {
      console.log(`admin ${email} already exists`);
    }

    await tx.insert(schema.platformAdmins).values({ userId: user.id }).onConflictDoNothing();
    await tx
      .insert(schema.tenantAdmins)
      .values({ tenantId: tenant.id, userId: user.id, role: 'owner' })
      .onConflictDoNothing();

    console.log(`tenant "${slug}" ready (${tenant.id})`);
  });
} finally {
  await sql.end();
}
