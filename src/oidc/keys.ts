import { generateKeyPairSync, randomBytes } from 'node:crypto';
import { and, eq, inArray } from 'drizzle-orm';
import type { Kek } from '../crypto/kek.js';
import type { Db } from '../db/client.js';
import { signingKeys } from '../db/schema.js';

type Jwk = Record<string, unknown> & { kid: string };

/**
 * Returns the tenant's OIDC signing keys as private JWKs (active first, then 'next').
 * Creates an RSA-2048 key on first use. Private keys are stored encrypted with the KEK.
 */
export async function loadOidcSigningKeys(db: Db, kek: Kek, tenantId: string): Promise<Jwk[]> {
  const load = () =>
    db
      .select()
      .from(signingKeys)
      .where(and(eq(signingKeys.tenantId, tenantId), eq(signingKeys.use, 'oidc'), inArray(signingKeys.status, ['active', 'next'])));

  let rows = await load();
  if (!rows.some((r) => r.status === 'active')) {
    const kid = randomBytes(12).toString('base64url');
    const { publicKey, privateKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
    const meta = { kid, alg: 'RS256', use: 'sig' };
    await db
      .insert(signingKeys)
      .values({
        tenantId,
        kid,
        use: 'oidc',
        alg: 'RS256',
        status: 'active',
        publicJwk: { ...publicKey.export({ format: 'jwk' }), ...meta },
        privateKeyEnc: kek.encrypt(JSON.stringify({ ...privateKey.export({ format: 'jwk' }), ...meta }), `key:${tenantId}:${kid}`),
      })
      .onConflictDoNothing(); // a concurrent request may have created it first
    rows = await load();
  }

  return rows
    .sort((a, b) => (a.status === 'active' ? -1 : 1) - (b.status === 'active' ? -1 : 1))
    .map((r) => JSON.parse(kek.decrypt(r.privateKeyEnc, `key:${tenantId}:${r.kid}`)) as Jwk);
}
