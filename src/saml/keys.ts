import { createHash, generateKeyPairSync, randomBytes } from 'node:crypto';
import { and, asc, eq } from 'drizzle-orm';
import forge from 'node-forge';
import type { Kek } from '../crypto/kek.js';
import type { Db } from '../db/client.js';
import { signingKeys } from '../db/schema.js';

export type SamlKey = {
  kid: string;
  /** PEM certificate. */
  certPem: string;
  /** Base64 DER, as it appears inside <ds:X509Certificate>. */
  certB64: string;
  privateKeyPem: string;
  notAfter: Date;
  /** SHA-256 of the DER certificate, AA:BB:… (some SPs, e.g. Zendesk, ask for it). */
  fingerprint: string;
};

const cache = new Map<string, SamlKey>();

/** Self-signed RSA-2048 / SHA-256 certificate, valid for 10 years (SPs pin it; rotation is explicit). */
function makeCert(commonName: string) {
  // Node's native keygen (fast); forge only builds and signs the certificate.
  const { privateKey: pk } = generateKeyPairSync('rsa', { modulusLength: 2048 });
  const privateKey = forge.pki.privateKeyFromPem(pk.export({ type: 'pkcs1', format: 'pem' }) as string) as forge.pki.rsa.PrivateKey;
  const keys = { privateKey, publicKey: forge.pki.setRsaPublicKey(privateKey.n, privateKey.e) };
  const cert = forge.pki.createCertificate();
  cert.publicKey = keys.publicKey;
  cert.serialNumber = '01' + randomBytes(15).toString('hex'); // positive
  cert.validity.notBefore = new Date(Date.now() - 60_000);
  cert.validity.notAfter = new Date(Date.now() + 10 * 365 * 24 * 3600 * 1000);
  const attrs = [
    { name: 'commonName', value: commonName.slice(0, 64) },
    { name: 'organizationName', value: 'Gatekeep' },
  ];
  cert.setSubject(attrs);
  cert.setIssuer(attrs);
  cert.setExtensions([
    { name: 'basicConstraints', cA: false },
    { name: 'keyUsage', digitalSignature: true },
  ]);
  cert.sign(keys.privateKey, forge.md.sha256.create());
  return { certPem: forge.pki.certificateToPem(cert), privateKeyPem: forge.pki.privateKeyToPem(keys.privateKey) };
}

const toB64 = (pem: string) => pem.replace(/-----(BEGIN|END) CERTIFICATE-----/g, '').replace(/\s+/g, '');

/** The tenant's active SAML signing key, created on first use. Private key is stored KEK-encrypted. */
export async function loadSamlKey(db: Db, kek: Kek, tenant: { id: string; slug: string }): Promise<SamlKey> {
  const hit = cache.get(tenant.id);
  if (hit) return hit;

  const find = () =>
    db
      .select()
      .from(signingKeys)
      .where(and(eq(signingKeys.tenantId, tenant.id), eq(signingKeys.use, 'saml'), eq(signingKeys.status, 'active')))
      .orderBy(asc(signingKeys.createdAt))
      .limit(1);

  let [row] = await find();
  if (!row) {
    const kid = `saml-${randomBytes(9).toString('base64url')}`;
    const { certPem, privateKeyPem } = makeCert(`Gatekeep ${tenant.slug}`);
    await db
      .insert(signingKeys)
      .values({ tenantId: tenant.id, kid, use: 'saml', alg: 'RS256', status: 'active', x509Cert: certPem, privateKeyEnc: kek.encrypt(privateKeyPem, `key:${tenant.id}:${kid}`) })
      .onConflictDoNothing();
    [row] = await find(); // oldest wins if two requests raced
  }
  const certPem = row!.x509Cert!;
  const key: SamlKey = {
    kid: row!.kid,
    certPem,
    certB64: toB64(certPem),
    fingerprint: createHash('sha256').update(Buffer.from(toB64(certPem), 'base64')).digest('hex').toUpperCase().match(/../g)!.join(':'),
    privateKeyPem: kek.decrypt(row!.privateKeyEnc, `key:${tenant.id}:${row!.kid}`),
    notAfter: forge.pki.certificateFromPem(certPem).validity.notAfter,
  };
  cache.set(tenant.id, key);
  return key;
}
