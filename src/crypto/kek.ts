import { createCipheriv, createDecipheriv, randomBytes } from 'node:crypto';

/**
 * Envelope helper: encrypts secrets at rest (private signing keys, TOTP secrets)
 * with AES-256-GCM using the KEY_ENCRYPTION_KEY env var.
 * Format: v1.<iv b64url>.<tag b64url>.<ciphertext b64url>
 */
export function createKek(base64Key: string) {
  const key = Buffer.from(base64Key, 'base64');
  if (key.length !== 32) throw new Error('KEY_ENCRYPTION_KEY must be 32 bytes');

  return {
    encrypt(plaintext: string, aad = ''): string {
      const iv = randomBytes(12);
      const cipher = createCipheriv('aes-256-gcm', key, iv);
      cipher.setAAD(Buffer.from(aad));
      const ct = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]);
      return ['v1', iv, cipher.getAuthTag(), ct].map((p) => (typeof p === 'string' ? p : p.toString('base64url'))).join('.');
    },
    decrypt(blob: string, aad = ''): string {
      const [v, iv, tag, ct] = blob.split('.');
      if (v !== 'v1' || !iv || !tag || !ct) throw new Error('Unsupported ciphertext format');
      const decipher = createDecipheriv('aes-256-gcm', key, Buffer.from(iv, 'base64url'));
      decipher.setAAD(Buffer.from(aad));
      decipher.setAuthTag(Buffer.from(tag, 'base64url'));
      return Buffer.concat([decipher.update(Buffer.from(ct, 'base64url')), decipher.final()]).toString('utf8');
    },
  };
}

export type Kek = ReturnType<typeof createKek>;
