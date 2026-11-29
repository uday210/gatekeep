import type { users } from './db/schema.js';

type User = Pick<typeof users.$inferSelect, 'id' | 'federationId'>;

/**
 * The Federation ID apps receive (OIDC `federation_id` claim; SAML NameID later).
 * Admin-set value if present, otherwise the user's permanent ID — so there's always a stable value.
 */
export const effectiveFederationId = (u: User) => u.federationId ?? u.id;

const FED_RE = /^[A-Za-z0-9._@+\-]{1,255}$/;
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/** Validates an admin-entered Federation ID. Returns null for "use the default" or an error message. */
export function parseFederationId(raw: unknown, userId?: string): { value: string | null; error?: string } {
  const v = String(raw ?? '').trim();
  if (!v || v === userId) return { value: null };
  if (!FED_RE.test(v)) return { value: null, error: 'Federation ID can use letters, numbers and . _ @ + - (up to 255 characters).' };
  // UUID-shaped values are reserved for the default (user ID), so a custom value can't collide with another user's default.
  if (UUID_RE.test(v)) return { value: null, error: "Federation ID can't look like a user ID. Leave it blank to use the user ID." };
  return { value: v };
}
