import { z } from 'zod';

const schema = z.object({
  NODE_ENV: z.enum(['development', 'test', 'production']).default('development'),
  PORT: z.coerce.number().int().positive().default(3000),
  DATABASE_URL: z.string().url(),
  // Base URL without trailing slash. Tenant issuers are `${PUBLIC_URL}/t/<slug>`.
  PUBLIC_URL: z
    .string()
    .url()
    .transform((u) => u.replace(/\/+$/, '')),
  KEY_ENCRYPTION_KEY: z
    .string()
    .refine((k) => Buffer.from(k, 'base64').length === 32, 'must be 32 bytes, base64-encoded'),
  COOKIE_SECRETS: z
    .string()
    .transform((s) => s.split(',').map((x) => x.trim()).filter(Boolean))
    .refine((a) => a.length > 0 && a.every((x) => x.length >= 32), 'each secret must be >= 32 chars'),
  // Email (invites, resets, OTP). Without a key, emails are written to the server log instead.
  RESEND_API_KEY: z.string().optional().transform((v) => v || undefined),
  EMAIL_FROM: z.string().optional().transform((v) => v || 'Gatekeep <onboarding@resend.dev>'),
});

export type Config = z.infer<typeof schema>;

export function loadConfig(env: NodeJS.ProcessEnv = process.env): Config {
  const parsed = schema.safeParse(env);
  if (!parsed.success) {
    const issues = parsed.error.issues.map((i) => `  ${i.path.join('.')}: ${i.message}`).join('\n');
    throw new Error(`Invalid environment configuration:\n${issues}`);
  }
  return parsed.data;
}

export const tenantIssuer = (cfg: Pick<Config, 'PUBLIC_URL'>, slug: string) => `${cfg.PUBLIC_URL}/t/${slug}`;
