import type { FastifyBaseLogger } from 'fastify';
import type { Config } from './config.js';

export type Email = { to: string; subject: string; html: string; text: string };

export type Mailer = { configured: boolean; send(e: Email): Promise<void> };

/** Resend when RESEND_API_KEY is set; otherwise logs the message (dev/test only). */
export function createMailer(cfg: Pick<Config, 'RESEND_API_KEY' | 'EMAIL_FROM'>, log: FastifyBaseLogger): Mailer {
  if (!cfg.RESEND_API_KEY) {
    return {
      configured: false,
      async send(e) {
        log.warn({ to: e.to, subject: e.subject }, 'email not sent: RESEND_API_KEY is not configured');
      },
    };
  }
  return {
    configured: true,
    async send(e) {
      const res = await fetch('https://api.resend.com/emails', {
        method: 'POST',
        headers: { authorization: `Bearer ${cfg.RESEND_API_KEY}`, 'content-type': 'application/json' },
        body: JSON.stringify({ from: cfg.EMAIL_FROM, to: [e.to], subject: e.subject, html: e.html, text: e.text }),
        signal: AbortSignal.timeout(10_000),
      });
      if (!res.ok) throw new Error(`Resend ${res.status}: ${(await res.text()).slice(0, 200)}`);
    },
  };
}
