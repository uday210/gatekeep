/** Only same-area, relative redirect targets: blocks open redirects like //evil.test or /\evil.test. */
export function safeNext(next: string | undefined, base: string): string | null {
  if (!next || !next.startsWith('/') || next.startsWith('//') || next.includes('\\')) return null;
  return next === base || next.startsWith(`${base}/`) || next.startsWith(`${base}?`) ? next : null;
}
