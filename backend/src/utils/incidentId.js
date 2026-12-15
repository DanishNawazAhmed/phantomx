import { randomBytes } from 'node:crypto';

/** Incident ID like "PHX-20261215-7F3A2C" (UTC date + 24 random bits). */
export function newIncidentId(now = new Date()) {
  const d = now.toISOString().slice(0, 10).replaceAll('-', '');
  return `PHX-${d}-${randomBytes(3).toString('hex').toUpperCase()}`;
}
