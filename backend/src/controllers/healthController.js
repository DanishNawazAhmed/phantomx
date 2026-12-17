import { dbStatus } from '../config/db.js';

/** Phase 8 A12 (D-10): no version (fingerprinting); status, db up/down and time only. */
export function health(_req, res) {
  res.json({ status: 'ok', db: dbStatus(), time: new Date().toISOString() });
}
