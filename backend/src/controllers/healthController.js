import pkg from '../../package.json' with { type: 'json' };
import { dbStatus } from '../config/db.js';

export function health(_req, res) {
  res.json({ status: 'ok', db: dbStatus(), version: pkg.version, time: new Date().toISOString() });
}
