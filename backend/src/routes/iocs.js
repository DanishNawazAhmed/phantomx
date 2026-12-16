import { Router } from 'express';
import { asyncHandler } from '../utils/asyncHandler.js';
import { validate } from '../middleware/validate.js';
import { requireAuth } from '../middleware/requireAuth.js';
import { listIocsQuerySchema, exportIocsQuerySchema } from '../validators/iocs.js';
import { makeLimiter } from '../middleware/rateLimiters.js';
import * as iocs from '../controllers/iocsController.js';

/** Export reads up to EXPORT_MAX_ROWS per call, so it gets a tighter per-user limit than `general`. */
const EXPORT_LIMIT = 30;

/** Mounted by routes/index.js at /iocs (architecture-and-contracts.md §4.3). */
export function iocsRouter() {
  const r = Router();
  const exportLimiter = makeLimiter('iocExport', EXPORT_LIMIT);
  r.get('/', requireAuth, validate({ query: listIocsQuerySchema }), asyncHandler(iocs.listIocs));
  r.get(
    '/export',
    requireAuth,
    exportLimiter,
    validate({ query: exportIocsQuerySchema }),
    asyncHandler(iocs.exportIocs)
  );
  return r;
}
