import { Router } from 'express';
import { asyncHandler } from '../utils/asyncHandler.js';
import { validate, noQuery } from '../middleware/validate.js';
import { requireAuth } from '../middleware/requireAuth.js';
import { makeLimiter } from '../middleware/rateLimiters.js';
import { listThreatIntelQuerySchema, lookupBodySchema } from '../validators/threatIntel.js';
import * as ti from '../controllers/threatIntelController.js';

/** Mounted by routes/index.js at /threat-intel (architecture-and-contracts.md §4.4). */
export function threatIntelRouter() {
  const r = Router();
  const lookupLimiter = makeLimiter('tiLookup');
  r.get('/', requireAuth, validate({ query: listThreatIntelQuerySchema }), asyncHandler(ti.listThreatIntel));
  r.post('/lookup', requireAuth, lookupLimiter, noQuery, validate({ body: lookupBodySchema }), asyncHandler(ti.lookup));
  r.get('/status', requireAuth, noQuery, asyncHandler(ti.status));
  return r;
}
