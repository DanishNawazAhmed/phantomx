import { Router } from 'express';
import { asyncHandler } from '../utils/asyncHandler.js';
import { validate } from '../middleware/validate.js';
import { requireAuth } from '../middleware/requireAuth.js';
import { dashboardQuerySchema } from '../validators/metrics.js';
import { dashboard } from '../controllers/metricsController.js';

/** Mounted by routes/index.js at /metrics (Module K). */
export function metricsRouter() {
  const r = Router();
  r.get('/dashboard', requireAuth, validate({ query: dashboardQuerySchema }), asyncHandler(dashboard));
  return r;
}
