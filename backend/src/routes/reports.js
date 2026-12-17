import { Router } from 'express';
import { asyncHandler } from '../utils/asyncHandler.js';
import { validate, noQuery } from '../middleware/validate.js';
import { requireAuth } from '../middleware/requireAuth.js';
import { makeLimiter } from '../middleware/rateLimiters.js';
import { createReportBodySchema, listReportsQuerySchema, reportIdParams } from '../validators/reports.js';
import * as reports from '../controllers/reportsController.js';

/**
 * Building a report and rendering a PDF cost far more CPU than a normal read, so both get a
 * per-user limit tighter than `general` (Phase 5 security review).
 */
const REPORT_RENDER_LIMIT = 60;

/** Module J. Mounted by routes/index.js at /reports (Rex). */
export function reportsRouter() {
  const r = Router();
  const renderLimiter = makeLimiter('reportRender', REPORT_RENDER_LIMIT);
  r.post('/', requireAuth, renderLimiter, noQuery, validate({ body: createReportBodySchema }), asyncHandler(reports.createReport));
  r.get('/', requireAuth, validate({ query: listReportsQuerySchema }), asyncHandler(reports.listReports));
  r.get('/:id', requireAuth, noQuery, validate({ params: reportIdParams }), asyncHandler(reports.getReport));
  r.get('/:id/pdf', requireAuth, renderLimiter, noQuery, validate({ params: reportIdParams }), asyncHandler(reports.getReportPdf));
  r.get('/:id/json', requireAuth, noQuery, validate({ params: reportIdParams }), asyncHandler(reports.getReportJson));
  return r;
}
