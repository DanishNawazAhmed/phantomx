import express, { Router } from 'express';
import { getEnv } from '../config/env.js';
import { asyncHandler } from '../utils/asyncHandler.js';
import { validate, noQuery } from '../middleware/validate.js';
import { requireAuth } from '../middleware/requireAuth.js';
import { makeLimiter } from '../middleware/rateLimiters.js';
import { emlUploadMiddleware } from '../middleware/upload.js';
import {
  buildPreviewBodySchema,
  buildCreateBodySchema,
  objectIdParams,
  listQuerySchema
} from '../validators/investigations.js';
import * as investigations from '../controllers/investigationsController.js';
import { feedbackBodySchema } from '../validators/feedback.js';
import { putFeedback } from '../controllers/feedbackController.js';

/** Mounted by routes/index.js at /investigations. */
export function investigationsRouter() {
  const r = Router();
  const previewLimiter = makeLimiter('preview');
  const investigateLimiter = makeLimiter('investigate');
  const upload = emlUploadMiddleware();
  // Pasted emails can be up to MAX_EML_BYTES, so these two POST routes parse JSON themselves, after
  // auth and rate limiting (app.js applies a 100 kb limit everywhere else). If a JSON body was
  // already parsed upstream, express.json skips it.
  const largeJson = express.json({ limit: getEnv().MAX_EML_BYTES + 64 * 1024 });
  // Upload (multipart .eml) or JSON { rawEmail }; the JSON gate only runs when no file was sent.
  const previewGate = validate({ body: buildPreviewBodySchema() });
  const previewInput = (req, res, next) => (req.file ? next() : previewGate(req, res, next));

  r.post(
    '/preview',
    requireAuth,
    previewLimiter,
    noQuery,
    upload,
    largeJson,
    previewInput,
    asyncHandler(investigations.previewInvestigation)
  );

  // Multipart: file + text field externalLookupConsent. JSON: { rawEmail, externalLookupConsent }.
  r.post(
    '/',
    requireAuth,
    investigateLimiter,
    noQuery,
    upload,
    largeJson,
    validate({ body: buildCreateBodySchema() }),
    asyncHandler(investigations.createInvestigation)
  );

  r.get('/', requireAuth, validate({ query: listQuerySchema }), asyncHandler(investigations.listInvestigations));
  r.get('/:id', requireAuth, noQuery, validate({ params: objectIdParams }), asyncHandler(investigations.getInvestigation));
  r.delete('/:id', requireAuth, noQuery, validate({ params: objectIdParams }), asyncHandler(investigations.deleteInvestigation));
  // Module K (Phase 5): analyst feedback.
  r.put('/:id/feedback', requireAuth, noQuery, validate({ params: objectIdParams, body: feedbackBodySchema }), asyncHandler(putFeedback));
  return r;
}
