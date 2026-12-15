import { Router } from 'express';
import { asyncHandler } from '../utils/asyncHandler.js';
import { validate } from '../middleware/validate.js';
import { requireAuth } from '../middleware/requireAuth.js';
import { makeLimiter } from '../middleware/rateLimiters.js';
import { emlUploadMiddleware } from '../middleware/upload.js';
import { buildPreviewBodySchema } from '../validators/investigations.js';
import * as investigations from '../controllers/investigationsController.js';

/** Mounted by routes/index.js at /investigations. */
export function investigationsRouter() {
  const r = Router();
  const previewLimiter = makeLimiter('preview');
  const upload = emlUploadMiddleware();
  // Upload (multipart .eml) or JSON { rawEmail }; the JSON gate only runs when no file was sent.
  const jsonGate = validate({ body: buildPreviewBodySchema() });
  const inputGate = (req, res, next) => (req.file ? next() : jsonGate(req, res, next));

  r.post(
    '/preview',
    requireAuth,
    previewLimiter,
    upload,
    inputGate,
    asyncHandler(investigations.previewInvestigation)
  );
  return r;
}
