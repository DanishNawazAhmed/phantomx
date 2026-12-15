import express, { Router } from 'express';
import { getEnv } from '../config/env.js';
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
  // Pasted emails can be up to MAX_EML_BYTES, so this route parses JSON itself, after auth and
  // rate limiting (app.js applies a 100 kb limit everywhere else). If a JSON body was already
  // parsed upstream, express.json skips it.
  const largeJson = express.json({ limit: getEnv().MAX_EML_BYTES + 64 * 1024 });
  // Upload (multipart .eml) or JSON { rawEmail }; the JSON gate only runs when no file was sent.
  const jsonGate = validate({ body: buildPreviewBodySchema() });
  const inputGate = (req, res, next) => (req.file ? next() : jsonGate(req, res, next));

  r.post(
    '/preview',
    requireAuth,
    previewLimiter,
    upload,
    largeJson,
    inputGate,
    asyncHandler(investigations.previewInvestigation)
  );
  return r;
}
