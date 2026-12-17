import { Router } from 'express';
import { asyncHandler } from '../utils/asyncHandler.js';
import { validate, noQuery } from '../middleware/validate.js';
import { requireAuth } from '../middleware/requireAuth.js';
import { makeLimiter } from '../middleware/rateLimiters.js';
import { assistantParams, assistantMessageBodySchema } from '../validators/assistant.js';
import * as assistant from '../controllers/assistantController.js';

/** Module I. Mounted by routes/index.js at /assistant (Rex). */
export function assistantRouter() {
  const r = Router();
  const limiter = makeLimiter('assistant');
  const params = validate({ params: assistantParams });
  r.get('/:investigationId/messages', requireAuth, noQuery, params, asyncHandler(assistant.listMessages));
  r.post('/:investigationId/messages', requireAuth, limiter, noQuery, validate({ params: assistantParams, body: assistantMessageBodySchema }), asyncHandler(assistant.postMessage));
  r.delete('/:investigationId/messages', requireAuth, noQuery, params, asyncHandler(assistant.clearMessages));
  return r;
}
