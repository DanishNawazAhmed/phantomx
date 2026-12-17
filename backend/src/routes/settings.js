import { Router } from 'express';
import { asyncHandler } from '../utils/asyncHandler.js';
import { validate, noQuery } from '../middleware/validate.js';
import { requireAuth } from '../middleware/requireAuth.js';
import { scoringBodySchema, preferencesBodySchema } from '../validators/settings.js';
import * as settings from '../controllers/settingsController.js';

/** Mounted by routes/index.js at /settings (Module K / Settings page). */
export function settingsRouter() {
  const r = Router();
  r.get('/integrations', requireAuth, noQuery, asyncHandler(settings.getIntegrations));
  r.get('/scoring', requireAuth, noQuery, asyncHandler(settings.getScoring));
  r.put('/scoring', requireAuth, noQuery, validate({ body: scoringBodySchema }), asyncHandler(settings.putScoring));
  r.put('/preferences', requireAuth, noQuery, validate({ body: preferencesBodySchema }), asyncHandler(settings.putPreferences));
  return r;
}
