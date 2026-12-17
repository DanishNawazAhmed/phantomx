import { Router } from 'express';
import { health } from '../controllers/healthController.js';
import { authRouter } from './auth.js';
import { investigationsRouter } from './investigations.js';
import { threatIntelRouter } from './threatIntel.js';
import { iocsRouter } from './iocs.js';
import { metricsRouter } from './metrics.js';
import { settingsRouter } from './settings.js';
import { assistantRouter } from './assistant.js';
import { reportsRouter } from './reports.js';
import { mailboxRouter } from './mailbox.js';
import { makeLimiter } from '../middleware/rateLimiters.js';
import { noQuery } from '../middleware/validate.js';

export function apiRouter() {
  const r = Router();
  // Phase 8 A12 (D-10, QA-3): health sits behind the general limiter and takes no query parameters.
  r.use(makeLimiter('general'));
  r.get('/health', noQuery, health);
  r.use('/auth', authRouter());
  r.use('/investigations', investigationsRouter());
  r.use('/threat-intel', threatIntelRouter());
  r.use('/iocs', iocsRouter());
  r.use('/metrics', metricsRouter());
  r.use('/settings', settingsRouter());
  r.use('/assistant', assistantRouter());
  r.use('/reports', reportsRouter());
  r.use('/mailbox', mailboxRouter()); // Phase 7, Module L
  return r;
}
