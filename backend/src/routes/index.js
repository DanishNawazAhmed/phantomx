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

export function apiRouter() {
  const r = Router();
  r.get('/health', health);
  r.use(makeLimiter('general'));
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
