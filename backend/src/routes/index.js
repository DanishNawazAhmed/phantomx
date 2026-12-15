import { Router } from 'express';
import { health } from '../controllers/healthController.js';
import { authRouter } from './auth.js';
import { investigationsRouter } from './investigations.js';
import { threatIntelRouter } from './threatIntel.js';
import { makeLimiter } from '../middleware/rateLimiters.js';

export function apiRouter() {
  const r = Router();
  r.get('/health', health);
  r.use(makeLimiter('general'));
  r.use('/auth', authRouter());
  r.use('/investigations', investigationsRouter());
  r.use('/threat-intel', threatIntelRouter());
  return r;
}
