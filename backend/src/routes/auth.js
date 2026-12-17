import { Router } from 'express';
import { asyncHandler } from '../utils/asyncHandler.js';
import { validate, noQuery } from '../middleware/validate.js';
import { requireAuth } from '../middleware/requireAuth.js';
import { makeLimiter, makeLoginAccountLimiter } from '../middleware/rateLimiters.js';
import { registerSchema, loginSchema } from '../validators/auth.js';
import * as auth from '../controllers/authController.js';

export function authRouter() {
  const r = Router();
  const authLimiter = makeLimiter('auth');
  const loginAccountLimiters = makeLoginAccountLimiter(); // Phase 8 A9/F1: per account+IP, plus an account ceiling
  r.post('/register', authLimiter, noQuery, validate({ body: registerSchema }), asyncHandler(auth.register));
  r.post('/login', authLimiter, noQuery, validate({ body: loginSchema }), ...loginAccountLimiters, asyncHandler(auth.login));
  r.get('/me', requireAuth, noQuery, asyncHandler(auth.me));
  return r;
}
