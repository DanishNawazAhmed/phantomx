import { Router } from 'express';
import { asyncHandler } from '../utils/asyncHandler.js';
import { validate } from '../middleware/validate.js';
import { requireAuth } from '../middleware/requireAuth.js';
import { makeLimiter } from '../middleware/rateLimiters.js';
import { registerSchema, loginSchema } from '../validators/auth.js';
import * as auth from '../controllers/authController.js';

export function authRouter() {
  const r = Router();
  const authLimiter = makeLimiter('auth');
  r.post('/register', authLimiter, validate({ body: registerSchema }), asyncHandler(auth.register));
  r.post('/login', authLimiter, validate({ body: loginSchema }), asyncHandler(auth.login));
  r.get('/me', requireAuth, asyncHandler(auth.me));
  return r;
}
