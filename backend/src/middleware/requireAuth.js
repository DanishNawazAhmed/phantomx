import jwt from 'jsonwebtoken';
import mongoose from 'mongoose';
import { getEnv } from '../config/env.js';
import { User } from '../models/User.js';
import { unauthorized } from '../utils/httpError.js';
import { asyncHandler } from '../utils/asyncHandler.js';

export function signToken(userId) {
  const env = getEnv();
  return jwt.sign({ sub: String(userId) }, env.JWT_SECRET, { algorithm: 'HS256', expiresIn: env.JWT_EXPIRES_IN });
}

/** Require a valid Bearer JWT for an existing user; sets req.user = { id }. */
export const requireAuth = asyncHandler(async (req, _res, next) => {
  const header = req.get('authorization') ?? '';
  // Phase 8 A15 (D-15): the auth scheme is case-insensitive (RFC 7235); the token itself is not.
  const match = /^[Bb][Ee][Aa][Rr][Ee][Rr] ([A-Za-z0-9._-]+)$/.exec(header);
  if (!match) throw unauthorized();

  let payload;
  try {
    payload = jwt.verify(match[1], getEnv().JWT_SECRET, { algorithms: ['HS256'] });
  } catch {
    throw unauthorized('Invalid or expired token');
  }
  if (typeof payload?.sub !== 'string' || !mongoose.isValidObjectId(payload.sub)) throw unauthorized('Invalid token');

  const exists = await User.exists({ _id: payload.sub });
  if (!exists) throw unauthorized('Invalid token');

  req.user = { id: payload.sub };
  next();
});
