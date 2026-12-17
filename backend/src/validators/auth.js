import { z } from 'zod';
import { stripBidi } from '../utils/bidi.js';

// Phase 8 A13 (D-11): bcrypt ignores every byte after the 72nd, so register refuses longer passwords
// instead of silently truncating them. Counted in UTF-8 bytes (an emoji is 4 bytes).
// Review F2: login does NOT check bytes, so accounts created before Phase 8 with longer passwords
// can still sign in (bcrypt compares their first 72 bytes, exactly as when they registered).
export const PASSWORD_MAX_BYTES = 72;
const PASSWORD_BYTES_MESSAGE = `Password must be at most ${PASSWORD_MAX_BYTES} bytes (UTF-8)`;
const withinBcryptLimit = (v) => Buffer.byteLength(v, 'utf8') <= PASSWORD_MAX_BYTES;

export const registerSchema = z
  .object({
    email: z.email().max(254).transform((v) => v.trim().toLowerCase()),
    password: z
      .string()
      .min(10, 'Password must be at least 10 characters')
      .max(128)
      .refine(withinBcryptLimit, PASSWORD_BYTES_MESSAGE)
      .refine((v) => /[A-Za-z]/.test(v) && /\d/.test(v), 'Password must contain a letter and a number'),
    // Phase 8 A8 (D-03): bidi controls are removed before the length check.
    displayName: z.string().transform((v) => stripBidi(v).trim()).pipe(z.string().min(1).max(80))
  })
  .strict();

export const loginSchema = z
  .object({
    email: z.email().max(254).transform((v) => v.trim().toLowerCase()),
    password: z.string().min(1).max(128)
  })
  .strict();
