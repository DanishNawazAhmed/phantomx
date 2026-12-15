import { z } from 'zod';

export const registerSchema = z
  .object({
    email: z.email().max(254).transform((v) => v.trim().toLowerCase()),
    password: z
      .string()
      .min(10, 'Password must be at least 10 characters')
      .max(128)
      .refine((v) => /[A-Za-z]/.test(v) && /\d/.test(v), 'Password must contain a letter and a number'),
    displayName: z.string().trim().min(1).max(80)
  })
  .strict();

export const loginSchema = z
  .object({
    email: z.email().max(254).transform((v) => v.trim().toLowerCase()),
    password: z.string().min(1).max(128)
  })
  .strict();
