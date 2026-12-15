import { z } from 'zod';

const optionalString = z
  .string()
  .trim()
  .optional()
  .transform((v) => (v ? v : undefined));

const envSchema = z.object({
  NODE_ENV: z.enum(['development', 'test', 'production']).default('development'),
  PORT: z.coerce.number().int().min(1).max(65535).default(5000),
  MONGODB_URI: z.string().trim().min(1, 'MONGODB_URI is required'),
  JWT_SECRET: z.string().min(32, 'JWT_SECRET must be at least 32 characters'),
  JWT_EXPIRES_IN: z.string().trim().default('2h'),
  CORS_ORIGIN: z.string().trim().default('http://localhost:5173'),
  FRONTEND_URL: z.string().trim().default('http://localhost:5173'),
  MAX_EML_BYTES: z.coerce.number().int().min(1024).max(5 * 1024 * 1024).default(5 * 1024 * 1024),
  GEMINI_API_KEY: optionalString,
  GEMINI_MODEL: z.string().trim().default('gemini-2.5-flash'),
  VT_API_KEY: optionalString,
  URLHAUS_API_KEY: optionalString,
  ABUSEIPDB_API_KEY: optionalString,
  GOOGLE_CLIENT_ID: optionalString,
  GOOGLE_CLIENT_SECRET: optionalString,
  GOOGLE_REDIRECT_URI: optionalString,
  MAILBOX_ENCRYPTION_KEY: optionalString.refine((v) => v === undefined || /^[0-9a-fA-F]{64}$/.test(v), {
    message: 'MAILBOX_ENCRYPTION_KEY must be 64 hex characters (32 bytes)'
  })
});

/**
 * Validate raw environment variables. Fails fast on required values
 * (MONGODB_URI, JWT_SECRET); optional integrations degrade to feature flags.
 */
export function buildEnv(raw = process.env) {
  const parsed = envSchema.safeParse(raw);
  if (!parsed.success) {
    const problems = parsed.error.issues.map((i) => `${i.path.join('.')}: ${i.message}`).join('; ');
    throw new Error(`Invalid environment configuration: ${problems}`);
  }
  const e = parsed.data;
  const features = {
    gemini: Boolean(e.GEMINI_API_KEY),
    virustotal: Boolean(e.VT_API_KEY),
    urlhaus: Boolean(e.URLHAUS_API_KEY),
    abuseipdb: Boolean(e.ABUSEIPDB_API_KEY),
    mailboxEncryption: Boolean(e.MAILBOX_ENCRYPTION_KEY),
    gmailOAuth: Boolean(e.GOOGLE_CLIENT_ID && e.GOOGLE_CLIENT_SECRET && e.GOOGLE_REDIRECT_URI && e.MAILBOX_ENCRYPTION_KEY)
  };
  return Object.freeze({ ...e, isProduction: e.NODE_ENV === 'production', features: Object.freeze(features) });
}

let cached;
/** Lazily validated, process-wide configuration. */
export function getEnv() {
  if (!cached) cached = buildEnv(process.env);
  return cached;
}

/** Test helper: forget the cached configuration. */
export function resetEnvCache() {
  cached = undefined;
}
