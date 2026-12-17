import { z } from 'zod';
import { logger } from '../utils/logger.js';

const optionalString = z
  .string()
  .trim()
  .optional()
  .transform((v) => (v ? v : undefined));

// Threat-intel daily budgets (Phase 8 A3, moved here from dailyQuota.js). Non-secret numbers.
// An invalid value falls back to the default instead of stopping the server (the budget is a
// safety cap, not a required setting); 0 disables that provider's external calls.
export const TI_DAILY_BUDGET_DEFAULTS = Object.freeze({ virustotal: 400, abuseipdb: 900, urlhaus: 5000 });
export const TI_USER_DAILY_DEFAULT = 100;
const tiLimit = (fallback) =>
  z.preprocess(
    (v) => (v === undefined || String(v).trim() === '' ? undefined : String(v).trim()),
    z.coerce.number().int().min(0).max(1_000_000).default(fallback)
  ).catch(fallback);

const tiBudgetShape = {
  TI_DAILY_BUDGET_VIRUSTOTAL: tiLimit(TI_DAILY_BUDGET_DEFAULTS.virustotal),
  TI_DAILY_BUDGET_ABUSEIPDB: tiLimit(TI_DAILY_BUDGET_DEFAULTS.abuseipdb),
  TI_DAILY_BUDGET_URLHAUS: tiLimit(TI_DAILY_BUDGET_DEFAULTS.urlhaus),
  TI_USER_DAILY_PROVIDER_CALLS: tiLimit(TI_USER_DAILY_DEFAULT)
};
const tiBudgetSchema = z.object(tiBudgetShape);

/**
 * Daily TI limits from raw variables: { virustotal, abuseipdb, urlhaus, perUser }.
 * Parsed on their own (not through getEnv) so they never depend on unrelated required settings.
 */
export function readTiDailyLimits(raw = process.env) {
  const e = tiBudgetSchema.parse(raw);
  return Object.freeze({
    virustotal: e.TI_DAILY_BUDGET_VIRUSTOTAL,
    abuseipdb: e.TI_DAILY_BUDGET_ABUSEIPDB,
    urlhaus: e.TI_DAILY_BUDGET_URLHAUS,
    perUser: e.TI_USER_DAILY_PROVIDER_CALLS
  });
}

export const PROCESSING_STALE_MINUTES_DEFAULT = 5;

// Phase 8 A6 (security finding D-01): JWT_SECRET must be a real random value, not a placeholder.
export const JWT_SECRET_HINT =
  "generate one with: node -e \"console.log(require('crypto').randomBytes(48).toString('base64'))\"";
// The pre-Phase-8 .env.example value, plus common template words.
const KNOWN_PLACEHOLDER_SECRETS = new Set(['change-me-to-a-random-string-of-at-least-32-characters']);
const PLACEHOLDER_WORDS = /change.?me|replace.?me|placeholder|example|your.?(?:jwt.?)?secret|<[^>]*>/i;
const MIN_SECRET_BITS = 80; // a random 32-character hex string (16 bytes) estimates above 90

/** Shannon estimate of the bits in a string, from its own character frequencies. */
function estimatedBits(s) {
  const counts = new Map();
  for (const c of s) counts.set(c, (counts.get(c) ?? 0) + 1);
  let perChar = 0;
  for (const n of counts.values()) {
    const p = n / s.length;
    perChar -= p * Math.log2(p);
  }
  return perChar * s.length;
}

/** True if the whole string is one short unit repeated ("abcabcabc..."). */
function isRepeatedUnit(s) {
  for (let unit = 1; unit <= s.length / 2; unit += 1) {
    let repeats = true;
    for (let i = unit; i < s.length && repeats; i += 1) repeats = s[i] === s[i % unit];
    if (repeats) return true;
  }
  return false;
}

// Review F4: extra rules where it matters (NODE_ENV=production or Vercel). Not applied in
// development or tests, so the vitest secret keeps working.
const WEAK_WORDS = ['secret', 'test', 'password', 'jwt', 'qwerty'];
// Letter runs: "secret", "Secret", "SECRET", camelCase parts ("mySecretKey" gives my, Secret, Key).
const LETTER_TOKEN = /[A-Z]?[a-z]+|[A-Z]+(?![a-z])/g;
const SHORT_WORD_TOKEN = 12; // letter run needed before a 3-4 letter word counts inside it
const RUN_LENGTH = 6;
const KEY_SEQUENCES = [
  'abcdefghijklmnopqrstuvwxyz',
  '01234567890',
  'qwertyuiop',
  'asdfghjkl',
  'zxcvbnm',
  '1qaz2wsx3edc4rfv5tgb6yhn7ujm8ik9ol0p' // keyboard column walk
];
const RUN_GRAMS = new Set(
  KEY_SEQUENCES.flatMap((seq) => [seq, [...seq].reverse().join('')]).flatMap((seq) =>
    Array.from({ length: Math.max(0, seq.length - RUN_LENGTH + 1) }, (_, i) => seq.slice(i, i + RUN_LENGTH))
  )
);

/**
 * True if a weak word is part of a long letter run, or is a whole word between separators or the
 * ends ("-jwt-", "test-"). Long run: any run for the 6+ letter words (secret, password, qwerty);
 * 12+ letters for jwt and test ("mysupersecretjwtkey..."). Short glued matches ("Vjwtgna") are
 * ignored on purpose: random base64 contains them by chance, and those secrets must keep passing.
 */
function hasWeakWord(s) {
  for (const m of s.matchAll(LETTER_TOKEN)) {
    const token = m[0].toLowerCase();
    const word = WEAK_WORDS.find((w) => token.includes(w));
    if (!word) continue;
    if (token.length >= Math.max(word.length >= 6 ? word.length : SHORT_WORD_TOKEN, word.length)) return true;
    const before = s[m.index - 1];
    const after = s[m.index + m[0].length];
    const edge = (c) => c === undefined || !/[A-Za-z0-9]/.test(c);
    if (token === word && edge(before) && edge(after)) return true;
  }
  return false;
}

/** True for 6 or more alphabet, digit or keyboard characters in a row (either direction) or 6 equal ones. */
function hasKeyboardRun(s) {
  const t = s.toLowerCase();
  if (/(.)\1{5}/.test(t)) return true;
  for (let i = 0; i + RUN_LENGTH <= t.length; i += 1) if (RUN_GRAMS.has(t.slice(i, i + RUN_LENGTH))) return true;
  return false;
}

/**
 * Reason the secret is unsafe, or null. `strict` (production or Vercel) adds the weak-word and
 * keyboard-run rules. Exported for tests.
 */
export function jwtSecretProblem(secret, { strict = false } = {}) {
  const s = typeof secret === 'string' ? secret : '';
  if (s.length < 32) return `JWT_SECRET must be at least 32 characters; ${JWT_SECRET_HINT}`;
  if (KNOWN_PLACEHOLDER_SECRETS.has(s.trim()) || PLACEHOLDER_WORDS.test(s)) {
    return `JWT_SECRET is a placeholder value; ${JWT_SECRET_HINT}`;
  }
  if (new Set(s).size < 8 || isRepeatedUnit(s) || estimatedBits(s) < MIN_SECRET_BITS) {
    return `JWT_SECRET is too predictable (repeated or too few different characters); ${JWT_SECRET_HINT}`;
  }
  if (strict && hasWeakWord(s)) {
    return `JWT_SECRET contains a guessable word (${WEAK_WORDS.join(', ')}), not allowed in production; ${JWT_SECRET_HINT}`;
  }
  if (strict && hasKeyboardRun(s)) {
    return `JWT_SECRET contains ${RUN_LENGTH} or more sequential or keyboard characters, not allowed in production; ${JWT_SECRET_HINT}`;
  }
  return null;
}

// Phase 8 A7/A9: explicit flags instead of NODE_ENV-dependent security behaviour.
const flag = z.preprocess(
  (v) => (typeof v === 'string' ? ['true', '1', 'yes', 'on'].includes(v.trim().toLowerCase()) : v === true),
  z.boolean()
);
// Express 'trust proxy': false, or the number of proxy hops in front of the app (Vercel: 1).
const trustProxy = z
  .string()
  .trim()
  .optional()
  .transform((v, ctx) => {
    if (v === undefined || v === '') return undefined; // decided in buildEnv (Vercel: 1, else false)
    if (['false', '0', 'off', 'no'].includes(v.toLowerCase())) return false;
    if (/^([1-9]|10)$/.test(v)) return Number(v);
    ctx.addIssue({ code: 'custom', message: 'TRUST_PROXY must be false or a proxy hop count from 1 to 10' });
    return z.NEVER;
  });

const envSchema = z.object({
  ...tiBudgetShape,
  // Phase 8 A1: a `processing` investigation older than this is marked failed/timeout. Minimum 2
  // (review F3), safely above the pipeline's 60-second limit.
  PROCESSING_STALE_MINUTES: z.coerce.number().int().min(2).max(1440).default(PROCESSING_STALE_MINUTES_DEFAULT),
  NODE_ENV: z.enum(['development', 'test', 'production']).default('development'),
  PORT: z.coerce.number().int().min(1).max(65535).default(5000),
  MONGODB_URI: z.string().trim().min(1, 'MONGODB_URI is required'),
  JWT_SECRET: z.string().superRefine((v, ctx) => {
    const problem = jwtSecretProblem(v);
    if (problem) ctx.addIssue({ code: 'custom', message: problem });
  }),
  JWT_EXPIRES_IN: z.string().trim().default('2h'),
  CORS_ORIGIN: z.string().trim().default('http://localhost:5173'),
  FRONTEND_URL: z.string().trim().default('http://localhost:5173'),
  MAX_EML_BYTES: z.coerce.number().int().min(1024).max(5 * 1024 * 1024).default(5 * 1024 * 1024),
  GEMINI_API_KEY: optionalString,
  GEMINI_MODEL: z.string().trim().default('gemini-3.8-flash'),
  VT_API_KEY: optionalString,
  URLHAUS_API_KEY: optionalString,
  ABUSEIPDB_API_KEY: optionalString,
  GOOGLE_CLIENT_ID: optionalString,
  GOOGLE_CLIENT_SECRET: optionalString,
  GOOGLE_REDIRECT_URI: optionalString,
  // Phase 8 A7 (D-02): stack traces in 5xx bodies only with this explicit opt-in, never on Vercel or in production.
  DEBUG_ERRORS: flag.default(false),
  VERCEL: optionalString, // set by Vercel on every deployment
  // Phase 8 A9 (D-04): unset = 1 hop on Vercel, otherwise false (X-Forwarded-For is ignored).
  // On Vercel, false is ignored with a warning (review F5).
  TRUST_PROXY: trustProxy,
  // Phase 8 A7 (D-02): rate-limit counters live in MongoDB (shared by all instances). 'memory' is a
  // local/test opt-out and is ignored on Vercel and in production (review F5).
  RATE_LIMIT_STORE: z.preprocess(
    (v) => (typeof v === 'string' ? v.trim().toLowerCase() || undefined : v),
    z.enum(['mongo', 'memory']).default('mongo')
  ),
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
  const isProduction = e.NODE_ENV === 'production';
  const onVercel = Boolean(e.VERCEL);
  const deployed = isProduction || onVercel;
  if (deployed) {
    const problem = jwtSecretProblem(e.JWT_SECRET, { strict: true });
    if (problem) throw new Error(`Invalid environment configuration: JWT_SECRET: ${problem}`);
  }
  // Review F5: on Vercel, TRUST_PROXY=false would put every client behind one IP bucket, so it is
  // ignored there (1 hop is used) and a warning is logged.
  let trustProxySetting = e.TRUST_PROXY ?? (onVercel ? 1 : false);
  if (onVercel && e.TRUST_PROXY === false) {
    trustProxySetting = 1;
    logger.warn('TRUST_PROXY=false is ignored on Vercel; trusting 1 proxy hop so clients keep separate rate limits');
  }
  return Object.freeze({
    ...e,
    isProduction,
    onVercel,
    exposeErrorStack: e.DEBUG_ERRORS && !deployed,
    trustProxy: trustProxySetting,
    // Review F5: RATE_LIMIT_STORE=memory is a local/test opt-out only; production and Vercel always use MongoDB.
    rateLimitStore: deployed ? 'mongo' : e.RATE_LIMIT_STORE,
    features: Object.freeze(features)
  });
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
