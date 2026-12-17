import { createHmac } from 'node:crypto';
import { rateLimit, ipKeyGenerator } from 'express-rate-limit';
import { RateLimitHit } from '../models/RateLimitHit.js';
import { getEnv } from '../config/env.js';

/** express-rate-limit store backed by MongoDB, shared across serverless instances. */
export class MongoRateLimitStore {
  constructor(prefix) {
    this.prefix = `${prefix}:`;
    this.localKeys = false;
  }
  init(options) {
    this.windowMs = options.windowMs;
  }
  async increment(key) {
    const now = new Date();
    const freshReset = new Date(now.getTime() + this.windowMs);
    const live = { $gt: ['$resetAt', now] };
    const doc = await RateLimitHit.collection.findOneAndUpdate(
      { _id: this.prefix + key },
      [
        {
          $set: {
            hits: { $cond: [live, { $add: ['$hits', 1] }, 1] },
            resetAt: { $cond: [live, '$resetAt', freshReset] }
          }
        }
      ],
      { upsert: true, returnDocument: 'after' }
    );
    return { totalHits: doc.hits, resetTime: doc.resetAt };
  }
  async decrement(key) {
    await RateLimitHit.collection.updateOne({ _id: this.prefix + key }, { $inc: { hits: -1 } });
  }
  async resetKey(key) {
    await RateLimitHit.collection.deleteOne({ _id: this.prefix + key });
  }
}

const FIFTEEN_MIN = 15 * 60 * 1000;

/** Limits per 15-minute window (architecture-and-contracts.md §4.9). */
export const LIMITS = {
  auth: 10,
  preview: 30,
  investigate: 20,
  tiLookup: 20,
  assistant: 30,
  mailboxSync: 10,
  imapConnect: 10, // Phase 7: each attempt makes a real IMAP login
  gmailAuthUrl: 20, // Phase 7: each call stores an OAuth state
  general: 300
};

const keyFor = (req) => (req.user?.id ? `u:${req.user.id}` : `ip:${ipKeyGenerator(req.ip ?? '')}`);

/**
 * Phase 8 A9 (finding D-04) + review F1: failed logins allowed per 15 minutes,
 * per account from one client IP, and per account across all IPs (the ceiling).
 */
export const LOGIN_FAILURES_PER_ACCOUNT_IP = 10;
export const LOGIN_FAILURES_PER_ACCOUNT = 50;

const rateLimitedHandler = (_req, res) =>
  res.status(429).json({ error: { code: 'RATE_LIMITED', message: 'Too many requests, please try again later' } });

/**
 * Phase 8 A7 (D-02): the store follows the configuration, not NODE_ENV. MongoDB (shared by every
 * serverless instance) unless RATE_LIMIT_STORE=memory off Vercel; on Vercel it is always MongoDB.
 */
export function limiterStoreFor(prefix, env = getEnv()) {
  return env.rateLimitStore === 'mongo' ? new MongoRateLimitStore(prefix) : undefined;
}

export function makeLimiter(name, limit = LIMITS[name], windowMs = FIFTEEN_MIN) {
  return rateLimit({
    windowMs,
    limit,
    standardHeaders: 'draft-7',
    legacyHeaders: false,
    keyGenerator: keyFor,
    store: limiterStoreFor(`rl:${name}`),
    handler: rateLimitedHandler
  });
}

// The email is stored only as an HMAC whose key is derived from JWT_SECRET, so the counters do not
// reveal addresses and cannot be precomputed. No extra env var is needed.
let throttleKeyCache = { secret: undefined, key: undefined };
function throttleKey() {
  const secret = getEnv().JWT_SECRET;
  if (throttleKeyCache.secret !== secret) {
    throttleKeyCache = { secret, key: createHmac('sha256', secret).update('login-throttle').digest() };
  }
  return throttleKeyCache.key;
}

/** HMAC-SHA256 of the normalised login email. Exported for tests. */
export function loginEmailTag(email) {
  return createHmac('sha256', throttleKey()).update(String(email ?? '').trim().toLowerCase()).digest('hex');
}

const loginLimiter = (name, limit, windowMs, keyGenerator) =>
  rateLimit({
    windowMs,
    limit,
    standardHeaders: 'draft-7',
    legacyHeaders: false,
    skipSuccessfulRequests: true,
    keyGenerator,
    store: limiterStoreFor(`rl:${name}`),
    handler: rateLimitedHandler
  });

/**
 * Phase 8 A9 (D-04), review F1: per-account login throttle. Two limiters, both counting only failed
 * attempts (any 4xx/5xx; a successful login does not count):
 *  1. account + client IP: 10 failures per 15 minutes. One attacker IP cannot lock the real user
 *     out, because the user's own IP has its own counter.
 *  2. account across all IPs: 50 failures per 15 minutes, a ceiling against distributed guessing.
 * Unknown emails are counted the same way, so the 429 does not reveal whether an account exists.
 * Returns an array of middleware; mount after body validation.
 */
export function makeLoginAccountLimiter({
  perIp = LOGIN_FAILURES_PER_ACCOUNT_IP,
  ceiling = LOGIN_FAILURES_PER_ACCOUNT,
  windowMs = FIFTEEN_MIN
} = {}) {
  const tag = (req) => loginEmailTag(req.valid?.body?.email);
  return [
    loginLimiter('loginAccountIp', perIp, windowMs, (req) => `acct:${tag(req)}:${ipKeyGenerator(req.ip ?? '')}`),
    loginLimiter('loginAccount', ceiling, windowMs, (req) => `acct:${tag(req)}`)
  ];
}
