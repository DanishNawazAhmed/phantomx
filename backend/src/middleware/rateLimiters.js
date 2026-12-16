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

export function makeLimiter(name, limit = LIMITS[name], windowMs = FIFTEEN_MIN) {
  const env = getEnv();
  return rateLimit({
    windowMs,
    limit,
    standardHeaders: 'draft-7',
    legacyHeaders: false,
    keyGenerator: keyFor,
    store: env.isProduction ? new MongoRateLimitStore(`rl:${name}`) : undefined,
    handler: (_req, res) =>
      res.status(429).json({ error: { code: 'RATE_LIMITED', message: 'Too many requests, please try again later' } })
  });
}
