/**
 * Module E: shared daily provider budget (Alan, Phase 4 review finding 6).
 *
 * The free VirusTotal / AbuseIPDB / URLhaus keys have one daily quota for the
 * whole deployment, while the request limiters are per user. Without a global
 * cap a few accounts could spend that quota for everyone.
 *
 * - One counter per provider per UTC day, plus one per user per UTC day for
 *   on-demand lookups, stored in the RateLimitHit collection (shared by every
 *   Vercel instance; documents expire through its TTL index on resetAt).
 * - A unit is reserved right before each real provider request (cache hits are
 *   free). Reservation is atomic: the counter only moves while hits < limit.
 * - Denied → the caller records 'rate_limited' with reason 'daily_budget' or
 *   'user_daily_budget' (never 'clean'), so the investigation becomes partial.
 * - MongoDB not connected (local scripts, unit tests): no shared store, allowed.
 *   MongoDB error while connected: denied (fail closed, quota is protected).
 *
 * Limits come from the environment (non-secret numbers, see .env.example):
 *   TI_DAILY_BUDGET_VIRUSTOTAL (400), TI_DAILY_BUDGET_ABUSEIPDB (900),
 *   TI_DAILY_BUDGET_URLHAUS (5000), TI_USER_DAILY_PROVIDER_CALLS (100).
 */
import mongoose from 'mongoose';
import { z } from 'zod';
import { RateLimitHit } from '../../models/RateLimitHit.js';
import { logger } from '../../utils/logger.js';

export const DAILY_BUDGET_DEFAULTS = Object.freeze({ virustotal: 400, abuseipdb: 900, urlhaus: 5000 });
export const USER_DAILY_DEFAULT = 100;
export const DAILY_BUDGET_ENV = Object.freeze({
  virustotal: 'TI_DAILY_BUDGET_VIRUSTOTAL',
  abuseipdb: 'TI_DAILY_BUDGET_ABUSEIPDB',
  urlhaus: 'TI_DAILY_BUDGET_URLHAUS'
});
export const USER_DAILY_ENV = 'TI_USER_DAILY_PROVIDER_CALLS';

const QUERY_MAX_MS = 2000;
const TTL_GRACE_MS = 60 * 60 * 1000; // keep yesterday's counter one extra hour
const limitSchema = z.coerce.number().int().min(0).max(1_000_000);

let limitsCache;

function readLimit(name, fallback) {
  const raw = process.env[name];
  if (raw === undefined || String(raw).trim() === '') return fallback;
  const parsed = limitSchema.safeParse(String(raw).trim());
  if (parsed.success) return parsed.data;
  logger.warn('Invalid threat intel daily budget, using default', { name });
  return fallback;
}

/** { virustotal, abuseipdb, urlhaus, perUser }. 0 disables that provider's external calls. */
export function getDailyLimits() {
  if (!limitsCache) {
    limitsCache = Object.freeze({
      virustotal: readLimit(DAILY_BUDGET_ENV.virustotal, DAILY_BUDGET_DEFAULTS.virustotal),
      abuseipdb: readLimit(DAILY_BUDGET_ENV.abuseipdb, DAILY_BUDGET_DEFAULTS.abuseipdb),
      urlhaus: readLimit(DAILY_BUDGET_ENV.urlhaus, DAILY_BUDGET_DEFAULTS.urlhaus),
      perUser: readLimit(USER_DAILY_ENV, USER_DAILY_DEFAULT)
    });
  }
  return limitsCache;
}

/** Test helper: re-read limits from the environment. */
export function resetDailyLimits() {
  limitsCache = undefined;
}

/** UTC day key, e.g. 2026-12-16. */
export const utcDay = (now = new Date()) => now.toISOString().slice(0, 10);

function nextUtcMidnight(now) {
  return new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate() + 1));
}

const dbReady = () => mongoose.connection.readyState === 1;

/**
 * Atomically take one unit from counter `id` when it is below `limit`.
 * Raw driver call (like the rate-limit store): the filter is built here from
 * constants, never from request input.
 */
async function take(id, limit, now) {
  if (limit <= 0) return false;
  const coll = RateLimitHit.collection;
  const filter = { _id: id, hits: { $lt: limit } };
  try {
    await coll.findOneAndUpdate(
      filter,
      { $inc: { hits: 1 }, $setOnInsert: { resetAt: new Date(nextUtcMidnight(now).getTime() + TTL_GRACE_MS) } },
      { upsert: true, maxTimeMS: QUERY_MAX_MS }
    );
    return true;
  } catch (err) {
    if (err?.code !== 11000) throw err;
    // Duplicate key: the counter exists and is at the limit, or two first
    // requests raced. Retry once without upsert to tell them apart.
    const doc = await coll.findOneAndUpdate(filter, { $inc: { hits: 1 } }, { returnDocument: 'after', maxTimeMS: QUERY_MAX_MS });
    return Boolean(doc);
  }
}

async function give(id) {
  try {
    await RateLimitHit.collection.updateOne({ _id: id, hits: { $gt: 0 } }, { $inc: { hits: -1 } }, { maxTimeMS: QUERY_MAX_MS });
  } catch {
    /* best effort */
  }
}

/**
 * Reserve one provider request for today.
 * Returns null when allowed, or the denial reason 'user_daily_budget' | 'daily_budget'.
 * `userId` is given for on-demand lookups only.
 */
export async function reserveProviderCall(provider, { userId, now = new Date() } = {}) {
  if (!dbReady()) return null;
  const limits = getDailyLimits();
  const day = utcDay(now);
  const userKey = userId ? `tiu:${String(userId)}:${day}` : null;
  let userTaken = false;
  try {
    if (userKey) {
      if (!(await take(userKey, limits.perUser, now))) return 'user_daily_budget';
      userTaken = true;
    }
    if (!(await take(`tiq:${provider}:${day}`, limits[provider] ?? 0, now))) {
      if (userTaken) await give(userKey); // the user did not get a request out of it
      return 'daily_budget';
    }
    return null;
  } catch (err) {
    logger.warn('Threat intel daily budget check failed', { provider, name: err?.name });
    if (userTaken) await give(userKey);
    return 'daily_budget';
  }
}
