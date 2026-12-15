/**
 * Module E: global threat-intel cache (MongoDB, TTL 6 h).
 * Only 'ok' and 'not_found' results are stored; rate_limited, unavailable,
 * unconfigured and error are never cached. When MongoDB is not connected the
 * cache is skipped (no buffering, no hang) and lookups go to the provider.
 */
import mongoose from 'mongoose';
import { ThreatIntelCache, TI_CACHE_TTL_SECONDS } from '../../models/ThreatIntelCache.js';
import { logger } from '../../utils/logger.js';

export const CACHE_TTL_SECONDS = TI_CACHE_TTL_SECONDS;
export const CACHEABLE_STATUSES = Object.freeze(['ok', 'not_found']);
const QUERY_MAX_MS = 2000;

const dbReady = () => mongoose.connection.readyState === 1;

/** Cached TiRecord (cached: true) or null. Never throws. */
export async function getCached(provider, indicatorType, indicator) {
  if (!dbReady()) return null;
  try {
    const doc = await ThreatIntelCache.findOne({
      provider,
      indicatorType,
      indicator,
      // sanitizeFilter is on (config/db.js): our own operators must be marked trusted.
      status: mongoose.trusted({ $in: [...CACHEABLE_STATUSES] }),
      checkedAt: mongoose.trusted({ $gt: new Date(Date.now() - CACHE_TTL_SECONDS * 1000) }) // TTL monitor runs only every ~60 s
    })
      .maxTimeMS(QUERY_MAX_MS)
      .lean();
    if (!doc) return null;
    return {
      provider: doc.provider,
      indicator: doc.indicator,
      indicatorType: doc.indicatorType,
      status: doc.status,
      verdict: doc.status === 'ok' ? doc.verdict : 'unknown',
      stats: doc.stats ?? {},
      checkedAt: doc.checkedAt,
      cached: true
    };
  } catch (err) {
    logger.warn('Threat intel cache read failed', { provider, name: err?.name });
    return null;
  }
}

/** Store a fresh ok/not_found record. Returns true when written. Never throws. */
export async function setCached(record) {
  if (!record || record.cached || !CACHEABLE_STATUSES.includes(record.status) || !dbReady()) return false;
  const { provider, indicatorType, indicator, status, verdict, stats, checkedAt } = record;
  try {
    await ThreatIntelCache.updateOne(
      { provider, indicatorType, indicator },
      { $set: { status, verdict, stats: stats ?? {}, checkedAt: checkedAt ?? new Date() } },
      { upsert: true }
    ).maxTimeMS(QUERY_MAX_MS);
    return true;
  } catch (err) {
    logger.warn('Threat intel cache write failed', { provider, name: err?.name });
    return false;
  }
}
