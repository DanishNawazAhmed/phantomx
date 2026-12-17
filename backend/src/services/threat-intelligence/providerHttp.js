/**
 * Module E: shared HTTP helpers for the threat-intel providers.
 *
 * - Global fetch with AbortSignal.timeout (≤ 8 s per request), optionally
 *   combined with the caller's step deadline.
 * - Status mapping: 200 → parsed, 404 → not_found, 429 → rate_limited,
 *   timeout / network failure → unavailable, anything else → error.
 * - Verdict is forced to 'unknown' unless status is ok / not_found, so an
 *   error or timeout can never read as 'clean'.
 * - Never logs or returns API keys, request headers or raw error messages
 *   (an error message could echo a request detail).
 */
import mongoose from 'mongoose';
import { RateLimitHit } from '../../models/RateLimitHit.js';
import { logger } from '../../utils/logger.js';

export const PER_REQUEST_TIMEOUT_MS = 8000;

const VERDICTS = new Set(['malicious', 'suspicious', 'clean', 'unknown']);
// Phase 8 A5: "recently rate limited" is shared through MongoDB (one RateLimitHit
// document per provider, `tirl:<provider>`, expiring through the TTL index on
// resetAt), so every serverless instance reports the same value. The in-memory
// map is kept as a fallback for when MongoDB is not connected (scripts, unit tests).
const rateLimitedAt = new Map(); // provider -> last 429 time (this instance)
export const RECENT_RATE_LIMIT_MS = 15 * 60 * 1000;
const SHARED_QUERY_MAX_MS = 1000;
const sharedKey = (provider) => `tirl:${provider}`;
const dbReady = () => mongoose.connection.readyState === 1;

/** Build a TiRecord. Non-ok/not_found statuses always get verdict 'unknown'. */
export function makeRecord(provider, indicator, indicatorType, status, verdict = 'unknown', stats = {}) {
  const trusted = status === 'ok' || status === 'not_found';
  return {
    provider,
    indicator,
    indicatorType,
    status,
    verdict: trusted && VERDICTS.has(verdict) ? verdict : 'unknown',
    stats: stats && typeof stats === 'object' ? stats : {},
    checkedAt: new Date(),
    cached: false
  };
}

/** Non-200 HTTP status → TiRecord status. */
export function statusForHttp(code) {
  if (code === 404) return 'not_found';
  if (code === 429) return 'rate_limited';
  return 'error';
}

function isAbort(err) {
  return err?.name === 'TimeoutError' || err?.name === 'AbortError';
}

/**
 * Remember a provider 429 or an exhausted daily budget for RECENT_RATE_LIMIT_MS.
 * Never throws; the shared write is best effort. `provider` is always one of the
 * fixed provider names, never request input.
 */
export async function noteRateLimited(provider, now = Date.now()) {
  rateLimitedAt.set(provider, now);
  if (!dbReady()) return;
  try {
    await RateLimitHit.collection.updateOne(
      { _id: sharedKey(provider) },
      { $set: { hits: 1, resetAt: new Date(now + RECENT_RATE_LIMIT_MS) } },
      { upsert: true, maxTimeMS: SHARED_QUERY_MAX_MS }
    );
  } catch (err) {
    logger.warn('Could not record provider rate limit', { provider, name: err?.name });
  }
}

/** This instance only (synchronous). */
export function recentlyRateLimited(provider, now = Date.now()) {
  const t = rateLimitedAt.get(provider);
  return t !== undefined && now - t < RECENT_RATE_LIMIT_MS;
}

/**
 * Shared across instances: true when any instance saw a 429 or an exhausted
 * daily budget for `provider` in the last 15 minutes. Falls back to this
 * instance's memory when MongoDB is not connected or the read fails.
 */
export async function recentlyRateLimitedShared(provider, now = Date.now()) {
  if (recentlyRateLimited(provider, now)) return true;
  if (!dbReady()) return false;
  try {
    // resetAt is compared here because the TTL monitor deletes expired documents only about once a minute.
    const doc = await RateLimitHit.collection.findOne(
      { _id: sharedKey(provider), resetAt: { $gt: new Date(now) } },
      { projection: { _id: 1 }, maxTimeMS: SHARED_QUERY_MAX_MS }
    );
    return Boolean(doc);
  } catch {
    return false;
  }
}

/** Test helper. */
export function resetRateLimitMemory() {
  rateLimitedAt.clear();
}

/**
 * Call a provider endpoint.
 * Returns { ok: true, json } for HTTP 200 with a JSON body, otherwise
 * { ok: false, status, reason } with reason 'timeout' | 'network' |
 * 'invalid_response' | 'http_<code>'. Never throws.
 */
export async function callProvider({ provider, url, init = {}, signal, timeoutMs = PER_REQUEST_TIMEOUT_MS }) {
  const timeout = AbortSignal.timeout(Math.min(Math.max(1, timeoutMs), PER_REQUEST_TIMEOUT_MS));
  const sig = signal ? AbortSignal.any([signal, timeout]) : timeout;
  let res;
  try {
    res = await fetch(url, { ...init, signal: sig, redirect: 'error' });
  } catch (err) {
    const reason = isAbort(err) || sig.aborted ? 'timeout' : 'network';
    logger.warn('Threat intel request failed', { provider, status: 'unavailable', reason });
    return { ok: false, status: 'unavailable', reason };
  }

  if (res.status !== 200) {
    const status = statusForHttp(res.status);
    if (status === 'rate_limited') await noteRateLimited(provider);
    try { await res.body?.cancel(); } catch { /* ignore */ }
    if (status !== 'not_found') logger.warn('Threat intel request failed', { provider, status, reason: `http_${res.status}` });
    return { ok: false, status, reason: `http_${res.status}` };
  }

  try {
    return { ok: true, json: await res.json() };
  } catch (err) {
    if (isAbort(err) || sig.aborted) {
      logger.warn('Threat intel request failed', { provider, status: 'unavailable', reason: 'timeout' });
      return { ok: false, status: 'unavailable', reason: 'timeout' };
    }
    logger.warn('Threat intel request failed', { provider, status: 'error', reason: 'invalid_response' });
    return { ok: false, status: 'error', reason: 'invalid_response' };
  }
}

/** Record for a failed call (status already mapped). */
export function failureRecord(provider, indicator, indicatorType, failure) {
  return makeRecord(provider, indicator, indicatorType, failure.status, 'unknown',
    failure.status === 'not_found' ? {} : { reason: failure.reason });
}

/** Non-negative integer or 0. */
export function count(v) {
  const n = Number(v);
  return Number.isFinite(n) && n >= 0 ? Math.floor(n) : 0;
}
