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
import { logger } from '../../utils/logger.js';

export const PER_REQUEST_TIMEOUT_MS = 8000;

const VERDICTS = new Set(['malicious', 'suspicious', 'clean', 'unknown']);
const rateLimitedAt = new Map(); // provider -> last 429 time (per instance)
export const RECENT_RATE_LIMIT_MS = 15 * 60 * 1000;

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

export function noteRateLimited(provider) {
  rateLimitedAt.set(provider, Date.now());
}

export function recentlyRateLimited(provider, now = Date.now()) {
  const t = rateLimitedAt.get(provider);
  return t !== undefined && now - t < RECENT_RATE_LIMIT_MS;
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
    if (status === 'rate_limited') noteRateLimited(provider);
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
