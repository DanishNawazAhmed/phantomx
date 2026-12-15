/**
 * Module E: AbuseIPDB API v2 (public IPv4 only).
 *   GET https://api.abuseipdb.com/api/v2/check?ipAddress={ip}&maxAgeInDays=90
 * Headers Key, Accept: application/json. 404 → not_found, 429 →
 * rate_limited, timeout → unavailable, other (401, 422 ...) → error.
 * stats = { abuseConfidenceScore, totalReports, countryCode }.
 * The caller must pass only public IPv4; this module re-checks and refuses
 * anything else without a request.
 */
import { isPublicIPv4, normalizeIPv4 } from '../ioc/ipFilters.js';
import { callProvider, count, failureRecord, makeRecord, PER_REQUEST_TIMEOUT_MS } from './providerHttp.js';

export const PROVIDER = 'abuseipdb';
export const ABUSEIPDB_ENDPOINT = 'https://api.abuseipdb.com/api/v2/check';
export const ABUSEIPDB_INDICATOR_TYPES = Object.freeze(['ipv4']);

/** Bands follow scoring-and-rules.md §3: 75+ malicious, 25-74 suspicious, 0-24 clean. */
export function abuseVerdict(score) {
  if (score >= 75) return 'malicious';
  if (score >= 25) return 'suspicious';
  return 'clean';
}

/** Look up one IPv4. Returns null for unsupported types; never throws. */
export async function lookupAbuseIpdb({ indicator, indicatorType, apiKey, signal, timeoutMs = PER_REQUEST_TIMEOUT_MS }) {
  if (indicatorType !== 'ipv4') return null;
  const ip = normalizeIPv4(indicator);
  if (!ip || ip !== indicator || !isPublicIPv4(ip)) {
    return makeRecord(PROVIDER, indicator, indicatorType, 'error', 'unknown', { reason: 'not_public_ipv4' });
  }
  if (!apiKey) return makeRecord(PROVIDER, ip, indicatorType, 'unconfigured');

  const r = await callProvider({
    provider: PROVIDER,
    url: `${ABUSEIPDB_ENDPOINT}?ipAddress=${encodeURIComponent(ip)}&maxAgeInDays=90`,
    init: { method: 'GET', headers: { Key: apiKey, Accept: 'application/json' } },
    signal,
    timeoutMs
  });
  if (!r.ok) return failureRecord(PROVIDER, ip, indicatorType, r);

  const d = r.json?.data;
  const score = Number(d?.abuseConfidenceScore);
  if (!d || typeof d !== 'object' || !Number.isFinite(score)) {
    return makeRecord(PROVIDER, ip, indicatorType, 'error', 'unknown', { reason: 'invalid_response' });
  }
  const clamped = Math.min(100, Math.max(0, Math.round(score)));
  const stats = {
    abuseConfidenceScore: clamped,
    totalReports: count(d.totalReports),
    countryCode: typeof d.countryCode === 'string' ? d.countryCode.slice(0, 2) : null
  };
  return makeRecord(PROVIDER, ip, indicatorType, 'ok', abuseVerdict(clamped), stats);
}

export default lookupAbuseIpdb;
