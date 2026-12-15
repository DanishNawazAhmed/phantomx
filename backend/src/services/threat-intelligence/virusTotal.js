/**
 * Module E: VirusTotal API v3 (url, domain, file hash).
 *   GET /api/v3/urls/{base64url(url) without padding}
 *   GET /api/v3/domains/{domain}
 *   GET /api/v3/files/{sha256}
 * Header x-apikey. 404 → not_found, 429 → rate_limited, timeout → unavailable.
 * stats = last_analysis_stats { malicious, suspicious, harmless, undetected }.
 */
import { callProvider, count, failureRecord, makeRecord, PER_REQUEST_TIMEOUT_MS } from './providerHttp.js';

export const PROVIDER = 'virustotal';
export const VT_BASE_URL = 'https://www.virustotal.com/api/v3';
export const VT_INDICATOR_TYPES = Object.freeze(['url', 'domain', 'sha256']);

/** VirusTotal URL identifier: unpadded base64url of the exact URL. */
export function vtUrlId(url) {
  return Buffer.from(String(url), 'utf8').toString('base64url').replace(/=+$/, '');
}

export function vtEndpoint(indicator, indicatorType) {
  if (indicatorType === 'url') return `${VT_BASE_URL}/urls/${vtUrlId(indicator)}`;
  if (indicatorType === 'domain') return `${VT_BASE_URL}/domains/${encodeURIComponent(indicator)}`;
  if (indicatorType === 'sha256') return `${VT_BASE_URL}/files/${encodeURIComponent(indicator)}`;
  return null;
}

/**
 * Verdict from last_analysis_stats: 2+ malicious engines → malicious;
 * 1 malicious or any suspicious → suspicious; otherwise clean when at least
 * one engine answered harmless/undetected; no analysis yet → unknown.
 * The scorer reads the counts (scoring-and-rules.md §3), not this verdict.
 */
export function vtVerdict(stats) {
  if (stats.malicious >= 2) return 'malicious';
  if (stats.malicious >= 1 || stats.suspicious >= 1) return 'suspicious';
  if (stats.harmless + stats.undetected > 0) return 'clean';
  return 'unknown';
}

/** Look up one indicator. Returns null for unsupported types; never throws. */
export async function lookupVirusTotal({ indicator, indicatorType, apiKey, signal, timeoutMs = PER_REQUEST_TIMEOUT_MS }) {
  const url = vtEndpoint(indicator, indicatorType);
  if (!url) return null;
  if (!apiKey) return makeRecord(PROVIDER, indicator, indicatorType, 'unconfigured');

  const r = await callProvider({
    provider: PROVIDER,
    url,
    init: { method: 'GET', headers: { 'x-apikey': apiKey, accept: 'application/json' } },
    signal,
    timeoutMs
  });
  if (!r.ok) return failureRecord(PROVIDER, indicator, indicatorType, r);

  const s = r.json?.data?.attributes?.last_analysis_stats;
  if (!s || typeof s !== 'object') {
    return makeRecord(PROVIDER, indicator, indicatorType, 'error', 'unknown', { reason: 'invalid_response' });
  }
  const stats = {
    malicious: count(s.malicious),
    suspicious: count(s.suspicious),
    harmless: count(s.harmless),
    undetected: count(s.undetected)
  };
  return makeRecord(PROVIDER, indicator, indicatorType, 'ok', vtVerdict(stats), stats);
}

export default lookupVirusTotal;
