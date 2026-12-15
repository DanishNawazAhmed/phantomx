/**
 * Module E: URLhaus API v1 (URLs only).
 *   POST https://urlhaus-api.abuse.ch/v1/url/  (form body url=...)
 * Header Auth-Key. query_status 'ok' → listed (malicious), 'no_results' →
 * not_found, anything else (invalid_url, http_post_expected, ...) → error.
 * HTTP 429 → rate_limited, timeout → unavailable, any other non-200
 * (including 404) → error. Auth-Key is mandatory since 2025-06-30.
 * stats = { urlStatus, threat, tags }.
 */
import { callProvider, failureRecord, makeRecord, PER_REQUEST_TIMEOUT_MS } from './providerHttp.js';

export const PROVIDER = 'urlhaus';
export const URLHAUS_ENDPOINT = 'https://urlhaus-api.abuse.ch/v1/url/';
export const URLHAUS_INDICATOR_TYPES = Object.freeze(['url']);

const shortText = (v, max = 64) => (typeof v === 'string' ? v.slice(0, max) : null);
const safeToken = (v) => String(v ?? 'unknown').toLowerCase().replace(/[^a-z0-9_]/g, '').slice(0, 40) || 'unknown';

/** Look up one URL. Returns null for unsupported types; never throws. */
export async function lookupUrlhaus({ indicator, indicatorType, apiKey, signal, timeoutMs = PER_REQUEST_TIMEOUT_MS }) {
  if (indicatorType !== 'url') return null;
  if (!apiKey) return makeRecord(PROVIDER, indicator, indicatorType, 'unconfigured');

  const r = await callProvider({
    provider: PROVIDER,
    url: URLHAUS_ENDPOINT,
    init: {
      method: 'POST',
      headers: {
        'Auth-Key': apiKey,
        'Content-Type': 'application/x-www-form-urlencoded',
        accept: 'application/json'
      },
      body: new URLSearchParams({ url: indicator }).toString()
    },
    signal,
    timeoutMs
  });
  // Not-listed is only ever HTTP 200 + query_status 'no_results'; an HTTP 404
  // is an unexpected response, so it is an error (and never cached).
  if (!r.ok) return failureRecord(PROVIDER, indicator, indicatorType, r.status === 'not_found' ? { status: 'error', reason: r.reason } : r);

  const q = r.json?.query_status;
  if (q === 'no_results') return makeRecord(PROVIDER, indicator, indicatorType, 'not_found');
  if (q !== 'ok') {
    return makeRecord(PROVIDER, indicator, indicatorType, 'error', 'unknown', { reason: `query_status_${safeToken(q)}` });
  }
  const tags = Array.isArray(r.json.tags) ? r.json.tags.filter((t) => typeof t === 'string').slice(0, 10).map((t) => t.slice(0, 40)) : [];
  const stats = { urlStatus: shortText(r.json.url_status), threat: shortText(r.json.threat), tags };
  // A URLhaus listing means the URL was reported for malware distribution.
  return makeRecord(PROVIDER, indicator, indicatorType, 'ok', 'malicious', stats);
}

export default lookupUrlhaus;
