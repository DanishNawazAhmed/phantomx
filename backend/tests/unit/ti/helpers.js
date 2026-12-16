// Shared helpers for Module E tests. fetch is always stubbed: no real network.
// Indicators: TI skips documentation names/IPs (example.*, .test, TEST-NET) by
// design, so these tests use made-up "phx-" names under a real-looking TLD and
// well-known public resolver IPs. They only ever reach the mocked fetch.
import { vi } from 'vitest';
import { resetEnvCache } from '../../../src/config/env.js';
import { resetRateLimitMemory } from '../../../src/services/threat-intelligence/providerHttp.js';
import { resetDailyLimits } from '../../../src/services/threat-intelligence/dailyQuota.js';

export const KEYS = Object.freeze({
  VT_API_KEY: 'vt-key-SECRET-0001-do-not-leak',
  URLHAUS_API_KEY: 'urlhaus-key-SECRET-0002-do-not-leak',
  ABUSEIPDB_API_KEY: 'abuseipdb-key-SECRET-0003-do-not-leak'
});

/** Set (or clear with null) provider keys and re-read env. */
export function setKeys(keys = KEYS) {
  for (const name of Object.keys(KEYS)) vi.stubEnv(name, keys?.[name] ?? '');
  resetEnvCache();
}

export function resetAll() {
  vi.unstubAllGlobals();
  vi.unstubAllEnvs();
  vi.restoreAllMocks();
  resetEnvCache();
  resetRateLimitMemory();
  resetDailyLimits();
}

export const json = (body, status = 200) =>
  new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } });

export const vtOk = (stats = { malicious: 0, suspicious: 0, harmless: 70, undetected: 10 }) =>
  json({ data: { attributes: { last_analysis_stats: stats, whatever: 'x'.repeat(50) } } });
export const urlhausListed = () =>
  json({ query_status: 'ok', url_status: 'online', threat: 'malware_download', tags: ['elf', 'mozi'] });
export const urlhausNoResults = () => json({ query_status: 'no_results' });
export const abuseOk = (score = 0, totalReports = 0) =>
  json({ data: { ipAddress: '8.8.8.8', abuseConfidenceScore: score, totalReports, countryCode: 'US', isp: 'x' } });

/** Fetch that never answers until the request signal aborts (simulates a hung provider). */
export const hang = (_url, init) =>
  new Promise((_resolve, reject) => {
    const sig = init?.signal;
    if (sig?.aborted) return reject(sig.reason);
    sig?.addEventListener('abort', () => reject(sig.reason), { once: true });
  });

export function providerOf(url) {
  if (url.startsWith('https://www.virustotal.com/')) return 'virustotal';
  if (url.startsWith('https://urlhaus-api.abuse.ch/')) return 'urlhaus';
  if (url.startsWith('https://api.abuseipdb.com/')) return 'abuseipdb';
  return 'other';
}

/** Stub global fetch with a router: handler(url, init, provider) → Response | Promise. */
export function mockFetch(handler) {
  const fn = vi.fn(async (url, init) => handler(String(url), init, providerOf(String(url))));
  vi.stubGlobal('fetch', fn);
  return fn;
}

/** Default happy responses for every provider. */
export const happy = (_url, _init, provider) => {
  if (provider === 'virustotal') return vtOk();
  if (provider === 'urlhaus') return urlhausNoResults();
  if (provider === 'abuseipdb') return abuseOk(0, 0);
  throw new TypeError('unexpected host');
};

export const calledProviders = (fn) => fn.mock.calls.map(([url]) => providerOf(String(url)));
