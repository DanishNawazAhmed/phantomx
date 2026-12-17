import { describe, it, expect, afterEach, vi } from 'vitest';
import { runThreatIntel, lookupIndicator, getProviderStatus, IndicatorRejectedError } from '../../../src/services/threat-intelligence/index.js';
import { resetEnvCache } from '../../../src/config/env.js';
import { KEYS, json, hang, happy, mockFetch, calledProviders, setKeys, resetAll, vtOk, urlhausListed, abuseOk } from './helpers.js';

afterEach(resetAll);

const input = (extra = {}) => ({
  parsed: { from: { address: 'billing@phx-sender.top' }, attachments: [] },
  auth: {},
  rules: [],
  iocs: [
    { type: 'url', value: 'https://phx-lure.top/login?session=abc&ref=mail', confidence: 'high' },
    { type: 'ipv4', value: '8.8.8.8', confidence: 'medium' }
  ],
  ...extra
});

describe('ti/runThreatIntel consent', () => {
  for (const consent of [false, undefined, null, 'true', 1]) {
    it(`consent=${String(consent)} makes zero fetch calls`, async () => {
      setKeys();
      const fetchFn = mockFetch(happy);
      const out = await runThreatIntel(input({ consent }));
      expect(fetchFn).not.toHaveBeenCalled();
      expect(out).toEqual({
        threatIntel: [],
        tiBudget: { virusTotalUsed: 0, urlhausUsed: 0, abuseIpdbUsed: 0, skipped: [{ indicator: '*', reason: 'no_consent' }] }
      });
    });
  }
});

describe('ti/runThreatIntel orchestration', () => {
  it('runs every provider and returns TiRecords with sanitised indicators', async () => {
    setKeys();
    const fetchFn = mockFetch((u, init, p) => (p === 'virustotal' ? vtOk({ malicious: 5, suspicious: 0, harmless: 1, undetected: 1 }) : p === 'urlhaus' ? urlhausListed() : abuseOk(90, 40)));
    const { threatIntel, tiBudget } = await runThreatIntel(input({ consent: true }));
    expect(new Set(calledProviders(fetchFn))).toEqual(new Set(['virustotal', 'urlhaus', 'abuseipdb']));
    const byKey = Object.fromEntries(threatIntel.map((r) => [`${r.provider}|${r.indicator}`, r]));
    expect(byKey['virustotal|https://phx-lure.top/login?ref=mail']).toMatchObject({ status: 'ok', verdict: 'malicious', cached: false });
    expect(byKey['virustotal|phx-sender.top']).toMatchObject({ indicatorType: 'domain', status: 'ok' });
    expect(byKey['urlhaus|https://phx-lure.top/login?ref=mail']).toMatchObject({ status: 'ok', verdict: 'malicious' });
    expect(byKey['abuseipdb|8.8.8.8']).toMatchObject({ status: 'ok', verdict: 'malicious', stats: { abuseConfidenceScore: 90 } });
    // The session value never leaves the box.
    expect(JSON.stringify(fetchFn.mock.calls)).not.toContain('session');
    expect(JSON.stringify(threatIntel)).not.toContain('abc');
    expect(tiBudget).toMatchObject({ virusTotalUsed: 2, urlhausUsed: 1, abuseIpdbUsed: 1 });
  });

  it('runs providers in parallel', async () => {
    setKeys();
    let inFlight = 0;
    let peak = 0;
    mockFetch(async (u, init, p) => {
      inFlight += 1;
      peak = Math.max(peak, inFlight);
      await new Promise((r) => setTimeout(r, 20));
      inFlight -= 1;
      return happy(u, init, p);
    });
    await runThreatIntel(input({ consent: true }));
    expect(peak).toBeGreaterThanOrEqual(3);
  });

  it('never throws and never returns clean when every provider fails', async () => {
    setKeys();
    mockFetch(() => { throw new Error('boom'); });
    const { threatIntel } = await runThreatIntel(input({ consent: true }));
    expect(threatIntel.length).toBeGreaterThan(0);
    for (const r of threatIntel) expect(r).toMatchObject({ status: 'unavailable', verdict: 'unknown' });
  });

  it('a hung provider is cut off by the step deadline; the others still answer', async () => {
    setKeys();
    mockFetch((u, init, p) => (p === 'urlhaus' ? hang(u, init) : happy(u, init, p)));
    const t0 = Date.now();
    const { threatIntel } = await runThreatIntel(input({ consent: true }), { stepTimeoutMs: 60, timeoutMs: 5000 });
    expect(Date.now() - t0).toBeLessThan(2000);
    expect(threatIntel.find((r) => r.provider === 'urlhaus')).toMatchObject({ status: 'unavailable', verdict: 'unknown' });
    expect(threatIntel.find((r) => r.provider === 'abuseipdb')).toMatchObject({ status: 'ok' });
  });

  it('VirusTotal goes one request at a time and stops at the first 429 (no retry)', async () => {
    setKeys();
    let vtInFlight = 0;
    let vtPeak = 0;
    const fetchFn = mockFetch(async (u, init, p) => {
      if (p !== 'virustotal') return happy(u, init, p);
      vtInFlight += 1;
      vtPeak = Math.max(vtPeak, vtInFlight);
      await new Promise((r) => setTimeout(r, 5));
      vtInFlight -= 1;
      const n = calledProviders(fetchFn).filter((x) => x === 'virustotal').length;
      return n === 2 ? json({ error: { code: 'QuotaExceededError' } }, 429) : vtOk();
    });
    const iocs = Array.from({ length: 4 }, (_, i) => ({ type: 'url', value: `https://phx-v${i}.top/`, confidence: 'high' }));
    const { threatIntel, tiBudget } = await runThreatIntel({ iocs, consent: true });
    expect(vtPeak).toBe(1);
    expect(calledProviders(fetchFn).filter((x) => x === 'virustotal')).toHaveLength(2);
    expect(tiBudget.virusTotalUsed).toBe(2);
    const vt = threatIntel.filter((r) => r.provider === 'virustotal');
    expect(vt.map((r) => r.status)).toEqual(['ok', 'rate_limited', 'rate_limited', 'rate_limited']);
    expect(vt.slice(2).every((r) => r.verdict === 'unknown' && r.stats.reason === 'skipped_after_429')).toBe(true);
    // Other providers are not affected.
    expect(threatIntel.filter((r) => r.provider === 'urlhaus').every((r) => r.status === 'not_found')).toBe(true);
  });

  it('mixes ok, not_found, rate_limited and error results per provider', async () => {
    setKeys();
    mockFetch((u, init, p) => (p === 'virustotal' ? json({}, 429) : p === 'urlhaus' ? json({ query_status: 'no_results' }) : json({}, 500)));
    const { threatIntel } = await runThreatIntel(input({ consent: true }));
    expect(threatIntel.filter((r) => r.provider === 'virustotal').every((r) => r.status === 'rate_limited' && r.verdict === 'unknown')).toBe(true);
    expect(threatIntel.find((r) => r.provider === 'urlhaus')).toMatchObject({ status: 'not_found', verdict: 'unknown' });
    expect(threatIntel.find((r) => r.provider === 'abuseipdb')).toMatchObject({ status: 'error', verdict: 'unknown' });
    expect((await getProviderStatus()).providers.find((p) => p.provider === 'virustotal').recentRateLimited).toBe(true);
  });
});

describe('ti/lookupIndicator', () => {
  it('rejects private, documentation and malformed indicators before any request', async () => {
    setKeys();
    const fetchFn = mockFetch(happy);
    const cases = [
      ['10.0.0.8', 'ipv4', 'private_or_reserved_ip'],
      ['198.51.100.2', 'ipv4', 'reserved_for_documentation'],
      ['http://127.0.0.1:3000/admin', 'url', 'private_or_reserved_ip'],
      ['https://intranet.corp/', 'url', 'non_public_host'],
      ['javascript:alert(1)', 'url', 'unsupported_scheme'],
      ['nope', 'sha256', 'invalid_sha256']
    ];
    for (const [indicator, indicatorType, reason] of cases) {
      const err = await lookupIndicator({ indicator, indicatorType }).catch((e) => e);
      expect(err, indicator).toBeInstanceOf(IndicatorRejectedError);
      expect(err.reason).toBe(reason);
    }
    await expect(lookupIndicator({ indicator: '8.8.8.8', indicatorType: 'ipv4', providers: ['virustotal'] })).rejects.toMatchObject({ reason: 'no_provider_for_indicator_type' });
    expect(fetchFn).not.toHaveBeenCalled();
  });

  it('looks up a URL with the selected providers only', async () => {
    setKeys();
    const fetchFn = mockFetch(happy);
    const res = await lookupIndicator({ indicator: 'https://phx-lure.top/a?token=t', indicatorType: 'url', providers: ['urlhaus'] });
    expect(calledProviders(fetchFn)).toEqual(['urlhaus']);
    expect(res).toEqual([expect.objectContaining({ provider: 'urlhaus', indicator: 'https://phx-lure.top/a', status: 'not_found' })]);
  });
});

describe('ti API keys never leak', () => {
  it('keys appear only in request headers, never in records, logs or errors', async () => {
    vi.stubEnv('NODE_ENV', 'development'); // logger prints warn/info outside tests
    setKeys();
    const out = [];
    vi.spyOn(console, 'log').mockImplementation((...a) => out.push(a.join(' ')));
    vi.spyOn(console, 'error').mockImplementation((...a) => out.push(a.join(' ')));
    vi.spyOn(console, 'warn').mockImplementation((...a) => out.push(a.join(' ')));

    const all = Object.values(KEYS);
    let n = 0;
    const fetchFn = mockFetch((u, init, p) => {
      n += 1;
      const echo = `bad key ${all.join(' ')}`;
      if (p === 'virustotal' && n % 2) throw new TypeError(`connect failed with ${echo}`);
      if (p === 'virustotal') return json({ error: { message: echo } }, 401);
      if (p === 'urlhaus') return new Response(`not json ${echo}`, { status: 200 });
      return json({ errors: [{ detail: echo }] }, 429);
    });
    const run = await runThreatIntel(input({ consent: true }));
    const single = await lookupIndicator({ indicator: 'phx-lure.top', indicatorType: 'domain' });
    const status = await getProviderStatus();

    expect(fetchFn).toHaveBeenCalled();
    // The headers do carry the keys (that is how providers authenticate) ...
    const headerValues = JSON.stringify(fetchFn.mock.calls.map(([, init]) => init.headers));
    expect(all.some((k) => headerValues.includes(k))).toBe(true);
    // ... but nothing we return or log does.
    const visible = JSON.stringify({ run, single, status }) + out.join('\n');
    expect(out.length).toBeGreaterThan(0);
    for (const k of all) {
      expect(visible).not.toContain(k);
      expect(visible).not.toContain(k.slice(0, 12));
    }
    expect(visible).not.toMatch(/bad key/);
    resetEnvCache();
  });

  it('status reports booleans only', async () => {
    setKeys({ VT_API_KEY: KEYS.VT_API_KEY });
    const status = await getProviderStatus();
    expect(status).toEqual({
      providers: [
        { provider: 'virustotal', configured: true, recentRateLimited: false },
        { provider: 'urlhaus', configured: false, recentRateLimited: false },
        { provider: 'abuseipdb', configured: false, recentRateLimited: false }
      ],
      budgets: { virusTotalPerInvestigation: 4, urlhausPerInvestigation: 5, abuseIpdbPerInvestigation: 3 },
      cacheTtlHours: 6
    });
  });
});
