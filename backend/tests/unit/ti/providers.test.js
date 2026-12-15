import { describe, it, expect, afterEach } from 'vitest';
import { lookupVirusTotal, vtUrlId, vtVerdict } from '../../../src/services/threat-intelligence/virusTotal.js';
import { lookupUrlhaus } from '../../../src/services/threat-intelligence/urlhaus.js';
import { lookupAbuseIpdb, abuseVerdict } from '../../../src/services/threat-intelligence/abuseIpdb.js';
import { makeRecord, statusForHttp, recentlyRateLimited } from '../../../src/services/threat-intelligence/providerHttp.js';
import { KEYS, json, vtOk, urlhausListed, urlhausNoResults, abuseOk, hang, mockFetch, resetAll } from './helpers.js';

afterEach(resetAll);

const URL1 = 'https://phx-lure.top/verify';
const SHA = 'a'.repeat(64);

const providers = [
  { name: 'virustotal', lookup: lookupVirusTotal, key: KEYS.VT_API_KEY, indicator: URL1, indicatorType: 'url', ok: vtOk },
  { name: 'urlhaus', lookup: lookupUrlhaus, key: KEYS.URLHAUS_API_KEY, indicator: URL1, indicatorType: 'url', ok: urlhausListed },
  { name: 'abuseipdb', lookup: lookupAbuseIpdb, key: KEYS.ABUSEIPDB_API_KEY, indicator: '8.8.8.8', indicatorType: 'ipv4', ok: () => abuseOk(80, 12) }
];

const TI_KEYS = ['provider', 'indicator', 'indicatorType', 'status', 'verdict', 'stats', 'checkedAt', 'cached'].sort();

describe('ti/providerHttp', () => {
  it('maps HTTP status codes', () => {
    expect(statusForHttp(404)).toBe('not_found');
    expect(statusForHttp(429)).toBe('rate_limited');
    for (const c of [400, 401, 403, 422, 500, 502, 503]) expect(statusForHttp(c)).toBe('error');
  });

  it('never lets a non-ok status carry a verdict other than unknown', () => {
    for (const s of ['rate_limited', 'unavailable', 'unconfigured', 'error']) {
      for (const v of ['clean', 'malicious', 'suspicious']) expect(makeRecord('virustotal', 'x', 'url', s, v).verdict).toBe('unknown');
    }
    expect(makeRecord('virustotal', 'x', 'url', 'ok', 'clean').verdict).toBe('clean');
  });
});

for (const p of providers) {
  describe(`ti/${p.name} status mapping`, () => {
    const call = (extra = {}) => p.lookup({ indicator: p.indicator, indicatorType: p.indicatorType, apiKey: p.key, ...extra });

    it('200 → ok with the TiRecord shape and small stats', async () => {
      mockFetch(() => p.ok());
      const r = await call();
      expect(Object.keys(r).sort()).toEqual(TI_KEYS);
      expect(r).toMatchObject({ provider: p.name, indicator: p.indicator, indicatorType: p.indicatorType, status: 'ok', cached: false });
      expect(r.checkedAt).toBeInstanceOf(Date);
      expect(JSON.stringify(r.stats).length).toBeLessThan(300);
    });

    const mapping = [
      // URLhaus reports "not listed" only as 200 + no_results, so its 404 is an error.
      [404, p.name === 'urlhaus' ? 'error' : 'not_found'],
      [429, 'rate_limited'],
      [500, 'error'],
      [503, 'error'],
      [401, 'error'],
      [403, 'error'],
      [422, 'error']
    ];
    for (const [code, status] of mapping) {
      it(`HTTP ${code} → ${status}, verdict unknown`, async () => {
        mockFetch(() => json({ error: 'x' }, code));
        const r = await call();
        expect(r.status).toBe(status);
        expect(r.verdict).toBe('unknown');
        if (status === 'rate_limited') expect(recentlyRateLimited(p.name)).toBe(true);
      });
    }

    it('timeout → unavailable (never clean)', async () => {
      mockFetch(hang);
      const r = await call({ timeoutMs: 20 });
      expect(r).toMatchObject({ status: 'unavailable', verdict: 'unknown', stats: { reason: 'timeout' } });
    });

    it('caller step deadline aborts the request → unavailable', async () => {
      mockFetch(hang);
      const r = await call({ signal: AbortSignal.timeout(15) });
      expect(r.status).toBe('unavailable');
    });

    it('network failure → unavailable', async () => {
      mockFetch(() => { throw new TypeError('fetch failed'); });
      expect(await call()).toMatchObject({ status: 'unavailable', verdict: 'unknown', stats: { reason: 'network' } });
    });

    it('200 with a non-JSON or unexpected body → error', async () => {
      mockFetch(() => new Response('<html>oops</html>', { status: 200 }));
      expect(await call()).toMatchObject({ status: 'error', verdict: 'unknown' });
      mockFetch(() => json({ nothing: true }));
      expect(await call()).toMatchObject({ status: 'error', verdict: 'unknown' });
    });

    it('missing key → unconfigured with zero requests', async () => {
      const fetchFn = mockFetch(() => p.ok());
      for (const apiKey of [undefined, '']) {
        expect(await call({ apiKey })).toMatchObject({ status: 'unconfigured', verdict: 'unknown' });
      }
      expect(fetchFn).not.toHaveBeenCalled();
    });
  });
}

describe('ti/virustotal requests and verdicts', () => {
  it('builds unpadded base64url URL IDs and the three endpoints with x-apikey', async () => {
    expect(vtUrlId('http://phx.top/?a=1')).toBe(Buffer.from('http://phx.top/?a=1').toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, ''));
    expect(vtUrlId('https://a.top')).not.toMatch(/[=+/]/);
    const fetchFn = mockFetch(() => vtOk());
    await lookupVirusTotal({ indicator: URL1, indicatorType: 'url', apiKey: KEYS.VT_API_KEY });
    await lookupVirusTotal({ indicator: 'phx-lure.top', indicatorType: 'domain', apiKey: KEYS.VT_API_KEY });
    await lookupVirusTotal({ indicator: SHA, indicatorType: 'sha256', apiKey: KEYS.VT_API_KEY });
    const urls = fetchFn.mock.calls.map(([u]) => u);
    expect(urls).toEqual([
      `https://www.virustotal.com/api/v3/urls/${vtUrlId(URL1)}`,
      'https://www.virustotal.com/api/v3/domains/phx-lure.top',
      `https://www.virustotal.com/api/v3/files/${SHA}`
    ]);
    for (const [, init] of fetchFn.mock.calls) {
      expect(init.method).toBe('GET');
      expect(init.headers['x-apikey']).toBe(KEYS.VT_API_KEY);
      expect(init.signal).toBeInstanceOf(AbortSignal);
    }
  });

  it('does not support ipv4 (returns null, no request)', async () => {
    const fetchFn = mockFetch(() => vtOk());
    expect(await lookupVirusTotal({ indicator: '8.8.8.8', indicatorType: 'ipv4', apiKey: KEYS.VT_API_KEY })).toBeNull();
    expect(fetchFn).not.toHaveBeenCalled();
  });

  it('derives verdicts from last_analysis_stats', async () => {
    expect(vtVerdict({ malicious: 7, suspicious: 0, harmless: 1, undetected: 1 })).toBe('malicious');
    expect(vtVerdict({ malicious: 1, suspicious: 0, harmless: 60, undetected: 1 })).toBe('suspicious');
    expect(vtVerdict({ malicious: 0, suspicious: 2, harmless: 60, undetected: 1 })).toBe('suspicious');
    expect(vtVerdict({ malicious: 0, suspicious: 0, harmless: 60, undetected: 9 })).toBe('clean');
    expect(vtVerdict({ malicious: 0, suspicious: 0, harmless: 0, undetected: 0 })).toBe('unknown');
    mockFetch(() => vtOk({ malicious: '7', suspicious: -1, harmless: null, undetected: 3.9, extra: 1 }));
    const r = await lookupVirusTotal({ indicator: URL1, indicatorType: 'url', apiKey: KEYS.VT_API_KEY });
    expect(r.stats).toEqual({ malicious: 7, suspicious: 0, harmless: 0, undetected: 3 });
    expect(r.verdict).toBe('malicious');
  });
});

describe('ti/urlhaus requests and results', () => {
  it('POSTs a form body with Auth-Key', async () => {
    const fetchFn = mockFetch(() => urlhausListed());
    const r = await lookupUrlhaus({ indicator: URL1, indicatorType: 'url', apiKey: KEYS.URLHAUS_API_KEY });
    const [url, init] = fetchFn.mock.calls[0];
    expect(url).toBe('https://urlhaus-api.abuse.ch/v1/url/');
    expect(init.method).toBe('POST');
    expect(init.headers['Auth-Key']).toBe(KEYS.URLHAUS_API_KEY);
    expect(init.headers['Content-Type']).toBe('application/x-www-form-urlencoded');
    expect(init.body).toBe(`url=${encodeURIComponent(URL1)}`);
    expect(r).toMatchObject({ status: 'ok', verdict: 'malicious', stats: { urlStatus: 'online', threat: 'malware_download', tags: ['elf', 'mozi'] } });
  });

  it('maps query_status no_results → not_found and other values → error', async () => {
    mockFetch(() => urlhausNoResults());
    expect(await lookupUrlhaus({ indicator: URL1, indicatorType: 'url', apiKey: 'k' })).toMatchObject({ status: 'not_found', verdict: 'unknown' });
    for (const q of ['invalid_url', 'http_post_expected', undefined]) {
      mockFetch(() => json(q ? { query_status: q } : {}));
      expect(await lookupUrlhaus({ indicator: URL1, indicatorType: 'url', apiKey: 'k' })).toMatchObject({ status: 'error', verdict: 'unknown', stats: { reason: `query_status_${q ?? 'unknown'}` } });
    }
  });

  it('defaults absent tags to []', async () => {
    mockFetch(() => json({ query_status: 'ok', url_status: 'offline', threat: 'malware_download' }));
    expect(await lookupUrlhaus({ indicator: URL1, indicatorType: 'url', apiKey: 'k' })).toMatchObject({ status: 'ok', stats: { urlStatus: 'offline', tags: [] } });
  });

  it('only handles URLs', async () => {
    const fetchFn = mockFetch(() => urlhausListed());
    expect(await lookupUrlhaus({ indicator: 'phx.top', indicatorType: 'domain', apiKey: 'k' })).toBeNull();
    expect(fetchFn).not.toHaveBeenCalled();
  });
});

describe('ti/abuseipdb requests and results', () => {
  it('GETs /check with Key and Accept headers and maxAgeInDays=90', async () => {
    const fetchFn = mockFetch(() => abuseOk(55, 9));
    const r = await lookupAbuseIpdb({ indicator: '8.8.8.8', indicatorType: 'ipv4', apiKey: KEYS.ABUSEIPDB_API_KEY });
    const [url, init] = fetchFn.mock.calls[0];
    expect(url).toBe('https://api.abuseipdb.com/api/v2/check?ipAddress=8.8.8.8&maxAgeInDays=90');
    expect(init.headers).toEqual({ Key: KEYS.ABUSEIPDB_API_KEY, Accept: 'application/json' });
    expect(r).toMatchObject({ status: 'ok', verdict: 'suspicious', stats: { abuseConfidenceScore: 55, totalReports: 9, countryCode: 'US' } });
  });

  it('uses the scoring bands for verdicts', () => {
    expect([0, 24, 25, 49, 50, 74, 75, 100].map(abuseVerdict)).toEqual(['clean', 'clean', 'suspicious', 'suspicious', 'suspicious', 'suspicious', 'malicious', 'malicious']);
  });

  it('refuses private, reserved and non-canonical IPs without a request', async () => {
    const fetchFn = mockFetch(() => abuseOk(100, 1));
    for (const ip of ['10.0.0.1', '127.0.0.1', '192.168.1.20', '169.254.169.254', '100.64.0.1', '0.0.0.0', '255.255.255.255', ' 8.8.8.8', '127.1', 'phx.top']) {
      expect(await lookupAbuseIpdb({ indicator: ip, indicatorType: 'ipv4', apiKey: 'k' }), ip).toMatchObject({ status: 'error', verdict: 'unknown' });
    }
    expect(fetchFn).not.toHaveBeenCalled();
  });
});
