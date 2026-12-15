import { describe, it, expect, beforeAll, afterAll, afterEach } from 'vitest';
import { startDb, clearDb, stopDb } from '../../helpers/db.js';
import { ThreatIntelCache } from '../../../src/models/ThreatIntelCache.js';
import { getCached, setCached } from '../../../src/services/threat-intelligence/cache.js';
import { runThreatIntel, lookupIndicator } from '../../../src/services/threat-intelligence/index.js';
import { makeRecord } from '../../../src/services/threat-intelligence/providerHttp.js';
import { json, happy, mockFetch, calledProviders, setKeys, resetAll, vtOk } from './helpers.js';

const input = {
  parsed: { from: { address: 'x@phx-sender.top' } },
  iocs: [
    { type: 'url', value: 'https://phx-lure.top/a', confidence: 'high' },
    { type: 'ipv4', value: '8.8.8.8', confidence: 'medium' }
  ],
  consent: true
};

describe('ti/cache (no database)', () => {
  afterEach(resetAll);
  it('is skipped when MongoDB is not connected', async () => {
    expect(await getCached('virustotal', 'domain', 'phx.top')).toBeNull();
    expect(await setCached(makeRecord('virustotal', 'phx.top', 'domain', 'ok', 'clean'))).toBe(false);
  });
});

describe('ti/cache (mongodb-memory-server)', () => {
  beforeAll(async () => {
    await startDb();
    await ThreatIntelCache.syncIndexes();
  });
  afterEach(async () => {
    resetAll();
    await clearDb();
  });
  afterAll(stopDb);

  it('has a 6 h TTL index on checkedAt and a unique provider/type/indicator index', async () => {
    const idx = await ThreatIntelCache.collection.indexes();
    expect(idx.find((i) => i.key.checkedAt === 1)).toMatchObject({ expireAfterSeconds: 21600 });
    expect(idx.find((i) => i.key.provider === 1 && i.key.indicatorType === 1 && i.key.indicator === 1)).toMatchObject({ unique: true });
  });

  it('miss → fetch and store; hit → no fetch, cached: true, budget not spent', async () => {
    setKeys();
    let fetchFn = mockFetch(happy);
    const first = await runThreatIntel(input);
    expect(fetchFn).toHaveBeenCalledTimes(4); // VT url + VT sender domain + URLhaus + AbuseIPDB
    expect(first.threatIntel.every((r) => r.cached === false)).toBe(true);
    expect(await ThreatIntelCache.countDocuments()).toBe(4);

    fetchFn = mockFetch(happy);
    const second = await runThreatIntel(input);
    expect(fetchFn).not.toHaveBeenCalled();
    expect(second.threatIntel).toHaveLength(4);
    expect(second.threatIntel.every((r) => r.cached === true)).toBe(true);
    expect(second.tiBudget).toMatchObject({ virusTotalUsed: 0, urlhausUsed: 0, abuseIpdbUsed: 0 });
    const vt = second.threatIntel.find((r) => r.provider === 'virustotal' && r.indicatorType === 'url');
    expect(vt).toMatchObject({ status: 'ok', verdict: 'clean', stats: { harmless: 70 } });
  });

  it('cache hits are free, so more than the budget can be returned', async () => {
    setKeys();
    const urls = Array.from({ length: 6 }, (_, i) => `https://phx-c${i}.top/x`);
    for (const u of urls) await setCached(makeRecord('urlhaus', u, 'url', 'not_found'));
    const fetchFn = mockFetch(happy);
    const { threatIntel } = await runThreatIntel({ iocs: urls.map((value) => ({ type: 'url', value, confidence: 'high' })), consent: true });
    expect(calledProviders(fetchFn).filter((p) => p === 'urlhaus')).toHaveLength(0);
    expect(threatIntel.filter((r) => r.provider === 'urlhaus' && r.cached)).toHaveLength(6);
  });

  it('never caches rate_limited, unavailable, error or unconfigured', async () => {
    setKeys();
    mockFetch((u, init, p) => (p === 'virustotal' ? json({}, 429) : p === 'urlhaus' ? json({}, 503) : Promise.reject(new TypeError('down'))));
    await runThreatIntel(input);
    expect(await ThreatIntelCache.countDocuments()).toBe(0);
    for (const s of ['rate_limited', 'unavailable', 'error', 'unconfigured']) {
      expect(await setCached(makeRecord('virustotal', 'phx.top', 'domain', s))).toBe(false);
    }
    expect(await ThreatIntelCache.countDocuments()).toBe(0);

    // The next run asks the provider again.
    const fetchFn = mockFetch(happy);
    await runThreatIntel(input);
    expect(fetchFn).toHaveBeenCalledTimes(4);
  });

  it('caches not_found and ignores entries older than 6 h', async () => {
    setKeys();
    mockFetch(() => json({}, 404));
    await lookupIndicator({ indicator: 'phx-gone.top', indicatorType: 'domain' });
    expect(await getCached('virustotal', 'domain', 'phx-gone.top')).toMatchObject({ status: 'not_found', verdict: 'unknown', cached: true });

    await ThreatIntelCache.updateOne({ indicator: 'phx-gone.top' }, { $set: { checkedAt: new Date(Date.now() - 6 * 3600 * 1000 - 1000) } });
    expect(await getCached('virustotal', 'domain', 'phx-gone.top')).toBeNull();
    const fetchFn = mockFetch(() => vtOk());
    const [r] = await lookupIndicator({ indicator: 'phx-gone.top', indicatorType: 'domain' });
    expect(fetchFn).toHaveBeenCalledTimes(1);
    expect(r).toMatchObject({ status: 'ok', cached: false });
    expect(await ThreatIntelCache.countDocuments({ indicator: 'phx-gone.top' })).toBe(1); // upsert, no duplicate
  });

  it('does not re-store records that came from the cache', async () => {
    const rec = { ...makeRecord('virustotal', 'phx.top', 'domain', 'ok', 'clean'), cached: true };
    expect(await setCached(rec)).toBe(false);
  });
});
