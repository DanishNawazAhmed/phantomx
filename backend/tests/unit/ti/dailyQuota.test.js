import { describe, it, expect, beforeAll, afterAll, afterEach, vi } from 'vitest';
import { startDb, clearDb, stopDb } from '../../helpers/db.js';
import { RateLimitHit } from '../../../src/models/RateLimitHit.js';
import {
  DAILY_BUDGET_DEFAULTS,
  USER_DAILY_DEFAULT,
  getDailyLimits,
  reserveProviderCall,
  utcDay
} from '../../../src/services/threat-intelligence/dailyQuota.js';
import { runThreatIntel, getProviderStatus } from '../../../src/services/threat-intelligence/index.js';
import { happy, mockFetch, calledProviders, setKeys, resetAll } from './helpers.js';

// Every test stubs its limits before the first reservation; resetAll() clears
// the stubs and the cached limits.

describe('ti/dailyQuota limits', () => {
  afterEach(resetAll);

  it('defaults: VT 400, AbuseIPDB 900, URLhaus 5000, per user 100', () => {
    expect(getDailyLimits()).toEqual({ ...DAILY_BUDGET_DEFAULTS, perUser: USER_DAILY_DEFAULT });
    expect(DAILY_BUDGET_DEFAULTS).toEqual({ virustotal: 400, abuseipdb: 900, urlhaus: 5000 });
  });

  it('reads overrides from the environment and ignores invalid values', () => {
    vi.stubEnv('TI_DAILY_BUDGET_VIRUSTOTAL', '250');
    vi.stubEnv('TI_DAILY_BUDGET_ABUSEIPDB', '-5');
    vi.stubEnv('TI_DAILY_BUDGET_URLHAUS', 'lots');
    vi.stubEnv('TI_USER_DAILY_PROVIDER_CALLS', '0');
    expect(getDailyLimits()).toEqual({ virustotal: 250, abuseipdb: 900, urlhaus: 5000, perUser: 0 });
  });

  it('uses the UTC day as key', () => {
    expect(utcDay(new Date('2026-12-16T23:59:59.999Z'))).toBe('2026-12-16');
    expect(utcDay(new Date('2026-12-17T00:00:00.000Z'))).toBe('2026-12-17');
  });

  it('allows everything when MongoDB is not connected (no shared store)', async () => {
    vi.stubEnv('TI_DAILY_BUDGET_VIRUSTOTAL', '0');
    expect(await reserveProviderCall('virustotal', { userId: 'u1' })).toBeNull();
  });
});

describe('ti/dailyQuota (mongodb-memory-server)', () => {
  beforeAll(async () => {
    await startDb();
    await RateLimitHit.syncIndexes();
  });
  afterEach(async () => {
    resetAll();
    await clearDb();
  });
  afterAll(stopDb);

  it('is atomic: concurrent reservations never exceed the limit', async () => {
    vi.stubEnv('TI_DAILY_BUDGET_VIRUSTOTAL', '5');
    const out = await Promise.all(Array.from({ length: 25 }, () => reserveProviderCall('virustotal')));
    expect(out.filter((r) => r === null)).toHaveLength(5);
    expect(out.filter((r) => r === 'daily_budget')).toHaveLength(20);
    const doc = await RateLimitHit.collection.findOne({ _id: `tiq:virustotal:${utcDay()}` });
    expect(doc.hits).toBe(5);
  });

  it('counts per provider and starts again on the next UTC day', async () => {
    vi.stubEnv('TI_DAILY_BUDGET_ABUSEIPDB', '1');
    const day1 = new Date('2026-12-16T23:59:00Z');
    const day2 = new Date('2026-12-17T00:01:00Z');
    expect(await reserveProviderCall('abuseipdb', { now: day1 })).toBeNull();
    expect(await reserveProviderCall('abuseipdb', { now: day1 })).toBe('daily_budget');
    expect(await reserveProviderCall('urlhaus', { now: day1 })).toBeNull(); // other provider unaffected
    expect(await reserveProviderCall('abuseipdb', { now: day2 })).toBeNull();
  });

  it('counters expire through the TTL index (resetAt after the UTC day ends)', async () => {
    const now = new Date('2026-12-16T10:00:00Z');
    await reserveProviderCall('urlhaus', { now });
    const doc = await RateLimitHit.collection.findOne({ _id: 'tiq:urlhaus:2026-12-16' });
    expect(doc.resetAt.getTime()).toBeGreaterThan(new Date('2026-12-17T00:00:00Z').getTime());
    const idx = await RateLimitHit.collection.indexes();
    expect(idx.find((i) => i.key.resetAt === 1)).toMatchObject({ expireAfterSeconds: 0 });
  });

  it('per-user cap applies before the global one and refunds the user on a global denial', async () => {
    vi.stubEnv('TI_USER_DAILY_PROVIDER_CALLS', '2');
    vi.stubEnv('TI_DAILY_BUDGET_VIRUSTOTAL', '1');
    expect(await reserveProviderCall('virustotal', { userId: 'u1' })).toBeNull();
    expect(await reserveProviderCall('virustotal', { userId: 'u1' })).toBe('daily_budget');
    // The global denial did not use up the user's second unit.
    expect(await reserveProviderCall('urlhaus', { userId: 'u1' })).toBeNull();
    expect(await reserveProviderCall('urlhaus', { userId: 'u1' })).toBe('user_daily_budget');
    expect(await reserveProviderCall('urlhaus', { userId: 'u2' })).toBeNull();
  });

  it('a limit of 0 sends no request at all', async () => {
    vi.stubEnv('TI_DAILY_BUDGET_URLHAUS', '0');
    expect(await reserveProviderCall('urlhaus')).toBe('daily_budget');
  });

  it('fails closed when the counter cannot be read', async () => {
    vi.spyOn(RateLimitHit.collection, 'findOneAndUpdate').mockRejectedValue(Object.assign(new Error('x'), { name: 'MongoServerError' }));
    expect(await reserveProviderCall('virustotal')).toBe('daily_budget');
  });

  it('runThreatIntel: an exhausted budget sends no request, records rate_limited and is never clean', async () => {
    vi.stubEnv('TI_DAILY_BUDGET_VIRUSTOTAL', '1');
    setKeys();
    const fetchFn = mockFetch(happy);
    const iocs = Array.from({ length: 3 }, (_, i) => ({ type: 'url', value: `https://phx-q${i}.top/`, confidence: 'high' }));
    const { threatIntel, tiBudget } = await runThreatIntel({ iocs, consent: true });

    expect(calledProviders(fetchFn).filter((p) => p === 'virustotal')).toHaveLength(1);
    const vt = threatIntel.filter((r) => r.provider === 'virustotal');
    expect(vt.map((r) => r.status)).toEqual(['ok', 'rate_limited', 'rate_limited']);
    expect(vt.slice(1).every((r) => r.verdict === 'unknown' && r.stats.reason === 'daily_budget')).toBe(true);
    expect(tiBudget.virusTotalUsed).toBe(1);
    expect(tiBudget.skipped).toContainEqual({ indicator: 'https://phx-q1.top/', reason: 'daily_budget_virustotal' });
    // URLhaus has its own budget and still answers.
    expect(threatIntel.filter((r) => r.provider === 'urlhaus').every((r) => r.status === 'not_found')).toBe(true);
    expect((await getProviderStatus()).providers.find((p) => p.provider === 'virustotal').recentRateLimited).toBe(true);
  });

  it('runThreatIntel: cache hits do not use the daily budget', async () => {
    vi.stubEnv('TI_DAILY_BUDGET_ABUSEIPDB', '1');
    setKeys();
    const fetchFn = mockFetch(happy);
    const input = { iocs: [{ type: 'ipv4', value: '8.8.8.8', confidence: 'medium' }], consent: true };
    await runThreatIntel(input);
    const again = await runThreatIntel(input);
    expect(again.threatIntel[0]).toMatchObject({ provider: 'abuseipdb', status: 'ok', cached: true });
    expect(calledProviders(fetchFn)).toEqual(['abuseipdb']);
  });
});
