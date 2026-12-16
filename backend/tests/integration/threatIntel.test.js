import { describe, it, expect, beforeAll, afterAll, beforeEach, afterEach, vi } from 'vitest';
import express from 'express';
import request from 'supertest';
import { startDb, clearDb, stopDb } from '../helpers/db.js';
import { createApp } from '../../src/app.js';
import { User } from '../../src/models/User.js';
import { Investigation } from '../../src/models/Investigation.js';
import { ThreatIntelCache } from '../../src/models/ThreatIntelCache.js';
import { threatIntelRouter } from '../../src/routes/threatIntel.js';
import { errorHandler, notFoundHandler } from '../../src/middleware/errorHandler.js';
import { resetDailyLimits } from '../../src/services/threat-intelligence/dailyQuota.js';
import { KEYS, happy, mockFetch, calledProviders, setKeys, resetAll, vtOk } from '../unit/ti/helpers.js';

// routes/index.js is Rex's file, so this mirrors app.js for the TI router only.
// Registration still goes through createApp(). fetch is always mocked.
function buildApp() {
  const app = express();
  app.use(express.json());
  app.use('/api/threat-intel', threatIntelRouter());
  app.use(notFoundHandler);
  app.use(errorHandler);
  return app;
}

let app;
const users = {};

async function register(email, displayName) {
  const res = await request(createApp()).post('/api/auth/register').send({ email, password: 'CorrectHorse42', displayName });
  const user = await User.findOne({ email }).lean();
  return { token: res.body.token, id: user._id };
}

const rec = (provider, indicator, indicatorType, verdict, checkedAt, extra = {}) => ({
  provider, indicator, indicatorType, status: 'ok', verdict, stats: {}, checkedAt: new Date(checkedAt), cached: false, ...extra
});

let seq = 0;
const investigation = (userId, threatIntel) =>
  Investigation.create({ userId, incidentId: `PHX-TEST-${String(++seq).padStart(4, '0')}`, source: 'paste', externalLookupConsent: true, threatIntel });

beforeAll(async () => {
  await startDb();
  await User.init();
  await ThreatIntelCache.init();
});
afterAll(stopDb);
beforeEach(async () => {
  await clearDb();
  users.a = await register('analyst-a@example.com', 'Analyst A');
  users.b = await register('analyst-b@example.com', 'Analyst B');
  app = buildApp(); // fresh rate-limit counters per test
});
afterEach(resetAll);

const as = (who) => ({ Authorization: `Bearer ${users[who].token}` });

describe('auth', () => {
  it('all three endpoints need a token', async () => {
    const fetchFn = mockFetch(happy);
    expect((await request(app).get('/api/threat-intel')).status).toBe(401);
    expect((await request(app).get('/api/threat-intel/status')).status).toBe(401);
    const res = await request(app).post('/api/threat-intel/lookup').send({ indicator: '8.8.8.8', indicatorType: 'ipv4' });
    expect(res.status).toBe(401);
    expect(res.body.error.code).toBe('UNAUTHORIZED');
    expect(fetchFn).not.toHaveBeenCalled();
  });
});

describe('GET /api/threat-intel/status', () => {
  it('reports configured flags and budgets, never key values', async () => {
    setKeys({ VT_API_KEY: KEYS.VT_API_KEY, ABUSEIPDB_API_KEY: KEYS.ABUSEIPDB_API_KEY });
    const res = await request(app).get('/api/threat-intel/status').set(as('a'));
    expect(res.status).toBe(200);
    expect(res.body).toEqual({
      providers: [
        { provider: 'virustotal', configured: true, recentRateLimited: false },
        { provider: 'urlhaus', configured: false, recentRateLimited: false },
        { provider: 'abuseipdb', configured: true, recentRateLimited: false }
      ],
      budgets: { virusTotalPerInvestigation: 4, urlhausPerInvestigation: 5, abuseIpdbPerInvestigation: 3 },
      cacheTtlHours: 6
    });
    for (const k of Object.values(KEYS)) expect(res.text).not.toContain(k);
  });
});

describe('POST /api/threat-intel/lookup', () => {
  const lookup = (body) => request(app).post('/api/threat-intel/lookup').set(as('a')).send(body);

  it('looks up a public IP with AbuseIPDB (mocked) and caches it', async () => {
    setKeys();
    const fetchFn = mockFetch(happy);
    const res = await lookup({ indicator: '8.8.8.8', indicatorType: 'ipv4' });
    expect(res.status).toBe(200);
    expect(res.body.results).toEqual([
      { provider: 'abuseipdb', indicator: '8.8.8.8', indicatorType: 'ipv4', status: 'ok', verdict: 'clean', stats: expect.any(Object), checkedAt: expect.any(String) }
    ]);
    expect(calledProviders(fetchFn)).toEqual(['abuseipdb']);

    const again = await lookup({ indicator: '8.8.8.8', indicatorType: 'ipv4' });
    expect(again.body.results[0]).toMatchObject({ status: 'ok', verdict: 'clean' });
    expect(fetchFn).toHaveBeenCalledTimes(1);
  });

  it("does not reveal another user's recent lookup (no cached flag, no old checkedAt)", async () => {
    setKeys();
    mockFetch(happy);
    await request(app).post('/api/threat-intel/lookup').set(as('b')).send({ indicator: '8.8.8.8', indicatorType: 'ipv4' });
    // Age the shared cache entry: B looked it up two hours ago.
    const old = new Date(Date.now() - 2 * 3600 * 1000);
    await ThreatIntelCache.updateMany({}, { $set: { checkedAt: old } });

    const before = Date.now();
    const hit = await lookup({ indicator: '8.8.8.8', indicatorType: 'ipv4' });
    const fresh = await lookup({ indicator: '1.1.1.1', indicatorType: 'ipv4' });
    for (const r of [hit.body.results[0], fresh.body.results[0]]) {
      expect(Object.keys(r).sort()).toEqual(['checkedAt', 'indicator', 'indicatorType', 'provider', 'stats', 'status', 'verdict']);
      expect(new Date(r.checkedAt).getTime()).toBeGreaterThanOrEqual(before - 1000);
    }
    expect(hit.text).not.toContain('cached');
  });

  it('sanitises URLs before sending them and answers per provider', async () => {
    setKeys();
    const fetchFn = mockFetch(happy);
    const res = await lookup({ indicator: 'https://phx-lure.top/login?session=s3cr3t&ref=mail#frag', indicatorType: 'url' });
    expect(res.status).toBe(200);
    expect(res.body.results.map((r) => [r.provider, r.indicator, r.status])).toEqual([
      ['virustotal', 'https://phx-lure.top/login?ref=mail', 'ok'],
      ['urlhaus', 'https://phx-lure.top/login?ref=mail', 'not_found']
    ]);
    expect(JSON.stringify(fetchFn.mock.calls.map(([u, init]) => [u, init.body]))).not.toContain('s3cr3t');
  });

  it('a reset link becomes a domain lookup', async () => {
    setKeys();
    mockFetch(happy);
    const res = await lookup({ indicator: 'https://phx-bank.top/reset-password?token=abc', indicatorType: 'url' });
    expect(res.status).toBe(200);
    expect(res.body.results).toEqual([expect.objectContaining({ provider: 'virustotal', indicator: 'phx-bank.top', indicatorType: 'domain' })]);
  });

  it('missing keys → unconfigured, no request', async () => {
    setKeys(null);
    const fetchFn = mockFetch(happy);
    const res = await lookup({ indicator: 'phx-lure.top', indicatorType: 'domain' });
    expect(res.status).toBe(200);
    expect(res.body.results).toEqual([expect.objectContaining({ provider: 'virustotal', status: 'unconfigured', verdict: 'unknown' })]);
    expect(fetchFn).not.toHaveBeenCalled();
  });

  it('provider failures are 200 with an unknown verdict, never clean', async () => {
    setKeys();
    mockFetch(() => { throw new TypeError('down'); });
    const res = await lookup({ indicator: 'phx-lure.top', indicatorType: 'domain' });
    expect(res.status).toBe(200);
    expect(res.body.results[0]).toMatchObject({ status: 'unavailable', verdict: 'unknown' });
  });

  it.each([
    ['10.1.2.3', 'ipv4', 'private_or_reserved_ip'],
    ['192.168.0.1', 'ipv4', 'private_or_reserved_ip'],
    ['127.0.0.1', 'ipv4', 'private_or_reserved_ip'],
    ['169.254.169.254', 'ipv4', 'private_or_reserved_ip'],
    ['192.0.2.10', 'ipv4', 'reserved_for_documentation'],
    ['http://10.0.0.1/admin', 'url', 'private_or_reserved_ip'],
    ['https://example.com/x', 'url', 'reserved_for_documentation'],
    ['http://0x7f.0.0.1/', 'url', 'non_canonical_ip_host'],
    ['phx.test', 'domain', 'reserved_for_documentation'],
    ['8.8.8.8', 'url', 'invalid_url']
  ])('rejects %s (%s) with 400 and no request', async (indicator, indicatorType, reason) => {
    setKeys();
    const fetchFn = mockFetch(happy);
    const res = await lookup({ indicator, indicatorType });
    expect(res.status).toBe(400);
    expect(res.body.error.code).toBe('VALIDATION_ERROR');
    expect(res.body.error.details).toEqual([{ path: 'body.indicator', message: reason }]);
    expect(fetchFn).not.toHaveBeenCalled();
  });

  it('rejects invalid bodies (strict schema)', async () => {
    setKeys();
    const fetchFn = mockFetch(happy);
    for (const body of [
      {},
      { indicator: '8.8.8.8' },
      { indicator: '8.8.8.8', indicatorType: 'email' },
      { indicator: '', indicatorType: 'ipv4' },
      { indicator: 'x'.repeat(2049), indicatorType: 'url' },
      { indicator: '8.8.8.8', indicatorType: 'ipv4', extra: 1 },
      { indicator: '8.8.8.8', indicatorType: 'ipv4', providers: [] },
      { indicator: '8.8.8.8', indicatorType: 'ipv4', providers: ['shodan'] },
      { indicator: '8.8.8.8', indicatorType: 'ipv4', providers: ['abuseipdb', 'abuseipdb'] }
    ]) {
      const res = await lookup(body);
      expect(res.status, JSON.stringify(body).slice(0, 80)).toBe(400);
    }
    const noProvider = await lookup({ indicator: '8.8.8.8', indicatorType: 'ipv4', providers: ['urlhaus'] });
    expect(noProvider.status).toBe(400);
    expect(noProvider.body.error.details[0].message).toBe('no_provider_for_indicator_type');
    expect(fetchFn).not.toHaveBeenCalled();
  });

  it('per-user daily cap: further provider calls become rate_limited, other users unaffected', async () => {
    vi.stubEnv('TI_USER_DAILY_PROVIDER_CALLS', '2');
    resetDailyLimits();
    setKeys();
    const fetchFn = mockFetch(happy);
    for (const ip of ['8.8.8.8', '8.8.4.4']) {
      expect((await lookup({ indicator: ip, indicatorType: 'ipv4' })).body.results[0].status).toBe('ok');
    }
    const capped = await lookup({ indicator: '1.1.1.1', indicatorType: 'ipv4' });
    expect(capped.status).toBe(200);
    expect(capped.body.results[0]).toMatchObject({ status: 'rate_limited', verdict: 'unknown', stats: { reason: 'user_daily_budget' } });
    // A cached indicator is still answered (no provider call needed).
    expect((await lookup({ indicator: '8.8.8.8', indicatorType: 'ipv4' })).body.results[0].status).toBe('ok');
    expect(fetchFn).toHaveBeenCalledTimes(2);
    const other = await request(app).post('/api/threat-intel/lookup').set(as('b')).send({ indicator: '1.1.1.1', indicatorType: 'ipv4' });
    expect(other.body.results[0].status).toBe('ok');
  });

  it('global daily provider budget is shared by all users and shows in status', async () => {
    vi.stubEnv('TI_DAILY_BUDGET_ABUSEIPDB', '1');
    resetDailyLimits();
    setKeys();
    const fetchFn = mockFetch(happy);
    expect((await lookup({ indicator: '8.8.8.8', indicatorType: 'ipv4' })).body.results[0].status).toBe('ok');
    const res = await request(app).post('/api/threat-intel/lookup').set(as('b')).send({ indicator: '1.1.1.1', indicatorType: 'ipv4' });
    expect(res.body.results[0]).toMatchObject({ provider: 'abuseipdb', status: 'rate_limited', verdict: 'unknown', stats: { reason: 'daily_budget' } });
    expect(fetchFn).toHaveBeenCalledTimes(1);
    const status = await request(app).get('/api/threat-intel/status').set(as('b'));
    expect(status.body.providers.find((p) => p.provider === 'abuseipdb').recentRateLimited).toBe(true);
  });

  it('never returns a key, even when the provider echoes it', async () => {
    setKeys();
    mockFetch(() => new Response(`bad ${Object.values(KEYS).join(' ')}`, { status: 401 }));
    const res = await lookup({ indicator: 'https://phx-lure.top/', indicatorType: 'url' });
    expect(res.status).toBe(200);
    for (const k of Object.values(KEYS)) expect(res.text).not.toContain(k);
  });
});

describe('GET /api/threat-intel', () => {
  beforeEach(async () => {
    const a1 = await investigation(users.a.id, [
      rec('virustotal', 'https://phx-lure.top/a', 'url', 'malicious', '2026-12-01T10:00:00Z'),
      rec('abuseipdb', '8.8.8.8', 'ipv4', 'clean', '2026-12-01T10:00:00Z')
    ]);
    const a2 = await investigation(users.a.id, [
      rec('virustotal', 'https://phx-lure.top/a', 'url', 'suspicious', '2026-12-02T10:00:00Z'),
      rec('urlhaus', 'https://phx-lure.top/a', 'url', 'malicious', '2026-12-02T10:00:00Z')
    ]);
    await investigation(users.a.id, []);
    await investigation(users.b.id, [rec('virustotal', 'phx-b-only.top', 'domain', 'malicious', '2026-12-03T10:00:00Z')]);
    users.a.investigations = [String(a1._id), String(a2._id)].sort();
  });

  const list = (who, query = {}) => request(app).get('/api/threat-intel').query(query).set(as(who));

  it("lists only the caller's indicators, newest check per provider/indicator", async () => {
    const res = await list('a');
    expect(res.status).toBe(200);
    expect(res.body).toMatchObject({ page: 1, limit: 20, total: 3 });
    expect(JSON.stringify(res.body)).not.toContain('phx-b-only.top');
    const vt = res.body.items.find((i) => i.provider === 'virustotal');
    expect(vt).toEqual({
      provider: 'virustotal',
      indicator: 'https://phx-lure.top/a',
      indicatorType: 'url',
      status: 'ok',
      verdict: 'suspicious',
      stats: {},
      checkedAt: '2026-12-02T10:00:00.000Z',
      investigationIds: users.a.investigations
    });

    const b = await list('b');
    expect(b.body.items.map((i) => i.indicator)).toEqual(['phx-b-only.top']);
  });

  it('filters by provider, verdict, indicatorType and q', async () => {
    expect((await list('a', { provider: 'abuseipdb' })).body.items.map((i) => i.indicator)).toEqual(['8.8.8.8']);
    // VirusTotal was malicious in an older check but is suspicious now: the filter uses the latest.
    expect((await list('a', { verdict: 'malicious' })).body.items.map((i) => i.provider)).toEqual(['urlhaus']);
    expect((await list('a', { verdict: 'suspicious' })).body.items.map((i) => i.provider)).toEqual(['virustotal']);
    expect((await list('a', { indicatorType: 'url' })).body.total).toBe(2);
    expect((await list('a', { q: 'PHX-LURE' })).body.total).toBe(2);
    expect((await list('a', { q: '.*' })).body.total).toBe(0); // regex characters are literal
  });

  it('paginates', async () => {
    const p1 = await list('a', { limit: 2, page: 1 });
    const p2 = await list('a', { limit: 2, page: 2 });
    expect(p1.body).toMatchObject({ page: 1, limit: 2, total: 3 });
    expect(p1.body.items).toHaveLength(2);
    expect(p2.body.items).toHaveLength(1);
    const all = [...p1.body.items, ...p2.body.items].map((i) => `${i.provider}|${i.indicator}`);
    expect(new Set(all).size).toBe(3);
  });

  it('rejects bad query parameters', async () => {
    for (const query of [{ page: 0 }, { limit: 101 }, { provider: 'shodan' }, { verdict: 'bad' }, { other: 1 }, { q: 'x'.repeat(201) }]) {
      expect((await list('a', query)).status, JSON.stringify(query)).toBe(400);
    }
  });

  it('a new user sees an empty list', async () => {
    const c = await register('analyst-c@example.com', 'Analyst C');
    const res = await request(app).get('/api/threat-intel').set({ Authorization: `Bearer ${c.token}` });
    expect(res.body).toEqual({ items: [], page: 1, limit: 20, total: 0 });
  });

  it('never makes a network call', async () => {
    const fetchFn = mockFetch(() => vtOk());
    await list('a');
    expect(fetchFn).not.toHaveBeenCalled();
  });
});
