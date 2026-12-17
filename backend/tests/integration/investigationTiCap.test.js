import { describe, it, expect, beforeAll, afterAll, beforeEach, afterEach, vi } from 'vitest';
import request from 'supertest';
import { startDb, clearDb, stopDb } from '../helpers/db.js';
import { createApp } from '../../src/app.js';
import { User } from '../../src/models/User.js';
import { RateLimitHit } from '../../src/models/RateLimitHit.js';
import { ThreatIntelCache } from '../../src/models/ThreatIntelCache.js';
import { utcDay } from '../../src/services/threat-intelligence/dailyQuota.js';
import { runInvestigation } from '../../src/services/pipeline/runInvestigation.js';
import { happy, mockFetch, setKeys, resetAll } from '../unit/ti/helpers.js';

// Phase 8 A4: investigation lookups count against the same per-user daily cap as manual lookups.
// fetch is always mocked (no network). Made-up "phx-" hosts under a real-looking TLD, because TI
// skips documentation names by design.
let app;
const users = {};

async function register(email) {
  const res = await request(createApp()).post('/api/auth/register').send({ email, password: 'CorrectHorse42', displayName: 'Analyst' });
  const user = await User.findOne({ email }).lean();
  return { token: res.body.token, id: String(user._id) };
}

const RAW = [
  'From: "Billing" <billing@phx-sender.top>',
  'To: analyst@example.test',
  'Subject: Your invoice is overdue',
  'Date: Thu, 17 Dec 2026 09:00:00 +0000',
  'Message-ID: <phase8-a4@phx-sender.top>',
  'Content-Type: text/plain; charset=utf-8',
  '',
  'Please review https://phx-lure1.top/pay and https://phx-lure2.top/login and https://phx-lure3.top/verify today.',
  ''
].join('\r\n');

const as = (who) => ({ Authorization: `Bearer ${users[who].token}` });
const investigate = (who) => request(app).post('/api/investigations').set(as(who)).send({ rawEmail: RAW, externalLookupConsent: true });

beforeAll(async () => {
  await startDb();
  await User.init();
  await ThreatIntelCache.init();
});
afterAll(stopDb);
beforeEach(async () => {
  await clearDb();
  users.a = await register('ti-cap-a@example.test');
  users.b = await register('ti-cap-b@example.test');
  app = createApp();
});
afterEach(resetAll);

describe('per-user daily TI cap for investigations (A4)', () => {
  it('investigation lookups take from the owner’s daily counter', async () => {
    setKeys();
    const fetchFn = mockFetch(happy);
    const res = await investigate('a');
    expect(res.status).toBe(201);
    const calls = fetchFn.mock.calls.length;
    expect(calls).toBeGreaterThan(0);
    const counter = await RateLimitHit.collection.findOne({ _id: `tiu:${users.a.id}:${utcDay()}` });
    expect(counter?.hits).toBe(calls);
  });

  it('over the cap: TI is skipped as rate_limited/user_daily_budget, never clean, and the investigation completes as partial', async () => {
    vi.stubEnv('TI_USER_DAILY_PROVIDER_CALLS', '1');
    setKeys();
    const fetchFn = mockFetch(happy);
    const res = await investigate('a');
    expect(res.status).toBe(201);
    const inv = res.body.investigation;
    expect(fetchFn).toHaveBeenCalledTimes(1);
    const capped = inv.threatIntel.filter((r) => r.status === 'rate_limited');
    expect(capped.length).toBeGreaterThan(0);
    expect(capped.every((r) => r.verdict === 'unknown' && r.stats.reason === 'user_daily_budget')).toBe(true);
    expect(inv.tiBudget.skipped.some((s) => s.reason.startsWith('user_daily_budget_'))).toBe(true);
    expect(inv.status).toBe('partial');
    expect(typeof inv.riskScore).toBe('number');
  });

  it('the counter is shared with manual lookups, and other users are unaffected', async () => {
    vi.stubEnv('TI_USER_DAILY_PROVIDER_CALLS', '1');
    setKeys();
    const fetchFn = mockFetch(happy);
    const first = await request(app).post('/api/threat-intel/lookup').set(as('a')).send({ indicator: '8.8.8.8', indicatorType: 'ipv4' });
    expect(first.body.results[0].status).toBe('ok');
    expect(fetchFn).toHaveBeenCalledTimes(1);

    const capped = await investigate('a');
    expect(capped.status).toBe(201);
    expect(fetchFn).toHaveBeenCalledTimes(1); // nothing left for user a today
    expect(capped.body.investigation.threatIntel.every((r) => r.status === 'rate_limited' && r.stats.reason === 'user_daily_budget')).toBe(true);

    const other = await investigate('b');
    expect(other.body.investigation.threatIntel.some((r) => r.status === 'ok')).toBe(true);
  });

  it('without consent nothing is counted and no request is sent', async () => {
    vi.stubEnv('TI_USER_DAILY_PROVIDER_CALLS', '1');
    setKeys();
    const fetchFn = mockFetch(happy);
    const res = await request(app).post('/api/investigations').set(as('a')).send({ rawEmail: RAW, externalLookupConsent: false });
    expect(res.status).toBe(201);
    expect(fetchFn).not.toHaveBeenCalled();
    expect(await RateLimitHit.collection.countDocuments({ _id: { $regex: '^tiu:' } })).toBe(0);
  });
});

describe('runInvestigation passes the owner to threat intel (A4)', () => {
  it('forwards userId as a string, and omits it when not given', async () => {
    const seen = [];
    const runThreatIntel = async (args) => {
      seen.push(args.userId);
      return { threatIntel: [], tiBudget: { virusTotalUsed: 0, urlhausUsed: 0, abuseIpdbUsed: 0, skipped: [] } };
    };
    const deps = { runThreatIntel, mapMitre: () => [], analyzeEmail: async () => ({ status: 'unconfigured' }) };
    await runInvestigation({ input: RAW, consent: true, source: 'paste', userId: users.a.id }, deps);
    await runInvestigation({ input: RAW, consent: true, source: 'paste' }, deps);
    expect(seen).toEqual([users.a.id, undefined]);
  });
});
