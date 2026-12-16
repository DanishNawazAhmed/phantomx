// Phase 6 security regression tests (P6-1): the TI cache is shared by every user, so a cached
// record's original checkedAt is ANOTHER user's lookup time. No user-facing output may show it.
// Synthetic data only. fetch is mocked: no real network.
import { describe, it, expect, beforeAll, afterAll, beforeEach, afterEach } from 'vitest';
import express from 'express';
import request from 'supertest';
import { startDb, clearDb, stopDb } from '../helpers/db.js';
import { User } from '../../src/models/User.js';
import { Investigation } from '../../src/models/Investigation.js';
import { ThreatIntelCache } from '../../src/models/ThreatIntelCache.js';
import { signToken } from '../../src/middleware/requireAuth.js';
import { apiRouter } from '../../src/routes/index.js';
import { errorHandler, notFoundHandler } from '../../src/middleware/errorHandler.js';
import { runThreatIntel } from '../../src/services/threat-intelligence/index.js';
import { setCached } from '../../src/services/threat-intelligence/cache.js';
import { makeRecord } from '../../src/services/threat-intelligence/providerHttp.js';
import { buildReport } from '../../src/services/reports/buildReport.js';
import { happy, mockFetch, setKeys, resetAll } from '../unit/ti/helpers.js';

function buildApp() {
  const app = express();
  app.use(express.json());
  app.use('/api', apiRouter());
  app.use(notFoundHandler);
  app.use(errorHandler);
  return app;
}

const OTHER_USER_TIME = new Date(Date.now() - 2 * 3600 * 1000); // another analyst looked it up 2 h ago
const INV_CREATED = new Date(Date.now() - 60 * 1000);

let app;
let n = 0;
beforeAll(async () => {
  await startDb();
  await Promise.all([User.init(), Investigation.init(), ThreatIntelCache.syncIndexes()]);
});
afterAll(stopDb);
beforeEach(async () => {
  await clearDb();
  app = buildApp();
});
afterEach(resetAll);

async function makeUser(email) {
  const user = await User.create({ email, passwordHash: 'not-a-real-hash', displayName: 'Analyst' });
  return { user, token: signToken(user._id) };
}

// A record stored before the fix: cached:true with the other user's checkedAt.
const legacyCached = () => ({
  provider: 'urlhaus', indicator: 'https://phx-shared.top/x', indicatorType: 'url', status: 'ok', verdict: 'malicious',
  stats: {}, checkedAt: OTHER_USER_TIME, cached: true
});

async function seedLegacy(userId) {
  n += 1;
  const inv = await Investigation.create({
    userId, incidentId: `PHX-20261216-P6${String(n).padStart(4, '0')}`, source: 'paste', externalLookupConsent: true,
    threatIntel: [legacyCached()]
  });
  await Investigation.collection.updateOne({ _id: inv._id }, { $set: { createdAt: INV_CREATED } });
  return Investigation.findById(inv._id).lean();
}

const leaks = (iso) => iso && Math.abs(new Date(iso).getTime() - OTHER_USER_TIME.getTime()) < 1000;

describe('P6-1 shared TI cache does not reveal another user\'s lookup time', () => {
  it('a cache hit stored on a new investigation carries the time this run got the answer', async () => {
    setKeys();
    const rec = makeRecord('urlhaus', 'https://phx-shared.top/x', 'url', 'ok', 'malicious');
    await setCached(rec);
    await ThreatIntelCache.updateMany({}, { $set: { checkedAt: OTHER_USER_TIME } });

    const fetchFn = mockFetch(happy);
    const before = Date.now();
    const { threatIntel } = await runThreatIntel({ iocs: [{ type: 'url', value: 'https://phx-shared.top/x', confidence: 'high' }], consent: true });
    const hit = threatIntel.find((r) => r.provider === 'urlhaus');
    expect(hit.cached).toBe(true);
    expect(fetchFn.mock.calls.filter(([u]) => String(u).includes('urlhaus'))).toHaveLength(0);
    expect(new Date(hit.checkedAt).getTime()).toBeGreaterThanOrEqual(before - 1000);
    // The shared cache entry itself keeps its real age (the TTL still works).
    const stored = await ThreatIntelCache.findOne({ provider: 'urlhaus' }).lean();
    expect(stored.checkedAt.getTime()).toBe(OTHER_USER_TIME.getTime());
  });

  it('legacy cached records show the investigation time in GET /threat-intel, the investigation DTO and the report', async () => {
    const a = await makeUser('p6-a@example.com');
    const inv = await seedLegacy(a.user._id);

    const list = await request(app).get('/api/threat-intel').set('Authorization', `Bearer ${a.token}`);
    expect(list.status).toBe(200);
    const items = list.body.items ?? list.body.results ?? list.body.indicators;
    expect(Array.isArray(items) && items.length).toBeTruthy();
    for (const it of items) {
      expect(leaks(it.checkedAt)).toBeFalsy();
      expect(new Date(it.checkedAt).getTime()).toBe(INV_CREATED.getTime());
    }
    expect(list.text).not.toContain(OTHER_USER_TIME.toISOString());

    const dto = await request(app).get(`/api/investigations/${inv._id}`).set('Authorization', `Bearer ${a.token}`);
    expect(dto.status).toBe(200);
    expect(dto.text).not.toContain(OTHER_USER_TIME.toISOString());
    expect(dto.text).not.toContain('"cached"');
    expect(new Date(dto.body.investigation.threatIntel[0].checkedAt).getTime()).toBe(INV_CREATED.getTime());

    const report = JSON.stringify(buildReport({ investigation: inv }));
    expect(report).not.toContain(OTHER_USER_TIME.toISOString());
    expect(report).toContain(INV_CREATED.toISOString());
  });

  it('non-cached records keep their own checkedAt', async () => {
    const a = await makeUser('p6-b@example.com');
    const own = new Date(Date.now() - 30 * 1000);
    const inv = await Investigation.create({
      userId: a.user._id, incidentId: 'PHX-20261216-P6OWN1', source: 'paste', externalLookupConsent: true,
      threatIntel: [{ ...legacyCached(), cached: false, checkedAt: own }]
    });
    const dto = await request(app).get(`/api/investigations/${inv._id}`).set('Authorization', `Bearer ${a.token}`);
    expect(new Date(dto.body.investigation.threatIntel[0].checkedAt).getTime()).toBe(own.getTime());
  });
});
