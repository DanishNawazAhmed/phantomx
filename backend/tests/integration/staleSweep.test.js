import { describe, it, expect, beforeAll, afterAll, beforeEach, afterEach, vi } from 'vitest';
import request from 'supertest';
import { startDb, clearDb, stopDb } from '../helpers/db.js';
import { createApp } from '../../src/app.js';
import { User } from '../../src/models/User.js';
import { Investigation } from '../../src/models/Investigation.js';
import { resetEnvCache } from '../../src/config/env.js';
import { sweepStaleInvestigations, resetSweepGuard, SWEEP_MIN_INTERVAL_MS } from '../../src/services/pipeline/staleSweep.js';
import { setPipelineForTests } from '../../src/controllers/investigationsController.js';

// Phase 8 A1: `processing` investigations older than PROCESSING_STALE_MINUTES (default 5) become
// failed/timeout through a lazy per-user sweep on list, get and metrics. Synthetic data only.
const MIN = 60_000;
let app;
const users = {};
let seq = 0;

async function register(email) {
  const res = await request(createApp()).post('/api/auth/register').send({ email, password: 'CorrectHorse42', displayName: 'Analyst' });
  const user = await User.findOne({ email }).lean();
  return { token: res.body.token, id: user._id };
}

/** Seeds an investigation and backdates createdAt (raw driver, so timestamps do not overwrite it). */
async function seed(userId, { status = 'processing', minutesAgo = 0 } = {}) {
  const doc = await Investigation.create({
    userId,
    incidentId: `PHX-20261217-S${String(++seq).padStart(5, '0')}`,
    source: 'paste',
    externalLookupConsent: false,
    status
  });
  await Investigation.collection.updateOne({ _id: doc._id }, { $set: { createdAt: new Date(Date.now() - minutesAgo * MIN) } });
  return doc._id;
}

const statusOf = async (id) => (await Investigation.findById(id).lean());
const as = (who) => ({ Authorization: `Bearer ${users[who].token}` });

beforeAll(async () => {
  await startDb();
  await User.init();
  await Investigation.init();
});
afterAll(stopDb);
beforeEach(async () => {
  await clearDb();
  resetSweepGuard();
  users.a = await register('stale-a@example.test');
  users.b = await register('stale-b@example.test');
  app = createApp();
});
afterEach(() => {
  vi.unstubAllEnvs();
  resetEnvCache();
});

describe('stale processing sweep: list', () => {
  it('marks the caller’s stale processing investigations failed/timeout, leaves fresh ones and other users alone', async () => {
    const stale = await seed(users.a.id, { minutesAgo: 6 });
    const fresh = await seed(users.a.id, { minutesAgo: 1 });
    const done = await seed(users.a.id, { status: 'completed', minutesAgo: 60 });
    const otherStale = await seed(users.b.id, { minutesAgo: 60 });

    const res = await request(app).get('/api/investigations').set(as('a'));
    expect(res.status).toBe(200);
    const byId = new Map(res.body.items.map((i) => [i.id, i.status]));
    expect(byId.get(String(stale))).toBe('failed');
    expect(byId.get(String(fresh))).toBe('processing');
    expect(byId.get(String(done))).toBe('completed');

    expect(await statusOf(stale)).toMatchObject({ status: 'failed', failureReason: 'timeout' });
    expect((await statusOf(fresh)).failureReason).toBeUndefined();
    expect(await statusOf(otherStale)).toMatchObject({ status: 'processing' });
  });

  it('the status=failed filter finds a swept investigation on the same request', async () => {
    const stale = await seed(users.a.id, { minutesAgo: 30 });
    const res = await request(app).get('/api/investigations?status=failed').set(as('a'));
    expect(res.body.items.map((i) => i.id)).toEqual([String(stale)]);
  });
});

describe('stale processing sweep: get and metrics', () => {
  it('GET /:id shows a stale investigation as failed with failureReason timeout', async () => {
    const stale = await seed(users.a.id, { minutesAgo: 10 });
    const res = await request(app).get(`/api/investigations/${stale}`).set(as('a'));
    expect(res.status).toBe(200);
    expect(res.body.investigation).toMatchObject({ status: 'failed', failureReason: 'timeout' });
  });

  it('GET /:id of another user’s stale investigation is 404 and does not change it', async () => {
    const otherStale = await seed(users.b.id, { minutesAgo: 10 });
    const res = await request(app).get(`/api/investigations/${otherStale}`).set(as('a'));
    expect(res.status).toBe(404);
    expect((await statusOf(otherStale)).status).toBe('processing');
  });

  it('the metrics dashboard sweeps too, so the recent list shows failed', async () => {
    const stale = await seed(users.a.id, { minutesAgo: 10 });
    const res = await request(app).get('/api/metrics/dashboard').set(as('a'));
    expect(res.status).toBe(200);
    expect(res.body.recentInvestigations.find((i) => i.id === String(stale)).status).toBe('failed');
    expect((await statusOf(stale)).failureReason).toBe('timeout');
  });

  it('honours PROCESSING_STALE_MINUTES', async () => {
    vi.stubEnv('PROCESSING_STALE_MINUTES', '30');
    resetEnvCache();
    const tenMin = await seed(users.a.id, { minutesAgo: 10 });
    const hour = await seed(users.a.id, { minutesAgo: 60 });
    await request(app).get('/api/investigations').set(as('a'));
    expect((await statusOf(tenMin)).status).toBe('processing');
    expect((await statusOf(hour)).status).toBe('failed');
  });
});

describe('stale processing sweep: guard', () => {
  it('runs at most once a minute per user on this instance', async () => {
    const now = Date.now();
    await seed(users.a.id, { minutesAgo: 10 });
    expect(await sweepStaleInvestigations(users.a.id, { now })).toBe(1);

    const second = await seed(users.a.id, { minutesAgo: 10 });
    expect(await sweepStaleInvestigations(users.a.id, { now: now + SWEEP_MIN_INTERVAL_MS - 1 })).toBe(0);
    expect((await statusOf(second)).status).toBe('processing');
    // Another user is not blocked by the first user's guard.
    await seed(users.b.id, { minutesAgo: 10 });
    expect(await sweepStaleInvestigations(users.b.id, { now })).toBe(1);

    expect(await sweepStaleInvestigations(users.a.id, { now: now + SWEEP_MIN_INTERVAL_MS })).toBe(1);
    expect((await statusOf(second)).status).toBe('failed');
  });

  it('never throws: a database error is logged, the read still answers, and the next read retries', async () => {
    const stale = await seed(users.a.id, { minutesAgo: 10 });
    const spy = vi.spyOn(Investigation, 'updateMany').mockRejectedValueOnce(Object.assign(new Error('x'), { name: 'MongoServerError' }));
    const res = await request(app).get('/api/investigations').set(as('a'));
    expect(res.status).toBe(200);
    expect((await statusOf(stale)).status).toBe('processing');
    spy.mockRestore();
    await request(app).get('/api/investigations').set(as('a'));
    expect((await statusOf(stale)).status).toBe('failed');
  });

  it('ignores an invalid user id without querying', async () => {
    const spy = vi.spyOn(Investigation, 'updateMany');
    expect(await sweepStaleInvestigations('not-an-id')).toBe(0);
    expect(spy).not.toHaveBeenCalled();
    spy.mockRestore();
  });
});

describe('stale processing sweep: race with a finishing pipeline (review F3)', () => {
  afterEach(() => setPipelineForTests(null));

  /** Pipeline stub that lets the sweep mark the record failed/timeout before it returns. */
  function pipelineRacingTheSweep(status) {
    setPipelineForTests(async () => {
      await Investigation.collection.updateMany({ status: 'processing' }, { $set: { status: 'failed', failureReason: 'timeout' } });
      return {
        investigation: {
          status,
          parseStatus: 'complete',
          parseWarnings: [],
          email: { subject: 'Synthetic race', from: { name: 'Sam', address: 'sam@example.test', domain: 'example.test' }, to: [], textBody: 'hi', urls: [], attachments: [] },
          headers: { raw: [], receivedHops: [] },
          detections: [],
          threatIntel: [],
          mitreMappings: [],
          riskScore: 5,
          riskLevel: 'low',
          scoreBreakdown: [],
          aiAnalysis: { status: 'skipped_no_consent', unverifiedIocsDropped: [], confidenceModifier: 0 },
          failureReason: 'timeout' // must be ignored
        },
        iocs: []
      };
    });
  }

  for (const status of ['completed', 'partial']) {
    it(`a ${status} result overwrites failed/timeout and leaves no failureReason`, async () => {
      pipelineRacingTheSweep(status);
      const res = await request(app).post('/api/investigations').set(as('a')).send({ rawEmail: 'Subject: x\r\n\r\nhi', externalLookupConsent: false });
      expect(res.status).toBe(201);
      expect(res.body.investigation.status).toBe(status);
      expect(res.body.investigation).not.toHaveProperty('failureReason');
      const stored = await Investigation.findById(res.body.investigation.id).lean();
      expect(stored.status).toBe(status);
      expect(stored).not.toHaveProperty('failureReason');
    });
  }
});
