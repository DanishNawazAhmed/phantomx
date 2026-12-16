import { describe, it, expect, beforeAll, afterAll, beforeEach } from 'vitest';
import express from 'express';
import request from 'supertest';
import crypto from 'node:crypto';
import { startDb, clearDb, stopDb } from '../helpers/db.js';
import { User } from '../../src/models/User.js';
import { Investigation } from '../../src/models/Investigation.js';
import { Ioc } from '../../src/models/Ioc.js';
import { signToken } from '../../src/middleware/requireAuth.js';
import { metricsRouter } from '../../src/routes/metrics.js';
import { errorHandler, notFoundHandler } from '../../src/middleware/errorHandler.js';

// Mirrors app.js for this router. routes/index.js mounts it (Rex's file).
function buildApp() {
  const app = express();
  app.use(express.json());
  app.use('/api/metrics', metricsRouter());
  app.use(notFoundHandler);
  app.use(errorHandler);
  return app;
}

const DAY = 86_400_000;
let app;

beforeAll(async () => {
  await startDb();
  await User.init();
  await Investigation.init();
  await Ioc.init();
});
afterAll(stopDb);
beforeEach(async () => {
  await clearDb();
  app = buildApp();
});

async function makeUser(email) {
  return User.create({ email, passwordHash: 'not-a-real-hash', displayName: 'Analyst' });
}

/** Seeds an investigation directly (no pipeline). createdAt is set after insert so the test controls it. */
async function seedInvestigation(userId, { riskLevel = 'low', riskScore = 0, status = 'completed', label, daysAgo = 0, subject } = {}) {
  const doc = await Investigation.create({
    userId,
    incidentId: `PHX-${crypto.randomUUID().slice(0, 8)}`,
    source: 'paste',
    externalLookupConsent: false,
    status,
    riskLevel,
    riskScore,
    email: subject ? { subject } : undefined,
    ...(label ? { feedback: { label, labeledAt: new Date() } } : {})
  });
  const createdAt = new Date(Date.now() - daysAgo * DAY);
  await Investigation.collection.updateOne({ _id: doc._id }, { $set: { createdAt } });
  return doc;
}

async function seedIocs(userId, investigationId, count) {
  for (let i = 0; i < count; i += 1) {
    await Ioc.create({ userId, investigationId, value: `host${i}.example.net`, type: 'domain' });
  }
}

const get = (token, query = '') => request(app).get(`/api/metrics/dashboard${query}`).set('Authorization', `Bearer ${token}`);

describe('GET /api/metrics/dashboard: access and validation', () => {
  it('returns 401 without a token', async () => {
    const res = await request(app).get('/api/metrics/dashboard');
    expect(res.status).toBe(401);
  });

  it('returns 400 for days outside 1-365 or not a number', async () => {
    const user = await makeUser('a@example.com');
    const token = signToken(user._id);
    for (const q of ['?days=0', '?days=366', '?days=abc']) {
      const res = await get(token, q);
      expect(res.status, q).toBe(400);
      expect(res.body.error.code).toBe('VALIDATION_ERROR');
    }
  });
});

describe('GET /api/metrics/dashboard: empty account', () => {
  it('returns zeros and nulls, with a zero-filled 30-day series', async () => {
    const user = await makeUser('empty@example.com');
    const res = await get(signToken(user._id));
    expect(res.status).toBe(200);
    expect(res.body.totals).toEqual({
      analyzed: 0,
      confirmedPhishing: 0,
      legitimate: 0,
      falsePositives: 0,
      falseNegatives: 0,
      needsInvestigation: 0
    });
    expect(res.body.precision).toBeNull();
    expect(res.body.detectionRate).toBeNull();
    expect(res.body.averageRiskScore).toBeNull();
    expect(res.body.riskDistribution.map((r) => r.count)).toEqual([0, 0, 0, 0]);
    expect(res.body.dailyCounts).toHaveLength(30);
    expect(res.body.recentInvestigations).toEqual([]);
    expect(res.body.recentIocs).toEqual([]);
  });
});

describe('GET /api/metrics/dashboard: computed values', () => {
  it('computes totals, rates, distribution, average and recent lists from persisted investigations', async () => {
    const user = await makeUser('analyst@example.com');
    const token = signToken(user._id);
    await seedInvestigation(user._id, { riskLevel: 'high', riskScore: 80, label: 'confirmed_phishing', subject: 'Invoice overdue' });
    await seedInvestigation(user._id, { riskLevel: 'critical', riskScore: 90, label: 'confirmed_phishing', status: 'partial' });
    await seedInvestigation(user._id, { riskLevel: 'low', riskScore: 10, label: 'confirmed_phishing' });
    await seedInvestigation(user._id, { riskLevel: 'high', riskScore: 70, label: 'false_positive' });
    await seedInvestigation(user._id, { riskLevel: 'moderate', riskScore: 30, label: 'legitimate' });
    await seedInvestigation(user._id, { riskLevel: 'low', riskScore: 5, label: 'needs_investigation' });
    await seedInvestigation(user._id, { riskLevel: 'high', riskScore: 75 }); // analysed, no label
    // Not counted as analysed:
    await seedInvestigation(user._id, { riskLevel: 'high', riskScore: 60, label: 'confirmed_phishing', status: 'processing' });
    await seedInvestigation(user._id, { riskLevel: 'high', riskScore: 60, label: 'confirmed_phishing', status: 'failed' });

    const res = await get(token);
    expect(res.status).toBe(200);
    expect(res.body.totals).toEqual({
      analyzed: 7,
      confirmedPhishing: 3,
      legitimate: 1,
      falsePositives: 1,
      falseNegatives: 1,
      needsInvestigation: 1
    });
    // flagged confirmed 2 of flagged-with-verdict 3; flagged confirmed 2 of all confirmed 3
    expect(res.body.precision).toBe(0.6667);
    expect(res.body.detectionRate).toBe(0.6667);
    // (80 + 90 + 10 + 70 + 30 + 5 + 75) / 7 = 51.43
    expect(res.body.averageRiskScore).toBe(51.4);
    expect(res.body.riskDistribution).toEqual([
      { riskLevel: 'low', count: 2 },
      { riskLevel: 'moderate', count: 1 },
      { riskLevel: 'high', count: 3 },
      { riskLevel: 'critical', count: 1 }
    ]);
    expect(res.body.dailyCounts).toHaveLength(30);
    expect(res.body.dailyCounts.at(-1).count).toBe(7); // all created today (UTC)
    expect(res.body.recentInvestigations).toHaveLength(5);
    expect(res.body.recentInvestigations[0]).toEqual(
      expect.objectContaining({ id: expect.any(String), riskLevel: expect.any(String), riskScore: expect.any(Number) })
    );
  });

  it('recentInvestigations lists the newest first, capped at 5, with subject and feedback label', async () => {
    const user = await makeUser('recent@example.com');
    for (let i = 1; i <= 5; i += 1) await seedInvestigation(user._id, { riskLevel: 'low', riskScore: i, daysAgo: 10 + i });
    await seedInvestigation(user._id, { riskLevel: 'high', riskScore: 88, label: 'confirmed_phishing', subject: 'Newest one' });
    const res = await get(signToken(user._id));
    expect(res.body.recentInvestigations).toHaveLength(5);
    expect(res.body.recentInvestigations[0]).toEqual(
      expect.objectContaining({ subject: 'Newest one', feedbackLabel: 'confirmed_phishing', riskScore: 88 })
    );
    // Older items: scores 1-5 at 11-15 days ago. The oldest (score 5) is the one left out.
    expect(res.body.recentInvestigations.map((i) => i.riskScore)).toEqual([88, 1, 2, 3, 4]);
  });

  it('returns null precision when nothing is labelled', async () => {
    const user = await makeUser('unlabelled@example.com');
    await seedInvestigation(user._id, { riskLevel: 'high', riskScore: 80 });
    const res = await get(signToken(user._id));
    expect(res.body.totals.analyzed).toBe(1);
    expect(res.body.precision).toBeNull();
    expect(res.body.detectionRate).toBeNull();
  });

  it('applies the day window: a 40-day-old investigation is excluded at days=30 and included at days=60', async () => {
    const user = await makeUser('window@example.com');
    const token = signToken(user._id);
    await seedInvestigation(user._id, { riskLevel: 'low', riskScore: 5, daysAgo: 40, label: 'legitimate' });
    await seedInvestigation(user._id, { riskLevel: 'low', riskScore: 5 });

    const thirty = await get(token, '?days=30');
    expect(thirty.body.totals.analyzed).toBe(1);
    expect(thirty.body.totals.legitimate).toBe(0);

    const sixty = await get(token, '?days=60');
    expect(sixty.body.totals.analyzed).toBe(2);
    expect(sixty.body.totals.legitimate).toBe(1);
    expect(sixty.body.dailyCounts).toHaveLength(60);
  });

  it('caps recentIocs at 8 and never returns the raw indicator value or userId', async () => {
    const user = await makeUser('iocs@example.com');
    const inv = await seedInvestigation(user._id, { riskLevel: 'high', riskScore: 60 });
    await seedIocs(user._id, inv._id, 10);
    const res = await get(signToken(user._id));
    expect(res.body.recentIocs).toHaveLength(8);
    expect(res.body.recentIocs[0]).toEqual(expect.objectContaining({ id: expect.any(String), type: 'domain' }));
    expect(res.body.recentIocs[0].value).toBeUndefined();
    expect(res.body.recentIocs[0].userId).toBeUndefined();
  });
});

describe('GET /api/metrics/dashboard: owner scoping', () => {
  it('never counts or lists another user’s investigations or IOCs', async () => {
    const alice = await makeUser('alice@example.com');
    const bob = await makeUser('bob@example.com');
    const bobInv = await seedInvestigation(bob._id, { riskLevel: 'critical', riskScore: 95, label: 'confirmed_phishing', subject: 'Bob only' });
    await seedIocs(bob._id, bobInv._id, 3);
    await seedInvestigation(alice._id, { riskLevel: 'low', riskScore: 3, label: 'legitimate' });

    const res = await get(signToken(alice._id));
    expect(res.body.totals.analyzed).toBe(1);
    expect(res.body.totals.confirmedPhishing).toBe(0);
    expect(res.body.recentInvestigations.some((i) => i.subject === 'Bob only')).toBe(false);
    expect(res.body.recentIocs).toEqual([]);
  });
});
