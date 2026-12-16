import { describe, it, expect, beforeAll, afterAll, beforeEach } from 'vitest';
import express from 'express';
import request from 'supertest';
import { startDb, clearDb, stopDb } from '../helpers/db.js';
import { User } from '../../src/models/User.js';
import { signToken } from '../../src/middleware/requireAuth.js';
import { settingsRouter } from '../../src/routes/settings.js';
import { errorHandler, notFoundHandler } from '../../src/middleware/errorHandler.js';
import { scoreInvestigation } from '../../src/services/scoring/scoreInvestigation.js';
import { RULE_WEIGHTS, BANDS } from '../../src/config/scoringDefaults.js';

// Mirrors app.js for this router. routes/index.js mounts it (Rex's file).
function buildApp() {
  const app = express();
  app.use(express.json());
  app.use('/api/settings', settingsRouter());
  app.use(notFoundHandler);
  app.use(errorHandler);
  return app;
}

let app;

beforeAll(async () => {
  await startDb();
  await User.init();
});
afterAll(stopDb);
beforeEach(async () => {
  await clearDb();
  app = buildApp();
});

async function makeUser(email) {
  const user = await User.create({ email, passwordHash: 'not-a-real-hash', displayName: 'Analyst' });
  return { user, token: signToken(user._id) };
}

const auth = (token) => ({ Authorization: `Bearer ${token}` });

describe('settings: authentication', () => {
  it('every settings route returns 401 without a token', async () => {
    const calls = [
      request(app).get('/api/settings/integrations'),
      request(app).get('/api/settings/scoring'),
      request(app).put('/api/settings/scoring').send({ aiModifierEnabled: false }),
      request(app).put('/api/settings/preferences').send({ externalLookupDefault: true })
    ];
    for (const res of await Promise.all(calls)) expect(res.status).toBe(401);
  });
});

describe('GET /api/settings/integrations', () => {
  it('returns booleans and names only, never key values', async () => {
    const { token } = await makeUser('int@example.com');
    const res = await request(app).get('/api/settings/integrations').set(auth(token));
    expect(res.status).toBe(200);
    expect(res.body.integrations.map((i) => i.key)).toEqual(['gemini', 'virustotal', 'urlhaus', 'abuseipdb', 'gmailOAuth', 'mailboxEncryption']);
    for (const i of res.body.integrations) {
      expect(typeof i.configured).toBe('boolean');
      expect(typeof i.detail).toBe('string');
    }
    expect(typeof res.body.geminiModel).toBe('string');
    // The JWT signing secret from the test env must never appear in the response.
    expect(JSON.stringify(res.body)).not.toContain('test-secret-test-secret');
  });
});

describe('GET /api/settings/scoring', () => {
  it('returns defaults, empty overrides and effective equal to defaults for a new user', async () => {
    const { token } = await makeUser('new@example.com');
    const res = await request(app).get('/api/settings/scoring').set(auth(token));
    expect(res.status).toBe(200);
    expect(res.body.defaults.ruleWeights).toEqual(RULE_WEIGHTS);
    expect(res.body.effective.ruleWeights).toEqual(RULE_WEIGHTS);
    expect(res.body.effective.bands).toEqual(BANDS);
    expect(res.body.overrides.ruleWeights).toEqual({});
    expect(res.body.overrides.aiModifierEnabled).toBe(true);
  });
});

describe('PUT /api/settings/scoring', () => {
  it('stores a partial update and reflects it in GET and effective', async () => {
    const { token } = await makeUser('put@example.com');
    const put = await request(app)
      .put('/api/settings/scoring')
      .set(auth(token))
      .send({ ruleWeights: { 'R-IMP-001': 20 }, categoryCaps: { url: 40 }, bands: { low: 10, moderate: 30, high: 60 } });
    expect(put.status).toBe(200);
    expect(put.body.effective.ruleWeights['R-IMP-001']).toBe(20);
    expect(put.body.effective.ruleWeights['R-IMP-002']).toBe(RULE_WEIGHTS['R-IMP-002']);
    expect(put.body.effective.categoryCaps.url).toBe(40);
    expect(put.body.effective.bands).toEqual({ low: 10, moderate: 30, high: 60 });

    const get = await request(app).get('/api/settings/scoring').set(auth(token));
    expect(get.body.overrides.ruleWeights).toEqual({ 'R-IMP-001': 20 });
    expect(get.body.overrides.categoryCaps).toEqual({ url: 40 });
    expect(get.body.effective.ruleWeights['R-IMP-001']).toBe(20);
  });

  it('a null section resets only that section', async () => {
    const { token } = await makeUser('reset@example.com');
    await request(app).put('/api/settings/scoring').set(auth(token)).send({ ruleWeights: { 'R-IMP-001': 20 }, categoryCaps: { url: 40 } });
    const res = await request(app).put('/api/settings/scoring').set(auth(token)).send({ ruleWeights: null });
    expect(res.status).toBe(200);
    expect(res.body.effective.ruleWeights['R-IMP-001']).toBe(RULE_WEIGHTS['R-IMP-001']);
    expect(res.body.effective.categoryCaps.url).toBe(40);
  });

  it('turns the AI modifier off and back on', async () => {
    const { token } = await makeUser('ai@example.com');
    const off = await request(app).put('/api/settings/scoring').set(auth(token)).send({ aiModifierEnabled: false });
    expect(off.body.effective.aiModifierEnabled).toBe(false);
    const on = await request(app).put('/api/settings/scoring').set(auth(token)).send({ aiModifierEnabled: null });
    expect(on.body.effective.aiModifierEnabled).toBe(true);
  });

  it('rejects out-of-range values, unknown keys and bad bands with 400', async () => {
    const { token } = await makeUser('bad@example.com');
    const bodies = [
      { ruleWeights: { 'R-IMP-001': 31 } },
      { categoryCaps: { url: 51 } },
      { ruleWeights: { 'R-NOPE-001': 5 } },
      { categoryCaps: { mailbox: 5 } },
      { bands: { low: 40, moderate: 30, high: 60 } },
      { bands: { low: 0, moderate: 30, high: 60 } },
      { bands: { low: 10, moderate: 30, high: 100 } },
      { owner: 'someone' },
      {}
    ];
    for (const body of bodies) {
      const res = await request(app).put('/api/settings/scoring').set(auth(token)).send(body);
      expect(res.status, JSON.stringify(body)).toBe(400);
      expect(res.body.error.code).toBe('VALIDATION_ERROR');
    }
  });

  it('stored settings change what scoreInvestigation produces for this user', async () => {
    const { user, token } = await makeUser('score@example.com');
    await request(app).put('/api/settings/scoring').set(auth(token)).send({ ruleWeights: { 'R-IMP-001': 20 } });

    const stored = (await User.findById(user._id)).settings.scoring;
    const rule = {
      ruleId: 'R-IMP-001',
      category: 'impersonation',
      name: 'Display name impersonates an executive',
      description: 'test rule'
    };
    const withOverride = scoreInvestigation({ rules: [rule], settings: stored });
    const withDefault = scoreInvestigation({ rules: [rule], settings: undefined });
    expect(withOverride.riskScore).toBe(20);
    expect(withDefault.riskScore).toBe(RULE_WEIGHTS['R-IMP-001']);
  });

  it('does not change another user’s settings', async () => {
    const alice = await makeUser('alice-settings@example.com');
    const bob = await makeUser('bob-settings@example.com');
    await request(app).put('/api/settings/scoring').set(auth(alice.token)).send({ ruleWeights: { 'R-IMP-001': 1 } });
    const res = await request(app).get('/api/settings/scoring').set(auth(bob.token));
    expect(res.body.overrides.ruleWeights).toEqual({});
    expect(res.body.effective.ruleWeights['R-IMP-001']).toBe(RULE_WEIGHTS['R-IMP-001']);
  });
});

describe('PUT /api/settings/preferences', () => {
  it('stores externalLookupDefault and returns it', async () => {
    const { user, token } = await makeUser('pref@example.com');
    const res = await request(app).put('/api/settings/preferences').set(auth(token)).send({ externalLookupDefault: true });
    expect(res.status).toBe(200);
    expect(res.body.settings).toEqual({ externalLookupDefault: true });
    expect((await User.findById(user._id)).settings.externalLookupDefault).toBe(true);
  });

  it('rejects a non-boolean value and unknown keys with 400', async () => {
    const { token } = await makeUser('prefbad@example.com');
    const a = await request(app).put('/api/settings/preferences').set(auth(token)).send({ externalLookupDefault: 'yes' });
    const b = await request(app).put('/api/settings/preferences').set(auth(token)).send({ externalLookupDefault: true, x: 1 });
    expect(a.status).toBe(400);
    expect(b.status).toBe(400);
  });
});
