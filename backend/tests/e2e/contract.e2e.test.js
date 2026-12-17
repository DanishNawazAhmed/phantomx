// Phase 8 Lane C: response shapes and error behaviour against architecture-and-contracts.md §4,
// through the real app. Mismatches with the written contract are listed in docs/phase8/qa-report.md;
// a case that fails because of a reported bug is it.skip with its QA bug id.
import { describe, it, expect, beforeAll, afterAll, afterEach, vi } from 'vitest';
import request from 'supertest';
import { startDb, stopDb } from '../helpers/db.js';
import { createApp } from '../../src/app.js';
import { User } from '../../src/models/User.js';
import { Investigation } from '../../src/models/Investigation.js';
import { IncidentReport } from '../../src/models/IncidentReport.js';
import { readFixture, blockNetwork, register, auth, expectError, sortedKeys, PASSWORD } from './_e2e.js';

let app;
let a;
let b;
let invId;
let reportId;
let netCalls;

beforeAll(async () => {
  await startDb();
  await Promise.all([User.init(), Investigation.init(), IncidentReport.init()]);
  app = createApp();
  a = await register(app, 'e2e-contract-a@example.test');
  b = await register(app, 'e2e-contract-b@example.test');
  const inv = await request(app).post('/api/investigations').set(auth(a))
    .send({ rawEmail: readFixture('phish-credential.eml').toString('utf8'), externalLookupConsent: false });
  invId = inv.body.investigation.id;
  reportId = (await request(app).post('/api/reports').set(auth(a)).send({ investigationId: invId })).body.report.id;
});
afterAll(stopDb);
afterEach(() => {
  expect(netCalls ?? []).toEqual([]);
  vi.restoreAllMocks();
});

describe('§4.1 health and auth', () => {
  it('health is public and reports the database', async () => {
    netCalls = blockNetwork();
    const res = await request(app).get('/api/health');
    expect(res.status).toBe(200);
    expect(sortedKeys(res.body)).toEqual(['db', 'status', 'time']); // Phase 8 A12: version dropped (D-10)
    expect(res.body).toMatchObject({ status: 'ok', db: 'up' });
  });

  it('register / login / me shapes, and no password hash anywhere', async () => {
    netCalls = blockNetwork();
    const reg = await request(app).post('/api/auth/register').send({ email: 'e2e-shape@example.test', password: PASSWORD, displayName: 'Shape' });
    expect(reg.status).toBe(201);
    expect(sortedKeys(reg.body)).toEqual(['token', 'user']);
    expect(sortedKeys(reg.body.user)).toEqual(['displayName', 'email', 'id']);
    const login = await request(app).post('/api/auth/login').send({ email: 'e2e-shape@example.test', password: PASSWORD });
    expect(login.status).toBe(200);
    expect(sortedKeys(login.body)).toEqual(['token', 'user']);
    const me = await request(app).get('/api/auth/me').set({ Authorization: `Bearer ${login.body.token}` });
    expect(me.status).toBe(200);
    expect(sortedKeys(me.body.user)).toEqual(['displayName', 'email', 'id', 'settings']);
    for (const r of [reg, login, me]) expect(JSON.stringify(r.body)).not.toMatch(/passwordHash|\$2[aby]\$/);
  });

  it('auth errors use the error envelope', async () => {
    netCalls = blockNetwork();
    expectError(await request(app).post('/api/auth/register').send({ email: a.email, password: PASSWORD, displayName: 'Dup' }), 409, 'EMAIL_TAKEN');
    const wrong = await request(app).post('/api/auth/login').send({ email: a.email, password: 'WrongHorse42' });
    const unknown = await request(app).post('/api/auth/login').send({ email: 'nobody@example.test', password: 'WrongHorse42' });
    expectError(wrong, 401, 'UNAUTHORIZED');
    expectError(unknown, 401, 'UNAUTHORIZED');
    expect(wrong.body.error.message).toBe(unknown.body.error.message); // no account enumeration
    expectError(await request(app).get('/api/investigations'), 401, 'UNAUTHORIZED');
    expectError(await request(app).get('/api/investigations').set({ Authorization: 'Bearer not-a-jwt' }), 401, 'UNAUTHORIZED');
    expectError(await request(app).get('/api/does-not-exist').set(auth(a)), 404, 'NOT_FOUND');
  });
});

describe('§4.2 investigations: validation', () => {
  it('rejects bad input with 400 / 413 and the right code', async () => {
    netCalls = blockNetwork();
    const A = auth(a);
    expectError(await request(app).post('/api/investigations').set(A).send({ rawEmail: '', externalLookupConsent: false }), 400, 'VALIDATION_ERROR');
    expectError(await request(app).post('/api/investigations').set(A).send({ rawEmail: '\u0000\u0001\u0002binary\u0000', externalLookupConsent: false }), 400, 'INVALID_EMAIL');
    expectError(await request(app).post('/api/investigations').set(A).send({ rawEmail: 'Subject: x\r\n\r\nhi', externalLookupConsent: false, userId: 'x' }), 400, 'VALIDATION_ERROR');
    expectError(await request(app).post('/api/investigations/preview').set(A).attach('file', Buffer.alloc(5 * 1024 * 1024 + 10, 'a'), 'big.eml'), 413, 'PAYLOAD_TOO_LARGE');
    expectError(await request(app).post('/api/investigations/preview').set(A).attach('file', Buffer.from('Subject: x\r\n\r\nhi'), 'x.txt'), 400, 'UNSUPPORTED_EMAIL');
    expectError(await request(app).get('/api/investigations').query({ foo: 1 }).set(A), 400, 'VALIDATION_ERROR');
    expectError(await request(app).get('/api/investigations').query({ limit: 101 }).set(A), 400, 'VALIDATION_ERROR');
    expectError(await request(app).get('/api/investigations/not-an-id').set(A), 400, 'VALIDATION_ERROR');
  });

  it('QA-6 (info): externalLookupConsent may be omitted on POST /investigations and defaults to false', async () => {
    netCalls = blockNetwork();
    const res = await request(app).post('/api/investigations').set(auth(a)).send({ rawEmail: 'Subject: consent default\r\n\r\nhello' });
    expect(res.status).toBe(201);
    expect(res.body.investigation.externalLookupConsent).toBe(false);
    await request(app).delete(`/api/investigations/${res.body.investigation.id}`).set(auth(a));
  });

  it('list shape: { items, page, limit, total } with summary rows', async () => {
    netCalls = blockNetwork();
    const res = await request(app).get('/api/investigations').set(auth(a));
    expect(res.status).toBe(200);
    expect(res.body).toMatchObject({ page: 1, limit: 20 });
    expect(res.body.total).toBeGreaterThanOrEqual(1);
    expect(res.body.items.find((i) => i.id === invId)).toMatchObject({ riskLevel: 'critical', status: 'completed' });
  });

  it('Phase 8 A2: routes that take no query string reject unknown query parameters', async () => {
    netCalls = blockNetwork();
    const A = auth(a);
    for (const path of [
      `/api/investigations/${invId}`,
      `/api/reports/${reportId}`,
      `/api/assistant/${invId}/messages`,
      '/api/threat-intel/status',
      '/api/settings/integrations',
      '/api/settings/scoring',
      '/api/auth/me',
      '/api/mailbox/status'
    ]) {
      const res = await request(app).get(path).query({ anything: 1 }).set(A);
      expect(res.status, path).toBe(400);
      expect(res.body.error.code, path).toBe('VALIDATION_ERROR');
    }
  });

  // QA-3 (low): routes/index.js:16 mounts /health without noQuery, so `/api/health?anything=1` → 200.
  // Contract §4 (line ~325) names /health among the routes due for a strict empty query in Phase 8.
  it('QA-3: /health rejects unknown query parameters', async () => {
    expectError(await request(app).get('/api/health').query({ anything: 1 }), 400, 'VALIDATION_ERROR');
  });
});

describe('ownership: another user gets 404 on every :id route', () => {
  it('investigation, feedback, reports, assistant and IOC filters', async () => {
    netCalls = blockNetwork();
    const B = auth(b);
    const cases = [
      request(app).get(`/api/investigations/${invId}`).set(B),
      request(app).delete(`/api/investigations/${invId}`).set(B),
      request(app).put(`/api/investigations/${invId}/feedback`).set(B).send({ label: 'legitimate' }),
      request(app).post('/api/reports').set(B).send({ investigationId: invId }),
      request(app).get(`/api/reports/${reportId}`).set(B),
      request(app).get(`/api/reports/${reportId}/pdf`).set(B),
      request(app).get(`/api/reports/${reportId}/json`).set(B),
      request(app).get(`/api/assistant/${invId}/messages`).set(B),
      request(app).post(`/api/assistant/${invId}/messages`).set(B).send({ message: 'x' }),
      request(app).delete(`/api/assistant/${invId}/messages`).set(B)
    ];
    for (const res of await Promise.all(cases)) expectError(res, 404, 'NOT_FOUND');
    expect((await request(app).get('/api/iocs').query({ investigationId: invId }).set(B)).body.total).toBe(0);
    expect((await request(app).get('/api/reports').set(B)).body.total).toBe(0);
    // A's data is untouched.
    expect((await request(app).get(`/api/investigations/${invId}`).set(auth(a))).status).toBe(200);
  });
});

describe('§4.3–4.7 other resources', () => {
  it('reports: POST twice keeps one report per investigation; list rows are summaries', async () => {
    netCalls = blockNetwork();
    const again = await request(app).post('/api/reports').set(auth(a)).send({ investigationId: invId });
    expect(again.status).toBe(201);
    expect(again.body.report.id).toBe(reportId);
    const list = await request(app).get('/api/reports').set(auth(a));
    expect(list.status).toBe(200);
    expect(list.body).toMatchObject({ page: 1, total: 1 });
    expect(sortedKeys(list.body.items[0])).toEqual(['generatedAt', 'id', 'incidentId', 'investigationId', 'riskLevel']);
  });

  it('IOC export: bad format → 400; defanged=false returns raw values', async () => {
    netCalls = blockNetwork();
    expectError(await request(app).get('/api/iocs/export').query({ format: 'xml' }).set(auth(a)), 400, 'VALIDATION_ERROR');
    const raw = await request(app).get('/api/iocs/export').query({ format: 'json', defanged: 'false', investigationId: invId }).set(auth(a));
    expect(raw.status).toBe(200);
    expect(raw.body.defanged).toBe(false);
    expect(raw.body.items.some((i) => /^https?:\/\//.test(i.value))).toBe(true);
  });

  it('threat intel: status and list shapes; reserved and private indicators are refused', async () => {
    netCalls = blockNetwork();
    const A = auth(a);
    const status = await request(app).get('/api/threat-intel/status').set(A);
    expect(status.status).toBe(200);
    expect(status.body.providers.map((p) => p.provider).sort()).toEqual(['abuseipdb', 'urlhaus', 'virustotal']);
    for (const p of status.body.providers) expect(p.configured).toBe(false);
    expect(status.body.budgets).toBeTruthy();
    expect(typeof status.body.cacheTtlHours).toBe('number');
    const list = await request(app).get('/api/threat-intel').set(A);
    expect(list.status).toBe(200);
    expect(list.body).toMatchObject({ page: 1 });
    expectError(await request(app).post('/api/threat-intel/lookup').set(A).send({ indicator: 'example.test', indicatorType: 'domain' }), 400, 'VALIDATION_ERROR');
    expectError(await request(app).post('/api/threat-intel/lookup').set(A).send({ indicator: '10.0.0.1', indicatorType: 'ipv4' }), 400, 'VALIDATION_ERROR');
  });

  it('metrics: dashboard keys, and recent IOCs never carry the raw value', async () => {
    netCalls = blockNetwork();
    const res = await request(app).get('/api/metrics/dashboard').set(auth(a));
    expect(res.status).toBe(200);
    expect(sortedKeys(res.body)).toEqual([
      'averageRiskScore', 'dailyCounts', 'days', 'detectionRate', 'precision', 'recentInvestigations', 'recentIocs', 'riskDistribution', 'totals'
    ]);
    for (const ioc of res.body.recentIocs) expect(ioc).not.toHaveProperty('value');
  });

  it('settings: integrations (booleans only), scoring and preferences', async () => {
    netCalls = blockNetwork();
    const A = auth(a);
    const integ = await request(app).get('/api/settings/integrations').set(A);
    expect(integ.status).toBe(200);
    // §4.7: [{ key, configured, detail }]. The extra top-level `geminiModel` is not in the contract (QA-7, info).
    expect(integ.body.integrations.map((i) => i.key).sort()).toEqual(['abuseipdb', 'gemini', 'gmailOAuth', 'mailboxEncryption', 'urlhaus', 'virustotal']);
    for (const i of integ.body.integrations) {
      expect(sortedKeys(i)).toEqual(['configured', 'detail', 'key']);
      expect(i.configured).toBe(false);
    }
    const scoring = await request(app).get('/api/settings/scoring').set(A);
    expect(scoring.status).toBe(200);
    expect(sortedKeys(scoring.body)).toEqual(['defaults', 'effective', 'overrides']);
    const prefs = await request(app).put('/api/settings/preferences').set(A).send({ externalLookupDefault: true });
    expect(prefs.status).toBe(200);
    expect(prefs.body.settings.externalLookupDefault).toBe(true);
  });

  it('mailbox without server keys: status 200, actions 503 UNCONFIGURED', async () => {
    netCalls = blockNetwork();
    const status = await request(app).get('/api/mailbox/status').set(auth(a));
    expect(status.status).toBe(200);
    expect(status.body.configured).toEqual({ gmail: false, imap: false });
    expectError(await request(app).post('/api/mailbox/sync').set(auth(a)).send({ folder: 'INBOX' }), 503, 'UNCONFIGURED');
  });

  // QA-2 (low): errorHandler.js:43 adds error.stack (absolute server paths) to every 5xx body when
  // NODE_ENV is not production, including expected HttpErrors such as 503 UNCONFIGURED.
  it('QA-2: an expected 5xx HttpError body carries no stack trace outside production', async () => {
    const res = await request(app).post('/api/mailbox/sync').set(auth(a)).send({ folder: 'INBOX' });
    expect(res.status).toBe(503);
    expect(res.body.error).not.toHaveProperty('stack');
  });
});

describe('rate limits', () => {
  it('the 11th auth attempt in the window is 429 RATE_LIMITED with RateLimit headers', async () => {
    netCalls = blockNetwork();
    const fresh = createApp(); // own in-memory limiter store
    let last;
    for (let i = 0; i < 11; i += 1) {
      last = await request(fresh).post('/api/auth/login').send({ email: 'e2e-rl@example.test', password: 'WrongHorse42' });
    }
    expectError(last, 429, 'RATE_LIMITED');
    expect(last.headers['ratelimit-policy']).toBe('10;w=900');
  });
});
