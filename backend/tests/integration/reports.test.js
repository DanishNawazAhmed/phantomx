import { describe, it, expect, beforeAll, afterAll, beforeEach } from 'vitest';
import express from 'express';
import request from 'supertest';
import { startDb, clearDb, stopDb } from '../helpers/db.js';
import { User } from '../../src/models/User.js';
import { Investigation } from '../../src/models/Investigation.js';
import { Ioc } from '../../src/models/Ioc.js';
import { IncidentReport } from '../../src/models/IncidentReport.js';
import { signToken } from '../../src/middleware/requireAuth.js';
import { reportsRouter } from '../../src/routes/reports.js';
import { errorHandler, notFoundHandler } from '../../src/middleware/errorHandler.js';
import { phishingInvestigation, RAW_INDICATORS } from '../unit/reports/fixture.js';

// Mirrors app.js for this router. routes/index.js mounts it (Rex's file).
function buildApp() {
  const app = express();
  app.use(express.json());
  app.use('/api/reports', reportsRouter());
  app.use(notFoundHandler);
  app.use(errorHandler);
  return app;
}

/** Binary body as a Buffer (supertest only buffers text types by default). */
const binary = (res, cb) => {
  const chunks = [];
  res.on('data', (c) => chunks.push(c));
  res.on('end', () => cb(null, Buffer.concat(chunks)));
};

let app;
let n = 0;
beforeAll(async () => {
  await startDb();
  await Promise.all([User.init(), Investigation.init(), Ioc.init(), IncidentReport.init()]);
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

async function seedInvestigation(userId, overrides = {}) {
  n += 1;
  const { _id, iocs, createdAt, ...fields } = phishingInvestigation(overrides);
  const inv = await Investigation.create({ ...fields, userId, incidentId: `PHX-20261216-T${String(n).padStart(5, '0')}` });
  for (const i of iocs) await Ioc.create({ ...i, userId, investigationId: inv._id });
  return inv;
}

const auth = (req, token) => req.set('Authorization', `Bearer ${token}`);

describe('Reports API: access control and validation', () => {
  it('401 without a token on every route', async () => {
    const id = '65a000000000000000000009';
    for (const [m, p] of [['post', '/api/reports'], ['get', '/api/reports'], ['get', `/api/reports/${id}`], ['get', `/api/reports/${id}/pdf`], ['get', `/api/reports/${id}/json`]]) {
      const res = await request(app)[m](p);
      expect(res.status, `${m} ${p}`).toBe(401);
    }
  });

  it('400 for bad bodies, ids and paging', async () => {
    const { token } = await makeUser('a@example.com');
    for (const body of [{}, { investigationId: 'nope' }, { investigationId: '65a000000000000000000009', extra: 1 }, { investigationId: { $gt: '' } }]) {
      const res = await auth(request(app).post('/api/reports'), token).send(body);
      expect(res.status, JSON.stringify(body)).toBe(400);
    }
    expect((await auth(request(app).get('/api/reports/xyz'), token)).status).toBe(400);
    expect((await auth(request(app).get('/api/reports?limit=101'), token)).status).toBe(400);
    expect((await auth(request(app).get('/api/reports?page=0'), token)).status).toBe(400);
    expect((await auth(request(app).get('/api/reports?foo=1'), token)).status).toBe(400);
  });

  it("404 for another user's investigation and report; nothing is created", async () => {
    const a = await makeUser('a@example.com');
    const b = await makeUser('b@example.com');
    const inv = await seedInvestigation(a.user._id);
    const denied = await auth(request(app).post('/api/reports'), b.token).send({ investigationId: String(inv._id) });
    expect(denied.status).toBe(404);
    expect(await IncidentReport.countDocuments()).toBe(0);

    const created = await auth(request(app).post('/api/reports'), a.token).send({ investigationId: String(inv._id) });
    const id = created.body.report.id;
    for (const p of [`/api/reports/${id}`, `/api/reports/${id}/pdf`, `/api/reports/${id}/json`]) {
      expect((await auth(request(app).get(p), b.token)).status, p).toBe(404);
    }
    const list = await auth(request(app).get('/api/reports'), b.token);
    expect(list.body).toMatchObject({ items: [], total: 0 });
  });
});

describe('Reports API: generate, list, read, download', () => {
  it('POST creates a report (201) built from the investigation, defanged, without userId', async () => {
    const { user, token } = await makeUser('a@example.com');
    const inv = await seedInvestigation(user._id);
    const res = await auth(request(app).post('/api/reports'), token).send({ investigationId: String(inv._id) });
    expect(res.status).toBe(201);
    const r = res.body.report;
    expect(r).toMatchObject({ investigationId: String(inv._id), incidentId: inv.incidentId, riskLevel: 'high' });
    expect(r.id).toMatch(/^[a-f0-9]{24}$/);
    expect(r).not.toHaveProperty('userId');
    expect(r).not.toHaveProperty('_id');
    expect(r.report.incidentId).toBe(inv.incidentId);
    expect(r.report.iocs).toHaveLength(5);
    expect(r.report.detectionFindings.map((d) => d.ruleId)).toContain('R-URL-006');
    const json = JSON.stringify(r.report);
    for (const rx of RAW_INDICATORS) expect(json, String(rx)).not.toMatch(rx);
  });

  it('POST again regenerates in place (same id, newer generatedAt, reflects new feedback)', async () => {
    const { user, token } = await makeUser('a@example.com');
    const inv = await seedInvestigation(user._id);
    const first = await auth(request(app).post('/api/reports'), token).send({ investigationId: String(inv._id) });
    await Investigation.updateOne({ _id: inv._id }, { $set: { feedback: { label: 'confirmed_phishing', labeledAt: new Date() } } });
    await new Promise((r) => setTimeout(r, 5));
    const second = await auth(request(app).post('/api/reports'), token).send({ investigationId: String(inv._id) });
    expect(second.status).toBe(201);
    expect(second.body.report.id).toBe(first.body.report.id);
    expect(new Date(second.body.report.generatedAt) > new Date(first.body.report.generatedAt)).toBe(true);
    expect(second.body.report.report.classification.analystLabel).toBe('confirmed_phishing');
    expect(await IncidentReport.countDocuments()).toBe(1);
  });

  it('concurrent first POSTs leave exactly one report', async () => {
    const { user, token } = await makeUser('a@example.com');
    const inv = await seedInvestigation(user._id);
    const results = await Promise.all([1, 2, 3].map(() => auth(request(app).post('/api/reports'), token).send({ investigationId: String(inv._id) })));
    expect(results.map((r) => r.status)).toEqual([201, 201, 201]);
    expect(await IncidentReport.countDocuments()).toBe(1);
  });

  it('GET / lists newest first with paging, only the caller’s reports', async () => {
    const { user, token } = await makeUser('a@example.com');
    const ids = [];
    for (let i = 0; i < 3; i += 1) {
      const inv = await seedInvestigation(user._id, { riskLevel: i === 2 ? 'critical' : 'high' });
      const res = await auth(request(app).post('/api/reports'), token).send({ investigationId: String(inv._id) });
      ids.push(res.body.report.id);
      await new Promise((r) => setTimeout(r, 5));
    }
    const other = await makeUser('b@example.com');
    const otherInv = await seedInvestigation(other.user._id);
    await auth(request(app).post('/api/reports'), other.token).send({ investigationId: String(otherInv._id) });

    const page1 = await auth(request(app).get('/api/reports?limit=2'), token);
    expect(page1.status).toBe(200);
    expect(page1.body).toMatchObject({ page: 1, limit: 2, total: 3 });
    expect(page1.body.items.map((i) => i.id)).toEqual([ids[2], ids[1]]);
    expect(Object.keys(page1.body.items[0]).sort()).toEqual(['generatedAt', 'id', 'incidentId', 'investigationId', 'riskLevel']);
    expect(page1.body.items[0].riskLevel).toBe('critical');
    const page2 = await auth(request(app).get('/api/reports?limit=2&page=2'), token);
    expect(page2.body.items.map((i) => i.id)).toEqual([ids[0]]);
  });

  it('GET /:id returns the report; unknown id is 404', async () => {
    const { user, token } = await makeUser('a@example.com');
    const inv = await seedInvestigation(user._id);
    const created = await auth(request(app).post('/api/reports'), token).send({ investigationId: String(inv._id) });
    const res = await auth(request(app).get(`/api/reports/${created.body.report.id}`), token);
    expect(res.status).toBe(200);
    expect(res.body.report.id).toBe(created.body.report.id);
    expect((await auth(request(app).get('/api/reports/65a000000000000000000009'), token)).status).toBe(404);
  });

  it('GET /:id/pdf downloads a PDF attachment named PHX-….pdf', async () => {
    const { user, token } = await makeUser('a@example.com');
    const inv = await seedInvestigation(user._id);
    const created = await auth(request(app).post('/api/reports'), token).send({ investigationId: String(inv._id) });
    const res = await auth(request(app).get(`/api/reports/${created.body.report.id}/pdf`), token).buffer(true).parse(binary);
    expect(res.status).toBe(200);
    expect(res.headers['content-type']).toBe('application/pdf');
    expect(res.headers['content-disposition']).toBe(`attachment; filename="${inv.incidentId}.pdf"`);
    expect(res.headers['cache-control']).toBe('no-store');
    expect(res.body.subarray(0, 5).toString('latin1')).toBe('%PDF-');
  });

  it('GET /:id/json downloads the report body as a JSON attachment', async () => {
    const { user, token } = await makeUser('a@example.com');
    const inv = await seedInvestigation(user._id);
    const created = await auth(request(app).post('/api/reports'), token).send({ investigationId: String(inv._id) });
    const res = await auth(request(app).get(`/api/reports/${created.body.report.id}/json`), token);
    expect(res.status).toBe(200);
    expect(res.headers['content-type']).toMatch(/^application\/json/);
    expect(res.headers['content-disposition']).toBe(`attachment; filename="${inv.incidentId}.json"`);
    const body = JSON.parse(res.text);
    expect(body.incidentId).toBe(inv.incidentId);
    expect(body).not.toHaveProperty('userId');
    expect(body.disclaimers.length).toBeGreaterThan(0);
  });
});
