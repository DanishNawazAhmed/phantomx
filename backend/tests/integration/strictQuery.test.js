import { describe, it, expect, beforeAll, afterAll, beforeEach } from 'vitest';
import request from 'supertest';
import mongoose from 'mongoose';
import { startDb, clearDb, stopDb } from '../helpers/db.js';
import { createApp } from '../../src/app.js';
import { User } from '../../src/models/User.js';

// Phase 8 A2: routes that take no query string reject any parameter with 400 VALIDATION_ERROR.
// One check per router, through the real app. GET /mailbox/gmail/callback stays non-strict.
let app;
let token;
const someId = new mongoose.Types.ObjectId().toString();

beforeAll(async () => {
  await startDb();
  await User.init();
});
afterAll(stopDb);
beforeEach(async () => {
  await clearDb();
  const res = await request(createApp())
    .post('/api/auth/register')
    .send({ email: 'strict-query@example.test', password: 'CorrectHorse42', displayName: 'Analyst' });
  token = res.body.token;
  app = createApp();
});

const auth = () => ({ Authorization: `Bearer ${token}` });

async function expectRejected(req, label) {
  const res = await req;
  expect(res.status, label).toBe(400);
  expect(res.body.error.code, label).toBe('VALIDATION_ERROR');
  expect(res.body.error.details?.[0]?.path ?? '', label).toMatch(/^query/);
}

describe('strict empty query schemas, one per router', () => {
  it('auth: GET /me and POST /login reject ?x=1; GET /me without a query still works', async () => {
    await expectRejected(request(app).get('/api/auth/me?x=1').set(auth()), 'me');
    await expectRejected(
      request(app).post('/api/auth/login?x=1').send({ email: 'strict-query@example.test', password: 'CorrectHorse42' }),
      'login'
    );
    expect((await request(app).get('/api/auth/me').set(auth())).status).toBe(200);
  });

  it('investigations: GET /:id, DELETE /:id, PUT /:id/feedback and POST /preview reject ?x=1', async () => {
    await expectRejected(request(app).get(`/api/investigations/${someId}?x=1`).set(auth()), 'get');
    await expectRejected(request(app).delete(`/api/investigations/${someId}?x=1`).set(auth()), 'delete');
    await expectRejected(request(app).put(`/api/investigations/${someId}/feedback?x=1`).set(auth()).send({ label: 'legitimate' }), 'feedback');
    await expectRejected(request(app).post('/api/investigations/preview?x=1').set(auth()).send({ rawEmail: 'Hello there' }), 'preview');
    await expectRejected(
      request(app).post('/api/investigations?x=1').set(auth()).send({ rawEmail: 'Hello there', externalLookupConsent: false }),
      'create'
    );
  });

  it('threat-intel: GET /status and POST /lookup reject ?x=1', async () => {
    await expectRejected(request(app).get('/api/threat-intel/status?x=1').set(auth()), 'status');
    await expectRejected(request(app).post('/api/threat-intel/lookup?x=1').set(auth()).send({ indicator: '8.8.8.8', indicatorType: 'ipv4' }), 'lookup');
  });

  it('iocs: unknown query parameters are rejected (list already had a strict schema)', async () => {
    await expectRejected(request(app).get('/api/iocs?x=1').set(auth()), 'iocs');
  });

  it('metrics: unknown query parameters are rejected', async () => {
    await expectRejected(request(app).get('/api/metrics/dashboard?x=1').set(auth()), 'metrics');
  });

  it('settings: every route rejects ?x=1', async () => {
    await expectRejected(request(app).get('/api/settings/integrations?x=1').set(auth()), 'integrations');
    await expectRejected(request(app).get('/api/settings/scoring?x=1').set(auth()), 'get scoring');
    await expectRejected(request(app).put('/api/settings/scoring?x=1').set(auth()).send({ aiModifierEnabled: true }), 'put scoring');
    await expectRejected(request(app).put('/api/settings/preferences?x=1').set(auth()).send({ externalLookupDefault: true }), 'prefs');
  });

  it('assistant: GET, POST and DELETE messages reject ?x=1', async () => {
    await expectRejected(request(app).get(`/api/assistant/${someId}/messages?x=1`).set(auth()), 'get');
    await expectRejected(request(app).post(`/api/assistant/${someId}/messages?x=1`).set(auth()).send({ message: 'hi' }), 'post');
    await expectRejected(request(app).delete(`/api/assistant/${someId}/messages?x=1`).set(auth()), 'delete');
  });

  it('reports: POST, GET /:id, /:id/pdf and /:id/json reject ?x=1', async () => {
    await expectRejected(request(app).post('/api/reports?x=1').set(auth()).send({ investigationId: someId }), 'create');
    await expectRejected(request(app).get(`/api/reports/${someId}?x=1`).set(auth()), 'get');
    await expectRejected(request(app).get(`/api/reports/${someId}/pdf?x=1`).set(auth()), 'pdf');
    await expectRejected(request(app).get(`/api/reports/${someId}/json?x=1`).set(auth()), 'json');
  });

  it('mailbox: GET /status and DELETE / reject ?x=1', async () => {
    await expectRejected(request(app).get('/api/mailbox/status?x=1').set(auth()), 'status');
    await expectRejected(request(app).delete('/api/mailbox?x=1').set(auth()), 'disconnect');
  });

  it('mailbox: GET /gmail/callback stays non-strict (Google adds parameters) and still redirects', async () => {
    const res = await request(app).get('/api/mailbox/gmail/callback?code=c&state=s&scope=x&authuser=0&prompt=consent');
    expect(res.status).toBe(302);
    expect(res.headers.location).toMatch(/\/mailbox\?error=/);
  });

  it('auth is still checked first: no token → 401, even with an extra query', async () => {
    expect((await request(app).get('/api/settings/scoring?x=1')).status).toBe(401);
  });
});
