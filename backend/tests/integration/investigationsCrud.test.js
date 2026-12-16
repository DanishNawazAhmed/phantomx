import { describe, it, expect, beforeAll, afterAll, beforeEach, afterEach, vi } from 'vitest';
import { logger } from '../../src/utils/logger.js';
import request from 'supertest';
import { startDb, clearDb, stopDb } from '../helpers/db.js';
import { createApp } from '../../src/app.js';
import { User } from '../../src/models/User.js';
import { Investigation } from '../../src/models/Investigation.js';
import { Ioc } from '../../src/models/Ioc.js';
import { IncidentReport } from '../../src/models/IncidentReport.js';
import { AssistantMessage } from '../../src/models/AssistantMessage.js';
import { setPipelineForTests } from '../../src/controllers/investigationsController.js';
import { HttpError } from '../../src/utils/httpError.js';

const EML = [
  'From: "Sam Example" <sam@example.org>',
  'To: riley@example.net',
  'Subject: Quarterly invoice',
  'Date: Mon, 1 Jun 2026 09:00:00 +0000',
  '',
  'See https://docs.example.org/notes for details.',
  ''
].join('\r\n');

let calls;
function stubPipeline({ subject = 'Quarterly invoice', riskScore = 42, riskLevel = 'high', fail } = {}) {
  setPipelineForTests(async (args) => {
    calls.push(args);
    if (fail === 'input') throw new HttpError(400, 'INVALID_EMAIL', 'Empty email');
    if (fail === 'crash') throw new Error('boom');
    return {
      investigation: {
        source: args.source,
        status: 'completed',
        externalLookupConsent: args.consent,
        parseStatus: 'complete',
        parseWarnings: [],
        email: { subject, from: { name: 'Sam', address: 'sam@example.org', domain: 'example.org' }, to: [], textBody: 'hi', urls: [], attachments: [] },
        headers: { raw: [{ key: 'subject', value: subject }], receivedHops: [] },
        authResults: { spf: { result: 'unknown', evidence: 'No header evidence' }, dkim: [], dmarc: { result: 'unknown', evidence: 'No header evidence' }, alignment: {} },
        detections: [{ ruleId: 'R-SE-001', name: 'Urgency', category: 'socialEngineering', severity: 'low', weight: 3, evidence: { phrase: 'urgent' }, description: 'x' }],
        threatIntel: [],
        tiBudget: { virusTotalUsed: 0, urlhausUsed: 0, abuseIpdbUsed: 0, skipped: [] },
        mitreMappings: [],
        riskScore,
        riskLevel,
        scoreBreakdown: [{ factorId: 'R-SE-001', category: 'socialEngineering', source: 'rule', label: 'Urgency', pointsRaw: 3, pointsApplied: 3, capApplied: false, justification: 'x' }],
        aiAnalysis: { status: args.consent ? 'unconfigured' : 'skipped_no_consent', unverifiedIocsDropped: [], confidenceModifier: 0 },
        userId: '000000000000000000000000', // must be ignored
        incidentId: 'PHX-FAKE' // must be ignored
      },
      iocs: [
        { value: 'https://docs.example.org/notes', defangedValue: 'hxxps://docs[.]example[.]org/notes', type: 'url', sourceLocation: 'body_text', reputationStatus: 'not_checked', confidence: 'low', evidence: 'body' },
        { value: 'https://docs.example.org/notes', defangedValue: 'dup', type: 'url', sourceLocation: 'body_html', confidence: 'low' },
        { value: 'x'.repeat(5000), type: 'url', sourceLocation: 'body_text', confidence: 'low' }
      ]
    };
  });
}

let app;
let tokenA;
let tokenB;
const register = async (email) =>
  (await request(app).post('/api/auth/register').send({ email, password: 'CorrectHorse42', displayName: 'Analyst' })).body.token;

beforeAll(async () => {
  await startDb();
  await Promise.all([User.init(), Investigation.init(), Ioc.init()]);
});
afterAll(stopDb);
beforeEach(async () => {
  await clearDb();
  calls = [];
  app = createApp();
  tokenA = await register('a@example.com');
  tokenB = await register('b@example.com');
  stubPipeline();
});
afterEach(() => setPipelineForTests(null));

const create = (token, body = { rawEmail: EML }) => request(app).post('/api/investigations').set('Authorization', `Bearer ${token}`).send(body);

describe('POST /api/investigations', () => {
  it('requires auth', async () => {
    expect((await request(app).post('/api/investigations').send({ rawEmail: EML })).status).toBe(401);
  });

  it('creates from JSON paste, defaults consent to false, ignores pipeline userId/incidentId', async () => {
    const res = await create(tokenA);
    expect(res.status).toBe(201);
    const inv = res.body.investigation;
    expect(inv.incidentId).toMatch(/^PHX-\d{8}-[0-9A-F]{6}$/);
    expect(inv.source).toBe('paste');
    expect(inv.status).toBe('completed');
    expect(inv.externalLookupConsent).toBe(false);
    expect(inv.riskScore).toBe(42);
    expect(inv.userId).toBeUndefined();
    expect(inv.iocs).toHaveLength(1); // duplicate and oversized dropped
    expect(inv.iocs[0].userId).toBeUndefined();
    expect(calls[0]).toMatchObject({ consent: false, source: 'paste' });
    expect(calls[0].maxBytes).toBeGreaterThan(0);
    const stored = await Investigation.findById(inv.id).lean();
    expect(String(stored.userId)).not.toBe('000000000000000000000000');
  });

  it('creates from a multipart upload with consent "true"', async () => {
    const res = await request(app)
      .post('/api/investigations')
      .set('Authorization', `Bearer ${tokenA}`)
      .field('externalLookupConsent', 'true')
      .attach('file', Buffer.from(EML), { filename: 'sample.eml', contentType: 'message/rfc822' });
    expect(res.status).toBe(201);
    expect(res.body.investigation.source).toBe('upload');
    expect(res.body.investigation.externalLookupConsent).toBe(true);
    expect(Buffer.isBuffer(calls[0].input)).toBe(true);
  });

  it('passes the user scoring settings to the pipeline', async () => {
    await User.updateOne({ email: 'a@example.com' }, { $set: { 'settings.scoring.bands.high': 60 } });
    await create(tokenA);
    expect(calls[0].settings.bands.high).toBe(60);
  });

  it('rejects missing input, unknown fields and bad consent values', async () => {
    expect((await create(tokenA, {})).status).toBe(400);
    expect((await create(tokenA, { rawEmail: EML, extra: 1 })).status).toBe(400);
    expect((await create(tokenA, { rawEmail: EML, externalLookupConsent: 'yes' })).status).toBe(400);
    expect((await create(tokenA, { rawEmail: { $gt: '' } })).status).toBe(400);
    expect(calls).toHaveLength(0);
  });

  it('deletes the processing record on invalid email input', async () => {
    stubPipeline({ fail: 'input' });
    const res = await create(tokenA);
    expect(res.status).toBe(400);
    expect(await Investigation.countDocuments()).toBe(0);
  });

  it('marks the investigation failed on a pipeline crash without leaking details', async () => {
    stubPipeline({ fail: 'crash' });
    const res = await create(tokenA);
    expect(res.status).toBe(500);
    expect(res.body.error.code).toBe('INVESTIGATION_FAILED');
    expect(JSON.stringify(res.body)).not.toContain('boom');
    const [doc] = await Investigation.find().lean();
    expect(doc.status).toBe('failed');
  });

  it('marks the record failed (not stuck processing) when saving the result fails, and logs no field values', async () => {
    stubPipeline({ riskLevel: 'SECRET-SUBJECT-VALUE' }); // fails the riskLevel enum on save
    const spy = vi.spyOn(logger, 'error').mockImplementation(() => {});
    try {
      const res = await create(tokenA);
      expect(res.status).toBe(500);
      expect(res.body.error.code).toBe('INVESTIGATION_FAILED');
      const [doc] = await Investigation.find().lean();
      expect(doc).toMatchObject({ status: 'failed', failureReason: 'persist_error' });
      expect(await Ioc.countDocuments()).toBe(0);
      expect(JSON.stringify(spy.mock.calls)).not.toContain('SECRET-SUBJECT-VALUE');
      expect(spy.mock.calls.some(([, meta]) => meta?.errorName === 'ValidationError')).toBe(true);
    } finally {
      spy.mockRestore();
    }
  });
});

describe('GET /api/investigations', () => {
  it('lists only the caller’s investigations with summaries and IOC counts', async () => {
    await create(tokenA);
    stubPipeline({ subject: 'Wire transfer today', riskScore: 80, riskLevel: 'critical' });
    await create(tokenA);
    await create(tokenB);

    const res = await request(app).get('/api/investigations').set('Authorization', `Bearer ${tokenA}`);
    expect(res.status).toBe(200);
    expect(res.body.total).toBe(2);
    expect(res.body.items[0]).toMatchObject({ subject: 'Wire transfer today', riskLevel: 'critical', iocCount: 1, feedbackLabel: null, status: 'completed' });
    expect(Object.keys(res.body.items[0]).sort()).toEqual(
      ['createdAt', 'feedbackLabel', 'fromAddress', 'id', 'incidentId', 'iocCount', 'riskLevel', 'riskScore', 'source', 'status', 'subject'].sort()
    );
  });

  it('filters by riskLevel, text (regex-escaped) and paginates', async () => {
    await create(tokenA);
    stubPipeline({ subject: 'a.b (urgent)', riskScore: 10, riskLevel: 'low' });
    await create(tokenA);
    const get = (qs) => request(app).get(`/api/investigations?${qs}`).set('Authorization', `Bearer ${tokenA}`);

    expect((await get('riskLevel=low')).body.total).toBe(1);
    expect((await get('q=a.b%20(urgent)')).body.total).toBe(1);
    expect((await get('q=.*')).body.total).toBe(0);
    const p = await get('limit=1&page=2&sort=-riskScore');
    expect(p.body.items).toHaveLength(1);
    expect(p.body.items[0].riskScore).toBe(10);
    expect((await get('limit=500')).status).toBe(400);
    expect((await get('riskLevel[$ne]=low')).status).toBe(400);
  });
});

describe('GET/DELETE /api/investigations/:id (IDOR)', () => {
  it('returns the full DTO to the owner and 404 to anyone else', async () => {
    const id = (await create(tokenA)).body.investigation.id;
    const own = await request(app).get(`/api/investigations/${id}`).set('Authorization', `Bearer ${tokenA}`);
    expect(own.status).toBe(200);
    expect(own.body.investigation.detections[0].ruleId).toBe('R-SE-001');
    expect(own.body.investigation.iocs).toHaveLength(1);

    expect((await request(app).get(`/api/investigations/${id}`).set('Authorization', `Bearer ${tokenB}`)).status).toBe(404);
    expect((await request(app).delete(`/api/investigations/${id}`).set('Authorization', `Bearer ${tokenB}`)).status).toBe(404);
    expect(await Investigation.countDocuments({ _id: id })).toBe(1);
  });

  it('never exposes the global TI cache flag (cross-user oracle)', async () => {
    const id = (await create(tokenA)).body.investigation.id;
    await Investigation.updateOne({ _id: id }, { $set: { threatIntel: [{ provider: 'urlhaus', indicator: 'https://evil.test/', indicatorType: 'url', status: 'ok', verdict: 'malicious', cached: true }] } });
    const res = await request(app).get(`/api/investigations/${id}`).set('Authorization', `Bearer ${tokenA}`);
    expect(res.body.investigation.threatIntel[0].verdict).toBe('malicious');
    expect(res.body.investigation.threatIntel[0]).not.toHaveProperty('cached');
  });

  it('rejects malformed ids', async () => {
    const res = await request(app).get('/api/investigations/not-an-id').set('Authorization', `Bearer ${tokenA}`);
    expect(res.status).toBe(400);
  });

  it('deletes the investigation and its IOCs for the owner', async () => {
    const id = (await create(tokenA)).body.investigation.id;
    const del = await request(app).delete(`/api/investigations/${id}`).set('Authorization', `Bearer ${tokenA}`);
    expect(del.status).toBe(204);
    expect(await Investigation.countDocuments()).toBe(0);
    expect(await Ioc.countDocuments()).toBe(0);
    expect((await request(app).get(`/api/investigations/${id}`).set('Authorization', `Bearer ${tokenA}`)).status).toBe(404);
  });

  it('cascades to reports and assistant messages of that investigation only', async () => {
    const id = (await create(tokenA)).body.investigation.id;
    const keep = (await create(tokenA)).body.investigation.id;
    const { userId } = await Investigation.findById(id).lean();
    for (const investigationId of [id, keep]) {
      await IncidentReport.create({ userId, investigationId, incidentId: 'PHX-X', generatedAt: new Date(), report: {} });
      await AssistantMessage.create({ userId, investigationId, role: 'user', content: 'Is this phishing?' });
    }
    const del = await request(app).delete(`/api/investigations/${id}`).set('Authorization', `Bearer ${tokenA}`);
    expect(del.status).toBe(204);
    expect(await IncidentReport.countDocuments({ investigationId: id })).toBe(0);
    expect(await AssistantMessage.countDocuments({ investigationId: id })).toBe(0);
    expect(await IncidentReport.countDocuments({ investigationId: keep })).toBe(1);
    expect(await AssistantMessage.countDocuments({ investigationId: keep })).toBe(1);
  });
});

describe('PUT /api/investigations/:id/feedback', () => {
  const put = (token, id, body) => request(app).put(`/api/investigations/${id}/feedback`).set('Authorization', `Bearer ${token}`).send(body);

  it('sets and replaces the label for the owner; list filter sees it', async () => {
    const id = (await create(tokenA)).body.investigation.id;
    const res = await put(tokenA, id, { label: 'confirmed_phishing', notes: '  Reported by finance  ' });
    expect(res.status).toBe(200);
    expect(res.body.feedback).toMatchObject({ label: 'confirmed_phishing', notes: 'Reported by finance' });
    expect(Date.parse(res.body.feedback.labeledAt)).not.toBeNaN();

    const again = await put(tokenA, id, { label: 'false_positive' });
    expect(again.body.feedback).toMatchObject({ label: 'false_positive', notes: null });

    const list = await request(app).get('/api/investigations?feedbackLabel=false_positive').set('Authorization', `Bearer ${tokenA}`);
    expect(list.body.total).toBe(1);
    expect(list.body.items[0].feedbackLabel).toBe('false_positive');
  });

  it('returns 404 to other users, 401 without a token, 400 on bad input', async () => {
    const id = (await create(tokenA)).body.investigation.id;
    expect((await put(tokenB, id, { label: 'legitimate' })).status).toBe(404);
    expect((await request(app).put(`/api/investigations/${id}/feedback`).send({ label: 'legitimate' })).status).toBe(401);
    expect((await put(tokenA, id, { label: 'pwned' })).status).toBe(400);
    expect((await put(tokenA, id, { label: 'legitimate', extra: 1 })).status).toBe(400);
    expect((await put(tokenA, id, { label: 'legitimate', notes: 'x'.repeat(4001) })).status).toBe(400);
    expect((await put(tokenA, id, { label: { $ne: null } })).status).toBe(400);
    expect((await put(tokenA, 'nope', { label: 'legitimate' })).status).toBe(400);
    const stored = await Investigation.findById(id).lean();
    expect(stored.feedback?.label ?? 'unlabeled').toBe('unlabeled');
  });
});

describe('Phase 5 routers are mounted', () => {
  it('serves /iocs, /metrics/dashboard and /settings/integrations behind auth', async () => {
    for (const path of ['/api/iocs', '/api/metrics/dashboard', '/api/settings/integrations', '/api/reports']) {
      expect((await request(app).get(path)).status).toBe(401);
      expect((await request(app).get(path).set('Authorization', `Bearer ${tokenA}`)).status).toBe(200);
    }
  });
});
