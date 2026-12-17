// Phase 8 Lane C: full end-to-end flow for every fixture in tests/fixtures, against the real app
// (createApp + the real pipeline + mongodb-memory-server). No API keys are set and fetch is blocked,
// so AI and threat intel stay offline: consent false skips them, consent true reports "unconfigured".
//
// register → preview → investigate (consent false) → get → feedback → IOC list + CSV/JSON export →
// report JSON + PDF → assistant (unavailable) → delete → cascades (reports, chat, IOCs gone).
import { describe, it, expect, beforeAll, afterAll, afterEach, vi } from 'vitest';
import request from 'supertest';
import { startDb, stopDb } from '../helpers/db.js';
import { createApp } from '../../src/app.js';
import { Investigation } from '../../src/models/Investigation.js';
import { Ioc } from '../../src/models/Ioc.js';
import { IncidentReport } from '../../src/models/IncidentReport.js';
import { AssistantMessage } from '../../src/models/AssistantMessage.js';
import {
  readFixture, blockNetwork, register, auth, binary, expectError, sortedKeys,
  INVESTIGATION_KEYS, IOC_KEYS, REPORT_DTO_KEYS, REPORT_BODY_KEYS, RISK_LEVELS, INCIDENT_ID
} from './_e2e.js';

// Expected results per fixture (tests/fixtures/README.md, confirmed by a baseline run on 2026-12-17).
// auth = [spf, dkim results, dmarc]. Scores are checked only against the level, so weight tuning
// does not break this suite; the rule set and IOC count are exact.
const FIXTURES = {
  'phish-credential.eml': {
    level: 'critical',
    rules: ['R-HDR-001', 'R-HDR-002', 'R-IMP-001', 'R-IMP-002', 'R-SE-001', 'R-SE-002', 'R-URL-001', 'R-URL-002', 'R-URL-005', 'R-URL-006'],
    auth: ['fail', ['none'], 'fail'],
    iocs: 12
  },
  'phish-attachment.eml': {
    level: 'high',
    rules: ['R-ATT-001', 'R-ATT-002', 'R-ATT-004', 'R-SE-001', 'R-SE-003'],
    auth: ['softfail', ['fail'], 'fail'],
    iocs: 9
  },
  'bec-wire.eml': {
    level: 'high',
    rules: ['R-HDR-001', 'R-IMP-005', 'R-SE-001', 'R-SE-003', 'R-SE-004', 'R-SE-005'],
    auth: ['pass', ['none'], 'none'],
    iocs: 7
  },
  'legit-bank-alert.eml': { level: 'low', rules: ['R-SE-001', 'R-SE-002'], auth: ['pass', ['pass'], 'pass'], iocs: 9 },
  'legit-newsletter.eml': { level: 'low', rules: [], auth: ['pass', ['pass'], 'pass'], iocs: 12 },
  'malformed.eml': { level: 'low', rules: [], auth: ['unknown', [], 'unknown'], iocs: 6 },
  'html-only.eml': {
    level: 'high',
    rules: ['R-IMP-001', 'R-SE-001', 'R-URL-001', 'R-URL-003', 'R-URL-004', 'R-URL-006', 'R-URL-007'],
    auth: ['neutral', ['none'], 'none'],
    iocs: 11
  },
  'injection.eml': { level: 'low', rules: ['R-SE-001', 'R-SE-002', 'R-URL-006'], auth: ['pass', ['pass'], 'pass'], iocs: 12 }
};

let app;
let analyst;
let netCalls;

beforeAll(async () => {
  await startDb();
  await Promise.all([Investigation.init(), Ioc.init(), IncidentReport.init(), AssistantMessage.init()]);
  app = createApp();
  analyst = await register(app, 'e2e-fixtures@example.test');
});
afterAll(stopDb);
afterEach(() => {
  expect(netCalls ?? []).toEqual([]);
  vi.restoreAllMocks();
});

describe.each(Object.entries(FIXTURES))('fixture %s', (name, want) => {
  it('runs the full analyst flow and cleans up on delete', async () => {
    netCalls = blockNetwork();
    const A = auth(analyst);
    const raw = readFixture(name);

    // 1. Preview (multipart upload): metadata only, nothing stored.
    const before = await Investigation.countDocuments();
    const preview = await request(app).post('/api/investigations/preview').set(A).attach('file', raw, name);
    expect(preview.status).toBe(200);
    expect(sortedKeys(preview.body)).toEqual(['attachments', 'hasHtml', 'metadata', 'textPreview', 'urlCount']);
    expect(sortedKeys(preview.body.metadata)).toEqual(['date', 'from', 'messageId', 'replyTo', 'returnPath', 'subject', 'to']);
    expect(await Investigation.countDocuments()).toBe(before);

    // 2. Investigate with consent false (JSON paste).
    const create = await request(app).post('/api/investigations').set(A).send({ rawEmail: raw.toString('utf8'), externalLookupConsent: false });
    expect(create.status).toBe(201);
    const inv = create.body.investigation;
    expect(sortedKeys(inv)).toEqual(INVESTIGATION_KEYS);
    expect(inv).not.toHaveProperty('userId');
    expect(inv).toMatchObject({ status: 'completed', source: 'paste', externalLookupConsent: false });
    expect(inv.incidentId).toMatch(INCIDENT_ID);
    expect(RISK_LEVELS).toContain(inv.riskLevel);
    expect(inv.riskLevel).toBe(want.level);
    expect(inv.riskScore).toBeGreaterThanOrEqual(0);
    expect(inv.riskScore).toBeLessThanOrEqual(100);
    expect(inv.detections.map((d) => d.ruleId).sort()).toEqual(want.rules);
    expect([inv.authResults.spf.result, inv.authResults.dkim.map((d) => d.result), inv.authResults.dmarc.result]).toEqual(want.auth);
    expect(inv.iocs).toHaveLength(want.iocs);
    for (const ioc of inv.iocs) expect(sortedKeys(ioc)).toEqual(IOC_KEYS);
    expect(inv.aiAnalysis).toEqual({ status: 'skipped_no_consent', unverifiedIocsDropped: [], confidenceModifier: 0 });
    expect(inv.threatIntel).toEqual([]);
    expect(inv.tiBudget.skipped).toEqual([{ indicator: '*', reason: 'no_consent' }]);
    const id = inv.id;

    // 3. Get: same document.
    const got = await request(app).get(`/api/investigations/${id}`).set(A);
    expect(got.status).toBe(200);
    expect(got.body.investigation).toMatchObject({ id, incidentId: inv.incidentId, riskScore: inv.riskScore, riskLevel: inv.riskLevel });

    // 4. Feedback (PUT replaces) and it shows up on the next get.
    const label = want.level === 'low' ? 'legitimate' : 'confirmed_phishing';
    const fb = await request(app).put(`/api/investigations/${id}/feedback`).set(A).send({ label, notes: 'e2e' });
    expect(fb.status).toBe(200);
    expect(fb.body.feedback).toMatchObject({ label, notes: 'e2e' });
    expect(Date.parse(fb.body.feedback.labeledAt)).not.toBeNaN();
    expect((await request(app).get(`/api/investigations/${id}`).set(A)).body.investigation.feedback.label).toBe(label);

    // 5. IOC list + exports, scoped to this investigation.
    const list = await request(app).get('/api/iocs').query({ investigationId: id, limit: 100 }).set(A);
    expect(list.status).toBe(200);
    expect(list.body).toMatchObject({ page: 1, limit: 100, total: want.iocs });
    expect(list.body.items.every((i) => i.investigationId === id)).toBe(true);

    const csv = await request(app).get('/api/iocs/export').query({ format: 'csv', investigationId: id }).set(A);
    expect(csv.status).toBe(200);
    expect(csv.headers['content-type']).toBe('text/csv; charset=utf-8');
    expect(csv.headers['content-disposition']).toMatch(/^attachment; filename="phantomx-iocs-\d{8}\.csv"$/);
    expect(csv.headers['x-phantomx-export-truncated']).toBe('false');
    const lines = csv.text.split('\r\n').filter(Boolean);
    expect(lines[0]).toBe('"value","type","sourceLocation","reputationStatus","confidence","evidence","investigationId"');
    expect(lines).toHaveLength(want.iocs + 1);
    // Defanged by default: no live URL or dotted network indicator appears in the file.
    for (const ioc of list.body.items.filter((i) => ['url', 'domain', 'ipv4'].includes(i.type))) {
      expect(csv.text).not.toContain(`"${ioc.value}"`);
    }
    expect(csv.text).not.toMatch(/https?:\/\//i);

    const json = await request(app).get('/api/iocs/export').query({ format: 'json', investigationId: id }).set(A);
    expect(json.status).toBe(200);
    expect(sortedKeys(json.body)).toEqual(['count', 'defanged', 'exportedAt', 'items', 'truncated']);
    expect(json.body).toMatchObject({ count: want.iocs, defanged: true, truncated: false });

    // 6. Report: create, read, download JSON + PDF.
    const rep = await request(app).post('/api/reports').set(A).send({ investigationId: id });
    expect(rep.status).toBe(201);
    expect(sortedKeys(rep.body.report)).toEqual(REPORT_DTO_KEYS);
    expect(sortedKeys(rep.body.report.report)).toEqual(REPORT_BODY_KEYS);
    expect(rep.body.report).toMatchObject({ investigationId: id, incidentId: inv.incidentId, riskLevel: inv.riskLevel });
    const rid = rep.body.report.id;

    const repGet = await request(app).get(`/api/reports/${rid}`).set(A);
    expect(repGet.status).toBe(200);
    expect(repGet.body.report.id).toBe(rid);

    const repJson = await request(app).get(`/api/reports/${rid}/json`).set(A);
    expect(repJson.status).toBe(200);
    expect(repJson.headers['content-type']).toBe('application/json; charset=utf-8');
    expect(repJson.headers['content-disposition']).toMatch(/^attachment; filename="PHX-\d{8}-[A-Z0-9]{6}\.json"$/);

    const pdf = await request(app).get(`/api/reports/${rid}/pdf`).set(A).buffer(true).parse(binary);
    expect(pdf.status).toBe(200);
    expect(pdf.headers['content-type']).toBe('application/pdf');
    expect(pdf.headers['content-disposition']).toBe(`attachment; filename="${inv.incidentId}.pdf"`);
    expect(pdf.body.subarray(0, 5).toString('latin1')).toBe('%PDF-');

    // 7. Assistant: no consent → a stored "unavailable" answer, never a provider call.
    const ask = await request(app).post(`/api/assistant/${id}/messages`).set(A).send({ message: 'Summarise this email.' });
    expect(ask.status).toBe(201);
    expect(ask.body.assistantMessage).toMatchObject({
      status: 'unavailable',
      content: 'AI assistant unavailable: this investigation was created without consent for external processing.'
    });
    expect((await request(app).get(`/api/assistant/${id}/messages`).set(A)).body.messages.length).toBeGreaterThanOrEqual(1);

    // 8. Delete and verify the cascades.
    expect(await IncidentReport.countDocuments({ investigationId: id })).toBe(1);
    expect(await AssistantMessage.countDocuments({ investigationId: id })).toBeGreaterThan(0);
    const del = await request(app).delete(`/api/investigations/${id}`).set(A);
    expect(del.status).toBe(204);
    expectError(await request(app).get(`/api/investigations/${id}`).set(A), 404, 'NOT_FOUND');
    expectError(await request(app).get(`/api/reports/${rid}`).set(A), 404, 'NOT_FOUND');
    expectError(await request(app).get(`/api/reports/${rid}/pdf`).set(A), 404, 'NOT_FOUND');
    expectError(await request(app).get(`/api/assistant/${id}/messages`).set(A), 404, 'NOT_FOUND');
    expect((await request(app).get('/api/iocs').query({ investigationId: id }).set(A)).body.total).toBe(0);
    expect(await Ioc.countDocuments({ investigationId: id })).toBe(0);
    expect(await IncidentReport.countDocuments({ investigationId: id })).toBe(0);
    expect(await AssistantMessage.countDocuments({ investigationId: id })).toBe(0);
  });
});

describe('consent true with no provider keys (upload)', () => {
  it('finishes as partial: AI and TI say "unconfigured", nothing leaves the machine', async () => {
    netCalls = blockNetwork();
    const A = auth(analyst);
    const res = await request(app)
      .post('/api/investigations')
      .set(A)
      .field('externalLookupConsent', 'true')
      .attach('file', readFixture('phish-credential.eml'), 'phish-credential.eml');
    expect(res.status).toBe(201);
    const inv = res.body.investigation;
    expect(inv).toMatchObject({ status: 'partial', source: 'upload', externalLookupConsent: true, riskLevel: 'critical' });
    expect(inv.aiAnalysis).toMatchObject({ status: 'unconfigured', reason: 'missing_api_key' });
    expect(inv.threatIntel.length).toBeGreaterThan(0);
    for (const ti of inv.threatIntel) {
      expect(ti).toMatchObject({ status: 'unconfigured', verdict: 'unknown' });
      expect(ti).not.toHaveProperty('cached');
    }
    // Documentation-range indicators are never sent out, even with consent.
    expect(inv.tiBudget.skipped.some((s) => s.reason === 'reserved_for_documentation')).toBe(true);

    const ask = await request(app).post(`/api/assistant/${inv.id}/messages`).set(A).send({ message: 'Summarise' });
    expect(ask.status).toBe(201);
    expect(ask.body.assistantMessage).toMatchObject({ status: 'unavailable', content: 'AI assistant unavailable: Gemini is not configured on the server.' });

    expect((await request(app).delete(`/api/investigations/${inv.id}`).set(A)).status).toBe(204);
    // TI records are unlinked from the deleted investigation (none listed for this user afterwards).
    expect((await request(app).get('/api/threat-intel').set(A)).body.total).toBe(0);
  });
});
