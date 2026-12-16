// Stage-1 sync must send nothing to any third party (interfaces.md §2, Triage): no threat-intel
// provider, no Gemini, no fetch. The TI and AI modules are wrapped with call counters; fetch is spied.
import { describe, it, expect, beforeAll, afterAll, beforeEach, afterEach, vi } from 'vitest';
import request from 'supertest';
import { startDb, clearDb, stopDb } from '../helpers/db.js';

const calls = vi.hoisted(() => ({ ti: [], ai: [], provider: [], pipeline: [] }));

vi.mock('../../src/services/threat-intelligence/index.js', async (importOriginal) => {
  const orig = await importOriginal();
  const wrap = (name) => (...args) => {
    calls.ti.push(name);
    return orig[name](...args);
  };
  return { ...orig, runThreatIntel: wrap('runThreatIntel'), lookupIndicator: wrap('lookupIndicator'), default: wrap('runThreatIntel') };
});
vi.mock('../../src/services/threat-intelligence/providerHttp.js', async (importOriginal) => {
  const orig = await importOriginal();
  return { ...orig, callProvider: (...args) => { calls.provider.push('callProvider'); return orig.callProvider(...args); } };
});
vi.mock('../../src/services/ai/analyzeEmail.js', async (importOriginal) => {
  const orig = await importOriginal();
  const analyzeEmail = (...args) => { calls.ai.push('analyzeEmail'); return orig.analyzeEmail(...args); };
  return { ...orig, analyzeEmail, default: analyzeEmail };
});
vi.mock('../../src/services/ai/geminiClient.js', async (importOriginal) => {
  const orig = await importOriginal();
  const createGeminiClient = (...args) => { calls.ai.push('createGeminiClient'); return orig.createGeminiClient(...args); };
  return { ...orig, createGeminiClient, default: createGeminiClient };
});
vi.mock('../../src/services/pipeline/runInvestigation.js', async (importOriginal) => {
  const orig = await importOriginal();
  return { ...orig, runInvestigation: (...args) => { calls.pipeline.push('runInvestigation'); return orig.runInvestigation(...args); } };
});

const { createApp } = await import('../../src/app.js');
const { User } = await import('../../src/models/User.js');
const { TriagedMessage } = await import('../../src/models/TriagedMessage.js');
const fakes = await import('../helpers/mailboxFakes.js');

let app;
let token;
let fetchSpy;

beforeAll(startDb);
afterAll(stopDb);
beforeEach(async () => {
  await clearDb();
  fakes.enableMailboxEnv();
  // Even with every provider key present, sync must not use them.
  vi.stubEnv('GEMINI_API_KEY', 'synthetic-gemini-key');
  vi.stubEnv('VT_API_KEY', 'synthetic-vt-key');
  vi.stubEnv('URLHAUS_API_KEY', 'synthetic-urlhaus-key');
  vi.stubEnv('ABUSEIPDB_API_KEY', 'synthetic-abuseipdb-key');
  const { resetEnvCache } = await import('../../src/config/env.js');
  resetEnvCache();
  fakes.installFakeDns();
  app = createApp();
  token = (await request(app).post('/api/auth/register').send({ email: 'iso@example.com', password: 'CorrectHorse42', displayName: 'Iso' })).body.token;
  calls.ti.length = 0;
  calls.ai.length = 0;
  calls.provider.length = 0;
  calls.pipeline.length = 0;
  fetchSpy = vi.spyOn(globalThis, 'fetch').mockImplementation(async () => {
    throw new Error('network is not allowed in tests');
  });
});
afterEach(() => {
  fetchSpy.mockRestore();
  fakes.restoreMailboxFakes();
  fakes.resetMailboxEnv();
});

const expectNoExternalCalls = () => {
  expect(calls.ti).toEqual([]);
  expect(calls.provider).toEqual([]);
  expect(calls.ai).toEqual([]);
  expect(calls.pipeline).toEqual([]);
  expect(fetchSpy).not.toHaveBeenCalled();
};

describe('Stage-1 sync isolation', () => {
  it('IMAP sync of phishing mail with URLs and IPs makes zero TI / Gemini / fetch calls', async () => {
    const s = fakes.installFakeImap();
    s.folders.INBOX.messages = [{ uid: 1, source: fakes.PHISH() }, { uid: 2, source: fakes.eml() }];
    expect((await request(app).post('/api/mailbox/imap/connect').set('Authorization', `Bearer ${token}`).send({ host: 'imap.example.com', username: 'iso@example.com', appPassword: fakes.FAKE_APP_PASSWORD })).status).toBe(200);
    const res = await request(app).post('/api/mailbox/sync').set('Authorization', `Bearer ${token}`).send({ folder: 'INBOX' });
    expect(res.status).toBe(200);
    expect(res.body.synced).toBe(2);
    expect(await TriagedMessage.countDocuments()).toBe(2);
    expectNoExternalCalls();
  });

  it('Gmail sync makes zero TI / Gemini / fetch calls (Google itself is faked)', async () => {
    fakes.installFakeGoogle({ messages: { p1: { raw: fakes.PHISH() } } });
    const url = (await request(app).get('/api/mailbox/gmail/auth-url').set('Authorization', `Bearer ${token}`)).body.url;
    const state = new URL(url).searchParams.get('state');
    const cb = await request(app).get('/api/mailbox/gmail/callback').query({ code: 'synthetic-code', state });
    const pendingId = new URLSearchParams(new URL(cb.headers.location).hash.slice(1)).get('pending');
    const confirm = await request(app).post('/api/mailbox/gmail/confirm').set('Authorization', `Bearer ${token}`).send({ pendingId });
    expect(confirm.status).toBe(200);
    const res = await request(app).post('/api/mailbox/sync').set('Authorization', `Bearer ${token}`).send({});
    expect(res.status).toBe(200);
    expect(res.body.items[0].localDetections.length).toBeGreaterThan(0);
    expectNoExternalCalls();
  });

  it('the counters work: Deep Investigate with consent does reach the pipeline', async () => {
    const s = fakes.installFakeImap();
    s.folders.INBOX.messages = [{ uid: 1, source: fakes.eml() }];
    await request(app).post('/api/mailbox/imap/connect').set('Authorization', `Bearer ${token}`).send({ host: 'imap.example.com', username: 'iso@example.com', appPassword: fakes.FAKE_APP_PASSWORD });
    await request(app).post('/api/mailbox/sync').set('Authorization', `Bearer ${token}`).send({});
    const res = await request(app).post('/api/mailbox/messages/777:1/investigate').set('Authorization', `Bearer ${token}`).send({ folder: 'INBOX', externalLookupConsent: false });
    expect(res.status).toBe(201);
    expect(calls.pipeline).toEqual(['runInvestigation']);
    expect(await User.countDocuments()).toBe(1);
  });
});
