import { describe, it, expect, beforeAll, afterAll, beforeEach, afterEach, vi } from 'vitest';
import express from 'express';
import request from 'supertest';
import { startDb, clearDb, stopDb } from '../helpers/db.js';
import { User } from '../../src/models/User.js';
import { Investigation } from '../../src/models/Investigation.js';
import { Ioc } from '../../src/models/Ioc.js';
import { AssistantMessage } from '../../src/models/AssistantMessage.js';
import { signToken } from '../../src/middleware/requireAuth.js';
import { assistantRouter } from '../../src/routes/assistant.js';
import { setAssistantDepsForTests } from '../../src/controllers/assistantController.js';
import { NO_CONSENT_CONTENT } from '../../src/services/ai/assistant.js';
import { errorHandler, notFoundHandler } from '../../src/middleware/errorHandler.js';
import { phishingInvestigation } from '../unit/reports/fixture.js';

// Mirrors app.js for this router. routes/index.js mounts it (Rex's file).
function buildApp() {
  const app = express();
  app.use(express.json());
  app.use('/api/assistant', assistantRouter());
  app.use(notFoundHandler);
  app.use(errorHandler);
  return app;
}

const ENV = { GEMINI_API_KEY: 'test-key', GEMINI_MODEL: 'gemini-test' };
let app;
let client;
let n = 0;

beforeAll(async () => {
  await startDb();
  await Promise.all([User.init(), Investigation.init(), Ioc.init(), AssistantMessage.init()]);
});
afterAll(stopDb);
beforeEach(async () => {
  await clearDb();
  app = buildApp();
  client = { model: 'gemini-test', generate: vi.fn(async () => JSON.stringify({ answer: 'R-URL-006 matched hxxps://paypa1-secure[.]test/login. Recommendation: block it.' })) };
  setAssistantDepsForTests({ client, env: ENV, timeoutMs: 200 });
});
afterEach(() => setAssistantDepsForTests({}));

async function makeUser(email) {
  const user = await User.create({ email, passwordHash: 'not-a-real-hash', displayName: 'Analyst' });
  return { user, token: signToken(user._id) };
}

async function seedInvestigation(userId, overrides = {}) {
  n += 1;
  const { _id, iocs, createdAt, ...fields } = phishingInvestigation(overrides);
  const inv = await Investigation.create({ ...fields, userId, incidentId: `PHX-20261216-A${String(n).padStart(5, '0')}` });
  for (const i of iocs) await Ioc.create({ ...i, userId, investigationId: inv._id });
  return inv;
}

const path = (id) => `/api/assistant/${id}/messages`;
const post = (id, token, message) => request(app).post(path(id)).set('Authorization', `Bearer ${token}`).send({ message });
const get = (id, token) => request(app).get(path(id)).set('Authorization', `Bearer ${token}`);
const del = (id, token) => request(app).delete(path(id)).set('Authorization', `Bearer ${token}`);

describe('Assistant API: access control and validation', () => {
  it('401 without a token', async () => {
    const id = '65a000000000000000000009';
    expect((await request(app).get(path(id))).status).toBe(401);
    expect((await request(app).post(path(id)).send({ message: 'hi' })).status).toBe(401);
    expect((await request(app).delete(path(id))).status).toBe(401);
  });

  it('400 for bad ids and messages (empty, whitespace, too long, extra keys, non-string)', async () => {
    const { user, token } = await makeUser('a@example.com');
    const inv = await seedInvestigation(user._id);
    expect((await get('not-an-id', token)).status).toBe(400);
    for (const body of [{}, { message: '' }, { message: '   ' }, { message: 'x'.repeat(2001) }, { message: 'hi', extra: 1 }, { message: { $ne: 1 } }]) {
      const res = await request(app).post(path(inv._id)).set('Authorization', `Bearer ${token}`).send(body);
      expect(res.status, JSON.stringify(body).slice(0, 40)).toBe(400);
    }
    expect(await AssistantMessage.countDocuments()).toBe(0);
    expect(client.generate).not.toHaveBeenCalled();
  });

  it("404 for another user's investigation: nothing stored, nothing sent to Gemini", async () => {
    const a = await makeUser('a@example.com');
    const b = await makeUser('b@example.com');
    const inv = await seedInvestigation(a.user._id);
    expect((await post(inv._id, b.token, 'hi')).status).toBe(404);
    expect((await get(inv._id, b.token)).status).toBe(404);
    expect((await del(inv._id, b.token)).status).toBe(404);
    expect((await post('65a000000000000000000009', a.token, 'hi')).status).toBe(404);
    expect(await AssistantMessage.countDocuments()).toBe(0);
    expect(client.generate).not.toHaveBeenCalled();
  });
});

describe('Assistant API: chat', () => {
  it('POST stores both turns and returns 201 { userMessage, assistantMessage }', async () => {
    const { user, token } = await makeUser('a@example.com');
    const inv = await seedInvestigation(user._id);
    const res = await post(inv._id, token, '  Why is this high risk?  ');
    expect(res.status).toBe(201);
    expect(res.body.userMessage).toMatchObject({ role: 'user', content: 'Why is this high risk?', status: 'ok' });
    expect(res.body.assistantMessage).toMatchObject({ role: 'assistant', status: 'ok' });
    expect(res.body.assistantMessage.content).toContain('Recommendation: block it.');
    expect(Object.keys(res.body.assistantMessage).sort()).toEqual(['content', 'createdAt', 'id', 'role', 'status']);
    expect(await AssistantMessage.countDocuments({ investigationId: inv._id, userId: user._id })).toBe(2);

    const sent = client.generate.mock.calls[0][0];
    expect(sent.contents).toContain('Why is this high risk?');
    expect(sent.contents).toContain('R-URL-006');
    expect(sent.contents).not.toMatch(/riley@corp\.example/i);
  });

  it('sends the earlier turns as history on the next question', async () => {
    const { user, token } = await makeUser('a@example.com');
    const inv = await seedInvestigation(user._id);
    await post(inv._id, token, 'first question');
    await post(inv._id, token, 'second question');
    const sent = client.generate.mock.calls[1][0].contents;
    expect(sent).toContain('Analyst: first question');
    expect(sent).toMatch(/Assistant: R-URL-006 matched/);
  });

  it('no consent: 201 with an unavailable assistant message and zero Gemini calls', async () => {
    const { user, token } = await makeUser('a@example.com');
    const inv = await seedInvestigation(user._id, { externalLookupConsent: false });
    const res = await post(inv._id, token, 'hello');
    expect(res.status).toBe(201);
    expect(res.body.assistantMessage).toMatchObject({ status: 'unavailable', content: NO_CONSENT_CONTENT });
    expect(client.generate).not.toHaveBeenCalled();
    expect(await AssistantMessage.countDocuments()).toBe(2);
  });

  it('Gemini failure: both messages stored, assistant status unavailable, HTTP 201', async () => {
    const { user, token } = await makeUser('a@example.com');
    const inv = await seedInvestigation(user._id);
    client.generate.mockRejectedValueOnce(Object.assign(new Error('quota'), { status: 429 }));
    const res = await post(inv._id, token, 'hello');
    expect(res.status).toBe(201);
    expect(res.body.assistantMessage.status).toBe('unavailable');
    expect(res.body.assistantMessage.content).toMatch(/^AI assistant unavailable: /);
    const stored = await AssistantMessage.findOne({ role: 'assistant' }).lean();
    expect(stored.reason).toBe('rate_limited');
  });

  it('GET lists turns oldest first; DELETE clears only this investigation (204)', async () => {
    const { user, token } = await makeUser('a@example.com');
    const inv = await seedInvestigation(user._id);
    const other = await seedInvestigation(user._id);
    await post(inv._id, token, 'q1');
    await post(inv._id, token, 'q2');
    await post(other._id, token, 'other');

    const list = await get(inv._id, token);
    expect(list.status).toBe(200);
    expect(list.body.messages.map((m) => [m.role, m.role === 'user' ? m.content : '…'])).toEqual([['user', 'q1'], ['assistant', '…'], ['user', 'q2'], ['assistant', '…']]);

    const cleared = await del(inv._id, token);
    expect(cleared.status).toBe(204);
    expect((await get(inv._id, token)).body.messages).toEqual([]);
    expect((await get(other._id, token)).body.messages).toHaveLength(2);
  });

  it('GET returns at most 200 messages (the latest ones)', async () => {
    const { user, token } = await makeUser('a@example.com');
    const inv = await seedInvestigation(user._id);
    const base = Date.now() - 1_000_000;
    await AssistantMessage.insertMany(Array.from({ length: 205 }, (_, i) => ({
      userId: user._id, investigationId: inv._id, role: 'user', content: `m${i}`, status: 'ok', createdAt: new Date(base + i * 1000)
    })));
    const res = await get(inv._id, token);
    expect(res.body.messages).toHaveLength(200);
    expect(res.body.messages[0].content).toBe('m5');
    expect(res.body.messages[199].content).toBe('m204');
  });
});
