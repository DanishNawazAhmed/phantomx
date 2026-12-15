import { describe, it, expect, beforeAll, afterAll, beforeEach } from 'vitest';
import express from 'express';
import request from 'supertest';
import { startDb, clearDb, stopDb } from '../helpers/db.js';
import { createApp } from '../../src/app.js';
import { User } from '../../src/models/User.js';
import { getEnv } from '../../src/config/env.js';
import { investigationsRouter } from '../../src/routes/investigations.js';
import { errorHandler, notFoundHandler } from '../../src/middleware/errorHandler.js';

// Mirrors app.js for the investigations router. routes/index.js does not mount it yet (Rex's file),
// so the preview route is exercised through this app. Registration still goes through createApp().
function buildPreviewApp() {
  const app = express();
  app.use(express.json({ limit: getEnv().MAX_EML_BYTES + 64 * 1024 }));
  app.use('/api/investigations', investigationsRouter());
  app.use(notFoundHandler);
  app.use(errorHandler);
  return app;
}

const ENDPOINT = '/api/investigations/preview';
const EML = [
  'From: "Sam Example" <sam@example.org>',
  'To: riley@example.net',
  'Subject: Meeting notes',
  'Date: Mon, 1 Jun 2026 09:00:00 +0000',
  'MIME-Version: 1.0',
  'Content-Type: text/plain; charset=utf-8',
  '',
  'See https://docs.example.org/notes for details.',
  ''
].join('\r\n');
const MAX_BYTES = 5 * 1024 * 1024;

let app;
let token;

beforeAll(async () => {
  await startDb();
  await User.init();
});
afterAll(stopDb);
beforeEach(async () => {
  await clearDb();
  const authed = createApp();
  const res = await request(authed)
    .post('/api/auth/register')
    .send({ email: 'analyst@example.com', password: 'CorrectHorse42', displayName: 'Test Analyst' });
  token = res.body.token;
  app = buildPreviewApp(); // fresh rate-limit counters per test
});

const preview = () => request(app).post(ENDPOINT);

describe('POST /api/investigations/preview', () => {
  it('returns 401 without a token', async () => {
    const res = await preview().send({ rawEmail: EML });
    expect(res.status).toBe(401);
    expect(res.body.error.code).toBe('UNAUTHORIZED');
  });

  it('returns 200 with a safe preview for an .eml upload', async () => {
    const res = await preview()
      .set('Authorization', `Bearer ${token}`)
      .attach('file', Buffer.from(EML), { filename: 'sample.eml', contentType: 'message/rfc822' });
    expect(res.status).toBe(200);
    expect(res.body).toEqual({
      metadata: {
        subject: 'Meeting notes',
        from: { name: 'Sam Example', address: 'sam@example.org', domain: 'example.org' },
        to: [{ name: '', address: 'riley@example.net' }],
        replyTo: null,
        returnPath: null,
        date: '2026-06-01T09:00:00.000Z',
        messageId: null
      },
      textPreview: expect.stringContaining('See https://docs.example.org/notes'),
      hasHtml: false,
      urlCount: 1,
      attachments: []
    });
  });

  it('returns 200 for a JSON rawEmail body', async () => {
    const res = await preview().set('Authorization', `Bearer ${token}`).send({ rawEmail: EML });
    expect(res.status).toBe(200);
    expect(res.body.metadata.subject).toBe('Meeting notes');
  });

  it('returns 200 for a pasted body with no headers', async () => {
    const res = await preview()
      .set('Authorization', `Bearer ${token}`)
      .send({ rawEmail: 'Hello, please see https://example.com/x today.' });
    expect(res.status).toBe(200);
    expect(res.body.metadata.from).toBeNull();
    expect(res.body.urlCount).toBe(1);
  });

  it('returns 400 VALIDATION_ERROR for an empty JSON rawEmail', async () => {
    const res = await preview().set('Authorization', `Bearer ${token}`).send({ rawEmail: '' });
    expect(res.status).toBe(400);
    expect(res.body.error.code).toBe('VALIDATION_ERROR');
  });

  it('returns 400 INVALID_EMAIL for a whitespace-only rawEmail', async () => {
    const res = await preview().set('Authorization', `Bearer ${token}`).send({ rawEmail: '   ' });
    expect(res.status).toBe(400);
    expect(res.body.error.code).toBe('INVALID_EMAIL');
  });

  it('returns 400 for a request with neither a file nor rawEmail', async () => {
    const res = await preview().set('Authorization', `Bearer ${token}`).send({});
    expect(res.status).toBe(400);
    expect(res.body.error.code).toBe('VALIDATION_ERROR');
  });

  it('returns 400 UNSUPPORTED_EMAIL for a non-.eml upload', async () => {
    const res = await preview()
      .set('Authorization', `Bearer ${token}`)
      .attach('file', Buffer.from(EML), { filename: 'sample.txt', contentType: 'text/plain' });
    expect(res.status).toBe(400);
    expect(res.body.error.code).toBe('UNSUPPORTED_EMAIL');
  });

  it('returns 413 PAYLOAD_TOO_LARGE for an upload over MAX_EML_BYTES', async () => {
    const res = await preview()
      .set('Authorization', `Bearer ${token}`)
      .attach('file', Buffer.alloc(MAX_BYTES + 1, 0x61), { filename: 'big.eml', contentType: 'message/rfc822' });
    expect(res.status).toBe(413);
    expect(res.body.error.code).toBe('PAYLOAD_TOO_LARGE');
  });

  it('returns 413 PAYLOAD_TOO_LARGE for a JSON rawEmail over the body limit', async () => {
    const res = await preview()
      .set('Authorization', `Bearer ${token}`)
      .send({ rawEmail: 'a'.repeat(MAX_BYTES + 128 * 1024) }); // above the JSON body limit (cap + 64 KB)
    expect(res.status).toBe(413);
    expect(res.body.error.code).toBe('PAYLOAD_TOO_LARGE');
  });
});
