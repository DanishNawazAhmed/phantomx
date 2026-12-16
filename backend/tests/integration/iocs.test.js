// GET /api/iocs and GET /api/iocs/export. Synthetic data only, no network.
// The router is mounted on a small test app so this file does not depend on routes/index.js wiring.
import { describe, it, expect, beforeAll, afterAll, beforeEach } from 'vitest';
import express from 'express';
import request from 'supertest';
import mongoose from 'mongoose';
import { startDb, clearDb, stopDb } from '../helpers/db.js';
import { iocsRouter } from '../../src/routes/iocs.js';
import { errorHandler, notFoundHandler } from '../../src/middleware/errorHandler.js';
import { signToken } from '../../src/middleware/requireAuth.js';
import { User } from '../../src/models/User.js';
import { Ioc } from '../../src/models/Ioc.js';
import { EXPORT_MAX_ROWS } from '../../src/controllers/iocsController.js';

let app;
let userA;
let userB;
let tokenA;
let tokenB;
const invA1 = new mongoose.Types.ObjectId();
const invA2 = new mongoose.Types.ObjectId();
const invB = new mongoose.Types.ObjectId();

function buildApp() {
  const a = express();
  a.use('/api/iocs', iocsRouter());
  a.use(notFoundHandler);
  a.use(errorHandler);
  return a;
}

const get = (path, token) => {
  const r = request(app).get(path);
  return token ? r.set('Authorization', `Bearer ${token}`) : r;
};

beforeAll(async () => {
  await startDb();
  await Promise.all([User.init(), Ioc.init()]);
  app = buildApp();
});
afterAll(stopDb);

beforeEach(async () => {
  await clearDb();
  userA = await User.create({ email: 'a@example.com', passwordHash: 'x', displayName: 'A' });
  userB = await User.create({ email: 'b@example.com', passwordHash: 'x', displayName: 'B' });
  tokenA = signToken(userA._id);
  tokenB = signToken(userB._id);
  await Ioc.create([
    { userId: userA._id, investigationId: invA1, value: 'https://login.phx-bank.test/verify', defangedValue: 'hxxps://login[.]phx-bank[.]test/verify', type: 'url', sourceLocation: 'body_html', reputationStatus: 'malicious', confidence: 'high', evidence: 'href in body' },
    { userId: userA._id, investigationId: invA1, value: '203.0.113.9', defangedValue: '203[.]0[.]113[.]9', type: 'ipv4', sourceLocation: 'received_hop', reputationStatus: 'not_checked', confidence: 'medium' },
    { userId: userA._id, investigationId: invA2, value: '=HYPERLINK("http://x.test")', type: 'filename', sourceLocation: 'attachment', reputationStatus: 'unknown', confidence: 'low', evidence: '+cmd' },
    { userId: userB._id, investigationId: invB, value: 'secret-b.example.net', defangedValue: 'secret-b[.]example[.]net', type: 'domain', sourceLocation: 'from', reputationStatus: 'clean', confidence: 'low' }
  ]);
});

describe('GET /api/iocs', () => {
  it('requires auth', async () => {
    expect((await get('/api/iocs')).status).toBe(401);
    expect((await get('/api/iocs/export')).status).toBe(401);
  });

  it("lists only the caller's IOCs, newest first, without userId", async () => {
    const res = await get('/api/iocs', tokenA);
    expect(res.status).toBe(200);
    expect(res.body.total).toBe(3);
    expect(res.body.page).toBe(1);
    expect(res.body.limit).toBe(20);
    const values = res.body.items.map((i) => i.value);
    expect(values).not.toContain('secret-b.example.net');
    for (const item of res.body.items) {
      expect(item).not.toHaveProperty('userId');
      expect(item.id).toMatch(/^[a-f0-9]{24}$/);
    }
  });

  it('filters by type, reputationStatus, investigationId and q', async () => {
    expect((await get('/api/iocs?type=ipv4', tokenA)).body.items.map((i) => i.value)).toEqual(['203.0.113.9']);
    expect((await get('/api/iocs?reputationStatus=malicious', tokenA)).body.total).toBe(1);
    expect((await get(`/api/iocs?investigationId=${invA2}`, tokenA)).body.total).toBe(1);
    expect((await get('/api/iocs?q=PHX-BANK', tokenA)).body.total).toBe(1);
    expect((await get('/api/iocs?q=phx-bank[.]test', tokenA)).body.total).toBe(1); // defanged search, regex chars escaped
  });

  it("returns nothing for another user's investigationId (no cross-user leak)", async () => {
    const res = await get(`/api/iocs?investigationId=${invB}`, tokenA);
    expect(res.status).toBe(200);
    expect(res.body).toMatchObject({ items: [], total: 0 });
  });

  it('paginates', async () => {
    const p1 = await get('/api/iocs?limit=2&page=1', tokenA);
    const p2 = await get('/api/iocs?limit=2&page=2', tokenA);
    expect(p1.body.items).toHaveLength(2);
    expect(p2.body.items).toHaveLength(1);
    expect(new Set([...p1.body.items, ...p2.body.items].map((i) => i.id)).size).toBe(3);
  });

  it('rejects invalid or unknown query input', async () => {
    for (const qs of ['limit=101', 'page=0', 'type=hash', 'investigationId=nope', 'userId=abc', 'q[$ne]=x', `q=${'a'.repeat(201)}`]) {
      expect((await get(`/api/iocs?${qs}`, tokenA)).status, qs).toBe(400);
    }
  });

  it('treats a NoSQL operator in q as text', async () => {
    const res = await get('/api/iocs?q=.*', tokenA);
    expect(res.status).toBe(200);
    expect(res.body.total).toBe(0);
  });
});

describe('GET /api/iocs/export', () => {
  it('defaults to a defanged CSV download with formula cells neutralised', async () => {
    const res = await get('/api/iocs/export', tokenA);
    expect(res.status).toBe(200);
    expect(res.headers['content-type']).toMatch(/^text\/csv/);
    expect(res.headers['content-disposition']).toMatch(/^attachment; filename="phantomx-iocs-\d{8}\.csv"$/);
    expect(res.headers['cache-control']).toBe('no-store');
    expect(res.headers['x-phantomx-export-truncated']).toBe('false');
    const text = res.text;
    expect(text).toContain('"hxxps://login[.]phx-bank[.]test/verify"');
    expect(text).not.toContain('"https://login.phx-bank.test/verify"');
    expect(text).toContain(`"'=HYPERLINK(""http://x.test"")"`);
    expect(text).toContain(`"'+cmd"`);
    expect(text).not.toContain('secret-b');
    expect(text.trim().split('\r\n')).toHaveLength(4); // header + 3 rows
  });

  it('exports raw values when defanged=false', async () => {
    const res = await get('/api/iocs/export?defanged=false&type=url', tokenA);
    expect(res.text).toContain('"https://login.phx-bank.test/verify"');
  });

  it('exports JSON with the same filters', async () => {
    const res = await get('/api/iocs/export?format=json&type=ipv4', tokenA);
    expect(res.status).toBe(200);
    expect(res.headers['content-type']).toMatch(/^application\/json/);
    expect(res.headers['content-disposition']).toMatch(/filename="phantomx-iocs-\d{8}\.json"/);
    const body = JSON.parse(res.text);
    expect(body).toMatchObject({ defanged: true, count: 1, truncated: false });
    expect(body.items[0]).toMatchObject({ value: '203[.]0[.]113[.]9', type: 'ipv4', investigationId: String(invA1) });
    expect(body.items[0]).not.toHaveProperty('userId');
  });

  it("never exports another user's IOCs", async () => {
    const res = await get('/api/iocs/export?format=json', tokenB);
    const body = JSON.parse(res.text);
    expect(body.items.map((i) => i.value)).toEqual(['secret-b[.]example[.]net']);
  });

  it('defangs links, addresses and the IOC domain inside evidence text too (CSV and JSON)', async () => {
    await Ioc.create({
      userId: userA._id, investigationId: invA2, value: 'evil-host.test', type: 'domain', sourceLocation: 'body_html', confidence: 'high',
      evidence: 'Host of URL https://evil-host.test/x (sender bad@mailer.test, hop 198.51.100.7); bare evil-host.test'
    });
    const csv = (await get('/api/iocs/export?format=csv', tokenA)).text;
    const row = csv.split('\r\n').find((l) => l.includes('evil-host'));
    expect(row).toContain('hxxps://evil-host[.]test/x');
    expect(row).toContain('bad[@]mailer[.]test');
    expect(row).toContain('198[.]51[.]100[.]7');
    expect(row).toContain('bare evil-host[.]test');
    expect(csv.split('\r\n').filter((l) => !l.includes('HYPERLINK')).join('\n')).not.toMatch(/https?:\/\//);

    const json = JSON.parse((await get('/api/iocs/export?format=json', tokenA)).text);
    expect(JSON.stringify(json.items.filter((i) => i.type !== 'filename'))).not.toMatch(/https?:\/\//);
    const raw = JSON.parse((await get('/api/iocs/export?format=json&defanged=false', tokenA)).text);
    expect(raw.items.find((i) => i.value === 'evil-host.test').evidence).toContain('https://evil-host.test/x');
  });

  it('rejects an unknown format or flag value', async () => {
    expect((await get('/api/iocs/export?format=xml', tokenA)).status).toBe(400);
    expect((await get('/api/iocs/export?defanged=yes', tokenA)).status).toBe(400);
    expect((await get('/api/iocs/export?page=1', tokenA)).status).toBe(400);
  });

  it(`caps the export at ${EXPORT_MAX_ROWS} rows and says so`, async () => {
    const extra = Array.from({ length: EXPORT_MAX_ROWS }, (_, i) => ({
      userId: userA._id, investigationId: invA2, value: `h${i}.phx-bulk.test`, type: 'domain', sourceLocation: 'body_text', confidence: 'low'
    }));
    await Ioc.insertMany(extra);
    const res = await get('/api/iocs/export?format=json', tokenA);
    const body = JSON.parse(res.text);
    expect(res.headers['x-phantomx-export-truncated']).toBe('true');
    expect(body).toMatchObject({ count: EXPORT_MAX_ROWS, truncated: true });
  });

  it('rate-limits export per user after auth (30 per window)', async () => {
    const fresh = buildApp();
    const hit = (token) => request(fresh).get('/api/iocs/export?format=xml').set('Authorization', `Bearer ${token}`);
    expect((await request(fresh).get('/api/iocs/export')).status).toBe(401);
    for (let i = 0; i < 30; i += 1) expect((await hit(tokenA)).status).toBe(400);
    const limited = await hit(tokenA);
    expect(limited.status).toBe(429);
    expect(limited.body.error.code).toBe('RATE_LIMITED');
    expect((await hit(tokenB)).status).toBe(400);
  });
});
