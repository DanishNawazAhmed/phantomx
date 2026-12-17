import { describe, it, expect, beforeAll, afterAll, beforeEach } from 'vitest';
import request from 'supertest';
import jwt from 'jsonwebtoken';
import { startDb, clearDb, stopDb } from '../helpers/db.js';
import { createApp } from '../../src/app.js';
import { User } from '../../src/models/User.js';

let app;
const user = { email: 'Analyst@Example.com', password: 'CorrectHorse42', displayName: 'Test Analyst' };

beforeAll(async () => {
  await startDb();
  await User.init(); // build unique index before duplicate tests
});
afterAll(stopDb);
beforeEach(async () => {
  await clearDb();
  app = createApp(); // fresh rate-limit counters per test
});

const register = (body = user) => request(app).post('/api/auth/register').send(body);

describe('GET /api/health', () => {
  it('reports ok with db up, without auth', async () => {
    const res = await request(app).get('/api/health');
    expect(res.status).toBe(200);
    expect(res.body).toMatchObject({ status: 'ok', db: 'up' });
    expect(res.body).not.toHaveProperty('version'); // Phase 8 A12 (D-10)
  });

  it('sets security headers from helmet', async () => {
    const res = await request(app).get('/api/health');
    expect(res.headers['x-content-type-options']).toBe('nosniff');
    expect(res.headers['x-powered-by']).toBeUndefined();
  });
});

describe('POST /api/auth/register', () => {
  it('creates a user, lowercases the email and returns a token', async () => {
    const res = await register();
    expect(res.status).toBe(201);
    expect(res.body.token).toEqual(expect.any(String));
    expect(res.body.user).toEqual({ id: expect.any(String), email: 'analyst@example.com', displayName: 'Test Analyst' });
    expect(JSON.stringify(res.body)).not.toMatch(/passwordHash/);
    const stored = await User.findOne({ email: 'analyst@example.com' }).select('+passwordHash');
    expect(stored.passwordHash).not.toBe(user.password);
  });

  it('rejects a duplicate email with 409 EMAIL_TAKEN', async () => {
    await register();
    const res = await register({ ...user, email: 'analyst@example.com' });
    expect(res.status).toBe(409);
    expect(res.body.error.code).toBe('EMAIL_TAKEN');
  });

  it.each([
    ['weak password (no digit)', { ...user, password: 'onlyletters' }],
    ['short password', { ...user, password: 'abc12' }],
    ['bad email', { ...user, email: 'not-an-email' }],
    ['missing displayName', { email: user.email, password: user.password }],
    ['unknown extra field', { ...user, role: 'admin' }]
  ])('rejects %s with 400 VALIDATION_ERROR', async (_name, body) => {
    const res = await register(body);
    expect(res.status).toBe(400);
    expect(res.body.error.code).toBe('VALIDATION_ERROR');
    expect(res.body.error.details.length).toBeGreaterThan(0);
  });
});

describe('POST /api/auth/login', () => {
  beforeEach(() => register());

  it('returns a token for correct credentials (email case-insensitive)', async () => {
    const res = await request(app).post('/api/auth/login').send({ email: 'ANALYST@example.com', password: user.password });
    expect(res.status).toBe(200);
    expect(res.body.user.email).toBe('analyst@example.com');
  });

  it('returns the same generic 401 for a wrong password and an unknown email', async () => {
    const wrong = await request(app).post('/api/auth/login').send({ email: user.email, password: 'WrongPass99' });
    const unknown = await request(app).post('/api/auth/login').send({ email: 'nobody@example.com', password: 'WrongPass99' });
    expect(wrong.status).toBe(401);
    expect(unknown.status).toBe(401);
    expect(wrong.body).toEqual(unknown.body);
    expect(wrong.body.error.message).toBe('Invalid email or password');
  });

  it('blocks a NoSQL operator injection in the email field', async () => {
    const res = await request(app).post('/api/auth/login').send({ email: { $gt: '' }, password: { $gt: '' } });
    expect(res.status).toBe(400);
    expect(res.body.error.code).toBe('VALIDATION_ERROR');
  });

  it('rate-limits repeated attempts with 429 RATE_LIMITED', async () => {
    const fresh = createApp();
    let last;
    for (let i = 0; i < 11; i += 1) {
      last = await request(fresh).post('/api/auth/login').send({ email: user.email, password: 'WrongPass99' });
    }
    expect(last.status).toBe(429);
    expect(last.body.error.code).toBe('RATE_LIMITED');
  });
});

describe('GET /api/auth/me', () => {
  it('returns 401 without a token', async () => {
    const res = await request(app).get('/api/auth/me');
    expect(res.status).toBe(401);
    expect(res.body.error.code).toBe('UNAUTHORIZED');
  });

  it('returns the profile with settings for a valid token', async () => {
    const { body } = await register();
    const res = await request(app).get('/api/auth/me').set('Authorization', `Bearer ${body.token}`);
    expect(res.status).toBe(200);
    expect(res.body.user).toMatchObject({ email: 'analyst@example.com', settings: { externalLookupDefault: false } });
    expect(JSON.stringify(res.body)).not.toMatch(/passwordHash/);
  });

  it('rejects a token signed with another secret', async () => {
    const { body } = await register();
    const forged = jwt.sign({ sub: body.user.id }, 'another-secret-another-secret-another-secret');
    const res = await request(app).get('/api/auth/me').set('Authorization', `Bearer ${forged}`);
    expect(res.status).toBe(401);
  });

  it('rejects an alg=none token', async () => {
    const { body } = await register();
    const none = jwt.sign({ sub: body.user.id }, null, { algorithm: 'none' });
    const res = await request(app).get('/api/auth/me').set('Authorization', `Bearer ${none}`);
    expect(res.status).toBe(401);
  });

  it('rejects a valid token for a deleted user', async () => {
    const { body } = await register();
    await User.deleteMany({});
    const res = await request(app).get('/api/auth/me').set('Authorization', `Bearer ${body.token}`);
    expect(res.status).toBe(401);
  });
});

describe('error handling', () => {
  it('returns JSON 404 for unknown API routes', async () => {
    const res = await request(app).get('/api/does-not-exist');
    expect(res.status).toBe(404);
    expect(res.body.error.code).toBe('NOT_FOUND');
  });

  it('returns 400 for malformed JSON', async () => {
    const res = await request(app).post('/api/auth/login').set('Content-Type', 'application/json').send('{"email":');
    expect(res.status).toBe(400);
    expect(res.body.error.code).toBe('VALIDATION_ERROR');
  });
});
