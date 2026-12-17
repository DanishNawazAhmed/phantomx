import { describe, it, expect, beforeAll, afterAll, beforeEach, afterEach, vi } from 'vitest';
import request from 'supertest';
import express from 'express';
import bcrypt from 'bcryptjs';
import { startDb, clearDb, stopDb } from '../helpers/db.js';
import { createApp } from '../../src/app.js';
import { resetEnvCache } from '../../src/config/env.js';
import { User } from '../../src/models/User.js';
import { Investigation } from '../../src/models/Investigation.js';
import { LIMITS, LOGIN_FAILURES_PER_ACCOUNT, LOGIN_FAILURES_PER_ACCOUNT_IP, makeLoginAccountLimiter, loginEmailTag } from '../../src/middleware/rateLimiters.js';
import { validate } from '../../src/middleware/validate.js';
import { errorHandler } from '../../src/middleware/errorHandler.js';
import { asyncHandler } from '../../src/utils/asyncHandler.js';
import { loginSchema, registerSchema } from '../../src/validators/auth.js';
import * as authController from '../../src/controllers/authController.js';

// Phase 8 Lane A security fixes from docs/phase8/security-findings.md (synthetic data only):
// A7 D-02, A8 D-03, A9 D-04, A11 D-07, A12 D-10, A13 D-11, A14 D-13, A15 D-15.
const RLO = '\u202E';
const BIDI_ANY = /[\u061C\u200E\u200F\u202A-\u202E\u2066-\u2069]/;
const PASSWORD = 'CorrectHorse42';
// A strong synthetic secret: on Vercel the stricter JWT_SECRET rules (review F4) refuse the vitest one.
const DEPLOY_SECRET = 'Zr8Lq2Wv6Nx1Kp9Tb4Hm7Cd3Fs5Gj0YaQ';

/** Run fn with extra process.env values, then restore them and the env cache. */
async function withEnv(vars, fn) {
  const saved = Object.fromEntries(Object.keys(vars).map((k) => [k, process.env[k]]));
  Object.assign(process.env, vars);
  resetEnvCache();
  try {
    return await fn();
  } finally {
    for (const [k, v] of Object.entries(saved)) {
      if (v === undefined) delete process.env[k];
      else process.env[k] = v;
    }
    resetEnvCache();
  }
}

async function register(app, email, displayName = 'Analyst') {
  const res = await request(app).post('/api/auth/register').send({ email, password: PASSWORD, displayName });
  return res;
}

const login = (app, email, password, ip) => {
  const req = request(app).post('/api/auth/login').send({ email, password });
  return ip ? req.set('X-Forwarded-For', ip) : req;
};

beforeAll(async () => {
  await startDb();
  await User.init();
});
afterAll(stopDb);
beforeEach(clearDb);
afterEach(() => vi.restoreAllMocks());

describe('A7 (D-02, QA-2): stack traces only with DEBUG_ERRORS', () => {
  async function forced500(app) {
    const { body } = await register(app, 'stack@example.test');
    vi.spyOn(User, 'findById').mockImplementation(() => { throw new Error('synthetic failure'); });
    return request(app).get('/api/auth/me').set('Authorization', `Bearer ${body.token}`);
  }

  it('development without the opt-in: generic 500, no stack', async () => {
    await withEnv({ NODE_ENV: 'development' }, async () => {
      const res = await forced500(createApp());
      expect(res.status).toBe(500);
      expect(res.body.error).toEqual({ code: 'INTERNAL', message: 'Something went wrong' });
    });
  });

  it('development on Vercel with DEBUG_ERRORS=true: still no stack', async () => {
    await withEnv({ NODE_ENV: 'development', DEBUG_ERRORS: 'true', VERCEL: '1', JWT_SECRET: DEPLOY_SECRET }, async () => {
      const res = await forced500(createApp());
      expect(res.status).toBe(500);
      expect(res.body.error).not.toHaveProperty('stack');
    });
  });

  it('local development with DEBUG_ERRORS=true: the stack is shown for an unexpected error', async () => {
    await withEnv({ NODE_ENV: 'development', DEBUG_ERRORS: 'true' }, async () => {
      const res = await forced500(createApp());
      expect(res.status).toBe(500);
      expect(res.body.error.stack).toMatch(/synthetic failure/);
    });
  });
});

/**
 * The real login validator, account limiters and controller, without the per-IP auth limiter
 * (10 requests per IP), so each account limiter can be tested on its own.
 */
function throttleApp(opts) {
  const app = express();
  app.set('trust proxy', 1);
  app.use(express.json());
  app.post('/api/auth/login', validate({ body: loginSchema }), ...makeLoginAccountLimiter(opts), asyncHandler(authController.login));
  app.use(errorHandler);
  return app;
}

/** A user with a cheap (cost 4) hash, so many logins stay fast. */
const seedUser = async (email, password = PASSWORD) =>
  User.create({ email, passwordHash: bcrypt.hashSync(password, 4), displayName: 'Analyst' });

describe('A9 (D-04, review F1): per-account login throttle and trust proxy', () => {
  it('one attacker IP cannot lock the real user out: 10 failures lock only that IP for that account', async () => {
    await withEnv({ TRUST_PROXY: '1' }, async () => {
      const app = createApp();
      expect(app.get('trust proxy')).toBe(1);
      await register(app, 'victim@example.test');
      for (let i = 0; i < LOGIN_FAILURES_PER_ACCOUNT_IP; i += 1) {
        const res = await login(app, 'victim@example.test', 'WrongHorse42', '198.51.100.7');
        expect(res.status, `attempt ${i + 1}`).toBe(401);
      }
      expect((await login(app, 'victim@example.test', PASSWORD, '198.51.100.7')).status).toBe(429);
      // The real user, from their own IP and with any email case, still gets in.
      const real = await login(app, 'VICTIM@Example.TEST', PASSWORD, '192.0.2.44');
      expect(real.status).toBe(200);
    });
  });

  it(`per account + IP: ${LOGIN_FAILURES_PER_ACCOUNT_IP} failures per 15 minutes, any email case`, async () => {
    const app = throttleApp();
    await seedUser('ipkey@example.test');
    for (let i = 0; i < LOGIN_FAILURES_PER_ACCOUNT_IP; i += 1) {
      expect((await login(app, 'ipkey@example.test', 'WrongHorse42', '198.51.100.9')).status).toBe(401);
    }
    const locked = await login(app, 'IPKEY@example.test', PASSWORD, '198.51.100.9');
    expect(locked.status).toBe(429);
    expect(locked.body.error.code).toBe('RATE_LIMITED');
    expect(locked.headers['ratelimit-policy']).toBe(`${LOGIN_FAILURES_PER_ACCOUNT_IP};w=900`);
    expect((await login(app, 'ipkey@example.test', PASSWORD, '198.51.100.10')).status).toBe(200);
  });

  it(`account ceiling: ${LOGIN_FAILURES_PER_ACCOUNT} failures across rotating IPs lock the account everywhere`, async () => {
    const app = throttleApp();
    await seedUser('ceiling@example.test');
    await seedUser('bystander@example.test');
    for (let i = 0; i < LOGIN_FAILURES_PER_ACCOUNT; i += 1) {
      const res = await login(app, 'ceiling@example.test', 'WrongHorse42', `198.51.${100 + Math.floor(i / 200)}.${(i % 200) + 1}`);
      expect(res.status, `attempt ${i + 1}`).toBe(401);
    }
    const locked = await login(app, 'Ceiling@Example.test', PASSWORD, '203.0.113.250');
    expect(locked.status).toBe(429);
    expect(locked.headers['ratelimit-policy']).toBe(`${LOGIN_FAILURES_PER_ACCOUNT};w=900`);
    // Another account from the same addresses is not affected.
    expect((await login(app, 'bystander@example.test', PASSWORD, '198.51.100.1')).status).toBe(200);
  });

  it('unknown emails are throttled the same way (the 429 does not reveal accounts)', async () => {
    const app = throttleApp({ perIp: 3, ceiling: 5 });
    for (let i = 0; i < 3; i += 1) expect((await login(app, 'nobody@example.test', 'WrongHorse42', '203.0.113.1')).status).toBe(401);
    expect((await login(app, 'nobody@example.test', 'WrongHorse42', '203.0.113.1')).status).toBe(429);
    expect((await login(app, 'nobody@example.test', 'WrongHorse42', '203.0.113.2')).status).toBe(401);
    expect((await login(app, 'nobody@example.test', 'WrongHorse42', '203.0.113.3')).status).toBe(401);
    expect((await login(app, 'nobody@example.test', 'WrongHorse42', '203.0.113.4')).status).toBe(429); // ceiling of 5
  });

  it('successful logins are not counted as failures', async () => {
    const app = throttleApp({ perIp: 3, ceiling: 100 });
    await seedUser('busy@example.test');
    const ip = '192.0.2.10';
    for (let i = 0; i < 2; i += 1) expect((await login(app, 'busy@example.test', 'WrongHorse42', ip)).status).toBe(401);
    for (let i = 0; i < 3; i += 1) expect((await login(app, 'busy@example.test', PASSWORD, ip)).status).toBe(200);
    expect((await login(app, 'busy@example.test', 'WrongHorse42', ip)).status).toBe(401); // 3rd failure
    expect((await login(app, 'busy@example.test', PASSWORD, ip)).status).toBe(429);
  });

  it('counter keys hold an HMAC of the email (keyed from JWT_SECRET), not the address or a plain hash', async () => {
    const tag = loginEmailTag(' Someone@Example.TEST ');
    expect(tag).toBe(loginEmailTag('someone@example.test'));
    expect(tag).toMatch(/^[0-9a-f]{64}$/);
    const { createHash } = await import('node:crypto');
    expect(tag).not.toBe(createHash('sha256').update('someone@example.test').digest('hex'));
    const other = await withEnv({ JWT_SECRET: DEPLOY_SECRET }, async () => loginEmailTag('someone@example.test'));
    expect(other).not.toBe(tag);
  });

  it('without a proxy, a rotating X-Forwarded-For does not change the IP key', async () => {
    const app = createApp(); // TRUST_PROXY unset, not on Vercel
    expect(app.get('trust proxy')).toBe(false);
    let last;
    for (let i = 0; i <= LIMITS.auth; i += 1) {
      // Different emails, so only the per-IP auth limiter can trigger.
      last = await login(app, `spray${i}@example.test`, 'WrongHorse42', `198.51.100.${i + 1}`);
      if (i < LIMITS.auth) expect(last.status, `attempt ${i + 1}`).toBe(401);
    }
    expect(last.status).toBe(429);
  });

  it('on Vercel one proxy hop is trusted by default', async () => {
    await withEnv({ VERCEL: '1', JWT_SECRET: DEPLOY_SECRET }, async () => {
      expect(createApp().get('trust proxy')).toBe(1);
    });
    await withEnv({ VERCEL: '1', TRUST_PROXY: 'false', JWT_SECRET: DEPLOY_SECRET }, async () => {
      expect(createApp().get('trust proxy')).toBe(1); // review F5
    });
  });
});

describe('A8 (D-03): bidi controls are not stored or shown', () => {
  const raw = [
    `From: "Pay${RLO}roll" <billing@sender.example.test>`,
    'To: analyst@example.test',
    `Subject: report ${RLO}gnp.exe`,
    'Date: Thu, 17 Dec 2026 09:00:00 +0000',
    'Message-ID: <bidi-int@sender.example.test>',
    'MIME-Version: 1.0',
    'Content-Type: multipart/mixed; boundary="b1"',
    '',
    '--b1',
    'Content-Type: text/plain; charset=utf-8',
    '',
    'See the attached file.',
    '--b1',
    'Content-Type: application/octet-stream',
    `Content-Disposition: attachment; filename="invoice${RLO}fdp.exe"`,
    'Content-Transfer-Encoding: base64',
    '',
    Buffer.from('hello').toString('base64'),
    '--b1--',
    ''
  ].join('\r\n');

  it('register strips them from displayName, and a name made only of them is refused', async () => {
    const app = createApp();
    const ok = await register(app, 'bidi-name@example.test', `Ana${RLO}lyst`);
    expect(ok.status).toBe(201);
    expect(ok.body.user.displayName).toBe('Analyst');
    expect((await User.findOne({ email: 'bidi-name@example.test' }).lean()).displayName).toBe('Analyst');
    const bad = await register(app, 'bidi-only@example.test', `${RLO}\u2066`);
    expect(bad.status).toBe(400);
    expect(bad.body.error.code).toBe('VALIDATION_ERROR');
  });

  it('investigation subject, sender name, attachment name, detections, IOCs and both exports are clean', async () => {
    const app = createApp();
    const { body } = await register(app, 'bidi-inv@example.test');
    const auth = { Authorization: `Bearer ${body.token}` };
    const created = await request(app).post('/api/investigations').set(auth).send({ rawEmail: raw, externalLookupConsent: false });
    expect(created.status).toBe(201);
    const id = created.body.investigation.id;

    const { body: got } = await request(app).get(`/api/investigations/${id}`).set(auth);
    const inv = got.investigation;
    expect(inv.email.subject).toBe('report gnp.exe');
    expect(inv.email.from.name).toBe('Payroll');
    expect(inv.email.attachments[0]).toMatchObject({ filename: 'invoicefdp.exe', hadBidiOverride: true });
    expect(inv.detections.map((d) => d.ruleId)).toEqual(expect.arrayContaining(['R-ATT-007', 'R-SE-006']));
    expect(JSON.stringify(inv)).not.toMatch(BIDI_ANY);

    const iocs = await request(app).get('/api/iocs').query({ investigationId: id }).set(auth);
    expect(iocs.body.items.some((i) => i.type === 'filename' && i.value === 'invoicefdp.exe')).toBe(true);
    expect(JSON.stringify(iocs.body)).not.toMatch(BIDI_ANY);

    for (const defanged of ['true', 'false']) {
      const csv = await request(app).get('/api/iocs/export').query({ format: 'csv', defanged, investigationId: id }).set(auth);
      expect(csv.status).toBe(200);
      expect(csv.text).toContain('invoicefdp.exe');
      expect(csv.text).not.toMatch(BIDI_ANY);
      const json = await request(app).get('/api/iocs/export').query({ format: 'json', defanged, investigationId: id }).set(auth);
      expect(json.status).toBe(200);
      expect(json.text).not.toMatch(BIDI_ANY);
    }
  });
});

describe('A11 (D-07): Cache-Control no-store on the API', () => {
  it('authenticated, public, error and 404 API responses are all no-store', async () => {
    const app = createApp();
    const { body } = await register(app, 'cache@example.test');
    const me = await request(app).get('/api/auth/me').set('Authorization', `Bearer ${body.token}`);
    expect(me.status).toBe(200);
    expect(me.headers['cache-control']).toBe('no-store');
    expect((await request(app).get('/api/health')).headers['cache-control']).toBe('no-store');
    expect((await request(app).get('/api/auth/me')).headers['cache-control']).toBe('no-store'); // 401
    expect((await request(app).get('/api/nope')).headers['cache-control']).toBe('no-store'); // 404
  });
});

describe('A12 (D-10, QA-3): /api/health', () => {
  it('has no version, takes no query, and is rate limited by the general limiter', async () => {
    const app = createApp();
    const ok = await request(app).get('/api/health');
    expect(ok.status).toBe(200);
    expect(Object.keys(ok.body).sort()).toEqual(['db', 'status', 'time']);
    expect(ok.body).toMatchObject({ status: 'ok', db: 'up' });
    const strict = await request(app).get('/api/health').query({ anything: 1 });
    expect(strict.status).toBe(400);
    expect(strict.body.error.code).toBe('VALIDATION_ERROR');
    expect(ok.headers['ratelimit-policy']).toBe(`${LIMITS.general};w=900`);
    let last;
    for (let i = 2; i <= LIMITS.general + 1; i += 1) last = await request(app).get('/api/health');
    expect(last.status).toBe(429);
  });
});

describe('A13 (D-11): passwords are limited to 72 UTF-8 bytes', () => {
  it('register refuses 73 bytes with a clear message and accepts exactly 72', async () => {
    const app = createApp();
    const tooLong = await request(app).post('/api/auth/register').send({ email: 'long@example.test', password: `a1${'x'.repeat(71)}`, displayName: 'L' });
    expect(tooLong.status).toBe(400);
    expect(tooLong.body.error.code).toBe('VALIDATION_ERROR');
    expect(JSON.stringify(tooLong.body.error)).toMatch(/72 bytes/);
    const exact = await request(app).post('/api/auth/register').send({ email: 'exact@example.test', password: `a1${'x'.repeat(70)}`, displayName: 'L' });
    expect(exact.status).toBe(201);
  });

  it('counts bytes, not characters (38 characters of 2-byte text is 74 bytes)', async () => {
    const res = await request(createApp()).post('/api/auth/register').send({ email: 'utf8@example.test', password: `a1${'\u00e9'.repeat(36)}`, displayName: 'U' });
    expect(res.status).toBe(400);
    expect(JSON.stringify(res.body.error)).toMatch(/72 bytes/);
  });

  it('review F2: login still accepts a pre-Phase-8 account whose password is over 72 bytes', async () => {
    const longPassword = `a1${'x'.repeat(98)}`; // 100 bytes, allowed at register before Phase 8
    await seedUser('legacy@example.test', longPassword);
    const app = createApp();
    const ok = await login(app, 'legacy@example.test', longPassword);
    expect(ok.status).toBe(200);
    expect(ok.body.token).toEqual(expect.any(String));
    // Login keeps its 128-character cap and a wrong long password is a plain 401, not a byte error.
    expect((await login(app, 'legacy@example.test', `b2${'y'.repeat(98)}`)).status).toBe(401);
    expect((await login(app, 'legacy@example.test', 'z'.repeat(129))).status).toBe(400);
  });

  it('review F2: the 72-byte rule is in the register schema only', () => {
    const long = `a1${'x'.repeat(71)}`;
    expect(loginSchema.safeParse({ email: 'x@example.test', password: long }).success).toBe(true);
    expect(registerSchema.safeParse({ email: 'x@example.test', password: long, displayName: 'X' }).success).toBe(false);
  });
});

describe('A14 (D-13): API security headers', () => {
  it("CSP is default-src 'none' with frame-ancestors 'none', and framing is denied", async () => {
    const res = await request(createApp()).get('/api/health');
    const csp = res.headers['content-security-policy'];
    expect(csp).toContain("default-src 'none'");
    expect(csp).toContain("frame-ancestors 'none'");
    expect(res.headers['x-frame-options']).toBe('DENY');
    expect(res.headers['x-content-type-options']).toBe('nosniff');
  });
});

describe('A15 (D-15): the Bearer scheme is case-insensitive', () => {
  it('bearer / BEARER work; other schemes and a missing space do not', async () => {
    const app = createApp();
    const { body } = await register(app, 'scheme@example.test');
    for (const scheme of ['Bearer', 'bearer', 'BEARER', 'bEaReR']) {
      const res = await request(app).get('/api/auth/me').set('Authorization', `${scheme} ${body.token}`);
      expect(res.status, scheme).toBe(200);
    }
    for (const header of [`Basic ${body.token}`, `Bearer${body.token}`, `Bearerx ${body.token}`, body.token]) {
      expect((await request(app).get('/api/auth/me').set('Authorization', header)).status).toBe(401);
    }
  });
});

describe('QA-4: one generic 500 code', () => {
  it('running out of incident ids is 500 INTERNAL, like every other unexpected error', async () => {
    const app = createApp();
    const { body } = await register(app, 'qa4@example.test');
    const duplicate = Object.assign(new Error('E11000 duplicate key error collection: investigations index: incidentId_1'), { code: 11000 });
    vi.spyOn(Investigation, 'create').mockRejectedValue(duplicate);
    const res = await request(app)
      .post('/api/investigations')
      .set('Authorization', `Bearer ${body.token}`)
      .send({ rawEmail: 'From: a@sender.example.test\r\nSubject: qa4\r\n\r\nbody\r\n', externalLookupConsent: false });
    expect(res.status).toBe(500);
    expect(res.body.error).toEqual({ code: 'INTERNAL', message: 'Could not allocate an incident id' });
  });
});
