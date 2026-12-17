import { describe, it, expect, vi, afterEach } from 'vitest';
import crypto from 'node:crypto';
import { readFileSync } from 'node:fs';
import { buildEnv, jwtSecretProblem } from '../../../src/config/env.js';
import { limiterStoreFor, MongoRateLimitStore } from '../../../src/middleware/rateLimiters.js';
import { logger } from '../../../src/utils/logger.js';

afterEach(() => vi.restoreAllMocks());

// Phase 8 Lane A: A6 (D-01 JWT secret), A7 (D-02 stack + limiter store), A9 (D-04 trust proxy).
// Deterministic "random" bytes (SHA-512 of a fixed seed), so the samples never change between runs.
const pseudoRandom = (seed, bytes) => {
  let out = Buffer.alloc(0);
  for (let i = 0; out.length < bytes; i += 1) out = Buffer.concat([out, crypto.createHash('sha512').update(`${seed}:${i}`).digest()]);
  return out.subarray(0, bytes);
};
const SECRET = pseudoRandom('phase8-base', 48).toString('base64');
const base = { MONGODB_URI: 'mongodb://localhost/x', JWT_SECRET: SECRET };

describe('JWT_SECRET (A6, D-01)', () => {
  it('refuses the value .env.example shipped before Phase 8', () => {
    const old = 'change-me-to-a-random-string-of-at-least-32-characters';
    expect(jwtSecretProblem(old)).toMatch(/placeholder/);
    expect(() => buildEnv({ ...base, JWT_SECRET: old })).toThrow(/JWT_SECRET is a placeholder/);
  });

  it('refuses whatever .env.example ships now', () => {
    const line = readFileSync(new URL('../../../.env.example', import.meta.url), 'utf8')
      .split(/\r?\n/)
      .find((l) => l.startsWith('JWT_SECRET='));
    expect(line).toBeDefined();
    expect(() => buildEnv({ ...base, JWT_SECRET: line.slice('JWT_SECRET='.length) })).toThrow(/JWT_SECRET/);
  });

  it('refuses template words, repeated characters, short repeating units and too few distinct characters', () => {
    for (const bad of [
      'x'.repeat(40),
      'ab'.repeat(20),
      'password1234'.repeat(3),
      'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaab',
      '0101010101010101010123232323232323',
      'my-example-jwt-key-0123456789abcdef',
      'replace_me_with_a_long_random_value_0123',
      '<your-jwt-secret-goes-here-1234567890>',
      'short'
    ]) {
      expect(jwtSecretProblem(bad), bad).not.toBeNull();
      expect(() => buildEnv({ ...base, JWT_SECRET: bad }), bad).toThrow(/JWT_SECRET/);
    }
  });

  it('the error tells the operator how to generate a secret, without echoing the value', () => {
    const bad = 'x'.repeat(40);
    let message = '';
    try { buildEnv({ ...base, JWT_SECRET: bad }); } catch (err) { message = err.message; }
    expect(message).toMatch(/node -e/);
    expect(message).not.toContain(bad);
  });

  it('accepts hex and base64 secrets from a CSPRNG (500 samples each)', () => {
    const makers = [
      () => crypto.randomBytes(16).toString('hex'), // 32 characters, the minimum length
      () => crypto.randomBytes(32).toString('hex'),
      () => crypto.randomBytes(24).toString('base64'),
      () => crypto.randomBytes(48).toString('base64'),
      () => crypto.randomBytes(48).toString('base64url')
    ];
    for (const make of makers) {
      for (let i = 0; i < 500; i += 1) {
        const s = make();
        expect(jwtSecretProblem(s), s).toBeNull();
      }
    }
    expect(buildEnv(base).JWT_SECRET).toBe(SECRET);
  });
});

describe('JWT_SECRET in production and on Vercel (review F4)', () => {
  const VITEST_SECRET = 'test-secret-test-secret-test-secret-0123456789';
  const weak = [
    'abcdefghijklmnopqrstuvwxyz0123456789',
    'qwertyuiopasdfghjklzxcvbnm1234567890',
    '1qaz2wsx3edc4rfv5tgb6yhn7ujm8ik9ol0pXY',
    'mysupersecretjwtkeythatisverylong12345',
    VITEST_SECRET,
    'Kp9!password!Zr8Lq2Wv6Nx1Tb4Hm7Cd3Fs5',
    'X7mQ-JWT-r2Lp9vN4kT8wZ1cB6hF3jD5gS0aYe',
    'Rk2Lp9Vn4Tz8Wc1Bh6Fj3Dg5Sa0Ym+zyxwvu+7Q',
    'P9vN4kT8wZ1cB6hF3jD5gS0aY/987654/mQ2rLx',
    'Lp9Vn4Tz8Wc1Bh6-ASDFGH-Fj3Dg5Sa0Ym7Qk2R',
    'Lp9Vn4Tz8Wc1Bh6Fj3Dg5Sa0Ym7Qk2R_MySecretKey',
    'Lp9Vn4Tz8Wc1Bh6Fj3Dg5Sa0Ym7Qk2R-Test'
  ];

  it('refuse weak words and keyboard or alphabet runs', () => {
    for (const bad of weak) {
      expect(jwtSecretProblem(bad, { strict: true }), bad).not.toBeNull();
      expect(() => buildEnv({ ...base, JWT_SECRET: bad, NODE_ENV: 'production' }), bad).toThrow(/JWT_SECRET/);
      expect(() => buildEnv({ ...base, JWT_SECRET: bad, NODE_ENV: 'development', VERCEL: '1' }), bad).toThrow(/JWT_SECRET/);
    }
  });

  it('the error does not echo the value', () => {
    let message = '';
    try { buildEnv({ ...base, JWT_SECRET: 'mysupersecretjwtkeythatisverylong12345', NODE_ENV: 'production' }); } catch (err) { message = err.message; }
    expect(message).toMatch(/guessable word/);
    expect(message).toMatch(/node -e/);
    expect(message).not.toContain('mysupersecret');
  });

  it('do not apply in development or tests, so the vitest secret keeps working', () => {
    expect(jwtSecretProblem(VITEST_SECRET)).toBeNull();
    expect(buildEnv({ ...base, JWT_SECRET: VITEST_SECRET, NODE_ENV: 'test' }).JWT_SECRET).toBe(VITEST_SECRET);
    expect(buildEnv({ ...base, JWT_SECRET: VITEST_SECRET, NODE_ENV: 'development' }).JWT_SECRET).toBe(VITEST_SECRET);
  });

  it('keep 48-byte base64 and 32-character hex secrets passing (fixed samples, 2000 each)', () => {
    const makers = {
      'base64 48 bytes': (i) => pseudoRandom(`b64-${i}`, 48).toString('base64'),
      'base64url 48 bytes': (i) => pseudoRandom(`b64url-${i}`, 48).toString('base64url'),
      'hex 32 characters': (i) => pseudoRandom(`hex-${i}`, 16).toString('hex'),
      'hex 64 characters': (i) => pseudoRandom(`hex64-${i}`, 32).toString('hex')
    };
    for (const [name, make] of Object.entries(makers)) {
      for (let i = 0; i < 2000; i += 1) {
        const s = make(i);
        expect(jwtSecretProblem(s, { strict: true }), `${name}: ${s}`).toBeNull();
      }
    }
    expect(buildEnv({ ...base, NODE_ENV: 'production', VERCEL: '1' }).JWT_SECRET).toBe(SECRET);
  });

  it('a short word glued inside random text is not a false positive', () => {
    for (const ok of ['Lp9Vn4Tz8Wc1Bh6Fj3jwtDg5Sa0Ym7Qk2RxN', 'Lp9Vn4Tz8Wc1Bh6Fj3TestDg5Sa0Ym7Qk2RxN']) {
      expect(jwtSecretProblem(ok, { strict: true }), ok).toBeNull();
    }
  });
});

describe('stack traces in 5xx bodies (A7, D-02)', () => {
  it('are off by default, also in development', () => {
    expect(buildEnv({ ...base, NODE_ENV: 'development' }).exposeErrorStack).toBe(false);
    expect(buildEnv({ ...base, NODE_ENV: 'test' }).exposeErrorStack).toBe(false);
  });

  it('need DEBUG_ERRORS=true, and are never on Vercel or in production', () => {
    expect(buildEnv({ ...base, NODE_ENV: 'development', DEBUG_ERRORS: 'true' }).exposeErrorStack).toBe(true);
    expect(buildEnv({ ...base, NODE_ENV: 'development', DEBUG_ERRORS: '1' }).exposeErrorStack).toBe(true);
    expect(buildEnv({ ...base, NODE_ENV: 'development', DEBUG_ERRORS: 'true', VERCEL: '1' }).exposeErrorStack).toBe(false);
    expect(buildEnv({ ...base, NODE_ENV: 'production', DEBUG_ERRORS: 'true' }).exposeErrorStack).toBe(false);
    expect(buildEnv({ ...base, NODE_ENV: 'development', DEBUG_ERRORS: 'nope' }).exposeErrorStack).toBe(false);
    expect(buildEnv({ ...base, NODE_ENV: 'development', DEBUG_ERRORS: '' }).exposeErrorStack).toBe(false);
  });
});

describe('rate-limit store (A7, D-02)', () => {
  it('is MongoDB by default, whatever NODE_ENV is', () => {
    for (const NODE_ENV of ['development', 'test', 'production']) {
      const env = buildEnv({ ...base, NODE_ENV });
      expect(env.rateLimitStore).toBe('mongo');
      expect(limiterStoreFor('rl:x', env)).toBeInstanceOf(MongoRateLimitStore);
    }
    expect(buildEnv({ ...base, RATE_LIMIT_STORE: '' }).rateLimitStore).toBe('mongo');
  });

  it('review F5: memory is ignored with NODE_ENV=production too', () => {
    const prod = buildEnv({ ...base, RATE_LIMIT_STORE: 'memory', NODE_ENV: 'production' });
    expect(prod.rateLimitStore).toBe('mongo');
    expect(limiterStoreFor('rl:x', prod)).toBeInstanceOf(MongoRateLimitStore);
    expect(buildEnv({ ...base, RATE_LIMIT_STORE: 'memory', NODE_ENV: 'development' }).rateLimitStore).toBe('memory');
  });

  it('memory is a local opt-out that Vercel ignores', () => {
    const local = buildEnv({ ...base, RATE_LIMIT_STORE: 'memory' });
    expect(local.rateLimitStore).toBe('memory');
    expect(limiterStoreFor('rl:x', local)).toBeUndefined(); // express-rate-limit's MemoryStore
    const vercel = buildEnv({ ...base, RATE_LIMIT_STORE: 'memory', VERCEL: '1', NODE_ENV: 'development' });
    expect(vercel.rateLimitStore).toBe('mongo');
    expect(limiterStoreFor('rl:x', vercel)).toBeInstanceOf(MongoRateLimitStore);
  });

  it('an unknown store name fails fast', () => {
    expect(() => buildEnv({ ...base, RATE_LIMIT_STORE: 'redis' })).toThrow(/RATE_LIMIT_STORE/);
  });
});

describe('trust proxy (A9, D-04)', () => {
  it('is false off Vercel and 1 hop on Vercel by default', () => {
    expect(buildEnv(base).trustProxy).toBe(false);
    expect(buildEnv({ ...base, TRUST_PROXY: '' }).trustProxy).toBe(false);
    expect(buildEnv({ ...base, VERCEL: '1' }).trustProxy).toBe(1);
  });

  it('takes false or a hop count from 1 to 10, and nothing else', () => {
    expect(buildEnv({ ...base, TRUST_PROXY: '2' }).trustProxy).toBe(2);
    expect(buildEnv({ ...base, TRUST_PROXY: 'false' }).trustProxy).toBe(false);
    expect(buildEnv({ ...base, TRUST_PROXY: '2', VERCEL: '1' }).trustProxy).toBe(2);
    expect(buildEnv({ ...base, TRUST_PROXY: '0' }).trustProxy).toBe(false);
    for (const bad of ['true', '11', '-1', 'loopback', '1.5']) {
      expect(() => buildEnv({ ...base, TRUST_PROXY: bad }), bad).toThrow(/TRUST_PROXY/);
    }
  });

  it('review F5: on Vercel, TRUST_PROXY=false is ignored (1 hop) and a warning is logged', () => {
    const warn = vi.spyOn(logger, 'warn');
    for (const off of ['false', '0', 'off']) {
      expect(buildEnv({ ...base, TRUST_PROXY: off, VERCEL: '1' }).trustProxy, off).toBe(1);
    }
    expect(warn).toHaveBeenCalledTimes(3);
    expect(warn.mock.calls[0][0]).toMatch(/TRUST_PROXY=false is ignored on Vercel/);
    warn.mockClear();
    buildEnv({ ...base, VERCEL: '1' });
    buildEnv({ ...base, TRUST_PROXY: 'false' });
    expect(warn).not.toHaveBeenCalled();
  });
});
