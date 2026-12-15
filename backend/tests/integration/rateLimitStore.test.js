import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { startDb, stopDb } from '../helpers/db.js';
import { MongoRateLimitStore } from '../../src/middleware/rateLimiters.js';

beforeAll(startDb);
afterAll(stopDb);

describe('MongoRateLimitStore (serverless-shared counters)', () => {
  it('counts hits per key and shares state between store instances', async () => {
    const a = new MongoRateLimitStore('rl:test');
    const b = new MongoRateLimitStore('rl:test');
    a.init({ windowMs: 60_000 });
    b.init({ windowMs: 60_000 });
    expect((await a.increment('ip:1')).totalHits).toBe(1);
    expect((await b.increment('ip:1')).totalHits).toBe(2); // another "instance" sees the same counter
    expect((await a.increment('ip:2')).totalHits).toBe(1);
  });

  it('starts a new window after the old one expires', async () => {
    const s = new MongoRateLimitStore('rl:short');
    s.init({ windowMs: 50 });
    await s.increment('k');
    await s.increment('k');
    await new Promise((r) => setTimeout(r, 80));
    const res = await s.increment('k');
    expect(res.totalHits).toBe(1);
    expect(res.resetTime.getTime()).toBeGreaterThan(Date.now());
  });

  it('supports decrement and resetKey', async () => {
    const s = new MongoRateLimitStore('rl:ops');
    s.init({ windowMs: 60_000 });
    await s.increment('k');
    await s.increment('k');
    await s.decrement('k');
    expect((await s.increment('k')).totalHits).toBe(2);
    await s.resetKey('k');
    expect((await s.increment('k')).totalHits).toBe(1);
  });
});
