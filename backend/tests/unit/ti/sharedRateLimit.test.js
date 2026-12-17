import { describe, it, expect, beforeAll, afterAll, afterEach, vi } from 'vitest';
import { startDb, clearDb, stopDb } from '../../helpers/db.js';
import { RateLimitHit } from '../../../src/models/RateLimitHit.js';
import {
  noteRateLimited,
  recentlyRateLimited,
  recentlyRateLimitedShared,
  resetRateLimitMemory,
  RECENT_RATE_LIMIT_MS
} from '../../../src/services/threat-intelligence/providerHttp.js';
import { getProviderStatus } from '../../../src/services/threat-intelligence/index.js';
import { resetAll } from './helpers.js';

// Phase 8 A5: recentRateLimited is shared through MongoDB, so every serverless instance agrees.
// "Another instance" is simulated by clearing this instance's memory.
const vtStatus = async () => (await getProviderStatus()).providers.find((p) => p.provider === 'virustotal').recentRateLimited;

describe('shared recentRateLimited (mongodb-memory-server)', () => {
  beforeAll(async () => {
    await startDb();
    await RateLimitHit.init();
  });
  afterAll(stopDb);
  afterEach(async () => {
    resetAll();
    await clearDb();
  });

  it('a 429 noted on one instance shows on another', async () => {
    await noteRateLimited('virustotal');
    resetRateLimitMemory(); // a different instance has no memory of it
    expect(recentlyRateLimited('virustotal')).toBe(false);
    expect(await recentlyRateLimitedShared('virustotal')).toBe(true);
    expect(await vtStatus()).toBe(true);
    expect(await recentlyRateLimitedShared('urlhaus')).toBe(false);
  });

  it('stores one fixed-key document per provider that expires through the TTL index', async () => {
    const now = Date.now();
    await noteRateLimited('abuseipdb', now);
    await noteRateLimited('abuseipdb', now + 1000);
    const docs = await RateLimitHit.collection.find({ _id: { $regex: '^tirl:' } }).toArray();
    expect(docs).toHaveLength(1);
    expect(docs[0]._id).toBe('tirl:abuseipdb');
    expect(docs[0].resetAt.getTime()).toBe(now + 1000 + RECENT_RATE_LIMIT_MS);
  });

  it('reads false after 15 minutes even before the TTL monitor deletes the document', async () => {
    const now = Date.now();
    await noteRateLimited('virustotal', now);
    resetRateLimitMemory();
    expect(await recentlyRateLimitedShared('virustotal', now + RECENT_RATE_LIMIT_MS - 1)).toBe(true);
    expect(await recentlyRateLimitedShared('virustotal', now + RECENT_RATE_LIMIT_MS + 1)).toBe(false);
  });

  it('a failed shared read or write never throws and falls back to this instance’s memory', async () => {
    vi.spyOn(RateLimitHit.collection, 'updateOne').mockRejectedValueOnce(Object.assign(new Error('x'), { name: 'MongoServerError' }));
    await expect(noteRateLimited('urlhaus')).resolves.toBeUndefined();
    expect(recentlyRateLimited('urlhaus')).toBe(true);

    vi.spyOn(RateLimitHit.collection, 'findOne').mockRejectedValueOnce(Object.assign(new Error('x'), { name: 'MongoServerError' }));
    resetRateLimitMemory();
    expect(await recentlyRateLimitedShared('urlhaus')).toBe(false);
  });
});
