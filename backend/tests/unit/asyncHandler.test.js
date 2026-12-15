import { describe, it, expect, vi } from 'vitest';
import { asyncHandler } from '../../src/utils/asyncHandler.js';

describe('utils/asyncHandler', () => {
  it('forwards a rejected promise to next()', async () => {
    const err = new Error('boom');
    const next = vi.fn();
    asyncHandler(async () => { throw err; })({}, {}, next);
    await new Promise((r) => setTimeout(r, 0));
    expect(next).toHaveBeenCalledWith(err);
  });

  it('forwards a synchronous throw to next()', async () => {
    const err = new Error('sync');
    const next = vi.fn();
    asyncHandler(() => { throw err; })({}, {}, next);
    await new Promise((r) => setTimeout(r, 0));
    expect(next).toHaveBeenCalledWith(err);
  });

  it('does not call next() when the handler succeeds', async () => {
    const next = vi.fn();
    asyncHandler(async (_req, res) => res.done())({}, { done: () => 1 }, next);
    await new Promise((r) => setTimeout(r, 0));
    expect(next).not.toHaveBeenCalled();
  });
});
