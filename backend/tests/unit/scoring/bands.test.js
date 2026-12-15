import { describe, it, expect } from 'vitest';
import { bandFor, resolveBands, readSetting, boundedInt, DEFAULT_BANDS } from '../../../src/services/scoring/bands.js';

describe('bandFor (§1 bands)', () => {
  it('uses the default cut-offs 19 / 39 / 69', () => {
    expect(DEFAULT_BANDS).toEqual({ low: 19, moderate: 39, high: 69 });
  });

  it.each([
    [0, 'low'], [19, 'low'], [20, 'moderate'], [39, 'moderate'], [40, 'high'], [69, 'high'], [70, 'critical'], [100, 'critical']
  ])('score %i is %s', (score, level) => {
    expect(bandFor(score)).toBe(level);
  });

  it('respects custom bands', () => {
    const bands = { low: 9, moderate: 29, high: 59 };
    expect(bandFor(9, bands)).toBe('low');
    expect(bandFor(10, bands)).toBe('moderate');
    expect(bandFor(60, bands)).toBe('critical');
  });
});

describe('resolveBands', () => {
  it('returns the defaults when nothing is set', () => {
    expect(resolveBands(undefined)).toEqual({ low: 19, moderate: 39, high: 69 });
    expect(resolveBands(null)).toEqual({ low: 19, moderate: 39, high: 69 });
  });

  it('accepts a valid override from a plain object and a Map', () => {
    expect(resolveBands({ low: 10, moderate: 30, high: 60 })).toEqual({ low: 10, moderate: 30, high: 60 });
    expect(resolveBands(new Map([['low', 10], ['moderate', 30], ['high', 60]]))).toEqual({ low: 10, moderate: 30, high: 60 });
  });

  it('falls back to the defaults as a whole when only some keys are set', () => {
    expect(resolveBands({ low: 10, moderate: 30 })).toEqual({ low: 19, moderate: 39, high: 69 });
  });

  it('falls back when the order is wrong, values are out of range, or values are not integers', () => {
    expect(resolveBands({ low: 50, moderate: 20, high: 30 })).toEqual(DEFAULT_BANDS);
    expect(resolveBands({ low: 10, moderate: 10, high: 60 })).toEqual(DEFAULT_BANDS);
    expect(resolveBands({ low: 10, moderate: 30, high: 100 })).toEqual(DEFAULT_BANDS);
    expect(resolveBands({ low: -1, moderate: 30, high: 60 })).toEqual(DEFAULT_BANDS);
    expect(resolveBands({ low: 10.5, moderate: 30, high: 60 })).toEqual(DEFAULT_BANDS);
    expect(resolveBands({ low: '10', moderate: 30, high: 60 })).toEqual(DEFAULT_BANDS);
  });

  it('never returns the frozen default object itself, so callers cannot change the defaults', () => {
    const bands = resolveBands(undefined);
    bands.low = 1;
    expect(DEFAULT_BANDS.low).toBe(19);
  });
});

describe('readSetting and boundedInt', () => {
  it('reads numbers from a Map and a plain object', () => {
    expect(readSetting(new Map([['a', 4]]), 'a')).toBe(4);
    expect(readSetting({ a: 4 }, 'a')).toBe(4);
  });

  it('returns undefined for missing keys, non-numbers and non-objects', () => {
    expect(readSetting({ a: 'x' }, 'a')).toBeUndefined();
    expect(readSetting({ a: Number.NaN }, 'a')).toBeUndefined();
    expect(readSetting({}, 'a')).toBeUndefined();
    expect(readSetting(null, 'a')).toBeUndefined();
    expect(readSetting('text', 'a')).toBeUndefined();
  });

  it('never reads keys that exist on Object.prototype', () => {
    expect(readSetting({}, 'constructor')).toBeUndefined();
    expect(readSetting({}, 'toString')).toBeUndefined();
    expect(readSetting({}, '__proto__')).toBeUndefined();
  });

  it('bounds integers to a range and rounds them', () => {
    expect(boundedInt(500, 0, 100)).toBe(100);
    expect(boundedInt(-5, 0, 100)).toBe(0);
    expect(boundedInt(7.6, 0, 100)).toBe(8);
  });
});
