import { describe, it, expect } from 'vitest';
import {
  scoringDefaults,
  scoringOverrides,
  effectiveScoring,
  RULE_IDS,
  CATEGORY_KEYS
} from '../../../src/services/scoring/settingsBounds.js';
import { RULE_WEIGHTS, CATEGORY_CAPS, BANDS, AI_MODIFIER_MAX } from '../../../src/config/scoringDefaults.js';

describe('scoringDefaults', () => {
  it('mirrors the scoring defaults and returns copies', () => {
    const d = scoringDefaults();
    expect(d.ruleWeights).toEqual(RULE_WEIGHTS);
    expect(d.categoryCaps).toEqual(CATEGORY_CAPS);
    expect(d.bands).toEqual(BANDS);
    expect(d.aiModifierEnabled).toBe(true);
    expect(d.aiModifierMax).toBe(AI_MODIFIER_MAX);
    d.ruleWeights['R-IMP-001'] = 99;
    expect(RULE_WEIGHTS['R-IMP-001']).toBe(12);
  });
});

describe('scoringOverrides', () => {
  it('keeps only known keys from a plain object', () => {
    const o = scoringOverrides({ ruleWeights: { 'R-IMP-001': 20, 'R-FAKE-999': 5 }, categoryCaps: { url: 10, nope: 3 } });
    expect(o.ruleWeights).toEqual({ 'R-IMP-001': 20 });
    expect(o.categoryCaps).toEqual({ url: 10 });
  });

  it('reads a Map (Mongoose) the same way as a plain object', () => {
    const o = scoringOverrides({ ruleWeights: new Map([['R-URL-001', 7]]), categoryCaps: new Map([['impersonation', 30]]) });
    expect(o.ruleWeights).toEqual({ 'R-URL-001': 7 });
    expect(o.categoryCaps).toEqual({ impersonation: 30 });
  });

  it('never reads prototype keys', () => {
    const o = scoringOverrides({ ruleWeights: JSON.parse('{"constructor": 9, "__proto__": 9, "R-IMP-002": 4}') });
    expect(o.ruleWeights).toEqual({ 'R-IMP-002': 4 });
  });

  it('ignores non-numeric values', () => {
    const o = scoringOverrides({ ruleWeights: { 'R-IMP-001': 'twelve' } });
    expect(o.ruleWeights).toEqual({});
  });

  it('aiModifierEnabled is false only when explicitly false', () => {
    expect(scoringOverrides({ aiModifierEnabled: false }).aiModifierEnabled).toBe(false);
    expect(scoringOverrides({}).aiModifierEnabled).toBe(true);
  });
});

describe('effectiveScoring', () => {
  it('equals the defaults for an empty scoring object', () => {
    const e = effectiveScoring(undefined);
    expect(e.ruleWeights).toEqual(RULE_WEIGHTS);
    expect(e.categoryCaps).toEqual(CATEGORY_CAPS);
    expect(e.bands).toEqual(BANDS);
    expect(e.aiModifierEnabled).toBe(true);
  });

  it('applies valid overrides on top of defaults', () => {
    const e = effectiveScoring({ ruleWeights: { 'R-IMP-001': 20 }, categoryCaps: { url: 40 }, bands: { low: 10, moderate: 30, high: 60 } });
    expect(e.ruleWeights['R-IMP-001']).toBe(20);
    expect(e.ruleWeights['R-IMP-002']).toBe(RULE_WEIGHTS['R-IMP-002']);
    expect(e.categoryCaps.url).toBe(40);
    expect(e.bands).toEqual({ low: 10, moderate: 30, high: 60 });
  });

  it('clamps stored out-of-range values to the settings bounds', () => {
    const e = effectiveScoring({ ruleWeights: { 'R-IMP-001': 500, 'R-IMP-002': -4 }, categoryCaps: { url: 900 } });
    expect(e.ruleWeights['R-IMP-001']).toBe(30);
    expect(e.ruleWeights['R-IMP-002']).toBe(0);
    expect(e.categoryCaps.url).toBe(50);
  });

  it('falls back to default bands as a whole when the stored bands are not increasing', () => {
    const e = effectiveScoring({ bands: { low: 50, moderate: 30, high: 60 } });
    expect(e.bands).toEqual(BANDS);
  });

  it('lists every rule and category key', () => {
    expect(RULE_IDS).toContain('R-ATT-004');
    expect(CATEGORY_KEYS).toContain('threatIntel');
  });
});
