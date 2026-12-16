import { describe, it, expect } from 'vitest';
import { scoringBodySchema, preferencesBodySchema } from '../../../src/validators/settings.js';
import { dashboardQuerySchema } from '../../../src/validators/metrics.js';

describe('scoringBodySchema (PUT /api/settings/scoring)', () => {
  it('accepts a valid partial update', () => {
    const r = scoringBodySchema.safeParse({ ruleWeights: { 'R-IMP-001': 20 }, bands: { low: 10, moderate: 30, high: 60 } });
    expect(r.success).toBe(true);
  });

  it('accepts null to reset a section', () => {
    expect(scoringBodySchema.safeParse({ ruleWeights: null }).success).toBe(true);
    expect(scoringBodySchema.safeParse({ bands: null, categoryCaps: null, aiModifierEnabled: null }).success).toBe(true);
  });

  it('accepts the boundary values 0 and 30 for rule weights, 0 and 50 for caps', () => {
    expect(scoringBodySchema.safeParse({ ruleWeights: { 'R-IMP-001': 0, 'R-IMP-002': 30 } }).success).toBe(true);
    expect(scoringBodySchema.safeParse({ categoryCaps: { url: 0, impersonation: 50 } }).success).toBe(true);
  });

  it('rejects a rule weight above 30 and a cap above 50', () => {
    expect(scoringBodySchema.safeParse({ ruleWeights: { 'R-IMP-001': 31 } }).success).toBe(false);
    expect(scoringBodySchema.safeParse({ categoryCaps: { url: 51 } }).success).toBe(false);
  });

  it('rejects negative and non-integer numbers', () => {
    expect(scoringBodySchema.safeParse({ ruleWeights: { 'R-IMP-001': -1 } }).success).toBe(false);
    expect(scoringBodySchema.safeParse({ ruleWeights: { 'R-IMP-001': 2.5 } }).success).toBe(false);
    expect(scoringBodySchema.safeParse({ categoryCaps: { url: '10' } }).success).toBe(false);
  });

  it('rejects unknown rule IDs and unknown categories', () => {
    expect(scoringBodySchema.safeParse({ ruleWeights: { 'R-XXX-999': 5 } }).success).toBe(false);
    expect(scoringBodySchema.safeParse({ categoryCaps: { mailbox: 5 } }).success).toBe(false);
  });

  it('rejects prototype-style keys', () => {
    const body = JSON.parse('{"ruleWeights": {"__proto__": 5}}');
    expect(scoringBodySchema.safeParse(body).success).toBe(false);
  });

  it('rejects bands that are not strictly increasing, or outside 1-99', () => {
    expect(scoringBodySchema.safeParse({ bands: { low: 30, moderate: 30, high: 60 } }).success).toBe(false);
    expect(scoringBodySchema.safeParse({ bands: { low: 50, moderate: 30, high: 60 } }).success).toBe(false);
    expect(scoringBodySchema.safeParse({ bands: { low: 0, moderate: 30, high: 60 } }).success).toBe(false);
    expect(scoringBodySchema.safeParse({ bands: { low: 10, moderate: 30, high: 100 } }).success).toBe(false);
    expect(scoringBodySchema.safeParse({ bands: { low: 10, moderate: 30, high: 99 } }).success).toBe(true);
  });

  it('rejects bands with missing or extra keys', () => {
    expect(scoringBodySchema.safeParse({ bands: { low: 10, moderate: 30 } }).success).toBe(false);
    expect(scoringBodySchema.safeParse({ bands: { low: 10, moderate: 30, high: 60, critical: 90 } }).success).toBe(false);
  });

  it('rejects an empty body and unknown top-level keys', () => {
    expect(scoringBodySchema.safeParse({}).success).toBe(false);
    expect(scoringBodySchema.safeParse({ riskScore: 0 }).success).toBe(false);
  });

  it('rejects a non-boolean aiModifierEnabled', () => {
    expect(scoringBodySchema.safeParse({ aiModifierEnabled: 'false' }).success).toBe(false);
  });
});

describe('preferencesBodySchema (PUT /api/settings/preferences)', () => {
  it('requires a real boolean', () => {
    expect(preferencesBodySchema.safeParse({ externalLookupDefault: true }).success).toBe(true);
    expect(preferencesBodySchema.safeParse({ externalLookupDefault: 'true' }).success).toBe(false);
    expect(preferencesBodySchema.safeParse({}).success).toBe(false);
    expect(preferencesBodySchema.safeParse({ externalLookupDefault: true, extra: 1 }).success).toBe(false);
  });
});

describe('dashboardQuerySchema (GET /api/metrics/dashboard)', () => {
  it('defaults to 30 days', () => {
    expect(dashboardQuerySchema.parse({}).days).toBe(30);
  });

  it('coerces a string and accepts 1 and 365', () => {
    expect(dashboardQuerySchema.parse({ days: '7' }).days).toBe(7);
    expect(dashboardQuerySchema.safeParse({ days: '1' }).success).toBe(true);
    expect(dashboardQuerySchema.safeParse({ days: '365' }).success).toBe(true);
  });

  it('rejects 0, 366, non-numbers and unknown parameters', () => {
    expect(dashboardQuerySchema.safeParse({ days: '0' }).success).toBe(false);
    expect(dashboardQuerySchema.safeParse({ days: '366' }).success).toBe(false);
    expect(dashboardQuerySchema.safeParse({ days: 'abc' }).success).toBe(false);
    expect(dashboardQuerySchema.safeParse({ days: '7.5' }).success).toBe(false);
    expect(dashboardQuerySchema.safeParse({ owner: 'x' }).success).toBe(false);
  });
});
