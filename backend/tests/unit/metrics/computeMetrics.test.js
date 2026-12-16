import { describe, it, expect } from 'vitest';
import { computeTotals, riskDistribution, dailySeries, windowStart } from '../../../src/services/metrics/computeMetrics.js';

describe('computeTotals', () => {
  const cells = [
    { riskLevel: 'high', label: 'confirmed_phishing', count: 3 },
    { riskLevel: 'critical', label: 'confirmed_phishing', count: 1 },
    { riskLevel: 'low', label: 'confirmed_phishing', count: 2 },
    { riskLevel: 'high', label: 'false_positive', count: 2 },
    { riskLevel: 'moderate', label: 'legitimate', count: 4 },
    { riskLevel: 'low', label: 'needs_investigation', count: 5 },
    { riskLevel: 'high', label: null, count: 6 }
  ];

  it('counts analysed investigations and each feedback label', () => {
    const { totals } = computeTotals(cells);
    expect(totals).toEqual({
      analyzed: 23,
      confirmedPhishing: 6,
      legitimate: 4,
      falsePositives: 2,
      falseNegatives: 2,
      needsInvestigation: 5
    });
  });

  it('precision = confirmed among high/critical ÷ high/critical with a verdict (unlabelled and needs_investigation excluded)', () => {
    // flagged confirmed: 3 + 1 = 4; flagged with a verdict: 3 + 1 + 2 = 6
    expect(computeTotals(cells).precision).toBe(0.6667);
  });

  it('detectionRate = confirmed scored high/critical ÷ all confirmed', () => {
    // 4 flagged confirmed out of 6 confirmed
    expect(computeTotals(cells).detectionRate).toBe(0.6667);
  });

  it('returns null precision and detectionRate when there is no labelled data', () => {
    const r = computeTotals([{ riskLevel: 'low', label: null, count: 3 }]);
    expect(r.precision).toBeNull();
    expect(r.detectionRate).toBeNull();
    expect(r.totals.analyzed).toBe(3);
  });

  it('returns null precision when only low/moderate investigations are labelled', () => {
    const r = computeTotals([{ riskLevel: 'low', label: 'confirmed_phishing', count: 2 }]);
    expect(r.precision).toBeNull(); // no flagged verdicts
    expect(r.detectionRate).toBe(0); // 0 of 2 confirmed were flagged
    expect(r.totals.falseNegatives).toBe(2);
  });

  it('handles empty input', () => {
    const r = computeTotals([]);
    expect(r.totals.analyzed).toBe(0);
    expect(r.precision).toBeNull();
    expect(r.detectionRate).toBeNull();
  });
});

describe('riskDistribution', () => {
  it('returns every level in band order, zero-filled', () => {
    expect(riskDistribution([{ riskLevel: 'high', count: 3 }])).toEqual([
      { riskLevel: 'low', count: 0 },
      { riskLevel: 'moderate', count: 0 },
      { riskLevel: 'high', count: 3 },
      { riskLevel: 'critical', count: 0 }
    ]);
  });
});

describe('windowStart and dailySeries (UTC)', () => {
  const now = new Date('2026-12-16T10:30:00Z');

  it('days=1 starts at midnight UTC today', () => {
    expect(windowStart(1, now).toISOString()).toBe('2026-12-16T00:00:00.000Z');
  });

  it('days=30 starts 29 days before today', () => {
    expect(windowStart(30, now).toISOString()).toBe('2026-11-17T00:00:00.000Z');
  });

  it('returns exactly `days` zero-filled buckets ending today', () => {
    const series = dailySeries([{ date: '2026-12-15', count: 4 }], 3, now);
    expect(series).toEqual([
      { date: '2026-12-14', count: 0 },
      { date: '2026-12-15', count: 4 },
      { date: '2026-12-16', count: 0 }
    ]);
  });

  it('ignores counts for days outside the window', () => {
    const series = dailySeries([{ date: '2026-01-01', count: 9 }], 2, now);
    expect(series.map((s) => s.count)).toEqual([0, 0]);
  });
});
