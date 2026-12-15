import { describe, it, expect } from 'vitest';
import { scoreInvestigation, tiPoints, clampAiModifier, AUTH_DISCLAIMER } from '../../../src/services/scoring/scoreInvestigation.js';
import { RULE_WEIGHTS } from '../../../src/config/scoringDefaults.js';

// Helpers. Rules carry an explicit weight so each example is exact and does not depend on defaults.
const rule = (ruleId, category, weight, name = ruleId) => ({
  ruleId, category, severity: 'high', weight, name, description: `${name} matched.`, evidence: {}
});
const authOf = ({ spf = 'pass', dkim = [{ result: 'pass' }], dmarc = 'pass', dkimAligned = true } = {}) => ({
  authResults: {
    spf: { result: spf, domain: 'example.org', evidence: '' },
    dkim,
    dmarc: { result: dmarc, policy: 'none', evidence: '' },
    alignment: { returnPathAligned: true, dkimAligned, replyToAligned: true },
    disclaimer: AUTH_DISCLAIMER
  },
  receivedHops: []
});
const vt = (indicator, indicatorType, malicious, suspicious = 0, extra = {}) => ({
  provider: 'virustotal', indicator, indicatorType, status: 'ok',
  verdict: malicious > 0 ? 'malicious' : suspicious > 0 ? 'suspicious' : 'clean',
  stats: { malicious, suspicious, harmless: 0, undetected: 0 }, checkedAt: '2026-01-01T00:00:00Z', cached: false, ...extra
});
const urlhaus = (indicator, status = 'online') => ({
  provider: 'urlhaus', indicator, indicatorType: 'url', status: 'ok', verdict: 'malicious',
  stats: { urlStatus: status, threat: 'malware_download', tags: [] }, checkedAt: '2026-01-01T00:00:00Z', cached: false
});
const abuse = (indicator, score) => ({
  provider: 'abuseipdb', indicator, indicatorType: 'ipv4', status: 'ok',
  verdict: score >= 50 ? 'malicious' : score >= 25 ? 'suspicious' : 'clean',
  stats: { abuseConfidenceScore: score, totalReports: 1, countryCode: 'US' }, checkedAt: '2026-01-01T00:00:00Z', cached: false
});
const byId = (breakdown, factorId) => breakdown.find((i) => i.factorId === factorId);
const categoryTotal = (breakdown, category) => breakdown
  .filter((i) => i.category === category)
  .reduce((sum, i) => sum + i.pointsApplied, 0);

// Builds rules whose weights sum to exactly `total`, spread across categories within their caps.
function rulesTotaling(total) {
  const plan = [['impersonation', 25], ['url', 25], ['attachment', 25], ['headerMismatch', 20]];
  const rules = [];
  let remaining = total;
  plan.forEach(([category, cap], idx) => {
    const weight = Math.min(cap, remaining);
    if (weight > 0) rules.push(rule(`R-TEST-${idx}`, category, weight));
    remaining -= weight;
  });
  if (remaining > 0) throw new Error('total too large for the test helper');
  return rules;
}

describe('scoreInvestigation: worked examples (scoring-and-rules.md §7)', () => {
  it('7.1 obvious credential phish: totals and Critical 100', () => {
    const rules = [
      rule('R-IMP-002', 'impersonation', 15, 'Brand lookalike'),
      rule('R-IMP-001', 'impersonation', 12, 'Brand name on non-brand domain'),
      rule('R-HDR-001', 'headerMismatch', 8, 'Reply-To free-mail'),
      rule('R-HDR-002', 'headerMismatch', 6, 'Return-Path differs'),
      rule('R-URL-001', 'url', 12, 'Anchor text vs href'),
      rule('R-URL-006', 'url', 8, 'Verify path on non-sender host'),
      rule('R-URL-005', 'url', 4, 'Suspicious TLD'),
      rule('R-SE-002', 'socialEngineering', 4, 'Enter your password'),
      rule('R-SE-001', 'socialEngineering', 3, 'Time pressure')
    ];
    const auth = authOf({ spf: 'fail', dmarc: 'fail', dkim: [{ result: 'none' }] });
    const threatIntel = [
      vt('https://micros0ft-login.top/verify', 'url', 7),
      urlhaus('https://micros0ft-login.top/verify'),
      vt('micros0ft-login.top', 'domain', 5)
    ];

    const result = scoreInvestigation({ rules, auth, threatIntel, ai: null, settings: {} });
    const b = result.scoreBreakdown;

    expect(result.baseScore).toBe(115);
    expect(result.riskScore).toBe(100);
    expect(result.riskLevel).toBe('critical');
    expect(categoryTotal(b, 'impersonation')).toBe(25);
    expect(categoryTotal(b, 'headerMismatch')).toBe(14);
    expect(categoryTotal(b, 'url')).toBe(24);
    expect(categoryTotal(b, 'attachment')).toBe(0);
    expect(categoryTotal(b, 'socialEngineering')).toBe(7);
    expect(categoryTotal(b, 'authentication')).toBe(15);
    expect(categoryTotal(b, 'threatIntel')).toBe(30);

    expect(byId(b, 'R-IMP-001')).toMatchObject({ pointsRaw: 12, pointsApplied: 10, capApplied: true });
    expect(byId(b, 'ti.virustotal.url')).toMatchObject({ pointsRaw: 25, pointsApplied: 25, capApplied: false });
    expect(byId(b, 'ti.virustotal.domain')).toMatchObject({ pointsRaw: 18, pointsApplied: 5, capApplied: true });
    expect(byId(b, 'auth.dkim')).toMatchObject({ pointsRaw: 2, pointsApplied: 1, capApplied: true });
  });

  it('7.1 without any threat intel is still Critical at 85', () => {
    const rules = [
      rule('R-IMP-002', 'impersonation', 15), rule('R-IMP-001', 'impersonation', 12),
      rule('R-HDR-001', 'headerMismatch', 8), rule('R-HDR-002', 'headerMismatch', 6),
      rule('R-URL-001', 'url', 12), rule('R-URL-006', 'url', 8), rule('R-URL-005', 'url', 4),
      rule('R-SE-002', 'socialEngineering', 4), rule('R-SE-001', 'socialEngineering', 3)
    ];
    const auth = authOf({ spf: 'fail', dmarc: 'fail', dkim: [{ result: 'none' }] });
    const result = scoreInvestigation({ rules, auth, threatIntel: [], ai: null });
    expect(result.riskScore).toBe(85);
    expect(result.riskLevel).toBe('critical');
  });

  it('7.2 legitimate bank notice with urgent wording stays Low at 7', () => {
    const rules = [
      rule('R-SE-002', 'socialEngineering', 4, 'Verify your identity'),
      rule('R-SE-001', 'socialEngineering', 3, 'Urgent or time pressure')
    ];
    const result = scoreInvestigation({ rules, auth: authOf(), threatIntel: [], ai: null });
    expect(result.riskScore).toBe(7);
    expect(result.riskLevel).toBe('low');
    expect(result.scoreBreakdown.every((i) => i.capApplied === false)).toBe(true);
  });

  it('7.3 BEC wire fraud with no links is High at 42, with the SE cap trimming in order', () => {
    const rules = [
      rule('R-IMP-005', 'impersonation', 15, 'CFO title, free-mail sender'),
      rule('R-HDR-001', 'headerMismatch', 8, 'Reply-To differs'),
      rule('R-SE-004', 'socialEngineering', 10, 'Update bank details'),
      rule('R-SE-003', 'socialEngineering', 4, 'Wire transfer'),
      rule('R-SE-005', 'socialEngineering', 4, 'Keep this between us'),
      rule('R-SE-001', 'socialEngineering', 3, 'Urgent or today')
    ];
    const auth = authOf({ spf: 'pass', dkim: [{ result: 'none' }], dmarc: 'none' });
    const result = scoreInvestigation({ rules, auth, threatIntel: [], ai: null });
    const b = result.scoreBreakdown;

    expect(result.baseScore).toBe(42);
    expect(result.riskScore).toBe(42);
    expect(result.riskLevel).toBe('high');
    expect(categoryTotal(b, 'impersonation')).toBe(15);
    expect(categoryTotal(b, 'headerMismatch')).toBe(8);
    expect(categoryTotal(b, 'socialEngineering')).toBe(15);
    expect(categoryTotal(b, 'authentication')).toBe(4);

    expect(byId(b, 'R-SE-004')).toMatchObject({ pointsApplied: 10, capApplied: false });
    expect(byId(b, 'R-SE-003')).toMatchObject({ pointsApplied: 4, capApplied: false });
    expect(byId(b, 'R-SE-005')).toMatchObject({ pointsApplied: 1, capApplied: true });
    expect(byId(b, 'R-SE-001')).toMatchObject({ pointsApplied: 0, capApplied: true });
  });
});

describe('scoreInvestigation: cap trimming (§1.1)', () => {
  it('sorts by pointsRaw descending, then factorId ascending, with a running headroom', () => {
    const rules = [
      rule('R-SE-003', 'socialEngineering', 6, 'b'),
      rule('R-SE-001', 'socialEngineering', 6, 'a'),
      rule('R-SE-002', 'socialEngineering', 6, 'c')
    ];
    const result = scoreInvestigation({ rules });
    const se = result.scoreBreakdown.filter((i) => i.category === 'socialEngineering');
    expect(se.map((i) => i.factorId)).toEqual(['R-SE-001', 'R-SE-002', 'R-SE-003']);
    expect(se.map((i) => i.pointsApplied)).toEqual([6, 6, 3]);
    expect(se.map((i) => i.capApplied)).toEqual([false, false, true]);
    expect(result.baseScore).toBe(15);
  });

  it('appends a plain-English note to a trimmed justification', () => {
    const rules = [rule('R-IMP-001', 'impersonation', 30, 'Brand'), rule('R-IMP-002', 'impersonation', 5, 'Lookalike')];
    const result = scoreInvestigation({ rules });
    const trimmed = byId(result.scoreBreakdown, 'R-IMP-001');
    expect(trimmed.pointsApplied).toBe(25);
    expect(trimmed.justification).toContain('Trimmed to fit the category cap of 25.');
    expect(byId(result.scoreBreakdown, 'R-IMP-002').pointsApplied).toBe(0);
  });

  it('never gives a category more than its cap', () => {
    const rules = [rule('R-URL-001', 'url', 12), rule('R-URL-002', 'url', 12), rule('R-URL-007', 'url', 12)];
    const result = scoreInvestigation({ rules });
    expect(categoryTotal(result.scoreBreakdown, 'url')).toBe(25);
  });
});

describe('scoreInvestigation: authentication points (§2)', () => {
  it('treats an empty or missing DKIM list as unknown (0 points, no DKIM item)', () => {
    const empty = scoreInvestigation({ auth: authOf({ dkim: [] }) });
    expect(byId(empty.scoreBreakdown, 'auth.dkim')).toBeUndefined();
    expect(empty.baseScore).toBe(0);

    const withoutDkim = authOf();
    delete withoutDkim.authResults.dkim;
    const missing = scoreInvestigation({ auth: withoutDkim });
    expect(byId(missing.scoreBreakdown, 'auth.dkim')).toBeUndefined();
    expect(missing.baseScore).toBe(0);
  });

  it('a pass on any DKIM signature counts as pass; otherwise the worst result counts', () => {
    const anyPass = scoreInvestigation({ auth: authOf({ dkim: [{ result: 'fail' }, { result: 'pass' }] }) });
    expect(byId(anyPass.scoreBreakdown, 'auth.dkim')).toBeUndefined();
    const worst = scoreInvestigation({ auth: authOf({ dkim: [{ result: 'none' }, { result: 'fail' }] }) });
    expect(byId(worst.scoreBreakdown, 'auth.dkim')).toMatchObject({ pointsRaw: 6 });
  });

  it('maps SPF, DKIM and DMARC results to the §2 points', () => {
    const r = scoreInvestigation({
      auth: authOf({ spf: 'softfail', dkim: [{ result: 'softfail' }], dmarc: 'none' })
    });
    expect(byId(r.scoreBreakdown, 'auth.spf')).toMatchObject({ pointsRaw: 3 });
    expect(byId(r.scoreBreakdown, 'auth.dkim')).toMatchObject({ pointsRaw: 3 });
    expect(byId(r.scoreBreakdown, 'auth.dmarc')).toMatchObject({ pointsRaw: 2 });
    expect(r.baseScore).toBe(8);
  });

  it('unknown or unexpected result words count as unknown (0 points)', () => {
    const r = scoreInvestigation({ auth: authOf({ spf: 'temperror', dmarc: 'bogus' }) });
    expect(byId(r.scoreBreakdown, 'auth.spf')).toBeUndefined();
    expect(byId(r.scoreBreakdown, 'auth.dmarc')).toBeUndefined();
  });

  it('adds the DKIM alignment item only when dkimAligned is exactly false', () => {
    const misaligned = scoreInvestigation({ auth: authOf({ dkimAligned: false }) });
    expect(byId(misaligned.scoreBreakdown, 'auth.dkimAlignment')).toMatchObject({ pointsRaw: 4, pointsApplied: 4 });

    for (const dkimAligned of [true, null, undefined]) {
      const r = scoreInvestigation({ auth: authOf({ dkimAligned }) });
      expect(byId(r.scoreBreakdown, 'auth.dkimAlignment')).toBeUndefined();
    }
  });

  it('labels every authentication item as Header-Observed (Unverified Independently)', () => {
    const r = scoreInvestigation({
      auth: authOf({ spf: 'fail', dmarc: 'fail', dkim: [{ result: 'none' }], dkimAligned: false })
    });
    const auth = r.scoreBreakdown.filter((i) => i.category === 'authentication');
    expect(auth.length).toBe(4);
    for (const item of auth) {
      expect(item.label).toContain(AUTH_DISCLAIMER);
      expect(item.justification).toContain(AUTH_DISCLAIMER);
    }
  });

  it('accepts the full analyzeAuth() output as well as bare authResults', () => {
    const full = scoreInvestigation({ auth: authOf({ spf: 'fail' }) });
    const bare = scoreInvestigation({ auth: authOf({ spf: 'fail' }).authResults });
    expect(full.baseScore).toBe(bare.baseScore);
    expect(full.baseScore).toBe(6);
  });
});

describe('scoreInvestigation: threat intel (§3)', () => {
  it('scores each TI status "ok" record by the §3 table and everything else as 0', () => {
    for (const status of ['not_found', 'rate_limited', 'unavailable', 'unconfigured', 'error']) {
      const record = { ...vt('https://x.example/a', 'url', 9), status };
      expect(tiPoints(record)).toBe(0);
      const r = scoreInvestigation({ threatIntel: [record] });
      expect(r.baseScore).toBe(0);
      expect(r.scoreBreakdown).toEqual([]);
    }
  });

  it('applies the VirusTotal thresholds exactly', () => {
    expect(tiPoints(vt('a', 'url', 0))).toBe(0);
    expect(tiPoints(vt('a', 'url', 0, 1))).toBe(4);
    expect(tiPoints(vt('a', 'url', 1))).toBe(10);
    expect(tiPoints(vt('a', 'url', 2))).toBe(10);
    expect(tiPoints(vt('a', 'url', 3))).toBe(18);
    expect(tiPoints(vt('a', 'url', 5))).toBe(18);
    expect(tiPoints(vt('a', 'url', 6))).toBe(25);
  });

  it('applies the URLhaus rule: listed scores 20, not listed scores 0', () => {
    expect(tiPoints(urlhaus('https://x.example/a', 'online'))).toBe(20);
    expect(tiPoints(urlhaus('https://x.example/a', 'offline'))).toBe(20);
    expect(tiPoints({ ...urlhaus('https://x.example/a'), verdict: 'clean', stats: { urlStatus: 'unknown' } })).toBe(0);
  });

  it('applies the AbuseIPDB thresholds exactly', () => {
    expect(tiPoints(abuse('192.0.2.1', 24))).toBe(0);
    expect(tiPoints(abuse('192.0.2.1', 25))).toBe(5);
    expect(tiPoints(abuse('192.0.2.1', 49))).toBe(5);
    expect(tiPoints(abuse('192.0.2.1', 50))).toBe(12);
    expect(tiPoints(abuse('192.0.2.1', 74))).toBe(12);
    expect(tiPoints(abuse('192.0.2.1', 75))).toBe(20);
    expect(tiPoints(abuse('192.0.2.1', 100))).toBe(20);
  });

  it('counts one indicator once: the highest provider wins, not the sum', () => {
    const url = 'https://micros0ft-login.top/verify';
    const r = scoreInvestigation({ threatIntel: [vt(url, 'url', 7), urlhaus(url)] });
    const items = r.scoreBreakdown.filter((i) => i.category === 'threatIntel');
    expect(items).toHaveLength(1);
    expect(items[0]).toMatchObject({ factorId: 'ti.virustotal.url', pointsRaw: 25 });
    expect(r.baseScore).toBe(25);
  });

  it('the higher provider score wins: URLhaus listed (20) beats VirusTotal with one engine (10)', () => {
    const url = 'https://tie.example/a';
    const r = scoreInvestigation({ threatIntel: [vt(url, 'url', 1), urlhaus(url)] });
    const items = r.scoreBreakdown.filter((i) => i.category === 'threatIntel');
    expect(items).toHaveLength(1);
    expect(items[0]).toMatchObject({ factorId: 'ti.urlhaus.url', pointsRaw: 20 });
    expect(r.baseScore).toBe(20);
  });

  it('breaks an exact tie in a fixed provider order (URLhaus before AbuseIPDB)', () => {
    const ip = '192.0.2.9';
    const listedIp = { ...urlhaus(ip), indicatorType: 'ipv4', indicator: ip };
    const r = scoreInvestigation({ threatIntel: [abuse(ip, 80), listedIp] });
    const items = r.scoreBreakdown.filter((i) => i.category === 'threatIntel');
    expect(items).toHaveLength(1);
    expect(items[0]).toMatchObject({ factorId: 'ti.urlhaus.ipv4', pointsRaw: 20 });
    expect(r.baseScore).toBe(20);
  });

  it('keeps separate indicators as separate items, trimmed to the TI cap of 30', () => {
    const r = scoreInvestigation({
      threatIntel: [vt('https://a.example/x', 'url', 9), vt('a.example', 'domain', 9), abuse('192.0.2.7', 90)]
    });
    expect(r.scoreBreakdown.filter((i) => i.category === 'threatIntel')).toHaveLength(3);
    expect(categoryTotal(r.scoreBreakdown, 'threatIntel')).toBe(30);
  });

  it('gives every TI item a justification and a label', () => {
    const r = scoreInvestigation({ threatIntel: [vt('https://a.example/x', 'url', 9)] });
    const item = r.scoreBreakdown[0];
    expect(item.label.length).toBeGreaterThan(0);
    expect(item.justification.length).toBeGreaterThan(0);
  });
});

describe('scoreInvestigation: AI modifier (§4) guardrails', () => {
  // Base is 25 (the impersonation cap), so the modifier is visible in both directions.
  const base = [rule('R-IMP-001', 'impersonation', 40, 'Brand')];
  const completed = (confidenceModifier) => ({
    status: 'completed', confidenceModifier, unverifiedIocsDropped: [], model: 'test-model'
  });

  it('applies a completed modifier inside ±10 unchanged', () => {
    expect(scoreInvestigation({ rules: base, ai: completed(5) }).riskScore).toBe(30);
    expect(scoreInvestigation({ rules: base, ai: completed(-5) }).riskScore).toBe(20);
  });

  it('clamps the modifier to +10 and -10', () => {
    expect(scoreInvestigation({ rules: base, ai: completed(30) }).riskScore).toBe(35);
    expect(scoreInvestigation({ rules: base, ai: completed(-30) }).riskScore).toBe(15);
    expect(clampAiModifier(30)).toBe(10);
    expect(clampAiModifier(-30)).toBe(-10);
    expect(clampAiModifier(NaN)).toBe(0);
    expect(clampAiModifier(undefined)).toBe(0);
  });

  it('cannot raise a base score of 0', () => {
    const r = scoreInvestigation({ rules: [], ai: completed(10) });
    expect(r.baseScore).toBe(0);
    expect(r.riskScore).toBe(0);
    expect(r.riskLevel).toBe('low');
    expect(byId(r.scoreBreakdown, 'ai.confidence')).toMatchObject({ pointsApplied: 0, capApplied: true });
  });

  it('adds nothing unless the status is completed', () => {
    for (const status of ['unavailable', 'unconfigured', 'skipped_no_consent']) {
      const r = scoreInvestigation({ rules: base, ai: { status, confidenceModifier: 10 } });
      expect(r.riskScore).toBe(25);
      expect(byId(r.scoreBreakdown, 'ai.confidence')).toBeUndefined();
    }
  });

  it('adds nothing when the user has turned the AI modifier off', () => {
    const r = scoreInvestigation({ rules: base, ai: completed(10), settings: { aiModifierEnabled: false } });
    expect(r.riskScore).toBe(25);
  });

  it('still applies the modifier when the setting is absent or true', () => {
    expect(scoreInvestigation({ rules: base, ai: completed(5), settings: {} }).riskScore).toBe(30);
    expect(scoreInvestigation({ rules: base, ai: completed(5), settings: { aiModifierEnabled: true } }).riskScore).toBe(30);
  });

  it('clamps the final score to 100 after the modifier', () => {
    const r = scoreInvestigation({ rules: rulesTotaling(95), ai: completed(10) });
    expect(r.baseScore).toBe(95);
    expect(r.riskScore).toBe(100);
  });

  it('treats a non-finite proposal as 0', () => {
    const r = scoreInvestigation({ rules: base, ai: completed(Number.NaN) });
    expect(r.riskScore).toBe(25);
  });
});

describe('scoreInvestigation: per-user overrides (Map and plain object)', () => {
  it('reads category caps from a Map', () => {
    const r = scoreInvestigation({
      rules: [rule('R-IMP-001', 'impersonation', 20)],
      settings: { categoryCaps: new Map([['impersonation', 10]]) }
    });
    expect(r.baseScore).toBe(10);
    expect(byId(r.scoreBreakdown, 'R-IMP-001')).toMatchObject({ pointsApplied: 10, capApplied: true });
  });

  it('reads category caps from a plain object', () => {
    const r = scoreInvestigation({
      rules: [rule('R-IMP-001', 'impersonation', 20)],
      settings: { categoryCaps: { impersonation: 10 } }
    });
    expect(r.baseScore).toBe(10);
  });

  it('bounds category caps to 0-100', () => {
    const high = scoreInvestigation({
      rules: [rule('R-URL-001', 'url', 50), rule('R-URL-002', 'url', 50)],
      settings: { categoryCaps: { url: 5000 } }
    });
    expect(high.baseScore).toBe(100);
    const low = scoreInvestigation({
      rules: [rule('R-URL-001', 'url', 50)],
      settings: { categoryCaps: { url: -20 } }
    });
    expect(low.baseScore).toBe(0);
  });

  it('reads rule weights from a Map and a plain object, bounded to 0-50', () => {
    const fromMap = scoreInvestigation({
      rules: [rule('R-IMP-002', 'impersonation', 15)],
      settings: { ruleWeights: new Map([['R-IMP-002', 22]]) }
    });
    expect(byId(fromMap.scoreBreakdown, 'R-IMP-002').pointsRaw).toBe(22);

    const fromObject = scoreInvestigation({
      rules: [rule('R-SE-001', 'socialEngineering', 3)],
      settings: { ruleWeights: { 'R-SE-001': 9999 } }
    });
    expect(byId(fromObject.scoreBreakdown, 'R-SE-001').pointsRaw).toBe(50);

    const negative = scoreInvestigation({
      rules: [rule('R-SE-001', 'socialEngineering', 3)],
      settings: { ruleWeights: { 'R-SE-001': -4 } }
    });
    expect(byId(negative.scoreBreakdown, 'R-SE-001').pointsRaw).toBe(0);
  });

  it('falls back to the default weight when no override is set', () => {
    const r = scoreInvestigation({
      rules: [{ ruleId: 'R-IMP-002', category: 'impersonation', name: 'x', description: 'x' }],
      settings: {}
    });
    expect(byId(r.scoreBreakdown, 'R-IMP-002').pointsRaw).toBe(RULE_WEIGHTS['R-IMP-002']);
  });

  it('ignores non-numeric override values', () => {
    const r = scoreInvestigation({
      rules: [rule('R-SE-001', 'socialEngineering', 3)],
      settings: { ruleWeights: { 'R-SE-001': 'lots' } }
    });
    expect(byId(r.scoreBreakdown, 'R-SE-001').pointsRaw).toBe(3);
  });
});

describe('scoreInvestigation: band edges through the scorer', () => {
  const cases = [
    [19, 'low'], [20, 'moderate'], [39, 'moderate'], [40, 'high'], [69, 'high'], [70, 'critical']
  ];
  for (const [score, level] of cases) {
    it(`a score of ${score} is ${level}`, () => {
      const r = scoreInvestigation({ rules: rulesTotaling(score) });
      expect(r.riskScore).toBe(score);
      expect(r.riskLevel).toBe(level);
    });
  }

  it('applies per-user band overrides from a plain object and from a Map', () => {
    const plain = scoreInvestigation({ rules: rulesTotaling(10), settings: { bands: { low: 9, moderate: 29, high: 59 } } });
    expect(plain.riskLevel).toBe('moderate');
    const map = scoreInvestigation({ rules: rulesTotaling(10), settings: { bands: new Map([['low', 9], ['moderate', 29], ['high', 59]]) } });
    expect(map.riskLevel).toBe('moderate');
  });

  it('falls back to the default bands as a whole when an override is out of order', () => {
    const r = scoreInvestigation({ rules: rulesTotaling(45), settings: { bands: { low: 50, moderate: 20, high: 30 } } });
    expect(r.riskLevel).toBe('high');
  });

  it('falls back to the default bands when an override is out of range', () => {
    const r = scoreInvestigation({ rules: rulesTotaling(45), settings: { bands: { low: 19, moderate: 39, high: 150 } } });
    expect(r.riskLevel).toBe('high');
  });

  it('falls back to the default bands when an override is not an integer', () => {
    const r = scoreInvestigation({ rules: rulesTotaling(20), settings: { bands: { low: 19.5, moderate: 39, high: 69 } } });
    expect(r.riskLevel).toBe('moderate');
  });
});

describe('scoreInvestigation: determinism, shape and input checks', () => {
  it('gives the same output for the same input', () => {
    const args = {
      rules: [rule('R-IMP-001', 'impersonation', 12), rule('R-URL-001', 'url', 12)],
      auth: authOf({ spf: 'fail' }),
      threatIntel: [vt('https://a.example/x', 'url', 3)],
      ai: { status: 'completed', confidenceModifier: 4 },
      settings: {}
    };
    expect(scoreInvestigation(args)).toEqual(scoreInvestigation(args));
  });

  it('gives a plain-English justification on every breakdown item', () => {
    const r = scoreInvestigation({
      rules: [rule('R-IMP-001', 'impersonation', 30), rule('R-SE-001', 'socialEngineering', 3)],
      auth: authOf({ spf: 'fail', dkim: [{ result: 'none' }], dmarc: 'none', dkimAligned: false }),
      threatIntel: [vt('https://a.example/x', 'url', 9)],
      ai: { status: 'completed', confidenceModifier: 3 }
    });
    expect(r.scoreBreakdown.length).toBeGreaterThan(0);
    for (const item of r.scoreBreakdown) {
      expect(typeof item.justification).toBe('string');
      expect(item.justification.trim().length).toBeGreaterThan(10);
    }
  });

  it('ignores rules in categories it does not score', () => {
    const r = scoreInvestigation({ rules: [rule('R-XXX-001', 'somethingElse', 30)] });
    expect(r.baseScore).toBe(0);
    expect(r.scoreBreakdown).toEqual([]);
  });

  it('works with no arguments and no settings', () => {
    expect(scoreInvestigation()).toMatchObject({ riskScore: 0, riskLevel: 'low', baseScore: 0 });
  });

  it('rejects rules that are not an array', () => {
    expect(() => scoreInvestigation({ rules: 'nope' })).toThrow(TypeError);
  });
});
