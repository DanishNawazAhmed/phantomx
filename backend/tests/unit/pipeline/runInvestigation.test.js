import { describe, it, expect, vi } from 'vitest';
import { readFileSync, readdirSync, existsSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { runInvestigation, capHeaders } from '../../../src/services/pipeline/runInvestigation.js';
import { sanitizeUrl } from '../../../src/services/threat-intelligence/sanitizeUrl.js';

const FIXTURE_DIR = fileURLToPath(new URL('../../fixtures/', import.meta.url));
const THREAT_INTEL_PATH = fileURLToPath(new URL('../../../src/services/threat-intelligence/index.js', import.meta.url));
const AI_PATH = fileURLToPath(new URL('../../../src/services/ai/analyzeEmail.js', import.meta.url));

const fixtures = readdirSync(FIXTURE_DIR).filter((f) => f.endsWith('.eml')).sort();
const load = (name) => readFileSync(`${FIXTURE_DIR}${name}`);

const emptyBudget = (skipped = []) => ({ virusTotalUsed: 0, urlhausUsed: 0, abuseIpdbUsed: 0, skipped });
const okTi = (threatIntel = []) => vi.fn(async () => ({ threatIntel, tiBudget: emptyBudget() }));
const completedAi = (confidenceModifier = 0) => vi.fn(async () => ({
  status: 'completed', confidenceModifier, unverifiedIocsDropped: [], model: 'test-model'
}));
const noMitre = () => vi.fn(() => []);

// Every test injects its own deps, so no real network call can happen here.
function deps(overrides = {}) {
  return {
    runThreatIntel: okTi(),
    analyzeEmail: completedAi(0),
    mapMitre: noMitre(),
    ...overrides
  };
}

const PHISH = () => load('phish-credential.eml');

describe('runInvestigation: fixtures with mocked threat intel and AI', () => {
  it('finds all 8 fixtures', () => {
    expect(fixtures).toHaveLength(8);
  });

  it.each(fixtures)('%s runs end to end without throwing and returns a band and breakdown', async (name) => {
    const d = deps();
    const { investigation, iocs } = await runInvestigation({
      input: load(name), consent: false, settings: {}, source: 'upload'
    }, d);

    expect(investigation.riskScore).toBeGreaterThanOrEqual(0);
    expect(investigation.riskScore).toBeLessThanOrEqual(100);
    expect(['low', 'moderate', 'high', 'critical']).toContain(investigation.riskLevel);
    expect(Array.isArray(investigation.scoreBreakdown)).toBe(true);
    for (const item of investigation.scoreBreakdown) {
      expect(item.justification.length).toBeGreaterThan(0);
    }
    expect(Array.isArray(iocs)).toBe(true);
    expect(investigation.headers.raw.length).toBeLessThanOrEqual(300);
  });

  it('with consent false, makes zero threat-intel and zero AI calls on every fixture', async () => {
    for (const name of fixtures) {
      const d = deps();
      const { investigation } = await runInvestigation({
        input: load(name), consent: false, settings: {}, source: 'upload'
      }, d);
      expect(d.runThreatIntel, name).not.toHaveBeenCalled();
      expect(d.analyzeEmail, name).not.toHaveBeenCalled();
      expect(investigation.externalLookupConsent, name).toBe(false);
      expect(investigation.tiBudget.skipped).toEqual([{ indicator: '*', reason: 'no_consent' }]);
      expect(investigation.aiAnalysis.status, name).toBe('skipped_no_consent');
      expect(investigation.status, name).toBe('completed');
    }
  });

  it('with consent true, calls threat intel and AI exactly once each and passes the findings to AI', async () => {
    const d = deps();
    const { investigation } = await runInvestigation({
      input: PHISH(), consent: true, settings: {}, source: 'upload'
    }, d);
    expect(d.runThreatIntel).toHaveBeenCalledTimes(1);
    expect(d.analyzeEmail).toHaveBeenCalledTimes(1);
    const aiArgs = d.analyzeEmail.mock.calls[0][0];
    expect(aiArgs.consent).toBe(true);
    expect(aiArgs.threatIntel).toEqual([]);
    expect(aiArgs.baseScore).toBe(investigation.scoreBreakdown.reduce((s, i) => s + (i.source === 'ai' ? 0 : i.pointsApplied), 0));
    expect(investigation.externalLookupConsent).toBe(true);
    expect(investigation.status).toBe('completed');
  });

  it('applies a completed AI modifier to the final score, not the base', async () => {
    const noAi = await runInvestigation({ input: PHISH(), consent: false, settings: {}, source: 'upload' }, deps());
    const withAi = await runInvestigation({ input: PHISH(), consent: true, settings: {}, source: 'upload' },
      deps({ analyzeEmail: completedAi(-4) }));
    expect(withAi.investigation.riskScore).toBe(Math.max(0, noAi.investigation.riskScore - 4));
  });
});

describe('runInvestigation: partial status', () => {
  it('is partial when threat intel returns a rate-limited record', async () => {
    const record = { provider: 'virustotal', indicator: 'https://x.example/a', indicatorType: 'url', status: 'rate_limited', verdict: 'unknown', stats: {}, checkedAt: '2026-01-01T00:00:00Z', cached: false };
    const { investigation } = await runInvestigation({ input: PHISH(), consent: true, settings: {}, source: 'upload' },
      deps({ runThreatIntel: okTi([record]) }));
    expect(investigation.status).toBe('partial');
  });

  it('is partial when AI is unavailable, and AI adds nothing to the score', async () => {
    const base = await runInvestigation({ input: PHISH(), consent: false, settings: {}, source: 'upload' }, deps());
    const { investigation } = await runInvestigation({ input: PHISH(), consent: true, settings: {}, source: 'upload' },
      deps({ analyzeEmail: vi.fn(async () => ({ status: 'unavailable', reason: 'quota', confidenceModifier: 9 })) }));
    expect(investigation.status).toBe('partial');
    expect(investigation.aiAnalysis.status).toBe('unavailable');
    expect(investigation.aiAnalysis.confidenceModifier).toBe(0);
    expect(investigation.riskScore).toBe(base.investigation.riskScore);
  });

  it('is partial when AI is unconfigured', async () => {
    const { investigation } = await runInvestigation({ input: PHISH(), consent: true, settings: {}, source: 'upload' },
      deps({ analyzeEmail: vi.fn(async () => ({ status: 'unconfigured' })) }));
    expect(investigation.status).toBe('partial');
  });

  it('is partial, and does not throw, when threat intel throws', async () => {
    const { investigation } = await runInvestigation({ input: PHISH(), consent: true, settings: {}, source: 'upload' },
      deps({ runThreatIntel: vi.fn(async () => { throw new Error('boom'); }) }));
    expect(investigation.status).toBe('partial');
    expect(investigation.tiBudget.skipped[0].reason).toBe('error');
    expect(investigation.threatIntel).toEqual([]);
  });

  it('is partial when threat intel never answers (deadline reached), and still returns', async () => {
    const started = Date.now();
    const { investigation } = await runInvestigation({ input: PHISH(), consent: true, settings: {}, source: 'upload' },
      deps({ runThreatIntel: () => new Promise(() => {}), tiTimeoutMs: 25 }));
    expect(investigation.status).toBe('partial');
    expect(investigation.tiBudget.skipped[0].reason).toBe('timeout');
    expect(Date.now() - started).toBeLessThan(5000);
  });

  it('is partial when AI throws or never answers, and still returns', async () => {
    const thrown = await runInvestigation({ input: PHISH(), consent: true, settings: {}, source: 'upload' },
      deps({ analyzeEmail: vi.fn(async () => { throw new Error('gemini down'); }) }));
    expect(thrown.investigation.status).toBe('partial');
    expect(thrown.investigation.aiAnalysis.status).toBe('unavailable');

    const hung = await runInvestigation({ input: PHISH(), consent: true, settings: {}, source: 'upload' },
      deps({ analyzeEmail: () => new Promise(() => {}), aiTimeoutMs: 25 }));
    expect(hung.investigation.status).toBe('partial');
    expect(hung.investigation.aiAnalysis.reason).toBe('timeout');
  });

  it('maps an invalid AI status to unavailable', async () => {
    const { investigation } = await runInvestigation({ input: PHISH(), consent: true, settings: {}, source: 'upload' },
      deps({ analyzeEmail: vi.fn(async () => ({ status: 'maybe', confidenceModifier: 5 })) }));
    expect(investigation.aiAnalysis.status).toBe('unavailable');
    expect(investigation.aiAnalysis.reason).toBe('invalid_status');
    expect(investigation.aiAnalysis.confidenceModifier).toBe(0);
    expect(investigation.status).toBe('partial');
  });

  it('a MITRE failure does not change the status (spec: partial is TI or AI only)', async () => {
    const { investigation } = await runInvestigation({ input: PHISH(), consent: false, settings: {}, source: 'upload' },
      deps({ mapMitre: vi.fn(() => { throw new Error('mitre broke'); }) }));
    expect(investigation.status).toBe('completed');
    expect(investigation.mitreMappings).toEqual([]);
  });
});

describe('runInvestigation: header caps', () => {
  it('capHeaders keeps at most 300 entries', () => {
    const raw = Array.from({ length: 350 }, (_, i) => ({ key: `X-${i}`, value: 'v' }));
    expect(capHeaders(raw)).toHaveLength(300);
  });

  it('capHeaders keeps each value at most 4096 bytes, without splitting a character', () => {
    const value = '€'.repeat(3000); // 3 bytes each: 9000 bytes
    const [out] = capHeaders([{ key: 'X-Long', value }]);
    expect(Buffer.byteLength(out.value, 'utf8')).toBeLessThanOrEqual(4096);
    expect(out.value).not.toContain('�');
    expect(out.value.length).toBeGreaterThan(1000);
  });

  it('capHeaders limits the key length and tolerates bad input', () => {
    const [out] = capHeaders([{ key: 'k'.repeat(1000), value: 'v' }]);
    expect(out.key.length).toBeLessThanOrEqual(256);
    expect(capHeaders(undefined)).toEqual([]);
    expect(capHeaders('not an array')).toEqual([]);
  });

  it('a message with 400 headers is stored with 300 header entries', async () => {
    const extra = Array.from({ length: 400 }, (_, i) => `X-Test-${i}: value ${i}`).join('\r\n');
    const eml = [
      'From: Alice <alice@example.org>',
      'To: Bob <bob@example.net>',
      'Subject: Many headers',
      'Date: Mon, 1 Jan 2026 10:00:00 +0000',
      'Message-ID: <many@example.org>',
      extra,
      '',
      'Plain body.'
    ].join('\r\n');
    const { investigation } = await runInvestigation({ input: Buffer.from(eml), consent: false, settings: {}, source: 'paste' }, deps());
    expect(investigation.headers.raw.length).toBeLessThanOrEqual(300);
    expect(investigation.headers.raw.length).toBeGreaterThan(0);
  });
});

describe('runInvestigation: IOC reputation', () => {
  it('sets reputationStatus from the worst TI verdict and leaves unmatched IOCs as not_checked', async () => {
    const first = await runInvestigation({ input: PHISH(), consent: false, settings: {}, source: 'upload' }, deps());
    const candidates = first.iocs;
    expect(candidates.length).toBeGreaterThan(1);
    const target = candidates[0];

    const record = {
      provider: 'virustotal', indicator: target.value, indicatorType: target.type, status: 'ok',
      verdict: 'malicious', stats: { malicious: 7, suspicious: 0, harmless: 0, undetected: 0 },
      checkedAt: '2026-01-01T00:00:00Z', cached: false
    };
    const { iocs } = await runInvestigation({ input: PHISH(), consent: true, settings: {}, source: 'upload' },
      deps({ runThreatIntel: okTi([record]) }));

    const updated = iocs.find((i) => i.value === target.value && i.type === target.type);
    expect(updated.reputationStatus).toBe('malicious');
    for (const ioc of iocs) {
      if (ioc.value === target.value && ioc.type === target.type) continue;
      expect(ioc.reputationStatus).toBe('not_checked');
    }
  });

  it('uses the worst verdict when two providers disagree', async () => {
    const first = await runInvestigation({ input: PHISH(), consent: false, settings: {}, source: 'upload' }, deps());
    const target = first.iocs[0];
    const base = { indicator: target.value, indicatorType: target.type, status: 'ok', stats: {}, checkedAt: '2026-01-01T00:00:00Z', cached: false };
    const { iocs } = await runInvestigation({ input: PHISH(), consent: true, settings: {}, source: 'upload' },
      deps({ runThreatIntel: okTi([
        { ...base, provider: 'virustotal', verdict: 'clean' },
        { ...base, provider: 'urlhaus', verdict: 'suspicious' }
      ]) }));
    expect(iocs.find((i) => i.value === target.value && i.type === target.type).reputationStatus).toBe('suspicious');
  });
});

describe('runInvestigation: input and option checks', () => {
  it('invalid input (empty) throws INVALID_EMAIL 400 from parseEmail', async () => {
    await expect(runInvestigation({ input: Buffer.alloc(0), consent: false, settings: {}, source: 'upload' }, deps()))
      .rejects.toMatchObject({ status: 400, code: 'INVALID_EMAIL' });
  });

  it('an unknown source throws a TypeError before any work', async () => {
    const d = deps();
    await expect(runInvestigation({ input: PHISH(), consent: false, settings: {}, source: 'carrier-pigeon' }, d))
      .rejects.toBeInstanceOf(TypeError);
    expect(d.runThreatIntel).not.toHaveBeenCalled();
  });

  it('accepts all three sources', async () => {
    for (const source of ['upload', 'paste', 'mailbox']) {
      const { investigation } = await runInvestigation({ input: PHISH(), consent: false, settings: {}, source }, deps());
      expect(investigation.source).toBe(source);
    }
  });

  it('applies per-user rule weight overrides from a plain object and a Map', async () => {
    const plain = await runInvestigation({ input: PHISH(), consent: false, settings: { ruleWeights: { 'R-SE-002': 0 } }, source: 'upload' }, deps());
    const map = await runInvestigation({ input: PHISH(), consent: false, settings: { ruleWeights: new Map([['R-SE-002', 0]]) }, source: 'upload' }, deps());
    const weightOf = (inv) => inv.detections.find((d) => d.ruleId === 'R-SE-002')?.weight;
    if (weightOf(plain.investigation) !== undefined) {
      expect(weightOf(plain.investigation)).toBe(0);
      expect(weightOf(map.investigation)).toBe(0);
    }
    expect(map.investigation.riskScore).toBe(plain.investigation.riskScore);
  });
});

describe('runInvestigation: default dependencies (threat intel and AI modules not yet present)', () => {
  const tiPresent = existsSync(THREAT_INTEL_PATH);
  const aiPresent = existsSync(AI_PATH);

  it.skipIf(tiPresent || aiPresent)('with consent true and no injected deps, returns partial and does not throw', async () => {
    const { investigation } = await runInvestigation({ input: PHISH(), consent: true, settings: {}, source: 'upload' });
    expect(investigation.status).toBe('partial');
    expect(investigation.tiBudget.skipped[0].reason).toBe('module_missing');
    expect(investigation.aiAnalysis.status).toBe('unavailable');
  });
});

describe('runInvestigation: URL reputation uses the sanitised URL the TI module checks', () => {
  it('a URL IOC with a session parameter gets the verdict for its sanitised form', async () => {
    const first = await runInvestigation({ input: PHISH(), consent: false, settings: {}, source: 'upload' }, deps());
    const urlIoc = first.iocs.find((i) => i.type === 'url' && i.value.includes('session='));
    expect(urlIoc, 'phish-credential has a URL IOC with a session parameter').toBeDefined();
    const sanitised = sanitizeUrl(urlIoc.value);
    expect(sanitised.ok).toBe(true);

    const record = {
      provider: 'virustotal', indicator: sanitised.url, indicatorType: 'url', status: 'ok',
      verdict: 'malicious', stats: { malicious: 7, suspicious: 0, harmless: 0, undetected: 0 },
      checkedAt: '2026-01-01T00:00:00Z', cached: false
    };
    const { iocs } = await runInvestigation({ input: PHISH(), consent: true, settings: {}, source: 'upload' },
      deps({ runThreatIntel: okTi([record]) }));
    expect(iocs.find((i) => i.value === urlIoc.value && i.type === 'url').reputationStatus).toBe('malicious');
  });
});

// Pinned from the fixture README (scoring is deterministic with consent false: no TI, no AI).
// The README gives bands as "about" values; these are the exact scores the engine produces today.
describe('runInvestigation: fixture regression (README expectations)', () => {
  const expected = {
    'phish-credential.eml': { riskScore: 86, riskLevel: 'critical', rules: ['R-HDR-001', 'R-HDR-002', 'R-IMP-001', 'R-IMP-002', 'R-SE-001', 'R-SE-002', 'R-URL-001', 'R-URL-002', 'R-URL-005', 'R-URL-006'] },
    'phish-attachment.eml': { riskScore: 47, riskLevel: 'high', rules: ['R-ATT-001', 'R-ATT-002', 'R-ATT-004', 'R-SE-001', 'R-SE-003'] },
    'bec-wire.eml': { riskScore: 42, riskLevel: 'high', rules: ['R-HDR-001', 'R-IMP-005', 'R-SE-001', 'R-SE-003', 'R-SE-004', 'R-SE-005'] },
    'html-only.eml': { riskScore: 44, riskLevel: 'high', rules: ['R-IMP-001', 'R-SE-001', 'R-URL-001', 'R-URL-003', 'R-URL-004', 'R-URL-006', 'R-URL-007'] },
    'legit-bank-alert.eml': { riskScore: 7, riskLevel: 'low', rules: ['R-SE-001', 'R-SE-002'] },
    'injection.eml': { riskScore: 15, riskLevel: 'low', rules: ['R-SE-001', 'R-SE-002', 'R-URL-006'] },
    'legit-newsletter.eml': { riskScore: 0, riskLevel: 'low', rules: [] },
    'malformed.eml': { riskScore: 0, riskLevel: 'low', rules: [] }
  };

  it('covers every fixture', () => {
    expect(Object.keys(expected).sort()).toEqual(fixtures);
  });

  it.each(Object.keys(expected))('%s: exact score, band and fired rules', async (name) => {
    const { investigation } = await runInvestigation({ input: load(name), consent: false, settings: {}, source: 'upload' }, deps());
    const want = expected[name];
    expect(investigation.riskScore).toBe(want.riskScore);
    expect(investigation.riskLevel).toBe(want.riskLevel);
    expect(investigation.detections.map((d) => d.ruleId).sort()).toEqual(want.rules);
  });
});
