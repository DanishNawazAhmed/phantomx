import { describe, it, expect, beforeAll } from 'vitest';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import path from 'node:path';
import { parseEmail } from '../../../src/services/email/parseEmail.js';
import { analyzeAuth } from '../../../src/services/email/authForensics.js';
import { runRules } from '../../../src/services/detection/runRules.js';
import { extractIocs } from '../../../src/services/ioc/extractIocs.js';
import { mapMitre } from '../../../src/services/mitre/mapMitre.js';
import { MITRE_TECHNIQUES, MITRE_ALLOWLIST, getTechnique, isAllowedTechnique } from '../../../src/config/mitre.js';

const FIXTURES_DIR = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../fixtures');
const FIXTURES = [
  'phish-credential.eml', 'phish-attachment.eml', 'bec-wire.eml', 'legit-bank-alert.eml',
  'legit-newsletter.eml', 'malformed.eml', 'html-only.eml', 'injection.eml'
];

async function pipeline(name) {
  const parsed = await parseEmail(readFileSync(path.join(FIXTURES_DIR, name)));
  const auth = analyzeAuth(parsed);
  const rules = runRules(parsed, auth);
  const iocs = extractIocs(parsed, auth);
  return { parsed, auth, rules, iocs, threatIntel: [] };
}

const ids = (mappings) => mappings.map((m) => m.techniqueId);
const byId = (mappings, id) => mappings.find((m) => m.techniqueId === id);
const isKeywordOrAuth = (e) => /^R-SE-\d{3}\b/.test(e) || /^(SPF|DMARC|DKIM)\b/.test(e);

describe('config/mitre', () => {
  it('has exactly the 8 allowlisted techniques with names and tactics', () => {
    expect(MITRE_ALLOWLIST).toEqual(['T1566', 'T1566.001', 'T1566.002', 'T1566.003', 'T1598', 'T1204.001', 'T1204.002', 'T1656']);
    for (const t of MITRE_TECHNIQUES) {
      expect(t.name).toBeTruthy();
      expect(t.tactic).toBeTruthy();
      expect(Object.isFrozen(t)).toBe(true);
    }
    expect(getTechnique('t1566.002 ')).toMatchObject({ techniqueId: 'T1566.002', name: 'Spearphishing Link', tactic: 'Initial Access' });
    expect(getTechnique('T1598').tactic).toBe('Reconnaissance');
    expect(getTechnique('T1656').tactic).toBe('Defense Evasion');
    expect(getTechnique('T1059')).toBeNull();
    expect(isAllowedTechnique('T1204.002')).toBe(true);
    expect(isAllowedTechnique('T1204')).toBe(false);
    expect(isAllowedTechnique(null)).toBe(false);
  });
});

describe('mapMitre on the 8 fixtures', () => {
  const results = {};
  beforeAll(async () => {
    for (const f of FIXTURES) {
      const input = await pipeline(f);
      results[f] = { input, mappings: mapMitre(input) };
    }
  });

  it('every mapping is allowlisted, well-formed and backed by concrete (non-keyword) evidence', () => {
    for (const f of FIXTURES) {
      for (const m of results[f].mappings) {
        const t = getTechnique(m.techniqueId);
        expect(t, `${f} ${m.techniqueId}`).not.toBeNull();
        expect(m.name).toBe(t.name);
        expect(m.tactic).toBe(t.tactic);
        expect(['low', 'medium', 'high']).toContain(m.confidence);
        expect(m.explanation).toBeTruthy();
        expect(m.supportingEvidence.length).toBeGreaterThan(0);
        expect(m.supportingEvidence.some((e) => !isKeywordOrAuth(e)), `${f} ${m.techniqueId}`).toBe(true);
        for (const e of m.supportingEvidence) expect(e).not.toMatch(/https?:\/\//i);
      }
    }
  });

  it('never maps T1566.003 deterministically', () => {
    for (const f of FIXTURES) expect(ids(results[f].mappings)).not.toContain('T1566.003');
  });

  it('legit-bank-alert gets no mapping (keyword rules alone are not enough)', () => {
    expect(results['legit-bank-alert.eml'].input.rules.map((r) => r.ruleId).sort()).toEqual(['R-SE-001', 'R-SE-002']);
    expect(results['legit-bank-alert.eml'].mappings).toEqual([]);
  });

  it('legit-newsletter and malformed get no mapping', () => {
    expect(results['legit-newsletter.eml'].mappings).toEqual([]);
    expect(results['malformed.eml'].mappings).toEqual([]);
  });

  it('phish-attachment: spearphishing attachment + malicious file, no link techniques', () => {
    const m = results['phish-attachment.eml'].mappings;
    expect(ids(m)).toEqual(['T1566.001', 'T1204.002']);
    expect(byId(m, 'T1566.001').confidence).toBe('high');
    expect(byId(m, 'T1204.002').confidence).toBe('high');
    expect(byId(m, 'T1566.001').supportingEvidence.join(' ')).toMatch(/R-ATT-004/);
  });

  it('phish-credential: link, credential harvesting, malicious link and impersonation', () => {
    const m = results['phish-credential.eml'].mappings;
    expect(ids(m)).toEqual(['T1566.002', 'T1598', 'T1204.001', 'T1656']);
    expect(byId(m, 'T1566.002').confidence).toBe('high');
    expect(byId(m, 'T1598').confidence).toBe('high');
    expect(byId(m, 'T1656').confidence).toBe('high');
    expect(byId(m, 'T1598').supportingEvidence[0]).toMatch(/^R-URL-006/);
    // Defanged hosts in evidence.
    expect(byId(m, 'T1566.002').supportingEvidence.join(' ')).toMatch(/\[\.\]/);
  });

  it('html-only: link techniques and brand impersonation', () => {
    expect(ids(results['html-only.eml'].mappings)).toEqual(['T1566.002', 'T1598', 'T1204.001', 'T1656']);
  });

  it('injection: credential-lure link only (no impersonation, no file)', () => {
    const m = results['injection.eml'].mappings;
    expect(ids(m)).toEqual(['T1566.002', 'T1598']);
    expect(byId(m, 'T1598').confidence).toBe('high');
  });

  it('bec-wire: impersonation plus generic phishing (no link or attachment technique)', () => {
    const m = results['bec-wire.eml'].mappings;
    expect(ids(m)).toEqual(['T1566', 'T1656']);
    const ev = byId(m, 'T1566').supportingEvidence.join('\n');
    expect(ev).toMatch(/R-IMP-005/);
    expect(ev).toMatch(/R-HDR-001/);
    expect(ev).toMatch(/R-SE-004/);
  });

  it('is deterministic', async () => {
    const input = await pipeline('phish-credential.eml');
    expect(mapMitre(input)).toEqual(mapMitre(input));
  });
});

describe('mapMitre unit cases', () => {
  const rule = (ruleId, evidence = {}) => ({ ruleId, name: `${ruleId} name`, evidence });
  const parsedWith = (extra = {}) => ({ urls: [], attachments: [], ...extra });

  it('never throws on missing or garbage input', () => {
    expect(mapMitre()).toEqual([]);
    expect(mapMitre({})).toEqual([]);
    expect(mapMitre({ parsed: null, rules: 'x', threatIntel: 5 })).toEqual([]);
    expect(mapMitre({ parsed: {}, rules: [null, 7, { ruleId: 9 }] })).toEqual([]);
  });

  it('a lone keyword rule maps nothing', () => {
    for (const id of ['R-SE-001', 'R-SE-002', 'R-SE-003', 'R-SE-004', 'R-SE-005']) {
      expect(mapMitre({ parsed: parsedWith(), rules: [rule(id)] })).toEqual([]);
    }
    expect(mapMitre({ parsed: parsedWith(), rules: SE_ALL() })).toEqual([]);
  });

  it('keyword rules plus an auth failure still map nothing', () => {
    const auth = { authResults: { spf: { result: 'fail' }, dmarc: { result: 'fail' } } };
    expect(mapMitre({ parsed: parsedWith(), auth, rules: SE_ALL() })).toEqual([]);
  });

  it('attachment rules need an attachment; R-ATT-006 alone maps nothing', () => {
    expect(mapMitre({ parsed: parsedWith(), rules: [rule('R-ATT-001')] })).toEqual([]);
    const parsed = parsedWith({ attachments: [{ filename: 'x.eml', sha256: 'a'.repeat(64) }] });
    expect(mapMitre({ parsed, rules: [rule('R-ATT-006')] })).toEqual([]);
  });

  it('a zip attachment gives a low-confidence T1566.001 and no T1204.002', () => {
    const parsed = parsedWith({ attachments: [{ filename: 'files.zip', sha256: 'b'.repeat(64) }] });
    const m = mapMitre({ parsed, rules: [rule('R-ATT-003', { filename: 'files.zip' })] });
    expect(ids(m)).toEqual(['T1566.001']);
    expect(m[0].confidence).toBe('low');
  });

  it('credential wording with a weak link rule gives T1598 (medium) and a low T1566.002', () => {
    const m = mapMitre({ parsed: parsedWith(), rules: [rule('R-SE-002'), rule('R-URL-003', { host: 'sho.rt' })] });
    expect(ids(m)).toEqual(['T1566.002', 'T1598']);
    expect(byId(m, 'T1566.002').confidence).toBe('low');
    expect(byId(m, 'T1598').confidence).toBe('medium');
  });

  it('a malicious TI hit on an attachment hash maps file techniques without rules', () => {
    const sha = 'c'.repeat(64);
    const parsed = parsedWith({ attachments: [{ filename: 'report.pdf', sha256: sha }] });
    const threatIntel = [{ provider: 'virustotal', indicator: sha, indicatorType: 'sha256', status: 'ok', verdict: 'malicious' }];
    const m = mapMitre({ parsed, rules: [], threatIntel });
    expect(ids(m)).toEqual(['T1566.001', 'T1204.002']);
    expect(m.every((x) => x.confidence === 'high')).toBe(true);
    expect(m[0].supportingEvidence[0]).toMatch(/^TI virustotal: malicious sha256/);
  });

  it('a malicious TI hit on a link maps link techniques with defanged evidence', () => {
    const parsed = parsedWith({ urls: [{ href: 'https://bad.example.test/x', domain: 'bad.example.test' }] });
    const threatIntel = [{ provider: 'urlhaus', indicator: 'https://bad.example.test/x', indicatorType: 'url', status: 'ok', verdict: 'malicious' }];
    const m = mapMitre({ parsed, rules: [], threatIntel });
    expect(ids(m)).toEqual(['T1566.002', 'T1204.001']);
    expect(m[0].supportingEvidence[0]).toBe('TI urlhaus: malicious url hxxps://bad[.]example[.]test/x');
  });

  it('ignores TI records that are clean, unknown or not ok', () => {
    const parsed = parsedWith({ urls: [{ href: 'https://ok.example.test/', domain: 'ok.example.test' }] });
    const threatIntel = [
      { provider: 'virustotal', indicator: 'ok.example.test', indicatorType: 'domain', status: 'ok', verdict: 'clean' },
      { provider: 'urlhaus', indicator: 'ok.example.test', indicatorType: 'domain', status: 'rate_limited', verdict: 'malicious' },
      { provider: 'urlhaus', indicator: 'https://ok.example.test/', indicatorType: 'url', status: 'ok', verdict: 'unknown' }
    ];
    expect(mapMitre({ parsed, rules: [], threatIntel })).toEqual([]);
  });

  it('impersonation with a DMARC failure is high confidence', () => {
    const auth = { authResults: { dmarc: { result: 'fail' } } };
    const m = mapMitre({ parsed: parsedWith(), auth, rules: [rule('R-IMP-001', { matchedBrand: 'Example Bank' })] });
    // Impersonation + DMARC failure with no link/attachment is also generic phishing (T1566).
    expect(ids(m)).toEqual(['T1566', 'T1656']);
    expect(byId(m, 'T1656').confidence).toBe('high');
    expect(byId(m, 'T1656').supportingEvidence).toContain('DMARC fail (Header-Observed (Unverified Independently))');
  });

  it('caps supporting evidence and keeps allowlist order', () => {
    const rules = ['R-URL-001', 'R-URL-002', 'R-URL-003', 'R-URL-004', 'R-URL-005', 'R-URL-006', 'R-URL-007', 'R-IMP-002', 'R-SE-002']
      .map((id) => rule(id, { host: 'evil.example.test' }));
    const m = mapMitre({ parsed: parsedWith(), rules });
    expect(ids(m)).toEqual(['T1566.002', 'T1598', 'T1204.001', 'T1656']);
    expect(byId(m, 'T1566.002').supportingEvidence.length).toBeLessThanOrEqual(8);
  });
});

function SE_ALL() {
  return ['R-SE-001', 'R-SE-002', 'R-SE-003', 'R-SE-004', 'R-SE-005'].map((ruleId) => ({ ruleId, name: ruleId, evidence: {} }));
}
