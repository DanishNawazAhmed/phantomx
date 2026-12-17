import { describe, it, expect } from 'vitest';
import { runRules, RULE_IDS } from '../../../src/services/detection/runRules.js';
import { levenshtein, normalizeDigits } from '../../../src/services/detection/levenshtein.js';
import {
  registrableDomain, sameOrganisation, subdomainLabelCount, isIPv4
} from '../../../src/services/detection/domains.js';
import { RULE_WEIGHTS } from '../../../src/config/scoringDefaults.js';
import { parseEmail } from '../../../src/services/email/parseEmail.js';
import { parsedFixture, addr } from './helpers.js';

const ids = (results) => results.map((r) => r.ruleId);

describe('runRules: catalogue and output shape', () => {
  it('knows the 28 rules (25 from scoring-and-rules.md + Phase 8 R-ATT-007, R-SE-006 and post-Phase 9 R-URL-008)', () => {
    expect(RULE_IDS).toHaveLength(28);
    expect(new Set(RULE_IDS).size).toBe(28);
    expect(Object.keys(RULE_WEIGHTS)).toHaveLength(28);
    expect(Object.keys(RULE_WEIGHTS).sort()).toEqual([...RULE_IDS].sort());
  });

  it('returns only fired rules, in catalogue order, with the documented fields', () => {
    const p = parsedFixture({ textBody: 'urgent: enter your password', attachments: [] });
    const results = runRules(p);
    expect(ids(results)).toEqual(['R-SE-001', 'R-SE-002']);
    for (const r of results) {
      expect(r).toEqual(expect.objectContaining({
        ruleId: expect.any(String),
        name: expect.any(String),
        category: 'socialEngineering',
        severity: expect.stringMatching(/^(low|medium|high|critical)$/),
        weight: RULE_WEIGHTS[r.ruleId],
        evidence: expect.any(Object),
        description: expect.any(String)
      }));
    }
  });

  it('returns an empty array for a clean message', () => {
    expect(runRules(parsedFixture())).toEqual([]);
  });

  it('applies ruleWeights overrides', () => {
    const p = parsedFixture({ textBody: 'urgent' });
    const [r] = runRules(p, null, { ruleWeights: { 'R-SE-001': 7 } });
    expect(r.weight).toBe(7);
  });

  it('accepts a custom brand list', () => {
    const p = parsedFixture({ from: addr('AcmeBank Team', 'team@other.example') });
    const [r] = runRules(p, null, { brands: { protectedBrands: ['acmebank.example'] } }).filter((x) => x.ruleId === 'R-IMP-001');
    expect(r.evidence.matchedBrand).toBe('acmebank.example');
    expect(runRules(p).map((x) => x.ruleId)).not.toContain('R-IMP-001');
  });

  it('rejects a missing email object', () => {
    expect(() => runRules(null)).toThrow(TypeError);
  });
});

describe('guardrail: legitimate bank alert stays low', () => {
  const BANK_ALERT = [
    'From: "Chase Alerts" <alerts@chase.com>',
    'To: riley@example.net',
    'Subject: Your monthly statement is ready',
    'Date: Mon, 1 Jun 2026 09:00:00 +0000',
    'Message-ID: <stmt-1@chase.com>',
    'MIME-Version: 1.0',
    'Content-Type: text/plain; charset=utf-8',
    '',
    'Your statement for May is ready to view. Sign in at https://www.chase.com/signin to see it.',
    'You can also review your recent activity in the app.',
    ''
  ].join('\r\n');

  it('fires no rules at all for a normal statement notice from the bank itself', async () => {
    const parsed = await parseEmail(BANK_ALERT);
    expect(ids(runRules(parsed))).toEqual([]);
  });

  it('a phishing message with the same shape fires the expected high-signal rules', async () => {
    const phish = BANK_ALERT
      .replace('From: "Chase Alerts" <alerts@chase.com>', 'From: "PayPal Security" <security@secure-paypal.example>')
      .replace('Subject: Your monthly statement is ready', 'Subject: URGENT: verify your identity today')
      .replace(/Your statement[\s\S]*?in the app\./, 'Your account will be suspended within 24 hours. Please verify your identity: https://paypal.example.verify-login.xyz/signin');
    const parsed = await parseEmail(phish);
    const fired = ids(runRules(parsed));
    expect(fired).toEqual(expect.arrayContaining(['R-IMP-001', 'R-SE-001', 'R-SE-002', 'R-URL-005', 'R-URL-006']));
  });
});

describe('levenshtein', () => {
  it.each([
    ['kitten', 'sitting', 3],
    ['', 'abc', 3],
    ['abc', '', 3],
    ['same', 'same', 0],
    ['chase', 'chasa', 1]
  ])('levenshtein(%s, %s) = %i', (a, b, expected) => {
    expect(levenshtein(a, b)).toBe(expected);
  });

  it('maps digit look-alikes to letters', () => {
    expect(normalizeDigits('p4yp41')).toBe('paypal');
    expect(normalizeDigits('micros0ft')).toBe('microsoft');
  });
});

describe('domain helpers', () => {
  it('finds the registrable domain, including two-part suffixes', () => {
    expect(registrableDomain('mail.example.com')).toBe('example.com');
    expect(registrableDomain('a.b.example.co.uk')).toBe('example.co.uk');
    expect(registrableDomain('EXAMPLE.org.')).toBe('example.org');
    expect(registrableDomain('192.0.2.1')).toBe('192.0.2.1');
    expect(registrableDomain(null)).toBeNull();
  });

  it('compares organisations by registrable domain', () => {
    expect(sameOrganisation('mail.example.org', 'example.org')).toBe(true);
    expect(sameOrganisation('example.org', 'example.com')).toBe(false);
    expect(sameOrganisation(null, 'example.org')).toBe(false);
  });

  it('counts subdomain labels above the registrable domain', () => {
    expect(subdomainLabelCount('a.b.c.d.example.org')).toBe(4);
    expect(subdomainLabelCount('example.org')).toBe(0);
  });

  it('recognises IPv4 literals', () => {
    expect(isIPv4('192.0.2.10')).toBe(true);
    expect(isIPv4('256.1.1.1')).toBe(false);
    expect(isIPv4('example.org')).toBe(false);
  });
});

describe('R-ATT-006: partial MIME parse', () => {
  it('fires for a partial parse, even when no attachment was recovered', () => {
    const p = parsedFixture({ parseStatus: 'partial', parseWarnings: ['parser_error'] });
    const [r] = runRules(p).filter((x) => x.ruleId === 'R-ATT-006');
    expect(r).toEqual(expect.objectContaining({ category: 'attachment', severity: 'high', weight: 12 }));
    expect(r.evidence).toEqual(expect.objectContaining({ parseStatus: 'partial', warnings: ['parser_error'], sha256: null, sizeBytes: null }));
  });

  it('fires when warnings are present even if the status says complete', () => {
    const p = parsedFixture({ parseStatus: 'complete', parseWarnings: ['header_too_large'] });
    expect(ids(runRules(p))).toContain('R-ATT-006');
  });

  it('stays silent for a complete parse with no warnings', () => {
    expect(ids(runRules(parsedFixture({ parseStatus: 'complete', parseWarnings: [] })))).not.toContain('R-ATT-006');
    expect(ids(runRules(parsedFixture()))).not.toContain('R-ATT-006');
  });

  it('keeps existing attachment rules firing on recovered filenames with null hashes', () => {
    const p = parsedFixture({
      parseStatus: 'partial',
      parseWarnings: ['mime_child_limit_exceeded'],
      attachments: [{ filename: 'invoice.pdf.exe', contentType: 'application/octet-stream', size: null, sha256: null }]
    });
    const fired = runRules(p).filter((x) => x.category === 'attachment');
    expect(ids(fired)).toEqual(expect.arrayContaining(['R-ATT-004', 'R-ATT-001', 'R-ATT-006']));
    expect(fired.find((x) => x.ruleId === 'R-ATT-004').evidence).toEqual(expect.objectContaining({ sha256: null, sizeBytes: null }));
  });
});
