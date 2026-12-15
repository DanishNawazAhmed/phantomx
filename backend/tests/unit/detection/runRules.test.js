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
  it('knows the 24 rules from scoring-and-rules.md', () => {
    expect(RULE_IDS).toHaveLength(24);
    expect(new Set(RULE_IDS).size).toBe(24);
    expect(Object.keys(RULE_WEIGHTS)).toHaveLength(24);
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
