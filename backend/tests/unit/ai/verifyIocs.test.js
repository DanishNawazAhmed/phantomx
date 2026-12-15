import { describe, it, expect } from 'vitest';
import { verifyIocs, tokenize, UNVERIFIED_PLACEHOLDER as X } from '../../../src/services/ai/verifyIocs.js';

const SHA = 'a'.repeat(64);
const context = {
  parsed: {
    from: { address: 'helpdesk@it-support.example.net' },
    replyTo: null,
    returnPath: { address: 'bounce@mail.example.net' },
    urls: [{ href: 'https://login.portal.example.test/reset?token=abc', domain: 'login.portal.example.test' }],
    attachments: [{ filename: 'invoice.pdf.exe', sha256: SHA }]
  },
  auth: { authResults: { dkim: [{ domain: 'signer.example.org' }] }, receivedHops: [{ from: 'smtp.example.net', ip: '203.0.113.9' }] },
  rules: [{ ruleId: 'R-IMP-002', evidence: { brandDomain: 'bank.example.com', fromDomain: 'bank-example.test' } }],
  iocs: [{ type: 'ipv4', value: '198.51.100.20' }],
  threatIntel: [{ indicator: 'flagged.example.test', indicatorType: 'domain' }]
};

const check = (text) => verifyIocs({ summary: text }, context);

describe('verifyIocs', () => {
  it.each([
    'https://login.portal.example.test/reset',
    'https://login.portal.example.test/reset?token=redacted',
    'hxxps://login[.]portal[.]example[.]test/reset',
    'https://login.portal.example.test',
    'login.portal.example.test',
    'portal.example.test',
    'helpdesk@it-support.example.net',
    'helpdesk[@]it-support[.]example[.]net',
    'mail.example.net',
    'signer.example.org',
    'smtp.example.net',
    '203.0.113.9',
    '198[.]51[.]100[.]20',
    SHA,
    SHA.toUpperCase(),
    'bank.example.com',
    'bank-example.test',
    'flagged.example.test'
  ])('keeps known indicator %s', (value) => {
    const { result, dropped } = check(`See ${value}.`);
    expect(dropped).toEqual([]);
    expect(result.summary).toBe(`See ${value}.`);
  });

  it.each([
    ['https://login.portal.example.test/other', 'hxxps://login[.]portal[.]example[.]test/other'],
    ['https://unknown.example.test/', 'hxxps://unknown[.]example[.]test/'],
    ['someone@it-support.example.net', 'someone[@]it-support[.]example[.]net'],
    ['evil[.]invented[.]test', 'evil[.]invented[.]test'],
    ['10.9.8.7', '10[.]9[.]8[.]7'],
    ['b'.repeat(64), 'b'.repeat(64)]
  ])('drops unknown indicator %s', (value, shown) => {
    const { result, dropped } = check(`See ${value}.`);
    expect(dropped).toEqual([shown]);
    expect(result.summary).toBe(`See ${X}.`);
  });

  it('does not treat file names, technique IDs or versions as domains', () => {
    const text = 'Attachment invoice.pdf.exe and report.docm, T1566.002, version 2.5, Node.js, e.g. this.';
    expect(check(text)).toEqual({ result: { summary: text }, dropped: [] });
  });

  it('deduplicates dropped values and cleans arrays and MITRE rationales', () => {
    const out = verifyIocs({
      summary: 'a evil.invented.test b',
      phishingIndicators: ['evil.invented.test', 'fine'],
      mitreMappings: [{ techniqueId: 'T1598', rationale: 'via evil.invented.test' }]
    }, context);
    expect(out.dropped).toEqual(['evil[.]invented[.]test']);
    expect(out.result.phishingIndicators).toEqual([X, 'fine']);
    expect(out.result.mitreMappings).toEqual([{ techniqueId: 'T1598', rationale: `via ${X}` }]);
  });

  it('tokenize is linear on long hostile strings', () => {
    const t = Date.now();
    tokenize(`${'a'.repeat(19_000)}@`);
    tokenize('a.'.repeat(9_000));
    tokenize(`${'1.'.repeat(9_000)}`);
    expect(Date.now() - t).toBeLessThan(1500);
  });

  it('works with an empty context', () => {
    expect(verifyIocs({ summary: 'x.example.test' }).dropped).toEqual(['x[.]example[.]test']);
    expect(verifyIocs(null)).toEqual({ result: {}, dropped: [] });
  });
});
