import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import path from 'node:path';
import { analyzeAuth, AUTH_DISCLAIMER } from '../../../src/services/email/authForensics.js';
import { parseEmail } from '../../../src/services/email/parseEmail.js';

// Expected auth results from backend/tests/fixtures/README.md (Timmy, synthetic data).
const FIXTURES_DIR = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../fixtures');
const load = (name) => readFileSync(path.join(FIXTURES_DIR, name));

/**
 * Minimal, independent header splitter (unfold + split "Key: value") so the
 * auth assertions do not depend only on the parser owned by Module A.
 */
function headersFromEml(buf) {
  const text = buf.toString('utf8');
  const end = text.search(/\r?\n\r?\n/);
  const block = end >= 0 ? text.slice(0, end) : text;
  const raw = [];
  for (const line of block.split(/\r?\n/)) {
    if (/^[ \t]/.test(line) && raw.length) { raw[raw.length - 1].value += `\n${line}`; continue; }
    const idx = line.indexOf(':');
    if (idx <= 0) continue;
    raw.push({ key: line.slice(0, idx).trim().toLowerCase(), value: line.slice(idx + 1).trim() });
  }
  return { from: null, returnPath: null, replyTo: null, headers: { raw } };
}

const HOP0 = { from: 'mx1.example.com', by: 'mailstore.example.com', ip: '198.51.100.10' };

const CASES = {
  'phish-credential.eml': {
    spf: { result: 'fail', domain: 'mailer-x.example.net' },
    dkim: [{ result: 'none', domain: null, selector: null }],
    dmarc: { result: 'fail', policy: 'reject' },
    alignment: { returnPathAligned: false, dkimAligned: null, replyToAligned: false },
    hops: [HOP0, { from: 'mailer-x.example.net', by: 'mx1.example.com', ip: '203.0.113.45' }, { from: 'workstation-07', by: 'mailer-x.example.net', ip: '192.168.1.20' }],
  },
  'phish-attachment.eml': {
    spf: { result: 'softfail', domain: 'vendor-billing.example.net' },
    dkim: [{ result: 'fail', domain: 'vendor-billing.example.net', selector: 'sel1' }],
    dmarc: { result: 'fail', policy: 'quarantine' },
    // d= matches From, but the signature failed -> no alignment claim (F6)
    alignment: { returnPathAligned: true, dkimAligned: null, replyToAligned: null },
    hops: [HOP0, { from: 'smtp.vendor-billing.example.net', by: 'mx1.example.com', ip: '203.0.113.77' }],
  },
  'bec-wire.eml': {
    spf: { result: 'pass', domain: 'gmail.com' },
    dkim: [{ result: 'none', domain: null, selector: null }],
    dmarc: { result: 'none', policy: null },
    alignment: { returnPathAligned: true, dkimAligned: null, replyToAligned: false },
    hops: [HOP0, { from: 'smtp.freemail.example.net', by: 'mx1.example.com', ip: '198.51.100.77' }],
  },
  'legit-bank-alert.eml': {
    spf: { result: 'pass', domain: 'bounces.mybank.example' },
    dkim: [{ result: 'pass', domain: 'mybank.example', selector: 'alerts2026' }],
    dmarc: { result: 'pass', policy: 'reject' },
    alignment: { returnPathAligned: true, dkimAligned: true, replyToAligned: null },
    hops: [HOP0, { from: 'out-02.mybank.example', by: 'mx1.example.com', ip: '203.0.113.20' }],
  },
  'legit-newsletter.eml': {
    spf: { result: 'pass', domain: 'news.example.org' },
    dkim: [{ result: 'pass', domain: 'example.org', selector: 'news2026' }],
    dmarc: { result: 'pass', policy: 'none' },
    alignment: { returnPathAligned: true, dkimAligned: true, replyToAligned: null },
    hops: [HOP0, { from: 'mta.news.example.org', by: 'mx1.example.com', ip: '203.0.113.30' }],
  },
  'html-only.eml': {
    spf: { result: 'neutral', domain: 'docusign-notify.example.net' },
    dkim: [{ result: 'none', domain: null, selector: null }],
    dmarc: { result: 'none', policy: null },
    alignment: { returnPathAligned: true, dkimAligned: null, replyToAligned: null },
    hops: [HOP0, { from: 'mail.docusign-notify.example.net', by: 'mx1.example.com', ip: '203.0.113.88' }],
  },
  'injection.eml': {
    spf: { result: 'pass', domain: 'it-support.example.net' },
    dkim: [{ result: 'pass', domain: 'it-support.example.net', selector: 'hd1' }],
    dmarc: { result: 'pass', policy: 'none' },
    alignment: { returnPathAligned: true, dkimAligned: true, replyToAligned: null },
    hops: [HOP0, { from: 'smtp.it-support.example.net', by: 'mx1.example.com', ip: '203.0.113.99' }],
  },
};

function assertCase(name, { authResults, receivedHops }) {
  const exp = CASES[name];
  expect(authResults.spf).toMatchObject(exp.spf);
  expect(authResults.dkim).toHaveLength(exp.dkim.length);
  exp.dkim.forEach((d, i) => expect(authResults.dkim[i]).toMatchObject(d));
  expect(authResults.dmarc).toMatchObject(exp.dmarc);
  expect(authResults.alignment).toEqual(exp.alignment);
  expect(authResults.disclaimer).toBe(AUTH_DISCLAIMER);
  expect(authResults.spf.evidence.startsWith('Authentication-Results:')).toBe(true);
  expect(receivedHops).toHaveLength(exp.hops.length);
  exp.hops.forEach((h, i) => expect(receivedHops[i]).toMatchObject({ index: i, ...h }));
  for (const h of receivedHops) expect(h.date).toBeInstanceOf(Date);
}

function assertMalformed({ authResults, receivedHops }) {
  for (const r of [authResults.spf.result, authResults.dmarc.result, ...authResults.dkim.map((d) => d.result)]) {
    expect(['none', 'unknown']).toContain(r);
  }
  expect(authResults.dkim).toEqual([]);
  expect(authResults.disclaimer).toBe(AUTH_DISCLAIMER);
  expect(receivedHops).toHaveLength(1);
  expect(receivedHops[0]).toMatchObject({ index: 0, from: null, by: null, ip: null });
}

describe('analyzeAuth over fixtures (independent header split)', () => {
  for (const name of Object.keys(CASES)) {
    it(name, () => assertCase(name, analyzeAuth(headersFromEml(load(name)))));
  }
  it('malformed.eml', () => assertMalformed(analyzeAuth(headersFromEml(load('malformed.eml')))));
});

describe('analyzeAuth over fixtures (via parseEmail)', () => {
  for (const name of Object.keys(CASES)) {
    it(name, async () => assertCase(name, analyzeAuth(await parseEmail(load(name)))));
  }
  it('malformed.eml', async () => assertMalformed(analyzeAuth(await parseEmail(load('malformed.eml')))));

  it('trusting authserv-id mx1.example.com gives the same results', async () => {
    const parsed = await parseEmail(load('phish-credential.eml'));
    const trusted = analyzeAuth(parsed, { trustedAuthservIds: ['mx1.example.com'] });
    expect(trusted.authResults).toEqual(analyzeAuth(parsed).authResults);
  });
});
