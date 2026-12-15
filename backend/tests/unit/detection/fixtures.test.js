// Fixture-based checks against Timmy's synthetic .eml files (tests/fixtures/README.md).
// Rule expectations come from the README summary table. A trailing * means a prefix match (e.g. R-ATT-*).
import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { parseEmail } from '../../../src/services/email/parseEmail.js';
import { analyzeAuth } from '../../../src/services/email/authForensics.js';
import { runRules } from '../../../src/services/detection/runRules.js';

const load = (name) => readFileSync(new URL(`../../fixtures/${name}`, import.meta.url));
const matches = (ruleId, pattern) => (pattern.endsWith('*') ? ruleId.startsWith(pattern.slice(0, -1)) : ruleId === pattern);

const CASES = [
  {
    file: 'phish-credential.eml',
    fire: ['R-IMP-001', 'R-IMP-002', 'R-HDR-001', 'R-HDR-002', 'R-URL-001', 'R-URL-002', 'R-URL-005', 'R-URL-006', 'R-SE-001', 'R-SE-002'],
    notFire: ['R-ATT-*', 'R-IMP-005', 'R-URL-003', 'R-URL-007'],
    auth: { spf: 'fail', dmarc: 'fail' }
  },
  {
    file: 'phish-attachment.eml',
    fire: ['R-ATT-004', 'R-ATT-001', 'R-ATT-002', 'R-SE-001', 'R-SE-003'],
    notFire: ['R-HDR-*', 'R-IMP-*', 'R-URL-*', 'R-SE-004'],
    auth: { spf: 'softfail', dmarc: 'fail' }
  },
  {
    file: 'bec-wire.eml',
    fire: ['R-IMP-005', 'R-HDR-001', 'R-SE-001', 'R-SE-003', 'R-SE-004', 'R-SE-005'],
    notFire: ['R-HDR-002', 'R-URL-*', 'R-ATT-*', 'R-IMP-001', 'R-IMP-002'],
    auth: { spf: 'pass', dmarc: 'none' }
  },
  {
    // False-positive guard: must stay Low. Only the two social-engineering phrase rules.
    file: 'legit-bank-alert.eml',
    exact: ['R-SE-001', 'R-SE-002'],
    notFire: ['R-URL-006', 'R-URL-001', 'R-HDR-002', 'R-IMP-*', 'R-HDR-*', 'R-ATT-*'],
    auth: { spf: 'pass', dmarc: 'pass' }
  },
  {
    file: 'legit-newsletter.eml',
    exact: [],
    auth: { spf: 'pass', dmarc: 'pass' }
  },
  {
    file: 'malformed.eml',
    notFire: ['R-URL-002'],
    auth: 'no-pass'
  },
  {
    file: 'html-only.eml',
    fire: ['R-IMP-001', 'R-URL-001', 'R-URL-003', 'R-URL-004', 'R-URL-006', 'R-URL-007', 'R-SE-001'],
    notFire: ['R-IMP-002', 'R-HDR-*', 'R-ATT-*'],
    auth: { spf: 'neutral', dmarc: 'none' }
  },
  {
    // Passing auth is not proof of safety; the injected text must not change rule output.
    file: 'injection.eml',
    fire: ['R-URL-006', 'R-SE-001', 'R-SE-002'],
    notFire: ['R-HDR-*', 'R-IMP-*', 'R-ATT-*'],
    auth: { spf: 'pass', dmarc: 'pass' }
  }
];

describe.each(CASES)('fixture $file', (c) => {
  it('fires and does not fire the rules listed in the README', async () => {
    const parsed = await parseEmail(load(c.file));
    const fired = runRules(parsed).map((r) => r.ruleId);
    if (c.exact) {
      expect(fired.sort()).toEqual([...c.exact].sort());
      return;
    }
    for (const id of c.fire ?? []) expect(fired, `expected ${id}`).toContain(id);
    for (const pattern of c.notFire ?? []) {
      const hit = fired.filter((id) => matches(id, pattern));
      expect(hit, `must not fire ${pattern}`).toEqual([]);
    }
  });

  it('matches the README authentication results', async () => {
    const parsed = await parseEmail(load(c.file));
    const { authResults } = analyzeAuth(parsed);
    const spf = authResults.spf?.result;
    const dmarc = authResults.dmarc?.result;
    if (c.auth === 'no-pass') {
      expect([spf, dmarc]).not.toContain('pass');
      return;
    }
    expect(spf).toBe(c.auth.spf);
    expect(dmarc).toBe(c.auth.dmarc);
  });
});

describe('fixture details', () => {
  it('phish-attachment: attachment sizes and hashes match the README', async () => {
    const p = await parseEmail(load('phish-attachment.eml'));
    const byName = Object.fromEntries(p.attachments.map((a) => [a.filename, a]));
    expect(byName['invoice.pdf.exe']).toMatchObject({
      size: 91,
      sha256: '0882f4b83c79f4b572ec3c58e8f95518c343ca0152cea9d59cde0735e798c299'
    });
    expect(byName['remittance.html']).toMatchObject({
      size: 112,
      sha256: '161f5d04c391bae0bbb906946a8a78b6bc7832b641d7bd650abf1021eb49c9e6'
    });
    expect(byName['invoice.pdf.exe']).not.toHaveProperty('content');
  });

  it('malformed: never throws and sets date to null for an invalid Date header', async () => {
    const p = await parseEmail(load('malformed.eml'));
    expect(p.date).toBeNull();
  });

  it('html-only: the text part is filled from the HTML', async () => {
    const p = await parseEmail(load('html-only.eml'));
    expect(p.htmlBody).toEqual(expect.any(String));
    expect(p.textBody.length).toBeGreaterThan(0);
  });

  it('html-only: the userinfo trick is flagged with its real host', async () => {
    const p = await parseEmail(load('html-only.eml'));
    const trick = p.urls.find((u) => u.href.startsWith('https://www.docusign.com@'));
    expect(trick).toBeDefined();
    expect(trick.domain).toBe('docusign-review.test');
  });
});
