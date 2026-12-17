import { describe, it, expect } from 'vitest';
import { parseEmail } from '../../../src/services/email/parseEmail.js';
import { runRules } from '../../../src/services/detection/runRules.js';
import { mapMitre } from '../../../src/services/mitre/mapMitre.js';
import { extractIocs } from '../../../src/services/ioc/extractIocs.js';
import { analyzeAuth } from '../../../src/services/email/authForensics.js';
import { neutralizeCell, toCsv } from '../../../src/services/ioc/exportCsv.js';
import { RULE_WEIGHTS } from '../../../src/config/scoringDefaults.js';
import { hasBidiControl, stripBidi } from '../../../src/utils/bidi.js';
import { triageRaw } from '../../../src/services/mailbox/triage.js';

// Phase 8 Lane A: A8 (D-03 bidi controls), A10 (D-05 fabricated twitter.com links), A14 (D-14 CSV).
const RLO = '\u202E';
const BIDI_ANY = /[\u061C\u200E\u200F\u202A-\u202E\u2066-\u2069]/;
const ids = (rules) => rules.map((r) => r.ruleId);

function mime({ subject = 'Monthly report', filename = 'report.pdf', fromName = 'Billing' } = {}) {
  return [
    `From: "${fromName}" <billing@sender.example.test>`,
    'To: analyst@example.test',
    `Subject: ${subject}`,
    'Date: Thu, 17 Dec 2026 09:00:00 +0000',
    'Message-ID: <bidi@sender.example.test>',
    'MIME-Version: 1.0',
    'Content-Type: multipart/mixed; boundary="b1"',
    '',
    '--b1',
    'Content-Type: text/plain; charset=utf-8',
    '',
    'See the attached file.',
    '--b1',
    'Content-Type: application/octet-stream',
    `Content-Disposition: attachment; filename="${filename}"`,
    'Content-Transfer-Encoding: base64',
    '',
    Buffer.from('hello').toString('base64'),
    '--b1--',
    ''
  ].join('\r\n');
}

describe('bidi helper', () => {
  it('detects and strips every listed control, keeping ZWJ/ZWNJ', () => {
    for (const cp of [0x202a, 0x202b, 0x202c, 0x202d, 0x202e, 0x2066, 0x2067, 0x2068, 0x2069, 0x200e, 0x200f, 0x061c]) {
      const s = `a${String.fromCodePoint(cp)}b`;
      expect(hasBidiControl(s), cp.toString(16)).toBe(true);
      expect(stripBidi(s)).toBe('ab');
    }
    expect(stripBidi('a\u200Bb\u2060c\uFEFFd')).toBe('abcd'); // invisible padding also removed
    expect(hasBidiControl('a\u200Bb')).toBe(false); // ...but it is not a direction control
    expect(stripBidi('a\u200Db\u200Cc')).toBe('a\u200Db\u200Cc');
    expect(stripBidi(null)).toBeNull();
    expect(hasBidiControl(42)).toBe(false);
  });
});

describe('parseEmail strips bidi controls (A8, D-03)', () => {
  it('from the attachment name, subject and display name, and keeps a flag', async () => {
    const p = await parseEmail(mime({ subject: `report ${RLO}gnp.exe`, filename: `invoice${RLO}fdp.exe`, fromName: `Pay${RLO}roll` }));
    expect(p.subject).toBe('report gnp.exe');
    expect(p.subjectHadBidiOverride).toBe(true);
    expect(p.attachments[0].filename).toBe('invoicefdp.exe');
    expect(p.attachments[0].hadBidiOverride).toBe(true);
    expect(p.from.name).toBe('Payroll');
    expect(JSON.stringify({ s: p.subject, a: p.attachments, f: p.from, t: p.to })).not.toMatch(BIDI_ANY);
  });

  it('a clean message has the flags set to false', async () => {
    const p = await parseEmail(mime());
    expect(p.subjectHadBidiOverride).toBe(false);
    expect(p.attachments[0].hadBidiOverride).toBe(false);
  });

  it('a name made only of controls falls back to "attachment"', async () => {
    const p = await parseEmail(mime({ filename: `${RLO}\u2066` }));
    expect(p.attachments[0].filename).toBe('attachment');
    expect(p.attachments[0].hadBidiOverride).toBe(true);
  });
});

describe('detection signals R-ATT-007 / R-SE-006 (A8, D-03)', () => {
  it('fire for a disguised attachment name and subject, with the evidence note', async () => {
    const p = await parseEmail(mime({ subject: `report ${RLO}gnp.exe`, filename: `invoice${RLO}fdp.exe` }));
    const rules = runRules(p, analyzeAuth(p));
    const att = rules.find((r) => r.ruleId === 'R-ATT-007');
    const subj = rules.find((r) => r.ruleId === 'R-SE-006');
    expect(att).toMatchObject({ category: 'attachment', severity: 'high', weight: 20 });
    expect(att.evidence).toMatchObject({ filename: 'invoicefdp.exe', note: 'Unicode bidi override used to disguise text' });
    expect(subj).toMatchObject({ category: 'socialEngineering', severity: 'medium', weight: 6 });
    expect(subj.evidence).toEqual({ field: 'subject', note: 'Unicode bidi override used to disguise text' });
    expect(JSON.stringify(rules)).not.toMatch(BIDI_ANY);
  });

  it('do not fire on a clean message', async () => {
    const p = await parseEmail(mime());
    expect(ids(runRules(p, analyzeAuth(p)))).not.toEqual(expect.arrayContaining(['R-ATT-007']));
    expect(ids(runRules(p, analyzeAuth(p)))).not.toContain('R-SE-006');
  });

  it('weights are in the defaults, and R-ATT-007 supports T1566.001 (medium) only', async () => {
    expect(RULE_WEIGHTS['R-ATT-007']).toBe(20);
    expect(RULE_WEIGHTS['R-SE-006']).toBe(6);
    const p = await parseEmail(mime({ filename: `invoice${RLO}fdp.txt` }));
    const rules = runRules(p, analyzeAuth(p));
    expect(ids(rules)).toContain('R-ATT-007');
    const mitre = mapMitre({ parsed: p, rules });
    const t = mitre.find((m) => m.techniqueId === 'T1566.001');
    expect(t).toBeDefined();
    expect(t.confidence).toBe('medium');
    expect(t.supportingEvidence.some((e) => e.startsWith('R-ATT-007'))).toBe(true);
    expect(mitre.map((m) => m.techniqueId)).not.toContain('T1204.002');
  });
});

describe('IOC values and exports carry no bidi controls (A8, D-03)', () => {
  it('extractIocs strips values and evidence, also from a pre-built parsed object', async () => {
    const p = await parseEmail(mime({ filename: `invoice${RLO}fdp.exe` }));
    const iocs = extractIocs(p, analyzeAuth(p));
    expect(iocs.find((i) => i.type === 'filename').value).toBe('invoicefdp.exe');
    // A parsed object that still has a control (e.g. built elsewhere) is cleaned at the collector.
    const raw = { ...p, attachments: [{ filename: `x${RLO}fdp.exe`, sha256: 'a'.repeat(64), size: 1 }] };
    const fromRaw = extractIocs(raw, analyzeAuth(p));
    expect(JSON.stringify(fromRaw)).not.toMatch(BIDI_ANY);
    expect(fromRaw.find((i) => i.type === 'filename').value).toBe('xfdp.exe');
  });

  it('the CSV strips controls from every cell, including stored rows from before Phase 8', () => {
    const csv = toCsv([{ value: `invoice${RLO}fdp.exe`, type: 'filename', evidence: `Attachment ${RLO}x`, investigationId: 'i1' }], { defanged: false });
    expect(csv).not.toMatch(BIDI_ANY);
    expect(csv).toContain('"invoicefdp.exe"');
  });
});

describe('CSV formula guard (A14, D-14)', () => {
  it('neutralises full-width = + - @ and a leading CR, LF or tab', () => {
    for (const s of ['\uFF1D1+1', '\uFF0BSUM(A1)', '\uFF0D1', '\uFF20SUM(A1)', '\n=1', '\r=1', '\t=1', '=1', '+1', '-1', '@x']) {
      expect(neutralizeCell(s).startsWith("'"), JSON.stringify(s)).toBe(true);
    }
    expect(neutralizeCell('safe value')).toBe('safe value');
  });

  it('a formula hidden behind a bidi control is still neutralised', () => {
    expect(neutralizeCell(`${RLO}=HYPERLINK("x")`)).toBe(`'=HYPERLINK("x")`);
  });

  it('review F7: leading NBSP, space, U+3000 or ZWNJ before a formula, and small-form = + - @', () => {
    const hidden = ['\u00A0=1+1', ' =1+1', '\u3000=1+1', '\u200C=1+1', '\u00A0\u200C @SUM(A1)', '\u3000\uFF0B1',
      '\uFE66SUM(A1)', '\uFE62SUM(A1)', '\uFE631', '\uFE6BSUM(A1)', '\u00A0\uFE661'];
    for (const s of hidden) {
      expect(neutralizeCell(s), JSON.stringify(s)).toBe(`'${s}`);
    }
    // The original text is kept (only the quote is added), and harmless values are untouched.
    for (const ok of ['safe value', ' leading space only', '\u00A0text', 'a=b', '1-2', 'user@example.test', '']) {
      expect(neutralizeCell(ok), JSON.stringify(ok)).toBe(ok);
    }
  });

  it('review F7: the guard reaches toCsv cells', () => {
    const csv = toCsv([{ value: '\u00A0=cmd', type: 'filename', sourceLocation: 'attachment', confidence: 'low', evidence: '\uFE66x' }], { defanged: false });
    expect(csv).toContain(`"'\u00A0=cmd"`);
    expect(csv).toContain(`"'\uFE66x"`);
  });
});

describe('review F6: link text and triage subjects carry no bidi controls', () => {
  const htmlMail = (anchor, href) => [
    'From: "Billing" <billing@sender.example.test>',
    'To: analyst@example.test',
    'Subject: Your statement',
    'Date: Thu, 17 Dec 2026 09:00:00 +0000',
    'MIME-Version: 1.0',
    'Content-Type: text/html; charset=utf-8',
    '',
    `<p><a href="${href}">${anchor}</a></p>`,
    ''
  ].join('\r\n');

  it('urls[].displayText is stripped; href stays as written; headers.raw stays raw', async () => {
    const parsed = await parseEmail(Buffer.from(htmlMail(`pay${RLO}lpa.example.test`, 'https://evil.example.test/login')));
    const link = parsed.urls.find((u) => u.href.startsWith('https://evil.example.test'));
    expect(link).toBeDefined();
    expect(link.displayText).toBe('paylpa.example.test');
    expect(link.href).toBe('https://evil.example.test/login');
    expect(JSON.stringify(parsed.urls)).not.toMatch(BIDI_ANY);

    const withHeader = await parseEmail(Buffer.from(mime({ subject: `report ${RLO}gnp.exe` })));
    const rawSubject = withHeader.headers.raw.find((h) => String(h.key).toLowerCase() === 'subject');
    // Evidence keeps the original header bytes (shown as Latin-1 text), so the control is still there.
    expect(String(rawSubject.value)).toContain(Buffer.from(RLO, 'utf8').toString('latin1'));
    expect(withHeader.subject).toBe('report gnp.exe');
  });

  it('triage stores the subject and sender name without bidi controls', async () => {
    const row = await triageRaw(Buffer.from(mime({ subject: `invoice ${RLO}fdp.exe`, fromName: `Pay${RLO}roll` })), { maxBytes: 1024 * 1024 });
    expect(row.subject).toBe('invoice fdp.exe');
    expect(row.sender.name).toBe('Payroll');
    expect(JSON.stringify(row)).not.toMatch(BIDI_ANY);
  });
});

describe('no fabricated twitter.com links from @mentions (A10, D-05)', () => {
  const mixed = [
    'From: "Ops" <ops@sender.example.test>',
    'To: analyst@example.test',
    'Subject: ping',
    'MIME-Version: 1.0',
    'Content-Type: multipart/mixed; boundary="m1"',
    '',
    '--m1',
    'Content-Type: text/plain; charset=utf-8',
    '',
    'ping @alice and see =SUM(1) @SUM(1) and https://text-link.example.test/a',
    '--m1',
    'Content-Type: text/html; charset=utf-8',
    '',
    '<p>Hi <a href="https://html-link.example.test/b">open</a></p>',
    '--m1--',
    ''
  ].join('\r\n');

  it('a text part plus an HTML part: no twitter.com URL or IOC, HTML links unchanged', async () => {
    const p = await parseEmail(mixed);
    expect(JSON.stringify(p.urls)).not.toMatch(/twitter\.com/i);
    expect(p.htmlBody ?? '').not.toMatch(/twitter\.com/i);
    const iocs = extractIocs(p, analyzeAuth(p));
    expect(iocs.some((i) => /twitter\.com/i.test(i.value))).toBe(false);
    expect(p.urls.find((u) => u.href.startsWith('https://html-link.example.test'))?.source).toBe('html');
    const textLink = p.urls.find((u) => u.href.startsWith('https://text-link.example.test'));
    expect(textLink).toBeDefined();
    expect(textLink.source).toBe('text');
  });

  it('a text-only message keeps htmlBody null and makes no twitter.com IOC', async () => {
    const p = await parseEmail([
      'From: ops@sender.example.test',
      'To: analyst@example.test',
      'Subject: mentions',
      'Content-Type: text/plain; charset=utf-8',
      '',
      'cc @bob @SUM(1)',
      ''
    ].join('\r\n'));
    expect(p.htmlBody).toBeNull();
    expect(extractIocs(p, analyzeAuth(p)).some((i) => /twitter\.com/i.test(i.value))).toBe(false);
  });
});
