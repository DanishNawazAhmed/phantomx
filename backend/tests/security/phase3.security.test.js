// Security regression tests for the Phase 3 forensics core (threat model T01-T03, T06, T08, T17, T19, T23).
// Timing budgets are deliberately generous (CI machines vary); the inputs that used to
// trigger catastrophic backtracking took from several seconds to hours before the fixes.
import { describe, it, expect, beforeAll, afterAll, beforeEach } from 'vitest';
import request from 'supertest';
import { startDb, clearDb, stopDb } from '../helpers/db.js';
import { createApp } from '../../src/app.js';
import { User } from '../../src/models/User.js';
import { parseEmail } from '../../src/services/email/parseEmail.js';
import { extractUrls } from '../../src/services/email/extractUrls.js';
import { buildPreview } from '../../src/services/email/safePreview.js';
import { analyzeAuth } from '../../src/services/email/authForensics.js';
import { runRules } from '../../src/services/detection/runRules.js';
import { extractIocs } from '../../src/services/ioc/extractIocs.js';
import { isPublicIPv4 } from '../../src/services/ioc/ipFilters.js';
import { toCsv } from '../../src/services/ioc/exportCsv.js';

const BUDGET_MS = 1500;
const HDR = 'From: a@example.com\r\nTo: b@example.com\r\nSubject: s\r\n';

async function timed(fn) {
  const t = performance.now();
  const value = await fn();
  return { value, ms: performance.now() - t };
}

describe('ReDoS / catastrophic backtracking on email-controlled input (T19)', () => {
  it('HTML with thousands of unclosed <a href> tags', async () => {
    const { value, ms } = await timed(() => extractUrls({ htmlBody: '<a href="http://x.test/">'.repeat(20000) }));
    expect(ms).toBeLessThan(BUDGET_MS);
    expect(value.length).toBe(1); // same href, deduplicated
  });

  it('HTML with thousands of <a href=" and no closing quote', async () => {
    const { ms } = await timed(() => extractUrls({ htmlBody: '<a href="'.repeat(50000) }));
    expect(ms).toBeLessThan(BUDGET_MS);
  });

  it('HTML anchor text full of "<" with no ">"', async () => {
    const { ms } = await timed(() => extractUrls({ htmlBody: `<a href="http://x.test/">${'<'.repeat(200000)}</a>` }));
    expect(ms).toBeLessThan(BUDGET_MS);
  });

  it('plain-text URL followed by a long run of punctuation', async () => {
    const { value, ms } = await timed(() => extractUrls({ textBody: `http://a.test/${'.'.repeat(199000)}x` }));
    expect(ms).toBeLessThan(BUDGET_MS);
    expect(value).toHaveLength(1);
  });

  it('body-only paste full of "<" (stripTags)', async () => {
    const { ms } = await timed(() => parseEmail(`<p ${'<'.repeat(1_000_000)}`));
    expect(ms).toBeLessThan(BUDGET_MS);
  });

  it('huge Return-Path header with no "@"', async () => {
    const { value, ms } = await timed(() => parseEmail(`${HDR}Return-Path: ${'a'.repeat(500000)}\r\n\r\nbody`));
    expect(ms).toBeLessThan(BUDGET_MS);
    expect(value.returnPath).toBeNull();
  });

  it('huge display name with no "@" (R-IMP-004)', async () => {
    const p = await parseEmail(HDR.replace('From: a@example.com', `From: "${'a'.repeat(500000)}" <a@example.com>`) + '\r\nbody');
    const { ms } = await timed(() => runRules(p, analyzeAuth(p)));
    expect(ms).toBeLessThan(BUDGET_MS);
  });

  it('header over mailparser\'s 1 MB limit (manual fallback parser)', async () => {
    const raw = `From: x${'<'.repeat(1_200_000)}\r\nTo: b@example.com\r\nSubject: s\r\n\r\nbody`;
    const { ms } = await timed(async () => {
      const p = await parseEmail(raw);
      const a = analyzeAuth(p);
      runRules(p, a);
      extractIocs(p, a);
    });
    expect(ms).toBeLessThan(BUDGET_MS * 2);
  });

  it('1000 Received + 1000 Authentication-Results headers through the full pipeline', async () => {
    const many = Array.from({ length: 1000 }, (_, i) =>
      `Received: from h${i}.example.net (h [203.0.113.${i % 250}]) by mx.example.com; Mon, 1 Jan 2024 00:00:00 +0000\r\n` +
      'Authentication-Results: mx.example.com; spf=pass smtp.mailfrom=a@example.com').join('\r\n');
    const { ms } = await timed(async () => {
      const p = await parseEmail(`${HDR}${many}\r\n\r\nbody`);
      const a = analyzeAuth(p);
      runRules(p, a);
      extractIocs(p, a);
    });
    expect(ms).toBeLessThan(BUDGET_MS * 2);
  });
});

describe('anchor extraction keeps working after the linear rewrite', () => {
  it('finds closed, unclosed and </abbr>-containing anchors and keeps mismatch detection', () => {
    const urls = extractUrls({
      htmlBody:
        '<A HREF="https://track.example.net/c">www.bank.example</A>' +
        '<a class="x" href=\'https://ok.example.org/\'><abbr>ok</abbr>.example.org</a >' +
        '<abbr>not a link</abbr><a href="https://unclosed.example.com/">text'
    });
    expect(urls.map((u) => [u.domain, u.mismatch])).toEqual([
      ['track.example.net', true],
      ['ok.example.org', false],
      ['unclosed.example.com', false]
    ]);
  });
});

describe('impersonation and preview spoofing', () => {
  it('R-IMP-003 fires for a Unicode (non-punycode) IDN sender domain', async () => {
    const p = await parseEmail('From: "Support" <service@pаypаl-help.com>\r\nTo: b@example.com\r\nSubject: s\r\n\r\nhi');
    expect(runRules(p, analyzeAuth(p)).map((r) => r.ruleId)).toContain('R-IMP-003');
  });

  it('preview strips bidi / zero-width characters from domains too', () => {
    const p = buildPreview({
      from: { name: 'x', address: 'a@b.example', domain: 'exa‮mple.com' },
      returnPath: { address: 'r@b.example', domain: 'b​.example' },
      to: [], urls: [], attachments: [], textBody: ''
    });
    expect(p.metadata.from.domain).toBe('example.com');
    expect(p.metadata.returnPath.domain).toBe('b.example');
  });
});

describe('prototype pollution via header names and tag keys', () => {
  it('__proto__ / constructor keys in headers and Authentication-Results do not touch Object.prototype', async () => {
    const raw = `${HDR}__proto__: polluted=1\r\nconstructor: x\r\n` +
      'Authentication-Results: mx.example.com; spf=pass __proto__=polluted constructor=x smtp.mailfrom=a@example.com\r\n\r\nbody';
    const p = await parseEmail(raw);
    const a = analyzeAuth(p);
    runRules(p, a, { ruleWeights: JSON.parse('{"__proto__":{"polluted":1}}') });
    extractIocs(p, a);
    expect({}.polluted).toBeUndefined();
    expect(Object.prototype.polluted).toBeUndefined();
    expect(a.authResults.spf.result).toBe('pass');
  });
});

describe('IPv4 edge forms never become public IP IOCs', () => {
  it('rejects shorthand, hex, octal-looking, integer and IPv4-mapped forms', () => {
    for (const ip of ['0x7f.1', '127.1', '017.0.0.1', '2130706433', '::ffff:127.0.0.1', '0x7f000001', '127.0.0.1:80', '1.2.3.4.5']) {
      expect(isPublicIPv4(ip), ip).toBe(false);
    }
  });

  it('URL hosts that normalise to private IPs are low confidence and emit no ipv4 IOC', async () => {
    const p = await parseEmail(`${HDR}\r\nsee http://0x7f.1/a http://2130706433/b and 017.0.0.1 127.1 10.0.0.1`);
    const iocs = extractIocs(p, analyzeAuth(p));
    expect(iocs.filter((i) => i.type === 'ipv4')).toEqual([]);
    for (const u of iocs.filter((i) => i.type === 'url')) expect(u.confidence).toBe('low');
  });
});

describe('CSV formula injection (T17)', () => {
  it('neutralises formula prefixes and keeps rows intact', () => {
    const csv = toCsv([
      { value: '=HYPERLINK("http://evil.test","x")', type: 'filename' },
      { value: '+1', type: 'filename' }, { value: '-1', type: 'filename' }, { value: '@SUM(A1)', type: 'filename' },
      { value: '\t=1', type: 'filename' }, { value: '\r=1', type: 'filename' },
      { value: 'a,b\r\n=c', type: 'filename', evidence: '=cmd|"/c calc"!A0' }
    ], { defanged: false });
    const rows = csv.trimEnd().split('\r\n');
    expect(rows[1].startsWith('"\'=HYPERLINK(""http://evil.test"",""x"")"')).toBe(true);
    for (const r of [2, 3, 4, 5, 6]) expect(rows[r].startsWith('"\'')).toBe(true);
    expect(csv).toContain('"\'=cmd|""/c calc""!A0"');
  });
});

describe('preview endpoint hardening (createApp)', () => {
  let app;
  let token;
  beforeAll(async () => { await startDb(); await User.init(); });
  afterAll(stopDb);
  beforeEach(async () => {
    await clearDb();
    app = createApp();
    const res = await request(app).post('/api/auth/register')
      .send({ email: 'sec@example.com', password: 'CorrectHorse42', displayName: 'Sec Tester' });
    token = res.body.token;
  });

  it('rejects large JSON bodies on non-preview routes before auth (100 kb limit)', async () => {
    const res = await request(app).post('/api/auth/login').send({ email: 'a@example.com', password: 'x'.repeat(200 * 1024) });
    expect(res.status).toBe(413);
  });

  it('still accepts a large pasted email on the preview route', async () => {
    const raw = `${HDR}\r\n${'hello world '.repeat(50000)}`;
    const res = await request(app).post('/api/investigations/preview').set('Authorization', `Bearer ${token}`).send({ rawEmail: raw });
    expect(res.status).toBe(200);
  });

  it('does not parse the preview JSON body without a token', async () => {
    const res = await request(app).post('/api/investigations/preview').send({ rawEmail: 'x' });
    expect(res.status).toBe(401);
  });

  it('malformed multipart returns 400, not a logged 500, and leaks no parser message', async () => {
    const res = await request(app).post('/api/investigations/preview')
      .set('Authorization', `Bearer ${token}`)
      .set('Content-Type', 'multipart/form-data; boundary=XYZ')
      .send('--XYZ\r\nContent-Disposition: form-data; name="file"; filename="a.eml"\r\n\r\nFrom: a@example.com');
    expect(res.status).toBe(400);
    expect(res.body.error).toEqual({ code: 'VALIDATION_ERROR', message: 'Malformed multipart upload' });
  });

  it('binary data renamed to .eml is rejected', async () => {
    const res = await request(app).post('/api/investigations/preview')
      .set('Authorization', `Bearer ${token}`)
      .attach('file', Buffer.from([0x4d, 0x5a, 0x90, 0x00, 0x03, 0x00, 0x00, 0x00]), { filename: 'x.eml', contentType: 'message/rfc822' });
    expect(res.status).toBe(400);
    expect(res.body.error.code).toBe('INVALID_EMAIL');
  });

  it('malformed JSON returns 400 without a stack trace', async () => {
    const res = await request(app).post('/api/auth/login').set('Content-Type', 'application/json').send('{"email":');
    expect(res.status).toBe(400);
    expect(res.body.error.stack).toBeUndefined();
  });
});

describe('F1: a MIME parse that fails must not hide attachments (detection evasion)', () => {
  const multipart = (parts) => [
    'From: a@example.com', 'To: b@example.com', 'Subject: s', 'MIME-Version: 1.0',
    'Content-Type: multipart/mixed; boundary="BND"', '',
    ...parts.flatMap((p) => ['--BND', ...p, '']),
    '--BND--', ''
  ].join('\r\n');
  const TEXT = ['Content-Type: text/plain', '', 'Routine update.'];
  const PAYLOAD = [
    'Content-Type: application/octet-stream; name="invoice.pdf.exe"',
    'Content-Disposition: attachment; filename="invoice.pdf.exe"',
    'Content-Transfer-Encoding: base64', '', 'TVqQAAMAAAAEAAAA'
  ];

  it('1001 MIME parts: parse is partial, the filename is found, and R-ATT-006 fires', async () => {
    const raw = multipart([...Array.from({ length: 1001 }, () => TEXT), PAYLOAD]);
    const p = await parseEmail(raw);
    expect(p.parseStatus).toBe('partial');
    expect(p.parseWarnings).toContain('mime_child_limit_exceeded');
    expect(p.attachments.map((a) => a.filename)).toContain('invoice.pdf.exe');
    const ruleIds = runRules(p, analyzeAuth(p)).map((r) => r.ruleId);
    expect(ruleIds).toEqual(expect.arrayContaining(['R-ATT-001', 'R-ATT-004', 'R-ATT-006']));
  });

  it('a complete parse does not fire R-ATT-006', async () => {
    const p = await parseEmail(multipart([TEXT, PAYLOAD]));
    expect(p.parseStatus).toBe('complete');
    expect(runRules(p, analyzeAuth(p)).map((r) => r.ruleId)).not.toContain('R-ATT-006');
  });
});

describe('F6: trusted-mode auth evidence (T23)', () => {
  const forged = [
    'From: it@bank.example.com',
    'Received-SPF: pass (forged) client-ip=203.0.113.9; envelope-from=it@bank.example.com',
    'Authentication-Results: mx.forged.test; spf=pass smtp.mailfrom=bank.example.com; dkim=pass header.d=bank.example.com; dmarc=pass header.from=bank.example.com',
    'DKIM-Signature: v=1; d=bank.example.com; s=s1; b=AAAA',
    'To: b@example.com', 'Subject: s', '', 'body'
  ].join('\r\n');

  it('with trustedAuthservIds and no matching Authentication-Results, a forged Received-SPF yields no SPF result', async () => {
    const { authResults } = analyzeAuth(await parseEmail(forged), { trustedAuthservIds: ['mx1.example.com'] });
    expect(authResults.spf.result).toBe('unknown');
    expect(authResults.spf.evidence).toMatch(/^No trusted header evidence: /);
    expect(authResults.dmarc.result).toBe('unknown');
    expect(authResults.dkim.every((d) => d.result !== 'pass')).toBe(true);
  });

  it('an unverified DKIM-Signature d= matching From never yields dkimAligned', async () => {
    const parsed = await parseEmail(forged);
    expect(analyzeAuth(parsed, { trustedAuthservIds: ['mx1.example.com'] }).authResults.alignment.dkimAligned).toBeNull();
    const failed = await parseEmail(forged.replace('mx.forged.test; spf=pass', 'mx1.example.com; spf=fail').replace('dkim=pass', 'dkim=fail'));
    expect(analyzeAuth(failed, { trustedAuthservIds: ['mx1.example.com'] }).authResults.alignment.dkimAligned).toBeNull();
  });
});

describe('F1 follow-ups: other fallback triggers and fallback scan cost', () => {
  const ATTACH = '--B\r\nContent-Type: application/javascript; name="payload.js"\r\nContent-Disposition: attachment; filename="payload.js"\r\n\r\nalert(1)\r\n--B--\r\n';

  it('a header over 1 MB: parse is partial and attachment filenames are still recovered', async () => {
    const raw = `${HDR}X-Pad: ${'a'.repeat(1_200_000)}\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary="B"\r\n\r\n${ATTACH}`;
    const { value: p, ms } = await timed(() => parseEmail(raw));
    expect(ms).toBeLessThan(BUDGET_MS * 2);
    expect(p.parseStatus).toBe('partial');
    expect(p.parseWarnings).toContain('header_too_large');
    expect(p.attachments.map((a) => a.filename)).toContain('payload.js');
    expect(runRules(p, analyzeAuth(p)).map((r) => r.ruleId)).toEqual(expect.arrayContaining(['R-ATT-001', 'R-ATT-006']));
    expect(() => extractIocs(p, analyzeAuth(p))).not.toThrow();
  });

  it('the fallback filename scan stays linear on hostile part headers', async () => {
    const hostile = `${HDR}X-Pad: ${'b'.repeat(1_100_000)}\r\n\r\n`
      + `Content-Type: x/y${'; name="'.repeat(40000)}\r\n`
      + `Content-Disposition: attachment${`;${' '.repeat(40)}`.repeat(20000)}\r\n`
      + ' folded'.repeat(100000);
    const { ms } = await timed(() => parseEmail(hostile));
    expect(ms).toBeLessThan(BUDGET_MS * 2);
  });
});

describe('non-public URL hosts are kept out of external lookups (T08)', () => {
  it('internal, IPv6 and numeric-trick hosts get low confidence and never become ipv4 IOCs', async () => {
    const p = await parseEmail(`${HDR}\r\nhttp://[fd00::1]/c http://[::ffff:7f00:1]/b http://printer.local/x http://0x7f.1/a http://017.0.0.1/o http://wiki.corp/p https://evil.example.net/ok`);
    const iocs = extractIocs(p, analyzeAuth(p));
    const urls = iocs.filter((i) => i.type === 'url');
    for (const host of ['fd00::1', '7f00:1', 'printer.local', '127.0.0.1', '15.0.0.1', 'wiki.corp']) {
      const hit = urls.find((u) => u.value.includes(host));
      expect(hit, host).toBeDefined();
      expect(hit.confidence, host).toBe('low');
    }
    expect(urls.find((u) => u.value.includes('evil.example.net')).confidence).not.toBe('low');
    const ips = iocs.filter((i) => i.type === 'ipv4').map((i) => i.value);
    expect(ips).not.toContain('127.0.0.1');
    expect(ips).not.toContain('15.0.0.1');
  });
});
