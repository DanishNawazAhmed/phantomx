import { describe, it, expect } from 'vitest';
import { extractIocs, MAX_IOCS, normalizeDomain, normalizeEmail } from '../../../src/services/ioc/extractIocs.js';

/** Minimal ParsedEmail builder (Fade's parser runs in parallel, so shapes are built by hand). */
function parsedEmail(over = {}) {
  return {
    subject: 'test', messageId: null, date: null,
    from: null, to: [], replyTo: null, returnPath: null,
    textBody: '', htmlBody: null, urls: [], attachments: [], sizeBytes: 0,
    headers: { raw: [] },
    ...over,
  };
}

const find = (iocs, type, value) => iocs.find((i) => i.type === type && i.value === value);
const values = (iocs, type) => iocs.filter((i) => i.type === type).map((i) => i.value);

// A credential phish shaped like tests/fixtures/phish-credential.eml after parsing.
const credentialPhish = () => parsedEmail({
  from: { name: 'Microsoft 365 Security', address: 'security@micros0ft.test', domain: 'micros0ft.test' },
  replyTo: { name: '', address: 'collector@example.net', domain: 'example.net' },
  returnPath: { address: 'bounce@mailer-x.example.net', domain: 'mailer-x.example.net' },
  to: [{ name: 'SOC Analyst', address: 'analyst@example.com' }],
  textBody: 'Enter your password: https://micros0ft-login.top/verify?session=8f2c1e7d9a&user=analyst\n'
    + 'If the button does not work, open http://203.0.113.45/owa/login. Internal ref 192.168.1.20.',
  htmlBody: '<a href="https://micros0ft-login.top/verify?session=8f2c1e7d9a&amp;user=analyst">https://www.microsoft.com/security</a>',
  urls: [
    { href: 'https://micros0ft-login.top/verify?session=8f2c1e7d9a&user=analyst', displayText: 'https://www.microsoft.com/security', domain: 'micros0ft-login.top', mismatch: true, source: 'html' },
    { href: 'http://203.0.113.45/owa/login', displayText: 'http://203.0.113.45/owa/login', domain: '203.0.113.45', mismatch: false, source: 'html' },
    { href: 'https://micros0ft-login.top/verify?session=8f2c1e7d9a&user=analyst', displayText: '', domain: 'micros0ft-login.top', mismatch: false, source: 'text' },
  ],
  headers: {
    raw: [
      { key: 'received', value: 'from mx1.example.com (mx1.example.com [198.51.100.10]) by mailstore.example.com; Mon, 14 Dec 2026 09:12:44 +0000' },
      { key: 'received', value: 'from mailer-x.example.net (unknown [203.0.113.45]) by mx1.example.com; Mon, 14 Dec 2026 09:12:41 +0000' },
      { key: 'received', value: 'from workstation-07 (unknown [192.168.1.20]) by mailer-x.example.net; Mon, 14 Dec 2026 09:12:39 +0000' },
      { key: 'x-originating-ip', value: '[10.20.30.40]' },
    ],
  },
});

describe('ioc/extractIocs', () => {
  it('returns [] for missing input and never throws on partial input', () => {
    expect(extractIocs(null)).toEqual([]);
    expect(extractIocs(undefined, undefined)).toEqual([]);
    expect(extractIocs({})).toEqual([]);
    expect(() => extractIocs({ from: {}, urls: [null, {}, { href: 'not a url' }], attachments: [null, {}], headers: { raw: [null, { key: 1 }] } })).not.toThrow();
  });

  it('produces the IocCandidate shape for every item', () => {
    const iocs = extractIocs(credentialPhish());
    expect(iocs.length).toBeGreaterThan(0);
    for (const i of iocs) {
      expect(Object.keys(i).sort()).toEqual(['confidence', 'defangedValue', 'evidence', 'reputationStatus', 'sourceLocation', 'type', 'value']);
      expect(['url', 'domain', 'ipv4', 'email', 'filename', 'sha256']).toContain(i.type);
      expect(['header', 'body_text', 'body_html', 'attachment', 'received_hop', 'reply_to', 'return_path', 'from']).toContain(i.sourceLocation);
      expect(['low', 'medium', 'high']).toContain(i.confidence);
      expect(i.reputationStatus).toBe('not_checked');
      expect(i.evidence.length).toBeLessThanOrEqual(300);
    }
  });

  it('extracts the expected indicators from a credential phish', () => {
    const iocs = extractIocs(credentialPhish());
    expect(values(iocs, 'url')).toEqual([
      'https://micros0ft-login.top/verify?session=8f2c1e7d9a&user=analyst',
      'http://203.0.113.45/owa/login',
    ]);
    expect(values(iocs, 'domain')).toEqual(['micros0ft.test', 'example.net', 'mailer-x.example.net', 'micros0ft-login.top']);
    expect(values(iocs, 'ipv4')).toEqual(['198.51.100.10', '203.0.113.45']);
    expect(values(iocs, 'email')).toEqual([
      'security@micros0ft.test', 'collector@example.net', 'bounce@mailer-x.example.net', 'analyst@example.com',
    ]);
    expect(find(iocs, 'url', 'https://micros0ft-login.top/verify?session=8f2c1e7d9a&user=analyst').confidence).toBe('high');
    expect(find(iocs, 'url', 'http://203.0.113.45/owa/login').confidence).toBe('high');
  });

  it('does not list the visible text of a disguised link as an IOC', () => {
    const iocs = extractIocs(credentialPhish());
    expect(find(iocs, 'url', 'https://www.microsoft.com/security')).toBeUndefined();
    expect(find(iocs, 'domain', 'www.microsoft.com')).toBeUndefined();
  });

  it('deduplicates on (type, value) and keeps the first source', () => {
    const iocs = extractIocs(credentialPhish());
    const keys = iocs.map((i) => `${i.type}|${i.value}`);
    expect(new Set(keys).size).toBe(keys.length);
    // URL appears as html link, text link and in textBody: first (html) wins
    expect(find(iocs, 'url', 'https://micros0ft-login.top/verify?session=8f2c1e7d9a&user=analyst').sourceLocation).toBe('body_html');
    // 203.0.113.45 is a Received hop before it is a URL host
    expect(find(iocs, 'ipv4', '203.0.113.45').sourceLocation).toBe('received_hop');
  });

  it('dedupes case variants of domains and emails', () => {
    const iocs = extractIocs(parsedEmail({
      from: { name: '', address: 'Bad@Evil.Example.NET', domain: 'Evil.Example.NET' },
      textBody: 'mail bad@evil.example.net or BAD@EVIL.EXAMPLE.NET, site https://EVIL.example.net/x',
    }));
    expect(values(iocs, 'email')).toEqual(['bad@evil.example.net']);
    expect(values(iocs, 'domain')).toEqual(['evil.example.net']);
  });

  it('never emits private or reserved IPv4 addresses from any source', () => {
    const privateIps = ['10.1.2.3', '127.0.0.1', '169.254.169.254', '172.16.5.4', '172.31.0.9', '192.168.1.20',
      '100.64.1.1', '0.1.2.3', '224.0.0.251', '255.255.255.255'];
    const iocs = extractIocs(parsedEmail({
      textBody: `hosts ${privateIps.join(' , ')} and public 203.0.113.9`,
      urls: privateIps.map((ip) => ({ href: `http://${ip}/admin`, displayText: '', domain: ip, mismatch: false, source: 'text' })),
      headers: {
        raw: [
          ...privateIps.map((ip) => ({ key: 'received', value: `from h (h [${ip}]) by mx.example.com; Mon, 14 Dec 2026 09:00:00 +0000` })),
          { key: 'x-originating-ip', value: '[192.168.0.10]' },
          { key: 'x-forwarded-for', value: '10.0.0.1, 203.0.113.250' },
        ],
      },
    }));
    const ips = values(iocs, 'ipv4');
    for (const ip of privateIps) expect(ips, ip).not.toContain(ip);
    expect(ips).toEqual(expect.arrayContaining(['203.0.113.9', '203.0.113.250']));
    // URLs on private hosts are kept as URLs but marked low and never as an ipv4 IOC
    const u = find(iocs, 'url', 'http://10.1.2.3/admin');
    expect(u.confidence).toBe('low');
    expect(u.evidence).toMatch(/private\/reserved/);
  });

  it('records sender and recipient addresses with low confidence and never flags them', () => {
    const iocs = extractIocs(parsedEmail({
      from: { name: 'Alice', address: 'alice@example.com', domain: 'example.com' },
      to: [{ name: 'Bob', address: 'bob@example.com' }, { name: 'Carol', address: 'carol@example.org' }],
      returnPath: { address: 'alice@example.com', domain: 'example.com' },
      replyTo: { name: 'Alice', address: 'alice@mail.example.com', domain: 'mail.example.com' },
    }));
    for (const addr of ['alice@example.com', 'bob@example.com', 'carol@example.org']) {
      const i = find(iocs, 'email', addr);
      expect(i, addr).toBeDefined();
      expect(i.confidence).toBe('low');
      expect(i.reputationStatus).toBe('not_checked');
    }
    expect(find(iocs, 'email', 'alice@example.com').sourceLocation).toBe('from');
    expect(find(iocs, 'email', 'bob@example.com').sourceLocation).toBe('header');
    // same registrable domain Reply-To stays low
    expect(find(iocs, 'email', 'alice@mail.example.com').confidence).toBe('low');
  });

  it('raises Reply-To confidence when its domain differs from From', () => {
    const iocs = extractIocs(parsedEmail({
      from: { name: 'CFO', address: 'cfo@gmail.com', domain: 'gmail.com' },
      replyTo: { name: 'CFO', address: 'cfo@proton.me', domain: 'proton.me' },
    }));
    expect(find(iocs, 'email', 'cfo@proton.me')).toMatchObject({ sourceLocation: 'reply_to', confidence: 'medium' });
    expect(find(iocs, 'domain', 'proton.me')).toMatchObject({ sourceLocation: 'reply_to', confidence: 'medium' });
  });

  it('extracts attachment filenames and SHA-256 hashes with risk-based confidence', () => {
    const exeHash = '0882F4B83C79F4B572EC3C58E8F95518C343CA0152CEA9D59CDE0735E798C299';
    const iocs = extractIocs(parsedEmail({
      attachments: [
        { filename: 'invoice.pdf.exe', contentType: 'application/octet-stream', size: 91, sha256: exeHash },
        { filename: 'remittance.html', contentType: 'text/html', size: 112, sha256: '161f5d04c391bae0bbb906946a8a78b6bc7832b641d7bd650abf1021eb49c9e6' },
        { filename: 'report.pdf', contentType: 'application/pdf', size: 10, sha256: 'not-a-hash' },
        { filename: '', contentType: 'application/octet-stream', size: 1, sha256: 'a'.repeat(64) },
      ],
    }));
    expect(find(iocs, 'filename', 'invoice.pdf.exe')).toMatchObject({ sourceLocation: 'attachment', confidence: 'high' });
    expect(find(iocs, 'sha256', exeHash.toLowerCase())).toMatchObject({ confidence: 'high', defangedValue: exeHash.toLowerCase() });
    expect(find(iocs, 'filename', 'remittance.html').confidence).toBe('medium');
    expect(find(iocs, 'filename', 'report.pdf').confidence).toBe('low');
    expect(values(iocs, 'sha256')).toHaveLength(3); // invalid hash dropped, unnamed attachment hash kept
  });

  it('fills defangedValue for every type', () => {
    const iocs = extractIocs(credentialPhish());
    expect(find(iocs, 'url', 'http://203.0.113.45/owa/login').defangedValue).toBe('hxxp://203[.]0[.]113[.]45/owa/login');
    expect(find(iocs, 'domain', 'micros0ft.test').defangedValue).toBe('micros0ft[.]test');
    expect(find(iocs, 'ipv4', '198.51.100.10').defangedValue).toBe('198[.]51[.]100[.]10');
    expect(find(iocs, 'email', 'collector@example.net').defangedValue).toBe('collector[@]example[.]net');
  });

  it('handles userinfo URLs: real host is the domain, no fake email address', () => {
    const href = 'https://www.docusign.com@docusign-review.test/sign/envelope?id=phx-0001';
    const iocs = extractIocs(parsedEmail({
      textBody: `Or copy this address: https://www.docusign.com/sign\n[${href}]`,
      urls: [{ href, displayText: 'https://www.docusign.com/sign', domain: 'docusign-review.test', mismatch: true, source: 'html' }],
    }));
    expect(find(iocs, 'url', href)).toMatchObject({ confidence: 'high' });
    expect(find(iocs, 'domain', 'docusign-review.test')).toBeDefined();
    expect(values(iocs, 'email')).toEqual([]);
    expect(find(iocs, 'url', 'https://www.docusign.com/sign')).toBeUndefined();
  });

  it('extracts remote resources and form targets from HTML but not script code or javascript: links', () => {
    const iocs = extractIocs(parsedEmail({
      htmlBody: `<script>fetch('https://exfil.example.net/c')</script>
        <img src="https://tracker.example.net/open.gif?id=1&amp;x=2" width="1" height="1">
        <img src="x" onerror="alert(1)">
        <img srcset="https://tracker.example.net/s.gif 1x, https://tracker.example.net/s2.gif 2x">
        <p style="background:url('https://tracker.example.net/bg.gif')">.</p>
        <form action="https://collect.example.net/post"><input name="password"></form>
        <a href="javascript:alert(1)">x</a>`,
      urls: [{ href: 'javascript:alert(1)', displayText: 'x', domain: null, mismatch: false, source: 'html' }],
    }));
    expect(values(iocs, 'url')).toEqual([
      'https://tracker.example.net/open.gif?id=1&x=2',
      'https://collect.example.net/post',
      'https://tracker.example.net/s.gif',
      'https://tracker.example.net/s2.gif',
      'https://tracker.example.net/bg.gif',
    ]);
    expect(find(iocs, 'url', 'https://collect.example.net/post').confidence).toBe('high');
    expect(find(iocs, 'url', 'https://tracker.example.net/open.gif?id=1&x=2').confidence).toBe('low');
    expect(find(iocs, 'domain', 'exfil.example.net')).toBeUndefined();
  });

  it('turns mailto: links into email IOCs', () => {
    const iocs = extractIocs(parsedEmail({
      urls: [{ href: 'mailto:payments@evil.example.net?subject=hi', displayText: 'pay', domain: null, mismatch: false, source: 'html' }],
    }));
    expect(find(iocs, 'email', 'payments@evil.example.net')).toMatchObject({ sourceLocation: 'body_html', confidence: 'medium' });
  });

  it('uses auth.receivedHops when given and marks the earliest public hop as the likely origin', () => {
    const auth = {
      receivedHops: [
        { index: 0, from: 'mx1.example.com', by: 'store', ip: '198.51.100.10', date: null, raw: '' },
        { index: 1, from: 'relay.example.net', by: 'mx1', ip: '203.0.113.7', date: null, raw: '' },
        { index: 2, from: 'pc', by: 'relay', ip: '10.0.0.5', date: null, raw: '' },
        { index: 3, from: 'nohost', by: null, ip: null, date: null, raw: '' },
      ],
    };
    const iocs = extractIocs(parsedEmail(), auth);
    expect(values(iocs, 'ipv4')).toEqual(['198.51.100.10', '203.0.113.7']);
    expect(find(iocs, 'ipv4', '203.0.113.7')).toMatchObject({ sourceLocation: 'received_hop', confidence: 'medium' });
    expect(find(iocs, 'ipv4', '198.51.100.10').confidence).toBe('low');
  });

  it('strips trailing punctuation and ignores IP-like version strings in text', () => {
    const iocs = extractIocs(parsedEmail({
      textBody: 'See https://evil.example.net/a). Version 1.2.3.4.5 and 203.0.113.80.',
    }));
    expect(values(iocs, 'url')).toEqual(['https://evil.example.net/a']);
    expect(values(iocs, 'ipv4')).toEqual(['203.0.113.80']);
  });

  it(`caps output at ${MAX_IOCS} candidates`, () => {
    const urls = Array.from({ length: 800 }, (_, n) => ({ href: `https://h${n}.example.net/`, displayText: '', domain: `h${n}.example.net`, mismatch: false, source: 'text' }));
    const iocs = extractIocs(parsedEmail({ urls }));
    expect(iocs).toHaveLength(MAX_IOCS);
  });

  it('normalises domains and emails strictly', () => {
    expect(normalizeDomain('Evil.Example.NET.')).toBe('evil.example.net');
    expect(normalizeDomain('xn--mcrosoft-c2a.test')).toBe('xn--mcrosoft-c2a.test');
    expect(normalizeDomain('203.0.113.5')).toBeNull();
    expect(normalizeDomain('no_tld')).toBeNull();
    expect(normalizeEmail(' A@Example.COM ')).toBe('a@example.com');
    expect(normalizeEmail('not-an-email')).toBeNull();
    expect(normalizeEmail('a@b')).toBeNull();
  });
});
