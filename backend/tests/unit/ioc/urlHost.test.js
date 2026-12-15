import { describe, it, expect } from 'vitest';
import { isPublicUrlHost, classifyUrlHost, NON_PUBLIC_SUFFIXES } from '../../../src/services/ioc/ipFilters.js';
import { extractIocs } from '../../../src/services/ioc/extractIocs.js';

const NOTE = /non-public host, excluded from external lookups/;

function parsedEmail(over = {}) {
  return {
    subject: 'test', messageId: null, date: null,
    from: null, to: [], replyTo: null, returnPath: null,
    textBody: '', htmlBody: null, urls: [], attachments: [], sizeBytes: 0,
    headers: { raw: [] },
    ...over,
  };
}
const textLink = (href) => ({ href, displayText: '', domain: '', mismatch: false, source: 'text' });
const byType = (iocs, type) => iocs.filter((i) => i.type === type);

describe('ioc/ipFilters isPublicUrlHost', () => {
  it('accepts public dotted-quad IPv4 and real-looking DNS names', () => {
    for (const h of ['203.0.113.45', '8.8.8.8', '198.51.100.10', 'example.com', 'WWW.Example.COM', 'example.com.',
      'micros0ft-login.top', 'mail.mybank.example', 'docusign-review.test', 'a.b.c.d.example.net',
      'xn--bcher-kva.example', 'xn--80ak6aa92e.xn--p1ai', '_dmarc.example.org']) {
      expect(isPublicUrlHost(h), h).toBe(true);
      expect(classifyUrlHost(h).reason, h).toBeNull();
    }
  });

  it('rejects every IPv6 literal, including loopback, ULA and IPv4-mapped forms', () => {
    for (const h of ['[fd00::1]', 'fd00::1', '[::1]', '::1', '[::ffff:7f00:1]', '::ffff:127.0.0.1', '[::ffff:203.0.113.5]',
      '[2001:db8::1]', '2606:4700::1111', '[fe80::1%25eth0]']) {
      expect(isPublicUrlHost(h), h).toBe(false);
      expect(classifyUrlHost(h).reason, h).toMatch(/IPv6/);
    }
  });

  it('rejects private and reserved IPv4 hosts', () => {
    for (const h of ['127.0.0.1', '10.0.0.5', '172.16.5.4', '192.168.1.1', '169.254.169.254', '100.64.0.1', '0.0.0.0',
      '224.0.0.1', '255.255.255.255', '127.0.0.1.']) {
      expect(isPublicUrlHost(h), h).toBe(false);
      expect(classifyUrlHost(h).reason, h).toMatch(/private\/reserved/);
    }
  });

  it('rejects non-canonical numeric IPv4 forms (Alan: 0x7f.1, 127.1, 017.0.0.1, 2130706433)', () => {
    for (const h of ['0x7f.1', '127.1', '017.0.0.1', '2130706433', '0x7f000001', '0177.0.0.1', '127.0.1',
      '0xC6.51.100.1', '3325256704', '010.0.0.1', '1.2.3.04', '256.1.1.1', '1.2.3.4.5', 'example.123', '0x']) {
      expect(isPublicUrlHost(h), h).toBe(false);
      expect(classifyUrlHost(h).reason, h).toMatch(/numeric IPv4/);
    }
  });

  it('rejects internal suffixes and single-label hosts', () => {
    for (const h of ['printer.local', 'PRINTER.LOCAL.', 'db.internal', 'nas.lan', 'router.home.arpa', 'app.localhost',
      'localhost', 'intranet', 'fileserver', 'build.corp', 'pc.home', 'host.localdomain', 'x.invalid',
      '4.3.2.1.in-addr.arpa', 'wiki.intranet', 'svc.private']) {
      expect(isPublicUrlHost(h), h).toBe(false);
      expect(classifyUrlHost(h).reason, h).toMatch(/internal name|single-label/);
    }
    expect(NON_PUBLIC_SUFFIXES).toEqual(expect.arrayContaining(['local', 'internal', 'lan', 'localhost', 'arpa']));
  });

  it('keeps names that only contain an internal word as a label inside a public domain', () => {
    expect(isPublicUrlHost('local.example.com')).toBe(true);
    expect(isPublicUrlHost('internal-portal.example.net')).toBe(true);
    expect(isPublicUrlHost('lan.example.org')).toBe(true);
  });

  it('rejects whitespace, empty, non-string and invalid characters instead of trimming', () => {
    for (const h of ['', ' ', ' example.com', 'example.com ', '203.0.113.5 ', ' 8.8.8.8', 'exa mple.com', 'evil.com/x',
      'a@evil.com', 'ex%41mple.com', '-bad.example.com', 'example.c0m', 'example.c', '.', '..', 'a..b.com',
      null, undefined, 42, {}, ['example.com']]) {
      expect(isPublicUrlHost(h), JSON.stringify(h)).toBe(false);
    }
  });
});

describe('ioc/extractIocs non-public URL hosts', () => {
  const nonPublicUrls = [
    'http://[fd00::1]/admin',
    'http://[::1]:8080/',
    'http://[::ffff:7f00:1]/',
    'http://printer.local/status',
    'https://jira.internal/browse/X-1',
    'http://nas.lan/share',
    'http://router.home.arpa/',
    'http://app.localhost:3000/',
    'http://intranet/hr',
    'http://0x7f.1/',
    'http://127.1/',
    'http://017.0.0.1/',
    'http://2130706433/',
    'http://0xC6.51.100.1/',
  ];

  for (const href of nonPublicUrls) {
    it(`marks ${href} low and excluded from lookups (text body and parsed link)`, () => {
      for (const parsed of [parsedEmail({ textBody: `see ${href} now` }), parsedEmail({ urls: [textLink(href)] })]) {
        const iocs = extractIocs(parsed);
        const urls = byType(iocs, 'url');
        expect(urls, href).toHaveLength(1);
        expect(urls[0].confidence).toBe('low');
        expect(urls[0].evidence).toMatch(NOTE);
        // no public ipv4 or medium/high domain leaks from the host
        expect(byType(iocs, 'ipv4'), href).toEqual([]);
        for (const d of byType(iocs, 'domain')) {
          expect(d.confidence).toBe('low');
          expect(d.evidence).toMatch(NOTE);
        }
      }
    });
  }

  it('does not let WHATWG normalisation turn 017.0.0.1 into a public 15.0.0.1 IOC', () => {
    const iocs = extractIocs(parsedEmail({ textBody: 'http://017.0.0.1/x and http://0xC6.51.100.1/y' }));
    expect(byType(iocs, 'ipv4')).toEqual([]);
    for (const u of byType(iocs, 'url')) expect(u.evidence).toMatch(/non-canonical numeric IPv4 form "0/);
  });

  it('stays low even with userinfo or a mismatched link', () => {
    const iocs = extractIocs(parsedEmail({
      urls: [
        { href: 'http://www.brand.example@printer.local/login', displayText: 'https://www.brand.example', domain: 'printer.local', mismatch: true, source: 'html' },
      ],
    }));
    const u = byType(iocs, 'url')[0];
    expect(u.confidence).toBe('low');
    expect(u.evidence).toMatch(/userinfo/);
    expect(u.evidence).toMatch(NOTE);
    expect(byType(iocs, 'domain').find((d) => d.value === 'printer.local').confidence).toBe('low');
  });

  it('marks internal domains from headers low, public ones keep their confidence', () => {
    const iocs = extractIocs(parsedEmail({
      from: { name: '', address: 'svc@build.corp', domain: 'build.corp' },
      replyTo: { name: '', address: 'ops@db.internal', domain: 'db.internal' },
    }));
    for (const v of ['build.corp', 'db.internal']) {
      const d = byType(iocs, 'domain').find((x) => x.value === v);
      expect(d.confidence, v).toBe('low');
      expect(d.evidence, v).toMatch(NOTE);
    }
  });

  it('leaves public hosts unchanged: public IP host is high, public domain medium', () => {
    const iocs = extractIocs(parsedEmail({ textBody: 'http://203.0.113.45/owa and https://portal.example.com/a' }));
    const ipUrl = byType(iocs, 'url').find((u) => u.value === 'http://203.0.113.45/owa');
    expect(ipUrl.confidence).toBe('high');
    expect(ipUrl.evidence).not.toMatch(NOTE);
    expect(byType(iocs, 'ipv4').map((i) => i.value)).toEqual(['203.0.113.45']);
    const dom = byType(iocs, 'domain').find((d) => d.value === 'portal.example.com');
    expect(dom.confidence).toBe('medium');
    expect(dom.evidence).not.toMatch(NOTE);
  });
});
