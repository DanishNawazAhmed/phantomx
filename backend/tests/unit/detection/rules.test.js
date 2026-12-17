import { describe, it, expect } from 'vitest';
import { runRules } from '../../../src/services/detection/runRules.js';
import { parsedFixture, addr, url, attachment } from './helpers.js';

const fired = (parsed, options) => runRules(parsed, null, options).map((r) => r.ruleId);
const find = (parsed, id) => runRules(parsed, null).find((r) => r.ruleId === id);

describe('impersonation rules', () => {
  it('R-IMP-001 fires when the display name claims a brand from another domain', () => {
    const p = parsedFixture({ from: addr('PayPal Support', 'support@secure-mail.example') });
    expect(find(p, 'R-IMP-001')).toMatchObject({ category: 'impersonation', severity: 'high', weight: 12 });
    expect(find(p, 'R-IMP-001').evidence).toMatchObject({ matchedBrand: 'paypal.com', fromDomain: 'secure-mail.example' });
  });

  it('R-IMP-001 does not fire from the brand itself or its subdomain', () => {
    expect(fired(parsedFixture({ from: addr('PayPal Support', 'service@mail.paypal.com') }))).not.toContain('R-IMP-001');
  });

  it('R-IMP-002 fires on a leetspeak lookalike (micros0ft) of a 9-letter brand', () => {
    const p = parsedFixture({ from: addr('IT', 'it@micros0ft.example') });
    expect(find(p, 'R-IMP-002')).toMatchObject({ severity: 'high', weight: 15 });
    expect(find(p, 'R-IMP-002').evidence).toMatchObject({ normalizedLabel: 'microsoft', distance: 0 });
  });

  it('R-IMP-002 fires on a one-edit lookalike of a 5-letter brand (chasa for chase)', () => {
    expect(fired(parsedFixture({ from: addr('Alerts', 'alerts@chasa.example') }))).toContain('R-IMP-002');
  });

  it('R-IMP-002 never fires for brands shorter than 5 letters (dhl)', () => {
    expect(fired(parsedFixture({ from: addr('Ops', 'ops@dhk.example') }))).not.toContain('R-IMP-002');
  });

  it('R-IMP-002 does not fire for the real brand domain', () => {
    expect(fired(parsedFixture({ from: addr('Chase', 'alerts@mail.chase.com') }))).not.toContain('R-IMP-002');
  });

  it('R-IMP-003 fires on an xn-- (punycode) sender domain and decodes it', () => {
    const p = parsedFixture({ from: addr('Bank', 'bank@xn--pypal-4ve.example') });
    const r = find(p, 'R-IMP-003');
    expect(r).toMatchObject({ severity: 'high', weight: 12 });
    expect(r.evidence.decodedLabel).not.toBe('xn--pypal-4ve.example');
  });

  it('R-IMP-003 does not fire for plain ASCII domains', () => {
    expect(fired(parsedFixture())).not.toContain('R-IMP-003');
  });

  it('R-IMP-004 fires when the display name shows an address at another domain', () => {
    const p = parsedFixture({ from: addr('billing@chase.com via promo', 'news@mailer.example') });
    expect(find(p, 'R-IMP-004')).toMatchObject({ severity: 'medium', weight: 8 });
    expect(find(p, 'R-IMP-004').evidence.displayAddress).toBe('billing@chase.com');
  });

  it('R-IMP-004 does not fire when the displayed address matches the sender organisation', () => {
    expect(fired(parsedFixture({ from: addr('sam@example.org', 'sam@example.org') }))).not.toContain('R-IMP-004');
  });

  it('R-IMP-005 fires on an executive title sent from free mail', () => {
    const p = parsedFixture({ from: addr('CFO Dana Lee', 'dana.lee@gmail.com') });
    expect(find(p, 'R-IMP-005')).toMatchObject({ severity: 'high', weight: 15 });
    expect(find(p, 'R-IMP-005').evidence.matchedTitle).toBe('cfo');
  });

  it('R-IMP-005 does not fire for the same title from a company domain', () => {
    expect(fired(parsedFixture({ from: addr('CFO Dana Lee', 'dana.lee@example.org') }))).not.toContain('R-IMP-005');
  });
});

describe('header mismatch rules', () => {
  it('R-HDR-001 fires when Reply-To is a different organisation', () => {
    const p = parsedFixture({ replyTo: addr('', 'dropbox@other.example') });
    expect(find(p, 'R-HDR-001')).toMatchObject({ category: 'headerMismatch', severity: 'medium', weight: 8 });
  });

  it('R-HDR-001 does not fire when Reply-To is on the sender organisation', () => {
    const p = parsedFixture({ replyTo: addr('', 'help@mail.example.org') });
    expect(fired(p)).not.toContain('R-HDR-001');
  });

  it('R-HDR-002 fires when Return-Path is a different organisation', () => {
    const p = parsedFixture({ returnPath: { address: 'bounce@other.example', domain: 'other.example' } });
    expect(find(p, 'R-HDR-002')).toMatchObject({ severity: 'medium', weight: 6 });
  });

  it('R-HDR-002 does not fire for a null return path or the same organisation', () => {
    expect(fired(parsedFixture({ returnPath: null }))).not.toContain('R-HDR-002');
    expect(fired(parsedFixture({ returnPath: { address: 'b@example.org', domain: 'example.org' } }))).not.toContain('R-HDR-002');
  });
});

describe('URL rules', () => {
  it('R-URL-001 fires when anchor text shows another domain', () => {
    const p = parsedFixture({ urls: [url('https://track.example.net/x', { displayText: 'www.bank.example', mismatch: true, source: 'html' })] });
    expect(find(p, 'R-URL-001')).toMatchObject({ category: 'url', severity: 'high', weight: 12 });
  });

  it('R-URL-001 does not fire when anchor text matches the link', () => {
    const p = parsedFixture({ urls: [url('https://www.bank.example/x', { displayText: 'www.bank.example' })] });
    expect(fired(p)).not.toContain('R-URL-001');
  });

  it('R-URL-002 fires on a raw IPv4 host and not on a named host', () => {
    expect(find(parsedFixture({ urls: [url('http://192.0.2.10/admin')] }), 'R-URL-002')).toMatchObject({ severity: 'high', weight: 12 });
    expect(fired(parsedFixture({ urls: [url('https://example.org/')] }))).not.toContain('R-URL-002');
  });

  it('R-URL-003 fires on a known shortener and not on an ordinary host', () => {
    expect(find(parsedFixture({ urls: [url('https://bit.ly/abc')] }), 'R-URL-003')).toMatchObject({ severity: 'medium', weight: 6 });
    expect(fired(parsedFixture({ urls: [url('https://example.org/abc')] }))).not.toContain('R-URL-003');
  });

  it('R-URL-004 fires on four or more subdomain labels', () => {
    expect(find(parsedFixture({ urls: [url('https://a.b.c.d.example.org/x')] }), 'R-URL-004')).toMatchObject({ severity: 'medium', weight: 5 });
    expect(fired(parsedFixture({ urls: [url('https://www.example.org/')] }))).not.toContain('R-URL-004');
  });

  it('R-URL-005 fires on a suspicious TLD and not on a common one', () => {
    expect(find(parsedFixture({ urls: [url('https://login-check.example.xyz/')] }), 'R-URL-005')).toMatchObject({ severity: 'low', weight: 4 });
    expect(fired(parsedFixture({ urls: [url('https://example.org/')] }))).not.toContain('R-URL-005');
  });

  it('R-URL-006 fires on a lure path on a host the sender does not own', () => {
    const p = parsedFixture({ urls: [url('https://secure.example.net/verify?x=1')] });
    expect(find(p, 'R-URL-006')).toMatchObject({ severity: 'medium', weight: 8 });
  });

  it('R-URL-006 does not fire for a lure path on the sender’s own host', () => {
    expect(fired(parsedFixture({ urls: [url('https://example.org/verify')] }))).not.toContain('R-URL-006');
  });

  it('R-URL-006 fires for a lure path when there is no sender domain', () => {
    expect(fired(parsedFixture({ from: null, urls: [url('https://secure.example.net/login')] }))).toContain('R-URL-006');
  });

  it('R-URL-007 fires on @ in the userinfo part of a URL', () => {
    const p = parsedFixture({ urls: [url('https://bank.example@evil.example/x')] });
    expect(find(p, 'R-URL-007')).toMatchObject({ severity: 'high', weight: 12 });
    expect(find(p, 'R-URL-007').evidence).toMatchObject({ userinfo: 'bank.example', realHost: 'evil.example' });
    expect(fired(parsedFixture({ urls: [url('https://bank.example/x')] }))).not.toContain('R-URL-007');
  });

  describe('R-URL-008 look-alike (IDN homograph) link host', () => {
    it('fires on a mixed-script host (Cyrillic а in pаypal) and names the imitated brand', () => {
      const p = parsedFixture({ urls: [url('https://p\u0430ypal.com/signin')] });
      const r = find(p, 'R-URL-008');
      expect(r).toMatchObject({ category: 'url', severity: 'high', weight: 12 });
      expect(r.evidence).toMatchObject({
        host: 'xn--pypal-4ve.com', decodedHost: 'p\u0430ypal.com', looksLike: 'paypal.com', reason: 'mixed-script', brandDomain: 'paypal.com', matchCount: 1
      });
    });

    it('fires on an all-Cyrillic look-alike host (аррӏе = apple) given in xn-- form', () => {
      const host = new URL('http://\u0430\u0440\u0440\u04cf\u0435.com/').hostname;
      expect(host.startsWith('xn--')).toBe(true);
      const r = find(parsedFixture({ urls: [url(`http://${host}/login`)] }), 'R-URL-008');
      expect(r.evidence).toMatchObject({ reason: 'all-lookalike', looksLike: 'apple.com', brandDomain: 'apple.com' });
    });

    it('fires for a non-brand look-alike without a brandDomain', () => {
      const r = find(parsedFixture({ urls: [url('https://g\u043eodbank.example/x')] }), 'R-URL-008');
      expect(r.evidence).toMatchObject({ looksLike: 'goodbank.example', reason: 'mixed-script' });
      expect(r.evidence.brandDomain).toBeUndefined();
    });

    it('does not fire on plain ASCII links, IP links or genuine single-script IDNs', () => {
      const urls = [
        url('https://www.paypal.com/signin'),
        url('http://198.51.100.7/x'),
        url('https://m\u00fcnchen.example/'), // Latin with an umlaut
        url('https://\u043f\u0440\u0438\u043c\u0435\u0440.example/'), // Russian "пример": п/и are not look-alikes
        url('https://\u03b5\u03bb\u03bb\u03ac\u03b4\u03b1.example/') // Greek word with λ/ά
      ];
      expect(fired(parsedFixture({ urls }))).not.toContain('R-URL-008');
    });

    it('does not double-count a link to the sender’s own IDN domain (R-IMP-003 covers it)', () => {
      const p = parsedFixture({ from: addr('Bank', 'bank@xn--pypal-4ve.com'), urls: [url('https://login.p\u0430ypal.com/')] });
      const ids = fired(p);
      expect(ids).toContain('R-IMP-003');
      expect(ids).not.toContain('R-URL-008');
    });

    it('counts every deceptive link but reports the first', () => {
      const p = parsedFixture({ urls: [url('https://example.org/'), url('https://p\u0430ypal.com/'), url('https://\u0430pple.com/')] });
      expect(find(p, 'R-URL-008').evidence).toMatchObject({ decodedHost: 'p\u0430ypal.com', matchCount: 2 });
    });
  });
});

describe('attachment rules', () => {
  it('R-ATT-001 fires on an executable and not on a PDF', () => {
    expect(find(parsedFixture({ attachments: [attachment('setup.exe')] }), 'R-ATT-001')).toMatchObject({ severity: 'high', weight: 18 });
    expect(fired(parsedFixture({ attachments: [attachment('report.pdf')] }))).not.toContain('R-ATT-001');
  });

  it('R-ATT-002 fires on an HTML attachment', () => {
    expect(find(parsedFixture({ attachments: [attachment('login.html')] }), 'R-ATT-002')).toMatchObject({ severity: 'medium', weight: 10 });
  });

  it('R-ATT-003 fires on a zip archive', () => {
    expect(find(parsedFixture({ attachments: [attachment('files.zip')] }), 'R-ATT-003')).toMatchObject({ severity: 'low', weight: 5 });
    expect(fired(parsedFixture({ attachments: [attachment('files.7z')] }))).not.toContain('R-ATT-003');
  });

  it('R-ATT-004 fires on a double extension ending in an executable and not on a normal archive name', () => {
    const r = find(parsedFixture({ attachments: [attachment('invoice.pdf.exe')] }), 'R-ATT-004');
    expect(r).toMatchObject({ severity: 'critical', weight: 25 });
    expect(r.evidence.extensions).toEqual(['pdf', 'exe']);
    expect(fired(parsedFixture({ attachments: [attachment('archive.tar.gz')] }))).not.toContain('R-ATT-004');
    expect(fired(parsedFixture({ attachments: [attachment('photo.exe')] }))).not.toContain('R-ATT-004');
  });

  it('R-ATT-005 fires on a macro-enabled Office file and not on a plain one', () => {
    expect(find(parsedFixture({ attachments: [attachment('budget.xlsm')] }), 'R-ATT-005')).toMatchObject({ severity: 'high', weight: 15 });
    expect(fired(parsedFixture({ attachments: [attachment('budget.xlsx')] }))).not.toContain('R-ATT-005');
  });
});

describe('social-engineering rules', () => {
  it('R-SE-001 fires on urgency language', () => {
    const r = find(parsedFixture({ textBody: 'This is urgent, reply immediately.' }), 'R-SE-001');
    expect(r).toMatchObject({ severity: 'low', weight: 3 });
    expect(r.evidence.matchedPhrases).toEqual(expect.arrayContaining(['urgent', 'immediately']));
  });

  it('R-SE-001 matches "within N hours"', () => {
    expect(fired(parsedFixture({ textBody: 'Please do it within 24 hours.' }))).toContain('R-SE-001');
  });

  it('R-SE-002 fires on credential requests', () => {
    expect(find(parsedFixture({ textBody: 'Please verify your identity now.' }), 'R-SE-002')).toMatchObject({ severity: 'low', weight: 4 });
    expect(fired(parsedFixture({ textBody: 'Thanks for the update.' }))).not.toContain('R-SE-002');
  });

  it('R-SE-003 fires on invoice, wire, or gift-card wording', () => {
    expect(find(parsedFixture({ textBody: 'Please wire the funds.' }), 'R-SE-003')).toMatchObject({ severity: 'low', weight: 4 });
    expect(fired(parsedFixture({ textBody: 'Lunch on Tuesday?' }))).not.toContain('R-SE-003');
  });

  it('R-SE-004 fires on a request to change payment details', () => {
    const r = find(parsedFixture({ textBody: 'Please update the bank details on file before Friday.' }), 'R-SE-004');
    expect(r).toMatchObject({ severity: 'medium', weight: 10 });
    expect(r.evidence).toMatchObject({ verb: 'update', object: 'bank details' });
    expect(fired(parsedFixture({ textBody: 'Our new office is on Main Street.' }))).not.toContain('R-SE-004');
  });

  it('R-SE-004 also fires when the object is said to have changed', () => {
    expect(fired(parsedFixture({ textBody: 'Note: our IBAN has changed this month.' }))).toContain('R-SE-004');
  });

  it('R-SE-005 fires on secrecy instructions', () => {
    expect(find(parsedFixture({ textBody: 'Please keep this between us.' }), 'R-SE-005')).toMatchObject({ severity: 'low', weight: 4 });
    expect(fired(parsedFixture({ textBody: 'Please don’t call to confirm.' }))).toContain('R-SE-005');
  });
});
