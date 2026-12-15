import { describe, it, expect } from 'vitest';
import { extractUrls } from '../../../src/services/email/extractUrls.js';
import { buildPreview } from '../../../src/services/email/safePreview.js';

describe('extractUrls', () => {
  it('flags an anchor whose visible domain differs from its link', () => {
    const [u] = extractUrls({
      htmlBody: '<p><a href="https://track.example.net/c/1">www.bank.example</a></p>'
    });
    expect(u).toMatchObject({ domain: 'track.example.net', mismatch: true, source: 'html' });
  });

  it('does not flag an anchor whose text matches its domain', () => {
    const [u] = extractUrls({
      htmlBody: '<a href="https://www.bank.example/login">www.bank.example</a>'
    });
    expect(u.mismatch).toBe(false);
  });

  it('does not flag plain link text that is not a domain', () => {
    const [u] = extractUrls({ htmlBody: '<a href="https://example.org/a">Click here</a>' });
    expect(u.mismatch).toBe(false);
  });

  it('extracts bare URLs from text and strips trailing punctuation', () => {
    const urls = extractUrls({ textBody: 'Go to https://example.org/x. Thanks' });
    expect(urls).toEqual([
      expect.objectContaining({ href: 'https://example.org/x', domain: 'example.org', source: 'text', mismatch: false })
    ]);
  });

  it('does not count an anchor twice when its URL also appears in the text part', () => {
    const urls = extractUrls({
      textBody: 'https://bank.example/login [https://evil.example/login]',
      htmlBody: '<a href="https://evil.example/login">https://bank.example/login</a>'
    });
    expect(urls.map((u) => u.href)).toEqual(['https://evil.example/login']);
  });

  it('ignores non-web schemes', () => {
    expect(extractUrls({ textBody: 'mail me at mailto:a@example.org or ftp://example.org/x' })).toEqual([]);
  });

  it('decodes &amp; in href attributes', () => {
    const [u] = extractUrls({ htmlBody: '<a href="https://example.org/a?x=1&amp;y=2">link</a>' });
    expect(u.href).toBe('https://example.org/a?x=1&y=2');
  });
});

describe('buildPreview (safePreview)', () => {
  const base = {
    subject: 'Hi‮gnp.exe',
    messageId: '<m@example.org>',
    date: null,
    from: { name: 'Sam​', address: 'sam@example.org', domain: 'example.org' },
    to: [],
    replyTo: null,
    returnPath: null,
    textBody: 'a\u0007b‮c',
    htmlBody: null,
    urls: [],
    attachments: []
  };

  it('removes control and bidi characters from displayed text', () => {
    const p = buildPreview(base);
    expect(p.metadata.subject).toBe('Hignp.exe');
    expect(p.metadata.from.name).toBe('Sam');
    expect(p.textPreview).toBe('abc');
  });

  it('truncates the text preview to 5000 characters', () => {
    const p = buildPreview({ ...base, textBody: 'x'.repeat(7000) });
    expect(p.textPreview).toHaveLength(5000);
  });

  it('reports hasHtml, urlCount and attachment metadata without content', () => {
    const p = buildPreview({
      ...base,
      htmlBody: '<p>hi</p>',
      urls: [{ href: 'https://a.example/' }, { href: 'https://b.example/' }],
      attachments: [{ filename: 'a.pdf', contentType: 'application/pdf', size: 3, sha256: 'f'.repeat(64) }]
    });
    expect(p.hasHtml).toBe(true);
    expect(p.urlCount).toBe(2);
    expect(p.attachments).toEqual([{ filename: 'a.pdf', contentType: 'application/pdf', size: 3, sha256: 'f'.repeat(64) }]);
  });
});
