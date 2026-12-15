import { describe, it, expect } from 'vitest';
import { createHash } from 'node:crypto';
import { parseEmail } from '../../../src/services/email/parseEmail.js';

const EML = [
  'From: "Sam Example" <Sam@Example.ORG>',
  'To: Riley <riley@example.net>',
  'Reply-To: help@example.org',
  'Return-Path: <bounce@example.org>',
  'Subject: Meeting notes',
  'Date: Mon, 1 Jun 2026 09:00:00 +0000',
  'Message-ID: <abc123@example.org>',
  'Received: from mail.example.org (192.0.2.5)',
  'Received: from relay.example.net (198.51.100.7)',
  'MIME-Version: 1.0',
  'Content-Type: text/plain; charset=utf-8',
  '',
  'Hi Riley, see https://docs.example.org/notes for details.',
  ''
].join('\r\n');

const sha256 = (s) => createHash('sha256').update(s).digest('hex');

describe('parseEmail: header block', () => {
  it('extracts metadata, lowercases domains and keeps the body', async () => {
    const p = await parseEmail(EML);
    expect(p.subject).toBe('Meeting notes');
    // Domain is lowercased; the local part keeps its case.
    expect(p.from).toEqual({ name: 'Sam Example', address: 'Sam@example.org', domain: 'example.org' });
    expect(p.to).toEqual([{ name: 'Riley', address: 'riley@example.net' }]);
    expect(p.replyTo).toMatchObject({ address: 'help@example.org', domain: 'example.org' });
    expect(p.returnPath).toEqual({ address: 'bounce@example.org', domain: 'example.org' });
    expect(p.messageId).toBe('<abc123@example.org>');
    expect(p.date).toBe('2026-06-01T09:00:00.000Z');
    expect(p.textBody).toContain('see https://docs.example.org/notes');
    expect(p.htmlBody).toBeNull();
    expect(p.sizeBytes).toBe(Buffer.byteLength(EML));
  });

  it('keeps raw headers lowercased, in order, with repeats', async () => {
    const p = await parseEmail(EML);
    const received = p.headers.raw.filter((h) => h.key === 'received');
    expect(received.map((h) => h.value)).toEqual([
      'from mail.example.org (192.0.2.5)',
      'from relay.example.net (198.51.100.7)'
    ]);
    expect(p.headers.raw.map((h) => h.key).indexOf('from')).toBeLessThan(p.headers.raw.map((h) => h.key).indexOf('subject'));
  });

  it('extracts links from the body', async () => {
    const p = await parseEmail(EML);
    expect(p.urls.map((u) => u.href)).toEqual(['https://docs.example.org/notes']);
  });

  it('records attachments by hash and size, without keeping content', async () => {
    const mime = [
      'From: a@example.org',
      'Subject: File',
      'MIME-Version: 1.0',
      'Content-Type: multipart/mixed; boundary="BND"',
      '',
      '--BND',
      'Content-Type: text/plain',
      '',
      'See attached.',
      '--BND',
      'Content-Type: application/pdf; name="invoice.pdf.exe"',
      'Content-Disposition: attachment; filename="invoice.pdf.exe"',
      'Content-Transfer-Encoding: base64',
      '',
      Buffer.from('hello').toString('base64'),
      '--BND--',
      ''
    ].join('\r\n');
    const p = await parseEmail(mime);
    expect(p.attachments).toEqual([
      { filename: 'invoice.pdf.exe', contentType: 'application/pdf', size: 5, sha256: sha256('hello') }
    ]);
    expect(p.attachments[0]).not.toHaveProperty('content');
  });

  it('returns from as null when the sender address is missing', async () => {
    const p = await parseEmail('From: broken\nSubject: x\n\nbody text here');
    expect(p.from).toBeNull();
  });

  it('never throws on malformed MIME', async () => {
    const malformed = 'Subject without colon\nContent-Type: multipart/mixed; boundary="x"\n\n--x\nno end';
    await expect(parseEmail(malformed)).resolves.toMatchObject({ textBody: expect.any(String) });
  });
});

describe('parseEmail: pasted body (no headers)', () => {
  it('parses a body-only paste without reading the first line as a header', async () => {
    const body = 'Hello, please see https://example.com/x for details.';
    const p = await parseEmail(body);
    expect(p.from).toBeNull();
    expect(p.textBody).toBe(body);
    expect(p.headers.raw).toEqual([]);
    expect(p.urls.map((u) => u.href)).toEqual(['https://example.com/x']);
  });

  it('parses an HTML-only paste and flags an anchor whose text shows another domain', async () => {
    const html = '<html><body><a href="https://evil.example/login">https://bank.example/login</a></body></html>';
    const p = await parseEmail(html);
    expect(p.htmlBody).toBe(html);
    expect(p.urls).toHaveLength(1);
    expect(p.urls[0]).toMatchObject({ href: 'https://evil.example/login', domain: 'evil.example', mismatch: true, source: 'html' });
  });
});

describe('parseEmail: input gate (400 INVALID_EMAIL)', () => {
  it.each([
    ['empty string', ''],
    ['whitespace only', '   \n\t  '],
    ['empty buffer', Buffer.alloc(0)],
    ['binary bytes', Buffer.from([0x25, 0x50, 0x44, 0x46, 0x00, 0x01, 0x02, 0x03])]
  ])('rejects %s', async (_label, input) => {
    await expect(parseEmail(input)).rejects.toMatchObject({ status: 400, code: 'INVALID_EMAIL' });
  });

  it('rejects input larger than maxBytes', async () => {
    await expect(parseEmail('x'.repeat(2000), { maxBytes: 1000 })).rejects.toMatchObject({ status: 400, code: 'INVALID_EMAIL' });
  });

  it('accepts input exactly at maxBytes', async () => {
    const s = 'Hello there, body only.';
    await expect(parseEmail(s, { maxBytes: Buffer.byteLength(s) })).resolves.toMatchObject({ textBody: s });
  });
});
