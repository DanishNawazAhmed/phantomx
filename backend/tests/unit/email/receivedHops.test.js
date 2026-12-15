import { describe, it, expect } from 'vitest';
import {
  parseReceivedHops,
  parseReceived,
  firstIPv4,
  splitTopLevel,
  extractComments,
  MAX_HOPS,
} from '../../../src/services/email/receivedHops.js';

// Synthetic data only: example.com / example.net / .test domains, documentation IPs.
const mk = (raw) => ({ headers: { raw } });

describe('services/email/receivedHops', () => {
  it('parses a hop chain in top-first order with from/by/ip/date', () => {
    const hops = parseReceivedHops(mk([
      { key: 'received', value: 'from mail.example.net (mail.example.net [198.51.100.7])\r\n by mx.recipient.test (Postfix) with ESMTPS id ABC123\r\n for <user@recipient.test>; Tue, 14 Apr 2026 10:00:05 +0000' },
      { key: 'subject', value: 'hello' },
      { key: 'received', value: 'from [192.168.1.20] (unknown [203.0.113.9]) by mail.example.net with ESMTP; Tue, 14 Apr 2026 09:59:58 +0000 (UTC)' },
    ]));
    expect(hops).toHaveLength(2);
    expect(hops[0]).toMatchObject({ index: 0, from: 'mail.example.net', by: 'mx.recipient.test', ip: '198.51.100.7' });
    expect(hops[0].date).toBeInstanceOf(Date);
    expect(hops[0].date.toISOString()).toBe('2026-04-14T10:00:05.000Z');
    expect(hops[0].raw).toContain('by mx.recipient.test');
    expect(hops[1]).toMatchObject({ index: 1, from: '192.168.1.20', by: 'mail.example.net', ip: '192.168.1.20' });
    expect(hops[1].date.toISOString()).toBe('2026-04-14T09:59:58.000Z');
  });

  it('returns nulls for missing parts and never throws', () => {
    const h = parseReceived('by localhost id 123', 3);
    expect(h).toEqual({ index: 3, from: null, by: 'localhost', ip: null, date: null, raw: 'by localhost id 123' });
    expect(parseReceived('', 0)).toMatchObject({ from: null, by: null, ip: null, date: null });
    expect(parseReceived(undefined, 0)).toMatchObject({ raw: '' });
    expect(parseReceived({ weird: true }, 0).ip).toBeNull();
  });

  it('invalid dates become null', () => {
    expect(parseReceived('from a.example.com by b.example.com; not a date at all').date).toBeNull();
  });

  it('returns [] when there are no Received headers or no headers at all', () => {
    expect(parseReceivedHops(mk([{ key: 'subject', value: 'x' }]))).toEqual([]);
    expect(parseReceivedHops({})).toEqual([]);
    expect(parseReceivedHops(null)).toEqual([]);
    expect(parseReceivedHops({ headers: { raw: 'nope' } })).toEqual([]);
  });

  it('caps the number of hops', () => {
    const raw = Array.from({ length: MAX_HOPS + 50 }, (_, i) => ({ key: 'received', value: `from h${i}.example.com by mx.example.net; Tue, 14 Apr 2026 10:00:00 +0000` }));
    expect(parseReceivedHops(mk(raw))).toHaveLength(MAX_HOPS);
  });

  it('truncates raw to 500 chars', () => {
    const long = `from a.example.com by b.example.com ${'x'.repeat(2000)}`;
    expect(parseReceived(long).raw.length).toBe(500);
  });

  describe('firstIPv4', () => {
    it('validates octets and boundaries', () => {
      expect(firstIPv4('x 999.1.1.1 then 203.0.113.250 y')).toBe('203.0.113.250');
      expect(firstIPv4('version 1.2.3.4.5 only')).toBeNull();
      expect(firstIPv4('[198.51.100.1]')).toBe('198.51.100.1');
      expect(firstIPv4('leading zero 01.2.3.4')).toBeNull();
      expect(firstIPv4('IPv6:2001:db8::1 only')).toBeNull();
      expect(firstIPv4(null)).toBeNull();
    });
  });

  describe('text helpers', () => {
    it('splitTopLevel ignores separators inside comments and quotes', () => {
      expect(splitTopLevel('a; b (c; d); e "f; g"')).toEqual(['a', 'b (c; d)', 'e "f; g"']);
    });
    it('extractComments handles nesting and unclosed parens', () => {
      expect(extractComments('spf=pass (outer (inner) text) x=y')).toEqual({ text: 'spf=pass x=y', comments: ['outer (inner) text'] });
      expect(extractComments('a (unclosed b c').comments).toEqual(['unclosed b c']);
    });
  });

  it('handles hostile/oversized input quickly', () => {
    const nasty = [
      '('.repeat(200000),
      `from ${'a'.repeat(300000)}`,
      '1.'.repeat(100000),
      `${'9'.repeat(100000)}.1.1.1`,
      ';'.repeat(100000),
      '\\'.repeat(100001),
      `from ${'['.repeat(50000)}x${']'.repeat(50000)} by ${'<'.repeat(50000)}`,
    ];
    const t0 = Date.now();
    const hops = parseReceivedHops(mk(nasty.map((value) => ({ key: 'received', value }))));
    expect(Date.now() - t0).toBeLessThan(1000);
    expect(hops).toHaveLength(nasty.length);
    for (const h of hops) expect(h.raw.length).toBeLessThanOrEqual(500);
  });
});
