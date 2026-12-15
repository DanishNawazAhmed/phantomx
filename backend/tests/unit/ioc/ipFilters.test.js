import { describe, it, expect } from 'vitest';
import {
  isPublicIPv4, isValidIPv4, normalizeIPv4, parseIPv4, reservedRangeOf, RESERVED_IPV4_RANGES,
} from '../../../src/services/ioc/ipFilters.js';

describe('ioc/ipFilters', () => {
  // first, last and a middle address of every excluded range
  const reserved = {
    '0.0.0.0/8': ['0.0.0.0', '0.255.255.255', '0.1.2.3'],
    '10.0.0.0/8': ['10.0.0.0', '10.255.255.255', '10.20.30.40'],
    '100.64.0.0/10': ['100.64.0.0', '100.127.255.255', '100.100.1.1'],
    '127.0.0.0/8': ['127.0.0.0', '127.255.255.255', '127.0.0.1'],
    '169.254.0.0/16': ['169.254.0.0', '169.254.255.255', '169.254.169.254'],
    '172.16.0.0/12': ['172.16.0.0', '172.31.255.255', '172.16.5.4'],
    '192.168.0.0/16': ['192.168.0.0', '192.168.255.255', '192.168.1.20'],
    '224.0.0.0/4': ['224.0.0.0', '239.255.255.255', '224.0.0.251'],
    '240.0.0.0/4': ['240.0.0.0', '255.255.255.254', '255.255.255.255'],
  };

  it('lists exactly the documented ranges', () => {
    expect(RESERVED_IPV4_RANGES.map((r) => r.cidr)).toEqual(Object.keys(reserved));
  });

  for (const [cidr, ips] of Object.entries(reserved)) {
    it(`excludes every address in ${cidr}`, () => {
      for (const ip of ips) {
        expect(isPublicIPv4(ip), ip).toBe(false);
        expect(reservedRangeOf(ip)?.cidr, ip).toBe(cidr);
      }
    });
  }

  it('keeps addresses just outside the private ranges public', () => {
    for (const ip of ['9.255.255.255', '11.0.0.0', '100.63.255.255', '100.128.0.0', '126.255.255.255', '128.0.0.0',
      '169.253.255.255', '169.255.0.0', '172.15.255.255', '172.32.0.0', '192.167.255.255', '192.169.0.0', '223.255.255.255', '8.8.8.8']) {
      expect(isPublicIPv4(ip), ip).toBe(true);
      expect(reservedRangeOf(ip), ip).toBeNull();
    }
  });

  it('treats documentation ranges as public (fixtures rely on this)', () => {
    expect(isPublicIPv4('203.0.113.45')).toBe(true);
    expect(isPublicIPv4('198.51.100.10')).toBe(true);
    expect(isPublicIPv4('192.0.2.1')).toBe(true);
  });

  it('rejects malformed input instead of guessing', () => {
    for (const bad of ['', '1.2.3', '1.2.3.4.5', '256.1.1.1', '1.2.3.-1', '010.0.0.1', '1.2.3.04', '127.1', '0x7f.0.0.1',
      '1.2.3.4:80', '::1', '::ffff:10.0.0.1', 'a.b.c.d', ' 1. 2.3.4', null, undefined, 1234, {}]) {
      expect(isValidIPv4(bad), String(bad)).toBe(false);
      expect(isPublicIPv4(bad), String(bad)).toBe(false);
    }
  });

  it('trims whitespace and normalises', () => {
    expect(normalizeIPv4(' 203.0.113.5 ')).toBe('203.0.113.5');
    expect(parseIPv4('255.255.255.255')).toBe(0xffffffff);
    expect(parseIPv4('0.0.0.0')).toBe(0);
  });
});
