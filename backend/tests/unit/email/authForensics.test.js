import { describe, it, expect } from 'vitest';
import {
  analyzeAuth,
  AUTH_DISCLAIMER,
  AUTH_ENUM,
  classifyResult,
  orgDomain,
  domainsAligned,
  parseAuthenticationResults,
  parseDkimSignature,
} from '../../../src/services/email/authForensics.js';

// Synthetic data only (example.com / example.net / .test, documentation IPs).
const addr = (address, name = null) => {
  if (!address) return null;
  return { name, address, domain: address.slice(address.lastIndexOf('@') + 1).toLowerCase() };
};

function email({ raw = [], from = 'alerts@example.com', returnPath, replyTo } = {}) {
  return {
    from: addr(from),
    returnPath: returnPath ? { address: returnPath, domain: returnPath.split('@')[1] } : null,
    replyTo: addr(replyTo),
    headers: { raw },
  };
}

const AR = (value) => ({ key: 'authentication-results', value });
const DKIM_SIG = (d, s) => ({ key: 'dkim-signature', value: `v=1; a=rsa-sha256; c=relaxed/relaxed; d=${d};\r\n s=${s}; h=from:to:subject; bh=AAAA; b=BBBB` });

function expectEnumAndEvidence(authResults) {
  expect(AUTH_ENUM).toContain(authResults.spf.result);
  expect(AUTH_ENUM).toContain(authResults.dmarc.result);
  for (const d of authResults.dkim) expect(AUTH_ENUM).toContain(d.result);
  expect(typeof authResults.spf.evidence).toBe('string');
  expect(authResults.spf.evidence.length).toBeLessThanOrEqual(500);
  expect(authResults.dmarc.evidence.length).toBeLessThanOrEqual(500);
  for (const d of authResults.dkim) expect(d.evidence.length).toBeLessThanOrEqual(500);
  expect(authResults.disclaimer).toBe(AUTH_DISCLAIMER);
}

describe('services/email/authForensics analyzeAuth', () => {
  it('all pass, aligned (Gmail-style header with comments)', () => {
    const { authResults, receivedHops } = analyzeAuth(email({
      returnPath: 'bounce@mail.example.com',
      raw: [
        AR('mx.recipient.test;\r\n dkim=pass header.i=@example.com header.s=sel1 header.b=AbCd;\r\n spf=pass (recipient.test: domain of bounce@mail.example.com designates 198.51.100.7 as permitted sender) smtp.mailfrom=bounce@mail.example.com;\r\n dmarc=pass (p=REJECT sp=REJECT dis=NONE) header.from=example.com'),
        { key: 'received', value: 'from mail.example.com (mail.example.com [198.51.100.7]) by mx.recipient.test; Tue, 14 Apr 2026 10:00:05 +0000' },
        DKIM_SIG('example.com', 'sel1'),
      ],
    }));
    expect(authResults.spf).toMatchObject({ result: 'pass', domain: 'mail.example.com' });
    expect(authResults.spf.evidence).toContain('spf=pass');
    expect(authResults.spf.evidence.startsWith('Authentication-Results:')).toBe(true);
    expect(authResults.dkim).toEqual([
      { result: 'pass', domain: 'example.com', selector: 'sel1', evidence: expect.stringContaining('dkim=pass') },
    ]);
    expect(authResults.dmarc).toMatchObject({ result: 'pass', policy: 'reject' });
    expect(authResults.alignment).toEqual({ returnPathAligned: true, dkimAligned: true, replyToAligned: null });
    expect(receivedHops).toHaveLength(1);
    expect(receivedHops[0].ip).toBe('198.51.100.7');
    expectEnumAndEvidence(authResults);
  });

  it('SPF fail + DKIM none + DMARC fail, misaligned Return-Path and Reply-To', () => {
    const { authResults } = analyzeAuth(email({
      from: 'security@bank.example.com',
      returnPath: 'x@phish.example.net',
      replyTo: 'collect@freemail.test',
      raw: [AR('mx.recipient.test; spf=fail smtp.mailfrom=phish.example.net; dkim=none (message not signed); dmarc=fail (p=QUARANTINE) header.from=bank.example.com')],
    }));
    expect(authResults.spf).toMatchObject({ result: 'fail', domain: 'phish.example.net' });
    expect(authResults.dkim).toEqual([{ result: 'none', domain: null, selector: null, evidence: expect.stringContaining('dkim=none') }]);
    expect(authResults.dmarc).toMatchObject({ result: 'fail', policy: 'quarantine' });
    expect(authResults.alignment).toEqual({ returnPathAligned: false, dkimAligned: null, replyToAligned: false });
    expectEnumAndEvidence(authResults);
  });

  it('SPF softfail via Authentication-Results', () => {
    const { authResults } = analyzeAuth(email({ raw: [AR('mx.recipient.test; spf=softfail (sender not permitted) smtp.mailfrom=a@example.org')] }));
    expect(authResults.spf).toMatchObject({ result: 'softfail', domain: 'example.org' });
  });

  it('falls back to top-most Received-SPF when no AR spf exists', () => {
    const { authResults } = analyzeAuth(email({
      raw: [
        { key: 'received-spf', value: 'SoftFail (mailfrom) identity=mailfrom; client-ip=203.0.113.9; helo=h.example.net; envelope-from=bounce@example.net; receiver=mx.recipient.test' },
        { key: 'received-spf', value: 'pass (spoofed lower header) envelope-from=bounce@example.net' },
      ],
    }));
    expect(authResults.spf).toMatchObject({ result: 'softfail', domain: 'example.net' });
    expect(authResults.spf.evidence.startsWith('Received-SPF: SoftFail')).toBe(true);
  });

  it('Received-SPF Google-style "domain of" comment yields the domain', () => {
    const { authResults } = analyzeAuth(email({
      raw: [{ key: 'received-spf', value: 'neutral (google.com: 203.0.113.9 is neither permitted nor denied by domain of bounce@example.net) client-ip=203.0.113.9;' }],
    }));
    expect(authResults.spf).toMatchObject({ result: 'neutral', domain: 'example.net' });
  });

  it('missing headers -> unknown everywhere, never pass, alignment from From/Return-Path only', () => {
    const { authResults, receivedHops } = analyzeAuth(email({ from: 'a@example.com', returnPath: 'b@sub.example.com' }));
    expect(authResults.spf).toMatchObject({ result: 'unknown', domain: null });
    expect(authResults.spf.evidence).toMatch(/^No header evidence/);
    expect(authResults.dkim).toEqual([]);
    expect(authResults.dmarc).toMatchObject({ result: 'unknown', policy: null });
    expect(authResults.alignment).toEqual({ returnPathAligned: true, dkimAligned: null, replyToAligned: null });
    expect(receivedHops).toEqual([]);
    expectEnumAndEvidence(authResults);
  });

  it('null / empty / malformed parsed input never throws', () => {
    for (const input of [null, undefined, {}, { headers: null }, { headers: { raw: null } }, { headers: { raw: [null, 5, { key: 1 }, { key: 'from' }] } }, 'string']) {
      const { authResults, receivedHops } = analyzeAuth(input);
      expect(authResults.spf.result).toBe('unknown');
      expect(authResults.dmarc.result).toBe('unknown');
      expect(authResults.alignment).toEqual({ returnPathAligned: null, dkimAligned: null, replyToAligned: null });
      expect(receivedHops).toEqual([]);
    }
  });

  it('AR "none" (no methods applied) -> unknown, not none and not pass', () => {
    const { authResults } = analyzeAuth(email({ raw: [AR('mx.recipient.test 1; none')] }));
    expect(authResults.spf.result).toBe('unknown');
    expect(authResults.dmarc.result).toBe('unknown');
    expect(authResults.spf.evidence).toContain('none');
  });

  describe('spoofed multiple Authentication-Results', () => {
    const raw = [
      AR('mx.recipient.test; spf=fail smtp.mailfrom=evil.example.net; dmarc=fail header.from=bank.example.com'),
      { key: 'received', value: 'from evil.example.net ([203.0.113.66]) by mx.recipient.test; Tue, 14 Apr 2026 10:00:05 +0000' },
      AR('mx.bank.example.com; spf=pass smtp.mailfrom=bank.example.com; dkim=pass header.d=bank.example.com header.s=s1; dmarc=pass (p=REJECT) header.from=bank.example.com'),
    ];

    it('uses only the top-most header; forged lower pass results are ignored', () => {
      const { authResults } = analyzeAuth(email({ from: 'it@bank.example.com', raw }));
      expect(authResults.spf.result).toBe('fail');
      expect(authResults.dmarc.result).toBe('fail');
      expect(authResults.dkim).toEqual([]);
      expect(authResults.spf.evidence).not.toContain('spf=pass');
      expect(authResults.disclaimer).toBe('Header-Observed (Unverified Independently)');
    });

    it('with trustedAuthservIds picks the top-most matching header', () => {
      const { authResults } = analyzeAuth(email({ from: 'it@bank.example.com', raw }), { trustedAuthservIds: ['MX.RECIPIENT.TEST'] });
      expect(authResults.spf.result).toBe('fail');
    });

    it('with trustedAuthservIds and no match -> unknown, never the forged pass', () => {
      const { authResults } = analyzeAuth(email({ from: 'it@bank.example.com', raw }), { trustedAuthservIds: ['mx.other.test'] });
      expect(authResults.spf.result).toBe('unknown');
      expect(authResults.spf.evidence).toMatch(/^No trusted header evidence: /);
      expect(authResults.dmarc.result).toBe('unknown');
      expect(authResults.dmarc.evidence).toMatch(/^No trusted header evidence: /);
      expect(authResults.dkim).toEqual([]);
    });
  });

  describe('trusted mode never falls back to Received-SPF (F6)', () => {
    const rspf = { key: 'received-spf', value: 'pass (forged) client-ip=203.0.113.9; envelope-from=bounce@example.net' };

    it('no matching trusted AR header -> spf unknown even with Received-SPF pass', () => {
      const { authResults } = analyzeAuth(email({ raw: [rspf, AR('mx.forged.test; spf=pass smtp.mailfrom=example.net')] }), { trustedAuthservIds: ['mx.recipient.test'] });
      expect(authResults.spf).toEqual({
        result: 'unknown',
        domain: null,
        evidence: 'No trusted header evidence: no Authentication-Results header from a trusted authserv-id',
      });
    });

    it('trusted AR header without spf= -> spf unknown, Received-SPF ignored', () => {
      const { authResults } = analyzeAuth(email({ raw: [AR('mx.recipient.test; dmarc=fail header.from=example.com'), rspf] }), { trustedAuthservIds: ['mx.recipient.test'] });
      expect(authResults.spf.result).toBe('unknown');
      expect(authResults.spf.evidence).toBe('No trusted header evidence: trusted Authentication-Results (mx.recipient.test) has no spf= result');
      expect(authResults.dmarc.result).toBe('fail');
    });

    it('trusted AR spf= still wins in trusted mode', () => {
      const { authResults } = analyzeAuth(email({ raw: [AR('mx.recipient.test; spf=softfail smtp.mailfrom=example.net'), rspf] }), { trustedAuthservIds: ['mx.recipient.test'] });
      expect(authResults.spf).toMatchObject({ result: 'softfail', domain: 'example.net' });
    });

    it('without trustedAuthservIds (manual upload) the Received-SPF fallback stays', () => {
      for (const options of [undefined, {}, { trustedAuthservIds: [] }]) {
        const { authResults } = analyzeAuth(email({ raw: [rspf] }), options);
        expect(authResults.spf).toMatchObject({ result: 'pass', domain: 'example.net' });
        expect(authResults.spf.evidence.startsWith('Received-SPF: ')).toBe(true);
        expect(authResults.disclaimer).toBe(AUTH_DISCLAIMER);
      }
    });
  });

  describe('DKIM', () => {
    it('merges AR results with DKIM-Signature d=/s=; unmatched signatures are unknown', () => {
      const { authResults } = analyzeAuth(email({
        from: 'news@example.com',
        raw: [
          AR('mx.recipient.test; dkim=pass header.d=esp.example.net; dkim=fail (bad signature) header.i=@example.com'),
          DKIM_SIG('esp.example.net', 'esp1'),
          DKIM_SIG('example.com', 'brand'),
          DKIM_SIG('third.example.org', 'k3'),
        ],
      }));
      expect(authResults.dkim).toEqual([
        { result: 'pass', domain: 'esp.example.net', selector: 'esp1', evidence: expect.stringContaining('dkim=pass') },
        { result: 'fail', domain: 'example.com', selector: 'brand', evidence: expect.stringContaining('dkim=fail') },
        { result: 'unknown', domain: 'third.example.org', selector: 'k3', evidence: expect.stringMatching(/^DKIM-Signature: /) },
      ]);
      // passing signature is from esp.example.net -> not aligned with example.com
      expect(authResults.alignment.dkimAligned).toBe(false);
    });

    it('DKIM-Signature alone is unknown (never pass) and gives no alignment claim', () => {
      const { authResults } = analyzeAuth(email({ from: 'a@example.com', raw: [DKIM_SIG('mail.example.com', 's')] }));
      expect(authResults.dkim).toEqual([{ result: 'unknown', domain: 'mail.example.com', selector: 's', evidence: expect.any(String) }]);
      expect(authResults.alignment.dkimAligned).toBeNull();
    });

    it('dkimAligned uses only passing signatures (F6)', () => {
      const run = (arValue, sigs = []) => analyzeAuth(email({ from: 'a@example.com', raw: [AR(arValue), ...sigs] })).authResults.alignment.dkimAligned;
      // failed signature with an aligned d= proves nothing -> null
      expect(run('mx.recipient.test; dkim=fail header.d=example.com', [DKIM_SIG('example.com', 's')])).toBeNull();
      // failed aligned + passing misaligned -> false
      expect(run('mx.recipient.test; dkim=fail header.d=example.com; dkim=pass header.d=esp.example.net')).toBe(false);
      // passing misaligned + passing aligned -> true
      expect(run('mx.recipient.test; dkim=pass header.d=esp.example.net; dkim=pass header.d=mail.example.com')).toBe(true);
      // unverified aligned signature + passing misaligned -> false (unverified d= ignored)
      expect(run('mx.recipient.test; dkim=pass header.d=esp.example.net', [DKIM_SIG('example.com', 's')])).toBe(false);
    });

    it('parseDkimSignature reads folded d= and s=', () => {
      expect(parseDkimSignature('v=1; d=Example.COM ; s= sel\r\n 2 ; b=x')).toEqual({ domain: 'example.com', selector: 'sel2' });
      expect(parseDkimSignature('garbage')).toEqual({ domain: null, selector: null });
    });
  });

  describe('alignment', () => {
    it('true / false / null cases incl. multi-part suffixes', () => {
      expect(domainsAligned('a.example.com', 'b.example.com')).toBe(true);
      expect(domainsAligned('example.com', 'example.net')).toBe(false);
      expect(domainsAligned('shop.example.co.uk', 'mail.example.co.uk')).toBe(true);
      expect(domainsAligned('example.co.uk', 'other.co.uk')).toBe(false);
      expect(domainsAligned('example.com', null)).toBeNull();
      expect(domainsAligned('', 'example.com')).toBeNull();
      expect(domainsAligned('not a domain', 'example.com')).toBeNull();
    });

    it('orgDomain', () => {
      expect(orgDomain('A.B.Example.COM.')).toBe('example.com');
      expect(orgDomain('x.y.example.com.au')).toBe('example.com.au');
      expect(orgDomain('user@mail.example.test')).toBe('example.test');
      expect(orgDomain('203.0.113.5')).toBe('203.0.113.5');
      expect(orgDomain('localhost')).toBeNull();
    });

    it('Reply-To aligned / misaligned; falls back to raw headers when parsed fields are null', () => {
      expect(analyzeAuth(email({ from: 'a@example.com', replyTo: 'b@help.example.com' })).authResults.alignment.replyToAligned).toBe(true);
      const { authResults } = analyzeAuth({
        from: null, returnPath: null, replyTo: null,
        headers: { raw: [
          { key: 'from', value: '"Bank" <alerts@bank.example.com>' },
          { key: 'return-path', value: '<bounce@bounces.example.net>' },
          { key: 'reply-to', value: 'Support <help@bank.example.com>' },
        ] },
      });
      expect(authResults.alignment).toEqual({ returnPathAligned: false, dkimAligned: null, replyToAligned: true });
    });
  });

  describe('classifyResult', () => {
    it('maps to the strict enum', () => {
      expect(classifyResult('spf', 'PASS')).toBe('pass');
      expect(classifyResult('spf', 'hardfail')).toBe('fail');
      expect(classifyResult('spf', 'permerror')).toBe('fail');
      expect(classifyResult('spf', 'temperror')).toBe('unknown');
      expect(classifyResult('spf', 'bestguesspass')).toBe('neutral');
      expect(classifyResult('dkim', 'policy')).toBe('fail');
      expect(classifyResult('dkim', 'permerror')).toBe('fail');
      expect(classifyResult('dmarc', 'permerror')).toBe('unknown');
      expect(classifyResult('dmarc', 'bestguesspass')).toBe('neutral');
      expect(classifyResult('dmarc', 'whatever')).toBe('unknown');
      expect(classifyResult('dmarc', undefined)).toBe('unknown');
    });
  });

  describe('Authentication-Results parsing details', () => {
    it('handles versions, spaces around "=", quoted reasons, and Microsoft action=', () => {
      const ar = parseAuthenticationResults('mx.recipient.test 1; spf = pass smtp.mailfrom=example.com; dkim/1=pass reason="good; sig" header.d=example.com; dmarc=fail action=oreject header.from=example.com');
      expect(ar.authservId).toBe('mx.recipient.test');
      expect(ar.methods.map((m) => [m.method, m.result])).toEqual([['spf', 'pass'], ['dkim', 'pass'], ['dmarc', 'fail']]);
      const { authResults } = analyzeAuth(email({ raw: [AR('mx.recipient.test; dmarc=fail action=oreject header.from=example.com')] }));
      expect(authResults.dmarc.policy).toBe('reject');
    });

    it('header without authserv-id still parses methods', () => {
      const ar = parseAuthenticationResults('spf=fail smtp.mailfrom=example.net');
      expect(ar.authservId).toBeNull();
      expect(ar.methods[0]).toMatchObject({ method: 'spf', result: 'fail' });
    });
  });

  it('garbage / oversized headers: no throw, bounded time, evidence truncated', () => {
    const big = 'A'.repeat(1_000_000);
    const raw = [
      AR(`${'('.repeat(100000)}spf=pass`),
      AR(`mx.recipient.test; spf=fail smtp.mailfrom=${'a'.repeat(200000)}.example.com`),
      AR(`mx.recipient.test; ${'dkim=pass header.d=example.com; '.repeat(20000)}`),
      AR(';'.repeat(200000)),
      AR(`x; ${'a.'.repeat(100000)}=pass`),
      { key: 'received-spf', value: big },
      { key: 'dkim-signature', value: `d=${'x'.repeat(300000)}; s=${'='.repeat(100000)}` },
      { key: 'from', value: `${'@'.repeat(100000)}${'<'.repeat(100000)}` },
      { key: 'return-path', value: big },
      { key: 'reply-to', value: `${'a'.repeat(100000)}@${'.'.repeat(100000)}` },
      { key: 'received', value: `${'from '.repeat(50000)}` },
      { key: 'received', value: '\u0000￿\uD800 binary \u0007 junk' },
      ...Array.from({ length: 5000 }, () => ({ key: 'authentication-results', value: 'z; spf=pass' })),
    ];
    const t0 = Date.now();
    const { authResults, receivedHops } = analyzeAuth({ from: { domain: big }, returnPath: { domain: 123 }, replyTo: 'nope', headers: { raw } });
    expect(Date.now() - t0).toBeLessThan(2000);
    // Top-most AR is the unclosed-comment one: "spf=pass" is swallowed by the comment -> no SPF claim from it.
    expect(authResults.spf.result).not.toBe('pass');
    expectEnumAndEvidence(authResults);
    expect(authResults.dkim.length).toBeLessThanOrEqual(70);
    expect(receivedHops.length).toBe(2);
    for (const h of receivedHops) expect(h.raw.length).toBeLessThanOrEqual(500);
  });
});
