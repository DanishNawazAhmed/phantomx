import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { triageRaw, skippedFields, GMAIL_AUTHSERV_IDS } from '../../../src/services/mailbox/triage.js';
import { eml, PHISH } from '../../helpers/mailboxFakes.js';

describe('Stage-1 triage', () => {
  it('returns header facts, a local score and detections, without any body or raw content', async () => {
    const row = await triageRaw(PHISH(), { maxBytes: 1024 * 1024 });
    expect(row.skippedReason).toBeNull();
    expect(row.sender.address).toBe('alerts@paypa1-secure.example.com');
    expect(row.subject).toContain('URGENT');
    expect(typeof row.localRiskScore).toBe('number');
    expect(row.localRiskScore).toBeGreaterThan(0);
    expect(['low', 'medium', 'high', 'critical']).toContain(row.localRiskLevel);
    expect(row.localDetections.length).toBeGreaterThan(0);
    for (const d of row.localDetections) expect(Object.keys(d).sort()).toEqual(['name', 'ruleId', 'severity']);
    expect(row.authSummary).toEqual({ spf: expect.any(String), dkim: expect.any(String), dmarc: expect.any(String) });
    const json = JSON.stringify(row);
    expect(json).not.toContain('Verify your password');
    expect(json).not.toContain('198.51.100.7');
  });

  it('a plain message scores lower than the phishing one', async () => {
    const plain = await triageRaw(eml(), { maxBytes: 1024 * 1024 });
    const phish = await triageRaw(PHISH(), { maxBytes: 1024 * 1024 });
    expect(plain.localRiskScore).toBeLessThan(phish.localRiskScore);
  });

  it('marks oversized messages too_large with no score and no detections', async () => {
    const row = await triageRaw(Buffer.alloc(2048, 0x41), { maxBytes: 1024 });
    expect(row).toEqual(skippedFields('too_large'));
    expect(row.localRiskScore).toBeNull();
    expect(row.localDetections).toEqual([]);
  });

  it('marks unparseable input parse_failed', async () => {
    const row = await triageRaw(Buffer.from([0, 1, 2, 3, 0, 0, 0, 255, 254, 0]), { maxBytes: 1024 });
    expect(row.skippedReason).toBe('parse_failed');
    expect(row.localRiskScore).toBeNull();
  });

  it('only trusts Gmail Authentication-Results when told to', async () => {
    const raw = eml({
      extraHeaders: ['Authentication-Results: mx.google.com; spf=pass smtp.mailfrom=example.org; dkim=pass header.d=example.org; dmarc=pass header.from=example.org']
    });
    const trusted = await triageRaw(raw, { maxBytes: 1024 * 1024, trustedAuthservIds: [...GMAIL_AUTHSERV_IDS] });
    expect(trusted.authSummary.spf).toBe('pass');
    expect(trusted.authSummary.dmarc).toBe('pass');
  });

  describe('IMAP Authentication-Results trust (review L5, T23)', () => {
    const AR_PASS = (authserv) => `Authentication-Results: ${authserv}; spf=pass smtp.mailfrom=example.org; dkim=pass header.d=example.org; dmarc=pass header.from=example.org`;

    it('a forged spf=pass AR from a foreign authserv-id → unknown', async () => {
      const raw = eml({ extraHeaders: [AR_PASS('mx.attacker-forged.example.net'), 'Received-SPF: pass (forged) client-ip=192.0.2.1'] });
      const row = await triageRaw(raw, { maxBytes: 1 << 20, imapHost: 'imap.mailhost.example.com' });
      expect(row.authSummary).toEqual({ spf: 'unknown', dkim: expect.not.stringMatching(/^pass$/), dmarc: 'unknown' });
    });

    it('trusts the top-most AR when its authserv-id is in the IMAP host registrable domain', async () => {
      const raw = eml({ extraHeaders: [AR_PASS('mx2.mailhost.example.com')] });
      const row = await triageRaw(raw, { maxBytes: 1 << 20, imapHost: 'imap.mailhost.example.com' });
      expect(row.authSummary.spf).toBe('pass');
      expect(row.authSummary.dmarc).toBe('pass');
    });

    it('a matching AR below a foreign top-most one is not used (attacker header on top is not possible, but a foreign top one is)', async () => {
      const raw = eml({ extraHeaders: [AR_PASS('relay.other.example.net'), AR_PASS('mx.mailhost.example.com')] });
      const row = await triageRaw(raw, { maxBytes: 1 << 20, imapHost: 'imap.mailhost.example.com' });
      expect(row.authSummary.spf).toBe('unknown');
    });

    it('imap.gmail.com accepts mx.google.com; an IP-literal host or no host trusts nothing', async () => {
      const raw = eml({ extraHeaders: [AR_PASS('mx.google.com')] });
      expect((await triageRaw(raw, { maxBytes: 1 << 20, imapHost: 'imap.gmail.com' })).authSummary.spf).toBe('pass');
      const ipRaw = eml({ extraHeaders: [AR_PASS('93.184.216.34')] });
      expect((await triageRaw(ipRaw, { maxBytes: 1 << 20, imapHost: '93.184.216.34' })).authSummary.spf).toBe('unknown');
      expect((await triageRaw(raw, { maxBytes: 1 << 20, imapHost: null })).authSummary.spf).toBe('unknown');
    });
  });

  it('never imports threat intelligence, Gemini or fetch', () => {
    const src = readFileSync(new URL('../../../src/services/mailbox/triage.js', import.meta.url), 'utf8').replace(/\/\/.*$/gm, '');
    expect(src).not.toMatch(/threat-intelligence|\/ai\/|gemini|fetch\(|runInvestigation/i);
  });
});
