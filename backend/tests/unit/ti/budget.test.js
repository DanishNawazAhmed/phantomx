import { describe, it, expect, afterEach } from 'vitest';
import { planLookups, prepareIndicator, hostSkipReason, isDocumentationIndicator, BUDGETS } from '../../../src/services/threat-intelligence/budget.js';
import { runThreatIntel } from '../../../src/services/threat-intelligence/index.js';
import { happy, mockFetch, calledProviders, setKeys, resetAll } from './helpers.js';

afterEach(resetAll);

const url = (value, confidence = 'medium') => ({ type: 'url', value, confidence, sourceLocation: 'body_html' });
const ip = (value, confidence = 'medium') => ({ type: 'ipv4', value, confidence, sourceLocation: 'received_hop' });
const sha = (c) => ({ type: 'sha256', value: c.repeat(64), confidence: 'high', sourceLocation: 'attachment' });

describe('ti/budget prepareIndicator and skips', () => {
  it('skips documentation, private and reserved targets', () => {
    expect(BUDGETS).toEqual({ virustotal: 4, urlhaus: 5, abuseipdb: 3 });
    for (const v of ['example.com', 'a.example.net', 'x.test', 'y.invalid', 'z.localhost', '192.0.2.4', '198.51.100.7', '203.0.113.9']) {
      expect(isDocumentationIndicator(v), v).toBe(true);
    }
    expect(isDocumentationIndicator('phx-lure.top')).toBe(false);
    expect(hostSkipReason('10.1.2.3')).toBe('private_or_reserved_ip');
    expect(hostSkipReason('intranet.local')).toBe('non_public_host');
    expect(hostSkipReason('phx-lure.top')).toBeNull();
  });

  it('validates each indicator type before any request', () => {
    expect(prepareIndicator('https://phx-lure.top/a?token=1&x=2', 'url')).toEqual({ ok: true, indicator: 'https://phx-lure.top/a?x=2', indicatorType: 'url', domainOnly: false });
    expect(prepareIndicator('https://phx-bank.top/reset-password?id=1', 'url')).toEqual({ ok: true, indicator: 'phx-bank.top', indicatorType: 'domain', domainOnly: true });
    expect(prepareIndicator('http://192.168.0.10/login', 'url')).toMatchObject({ ok: false, reason: 'private_or_reserved_ip' });
    expect(prepareIndicator('http://nas.local:8080/', 'url')).toMatchObject({ ok: false, reason: 'non_public_host' });
    expect(prepareIndicator('http://localhost:8080/', 'url')).toMatchObject({ ok: false });
    expect(prepareIndicator('https://example.com/x', 'url')).toMatchObject({ ok: false, reason: 'reserved_for_documentation' });
    expect(prepareIndicator('http://017.0.0.1/', 'url')).toMatchObject({ ok: false, reason: 'non_canonical_ip_host' });
    expect(prepareIndicator('8.8.8.8', 'ipv4')).toMatchObject({ ok: true, indicator: '8.8.8.8' });
    for (const bad of ['10.0.0.1', '127.0.0.1', '172.16.5.5', '169.254.1.1', '100.64.1.1', '224.0.0.1']) {
      expect(prepareIndicator(bad, 'ipv4'), bad).toMatchObject({ ok: false, reason: 'private_or_reserved_ip' });
    }
    expect(prepareIndicator('203.0.113.5', 'ipv4')).toMatchObject({ ok: false, reason: 'reserved_for_documentation' });
    expect(prepareIndicator('08.8.8.8', 'ipv4')).toMatchObject({ ok: false, reason: 'invalid_ipv4' });
    expect(prepareIndicator('PHX-Lure.TOP.', 'domain')).toMatchObject({ ok: true, indicator: 'phx-lure.top' });
    expect(prepareIndicator('A'.repeat(64), 'sha256')).toMatchObject({ ok: true, indicator: 'a'.repeat(64) });
    expect(prepareIndicator('abc', 'sha256')).toMatchObject({ ok: false, reason: 'invalid_sha256' });
    expect(prepareIndicator('x', 'email')).toMatchObject({ ok: false, reason: 'unsupported_indicator_type' });
    expect(prepareIndicator('', 'url')).toMatchObject({ ok: false, reason: 'invalid_indicator' });
  });
});

describe('ti/budget planLookups priority', () => {
  it('orders VirusTotal: sha256 → rule-flagged URL → high/medium URLs → sender domain', () => {
    const plan = planLookups({
      parsed: { from: { address: 'billing@phx-sender.top' }, attachments: [{ sha256: 'b'.repeat(64) }] },
      rules: [{ id: 'R-URL-001', category: 'url', evidence: { url: 'https://phx-flagged.top/pay' } }],
      iocs: [url('https://phx-medium.top/a'), url('https://phx-high.top/b', 'high'), url('https://phx-flagged.top/pay'), sha('a')]
    });
    expect(plan.virustotal.map((c) => `${c.indicatorType}:${c.indicator}`)).toEqual([
      `sha256:${'a'.repeat(64)}`,
      `sha256:${'b'.repeat(64)}`,
      'url:https://phx-flagged.top/pay',
      'url:https://phx-high.top/b',
      'url:https://phx-medium.top/a',
      'domain:phx-sender.top'
    ]);
    expect(plan.urlhaus.map((c) => c.indicator)).toEqual(['https://phx-flagged.top/pay', 'https://phx-high.top/b', 'https://phx-medium.top/a']);
  });

  it('flags URLs by host from url-category rule evidence', () => {
    const plan = planLookups({
      rules: [{ category: 'url', evidence: { hrefHost: 'phx-shady.top' } }, { category: 'content', evidence: { host: 'phx-ignored.top' } }],
      iocs: [url('https://phx-ignored.top/', 'high'), url('https://phx-shady.top/x', 'medium')]
    });
    expect(plan.urlhaus.map((c) => c.indicator)).toEqual(['https://phx-shady.top/x', 'https://phx-ignored.top/']);
  });

  it('records why candidates were skipped', () => {
    const plan = planLookups({
      parsed: { from: { address: 'someone@gmail.com' } },
      iocs: [
        url('https://phx-pixel.top/p.gif', 'low'),
        url('http://10.0.0.5/admin'),
        url('https://example.com/demo'),
        url('https://phx-bank.top/account/reset?token=abc'),
        ip('203.0.113.4'),
        ip('192.168.1.1'),
        ip('8.8.8.8')
      ]
    });
    expect(plan.skipped).toEqual(expect.arrayContaining([
      { indicator: 'https://phx-pixel.top/p.gif', reason: 'low_confidence' },
      { indicator: 'http://10.0.0.5/admin', reason: 'private_or_reserved_ip' },
      { indicator: 'https://example.com/demo', reason: 'reserved_for_documentation' },
      { indicator: 'phx-bank.top', reason: 'private_link_domain_only' },
      { indicator: 'gmail.com', reason: 'free_mail_sender' },
      { indicator: '203.0.113.4', reason: 'reserved_for_documentation' },
      { indicator: '192.168.1.1', reason: 'private_or_reserved_ip' }
    ]));
    expect(plan.virustotal).toEqual([{ indicator: 'phx-bank.top', indicatorType: 'domain' }]);
    expect(plan.urlhaus).toEqual([]);
    expect(plan.abuseipdb).toEqual([{ indicator: '8.8.8.8', indicatorType: 'ipv4' }]);
  });

  it('dedupes per provider and puts higher-confidence IPs first', () => {
    const plan = planLookups({
      iocs: [url('https://phx-a.top/x'), url('https://PHX-A.top/x'), ip('1.1.1.1', 'low'), ip('8.8.8.8', 'high'), ip('8.8.8.8')]
    });
    expect(plan.urlhaus).toHaveLength(1);
    expect(plan.abuseipdb.map((c) => c.indicator)).toEqual(['8.8.8.8', '1.1.1.1']);
  });

  it('never throws on junk input', () => {
    expect(() => planLookups()).not.toThrow();
    expect(() => planLookups({ iocs: [null, 1, { type: 'url' }], rules: 'x', parsed: { attachments: [null] } })).not.toThrow();
  });
});

describe('ti/budget limits in runThreatIntel', () => {
  const many = () => ({
    parsed: { from: { address: 'x@phx-sender.top' } },
    iocs: [
      ...Array.from({ length: 7 }, (_, i) => url(`https://phx-u${i}.top/p`)),
      ...['1.1.1.1', '8.8.8.8', '8.8.4.4', '9.9.9.9', '1.0.0.1'].map((v) => ip(v))
    ],
    consent: true
  });

  it('spends at most VT 4, URLhaus 5, AbuseIPDB 3 and reports the rest', async () => {
    setKeys();
    const fetchFn = mockFetch(happy);
    const { threatIntel, tiBudget } = await runThreatIntel(many());
    const calls = calledProviders(fetchFn);
    expect(calls.filter((p) => p === 'virustotal')).toHaveLength(4);
    expect(calls.filter((p) => p === 'urlhaus')).toHaveLength(5);
    expect(calls.filter((p) => p === 'abuseipdb')).toHaveLength(3);
    expect(calls).not.toContain('other');
    expect(tiBudget).toMatchObject({ virusTotalUsed: 4, urlhausUsed: 5, abuseIpdbUsed: 3 });
    expect(threatIntel).toHaveLength(12);

    const exhausted = (p) => tiBudget.skipped.filter((s) => s.reason === `budget_exhausted_${p}`).map((s) => s.indicator);
    // VT: 7 URLs + sender domain = 8 candidates → 4 skipped, including the sender domain (lowest priority).
    expect(exhausted('virustotal')).toEqual(['https://phx-u4.top/p', 'https://phx-u5.top/p', 'https://phx-u6.top/p', 'phx-sender.top']);
    expect(exhausted('urlhaus')).toEqual(['https://phx-u5.top/p', 'https://phx-u6.top/p']);
    expect(exhausted('abuseipdb')).toEqual(['9.9.9.9', '1.0.0.1']);
  });

  it('without keys returns unconfigured records up to the budget and makes no requests', async () => {
    setKeys(null);
    const fetchFn = mockFetch(happy);
    const { threatIntel, tiBudget } = await runThreatIntel(many());
    expect(fetchFn).not.toHaveBeenCalled();
    expect(threatIntel).toHaveLength(12);
    expect(threatIntel.every((r) => r.status === 'unconfigured' && r.verdict === 'unknown')).toBe(true);
    expect(tiBudget).toMatchObject({ virusTotalUsed: 0, urlhausUsed: 0, abuseIpdbUsed: 0 });
  });

  it('only configured providers are called', async () => {
    setKeys({ ABUSEIPDB_API_KEY: 'only-abuse' });
    const fetchFn = mockFetch(happy);
    const { threatIntel } = await runThreatIntel(many());
    expect(new Set(calledProviders(fetchFn))).toEqual(new Set(['abuseipdb']));
    expect(threatIntel.filter((r) => r.provider === 'abuseipdb' && r.status === 'ok')).toHaveLength(3);
    expect(threatIntel.filter((r) => r.provider === 'virustotal' && r.status === 'unconfigured')).toHaveLength(4);
    expect(threatIntel.filter((r) => r.provider === 'urlhaus' && r.status === 'unconfigured')).toHaveLength(5);
  });
});
