import { describe, it, expect } from 'vitest';
import { buildReport, defangText, AUTH_DISCLAIMER } from '../../../src/services/reports/buildReport.js';
import { phishingInvestigation, RAW_INDICATORS } from './fixture.js';

const AT = new Date('2026-12-16T10:00:00Z');
const build = (overrides) => buildReport({ investigation: phishingInvestigation(overrides), generatedAt: AT });

describe('buildReport', () => {
  it('has every ReportBody field from the Phase 5 contract', () => {
    const r = build();
    for (const key of ['incidentId', 'generatedAt', 'emailMetadata', 'classification', 'riskScore', 'riskLevel', 'scoreBreakdown',
      'authenticationTable', 'detectionFindings', 'iocs', 'threatIntelSummary', 'mitreMappings', 'businessImpact',
      'containmentSteps', 'remediationSteps', 'confirmedEvidence', 'suspectedActivity', 'unavailableData', 'disclaimers']) {
      expect(r, key).toHaveProperty(key);
    }
    expect(r.incidentId).toBe('PHX-20261216-AB12CD');
    expect(r.generatedAt).toBe(AT.toISOString());
    expect(r.riskScore).toBe(78);
    expect(r.riskLevel).toBe('high');
    for (const k of ['containmentSteps', 'remediationSteps', 'confirmedEvidence', 'suspectedActivity', 'unavailableData', 'disclaimers']) {
      expect(Array.isArray(r[k])).toBe(true);
      for (const s of r[k]) expect(typeof s).toBe('string');
    }
  });

  it('is deterministic for the same input', () => {
    expect(JSON.stringify(build())).toBe(JSON.stringify(build()));
  });

  it('never contains a raw (clickable) indicator or the raw HTML body', () => {
    const json = JSON.stringify(build());
    for (const rx of RAW_INDICATORS) expect(json, String(rx)).not.toMatch(rx);
    expect(json).not.toContain('RAW HTML MUST NOT APPEAR');
    expect(json).not.toContain('<p>');
  });

  it('exports IOCs defanged only', () => {
    const r = build();
    const byType = Object.fromEntries(r.iocs.map((i) => [i.type, i.value]));
    expect(byType.url).toBe('hxxps://paypa1-secure[.]test/login?email=riley[@]corp[.]example&token=s3cr3t');
    expect(byType.domain).toBe('paypa1-secure[.]test');
    expect(byType.ipv4).toBe('203[.]0[.]113[.]5'.replace('5', '7'));
    expect(byType.email).toBe('collect[@]evil-mail[.]test');
    expect(byType.sha256).toBe('a'.repeat(64));
    for (const i of r.iocs) expect(i).not.toHaveProperty('defangedValue');
  });

  it('defangs threat-intel indicators and keeps a plain-text body excerpt of at most 1000 chars', () => {
    const r = build({ email: { ...phishingInvestigation().email, textBody: `start https://x.test/a ${'word '.repeat(600)}` } });
    expect(r.threatIntelSummary.records[0].indicator).toBe('hxxps://paypa1-secure[.]test/login');
    expect(r.threatIntelSummary.records[1].indicator).toBe('203[.]0[.]113[.]7');
    expect(r.emailMetadata.textBodyExcerpt.length).toBeLessThanOrEqual(1001);
    expect(r.emailMetadata.textBodyExcerpt).toContain('hxxps://x[.]test/a');
  });

  it('puts detections, ok TI hits and header facts in confirmedEvidence (header facts labelled)', () => {
    const r = build();
    const text = r.confirmedEvidence.join('\n');
    expect(text).toContain('R-URL-006');
    expect(text).toContain('urlhaus reported url hxxps://paypa1-secure[.]test/login as malicious');
    expect(text).toMatch(/SPF result "fail".*Header-Observed \(Unverified Independently\)/);
    expect(text).not.toContain('virustotal'); // rate_limited is not evidence
  });

  it('labels AI output and MITRE mappings as suspected, not confirmed', () => {
    const r = build();
    const suspected = r.suspectedActivity.join('\n');
    expect(suspected).toMatch(/AI hypothesis \(Gemini, not verified\)/);
    expect(suspected).toContain('T1566.002');
    expect(suspected).toMatch(/high confidence/);
    expect(r.confirmedEvidence.join('\n')).not.toMatch(/Gemini|T1566/);
    expect(r.aiSummary.label).toMatch(/Hypothesis, not verified/);
  });

  it('lists unavailable, unconfigured and rate-limited lookups, skipped indicators and parse warnings', () => {
    const r = build({ parseWarnings: ['Broken MIME boundary'], parseStatus: 'partial', aiAnalysis: { status: 'unavailable', reason: 'timeout' } });
    const text = r.unavailableData.join('\n');
    expect(text).toMatch(/virustotal: 1 lookup\(s\) returned "rate_limited"/);
    expect(text).toMatch(/abuseipdb: 1 lookup\(s\) returned "unconfigured"/);
    expect(text).toMatch(/1 indicator\(s\) were not looked up/);
    expect(text).toContain('Parser warning: Broken MIME boundary');
    expect(text).toMatch(/Gemini contextual analysis is unavailable: the request timed out/);
    expect(r.aiSummary).toBeNull();
  });

  it('reports skipped_no_consent when the user did not consent', () => {
    const r = build({ externalLookupConsent: false, threatIntel: [], aiAnalysis: { status: 'skipped_no_consent', reason: 'no_consent' } });
    const text = r.unavailableData.join('\n');
    expect(text).toMatch(/did not consent to external lookups/);
    expect(text).toMatch(/did not consent to external processing/);
    expect(r.threatIntelSummary.externalLookupConsent).toBe(false);
  });

  it('classification combines the risk level with the analyst label', () => {
    expect(build().classification).toMatchObject({ riskLevel: 'high', analystLabel: null });
    const r = build({ feedback: { label: 'confirmed_phishing', notes: 'Seen https://a.test', labeledAt: AT } });
    expect(r.classification.analystLabel).toBe('confirmed_phishing');
    expect(r.classification.analystLabelText).toMatch(/Confirmed phishing/);
    expect(r.classification.analystNotes).toBe('Seen hxxps://a[.]test');
  });

  it('chooses containment templates from findings and never claims an action was executed', () => {
    const r = build();
    const steps = [...r.containmentSteps, ...r.remediationSteps];
    expect(steps.every((s) => s.startsWith('Recommended:'))).toBe(true);
    expect(r.containmentSteps.join('\n')).toMatch(/reset their passwords/); // credential theme (R-URL-006)
    expect(r.businessImpact).toMatch(/Credential theft/);
    expect(r.businessImpact).toMatch(/Reputational harm/); // impersonation
    expect(r.disclaimers.join('\n')).toMatch(/has not executed any containment/);
    expect(r.disclaimers.join('\n')).toContain(AUTH_DISCLAIMER);
    expect(JSON.stringify(r)).not.toMatch(/\b(we|PhantomX) (blocked|quarantined|deleted)\b/i);
  });

  it('a low-risk email with no findings gets no containment and no invented threats', () => {
    const r = buildReport({
      investigation: { incidentId: 'PHX-20261216-LOW001', riskScore: 0, riskLevel: 'low', externalLookupConsent: false, detections: [], email: { subject: 'Lunch' } },
      generatedAt: AT
    });
    expect(r.containmentSteps).toHaveLength(1);
    expect(r.containmentSteps[0]).toMatch(/No containment needed/);
    expect(r.businessImpact).not.toMatch(/Credential theft|Malware|Financial loss/);
    expect(r.confirmedEvidence).toEqual([]);
    expect(r.iocs).toEqual([]);
  });

  it('strips control and bidi characters', () => {
    const r = build({ email: { ...phishingInvestigation().email, subject: 'Pay‮gnp.exe\u0007 now' } });
    expect(r.emailMetadata.subject).toBe('Paygnp.exe now');
  });

  it('throws without an investigation', () => {
    expect(() => buildReport({})).toThrow(TypeError);
  });

  it('defangText handles URLs, emails and IPs and is idempotent on defanged text', () => {
    const once = defangText('see http://a.test/x, mail b@c.test from 198.51.100.4');
    expect(once).toBe('see hxxp://a[.]test/x, mail b[@]c[.]test from 198[.]51[.]100[.]4');
    expect(defangText(once)).toBe(once);
  });

  it('defangs subdomains of known domains, idempotently, without touching lookalikes', async () => {
    const { knownDomainsRegex } = await import('../../../src/services/reports/buildReport.js');
    const rx = knownDomainsRegex({ iocs: [{ type: 'domain', value: 'evil.test' }] });
    const once = defangText('seen sub.evil.test and a.b.evil.test, not notevil.test or evil.testing', rx);
    expect(once).not.toMatch(/sub\.evil\.test|a\.b\.evil\.test/);
    expect(once).toContain('notevil.test');
    expect(once).toContain('evil.testing');
    expect(defangText(once, rx)).toBe(once);
  });
});
