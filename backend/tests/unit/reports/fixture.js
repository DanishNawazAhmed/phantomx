/** A phishing-like investigation as a lean object (incl. iocs), shared by the report and assistant tests. */
export function phishingInvestigation(overrides = {}) {
  return {
    _id: '65a000000000000000000001',
    incidentId: 'PHX-20261216-AB12CD',
    source: 'upload',
    status: 'completed',
    externalLookupConsent: true,
    parseStatus: 'complete',
    parseWarnings: [],
    createdAt: new Date('2026-12-16T09:00:00Z'),
    email: {
      subject: 'Urgent: verify your account at https://paypa1-secure.test/login',
      messageId: '<abc@paypa1-secure.test>',
      date: new Date('2026-12-16T08:55:00Z'),
      from: { name: 'PayPal Support', address: 'support@paypa1-secure.test', domain: 'paypa1-secure.test' },
      to: [{ name: 'Riley Analyst', address: 'riley@corp.example' }],
      replyTo: { address: 'collect@evil-mail.test', domain: 'evil-mail.test' },
      returnPath: { address: 'bounce@evil-mail.test', domain: 'evil-mail.test' },
      textBody: 'Dear Riley Analyst, your account is locked. Login at https://paypa1-secure.test/login?email=riley@corp.example&token=s3cr3t within 24 hours.',
      htmlBody: '<p>RAW HTML MUST NOT APPEAR</p>',
      urls: [{ href: 'https://paypa1-secure.test/login?email=riley@corp.example&token=s3cr3t', displayText: 'paypal.com', domain: 'paypa1-secure.test', mismatch: true, source: 'html' }],
      attachments: [{ filename: 'invoice.html', contentType: 'text/html', size: 2048, sha256: 'a'.repeat(64) }],
      sizeBytes: 4096
    },
    headers: { raw: [], receivedHops: [{ index: 0, from: 'mx.evil-mail.test', by: 'mx.corp.example', ip: '203.0.113.7' }] },
    authResults: {
      spf: { result: 'fail', domain: 'evil-mail.test', evidence: 'spf=fail smtp.mailfrom=evil-mail.test' },
      dkim: [{ result: 'none', domain: null, selector: null, evidence: 'No DKIM signature' }],
      dmarc: { result: 'fail', policy: 'reject', evidence: 'dmarc=fail header.from=paypa1-secure.test' },
      alignment: { returnPathAligned: false, dkimAligned: false, replyToAligned: false },
      disclaimer: 'Header-Observed (Unverified Independently)'
    },
    detections: [
      { ruleId: 'R-URL-006', name: 'Credential harvesting link', category: 'url', severity: 'high', weight: 12, evidence: { url: 'https://paypa1-secure.test/login', domain: 'paypa1-secure.test' }, description: 'Link to a login page' },
      { ruleId: 'R-IMP-001', name: 'Brand impersonation', category: 'impersonation', severity: 'high', weight: 10, evidence: { brand: 'PayPal', fromDomain: 'paypa1-secure.test' }, description: 'Display name brand vs domain' },
      { ruleId: 'R-SE-001', name: 'Urgency', category: 'socialEngineering', severity: 'medium', weight: 5, evidence: { phrase: 'within 24 hours' }, description: 'Urgency' }
    ],
    threatIntel: [
      { provider: 'urlhaus', indicator: 'https://paypa1-secure.test/login', indicatorType: 'url', status: 'ok', verdict: 'malicious', stats: {}, cached: false },
      { provider: 'virustotal', indicator: '203.0.113.7', indicatorType: 'ip', status: 'rate_limited', verdict: 'unknown', stats: {}, cached: false },
      { provider: 'abuseipdb', indicator: '203.0.113.7', indicatorType: 'ip', status: 'unconfigured', verdict: 'unknown', stats: {}, cached: false }
    ],
    tiBudget: { virusTotalUsed: 1, urlhausUsed: 1, abuseIpdbUsed: 0, skipped: [{ indicator: 'evil-mail.test', reason: 'budget' }] },
    mitreMappings: [
      { techniqueId: 'T1566.002', name: 'Spearphishing Link', tactic: 'Initial Access', confidence: 'high', supportingEvidence: ['R-URL-006'], explanation: 'Credential link' },
      { techniqueId: 'T1656', name: 'Impersonation', tactic: 'Defense Evasion', confidence: 'medium', supportingEvidence: ['R-IMP-001'], explanation: 'Brand impersonation' }
    ],
    riskScore: 78,
    riskLevel: 'high',
    scoreBreakdown: [
      { factorId: 'R-URL-006', category: 'url', source: 'rule', label: 'Credential harvesting link', pointsRaw: 12, pointsApplied: 12, capApplied: false, justification: 'Matched https://paypa1-secure.test/login' }
    ],
    aiAnalysis: {
      status: 'completed',
      model: 'gemini-test',
      result: {
        summary: 'Likely credential phishing impersonating PayPal via https://paypa1-secure.test/login.',
        likelyObjective: 'credential theft',
        phishingIndicators: ['Lookalike domain paypa1-secure.test'],
        recommendedContainmentActions: ['Block paypa1-secure.test'],
        recommendedInvestigationSteps: [],
        evidenceVsHypothesisNotes: []
      },
      unverifiedIocsDropped: [],
      confidenceModifier: 3
    },
    iocs: [
      { value: 'https://paypa1-secure.test/login?email=riley@corp.example&token=s3cr3t', type: 'url', sourceLocation: 'body_html', reputationStatus: 'malicious', confidence: 'high' },
      { value: 'paypa1-secure.test', defangedValue: 'paypa1-secure[.]test', type: 'domain', sourceLocation: 'from', reputationStatus: 'not_checked', confidence: 'medium' },
      { value: '203.0.113.7', type: 'ipv4', sourceLocation: 'received_hop', reputationStatus: 'unknown', confidence: 'low' },
      { value: 'collect@evil-mail.test', type: 'email', sourceLocation: 'reply_to', reputationStatus: 'not_checked', confidence: 'medium' },
      { value: 'a'.repeat(64), type: 'sha256', sourceLocation: 'attachment', reputationStatus: 'not_checked', confidence: 'high' }
    ],
    ...overrides
  };
}

/** Raw (clickable) forms that must never appear in a report. */
export const RAW_INDICATORS = [/https?:\/\//i, /paypa1-secure\.test/, /evil-mail\.test/, /203\.0\.113\.7/, /@corp\.example/, /collect@/];
