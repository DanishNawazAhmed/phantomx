/**
 * Module J: SOC incident report (architecture-and-contracts.md §3.5, SPEC Module J).
 *
 *   buildReport({ investigation, generatedAt }) -> ReportBody   (pure; no DB, no network)
 *
 * `investigation` is a plain object (lean / toJSON) that includes its `iocs` array.
 * Every IOC, URL, email address, IP and suspicious domain in the output is defanged.
 *
 * The report is built only from persisted evidence. It never adds indicators, never claims an
 * action was taken, and separates:
 *   confirmedEvidence  facts observed in the email or returned by a provider with status ok
 *   suspectedActivity  inferences: classification, MITRE mappings, AI hypotheses
 *   unavailableData    lookups or analyses that did not run or did not answer
 * Business impact and the containment / remediation steps are deterministic templates chosen
 * from the findings. Gemini suggestions, when present, are listed separately and labelled.
 */

import { defang } from '../ioc/defang.js';

export const AUTH_DISCLAIMER = 'Header-Observed (Unverified Independently)';
export const REPORT_VERSION = 1;

const LIST_MAX = 200;
// Control characters (not \n / \t), zero-width, bidi overrides/isolates, BOM, tag characters.
const INVISIBLE = /[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F-\u009F­͏؜᠎​-‏‪-‮⁠-⁤⁦-⁩﻿\u{E0000}-\u{E007F}]/gu;
const TEXT_MAX = 1000;

const str = (v, max = TEXT_MAX) => {
  if (v === null || v === undefined) return '';
  const s = (typeof v === 'string' ? v : String(v)).slice(0, max * 2 + 64).replace(INVISIBLE, '');
  return s.length > max ? `${s.slice(0, max)}…` : s;
};

const URL_RE = /\b(?:https?|ftp):\/\/[^\s<>"'\x60]{1,2048}/gi;
const EMAIL_RE = /[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9-]{1,63}(?:\.[A-Za-z0-9-]{1,63}){1,10}/g;
const IPV4_RE = /\b\d{1,3}(?:\.\d{1,3}){3}\b/g;
const DOMAIN_KEY = /domain|host/i;
const TI_TYPE = { ip: 'ipv4', ipv4: 'ipv4', url: 'url', domain: 'domain', email: 'email', hash: 'sha256', sha256: 'sha256', file: 'sha256' };

// Bare domains in free text ("smtp.mailfrom=evil.test") cannot be told apart from file names or
// words in general, so the report defangs the domains this investigation itself knows about.
// Set by buildReport() for the duration of one synchronous call.
let knownDomainsRx = null;

function domainOf(value) {
  const v = String(value ?? '').trim().toLowerCase();
  if (v.includes('://')) {
    try { return new URL(v).hostname; } catch { return null; }
  }
  if (v.includes('@')) return v.slice(v.lastIndexOf('@') + 1);
  return v;
}

/** Regex of the investigation's own domains (IOCs, sender, auth, TI), longest first. */
export function knownDomainsRegex(inv) {
  const set = new Set();
  const add = (v) => {
    const d = domainOf(v)?.replace(/\.$/, '');
    if (d && /^[a-z0-9-]+(?:\.[a-z0-9-]+)+$/.test(d) && !/^\d+(?:\.\d+){3}$/.test(d) && d.length <= 253) set.add(d);
  };
  const e = inv?.email ?? {};
  for (const a of [e.from, e.replyTo, e.returnPath]) { add(a?.domain); add(a?.address); }
  for (const u of e.urls ?? []) { add(u?.domain); add(u?.href); }
  for (const i of inv?.iocs ?? []) if (['url', 'domain', 'email'].includes(i?.type)) add(i.value);
  const ar = inv?.authResults ?? {};
  add(ar.spf?.domain);
  for (const d of ar.dkim ?? []) add(d?.domain);
  for (const r of inv?.threatIntel ?? []) if (['url', 'domain', 'email'].includes(String(r?.indicatorType).toLowerCase())) add(r.indicator);
  for (const s of inv?.tiBudget?.skipped ?? []) add(s?.indicator);
  const list = [...set].sort((a, b) => b.length - a.length).slice(0, 500);
  if (!list.length) return null;
  const alt = list.map((d) => d.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')).join('|');
  // Leading labels are included so subdomains (sub.evil.test) are defanged too.
  return new RegExp(`(?<![A-Za-z0-9.-])(?:[A-Za-z0-9-]{1,63}\\.){0,10}(?:${alt})(?![A-Za-z0-9-]|\\.[A-Za-z0-9])`, 'gi');
}

/** Defangs URLs, email addresses, IPv4 addresses and the investigation's known domains inside free text. */
export function defangText(value, domainsRx = knownDomainsRx) {
  if (value === null || value === undefined) return value;
  let out = String(value)
    .replace(URL_RE, (u) => defang(u, 'url'))
    .replace(EMAIL_RE, (e) => defang(e, 'email'))
    .replace(IPV4_RE, (ip) => defang(ip, 'ipv4'));
  if (domainsRx) out = out.replace(domainsRx, (d) => defang(d, 'domain'));
  return out;
}

const dDomain = (d) => (d ? defang(String(d), 'domain') : d ?? null);
const dEmail = (e) => (e ? defang(String(e), 'email') : e ?? null);

/** Short, readable evidence text from a rule's evidence (string or object). */
export function evidenceText(evidence, max = 300) {
  if (evidence === null || evidence === undefined) return '';
  if (typeof evidence === 'string') return str(defangText(evidence), max);
  if (typeof evidence !== 'object') return str(evidence, max);
  const parts = [];
  for (const [k, v] of Object.entries(evidence)) {
    if (v === null || v === undefined || v === '') continue;
    const one = (x) => {
      if (typeof x === 'object') return defangText(JSON.stringify(x));
      const t = defangText(String(x));
      return DOMAIN_KEY.test(k) && !t.includes('://') && !t.includes('[.]') ? defang(t, 'domain') : t;
    };
    const val = Array.isArray(v) ? v.slice(0, 5).map(one).join(', ') : one(v);
    parts.push(`${k}: ${val}`);
  }
  return str(parts.join('; '), max);
}

const VERDICT_TEXT = {
  critical: 'Critical risk: strong phishing indicators',
  high: 'High risk: likely phishing',
  moderate: 'Moderate risk: suspicious, needs review',
  low: 'Low risk: no strong phishing indicators found'
};

const LABEL_TEXT = {
  confirmed_phishing: 'Confirmed phishing (analyst)',
  false_positive: 'False positive (analyst)',
  legitimate: 'Legitimate (analyst)',
  needs_investigation: 'Needs investigation (analyst)'
};

function addressText(a) {
  if (!a) return null;
  const addr = a.address ? dEmail(a.address) : null;
  if (!addr && !a.name) return null;
  return a.name ? `${defangText(str(a.name, 200))} <${addr ?? ''}>` : addr;
}

/** Plain-text body excerpt (never the HTML body), defanged, at most 1000 characters. */
function bodyExcerpt(text) {
  if (!text) return null;
  const s = String(text).slice(0, 4000).replace(/\s+/g, ' ').trim();
  return str(defangText(s), 1000);
}

function emailMetadata(inv) {
  const e = inv.email ?? {};
  return {
    subject: e.subject ? defangText(str(e.subject, 500)) : null,
    from: addressText(e.from),
    fromDomain: dDomain(e.from?.domain),
    to: (e.to ?? []).slice(0, 50).map(addressText).filter(Boolean),
    replyTo: addressText(e.replyTo),
    returnPath: dEmail(e.returnPath?.address),
    date: e.date ?? null,
    messageId: e.messageId ? defangText(str(e.messageId, 300)) : null,
    sizeBytes: e.sizeBytes ?? null,
    urlCount: (e.urls ?? []).length,
    attachments: (e.attachments ?? []).slice(0, 50).map((a) => ({ filename: a.filename ? defangText(str(a.filename, 255)) : null, contentType: a.contentType ? str(a.contentType, 100) : null, size: a.size ?? null, sha256: a.sha256 ?? null })),
    textBodyExcerpt: bodyExcerpt(e.textBody),
    source: inv.source ?? null
  };
}

function authenticationTable(auth) {
  const a = auth ?? {};
  const rows = [];
  rows.push({ check: 'SPF', result: a.spf?.result ?? 'unknown', domain: dDomain(a.spf?.domain), evidence: str(defangText(a.spf?.evidence ?? 'No header evidence'), 300) });
  const dkim = a.dkim ?? [];
  if (!dkim.length) rows.push({ check: 'DKIM', result: 'unknown', domain: null, evidence: 'No header evidence' });
  for (const d of dkim.slice(0, 10)) {
    rows.push({ check: d.selector ? `DKIM (s=${str(d.selector, 60)})` : 'DKIM', result: d.result ?? 'unknown', domain: dDomain(d.domain), evidence: str(defangText(d.evidence), 300) });
  }
  rows.push({ check: 'DMARC', result: a.dmarc?.result ?? 'unknown', domain: null, policy: a.dmarc?.policy ?? null, evidence: str(defangText(a.dmarc?.evidence ?? 'No header evidence'), 300) });
  const al = a.alignment ?? {};
  const alignText = (v) => (v === true ? 'aligned' : v === false ? 'not aligned' : 'unknown');
  rows.push({ check: 'Return-Path alignment', result: alignText(al.returnPathAligned), domain: null, evidence: 'From domain vs Return-Path domain' });
  rows.push({ check: 'DKIM alignment', result: alignText(al.dkimAligned), domain: null, evidence: 'From domain vs DKIM d= domain' });
  rows.push({ check: 'Reply-To alignment', result: alignText(al.replyToAligned), domain: null, evidence: 'From domain vs Reply-To domain' });
  return { disclaimer: a.disclaimer || AUTH_DISCLAIMER, rows };
}

function detectionFindings(detections) {
  return (detections ?? []).slice(0, LIST_MAX).map((d) => ({
    ruleId: d.ruleId,
    name: d.name,
    category: d.category,
    severity: d.severity,
    weight: d.weight,
    description: str(defangText(d.description), 500),
    evidence: evidenceText(d.evidence)
  }));
}

function iocRows(iocs) {
  return (iocs ?? []).slice(0, 500).map((i) => ({
    // Only the defanged form is exported (architecture T15); the raw value stays in the IOC list.
    value: defangText(i.defangedValue || defang(String(i.value ?? ''), i.type)),
    type: i.type,
    sourceLocation: i.sourceLocation ? defangText(i.sourceLocation) : null,
    reputationStatus: i.reputationStatus ?? 'not_checked',
    confidence: i.confidence ?? null
  }));
}

function defangIndicator(r) {
  const type = TI_TYPE[String(r.indicatorType ?? '').toLowerCase()];
  return type ? defangText(defang(String(r.indicator ?? ''), type)) : defangText(r.indicator ?? '');
}

function threatIntelSummary(inv) {
  const records = (inv.threatIntel ?? []).slice(0, LIST_MAX).map((r) => ({
    provider: r.provider,
    indicator: defangIndicator(r),
    indicatorType: r.indicatorType,
    status: r.status,
    verdict: r.verdict,
    // Cache hit: the stored time may be another user's lookup (shared cache), so use this investigation's time (P6-1).
    checkedAt: r.cached === true ? inv.createdAt ?? null : r.checkedAt ?? null,
    stats: r.stats ?? {}
  }));
  const verdicts = { malicious: 0, suspicious: 0, clean: 0, unknown: 0 };
  for (const r of records) {
    const v = r.status === 'ok' || r.status === 'not_found' ? r.verdict : 'unknown';
    verdicts[v in verdicts ? v : 'unknown'] += 1;
  }
  const b = inv.tiBudget ?? {};
  return {
    externalLookupConsent: inv.externalLookupConsent === true,
    performed: inv.externalLookupConsent === true && records.length > 0,
    verdictCounts: verdicts,
    budget: {
      virusTotalUsed: b.virusTotalUsed ?? 0,
      urlhausUsed: b.urlhausUsed ?? 0,
      abuseIpdbUsed: b.abuseIpdbUsed ?? 0,
      skipped: (b.skipped ?? []).slice(0, 50).map((s) => ({ indicator: defangText(s.indicator), reason: s.reason }))
    },
    records
  };
}

function mitreRows(mappings) {
  return (mappings ?? []).slice(0, 20).map((m) => ({
    techniqueId: m.techniqueId,
    name: m.name,
    tactic: m.tactic,
    confidence: m.confidence,
    supportingEvidence: (m.supportingEvidence ?? []).slice(0, 10).map((s) => str(defangText(s), 300)),
    explanation: str(defangText(m.explanation), 600)
  }));
}

/** Which kinds of threat the findings point to (drives impact text and response steps). */
function themes(inv) {
  // R-ATT-006 is a MIME parsing problem, not an attachment threat.
  const cats = new Set((inv.detections ?? []).filter((d) => d.ruleId !== 'R-ATT-006').map((d) => d.category));
  const ids = new Set((inv.detections ?? []).map((d) => d.ruleId));
  const techniques = new Set((inv.mitreMappings ?? []).map((m) => m.techniqueId));
  const tiBad = (inv.threatIntel ?? []).some((r) => r.status === 'ok' && (r.verdict === 'malicious' || r.verdict === 'suspicious'));
  return {
    credential: ids.has('R-URL-006') || ids.has('R-SE-002') || techniques.has('T1598') || techniques.has('T1566.002') || techniques.has('T1204.001'),
    attachment: cats.has('attachment') || techniques.has('T1566.001') || techniques.has('T1204.002'),
    financial: ids.has('R-SE-004'),
    impersonation: cats.has('impersonation') || techniques.has('T1656'),
    links: cats.has('url') || (inv.email?.urls ?? []).length > 0,
    tiBad
  };
}

function businessImpact(inv, t) {
  const level = inv.riskLevel ?? 'low';
  const lines = [];
  if (level === 'low') {
    lines.push('Low risk score: the deterministic checks found no strong phishing indicators. Impact is expected to be minimal unless an analyst finds otherwise.');
  } else {
    lines.push(`${level[0].toUpperCase()}${level.slice(1)} risk score (${inv.riskScore ?? 0}/100). If a recipient acted on this email, the potential impact includes:`);
    if (t.credential) lines.push('- Credential theft: account takeover of email or business applications, followed by internal phishing or data access.');
    if (t.attachment) lines.push('- Malware execution on the endpoint through a high-risk attachment, with possible lateral movement.');
    if (t.financial) lines.push('- Financial loss through fraudulent payment, invoice or wire-transfer requests (business email compromise).');
    if (t.impersonation) lines.push('- Reputational harm and loss of trust through impersonation of a known brand, executive or partner.');
    if (lines.length === 1) lines.push('- Exposure of users to a suspicious sender; the exact objective is not established by the evidence.');
  }
  lines.push('This assessment is derived from the findings in this report; it is not a confirmed incident outcome.');
  return lines.join('\n');
}

function containmentSteps(inv, t) {
  if ((inv.riskLevel ?? 'low') === 'low' && !t.tiBad) {
    return ['No containment needed based on current evidence. Keep the email available in case new information changes the assessment.'];
  }
  const steps = [
    'Recommended: search the mail platform for other copies of this email (same sender, subject or Message-ID) and quarantine them.',
    'Recommended: block the sender address and the sending domain at the email gateway if they are not a legitimate business contact.'
  ];
  if (t.links || t.tiBad) steps.push('Recommended: block the extracted malicious or suspicious URLs and domains at the web proxy, DNS filter or firewall.');
  if (t.attachment) steps.push('Recommended: block the attachment SHA-256 hashes in the endpoint protection tool and check endpoints for those hashes.');
  if (t.credential) steps.push('Recommended: identify recipients who clicked; reset their passwords, revoke active sessions and confirm MFA is enabled.');
  if (t.financial) steps.push('Recommended: hold any payment or bank-detail change requested in this email until it is verified through a known, separate channel.');
  return steps;
}

function remediationSteps(inv, t) {
  const steps = ['Recommended: record the analyst verdict on this investigation (Analyst Feedback) so metrics stay accurate.'];
  if ((inv.riskLevel ?? 'low') !== 'low' || t.tiBad) {
    steps.push('Recommended: notify affected recipients and remind them how to report phishing.');
    if (t.impersonation) steps.push('Recommended: report the impersonation to the impersonated brand or partner and, if applicable, request takedown of lookalike domains.');
    if (t.credential) steps.push('Recommended: review sign-in logs of affected accounts for unusual locations or devices after the email arrived.');
    if (t.attachment) steps.push('Recommended: run a full endpoint scan on machines where the attachment may have been opened.');
    steps.push('Recommended: review email authentication (SPF, DKIM, DMARC) policies for your own domains to reduce spoofing.');
  }
  return steps;
}

function confirmedEvidence(inv) {
  const out = [];
  for (const d of (inv.detections ?? []).slice(0, LIST_MAX)) {
    const ev = evidenceText(d.evidence, 200);
    out.push(`Rule ${d.ruleId} (${d.name}) matched${ev ? `: ${ev}` : ''}.`);
  }
  const a = inv.authResults ?? {};
  const authBad = (label, r) => r && ['fail', 'softfail'].includes(r.result) && out.push(`${label} result "${r.result}" in the email headers (${AUTH_DISCLAIMER}).`);
  authBad('SPF', a.spf);
  for (const d of a.dkim ?? []) authBad(`DKIM${d.domain ? ` for ${dDomain(str(d.domain, 253))}` : ''}`, d);
  authBad('DMARC', a.dmarc);
  for (const r of inv.threatIntel ?? []) {
    if (r.status === 'ok' && (r.verdict === 'malicious' || r.verdict === 'suspicious')) {
      out.push(`${r.provider} reported ${r.indicatorType} ${defangIndicator(r)} as ${r.verdict}.`);
    }
  }
  for (const att of inv.email?.attachments ?? []) {
    if (att.sha256) out.push(`Attachment ${att.filename ? defangText(str(att.filename, 255)) : '(unnamed)'} has SHA-256 ${att.sha256}.`);
  }
  return out.slice(0, LIST_MAX);
}

function suspectedActivity(inv) {
  const out = [];
  const level = inv.riskLevel ?? 'low';
  out.push(`Deterministic risk classification: ${level} (${inv.riskScore ?? 0}/100). This is a scored assessment, not a confirmed verdict.`);
  for (const m of inv.mitreMappings ?? []) {
    out.push(`Possible ${m.techniqueId} ${m.name ?? ''} (${m.confidence ?? 'unrated'} confidence), mapped from rule evidence.`.replace(/\s+/g, ' '));
  }
  const ai = inv.aiAnalysis;
  if (ai?.status === 'completed' && ai.result) {
    const r = ai.result;
    const t = (v) => str(defangText(v), 300);
    if (r.likelyObjective) out.push(`AI hypothesis (Gemini, not verified): likely objective is ${t(r.likelyObjective)}`);
    if (r.impersonationAssessment) out.push(`AI hypothesis (Gemini, not verified): ${t(r.impersonationAssessment)}`);
    for (const p of (r.phishingIndicators ?? []).slice(0, 10)) out.push(`AI-noted indicator (Gemini, not verified): ${t(p)}`);
    for (const p of (r.becIndicators ?? []).slice(0, 10)) out.push(`AI-noted BEC indicator (Gemini, not verified): ${t(p)}`);
  }
  return out.slice(0, LIST_MAX);
}

const AI_REASON_TEXT = {
  no_consent: 'the user did not consent to external processing',
  missing_api_key: 'Gemini is not configured on the server',
  timeout: 'the request timed out',
  rate_limited: 'the provider rate limit was reached',
  provider_error: 'the provider returned an error',
  empty_response: 'the provider returned no answer',
  invalid_json: 'the provider answer was not valid JSON',
  schema_mismatch: 'the provider answer did not match the expected format',
  internal_error: 'an internal error occurred'
};

function unavailableData(inv) {
  const out = [];
  if (inv.status === 'failed') out.push(`The investigation pipeline failed${inv.failureReason ? ` (${inv.failureReason})` : ''}; results may be incomplete.`);
  if (inv.parseStatus === 'partial') out.push('The email could only be partly parsed.');
  for (const w of (inv.parseWarnings ?? []).slice(0, 20)) out.push(`Parser warning: ${str(defangText(w), 200)}`);
  if (inv.externalLookupConsent !== true) {
    out.push('Threat-intelligence lookups were not run: the user did not consent to external lookups.');
  } else {
    const byStatus = new Map();
    for (const r of inv.threatIntel ?? []) {
      if (r.status === 'ok' || r.status === 'not_found') continue;
      const key = `${r.provider}:${r.status}`;
      byStatus.set(key, (byStatus.get(key) ?? 0) + 1);
    }
    for (const [key, n] of byStatus) {
      const [provider, status] = key.split(':');
      out.push(`${provider}: ${n} lookup(s) returned "${status}"; no reputation data for those indicators (counted as 0 points, not as clean).`);
    }
    const skipped = inv.tiBudget?.skipped ?? [];
    if (skipped.length) out.push(`${skipped.length} indicator(s) were not looked up (per-investigation budget or filtering). They can be checked on demand.`);
  }
  const ai = inv.aiAnalysis;
  if (!ai || ai.status !== 'completed') {
    const reason = ai?.reason ?? (ai?.status === 'skipped_no_consent' ? 'no_consent' : ai?.status === 'unconfigured' ? 'missing_api_key' : null);
    out.push(`Gemini contextual analysis is unavailable${reason ? `: ${AI_REASON_TEXT[reason] ?? reason}` : ''}.`);
  }
  out.push(`Email authentication results are ${AUTH_DISCLAIMER}: they come from headers that could have been forged before upload.`);
  return out.slice(0, LIST_MAX);
}

export const NOTICE = 'Steps marked "Recommended" are suggestions. PhantomX has not executed any containment or remediation action.';

function disclaimers(inv) {
  const out = [
    `Email authentication results are ${AUTH_DISCLAIMER}.`,
    NOTICE,
    'The risk score is a deterministic, rule-based assessment. It is not a confirmed verdict.',
    'All indicators and URLs in this report are defanged (for example hxxps://example[.]com) so they cannot be opened by accident.'
  ];
  if (inv.aiAnalysis?.status === 'completed') out.push('Sections labelled AI were written by Gemini. They are hypotheses, not verified evidence.');
  return out;
}

/**
 * @param {{ investigation: object, generatedAt?: Date }} input investigation is a plain object incl. `iocs`
 * @returns {object} ReportBody
 */
export function buildReport({ investigation: inv, generatedAt = new Date() } = {}) {
  if (!inv || typeof inv !== 'object') throw new TypeError('buildReport: investigation is required');
  knownDomainsRx = knownDomainsRegex(inv);
  try {
    return buildBody(inv, generatedAt);
  } finally {
    knownDomainsRx = null;
  }
}

function buildBody(inv, generatedAt) {
  const iocs = Array.isArray(inv.iocs) ? inv.iocs : [];
  const now = generatedAt instanceof Date && !Number.isNaN(generatedAt.getTime()) ? generatedAt : new Date();
  const t = themes(inv);
  const ai = inv.aiAnalysis?.status === 'completed' ? inv.aiAnalysis.result ?? {} : null;
  return {
    reportVersion: REPORT_VERSION,
    incidentId: inv.incidentId,
    generatedAt: now.toISOString(),
    investigationCreatedAt: inv.createdAt ?? null,
    investigationStatus: inv.status ?? null,
    emailMetadata: emailMetadata(inv),
    classification: {
      riskLevel: inv.riskLevel ?? 'low',
      riskScore: inv.riskScore ?? 0,
      verdict: VERDICT_TEXT[inv.riskLevel] ?? VERDICT_TEXT.low,
      analystLabel: inv.feedback?.label ?? null,
      analystLabelText: inv.feedback?.label ? LABEL_TEXT[inv.feedback.label] : null,
      analystNotes: inv.feedback?.notes ? str(defangText(inv.feedback.notes), 4000) : null
    },
    riskScore: inv.riskScore ?? 0,
    riskLevel: inv.riskLevel ?? 'low',
    scoreBreakdown: (inv.scoreBreakdown ?? []).slice(0, LIST_MAX).map((s) => ({
      factorId: s.factorId,
      category: s.category,
      source: s.source,
      label: s.label,
      pointsRaw: s.pointsRaw,
      pointsApplied: s.pointsApplied,
      capApplied: Boolean(s.capApplied),
      justification: str(defangText(s.justification), 500)
    })),
    authenticationTable: authenticationTable(inv.authResults),
    detectionFindings: detectionFindings(inv.detections),
    iocs: iocRows(iocs),
    threatIntelSummary: threatIntelSummary(inv),
    mitreMappings: mitreRows(inv.mitreMappings),
    aiSummary: ai
      ? {
          label: 'AI-generated (Gemini). Hypothesis, not verified evidence.',
          summary: str(defangText(ai.summary), 2000),
          recommendedInvestigationSteps: (ai.recommendedInvestigationSteps ?? []).slice(0, 15).map((s) => str(defangText(s), 300)),
          recommendedContainmentActions: (ai.recommendedContainmentActions ?? []).slice(0, 15).map((s) => str(defangText(s), 300)),
          evidenceVsHypothesisNotes: (ai.evidenceVsHypothesisNotes ?? []).slice(0, 15).map((s) => str(defangText(s), 300))
        }
      : null,
    businessImpact: businessImpact(inv, t),
    containmentSteps: containmentSteps(inv, t),
    remediationSteps: remediationSteps(inv, t),
    confirmedEvidence: confirmedEvidence(inv),
    suspectedActivity: suspectedActivity(inv),
    unavailableData: unavailableData(inv),
    disclaimers: disclaimers(inv),
    notice: NOTICE
  };
}
