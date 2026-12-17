/**
 * Module H: deterministic, evidence-based MITRE ATT&CK mapping.
 *
 *   mapMitre({ parsed, auth, rules, iocs, threatIntel }) -> MitreMapping[]
 *   MitreMapping = { techniqueId, name, tactic, confidence: 'low'|'medium'|'high',
 *                    supportingEvidence: [String], explanation }
 *
 * Pure function: no network, no randomness. Only the 8 allowlisted techniques
 * in config/mitre.js. Every mapping needs at least one concrete evidence item
 * (a fired non-keyword rule, an attachment, a link, or a threat-intel hit).
 * Social-engineering keyword rules (R-SE-*) only ever ADD supporting evidence
 * to a mapping that already has concrete evidence; they never create one.
 *
 * Mapping table (rule IDs from scoring-and-rules.md §5):
 *   T1566.001 Spearphishing Attachment  R-ATT-001..005 or R-ATT-007 (bidi-disguised name) with an attachment present, or a TI hit on an attachment hash
 *   T1204.002 Malicious File            R-ATT-001/004/005 (runnable / macro file) with an attachment, or a TI hit on an attachment hash
 *   T1566.002 Spearphishing Link        any R-URL-* rule, or a TI hit on a link host/URL
 *   T1204.001 Malicious Link            deceptive link (R-URL-001 disguised, R-URL-002 raw IP, R-URL-007 userinfo, R-URL-008 homograph host) or a TI hit on a link
 *   T1598     Phishing for Information  R-URL-006 credential-lure link, or R-SE-002 credential wording together with a link rule or an HTML attachment (R-ATT-002)
 *   T1656     Impersonation             any R-IMP-* rule
 *   T1566     Phishing (parent)         only when no .001/.002 applies: R-IMP-*, R-HDR-001 or a TI hit on another
 *                                       indicator, together with SE wording, an SPF/DMARC failure or a TI hit (e.g. BEC)
 *   T1566.003 Spearphishing via Service never mapped deterministically: Phase 4 has no reliable evidence source for it
 *
 * Auth results are header-observed and unverified, so they only raise confidence;
 * they never create a mapping on their own.
 */
import { getTechnique, MITRE_ALLOWLIST } from '../../config/mitre.js';
import { defang } from '../ioc/defang.js';

const ATT_ANY = ['R-ATT-001', 'R-ATT-002', 'R-ATT-003', 'R-ATT-004', 'R-ATT-005', 'R-ATT-007'];
const ATT_EXEC = ['R-ATT-001', 'R-ATT-004', 'R-ATT-005'];
const URL_ANY = ['R-URL-001', 'R-URL-002', 'R-URL-003', 'R-URL-004', 'R-URL-005', 'R-URL-006', 'R-URL-007', 'R-URL-008'];
const URL_STRONG = ['R-URL-001', 'R-URL-002', 'R-URL-006', 'R-URL-007', 'R-URL-008'];
const URL_DECEPTIVE = ['R-URL-001', 'R-URL-002', 'R-URL-007', 'R-URL-008'];
const IMP_ANY = ['R-IMP-001', 'R-IMP-002', 'R-IMP-003', 'R-IMP-004', 'R-IMP-005'];
const SE_ANY = ['R-SE-001', 'R-SE-002', 'R-SE-003', 'R-SE-004', 'R-SE-005'];

const EXPLANATIONS = {
  'T1566.001': 'The email carries an attachment with a risky file type, the delivery method of spearphishing attachments.',
  'T1204.002': 'The attachment is a runnable or macro-enabled file (or is flagged by threat intelligence) that needs the user to open it. Files are never opened by PhantomX.',
  'T1566.002': 'The email delivers suspicious links, the delivery method of spearphishing links.',
  'T1204.001': 'A link is disguised or points to a raw IP or flagged host, relying on the user to click it.',
  T1598: 'The email tries to collect credentials or account details through a credential-lure link or form.',
  T1656: 'The sender poses as a trusted brand, person or role.',
  T1566: 'A deceptive email without a risky link or attachment (for example business email compromise) that relies on the message alone.'
};

const MAX_EVIDENCE = 8;
const MAX_EVIDENCE_LEN = 300;

const clip = (s) => (s.length > MAX_EVIDENCE_LEN ? `${s.slice(0, MAX_EVIDENCE_LEN - 1)}…` : s);
const str = (v) => (typeof v === 'string' ? v : v === null || v === undefined ? '' : String(v));

function safeDefang(value, type) {
  try {
    return defang(str(value), type);
  } catch {
    return str(value);
  }
}

/** Short, defanged, human-readable summary of one fired rule. */
function describeRule(rule) {
  const e = rule && typeof rule.evidence === 'object' && rule.evidence ? rule.evidence : {};
  const parts = [];
  if (e.url) parts.push(`url ${safeDefang(e.url, 'url')}`);
  else if (e.host) parts.push(`host ${safeDefang(e.host, 'domain')}`);
  if (e.path) parts.push(`path ${str(e.path)}`);
  if (e.filename) parts.push(`file ${str(e.filename)}`);
  if (e.matchedBrand) parts.push(`brand ${str(e.matchedBrand)}`);
  if (e.brandDomain) parts.push(`lookalike of ${str(e.brandDomain)}`);
  if (e.matchedTitle) parts.push(`title ${str(e.matchedTitle)}`);
  if (e.fromDomain && rule.ruleId.startsWith('R-IMP')) parts.push(`from ${safeDefang(e.fromDomain, 'domain')}`);
  if (e.replyToAddress) parts.push(`reply-to ${safeDefang(e.replyToAddress, 'email')}`);
  if (Array.isArray(e.matchedPhrases) && e.matchedPhrases.length) parts.push(`phrases "${e.matchedPhrases.slice(0, 3).map(str).join('", "')}"`);
  else if (e.matchedPhrase) parts.push(`phrase "${str(e.matchedPhrase).slice(0, 80)}"`);
  const detail = parts.length ? ` (${parts.join(', ')})` : '';
  return clip(`${rule.ruleId} ${str(rule.name)}${detail}`);
}

const TI_BAD = new Set(['malicious', 'suspicious']);

function hostOf(url) {
  try {
    return new URL(url).hostname.toLowerCase();
  } catch {
    return null;
  }
}

/** Split malicious/suspicious TI records into link, file and other hits. */
function classifyTiHits(threatIntel, parsed) {
  const hits = { link: [], file: [], other: [] };
  if (!Array.isArray(threatIntel)) return hits;
  const attachmentHashes = new Set((parsed.attachments ?? []).map((a) => str(a?.sha256).toLowerCase()).filter(Boolean));
  const linkHosts = new Set((parsed.urls ?? []).map((u) => str(u?.domain).toLowerCase()).filter(Boolean));
  const linkHrefs = new Set((parsed.urls ?? []).map((u) => str(u?.href)).filter(Boolean));

  for (const r of threatIntel) {
    if (!r || r.status !== 'ok' || !TI_BAD.has(r.verdict)) continue;
    const ind = str(r.indicator);
    const lower = ind.toLowerCase();
    let bucket = 'other';
    if (r.indicatorType === 'sha256' && attachmentHashes.has(lower)) bucket = 'file';
    else if (r.indicatorType === 'url' && (linkHrefs.has(ind) || linkHosts.has(hostOf(ind)))) bucket = 'link';
    else if ((r.indicatorType === 'domain' || r.indicatorType === 'ipv4') && linkHosts.has(lower)) bucket = 'link';
    const type = r.indicatorType === 'url' ? 'url' : r.indicatorType === 'ipv4' ? 'ipv4' : r.indicatorType === 'domain' ? 'domain' : 'sha256';
    hits[bucket].push({
      verdict: r.verdict,
      text: clip(`TI ${str(r.provider)}: ${r.verdict} ${str(r.indicatorType)} ${safeDefang(ind, type)}`)
    });
  }
  return hits;
}

const authText = (name, result) => `${name} ${result} (Header-Observed (Unverified Independently))`;

/**
 * @param {{ parsed: object, auth?: object, rules?: object[], iocs?: object[], threatIntel?: object[] }} input
 * @returns {{ techniqueId: string, name: string, tactic: string, confidence: 'low'|'medium'|'high', supportingEvidence: string[], explanation: string }[]}
 */
export function mapMitre({ parsed, auth, rules, iocs, threatIntel } = {}) {
  const p = parsed && typeof parsed === 'object' ? parsed : {};
  const fired = new Map();
  for (const r of Array.isArray(rules) ? rules : []) {
    if (r && typeof r.ruleId === 'string' && !fired.has(r.ruleId)) fired.set(r.ruleId, r);
  }
  const has = (id) => fired.has(id);
  const firedOf = (ids) => ids.filter(has);
  const ev = (ids) => firedOf(ids).map((id) => describeRule(fired.get(id)));

  const hasAttachments = Array.isArray(p.attachments) && p.attachments.length > 0;
  const ti = classifyTiHits(threatIntel, p);
  const tiMalicious = (list) => list.some((h) => h.verdict === 'malicious');

  const authRes = auth && auth.authResults ? auth.authResults : auth && auth.spf ? auth : null;
  const spf = authRes?.spf?.result;
  const dmarc = authRes?.dmarc?.result;
  const authFailEvidence = [];
  if (dmarc === 'fail') authFailEvidence.push(authText('DMARC', 'fail'));
  if (spf === 'fail' || spf === 'softfail') authFailEvidence.push(authText('SPF', spf));

  const out = new Map();
  const add = (techniqueId, confidence, evidence) => {
    const t = getTechnique(techniqueId);
    const supportingEvidence = [...new Set(evidence.filter(Boolean))].slice(0, MAX_EVIDENCE);
    if (!t || supportingEvidence.length === 0) return;
    out.set(t.techniqueId, {
      techniqueId: t.techniqueId,
      name: t.name,
      tactic: t.tactic,
      confidence,
      supportingEvidence,
      explanation: EXPLANATIONS[t.techniqueId]
    });
  };

  // --- Attachments --------------------------------------------------------
  const attFired = hasAttachments ? firedOf(ATT_ANY) : [];
  if (attFired.length || ti.file.length) {
    let conf = 'low';
    if (firedOf(ATT_EXEC).length || tiMalicious(ti.file)) conf = 'high';
    else if (has('R-ATT-002') || has('R-ATT-007') || ti.file.length) conf = 'medium';
    add('T1566.001', conf, [...ev(attFired), ...ti.file.map((h) => h.text)]);
  }
  const execFired = hasAttachments ? firedOf(ATT_EXEC) : [];
  if (execFired.length || ti.file.length) {
    const conf = tiMalicious(ti.file) || has('R-ATT-004') ? 'high' : 'medium';
    add('T1204.002', conf, [...ev(execFired), ...ti.file.map((h) => h.text)]);
  }

  // --- Links --------------------------------------------------------------
  const urlFired = firedOf(URL_ANY);
  const strong = firedOf(URL_STRONG);
  if (urlFired.length || ti.link.length) {
    let conf = 'low';
    if (tiMalicious(ti.link) || strong.length >= 2) conf = 'high';
    else if (strong.length >= 1 || urlFired.length >= 2 || ti.link.length) conf = 'medium';
    add('T1566.002', conf, [...ev(urlFired), ...ti.link.map((h) => h.text)]);
  }
  const deceptive = firedOf(URL_DECEPTIVE);
  if (deceptive.length || ti.link.length) {
    add('T1204.001', tiMalicious(ti.link) ? 'high' : 'medium', [...ev(deceptive), ...ti.link.map((h) => h.text)]);
  }

  // --- Credential harvesting ----------------------------------------------
  const credLink = has('R-URL-006');
  const credWords = has('R-SE-002');
  const credCarrier = urlFired.length > 0 || (hasAttachments && has('R-ATT-002'));
  if (credLink || (credWords && credCarrier)) {
    const concrete = credLink ? ev(['R-URL-006']) : ev([...URL_ANY, 'R-ATT-002']);
    add('T1598', credLink && credWords ? 'high' : 'medium', [...concrete, ...ev(['R-SE-002'])]);
  }

  // --- Impersonation ------------------------------------------------------
  const impFired = firedOf(IMP_ANY);
  if (impFired.length) {
    const conf = has('R-IMP-002') || has('R-IMP-003') || impFired.length >= 2 || dmarc === 'fail' ? 'high' : 'medium';
    add('T1656', conf, [...ev(impFired), ...(dmarc === 'fail' ? [authText('DMARC', 'fail')] : [])]);
  }

  // --- Generic phishing (no link / attachment technique applies) ----------
  if (!out.has('T1566.001') && !out.has('T1566.002')) {
    const deception = [...ev(impFired), ...ev(['R-HDR-001']), ...ti.other.map((h) => h.text)];
    const support = [...ev(SE_ANY), ...authFailEvidence];
    if (deception.length && (support.length || ti.other.length)) {
      const conf = impFired.length || tiMalicious(ti.other) ? 'medium' : 'low';
      add('T1566', conf, [...deception, ...support]);
    }
  }

  // Stable order: allowlist order.
  return MITRE_ALLOWLIST.filter((id) => out.has(id)).map((id) => out.get(id));
}

export default mapMitre;
