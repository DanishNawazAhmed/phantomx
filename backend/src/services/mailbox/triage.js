// Stage-1 local triage (Module L). Parse → header auth → rules → local score (rules + auth only).
// This module must never import or call threat intelligence, Gemini or fetch: syncing a mailbox
// sends nothing to any third party (tested in tests/integration/mailbox.test.js).
import { parseEmail } from '../email/parseEmail.js';
import { stripBidi } from '../../utils/bidi.js';
import { analyzeAuth, parseAuthenticationResults, orgDomain, normalizeDomain } from '../email/authForensics.js';
import { rawHeaderList, headerValues } from '../email/receivedHops.js';
import { runRules } from '../detection/runRules.js';
import { scoreInvestigation } from '../scoring/scoreInvestigation.js';
import { readSetting, boundedInt } from '../scoring/bands.js';
import { RULE_WEIGHTS } from '../../config/scoringDefaults.js';

const MAX_SUBJECT = 1000;
const MAX_NAME = 320;

/** Gmail stamps its own Authentication-Results with this authserv-id; forged AR headers are ignored. */
export const GMAIL_AUTHSERV_IDS = Object.freeze(['mx.google.com']);

/** Never matches a real authserv-id: passing it makes analyzeAuth report auth as unknown. */
const NO_TRUSTED_AUTHSERV = Object.freeze(['untrusted.invalid']);
const GOOGLE_IMAP_ORGS = new Set(['gmail.com', 'googlemail.com']);

/**
 * IMAP (Ghost L5, threat model T23): the top-most Authentication-Results header is trusted only when
 * its authserv-id belongs to the same registrable domain as the IMAP host (imap.gmail.com also
 * accepts mx.google.com). Otherwise the sender could have forged it, so SPF/DKIM/DMARC are unknown.
 * Received-SPF is never used for mailbox messages.
 */
export function imapTrustedAuthservIds(parsed, imapHost) {
  const top = headerValues(rawHeaderList(parsed), 'authentication-results')[0];
  const authservId = top ? normalizeDomain(parseAuthenticationResults(top).authservId) : null;
  const hostOrg = imapHost ? orgDomain(normalizeDomain(imapHost)) : null;
  // An IP-literal host has no registrable domain to compare with.
  if (!authservId || !hostOrg || /^\d{1,3}(\.\d{1,3}){3}$/.test(hostOrg)) return NO_TRUSTED_AUTHSERV;
  if (orgDomain(authservId) === hostOrg) return [authservId];
  if (GOOGLE_IMAP_ORGS.has(hostOrg) && GMAIL_AUTHSERV_IDS.includes(authservId)) return [authservId];
  return NO_TRUSTED_AUTHSERV;
}

function plainRuleWeights(source) {
  const out = {};
  for (const ruleId of Object.keys(RULE_WEIGHTS)) {
    const value = readSetting(source, ruleId);
    if (value !== undefined) out[ruleId] = boundedInt(value, 0, 50);
  }
  return out;
}

const cut = (s, n) => (typeof s === 'string' && s ? s.slice(0, n) : null);

function dkimSummary(dkim) {
  if (!Array.isArray(dkim) || !dkim.length) return 'none';
  if (dkim.some((d) => d?.result === 'pass')) return 'pass';
  return dkim[0]?.result ?? 'unknown';
}

/** Row fields for a message that was not analysed. */
export function skippedFields(skippedReason) {
  return {
    sender: { name: null, address: null },
    subject: null,
    authSummary: { spf: null, dkim: null, dmarc: null },
    localRiskScore: null,
    localRiskLevel: null,
    localDetections: [],
    skippedReason
  };
}

/**
 * @param {Buffer} raw full RFC 822 message
 * @param {{ maxBytes: number, settings?: object, trustedAuthservIds?: string[], imapHost?: string }} options
 *   Pass trustedAuthservIds for Gmail, imapHost for IMAP (see imapTrustedAuthservIds).
 * @returns {Promise<object>} TriagedMessage fields (no raw content)
 */
export async function triageRaw(raw, { maxBytes, settings, trustedAuthservIds: fixedIds, imapHost } = {}) {
  if (!raw || (maxBytes && raw.length > maxBytes)) return skippedFields('too_large');
  let parsed;
  try {
    parsed = await parseEmail(raw, { maxBytes });
  } catch {
    return skippedFields('parse_failed');
  }
  const trustedAuthservIds = imapHost !== undefined ? imapTrustedAuthservIds(parsed, imapHost) : fixedIds;
  const auth = analyzeAuth(parsed, trustedAuthservIds ? { trustedAuthservIds } : {});
  const rules = runRules(parsed, auth, { ruleWeights: plainRuleWeights(settings?.ruleWeights) });
  const score = scoreInvestigation({ rules, auth, threatIntel: [], ai: null, settings });
  const ar = auth.authResults ?? {};
  return {
    sender: { name: cut(parsed.from?.name, MAX_NAME), address: cut(parsed.from?.address, MAX_NAME) },
    subject: cut(stripBidi(parsed.subject), MAX_SUBJECT), // review F6: no bidi controls in the stored subject
    date: parsed.date ?? null,
    authSummary: { spf: ar.spf?.result ?? 'unknown', dkim: dkimSummary(ar.dkim), dmarc: ar.dmarc?.result ?? 'unknown' },
    localRiskScore: score.riskScore,
    localRiskLevel: score.riskLevel,
    localDetections: rules.map((r) => ({ ruleId: r.ruleId, name: r.name, severity: r.severity })),
    skippedReason: null
  };
}
