/**
 * Module C: email authentication & header forensics.
 *
 *   analyzeAuth(parsed, options?) -> { authResults, receivedHops }
 *
 * Uses only parsed.headers.raw, parsed.from, parsed.returnPath, parsed.replyTo.
 * Pure function: no network, no DNS, never throws on malformed input.
 *
 * Evidence integrity (SPEC Module C, threat model T23):
 *  - Results are read from headers only and are labelled
 *    'Header-Observed (Unverified Independently)'.
 *  - Only the TOP-MOST Authentication-Results header is used (the one added
 *    last, by the receiving server). Older/lower ones can be forged by the
 *    sender before delivery or before upload. If options.trustedAuthservIds is
 *    given, the top-most header whose authserv-id is in that list is used
 *    instead, and none is used if nothing matches.
 *  - Received-SPF is only a fallback for SPF and only its top-most instance,
 *    and ONLY without trustedAuthservIds (manual .eml upload). In trusted mode
 *    (mailbox sync) Received-SPF is never used because it is forgeable: if no
 *    trusted Authentication-Results header matches, or it has no spf= method,
 *    spf is 'unknown' with evidence "No trusted header evidence: ...".
 *  - alignment.dkimAligned is computed only from DKIM results with
 *    result === 'pass'. If no signature passed it is null: an unverified or
 *    failed d= value proves nothing about alignment.
 *  - No header evidence -> 'unknown' (scoring: 0 points). 'none' is only used
 *    when a header explicitly says none (scoring: 2 points). Never 'pass'
 *    without a header saying pass.
 *
 * Result mapping to the strict enum pass|fail|softfail|neutral|none|unknown:
 *   pass                            -> pass
 *   fail, hardfail                  -> fail
 *   softfail                        -> softfail
 *   neutral, bestguesspass          -> neutral  (best-guess is not a real pass)
 *   none                            -> none
 *   permerror (spf, dkim)           -> fail     (DMARC treats SPF permerror as fail;
 *                                               DKIM permerror = unverifiable signature)
 *   policy (dkim)                   -> fail     (signature rejected by receiver policy)
 *   permerror (dmarc)               -> unknown  (broken DMARC record, nothing evaluated)
 *   temperror, anything else        -> unknown
 *   "Authentication-Results: x; none" (no methods run) -> unknown for all three
 */

import {
  EVIDENCE_MAX,
  rawHeaderList,
  headerValues,
  splitTopLevel,
  extractComments,
  truncate,
  parseReceivedHops,
} from './receivedHops.js';

export const AUTH_DISCLAIMER = 'Header-Observed (Unverified Independently)';
export const AUTH_ENUM = ['pass', 'fail', 'softfail', 'neutral', 'none', 'unknown'];

const MAX_METHODS = 50;
const MAX_DKIM_SIGNATURES = 20;

// Two-label public suffixes so that a.example.co.uk -> example.co.uk.
// Deliberately small (no network / PSL download); extend as needed.
const MULTI_PART_SUFFIXES = new Set([
  'co.uk', 'org.uk', 'ac.uk', 'gov.uk', 'ltd.uk', 'plc.uk', 'me.uk', 'net.uk', 'nhs.uk', 'sch.uk',
  'com.au', 'net.au', 'org.au', 'edu.au', 'gov.au', 'asn.au', 'id.au',
  'co.nz', 'org.nz', 'net.nz', 'govt.nz', 'ac.nz',
  'co.jp', 'ne.jp', 'or.jp', 'ac.jp', 'go.jp',
  'co.in', 'net.in', 'org.in', 'firm.in', 'gen.in', 'ind.in', 'ac.in', 'gov.in',
  'com.br', 'net.br', 'org.br', 'gov.br',
  'co.za', 'org.za', 'gov.za',
  'com.mx', 'com.ar', 'com.co', 'com.pe', 'com.ve',
  'com.cn', 'net.cn', 'org.cn', 'gov.cn', 'com.hk', 'com.tw', 'com.sg', 'com.my', 'com.ph', 'com.vn',
  'co.kr', 'or.kr', 'co.id', 'co.th', 'ac.th',
  'com.tr', 'co.il', 'org.il', 'com.sa', 'com.eg', 'com.pk', 'com.bd', 'com.ng', 'co.ke',
  'com.ua', 'com.pl', 'co.at', 'or.at',
]);

// ---------------------------------------------------------------------------
// Domain helpers
// ---------------------------------------------------------------------------

/** Lowercased domain, trailing dot removed; null if empty / obviously invalid. */
export function normalizeDomain(domain) {
  if (typeof domain !== 'string') return null;
  let d = domain.trim().toLowerCase();
  if (!d || d.length > 512) return null; // cap before any regex work
  if (d.includes('@')) d = d.slice(d.lastIndexOf('@') + 1);
  let s = 0;
  let e = d.length;
  while (s < e && (d[s] === '<' || d[s] === '[')) s += 1;
  while (e > s && '>];,.'.includes(d[e - 1])) e -= 1;
  d = d.slice(s, e);
  if (!d || d.length > 253 || !/^[a-z0-9._-]+$/.test(d) || !d.includes('.')) return null;
  return d;
}

/**
 * Organisational domain: last two labels, or last three when the last two
 * form a known multi-part public suffix (co.uk, com.au ...). IPv4 literals
 * are returned unchanged.
 */
export function orgDomain(domain) {
  const d = normalizeDomain(domain);
  if (!d) return null;
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(d)) return d;
  const labels = d.split('.').filter(Boolean);
  if (labels.length <= 2) return labels.join('.');
  const lastTwo = labels.slice(-2).join('.');
  if (MULTI_PART_SUFFIXES.has(lastTwo)) return labels.slice(-3).join('.');
  return lastTwo;
}

/** Aligned when both organisational domains exist and are equal; null if either is missing. */
export function domainsAligned(a, b) {
  const oa = orgDomain(a);
  const ob = orgDomain(b);
  if (!oa || !ob) return null;
  return oa === ob;
}

/** Domain part of the first email address in a header value (linear token scan). */
function domainFromAddressHeader(value) {
  if (!value) return null;
  const tokens = value.slice(0, 1000).split(/[\s<>"',]+/);
  for (const t of tokens) {
    const at = t.lastIndexOf('@');
    if (at > 0 && at < t.length - 1) return normalizeDomain(t.slice(at + 1));
  }
  return null;
}

// ---------------------------------------------------------------------------
// Result classification
// ---------------------------------------------------------------------------

/** Map a raw method result word to the strict AUTH_ENUM. */
export function classifyResult(method, word) {
  const w = typeof word === 'string' ? word.trim().toLowerCase() : '';
  switch (w) {
    case 'pass': return 'pass';
    case 'fail':
    case 'hardfail': return 'fail';
    case 'softfail': return 'softfail';
    case 'neutral':
    case 'bestguesspass': return 'neutral';
    case 'none': return 'none';
    case 'permerror': return method === 'dmarc' ? 'unknown' : 'fail';
    case 'policy': return method === 'dkim' ? 'fail' : 'unknown';
    default: return 'unknown';
  }
}

// ---------------------------------------------------------------------------
// Authentication-Results parsing (RFC 8601, tolerant)
// ---------------------------------------------------------------------------

/**
 * Tokenise a method segment (comments already removed) into
 * { method, result, props } where props maps lowercased keys to values.
 * Whitespace-token based, so no regex backtracking.
 */
function parseMethodText(text) {
  const norm = text.replace(/ ?= ?/g, '=');
  const tokens = norm.split(' ').filter(Boolean);
  if (!tokens.length) return null;
  const first = tokens[0];
  const eq = first.indexOf('=');
  if (eq <= 0) return null;
  const method = first.slice(0, eq).toLowerCase().replace(/\/\d+$/, '');
  const result = first.slice(eq + 1).toLowerCase();
  const props = {};
  for (let i = 1; i < tokens.length; i += 1) {
    const t = tokens[i];
    const k = t.indexOf('=');
    if (k <= 0) continue;
    const key = t.slice(0, k).toLowerCase();
    if (!(key in props)) props[key] = t.slice(k + 1).replace(/^"|"$/g, '');
  }
  return { method, result, props };
}

/**
 * Parse one Authentication-Results value.
 * Returns { authservId, noneOnly, methods: [{ method, result, props, comments, segment }] }.
 */
export function parseAuthenticationResults(value) {
  const segments = splitTopLevel(value, ';');
  const out = { authservId: null, noneOnly: false, methods: [] };
  if (!segments.length) return out;

  let start = 0;
  const firstText = extractComments(segments[0]).text;
  if (!firstText.includes('=')) {
    out.authservId = (firstText.split(' ')[0] || '').toLowerCase() || null;
    start = 1;
  }
  for (let i = start; i < segments.length && out.methods.length < MAX_METHODS; i += 1) {
    const seg = segments[i];
    const { text, comments } = extractComments(seg);
    if (text.toLowerCase() === 'none') { out.noneOnly = true; continue; }
    const parsed = parseMethodText(text);
    if (!parsed) continue;
    out.methods.push({ ...parsed, comments, segment: seg });
  }
  if (out.noneOnly && out.methods.length) out.noneOnly = false;
  return out;
}

/** Pick the Authentication-Results header to trust (see file comment). */
function selectAuthResults(headers, trustedAuthservIds) {
  const values = headerValues(headers, 'authentication-results');
  const trusted = Array.isArray(trustedAuthservIds) && trustedAuthservIds.length
    ? new Set(trustedAuthservIds.map((s) => String(s).toLowerCase()))
    : null;
  for (const v of values) {
    const parsed = parseAuthenticationResults(v);
    if (!trusted || (parsed.authservId && trusted.has(parsed.authservId))) return parsed;
  }
  return null;
}

const arEvidence = (seg) => truncate(`Authentication-Results: ${seg}`, EVIDENCE_MAX);

/** Domain from a mailfrom / helo style property ("user@dom" or "dom"). */
function domainFromProp(v) {
  if (!v) return null;
  return normalizeDomain(v);
}

// ---------------------------------------------------------------------------
// SPF
// ---------------------------------------------------------------------------

function spfFromAR(ar) {
  const m = ar && ar.methods.find((x) => x.method === 'spf');
  if (!m) return null;
  const domain = domainFromProp(m.props['smtp.mailfrom']) || domainFromProp(m.props['smtp.helo']);
  return { result: classifyResult('spf', m.result), domain, evidence: arEvidence(m.segment) };
}

/** Received-SPF: "<result> (comment) key=value; key=value ..." */
function spfFromReceivedSpf(headers) {
  const value = headerValues(headers, 'received-spf')[0];
  if (!value) return null;
  const { text, comments } = extractComments(value);
  const word = (text.split(/[\s;]/)[0] || '').toLowerCase();
  let domain = null;
  for (const part of splitTopLevel(text, ';').join(' ').split(' ')) {
    const k = part.indexOf('=');
    if (k > 0 && part.slice(0, k).toLowerCase() === 'envelope-from') {
      domain = normalizeDomain(part.slice(k + 1).replace(/^"|"$/g, ''));
      break;
    }
  }
  if (!domain) {
    // e.g. "(google.com: domain of bounce@example.com designates ...)"
    for (const c of comments) {
      const idx = c.toLowerCase().indexOf('domain of ');
      if (idx >= 0) {
        domain = domainFromAddressHeader(c.slice(idx + 10).split(' ')[0]) || normalizeDomain(c.slice(idx + 10).split(' ')[0]);
        if (domain) break;
      }
    }
  }
  return {
    result: classifyResult('spf', word),
    domain,
    evidence: truncate(`Received-SPF: ${value}`, EVIDENCE_MAX),
  };
}

// ---------------------------------------------------------------------------
// DKIM
// ---------------------------------------------------------------------------

/** Parse DKIM-Signature tag list for d= and s=. */
export function parseDkimSignature(value) {
  let domain = null;
  let selector = null;
  for (const part of value.split(';')) {
    const k = part.indexOf('=');
    if (k <= 0) continue;
    const tag = part.slice(0, k).trim().toLowerCase();
    const val = part.slice(k + 1).replace(/\s+/g, '');
    if (tag === 'd' && domain === null) domain = normalizeDomain(val);
    else if (tag === 's' && selector === null) selector = val ? truncate(val.toLowerCase(), 255) : null;
  }
  return { domain, selector };
}

function dkimResults(ar, headers) {
  const out = [];
  const signatures = headerValues(headers, 'dkim-signature')
    .slice(0, MAX_DKIM_SIGNATURES)
    .map((v) => ({ ...parseDkimSignature(v), value: v, used: false }));

  const arMethods = ar ? ar.methods.filter((x) => x.method === 'dkim') : [];
  for (const m of arMethods) {
    const domain = normalizeDomain(m.props['header.d']) || normalizeDomain(m.props['header.i']);
    let selector = m.props['header.s'] ? truncate(m.props['header.s'].toLowerCase(), 255) : null;
    const sig = signatures.find((s) => !s.used && domain && s.domain === domain && (!selector || s.selector === selector))
      || signatures.find((s) => !s.used && domain && domainsAligned(s.domain, domain) === true && (!selector || s.selector === selector));
    if (sig) { sig.used = true; if (!selector) selector = sig.selector; }
    out.push({ result: classifyResult('dkim', m.result), domain, selector, evidence: arEvidence(m.segment) });
  }
  // Signatures the trusted AR header says nothing about: present but unverified.
  for (const s of signatures) {
    if (s.used) continue;
    out.push({
      result: 'unknown',
      domain: s.domain,
      selector: s.selector,
      evidence: truncate(`DKIM-Signature: ${s.value}`, EVIDENCE_MAX),
    });
  }
  return out;
}

// ---------------------------------------------------------------------------
// DMARC
// ---------------------------------------------------------------------------

function dmarcPolicy(m) {
  for (const c of m.comments) {
    for (const t of c.split(/[\s;]+/)) {
      const k = t.indexOf('=');
      if (k > 0 && t.slice(0, k).toLowerCase() === 'p') {
        const p = t.slice(k + 1).toLowerCase();
        if (p === 'none' || p === 'quarantine' || p === 'reject') return p;
      }
    }
  }
  const candidates = [m.props['policy.published-domain-policy'], m.props['policy.dmarc'], m.props.action];
  for (const c of candidates) {
    const p = typeof c === 'string' ? c.toLowerCase() : '';
    if (p === 'none' || p === 'quarantine' || p === 'reject') return p;
    if (p === 'oreject') return 'reject';
  }
  return null;
}

function dmarcFromAR(ar) {
  const m = ar && ar.methods.find((x) => x.method === 'dmarc');
  if (!m) return null;
  return { result: classifyResult('dmarc', m.result), policy: dmarcPolicy(m), evidence: arEvidence(m.segment) };
}

// ---------------------------------------------------------------------------
// Alignment
// ---------------------------------------------------------------------------

/** Aligned if any PASSING signature's d= aligns with From; null if none passed (or no From). */
function computeDkimAligned(fromDomain, dkim) {
  if (!orgDomain(fromDomain)) return null;
  const passing = dkim.filter((d) => d.result === 'pass' && orgDomain(d.domain));
  if (!passing.length) return null;
  return passing.some((d) => domainsAligned(fromDomain, d.domain) === true);
}

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------

/**
 * @param {object} parsed   ParsedEmail (see docs/phase3/interfaces.md)
 * @param {object} [options]
 * @param {string[]} [options.trustedAuthservIds]  e.g. ['mx.google.com'] for Gmail sync
 * @returns {{ authResults: object, receivedHops: object[] }}
 */
export function analyzeAuth(parsed, options = {}) {
  const safe = parsed && typeof parsed === 'object' ? parsed : {};
  const headers = rawHeaderList(safe);
  const trustedIds = options && options.trustedAuthservIds;
  const trustedMode = Array.isArray(trustedIds) && trustedIds.length > 0;
  const ar = selectAuthResults(headers, trustedIds);
  const noneOnly = Boolean(ar && ar.noneOnly);
  const noneEvidence = noneOnly ? arEvidence('none (no authentication methods applied)') : null;
  const noTrusted = (method) => (ar
    ? `No trusted header evidence: trusted Authentication-Results (${truncate(ar.authservId || '', 255)}) has no ${method}= result`
    : 'No trusted header evidence: no Authentication-Results header from a trusted authserv-id');

  // Received-SPF is forgeable: only a fallback for manual uploads, never in trusted mode.
  const spf = spfFromAR(ar) || (trustedMode ? null : spfFromReceivedSpf(headers)) || {
    result: 'unknown',
    domain: null,
    evidence: noneEvidence || (trustedMode
      ? noTrusted('spf')
      : 'No header evidence: no Authentication-Results spf= or Received-SPF header found'),
  };

  const dkim = dkimResults(ar, headers);

  const dmarc = dmarcFromAR(ar) || {
    result: 'unknown',
    policy: null,
    evidence: noneEvidence || (trustedMode
      ? noTrusted('dmarc')
      : 'No header evidence: no Authentication-Results dmarc= found'),
  };

  const fromDomain = normalizeDomain(safe.from && safe.from.domain)
    || normalizeDomain(safe.from && safe.from.address)
    || domainFromAddressHeader(headerValues(headers, 'from')[0]);
  const returnPathDomain = normalizeDomain(safe.returnPath && safe.returnPath.domain)
    || normalizeDomain(safe.returnPath && safe.returnPath.address)
    || domainFromAddressHeader(headerValues(headers, 'return-path')[0]);
  const replyToDomain = normalizeDomain(safe.replyTo && safe.replyTo.domain)
    || normalizeDomain(safe.replyTo && safe.replyTo.address)
    || domainFromAddressHeader(headerValues(headers, 'reply-to')[0]);

  const authResults = {
    spf,
    dkim,
    dmarc,
    alignment: {
      returnPathAligned: domainsAligned(fromDomain, returnPathDomain),
      dkimAligned: computeDkimAligned(fromDomain, dkim),
      replyToAligned: domainsAligned(fromDomain, replyToDomain),
    },
    disclaimer: AUTH_DISCLAIMER,
  };

  return { authResults, receivedHops: parseReceivedHops(headers) };
}

export default analyzeAuth;
