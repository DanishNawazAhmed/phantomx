/**
 * Module E: lookup planning and per-investigation budgets.
 *
 * Budgets: VirusTotal 4 (priority: attachment sha256 → rule-flagged URLs →
 * other suspicious URLs → sender domain), URLhaus 5 unique URLs, AbuseIPDB 3
 * unique public IPv4. planLookups() returns ordered candidates per provider;
 * index.js spends the budget only on cache misses.
 *
 * Every URL goes through sanitizeUrl and isPublicUrlHost first. Documentation
 * names and IPs (.test, .example, .invalid, .localhost, example.com/.net/.org,
 * TEST-NET-1/2/3) are never looked up: skipped as 'reserved_for_documentation'.
 */
import { classifyUrlHost, isPublicIPv4, normalizeIPv4, reservedRangeOf } from '../ioc/ipFilters.js';
import { normalizeDomain } from '../ioc/extractIocs.js';
import { FREE_MAIL_DOMAINS } from '../../config/brands.js';
import { sanitizeUrl } from './sanitizeUrl.js';

export const BUDGETS = Object.freeze({ virustotal: 4, urlhaus: 5, abuseipdb: 3 });
export const MAX_CANDIDATES_PER_PROVIDER = 25; // cache hits are free, but bounded
export const MAX_SKIPPED = 100;

export const DOCUMENTATION_SUFFIXES = Object.freeze(['test', 'example', 'invalid', 'localhost']);
export const DOCUMENTATION_DOMAINS = Object.freeze(['example.com', 'example.net', 'example.org']);
const DOCUMENTATION_IPV4 = [
  [0xc0000200, 0xffffff00], // 192.0.2.0/24   TEST-NET-1
  [0xc6336400, 0xffffff00], // 198.51.100.0/24 TEST-NET-2
  [0xcb007100, 0xffffff00] //  203.0.113.0/24  TEST-NET-3
];

const SHA256_RE = /^[a-f0-9]{64}$/;
const CONFIDENCE_RANK = { high: 0, medium: 1, low: 2 };

/** True for RFC 2606 / RFC 5737 documentation names and addresses. */
export function isDocumentationIndicator(value) {
  const v = String(value ?? '').trim().toLowerCase().replace(/\.$/, '');
  if (!v) return false;
  const ip = normalizeIPv4(v);
  if (ip) {
    const n = ip.split('.').reduce((acc, o) => acc * 256 + Number(o), 0);
    return DOCUMENTATION_IPV4.some(([net, mask]) => ((n & mask) >>> 0) === net);
  }
  const tld = v.slice(v.lastIndexOf('.') + 1);
  if (DOCUMENTATION_SUFFIXES.includes(tld)) return true;
  return DOCUMENTATION_DOMAINS.some((d) => v === d || v.endsWith(`.${d}`));
}

/** Skip reason for a host (domain or IPv4 literal), or null when it may be looked up. */
export function hostSkipReason(host) {
  if (isDocumentationIndicator(host)) return 'reserved_for_documentation';
  if (!classifyUrlHost(host).isPublic) {
    const ip = normalizeIPv4(host);
    return ip && reservedRangeOf(ip) ? 'private_or_reserved_ip' : 'non_public_host';
  }
  return null;
}

/**
 * Validate and normalise one indicator for an external lookup (used by the
 * planner and by POST /threat-intel/lookup).
 * Returns { ok: true, indicator, indicatorType, domainOnly } or { ok: false, reason }.
 * A URL that is a private auth/reset link becomes a domain lookup.
 */
export function prepareIndicator(indicator, indicatorType) {
  const raw = typeof indicator === 'string' ? indicator.trim() : '';
  if (!raw) return { ok: false, reason: 'invalid_indicator' };
  switch (indicatorType) {
    case 'url': {
      const s = sanitizeUrl(raw);
      if (!s.ok) return { ok: false, reason: s.reason };
      const skip = hostSkipReason(s.host);
      if (skip) return { ok: false, reason: skip, display: s.url ?? s.host };
      if (s.domainOnly) {
        if (normalizeIPv4(s.host)) return { ok: false, reason: 'private_link_ip_host', display: s.host };
        const d = normalizeDomain(s.host);
        return d ? { ok: true, indicator: d, indicatorType: 'domain', domainOnly: true } : { ok: false, reason: 'invalid_domain' };
      }
      return { ok: true, indicator: s.url, indicatorType: 'url', domainOnly: false };
    }
    case 'domain': {
      const d = normalizeDomain(raw);
      if (!d) return { ok: false, reason: 'invalid_domain' };
      const skip = hostSkipReason(d);
      return skip ? { ok: false, reason: skip, display: d } : { ok: true, indicator: d, indicatorType: 'domain', domainOnly: false };
    }
    case 'ipv4': {
      const ip = normalizeIPv4(raw);
      if (!ip || ip !== raw) return { ok: false, reason: 'invalid_ipv4' };
      if (isDocumentationIndicator(ip)) return { ok: false, reason: 'reserved_for_documentation', display: ip };
      if (!isPublicIPv4(ip)) return { ok: false, reason: 'private_or_reserved_ip', display: ip };
      return { ok: true, indicator: ip, indicatorType: 'ipv4', domainOnly: false };
    }
    case 'sha256': {
      const h = raw.toLowerCase();
      return SHA256_RE.test(h) ? { ok: true, indicator: h, indicatorType: 'sha256', domainOnly: false } : { ok: false, reason: 'invalid_sha256' };
    }
    default:
      return { ok: false, reason: 'unsupported_indicator_type' };
  }
}

// ----------------------------------------------------------------- planning --

function canonicalHref(href) {
  try {
    return new URL(String(href)).href;
  } catch {
    return null;
  }
}

/** URLs and hosts named in rule evidence (R-URL-*, any rule with evidence.url). */
function ruleFlagged(rules) {
  const urls = new Set();
  const hosts = new Set();
  for (const r of Array.isArray(rules) ? rules.slice(0, 200) : []) {
    const ev = r && typeof r.evidence === 'object' && r.evidence ? r.evidence : null;
    if (!ev) continue;
    const href = typeof ev.url === 'string' ? canonicalHref(ev.url) : null;
    if (href) urls.add(href);
    if (r.category === 'url') {
      for (const k of ['host', 'hrefHost', 'shortenerHost']) {
        if (typeof ev[k] === 'string' && ev[k]) hosts.add(ev[k].toLowerCase());
      }
    }
  }
  return { urls, hosts };
}

function senderDomain(parsed, iocs) {
  const fromDomain = parsed?.from?.domain || (typeof parsed?.from?.address === 'string' ? parsed.from.address.split('@')[1] : null);
  if (fromDomain) return normalizeDomain(fromDomain);
  const ioc = iocs.find((i) => i.type === 'domain' && i.sourceLocation === 'from');
  return ioc ? normalizeDomain(ioc.value) : null;
}

/**
 * Plan lookups for one investigation.
 * Returns { virustotal: Candidate[], urlhaus: Candidate[], abuseipdb: Candidate[], skipped: [{indicator, reason}] }
 * with Candidate = { indicator, indicatorType }, in priority order, not yet budget-capped.
 */
export function planLookups({ parsed, rules, iocs } = {}) {
  const list = Array.isArray(iocs) ? iocs.filter((i) => i && typeof i.value === 'string') : [];
  const plan = { virustotal: [], urlhaus: [], abuseipdb: [], skipped: [] };
  const seen = { virustotal: new Set(), urlhaus: new Set(), abuseipdb: new Set() };
  const skippedSeen = new Set();

  const push = (provider, indicator, indicatorType) => {
    const key = `${indicatorType}\u0000${indicator}`;
    if (seen[provider].has(key) || plan[provider].length >= MAX_CANDIDATES_PER_PROVIDER) return;
    seen[provider].add(key);
    plan[provider].push({ indicator, indicatorType });
  };
  const skip = (indicator, reason) => {
    const key = `${indicator}\u0000${reason}`;
    if (skippedSeen.has(key) || plan.skipped.length >= MAX_SKIPPED) return;
    skippedSeen.add(key);
    plan.skipped.push({ indicator: String(indicator).slice(0, 300), reason });
  };

  // 1. Attachment hashes (VirusTotal).
  const hashes = [
    ...list.filter((i) => i.type === 'sha256').map((i) => i.value),
    ...(Array.isArray(parsed?.attachments) ? parsed.attachments.map((a) => a?.sha256) : [])
  ];
  for (const h of hashes) {
    const p = prepareIndicator(h, 'sha256');
    if (p.ok) push('virustotal', p.indicator, 'sha256');
  }

  // 2. URLs: rule-flagged first, then high, then medium confidence. Low (tracking
  //    pixels, non-public hosts) is left for on-demand lookups.
  const flagged = ruleFlagged(rules);
  const urlIocs = list
    .filter((i) => i.type === 'url')
    .map((i, idx) => {
      const href = canonicalHref(i.value);
      let host = '';
      try { host = href ? new URL(href).hostname.toLowerCase() : ''; } catch { /* ignore */ }
      const isFlagged = Boolean(href && (flagged.urls.has(href) || flagged.hosts.has(host)));
      return { ioc: i, idx, rank: isFlagged ? -1 : CONFIDENCE_RANK[i.confidence] ?? 2 };
    })
    .sort((a, b) => a.rank - b.rank || a.idx - b.idx);

  for (const { ioc, rank } of urlIocs) {
    if (rank > CONFIDENCE_RANK.medium) {
      skip(ioc.value, 'low_confidence');
      continue;
    }
    const p = prepareIndicator(ioc.value, 'url');
    if (!p.ok) {
      skip(p.display ?? ioc.value, p.reason);
      continue;
    }
    if (p.indicatorType === 'domain') {
      push('virustotal', p.indicator, 'domain'); // private auth/reset link: domain only
      skip(p.indicator, 'private_link_domain_only');
    } else {
      push('virustotal', p.indicator, 'url');
      push('urlhaus', p.indicator, 'url');
    }
  }

  // 3. Sender domain (VirusTotal), unless it is a free-mail provider.
  const sender = senderDomain(parsed, list);
  if (sender) {
    if (FREE_MAIL_DOMAINS.includes(sender)) skip(sender, 'free_mail_sender');
    else {
      const p = prepareIndicator(sender, 'domain');
      if (p.ok) push('virustotal', p.indicator, 'domain');
      else skip(p.display ?? sender, p.reason);
    }
  }

  // 4. Public IPv4 (AbuseIPDB): higher confidence first (origin hop is medium).
  const ips = list
    .filter((i) => i.type === 'ipv4')
    .map((i, idx) => ({ ioc: i, idx, rank: CONFIDENCE_RANK[i.confidence] ?? 2 }))
    .sort((a, b) => a.rank - b.rank || a.idx - b.idx);
  for (const { ioc } of ips) {
    const p = prepareIndicator(ioc.value, 'ipv4');
    if (p.ok) push('abuseipdb', p.indicator, 'ipv4');
    else skip(p.display ?? ioc.value, p.reason);
  }

  return plan;
}
