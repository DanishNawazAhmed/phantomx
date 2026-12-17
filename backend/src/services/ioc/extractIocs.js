/**
 * Module G: IOC extraction.
 *
 *   extractIocs(parsed, auth) -> IocCandidate[]
 *   IocCandidate = { value, defangedValue, type, sourceLocation,
 *                    reputationStatus: 'not_checked', confidence, evidence }
 *
 * - `parsed` is the ParsedEmail shape (docs/phase3/interfaces.md).
 * - `auth` is the output of analyzeAuth(); only `auth.receivedHops` is used.
 *   When it is missing, the Received chain is parsed here as a fallback.
 * - Deduplicated on (type, value); the first source wins. Sources are visited
 *   in this order: From, Reply-To, Return-Path, To, Received hops,
 *   X-Originating-IP style headers, attachments, links (parsed.urls),
 *   HTML resources (src/action/srcset/css url()), then a plain-text scan.
 * - Private / reserved IPv4 addresses are never emitted.
 * - URLs and domains whose host fails isPublicUrlHost (IPv6 literals,
 *   private or non-canonical numeric IPv4, .local/.internal/.lan/.home.arpa/
 *   .localhost and similar, single-label names) are kept with confidence
 *   'low' and evidence "non-public host, excluded from external lookups".
 *   Phase 4 threat intel must call isPublicUrlHost before any request.
 * - Sender and recipient addresses are recorded with low confidence and are
 *   never flagged: every candidate starts as reputationStatus 'not_checked'.
 *
 * Pure, synchronous, no network, no DNS. Regexes use bounded quantifiers.
 */
import { defang } from './defang.js';
import { isPublicIPv4, normalizeIPv4, isValidIPv4, classifyUrlHost } from './ipFilters.js';
import { parseReceivedHops } from '../email/receivedHops.js';
import { stripBidi } from '../../utils/bidi.js';

export const MAX_IOCS = 500;
export const EVIDENCE_MAX = 300;
const MAX_URL_LENGTH = 2048;
const MAX_SCAN_CHARS = 500000;

const IP_HEADER_KEYS = ['x-originating-ip', 'x-sender-ip', 'x-forwarded-for', 'x-real-ip'];
const ALLOWED_URL_SCHEMES = new Set(['http:', 'https:', 'ftp:']);

const HIGH_RISK_EXT = new Set(['exe', 'scr', 'js', 'vbs', 'lnk', 'iso', 'bat', 'cmd', 'ps1', 'msi', 'hta', 'jar']);
const MEDIUM_RISK_EXT = new Set(['html', 'htm', 'zip', 'rar', '7z', 'docm', 'xlsm', 'pptm', 'dotm', 'xltm', 'img', 'vhd']);

const DOMAIN_RE = /^(?=.{1,253}$)(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])$/;
const SHA256_RE = /^[a-f0-9]{64}$/;
const EMAIL_STRICT_RE = /^[a-z0-9.!#$%&'*+/=?^_`{|}~-]{1,64}@[a-z0-9.-]{1,253}$/;

const TEXT_URL_RE = /\b(?:https?|ftp):\/\/[^\s<>"'`]{1,2048}/gi;
const TEXT_EMAIL_RE = /[A-Za-z0-9._%+-]{1,64}@(?:[A-Za-z0-9-]{1,63}\.){1,10}[A-Za-z]{2,63}\b/g;
const TEXT_IPV4_RE = /(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?!\.?\d)/g;

const HTML_ATTR_RE = /\b(src|action|formaction|background|poster|data)\s*=\s*(?:"([^"]{0,2048})"|'([^']{0,2048})'|([^\s"'>]{1,2048}))/gi;
const HTML_SRCSET_RE = /\bsrcset\s*=\s*(?:"([^"]{0,4096})"|'([^']{0,4096})')/gi;
const CSS_URL_RE = /url\(\s*["']?([^"')\s]{1,2048})["']?\s*\)/gi;
const RAW_HOST_RE = /^[a-z][a-z0-9+.-]{0,31}:[/\\]{2}(?:[^@/\\?#]{0,1024}@)?(\[[^\]]{0,64}\]|[^:/\\?#]{0,253})/i;
const NON_PUBLIC_NOTE = 'non-public host, excluded from external lookups';

// ---------------------------------------------------------------- helpers --

function str(v) {
  return typeof v === 'string' ? v : '';
}

function clip(s, max = EVIDENCE_MAX) {
  const t = str(s).replace(/\s+/g, ' ').trim();
  return t.length > max ? `${t.slice(0, max - 3)}...` : t;
}

function decodeBasicEntities(s) {
  return s
    .replace(/&amp;/gi, '&')
    .replace(/&quot;/gi, '"')
    .replace(/&#0*39;|&#x0*27;|&apos;/gi, "'")
    .replace(/&#x0*2f;|&#0*47;/gi, '/')
    .replace(/&#x0*3a;|&#0*58;/gi, ':');
}

function trimTrailingPunctuation(s) {
  let out = s;
  while (out.length && '.,;:!?)]}\'"'.includes(out[out.length - 1])) out = out.slice(0, -1);
  return out;
}

/** Lowercased domain without trailing dot, or null when not a hostname. */
export function normalizeDomain(d) {
  const s = str(d).trim().toLowerCase().replace(/\.$/, '');
  return DOMAIN_RE.test(s) && !isValidIPv4(s) ? s : null;
}

/** Lowercased email address, or null. */
export function normalizeEmail(e) {
  const s = str(e).trim().toLowerCase();
  if (!EMAIL_STRICT_RE.test(s)) return null;
  const domain = s.slice(s.lastIndexOf('@') + 1);
  return normalizeDomain(domain) ? s : null;
}

/** Approximate registrable domain (last two labels). Used only for confidence. */
function baseDomain(domain) {
  const d = normalizeDomain(domain);
  if (!d) return null;
  return d.split('.').slice(-2).join('.');
}

function extensionOf(filename) {
  const name = str(filename).trim().toLowerCase();
  const dot = name.lastIndexOf('.');
  return dot > 0 && dot < name.length - 1 ? name.slice(dot + 1) : '';
}

function attachmentConfidence(filename) {
  const ext = extensionOf(filename);
  if (HIGH_RISK_EXT.has(ext)) return 'high';
  if (MEDIUM_RISK_EXT.has(ext)) return 'medium';
  return 'low';
}

/** Parse a URL string into { href, hostname, protocol, hasUserinfo } or null. */
function parseUrl(raw) {
  const s = trimTrailingPunctuation(decodeBasicEntities(str(raw).trim()));
  if (!s || s.length > MAX_URL_LENGTH) return null;
  let u;
  try {
    u = new URL(s);
  } catch {
    return null;
  }
  const m = RAW_HOST_RE.exec(s);
  return {
    href: u.href,
    protocol: u.protocol,
    hostname: u.hostname.replace(/^\[|\]$/g, '').toLowerCase().replace(/\.$/, ''),
    // Host as written, before WHATWG rewrites e.g. "017.0.0.1" to "15.0.0.1".
    rawHost: m ? m[1] : '',
    hasUserinfo: Boolean(u.username || u.password),
    raw: s,
  };
}

/**
 * Host check for a parsed URL. Both the normalised and the as-written host
 * must be public: a numeric form such as "017.0.0.1" or "0xC6.51.100.1" is
 * ambiguous across resolvers, so it is never looked up even when WHATWG
 * turns it into a public dotted quad.
 */
function urlHostStatus(u) {
  const norm = classifyUrlHost(u.hostname);
  if (!norm.isPublic) return norm;
  const raw = u.rawHost.toLowerCase().replace(/\.$/, '');
  if (raw && raw !== u.hostname && isValidIPv4(u.hostname)) {
    return { isPublic: false, reason: `non-canonical numeric IPv4 form "${clip(u.rawHost, 60)}"` };
  }
  return norm;
}

function headerValues(parsed, key) {
  const raw = parsed && parsed.headers && Array.isArray(parsed.headers.raw) ? parsed.headers.raw : [];
  const out = [];
  for (const h of raw.slice(0, 1000)) {
    if (h && typeof h.key === 'string' && h.key.toLowerCase() === key) {
      out.push(typeof h.value === 'string' ? h.value : str(h.value && h.value.text));
    }
  }
  return out;
}

// -------------------------------------------------------------- collector --

function createCollector() {
  const seen = new Set();
  const items = [];
  return {
    items,
    full: () => items.length >= MAX_IOCS,
    add(type, rawValue, sourceLocation, confidence, rawEvidence) {
      // Phase 8 A8 (D-03): bidi controls never reach a stored IOC value or its evidence.
      const value = stripBidi(rawValue);
      const evidence = stripBidi(rawEvidence);
      if (!value || items.length >= MAX_IOCS) return false;
      const key = `${type}\u0000${value}`;
      if (seen.has(key)) return false;
      seen.add(key);
      items.push({
        value,
        defangedValue: defang(value, type),
        type,
        sourceLocation,
        reputationStatus: 'not_checked',
        confidence,
        evidence: clip(evidence),
      });
      return true;
    },
  };
}

function addEmail(c, address, sourceLocation, confidence, evidence) {
  const email = normalizeEmail(address);
  if (!email) return null;
  c.add('email', email, sourceLocation, confidence, evidence);
  return email;
}

function addDomain(c, domain, sourceLocation, confidence, evidence) {
  const d = normalizeDomain(domain);
  if (!d) return null;
  const host = classifyUrlHost(d);
  if (host.isPublic) c.add('domain', d, sourceLocation, confidence, evidence);
  else c.add('domain', d, sourceLocation, 'low', `${evidence}; ${NON_PUBLIC_NOTE} (${host.reason})`);
  return d;
}

function addIp(c, ip, sourceLocation, confidence, evidence) {
  const n = normalizeIPv4(ip);
  if (!n || !isPublicIPv4(n)) return null; // private / reserved never emitted
  c.add('ipv4', n, sourceLocation, confidence, evidence);
  return n;
}

/** Add a URL plus its host (domain or public IPv4). */
function addUrl(c, raw, sourceLocation, confidence, evidence) {
  const u = parseUrl(raw);
  if (!u) return;
  if (u.protocol === 'mailto:') {
    let addr = u.raw.slice('mailto:'.length).split('?')[0] || '';
    try { addr = decodeURIComponent(addr); } catch { /* keep raw */ }
    addEmail(c, addr, sourceLocation, 'medium', `mailto: link in message body (${clip(u.raw, 120)})`);
    return;
  }
  if (!ALLOWED_URL_SCHEMES.has(u.protocol)) return; // javascript:, data:, cid:, tel: ...
  const hostIsIp = isValidIPv4(u.hostname);
  const host = urlHostStatus(u);
  let conf = confidence;
  let ev = evidence;
  if (hostIsIp && host.isPublic) conf = 'high';
  if (u.hasUserinfo) {
    conf = 'high';
    ev = `${ev}; URL contains userinfo before "@", real host is ${u.hostname}`;
  }
  if (!host.isPublic) {
    conf = 'low';
    ev = `${ev}; ${NON_PUBLIC_NOTE} (${host.reason})`;
  }
  c.add('url', u.href, sourceLocation, conf, ev);
  const hostEv = `Host of URL ${clip(u.href, 150)}`;
  if (hostIsIp) {
    if (host.isPublic) addIp(c, u.hostname, sourceLocation, conf, hostEv); // never emit an ambiguous or private IP
  } else {
    addDomain(c, u.hostname, sourceLocation, conf, hostEv);
  }
}

// ------------------------------------------------------------ extraction --

function fromHeaders(c, parsed) {
  const from = parsed.from || null;
  const fromBase = from ? baseDomain(from.domain || str(from.address).split('@')[1]) : null;

  if (from && from.address) {
    addEmail(c, from.address, 'from', 'low', 'From header address (ordinary sender; recorded, not flagged)');
    addDomain(c, from.domain || str(from.address).split('@')[1], 'from', 'low', 'Sender domain from the From header');
  }

  const replyTo = parsed.replyTo || null;
  if (replyTo && replyTo.address) {
    const rtDomain = replyTo.domain || str(replyTo.address).split('@')[1];
    const differs = Boolean(fromBase && baseDomain(rtDomain) && baseDomain(rtDomain) !== fromBase);
    const conf = differs ? 'medium' : 'low';
    const ev = differs
      ? `Reply-To address; its domain differs from the From domain (${fromBase})`
      : 'Reply-To address (same domain as From)';
    addEmail(c, replyTo.address, 'reply_to', conf, ev);
    addDomain(c, rtDomain, 'reply_to', conf, `Domain of the Reply-To address${differs ? ' (differs from From)' : ''}`);
  }

  const rp = parsed.returnPath || null;
  if (rp && rp.address) {
    const rpDomain = rp.domain || str(rp.address).split('@')[1];
    addEmail(c, rp.address, 'return_path', 'low', 'Return-Path (envelope sender) address');
    addDomain(c, rpDomain, 'return_path', 'low', 'Domain of the Return-Path address');
  }

  for (const r of Array.isArray(parsed.to) ? parsed.to.slice(0, 100) : []) {
    if (r && r.address) addEmail(c, r.address, 'header', 'low', 'Recipient address from the To header (recorded, not flagged)');
  }
}

function fromReceived(c, parsed, auth) {
  const hops = auth && Array.isArray(auth.receivedHops) ? auth.receivedHops : parseReceivedHops(parsed);
  const publicHops = hops.filter((h) => h && h.ip && isPublicIPv4(h.ip));
  const originIndex = publicHops.reduce((max, h) => (Number(h.index) > max ? Number(h.index) : max), -1);
  for (const h of publicHops) {
    const origin = Number(h.index) === originIndex;
    const ev = `Received hop ${h.index}${origin ? ' (earliest public hop, likely origin)' : ''}: from ${h.from || '?'} by ${h.by || '?'}`;
    addIp(c, h.ip, 'received_hop', origin ? 'medium' : 'low', ev);
  }
}

function fromIpHeaders(c, parsed) {
  for (const key of IP_HEADER_KEYS) {
    for (const v of headerValues(parsed, key)) {
      const matches = str(v).slice(0, 1000).match(TEXT_IPV4_RE) || [];
      for (const ip of matches.slice(0, 10)) addIp(c, ip, 'header', 'medium', `${key} header: ${clip(v, 120)}`);
    }
  }
}

function fromAttachments(c, parsed) {
  for (const a of Array.isArray(parsed.attachments) ? parsed.attachments.slice(0, 100) : []) {
    if (!a) continue;
    const filename = str(a.filename).trim();
    const conf = filename ? attachmentConfidence(filename) : 'low';
    const meta = `${a.contentType || 'unknown type'}, ${Number.isFinite(a.size) ? `${a.size} bytes` : 'size unknown'}`;
    if (filename) c.add('filename', filename.slice(0, 255), 'attachment', conf, `Attachment file name (${meta})`);
    const hash = str(a.sha256).trim().toLowerCase();
    if (SHA256_RE.test(hash)) {
      c.add('sha256', hash, 'attachment', conf, `SHA-256 of attachment ${filename || '(unnamed)'} (${meta})`);
    }
  }
}

function fromLinks(c, parsed) {
  const displayOnly = linkTextOnlyUrls(parsed);
  for (const l of Array.isArray(parsed.urls) ? parsed.urls.slice(0, 1000) : []) {
    if (!l || !l.href) continue;
    if (l.source !== 'html') {
      const p = parseUrl(l.href);
      if (p && displayOnly.has(p.href)) continue; // visible text of a disguised HTML link
    }
    const loc = l.source === 'html' ? 'body_html' : 'body_text';
    const shown = clip(l.displayText, 120);
    const ev = l.mismatch
      ? `Link text "${shown}" points to a different domain`
      : `Link in the ${l.source === 'html' ? 'HTML' : 'text'} body${shown ? ` (text: "${shown}")` : ''}`;
    addUrl(c, l.href, loc, l.mismatch ? 'high' : 'medium', ev);
    if (c.full()) return;
  }
}

function fromHtmlResources(c, parsed) {
  const html = str(parsed.htmlBody).slice(0, MAX_SCAN_CHARS);
  if (!html) return;
  let m;
  HTML_ATTR_RE.lastIndex = 0;
  while ((m = HTML_ATTR_RE.exec(html)) !== null && !c.full()) {
    const attr = m[1].toLowerCase();
    const val = m[2] ?? m[3] ?? m[4] ?? '';
    if (!/^\s*(?:https?|ftp):\/\//i.test(val)) continue;
    const isForm = attr === 'action' || attr === 'formaction';
    addUrl(c, val, 'body_html', isForm ? 'high' : 'low',
      isForm ? `HTML form ${attr} target (submitted data goes here)` : `Remote resource in HTML ${attr}= (loads when rendered; possible tracking)`);
  }
  HTML_SRCSET_RE.lastIndex = 0;
  while ((m = HTML_SRCSET_RE.exec(html)) !== null && !c.full()) {
    for (const cand of (m[1] ?? m[2] ?? '').split(',').slice(0, 20)) {
      const url = cand.trim().split(/\s+/)[0];
      if (/^(?:https?|ftp):\/\//i.test(url)) addUrl(c, url, 'body_html', 'low', 'Remote image in HTML srcset (possible tracking)');
    }
  }
  CSS_URL_RE.lastIndex = 0;
  while ((m = CSS_URL_RE.exec(html)) !== null && !c.full()) {
    if (/^(?:https?|ftp):\/\//i.test(m[1])) addUrl(c, m[1], 'body_html', 'low', 'Remote resource in CSS url() (possible tracking)');
  }
}

/**
 * Normalised hrefs and visible link texts from parsed.urls. A text-body URL
 * that is only the visible text of a link (e.g. "https://www.brand.com" shown
 * over a lookalike href, which html-to-text copies into textBody) is not an
 * IOC on its own: the href is.
 */
function linkTextOnlyUrls(parsed) {
  const hrefs = new Set();
  const texts = new Set();
  for (const l of Array.isArray(parsed.urls) ? parsed.urls.slice(0, 1000) : []) {
    if (!l || l.source !== 'html') continue;
    const h = parseUrl(l.href);
    if (h) hrefs.add(h.href);
    const t = parseUrl(l.displayText);
    if (t) texts.add(t.href);
  }
  for (const h of hrefs) texts.delete(h);
  return texts;
}

function fromText(c, parsed) {
  let text = str(parsed.textBody).slice(0, MAX_SCAN_CHARS);
  if (!text) return;
  const displayOnly = linkTextOnlyUrls(parsed);
  for (const u of (text.match(TEXT_URL_RE) || []).slice(0, 1000)) {
    if (c.full()) return;
    const p = parseUrl(u);
    if (p && displayOnly.has(p.href)) continue;
    addUrl(c, u, 'body_text', 'medium', 'URL in the plain-text body');
  }
  // Blank out URLs so "https://brand.com@evil.test" is not also read as an email address.
  text = text.replace(TEXT_URL_RE, (m) => ' '.repeat(m.length));
  for (const e of (text.match(TEXT_EMAIL_RE) || []).slice(0, 500)) {
    if (c.full()) return;
    addEmail(c, e, 'body_text', 'medium', 'Email address mentioned in the message body');
  }
  for (const ip of (text.match(TEXT_IPV4_RE) || []).slice(0, 500)) {
    if (c.full()) return;
    addIp(c, ip, 'body_text', 'medium', 'IPv4 address mentioned in the message body');
  }
}

/**
 * Extract deduplicated IOC candidates from a ParsedEmail.
 * Never throws on partial / malformed input; returns [] for no input.
 */
export function extractIocs(parsed, auth) {
  if (!parsed || typeof parsed !== 'object') return [];
  const c = createCollector();
  fromHeaders(c, parsed);
  fromReceived(c, parsed, auth);
  fromIpHeaders(c, parsed);
  fromAttachments(c, parsed);
  fromLinks(c, parsed);
  fromHtmlResources(c, parsed);
  fromText(c, parsed);
  return c.items;
}

export default extractIocs;
