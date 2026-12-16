/**
 * Module D: checks every indicator Gemini mentions against what PhantomX actually extracted.
 *
 *   verifyIocs(result, { parsed, auth, rules, iocs, threatIntel }) -> { result, dropped }
 *
 * An indicator (URL, email, IPv4, sha256, domain; plain or defanged) found in any string of the
 * AI result is kept only when it is backed by the extracted data. Otherwise it is replaced in the
 * text with UNVERIFIED_PLACEHOLDER and listed (defanged) in `dropped` (aiAnalysis.unverifiedIocsDropped).
 *
 * Accepted as verified:
 *   url    exact match, or same host + path (query ignored: the prompt redacts query values),
 *          or a bare origin whose host is a known domain
 *   domain a known host, or a parent domain of one (e.g. example.com for mail.example.com)
 *   email  a known address        ipv4 / sha256  exact match
 * Known values come from IOCs, parsed URLs / addresses / attachments, rule evidence,
 * auth results / Received hops and threat-intel indicators.
 * Pure function, no network.
 */
import { refang, defang } from '../ioc/defang.js';

export const UNVERIFIED_PLACEHOLDER = '[unverified indicator removed]';
const MAX_DROPPED = 50;
const MAX_SCAN = 20_000;
const MAX_KNOWN_STRINGS = 5_000;

const DOT = String.raw`(?:\.|\[\.\]|\(\.\)|\[dot\]|\(dot\))`;
const LABEL = '[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?';
const AT = String.raw`(?:@|\[@\]|\(@\)|\[at\]|\(at\))`;

// One combined, bounded pattern: URL | email | sha256 | IPv4 | domain (first alternative wins).
const TOKEN = new RegExp(
  [
    String.raw`(?<url>\b(?:h(?:tt|xx)ps?|f(?:t|x)p)(?:\[:\]|:)\/\/[^\s<>"'\x60]{1,2048})`,
    String.raw`(?<email>\b[A-Za-z0-9._%+-]{1,64}${AT}${LABEL}(?:${DOT}${LABEL}){1,10})`,
    String.raw`(?<sha>\b[A-Fa-f0-9]{64}\b)`,
    String.raw`(?<ip>\b\d{1,3}(?:${DOT}\d{1,3}){3}\b)`,
    String.raw`(?<domain>\b${LABEL}(?:${DOT}${LABEL}){1,10})`
  ].join('|'),
  'gi'
);

// Last labels that are file extensions, not TLDs ("invoice.pdf", "Node.js").
const FILE_EXTENSIONS = new Set([
  'pdf', 'exe', 'html', 'htm', 'js', 'zip', 'doc', 'docx', 'docm', 'xls', 'xlsx', 'xlsm', 'ppt', 'pptx', 'pptm',
  'png', 'jpg', 'jpeg', 'gif', 'txt', 'eml', 'iso', 'lnk', 'vbs', 'msi', 'bat', 'cmd', 'ps1', 'scr', 'rar', '7z',
  'csv', 'json', 'xml', 'img', 'dll', 'jar', 'py', 'sh', 'md', 'svg', 'one', 'hta', 'wsf', 'rtf', 'tmp', 'log'
]);

const TRAILING_CHARS = new Set([...'.,;:!?\'")]}>']);
const DEFANG_SUFFIXES = ['[.]', '(.)', '[dot]', '(dot)', '[@]'];

/** Strips trailing punctuation, but keeps a defanged "[.]" / "(.)" intact. Linear in the token length. */
function trimTrailing(token) {
  let end = token.length;
  while (end > 0 && TRAILING_CHARS.has(token[end - 1])
    && !DEFANG_SUFFIXES.some((s) => end >= s.length && token.slice(end - s.length, end).toLowerCase() === s)) {
    end -= 1;
  }
  return token.slice(0, end);
}

const lower = (s) => String(s ?? '').trim().toLowerCase();

function urlKeys(value) {
  let u;
  try {
    u = new URL(refang(value));
  } catch {
    return null;
  }
  if (!u.hostname) return null;
  const host = u.hostname.toLowerCase().replace(/\.$/, '');
  const path = u.pathname.replace(/\/+$/, '');
  return { full: `${host}${path}${u.search}`, hostPath: `${host}${path}`, host, bare: path === '' && !u.search };
}

function validDomain(d) {
  const labels = d.split('.');
  if (labels.length < 2) return false;
  const tld = labels[labels.length - 1];
  if (!/^(?:[a-z]{2,24}|xn--[a-z0-9-]{1,59})$/.test(tld)) return false;
  return !FILE_EXTENSIONS.has(tld);
}

function validIp(ip) {
  return ip.split('.').every((o) => /^\d{1,3}$/.test(o) && Number(o) <= 255);
}

/** Collects leaf strings (bounded) from nested objects / arrays. */
function leafStrings(value, out, depth = 0) {
  if (out.length >= MAX_KNOWN_STRINGS || depth > 6 || value === null || value === undefined) return;
  if (typeof value === 'string') out.push(value.slice(0, 4096));
  else if (typeof value === 'number') out.push(String(value));
  else if (Array.isArray(value)) for (const v of value) leafStrings(v, out, depth + 1);
  else if (typeof value === 'object') for (const v of Object.values(value)) leafStrings(v, out, depth + 1);
}

/** Builds the known-indicator sets from the deterministic pipeline output. */
export function buildKnownSet({ parsed, auth, rules, iocs, threatIntel } = {}) {
  const known = { urlFull: new Set(), urlHostPath: new Set(), domains: new Set(), emails: new Set(), ips: new Set(), hashes: new Set() };

  const addDomain = (d) => {
    const v = lower(refang(d)).replace(/\.$/, '');
    if (v) known.domains.add(v);
  };
  const addEmail = (e) => {
    const v = lower(refang(e));
    const at = v.lastIndexOf('@');
    if (at < 1) return;
    known.emails.add(v);
    addDomain(v.slice(at + 1));
  };
  const addUrl = (href) => {
    const k = urlKeys(href);
    if (!k) return;
    known.urlFull.add(k.full);
    known.urlHostPath.add(k.hostPath);
    addDomain(k.host);
    if (validIp(k.host) && /^\d+\.\d+\.\d+\.\d+$/.test(k.host)) known.ips.add(k.host);
  };

  const p = parsed ?? {};
  for (const u of Array.isArray(p.urls) ? p.urls : []) {
    addUrl(u?.href);
    if (u?.domain) addDomain(u.domain);
  }
  for (const a of [p.from, p.replyTo, p.returnPath]) if (a?.address) addEmail(a.address);
  for (const a of Array.isArray(p.attachments) ? p.attachments : []) if (a?.sha256) known.hashes.add(lower(a.sha256));

  for (const i of Array.isArray(iocs) ? iocs : []) {
    const v = String(i?.value ?? '');
    if (i?.type === 'url') addUrl(v);
    else if (i?.type === 'domain') addDomain(v);
    else if (i?.type === 'email') addEmail(v);
    else if (i?.type === 'ipv4') known.ips.add(lower(v));
    else if (i?.type === 'sha256') known.hashes.add(lower(v));
  }

  // Everything else: scan strings from rule evidence, auth results / hops and TI for indicator tokens.
  const strings = [];
  for (const r of Array.isArray(rules) ? rules : []) leafStrings(r?.evidence, strings);
  leafStrings(auth?.authResults, strings);
  leafStrings(auth?.receivedHops, strings);
  for (const t of Array.isArray(threatIntel) ? threatIntel : []) leafStrings(t?.indicator, strings);
  for (const s of strings) {
    for (const tok of tokenize(s)) {
      if (tok.kind === 'url') addUrl(tok.value);
      else if (tok.kind === 'email') addEmail(tok.value);
      else if (tok.kind === 'ip') known.ips.add(tok.value);
      else if (tok.kind === 'sha') known.hashes.add(tok.value);
      else addDomain(tok.value);
    }
  }
  return known;
}

/** Finds indicator tokens in a string. Returns { kind, value (refanged, lower-case for non-URLs), raw, index }. */
export function tokenize(text) {
  const s = String(text ?? '').slice(0, MAX_SCAN);
  const out = [];
  TOKEN.lastIndex = 0;
  for (const m of s.matchAll(TOKEN)) {
    const g = m.groups;
    const kind = g.url ? 'url' : g.email ? 'email' : g.sha ? 'sha' : g.ip ? 'ip' : 'domain';
    const raw = trimTrailing(m[0]);
    const value = kind === 'url' ? refang(raw) : lower(refang(raw));
    if (kind === 'domain' && !validDomain(value)) continue;
    if (kind === 'ip' && !validIp(value)) continue;
    if (kind === 'email' && !validDomain(value.slice(value.lastIndexOf('@') + 1))) continue;
    out.push({ kind, value, raw, index: m.index });
  }
  return out;
}

function isKnownDomain(domain, known) {
  if (known.domains.has(domain)) return true;
  for (const d of known.domains) if (d.endsWith(`.${domain}`)) return true;
  return false;
}

function isVerified(tok, known) {
  switch (tok.kind) {
    case 'url': {
      const k = urlKeys(tok.value);
      if (!k) return false;
      if (known.urlFull.has(k.full) || known.urlHostPath.has(k.hostPath)) return true;
      return k.bare && known.domains.has(k.host);
    }
    case 'email': return known.emails.has(tok.value);
    case 'ip': return known.ips.has(tok.value);
    case 'sha': return known.hashes.has(tok.value);
    default: return isKnownDomain(tok.value, known);
  }
}

function displayForm(tok) {
  const type = tok.kind === 'ip' ? 'ipv4' : tok.kind === 'sha' ? 'sha256' : tok.kind;
  return defang(tok.value, type);
}

/** Replaces unverified tokens in one string; records them in `dropped`. */
function cleanString(text, known, dropped) {
  const toks = tokenize(text);
  if (!toks.length) return text;
  let out = '';
  let last = 0;
  for (const tok of toks) {
    if (isVerified(tok, known)) continue;
    dropped.add(displayForm(tok));
    out += text.slice(last, tok.index) + UNVERIFIED_PLACEHOLDER;
    last = tok.index + tok.raw.length;
  }
  return last === 0 ? text : out + text.slice(last);
}

/**
 * @param {object} result validated AI result (aiOutputSchema output, without confidenceModifier)
 * @param {object} context { parsed, auth, rules, iocs, threatIntel }
 * @returns {{ result: object, dropped: string[] }}
 */
export function verifyIocs(result, context = {}) {
  const known = buildKnownSet(context);
  const dropped = new Set();
  const clean = (v) => (typeof v === 'string' ? cleanString(v, known, dropped) : v);
  const out = {};
  for (const [key, value] of Object.entries(result ?? {})) {
    if (key === 'mitreMappings' && Array.isArray(value)) {
      out[key] = value.map((m) => ({ techniqueId: m.techniqueId, rationale: clean(m.rationale) }));
    } else if (Array.isArray(value)) {
      out[key] = value.map(clean);
    } else {
      out[key] = clean(value);
    }
  }
  return { result: out, dropped: [...dropped].slice(0, MAX_DROPPED) };
}

export default verifyIocs;
