/**
 * Module C (part): Received header chain parser + small header text helpers.
 *
 * Pure functions, no network, no DNS. Every helper is written as a linear scan
 * (or uses only bounded / non-ambiguous regexes) so hostile, oversized or
 * garbage headers cannot cause catastrophic regex backtracking.
 *
 * Shared contract (docs/phase3/interfaces.md):
 *   receivedHops = [{ index, from, by, ip, date, raw }]
 *   index 0 = closest to recipient (top-most Received header);
 *   ip = first valid IPv4 in the hop, or null.
 */

/** Max chars of a single header value we look at. Longer values are cut. */
export const MAX_HEADER_VALUE = 8192;
/** Max number of raw header entries scanned. */
export const MAX_HEADERS = 1000;
/** Max Received hops returned. */
export const MAX_HOPS = 100;
/** Evidence / raw snippets are truncated to this many chars (contract). */
export const EVIDENCE_MAX = 500;

/** Truncate a string to `max` chars. */
export function truncate(str, max = EVIDENCE_MAX) {
  const s = typeof str === 'string' ? str : '';
  return s.length > max ? s.slice(0, max) : s;
}

/**
 * Normalise a header value: coerce to string, cap length, unfold (RFC 5322
 * folding = CRLF followed by WSP) and collapse all whitespace to single spaces.
 */
export function cleanValue(value) {
  let s;
  if (typeof value === 'string') s = value;
  else if (value === null || value === undefined) s = '';
  else if (typeof value === 'object' && typeof value.text === 'string') s = value.text; // tolerate mailparser-style objects
  else s = String(value);
  if (s.length > MAX_HEADER_VALUE) s = s.slice(0, MAX_HEADER_VALUE);
  return s.replace(/\s+/g, ' ').trim();
}

/**
 * Return the raw header list as [{ key, value }] with lowercased keys and
 * cleaned values. Tolerates a missing / malformed `headers` object.
 */
export function rawHeaderList(parsed) {
  const raw = parsed && parsed.headers && Array.isArray(parsed.headers.raw) ? parsed.headers.raw : [];
  const out = [];
  const n = Math.min(raw.length, MAX_HEADERS);
  for (let i = 0; i < n; i += 1) {
    const h = raw[i];
    if (!h || typeof h.key !== 'string') continue;
    out.push({ key: h.key.trim().toLowerCase(), value: cleanValue(h.value) });
  }
  return out;
}

/** All cleaned values for one header name, in original (top-first) order. */
export function headerValues(headers, name) {
  const key = name.toLowerCase();
  const out = [];
  for (const h of headers) if (h.key === key) out.push(h.value);
  return out;
}

/**
 * Split `str` on `sep` characters that are outside (nested) parenthesised
 * comments and outside double-quoted strings. Linear scan.
 */
export function splitTopLevel(str, sep = ';') {
  const parts = [];
  let depth = 0;
  let inQuote = false;
  let start = 0;
  for (let i = 0; i < str.length; i += 1) {
    const c = str[i];
    if (c === '\\') { i += 1; continue; }
    if (inQuote) { if (c === '"') inQuote = false; continue; }
    if (c === '"' && depth === 0) { inQuote = true; continue; }
    if (c === '(') { depth += 1; continue; }
    if (c === ')') { if (depth > 0) depth -= 1; continue; }
    if (c === sep && depth === 0) {
      parts.push(str.slice(start, i));
      start = i + 1;
    }
  }
  parts.push(str.slice(start));
  return parts.map((p) => p.trim()).filter((p) => p.length > 0);
}

/**
 * Remove (nested) comments from `str`. Returns the text without comments and
 * the list of top-level comment bodies. An unclosed "(" swallows the rest of
 * the string as a comment. Linear scan.
 */
export function extractComments(str) {
  let text = '';
  const comments = [];
  let depth = 0;
  let current = '';
  let inQuote = false;
  for (let i = 0; i < str.length; i += 1) {
    const c = str[i];
    if (depth === 0) {
      if (inQuote) {
        text += c;
        if (c === '\\' && i + 1 < str.length) { text += str[i + 1]; i += 1; } else if (c === '"') inQuote = false;
        continue;
      }
      if (c === '"') { inQuote = true; text += c; continue; }
      if (c === '(') { depth = 1; current = ''; text += ' '; continue; }
      text += c;
      continue;
    }
    // inside a comment
    if (c === '\\' && i + 1 < str.length) { current += str[i + 1]; i += 1; continue; }
    if (c === '(') { depth += 1; current += c; continue; }
    if (c === ')') {
      depth -= 1;
      if (depth === 0) { comments.push(current.trim()); current = ''; } else current += c;
      continue;
    }
    current += c;
  }
  if (depth > 0 && current.trim()) comments.push(current.trim());
  return { text: text.replace(/\s+/g, ' ').trim(), comments };
}

// Bounded quantifiers only: constant work per start position -> linear.
const IPV4_RE = /(?<![\d.])(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(?!\.?\d)/g;

/** First syntactically valid IPv4 (each octet 0-255) in `str`, or null. */
export function firstIPv4(str) {
  if (!str) return null;
  IPV4_RE.lastIndex = 0;
  let m;
  while ((m = IPV4_RE.exec(str)) !== null) {
    const octets = [m[1], m[2], m[3], m[4]];
    if (octets.every((o) => Number(o) <= 255 && !(o.length > 1 && o[0] === '0'))) {
      return octets.map(Number).join('.');
    }
  }
  return null;
}

/** Strip a trailing angle bracket / punctuation from a host token. */
function cleanHostToken(tok) {
  if (!tok) return null;
  let s = 0;
  let e = tok.length;
  while (s < e && (tok[s] === '<' || tok[s] === '[')) s += 1;
  while (e > s && '>];,'.includes(tok[e - 1])) e -= 1;
  return e > s ? truncate(tok.slice(s, e), 255) : null;
}

/** Parse the date part (after the last top-level ';') of a Received value. */
function parseHopDate(value) {
  const parts = splitTopLevel(value, ';');
  if (parts.length < 2) return null;
  const tail = extractComments(parts[parts.length - 1]).text;
  if (!tail || tail.length > 100) return null;
  const d = new Date(tail);
  return Number.isNaN(d.getTime()) ? null : d;
}

/**
 * Parse one Received header value into { from, by, ip, date, raw }.
 * Never throws.
 */
export function parseReceived(value, index = 0) {
  const raw = cleanValue(value);
  const parts = splitTopLevel(raw, ';');
  const main = parts.length > 1 ? parts.slice(0, -1).join('; ') : raw;
  const { text } = extractComments(main);
  // RFC 5321 order is "from X ... by Y ...": "from" only counts as the first
  // token, and "by" only as the first token or after a real from-clause, so
  // free text like "garbage without from or by" yields nulls.
  const tokens = text.split(' ');
  let from = null;
  let by = null;
  const hasFrom = tokens.length > 1 && tokens[0].toLowerCase() === 'from';
  if (hasFrom) from = cleanHostToken(tokens[1]);
  for (let i = hasFrom ? 2 : 0; i < tokens.length - 1; i += 1) {
    if (tokens[i].toLowerCase() === 'by') { by = cleanHostToken(tokens[i + 1]); break; }
    if (!hasFrom) break;
  }
  return {
    index,
    from,
    by,
    ip: firstIPv4(main),
    date: parseHopDate(raw),
    raw: truncate(raw),
  };
}

/**
 * Build the Received hop chain from ParsedEmail-like input
 * (`parsed.headers.raw`) or from an already-cleaned header list.
 * index 0 = top-most Received header (closest to the recipient).
 */
export function parseReceivedHops(parsedOrHeaders) {
  const headers = Array.isArray(parsedOrHeaders) ? parsedOrHeaders : rawHeaderList(parsedOrHeaders);
  const values = headerValues(headers, 'received').slice(0, MAX_HOPS);
  return values.map((v, i) => parseReceived(v, i));
}

export default parseReceivedHops;
