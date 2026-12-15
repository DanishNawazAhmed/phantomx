// Extracts http(s) links from an email body. Pure, no network: nothing is fetched or resolved.
import { registrableDomain } from '../detection/domains.js';

const MAX_URLS = 500;
const MAX_HREF_LENGTH = 2048;

const ENTITIES = { amp: '&', lt: '<', gt: '>', quot: '"', apos: "'", '#39': "'", nbsp: ' ' };

function decodeEntities(text) {
  return text.replace(/&(#39|amp|lt|gt|quot|apos|nbsp);/gi, (_, name) => ENTITIES[name.toLowerCase()] ?? _);
}

// [^<>] (not [^>]) keeps tag stripping linear: a run of "<" with no ">" cannot
// make every "<" rescan to the end of the input.
function stripTags(html) {
  return decodeEntities(html.replace(/<[^<>]*>/g, ' ')).replace(/\s+/g, ' ').trim();
}

const TRAILING_PUNCTUATION = '.,;:!?';

/** Linear replacement for .replace(/[.,;:!?]+$/, ''), which is quadratic on long punctuation runs. */
function trimTrailingPunctuation(s) {
  let end = s.length;
  while (end > 0 && TRAILING_PUNCTUATION.includes(s[end - 1])) end -= 1;
  return s.slice(0, end);
}

const MAX_TAG_LENGTH = 8192;
const MAX_ANCHOR_TEXT = 4096;
const HREF_ATTR = /\bhref\s*=\s*(["'])(.*?)\1/i;

/** True when position i of `lower` starts an `<a` tag (`<a` followed by whitespace, `>` or `/`). */
function isAnchorStart(lower, i) {
  const next = lower[i + 2];
  return next === '>' || next === '/' || /\s/.test(next ?? '');
}

/**
 * Anchors as { href, text } in document order. Linear scan instead of one large regex:
 * the old /<a ...>([\s\S]*?)<\/a>/ rescanned the rest of the body for every unclosed
 * anchor, so a few thousand "<a href=...>" without "</a>" took tens of seconds.
 * Each search pointer below only moves forward, so total work is O(n).
 */
function scanAnchors(html) {
  const lower = html.toLowerCase();
  const n = lower.length;
  const anchors = [];
  let gt = -1; // cached position of the next '>' (valid while gt >= current tag start)
  let close = -1; // cached position of the next real '</a' close tag; n = none left
  let pos = 0;
  while (pos < n) {
    const start = lower.indexOf('<a', pos);
    if (start === -1) break;
    pos = start + 2;
    if (!isAnchorStart(lower, start)) continue;
    if (gt < start) gt = lower.indexOf('>', start);
    if (gt === -1) break; // no '>' anywhere after this point: no more complete tags
    if (gt - start > MAX_TAG_LENGTH) continue;
    const href = HREF_ATTR.exec(html.slice(start, gt + 1));
    if (!href) continue;
    if (close !== n && close <= gt) {
      let from = gt + 1;
      close = n;
      for (;;) {
        const c = lower.indexOf('</a', from);
        if (c === -1) break;
        const after = lower[c + 3];
        if (after === '>' || /\s/.test(after ?? '')) { close = c; break; }
        from = c + 3; // "</abbr>" and similar
      }
    }
    const textStart = gt + 1;
    anchors.push({ href: href[2], text: html.slice(textStart, Math.min(close, textStart + MAX_ANCHOR_TEXT)) });
  }
  return anchors;
}

function hostOf(href) {
  try {
    const u = new URL(href);
    if (u.protocol !== 'http:' && u.protocol !== 'https:') return null;
    return u.hostname.toLowerCase() || null;
  } catch {
    return null;
  }
}

/** Host shown in anchor text, if the text itself looks like a URL or domain. */
function hostFromDisplay(text) {
  if (!text) return null;
  if (/^https?:\/\//i.test(text)) return hostOf(text);
  const m = /^(?:[a-z0-9-]+\.)+[a-z]{2,}(?=[\/\s:?#]|$)/i.exec(text.trim());
  return m ? m[0].toLowerCase() : null;
}

function isMismatch(displayHost, hrefHost) {
  if (!displayHost || !hrefHost) return false;
  const a = registrableDomain(displayHost);
  const b = registrableDomain(hrefHost);
  return Boolean(a && b && a !== b);
}

/**
 * @param {{ textBody?: string, htmlBody?: string|null }} bodies
 * @returns {{ href: string, displayText: string, domain: string, mismatch: boolean, source: 'text'|'html' }[]}
 */
export function extractUrls({ textBody = '', htmlBody = null } = {}) {
  const out = [];
  const seen = new Set();

  const add = (href, displayText, source) => {
    if (out.length >= MAX_URLS) return;
    const trimmed = href.trim().slice(0, MAX_HREF_LENGTH);
    const domain = hostOf(trimmed);
    if (!domain) return;
    if (seen.has(trimmed)) return;
    seen.add(trimmed);
    const shown = (displayText ?? '').trim().slice(0, MAX_HREF_LENGTH);
    out.push({
      href: trimmed,
      displayText: shown,
      domain,
      mismatch: isMismatch(hostFromDisplay(shown), domain),
      source
    });
  };

  // Anchor hrefs and anchor text, so the plain-text scan does not count the same link twice.
  const known = new Set();

  if (htmlBody) {
    for (const a of scanAnchors(htmlBody)) {
      if (out.length >= MAX_URLS) break;
      const href = decodeEntities(a.href).trim();
      const text = stripTags(a.text);
      known.add(href);
      known.add(text);
      add(href, text, 'html');
    }
  }

  const bare = /https?:\/\/[^\s<>"'\])]+/gi;
  let t;
  while ((t = bare.exec(textBody)) !== null) {
    const cleaned = trimTrailingPunctuation(t[0]);
    if (known.has(cleaned) || known.has(t[0])) continue;
    add(cleaned, t[0], 'text');
  }

  return out;
}
