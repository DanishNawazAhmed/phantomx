// Extracts http(s) links from an email body. Pure, no network: nothing is fetched or resolved.
import { registrableDomain } from '../detection/domains.js';

const MAX_URLS = 500;
const MAX_HREF_LENGTH = 2048;

const ENTITIES = { amp: '&', lt: '<', gt: '>', quot: '"', apos: "'", '#39': "'", nbsp: ' ' };

function decodeEntities(text) {
  return text.replace(/&(#39|amp|lt|gt|quot|apos|nbsp);/gi, (_, name) => ENTITIES[name.toLowerCase()] ?? _);
}

function stripTags(html) {
  return decodeEntities(html.replace(/<[^>]*>/g, ' ')).replace(/\s+/g, ' ').trim();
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
    const anchor = /<a\b[^>]*?\bhref\s*=\s*(["'])(.*?)\1[^>]*>([\s\S]*?)<\/a\s*>/gi;
    let m;
    while ((m = anchor.exec(htmlBody)) !== null) {
      const href = decodeEntities(m[2]).trim();
      const text = stripTags(m[3]);
      known.add(href);
      known.add(text);
      add(href, text, 'html');
    }
  }

  const bare = /https?:\/\/[^\s<>"'\])]+/gi;
  let t;
  while ((t = bare.exec(textBody)) !== null) {
    const cleaned = t[0].replace(/[.,;:!?]+$/, '');
    if (known.has(cleaned) || known.has(t[0])) continue;
    add(cleaned, t[0], 'text');
  }

  return out;
}
