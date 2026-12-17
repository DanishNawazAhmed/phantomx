import DOMPurify from 'dompurify';
import { defangText } from './format.js';

// Threat model T01: email HTML is hostile. Sanitised here, then rendered only inside <iframe sandbox="" srcDoc>.
const FORBID_TAGS = [
  'script', 'style', 'link', 'meta', 'base', 'object', 'embed', 'svg', 'math', 'input', 'button', 'textarea',
  'select', 'option', 'form', 'iframe', 'frame', 'frameset', 'audio', 'video', 'source', 'track', 'picture',
  'template', 'noscript', 'portal', 'applet', 'dialog'
];
const FORBID_ATTR = ['srcset', 'action', 'formaction', 'background', 'poster', 'ping', 'xlink:href', 'target', 'usemap'];

let hooked = false;
function installHooks() {
  if (hooked) return;
  hooked = true;
  DOMPurify.addHook('afterSanitizeAttributes', (node) => {
    // Links never navigate: the destination becomes a defanged tooltip.
    if (node.hasAttribute?.('href')) {
      const href = node.getAttribute('href') ?? '';
      node.removeAttribute('href');
      if (node.tagName === 'A' && href) node.setAttribute('title', `Link (disabled): ${defangText(href).slice(0, 500)}`);
    }
    // No remote loads (tracking pixels, beacons): only inline data: images survive.
    if (node.hasAttribute?.('src')) {
      const src = node.getAttribute('src') ?? '';
      if (!/^data:image\/(png|gif|jpeg|webp);base64,/i.test(src)) {
        node.removeAttribute('src');
        if (node.tagName === 'IMG') node.setAttribute('alt', `[remote image blocked]${node.getAttribute('alt') ? ` ${node.getAttribute('alt')}` : ''}`);
      }
    }
    // Inline CSS may not fetch anything. Backslash escapes (u\72l) and image-set() are dropped too (Phase 6 review P6-2).
    if (node.hasAttribute?.('style') && /url\s*\(|image-set|expression\s*\(|@import|\\/i.test(node.getAttribute('style'))) node.removeAttribute('style');
  });
}

/** Returns sanitised HTML body content (string). */
export function sanitizeEmailHtml(html) {
  installHooks();
  return DOMPurify.sanitize(String(html ?? ''), {
    FORBID_TAGS,
    FORBID_ATTR,
    ALLOW_DATA_ATTR: false,
    ALLOW_UNKNOWN_PROTOCOLS: false,
    WHOLE_DOCUMENT: false,
    RETURN_TRUSTED_TYPE: false
  });
}

// Defence in depth: the srcdoc document itself forbids every load except inline data: images.
const FRAME_CSP = "default-src 'none'; img-src data:; style-src 'unsafe-inline'; font-src 'none'; form-action 'none'; base-uri 'none'";

/** Full srcdoc document for the sandboxed preview iframe. */
export function buildPreviewDocument(html) {
  return `<!doctype html><html><head><meta charset="utf-8"><meta http-equiv="Content-Security-Policy" content="${FRAME_CSP}">` +
    '<style>body{font:14px/1.5 system-ui,sans-serif;color:#111;background:#fff;margin:12px;word-break:break-word}img,table,pre{max-width:100%}img{height:auto}pre{white-space:pre-wrap}a{color:#1d4ed8;text-decoration:underline;cursor:not-allowed}</style>' +
    `</head><body>${sanitizeEmailHtml(html)}</body></html>`;
}
