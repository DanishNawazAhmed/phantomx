// Builds the safe preview returned by POST /api/investigations/preview.
// Output is plain text: control and bidirectional-override characters are removed so a
// preview cannot spoof what the reader sees. Nothing is saved and nothing is fetched.

const PREVIEW_CHARS = 5000;

// C0 controls except tab and newline; DEL; C1 controls.
// eslint-disable-next-line no-control-regex
const CONTROL = /[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F-\u009F]/g;
// Bidi embeddings/overrides/isolates, marks, and zero-width characters.
const BIDI_AND_HIDDEN = /[؜​-‏‪-‮⁠-⁩﻿]/g;

export function sanitizeText(value) {
  if (typeof value !== 'string') return value ?? null;
  return value.replace(CONTROL, '').replace(BIDI_AND_HIDDEN, '');
}

function sanitizeAddress(addr) {
  if (!addr) return null;
  return {
    name: sanitizeText(addr.name ?? ''),
    address: sanitizeText(addr.address ?? ''),
    domain: addr.domain == null ? undefined : sanitizeText(addr.domain)
  };
}

/** @param {object} parsed ParsedEmail from parseEmail() */
export function buildPreview(parsed) {
  const to = (parsed.to ?? []).map((a) => ({ name: sanitizeText(a.name ?? ''), address: sanitizeText(a.address) }));
  return {
    metadata: {
      subject: sanitizeText(parsed.subject ?? ''),
      from: sanitizeAddress(parsed.from),
      to,
      replyTo: sanitizeAddress(parsed.replyTo),
      returnPath: parsed.returnPath ? { address: sanitizeText(parsed.returnPath.address), domain: sanitizeText(parsed.returnPath.domain) } : null,
      date: parsed.date ?? null,
      messageId: sanitizeText(parsed.messageId ?? null)
    },
    textPreview: sanitizeText(parsed.textBody ?? '').slice(0, PREVIEW_CHARS),
    hasHtml: Boolean(parsed.htmlBody),
    urlCount: (parsed.urls ?? []).length,
    attachments: (parsed.attachments ?? []).map((a) => ({
      filename: sanitizeText(a.filename),
      contentType: sanitizeText(a.contentType),
      size: a.size,
      sha256: a.sha256
    }))
  };
}
