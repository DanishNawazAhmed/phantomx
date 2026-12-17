// Parses a raw .eml (or a pasted body) in memory. Nothing is written to disk and no network call is made.
import { createHash } from 'node:crypto';
import { simpleParser } from 'mailparser';
import { HttpError } from '../../utils/httpError.js';
import { extractUrls } from './extractUrls.js';
import { normalizeDomain, domainOfAddress } from '../detection/domains.js';
import { hasBidiControl, stripBidi } from '../../utils/bidi.js';

const TEXT_LIMIT = 200_000;
const HTML_LIMIT = 500_000;
const HEADER_LINE = /^[A-Za-z0-9-]+:/;
const KNOWN_HEADER = /^(from|subject|to|cc|date|message-id|received|return-path|reply-to|mime-version|content-type|authentication-results)\s*:/i;

const invalid = (message) => new HttpError(400, 'INVALID_EMAIL', message);

function looksBinary(buf) {
  const sample = buf.subarray(0, 8192);
  let odd = 0;
  for (const b of sample) {
    if (b === 0) return true;
    if (b < 32 && b !== 9 && b !== 10 && b !== 12 && b !== 13) odd += 1;
  }
  return sample.length > 0 && odd / sample.length > 0.1;
}

/** Returns the header lines when the input starts with a header block, otherwise null (body-only paste). */
function headerBlock(raw) {
  const lines = raw.split(/\r?\n/);
  let i = 0;
  while (i < lines.length && lines[i].trim() === '') i += 1;
  if (i >= lines.length || !HEADER_LINE.test(lines[i])) return null;
  const block = [];
  for (let j = i; j < lines.length && lines[j].trim() !== ''; j += 1) block.push(lines[j]);
  return block.some((l) => KNOWN_HEADER.test(l)) ? block : null;
}

function normalizeAddress(raw) {
  if (typeof raw !== 'string') return null;
  const value = raw.trim();
  const at = value.lastIndexOf('@');
  if (at < 1 || at === value.length - 1) return null;
  const domain = normalizeDomain(value.slice(at + 1));
  if (!domain || /[\s<>"]/.test(domain)) return null;
  return `${value.slice(0, at)}@${domain}`;
}

function withDomain(entry) {
  const address = normalizeAddress(entry?.address ?? '');
  if (!address) return null;
  return { name: String(entry.name ?? '').trim(), address, domain: domainOfAddress(address) };
}

// Address headers are short; capping the input keeps the two unanchored regexes below
// from going quadratic on a huge header value with no "@" (ReDoS).
const MAX_ADDRESS_HEADER = 1000;

function bareAddress(value) {
  if (typeof value !== 'string') return null;
  const text = value.slice(0, MAX_ADDRESS_HEADER);
  const m = /<([^<>\s]+@[^<>\s]+)>/.exec(text) ?? /([^\s<>"',;]+@[^\s<>"',;]+)/.exec(text);
  return m ? m[1] : null;
}

function valueOf(line) {
  const idx = line.indexOf(':');
  return (idx === -1 ? line : line.slice(idx + 1)).trim();
}

function flattenAddresses(field) {
  if (!field) return [];
  const groups = Array.isArray(field) ? field : [field];
  return groups.flatMap((g) => (Array.isArray(g.value) ? g.value : []));
}

function stripTags(html) {
  // [^<>] keeps this linear on input full of "<" with no ">" (ReDoS).
  return html.replace(/<[^<>]*>/g, ' ').replace(/[ \t]+/g, ' ').trim();
}

// Fallback filename scan limits. Every loop and regex below is bounded, so hostile input stays linear.
// The scan reads every line (no early stop), so a padded message cannot push an attachment past the scan.
const SCAN_MAX_HEADER_TEXT = 4_096;
const SCAN_MAX_ATTACHMENTS = 1_000;
const PART_HEADER = /^(content-disposition|content-type)[ \t]*:/i;
const FILENAME_PARAM = /;[ \t]*filename(\*?)[ \t]*=[ \t]*(?:"([^"\r\n]{1,255})"|([^;"\s]{1,255}))/i;
const NAME_PARAM = /;[ \t]*name(\*?)[ \t]*=[ \t]*(?:"([^"\r\n]{1,255})"|([^;"\s]{1,255}))/i;
const MIME_TYPE = /^([a-z0-9][a-z0-9.+-]{0,63}\/[a-z0-9][a-z0-9.+-]{0,63})$/i;

/** Maps a mailparser error message to a parseWarnings code. */
function warningFor(err) {
  const message = String(err?.message ?? '');
  if (/child nodes/i.test(message)) return 'mime_child_limit_exceeded';
  if (/header size/i.test(message)) return 'header_too_large';
  return 'parser_error';
}

function paramValue(text, re) {
  const m = re.exec(text);
  if (!m) return null;
  let value = (m[2] ?? m[3] ?? '').trim();
  if (m[1] === '*') {
    // RFC 2231 form: charset'lang'percent-encoded value
    value = value.replace(/^[^']*'[^']*'/, '');
    try { value = decodeURIComponent(value); } catch { /* keep the raw value */ }
  }
  return value || null;
}

/**
 * Fallback only: recovers attachment filenames from part headers when mailparser gives up.
 * Groups header lines into blocks (blank line = block end), so body text is never read as a header.
 * Hashes and sizes are unknown here, so they are null.
 */
function scanPartFilenames(raw) {
  const blocks = [];
  let block = [];
  let current = null;
  for (const line of raw.split(/\r?\n/)) {
    if (line.trim() === '') {
      if (block.length) blocks.push(block);
      block = [];
      current = null;
    } else if (/^[ \t]/.test(line)) {
      if (current && current.text.length < SCAN_MAX_HEADER_TEXT) current.text += ` ${line.trim()}`;
    } else if (PART_HEADER.test(line) && block.length < 20) {
      current = { key: line.slice(0, line.indexOf(':')).trim().toLowerCase(), text: line };
      block.push(current);
    } else {
      current = null;
    }
  }
  if (block.length) blocks.push(block);

  const found = [];
  for (const b of blocks) {
    const disposition = b.find((h) => h.key === 'content-disposition');
    const type = b.find((h) => h.key === 'content-type');
    const filename = (disposition && paramValue(disposition.text, FILENAME_PARAM))
      ?? (type && paramValue(type.text, NAME_PARAM));
    if (!filename) continue;
    const mime = type ? valueOf(type.text).split(';')[0].trim().toLowerCase() : '';
    found.push({
      filename,
      contentType: MIME_TYPE.test(mime) ? mime : 'application/octet-stream',
      size: null,
      sha256: null
    });
    if (found.length >= SCAN_MAX_ATTACHMENTS) break;
  }
  return found;
}

/** Fallback when mailparser throws: split header and body at the first blank line, parse by hand. */
function manualParse(raw) {
  const m = /\r?\n\r?\n/.exec(raw);
  const headerPart = m ? raw.slice(0, m.index) : raw;
  const body = m ? raw.slice(m.index + m[0].length) : '';
  const unfolded = [];
  for (const line of headerPart.split(/\r?\n/)) {
    if (/^[ \t]/.test(line) && unfolded.length) unfolded[unfolded.length - 1] += ` ${line.trim()}`;
    else unfolded.push(line);
  }
  const headerLines = [];
  for (const line of unfolded) {
    const idx = line.indexOf(':');
    if (idx <= 0) continue;
    headerLines.push({ key: line.slice(0, idx).trim().toLowerCase(), line });
  }
  const get = (key) => headerLines.find((h) => h.key === key);
  const fromLine = get('from');
  const from = fromLine ? parseBareAddressHeader(valueOf(fromLine.line)) : null;
  const dateLine = get('date');
  const date = dateLine ? Date.parse(valueOf(dateLine.line)) : NaN;
  return {
    headerLines,
    from,
    subject: get('subject') ? valueOf(get('subject').line) : '',
    messageId: get('message-id') ? valueOf(get('message-id').line) : null,
    date: Number.isNaN(date) ? null : new Date(date),
    textBody: body,
    htmlBody: null,
    attachments: scanPartFilenames(raw)
  };
}

function parseBareAddressHeader(value) {
  const address = bareAddress(value);
  const name = value.slice(0, MAX_ADDRESS_HEADER).replace(/<[^<>]*>/, '').replace(/"/g, '').trim();
  return withDomain({ name: address && name === address ? '' : name, address });
}

function headerValues(parsed) {
  return (parsed.headerLines ?? [])
    .map(({ key, line }) => ({ key: String(key ?? '').toLowerCase(), value: valueOf(String(line ?? '')) }))
    .filter((h) => h.key);
}

/** Date comes from the raw Date header only. mailparser substitutes "now" when it is missing or invalid, so it is not used. */
function dateFromRaw(rawLines) {
  const line = rawLines.find((h) => h.key === 'date');
  if (!line || !line.value) return null;
  const t = Date.parse(line.value);
  return Number.isNaN(t) ? null : new Date(t);
}

function returnPathFrom(parsed, rawLines) {
  const h = parsed.headers?.get?.('return-path');
  let candidate = null;
  if (h && typeof h === 'object' && Array.isArray(h.value)) candidate = h.value[0]?.address ?? null;
  else if (typeof h === 'string') candidate = bareAddress(h);
  if (!candidate) {
    const line = rawLines.find((l) => l.key === 'return-path');
    candidate = line ? bareAddress(line.value) : null;
  }
  const address = normalizeAddress(candidate ?? '');
  return address ? { address, domain: domainOfAddress(address) } : null;
}

function attachmentInfo(a) {
  const content = Buffer.isBuffer(a.content) ? a.content : Buffer.alloc(0);
  return {
    filename: a.filename || 'attachment',
    contentType: a.contentType || 'application/octet-stream',
    size: typeof a.size === 'number' ? a.size : content.length,
    sha256: createHash('sha256').update(content).digest('hex')
  };
}

/** Display names can carry bidi controls too; addresses are already normalised. */
function cleanAddress(addr) {
  if (!addr || typeof addr !== 'object') return addr;
  return typeof addr.name === 'string' ? { ...addr, name: stripBidi(addr.name) } : addr;
}

function cleanAttachment(a) {
  if (!a || typeof a !== 'object') return a;
  const filename = typeof a.filename === 'string' ? a.filename : '';
  return { ...a, filename: stripBidi(filename) || 'attachment', hadBidiOverride: hasBidiControl(filename) };
}

function finish({
  sizeBytes, subject, messageId, date, from, to, replyTo, returnPath, textBody, htmlBody, attachments, headers,
  parseStatus = 'complete', parseWarnings = []
}) {
  const text = (textBody ?? '').slice(0, TEXT_LIMIT);
  const html = htmlBody ? htmlBody.slice(0, HTML_LIMIT) : null;
  // Phase 8 A8 (D-03): bidi controls are removed from the fields that are stored and displayed,
  // and their presence is kept as a flag for the detection rules (R-ATT-007, R-SE-006).
  const rawSubject = subject ?? '';
  return {
    subject: stripBidi(rawSubject),
    subjectHadBidiOverride: hasBidiControl(rawSubject),
    messageId: messageId ?? null,
    date: date instanceof Date && !Number.isNaN(date.getTime()) ? date.toISOString() : null,
    from: cleanAddress(from) ?? null,
    to: (to ?? []).map(cleanAddress),
    replyTo: cleanAddress(replyTo) ?? null,
    returnPath: returnPath ?? null,
    textBody: text,
    htmlBody: html,
    // Review F6: link text is displayed, so bidi controls are removed; href stays raw for IOC matching.
    urls: extractUrls({ textBody: text, htmlBody: html }).map((u) => ({ ...u, displayText: stripBidi(u.displayText) })),
    attachments: (attachments ?? []).map(cleanAttachment),
    sizeBytes,
    headers: { raw: headers ?? [] },
    // 'partial' means mailparser could not read the whole MIME tree; attachments may be missing.
    parseStatus,
    parseWarnings
  };
}

/**
 * @param {Buffer|string} input raw .eml bytes/text, or a pasted body
 * @param {{ maxBytes?: number }} [options]
 * @returns {Promise<object>} ParsedEmail (see docs/phase3/interfaces.md)
 * @throws {HttpError} 400 INVALID_EMAIL for empty, binary, or oversize input
 */
export async function parseEmail(input, { maxBytes } = {}) {
  let buf;
  if (Buffer.isBuffer(input)) buf = input;
  else if (typeof input === 'string') buf = Buffer.from(input, 'utf8');
  else throw invalid('Input must be text');

  if (buf.length === 0 || buf.toString('utf8').trim() === '') throw invalid('Email is empty');
  if (maxBytes && buf.length > maxBytes) throw invalid('Email exceeds the size limit');
  if (looksBinary(buf)) throw invalid('Input looks like binary data, not an email');

  const sizeBytes = buf.length;
  const raw = buf.toString('utf8').replace(/^﻿/, '');

  // Body-only paste: mailparser would read the first line as a header, so skip it.
  if (!headerBlock(raw)) {
    const looksHtml = /<(html|body|a|p|div|table)\b/i.test(raw);
    return finish({
      sizeBytes,
      subject: '',
      textBody: looksHtml ? stripTags(raw) : raw,
      htmlBody: looksHtml ? raw : null,
      headers: []
    });
  }

  let parsed;
  let parseError = null;
  try {
    // Phase 8 A10 (D-05): no text-to-HTML conversion, so "@word" in a text part is never turned into a
    // twitter.com link and text-part URLs keep their own source (textBody) instead of body_html.
    parsed = await simpleParser(buf, { skipTextLinks: true, skipTextToHtml: true });
  } catch (err) {
    parsed = null;
    parseError = err;
  }

  if (!parsed) {
    const manual = manualParse(raw);
    const lines = manual.headerLines.map(({ key, line }) => ({ key, value: valueOf(line) }));
    const replyLine = lines.find((h) => h.key === 'reply-to');
    return finish({
      sizeBytes,
      subject: manual.subject,
      messageId: manual.messageId,
      date: manual.date,
      from: manual.from,
      replyTo: replyLine ? parseBareAddressHeader(replyLine.value) : null,
      returnPath: returnPathFrom({}, lines),
      textBody: manual.textBody,
      htmlBody: manual.htmlBody,
      attachments: manual.attachments,
      headers: lines,
      parseStatus: 'partial',
      parseWarnings: [warningFor(parseError)]
    });
  }

  const rawLines = headerValues(parsed);
  return finish({
    sizeBytes,
    subject: typeof parsed.subject === 'string' ? parsed.subject : '',
    messageId: typeof parsed.messageId === 'string' ? parsed.messageId : null,
    date: dateFromRaw(rawLines),
    from: withDomain(flattenAddresses(parsed.from)[0]),
    to: flattenAddresses(parsed.to)
      .map((a) => withDomain(a))
      .filter(Boolean)
      .map(({ name, address }) => ({ name, address })),
    replyTo: withDomain(flattenAddresses(parsed.replyTo)[0]),
    returnPath: returnPathFrom(parsed, rawLines),
    textBody: typeof parsed.text === 'string' ? parsed.text : '',
    htmlBody: typeof parsed.html === 'string' && parsed.html ? parsed.html : null,
    attachments: (parsed.attachments ?? []).map(attachmentInfo),
    headers: rawLines
  });
}
