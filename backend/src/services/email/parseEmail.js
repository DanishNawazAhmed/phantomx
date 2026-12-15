// Parses a raw .eml (or a pasted body) in memory. Nothing is written to disk and no network call is made.
import { createHash } from 'node:crypto';
import { simpleParser } from 'mailparser';
import { HttpError } from '../../utils/httpError.js';
import { extractUrls } from './extractUrls.js';
import { normalizeDomain, domainOfAddress } from '../detection/domains.js';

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

function bareAddress(text) {
  if (typeof text !== 'string') return null;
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
  return html.replace(/<[^>]*>/g, ' ').replace(/[ \t]+/g, ' ').trim();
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
    attachments: []
  };
}

function parseBareAddressHeader(value) {
  const address = bareAddress(value);
  const name = value.replace(/<[^>]*>/, '').replace(/"/g, '').trim();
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

function finish({ sizeBytes, subject, messageId, date, from, to, replyTo, returnPath, textBody, htmlBody, attachments, headers }) {
  const text = (textBody ?? '').slice(0, TEXT_LIMIT);
  const html = htmlBody ? htmlBody.slice(0, HTML_LIMIT) : null;
  return {
    subject: subject ?? '',
    messageId: messageId ?? null,
    date: date instanceof Date && !Number.isNaN(date.getTime()) ? date.toISOString() : null,
    from: from ?? null,
    to: to ?? [],
    replyTo: replyTo ?? null,
    returnPath: returnPath ?? null,
    textBody: text,
    htmlBody: html,
    urls: extractUrls({ textBody: text, htmlBody: html }),
    attachments: attachments ?? [],
    sizeBytes,
    headers: { raw: headers ?? [] }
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
  try {
    parsed = await simpleParser(buf);
  } catch {
    parsed = null;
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
      headers: lines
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
