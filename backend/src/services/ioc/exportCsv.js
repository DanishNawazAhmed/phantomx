/**
 * Module G: CSV export for IOCs (GET /api/iocs/export?format=csv).
 *
 * Safety (threat model T17, OWASP CSV injection):
 *  - any cell starting with = + - @ (ASCII, full-width or small-form, also after leading spaces or
 *    invisible format characters), TAB, CR or LF is prefixed with a single quote
 *  - bidi controls are removed from every cell (Phase 8, finding D-03)
 *  - every field is double-quoted and embedded quotes are doubled (RFC 4180),
 *    so commas, quotes and newlines inside values cannot break the row
 *  - defanged values are the default
 * Pure function: returns a string, the controller sets headers / filename.
 */
import { defang } from './defang.js';
import { defangText, knownDomainsRegex } from '../reports/buildReport.js';
import { stripBidi } from '../../utils/bidi.js';

/**
 * Evidence is free text ("Host of URL https://evil.test/x"), so a defanged export must defang it too:
 * every URL, email address and IPv4 in it, plus the IOC's own domain.
 */
export function defangEvidence(ioc) {
  if (typeof ioc?.evidence !== 'string' || !ioc.evidence) return ioc?.evidence ?? null;
  const own = ['url', 'domain', 'email'].includes(ioc.type) ? [{ type: ioc.type, value: String(ioc.value ?? '') }] : [];
  return defangText(ioc.evidence, knownDomainsRegex({ iocs: own }));
}

export const CSV_COLUMNS = Object.freeze([
  'value', 'type', 'sourceLocation', 'reputationStatus', 'confidence', 'evidence', 'investigationId',
]);

// Phase 8 A14 (D-14): full-width = + - @ (U+FF1D, U+FF0B, U+FF0D, U+FF20), which some locales
// auto-convert, and a leading LF are treated like their ASCII forms.
const DANGEROUS_FIRST_CHARS = new Set(['=', '+', '-', '@', '\t', '\r', '\n', '\uFF1D', '\uFF0B', '\uFF0D', '\uFF20']);
const FORMULA_START = new Set(['=', '+', '-', '@']);
const LEADING_SPACE_OR_FORMAT = /^[\s\p{Cf}]+/u;

/**
 * Review F7: a spreadsheet may skip leading spaces (NBSP, U+3000) or invisible format characters
 * (ZWNJ) and may fold compatibility forms (small-form U+FE62/FE63/FE66/FE6B, full-width) to ASCII.
 * So a normalised copy (NFKC, leading whitespace and \p{Cf} removed) is checked too.
 */
function looksLikeFormula(s) {
  if (DANGEROUS_FIRST_CHARS.has(s[0])) return true;
  const folded = s.normalize('NFKC').replace(LEADING_SPACE_OR_FORMAT, '');
  return folded.length > 0 && FORMULA_START.has(folded[0]);
}

/** Strip bidi controls, then prefix a formula-like cell with ' so spreadsheet apps treat it as text. */
export function neutralizeCell(value) {
  if (value === null || value === undefined) return '';
  const s = stripBidi(typeof value === 'string' ? value : String(value));
  return s.length > 0 && looksLikeFormula(s) ? `'${s}` : s;
}

/** Neutralise, then quote one CSV field. */
export function csvField(value) {
  return `"${neutralizeCell(value).replace(/"/g, '""')}"`;
}

/**
 * Serialise IOCs (IocCandidate objects or Ioc documents) to CSV text.
 * @param {Array<object>} iocs
 * @param {{ defanged?: boolean }} [options] defanged defaults to true
 * @returns {string} header row + one row per IOC, CRLF line endings
 */
export function toCsv(iocs, { defanged = true } = {}) {
  const rows = [CSV_COLUMNS.map(csvField).join(',')];
  for (const ioc of Array.isArray(iocs) ? iocs : []) {
    if (!ioc || typeof ioc !== 'object') continue;
    let value = ioc.value ?? '';
    if (defanged) value = ioc.defangedValue || defang(String(value), ioc.type);
    const investigationId = ioc.investigationId == null ? '' : String(ioc.investigationId);
    rows.push([
      value, ioc.type, ioc.sourceLocation, ioc.reputationStatus, ioc.confidence, defanged ? defangEvidence(ioc) : ioc.evidence, investigationId,
    ].map(csvField).join(','));
  }
  return `${rows.join('\r\n')}\r\n`;
}

export default toCsv;
