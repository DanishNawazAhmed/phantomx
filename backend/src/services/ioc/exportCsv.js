/**
 * Module G: CSV export for IOCs (GET /api/iocs/export?format=csv).
 *
 * Safety (threat model T17, OWASP CSV injection):
 *  - any cell starting with = + - @ TAB or CR is prefixed with a single quote
 *  - every field is double-quoted and embedded quotes are doubled (RFC 4180),
 *    so commas, quotes and newlines inside values cannot break the row
 *  - defanged values are the default
 * Pure function: returns a string, the controller sets headers / filename.
 */
import { defang } from './defang.js';

export const CSV_COLUMNS = Object.freeze([
  'value', 'type', 'sourceLocation', 'reputationStatus', 'confidence', 'evidence', 'investigationId',
]);

const DANGEROUS_FIRST_CHARS = new Set(['=', '+', '-', '@', '\t', '\r']);

/** Prefix a formula-like cell with ' so spreadsheet apps treat it as text. */
export function neutralizeCell(value) {
  if (value === null || value === undefined) return '';
  const s = typeof value === 'string' ? value : String(value);
  return s.length > 0 && DANGEROUS_FIRST_CHARS.has(s[0]) ? `'${s}` : s;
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
      value, ioc.type, ioc.sourceLocation, ioc.reputationStatus, ioc.confidence, ioc.evidence, investigationId,
    ].map(csvField).join(','));
  }
  return `${rows.join('\r\n')}\r\n`;
}

export default toCsv;
