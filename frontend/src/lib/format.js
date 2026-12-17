// Shared display helpers and label maps. Values come from the backend enums (docs/phase1 §3).

export const RISK_LEVELS = ['low', 'moderate', 'high', 'critical'];
export const FEEDBACK_LABELS = ['confirmed_phishing', 'false_positive', 'legitimate', 'needs_investigation'];
export const IOC_TYPES = ['url', 'domain', 'ipv4', 'email', 'filename', 'sha256'];
export const REPUTATION = ['malicious', 'suspicious', 'clean', 'unknown', 'not_checked'];
export const TI_PROVIDERS = ['virustotal', 'urlhaus', 'abuseipdb'];
export const TI_VERDICTS = ['malicious', 'suspicious', 'clean', 'unknown'];

const LABELS = {
  confirmed_phishing: 'Confirmed phishing',
  false_positive: 'False positive',
  legitimate: 'Legitimate',
  needs_investigation: 'Needs investigation',
  not_checked: 'Not checked',
  ipv4: 'IPv4',
  sha256: 'SHA-256',
  url: 'URL',
  virustotal: 'VirusTotal',
  urlhaus: 'URLhaus',
  abuseipdb: 'AbuseIPDB',
  skipped_no_consent: 'Skipped (no consent)',
  rate_limited: 'Rate limited',
  not_found: 'Not found',
  body_text: 'Body (text)',
  body_html: 'Body (HTML)',
  received_hop: 'Received hop',
  reply_to: 'Reply-To',
  return_path: 'Return-Path'
};

/** Human label for an enum value: known map, else "snake_case" → "Snake case". */
export function label(value) {
  if (value === null || value === undefined || value === '') return '—';
  const v = String(value);
  if (LABELS[v]) return LABELS[v];
  const s = v.replace(/_/g, ' ');
  return s.charAt(0).toUpperCase() + s.slice(1);
}

/** Tone used by <Badge>: critical | high | moderate | info | safe | neutral. */
export function riskTone(level) {
  return { critical: 'critical', high: 'high', moderate: 'moderate', low: 'safe' }[level] ?? 'neutral';
}
export function verdictTone(v) {
  return { malicious: 'critical', suspicious: 'moderate', clean: 'safe', unknown: 'neutral', not_checked: 'neutral' }[v] ?? 'neutral';
}
export function authTone(result) {
  return { pass: 'safe', fail: 'critical', softfail: 'moderate', neutral: 'neutral', none: 'moderate', unknown: 'neutral' }[result] ?? 'neutral';
}
export function severityTone(s) {
  return { critical: 'critical', high: 'high', medium: 'moderate', moderate: 'moderate', low: 'info', info: 'info' }[s] ?? 'neutral';
}
export function feedbackTone(l) {
  return { confirmed_phishing: 'critical', false_positive: 'moderate', legitimate: 'safe', needs_investigation: 'info' }[l] ?? 'neutral';
}

export function formatDate(value, { time = true } = {}) {
  if (!value) return '—';
  const d = new Date(value);
  if (Number.isNaN(d.getTime())) return '—';
  return time
    ? d.toLocaleString(undefined, { year: 'numeric', month: 'short', day: '2-digit', hour: '2-digit', minute: '2-digit' })
    : d.toLocaleDateString(undefined, { year: 'numeric', month: 'short', day: '2-digit' });
}

export function formatBytes(n) {
  if (!Number.isFinite(n)) return '—';
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / 1024 / 1024).toFixed(1)} MB`;
}

export function formatPercent(x) {
  return x === null || x === undefined || Number.isNaN(x) ? '—' : `${Math.round(x * 100)}%`;
}

const URL_RE = /\b(?:https?|ftp):\/\/[^\s<>"']+/gi;
const EMAIL_RE = /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g;
const IPV4_RE = /\b(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}\b/g;

/** Display-only defanging of URLs, email addresses and IPv4 addresses inside free text (idempotent). */
export function defangText(value) {
  if (value === null || value === undefined) return '';
  return String(value)
    .replace(URL_RE, (u) => u.replace(/^http/i, (m) => (m === 'HTTP' ? 'HXXP' : 'hxxp')).replace(/^ftp/i, 'fxp').replace(/\./g, '[.]'))
    .replace(EMAIL_RE, (e) => e.replace('@', '[@]').replace(/\./g, '[.]'))
    .replace(IPV4_RE, (ip) => ip.replace(/\./g, '[.]'));
}

/**
 * Removes Unicode bidi controls that can visually reorder text: embeddings/overrides U+202A–202E, isolates U+2066–2069,
 * marks U+200E/200F and the Arabic letter mark U+061C, plus invisible padding U+200B, U+2060 and U+FEFF.
 * Same set as backend utils/bidi.js. ZWNJ/ZWJ (U+200C/200D) are kept: real scripts and emoji need them.
 */
// eslint-disable-next-line no-misleading-character-class
const BIDI_CONTROLS = /[\u061C\u200B\u200E\u200F\u202A-\u202E\u2060\u2066-\u2069\uFEFF]/g;
export const stripBidi = (s) => (s === null || s === undefined ? s : String(s).replace(BIDI_CONTROLS, ''));

/** Display string for an address object { name, address }. */
export function addr(a) {
  if (!a) return '—';
  if (a.name && a.address) return `${a.name} <${a.address}>`;
  return a.address || a.name || '—';
}
