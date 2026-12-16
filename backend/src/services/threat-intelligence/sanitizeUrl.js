/**
 * Module E: URL privacy sanitiser (scoring-and-rules.md §8, SPEC Module E).
 *
 * Runs before any URL goes to VirusTotal or URLhaus:
 * - removes query parameters named token, code, auth, key, session, reset,
 *   password, sig, and close variants (access_token, session_id, api_key,
 *   signature, pwd, otp, jwt ...), plus personal identifiers (user, email ...);
 * - removes userinfo (user:pass@) and the #fragment (often carries tokens);
 * - marks private auth / reset links as domain-only: only the host is sent.
 *
 * Pure, no network. Remaining parameters keep their original encoding and
 * order so the VirusTotal URL ID stays stable.
 */

export const SENSITIVE_PARAMS = Object.freeze(['token', 'code', 'auth', 'key', 'session', 'reset', 'password', 'sig']);

// Matched as a whole name segment (split on non-alphanumerics) or whole compact name.
const SENSITIVE_WORDS = new Set([
  ...SENSITIVE_PARAMS,
  'signature', 'sid', 'sessionid', 'apikey', 'accesstoken', 'idtoken', 'authtoken', 'pwd', 'passwd', 'pass',
  'passcode', 'otp', 'jwt', 'secret', 'ticket', 'nonce', 'state', 'credential', 'credentials', 'saml', 'samlresponse',
  'oobcode', 'magic', 'login', 'hash'
]);
// Personal identifiers: removed so names / addresses never reach public databases.
const PERSONAL_WORDS = new Set([
  'user', 'username', 'userid', 'uid', 'email', 'mail', 'emailaddress', 'account', 'acct', 'recipient', 'phone', 'mobile',
  'name', 'firstname', 'lastname', 'fullname', 'customer', 'customerid', 'member', 'memberid', 'subscriber'
]);
// Long words also match inside a compact name ("resettoken", "x_session_key").
const SENSITIVE_SUBSTRINGS = ['token', 'session', 'password', 'passwd', 'reset', 'secret', 'signature', 'apikey', 'credential'];
// Removing one of these marks the link as a private reset / auth link.
const DOMAIN_ONLY_PARAMS = /reset|password|passwd|pwd|oobcode|magic|otp|passcode|saml|ticket|jwt/;

const AUTH_PATH_RE = /(?:^|[/_.\-])(?:reset|resetpassword|password|passwd|forgot|forgotpassword|recover|recovery|magic[-_]?link|one[-_]?time|onetime|unsubscribe|oauth2?|authorize|sso|saml|invite|invitation|activate|activation|confirm[-_]?email|verify[-_]?email|email[-_]?verification)(?:[/_.\-]|$)/i;
const JWT_RE = /(?:^|\/)eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}/;
const OPAQUE_SEGMENT_RE = /^[A-Za-z0-9_-]{32,}$/;

const ALLOWED_SCHEMES = new Set(['http:', 'https:', 'ftp:']);
const RAW_HOST_RE = /^[a-z][a-z0-9+.-]{0,31}:[/\\]{2}(?:[^@/\\?#]{0,1024}@)?(\[[^\]]{0,64}\]|[^:/\\?#]{0,253})/i;
const IPV4_HOST_RE = /^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$/;
export const MAX_SANITIZED_URL_LENGTH = 2048;

function decodeName(raw) {
  try {
    return decodeURIComponent(raw.replace(/\+/g, ' ')).toLowerCase();
  } catch {
    return raw.toLowerCase();
  }
}

/** Why a query parameter name is removed: 'sensitive' | 'personal' | null. */
export function paramRemovalKind(name) {
  const n = decodeName(String(name ?? ''));
  const compact = n.replace(/[^a-z0-9]/g, '');
  if (!compact) return null;
  const segments = n.split(/[^a-z0-9]+/).filter(Boolean);
  if (SENSITIVE_WORDS.has(compact) || segments.some((s) => SENSITIVE_WORDS.has(s))) return 'sensitive';
  if (SENSITIVE_SUBSTRINGS.some((w) => compact.includes(w))) return 'sensitive';
  if (PERSONAL_WORDS.has(compact) || segments.some((s) => PERSONAL_WORDS.has(s))) return 'personal';
  return null;
}

// An email address anywhere in a value or path: phishing kits pre-fill the victim's
// address under any name (?e=, ?q=, ?to=, /victim@corp.com/), not only "email".
const EMAIL_LIKE_RE = /[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9-]{1,63}(?:\.[A-Za-z0-9-]{1,63}){1,10}/;
const BASE64_VALUE_RE = /^[A-Za-z0-9+/_-]{8,1024}={0,2}$/;

/** True when a raw query value carries an email address, plain, percent-encoded or base64. */
export function valueHasEmail(rawValue) {
  const v = decodeName(String(rawValue ?? '').slice(0, 2048));
  if (EMAIL_LIKE_RE.test(v)) return true;
  const raw = String(rawValue ?? '');
  if (!BASE64_VALUE_RE.test(raw)) return false;
  try {
    return EMAIL_LIKE_RE.test(Buffer.from(raw.replace(/-/g, '+').replace(/_/g, '/'), 'base64').toString('latin1'));
  } catch {
    return false;
  }
}

function hasOpaqueTokenSegment(pathname) {
  if (JWT_RE.test(pathname)) return true;
  return pathname.split('/').some((seg) => OPAQUE_SEGMENT_RE.test(seg) && /\d/.test(seg) && /[A-Za-z]/.test(seg));
}

/**
 * Sanitise a URL for external lookups.
 * Returns { ok: false, reason } or
 * { ok: true, url, host, domainOnly, removedParams, strippedUserinfo, strippedFragment, domainOnlyReason }.
 * When domainOnly is true, `url` is null: only `host` may be sent.
 */
export function sanitizeUrl(raw) {
  if (typeof raw !== 'string') return { ok: false, reason: 'invalid_url' };
  const s = raw.trim();
  if (!s || s.length > MAX_SANITIZED_URL_LENGTH) return { ok: false, reason: 'invalid_url' };
  let u;
  try {
    u = new URL(s);
  } catch {
    return { ok: false, reason: 'invalid_url' };
  }
  if (!ALLOWED_SCHEMES.has(u.protocol)) return { ok: false, reason: 'unsupported_scheme' };
  const host = u.hostname.replace(/^\[|\]$/g, '').toLowerCase().replace(/\.$/, '');
  if (!host) return { ok: false, reason: 'invalid_url' };
  // WHATWG rewrites "017.0.0.1" / "0x7f.1" / "2130706433" to dotted quads; resolvers
  // disagree on these forms, so a host written that way is never looked up.
  const rawHost = (RAW_HOST_RE.exec(s)?.[1] ?? '').toLowerCase().replace(/\.$/, '');
  if (IPV4_HOST_RE.test(host) && rawHost !== host) return { ok: false, reason: 'non_canonical_ip_host' };

  const strippedUserinfo = Boolean(u.username || u.password);
  u.username = '';
  u.password = '';
  const strippedFragment = u.hash !== '';
  u.hash = '';

  const removedParams = [];
  let removedDomainOnlyParam = false;
  const kept = [];
  const query = u.search.startsWith('?') ? u.search.slice(1) : u.search;
  for (const pair of query.split('&')) {
    if (!pair) continue;
    const eq = pair.indexOf('=');
    const rawName = eq === -1 ? pair : pair.slice(0, eq);
    const kind = paramRemovalKind(rawName) ?? (eq !== -1 && valueHasEmail(pair.slice(eq + 1)) ? 'personal' : null);
    if (kind) {
      const name = decodeName(rawName).slice(0, 64);
      removedParams.push(name);
      if (kind === 'sensitive' && DOMAIN_ONLY_PARAMS.test(name.replace(/[^a-z0-9]/g, ''))) removedDomainOnlyParam = true;
    } else {
      kept.push(pair);
    }
  }
  u.search = kept.length ? `?${kept.join('&')}` : '';

  let path = u.pathname;
  try { path = decodeURIComponent(u.pathname); } catch { /* keep encoded */ }
  let domainOnlyReason = null;
  if (removedDomainOnlyParam) domainOnlyReason = 'reset_or_auth_parameter';
  else if (AUTH_PATH_RE.test(path)) domainOnlyReason = 'reset_or_auth_path';
  else if (hasOpaqueTokenSegment(u.pathname)) domainOnlyReason = 'token_in_path';
  else if (EMAIL_LIKE_RE.test(path) || path.split('/').some((seg) => valueHasEmail(seg))) domainOnlyReason = 'personal_data_in_path';

  const domainOnly = domainOnlyReason !== null;
  return {
    ok: true,
    url: domainOnly ? null : u.href,
    host,
    domainOnly,
    domainOnlyReason,
    removedParams,
    strippedUserinfo,
    strippedFragment
  };
}

export default sanitizeUrl;
