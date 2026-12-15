/**
 * Module G: defang / refang helpers for safe display and copy-to-clipboard.
 *
 *   defang('https://evil.test/a', 'url')  -> 'hxxps://evil[.]test/a'
 *   defang('evil.test', 'domain')         -> 'evil[.]test'
 *   defang('203.0.113.5', 'ipv4')         -> '203[.]0[.]113[.]5'
 *   defang('bad@evil.test', 'email')      -> 'bad[@]evil[.]test'
 *   filename / sha256                      -> unchanged
 *
 * For URLs only the scheme and the authority (userinfo@host:port) are
 * defanged, so paths stay readable. refang() reverses every form produced by
 * defang() plus common analyst variants ([dot], (.), [at], [:], hXXp).
 * Pure functions.
 */

const SCHEME_DEFANG = { http: 'hxxp', https: 'hxxps', ftp: 'fxp' };

function defangAuthority(authority) {
  return authority.replace(/\./g, '[.]').replace(/@/g, '[@]');
}

function defangUrl(url) {
  const m = /^([a-z][a-z0-9+.-]*):\/\//i.exec(url);
  let scheme = '';
  let rest = url;
  if (m) {
    const lower = m[1].toLowerCase();
    scheme = `${SCHEME_DEFANG[lower] || lower}://`;
    rest = url.slice(m[0].length);
  }
  let end = rest.length;
  for (const ch of ['/', '?', '#']) {
    const i = rest.indexOf(ch);
    if (i !== -1 && i < end) end = i;
  }
  return scheme + defangAuthority(rest.slice(0, end)) + rest.slice(end);
}

function defangEmail(email) {
  const at = email.lastIndexOf('@');
  if (at === -1) return email.replace(/\./g, '[.]');
  return `${email.slice(0, at)}[@]${email.slice(at + 1).replace(/\./g, '[.]')}`;
}

/**
 * Defang `value` for display. `type` is one of
 * url | domain | ipv4 | email | filename | sha256. Non-strings return ''.
 */
export function defang(value, type) {
  if (typeof value !== 'string') return '';
  switch (type) {
    case 'url':
      return defangUrl(value);
    case 'domain':
    case 'ipv4':
      return value.replace(/\./g, '[.]');
    case 'email':
      return defangEmail(value);
    default:
      return value; // filename, sha256: nothing clickable to neutralise
  }
}

/** Reverse defanging (accepts output of defang() and common variants). */
export function refang(value) {
  if (typeof value !== 'string') return '';
  let s = value.trim()
    .replace(/\[\.\]|\(\.\)|\{\.\}|\[dot\]|\(dot\)/gi, '.')
    .replace(/\[@\]|\(@\)|\[at\]|\(at\)/gi, '@')
    .replace(/\[:\]/g, ':')
    .replace(/\[\/\]/g, '/');
  s = s.replace(/^h(?:xx|tt)p(s?):\/\//i, (_m, sec) => `http${sec.toLowerCase()}://`);
  s = s.replace(/^f(?:x|t)p:\/\//i, 'ftp://');
  return s;
}

export default defang;
