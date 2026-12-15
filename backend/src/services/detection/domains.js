// Domain helpers shared by the parser and the rule engine. Pure functions, no network.

// Common two-part public suffixes. A small built-in list keeps the code dependency-free.
const TWO_PART_SUFFIXES = new Set([
  'co.uk', 'org.uk', 'ac.uk', 'gov.uk', 'com.au', 'net.au', 'org.au', 'co.nz',
  'co.jp', 'co.in', 'com.br', 'com.mx', 'co.za', 'com.sg', 'com.hk'
]);

export function isIPv4(host) {
  if (typeof host !== 'string') return false;
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(host);
  return Boolean(m) && m.slice(1).every((n) => Number(n) <= 255);
}

export function normalizeDomain(domain) {
  if (typeof domain !== 'string') return null;
  const value = domain.trim().toLowerCase().replace(/\.$/, '');
  return value || null;
}

export function domainOfAddress(address) {
  if (typeof address !== 'string') return null;
  const at = address.lastIndexOf('@');
  return at === -1 ? null : normalizeDomain(address.slice(at + 1));
}

/** Registrable (organisational) domain: "mail.example.co.uk" -> "example.co.uk". IPv4 is returned as-is. */
export function registrableDomain(domain) {
  const d = normalizeDomain(domain);
  if (!d) return null;
  if (isIPv4(d)) return d;
  const labels = d.split('.');
  if (labels.length <= 2) return d;
  const twoPart = labels.slice(-2).join('.');
  const take = TWO_PART_SUFFIXES.has(twoPart) && labels.length >= 3 ? 3 : 2;
  return labels.slice(-take).join('.');
}

export function sameOrganisation(a, b) {
  const ra = registrableDomain(a);
  const rb = registrableDomain(b);
  return Boolean(ra && rb && ra === rb);
}

export function tldOf(host) {
  const d = normalizeDomain(host);
  if (!d || isIPv4(d)) return null;
  return d.split('.').pop();
}

/** Number of labels above the registrable domain: "a.b.example.com" -> 2. */
export function subdomainLabelCount(host) {
  const d = normalizeDomain(host);
  const r = registrableDomain(d);
  if (!d || !r || isIPv4(d)) return 0;
  return d.split('.').length - r.split('.').length;
}

export function isOrUnder(host, base) {
  return host === base || host.endsWith(`.${base}`);
}
