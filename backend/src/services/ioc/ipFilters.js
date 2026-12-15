/**
 * Module G / E: IPv4 validation and private/reserved range filtering.
 *
 * Pure functions, no DNS, no network. Phase 4 threat intelligence reuses
 * `isPublicIPv4` so that private or reserved addresses never leave the server.
 *
 * Parsing is strict on purpose: exactly four decimal octets 0-255, no leading
 * zeros (e.g. "010.0.0.1" is rejected because some resolvers read it as octal),
 * no ports, no IPv6, no shorthand forms such as "127.1".
 */

/** Ranges that are never treated as public IOCs (interfaces.md + SPEC Module E). */
export const RESERVED_IPV4_RANGES = Object.freeze([
  { cidr: '0.0.0.0/8', label: 'this network' },
  { cidr: '10.0.0.0/8', label: 'private (RFC 1918)' },
  { cidr: '100.64.0.0/10', label: 'carrier-grade NAT (RFC 6598)' },
  { cidr: '127.0.0.0/8', label: 'loopback' },
  { cidr: '169.254.0.0/16', label: 'link-local' },
  { cidr: '172.16.0.0/12', label: 'private (RFC 1918)' },
  { cidr: '192.168.0.0/16', label: 'private (RFC 1918)' },
  { cidr: '224.0.0.0/4', label: 'multicast' },
  { cidr: '240.0.0.0/4', label: 'reserved (includes 255.255.255.255 broadcast)' },
]);

const OCTET_RE = /^(?:0|[1-9]\d{0,2})$/;

/**
 * Parse a dotted-quad IPv4 string into an unsigned 32-bit integer.
 * Returns null for anything that is not a strict IPv4 address.
 */
export function parseIPv4(ip) {
  if (typeof ip !== 'string') return null;
  const s = ip.trim();
  if (s.length < 7 || s.length > 15) return null;
  const parts = s.split('.');
  if (parts.length !== 4) return null;
  let n = 0;
  for (const p of parts) {
    if (!OCTET_RE.test(p)) return null;
    const v = Number(p);
    if (v > 255) return null;
    n = n * 256 + v;
  }
  return n;
}

/** True when `ip` is a strict dotted-quad IPv4 address. */
export function isValidIPv4(ip) {
  return parseIPv4(ip) !== null;
}

/** Canonical dotted-quad form (trimmed), or null when invalid. */
export function normalizeIPv4(ip) {
  const n = parseIPv4(ip);
  if (n === null) return null;
  return [n >>> 24, (n >>> 16) & 255, (n >>> 8) & 255, n & 255].join('.');
}

const PARSED_RANGES = RESERVED_IPV4_RANGES.map(({ cidr, label }) => {
  const [base, bits] = cidr.split('/');
  const prefix = Number(bits);
  const mask = prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0;
  return { cidr, label, mask, network: (parseIPv4(base) & mask) >>> 0 };
});

/**
 * The reserved range that contains `ip` ({ cidr, label }), or null when the
 * address is public or invalid.
 */
export function reservedRangeOf(ip) {
  const n = parseIPv4(ip);
  if (n === null) return null;
  for (const r of PARSED_RANGES) {
    if (((n & r.mask) >>> 0) === r.network) return { cidr: r.cidr, label: r.label };
  }
  return null;
}

/**
 * True only for a valid IPv4 address outside every reserved range.
 * Invalid input, IPv6 and private/reserved addresses return false.
 * Note: documentation ranges (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24)
 * count as public so synthetic fixtures can exercise the public-IP path.
 */
export function isPublicIPv4(ip) {
  return parseIPv4(ip) !== null && reservedRangeOf(ip) === null;
}

export default isPublicIPv4;
