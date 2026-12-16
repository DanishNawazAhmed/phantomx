// IMAP SSRF guard (threat model T16). The user picks the IMAP host, so the server must never connect
// to private, loopback, link-local, CGNAT, multicast, reserved or cloud-metadata addresses.
// resolvePublicHost() resolves DNS once, checks EVERY address, and returns the IP to connect to.
// The connector then dials that IP with SNI/certificate check on the hostname, so a DNS rebind
// between the check and the connection cannot swap in an internal address.
import net from 'node:net';
import { promises as dns } from 'node:dns';
import { RESERVED_IPV4_RANGES, classifyUrlHost } from '../ioc/ipFilters.js';
import { HttpError } from '../../utils/httpError.js';

// Two lists on purpose: node's BlockList also matches IPv4 addresses against ::ffff:0:0/96, so a
// single list holding that IPv6 range would block every IPv4 address.
const blockedV4 = new net.BlockList();
const blockedV6 = new net.BlockList();
// IPv4: the same list as AbuseIPDB / IOC filtering (includes 169.254.169.254 metadata and 100.64/10 CGNAT).
for (const { cidr } of RESERVED_IPV4_RANGES) {
  const [base, bits] = cidr.split('/');
  blockedV4.addSubnet(base, Number(bits), 'ipv4');
}
// Mailbox-only additions: the remaining IANA special-purpose IPv4 blocks (RFC 6890 and successors).
// The shared list above stays unchanged because threat intel uses it too.
for (const [base, bits] of [
  ['192.0.0.0', 24], // IETF protocol assignments
  ['192.0.2.0', 24], // TEST-NET-1
  ['192.88.99.0', 24], // deprecated 6to4 relay anycast
  ['198.18.0.0', 15], // benchmarking
  ['198.51.100.0', 24], // TEST-NET-2
  ['203.0.113.0', 24] // TEST-NET-3
]) blockedV4.addSubnet(base, bits, 'ipv4');

// IPv6 is an allowlist: only global unicast 2000::/3 can be dialled at all. That excludes ::/96
// (IPv4-compatible), ::ffff:0:0/96 (mapped), ::ffff:0:0:0/96 (SIIT), 64:ff9b::/96 (NAT64), 100::/64,
// fc00::/7, fe80::/10, ff00::/8, 5f00::/16 and every other non-global range in one rule.
const globalV6 = new net.BlockList();
globalV6.addSubnet('2000::', 3, 'ipv6');
// Special-purpose blocks inside 2000::/3, plus the explicit ones outside it (kept for clarity).
for (const [base, bits] of [
  ['::', 96], ['::1', 128], ['::ffff:0:0', 96], ['::ffff:0:0:0', 96], ['64:ff9b::', 96], ['64:ff9b:1::', 48], ['100::', 64],
  ['2001::', 23], // IETF protocol assignments, incl. Teredo 2001::/32 and ORCHID
  ['2001:db8::', 32], // documentation
  ['2002::', 16], // 6to4
  ['3fff::', 20], // documentation (RFC 9637)
  ['fc00::', 7], ['fe80::', 10], ['fec0::', 10], ['ff00::', 8]
]) blockedV6.addSubnet(base, bits, 'ipv6');

/** True when the address must never be dialled. Anything that is not a valid IP counts as blocked. */
export function isBlockedAddress(address) {
  const family = net.isIP(String(address ?? ''));
  if (family === 4) return blockedV4.check(address, 'ipv4');
  if (family === 6) return !globalV6.check(address, 'ipv6') || blockedV6.check(address, 'ipv6');
  return true;
}

const NOT_ALLOWED = 'The IMAP host must be a public internet address';
const hostError = (message = NOT_ALLOWED) => new HttpError(400, 'VALIDATION_ERROR', message, [{ path: 'body.host', message }]);

let lookupImpl = (host) => dns.lookup(host, { all: true, verbatim: true });
/** Test hook: replace DNS resolution (tests never hit real DNS). Pass null to restore. */
export function setLookupForTests(fn) {
  lookupImpl = fn ?? ((host) => dns.lookup(host, { all: true, verbatim: true }));
}

/**
 * @param {string} rawHost user-supplied host name or IP literal
 * @returns {Promise<{ host: string, address: string, servername: string|undefined }>}
 *   `address` is the vetted IP to connect to; `servername` is the name for SNI and certificate checks.
 * @throws {HttpError} 400 for private/reserved targets, bad names or names that don't resolve
 */
export async function resolvePublicHost(rawHost) {
  let host = String(rawHost ?? '').trim().toLowerCase();
  if (host.startsWith('[') && host.endsWith(']')) host = host.slice(1, -1);
  if (host.endsWith('.')) host = host.slice(0, -1);
  if (!host || host.length > 253) throw hostError('Enter a valid IMAP host name');

  if (net.isIP(host)) {
    if (isBlockedAddress(host)) throw hostError();
    return { host, address: host, servername: undefined };
  }

  // Same name rules as threat-intel host checks: no single-label, .local/.internal/.lan, numeric tricks.
  const { isPublic } = classifyUrlHost(host);
  if (!isPublic) throw hostError();

  let records;
  try {
    records = await lookupImpl(host);
  } catch {
    throw hostError('Could not resolve the IMAP host');
  }
  const list = (Array.isArray(records) ? records : [records]).filter((r) => r && r.address);
  if (!list.length) throw hostError('Could not resolve the IMAP host');
  // Every answer must be public: an attacker-controlled zone could mix one public and one internal record.
  if (list.some((r) => isBlockedAddress(r.address))) throw hostError();
  return { host, address: list[0].address, servername: host };
}
